// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Control Plane reconciled SSH session directory DAO, atomic 5-table PostgreSQL
//! quota accounting, metadata idempotency cutoff ledger, and repeat-safe
//! degraded-projection recovery state machine.
//!
//! Strictly ZERO recording blob bytes are ever stored in PostgreSQL; only
//! bounded manifests and references live in `ssh_recording_manifests`.

use chrono::{DateTime, TimeZone, Utc};
use meshharbor_db::{
    Database,
    sqlx::{self, Postgres, Row, Transaction, postgres::PgRow},
};
use meshharbor_id::ObjectId;
use meshharbor_node_core::session::{
    AttachmentState, CommandBlockRecord, CommandProvenance, ConnectivityState, DirectoryEnvelope,
    DirectoryPayload, DirectorySessionRecord, ExpiryReason, MAX_CLOCK_SKEW_MS, MAX_TTL_LONG_MS,
    NotifyPolicy, PersistenceCapabilities, ProcessState, ProvenanceConfidence, RecordingState,
    SurvivalAxis,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use super::base::{DaoError, map_pg_err};

/// Fixed row/index accounting allowance added to every row across all 5 tables.
pub const FIXED_ROW_ALLOWANCE_BYTES: i64 = 512;

/// Variable-column byte ceilings enforced in both Rust and PostgreSQL CHECK constraints.
pub const MAX_NAME_BYTES: usize = 64;
pub const MAX_TAGS_COUNT: usize = 8;
pub const MAX_TAG_BYTES: usize = 32;
pub const MAX_TAGS_SERIALIZED_BYTES: usize = 256;
pub const MAX_CWD_BYTES: usize = 256;
pub const MAX_FG_PROCESS_BYTES: usize = 64;
pub const MAX_WRITER_DEVICE_BYTES: usize = 64;
pub const MAX_PERSISTENCE_CAPS_JSON_BYTES: usize = 256;
pub const MAX_EVENT_PAYLOAD_JSON_BYTES: usize = 256;
pub const MAX_COMMAND_TEXT_BYTES: usize = 256;
pub const MAX_TAIL_EXCERPT_BYTES: usize = 2048;
pub const MAX_MANIFEST_JSON_BYTES: usize = 4096;
pub const MAX_DEDUP_RESPONSE_JSON_BYTES: usize = 256;

/// Hard structural bounds inside `ssh_recording_manifests.manifest_json`.
pub const MAX_RETAINED_RANGES: usize = 16;
pub const MAX_GAP_MARKERS: usize = 32;
pub const MAX_STORAGE_LOCATIONS: usize = 4;

/// Maximum accounted size of one minimal live directory stub (`<= 960 B` var + `512 B` fixed).
pub const MINIMAL_LIVE_STUB_BYTES: i64 = 1_472;

/// Default tenant PostgreSQL metadata caps (`128 MiB` / `5,000` sessions / `200` pinned).
pub const DEFAULT_MAX_PG_BYTES_PER_TENANT: i64 = 128 * 1024 * 1024;
pub const DEFAULT_MAX_RETAINED_SESSIONS_PER_TENANT: i32 = 5_000;
pub const DEFAULT_MAX_PINNED_SESSIONS_PER_TENANT: i32 = 200;
pub const DEFAULT_MAX_EVENTS_PER_SESSION: i64 = 100;
pub const DEFAULT_MAX_COMMANDS_PER_SESSION: i64 = 100;

/// Configurable per-tenant PostgreSQL metadata limits (overridable for deterministic tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshDirectoryQuotaConfig {
    pub max_bytes_per_tenant: i64,
    pub max_retained_sessions_per_tenant: i32,
    pub max_pinned_sessions_per_tenant: i32,
    pub max_events_per_session: i64,
    pub max_commands_per_session: i64,
    pub minimal_live_stub_bytes: i64,
}

impl Default for SshDirectoryQuotaConfig {
    fn default() -> Self {
        Self {
            max_bytes_per_tenant: DEFAULT_MAX_PG_BYTES_PER_TENANT,
            max_retained_sessions_per_tenant: DEFAULT_MAX_RETAINED_SESSIONS_PER_TENANT,
            max_pinned_sessions_per_tenant: DEFAULT_MAX_PINNED_SESSIONS_PER_TENANT,
            max_events_per_session: DEFAULT_MAX_EVENTS_PER_SESSION,
            max_commands_per_session: DEFAULT_MAX_COMMANDS_PER_SESSION,
            minimal_live_stub_bytes: MINIMAL_LIVE_STUB_BYTES,
        }
    }
}

/// Errors returned by [`SshDirectoryDao`].
#[derive(Debug, Error)]
pub enum SshDirectoryError {
    #[error("session or recording not found")]
    NotFound,
    #[error("invalid directory input: {0}")]
    InvalidInput(String),
    #[error("idempotency request digest conflict: {0}")]
    Conflict(String),
    #[error("stale metadata revision: expected {expected}, current {current}")]
    PreconditionFailed { expected: i64, current: i64 },
    #[error("request expired (cutoff={cutoff_unix_ms}, reason={reason:?})")]
    RequestExpired {
        cutoff_unix_ms: u64,
        reason: ExpiryReason,
    },
    #[error("pin quota exceeded ({pinned_sessions}/{max_pinned}): {detail}")]
    PinQuotaExceeded {
        pinned_sessions: i32,
        max_pinned: i32,
        detail: String,
    },
    #[error(
        "session directory quota exceeded (sessions={total_sessions}/{max_sessions}, bytes={accounted_bytes}/{max_bytes})"
    )]
    SessionDirectoryQuotaExceeded {
        total_sessions: i32,
        max_sessions: i32,
        accounted_bytes: i64,
        max_bytes: i64,
    },
    #[error(transparent)]
    Dao(#[from] DaoError),
}

/// Completeness status stored on `ssh_recording_manifests`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordingCompleteness {
    Complete,
    Compacted,
    Interrupted,
    Unavailable,
}

impl RecordingCompleteness {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Compacted => "compacted",
            Self::Interrupted => "interrupted",
            Self::Unavailable => "unavailable",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "complete" => Some(Self::Complete),
            "compacted" => Some(Self::Compacted),
            "interrupted" => Some(Self::Interrupted),
            "unavailable" => Some(Self::Unavailable),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetainedByteRange {
    pub start_offset: u64,
    pub end_offset: u64,
    pub ts_start_ms: u64,
    pub ts_end_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingGapMarker {
    pub gap_start_offset: u64,
    pub gap_end_offset: u64,
    pub dropped_frames: u64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingStorageLocation {
    pub kind: String,
    pub uri: String,
    pub sha256: String,
    pub verified: bool,
}

/// Bounded JSON structure persisted inside `ssh_recording_manifests.manifest_json`
/// (`<= 4 KiB`, `retained_ranges <= 16`, `gap_markers <= 32`, `storage_locations <= 4`).
/// Contains ZERO recording blob bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingManifestDoc {
    #[serde(default)]
    pub retained_ranges: Vec<RetainedByteRange>,
    #[serde(default)]
    pub gap_markers: Vec<RecordingGapMarker>,
    #[serde(default)]
    pub storage_locations: Vec<RecordingStorageLocation>,
    #[serde(default)]
    pub frame_count: u64,
    #[serde(default)]
    pub keyframe_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
}

impl RecordingManifestDoc {
    pub fn validate_and_serialize(&self) -> Result<String, SshDirectoryError> {
        if self.retained_ranges.len() > MAX_RETAINED_RANGES {
            return Err(SshDirectoryError::InvalidInput(format!(
                "manifest retained_ranges {} exceeds max {MAX_RETAINED_RANGES}",
                self.retained_ranges.len()
            )));
        }
        if self.gap_markers.len() > MAX_GAP_MARKERS {
            return Err(SshDirectoryError::InvalidInput(format!(
                "manifest gap_markers {} exceeds max {MAX_GAP_MARKERS}",
                self.gap_markers.len()
            )));
        }
        if self.storage_locations.len() > MAX_STORAGE_LOCATIONS {
            return Err(SshDirectoryError::InvalidInput(format!(
                "manifest storage_locations {} exceeds max {MAX_STORAGE_LOCATIONS}",
                self.storage_locations.len()
            )));
        }
        let encoded = serde_json::to_string(self)
            .map_err(|e| SshDirectoryError::InvalidInput(format!("manifest json error: {e}")))?;
        if encoded.len() > MAX_MANIFEST_JSON_BYTES {
            return Err(SshDirectoryError::InvalidInput(format!(
                "manifest_json length {} exceeds max {MAX_MANIFEST_JSON_BYTES} bytes",
                encoded.len()
            )));
        }
        Ok(encoded)
    }
}

/// Atomic per-tenant PostgreSQL metadata usage snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantMetadataUsage {
    pub tenant_id: ObjectId,
    pub accounted_bytes: i64,
    pub live_sessions: i32,
    pub pinned_sessions: i32,
    pub total_sessions: i32,
    pub metadata_quota_degraded: bool,
    pub dedup_evicted_cutoff_unix_ms: u64,
}

/// Live SQL audit across all 5 tables compared with `ssh_tenant_metadata_usage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageAuditSnapshot {
    pub tracked: TenantMetadataUsage,
    pub computed_bytes_total: i64,
    pub computed_sessions_bytes: i64,
    pub computed_events_bytes: i64,
    pub computed_commands_bytes: i64,
    pub computed_manifests_bytes: i64,
    pub computed_dedup_bytes: i64,
    pub computed_live_sessions: i32,
    pub computed_pinned_sessions: i32,
    pub computed_total_sessions: i32,
    pub sum_unprojected_live_sessions: i64,
    pub any_needs_projection_backfill: bool,
}

/// Per-agent publisher synchronization and degraded-projection state stored on `agents`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSyncState {
    pub agent_id: ObjectId,
    pub tenant_id: ObjectId,
    pub active_publisher_epoch: u64,
    pub active_publisher_seq: u64,
    pub unprojected_live_sessions: i32,
    pub needs_projection_backfill: bool,
}

/// Agent candidate returned by the capacity-verified backfill scanner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingBackfillAgent {
    pub agent_id: ObjectId,
    pub tenant_id: ObjectId,
    pub active_publisher_epoch: u64,
    pub unprojected_live_sessions: i32,
    pub needs_projection_backfill: bool,
}

/// Persisted `ssh_sessions` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSessionRow {
    pub session_id: Uuid,
    pub tenant_id: ObjectId,
    pub agent_id: ObjectId,
    pub host_incarnation: Uuid,
    pub owner_principal_id: String,
    pub process_state: ProcessState,
    pub connectivity_state: ConnectivityState,
    pub attachment_state: AttachmentState,
    pub recording_state: RecordingState,
    pub name: String,
    pub tags: Vec<String>,
    pub cwd: String,
    pub fg_process: String,
    pub writer_device: String,
    pub persistence_caps_json: String,
    pub metadata_revision: i64,
    pub pinned: bool,
    pub exit_code: Option<i32>,
    pub attached_viewers: i32,
    pub writer_gen: u64,
    pub binding_gen: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify_min_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify_on_nonzero: Option<bool>,
    #[serde(default)]
    pub notify_disabled: bool,
    pub last_activity_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub exited_at: Option<DateTime<Utc>>,
}

impl SshSessionRow {
    /// Resolve the session's authoritative persisted notification policy.
    /// Explicit `notify_disabled == true` ALWAYS returns [`NotifyPolicy::Never`].
    pub fn effective_notify_policy(&self) -> NotifyPolicy {
        if self.notify_disabled {
            return NotifyPolicy::Never;
        }
        match (self.notify_min_secs, self.notify_on_nonzero) {
            (None, None) => NotifyPolicy::Default,
            (min_secs, on_nonzero) => {
                let secs = u64::from(min_secs.unwrap_or(60));
                let nonzero = on_nonzero.unwrap_or(true);
                if secs == 0 && !nonzero {
                    NotifyPolicy::Never
                } else {
                    NotifyPolicy::Custom {
                        min_duration_secs: secs,
                        on_nonzero_exit: nonzero,
                    }
                }
            }
        }
    }
}

/// Persisted `ssh_session_events` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSessionEventRow {
    pub id: i64,
    pub tenant_id: ObjectId,
    pub agent_id: ObjectId,
    pub session_id: Uuid,
    pub host_incarnation: Uuid,
    pub event_id: Uuid,
    pub event_kind: String,
    pub payload_json: String,
    pub created_at: DateTime<Utc>,
}

/// Persisted `ssh_session_commands` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSessionCommandRow {
    pub command_block_id: Uuid,
    pub tenant_id: ObjectId,
    pub agent_id: ObjectId,
    pub session_id: Uuid,
    pub host_incarnation: Uuid,
    pub provenance: CommandProvenance,
    pub confidence: ProvenanceConfidence,
    pub command_text: Option<String>,
    pub exit_code: Option<i32>,
    pub cwd: Option<String>,
    pub duration_ms: Option<i64>,
    pub ts_rel_ms: i64,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

/// Persisted `ssh_recording_manifests` row (ZERO blob bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingManifestRow {
    pub session_id: Uuid,
    pub tenant_id: ObjectId,
    pub agent_id: ObjectId,
    pub host_incarnation: Uuid,
    pub tail_excerpt: String,
    pub manifest: RecordingManifestDoc,
    pub completeness: RecordingCompleteness,
    pub total_compressed_bytes: i64,
    pub sha256: String,
    pub pinned: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

/// Input payload for upserting a recording manifest metadata projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertRecordingManifestInput {
    pub session_id: Uuid,
    pub agent_id: ObjectId,
    pub host_incarnation: Uuid,
    pub tail_excerpt: String,
    pub manifest: RecordingManifestDoc,
    pub completeness: RecordingCompleteness,
    pub total_compressed_bytes: i64,
    pub sha256: String,
    pub pinned: bool,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Full inspect response combining session row, recent events, commands, and manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSessionDetail {
    pub session: SshSessionRow,
    pub events: Vec<SshSessionEventRow>,
    pub commands: Vec<SshSessionCommandRow>,
    pub recording_manifest: Option<RecordingManifestRow>,
}

/// Filter parameters for `list_sessions`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListSessionsFilter {
    pub agent_id: Option<ObjectId>,
    pub process_state: Option<ProcessState>,
    pub tag: Option<String>,
    pub pinned: Option<bool>,
    pub include_exited: bool,
    pub allowed_agent_ids: Option<Vec<ObjectId>>,
    pub limit: i64,
    pub offset: i64,
}

/// Reason a resync request must be scheduled back to the target agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResyncReason {
    NewPublisherEpochAwaitingSnapshot,
    SequenceGap,
    OmittedLiveSession,
    UnprojectedSessionExited,
}

/// Outcome of applying one [`DirectoryEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EnvelopeOutcome {
    Applied,
    AppliedWithResync {
        publisher_epoch: u64,
        reason: ResyncReason,
    },
    StalePublisherEpoch {
        active_epoch: u64,
    },
    StaleOrDuplicate {
        active_epoch: u64,
        active_seq: u64,
    },
    RequestInventoryResync {
        publisher_epoch: u64,
        reason: ResyncReason,
    },
}

/// Live alert candidate extracted strictly from non-reconciliation incremental deltas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshAlertCandidate {
    pub tenant_id: ObjectId,
    pub agent_id: ObjectId,
    pub session_id: Uuid,
    pub host_incarnation: Uuid,
    pub source_event_id: Uuid,
    pub owner_principal_id: String,
    pub command_text: Option<String>,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub is_session_exit: bool,
}

/// Full result returned by [`SshDirectoryDao::apply_directory_envelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeApplyResult {
    pub outcome: EnvelopeOutcome,
    pub usage: TenantMetadataUsage,
    pub capacity_released: bool,
    pub alert_candidates: Vec<SshAlertCandidate>,
}

/// Common metadata mutation envelope checked against `ssh_metadata_dedup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataMutationMeta {
    pub tenant_id: ObjectId,
    pub principal_id: String,
    pub session_id: Uuid,
    pub request_id: Uuid,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub request_digest: [u8; 32],
    pub expected_metadata_revision: Option<i64>,
    pub now_ms: u64,
}

/// Outcome of an idempotent metadata mutation (`rename`, `tag`, `pin`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataMutationOutcome {
    pub session: SshSessionRow,
    pub replayed: bool,
    pub capacity_released: bool,
}

/// Outcome of pruning expired rows from `ssh_metadata_dedup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrunedDedupSummary {
    pub deleted_rows: u64,
    pub freed_bytes: i64,
    pub new_cutoff_unix_ms: u64,
}

/// Outcome of deleting a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteSessionResult {
    pub deleted: bool,
    pub freed_bytes: i64,
    pub capacity_released: bool,
    pub usage: TenantMetadataUsage,
}

/// Outcome of pruning unpinned exited/lost sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneSessionsResult {
    pub deleted_sessions: u64,
    pub freed_bytes: i64,
    pub capacity_released: bool,
    pub usage: TenantMetadataUsage,
}

/// Tier 1 PostgreSQL search match (online + offline sessions, commands, and tail excerpts).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierOneSearchHit {
    pub session_id: Uuid,
    pub agent_id: ObjectId,
    pub host_incarnation: Uuid,
    pub source: String,
    pub snippet: String,
    pub process_state: ProcessState,
    pub connectivity_state: ConnectivityState,
    pub matched_at: DateTime<Utc>,
}

/// Clamp any UTF-8 string cleanly at a valid char boundary so `out.len() <= max_bytes`.
pub fn clamp_utf8_bytes(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_string()
}

/// Strip NUL characters (`U+0000`, rejected by PostgreSQL `TEXT`) and clamp cleanly
/// to at most `max_bytes` UTF-8 bytes before accounting or SQL binding.
pub fn sanitize_pg_text(raw: &str, max_bytes: usize) -> String {
    if raw.contains('\0') {
        let stripped = raw.replace('\0', "");
        clamp_utf8_bytes(&stripped, max_bytes)
    } else {
        clamp_utf8_bytes(raw, max_bytes)
    }
}

/// Serialize tags deterministically (for incoming agent envelopes, clamping cleanly).
pub fn serialize_tags_clamped(tags: &[String]) -> String {
    let mut cleaned: Vec<String> = Vec::new();
    for raw in tags.iter().take(MAX_TAGS_COUNT) {
        let t = clamp_utf8_bytes(raw.trim(), MAX_TAG_BYTES);
        if !t.is_empty() && !cleaned.contains(&t) {
            cleaned.push(t);
        }
    }
    loop {
        let encoded = if cleaned.is_empty() {
            String::new()
        } else {
            serde_json::to_string(&cleaned).unwrap_or_default()
        };
        if encoded.len() <= MAX_TAGS_SERIALIZED_BYTES || cleaned.is_empty() {
            return encoded;
        }
        cleaned.pop();
    }
}

/// Strictly validate user-supplied tags (`<= 8` tags, each `<= 32 B`, serialized `<= 256 B`).
pub fn validate_and_serialize_tags(tags: &[String]) -> Result<String, SshDirectoryError> {
    if tags.len() > MAX_TAGS_COUNT {
        return Err(SshDirectoryError::InvalidInput(format!(
            "tag count {} exceeds max {MAX_TAGS_COUNT}",
            tags.len()
        )));
    }
    let mut cleaned: Vec<String> = Vec::with_capacity(tags.len());
    for raw in tags {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > MAX_TAG_BYTES {
            return Err(SshDirectoryError::InvalidInput(format!(
                "tag {:?} exceeds max {MAX_TAG_BYTES} bytes",
                trimmed
            )));
        }
        if !cleaned.iter().any(|existing| existing == trimmed) {
            cleaned.push(trimmed.to_string());
        }
    }
    let encoded = if cleaned.is_empty() {
        String::new()
    } else {
        serde_json::to_string(&cleaned)
            .map_err(|e| SshDirectoryError::InvalidInput(format!("tags json error: {e}")))?
    };
    if encoded.len() > MAX_TAGS_SERIALIZED_BYTES {
        return Err(SshDirectoryError::InvalidInput(format!(
            "serialized tags {} bytes exceeds max {MAX_TAGS_SERIALIZED_BYTES}",
            encoded.len()
        )));
    }
    Ok(encoded)
}

pub fn deserialize_tags(serialized: &str) -> Vec<String> {
    if serialized.trim().is_empty() {
        return Vec::new();
    }
    serde_json::from_str::<Vec<String>>(serialized).unwrap_or_default()
}

fn clamp_axis(axis: &SurvivalAxis, max_reason_bytes: usize) -> SurvivalAxis {
    match axis {
        SurvivalAxis::Verified => SurvivalAxis::Verified,
        SurvivalAxis::No => SurvivalAxis::No,
        SurvivalAxis::Degraded { reason } => SurvivalAxis::Degraded {
            reason: clamp_utf8_bytes(reason, max_reason_bytes),
        },
        SurvivalAxis::Unknown { reason } => SurvivalAxis::Unknown {
            reason: clamp_utf8_bytes(reason, max_reason_bytes),
        },
    }
}

/// Serialize [`PersistenceCapabilities`] guaranteeing valid JSON `<= 256` UTF-8 bytes.
pub fn serialize_persistence_caps_bounded(caps: &PersistenceCapabilities) -> String {
    if let Ok(raw) = serde_json::to_string(caps)
        && raw.len() <= MAX_PERSISTENCE_CAPS_JSON_BYTES
    {
        return raw;
    }
    for max_reason in [24usize, 12, 4, 0] {
        let compact = PersistenceCapabilities {
            survives_daemon_restart: clamp_axis(&caps.survives_daemon_restart, max_reason),
            survives_package_upgrade: clamp_axis(&caps.survives_package_upgrade, max_reason),
            survives_user_logout: clamp_axis(&caps.survives_user_logout, max_reason),
            survives_host_crash: SurvivalAxis::No,
            survives_reboot: SurvivalAxis::No,
        };
        if let Ok(raw) = serde_json::to_string(&compact)
            && raw.len() <= MAX_PERSISTENCE_CAPS_JSON_BYTES
        {
            return raw;
        }
    }
    // Ultra-compact fallback guaranteed <= 256 B.
    let status_tag = |a: &SurvivalAxis| match a {
        SurvivalAxis::Verified => "v",
        SurvivalAxis::Degraded { .. } => "d",
        SurvivalAxis::No => "n",
        SurvivalAxis::Unknown { .. } => "u",
    };
    serde_json::json!({
        "dr": status_tag(&caps.survives_daemon_restart),
        "pu": status_tag(&caps.survives_package_upgrade),
        "ul": status_tag(&caps.survives_user_logout),
        "hc": "n",
        "rb": "n"
    })
    .to_string()
}

fn process_state_to_str(s: ProcessState) -> &'static str {
    match s {
        ProcessState::Starting => "starting",
        ProcessState::Running => "running",
        ProcessState::Exited => "exited",
        ProcessState::Lost => "lost",
        ProcessState::Unknown => "unknown",
    }
}

fn parse_process_state(raw: &str) -> ProcessState {
    match raw {
        "starting" => ProcessState::Starting,
        "running" => ProcessState::Running,
        "exited" => ProcessState::Exited,
        "lost" => ProcessState::Lost,
        _ => ProcessState::Unknown,
    }
}

fn is_live_process_state(s: ProcessState) -> bool {
    matches!(
        s,
        ProcessState::Starting | ProcessState::Running | ProcessState::Unknown
    )
}

fn parse_connectivity_state(raw: &str) -> ConnectivityState {
    match raw {
        "online" => ConnectivityState::Online,
        _ => ConnectivityState::Offline,
    }
}

fn attachment_state_to_str(s: AttachmentState) -> &'static str {
    match s {
        AttachmentState::Detached => "detached",
        AttachmentState::Attached => "attached",
        AttachmentState::HandoffPending => "handoff_pending",
        AttachmentState::Quiescing => "quiescing",
    }
}

fn parse_attachment_state(raw: &str) -> AttachmentState {
    match raw {
        "attached" => AttachmentState::Attached,
        "handoff_pending" => AttachmentState::HandoffPending,
        "quiescing" => AttachmentState::Quiescing,
        _ => AttachmentState::Detached,
    }
}

fn recording_state_to_str(s: RecordingState) -> &'static str {
    match s {
        RecordingState::Active => "active",
        RecordingState::Compacted => "compacted",
        RecordingState::Complete => "complete",
        RecordingState::Interrupted => "interrupted",
        RecordingState::Disabled => "disabled",
        RecordingState::Unavailable => "unavailable",
    }
}

fn parse_recording_state(raw: &str) -> RecordingState {
    match raw {
        "active" => RecordingState::Active,
        "compacted" => RecordingState::Compacted,
        "complete" => RecordingState::Complete,
        "interrupted" => RecordingState::Interrupted,
        "disabled" => RecordingState::Disabled,
        _ => RecordingState::Unavailable,
    }
}

fn provenance_to_str(p: CommandProvenance) -> &'static str {
    match p {
        CommandProvenance::ShellReported => "shell_reported",
        CommandProvenance::TerminalMarkerDerived => "terminal_marker_derived",
        CommandProvenance::ProcessTransitionEstimate => "process_transition_estimate",
    }
}

fn parse_provenance(raw: &str) -> CommandProvenance {
    match raw {
        "shell_reported" => CommandProvenance::ShellReported,
        "terminal_marker_derived" => CommandProvenance::TerminalMarkerDerived,
        _ => CommandProvenance::ProcessTransitionEstimate,
    }
}

fn confidence_to_str(c: ProvenanceConfidence) -> &'static str {
    match c {
        ProvenanceConfidence::High => "high",
        ProvenanceConfidence::Medium => "medium",
        ProvenanceConfidence::Low => "low",
    }
}

fn parse_confidence(raw: &str) -> ProvenanceConfidence {
    match raw {
        "high" => ProvenanceConfidence::High,
        "medium" => ProvenanceConfidence::Medium,
        _ => ProvenanceConfidence::Low,
    }
}

fn unix_ms_to_dt(ms: u64) -> DateTime<Utc> {
    let clamped = i64::try_from(ms).unwrap_or(i64::MAX / 2);
    Utc.timestamp_millis_opt(clamped)
        .single()
        .unwrap_or_else(Utc::now)
}

fn session_row_accounted_bytes(
    name: &str,
    tags_serialized: &str,
    cwd: &str,
    fg_process: &str,
    writer_device: &str,
    persistence_caps_json: &str,
) -> i64 {
    FIXED_ROW_ALLOWANCE_BYTES
        + name.len() as i64
        + tags_serialized.len() as i64
        + cwd.len() as i64
        + fg_process.len() as i64
        + writer_device.len() as i64
        + persistence_caps_json.len() as i64
}

fn event_row_accounted_bytes(payload_json: &str) -> i64 {
    FIXED_ROW_ALLOWANCE_BYTES + payload_json.len() as i64
}

fn command_row_accounted_bytes(command_text: Option<&str>, cwd: Option<&str>) -> i64 {
    FIXED_ROW_ALLOWANCE_BYTES
        + command_text.map(|s| s.len() as i64).unwrap_or(0)
        + cwd.map(|s| s.len() as i64).unwrap_or(0)
}

fn manifest_row_accounted_bytes(tail_excerpt: &str, manifest_json: &str) -> i64 {
    FIXED_ROW_ALLOWANCE_BYTES + tail_excerpt.len() as i64 + manifest_json.len() as i64
}

fn dedup_row_accounted_bytes(response_json: &str) -> i64 {
    FIXED_ROW_ALLOWANCE_BYTES + response_json.len() as i64
}

fn row_to_session(row: &PgRow) -> Result<SshSessionRow, SshDirectoryError> {
    let tags_serialized: String = row.try_get("tags_serialized").map_err(map_pg_err)?;
    let process_str: String = row.try_get("process_state").map_err(map_pg_err)?;
    let conn_str: String = row.try_get("connectivity_state").map_err(map_pg_err)?;
    let attach_str: String = row.try_get("attachment_state").map_err(map_pg_err)?;
    let rec_str: String = row.try_get("recording_state").map_err(map_pg_err)?;
    let writer_gen_raw: i64 = row.try_get("writer_gen").map_err(map_pg_err)?;
    let binding_gen_raw: i64 = row.try_get("binding_gen").map_err(map_pg_err)?;
    let notify_min_secs_raw: Option<i32> = row.try_get("notify_min_secs").map_err(map_pg_err)?;
    let notify_on_nonzero: Option<bool> = row.try_get("notify_on_nonzero").map_err(map_pg_err)?;
    let notify_disabled: bool = row.try_get("notify_disabled").map_err(map_pg_err)?;
    Ok(SshSessionRow {
        session_id: row.try_get("session_id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        agent_id: row.try_get("agent_id").map_err(map_pg_err)?,
        host_incarnation: row.try_get("host_incarnation").map_err(map_pg_err)?,
        owner_principal_id: row.try_get("owner_principal_id").map_err(map_pg_err)?,
        process_state: parse_process_state(&process_str),
        connectivity_state: parse_connectivity_state(&conn_str),
        attachment_state: parse_attachment_state(&attach_str),
        recording_state: parse_recording_state(&rec_str),
        name: row.try_get("name").map_err(map_pg_err)?,
        tags: deserialize_tags(&tags_serialized),
        cwd: row.try_get("cwd").map_err(map_pg_err)?,
        fg_process: row.try_get("fg_process").map_err(map_pg_err)?,
        writer_device: row.try_get("writer_device").map_err(map_pg_err)?,
        persistence_caps_json: row.try_get("persistence_caps_json").map_err(map_pg_err)?,
        metadata_revision: row.try_get("metadata_revision").map_err(map_pg_err)?,
        pinned: row.try_get("pinned").map_err(map_pg_err)?,
        exit_code: row.try_get("exit_code").map_err(map_pg_err)?,
        attached_viewers: row.try_get("attached_viewers").map_err(map_pg_err)?,
        writer_gen: u64::try_from(writer_gen_raw).unwrap_or(0),
        binding_gen: u64::try_from(binding_gen_raw).unwrap_or(0),
        notify_min_secs: notify_min_secs_raw.and_then(|v| u32::try_from(v).ok()),
        notify_on_nonzero,
        notify_disabled,
        last_activity_at: row.try_get("last_activity_at").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        exited_at: row.try_get("exited_at").map_err(map_pg_err)?,
    })
}

fn row_to_manifest(row: &PgRow) -> Result<RecordingManifestRow, SshDirectoryError> {
    let manifest_json: String = row.try_get("manifest_json").map_err(map_pg_err)?;
    let manifest: RecordingManifestDoc = serde_json::from_str(&manifest_json).unwrap_or_default();
    let comp_str: String = row.try_get("completeness").map_err(map_pg_err)?;
    let completeness =
        RecordingCompleteness::parse(&comp_str).unwrap_or(RecordingCompleteness::Unavailable);
    Ok(RecordingManifestRow {
        session_id: row.try_get("session_id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        agent_id: row.try_get("agent_id").map_err(map_pg_err)?,
        host_incarnation: row.try_get("host_incarnation").map_err(map_pg_err)?,
        tail_excerpt: row.try_get("tail_excerpt").map_err(map_pg_err)?,
        manifest,
        completeness,
        total_compressed_bytes: row.try_get("total_compressed_bytes").map_err(map_pg_err)?,
        sha256: row.try_get("sha256").map_err(map_pg_err)?,
        pinned: row.try_get("pinned").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

const SESSION_SELECT_COLS: &str = "\
    session_id, tenant_id, agent_id, host_incarnation, owner_principal_id, \
    process_state, connectivity_state, attachment_state, recording_state, \
    name, tags_serialized, cwd, fg_process, writer_device, persistence_caps_json, \
    metadata_revision, pinned, exit_code, attached_viewers, writer_gen, \
    binding_gen, notify_min_secs, notify_on_nonzero, notify_disabled, \
    last_activity_at, created_at, exited_at";

const MANIFEST_SELECT_COLS: &str = "\
    session_id, tenant_id, agent_id, host_incarnation, tail_excerpt, \
    manifest_json, completeness, total_compressed_bytes, sha256, pinned, \
    expires_at, updated_at";

#[derive(Debug, Clone)]
struct LockedUsage {
    tenant_id: ObjectId,
    accounted_bytes: i64,
    live_sessions: i32,
    pinned_sessions: i32,
    total_sessions: i32,
    metadata_quota_degraded: bool,
    dedup_evicted_cutoff_unix_ms: i64,
}

impl LockedUsage {
    fn to_public(&self) -> TenantMetadataUsage {
        TenantMetadataUsage {
            tenant_id: self.tenant_id,
            accounted_bytes: self.accounted_bytes,
            live_sessions: self.live_sessions,
            pinned_sessions: self.pinned_sessions,
            total_sessions: self.total_sessions,
            metadata_quota_degraded: self.metadata_quota_degraded,
            dedup_evicted_cutoff_unix_ms: self.dedup_evicted_cutoff_unix_ms.max(0) as u64,
        }
    }

    fn has_stub_headroom(&self, quota: &SshDirectoryQuotaConfig) -> bool {
        self.total_sessions < quota.max_retained_sessions_per_tenant
            && self
                .accounted_bytes
                .saturating_add(quota.minimal_live_stub_bytes)
                <= quota.max_bytes_per_tenant
    }
}

/// Control Plane SSH Session Directory & Atomic 5-Table PG Quota DAO.
#[derive(Clone)]
pub struct SshDirectoryDao {
    db: Database,
    quota: SshDirectoryQuotaConfig,
}

impl SshDirectoryDao {
    pub fn new(db: &Database) -> Self {
        Self {
            db: db.clone(),
            quota: SshDirectoryQuotaConfig::default(),
        }
    }

    pub fn with_quota(db: &Database, quota: SshDirectoryQuotaConfig) -> Self {
        Self {
            db: db.clone(),
            quota,
        }
    }

    pub fn quota(&self) -> SshDirectoryQuotaConfig {
        self.quota
    }

    pub fn db(&self) -> &Database {
        &self.db
    }

    /// Lock and return the tenant's `ssh_tenant_metadata_usage` row (`SELECT ... FOR UPDATE`).
    async fn lock_tenant_usage(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: ObjectId,
    ) -> Result<LockedUsage, SshDirectoryError> {
        sqlx::query(
            "INSERT INTO ssh_tenant_metadata_usage (tenant_id) \
             VALUES ($1) ON CONFLICT (tenant_id) DO NOTHING",
        )
        .bind(tenant_id)
        .execute(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        let row = sqlx::query(
            "SELECT accounted_bytes, live_sessions, pinned_sessions, total_sessions, \
                    metadata_quota_degraded, dedup_evicted_cutoff_unix_ms \
             FROM ssh_tenant_metadata_usage \
             WHERE tenant_id = $1 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        Ok(LockedUsage {
            tenant_id,
            accounted_bytes: row.try_get("accounted_bytes").map_err(map_pg_err)?,
            live_sessions: row.try_get("live_sessions").map_err(map_pg_err)?,
            pinned_sessions: row.try_get("pinned_sessions").map_err(map_pg_err)?,
            total_sessions: row.try_get("total_sessions").map_err(map_pg_err)?,
            metadata_quota_degraded: row.try_get("metadata_quota_degraded").map_err(map_pg_err)?,
            dedup_evicted_cutoff_unix_ms: row
                .try_get("dedup_evicted_cutoff_unix_ms")
                .map_err(map_pg_err)?,
        })
    }

    async fn flush_tenant_usage(
        tx: &mut Transaction<'_, Postgres>,
        usage: &LockedUsage,
    ) -> Result<(), SshDirectoryError> {
        sqlx::query(
            "UPDATE ssh_tenant_metadata_usage \
             SET accounted_bytes = $2, \
                 live_sessions = $3, \
                 pinned_sessions = $4, \
                 total_sessions = $5, \
                 metadata_quota_degraded = $6, \
                 dedup_evicted_cutoff_unix_ms = $7, \
                 updated_at = now() \
             WHERE tenant_id = $1",
        )
        .bind(usage.tenant_id)
        .bind(usage.accounted_bytes.max(0))
        .bind(usage.live_sessions.max(0))
        .bind(usage.pinned_sessions.max(0))
        .bind(usage.total_sessions.max(0))
        .bind(usage.metadata_quota_degraded)
        .bind(usage.dedup_evicted_cutoff_unix_ms.max(0))
        .execute(&mut **tx)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// Recompute `metadata_quota_degraded` authoritatively from `agents` inside `tx`.
    async fn recompute_degraded_flag(
        tx: &mut Transaction<'_, Postgres>,
        usage: &mut LockedUsage,
    ) -> Result<(), SshDirectoryError> {
        let degraded: bool = sqlx::query_scalar(
            "SELECT (COALESCE(SUM(unprojected_live_sessions), 0) > 0) \
                 OR COALESCE(BOOL_OR(needs_projection_backfill), FALSE) \
             FROM agents \
             WHERE tenant_id = $1 AND deleted_at IS NULL",
        )
        .bind(usage.tenant_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(map_pg_err)?;
        usage.metadata_quota_degraded = degraded;
        Ok(())
    }

    /// Prune expired rows from `ssh_metadata_dedup` inside the locked transaction,
    /// atomically advancing `dedup_evicted_cutoff_unix_ms` and deducting freed bytes.
    async fn prune_expired_dedup_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        usage: &mut LockedUsage,
        now_ms: u64,
    ) -> Result<PrunedDedupSummary, SshDirectoryError> {
        let now_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let row = sqlx::query(
            "WITH deleted AS ( \
                 DELETE FROM ssh_metadata_dedup \
                 WHERE tenant_id = $1 AND expires_at_unix_ms < $2 \
                 RETURNING issued_at_unix_ms, octet_length(response_json)::BIGINT AS resp_len \
             ) \
             SELECT COUNT(*)::BIGINT AS cnt, \
                    COALESCE(SUM($3 + resp_len), 0)::BIGINT AS freed_bytes, \
                    COALESCE(MAX(issued_at_unix_ms), 0)::BIGINT AS max_issued_at \
             FROM deleted",
        )
        .bind(usage.tenant_id)
        .bind(now_i64)
        .bind(FIXED_ROW_ALLOWANCE_BYTES)
        .fetch_one(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        let cnt: i64 = row.try_get("cnt").map_err(map_pg_err)?;
        let freed: i64 = row.try_get("freed_bytes").map_err(map_pg_err)?;
        let max_issued: i64 = row.try_get("max_issued_at").map_err(map_pg_err)?;

        if cnt > 0 {
            usage.accounted_bytes = usage.accounted_bytes.saturating_sub(freed).max(0);
            if max_issued > usage.dedup_evicted_cutoff_unix_ms {
                usage.dedup_evicted_cutoff_unix_ms = max_issued;
            }
        }

        Ok(PrunedDedupSummary {
            deleted_rows: cnt.max(0) as u64,
            freed_bytes: freed,
            new_cutoff_unix_ms: usage.dedup_evicted_cutoff_unix_ms.max(0) as u64,
        })
    }

    /// Delete one `ssh_sessions` row AND its cascaded child rows across `ssh_session_events`,
    /// `ssh_session_commands`, and `ssh_recording_manifests`, deducting the EXACT byte total.
    async fn delete_session_and_account_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        usage: &mut LockedUsage,
        session_id: Uuid,
    ) -> Result<(bool, i64), SshDirectoryError> {
        let events_freed: i64 = sqlx::query_scalar(
            "WITH del AS ( \
                 DELETE FROM ssh_session_events \
                 WHERE tenant_id = $1 AND session_id = $2 \
                 RETURNING ($3 + octet_length(payload_json)::BIGINT) AS b \
             ) SELECT COALESCE(SUM(b), 0)::BIGINT FROM del",
        )
        .bind(usage.tenant_id)
        .bind(session_id)
        .bind(FIXED_ROW_ALLOWANCE_BYTES)
        .fetch_one(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        let cmds_freed: i64 = sqlx::query_scalar(
            "WITH del AS ( \
                 DELETE FROM ssh_session_commands \
                 WHERE tenant_id = $1 AND session_id = $2 \
                 RETURNING ($3 + COALESCE(octet_length(command_text), 0)::BIGINT \
                               + COALESCE(octet_length(cwd), 0)::BIGINT) AS b \
             ) SELECT COALESCE(SUM(b), 0)::BIGINT FROM del",
        )
        .bind(usage.tenant_id)
        .bind(session_id)
        .bind(FIXED_ROW_ALLOWANCE_BYTES)
        .fetch_one(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        let manifests_freed: i64 = sqlx::query_scalar(
            "WITH del AS ( \
                 DELETE FROM ssh_recording_manifests \
                 WHERE tenant_id = $1 AND session_id = $2 \
                 RETURNING ($3 + octet_length(tail_excerpt)::BIGINT \
                               + octet_length(manifest_json)::BIGINT) AS b \
             ) SELECT COALESCE(SUM(b), 0)::BIGINT FROM del",
        )
        .bind(usage.tenant_id)
        .bind(session_id)
        .bind(FIXED_ROW_ALLOWANCE_BYTES)
        .fetch_one(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        let parent = sqlx::query(
            "DELETE FROM ssh_sessions \
             WHERE tenant_id = $1 AND session_id = $2 \
             RETURNING process_state, pinned, \
                       ($3 + octet_length(name)::BIGINT \
                           + octet_length(tags_serialized)::BIGINT \
                           + octet_length(cwd)::BIGINT \
                           + octet_length(fg_process)::BIGINT \
                           + octet_length(writer_device)::BIGINT \
                           + octet_length(persistence_caps_json)::BIGINT) AS b",
        )
        .bind(usage.tenant_id)
        .bind(session_id)
        .bind(FIXED_ROW_ALLOWANCE_BYTES)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        let Some(parent_row) = parent else {
            return Ok((false, 0));
        };

        let proc_str: String = parent_row.try_get("process_state").map_err(map_pg_err)?;
        let pinned: bool = parent_row.try_get("pinned").map_err(map_pg_err)?;
        let parent_bytes: i64 = parent_row.try_get("b").map_err(map_pg_err)?;
        let total_freed = parent_bytes
            .saturating_add(events_freed)
            .saturating_add(cmds_freed)
            .saturating_add(manifests_freed);

        usage.accounted_bytes = usage.accounted_bytes.saturating_sub(total_freed).max(0);
        usage.total_sessions = usage.total_sessions.saturating_sub(1).max(0);
        if is_live_process_state(parse_process_state(&proc_str)) {
            usage.live_sessions = usage.live_sessions.saturating_sub(1).max(0);
        }
        if pinned {
            usage.pinned_sessions = usage.pinned_sessions.saturating_sub(1).max(0);
        }
        Ok((true, total_freed))
    }

    /// Reclaim oldest unpinned exited/lost sessions and (if byte-bound) shed optional
    /// history (`ssh_session_events`, `ssh_session_commands`, `tail_excerpt`) oldest-first
    /// down to minimal live directory stubs.
    ///
    /// Returns `true` iff `(needed_new_sessions, needed_bytes)` now fits within tenant caps.
    async fn ensure_headroom_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        usage: &mut LockedUsage,
        needed_new_sessions: i32,
        needed_bytes: i64,
        now_ms: u64,
        allow_shed_history: bool,
        protected_session_id: Option<Uuid>,
    ) -> Result<bool, SshDirectoryError> {
        let _ = Self::prune_expired_dedup_in_tx(tx, usage, now_ms).await?;

        let fits = |u: &LockedUsage| -> bool {
            u.total_sessions.saturating_add(needed_new_sessions)
                <= self.quota.max_retained_sessions_per_tenant
                && u.accounted_bytes.saturating_add(needed_bytes) <= self.quota.max_bytes_per_tenant
        };

        if fits(usage) {
            return Ok(true);
        }

        // Step 1: Inline-reclaim oldest unpinned exited/lost sessions atomically,
        // NEVER reclaiming `protected_session_id` (the session currently being mutated!).
        while !fits(usage) {
            let candidate: Option<Uuid> = sqlx::query_scalar(
                "SELECT session_id \
                 FROM ssh_sessions \
                 WHERE tenant_id = $1 AND NOT pinned AND process_state IN ('exited', 'lost') \
                   AND ($2::UUID IS NULL OR session_id <> $2) \
                 ORDER BY last_activity_at ASC, session_id ASC \
                 LIMIT 1",
            )
            .bind(usage.tenant_id)
            .bind(protected_session_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(map_pg_err)?;

            let Some(sid) = candidate else {
                break;
            };
            let (deleted, _) = Self::delete_session_and_account_in_tx(tx, usage, sid).await?;
            if !deleted {
                break;
            }
        }

        if fits(usage) {
            return Ok(true);
        }

        // If row cap itself is exhausted (all retained rows are live/pinned), history shedding
        // cannot free a session row slot.
        if usage.total_sessions.saturating_add(needed_new_sessions)
            > self.quota.max_retained_sessions_per_tenant
        {
            return Ok(false);
        }

        if !allow_shed_history {
            return Ok(false);
        }

        // Step 2: Inline-shed optional per-session history oldest-first down to minimal live stubs:
        // 2a. ssh_session_events
        while usage.accounted_bytes.saturating_add(needed_bytes) > self.quota.max_bytes_per_tenant {
            let freed: i64 = sqlx::query_scalar(
                "WITH victim AS ( \
                     SELECT id FROM ssh_session_events \
                     WHERE tenant_id = $1 \
                     ORDER BY created_at ASC, id ASC \
                     LIMIT 32 \
                 ), del AS ( \
                     DELETE FROM ssh_session_events e \
                     USING victim v \
                     WHERE e.id = v.id \
                     RETURNING ($2 + octet_length(e.payload_json)::BIGINT) AS b \
                 ) SELECT COALESCE(SUM(b), 0)::BIGINT FROM del",
            )
            .bind(usage.tenant_id)
            .bind(FIXED_ROW_ALLOWANCE_BYTES)
            .fetch_one(&mut **tx)
            .await
            .map_err(map_pg_err)?;
            if freed == 0 {
                break;
            }
            usage.accounted_bytes = usage.accounted_bytes.saturating_sub(freed).max(0);
        }

        // 2b. ssh_session_commands
        while usage.accounted_bytes.saturating_add(needed_bytes) > self.quota.max_bytes_per_tenant {
            let freed: i64 = sqlx::query_scalar(
                "WITH victim AS ( \
                     SELECT command_block_id FROM ssh_session_commands \
                     WHERE tenant_id = $1 \
                     ORDER BY started_at ASC, command_block_id ASC \
                     LIMIT 32 \
                 ), del AS ( \
                     DELETE FROM ssh_session_commands c \
                     USING victim v \
                     WHERE c.command_block_id = v.command_block_id \
                     RETURNING ($2 + COALESCE(octet_length(c.command_text), 0)::BIGINT \
                                   + COALESCE(octet_length(c.cwd), 0)::BIGINT) AS b \
                 ) SELECT COALESCE(SUM(b), 0)::BIGINT FROM del",
            )
            .bind(usage.tenant_id)
            .bind(FIXED_ROW_ALLOWANCE_BYTES)
            .fetch_one(&mut **tx)
            .await
            .map_err(map_pg_err)?;
            if freed == 0 {
                break;
            }
            usage.accounted_bytes = usage.accounted_bytes.saturating_sub(freed).max(0);
        }

        // 2c. ssh_recording_manifests.tail_excerpt (oldest-first, protecting target session manifest)
        while usage.accounted_bytes.saturating_add(needed_bytes) > self.quota.max_bytes_per_tenant {
            let row = sqlx::query(
                "SELECT session_id, octet_length(tail_excerpt)::BIGINT AS tail_len \
                 FROM ssh_recording_manifests \
                 WHERE tenant_id = $1 AND octet_length(tail_excerpt) > 0 \
                   AND ($2::UUID IS NULL OR session_id <> $2) \
                 ORDER BY updated_at ASC, session_id ASC \
                 LIMIT 1",
            )
            .bind(usage.tenant_id)
            .bind(protected_session_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(map_pg_err)?;

            let Some(victim) = row else {
                break;
            };
            let sid: Uuid = victim.try_get("session_id").map_err(map_pg_err)?;
            let tail_len: i64 = victim.try_get("tail_len").map_err(map_pg_err)?;
            sqlx::query(
                "UPDATE ssh_recording_manifests \
                 SET tail_excerpt = '', updated_at = now() \
                 WHERE tenant_id = $1 AND session_id = $2",
            )
            .bind(usage.tenant_id)
            .bind(sid)
            .execute(&mut **tx)
            .await
            .map_err(map_pg_err)?;
            usage.accounted_bytes = usage.accounted_bytes.saturating_sub(tail_len).max(0);
        }

        Ok(fits(usage))
    }

    /// Enforce Control-Plane-brokered `OpenSession` quota admission.
    /// Reclaims oldest unpinned exited sessions and sheds optional history if needed;
    /// rejects with [`SshDirectoryError::SessionDirectoryQuotaExceeded`] when at cap.
    pub async fn check_open_session_admission(
        &self,
        tenant_id: ObjectId,
        now_ms: u64,
    ) -> Result<TenantMetadataUsage, SshDirectoryError> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let mut usage = Self::lock_tenant_usage(&mut tx, tenant_id).await?;

        let ok = self
            .ensure_headroom_in_tx(
                &mut tx,
                &mut usage,
                1,
                self.quota.minimal_live_stub_bytes,
                now_ms,
                true,
                None,
            )
            .await?;

        Self::flush_tenant_usage(&mut tx, &usage).await?;
        tx.commit().await.map_err(map_pg_err)?;

        if !ok {
            return Err(SshDirectoryError::SessionDirectoryQuotaExceeded {
                total_sessions: usage.total_sessions,
                max_sessions: self.quota.max_retained_sessions_per_tenant,
                accounted_bytes: usage.accounted_bytes,
                max_bytes: self.quota.max_bytes_per_tenant,
            });
        }
        Ok(usage.to_public())
    }

    /// Apply one ordered [`DirectoryEnvelope`] inside ONE atomic PostgreSQL transaction.
    ///
    /// Enforces:
    /// - Stale `publisher_epoch` rejection;
    /// - Atomic `InventorySnapshot(E, S)` reconciliation with `adoption_complete`-gated `lost`;
    /// - Sequence duplicate discard (`seq <= active_seq`) and gap `RequestInventoryResync(E)`;
    /// - Complete repeat-safe degraded-projection state machine across `agents` and
    ///   `ssh_tenant_metadata_usage`.
    pub async fn apply_directory_envelope(
        &self,
        tenant_id: ObjectId,
        envelope: &DirectoryEnvelope,
        now_ms: u64,
    ) -> Result<EnvelopeApplyResult, SshDirectoryError> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let mut usage = Self::lock_tenant_usage(&mut tx, tenant_id).await?;
        let had_headroom_before = usage.has_stub_headroom(&self.quota);

        let agent_row = sqlx::query(
            "SELECT active_publisher_epoch, active_publisher_seq, \
                    unprojected_live_sessions, needs_projection_backfill \
             FROM agents \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL \
             FOR UPDATE",
        )
        .bind(envelope.agent_id)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?
        .ok_or(SshDirectoryError::NotFound)?;

        let active_epoch = agent_row
            .try_get::<i64, _>("active_publisher_epoch")
            .map_err(map_pg_err)?
            .max(0) as u64;
        let active_seq = agent_row
            .try_get::<i64, _>("active_publisher_seq")
            .map_err(map_pg_err)?
            .max(0) as u64;
        let mut unprojected_live: i32 = agent_row
            .try_get("unprojected_live_sessions")
            .map_err(map_pg_err)?;
        let mut needs_backfill: bool = agent_row
            .try_get("needs_projection_backfill")
            .map_err(map_pg_err)?;

        // Fence stale publisher epochs strictly.
        if envelope.publisher_epoch < active_epoch {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(EnvelopeApplyResult {
                outcome: EnvelopeOutcome::StalePublisherEpoch { active_epoch },
                usage: usage.to_public(),
                capacity_released: false,
                alert_candidates: Vec::new(),
            });
        }

        let mut alert_candidates = Vec::new();
        let outcome = match &envelope.payload {
            DirectoryPayload::InventorySnapshot {
                snapshot_seq,
                adoption_complete,
                live_sessions,
                tombstones,
            } => {
                if *snapshot_seq != envelope.publisher_seq {
                    return Err(SshDirectoryError::InvalidInput(format!(
                        "snapshot_seq {snapshot_seq} != envelope.publisher_seq {}",
                        envelope.publisher_seq
                    )));
                }
                let accept = (envelope.publisher_epoch > active_epoch)
                    || (envelope.publisher_epoch == active_epoch && *snapshot_seq > active_seq);
                if !accept {
                    tx.commit().await.map_err(map_pg_err)?;
                    return Ok(EnvelopeApplyResult {
                        outcome: EnvelopeOutcome::StaleOrDuplicate {
                            active_epoch,
                            active_seq,
                        },
                        usage: usage.to_public(),
                        capacity_released: false,
                        alert_candidates: Vec::new(),
                    });
                }

                // Mark agent's known sessions online.
                sqlx::query(
                    "UPDATE ssh_sessions \
                     SET connectivity_state = 'online', updated_at = now() \
                     WHERE tenant_id = $1 AND agent_id = $2",
                )
                .bind(tenant_id)
                .bind(envelope.agent_id)
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;

                // Apply explicit tombstones (reconciliation — NEVER emits live alerts).
                for tomb in tombstones {
                    let exited_at = unix_ms_to_dt(tomb.ended_at_unix_ms);
                    let prev: Option<String> = sqlx::query_scalar(
                        "UPDATE ssh_sessions \
                         SET process_state = 'exited', \
                             attachment_state = 'detached', \
                             exit_code = COALESCE($4, exit_code), \
                             exited_at = COALESCE(exited_at, $5), \
                             last_activity_at = GREATEST(last_activity_at, $5), \
                             updated_at = now() \
                         WHERE tenant_id = $1 AND agent_id = $2 AND session_id = $3 \
                           AND host_incarnation = $6 \
                         RETURNING (SELECT process_state FROM ssh_sessions WHERE session_id = $3)",
                    )
                    .bind(tenant_id)
                    .bind(envelope.agent_id)
                    .bind(tomb.session_id)
                    .bind(tomb.exit_code)
                    .bind(exited_at)
                    .bind(tomb.host_incarnation)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(map_pg_err)?;
                    let _ = prev;
                }

                // Build authoritative live set (sorted deterministically so repeated identical
                // inventories project the exact same subset and never double-count omissions).
                let mut sorted_live: Vec<&DirectorySessionRecord> = live_sessions.iter().collect();
                sorted_live.sort_by_key(|r| (r.created_at_unix_ms, r.session.session_id));

                let live_pairs: Vec<(Uuid, Uuid)> = sorted_live
                    .iter()
                    .map(|r| (r.session.session_id, r.session.host_incarnation))
                    .collect();

                // Mark absent previously-live sessions `lost` ONLY when `adoption_complete == true`!
                if *adoption_complete {
                    let existing_live = sqlx::query(
                        "SELECT session_id, host_incarnation \
                         FROM ssh_sessions \
                         WHERE tenant_id = $1 AND agent_id = $2 \
                           AND process_state IN ('starting', 'running', 'unknown')",
                    )
                    .bind(tenant_id)
                    .bind(envelope.agent_id)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(map_pg_err)?;

                    let now_dt = unix_ms_to_dt(now_ms);
                    for row in existing_live {
                        let sid: Uuid = row.try_get("session_id").map_err(map_pg_err)?;
                        let inc: Uuid = row.try_get("host_incarnation").map_err(map_pg_err)?;
                        let still_live = live_pairs.iter().any(|(s, i)| *s == sid && *i == inc);
                        if !still_live {
                            sqlx::query(
                                "UPDATE ssh_sessions \
                                 SET process_state = 'lost', \
                                     attachment_state = 'detached', \
                                     exited_at = COALESCE(exited_at, $3), \
                                     updated_at = now() \
                                 WHERE tenant_id = $1 AND session_id = $2",
                            )
                            .bind(tenant_id)
                            .bind(sid)
                            .bind(now_dt)
                            .execute(&mut *tx)
                            .await
                            .map_err(map_pg_err)?;
                        }
                    }
                }

                // Recompute live_sessions accurately after tombstone & lost updates.
                let live_after_reconcile: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*)::BIGINT FROM ssh_sessions \
                     WHERE tenant_id = $1 AND process_state IN ('starting', 'running', 'unknown')",
                )
                .bind(tenant_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_pg_err)?;
                usage.live_sessions = live_after_reconcile as i32;

                let mut omitted_count: i32 = 0;
                for rec in sorted_live {
                    let projected = self
                        .upsert_live_session_in_tx(&mut tx, &mut usage, tenant_id, rec, now_ms)
                        .await?;
                    if !projected {
                        omitted_count = omitted_count.saturating_add(1);
                    } else if let Some(ref rec_man) = rec.recording_manifest {
                        self.apply_directory_recording_manifest_best_effort_in_tx(
                            &mut tx,
                            &mut usage,
                            tenant_id,
                            envelope.agent_id,
                            rec.session.session_id,
                            rec.session.host_incarnation,
                            rec_man,
                            now_ms,
                        )
                        .await?;
                    }
                }

                // Authoritatively set BOTH unprojected_live_sessions AND needs_projection_backfill.
                unprojected_live = omitted_count;
                needs_backfill = omitted_count > 0;
                sqlx::query(
                    "UPDATE agents \
                     SET active_publisher_epoch = $3, \
                         active_publisher_seq = $4, \
                         unprojected_live_sessions = $5, \
                         needs_projection_backfill = $6 \
                     WHERE id = $1 AND tenant_id = $2",
                )
                .bind(envelope.agent_id)
                .bind(tenant_id)
                .bind(envelope.publisher_epoch as i64)
                .bind(*snapshot_seq as i64)
                .bind(unprojected_live)
                .bind(needs_backfill)
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;

                Self::recompute_degraded_flag(&mut tx, &mut usage).await?;
                EnvelopeOutcome::Applied
            }
            _ => {
                // Incremental deltas require an accepted snapshot for this publisher_epoch first.
                if envelope.publisher_epoch > active_epoch {
                    tx.commit().await.map_err(map_pg_err)?;
                    return Ok(EnvelopeApplyResult {
                        outcome: EnvelopeOutcome::RequestInventoryResync {
                            publisher_epoch: envelope.publisher_epoch,
                            reason: ResyncReason::NewPublisherEpochAwaitingSnapshot,
                        },
                        usage: usage.to_public(),
                        capacity_released: false,
                        alert_candidates: Vec::new(),
                    });
                }

                if envelope.publisher_seq <= active_seq {
                    tx.commit().await.map_err(map_pg_err)?;
                    return Ok(EnvelopeApplyResult {
                        outcome: EnvelopeOutcome::StaleOrDuplicate {
                            active_epoch,
                            active_seq,
                        },
                        usage: usage.to_public(),
                        capacity_released: false,
                        alert_candidates: Vec::new(),
                    });
                }

                if envelope.publisher_seq > active_seq.saturating_add(1) {
                    tx.commit().await.map_err(map_pg_err)?;
                    return Ok(EnvelopeApplyResult {
                        outcome: EnvelopeOutcome::RequestInventoryResync {
                            publisher_epoch: active_epoch,
                            reason: ResyncReason::SequenceGap,
                        },
                        usage: usage.to_public(),
                        capacity_released: false,
                        alert_candidates: Vec::new(),
                    });
                }

                // Exact contiguous next sequence: advance active_publisher_seq atomically.
                let mut resync_needed: Option<ResyncReason> = None;

                match &envelope.payload {
                    DirectoryPayload::SessionOpened(rec) => {
                        let projected = self
                            .upsert_live_session_in_tx(&mut tx, &mut usage, tenant_id, rec, now_ms)
                            .await?;
                        if projected {
                            if let Some(ref rec_man) = rec.recording_manifest {
                                self.apply_directory_recording_manifest_best_effort_in_tx(
                                    &mut tx,
                                    &mut usage,
                                    tenant_id,
                                    envelope.agent_id,
                                    rec.session.session_id,
                                    rec.session.host_incarnation,
                                    rec_man,
                                    now_ms,
                                )
                                .await?;
                            }
                            let _ = self
                                .record_event_best_effort_in_tx(
                                    &mut tx,
                                    &mut usage,
                                    tenant_id,
                                    envelope.agent_id,
                                    rec.session.session_id,
                                    rec.session.host_incarnation,
                                    envelope.event_id,
                                    "session_opened",
                                    "{}",
                                    now_ms,
                                )
                                .await?;
                        } else {
                            // Omitted live SessionOpened at quota cap: mark degraded + request coalesced resync!
                            unprojected_live = unprojected_live.max(1);
                            needs_backfill = true;
                            usage.metadata_quota_degraded = true;
                            resync_needed = Some(ResyncReason::OmittedLiveSession);
                        }
                    }
                    DirectoryPayload::StateDelta(delta) => {
                        let applied = self
                            .apply_state_delta_in_tx(
                                &mut tx,
                                &mut usage,
                                tenant_id,
                                envelope.agent_id,
                                delta,
                                now_ms,
                            )
                            .await?;
                        if applied
                            && let Some(ref rec_man) = delta.recording_manifest
                        {
                            self.apply_directory_recording_manifest_best_effort_in_tx(
                                &mut tx,
                                &mut usage,
                                tenant_id,
                                envelope.agent_id,
                                delta.session_id,
                                delta.host_incarnation,
                                rec_man,
                                now_ms,
                            )
                            .await?;
                        }
                    }
                    DirectoryPayload::ViewerDelta {
                        session_id,
                        host_incarnation,
                        attached_viewers,
                        writer_device,
                    } => {
                        self.apply_viewer_delta_in_tx(
                            &mut tx,
                            &mut usage,
                            tenant_id,
                            envelope.agent_id,
                            *session_id,
                            *host_incarnation,
                            *attached_viewers,
                            writer_device.as_deref(),
                            now_ms,
                        )
                        .await?;
                    }
                    DirectoryPayload::CommandBlock(block) => {
                        if let Some(candidate) = self
                            .apply_command_block_in_tx(
                                &mut tx,
                                &mut usage,
                                tenant_id,
                                envelope.agent_id,
                                block,
                                now_ms,
                            )
                            .await?
                        {
                            alert_candidates.push(candidate);
                        }
                    }
                    DirectoryPayload::SessionExited {
                        session_id,
                        host_incarnation,
                        exit_code,
                        exited_at_unix_ms,
                        recording_manifest,
                    } => {
                        let exited_at = unix_ms_to_dt(*exited_at_unix_ms);
                        let existing = sqlx::query(
                            "SELECT process_state, owner_principal_id, created_at, host_incarnation \
                             FROM ssh_sessions \
                             WHERE tenant_id = $1 AND agent_id = $2 AND session_id = $3 \
                             FOR UPDATE",
                        )
                        .bind(tenant_id)
                        .bind(envelope.agent_id)
                        .bind(*session_id)
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(map_pg_err)?;

                        if let Some(row) = existing {
                            let existing_inc: Uuid =
                                row.try_get("host_incarnation").map_err(map_pg_err)?;
                            let prev_state_str: String =
                                row.try_get("process_state").map_err(map_pg_err)?;
                            let owner_principal_id: String =
                                row.try_get("owner_principal_id").map_err(map_pg_err)?;
                            let created_at: DateTime<Utc> =
                                row.try_get("created_at").map_err(map_pg_err)?;
                            if existing_inc == *host_incarnation {
                                sqlx::query(
                                    "UPDATE ssh_sessions \
                                     SET process_state = 'exited', \
                                         attachment_state = 'detached', \
                                         exit_code = COALESCE($4, exit_code), \
                                         exited_at = COALESCE(exited_at, $5), \
                                         last_activity_at = GREATEST(last_activity_at, $5), \
                                         updated_at = now() \
                                     WHERE tenant_id = $1 AND session_id = $2 AND host_incarnation = $3",
                                )
                                .bind(tenant_id)
                                .bind(*session_id)
                                .bind(*host_incarnation)
                                .bind(*exit_code)
                                .bind(exited_at)
                                .execute(&mut *tx)
                                .await
                                .map_err(map_pg_err)?;

                                if is_live_process_state(parse_process_state(&prev_state_str)) {
                                    usage.live_sessions = usage.live_sessions.saturating_sub(1).max(0);
                                }

                                if let Some(rec_man) = recording_manifest {
                                    self.apply_directory_recording_manifest_best_effort_in_tx(
                                        &mut tx,
                                        &mut usage,
                                        tenant_id,
                                        envelope.agent_id,
                                        *session_id,
                                        *host_incarnation,
                                        rec_man,
                                        now_ms,
                                    )
                                    .await?;
                                }

                                let payload_json = clamp_utf8_bytes(
                                    &serde_json::json!({ "exit_code": exit_code }).to_string(),
                                    MAX_EVENT_PAYLOAD_JSON_BYTES,
                                );
                                let _ = self
                                    .record_event_best_effort_in_tx(
                                        &mut tx,
                                        &mut usage,
                                        tenant_id,
                                        envelope.agent_id,
                                        *session_id,
                                        *host_incarnation,
                                        envelope.event_id,
                                        "session_exited",
                                        &payload_json,
                                        now_ms,
                                    )
                                    .await?;

                                let duration_ms = exited_at
                                    .signed_duration_since(created_at)
                                    .num_milliseconds()
                                    .max(0) as u64;
                                alert_candidates.push(SshAlertCandidate {
                                    tenant_id,
                                    agent_id: envelope.agent_id,
                                    session_id: *session_id,
                                    host_incarnation: *host_incarnation,
                                    source_event_id: envelope.event_id,
                                    owner_principal_id,
                                    command_text: None,
                                    exit_code: *exit_code,
                                    duration_ms,
                                    is_session_exit: true,
                                });
                            }
                        } else if unprojected_live > 0 || needs_backfill {
                            // Unprojected session exited: schedule coalesced resync so InventorySnapshot
                            // authoritatively settles unprojected_live_sessions and needs_projection_backfill.
                            needs_backfill = true;
                            usage.metadata_quota_degraded = true;
                            resync_needed = Some(ResyncReason::UnprojectedSessionExited);
                        }
                    }
                    DirectoryPayload::InventorySnapshot { .. } => unreachable!(),
                }

                sqlx::query(
                    "UPDATE agents \
                     SET active_publisher_seq = $3, \
                         unprojected_live_sessions = $4, \
                         needs_projection_backfill = $5 \
                     WHERE id = $1 AND tenant_id = $2",
                )
                .bind(envelope.agent_id)
                .bind(tenant_id)
                .bind(envelope.publisher_seq as i64)
                .bind(unprojected_live)
                .bind(needs_backfill)
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;

                Self::recompute_degraded_flag(&mut tx, &mut usage).await?;

                match resync_needed {
                    Some(reason) => EnvelopeOutcome::AppliedWithResync {
                        publisher_epoch: active_epoch,
                        reason,
                    },
                    None => EnvelopeOutcome::Applied,
                }
            }
        };

        // Persist alert intent atomically inside the exact same PG transaction
        // as envelope application so transient alert delivery failures can never
        // lose an alert or silently swallow it (`P2 #13`).
        for cand in &alert_candidates {
            sqlx::query(
                "INSERT INTO ssh_alert_outbox \
                 (agent_id, host_incarnation, source_event_id, tenant_id, session_id, \
                  owner_principal_id, command_text, exit_code, duration_ms, is_session_exit) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
                 ON CONFLICT (agent_id, host_incarnation, source_event_id) DO NOTHING",
            )
            .bind(cand.agent_id)
            .bind(cand.host_incarnation)
            .bind(cand.source_event_id)
            .bind(cand.tenant_id)
            .bind(cand.session_id)
            .bind(&cand.owner_principal_id)
            .bind(cand.command_text.as_deref())
            .bind(cand.exit_code)
            .bind(i64::try_from(cand.duration_ms).unwrap_or(i64::MAX))
            .bind(cand.is_session_exit)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        }

        Self::flush_tenant_usage(&mut tx, &usage).await?;
        let capacity_released =
            usage.has_stub_headroom(&self.quota) && (!had_headroom_before || usage.metadata_quota_degraded);
        tx.commit().await.map_err(map_pg_err)?;

        Ok(EnvelopeApplyResult {
            outcome,
            usage: usage.to_public(),
            capacity_released,
            alert_candidates,
        })
    }

    async fn upsert_live_session_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        usage: &mut LockedUsage,
        tenant_id: ObjectId,
        rec: &DirectorySessionRecord,
        now_ms: u64,
    ) -> Result<bool, SshDirectoryError> {
        let name = clamp_utf8_bytes(rec.name.as_deref().unwrap_or(""), MAX_NAME_BYTES);
        let tags_serialized = serialize_tags_clamped(&rec.tags);
        let cwd = clamp_utf8_bytes(rec.cwd.as_deref().unwrap_or(""), MAX_CWD_BYTES);
        let fg_process = clamp_utf8_bytes(
            rec.fg_process.as_deref().unwrap_or(""),
            MAX_FG_PROCESS_BYTES,
        );
        let writer_device = clamp_utf8_bytes(
            rec.writer_device.as_deref().unwrap_or(""),
            MAX_WRITER_DEVICE_BYTES,
        );
        let caps_json = serialize_persistence_caps_bounded(&rec.persistence_caps);
        let new_bytes = session_row_accounted_bytes(
            &name,
            &tags_serialized,
            &cwd,
            &fg_process,
            &writer_device,
            &caps_json,
        );
        let created_at = unix_ms_to_dt(rec.created_at_unix_ms);
        let last_activity_at = unix_ms_to_dt(rec.last_activity_unix_ms);

        let existing = sqlx::query(
            "SELECT process_state, name, tags_serialized, cwd, fg_process, writer_device, persistence_caps_json \
             FROM ssh_sessions \
             WHERE tenant_id = $1 AND session_id = $2 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(rec.session.session_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        if let Some(row) = existing {
            let old_proc: String = row.try_get("process_state").map_err(map_pg_err)?;
            let old_name: String = row.try_get("name").map_err(map_pg_err)?;
            let old_tags: String = row.try_get("tags_serialized").map_err(map_pg_err)?;
            let old_cwd: String = row.try_get("cwd").map_err(map_pg_err)?;
            let old_fg: String = row.try_get("fg_process").map_err(map_pg_err)?;
            let old_writer: String = row.try_get("writer_device").map_err(map_pg_err)?;
            let old_caps: String = row.try_get("persistence_caps_json").map_err(map_pg_err)?;

            // Preserve user-edited Control Plane name/tags if agent didn't supply them.
            let mut eff_name = if name.is_empty() { old_name.clone() } else { name };
            let mut eff_tags = if tags_serialized.is_empty() {
                old_tags.clone()
            } else {
                tags_serialized
            };
            let old_bytes = session_row_accounted_bytes(
                &old_name,
                &old_tags,
                &old_cwd,
                &old_fg,
                &old_writer,
                &old_caps,
            );
            let mut eff_cwd = cwd;
            let mut eff_fg = fg_process;
            let mut eff_writer = writer_device;
            let mut eff_caps = caps_json;
            let mut target_bytes = session_row_accounted_bytes(
                &eff_name,
                &eff_tags,
                &eff_cwd,
                &eff_fg,
                &eff_writer,
                &eff_caps,
            );
            let byte_delta = target_bytes - old_bytes;
            if byte_delta > 0 {
                let ok = self
                    .ensure_headroom_in_tx(
                        tx,
                        usage,
                        0,
                        byte_delta,
                        now_ms,
                        true,
                        Some(rec.session.session_id),
                    )
                    .await?;
                if !ok {
                    // Tight byte cap: restore ALL previous variable fields (including name & tags!)
                    // so existing live row updates safely without ever exceeding the byte cap.
                    eff_name = old_name;
                    eff_tags = old_tags;
                    eff_cwd = old_cwd;
                    eff_fg = old_fg;
                    eff_writer = old_writer;
                    eff_caps = old_caps;
                    target_bytes = old_bytes;
                }
            }

            sqlx::query(
                "UPDATE ssh_sessions \
                 SET host_incarnation = $3, \
                     process_state = $4, \
                     connectivity_state = 'online', \
                     attachment_state = $5, \
                     recording_state = $6, \
                     name = $7, \
                     tags_serialized = $8, \
                     cwd = $9, \
                     fg_process = $10, \
                     writer_device = $11, \
                     persistence_caps_json = $12, \
                     exit_code = $13, \
                     last_activity_at = GREATEST(last_activity_at, $14), \
                     updated_at = now() \
                 WHERE tenant_id = $1 AND session_id = $2",
            )
            .bind(tenant_id)
            .bind(rec.session.session_id)
            .bind(rec.session.host_incarnation)
            .bind(process_state_to_str(rec.process_state))
            .bind(attachment_state_to_str(rec.attachment_state))
            .bind(recording_state_to_str(rec.recording_state))
            .bind(&eff_name)
            .bind(&eff_tags)
            .bind(&eff_cwd)
            .bind(&eff_fg)
            .bind(&eff_writer)
            .bind(&eff_caps)
            .bind(rec.exit_code)
            .bind(last_activity_at)
            .execute(&mut **tx)
            .await
            .map_err(map_pg_err)?;

            usage.accounted_bytes = usage
                .accounted_bytes
                .saturating_add(target_bytes - old_bytes)
                .max(0);
            let was_live = is_live_process_state(parse_process_state(&old_proc));
            let now_live = is_live_process_state(rec.process_state);
            if !was_live && now_live {
                usage.live_sessions = usage.live_sessions.saturating_add(1);
            } else if was_live && !now_live {
                usage.live_sessions = usage.live_sessions.saturating_sub(1).max(0);
            }
            return Ok(true);
        }

        // Brand-new session row: verify BOTH row headroom AND byte headroom.
        let ok = self
            .ensure_headroom_in_tx(
                tx,
                usage,
                1,
                new_bytes,
                now_ms,
                true,
                Some(rec.session.session_id),
            )
            .await?;
        if !ok {
            return Ok(false);
        }

        sqlx::query(
            "INSERT INTO ssh_sessions \
             (session_id, tenant_id, agent_id, host_incarnation, owner_principal_id, \
              process_state, connectivity_state, attachment_state, recording_state, \
              name, tags_serialized, cwd, fg_process, writer_device, persistence_caps_json, \
              metadata_revision, pinned, exit_code, attached_viewers, last_activity_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, 'online', $7, $8, $9, $10, $11, $12, $13, $14, 1, FALSE, $15, 0, $16, $17)",
        )
        .bind(rec.session.session_id)
        .bind(tenant_id)
        .bind(rec.session.agent_id)
        .bind(rec.session.host_incarnation)
        .bind(&rec.principal_id)
        .bind(process_state_to_str(rec.process_state))
        .bind(attachment_state_to_str(rec.attachment_state))
        .bind(recording_state_to_str(rec.recording_state))
        .bind(&name)
        .bind(&tags_serialized)
        .bind(&cwd)
        .bind(&fg_process)
        .bind(&writer_device)
        .bind(&caps_json)
        .bind(rec.exit_code)
        .bind(last_activity_at)
        .bind(created_at)
        .execute(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        usage.total_sessions = usage.total_sessions.saturating_add(1);
        if is_live_process_state(rec.process_state) {
            usage.live_sessions = usage.live_sessions.saturating_add(1);
        }
        usage.accounted_bytes = usage.accounted_bytes.saturating_add(new_bytes);
        Ok(true)
    }

    async fn apply_state_delta_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        usage: &mut LockedUsage,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        delta: &meshharbor_node_core::session::DirectoryStateDelta,
        now_ms: u64,
    ) -> Result<bool, SshDirectoryError> {
        let existing = sqlx::query(
            "SELECT cwd, fg_process, writer_device, attachment_state, recording_state \
             FROM ssh_sessions \
             WHERE tenant_id = $1 AND agent_id = $2 AND session_id = $3 AND host_incarnation = $4 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(delta.session_id)
        .bind(delta.host_incarnation)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        let Some(row) = existing else {
            return Ok(false);
        };
        let old_cwd: String = row.try_get("cwd").map_err(map_pg_err)?;
        let old_fg: String = row.try_get("fg_process").map_err(map_pg_err)?;
        let old_writer: String = row.try_get("writer_device").map_err(map_pg_err)?;
        let old_attach: String = row.try_get("attachment_state").map_err(map_pg_err)?;
        let old_rec: String = row.try_get("recording_state").map_err(map_pg_err)?;

        let mut new_cwd = delta
            .cwd
            .as_deref()
            .map(|s| clamp_utf8_bytes(s, MAX_CWD_BYTES))
            .unwrap_or_else(|| old_cwd.clone());
        let mut new_fg = delta
            .fg_process
            .as_deref()
            .map(|s| clamp_utf8_bytes(s, MAX_FG_PROCESS_BYTES))
            .unwrap_or_else(|| old_fg.clone());
        let mut new_writer = delta
            .writer_device
            .as_deref()
            .map(|s| clamp_utf8_bytes(s, MAX_WRITER_DEVICE_BYTES))
            .unwrap_or_else(|| old_writer.clone());
        let new_attach = delta
            .attachment_state
            .map(attachment_state_to_str)
            .unwrap_or(&old_attach);
        let new_rec = delta
            .recording_state
            .map(recording_state_to_str)
            .unwrap_or(&old_rec);

        let old_var = (old_cwd.len() + old_fg.len() + old_writer.len()) as i64;
        let mut new_var = (new_cwd.len() + new_fg.len() + new_writer.len()) as i64;
        let delta_bytes = new_var - old_var;
        if delta_bytes > 0 {
            let ok = self
                .ensure_headroom_in_tx(
                    tx,
                    usage,
                    0,
                    delta_bytes,
                    now_ms,
                    true,
                    Some(delta.session_id),
                )
                .await?;
            if !ok {
                new_cwd = old_cwd;
                new_fg = old_fg;
                new_writer = old_writer;
                new_var = old_var;
            }
        }

        let updated_at = unix_ms_to_dt(delta.updated_at_unix_ms);
        sqlx::query(
            "UPDATE ssh_sessions \
             SET cwd = $4, fg_process = $5, writer_device = $6, \
                 attachment_state = $7, recording_state = $8, \
                 connectivity_state = 'online', \
                 last_activity_at = GREATEST(last_activity_at, $9), \
                 updated_at = now() \
             WHERE tenant_id = $1 AND agent_id = $2 AND session_id = $3",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(delta.session_id)
        .bind(&new_cwd)
        .bind(&new_fg)
        .bind(&new_writer)
        .bind(new_attach)
        .bind(new_rec)
        .bind(updated_at)
        .execute(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        usage.accounted_bytes = usage
            .accounted_bytes
            .saturating_add(new_var - old_var)
            .max(0);
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    async fn apply_viewer_delta_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        usage: &mut LockedUsage,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        session_id: Uuid,
        host_incarnation: Uuid,
        attached_viewers: u32,
        writer_device: Option<&str>,
        now_ms: u64,
    ) -> Result<(), SshDirectoryError> {
        let existing = sqlx::query(
            "SELECT writer_device FROM ssh_sessions \
             WHERE tenant_id = $1 AND agent_id = $2 AND session_id = $3 AND host_incarnation = $4 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(session_id)
        .bind(host_incarnation)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        let Some(row) = existing else {
            return Ok(());
        };
        let old_writer: String = row.try_get("writer_device").map_err(map_pg_err)?;
        let mut new_writer = writer_device
            .map(|s| clamp_utf8_bytes(s, MAX_WRITER_DEVICE_BYTES))
            .unwrap_or_default();
        let mut byte_delta = new_writer.len() as i64 - old_writer.len() as i64;
        if byte_delta > 0 {
            let ok = self
                .ensure_headroom_in_tx(
                    tx,
                    usage,
                    0,
                    byte_delta,
                    now_ms,
                    true,
                    Some(session_id),
                )
                .await?;
            if !ok {
                new_writer = old_writer;
                byte_delta = 0;
            }
        }

        sqlx::query(
            "UPDATE ssh_sessions \
             SET attached_viewers = $4, writer_device = $5, updated_at = now() \
             WHERE tenant_id = $1 AND agent_id = $2 AND session_id = $3",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(session_id)
        .bind(attached_viewers as i32)
        .bind(&new_writer)
        .execute(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        usage.accounted_bytes = usage.accounted_bytes.saturating_add(byte_delta).max(0);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_event_best_effort_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        usage: &mut LockedUsage,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        session_id: Uuid,
        host_incarnation: Uuid,
        event_id: Uuid,
        event_kind: &str,
        payload_json: &str,
        now_ms: u64,
    ) -> Result<bool, SshDirectoryError> {
        let clamped = clamp_utf8_bytes(payload_json, MAX_EVENT_PAYLOAD_JSON_BYTES);
        let needed = event_row_accounted_bytes(&clamped);
        let ok = self
            .ensure_headroom_in_tx(tx, usage, 0, needed, now_ms, false, Some(session_id))
            .await?;
        if !ok {
            return Ok(false);
        }

        let inserted = sqlx::query(
            "INSERT INTO ssh_session_events \
             (tenant_id, agent_id, session_id, host_incarnation, event_id, event_kind, payload_json) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (agent_id, host_incarnation, event_id) DO NOTHING \
             RETURNING id",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(session_id)
        .bind(host_incarnation)
        .bind(event_id)
        .bind(event_kind)
        .bind(&clamped)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        if inserted.is_none() {
            return Ok(false);
        }
        usage.accounted_bytes = usage.accounted_bytes.saturating_add(needed);

        // Enforce <= max_events_per_session (100) oldest-first.
        let freed: i64 = sqlx::query_scalar(
            "WITH excess AS ( \
                 SELECT id FROM ssh_session_events \
                 WHERE session_id = $1 \
                 ORDER BY created_at DESC, id DESC \
                 OFFSET $2 \
             ), del AS ( \
                 DELETE FROM ssh_session_events e \
                 USING excess x \
                 WHERE e.id = x.id \
                 RETURNING ($3 + octet_length(e.payload_json)::BIGINT) AS b \
             ) SELECT COALESCE(SUM(b), 0)::BIGINT FROM del",
        )
        .bind(session_id)
        .bind(self.quota.max_events_per_session)
        .bind(FIXED_ROW_ALLOWANCE_BYTES)
        .fetch_one(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        usage.accounted_bytes = usage.accounted_bytes.saturating_sub(freed).max(0);
        Ok(true)
    }

    async fn apply_command_block_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        usage: &mut LockedUsage,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        block: &CommandBlockRecord,
        now_ms: u64,
    ) -> Result<Option<SshAlertCandidate>, SshDirectoryError> {
        let sess = sqlx::query(
            "SELECT owner_principal_id, created_at \
             FROM ssh_sessions \
             WHERE tenant_id = $1 AND agent_id = $2 AND session_id = $3",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(block.session_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        let Some(sess_row) = sess else {
            return Ok(None);
        };
        let owner_principal_id: String = sess_row.try_get("owner_principal_id").map_err(map_pg_err)?;
        let session_created_at: DateTime<Utc> = sess_row.try_get("created_at").map_err(map_pg_err)?;

        let cmd_text = block
            .command_text
            .as_deref()
            .map(|s| clamp_utf8_bytes(s, MAX_COMMAND_TEXT_BYTES));
        let cwd = block
            .cwd
            .as_deref()
            .map(|s| clamp_utf8_bytes(s, MAX_CWD_BYTES));
        let started_at = unix_ms_to_dt(block.started_at_unix_ms);
        let finished_at = block.finished_at_unix_ms.map(unix_ms_to_dt);
        let duration_ms = block
            .finished_at_unix_ms
            .map(|fin| fin.saturating_sub(block.started_at_unix_ms) as i64);
        let ts_rel_ms = started_at
            .signed_duration_since(session_created_at)
            .num_milliseconds()
            .max(0);

        let existing = sqlx::query(
            "SELECT command_text, cwd FROM ssh_session_commands WHERE command_block_id = $1 FOR UPDATE",
        )
        .bind(block.command_block_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        let new_bytes = command_row_accounted_bytes(cmd_text.as_deref(), cwd.as_deref());
        if let Some(ex) = existing {
            let old_cmd: Option<String> = ex.try_get("command_text").map_err(map_pg_err)?;
            let old_cwd: Option<String> = ex.try_get("cwd").map_err(map_pg_err)?;
            let old_bytes = command_row_accounted_bytes(old_cmd.as_deref(), old_cwd.as_deref());
            let delta = new_bytes - old_bytes;
            let ok = if delta > 0 {
                self.ensure_headroom_in_tx(
                    tx,
                    usage,
                    0,
                    delta,
                    now_ms,
                    false,
                    Some(block.session_id),
                )
                .await?
            } else {
                true
            };
            if ok {
                sqlx::query(
                    "UPDATE ssh_session_commands \
                     SET provenance = $2, confidence = $3, command_text = $4, exit_code = $5, \
                         cwd = $6, duration_ms = $7, finished_at = $8 \
                     WHERE command_block_id = $1",
                )
                .bind(block.command_block_id)
                .bind(provenance_to_str(block.provenance))
                .bind(confidence_to_str(block.confidence))
                .bind(cmd_text.as_deref())
                .bind(block.exit_code)
                .bind(cwd.as_deref())
                .bind(duration_ms)
                .bind(finished_at)
                .execute(&mut **tx)
                .await
                .map_err(map_pg_err)?;
                usage.accounted_bytes = usage.accounted_bytes.saturating_add(delta).max(0);
            }
        } else {
            let ok = self
                .ensure_headroom_in_tx(
                    tx,
                    usage,
                    0,
                    new_bytes,
                    now_ms,
                    false,
                    Some(block.session_id),
                )
                .await?;
            if ok {
                sqlx::query(
                    "INSERT INTO ssh_session_commands \
                     (command_block_id, tenant_id, agent_id, session_id, host_incarnation, \
                      provenance, confidence, command_text, exit_code, cwd, duration_ms, \
                      ts_rel_ms, started_at, finished_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
                )
                .bind(block.command_block_id)
                .bind(tenant_id)
                .bind(agent_id)
                .bind(block.session_id)
                .bind(block.host_incarnation)
                .bind(provenance_to_str(block.provenance))
                .bind(confidence_to_str(block.confidence))
                .bind(cmd_text.as_deref())
                .bind(block.exit_code)
                .bind(cwd.as_deref())
                .bind(duration_ms)
                .bind(ts_rel_ms)
                .bind(started_at)
                .bind(finished_at)
                .execute(&mut **tx)
                .await
                .map_err(map_pg_err)?;

                usage.accounted_bytes = usage.accounted_bytes.saturating_add(new_bytes);

                // Enforce <= max_commands_per_session (100) oldest-first.
                let freed: i64 = sqlx::query_scalar(
                    "WITH excess AS ( \
                         SELECT command_block_id FROM ssh_session_commands \
                         WHERE session_id = $1 \
                         ORDER BY started_at DESC, command_block_id DESC \
                         OFFSET $2 \
                     ), del AS ( \
                         DELETE FROM ssh_session_commands c \
                         USING excess x \
                         WHERE c.command_block_id = x.command_block_id \
                         RETURNING ($3 + COALESCE(octet_length(c.command_text), 0)::BIGINT \
                                       + COALESCE(octet_length(c.cwd), 0)::BIGINT) AS b \
                     ) SELECT COALESCE(SUM(b), 0)::BIGINT FROM del",
                )
                .bind(block.session_id)
                .bind(self.quota.max_commands_per_session)
                .bind(FIXED_ROW_ALLOWANCE_BYTES)
                .fetch_one(&mut **tx)
                .await
                .map_err(map_pg_err)?;
                usage.accounted_bytes = usage.accounted_bytes.saturating_sub(freed).max(0);
            }
        }

        // Only completed command blocks produce an alert candidate.
        if let Some(dur) = duration_ms {
            Ok(Some(SshAlertCandidate {
                tenant_id,
                agent_id,
                session_id: block.session_id,
                host_incarnation: block.host_incarnation,
                source_event_id: block.command_block_id,
                owner_principal_id,
                command_text: cmd_text,
                exit_code: block.exit_code,
                duration_ms: dur.max(0) as u64,
                is_session_exit: false,
            }))
        } else {
            Ok(None)
        }
    }

    /// Persist authoritative live `writer_gen` and `binding_gen` observed from the
    /// target host's `SessionArbiter` (fixed-width columns — zero variable byte delta).
    pub async fn update_session_writer_lease(
        &self,
        tenant_id: ObjectId,
        session_id: Uuid,
        writer_gen: Option<u64>,
        binding_gen: Option<u64>,
    ) -> Result<bool, SshDirectoryError> {
        if writer_gen.is_none() && binding_gen.is_none() {
            return Ok(false);
        }
        let wg = writer_gen.map(|v| i64::try_from(v).unwrap_or(i64::MAX));
        let bg = binding_gen.map(|v| i64::try_from(v).unwrap_or(i64::MAX));
        let res = sqlx::query(
            "UPDATE ssh_sessions \
             SET writer_gen = COALESCE($3, writer_gen), \
                 binding_gen = COALESCE($4, binding_gen), \
                 updated_at = now() \
             WHERE tenant_id = $1 AND session_id = $2",
        )
        .bind(tenant_id)
        .bind(session_id)
        .bind(wg)
        .bind(bg)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Persist authoritative session notification policy (`notify_min_secs`,
    /// `notify_on_nonzero`, and `notify_disabled`) after the target host
    /// acknowledges `notify_policy` (Board C P2 #1).
    pub async fn update_session_notify_policy(
        &self,
        tenant_id: ObjectId,
        session_id: Uuid,
        notify_min_secs: Option<u32>,
        notify_on_nonzero: Option<bool>,
        notify_disabled: Option<bool>,
    ) -> Result<Option<SshSessionRow>, SshDirectoryError> {
        let min_secs = notify_min_secs.map(|v| i32::try_from(v).unwrap_or(i32::MAX));
        let sql = format!(
            "UPDATE ssh_sessions \
             SET notify_min_secs = COALESCE($3, notify_min_secs), \
                 notify_on_nonzero = COALESCE($4, notify_on_nonzero), \
                 notify_disabled = COALESCE($5, notify_disabled), \
                 updated_at = now() \
             WHERE tenant_id = $1 AND session_id = $2 \
             RETURNING {SESSION_SELECT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(session_id)
            .bind(min_secs)
            .bind(notify_on_nonzero)
            .bind(notify_disabled)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_session).transpose()
    }

    /// Resolve the session's authoritative persisted [`NotifyPolicy`].
    /// Returns `Ok(None)` if the session does not exist.
    pub async fn resolve_session_notify_policy(
        &self,
        tenant_id: ObjectId,
        session_id: Uuid,
    ) -> Result<Option<NotifyPolicy>, SshDirectoryError> {
        match self.get_session(tenant_id, session_id).await {
            Ok(sess) => Ok(Some(sess.effective_notify_policy())),
            Err(SshDirectoryError::NotFound) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Mark all sessions for an agent `connectivity_state = 'offline'` without
    /// EVER altering `process_state` (never falsely marks sessions `lost` on disconnect!).
    pub async fn mark_agent_offline(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> Result<u64, SshDirectoryError> {
        let res = sqlx::query(
            "UPDATE ssh_sessions \
             SET connectivity_state = 'offline', updated_at = now() \
             WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected())
    }

    /// Upsert bounded recording manifest metadata (ZERO blob bytes!) atomically
    /// updating `ssh_tenant_metadata_usage.accounted_bytes`.
    pub async fn upsert_recording_manifest(
        &self,
        tenant_id: ObjectId,
        input: &UpsertRecordingManifestInput,
        now_ms: u64,
    ) -> Result<RecordingManifestRow, SshDirectoryError> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let mut usage = Self::lock_tenant_usage(&mut tx, tenant_id).await?;
        let row = self
            .upsert_recording_manifest_in_tx(&mut tx, &mut usage, tenant_id, input, now_ms, false)
            .await?;
        Self::flush_tenant_usage(&mut tx, &usage).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(row)
    }

    async fn upsert_recording_manifest_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        usage: &mut LockedUsage,
        tenant_id: ObjectId,
        input: &UpsertRecordingManifestInput,
        now_ms: u64,
        preserve_pinned: bool,
    ) -> Result<RecordingManifestRow, SshDirectoryError> {
        if input.total_compressed_bytes < 0 {
            return Err(SshDirectoryError::InvalidInput(
                "total_compressed_bytes must be non-negative".into(),
            ));
        }
        // Strip NUL bytes (PostgreSQL TEXT rejects U+0000!) across all text columns
        // BEFORE calculating manifest_json / accounted_bytes or binding SQL parameters.
        let mut sanitized_manifest = input.manifest.clone();
        for g in &mut sanitized_manifest.gap_markers {
            g.reason = sanitize_pg_text(&g.reason, 64);
        }
        for loc in &mut sanitized_manifest.storage_locations {
            loc.kind = sanitize_pg_text(&loc.kind, 64);
            loc.uri = sanitize_pg_text(&loc.uri, 512);
            loc.sha256 = sanitize_pg_text(&loc.sha256, 64);
        }
        sanitized_manifest.unavailable_reason = sanitized_manifest
            .unavailable_reason
            .as_deref()
            .map(|s| sanitize_pg_text(s, 128));
        let manifest_json = sanitized_manifest.validate_and_serialize()?;
        let tail_excerpt = sanitize_pg_text(&input.tail_excerpt, MAX_TAIL_EXCERPT_BYTES);
        let sha256 = sanitize_pg_text(&input.sha256, 64);
        let new_bytes = manifest_row_accounted_bytes(&tail_excerpt, &manifest_json);

        // Strict 4-tuple (tenant_id, agent_id, session_id, host_incarnation) fencing:
        // stale-incarnation or wrong-agent manifest updates MUST fail closed before any
        // quota reclamation or manifest mutation, while inheriting parent session `pinned`.
        let parent_pinned: Option<bool> = sqlx::query_scalar(
            "SELECT pinned FROM ssh_sessions \
             WHERE tenant_id = $1 AND agent_id = $2 AND session_id = $3 AND host_incarnation = $4 \
             FOR SHARE",
        )
        .bind(tenant_id)
        .bind(input.agent_id)
        .bind(input.session_id)
        .bind(input.host_incarnation)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_pg_err)?;
        let Some(parent_pinned) = parent_pinned else {
            return Err(SshDirectoryError::NotFound);
        };

        let existing = sqlx::query(
            "SELECT octet_length(tail_excerpt)::BIGINT AS tail_len, \
                    octet_length(manifest_json)::BIGINT AS man_len, \
                    pinned \
             FROM ssh_recording_manifests \
             WHERE tenant_id = $1 AND session_id = $2 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(input.session_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        let (old_bytes, existing_pinned) = if let Some(row) = existing {
            let t: i64 = row.try_get("tail_len").map_err(map_pg_err)?;
            let m: i64 = row.try_get("man_len").map_err(map_pg_err)?;
            let p: bool = row.try_get("pinned").map_err(map_pg_err)?;
            (FIXED_ROW_ALLOWANCE_BYTES + t + m, p)
        } else {
            (0, false)
        };
        let effective_pinned = if preserve_pinned {
            parent_pinned || existing_pinned || input.pinned
        } else {
            input.pinned
        };

        let mut delta = new_bytes - old_bytes;
        if delta > 0 {
            let ok = self
                .ensure_headroom_in_tx(
                    tx,
                    usage,
                    0,
                    delta,
                    now_ms,
                    true,
                    Some(input.session_id),
                )
                .await?;
            if !ok {
                return Err(SshDirectoryError::SessionDirectoryQuotaExceeded {
                    total_sessions: usage.total_sessions,
                    max_sessions: self.quota.max_retained_sessions_per_tenant,
                    accounted_bytes: usage.accounted_bytes,
                    max_bytes: self.quota.max_bytes_per_tenant,
                });
            }
            // Re-verify existing manifest size after reclamation so `delta` and
            // `usage.accounted_bytes` can never drift even if the row changed.
            let post_existing = sqlx::query(
                "SELECT octet_length(tail_excerpt)::BIGINT AS tail_len, \
                        octet_length(manifest_json)::BIGINT AS man_len \
                 FROM ssh_recording_manifests \
                 WHERE tenant_id = $1 AND session_id = $2",
            )
            .bind(tenant_id)
            .bind(input.session_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(map_pg_err)?;
            let post_old_bytes = if let Some(row) = post_existing {
                let t: i64 = row.try_get("tail_len").map_err(map_pg_err)?;
                let m: i64 = row.try_get("man_len").map_err(map_pg_err)?;
                FIXED_ROW_ALLOWANCE_BYTES + t + m
            } else {
                0
            };
            delta = new_bytes - post_old_bytes;
            if delta > 0
                && usage.accounted_bytes.saturating_add(delta) > self.quota.max_bytes_per_tenant
            {
                return Err(SshDirectoryError::SessionDirectoryQuotaExceeded {
                    total_sessions: usage.total_sessions,
                    max_sessions: self.quota.max_retained_sessions_per_tenant,
                    accounted_bytes: usage.accounted_bytes,
                    max_bytes: self.quota.max_bytes_per_tenant,
                });
            }
        }

        let sql = format!(
            "INSERT INTO ssh_recording_manifests \
             (session_id, tenant_id, agent_id, host_incarnation, tail_excerpt, manifest_json, \
              completeness, total_compressed_bytes, sha256, pinned, expires_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now()) \
             ON CONFLICT (session_id) DO UPDATE SET \
                host_incarnation = EXCLUDED.host_incarnation, \
                tail_excerpt = EXCLUDED.tail_excerpt, \
                manifest_json = EXCLUDED.manifest_json, \
                completeness = EXCLUDED.completeness, \
                total_compressed_bytes = EXCLUDED.total_compressed_bytes, \
                sha256 = EXCLUDED.sha256, \
                pinned = EXCLUDED.pinned, \
                expires_at = EXCLUDED.expires_at, \
                updated_at = now() \
             RETURNING {MANIFEST_SELECT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(input.session_id)
            .bind(tenant_id)
            .bind(input.agent_id)
            .bind(input.host_incarnation)
            .bind(&tail_excerpt)
            .bind(&manifest_json)
            .bind(input.completeness.as_str())
            .bind(input.total_compressed_bytes)
            .bind(&sha256)
            .bind(effective_pinned)
            .bind(input.expires_at)
            .fetch_one(&mut **tx)
            .await
            .map_err(map_pg_err)?;

        usage.accounted_bytes = usage.accounted_bytes.saturating_add(delta).max(0);
        row_to_manifest(&row)
    }

    #[allow(clippy::too_many_arguments)]
    async fn apply_directory_recording_manifest_best_effort_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        usage: &mut LockedUsage,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        session_id: Uuid,
        host_incarnation: Uuid,
        rec_man: &meshharbor_node_core::session::DirectoryRecordingManifest,
        now_ms: u64,
    ) -> Result<(), SshDirectoryError> {
        let completeness = RecordingCompleteness::parse(rec_man.completeness.trim())
            .unwrap_or(RecordingCompleteness::Unavailable);
        let retained_ranges: Vec<RetainedByteRange> = rec_man
            .retained_ranges
            .iter()
            .take(MAX_RETAINED_RANGES)
            .map(|r| RetainedByteRange {
                start_offset: r.start_offset,
                end_offset: r.end_offset,
                ts_start_ms: r.ts_start_ms,
                ts_end_ms: r.ts_end_ms,
            })
            .collect();
        let gap_markers: Vec<RecordingGapMarker> = rec_man
            .gap_markers
            .iter()
            .take(MAX_GAP_MARKERS)
            .map(|g| RecordingGapMarker {
                gap_start_offset: g.gap_start_offset,
                gap_end_offset: g.gap_end_offset,
                dropped_frames: g.dropped_frames,
                reason: sanitize_pg_text(&g.reason, 64),
            })
            .collect();
        let mut doc = RecordingManifestDoc {
            retained_ranges,
            gap_markers,
            storage_locations: Vec::new(),
            frame_count: rec_man.frame_count,
            keyframe_count: rec_man.keyframe_count,
            unavailable_reason: rec_man
                .unavailable_reason
                .as_deref()
                .map(|s| sanitize_pg_text(s, 128)),
        };
        if doc.validate_and_serialize().is_err() {
            doc.retained_ranges.truncate(4);
            doc.gap_markers.truncate(4);
            if doc.validate_and_serialize().is_err() {
                doc.retained_ranges.clear();
                doc.gap_markers.clear();
            }
        }
        let input = UpsertRecordingManifestInput {
            session_id,
            agent_id,
            host_incarnation,
            tail_excerpt: sanitize_pg_text(&rec_man.tail_excerpt, MAX_TAIL_EXCERPT_BYTES),
            manifest: doc,
            completeness,
            total_compressed_bytes: rec_man.total_compressed_bytes.min(i64::MAX as u64) as i64,
            sha256: sanitize_pg_text(&rec_man.sha256, 64),
            pinned: false,
            expires_at: None,
        };
        match self
            .upsert_recording_manifest_in_tx(tx, usage, tenant_id, &input, now_ms, true)
            .await
        {
            Ok(_)
            | Err(SshDirectoryError::SessionDirectoryQuotaExceeded { .. })
            | Err(SshDirectoryError::NotFound)
            | Err(SshDirectoryError::InvalidInput(_)) => Ok(()),
            Err(other) => Err(other),
        }
    }

    /// Validate metadata mutation idempotency against `ssh_metadata_dedup` and
    /// `ssh_tenant_metadata_usage.dedup_evicted_cutoff_unix_ms`.
    async fn check_metadata_dedup_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        usage: &mut LockedUsage,
        meta: &MetadataMutationMeta,
    ) -> Result<Option<String>, SshDirectoryError> {
        let _ = Self::prune_expired_dedup_in_tx(tx, usage, meta.now_ms).await?;

        let cutoff = usage.dedup_evicted_cutoff_unix_ms.max(0) as u64;
        if meta.issued_at_unix_ms > meta.now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
            return Err(SshDirectoryError::RequestExpired {
                cutoff_unix_ms: cutoff,
                reason: ExpiryReason::ClockSkewExceeded,
            });
        }
        if meta.expires_at_unix_ms < meta.issued_at_unix_ms
            || (meta.expires_at_unix_ms - meta.issued_at_unix_ms) > MAX_TTL_LONG_MS
        {
            return Err(SshDirectoryError::RequestExpired {
                cutoff_unix_ms: cutoff,
                reason: ExpiryReason::TtlExceeded,
            });
        }
        if meta.expires_at_unix_ms < meta.now_ms {
            return Err(SshDirectoryError::RequestExpired {
                cutoff_unix_ms: cutoff,
                reason: ExpiryReason::PastExpiresAt,
            });
        }
        if meta.issued_at_unix_ms <= cutoff {
            return Err(SshDirectoryError::RequestExpired {
                cutoff_unix_ms: cutoff,
                reason: ExpiryReason::AtOrBeforeEvictedCutoff,
            });
        }

        let existing = sqlx::query(
            "SELECT request_digest, response_json \
             FROM ssh_metadata_dedup \
             WHERE tenant_id = $1 AND principal_id = $2 AND request_id = $3",
        )
        .bind(meta.tenant_id)
        .bind(&meta.principal_id)
        .bind(meta.request_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        if let Some(row) = existing {
            let stored_digest: Vec<u8> = row.try_get("request_digest").map_err(map_pg_err)?;
            if stored_digest.as_slice() != meta.request_digest.as_slice() {
                return Err(SshDirectoryError::Conflict(
                    "request_id reused with different payload digest".into(),
                ));
            }
            let response_json: String = row.try_get("response_json").map_err(map_pg_err)?;
            return Ok(Some(response_json));
        }

        Ok(None)
    }

    async fn record_metadata_dedup_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        usage: &mut LockedUsage,
        meta: &MetadataMutationMeta,
        response_json: &str,
    ) -> Result<(), SshDirectoryError> {
        let bounded = clamp_utf8_bytes(response_json, MAX_DEDUP_RESPONSE_JSON_BYTES);
        let dedup_bytes = dedup_row_accounted_bytes(&bounded);
        let ok = self
            .ensure_headroom_in_tx(
                tx,
                usage,
                0,
                dedup_bytes,
                meta.now_ms,
                true,
                Some(meta.session_id),
            )
            .await?;
        if !ok {
            return Err(SshDirectoryError::SessionDirectoryQuotaExceeded {
                total_sessions: usage.total_sessions,
                max_sessions: self.quota.max_retained_sessions_per_tenant,
                accounted_bytes: usage.accounted_bytes,
                max_bytes: self.quota.max_bytes_per_tenant,
            });
        }

        sqlx::query(
            "INSERT INTO ssh_metadata_dedup \
             (tenant_id, principal_id, request_id, request_digest, \
              issued_at_unix_ms, expires_at_unix_ms, response_json) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(meta.tenant_id)
        .bind(&meta.principal_id)
        .bind(meta.request_id)
        .bind(meta.request_digest.as_slice())
        .bind(meta.issued_at_unix_ms as i64)
        .bind(meta.expires_at_unix_ms as i64)
        .bind(&bounded)
        .execute(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        usage.accounted_bytes = usage.accounted_bytes.saturating_add(dedup_bytes);
        Ok(())
    }

    /// Idempotent session rename (`name <= 64 B`, optimistic revision check, atomic accounting).
    pub async fn rename_session(
        &self,
        meta: &MetadataMutationMeta,
        new_name: &str,
    ) -> Result<MetadataMutationOutcome, SshDirectoryError> {
        let trimmed = new_name.trim();
        if trimmed.len() > MAX_NAME_BYTES {
            return Err(SshDirectoryError::InvalidInput(format!(
                "session name length {} exceeds max {MAX_NAME_BYTES} bytes",
                trimmed.len()
            )));
        }

        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let mut usage = Self::lock_tenant_usage(&mut tx, meta.tenant_id).await?;

        if Self::check_metadata_dedup_in_tx(&mut tx, &mut usage, meta)
            .await?
            .is_some()
        {
            Self::flush_tenant_usage(&mut tx, &usage).await?;
            let sql = format!(
                "SELECT {SESSION_SELECT_COLS} FROM ssh_sessions WHERE tenant_id = $1 AND session_id = $2"
            );
            let row = sqlx::query(&sql)
                .bind(meta.tenant_id)
                .bind(meta.session_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_pg_err)?
                .ok_or(SshDirectoryError::NotFound)?;
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(MetadataMutationOutcome {
                session: row_to_session(&row)?,
                replayed: true,
                capacity_released: false,
            });
        }

        let existing = sqlx::query(
            "SELECT name, metadata_revision \
             FROM ssh_sessions \
             WHERE tenant_id = $1 AND session_id = $2 \
             FOR UPDATE",
        )
        .bind(meta.tenant_id)
        .bind(meta.session_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?
        .ok_or(SshDirectoryError::NotFound)?;

        let old_name: String = existing.try_get("name").map_err(map_pg_err)?;
        let current_rev: i64 = existing.try_get("metadata_revision").map_err(map_pg_err)?;
        if let Some(exp) = meta.expected_metadata_revision
            && exp != current_rev
        {
            return Err(SshDirectoryError::PreconditionFailed {
                expected: exp,
                current: current_rev,
            });
        }

        let delta = trimmed.len() as i64 - old_name.len() as i64;
        if delta > 0 {
            let ok = self
                .ensure_headroom_in_tx(
                    &mut tx,
                    &mut usage,
                    0,
                    delta,
                    meta.now_ms,
                    true,
                    Some(meta.session_id),
                )
                .await?;
            if !ok {
                return Err(SshDirectoryError::SessionDirectoryQuotaExceeded {
                    total_sessions: usage.total_sessions,
                    max_sessions: self.quota.max_retained_sessions_per_tenant,
                    accounted_bytes: usage.accounted_bytes,
                    max_bytes: self.quota.max_bytes_per_tenant,
                });
            }
        }

        let sql = format!(
            "UPDATE ssh_sessions \
             SET name = $3, metadata_revision = metadata_revision + 1, updated_at = now() \
             WHERE tenant_id = $1 AND session_id = $2 \
             RETURNING {SESSION_SELECT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(meta.tenant_id)
            .bind(meta.session_id)
            .bind(trimmed)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        usage.accounted_bytes = usage.accounted_bytes.saturating_add(delta).max(0);

        let updated = row_to_session(&row)?;
        let resp_json = serde_json::json!({
            "op": "rename",
            "revision": updated.metadata_revision
        })
        .to_string();
        self.record_metadata_dedup_in_tx(&mut tx, &mut usage, meta, &resp_json)
            .await?;
        Self::flush_tenant_usage(&mut tx, &usage).await?;
        tx.commit().await.map_err(map_pg_err)?;

        Ok(MetadataMutationOutcome {
            session: updated,
            replayed: false,
            capacity_released: false,
        })
    }

    /// Idempotent session tag replacement (`<= 8` tags, `<= 32 B/tag`, `<= 256 B` serialized).
    pub async fn tag_session(
        &self,
        meta: &MetadataMutationMeta,
        tags: &[String],
    ) -> Result<MetadataMutationOutcome, SshDirectoryError> {
        let serialized = validate_and_serialize_tags(tags)?;

        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let mut usage = Self::lock_tenant_usage(&mut tx, meta.tenant_id).await?;

        if Self::check_metadata_dedup_in_tx(&mut tx, &mut usage, meta)
            .await?
            .is_some()
        {
            Self::flush_tenant_usage(&mut tx, &usage).await?;
            let sql = format!(
                "SELECT {SESSION_SELECT_COLS} FROM ssh_sessions WHERE tenant_id = $1 AND session_id = $2"
            );
            let row = sqlx::query(&sql)
                .bind(meta.tenant_id)
                .bind(meta.session_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_pg_err)?
                .ok_or(SshDirectoryError::NotFound)?;
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(MetadataMutationOutcome {
                session: row_to_session(&row)?,
                replayed: true,
                capacity_released: false,
            });
        }

        let existing = sqlx::query(
            "SELECT tags_serialized, metadata_revision \
             FROM ssh_sessions \
             WHERE tenant_id = $1 AND session_id = $2 \
             FOR UPDATE",
        )
        .bind(meta.tenant_id)
        .bind(meta.session_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?
        .ok_or(SshDirectoryError::NotFound)?;

        let old_tags: String = existing.try_get("tags_serialized").map_err(map_pg_err)?;
        let current_rev: i64 = existing.try_get("metadata_revision").map_err(map_pg_err)?;
        if let Some(exp) = meta.expected_metadata_revision
            && exp != current_rev
        {
            return Err(SshDirectoryError::PreconditionFailed {
                expected: exp,
                current: current_rev,
            });
        }

        let delta = serialized.len() as i64 - old_tags.len() as i64;
        if delta > 0 {
            let ok = self
                .ensure_headroom_in_tx(
                    &mut tx,
                    &mut usage,
                    0,
                    delta,
                    meta.now_ms,
                    true,
                    Some(meta.session_id),
                )
                .await?;
            if !ok {
                return Err(SshDirectoryError::SessionDirectoryQuotaExceeded {
                    total_sessions: usage.total_sessions,
                    max_sessions: self.quota.max_retained_sessions_per_tenant,
                    accounted_bytes: usage.accounted_bytes,
                    max_bytes: self.quota.max_bytes_per_tenant,
                });
            }
        }

        let sql = format!(
            "UPDATE ssh_sessions \
             SET tags_serialized = $3, metadata_revision = metadata_revision + 1, updated_at = now() \
             WHERE tenant_id = $1 AND session_id = $2 \
             RETURNING {SESSION_SELECT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(meta.tenant_id)
            .bind(meta.session_id)
            .bind(&serialized)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        usage.accounted_bytes = usage.accounted_bytes.saturating_add(delta).max(0);

        let updated = row_to_session(&row)?;
        let resp_json = serde_json::json!({
            "op": "tag",
            "revision": updated.metadata_revision
        })
        .to_string();
        self.record_metadata_dedup_in_tx(&mut tx, &mut usage, meta, &resp_json)
            .await?;
        Self::flush_tenant_usage(&mut tx, &usage).await?;
        tx.commit().await.map_err(map_pg_err)?;

        Ok(MetadataMutationOutcome {
            session: updated,
            replayed: false,
            capacity_released: false,
        })
    }

    /// Idempotent session pin/unpin mutation enforcing `PinQuotaExceeded` and
    /// triggering capacity-verified backfill when unpinning frees reclaimable space.
    pub async fn pin_session(
        &self,
        meta: &MetadataMutationMeta,
        pinned: bool,
    ) -> Result<MetadataMutationOutcome, SshDirectoryError> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let mut usage = Self::lock_tenant_usage(&mut tx, meta.tenant_id).await?;

        if Self::check_metadata_dedup_in_tx(&mut tx, &mut usage, meta)
            .await?
            .is_some()
        {
            Self::flush_tenant_usage(&mut tx, &usage).await?;
            let sql = format!(
                "SELECT {SESSION_SELECT_COLS} FROM ssh_sessions WHERE tenant_id = $1 AND session_id = $2"
            );
            let row = sqlx::query(&sql)
                .bind(meta.tenant_id)
                .bind(meta.session_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_pg_err)?
                .ok_or(SshDirectoryError::NotFound)?;
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(MetadataMutationOutcome {
                session: row_to_session(&row)?,
                replayed: true,
                capacity_released: false,
            });
        }

        let existing = sqlx::query(
            "SELECT pinned, metadata_revision \
             FROM ssh_sessions \
             WHERE tenant_id = $1 AND session_id = $2 \
             FOR UPDATE",
        )
        .bind(meta.tenant_id)
        .bind(meta.session_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?
        .ok_or(SshDirectoryError::NotFound)?;

        let old_pinned: bool = existing.try_get("pinned").map_err(map_pg_err)?;
        let current_rev: i64 = existing.try_get("metadata_revision").map_err(map_pg_err)?;
        if let Some(exp) = meta.expected_metadata_revision
            && exp != current_rev
        {
            return Err(SshDirectoryError::PreconditionFailed {
                expected: exp,
                current: current_rev,
            });
        }

        if pinned && !old_pinned {
            if usage.pinned_sessions >= self.quota.max_pinned_sessions_per_tenant {
                return Err(SshDirectoryError::PinQuotaExceeded {
                    pinned_sessions: usage.pinned_sessions,
                    max_pinned: self.quota.max_pinned_sessions_per_tenant,
                    detail: "tenant pinned session limit reached".into(),
                });
            }
            // Reject new Pin when metadata quota is degraded or reclaimable exited sessions are
            // exhausted while tenant is at/above retention cap.
            if usage.metadata_quota_degraded || !usage.has_stub_headroom(&self.quota) {
                let reclaimable_exists: bool = sqlx::query_scalar(
                    "SELECT EXISTS( \
                         SELECT 1 FROM ssh_sessions \
                         WHERE tenant_id = $1 AND NOT pinned \
                           AND session_id <> $2 \
                           AND process_state IN ('exited', 'lost') \
                     )",
                )
                .bind(meta.tenant_id)
                .bind(meta.session_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_pg_err)?;
                if !reclaimable_exists {
                    return Err(SshDirectoryError::PinQuotaExceeded {
                        pinned_sessions: usage.pinned_sessions,
                        max_pinned: self.quota.max_pinned_sessions_per_tenant,
                        detail: "reclaimable exited sessions exhausted under tenant quota pressure"
                            .into(),
                    });
                }
            }
        }

        let sql = format!(
            "UPDATE ssh_sessions \
             SET pinned = $3, metadata_revision = metadata_revision + 1, updated_at = now() \
             WHERE tenant_id = $1 AND session_id = $2 \
             RETURNING {SESSION_SELECT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(meta.tenant_id)
            .bind(meta.session_id)
            .bind(pinned)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;

        if pinned && !old_pinned {
            usage.pinned_sessions = usage.pinned_sessions.saturating_add(1);
        } else if !pinned && old_pinned {
            usage.pinned_sessions = usage.pinned_sessions.saturating_sub(1).max(0);
        }

        // Keep recording manifest pinned flag aligned if one exists.
        sqlx::query(
            "UPDATE ssh_recording_manifests \
             SET pinned = $3, updated_at = now() \
             WHERE tenant_id = $1 AND session_id = $2",
        )
        .bind(meta.tenant_id)
        .bind(meta.session_id)
        .bind(pinned)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let updated = row_to_session(&row)?;
        let resp_json = serde_json::json!({
            "op": "pin",
            "pinned": pinned,
            "revision": updated.metadata_revision
        })
        .to_string();
        self.record_metadata_dedup_in_tx(&mut tx, &mut usage, meta, &resp_json)
            .await?;

        // If unpinning an exited session while degraded, inline-reclaim to open headroom immediately.
        let mut capacity_released = false;
        if !pinned && old_pinned && usage.metadata_quota_degraded {
            let _ = self
                .ensure_headroom_in_tx(
                    &mut tx,
                    &mut usage,
                    1,
                    self.quota.minimal_live_stub_bytes,
                    meta.now_ms,
                    false,
                    None,
                )
                .await?;
            capacity_released = usage.has_stub_headroom(&self.quota);
        }

        Self::flush_tenant_usage(&mut tx, &usage).await?;
        tx.commit().await.map_err(map_pg_err)?;

        Ok(MetadataMutationOutcome {
            session: updated,
            replayed: false,
            capacity_released,
        })
    }

    /// Explicitly prune expired `ssh_metadata_dedup` rows, atomically advancing
    /// `dedup_evicted_cutoff_unix_ms` and deducting freed bytes.
    pub async fn prune_dedup_expired(
        &self,
        tenant_id: ObjectId,
        now_ms: u64,
    ) -> Result<PrunedDedupSummary, SshDirectoryError> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let mut usage = Self::lock_tenant_usage(&mut tx, tenant_id).await?;
        let summary = Self::prune_expired_dedup_in_tx(&mut tx, &mut usage, now_ms).await?;
        Self::flush_tenant_usage(&mut tx, &usage).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(summary)
    }

    /// Delete a single session (and all child events/commands/manifest), atomically
    /// adjusting 5-table usage and checking dual row+byte headroom for backfill.
    pub async fn delete_session(
        &self,
        tenant_id: ObjectId,
        session_id: Uuid,
    ) -> Result<DeleteSessionResult, SshDirectoryError> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let mut usage = Self::lock_tenant_usage(&mut tx, tenant_id).await?;
        let (deleted, freed_bytes) =
            Self::delete_session_and_account_in_tx(&mut tx, &mut usage, session_id).await?;
        Self::flush_tenant_usage(&mut tx, &usage).await?;
        let capacity_released = deleted && usage.has_stub_headroom(&self.quota);
        tx.commit().await.map_err(map_pg_err)?;

        Ok(DeleteSessionResult {
            deleted,
            freed_bytes,
            capacity_released,
            usage: usage.to_public(),
        })
    }

    /// Prune all unpinned exited (and optionally lost) sessions for a tenant or agent.
    pub async fn prune_exited_sessions(
        &self,
        tenant_id: ObjectId,
        agent_id: Option<ObjectId>,
        include_lost: bool,
    ) -> Result<PruneSessionsResult, SshDirectoryError> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let mut usage = Self::lock_tenant_usage(&mut tx, tenant_id).await?;

        let states: &[&str] = if include_lost {
            &["exited", "lost"]
        } else {
            &["exited"]
        };

        let victims: Vec<Uuid> = if let Some(aid) = agent_id {
            sqlx::query_scalar(
                "SELECT session_id FROM ssh_sessions \
                 WHERE tenant_id = $1 AND agent_id = $2 \
                   AND NOT pinned AND process_state = ANY($3) \
                 ORDER BY last_activity_at ASC, session_id ASC",
            )
            .bind(tenant_id)
            .bind(aid)
            .bind(states)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_pg_err)?
        } else {
            sqlx::query_scalar(
                "SELECT session_id FROM ssh_sessions \
                 WHERE tenant_id = $1 AND NOT pinned AND process_state = ANY($2) \
                 ORDER BY last_activity_at ASC, session_id ASC",
            )
            .bind(tenant_id)
            .bind(states)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_pg_err)?
        };

        let mut deleted_sessions = 0u64;
        let mut freed_bytes = 0i64;
        for sid in victims {
            let (deleted, bytes) =
                Self::delete_session_and_account_in_tx(&mut tx, &mut usage, sid).await?;
            if deleted {
                deleted_sessions += 1;
                freed_bytes += bytes;
            }
        }

        Self::flush_tenant_usage(&mut tx, &usage).await?;
        let capacity_released = deleted_sessions > 0 && usage.has_stub_headroom(&self.quota);
        tx.commit().await.map_err(map_pg_err)?;

        Ok(PruneSessionsResult {
            deleted_sessions,
            freed_bytes,
            capacity_released,
            usage: usage.to_public(),
        })
    }

    /// List directory sessions with deterministic ordering (`last_activity_at DESC, created_at DESC, session_id DESC`).
    pub async fn list_sessions(
        &self,
        tenant_id: ObjectId,
        filter: &ListSessionsFilter,
    ) -> Result<Vec<SshSessionRow>, SshDirectoryError> {
        let limit = filter.limit.clamp(1, 500);
        let offset = filter.offset.max(0);
        let proc_filter = filter.process_state.map(process_state_to_str);

        let sql = format!(
            "SELECT {SESSION_SELECT_COLS} \
             FROM ssh_sessions \
             WHERE tenant_id = $1 \
               AND ($2::TEXT IS NULL OR agent_id = $2) \
               AND ($3::TEXT IS NULL OR process_state = $3) \
               AND ($4::BOOLEAN OR process_state IN ('starting', 'running', 'unknown')) \
               AND ($5::BOOLEAN IS NULL OR pinned = $5) \
               AND ($6::TEXT[] IS NULL OR agent_id = ANY($6)) \
             ORDER BY last_activity_at DESC, created_at DESC, session_id DESC \
             LIMIT $7 OFFSET $8"
        );
        let allowed_agent_strs: Option<Vec<String>> = filter
            .allowed_agent_ids
            .as_ref()
            .map(|ids| ids.iter().map(ObjectId::to_hex).collect());

        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(filter.agent_id.map(|a| a.to_hex()))
            .bind(proc_filter)
            .bind(filter.include_exited)
            .bind(filter.pinned)
            .bind(allowed_agent_strs)
            .bind(limit)
            .bind(offset)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let sess = row_to_session(row)?;
            if let Some(ref want_tag) = filter.tag
                && !sess.tags.iter().any(|t| t == want_tag)
            {
                continue;
            }
            out.push(sess);
        }
        Ok(out)
    }

    pub async fn get_session(
        &self,
        tenant_id: ObjectId,
        session_id: Uuid,
    ) -> Result<SshSessionRow, SshDirectoryError> {
        let sql = format!(
            "SELECT {SESSION_SELECT_COLS} FROM ssh_sessions WHERE tenant_id = $1 AND session_id = $2"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(session_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(SshDirectoryError::NotFound)?;
        row_to_session(&row)
    }

    pub async fn get_session_detail(
        &self,
        tenant_id: ObjectId,
        session_id: Uuid,
    ) -> Result<SshSessionDetail, SshDirectoryError> {
        let session = self.get_session(tenant_id, session_id).await?;

        let event_rows = sqlx::query(
            "SELECT id, tenant_id, agent_id, session_id, host_incarnation, event_id, \
                    event_kind, payload_json, created_at \
             FROM ssh_session_events \
             WHERE tenant_id = $1 AND session_id = $2 \
             ORDER BY created_at DESC, id DESC \
             LIMIT 100",
        )
        .bind(tenant_id)
        .bind(session_id)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let mut events = Vec::with_capacity(event_rows.len());
        for r in event_rows {
            events.push(SshSessionEventRow {
                id: r.try_get("id").map_err(map_pg_err)?,
                tenant_id: r.try_get("tenant_id").map_err(map_pg_err)?,
                agent_id: r.try_get("agent_id").map_err(map_pg_err)?,
                session_id: r.try_get("session_id").map_err(map_pg_err)?,
                host_incarnation: r.try_get("host_incarnation").map_err(map_pg_err)?,
                event_id: r.try_get("event_id").map_err(map_pg_err)?,
                event_kind: r.try_get("event_kind").map_err(map_pg_err)?,
                payload_json: r.try_get("payload_json").map_err(map_pg_err)?,
                created_at: r.try_get("created_at").map_err(map_pg_err)?,
            });
        }

        let cmd_rows = sqlx::query(
            "SELECT command_block_id, tenant_id, agent_id, session_id, host_incarnation, \
                    provenance, confidence, command_text, exit_code, cwd, duration_ms, \
                    ts_rel_ms, started_at, finished_at \
             FROM ssh_session_commands \
             WHERE tenant_id = $1 AND session_id = $2 \
             ORDER BY started_at DESC, command_block_id DESC \
             LIMIT 100",
        )
        .bind(tenant_id)
        .bind(session_id)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let mut commands = Vec::with_capacity(cmd_rows.len());
        for r in cmd_rows {
            let prov: String = r.try_get("provenance").map_err(map_pg_err)?;
            let conf: String = r.try_get("confidence").map_err(map_pg_err)?;
            commands.push(SshSessionCommandRow {
                command_block_id: r.try_get("command_block_id").map_err(map_pg_err)?,
                tenant_id: r.try_get("tenant_id").map_err(map_pg_err)?,
                agent_id: r.try_get("agent_id").map_err(map_pg_err)?,
                session_id: r.try_get("session_id").map_err(map_pg_err)?,
                host_incarnation: r.try_get("host_incarnation").map_err(map_pg_err)?,
                provenance: parse_provenance(&prov),
                confidence: parse_confidence(&conf),
                command_text: r.try_get("command_text").map_err(map_pg_err)?,
                exit_code: r.try_get("exit_code").map_err(map_pg_err)?,
                cwd: r.try_get("cwd").map_err(map_pg_err)?,
                duration_ms: r.try_get("duration_ms").map_err(map_pg_err)?,
                ts_rel_ms: r.try_get("ts_rel_ms").map_err(map_pg_err)?,
                started_at: r.try_get("started_at").map_err(map_pg_err)?,
                finished_at: r.try_get("finished_at").map_err(map_pg_err)?,
            });
        }

        let recording_manifest = match self.get_recording_manifest(tenant_id, session_id).await {
            Ok(m) => Some(m),
            Err(SshDirectoryError::NotFound) => None,
            Err(e) => return Err(e),
        };

        Ok(SshSessionDetail {
            session,
            events,
            commands,
            recording_manifest,
        })
    }

    pub async fn get_recording_manifest(
        &self,
        tenant_id: ObjectId,
        session_id: Uuid,
    ) -> Result<RecordingManifestRow, SshDirectoryError> {
        let sql = format!(
            "SELECT {MANIFEST_SELECT_COLS} \
             FROM ssh_recording_manifests \
             WHERE tenant_id = $1 AND session_id = $2"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(session_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(SshDirectoryError::NotFound)?;
        row_to_manifest(&row)
    }

    /// Tier 1 PostgreSQL metadata/command/tail search (covers both online & offline nodes,
    /// strictly scoped to authorized agents).
    pub async fn search_tier_one(
        &self,
        tenant_id: ObjectId,
        query: &str,
        allowed_agent_ids: Option<&[ObjectId]>,
        limit: i64,
    ) -> Result<Vec<TierOneSearchHit>, SshDirectoryError> {
        let q = query.trim();
        if q.is_empty() {
            return Ok(Vec::new());
        }
        let pattern = format!("%{}%", q.replace('%', "\\%").replace('_', "\\_"));
        let limit = limit.clamp(1, 200);
        let allowed_agent_strs: Option<Vec<String>> = allowed_agent_ids
            .map(|ids| ids.iter().map(ObjectId::to_hex).collect());

        let mut hits = Vec::new();

        // 1. Session metadata (name, tags, cwd, fg_process)
        let sess_rows = sqlx::query(
            "SELECT session_id, agent_id, host_incarnation, name, tags_serialized, cwd, fg_process, \
                    process_state, connectivity_state, last_activity_at \
             FROM ssh_sessions \
             WHERE tenant_id = $1 \
               AND ($2::TEXT[] IS NULL OR agent_id = ANY($2)) \
               AND (name ILIKE $3 ESCAPE '\\' \
                    OR tags_serialized ILIKE $3 ESCAPE '\\' \
                    OR cwd ILIKE $3 ESCAPE '\\' \
                    OR fg_process ILIKE $3 ESCAPE '\\') \
             ORDER BY last_activity_at DESC \
             LIMIT $4",
        )
        .bind(tenant_id)
        .bind(&allowed_agent_strs)
        .bind(&pattern)
        .bind(limit)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        for r in sess_rows {
            let name: String = r.try_get("name").map_err(map_pg_err)?;
            let cwd: String = r.try_get("cwd").map_err(map_pg_err)?;
            let fg: String = r.try_get("fg_process").map_err(map_pg_err)?;
            let tags: String = r.try_get("tags_serialized").map_err(map_pg_err)?;
            let proc_str: String = r.try_get("process_state").map_err(map_pg_err)?;
            let conn_str: String = r.try_get("connectivity_state").map_err(map_pg_err)?;
            hits.push(TierOneSearchHit {
                session_id: r.try_get("session_id").map_err(map_pg_err)?,
                agent_id: r.try_get("agent_id").map_err(map_pg_err)?,
                host_incarnation: r.try_get("host_incarnation").map_err(map_pg_err)?,
                source: "session_metadata".into(),
                snippet: format!("name={name} fg={fg} cwd={cwd} tags={tags}"),
                process_state: parse_process_state(&proc_str),
                connectivity_state: parse_connectivity_state(&conn_str),
                matched_at: r.try_get("last_activity_at").map_err(map_pg_err)?,
            });
        }

        // 2. Command blocks
        let cmd_rows = sqlx::query(
            "SELECT c.session_id, c.agent_id, c.host_incarnation, \
                    COALESCE(c.command_text, '') AS command_text, COALESCE(c.cwd, '') AS cwd, \
                    s.process_state, s.connectivity_state, c.started_at \
             FROM ssh_session_commands c \
             JOIN ssh_sessions s ON s.session_id = c.session_id \
             WHERE c.tenant_id = $1 \
               AND ($2::TEXT[] IS NULL OR c.agent_id = ANY($2)) \
               AND (c.command_text ILIKE $3 ESCAPE '\\' OR c.cwd ILIKE $3 ESCAPE '\\') \
             ORDER BY c.started_at DESC \
             LIMIT $4",
        )
        .bind(tenant_id)
        .bind(&allowed_agent_strs)
        .bind(&pattern)
        .bind(limit)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        for r in cmd_rows {
            let cmd: String = r.try_get("command_text").map_err(map_pg_err)?;
            let cwd: String = r.try_get("cwd").map_err(map_pg_err)?;
            let proc_str: String = r.try_get("process_state").map_err(map_pg_err)?;
            let conn_str: String = r.try_get("connectivity_state").map_err(map_pg_err)?;
            hits.push(TierOneSearchHit {
                session_id: r.try_get("session_id").map_err(map_pg_err)?,
                agent_id: r.try_get("agent_id").map_err(map_pg_err)?,
                host_incarnation: r.try_get("host_incarnation").map_err(map_pg_err)?,
                source: "command_history".into(),
                snippet: if cwd.is_empty() {
                    cmd
                } else {
                    format!("{cmd} ({cwd})")
                },
                process_state: parse_process_state(&proc_str),
                connectivity_state: parse_connectivity_state(&conn_str),
                matched_at: r.try_get("started_at").map_err(map_pg_err)?,
            });
        }

        // 3. Recording manifest tail excerpts
        let tail_rows = sqlx::query(
            "SELECT m.session_id, m.agent_id, m.host_incarnation, m.tail_excerpt, \
                    s.process_state, s.connectivity_state, m.updated_at \
             FROM ssh_recording_manifests m \
             JOIN ssh_sessions s ON s.session_id = m.session_id \
             WHERE m.tenant_id = $1 \
               AND ($2::TEXT[] IS NULL OR m.agent_id = ANY($2)) \
               AND m.tail_excerpt ILIKE $3 ESCAPE '\\' \
             ORDER BY m.updated_at DESC \
             LIMIT $4",
        )
        .bind(tenant_id)
        .bind(&allowed_agent_strs)
        .bind(&pattern)
        .bind(limit)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        for r in tail_rows {
            let tail: String = r.try_get("tail_excerpt").map_err(map_pg_err)?;
            let proc_str: String = r.try_get("process_state").map_err(map_pg_err)?;
            let conn_str: String = r.try_get("connectivity_state").map_err(map_pg_err)?;
            hits.push(TierOneSearchHit {
                session_id: r.try_get("session_id").map_err(map_pg_err)?,
                agent_id: r.try_get("agent_id").map_err(map_pg_err)?,
                host_incarnation: r.try_get("host_incarnation").map_err(map_pg_err)?,
                source: "tail_excerpt".into(),
                snippet: clamp_utf8_bytes(&tail, 256),
                process_state: parse_process_state(&proc_str),
                connectivity_state: parse_connectivity_state(&conn_str),
                matched_at: r.try_get("updated_at").map_err(map_pg_err)?,
            });
        }

        hits.sort_by(|a, b| b.matched_at.cmp(&a.matched_at));
        hits.truncate(limit as usize);
        Ok(hits)
    }

    pub async fn get_tenant_usage(
        &self,
        tenant_id: ObjectId,
    ) -> Result<TenantMetadataUsage, SshDirectoryError> {
        let row = sqlx::query(
            "SELECT accounted_bytes, live_sessions, pinned_sessions, total_sessions, \
                    metadata_quota_degraded, dedup_evicted_cutoff_unix_ms \
             FROM ssh_tenant_metadata_usage \
             WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(match row {
            Some(r) => TenantMetadataUsage {
                tenant_id,
                accounted_bytes: r.try_get("accounted_bytes").map_err(map_pg_err)?,
                live_sessions: r.try_get("live_sessions").map_err(map_pg_err)?,
                pinned_sessions: r.try_get("pinned_sessions").map_err(map_pg_err)?,
                total_sessions: r.try_get("total_sessions").map_err(map_pg_err)?,
                metadata_quota_degraded: r
                    .try_get("metadata_quota_degraded")
                    .map_err(map_pg_err)?,
                dedup_evicted_cutoff_unix_ms: r
                    .try_get::<i64, _>("dedup_evicted_cutoff_unix_ms")
                    .map_err(map_pg_err)?
                    .max(0) as u64,
            },
            None => TenantMetadataUsage {
                tenant_id,
                accounted_bytes: 0,
                live_sessions: 0,
                pinned_sessions: 0,
                total_sessions: 0,
                metadata_quota_degraded: false,
                dedup_evicted_cutoff_unix_ms: 0,
            },
        })
    }

    pub async fn get_agent_sync_state(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> Result<AgentSyncState, SshDirectoryError> {
        let row = sqlx::query(
            "SELECT active_publisher_epoch, active_publisher_seq, \
                    unprojected_live_sessions, needs_projection_backfill \
             FROM agents \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
        )
        .bind(agent_id)
        .bind(tenant_id)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?
        .ok_or(SshDirectoryError::NotFound)?;

        Ok(AgentSyncState {
            agent_id,
            tenant_id,
            active_publisher_epoch: row
                .try_get::<i64, _>("active_publisher_epoch")
                .map_err(map_pg_err)?
                .max(0) as u64,
            active_publisher_seq: row
                .try_get::<i64, _>("active_publisher_seq")
                .map_err(map_pg_err)?
                .max(0) as u64,
            unprojected_live_sessions: row
                .try_get("unprojected_live_sessions")
                .map_err(map_pg_err)?,
            needs_projection_backfill: row
                .try_get("needs_projection_backfill")
                .map_err(map_pg_err)?,
        })
    }

    /// Capacity-verified backfill scanner used on Control Plane startup, agent reconnect,
    /// and after any capacity release (`delete` / `prune` / `unpin` / `reclaim` / `exit`).
    ///
    /// Returns persisted agents where `unprojected_live_sessions > 0 OR needs_projection_backfill = true`
    /// ONLY when their tenant has BOTH `total_sessions < max_sessions` AND
    /// `accounted_bytes + minimal_live_stub_bytes <= max_bytes`.
    pub async fn list_agents_needing_backfill(
        &self,
        tenant_id: Option<ObjectId>,
    ) -> Result<Vec<PendingBackfillAgent>, SshDirectoryError> {
        let rows = sqlx::query(
            "SELECT a.id, a.tenant_id, a.active_publisher_epoch, \
                    a.unprojected_live_sessions, a.needs_projection_backfill \
             FROM agents a \
             JOIN ssh_tenant_metadata_usage u ON u.tenant_id = a.tenant_id \
             WHERE a.deleted_at IS NULL \
               AND ($1::TEXT IS NULL OR a.tenant_id = $1) \
               AND (a.unprojected_live_sessions > 0 OR a.needs_projection_backfill = TRUE) \
               AND u.total_sessions < $2 \
               AND (u.accounted_bytes + $3) <= $4 \
             ORDER BY a.tenant_id, a.id",
        )
        .bind(tenant_id.map(|t| t.to_hex()))
        .bind(self.quota.max_retained_sessions_per_tenant)
        .bind(self.quota.minimal_live_stub_bytes)
        .bind(self.quota.max_bytes_per_tenant)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(PendingBackfillAgent {
                agent_id: r.try_get("id").map_err(map_pg_err)?,
                tenant_id: r.try_get("tenant_id").map_err(map_pg_err)?,
                active_publisher_epoch: r
                    .try_get::<i64, _>("active_publisher_epoch")
                    .map_err(map_pg_err)?
                    .max(0) as u64,
                unprojected_live_sessions: r
                    .try_get("unprojected_live_sessions")
                    .map_err(map_pg_err)?,
                needs_projection_backfill: r
                    .try_get("needs_projection_backfill")
                    .map_err(map_pg_err)?,
            });
        }
        Ok(out)
    }

    /// Audit exact SQL-computed 5-table byte and session counts against `ssh_tenant_metadata_usage`.
    pub async fn audit_exact_tenant_usage(
        &self,
        tenant_id: ObjectId,
    ) -> Result<UsageAuditSnapshot, SshDirectoryError> {
        let tracked = self.get_tenant_usage(tenant_id).await?;

        let sess_row = sqlx::query(
            "SELECT COALESCE(SUM($2 + octet_length(name)::BIGINT \
                                    + octet_length(tags_serialized)::BIGINT \
                                    + octet_length(cwd)::BIGINT \
                                    + octet_length(fg_process)::BIGINT \
                                    + octet_length(writer_device)::BIGINT \
                                    + octet_length(persistence_caps_json)::BIGINT), 0)::BIGINT AS bytes, \
                    COUNT(*)::BIGINT AS total, \
                    COUNT(*) FILTER (WHERE process_state IN ('starting', 'running', 'unknown'))::BIGINT AS live, \
                    COUNT(*) FILTER (WHERE pinned)::BIGINT AS pinned \
             FROM ssh_sessions WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .bind(FIXED_ROW_ALLOWANCE_BYTES)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let computed_sessions_bytes: i64 = sess_row.try_get("bytes").map_err(map_pg_err)?;
        let computed_total_sessions: i64 = sess_row.try_get("total").map_err(map_pg_err)?;
        let computed_live_sessions: i64 = sess_row.try_get("live").map_err(map_pg_err)?;
        let computed_pinned_sessions: i64 = sess_row.try_get("pinned").map_err(map_pg_err)?;

        let computed_events_bytes: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM($2 + octet_length(payload_json)::BIGINT), 0)::BIGINT \
             FROM ssh_session_events WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .bind(FIXED_ROW_ALLOWANCE_BYTES)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let computed_commands_bytes: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM($2 + COALESCE(octet_length(command_text), 0)::BIGINT \
                                    + COALESCE(octet_length(cwd), 0)::BIGINT), 0)::BIGINT \
             FROM ssh_session_commands WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .bind(FIXED_ROW_ALLOWANCE_BYTES)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let computed_manifests_bytes: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM($2 + octet_length(tail_excerpt)::BIGINT \
                                    + octet_length(manifest_json)::BIGINT), 0)::BIGINT \
             FROM ssh_recording_manifests WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .bind(FIXED_ROW_ALLOWANCE_BYTES)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let computed_dedup_bytes: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM($2 + octet_length(response_json)::BIGINT), 0)::BIGINT \
             FROM ssh_metadata_dedup WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .bind(FIXED_ROW_ALLOWANCE_BYTES)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let agent_agg = sqlx::query(
            "SELECT COALESCE(SUM(unprojected_live_sessions), 0)::BIGINT AS sum_unproj, \
                    COALESCE(BOOL_OR(needs_projection_backfill), FALSE) AS any_backfill \
             FROM agents WHERE tenant_id = $1 AND deleted_at IS NULL",
        )
        .bind(tenant_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let computed_bytes_total = computed_sessions_bytes
            + computed_events_bytes
            + computed_commands_bytes
            + computed_manifests_bytes
            + computed_dedup_bytes;

        Ok(UsageAuditSnapshot {
            tracked,
            computed_bytes_total,
            computed_sessions_bytes,
            computed_events_bytes,
            computed_commands_bytes,
            computed_manifests_bytes,
            computed_dedup_bytes,
            computed_live_sessions: computed_live_sessions as i32,
            computed_pinned_sessions: computed_pinned_sessions as i32,
            computed_total_sessions: computed_total_sessions as i32,
            sum_unprojected_live_sessions: agent_agg.try_get("sum_unproj").map_err(map_pg_err)?,
            any_needs_projection_backfill: agent_agg.try_get("any_backfill").map_err(map_pg_err)?,
        })
    }

    /// Atomically claim one deduplication slot for a long-task / non-zero exit alert
    /// keyed strictly on `(agent_id, host_incarnation, source_event_id)`.
    ///
    /// Returns `Ok(true)` if newly claimed (alert should fire), or `Ok(false)` if already
    /// recorded (duplicate suppressed).
    pub async fn try_claim_alert_dedup(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        host_incarnation: Uuid,
        source_event_id: Uuid,
        session_id: Uuid,
    ) -> Result<bool, SshDirectoryError> {
        let claimed: Option<Uuid> = sqlx::query_scalar(
            "INSERT INTO ssh_alert_dedup \
             (agent_id, host_incarnation, source_event_id, tenant_id, session_id) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (agent_id, host_incarnation, source_event_id) DO NOTHING \
             RETURNING source_event_id",
        )
        .bind(agent_id)
        .bind(host_incarnation)
        .bind(source_event_id)
        .bind(tenant_id)
        .bind(session_id)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(claimed.is_some())
    }

    /// List pending alert intents persisted transactionally with envelope application
    /// so background recovery can retry failed deliveries without losing alerts.
    pub async fn list_pending_alert_outbox(
        &self,
        limit: i64,
    ) -> Result<Vec<SshAlertCandidate>, SshDirectoryError> {
        let rows = sqlx::query(
            "SELECT agent_id, host_incarnation, source_event_id, tenant_id, session_id, \
                    owner_principal_id, command_text, exit_code, duration_ms, is_session_exit \
             FROM ssh_alert_outbox \
             ORDER BY created_at ASC \
             LIMIT $1",
        )
        .bind(limit.clamp(1, 200))
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(SshAlertCandidate {
                tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
                agent_id: row.try_get("agent_id").map_err(map_pg_err)?,
                session_id: row.try_get("session_id").map_err(map_pg_err)?,
                host_incarnation: row.try_get("host_incarnation").map_err(map_pg_err)?,
                source_event_id: row.try_get("source_event_id").map_err(map_pg_err)?,
                owner_principal_id: row.try_get("owner_principal_id").map_err(map_pg_err)?,
                command_text: row.try_get("command_text").map_err(map_pg_err)?,
                exit_code: row.try_get("exit_code").map_err(map_pg_err)?,
                duration_ms: row
                    .try_get::<i64, _>("duration_ms")
                    .map_err(map_pg_err)?
                    .max(0) as u64,
                is_session_exit: row.try_get("is_session_exit").map_err(map_pg_err)?,
            });
        }
        Ok(out)
    }

    /// Delete a settled alert intent from `ssh_alert_outbox`.
    pub async fn delete_alert_outbox_entry(
        &self,
        agent_id: ObjectId,
        host_incarnation: Uuid,
        source_event_id: Uuid,
    ) -> Result<(), SshDirectoryError> {
        sqlx::query(
            "DELETE FROM ssh_alert_outbox \
             WHERE agent_id = $1 AND host_incarnation = $2 AND source_event_id = $3",
        )
        .bind(agent_id)
        .bind(host_incarnation)
        .bind(source_event_id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_clamping_and_bounds_never_split_multibyte_chars() {
        let s = "🔥".repeat(20); // 80 bytes
        let clamped = clamp_utf8_bytes(&s, MAX_NAME_BYTES);
        assert!(clamped.len() <= MAX_NAME_BYTES);
        assert_eq!(clamped.len(), 64);
        assert_eq!(clamped.chars().count(), 16);

        let odd = clamp_utf8_bytes(&s, 63);
        assert_eq!(odd.len(), 60);
    }

    #[test]
    fn persistence_caps_serializer_always_respects_256_byte_ceiling() {
        let caps = PersistenceCapabilities::new(
            SurvivalAxis::degraded("x".repeat(400)),
            SurvivalAxis::degraded("y".repeat(400)),
            SurvivalAxis::unknown("z".repeat(400)),
        );
        let json = serialize_persistence_caps_bounded(&caps);
        assert!(json.len() <= MAX_PERSISTENCE_CAPS_JSON_BYTES);
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert!(parsed.is_object());
    }

    #[test]
    fn recording_manifest_validation_enforces_range_gap_location_and_byte_caps() {
        let mut doc = RecordingManifestDoc::default();
        for i in 0..=MAX_RETAINED_RANGES {
            doc.retained_ranges.push(RetainedByteRange {
                start_offset: i as u64 * 100,
                end_offset: (i as u64 + 1) * 100,
                ts_start_ms: 1,
                ts_end_ms: 2,
            });
        }
        assert!(matches!(
            doc.validate_and_serialize(),
            Err(SshDirectoryError::InvalidInput(_))
        ));

        doc.retained_ranges.truncate(MAX_RETAINED_RANGES);
        assert!(doc.validate_and_serialize().is_ok());

        for i in 0..=MAX_STORAGE_LOCATIONS {
            doc.storage_locations.push(RecordingStorageLocation {
                kind: "s3".into(),
                uri: format!("s3://bucket/rec-{i}.mhrec"),
                sha256: "a".repeat(64),
                verified: true,
            });
        }
        assert!(matches!(
            doc.validate_and_serialize(),
            Err(SshDirectoryError::InvalidInput(_))
        ));
    }

    #[test]
    fn minimal_live_stub_maximum_equals_1472_bytes() {
        let max_name = "a".repeat(MAX_NAME_BYTES);
        let max_tags = "b".repeat(MAX_TAGS_SERIALIZED_BYTES);
        let max_cwd = "c".repeat(MAX_CWD_BYTES);
        let max_fg = "d".repeat(MAX_FG_PROCESS_BYTES);
        let max_writer = "e".repeat(MAX_WRITER_DEVICE_BYTES);
        let max_caps = "f".repeat(MAX_PERSISTENCE_CAPS_JSON_BYTES);
        let total = session_row_accounted_bytes(
            &max_name, &max_tags, &max_cwd, &max_fg, &max_writer, &max_caps,
        );
        assert_eq!(total, MINIMAL_LIVE_STUB_BYTES);
    }

    #[test]
    fn session_effective_notify_policy_enforces_disabled_never_and_custom_thresholds() {
        let now = Utc::now();
        let mut row = SshSessionRow {
            session_id: Uuid::new_v4(),
            tenant_id: ObjectId::new(),
            agent_id: ObjectId::new(),
            host_incarnation: Uuid::new_v4(),
            owner_principal_id: ObjectId::new().to_hex(),
            process_state: ProcessState::Running,
            connectivity_state: ConnectivityState::Online,
            attachment_state: AttachmentState::Detached,
            recording_state: RecordingState::Active,
            name: String::new(),
            tags: Vec::new(),
            cwd: String::new(),
            fg_process: String::new(),
            writer_device: String::new(),
            persistence_caps_json: "{}".into(),
            metadata_revision: 1,
            pinned: false,
            exit_code: None,
            attached_viewers: 0,
            writer_gen: 1,
            binding_gen: 1,
            notify_min_secs: None,
            notify_on_nonzero: None,
            notify_disabled: false,
            last_activity_at: now,
            created_at: now,
            exited_at: None,
        };

        assert_eq!(row.effective_notify_policy(), NotifyPolicy::Default);

        row.notify_min_secs = Some(120);
        row.notify_on_nonzero = Some(true);
        assert_eq!(
            row.effective_notify_policy(),
            NotifyPolicy::Custom {
                min_duration_secs: 120,
                on_nonzero_exit: true,
            }
        );

        // Explicit `notify_disabled = true` ALWAYS yields `NotifyPolicy::Never` even if
        // custom thresholds were previously persisted.
        row.notify_disabled = true;
        assert_eq!(row.effective_notify_policy(), NotifyPolicy::Never);

        // Legacy `(0, false)` without `notify_disabled` also resolves safely to `Never`.
        row.notify_disabled = false;
        row.notify_min_secs = Some(0);
        row.notify_on_nonzero = Some(false);
        assert_eq!(row.effective_notify_policy(), NotifyPolicy::Never);
    }
}
