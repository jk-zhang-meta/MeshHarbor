// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Unified Durable Fleet Exec Job Orchestrator DAO, Typed Snippets,
//! Transactional Attempt Outbox, Tagged Output Chunks, Short-Lived
//! AES-256-GCM Encrypted Attempt Secrets, and Atomic Dispatch Dedup Cutoff.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use meshharbor_db::{
    Database,
    sqlx::{self, Postgres, Row, Transaction, postgres::PgRow},
};
use meshharbor_id::ObjectId;
use meshharbor_node_core::session::{
    ExpiryReason, MAX_CLOCK_SKEW_MS, MAX_TTL_LONG_MS, MAX_TTL_SECRET_EXEC_MS,
};
use meshharbor_remote_control::models::{
    ExecContainmentStatus, ExecOutputDrainStatus, ExecProcessOutcome, ExecStreamKind,
};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use super::base::{DaoError, map_pg_err};

/// Default short-lived secret TTL (`15 min`).
pub const DEFAULT_SECRET_TTL_MS: u64 = MAX_TTL_SECRET_EXEC_MS;

/// Default bounded output capture cap per attempt across stdout+stderr (`2 MiB`).
pub const DEFAULT_ATTEMPT_CHUNK_CAPTURE_CAP_BYTES: i64 = 2 * 1024 * 1024;

/// Maximum length of a snippet name.
pub const MAX_SNIPPET_NAME_BYTES: usize = 128;

/// Execution mode frozen on snippets and jobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecExecutionMode {
    Argv,
    ShellTyped,
    RawShellTemplate,
}

impl ExecExecutionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Argv => "argv",
            Self::ShellTyped => "shell_typed",
            Self::RawShellTemplate => "raw_shell_template",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "argv" => Some(Self::Argv),
            "shell_typed" => Some(Self::ShellTyped),
            "raw_shell_template" => Some(Self::RawShellTemplate),
            _ => None,
        }
    }
}

/// Dispatch channel recorded on each attempt row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecDispatchChannel {
    OnlineRpc,
    WindowsSystemClaim,
}

impl ExecDispatchChannel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OnlineRpc => "online_rpc",
            Self::WindowsSystemClaim => "windows_system_claim",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "online_rpc" => Some(Self::OnlineRpc),
            "windows_system_claim" => Some(Self::WindowsSystemClaim),
            _ => None,
        }
    }
}

/// Lifecycle status of one per-target run (`exec_job_runs.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecRunStatus {
    Queued,
    Dispatching,
    Running,
    Succeeded,
    Failed,
    TimedOut,
    CancelRequested,
    Cancelled,
    Unreachable,
    Skipped,
    Unknown,
    SecretExpired,
}

impl ExecRunStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Dispatching => "dispatching",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
            Self::CancelRequested => "cancel_requested",
            Self::Cancelled => "cancelled",
            Self::Unreachable => "unreachable",
            Self::Skipped => "skipped",
            Self::Unknown => "unknown",
            Self::SecretExpired => "secret_expired",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "queued" => Some(Self::Queued),
            "dispatching" => Some(Self::Dispatching),
            "running" => Some(Self::Running),
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            "timed_out" => Some(Self::TimedOut),
            "cancel_requested" => Some(Self::CancelRequested),
            "cancelled" => Some(Self::Cancelled),
            "unreachable" => Some(Self::Unreachable),
            "skipped" => Some(Self::Skipped),
            "unknown" => Some(Self::Unknown),
            "secret_expired" => Some(Self::SecretExpired),
            _ => None,
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded
                | Self::Failed
                | Self::TimedOut
                | Self::Cancelled
                | Self::Unreachable
                | Self::Skipped
                | Self::Unknown
                | Self::SecretExpired
        )
    }
}

/// Derive the canonical `exec_job_runs.status` from an attempt's process outcome and exit code.
pub fn derive_run_status(
    process_outcome: ExecProcessOutcome,
    exit_code: Option<i32>,
) -> ExecRunStatus {
    match process_outcome {
        ExecProcessOutcome::Pending => ExecRunStatus::Running,
        ExecProcessOutcome::Exited => {
            if exit_code == Some(0) {
                ExecRunStatus::Succeeded
            } else {
                ExecRunStatus::Failed
            }
        }
        ExecProcessOutcome::TimedOut => ExecRunStatus::TimedOut,
        ExecProcessOutcome::Killed | ExecProcessOutcome::CancelledBeforeStart => {
            ExecRunStatus::Cancelled
        }
        ExecProcessOutcome::Unknown => ExecRunStatus::Unknown,
        ExecProcessOutcome::SecretExpired => ExecRunStatus::SecretExpired,
    }
}

/// Errors returned by [`ExecJobsDao`].
#[derive(Debug, Error)]
pub enum ExecJobsError {
    #[error("exec job or snippet not found")]
    NotFound,
    #[error("invalid fleet exec input: {0}")]
    InvalidInput(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("RequestExpired (cutoff={cutoff_unix_ms}, reason={reason:?})")]
    RequestExpired {
        cutoff_unix_ms: u64,
        reason: ExpiryReason,
    },
    #[error("attempt secret material expired or unavailable")]
    SecretExpired,
    #[error("attempt cancelled before start")]
    CancelledBeforeStart,
    #[error("rerun requires explicit include_unknown or force for unconfirmed agents: {agent_ids:?}")]
    UnsafeRerunRequiresConfirmation { agent_ids: Vec<String> },
    #[error("fresh secret parameters required for rerun: missing {missing:?}")]
    FreshSecretsRequired { missing: Vec<String> },
    #[error("secret encryption failure: {0}")]
    Crypto(String),
    #[error(transparent)]
    Dao(#[from] DaoError),
}

/// Decrypted secret parameters held strictly in memory and zeroized on drop.
#[derive(Clone, Default)]
pub struct DecryptedSecretParams {
    inner: BTreeMap<String, String>,
}

impl DecryptedSecretParams {
    pub fn new(inner: BTreeMap<String, String>) -> Self {
        Self { inner }
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.inner.get(key).map(String::as_str)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.inner.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn values_vec(&self) -> Vec<String> {
        self.inner.values().cloned().collect()
    }
}

impl Drop for DecryptedSecretParams {
    fn drop(&mut self) {
        let map = std::mem::take(&mut self.inner);
        for (mut k, mut v) in map {
            k.zeroize();
            v.zeroize();
        }
    }
}

impl std::fmt::Debug for DecryptedSecretParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let keys: Vec<&String> = self.inner.keys().collect();
        f.debug_struct("DecryptedSecretParams")
            .field("keys", &keys)
            .finish()
    }
}

/// Server-side AES-256-GCM cipher encrypting short-lived `exec_attempt_secrets`.
#[derive(Clone)]
pub struct ExecSecretCipher {
    key_id: String,
    key_bytes: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for ExecSecretCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecSecretCipher")
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl ExecSecretCipher {
    /// Construct from explicit raw 256-bit key material.
    pub fn from_raw_key(key_id: impl Into<String>, key_bytes: [u8; 32]) -> Self {
        Self {
            key_id: key_id.into(),
            key_bytes: Zeroizing::new(key_bytes),
        }
    }

    /// Derive a domain-separated 256-bit KEK from server secret material
    /// (`vault.kek` when configured, otherwise `jwt.secret`).
    pub fn derive_from_server_secret(secret_material: &str) -> Self {
        let mut h = Sha256::new();
        h.update(b"meshharbor/exec-attempt-secrets/aes-256-gcm/kek:");
        h.update(secret_material.as_bytes());
        let digest = h.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest);

        let mut id_h = Sha256::new();
        id_h.update(b"meshharbor/exec-attempt-secrets/key-id:");
        id_h.update(key);
        let id_hex = hex::encode(id_h.finalize());
        let key_id = format!("kek-{}", &id_hex[..16]);

        Self::from_raw_key(key_id, key)
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    fn aad_bytes(tenant_id: ObjectId, attempt_id: Uuid, key_id: &str) -> Vec<u8> {
        format!("tenant={tenant_id}:attempt={attempt_id}:key={key_id}").into_bytes()
    }

    pub fn encrypt_params(
        &self,
        tenant_id: ObjectId,
        attempt_id: Uuid,
        params: &BTreeMap<String, String>,
    ) -> Result<(Vec<u8>, Vec<u8>, String), ExecJobsError> {
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| ExecJobsError::Crypto("failed to generate AES-GCM nonce".into()))?;

        let unbound = UnboundKey::new(&AES_256_GCM, &*self.key_bytes)
            .map_err(|_| ExecJobsError::Crypto("invalid AES-256-GCM key".into()))?;
        let key = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let aad = Self::aad_bytes(tenant_id, attempt_id, &self.key_id);

        let mut buf = Zeroizing::new(
            serde_json::to_vec(params)
                .map_err(|e| ExecJobsError::Crypto(format!("serialize secrets: {e}")))?,
        );
        key.seal_in_place_append_tag(nonce, Aad::from(&aad), &mut *buf)
            .map_err(|_| ExecJobsError::Crypto("AES-256-GCM seal failed".into()))?;

        Ok((buf.to_vec(), nonce_bytes.to_vec(), self.key_id.clone()))
    }

    pub fn decrypt_params(
        &self,
        tenant_id: ObjectId,
        attempt_id: Uuid,
        key_id: &str,
        nonce_slice: &[u8],
        ciphertext: &[u8],
    ) -> Result<DecryptedSecretParams, ExecJobsError> {
        if key_id != self.key_id {
            return Err(ExecJobsError::Crypto(format!(
                "key_id mismatch: expected {}, got {key_id}",
                self.key_id
            )));
        }
        if nonce_slice.len() != 12 {
            return Err(ExecJobsError::Crypto(
                "invalid AES-256-GCM nonce length".into(),
            ));
        }
        let mut nonce_arr = [0u8; 12];
        nonce_arr.copy_from_slice(nonce_slice);

        let unbound = UnboundKey::new(&AES_256_GCM, &*self.key_bytes)
            .map_err(|_| ExecJobsError::Crypto("invalid AES-256-GCM key".into()))?;
        let key = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key(nonce_arr);
        let aad = Self::aad_bytes(tenant_id, attempt_id, key_id);

        let mut buf = Zeroizing::new(ciphertext.to_vec());
        let plaintext = key
            .open_in_place(nonce, Aad::from(&aad), &mut *buf)
            .map_err(|_| ExecJobsError::Crypto("AES-256-GCM authentication failed".into()))?;

        let map: BTreeMap<String, String> = serde_json::from_slice(plaintext)
            .map_err(|e| ExecJobsError::Crypto(format!("decode secrets: {e}")))?;
        Ok(DecryptedSecretParams::new(map))
    }
}

/// Typed parameter type declared inside `exec_snippets.params_schema_json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnippetParamType {
    String,
    Int,
    Bool,
    Enum,
    Secret,
}

/// Typed parameter schema item for `exec_snippets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetParamSpec {
    pub name: String,
    pub param_type: SnippetParamType,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_value: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_name: Option<String>,
    #[serde(default)]
    pub description: String,
}

/// Persisted `exec_snippets` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecSnippetRow {
    pub snippet_id: Uuid,
    pub tenant_id: ObjectId,
    pub owner_user_id: ObjectId,
    pub name: String,
    pub snippet_version: i32,
    pub category: String,
    pub description: String,
    pub execution_mode: ExecExecutionMode,
    pub program: String,
    pub args: Vec<String>,
    pub shell: String,
    pub script: String,
    pub params_schema: Vec<SnippetParamSpec>,
    pub default_targets: serde_json::Value,
    pub tags: Vec<String>,
    pub os_filter: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + serde::Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_os_filter<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?.unwrap_or_default();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(default_os_filter())
    } else {
        Ok(trimmed.to_string())
    }
}

/// Input payload for creating or updating an `exec_snippets` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertSnippetInput {
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub category: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub description: String,
    pub execution_mode: ExecExecutionMode,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub program: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub args: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub shell: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub script: String,
    #[serde(
        default,
        alias = "param_schema",
        deserialize_with = "deserialize_null_default"
    )]
    pub params_schema: Vec<SnippetParamSpec>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub default_targets: serde_json::Value,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub tags: Vec<String>,
    #[serde(
        default = "default_os_filter",
        deserialize_with = "deserialize_os_filter"
    )]
    pub os_filter: String,
}

fn default_os_filter() -> String {
    "any".to_string()
}

/// Status counts ALWAYS derived directly from `exec_job_runs` (never competing manual counters).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecJobCounts {
    pub total: usize,
    pub queued: usize,
    pub dispatching: usize,
    pub running: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub timed_out: usize,
    pub cancel_requested: usize,
    pub cancelled: usize,
    pub unreachable: usize,
    pub skipped: usize,
    pub unknown: usize,
    pub secret_expired: usize,
}

impl ExecJobCounts {
    pub fn from_runs(runs: &[ExecJobRunRow]) -> Self {
        let mut counts = Self {
            total: runs.len(),
            ..Default::default()
        };
        for r in runs {
            match r.status {
                ExecRunStatus::Queued => counts.queued += 1,
                ExecRunStatus::Dispatching => counts.dispatching += 1,
                ExecRunStatus::Running => counts.running += 1,
                ExecRunStatus::Succeeded => counts.succeeded += 1,
                ExecRunStatus::Failed => counts.failed += 1,
                ExecRunStatus::TimedOut => counts.timed_out += 1,
                ExecRunStatus::CancelRequested => counts.cancel_requested += 1,
                ExecRunStatus::Cancelled => counts.cancelled += 1,
                ExecRunStatus::Unreachable => counts.unreachable += 1,
                ExecRunStatus::Skipped => counts.skipped += 1,
                ExecRunStatus::Unknown => counts.unknown += 1,
                ExecRunStatus::SecretExpired => counts.secret_expired += 1,
            }
        }
        counts
    }
}

/// Persisted `exec_jobs` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecJobRow {
    pub job_id: Uuid,
    pub tenant_id: ObjectId,
    pub created_by_user_id: ObjectId,
    pub request_id: Uuid,
    pub request_digest: Vec<u8>,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub target_selector: String,
    pub frozen_target_agent_ids: Vec<ObjectId>,
    pub snippet_id: Option<Uuid>,
    pub snippet_version: Option<i32>,
    pub execution_mode: ExecExecutionMode,
    pub command_display: String,
    pub frozen_spec_json: serde_json::Value,
    pub public_params_json: serde_json::Value,
    pub shell: String,
    pub timeout_secs: i32,
    pub parallelism: i32,
    pub fail_fast: bool,
    #[serde(default)]
    pub has_guest_target: bool,
    pub created_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

/// Persisted `exec_job_runs` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecJobRunRow {
    pub run_id: Uuid,
    pub job_id: Uuid,
    pub tenant_id: ObjectId,
    pub agent_id: ObjectId,
    pub agent_name: String,
    pub active_attempt_id: Uuid,
    pub status: ExecRunStatus,
    pub cancel_requested_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Persisted `exec_job_attempts` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecJobAttemptRow {
    pub attempt_id: Uuid,
    pub run_id: Uuid,
    pub job_id: Uuid,
    pub tenant_id: ObjectId,
    pub agent_id: ObjectId,
    pub attempt_no: i32,
    pub dispatch_channel: ExecDispatchChannel,
    pub requires_secrets: bool,
    pub redelivery_expires_at: DateTime<Utc>,
    pub process_outcome: ExecProcessOutcome,
    pub exit_code: Option<i32>,
    pub containment_status: ExecContainmentStatus,
    pub output_drain_status: ExecOutputDrainStatus,
    pub truncated_stdout_bytes: i64,
    pub truncated_stderr_bytes: i64,
    pub cancel_tombstone: bool,
    pub audit_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_user_id: Option<ObjectId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_agent_id: Option<ObjectId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_proof_json: Option<serde_json::Value>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Persisted `exec_attempt_output_chunks` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecAttemptOutputChunkRow {
    pub attempt_id: Uuid,
    pub stream: ExecStreamKind,
    pub stream_offset: i64,
    pub data: Vec<u8>,
    pub created_at: DateTime<Utc>,
}

/// Full hydrated job view with derived counts, per-host runs, and attempts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecJobDetail {
    pub job: ExecJobRow,
    pub counts: ExecJobCounts,
    pub runs: Vec<ExecJobRunRow>,
    pub attempts: Vec<ExecJobAttemptRow>,
}

/// Seed description for one target run created inside [`ExecJobsDao::create_job_with_outbox`].
#[derive(Debug, Clone)]
pub struct CreateJobRunSeed {
    pub agent_id: ObjectId,
    pub agent_name: String,
    pub dispatch_channel: ExecDispatchChannel,
    pub initial_status: ExecRunStatus,
}

/// Atomic job creation + transactional outbox input.
#[derive(Debug, Clone)]
pub struct CreateJobInput {
    pub tenant_id: ObjectId,
    pub created_by_user_id: ObjectId,
    pub origin_agent_id: Option<ObjectId>,
    pub origin_proof_json: Option<serde_json::Value>,
    pub request_id: Uuid,
    pub request_digest: [u8; 32],
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub target_selector: String,
    pub snippet_id: Option<Uuid>,
    pub snippet_version: Option<i32>,
    pub execution_mode: ExecExecutionMode,
    pub command_display: String,
    pub frozen_spec_json: serde_json::Value,
    pub public_params_json: serde_json::Value,
    pub shell: String,
    pub timeout_secs: i32,
    pub parallelism: i32,
    pub fail_fast: bool,
    pub runs: Vec<CreateJobRunSeed>,
    pub secret_params: BTreeMap<String, String>,
    pub secret_ttl_ms: Option<u64>,
    pub now: DateTime<Utc>,
}

/// Outcome of [`ExecJobsDao::create_job_with_outbox`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateJobOutcome {
    Created(ExecJobDetail),
    Replayed(ExecJobDetail),
}

/// Decision returned by [`ExecJobsDao::prepare_attempt_for_dispatch`], shared
/// identically across online dispatch / outbox redelivery and Windows SYSTEM claims.
#[derive(Debug)]
pub enum AttemptDispatchGate {
    Ready {
        job: ExecJobRow,
        run: ExecJobRunRow,
        attempt: ExecJobAttemptRow,
        secrets: DecryptedSecretParams,
    },
    CancelledBeforeStart {
        run: ExecJobRunRow,
        attempt: ExecJobAttemptRow,
    },
    SecretExpired {
        run: ExecJobRunRow,
        attempt: ExecJobAttemptRow,
    },
    Superseded,
    /// Caller no longer holds a valid unexpired ownership lease on this attempt
    /// (e.g. preparation exceeded the lease TTL or another worker reclaimed it).
    LeaseLost,
}

/// True when `(process_outcome, exit_code)` represents a genuine authoritative
/// terminal outcome that must supersede a synthetic reconciliation `Unknown`
/// outcome (Board B #4).
pub fn is_authoritative_terminal_outcome(
    outcome: ExecProcessOutcome,
    exit_code: Option<i32>,
) -> bool {
    exit_code.is_some()
        || matches!(
            outcome,
            ExecProcessOutcome::Exited
                | ExecProcessOutcome::TimedOut
                | ExecProcessOutcome::Killed
                | ExecProcessOutcome::CancelledBeforeStart
                | ExecProcessOutcome::SecretExpired
        )
}

/// Input to [`ExecJobsDao::complete_attempt`].
#[derive(Debug, Clone)]
pub struct CompleteAttemptInput {
    pub tenant_id: ObjectId,
    pub attempt_id: Uuid,
    pub process_outcome: ExecProcessOutcome,
    pub exit_code: Option<i32>,
    pub containment_status: ExecContainmentStatus,
    pub output_drain_status: ExecOutputDrainStatus,
    pub truncated_stdout_bytes: i64,
    pub truncated_stderr_bytes: i64,
    pub audit_id: Option<String>,
    pub now: DateTime<Utc>,
}

/// Result of [`ExecJobsDao::complete_attempt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompleteAttemptResult {
    /// `true` iff `exec_job_runs` matched `WHERE active_attempt_id = $attempt_id`.
    /// `false` proves a stale older attempt was rejected from overwriting a newer rerun.
    pub applied_to_run: bool,
    pub run_id: Uuid,
    pub job_id: Uuid,
    pub agent_id: ObjectId,
    pub derived_status: ExecRunStatus,
    pub job_finished: bool,
}

/// Affected attempt descriptor returned by [`ExecJobsDao::cancel_job`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelledAttemptInfo {
    pub run_id: Uuid,
    pub attempt_id: Uuid,
    pub agent_id: ObjectId,
    pub dispatch_channel: ExecDispatchChannel,
    pub previous_status: ExecRunStatus,
    pub was_started: bool,
}

/// Input to [`ExecJobsDao::prepare_rerun`].
#[derive(Debug, Clone)]
pub struct PrepareRerunInput {
    pub tenant_id: ObjectId,
    pub job_id: Uuid,
    pub caller_user_id: Option<ObjectId>,
    pub origin_agent_id: Option<ObjectId>,
    pub origin_proof_json: Option<serde_json::Value>,
    pub failed_only: bool,
    pub include_unknown: bool,
    pub force: bool,
    pub agent_ids: Vec<ObjectId>,
    pub dispatch_channels: BTreeMap<ObjectId, ExecDispatchChannel>,
    pub fresh_secret_params: BTreeMap<String, String>,
    pub secret_ttl_ms: Option<u64>,
    pub now: DateTime<Utc>,
}

/// Result of [`ExecJobsDao::prepare_rerun`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareRerunResult {
    pub detail: ExecJobDetail,
    pub new_attempts: Vec<ExecJobAttemptRow>,
    pub skipped_unconfirmed_agent_ids: Vec<ObjectId>,
}

/// Summary of pruning expired entries from `exec_dispatch_dedup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrunedExecDedupSummary {
    pub deleted_rows: u64,
    pub new_cutoff_unix_ms: u64,
}

/// PostgreSQL DAO for unified durable fleet exec orchestration.
#[derive(Clone)]
pub struct ExecJobsDao {
    db: Database,
}

impl ExecJobsDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub fn db(&self) -> &Database {
        &self.db
    }

    // ────────────────────────────────────────────────────────────────────────
    // Typed Snippets CRUD
    // ────────────────────────────────────────────────────────────────────────

    pub async fn create_snippet(
        &self,
        tenant_id: ObjectId,
        owner_user_id: ObjectId,
        input: &UpsertSnippetInput,
    ) -> Result<ExecSnippetRow, ExecJobsError> {
        validate_snippet_input(input)?;
        let snippet_id = Uuid::new_v4();
        let now = Utc::now();
        let args_json = serde_json::to_value(&input.args)
            .map_err(|e| ExecJobsError::InvalidInput(format!("args json: {e}")))?;
        let params_schema_json = serde_json::to_value(&input.params_schema)
            .map_err(|e| ExecJobsError::InvalidInput(format!("params_schema json: {e}")))?;
        let tags_json = serde_json::to_value(&input.tags)
            .map_err(|e| ExecJobsError::InvalidInput(format!("tags json: {e}")))?;
        let default_targets_json = if input.default_targets.is_null() {
            serde_json::json!({})
        } else {
            input.default_targets.clone()
        };

        let row = sqlx::query(
            "INSERT INTO exec_snippets ( \
                snippet_id, tenant_id, owner_user_id, name, snippet_version, category, \
                description, execution_mode, program, args_json, shell, script, \
                params_schema_json, default_targets_json, tags_json, os_filter, \
                created_at, updated_at \
             ) VALUES ( \
                $1, $2, $3, $4, 1, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $16 \
             ) RETURNING *",
        )
        .bind(snippet_id)
        .bind(tenant_id)
        .bind(owner_user_id)
        .bind(input.name.trim())
        .bind(input.category.trim())
        .bind(input.description.trim())
        .bind(input.execution_mode.as_str())
        .bind(input.program.trim())
        .bind(args_json)
        .bind(input.shell.trim())
        .bind(&input.script)
        .bind(params_schema_json)
        .bind(default_targets_json)
        .bind(tags_json)
        .bind(input.os_filter.trim())
        .bind(now)
        .fetch_one(self.db.pool())
        .await
        .map_err(|e| {
            if let sqlx::Error::Database(db_err) = &e
                && db_err.code().as_deref() == Some("23505")
            {
                return ExecJobsError::Conflict(format!(
                    "snippet {:?} already exists in this tenant",
                    input.name.trim()
                ));
            }
            ExecJobsError::Dao(map_pg_err(e))
        })?;

        row_to_snippet(&row)
    }

    pub async fn get_snippet(
        &self,
        tenant_id: ObjectId,
        snippet_id: Uuid,
    ) -> Result<ExecSnippetRow, ExecJobsError> {
        let row = sqlx::query(
            "SELECT * FROM exec_snippets WHERE tenant_id = $1 AND snippet_id = $2",
        )
        .bind(tenant_id)
        .bind(snippet_id)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?
        .ok_or(ExecJobsError::NotFound)?;

        row_to_snippet(&row)
    }

    pub async fn get_snippet_by_name(
        &self,
        tenant_id: ObjectId,
        name: &str,
    ) -> Result<ExecSnippetRow, ExecJobsError> {
        let row =
            sqlx::query("SELECT * FROM exec_snippets WHERE tenant_id = $1 AND name = $2")
                .bind(tenant_id)
                .bind(name.trim())
                .fetch_optional(self.db.pool())
                .await
                .map_err(map_pg_err)?
                .ok_or(ExecJobsError::NotFound)?;

        row_to_snippet(&row)
    }

    pub async fn list_snippets(
        &self,
        tenant_id: ObjectId,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<ExecSnippetRow>, ExecJobsError> {
        let rows = sqlx::query(
            "SELECT * FROM exec_snippets \
             WHERE tenant_id = $1 \
             ORDER BY updated_at DESC, snippet_id DESC \
             LIMIT $2 OFFSET $3",
        )
        .bind(tenant_id)
        .bind(limit.clamp(1, 500))
        .bind(offset.max(0))
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        rows.iter().map(row_to_snippet).collect()
    }

    pub async fn update_snippet(
        &self,
        tenant_id: ObjectId,
        snippet_id: Uuid,
        input: &UpsertSnippetInput,
    ) -> Result<ExecSnippetRow, ExecJobsError> {
        validate_snippet_input(input)?;
        let now = Utc::now();
        let args_json = serde_json::to_value(&input.args)
            .map_err(|e| ExecJobsError::InvalidInput(format!("args json: {e}")))?;
        let params_schema_json = serde_json::to_value(&input.params_schema)
            .map_err(|e| ExecJobsError::InvalidInput(format!("params_schema json: {e}")))?;
        let tags_json = serde_json::to_value(&input.tags)
            .map_err(|e| ExecJobsError::InvalidInput(format!("tags json: {e}")))?;
        let default_targets_json = if input.default_targets.is_null() {
            serde_json::json!({})
        } else {
            input.default_targets.clone()
        };

        let row = sqlx::query(
            "UPDATE exec_snippets \
             SET name = $3, \
                 snippet_version = snippet_version + 1, \
                 category = $4, \
                 description = $5, \
                 execution_mode = $6, \
                 program = $7, \
                 args_json = $8, \
                 shell = $9, \
                 script = $10, \
                 params_schema_json = $11, \
                 default_targets_json = $12, \
                 tags_json = $13, \
                 os_filter = $14, \
                 updated_at = $15 \
             WHERE tenant_id = $1 AND snippet_id = $2 \
             RETURNING *",
        )
        .bind(tenant_id)
        .bind(snippet_id)
        .bind(input.name.trim())
        .bind(input.category.trim())
        .bind(input.description.trim())
        .bind(input.execution_mode.as_str())
        .bind(input.program.trim())
        .bind(args_json)
        .bind(input.shell.trim())
        .bind(&input.script)
        .bind(params_schema_json)
        .bind(default_targets_json)
        .bind(tags_json)
        .bind(input.os_filter.trim())
        .bind(now)
        .fetch_optional(self.db.pool())
        .await
        .map_err(|e| {
            if let sqlx::Error::Database(db_err) = &e
                && db_err.code().as_deref() == Some("23505")
            {
                return ExecJobsError::Conflict(format!(
                    "snippet {:?} already exists in this tenant",
                    input.name.trim()
                ));
            }
            ExecJobsError::Dao(map_pg_err(e))
        })?
        .ok_or(ExecJobsError::NotFound)?;

        row_to_snippet(&row)
    }

    pub async fn delete_snippet(
        &self,
        tenant_id: ObjectId,
        snippet_id: Uuid,
    ) -> Result<bool, ExecJobsError> {
        let res = sqlx::query(
            "DELETE FROM exec_snippets WHERE tenant_id = $1 AND snippet_id = $2",
        )
        .bind(tenant_id)
        .bind(snippet_id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }

    // ────────────────────────────────────────────────────────────────────────
    // Atomic Dispatch Dedup Cutoff & Transactional Outbox Job Creation
    // ────────────────────────────────────────────────────────────────────────

    /// Lock and read `dedup_evicted_cutoff_unix_ms` for `tenant_id`.
    async fn lock_dedup_cutoff(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: ObjectId,
    ) -> Result<u64, ExecJobsError> {
        sqlx::query(
            "INSERT INTO exec_dispatch_dedup_state (tenant_id, dedup_evicted_cutoff_unix_ms) \
             VALUES ($1, 0) ON CONFLICT (tenant_id) DO NOTHING",
        )
        .bind(tenant_id)
        .execute(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        let cutoff: i64 = sqlx::query_scalar(
            "SELECT dedup_evicted_cutoff_unix_ms \
             FROM exec_dispatch_dedup_state \
             WHERE tenant_id = $1 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        Ok(u64::try_from(cutoff).unwrap_or(0))
    }

    /// Prune expired rows from `exec_dispatch_dedup` and atomically advance
    /// `dedup_evicted_cutoff_unix_ms` inside the exact same PG transaction.
    pub async fn prune_dispatch_dedup(
        &self,
        tenant_id: ObjectId,
        now_ms: u64,
    ) -> Result<PrunedExecDedupSummary, ExecJobsError> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let current_cutoff = Self::lock_dedup_cutoff(&mut tx, tenant_id).await?;
        let now_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);

        let evicted_issued: Vec<i64> = sqlx::query_scalar(
            "DELETE FROM exec_dispatch_dedup \
             WHERE tenant_id = $1 AND expires_at_unix_ms < $2 \
             RETURNING issued_at_unix_ms",
        )
        .bind(tenant_id)
        .bind(now_i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let deleted_rows = evicted_issued.len() as u64;
        let max_evicted = evicted_issued
            .into_iter()
            .filter_map(|v| u64::try_from(v).ok())
            .max()
            .unwrap_or(0);
        let new_cutoff = current_cutoff.max(max_evicted);

        if new_cutoff > current_cutoff {
            sqlx::query(
                "UPDATE exec_dispatch_dedup_state \
                 SET dedup_evicted_cutoff_unix_ms = $2, updated_at = now() \
                 WHERE tenant_id = $1",
            )
            .bind(tenant_id)
            .bind(i64::try_from(new_cutoff).unwrap_or(i64::MAX))
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        }

        tx.commit().await.map_err(map_pg_err)?;
        Ok(PrunedExecDedupSummary {
            deleted_rows,
            new_cutoff_unix_ms: new_cutoff,
        })
    }

    /// Persist a frozen fleet exec job, all target runs, all initial outbox
    /// attempt rows, optional AES-256-GCM encrypted `exec_attempt_secrets`, and
    /// dispatch idempotency record atomically BEFORE any RPC/claim dispatch.
    pub async fn create_job_with_outbox(
        &self,
        input: &CreateJobInput,
        cipher: &ExecSecretCipher,
    ) -> Result<CreateJobOutcome, ExecJobsError> {
        if input.runs.is_empty() {
            return Err(ExecJobsError::InvalidInput(
                "at least one target agent is required".into(),
            ));
        }
        let requires_secrets = !input.secret_params.is_empty();
        let now_ms = u64::try_from(input.now.timestamp_millis()).unwrap_or(0);
        let max_ttl_ms = if requires_secrets {
            MAX_TTL_SECRET_EXEC_MS
        } else {
            MAX_TTL_LONG_MS
        };

        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let cutoff = Self::lock_dedup_cutoff(&mut tx, input.tenant_id).await?;

        // 1. Validate clock skew, class TTL, expiry, and inclusive cutoff (`<=`).
        validate_dispatch_window(
            input.issued_at_unix_ms,
            input.expires_at_unix_ms,
            now_ms,
            cutoff,
            max_ttl_ms,
        )?;

        // 2. Check existing dedup ledger entry for `(tenant_id, request_id)`.
        let existing_dedup = sqlx::query(
            "SELECT request_digest, job_id \
             FROM exec_dispatch_dedup \
             WHERE tenant_id = $1 AND request_id = $2",
        )
        .bind(input.tenant_id)
        .bind(input.request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        if let Some(row) = existing_dedup {
            let stored_digest: Vec<u8> = row.try_get("request_digest").map_err(map_pg_err)?;
            let existing_job_id: Uuid = row.try_get("job_id").map_err(map_pg_err)?;
            tx.commit().await.map_err(map_pg_err)?;
            if stored_digest.as_slice() != input.request_digest.as_slice() {
                return Err(ExecJobsError::Conflict(format!(
                    "request_id {} reused with different payload digest",
                    input.request_id
                )));
            }
            let detail = self.get_job_detail(input.tenant_id, existing_job_id).await?;
            return Ok(CreateJobOutcome::Replayed(detail));
        }

        // 3. Insert frozen `exec_jobs` row (persisting durable `has_guest_target`
        //    so deleted or purged guest targets can never fail open on audit reads).
        let job_id = Uuid::new_v4();
        let frozen_ids: Vec<String> = input.runs.iter().map(|r| r.agent_id.to_hex()).collect();
        let frozen_ids_json = serde_json::to_value(&frozen_ids)
            .map_err(|e| ExecJobsError::InvalidInput(format!("frozen target ids: {e}")))?;
        let run_agent_ids: Vec<ObjectId> = input.runs.iter().map(|r| r.agent_id).collect();
        let has_guest_target: bool = sqlx::query_scalar(
            "SELECT EXISTS( \
                SELECT 1 FROM agents \
                WHERE tenant_id = $1 AND id = ANY($2::text[]) AND is_guest = TRUE \
             )",
        )
        .bind(input.tenant_id)
        .bind(&run_agent_ids)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let all_terminal = input.runs.iter().all(|r| r.initial_status.is_terminal());
        let finished_at = all_terminal.then_some(input.now);

        sqlx::query(
            "INSERT INTO exec_jobs ( \
                job_id, tenant_id, created_by_user_id, request_id, request_digest, \
                issued_at_unix_ms, expires_at_unix_ms, target_selector, \
                frozen_target_agent_ids_json, snippet_id, snippet_version, \
                execution_mode, command_display, frozen_spec_json, public_params_json, \
                shell, timeout_secs, parallelism, fail_fast, has_guest_target, created_at, finished_at \
             ) VALUES ( \
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, \
                $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22 \
             )",
        )
        .bind(job_id)
        .bind(input.tenant_id)
        .bind(input.created_by_user_id)
        .bind(input.request_id)
        .bind(input.request_digest.as_slice())
        .bind(i64::try_from(input.issued_at_unix_ms).unwrap_or(i64::MAX))
        .bind(i64::try_from(input.expires_at_unix_ms).unwrap_or(i64::MAX))
        .bind(&input.target_selector)
        .bind(frozen_ids_json)
        .bind(input.snippet_id)
        .bind(input.snippet_version)
        .bind(input.execution_mode.as_str())
        .bind(&input.command_display)
        .bind(&input.frozen_spec_json)
        .bind(&input.public_params_json)
        .bind(&input.shell)
        .bind(input.timeout_secs.max(1))
        .bind(input.parallelism.max(1))
        .bind(input.fail_fast)
        .bind(has_guest_target)
        .bind(input.now)
        .bind(finished_at)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        // Compute bounded redelivery / secret expiry deadline.
        let req_expires_at = DateTime::<Utc>::from_timestamp_millis(
            i64::try_from(input.expires_at_unix_ms).unwrap_or(i64::MAX),
        )
        .unwrap_or(input.now + Duration::hours(24));
        let secret_ttl_ms = input
            .secret_ttl_ms
            .unwrap_or(DEFAULT_SECRET_TTL_MS)
            .min(MAX_TTL_SECRET_EXEC_MS);
        let secret_expires_at =
            (input.now + Duration::milliseconds(i64::try_from(secret_ttl_ms).unwrap_or(900_000)))
                .min(req_expires_at);
        let attempt_redelivery_expires_at = if requires_secrets {
            req_expires_at.min(secret_expires_at)
        } else {
            req_expires_at
        };

        // 4. Insert `exec_job_runs`, transactional outbox `exec_job_attempts`,
        //    and optional AES-256-GCM encrypted `exec_attempt_secrets`.
        for seed in &input.runs {
            let run_id = Uuid::new_v4();
            let attempt_id = Uuid::new_v4();

            sqlx::query(
                "INSERT INTO exec_job_runs ( \
                    run_id, job_id, tenant_id, agent_id, agent_name, active_attempt_id, \
                    status, cancel_requested_at, created_at, updated_at \
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, NULL, $8, $8)",
            )
            .bind(run_id)
            .bind(job_id)
            .bind(input.tenant_id)
            .bind(seed.agent_id)
            .bind(&seed.agent_name)
            .bind(attempt_id)
            .bind(seed.initial_status.as_str())
            .bind(input.now)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;

            sqlx::query(
                "INSERT INTO exec_job_attempts ( \
                    attempt_id, run_id, job_id, tenant_id, agent_id, attempt_no, \
                    dispatch_channel, requires_secrets, redelivery_expires_at, \
                    process_outcome, containment_status, output_drain_status, \
                    truncated_stdout_bytes, truncated_stderr_bytes, cancel_tombstone, \
                    caller_user_id, origin_agent_id, origin_proof_json, created_at \
                 ) VALUES ( \
                    $1, $2, $3, $4, $5, 1, $6, $7, $8, \
                    'pending', 'pending', 'pending', 0, 0, FALSE, $9, $10, $11, $12 \
                 )",
            )
            .bind(attempt_id)
            .bind(run_id)
            .bind(job_id)
            .bind(input.tenant_id)
            .bind(seed.agent_id)
            .bind(seed.dispatch_channel.as_str())
            .bind(requires_secrets)
            .bind(attempt_redelivery_expires_at)
            .bind(input.created_by_user_id)
            .bind(input.origin_agent_id)
            .bind(&input.origin_proof_json)
            .bind(input.now)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;

            if requires_secrets {
                let (ciphertext, nonce, key_id) =
                    cipher.encrypt_params(input.tenant_id, attempt_id, &input.secret_params)?;
                sqlx::query(
                    "INSERT INTO exec_attempt_secrets ( \
                        attempt_id, tenant_id, ciphertext, nonce, key_id, expires_at, \
                        consumed_or_zeroized \
                     ) VALUES ($1, $2, $3, $4, $5, $6, FALSE)",
                )
                .bind(attempt_id)
                .bind(input.tenant_id)
                .bind(ciphertext)
                .bind(nonce)
                .bind(key_id)
                .bind(secret_expires_at)
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;
            }
        }

        // 5. Record dispatch idempotency entry atomically in the same transaction.
        sqlx::query(
            "INSERT INTO exec_dispatch_dedup ( \
                tenant_id, request_id, request_digest, issued_at_unix_ms, \
                expires_at_unix_ms, job_id, response_json, created_at \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(input.tenant_id)
        .bind(input.request_id)
        .bind(input.request_digest.as_slice())
        .bind(i64::try_from(input.issued_at_unix_ms).unwrap_or(i64::MAX))
        .bind(i64::try_from(input.expires_at_unix_ms).unwrap_or(i64::MAX))
        .bind(job_id)
        .bind(serde_json::json!({ "job_id": job_id }))
        .bind(input.now)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        tx.commit().await.map_err(map_pg_err)?;

        let detail = self.get_job_detail(input.tenant_id, job_id).await?;
        Ok(CreateJobOutcome::Created(detail))
    }

    // ────────────────────────────────────────────────────────────────────────
    // Read Queries (Derived Counts Only — Never Competing Manual Counters)
    // ────────────────────────────────────────────────────────────────────────

    pub async fn get_job_detail(
        &self,
        tenant_id: ObjectId,
        job_id: Uuid,
    ) -> Result<ExecJobDetail, ExecJobsError> {
        let job_row =
            sqlx::query("SELECT * FROM exec_jobs WHERE tenant_id = $1 AND job_id = $2")
                .bind(tenant_id)
                .bind(job_id)
                .fetch_optional(self.db.pool())
                .await
                .map_err(map_pg_err)?
                .ok_or(ExecJobsError::NotFound)?;
        let job = row_to_job(&job_row)?;

        let run_rows = sqlx::query(
            "SELECT * FROM exec_job_runs \
             WHERE tenant_id = $1 AND job_id = $2 \
             ORDER BY created_at ASC, run_id ASC",
        )
        .bind(tenant_id)
        .bind(job_id)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        let runs: Vec<ExecJobRunRow> = run_rows.iter().map(row_to_run).collect::<Result<_, _>>()?;

        let attempt_rows = sqlx::query(
            "SELECT * FROM exec_job_attempts \
             WHERE tenant_id = $1 AND job_id = $2 \
             ORDER BY attempt_no ASC, created_at ASC",
        )
        .bind(tenant_id)
        .bind(job_id)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        let attempts: Vec<ExecJobAttemptRow> = attempt_rows
            .iter()
            .map(row_to_attempt)
            .collect::<Result<_, _>>()?;

        let counts = ExecJobCounts::from_runs(&runs);
        Ok(ExecJobDetail {
            job,
            counts,
            runs,
            attempts,
        })
    }

    pub async fn list_jobs(
        &self,
        tenant_id: ObjectId,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<ExecJobDetail>, ExecJobsError> {
        let rows = sqlx::query(
            "SELECT job_id FROM exec_jobs \
             WHERE tenant_id = $1 \
             ORDER BY created_at DESC, job_id DESC \
             LIMIT $2 OFFSET $3",
        )
        .bind(tenant_id)
        .bind(limit.clamp(1, 200))
        .bind(offset.max(0))
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let job_id: Uuid = row.try_get("job_id").map_err(map_pg_err)?;
            out.push(self.get_job_detail(tenant_id, job_id).await?);
        }
        Ok(out)
    }

    pub async fn find_attempt(
        &self,
        tenant_id: ObjectId,
        attempt_id: Uuid,
    ) -> Result<Option<ExecJobAttemptRow>, ExecJobsError> {
        let row = sqlx::query(
            "SELECT * FROM exec_job_attempts WHERE tenant_id = $1 AND attempt_id = $2",
        )
        .bind(tenant_id)
        .bind(attempt_id)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        row.as_ref().map(row_to_attempt).transpose()
    }

    // ────────────────────────────────────────────────────────────────────────
    // Unified Pre-Dispatch / Pre-Claim Gate (Online RPC & Windows SYSTEM Claim)
    // ────────────────────────────────────────────────────────────────────────

    /// Atomically verify cancel tombstone and short-lived encrypted secret
    /// availability BEFORE spawning on EITHER online RPC dispatch OR Windows
    /// SYSTEM claim!
    ///
    /// - If `cancel_tombstone` is set -> transitions attempt to
    ///   `cancelled_before_start` and run to `cancelled` (`WHERE active_attempt_id = $attempt_id`).
    /// - If `requires_secrets` and secret is missing, already zeroized, or
    ///   expired -> refuses to spawn, atomically transitions attempt + run to
    ///   `secret_expired`, and zeroizes the secret row!
    /// - Otherwise returns decrypted transient secrets and advances run state
    ///   conditionally (`dispatching` or `running`).
    pub async fn prepare_attempt_for_dispatch(
        &self,
        tenant_id: ObjectId,
        attempt_id: Uuid,
        cipher: &ExecSecretCipher,
        mark_started: bool,
        now: DateTime<Utc>,
    ) -> Result<AttemptDispatchGate, ExecJobsError> {
        self.prepare_attempt_for_dispatch_with_lease(
            tenant_id,
            attempt_id,
            cipher,
            None,
            mark_started,
            now,
        )
        .await
    }

    /// Lease-fenced variant of [`Self::prepare_attempt_for_dispatch`]: when
    /// `expected_lease_owner` is `Some(owner)`, strictly verifies under the
    /// canonical `exec_jobs -> exec_job_runs -> exec_job_attempts` lock hierarchy
    /// that the run is still `dispatching`, unfinished, owned by `owner`, and
    /// `lease_expires_at > now` (Board B #3).
    pub async fn prepare_attempt_for_dispatch_with_lease(
        &self,
        tenant_id: ObjectId,
        attempt_id: Uuid,
        cipher: &ExecSecretCipher,
        expected_lease_owner: Option<&str>,
        mark_started: bool,
        now: DateTime<Utc>,
    ) -> Result<AttemptDispatchGate, ExecJobsError> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;

        // Canonical lock hierarchy: lock parent `exec_jobs` row first so
        // concurrent finalize/cancel/rerun transactions never observe MVCC
        // write-skew on `exec_jobs.finished_at` or invert row lock order.
        let ids_pg = sqlx::query(
            "SELECT job_id, run_id FROM exec_job_attempts \
             WHERE tenant_id = $1 AND attempt_id = $2",
        )
        .bind(tenant_id)
        .bind(attempt_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?
        .ok_or(ExecJobsError::NotFound)?;
        let job_id: Uuid = ids_pg.try_get("job_id").map_err(map_pg_err)?;
        let run_id: Uuid = ids_pg.try_get("run_id").map_err(map_pg_err)?;

        let job_pg = sqlx::query(
            "SELECT * FROM exec_jobs WHERE tenant_id = $1 AND job_id = $2 FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(job_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let run_pg = sqlx::query(
            "SELECT * FROM exec_job_runs \
             WHERE tenant_id = $1 AND run_id = $2 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(run_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        let run = row_to_run(&run_pg)?;

        let attempt_pg = sqlx::query(
            "SELECT * FROM exec_job_attempts \
             WHERE tenant_id = $1 AND attempt_id = $2 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(attempt_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?
        .ok_or(ExecJobsError::NotFound)?;
        let attempt = row_to_attempt(&attempt_pg)?;

        if run.active_attempt_id != attempt_id {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(AttemptDispatchGate::Superseded);
        }

        // Board B #3: Evaluate live post-lock PostgreSQL `clock_timestamp()`
        // AFTER acquiring `FOR UPDATE` row locks on `exec_jobs`, `exec_job_runs`,
        // and `exec_job_attempts` so a stale caller-captured `now` can NEVER
        // admit an expired lease after waiting on DB locks!
        let db_now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;

        if let Some(expected_owner) = expected_lease_owner {
            let lease_valid = attempt.finished_at.is_none()
                && run.status == ExecRunStatus::Dispatching
                && attempt.lease_owner.as_deref() == Some(expected_owner)
                && attempt.lease_expires_at.is_some_and(|exp| exp > db_now);
            if !lease_valid {
                tx.commit().await.map_err(map_pg_err)?;
                return Ok(AttemptDispatchGate::LeaseLost);
            }
        }

        // 1. Offline cancel tombstone gate: NEVER spawn a tombstoned attempt!
        if attempt.cancel_tombstone {
            let updated_attempt_pg = sqlx::query(
                "UPDATE exec_job_attempts \
                 SET process_outcome = 'cancelled_before_start', \
                     containment_status = 'confirmed_clean', \
                     output_drain_status = 'complete', \
                     finished_at = COALESCE(finished_at, $3) \
                 WHERE tenant_id = $1 AND attempt_id = $2 \
                 RETURNING *",
            )
            .bind(tenant_id)
            .bind(attempt_id)
            .bind(db_now)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;

            let updated_run_pg = sqlx::query(
                "UPDATE exec_job_runs \
                 SET status = 'cancelled', updated_at = $3 \
                 WHERE run_id = $1 AND active_attempt_id = $2 \
                 RETURNING *",
            )
            .bind(run.run_id)
            .bind(attempt_id)
            .bind(db_now)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;

            Self::zeroize_secret_tx(&mut tx, tenant_id, attempt_id).await?;
            Self::refresh_job_finished_tx(&mut tx, tenant_id, attempt.job_id, db_now).await?;
            tx.commit().await.map_err(map_pg_err)?;

            return Ok(AttemptDispatchGate::CancelledBeforeStart {
                run: row_to_run(&updated_run_pg)?,
                attempt: row_to_attempt(&updated_attempt_pg)?,
            });
        }

        // 2. Short-lived encrypted secret gate across BOTH online & Windows claim paths!
        let decrypted_secrets = if attempt.requires_secrets {
            let secret_row = sqlx::query(
                "SELECT ciphertext, nonce, key_id, expires_at, consumed_or_zeroized \
                 FROM exec_attempt_secrets \
                 WHERE tenant_id = $1 AND attempt_id = $2 \
                 FOR UPDATE",
            )
            .bind(tenant_id)
            .bind(attempt_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_pg_err)?;

            let secret_db_now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(&mut *tx)
                .await
                .map_err(map_pg_err)?;
            let secret_eval_now = secret_db_now.max(now);

            let secret_available = match &secret_row {
                Some(row) => {
                    let expires_at: DateTime<Utc> =
                        row.try_get("expires_at").map_err(map_pg_err)?;
                    let consumed_or_zeroized: bool =
                        row.try_get("consumed_or_zeroized").map_err(map_pg_err)?;
                    let ciphertext: Vec<u8> = row.try_get("ciphertext").map_err(map_pg_err)?;
                    !consumed_or_zeroized
                        && !ciphertext.is_empty()
                        && expires_at > secret_eval_now
                        && attempt.redelivery_expires_at > secret_eval_now
                }
                None => false,
            };

            if !secret_available {
                let updated_attempt_pg = sqlx::query(
                    "UPDATE exec_job_attempts \
                     SET process_outcome = 'secret_expired', \
                         containment_status = 'confirmed_clean', \
                         output_drain_status = 'complete', \
                         finished_at = COALESCE(finished_at, $3) \
                     WHERE tenant_id = $1 AND attempt_id = $2 \
                     RETURNING *",
                )
                .bind(tenant_id)
                .bind(attempt_id)
                .bind(secret_eval_now)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_pg_err)?;

                let updated_run_pg = sqlx::query(
                    "UPDATE exec_job_runs \
                     SET status = 'secret_expired', updated_at = $3 \
                     WHERE run_id = $1 AND active_attempt_id = $2 \
                     RETURNING *",
                )
                .bind(run.run_id)
                .bind(attempt_id)
                .bind(secret_eval_now)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_pg_err)?;

                Self::zeroize_secret_tx(&mut tx, tenant_id, attempt_id).await?;
                Self::refresh_job_finished_tx(&mut tx, tenant_id, attempt.job_id, secret_eval_now)
                    .await?;
                tx.commit().await.map_err(map_pg_err)?;

                return Ok(AttemptDispatchGate::SecretExpired {
                    run: row_to_run(&updated_run_pg)?,
                    attempt: row_to_attempt(&updated_attempt_pg)?,
                });
            }

            let row = secret_row.expect("checked available");
            let ciphertext: Vec<u8> = row.try_get("ciphertext").map_err(map_pg_err)?;
            let nonce: Vec<u8> = row.try_get("nonce").map_err(map_pg_err)?;
            let key_id: String = row.try_get("key_id").map_err(map_pg_err)?;
            cipher.decrypt_params(tenant_id, attempt_id, &key_id, &nonce, &ciphertext)?
        } else {
            DecryptedSecretParams::default()
        };

        // 3. Advance state conditionally (`WHERE active_attempt_id = $attempt_id`).
        let next_status = if mark_started {
            ExecRunStatus::Running
        } else {
            ExecRunStatus::Dispatching
        };
        let updated_attempt_pg = if mark_started {
            sqlx::query(
                "UPDATE exec_job_attempts \
                 SET started_at = COALESCE(started_at, $3) \
                 WHERE tenant_id = $1 AND attempt_id = $2 \
                 RETURNING *",
            )
            .bind(tenant_id)
            .bind(attempt_id)
            .bind(db_now)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?
        } else {
            attempt_pg
        };

        let updated_run_pg = sqlx::query(
            "UPDATE exec_job_runs \
             SET status = $3, updated_at = $4 \
             WHERE run_id = $1 AND active_attempt_id = $2 \
             RETURNING *",
        )
        .bind(run.run_id)
        .bind(attempt_id)
        .bind(next_status.as_str())
        .bind(db_now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        tx.commit().await.map_err(map_pg_err)?;

        Ok(AttemptDispatchGate::Ready {
            job: row_to_job(&job_pg)?,
            run: row_to_run(&updated_run_pg)?,
            attempt: row_to_attempt(&updated_attempt_pg)?,
            secrets: decrypted_secrets,
        })
    }

    /// Conditionally mark a run `running` (`WHERE active_attempt_id = $attempt_id`)
    /// fenced by lease ownership & live post-lock PostgreSQL `clock_timestamp()`
    /// expiry (Board B #3) following canonical lock order:
    /// `exec_jobs` -> `exec_job_runs` -> `exec_job_attempts`.
    ///
    /// Returns `Ok(true)` ONLY when the caller exclusively owns the valid unexpired
    /// lease (or when `expected_lease_owner` is `None` and the attempt is unleased)
    /// and the run transitioned cleanly into `running`.
    pub async fn mark_run_running(
        &self,
        tenant_id: ObjectId,
        run_id: Uuid,
        attempt_id: Uuid,
        expected_lease_owner: Option<&str>,
        _now: DateTime<Utc>,
    ) -> Result<bool, ExecJobsError> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let job_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT job_id FROM exec_job_runs WHERE tenant_id = $1 AND run_id = $2",
        )
        .bind(tenant_id)
        .bind(run_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        let Some(jid) = job_id else {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(false);
        };
        Self::lock_job_tx(&mut tx, tenant_id, jid).await?;

        // Lock child `exec_job_runs` BEFORE `exec_job_attempts` (canonical lock order).
        let run_pg = sqlx::query(
            "SELECT active_attempt_id, status FROM exec_job_runs \
             WHERE tenant_id = $1 AND run_id = $2 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(run_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        let Some(run_pg) = run_pg else {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(false);
        };
        let active_aid: Uuid = run_pg.try_get("active_attempt_id").map_err(map_pg_err)?;
        let run_status: String = run_pg.try_get("status").map_err(map_pg_err)?;
        let valid_status = match expected_lease_owner {
            Some(_) => run_status == "dispatching",
            None => matches!(run_status.as_str(), "queued" | "dispatching"),
        };
        if active_aid != attempt_id || !valid_status {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(false);
        }

        // Lock `exec_job_attempts` explicitly before evaluating `clock_timestamp()`
        // so live wall-clock expiry is strictly checked AFTER all lock waits.
        let locked_att = sqlx::query_scalar::<_, Uuid>(
            "SELECT attempt_id FROM exec_job_attempts \
             WHERE tenant_id = $1 AND attempt_id = $2 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(attempt_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        if locked_att.is_none() {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(false);
        }

        // Fence on attempt ownership, live PG `clock_timestamp()` lease expiry,
        // unfinished, and non-tombstoned state.
        let att_res = if let Some(owner) = expected_lease_owner {
            sqlx::query(
                "UPDATE exec_job_attempts \
                 SET started_at = COALESCE(started_at, clock_timestamp()) \
                 WHERE tenant_id = $1 AND attempt_id = $2 \
                   AND finished_at IS NULL \
                   AND NOT cancel_tombstone \
                   AND lease_owner = $3 \
                   AND lease_expires_at > clock_timestamp()",
            )
            .bind(tenant_id)
            .bind(attempt_id)
            .bind(owner)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?
        } else {
            sqlx::query(
                "UPDATE exec_job_attempts \
                 SET started_at = COALESCE(started_at, clock_timestamp()) \
                 WHERE tenant_id = $1 AND attempt_id = $2 \
                   AND finished_at IS NULL \
                   AND NOT cancel_tombstone \
                   AND lease_owner IS NULL",
            )
            .bind(tenant_id)
            .bind(attempt_id)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?
        };

        if att_res.rows_affected() == 0 {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(false);
        }

        let res = sqlx::query(
            "UPDATE exec_job_runs \
             SET status = 'running', updated_at = clock_timestamp() \
             WHERE tenant_id = $1 AND run_id = $2 AND active_attempt_id = $3 \
               AND status IN ('queued', 'dispatching')",
        )
        .bind(tenant_id)
        .bind(run_id)
        .bind(attempt_id)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        tx.commit().await.map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Conditionally mark a run `unreachable` (offline target kept explicitly visible),
    /// fenced by lease ownership & live post-lock PostgreSQL `clock_timestamp()` TTL
    /// when `expected_lease_owner` is `Some`.
    pub async fn mark_run_unreachable(
        &self,
        tenant_id: ObjectId,
        run_id: Uuid,
        attempt_id: Uuid,
        expected_lease_owner: Option<&str>,
        _now: DateTime<Utc>,
    ) -> Result<bool, ExecJobsError> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let job_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT job_id FROM exec_job_runs WHERE tenant_id = $1 AND run_id = $2",
        )
        .bind(tenant_id)
        .bind(run_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        let Some(jid) = job_id else {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(false);
        };
        Self::lock_job_tx(&mut tx, tenant_id, jid).await?;

        let run_pg = sqlx::query(
            "SELECT active_attempt_id, status FROM exec_job_runs \
             WHERE tenant_id = $1 AND run_id = $2 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(run_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        let Some(run_pg) = run_pg else {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(false);
        };
        let active_aid: Uuid = run_pg.try_get("active_attempt_id").map_err(map_pg_err)?;
        let run_status: String = run_pg.try_get("status").map_err(map_pg_err)?;
        let valid_status = match expected_lease_owner {
            Some(_) => run_status == "dispatching",
            None => matches!(run_status.as_str(), "queued" | "dispatching"),
        };
        if active_aid != attempt_id || !valid_status {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(false);
        }

        let locked_att = sqlx::query_scalar::<_, Uuid>(
            "SELECT attempt_id FROM exec_job_attempts \
             WHERE tenant_id = $1 AND attempt_id = $2 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(attempt_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        if locked_att.is_none() {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(false);
        }

        let att_res = if let Some(owner) = expected_lease_owner {
            sqlx::query(
                "UPDATE exec_job_attempts \
                 SET lease_owner = NULL, lease_expires_at = NULL \
                 WHERE tenant_id = $1 AND attempt_id = $2 \
                   AND finished_at IS NULL \
                   AND NOT cancel_tombstone \
                   AND lease_owner = $3 \
                   AND lease_expires_at > clock_timestamp()",
            )
            .bind(tenant_id)
            .bind(attempt_id)
            .bind(owner)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?
        } else {
            sqlx::query(
                "SELECT 1 FROM exec_job_attempts \
                 WHERE tenant_id = $1 AND attempt_id = $2 \
                   AND finished_at IS NULL \
                   AND NOT cancel_tombstone \
                   AND lease_owner IS NULL",
            )
            .bind(tenant_id)
            .bind(attempt_id)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?
        };
        if att_res.rows_affected() == 0 {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(false);
        }

        let db_now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;

        let updated: Option<Uuid> = sqlx::query_scalar(
            "UPDATE exec_job_runs \
             SET status = 'unreachable', updated_at = $4 \
             WHERE tenant_id = $1 AND run_id = $2 AND active_attempt_id = $3 \
             RETURNING job_id",
        )
        .bind(tenant_id)
        .bind(run_id)
        .bind(attempt_id)
        .bind(db_now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        if updated.is_some() {
            Self::refresh_job_finished_tx(&mut tx, tenant_id, jid, db_now).await?;
        }
        tx.commit().await.map_err(map_pg_err)?;
        Ok(updated.is_some())
    }

    /// Conditionally mark a run `skipped` (e.g., `fail_fast` triggered before dispatch),
    /// fenced by lease ownership & live post-lock PostgreSQL `clock_timestamp()` TTL
    /// when `expected_lease_owner` is `Some`.
    pub async fn mark_run_skipped(
        &self,
        tenant_id: ObjectId,
        run_id: Uuid,
        attempt_id: Uuid,
        expected_lease_owner: Option<&str>,
        _now: DateTime<Utc>,
    ) -> Result<bool, ExecJobsError> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let job_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT job_id FROM exec_job_runs WHERE tenant_id = $1 AND run_id = $2",
        )
        .bind(tenant_id)
        .bind(run_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        let Some(jid) = job_id else {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(false);
        };
        Self::lock_job_tx(&mut tx, tenant_id, jid).await?;

        let run_pg = sqlx::query(
            "SELECT active_attempt_id, status FROM exec_job_runs \
             WHERE tenant_id = $1 AND run_id = $2 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(run_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        let Some(run_pg) = run_pg else {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(false);
        };
        let active_aid: Uuid = run_pg.try_get("active_attempt_id").map_err(map_pg_err)?;
        let run_status: String = run_pg.try_get("status").map_err(map_pg_err)?;
        let valid_status = match expected_lease_owner {
            Some(_) => run_status == "dispatching",
            None => matches!(run_status.as_str(), "queued" | "dispatching"),
        };
        if active_aid != attempt_id || !valid_status {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(false);
        }

        let locked_att = sqlx::query_scalar::<_, Uuid>(
            "SELECT attempt_id FROM exec_job_attempts \
             WHERE tenant_id = $1 AND attempt_id = $2 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(attempt_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        if locked_att.is_none() {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(false);
        }

        let att_res = if let Some(owner) = expected_lease_owner {
            sqlx::query(
                "UPDATE exec_job_attempts \
                 SET process_outcome = 'cancelled_before_start', \
                     containment_status = 'confirmed_clean', \
                     output_drain_status = 'complete', \
                     lease_owner = NULL, \
                     lease_expires_at = NULL, \
                     finished_at = COALESCE(finished_at, clock_timestamp()) \
                 WHERE tenant_id = $1 AND attempt_id = $2 \
                   AND finished_at IS NULL \
                   AND lease_owner = $3 \
                   AND lease_expires_at > clock_timestamp()",
            )
            .bind(tenant_id)
            .bind(attempt_id)
            .bind(owner)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?
        } else {
            sqlx::query(
                "UPDATE exec_job_attempts \
                 SET process_outcome = 'cancelled_before_start', \
                     containment_status = 'confirmed_clean', \
                     output_drain_status = 'complete', \
                     finished_at = COALESCE(finished_at, clock_timestamp()) \
                 WHERE tenant_id = $1 AND attempt_id = $2 \
                   AND finished_at IS NULL \
                   AND lease_owner IS NULL",
            )
            .bind(tenant_id)
            .bind(attempt_id)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?
        };
        if att_res.rows_affected() == 0 {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(false);
        }

        let db_now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;

        let updated: Option<Uuid> = sqlx::query_scalar(
            "UPDATE exec_job_runs \
             SET status = 'skipped', updated_at = $4 \
             WHERE tenant_id = $1 AND run_id = $2 AND active_attempt_id = $3 \
             RETURNING job_id",
        )
        .bind(tenant_id)
        .bind(run_id)
        .bind(attempt_id)
        .bind(db_now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        if updated.is_some() {
            Self::zeroize_secret_tx(&mut tx, tenant_id, attempt_id).await?;
            Self::refresh_job_finished_tx(&mut tx, tenant_id, jid, db_now).await?;
        }
        tx.commit().await.map_err(map_pg_err)?;
        Ok(updated.is_some())
    }

    // ────────────────────────────────────────────────────────────────────────
    // Tagged Output Chunks (Independent Monotonic Offsets Per Stream)
    // ────────────────────────────────────────────────────────────────────────

    /// Persist a tagged output chunk (`stdout` or `stderr`) with bounded capture
    /// cap per attempt. Returns `(stored_bytes, dropped_bytes)`.
    pub async fn append_output_chunk(
        &self,
        attempt_id: Uuid,
        stream: ExecStreamKind,
        stream_offset: i64,
        data: &[u8],
        capture_cap_bytes: i64,
    ) -> Result<(usize, usize), ExecJobsError> {
        if data.is_empty() {
            return Ok((0, 0));
        }
        let cap = capture_cap_bytes.max(1024);
        let existing_bytes: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(octet_length(data)), 0)::bigint \
             FROM exec_attempt_output_chunks \
             WHERE attempt_id = $1",
        )
        .bind(attempt_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let remaining = usize::try_from((cap - existing_bytes).max(0)).unwrap_or(0);
        if remaining == 0 {
            return Ok((0, data.len()));
        }
        let take = data.len().min(remaining);
        let dropped = data.len() - take;

        sqlx::query(
            "INSERT INTO exec_attempt_output_chunks (attempt_id, stream, stream_offset, data) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (attempt_id, stream, stream_offset) DO NOTHING",
        )
        .bind(attempt_id)
        .bind(stream.as_str())
        .bind(stream_offset.max(0))
        .bind(&data[..take])
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok((take, dropped))
    }

    pub async fn list_attempt_output_chunks(
        &self,
        attempt_id: Uuid,
    ) -> Result<Vec<ExecAttemptOutputChunkRow>, ExecJobsError> {
        let rows = sqlx::query(
            "SELECT attempt_id, stream, stream_offset, data, created_at \
             FROM exec_attempt_output_chunks \
             WHERE attempt_id = $1 \
             ORDER BY created_at ASC, stream ASC, stream_offset ASC",
        )
        .bind(attempt_id)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        rows.iter().map(row_to_chunk).collect()
    }

    // ────────────────────────────────────────────────────────────────────────
    // Conditional Attempt Completion (`WHERE active_attempt_id = $attempt_id`)
    // ────────────────────────────────────────────────────────────────────────

    /// Settle one attempt and conditionally update its parent run ONLY when
    /// `exec_job_runs.active_attempt_id = $attempt_id`. Immediately zeroizes
    /// any `exec_attempt_secrets` row for `attempt_id`.
    ///
    /// Precedence rule (`Board B #4`):
    /// - A genuine authoritative terminal outcome (`exit_code` / `exited` /
    ///   `timed_out` / `killed` / `cancelled_before_start` / `secret_expired`)
    ///   for `attempt_id` cleanly supersedes a prior synthetic reconciliation
    ///   `unknown` outcome (`process_outcome = 'unknown'`), atomically recomputing
    ///   parent run status and `exec_jobs` derived counts under the canonical
    ///   `exec_jobs -> exec_job_runs -> exec_job_attempts` lock order.
    /// - Conversely, a synthetic `unknown` or late duplicate NEVER overwrites an
    ///   already-settled authoritative terminal outcome.
    pub async fn complete_attempt(
        &self,
        input: &CompleteAttemptInput,
    ) -> Result<CompleteAttemptResult, ExecJobsError> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;

        let ids_pg = sqlx::query(
            "SELECT run_id, job_id, agent_id FROM exec_job_attempts \
             WHERE tenant_id = $1 AND attempt_id = $2",
        )
        .bind(input.tenant_id)
        .bind(input.attempt_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?
        .ok_or(ExecJobsError::NotFound)?;

        let run_id: Uuid = ids_pg.try_get("run_id").map_err(map_pg_err)?;
        let job_id: Uuid = ids_pg.try_get("job_id").map_err(map_pg_err)?;
        let agent_id: ObjectId = ids_pg.try_get("agent_id").map_err(map_pg_err)?;

        // Canonical lock hierarchy: lock `exec_jobs` -> `exec_job_runs` ->
        // `exec_job_attempts` so concurrent attempt completions and reconciliation
        // never deadlock or miss recomputing derived counts / `finished_at`.
        Self::lock_job_tx(&mut tx, input.tenant_id, job_id).await?;

        let run_pg = sqlx::query(
            "SELECT active_attempt_id, status FROM exec_job_runs \
             WHERE tenant_id = $1 AND run_id = $2 \
             FOR UPDATE",
        )
        .bind(input.tenant_id)
        .bind(run_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        let active_attempt_id: Uuid = run_pg.try_get("active_attempt_id").map_err(map_pg_err)?;
        let current_run_status_raw: String = run_pg.try_get("status").map_err(map_pg_err)?;
        let current_run_status =
            ExecRunStatus::parse(&current_run_status_raw).unwrap_or(ExecRunStatus::Unknown);

        let existing_att = sqlx::query(
            "SELECT process_outcome, exit_code, finished_at \
             FROM exec_job_attempts \
             WHERE tenant_id = $1 AND attempt_id = $2 \
             FOR UPDATE",
        )
        .bind(input.tenant_id)
        .bind(input.attempt_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        let existing_outcome_raw: String =
            existing_att.try_get("process_outcome").map_err(map_pg_err)?;
        let existing_outcome =
            ExecProcessOutcome::parse(&existing_outcome_raw).unwrap_or(ExecProcessOutcome::Unknown);
        let existing_exit_code: Option<i32> =
            existing_att.try_get("exit_code").map_err(map_pg_err)?;
        let existing_finished_at: Option<DateTime<Utc>> =
            existing_att.try_get("finished_at").map_err(map_pg_err)?;

        // Never persist a terminal attempt with `process_outcome = 'pending'`
        // (which `derive_run_status` would map to `running` alongside `finished_at`!).
        let effective_outcome = match input.process_outcome {
            ExecProcessOutcome::Pending => {
                if input.exit_code.is_some() {
                    ExecProcessOutcome::Exited
                } else {
                    ExecProcessOutcome::Unknown
                }
            }
            other => other,
        };
        let incoming_authoritative =
            is_authoritative_terminal_outcome(effective_outcome, input.exit_code);
        let existing_is_synthetic_unknown = existing_finished_at.is_some()
            && existing_outcome == ExecProcessOutcome::Unknown
            && existing_exit_code.is_none();

        // If already settled with a non-unknown authoritative outcome (or incoming
        // is also non-authoritative `unknown`), preserve the authoritative result
        // without clobbering it!
        if existing_finished_at.is_some()
            && !(existing_is_synthetic_unknown && incoming_authoritative)
        {
            let job_finished =
                Self::refresh_job_finished_tx(&mut tx, input.tenant_id, job_id, input.now).await?;
            tx.commit().await.map_err(map_pg_err)?;
            let preserved_status = if active_attempt_id == input.attempt_id {
                current_run_status
            } else {
                derive_run_status(existing_outcome, existing_exit_code)
            };
            return Ok(CompleteAttemptResult {
                applied_to_run: active_attempt_id == input.attempt_id,
                run_id,
                job_id,
                agent_id,
                derived_status: preserved_status,
                job_finished,
            });
        }

        let derived_status = derive_run_status(effective_outcome, input.exit_code);

        // Conditional guard: a delayed result from an older attempt can NEVER
        // overwrite a newer rerun attempt!
        let run_res = sqlx::query(
            "UPDATE exec_job_runs \
             SET status = $3, updated_at = $4 \
             WHERE run_id = $1 AND active_attempt_id = $2",
        )
        .bind(run_id)
        .bind(input.attempt_id)
        .bind(derived_status.as_str())
        .bind(input.now)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let applied_to_run = run_res.rows_affected() > 0;

        sqlx::query(
            "UPDATE exec_job_attempts \
             SET process_outcome = $3, \
                 exit_code = $4, \
                 containment_status = $5, \
                 output_drain_status = $6, \
                 truncated_stdout_bytes = $7, \
                 truncated_stderr_bytes = $8, \
                 audit_id = COALESCE($9, audit_id), \
                 lease_owner = NULL, \
                 lease_expires_at = NULL, \
                 finished_at = COALESCE(finished_at, $10) \
             WHERE tenant_id = $1 AND attempt_id = $2",
        )
        .bind(input.tenant_id)
        .bind(input.attempt_id)
        .bind(effective_outcome.as_str())
        .bind(input.exit_code)
        .bind(input.containment_status.as_str())
        .bind(input.output_drain_status.as_str())
        .bind(input.truncated_stdout_bytes.max(0))
        .bind(input.truncated_stderr_bytes.max(0))
        .bind(input.audit_id.as_deref())
        .bind(input.now)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        // Immediately zeroize encrypted secret envelope upon terminal completion.
        Self::zeroize_secret_tx(&mut tx, input.tenant_id, input.attempt_id).await?;
        let job_finished =
            Self::refresh_job_finished_tx(&mut tx, input.tenant_id, job_id, input.now).await?;

        tx.commit().await.map_err(map_pg_err)?;

        Ok(CompleteAttemptResult {
            applied_to_run,
            run_id,
            job_id,
            agent_id,
            derived_status,
            job_finished,
        })
    }

    // ────────────────────────────────────────────────────────────────────────
    // Offline Cancel Tombstones & Active Run Cancellation
    // ────────────────────────────────────────────────────────────────────────

    /// Persist `cancel_tombstone = TRUE` in PostgreSQL immediately for all
    /// matching non-terminal (or unreachable/queued) runs of `job_id`.
    ///
    /// - Unstarted/offline attempts receive `cancel_tombstone = TRUE` immediately
    ///   so any delayed dispatch or Windows SYSTEM claim is blocked and resolves
    ///   to `cancelled_before_start`.
    /// - Active `running` runs transition to `cancel_requested` (NEVER silently
    ///   `cancelled` until node containment confirmation arrives!).
    pub async fn cancel_job(
        &self,
        tenant_id: ObjectId,
        job_id: Uuid,
        agent_ids_filter: &[ObjectId],
        now: DateTime<Utc>,
    ) -> Result<Vec<CancelledAttemptInfo>, ExecJobsError> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;

        // Verify job exists in tenant and lock parent job row first (canonical
        // lock order: `exec_jobs` -> `exec_job_runs` -> `exec_job_attempts`).
        let locked: Option<Uuid> = sqlx::query_scalar(
            "SELECT job_id FROM exec_jobs WHERE tenant_id = $1 AND job_id = $2 FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(job_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        if locked.is_none() {
            return Err(ExecJobsError::NotFound);
        }

        let rows = sqlx::query(
            "SELECT r.run_id, r.agent_id, r.active_attempt_id, r.status, \
                    a.dispatch_channel, a.started_at, a.process_outcome \
             FROM exec_job_runs r \
             JOIN exec_job_attempts a ON a.attempt_id = r.active_attempt_id \
             WHERE r.tenant_id = $1 AND r.job_id = $2 \
             ORDER BY r.run_id ASC \
             FOR UPDATE OF r, a",
        )
        .bind(tenant_id)
        .bind(job_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let mut affected = Vec::new();
        for row in rows {
            let run_id: Uuid = row.try_get("run_id").map_err(map_pg_err)?;
            let agent_id: ObjectId = row.try_get("agent_id").map_err(map_pg_err)?;
            if !agent_ids_filter.is_empty() && !agent_ids_filter.contains(&agent_id) {
                continue;
            }
            let attempt_id: Uuid = row.try_get("active_attempt_id").map_err(map_pg_err)?;
            let status_raw: String = row.try_get("status").map_err(map_pg_err)?;
            let status = ExecRunStatus::parse(&status_raw).unwrap_or(ExecRunStatus::Unknown);
            let channel_raw: String = row.try_get("dispatch_channel").map_err(map_pg_err)?;
            let dispatch_channel =
                ExecDispatchChannel::parse(&channel_raw).unwrap_or(ExecDispatchChannel::OnlineRpc);
            let started_at: Option<DateTime<Utc>> = row.try_get("started_at").map_err(map_pg_err)?;
            let outcome_raw: String = row.try_get("process_outcome").map_err(map_pg_err)?;
            let outcome =
                ExecProcessOutcome::parse(&outcome_raw).unwrap_or(ExecProcessOutcome::Pending);

            // Allow tombstoning active runs AND unstarted/unreachable runs so
            // delayed dispatch or outbox redelivery can never spawn them.
            let cancellable = matches!(
                status,
                ExecRunStatus::Queued
                    | ExecRunStatus::Dispatching
                    | ExecRunStatus::Running
                    | ExecRunStatus::CancelRequested
                    | ExecRunStatus::Unreachable
            ) && outcome == ExecProcessOutcome::Pending;

            if !cancellable {
                continue;
            }

            sqlx::query(
                "UPDATE exec_job_runs \
                 SET status = 'cancel_requested', \
                     cancel_requested_at = COALESCE(cancel_requested_at, $3), \
                     updated_at = $3 \
                 WHERE run_id = $1 AND active_attempt_id = $2",
            )
            .bind(run_id)
            .bind(attempt_id)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;

            sqlx::query(
                "UPDATE exec_job_attempts \
                 SET cancel_tombstone = TRUE \
                 WHERE tenant_id = $1 AND attempt_id = $2",
            )
            .bind(tenant_id)
            .bind(attempt_id)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;

            affected.push(CancelledAttemptInfo {
                run_id,
                attempt_id,
                agent_id,
                dispatch_channel,
                previous_status: status,
                was_started: started_at.is_some() || status == ExecRunStatus::Running,
            });
        }

        tx.commit().await.map_err(map_pg_err)?;
        Ok(affected)
    }

    // ────────────────────────────────────────────────────────────────────────
    // Safe Rerun (Preserves Prior Attempt History & Enforces Containment Gate)
    // ────────────────────────────────────────────────────────────────────────

    /// Prepare safe rerun attempts for `job_id`, creating fresh `attempt_id`s
    /// with `attempt_no + 1` while preserving all prior `exec_job_attempts`.
    ///
    /// Safety gates:
    /// 1. Refuses to rerun `timed_out` or `unknown` runs whose latest attempt has
    ///    `containment_status != confirmed_clean` unless `include_unknown || force`.
    /// 2. Refuses secret-bearing reruns without fresh `secret_params` when prior
    ///    secrets are expired/zeroized.
    pub async fn prepare_rerun(
        &self,
        input: &PrepareRerunInput,
        cipher: &ExecSecretCipher,
    ) -> Result<PrepareRerunResult, ExecJobsError> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;

        let job_pg = sqlx::query(
            "SELECT * FROM exec_jobs WHERE tenant_id = $1 AND job_id = $2 FOR UPDATE",
        )
        .bind(input.tenant_id)
        .bind(input.job_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?
        .ok_or(ExecJobsError::NotFound)?;
        let job = row_to_job(&job_pg)?;

        // Identify required secret param names from `public_params_json` (`{"$secret_ref":"<name>"}`).
        let required_secret_names = extract_secret_ref_names(&job.public_params_json);
        let requires_secrets = !required_secret_names.is_empty();

        let rows = sqlx::query(
            "SELECT r.run_id, r.agent_id, r.active_attempt_id, r.status, \
                    a.attempt_no, a.dispatch_channel, a.process_outcome, \
                    a.containment_status, a.requires_secrets \
             FROM exec_job_runs r \
             JOIN exec_job_attempts a ON a.attempt_id = r.active_attempt_id \
             WHERE r.tenant_id = $1 AND r.job_id = $2 \
             ORDER BY r.run_id ASC \
             FOR UPDATE OF r, a",
        )
        .bind(input.tenant_id)
        .bind(input.job_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let explicit_subset = !input.agent_ids.is_empty();
        let mut candidates = Vec::new();
        let mut blocked_unconfirmed = Vec::new();
        let mut skipped_unconfirmed_ids = Vec::new();

        for row in rows {
            let run_id: Uuid = row.try_get("run_id").map_err(map_pg_err)?;
            let agent_id: ObjectId = row.try_get("agent_id").map_err(map_pg_err)?;
            let prev_attempt_id: Uuid = row.try_get("active_attempt_id").map_err(map_pg_err)?;
            let status = ExecRunStatus::parse(&row.try_get::<String, _>("status").map_err(map_pg_err)?)
                .unwrap_or(ExecRunStatus::Unknown);
            let prev_attempt_no: i32 = row.try_get("attempt_no").map_err(map_pg_err)?;
            let prev_channel = ExecDispatchChannel::parse(
                &row.try_get::<String, _>("dispatch_channel").map_err(map_pg_err)?,
            )
            .unwrap_or(ExecDispatchChannel::OnlineRpc);
            let prev_outcome = ExecProcessOutcome::parse(
                &row.try_get::<String, _>("process_outcome").map_err(map_pg_err)?,
            )
            .unwrap_or(ExecProcessOutcome::Unknown);
            let prev_containment = ExecContainmentStatus::parse(
                &row.try_get::<String, _>("containment_status").map_err(map_pg_err)?,
            )
            .unwrap_or(ExecContainmentStatus::Unconfirmed);
            let prev_requires_secrets: bool =
                row.try_get("requires_secrets").map_err(map_pg_err)?;

            if explicit_subset && !input.agent_ids.contains(&agent_id) {
                continue;
            }
            // Never overlap a replacement attempt on top of a still-active non-terminal
            // attempt (`queued` / `dispatching` / `running` / `cancel_requested`), which
            // would orphan the in-flight execution and bypass job-wide `parallelism`.
            if !status.is_terminal() {
                if !input.failed_only || explicit_subset {
                    return Err(ExecJobsError::InvalidInput(format!(
                        "cannot rerun target {} while attempt {} is still active ({}); cancel it first",
                        agent_id.to_hex(),
                        prev_attempt_id,
                        status.as_str()
                    )));
                }
                continue;
            }
            if input.failed_only
                && !matches!(
                    status,
                    ExecRunStatus::Failed
                        | ExecRunStatus::TimedOut
                        | ExecRunStatus::Unknown
                        | ExecRunStatus::Unreachable
                        | ExecRunStatus::Cancelled
                        | ExecRunStatus::SecretExpired
                )
            {
                continue;
            }

            // Containment safety gate: refuse rerunning timed_out / unknown runs
            // whose containment_status != confirmed_clean unless explicitly opted in.
            let is_uncertain = matches!(
                status,
                ExecRunStatus::TimedOut | ExecRunStatus::Unknown
            ) || matches!(
                prev_outcome,
                ExecProcessOutcome::TimedOut | ExecProcessOutcome::Unknown
            );
            let unconfirmed_containment =
                prev_containment != ExecContainmentStatus::ConfirmedClean;

            if is_uncertain && unconfirmed_containment && !input.include_unknown && !input.force {
                blocked_unconfirmed.push(agent_id.to_hex());
                skipped_unconfirmed_ids.push(agent_id);
                continue;
            }

            candidates.push((
                run_id,
                agent_id,
                prev_attempt_id,
                prev_attempt_no,
                prev_channel,
                prev_requires_secrets || requires_secrets,
            ));
        }

        // If explicit targets were blocked OR every eligible run was blocked by
        // the unconfirmed-containment gate, fail loudly with 409!
        if !blocked_unconfirmed.is_empty() && (explicit_subset || candidates.is_empty()) {
            return Err(ExecJobsError::UnsafeRerunRequiresConfirmation {
                agent_ids: blocked_unconfirmed,
            });
        }

        if candidates.is_empty() {
            return Err(ExecJobsError::InvalidInput(
                "no eligible runs to rerun".into(),
            ));
        }

        // Secret gate: if any rerun candidate requires secrets, verify either fresh
        // secrets were supplied covering all required names, OR a non-expired
        // secret still exists (otherwise reject with FreshSecretsRequired!).
        let any_requires_secrets = candidates.iter().any(|c| c.5);
        if any_requires_secrets {
            let missing: Vec<String> = required_secret_names
                .iter()
                .filter(|name| {
                    input
                        .fresh_secret_params
                        .get(*name)
                        .is_none_or(|v| v.is_empty())
                })
                .cloned()
                .collect();
            if !missing.is_empty() || input.fresh_secret_params.is_empty() {
                // Check whether all candidates still have an unexpired unzeroized secret;
                // once terminal or TTL-expired, fresh secrets MUST be provided!
                let mut all_live = true;
                for (_, _, prev_attempt_id, _, _, req_sec) in &candidates {
                    if !*req_sec {
                        continue;
                    }
                    let live: bool = sqlx::query_scalar(
                        "SELECT EXISTS( \
                            SELECT 1 FROM exec_attempt_secrets \
                            WHERE tenant_id = $1 AND attempt_id = $2 \
                              AND NOT consumed_or_zeroized \
                              AND expires_at > $3 \
                              AND octet_length(ciphertext) > 0 \
                         )",
                    )
                    .bind(input.tenant_id)
                    .bind(*prev_attempt_id)
                    .bind(input.now)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(map_pg_err)?;
                    if !live {
                        all_live = false;
                        break;
                    }
                }
                if !all_live || !missing.is_empty() {
                    let missing_list = if missing.is_empty() {
                        vec!["secret_params".to_string()]
                    } else {
                        missing
                    };
                    return Err(ExecJobsError::FreshSecretsRequired {
                        missing: missing_list,
                    });
                }
            }
        }

        let secret_ttl_ms = input
            .secret_ttl_ms
            .unwrap_or(DEFAULT_SECRET_TTL_MS)
            .min(MAX_TTL_SECRET_EXEC_MS);
        let secret_expires_at =
            input.now + Duration::milliseconds(i64::try_from(secret_ttl_ms).unwrap_or(900_000));
        let normal_expires_at = input.now + Duration::hours(24);

        let mut new_attempts = Vec::with_capacity(candidates.len());

        for (run_id, agent_id, _, prev_attempt_no, prev_channel, req_secrets) in candidates {
            let new_attempt_id = Uuid::new_v4();
            let next_no = prev_attempt_no + 1;
            let channel = input
                .dispatch_channels
                .get(&agent_id)
                .copied()
                .unwrap_or(prev_channel);
            let redelivery_expires_at = if req_secrets {
                secret_expires_at
            } else {
                normal_expires_at
            };

            let attempt_pg = sqlx::query(
                "INSERT INTO exec_job_attempts ( \
                    attempt_id, run_id, job_id, tenant_id, agent_id, attempt_no, \
                    dispatch_channel, requires_secrets, redelivery_expires_at, \
                    process_outcome, containment_status, output_drain_status, \
                    truncated_stdout_bytes, truncated_stderr_bytes, cancel_tombstone, \
                    caller_user_id, origin_agent_id, origin_proof_json, created_at \
                 ) VALUES ( \
                    $1, $2, $3, $4, $5, $6, $7, $8, $9, \
                    'pending', 'pending', 'pending', 0, 0, FALSE, $10, $11, $12, $13 \
                 ) RETURNING *",
            )
            .bind(new_attempt_id)
            .bind(run_id)
            .bind(input.job_id)
            .bind(input.tenant_id)
            .bind(agent_id)
            .bind(next_no)
            .bind(channel.as_str())
            .bind(req_secrets)
            .bind(redelivery_expires_at)
            .bind(input.caller_user_id)
            .bind(input.origin_agent_id)
            .bind(&input.origin_proof_json)
            .bind(input.now)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;

            if req_secrets {
                let (ciphertext, nonce, key_id) = cipher.encrypt_params(
                    input.tenant_id,
                    new_attempt_id,
                    &input.fresh_secret_params,
                )?;
                sqlx::query(
                    "INSERT INTO exec_attempt_secrets ( \
                        attempt_id, tenant_id, ciphertext, nonce, key_id, expires_at, \
                        consumed_or_zeroized \
                     ) VALUES ($1, $2, $3, $4, $5, $6, FALSE)",
                )
                .bind(new_attempt_id)
                .bind(input.tenant_id)
                .bind(ciphertext)
                .bind(nonce)
                .bind(key_id)
                .bind(secret_expires_at)
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;
            }

            sqlx::query(
                "UPDATE exec_job_runs \
                 SET active_attempt_id = $2, \
                     status = 'queued', \
                     cancel_requested_at = NULL, \
                     updated_at = $3 \
                 WHERE run_id = $1",
            )
            .bind(run_id)
            .bind(new_attempt_id)
            .bind(input.now)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;

            new_attempts.push(row_to_attempt(&attempt_pg)?);
        }

        sqlx::query(
            "UPDATE exec_jobs SET finished_at = NULL WHERE tenant_id = $1 AND job_id = $2",
        )
        .bind(input.tenant_id)
        .bind(input.job_id)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        tx.commit().await.map_err(map_pg_err)?;

        let detail = self.get_job_detail(input.tenant_id, input.job_id).await?;
        Ok(PrepareRerunResult {
            detail,
            new_attempts,
            skipped_unconfirmed_agent_ids: skipped_unconfirmed_ids,
        })
    }

    // ────────────────────────────────────────────────────────────────────────
    // Transactional Outbox Recovery & Conservative Interrupted Reconciliation
    // ────────────────────────────────────────────────────────────────────────

    /// Atomically claim a bounded batch of immediately runnable `queued` attempts
    /// from PostgreSQL's transactional outbox using the canonical lock order
    /// (`exec_jobs` -> `exec_job_runs` -> `exec_job_attempts`), enforcing job-wide
    /// `parallelism` AND `fail_fast` across ALL workers and batches.
    pub async fn claim_pending_outbox_attempts(
        &self,
        limit: i64,
        now: DateTime<Utc>,
    ) -> Result<Vec<(ExecJobRow, ExecJobRunRow, ExecJobAttemptRow)>, ExecJobsError> {
        let owner = format!("worker-{}", Uuid::new_v4());
        self.claim_pending_outbox_attempts_with_lease(limit, &owner, 60_000, now)
            .await
    }

    /// Atomically claim up to `limit` immediately runnable `queued` attempts
    /// across jobs, assigning renewable lease `(lease_owner, now + lease_ttl_ms)`
    /// on each claimed attempt:
    /// - Enforces `GREATEST(0, job.parallelism - currently_active_count)` per job
    ///   across ALL workers and batches so a >64-target `parallelism = 1` job can
    ///   NEVER execute two targets concurrently;
    /// - Enforces job-wide `fail_fast`: when `job.fail_fast == true` and any run
    ///   of that job has already failed (`failed`, `timed_out`, `unknown`,
    ///   `secret_expired`), refuses to claim further attempts and marks remaining
    ///   `queued` runs `skipped` (`process_outcome = 'cancelled_before_start'`);
    /// - Strictly preserves canonical lock order:
    ///   `exec_jobs (ORDER BY job_id FOR UPDATE SKIP LOCKED)` ->
    ///   `exec_job_runs (ORDER BY run_id FOR UPDATE)` ->
    ///   `exec_job_attempts (ORDER BY attempt_id FOR UPDATE)`.
    pub async fn claim_pending_outbox_attempts_with_lease(
        &self,
        limit: i64,
        lease_owner: &str,
        lease_ttl_ms: i64,
        _now: DateTime<Utc>,
    ) -> Result<Vec<(ExecJobRow, ExecJobRunRow, ExecJobAttemptRow)>, ExecJobsError> {
        let max_limit = usize::try_from(limit.clamp(1, 200)).unwrap_or(64);
        let effective_ttl_ms = lease_ttl_ms.max(5_000) as f64;

        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;

        // Step 1: Unlocked peek to discover candidate job IDs with queued attempts.
        let candidate_job_ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT r.job_id \
             FROM exec_job_runs r \
             JOIN exec_job_attempts a ON a.attempt_id = r.active_attempt_id \
             WHERE r.status = 'queued' \
               AND a.finished_at IS NULL \
             ORDER BY r.job_id ASC \
             LIMIT 128",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        if candidate_job_ids.is_empty() {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(Vec::new());
        }

        // Step 2: Lock parent `exec_jobs` rows FIRST in strict ascending `job_id` order.
        let locked_jobs = sqlx::query(
            "SELECT * FROM exec_jobs \
             WHERE job_id = ANY($1::uuid[]) \
             ORDER BY job_id ASC \
             FOR UPDATE SKIP LOCKED",
        )
        .bind(&candidate_job_ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let mut claimed = Vec::new();

        for job_pg in locked_jobs {
            let job = row_to_job(&job_pg)?;

            // Step 3: Lock child `exec_job_runs` in strict ascending `run_id` order.
            let run_rows = sqlx::query(
                "SELECT r.run_id, r.active_attempt_id, r.status, \
                        a.started_at, a.finished_at, a.lease_expires_at, \
                        a.created_at AS attempt_created_at \
                 FROM exec_job_runs r \
                 JOIN exec_job_attempts a ON a.attempt_id = r.active_attempt_id \
                 WHERE r.tenant_id = $1 AND r.job_id = $2 \
                 ORDER BY r.run_id ASC \
                 FOR UPDATE OF r",
            )
            .bind(job.tenant_id)
            .bind(job.job_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_pg_err)?;

            // Board B #3: Evaluate live post-lock PostgreSQL `clock_timestamp()`
            // AFTER locking `exec_jobs` and `exec_job_runs` so active lease checks
            // and new lease expiry timestamps share one authoritative DB clock.
            let db_now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(&mut *tx)
                .await
                .map_err(map_pg_err)?;

            let mut currently_active = 0usize;
            let mut has_failed = false;
            let mut queued_candidates: Vec<(DateTime<Utc>, Uuid, Uuid)> = Vec::new();

            for row in run_rows {
                let run_id: Uuid = row.try_get("run_id").map_err(map_pg_err)?;
                let attempt_id: Uuid = row.try_get("active_attempt_id").map_err(map_pg_err)?;
                let status_raw: String = row.try_get("status").map_err(map_pg_err)?;
                let started_at: Option<DateTime<Utc>> =
                    row.try_get("started_at").map_err(map_pg_err)?;
                let finished_at: Option<DateTime<Utc>> =
                    row.try_get("finished_at").map_err(map_pg_err)?;
                let existing_lease_exp: Option<DateTime<Utc>> =
                    row.try_get("lease_expires_at").map_err(map_pg_err)?;
                let attempt_created_at: DateTime<Utc> =
                    row.try_get("attempt_created_at").map_err(map_pg_err)?;

                match status_raw.as_str() {
                    "failed" | "timed_out" | "unknown" | "secret_expired" => {
                        has_failed = true;
                    }
                    "dispatching" | "running" | "cancel_requested" => {
                        if finished_at.is_none()
                            && (started_at.is_some()
                                || existing_lease_exp.is_none()
                                || existing_lease_exp > Some(db_now))
                        {
                            currently_active += 1;
                        }
                    }
                    "queued" if finished_at.is_none() => {
                        queued_candidates.push((attempt_created_at, attempt_id, run_id));
                    }
                    _ => {}
                }
            }

            if queued_candidates.is_empty() {
                continue;
            }

            // Job-wide `fail_fast`: if ANY run of this job already failed, skip all
            // remaining queued runs atomically instead of claiming new attempts!
            if job.fail_fast && has_failed {
                let mut skip_attempt_ids: Vec<Uuid> =
                    queued_candidates.iter().map(|(_, aid, _)| *aid).collect();
                skip_attempt_ids.sort();

                // Lock attempts in ascending `attempt_id` order after `exec_job_runs`.
                let _ = sqlx::query_scalar::<_, Uuid>(
                    "SELECT attempt_id FROM exec_job_attempts \
                     WHERE tenant_id = $1 AND attempt_id = ANY($2::uuid[]) \
                     ORDER BY attempt_id ASC \
                     FOR UPDATE",
                )
                .bind(job.tenant_id)
                .bind(&skip_attempt_ids)
                .fetch_all(&mut *tx)
                .await
                .map_err(map_pg_err)?;

                for (_, attempt_id, run_id) in &queued_candidates {
                    sqlx::query(
                        "UPDATE exec_job_runs \
                         SET status = 'skipped', updated_at = $3 \
                         WHERE tenant_id = $1 AND run_id = $2 AND active_attempt_id = $4 \
                           AND status = 'queued'",
                    )
                    .bind(job.tenant_id)
                    .bind(*run_id)
                    .bind(db_now)
                    .bind(*attempt_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_pg_err)?;

                    sqlx::query(
                        "UPDATE exec_job_attempts \
                         SET process_outcome = 'cancelled_before_start', \
                             containment_status = 'confirmed_clean', \
                             output_drain_status = 'complete', \
                             lease_owner = NULL, \
                             lease_expires_at = NULL, \
                             finished_at = COALESCE(finished_at, $3) \
                         WHERE tenant_id = $1 AND attempt_id = $2",
                    )
                    .bind(job.tenant_id)
                    .bind(*attempt_id)
                    .bind(db_now)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_pg_err)?;

                    Self::zeroize_secret_tx(&mut tx, job.tenant_id, *attempt_id).await?;
                }
                let _ = Self::refresh_job_finished_tx(&mut tx, job.tenant_id, job.job_id, db_now)
                    .await?;
                continue;
            }

            if claimed.len() >= max_limit {
                continue;
            }

            // Job-wide `parallelism`: claim ONLY up to `GREATEST(0, parallelism - currently_active)`.
            let job_capacity = usize::try_from(job.parallelism.max(1)).unwrap_or(1);
            let available_slots = job_capacity.saturating_sub(currently_active);
            let remaining_batch = max_limit.saturating_sub(claimed.len());
            let take = available_slots.min(remaining_batch).min(queued_candidates.len());
            if take == 0 {
                continue;
            }

            queued_candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let chosen = &queued_candidates[..take];

            // Lock chosen `exec_job_attempts` in strict ascending `attempt_id` order.
            let mut chosen_attempt_ids: Vec<Uuid> = chosen.iter().map(|(_, aid, _)| *aid).collect();
            chosen_attempt_ids.sort();
            let _ = sqlx::query_scalar::<_, Uuid>(
                "SELECT attempt_id FROM exec_job_attempts \
                 WHERE tenant_id = $1 AND attempt_id = ANY($2::uuid[]) \
                 ORDER BY attempt_id ASC \
                 FOR UPDATE",
            )
            .bind(job.tenant_id)
            .bind(&chosen_attempt_ids)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_pg_err)?;

            for (_, attempt_id, run_id) in chosen {
                let updated_run_pg = sqlx::query(
                    "UPDATE exec_job_runs \
                     SET status = 'dispatching', updated_at = clock_timestamp() \
                     WHERE tenant_id = $1 AND run_id = $2 AND active_attempt_id = $3 AND status = 'queued' \
                     RETURNING *",
                )
                .bind(job.tenant_id)
                .bind(*run_id)
                .bind(*attempt_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_pg_err)?;

                let Some(run_pg) = updated_run_pg else {
                    continue;
                };

                let attempt_pg = sqlx::query(
                    "UPDATE exec_job_attempts \
                     SET lease_owner = $3, \
                         lease_expires_at = clock_timestamp() + ($4 * interval '1 millisecond') \
                     WHERE tenant_id = $1 AND attempt_id = $2 \
                     RETURNING *",
                )
                .bind(job.tenant_id)
                .bind(*attempt_id)
                .bind(lease_owner)
                .bind(effective_ttl_ms)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_pg_err)?;

                claimed.push((job.clone(), row_to_run(&run_pg)?, row_to_attempt(&attempt_pg)?));
            }
        }

        tx.commit().await.map_err(map_pg_err)?;
        Ok(claimed)
    }

    /// Renew an active worker's ownership lease on an unfinished attempt so
    /// reconciliation never reclaims or double-claims a live running task.
    /// Strictly follows canonical lock order:
    /// `exec_jobs` -> `exec_job_runs` -> `exec_job_attempts`, and evaluates
    /// live post-lock PostgreSQL `clock_timestamp()` (Board B #3).
    pub async fn renew_attempt_lease(
        &self,
        tenant_id: ObjectId,
        attempt_id: Uuid,
        lease_owner: &str,
        extend_ms: i64,
        _now: DateTime<Utc>,
    ) -> Result<bool, ExecJobsError> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;

        let ids_pg = sqlx::query(
            "SELECT job_id, run_id FROM exec_job_attempts \
             WHERE tenant_id = $1 AND attempt_id = $2",
        )
        .bind(tenant_id)
        .bind(attempt_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        let Some(ids_pg) = ids_pg else {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(false);
        };
        let job_id: Uuid = ids_pg.try_get("job_id").map_err(map_pg_err)?;
        let run_id: Uuid = ids_pg.try_get("run_id").map_err(map_pg_err)?;

        // Canonical lock hierarchy: `exec_jobs` -> `exec_job_runs` -> `exec_job_attempts`.
        Self::lock_job_tx(&mut tx, tenant_id, job_id).await?;
        let _ = sqlx::query_scalar::<_, Uuid>(
            "SELECT run_id FROM exec_job_runs \
             WHERE tenant_id = $1 AND run_id = $2 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(run_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        let locked_att = sqlx::query_scalar::<_, Uuid>(
            "SELECT attempt_id FROM exec_job_attempts \
             WHERE tenant_id = $1 AND attempt_id = $2 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(attempt_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        if locked_att.is_none() {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(false);
        }

        let effective_extend_ms = extend_ms.max(5_000) as f64;
        // Unstarted claims (`started_at IS NULL`) whose lease already expired
        // against live post-lock PostgreSQL `clock_timestamp()` can NEVER be
        // resurrected (Board B #3), because `claim_pending_outbox_attempts_with_lease`
        // may already have admitted another target into the released parallelism slot.
        let att_res = sqlx::query(
            "UPDATE exec_job_attempts \
             SET lease_expires_at = clock_timestamp() + ($4 * interval '1 millisecond') \
             WHERE tenant_id = $1 AND attempt_id = $2 \
               AND finished_at IS NULL \
               AND lease_owner = $3 \
               AND (started_at IS NOT NULL OR lease_expires_at > clock_timestamp())",
        )
        .bind(tenant_id)
        .bind(attempt_id)
        .bind(lease_owner)
        .bind(effective_extend_ms)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        if att_res.rows_affected() > 0 {
            sqlx::query(
                "UPDATE exec_job_runs \
                 SET updated_at = clock_timestamp() \
                 WHERE tenant_id = $1 AND run_id = $2 AND active_attempt_id = $3 \
                   AND status IN ('dispatching', 'running', 'cancel_requested')",
            )
            .bind(tenant_id)
            .bind(run_id)
            .bind(attempt_id)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        }

        tx.commit().await.map_err(map_pg_err)?;
        Ok(att_res.rows_affected() > 0)
    }

    /// Conservatively reconcile interrupted or stalled attempts across restarts:
    /// - Strictly preserves canonical lock hierarchy (`exec_jobs ORDER BY job_id FOR UPDATE SKIP LOCKED`
    ///   -> `exec_job_runs ORDER BY run_id FOR UPDATE` -> `exec_job_attempts ORDER BY attempt_id FOR UPDATE`)
    ///   so concurrent terminal completions NEVER deadlock against reconciliation;
    /// - Respects unexpired worker leases (`lease_expires_at > now`) so live tasks renewing
    ///   their heartbeat lease are NEVER double-claimed or prematurely settled;
    /// - Stale `dispatching` runs with `started_at IS NULL`:
    ///   - if `cancel_tombstone` -> `cancelled_before_start`;
    ///   - else if `redelivery_expires_at <= now` -> explicit `unknown` (`unconfirmed`);
    ///   - else -> return to `queued` (clearing lease) for idempotent worker pickup.
    /// - Stale `running` / `cancel_requested` runs past `started_at + timeout_secs + grace`
    ///   (or interrupted `dispatching` with `started_at IS NOT NULL`):
    ///   - NEVER blindly auto-replayed! Settled conservatively to explicit `unknown`
    ///     (`ExecContainmentStatus::Unconfirmed`) and secret envelopes zeroized.
    pub async fn reconcile_interrupted_attempts(
        &self,
        dispatch_stale_before: DateTime<Utc>,
        running_grace_secs: i64,
        now: DateTime<Utc>,
    ) -> Result<(u64, u64), ExecJobsError> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;

        // Step 1: Unlocked peek to discover candidate job IDs with active unfinished runs.
        let candidate_job_ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT r.job_id \
             FROM exec_job_runs r \
             JOIN exec_job_attempts a ON a.attempt_id = r.active_attempt_id \
             WHERE a.finished_at IS NULL \
               AND r.status IN ('dispatching', 'running', 'cancel_requested') \
             ORDER BY r.job_id ASC",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        if candidate_job_ids.is_empty() {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok((0, 0));
        }

        // Step 2: Lock parent `exec_jobs` FIRST in strict ascending `job_id` order.
        let locked_jobs = sqlx::query(
            "SELECT job_id, tenant_id, timeout_secs \
             FROM exec_jobs \
             WHERE job_id = ANY($1::uuid[]) \
             ORDER BY job_id ASC \
             FOR UPDATE SKIP LOCKED",
        )
        .bind(&candidate_job_ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let mut requeued = 0u64;
        let mut settled_terminal = 0u64;

        for job_row in locked_jobs {
            let job_id: Uuid = job_row.try_get("job_id").map_err(map_pg_err)?;
            let tenant_id: ObjectId = job_row.try_get("tenant_id").map_err(map_pg_err)?;
            let timeout_secs: i32 = job_row.try_get("timeout_secs").map_err(map_pg_err)?;

            // Step 3: Lock child `exec_job_runs` in strict ascending `run_id` order.
            let run_rows = sqlx::query(
                "SELECT run_id, active_attempt_id, status, updated_at \
                 FROM exec_job_runs \
                 WHERE tenant_id = $1 AND job_id = $2 \
                   AND status IN ('dispatching', 'running', 'cancel_requested') \
                 ORDER BY run_id ASC \
                 FOR UPDATE",
            )
            .bind(tenant_id)
            .bind(job_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_pg_err)?;

            if run_rows.is_empty() {
                continue;
            }

            // Step 4: Lock active `exec_job_attempts` in strict ascending `attempt_id` order.
            let mut attempt_ids: Vec<Uuid> = run_rows
                .iter()
                .filter_map(|r| r.try_get::<Uuid, _>("active_attempt_id").ok())
                .collect();
            attempt_ids.sort();
            attempt_ids.dedup();

            let attempt_rows = sqlx::query(
                "SELECT attempt_id, started_at, finished_at, cancel_tombstone, \
                        redelivery_expires_at, lease_expires_at \
                 FROM exec_job_attempts \
                 WHERE tenant_id = $1 AND attempt_id = ANY($2::uuid[]) \
                 ORDER BY attempt_id ASC \
                 FOR UPDATE",
            )
            .bind(tenant_id)
            .bind(&attempt_ids)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_pg_err)?;

            let mut attempts_by_id: BTreeMap<
                Uuid,
                (
                    Option<DateTime<Utc>>,
                    Option<DateTime<Utc>>,
                    bool,
                    DateTime<Utc>,
                    Option<DateTime<Utc>>,
                ),
            > = BTreeMap::new();
            for arow in attempt_rows {
                let aid: Uuid = arow.try_get("attempt_id").map_err(map_pg_err)?;
                let started_at: Option<DateTime<Utc>> =
                    arow.try_get("started_at").map_err(map_pg_err)?;
                let finished_at: Option<DateTime<Utc>> =
                    arow.try_get("finished_at").map_err(map_pg_err)?;
                let cancel_tombstone: bool =
                    arow.try_get("cancel_tombstone").map_err(map_pg_err)?;
                let redelivery_expires_at: DateTime<Utc> =
                    arow.try_get("redelivery_expires_at").map_err(map_pg_err)?;
                let lease_expires_at: Option<DateTime<Utc>> =
                    arow.try_get("lease_expires_at").map_err(map_pg_err)?;
                attempts_by_id.insert(
                    aid,
                    (
                        started_at,
                        finished_at,
                        cancel_tombstone,
                        redelivery_expires_at,
                        lease_expires_at,
                    ),
                );
            }

            let mut job_touched = false;

            for rrow in run_rows {
                let run_id: Uuid = rrow.try_get("run_id").map_err(map_pg_err)?;
                let attempt_id: Uuid = rrow.try_get("active_attempt_id").map_err(map_pg_err)?;
                let status_raw: String = rrow.try_get("status").map_err(map_pg_err)?;
                let updated_at: DateTime<Utc> = rrow.try_get("updated_at").map_err(map_pg_err)?;

                let Some((
                    started_at,
                    finished_at,
                    cancel_tombstone,
                    redelivery_expires_at,
                    lease_expires_at,
                )) = attempts_by_id.get(&attempt_id).copied()
                else {
                    continue;
                };

                if finished_at.is_some() {
                    continue;
                }

                // Active renewed worker lease protects a live task from reclaim!
                if lease_expires_at.is_some_and(|exp| exp > now) {
                    continue;
                }

                if status_raw == "dispatching" && started_at.is_none() {
                    if lease_expires_at.is_none() && updated_at > dispatch_stale_before {
                        continue;
                    }
                    if cancel_tombstone {
                        sqlx::query(
                            "UPDATE exec_job_runs \
                             SET status = 'cancelled', updated_at = $3 \
                             WHERE run_id = $1 AND active_attempt_id = $2",
                        )
                        .bind(run_id)
                        .bind(attempt_id)
                        .bind(now)
                        .execute(&mut *tx)
                        .await
                        .map_err(map_pg_err)?;
                        sqlx::query(
                            "UPDATE exec_job_attempts \
                             SET process_outcome = 'cancelled_before_start', \
                                 containment_status = 'confirmed_clean', \
                                 output_drain_status = 'complete', \
                                 lease_owner = NULL, \
                                 lease_expires_at = NULL, \
                                 finished_at = COALESCE(finished_at, $3) \
                             WHERE tenant_id = $1 AND attempt_id = $2",
                        )
                        .bind(tenant_id)
                        .bind(attempt_id)
                        .bind(now)
                        .execute(&mut *tx)
                        .await
                        .map_err(map_pg_err)?;
                        Self::zeroize_secret_tx(&mut tx, tenant_id, attempt_id).await?;
                        job_touched = true;
                        settled_terminal += 1;
                    } else if redelivery_expires_at <= now {
                        sqlx::query(
                            "UPDATE exec_job_runs \
                             SET status = 'unknown', updated_at = $3 \
                             WHERE run_id = $1 AND active_attempt_id = $2",
                        )
                        .bind(run_id)
                        .bind(attempt_id)
                        .bind(now)
                        .execute(&mut *tx)
                        .await
                        .map_err(map_pg_err)?;
                        sqlx::query(
                            "UPDATE exec_job_attempts \
                             SET process_outcome = 'unknown', \
                                 containment_status = 'unconfirmed', \
                                 output_drain_status = 'pending', \
                                 lease_owner = NULL, \
                                 lease_expires_at = NULL, \
                                 finished_at = COALESCE(finished_at, $3) \
                             WHERE tenant_id = $1 AND attempt_id = $2",
                        )
                        .bind(tenant_id)
                        .bind(attempt_id)
                        .bind(now)
                        .execute(&mut *tx)
                        .await
                        .map_err(map_pg_err)?;
                        Self::zeroize_secret_tx(&mut tx, tenant_id, attempt_id).await?;
                        job_touched = true;
                        settled_terminal += 1;
                    } else {
                        sqlx::query(
                            "UPDATE exec_job_runs \
                             SET status = 'queued', updated_at = $3 \
                             WHERE run_id = $1 AND active_attempt_id = $2 AND status = 'dispatching'",
                        )
                        .bind(run_id)
                        .bind(attempt_id)
                        .bind(now)
                        .execute(&mut *tx)
                        .await
                        .map_err(map_pg_err)?;
                        sqlx::query(
                            "UPDATE exec_job_attempts \
                             SET lease_owner = NULL, lease_expires_at = NULL \
                             WHERE tenant_id = $1 AND attempt_id = $2",
                        )
                        .bind(tenant_id)
                        .bind(attempt_id)
                        .execute(&mut *tx)
                        .await
                        .map_err(map_pg_err)?;
                        requeued += 1;
                    }
                } else {
                    // Already started (`running`, `cancel_requested`, or `dispatching` with `started_at`).
                    // NEVER blindly auto-replay! Once past execution deadline + grace, settle conservatively
                    // to explicit `unknown` + `unconfirmed` (Invariant I11).
                    let anchor_ts = started_at.unwrap_or(updated_at);
                    let deadline = anchor_ts
                        + Duration::seconds(
                            i64::from(timeout_secs.max(1)) + running_grace_secs.max(0),
                        );
                    if now < deadline {
                        continue;
                    }
                    sqlx::query(
                        "UPDATE exec_job_runs \
                         SET status = 'unknown', updated_at = $3 \
                         WHERE run_id = $1 AND active_attempt_id = $2",
                    )
                    .bind(run_id)
                    .bind(attempt_id)
                    .bind(now)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_pg_err)?;
                    sqlx::query(
                        "UPDATE exec_job_attempts \
                         SET process_outcome = 'unknown', \
                             containment_status = 'unconfirmed', \
                             output_drain_status = 'pending', \
                             lease_owner = NULL, \
                             lease_expires_at = NULL, \
                             finished_at = COALESCE(finished_at, $3) \
                         WHERE tenant_id = $1 AND attempt_id = $2",
                    )
                    .bind(tenant_id)
                    .bind(attempt_id)
                    .bind(now)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_pg_err)?;
                    Self::zeroize_secret_tx(&mut tx, tenant_id, attempt_id).await?;
                    job_touched = true;
                    settled_terminal += 1;
                }
            }

            if job_touched {
                let _ = Self::refresh_job_finished_tx(&mut tx, tenant_id, job_id, now).await?;
            }
        }

        tx.commit().await.map_err(map_pg_err)?;
        Ok((requeued, settled_terminal))
    }

    // ────────────────────────────────────────────────────────────────────────
    // Secret Zeroization & Maintenance
    // ────────────────────────────────────────────────────────────────────────

    /// Zeroize all expired secret envelopes (`expires_at <= now`) immediately.
    pub async fn zeroize_expired_secrets(&self, now: DateTime<Utc>) -> Result<u64, ExecJobsError> {
        let res = sqlx::query(
            "UPDATE exec_attempt_secrets \
             SET ciphertext = '\\x'::bytea, consumed_or_zeroized = TRUE \
             WHERE NOT consumed_or_zeroized AND expires_at <= $1",
        )
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected())
    }

    /// Inspect raw encrypted secret metadata (for verification tests, never exposing plaintext).
    pub async fn secret_envelope_status(
        &self,
        tenant_id: ObjectId,
        attempt_id: Uuid,
    ) -> Result<Option<(usize, bool, DateTime<Utc>)>, ExecJobsError> {
        let row = sqlx::query(
            "SELECT octet_length(ciphertext)::bigint AS ct_len, consumed_or_zeroized, expires_at \
             FROM exec_attempt_secrets \
             WHERE tenant_id = $1 AND attempt_id = $2",
        )
        .bind(tenant_id)
        .bind(attempt_id)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let Some(r) = row else {
            return Ok(None);
        };
        let len: i64 = r.try_get("ct_len").map_err(map_pg_err)?;
        let zeroized: bool = r.try_get("consumed_or_zeroized").map_err(map_pg_err)?;
        let expires_at: DateTime<Utc> = r.try_get("expires_at").map_err(map_pg_err)?;
        Ok(Some((usize::try_from(len).unwrap_or(0), zeroized, expires_at)))
    }

    async fn zeroize_secret_tx(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: ObjectId,
        attempt_id: Uuid,
    ) -> Result<(), ExecJobsError> {
        sqlx::query(
            "UPDATE exec_attempt_secrets \
             SET ciphertext = '\\x'::bytea, consumed_or_zeroized = TRUE \
             WHERE tenant_id = $1 AND attempt_id = $2 AND NOT consumed_or_zeroized",
        )
        .bind(tenant_id)
        .bind(attempt_id)
        .execute(&mut **tx)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn lock_job_tx(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: ObjectId,
        job_id: Uuid,
    ) -> Result<(), ExecJobsError> {
        let locked: Option<Uuid> = sqlx::query_scalar(
            "SELECT job_id FROM exec_jobs WHERE tenant_id = $1 AND job_id = $2 FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(job_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_pg_err)?;
        if locked.is_none() {
            return Err(ExecJobsError::NotFound);
        }
        Ok(())
    }

    async fn refresh_job_finished_tx(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: ObjectId,
        job_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, ExecJobsError> {
        let non_terminal: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) \
             FROM exec_job_runs \
             WHERE tenant_id = $1 AND job_id = $2 \
               AND status IN ('queued', 'dispatching', 'running', 'cancel_requested')",
        )
        .bind(tenant_id)
        .bind(job_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        if non_terminal == 0 {
            sqlx::query(
                "UPDATE exec_jobs \
                 SET finished_at = COALESCE(finished_at, $3) \
                 WHERE tenant_id = $1 AND job_id = $2",
            )
            .bind(tenant_id)
            .bind(job_id)
            .bind(now)
            .execute(&mut **tx)
            .await
            .map_err(map_pg_err)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Extract all parameter names redacted as `{"$secret_ref": "<name>"}` in `public_params_json`.
pub fn extract_secret_ref_names(public_params: &serde_json::Value) -> Vec<String> {
    let Some(obj) = public_params.as_object() else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for (key, val) in obj {
        if let Some(inner) = val.as_object()
            && let Some(ref_name) = inner.get("$secret_ref").and_then(|v| v.as_str())
        {
            names.push(if ref_name.is_empty() {
                key.clone()
            } else {
                ref_name.to_string()
            });
        }
    }
    names.sort();
    names.dedup();
    names
}

fn validate_dispatch_window(
    issued_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    now_ms: u64,
    cutoff_unix_ms: u64,
    max_ttl_ms: u64,
) -> Result<(), ExecJobsError> {
    if issued_at_unix_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
        return Err(ExecJobsError::RequestExpired {
            cutoff_unix_ms,
            reason: ExpiryReason::ClockSkewExceeded,
        });
    }
    if expires_at_unix_ms < issued_at_unix_ms
        || (expires_at_unix_ms - issued_at_unix_ms) > max_ttl_ms
    {
        return Err(ExecJobsError::RequestExpired {
            cutoff_unix_ms,
            reason: ExpiryReason::TtlExceeded,
        });
    }
    if expires_at_unix_ms < now_ms {
        return Err(ExecJobsError::RequestExpired {
            cutoff_unix_ms,
            reason: ExpiryReason::PastExpiresAt,
        });
    }
    // Strictly inclusive (`<=`): retries issued at or before the evicted cutoff
    // are always deterministically rejected with `RequestExpired`.
    if issued_at_unix_ms <= cutoff_unix_ms {
        return Err(ExecJobsError::RequestExpired {
            cutoff_unix_ms,
            reason: ExpiryReason::AtOrBeforeEvictedCutoff,
        });
    }
    Ok(())
}

fn validate_snippet_input(input: &UpsertSnippetInput) -> Result<(), ExecJobsError> {
    let name = input.name.trim();
    if name.is_empty() || name.len() > MAX_SNIPPET_NAME_BYTES {
        return Err(ExecJobsError::InvalidInput(format!(
            "snippet name must be 1..={MAX_SNIPPET_NAME_BYTES} bytes"
        )));
    }
    if !matches!(
        input.os_filter.trim(),
        "any" | "linux" | "macos" | "windows" | "unix"
    ) {
        return Err(ExecJobsError::InvalidInput(format!(
            "unsupported os_filter {:?}",
            input.os_filter
        )));
    }
    match input.execution_mode {
        ExecExecutionMode::Argv => {
            if input.program.trim().is_empty() {
                return Err(ExecJobsError::InvalidInput(
                    "argv snippet requires a non-empty program".into(),
                ));
            }
            if input.program.contains('\0') || input.args.iter().any(|a| a.contains('\0')) {
                return Err(ExecJobsError::InvalidInput(
                    "argv program/args must not contain NUL bytes".into(),
                ));
            }
        }
        ExecExecutionMode::ShellTyped | ExecExecutionMode::RawShellTemplate => {
            if input.script.trim().is_empty() {
                return Err(ExecJobsError::InvalidInput(
                    "shell snippet requires a non-empty script".into(),
                ));
            }
            if input.script.contains('\0') {
                return Err(ExecJobsError::InvalidInput(
                    "snippet script must not contain NUL bytes".into(),
                ));
            }
        }
    }
    let mut seen_params = std::collections::HashSet::new();
    for spec in &input.params_schema {
        let pname = spec.name.trim();
        if pname.is_empty()
            || !pname
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(ExecJobsError::InvalidInput(format!(
                "invalid snippet parameter name {:?}",
                spec.name
            )));
        }
        if !seen_params.insert(pname.to_string()) {
            return Err(ExecJobsError::InvalidInput(format!(
                "duplicate snippet parameter {pname:?}"
            )));
        }
        if spec.param_type == SnippetParamType::Enum && spec.enum_values.is_empty() {
            return Err(ExecJobsError::InvalidInput(format!(
                "enum parameter {pname:?} must specify enum_values"
            )));
        }
        if let Some(env_name) = &spec.env_name {
            if !is_valid_env_ident(env_name) {
                return Err(ExecJobsError::InvalidInput(format!(
                    "invalid env_name {env_name:?} for parameter {pname:?}"
                )));
            }
        }
    }
    Ok(())
}

/// Validate a POSIX/Windows-safe environment variable identifier (`^[A-Za-z_][A-Za-z0-9_]{0,63}$`).
pub fn is_valid_env_ident(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first_ok = bytes[0].is_ascii_alphabetic() || bytes[0] == b'_';
    first_ok
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn row_to_snippet(row: &PgRow) -> Result<ExecSnippetRow, ExecJobsError> {
    let mode_raw: String = row.try_get("execution_mode").map_err(map_pg_err)?;
    let execution_mode = ExecExecutionMode::parse(&mode_raw)
        .ok_or_else(|| ExecJobsError::InvalidInput(format!("invalid execution_mode {mode_raw}")))?;
    let args_val: serde_json::Value = row.try_get("args_json").map_err(map_pg_err)?;
    let args: Vec<String> = serde_json::from_value(args_val).unwrap_or_default();
    let params_val: serde_json::Value = row.try_get("params_schema_json").map_err(map_pg_err)?;
    let params_schema: Vec<SnippetParamSpec> =
        serde_json::from_value(params_val).unwrap_or_default();
    let tags_val: serde_json::Value = row.try_get("tags_json").map_err(map_pg_err)?;
    let tags: Vec<String> = serde_json::from_value(tags_val).unwrap_or_default();

    Ok(ExecSnippetRow {
        snippet_id: row.try_get("snippet_id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        owner_user_id: row.try_get("owner_user_id").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
        snippet_version: row.try_get("snippet_version").map_err(map_pg_err)?,
        category: row.try_get("category").map_err(map_pg_err)?,
        description: row.try_get("description").map_err(map_pg_err)?,
        execution_mode,
        program: row.try_get("program").map_err(map_pg_err)?,
        args,
        shell: row.try_get("shell").map_err(map_pg_err)?,
        script: row.try_get("script").map_err(map_pg_err)?,
        params_schema,
        default_targets: row.try_get("default_targets_json").map_err(map_pg_err)?,
        tags,
        os_filter: row.try_get("os_filter").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_job(row: &PgRow) -> Result<ExecJobRow, ExecJobsError> {
    let mode_raw: String = row.try_get("execution_mode").map_err(map_pg_err)?;
    let execution_mode = ExecExecutionMode::parse(&mode_raw)
        .ok_or_else(|| ExecJobsError::InvalidInput(format!("invalid execution_mode {mode_raw}")))?;
    let frozen_val: serde_json::Value = row
        .try_get("frozen_target_agent_ids_json")
        .map_err(map_pg_err)?;
    let frozen_strs: Vec<String> = serde_json::from_value(frozen_val).unwrap_or_default();
    let frozen_target_agent_ids: Vec<ObjectId> = frozen_strs
        .iter()
        .filter_map(|s| ObjectId::parse_str(s).ok())
        .collect();
    let issued_i64: i64 = row.try_get("issued_at_unix_ms").map_err(map_pg_err)?;
    let expires_i64: i64 = row.try_get("expires_at_unix_ms").map_err(map_pg_err)?;

    Ok(ExecJobRow {
        job_id: row.try_get("job_id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        created_by_user_id: row.try_get("created_by_user_id").map_err(map_pg_err)?,
        request_id: row.try_get("request_id").map_err(map_pg_err)?,
        request_digest: row.try_get("request_digest").map_err(map_pg_err)?,
        issued_at_unix_ms: u64::try_from(issued_i64).unwrap_or(0),
        expires_at_unix_ms: u64::try_from(expires_i64).unwrap_or(0),
        target_selector: row.try_get("target_selector").map_err(map_pg_err)?,
        frozen_target_agent_ids,
        snippet_id: row.try_get("snippet_id").map_err(map_pg_err)?,
        snippet_version: row.try_get("snippet_version").map_err(map_pg_err)?,
        execution_mode,
        command_display: row.try_get("command_display").map_err(map_pg_err)?,
        frozen_spec_json: row.try_get("frozen_spec_json").map_err(map_pg_err)?,
        public_params_json: row.try_get("public_params_json").map_err(map_pg_err)?,
        shell: row.try_get("shell").map_err(map_pg_err)?,
        timeout_secs: row.try_get("timeout_secs").map_err(map_pg_err)?,
        parallelism: row.try_get("parallelism").map_err(map_pg_err)?,
        fail_fast: row.try_get("fail_fast").map_err(map_pg_err)?,
        has_guest_target: row.try_get("has_guest_target").unwrap_or(false),
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        finished_at: row.try_get("finished_at").map_err(map_pg_err)?,
    })
}

fn row_to_run(row: &PgRow) -> Result<ExecJobRunRow, ExecJobsError> {
    let status_raw: String = row.try_get("status").map_err(map_pg_err)?;
    let status = ExecRunStatus::parse(&status_raw)
        .ok_or_else(|| ExecJobsError::InvalidInput(format!("invalid run status {status_raw}")))?;
    Ok(ExecJobRunRow {
        run_id: row.try_get("run_id").map_err(map_pg_err)?,
        job_id: row.try_get("job_id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        agent_id: row.try_get("agent_id").map_err(map_pg_err)?,
        agent_name: row.try_get("agent_name").map_err(map_pg_err)?,
        active_attempt_id: row.try_get("active_attempt_id").map_err(map_pg_err)?,
        status,
        cancel_requested_at: row.try_get("cancel_requested_at").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_attempt(row: &PgRow) -> Result<ExecJobAttemptRow, ExecJobsError> {
    let channel_raw: String = row.try_get("dispatch_channel").map_err(map_pg_err)?;
    let dispatch_channel = ExecDispatchChannel::parse(&channel_raw).ok_or_else(|| {
        ExecJobsError::InvalidInput(format!("invalid dispatch_channel {channel_raw}"))
    })?;
    let outcome_raw: String = row.try_get("process_outcome").map_err(map_pg_err)?;
    let process_outcome = ExecProcessOutcome::parse(&outcome_raw).ok_or_else(|| {
        ExecJobsError::InvalidInput(format!("invalid process_outcome {outcome_raw}"))
    })?;
    let containment_raw: String = row.try_get("containment_status").map_err(map_pg_err)?;
    let containment_status = ExecContainmentStatus::parse(&containment_raw).ok_or_else(|| {
        ExecJobsError::InvalidInput(format!("invalid containment_status {containment_raw}"))
    })?;
    let drain_raw: String = row.try_get("output_drain_status").map_err(map_pg_err)?;
    let output_drain_status = ExecOutputDrainStatus::parse(&drain_raw).ok_or_else(|| {
        ExecJobsError::InvalidInput(format!("invalid output_drain_status {drain_raw}"))
    })?;

    Ok(ExecJobAttemptRow {
        attempt_id: row.try_get("attempt_id").map_err(map_pg_err)?,
        run_id: row.try_get("run_id").map_err(map_pg_err)?,
        job_id: row.try_get("job_id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        agent_id: row.try_get("agent_id").map_err(map_pg_err)?,
        attempt_no: row.try_get("attempt_no").map_err(map_pg_err)?,
        dispatch_channel,
        requires_secrets: row.try_get("requires_secrets").map_err(map_pg_err)?,
        redelivery_expires_at: row.try_get("redelivery_expires_at").map_err(map_pg_err)?,
        process_outcome,
        exit_code: row.try_get("exit_code").map_err(map_pg_err)?,
        containment_status,
        output_drain_status,
        truncated_stdout_bytes: row.try_get("truncated_stdout_bytes").map_err(map_pg_err)?,
        truncated_stderr_bytes: row.try_get("truncated_stderr_bytes").map_err(map_pg_err)?,
        cancel_tombstone: row.try_get("cancel_tombstone").map_err(map_pg_err)?,
        audit_id: row.try_get("audit_id").map_err(map_pg_err)?,
        lease_owner: row.try_get("lease_owner").unwrap_or(None),
        lease_expires_at: row.try_get("lease_expires_at").unwrap_or(None),
        caller_user_id: row
            .try_get::<Option<ObjectId>, _>("caller_user_id")
            .ok()
            .flatten(),
        origin_agent_id: row
            .try_get::<Option<ObjectId>, _>("origin_agent_id")
            .ok()
            .flatten(),
        origin_proof_json: row
            .try_get::<Option<serde_json::Value>, _>("origin_proof_json")
            .ok()
            .flatten(),
        started_at: row.try_get("started_at").map_err(map_pg_err)?,
        finished_at: row.try_get("finished_at").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
    })
}

fn row_to_chunk(row: &PgRow) -> Result<ExecAttemptOutputChunkRow, ExecJobsError> {
    let stream_raw: String = row.try_get("stream").map_err(map_pg_err)?;
    let stream = ExecStreamKind::parse(&stream_raw)
        .ok_or_else(|| ExecJobsError::InvalidInput(format!("invalid stream {stream_raw}")))?;
    Ok(ExecAttemptOutputChunkRow {
        attempt_id: row.try_get("attempt_id").map_err(map_pg_err)?,
        stream,
        stream_offset: row.try_get("stream_offset").map_err(map_pg_err)?,
        data: row.try_get("data").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upsert_snippet_input_accepts_null_optional_fields_and_param_schema_alias() {
        let shell_payload = serde_json::json!({
            "name": "qa930-shell",
            "description": "smoke",
            "execution_mode": "shell_typed",
            "program": null,
            "args": null,
            "shell": null,
            "script": "hostname",
            "os_filter": null,
            "param_schema": [{"name": "env", "param_type": "string", "required": true}]
        });
        let parsed: UpsertSnippetInput = serde_json::from_value(shell_payload).unwrap();
        assert_eq!(parsed.program, "");
        assert_eq!(parsed.script, "hostname");
        assert_eq!(parsed.os_filter, "any");
        assert_eq!(parsed.params_schema.len(), 1);
        assert_eq!(parsed.params_schema[0].name, "env");

        let argv_payload = serde_json::json!({
            "name": "qa930-argv",
            "execution_mode": "argv",
            "program": "hostname",
            "script": null,
            "params_schema": null
        });
        let parsed_argv: UpsertSnippetInput = serde_json::from_value(argv_payload).unwrap();
        assert_eq!(parsed_argv.program, "hostname");
        assert_eq!(parsed_argv.script, "");
        assert!(parsed_argv.params_schema.is_empty());
    }

    #[test]
    fn aes_256_gcm_secret_envelope_roundtrip_and_aad_binding() {
        let cipher = ExecSecretCipher::derive_from_server_secret("test-master-kek-material");
        let tenant = ObjectId::new();
        let other_tenant = ObjectId::new();
        let attempt = Uuid::new_v4();
        let other_attempt = Uuid::new_v4();

        let mut secrets = BTreeMap::new();
        secrets.insert("api_token".to_string(), "sk-live-secret-999".to_string());
        secrets.insert("db_password".to_string(), "hunter2-super-secret".to_string());

        let (ct, nonce, key_id) = cipher
            .encrypt_params(tenant, attempt, &secrets)
            .expect("encrypt secrets");
        assert_eq!(nonce.len(), 12);
        assert!(!ct.is_empty());
        // Ciphertext must never contain plaintext secret bytes.
        assert!(!String::from_utf8_lossy(&ct).contains("sk-live-secret-999"));

        let decrypted = cipher
            .decrypt_params(tenant, attempt, &key_id, &nonce, &ct)
            .expect("decrypt secrets");
        assert_eq!(decrypted.get("api_token"), Some("sk-live-secret-999"));
        assert_eq!(decrypted.get("db_password"), Some("hunter2-super-secret"));

        // Cross-attempt or cross-tenant AAD tampering MUST fail closed!
        assert!(
            cipher
                .decrypt_params(tenant, other_attempt, &key_id, &nonce, &ct)
                .is_err()
        );
        assert!(
            cipher
                .decrypt_params(other_tenant, attempt, &key_id, &nonce, &ct)
                .is_err()
        );
    }

    #[test]
    fn dispatch_window_enforces_inclusive_cutoff_and_class_ttl() {
        let now = 10_000_000u64;
        let cutoff = 9_990_000u64;
        // Exact boundary `issued_at == cutoff` MUST be rejected as RequestExpired.
        let err = validate_dispatch_window(cutoff, now + 60_000, now, cutoff, MAX_TTL_LONG_MS)
            .expect_err("inclusive cutoff must reject");
        assert!(matches!(
            err,
            ExecJobsError::RequestExpired {
                reason: ExpiryReason::AtOrBeforeEvictedCutoff,
                ..
            }
        ));
        // Over-TTL for secret dispatch (> 15m) MUST be rejected.
        let err = validate_dispatch_window(
            now,
            now + MAX_TTL_SECRET_EXEC_MS + 1,
            now,
            cutoff,
            MAX_TTL_SECRET_EXEC_MS,
        )
        .expect_err("over 15m TTL for secret dispatch must reject");
        assert!(matches!(
            err,
            ExecJobsError::RequestExpired {
                reason: ExpiryReason::TtlExceeded,
                ..
            }
        ));
        // Valid dispatch succeeds.
        validate_dispatch_window(
            cutoff + 1,
            cutoff + 1 + MAX_TTL_SECRET_EXEC_MS,
            now,
            cutoff,
            MAX_TTL_SECRET_EXEC_MS,
        )
        .expect("valid window");
    }

    #[test]
    fn extract_secret_refs_identifies_redacted_placeholders() {
        let public_params = serde_json::json!({
            "region": "eu-central",
            "api_token": { "$secret_ref": "api_token" },
            "db_pass": { "$secret_ref": "db_pass" }
        });
        assert_eq!(
            extract_secret_ref_names(&public_params),
            vec!["api_token".to_string(), "db_pass".to_string()]
        );
    }

    struct IsolatedExecDaoPg {
        url: String,
        schema: String,
        db: Database,
    }

    impl IsolatedExecDaoPg {
        async fn connect() -> Option<Self> {
            let url = std::env::var("MESHHARBOR_PHASE4_PG_URL")
                .or_else(|_| std::env::var("MESHHARBOR__DATABASE__URL"))
                .ok()?;
            let schema = format!("mh_exec_dao_{}", ObjectId::new().to_hex());
            let db = Database::connect_with_schema(&url, &schema, 10).await.ok()?;
            db.run_migrations().await.expect("run_migrations");
            Some(Self { url, schema, db })
        }
    }

    impl Drop for IsolatedExecDaoPg {
        fn drop(&mut self) {
            let url = self.url.clone();
            let schema = self.schema.clone();
            let _ = std::thread::spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                rt.block_on(async {
                    if let Ok(pool) = sqlx::postgres::PgPoolOptions::new()
                        .max_connections(1)
                        .connect(&url)
                        .await
                    {
                        let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))
                            .execute(&pool)
                            .await;
                        pool.close().await;
                    }
                });
            })
            .join();
        }
    }

    /// Board B #5:
    /// - A 65-target job with `parallelism = 1` NEVER claims or runs > 1 concurrent
    ///   active attempt across separate claim batches / workers;
    /// - A live claimed task renewing its lease is NEVER reclaimed/double-claimed
    ///   even after > 60 seconds;
    /// - `fail_fast = true` stops ALL subsequent batches after the first failure,
    ///   marking remaining queued runs `skipped` (`cancelled_before_start`) and
    ///   finishing the job cleanly!
    #[tokio::test]
    async fn pg_outbox_enforces_job_wide_parallelism_fail_fast_and_renewable_lease() {
        let Some(env) = IsolatedExecDaoPg::connect().await else {
            eprintln!("MESHHARBOR_PHASE4_PG_URL unset — skipping PG outbox parallelism/fail_fast test");
            return;
        };
        let dao = ExecJobsDao::new(&env.db);
        let cipher = ExecSecretCipher::derive_from_server_secret("board-b5-kek");
        let tenant = ObjectId::new();
        let user = ObjectId::new();
        let now = Utc::now();
        let now_ms = now.timestamp_millis() as u64;

        let runs: Vec<CreateJobRunSeed> = (0..65)
            .map(|i| CreateJobRunSeed {
                agent_id: ObjectId::new(),
                agent_name: format!("node-{i:02}"),
                dispatch_channel: ExecDispatchChannel::OnlineRpc,
                initial_status: ExecRunStatus::Queued,
            })
            .collect();

        let CreateJobOutcome::Created(detail) = dao
            .create_job_with_outbox(
                &CreateJobInput {
                    tenant_id: tenant,
                    created_by_user_id: user,
                    origin_agent_id: None,
                    origin_proof_json: None,
                    request_id: Uuid::new_v4(),
                    request_digest: [55u8; 32],
                    issued_at_unix_ms: now_ms,
                    expires_at_unix_ms: now_ms + 3_600_000,
                    target_selector: "fleet-65".into(),
                    snippet_id: None,
                    snippet_version: None,
                    execution_mode: ExecExecutionMode::ShellTyped,
                    command_display: "echo ok".into(),
                    frozen_spec_json: serde_json::json!({}),
                    public_params_json: serde_json::json!({}),
                    shell: "bash".into(),
                    timeout_secs: 60,
                    parallelism: 1,
                    fail_fast: true,
                    runs,
                    secret_params: BTreeMap::new(),
                    secret_ttl_ms: None,
                    now,
                },
                &cipher,
            )
            .await
            .unwrap()
        else {
            panic!("expected Created");
        };
        let job_id = detail.job.job_id;

        // 1. First claim (limit=64) MUST claim ONLY 1 attempt because `parallelism = 1`!
        let first = dao
            .claim_pending_outbox_attempts_with_lease(64, "worker-a", 60_000, now)
            .await
            .unwrap();
        assert_eq!(first.len(), 1, "parallelism=1 job must claim at most 1 attempt");
        let att1 = first[0].2.attempt_id;
        assert_eq!(first[0].2.lease_owner.as_deref(), Some("worker-a"));

        // 2. Concurrent second worker MUST claim 0 attempts while attempt #1 is active!
        let second = dao
            .claim_pending_outbox_attempts_with_lease(64, "worker-b", 60_000, now + Duration::seconds(5))
            .await
            .unwrap();
        assert!(second.is_empty(), "must never exceed parallelism=1 across workers");

        // 3. Renew lease extending to `clock_timestamp() + 120s` -> reconciliation at t+75s MUST NOT reclaim!
        let renewed = dao
            .renew_attempt_lease(tenant, att1, "worker-a", 120_000, now + Duration::seconds(45))
            .await
            .unwrap();
        assert!(renewed, "live lease owner renewal must succeed");
        let wrong_owner = dao
            .renew_attempt_lease(tenant, att1, "worker-intruder", 120_000, now + Duration::seconds(50))
            .await
            .unwrap();
        assert!(!wrong_owner, "mismatched lease owner must not renew");

        let (requeued, settled) = dao
            .reconcile_interrupted_attempts(
                now + Duration::seconds(15),
                10,
                now + Duration::seconds(75),
            )
            .await
            .unwrap();
        assert_eq!((requeued, settled), (0, 0), "renewed lease must prevent reclaim after 60s");
        let third = dao
            .claim_pending_outbox_attempts_with_lease(64, "worker-c", 60_000, now + Duration::seconds(75))
            .await
            .unwrap();
        assert!(third.is_empty(), "live renewed attempt must not be double-claimed");

        // 4. Complete attempt #1 as SUCCEEDED -> next claim picks up attempt #2 (still exactly 1!).
        dao.complete_attempt(&CompleteAttemptInput {
            tenant_id: tenant,
            attempt_id: att1,
            process_outcome: ExecProcessOutcome::Exited,
            exit_code: Some(0),
            containment_status: ExecContainmentStatus::ConfirmedClean,
            output_drain_status: ExecOutputDrainStatus::Complete,
            truncated_stdout_bytes: 0,
            truncated_stderr_bytes: 0,
            audit_id: None,
            now: now + Duration::seconds(80),
        })
        .await
        .unwrap();

        let batch2 = dao
            .claim_pending_outbox_attempts_with_lease(64, "worker-a", 60_000, now + Duration::seconds(81))
            .await
            .unwrap();
        assert_eq!(batch2.len(), 1);
        let att2 = batch2[0].2.attempt_id;
        assert_ne!(att1, att2);

        // 5. Complete attempt #2 as FAILED (exit_code = 1) -> next outbox claim MUST NOT
        //    claim ANY of the remaining 63 targets; instead fail_fast marks all 63 `skipped`
        //    (`cancelled_before_start`) and finishes the job!
        dao.complete_attempt(&CompleteAttemptInput {
            tenant_id: tenant,
            attempt_id: att2,
            process_outcome: ExecProcessOutcome::Exited,
            exit_code: Some(1),
            containment_status: ExecContainmentStatus::ConfirmedClean,
            output_drain_status: ExecOutputDrainStatus::Complete,
            truncated_stdout_bytes: 0,
            truncated_stderr_bytes: 0,
            audit_id: None,
            now: now + Duration::seconds(85),
        })
        .await
        .unwrap();

        let batch3 = dao
            .claim_pending_outbox_attempts_with_lease(64, "worker-a", 60_000, now + Duration::seconds(86))
            .await
            .unwrap();
        assert!(batch3.is_empty(), "fail_fast must stop claiming after failure");

        let final_detail = dao.get_job_detail(tenant, job_id).await.unwrap();
        assert_eq!(final_detail.counts.succeeded, 1);
        assert_eq!(final_detail.counts.failed, 1);
        assert_eq!(final_detail.counts.skipped, 63);
        assert_eq!(final_detail.counts.queued, 0);
        assert!(final_detail.job.finished_at.is_some());
    }

    /// Board B #6: Running concurrent terminal completions and reconciliation sweeps
    /// across overlapping jobs MUST produce ZERO PG deadlocks (`40P01`) and ZERO
    /// lost terminal outcomes!
    #[tokio::test]
    async fn pg_concurrent_completions_and_reconciliation_have_zero_deadlocks_and_zero_lost_outcomes() {
        let Some(env) = IsolatedExecDaoPg::connect().await else {
            eprintln!("MESHHARBOR_PHASE4_PG_URL unset — skipping PG concurrency deadlock test");
            return;
        };
        let dao = ExecJobsDao::new(&env.db);
        let cipher = ExecSecretCipher::derive_from_server_secret("board-b6-kek");
        let tenant = ObjectId::new();
        let user = ObjectId::new();
        let now = Utc::now();
        let now_ms = now.timestamp_millis() as u64;

        let mut attempt_ids = Vec::new();
        let mut job_ids = Vec::new();
        for j in 0..4 {
            let runs: Vec<CreateJobRunSeed> = (0..12)
                .map(|i| CreateJobRunSeed {
                    agent_id: ObjectId::new(),
                    agent_name: format!("j{j}-n{i}"),
                    dispatch_channel: ExecDispatchChannel::OnlineRpc,
                    initial_status: ExecRunStatus::Queued,
                })
                .collect();
            let CreateJobOutcome::Created(detail) = dao
                .create_job_with_outbox(
                    &CreateJobInput {
                        tenant_id: tenant,
                        created_by_user_id: user,
                        origin_agent_id: None,
                        origin_proof_json: None,
                        request_id: Uuid::new_v4(),
                        request_digest: [66u8 + j as u8; 32],
                        issued_at_unix_ms: now_ms,
                        expires_at_unix_ms: now_ms + 3_600_000,
                        target_selector: format!("batch-{j}"),
                        snippet_id: None,
                        snippet_version: None,
                        execution_mode: ExecExecutionMode::ShellTyped,
                        command_display: "echo race".into(),
                        frozen_spec_json: serde_json::json!({}),
                        public_params_json: serde_json::json!({}),
                        shell: "bash".into(),
                        timeout_secs: 60,
                        parallelism: 12,
                        fail_fast: false,
                        runs,
                        secret_params: BTreeMap::new(),
                        secret_ttl_ms: None,
                        now,
                    },
                    &cipher,
                )
                .await
                .unwrap()
            else {
                panic!("expected Created");
            };
            job_ids.push(detail.job.job_id);
            for att in &detail.attempts {
                dao.prepare_attempt_for_dispatch(tenant, att.attempt_id, &cipher, true, now)
                    .await
                    .unwrap();
                attempt_ids.push(att.attempt_id);
            }
        }

        // Hammer concurrent `complete_attempt` AND `reconcile_interrupted_attempts` simultaneously!
        let mut handles = Vec::new();
        for att_id in attempt_ids.iter().copied() {
            let d = dao.clone();
            handles.push(tokio::spawn(async move {
                d.complete_attempt(&CompleteAttemptInput {
                    tenant_id: tenant,
                    attempt_id: att_id,
                    process_outcome: ExecProcessOutcome::Exited,
                    exit_code: Some(0),
                    containment_status: ExecContainmentStatus::ConfirmedClean,
                    output_drain_status: ExecOutputDrainStatus::Complete,
                    truncated_stdout_bytes: 0,
                    truncated_stderr_bytes: 0,
                    audit_id: None,
                    now: now + Duration::seconds(5),
                })
                .await
                .map(|_| ())
            }));
        }
        for _ in 0..8 {
            let d = dao.clone();
            handles.push(tokio::spawn(async move {
                for step in 0..5 {
                    d.reconcile_interrupted_attempts(
                        now - Duration::seconds(10),
                        120,
                        now + Duration::seconds(10 + step),
                    )
                    .await
                    .map(|_| ())?;
                }
                Ok::<(), ExecJobsError>(())
            }));
        }

        for h in handles {
            let res = h.await.expect("task join");
            assert!(
                res.is_ok(),
                "concurrent completion vs reconciliation MUST NOT deadlock or error: {res:?}"
            );
        }

        for jid in job_ids {
            let detail = dao.get_job_detail(tenant, jid).await.unwrap();
            assert_eq!(detail.counts.succeeded, 12, "zero terminal outcomes may be lost");
            assert_eq!(detail.counts.unknown, 0);
            assert!(detail.job.finished_at.is_some());
        }
    }

    /// Board B #3: An expired or reclaimed attempt claim CANNOT renew its expired
    /// unstarted lease, CANNOT pass `prepare_attempt_for_dispatch_with_lease`, and
    /// CANNOT transition to `running` via `mark_run_running` even if preparation
    /// took > 60s and another target claimed the released parallelism slot!
    #[tokio::test]
    async fn pg_expired_or_reclaimed_claim_cannot_renew_prepare_or_mark_running() {
        let Some(env) = IsolatedExecDaoPg::connect().await else {
            eprintln!("MESHHARBOR_PHASE4_PG_URL unset — skipping PG expired-claim fencing test");
            return;
        };
        let dao = ExecJobsDao::new(&env.db);
        let cipher = ExecSecretCipher::derive_from_server_secret("board-b3-kek");
        let tenant = ObjectId::new();
        let user = ObjectId::new();
        let now = Utc::now();
        let now_ms = now.timestamp_millis() as u64;

        let runs = vec![
            CreateJobRunSeed {
                agent_id: ObjectId::new(),
                agent_name: "target-a".into(),
                dispatch_channel: ExecDispatchChannel::OnlineRpc,
                initial_status: ExecRunStatus::Queued,
            },
            CreateJobRunSeed {
                agent_id: ObjectId::new(),
                agent_name: "target-b".into(),
                dispatch_channel: ExecDispatchChannel::OnlineRpc,
                initial_status: ExecRunStatus::Queued,
            },
        ];

        let CreateJobOutcome::Created(detail) = dao
            .create_job_with_outbox(
                &CreateJobInput {
                    tenant_id: tenant,
                    created_by_user_id: user,
                    origin_agent_id: None,
                    origin_proof_json: None,
                    request_id: Uuid::new_v4(),
                    request_digest: [73u8; 32],
                    issued_at_unix_ms: now_ms,
                    expires_at_unix_ms: now_ms + 3_600_000,
                    target_selector: "two-targets".into(),
                    snippet_id: None,
                    snippet_version: None,
                    execution_mode: ExecExecutionMode::ShellTyped,
                    command_display: "echo fenced".into(),
                    frozen_spec_json: serde_json::json!({}),
                    public_params_json: serde_json::json!({}),
                    shell: "bash".into(),
                    timeout_secs: 60,
                    parallelism: 1,
                    fail_fast: false,
                    runs,
                    secret_params: BTreeMap::new(),
                    secret_ttl_ms: None,
                    now,
                },
                &cipher,
            )
            .await
            .unwrap()
        else {
            panic!("expected Created");
        };

        // 1. Worker A claims target 1 with 60s lease.
        let batch_a = dao
            .claim_pending_outbox_attempts_with_lease(8, "worker-a", 60_000, now)
            .await
            .unwrap();
        assert_eq!(batch_a.len(), 1);
        let (_, run_a, att_a) = &batch_a[0];

        // 2. Simulate >60s preparation stall by expiring `att_a`'s lease in PG against
        //    live `clock_timestamp()`: Worker B claims target 2 into the released slot!
        let after_expiry = now + Duration::seconds(65);
        sqlx::query(
            "UPDATE exec_job_attempts \
             SET lease_expires_at = clock_timestamp() - interval '5 seconds' \
             WHERE attempt_id = $1",
        )
        .bind(att_a.attempt_id)
        .execute(env.db.pool())
        .await
        .unwrap();

        let batch_b = dao
            .claim_pending_outbox_attempts_with_lease(8, "worker-b", 60_000, after_expiry)
            .await
            .unwrap();
        assert_eq!(batch_b.len(), 1);
        assert_ne!(batch_b[0].2.attempt_id, att_a.attempt_id);

        // 3. Stale Worker A (even passing its pre-expiry `now`!) MUST NOT be able to
        //    resurrect its expired unstarted lease, MUST receive `LeaseLost` from
        //    `prepare_attempt_for_dispatch_with_lease`, and MUST receive `Ok(false)`
        //    from `mark_run_running`!
        assert!(
            !dao.renew_attempt_lease(tenant, att_a.attempt_id, "worker-a", 60_000, now)
                .await
                .unwrap(),
            "expired unstarted claim MUST NOT resurrect its lease"
        );
        let gate_expired = dao
            .prepare_attempt_for_dispatch_with_lease(
                tenant,
                att_a.attempt_id,
                &cipher,
                Some("worker-a"),
                false,
                now,
            )
            .await
            .unwrap();
        assert!(
            matches!(gate_expired, AttemptDispatchGate::LeaseLost),
            "expired worker preparation MUST fail closed with LeaseLost"
        );
        assert!(
            !dao.mark_run_running(tenant, run_a.run_id, att_a.attempt_id, Some("worker-a"), now)
                .await
                .unwrap(),
            "expired worker MUST NOT transition run to running"
        );

        // 4. Complete target 2, reconcile target 1 back to queued, let Worker C claim
        //    target 1: stale Worker A STILL fails closed while Worker C is admitted!
        let att_b_id = batch_b[0].2.attempt_id;
        dao.complete_attempt(&CompleteAttemptInput {
            tenant_id: tenant,
            attempt_id: att_b_id,
            process_outcome: ExecProcessOutcome::Exited,
            exit_code: Some(0),
            containment_status: ExecContainmentStatus::ConfirmedClean,
            output_drain_status: ExecOutputDrainStatus::Complete,
            truncated_stdout_bytes: 0,
            truncated_stderr_bytes: 0,
            audit_id: None,
            now: after_expiry + Duration::seconds(1),
        })
        .await
        .unwrap();

        let (requeued, _) = dao
            .reconcile_interrupted_attempts(
                after_expiry - Duration::seconds(30),
                120,
                after_expiry + Duration::seconds(2),
            )
            .await
            .unwrap();
        assert_eq!(requeued, 1);

        let reclaim_ts = after_expiry + Duration::seconds(3);
        let batch_c = dao
            .claim_pending_outbox_attempts_with_lease(8, "worker-c", 60_000, reclaim_ts)
            .await
            .unwrap();
        assert_eq!(batch_c.len(), 1);
        assert_eq!(batch_c[0].2.attempt_id, att_a.attempt_id);

        assert!(
            !dao.mark_run_running(
                tenant,
                run_a.run_id,
                att_a.attempt_id,
                Some("worker-a"),
                reclaim_ts + Duration::seconds(1),
            )
            .await
            .unwrap(),
            "stale previous lease owner MUST be rejected after another worker reclaimed"
        );
        assert!(
            dao.mark_run_running(
                tenant,
                run_a.run_id,
                att_a.attempt_id,
                Some("worker-c"),
                reclaim_ts + Duration::seconds(1),
            )
            .await
            .unwrap(),
            "active valid lease owner MUST transition cleanly to running"
        );
        let post = dao.get_job_detail(tenant, detail.job.job_id).await.unwrap();
        assert_eq!(post.counts.running, 1);
        assert_eq!(post.counts.succeeded, 1);
    }

    /// Board B #4: A delayed authoritative `complete_attempt` (e.g. arriving after a
    /// transient PG outage during which reconciliation recorded synthetic `unknown`)
    /// MUST cleanly supersede `unknown`, restore the genuine exit status & containment
    /// evidence, and recompute parent `exec_jobs` counts accurately (while a subsequent
    /// synthetic `unknown` MUST NEVER overwrite the settled authoritative outcome!).
    #[tokio::test]
    async fn pg_delayed_authoritative_completion_supersedes_synthetic_reconciliation_unknown() {
        let Some(env) = IsolatedExecDaoPg::connect().await else {
            eprintln!("MESHHARBOR_PHASE4_PG_URL unset — skipping PG supersede unknown test");
            return;
        };
        let dao = ExecJobsDao::new(&env.db);
        let cipher = ExecSecretCipher::derive_from_server_secret("board-b4-kek");
        let tenant = ObjectId::new();
        let user = ObjectId::new();
        let now = Utc::now();
        let now_ms = now.timestamp_millis() as u64;

        let runs = vec![
            CreateJobRunSeed {
                agent_id: ObjectId::new(),
                agent_name: "node-alpha".into(),
                dispatch_channel: ExecDispatchChannel::OnlineRpc,
                initial_status: ExecRunStatus::Queued,
            },
            CreateJobRunSeed {
                agent_id: ObjectId::new(),
                agent_name: "node-beta".into(),
                dispatch_channel: ExecDispatchChannel::OnlineRpc,
                initial_status: ExecRunStatus::Queued,
            },
        ];

        let CreateJobOutcome::Created(detail) = dao
            .create_job_with_outbox(
                &CreateJobInput {
                    tenant_id: tenant,
                    created_by_user_id: user,
                    origin_agent_id: None,
                    origin_proof_json: None,
                    request_id: Uuid::new_v4(),
                    request_digest: [74u8; 32],
                    issued_at_unix_ms: now_ms,
                    expires_at_unix_ms: now_ms + 3_600_000,
                    target_selector: "two-nodes".into(),
                    snippet_id: None,
                    snippet_version: None,
                    execution_mode: ExecExecutionMode::ShellTyped,
                    command_display: "echo recover".into(),
                    frozen_spec_json: serde_json::json!({}),
                    public_params_json: serde_json::json!({}),
                    shell: "bash".into(),
                    timeout_secs: 30,
                    parallelism: 2,
                    fail_fast: false,
                    runs,
                    secret_params: BTreeMap::new(),
                    secret_ttl_ms: None,
                    now,
                },
                &cipher,
            )
            .await
            .unwrap()
        else {
            panic!("expected Created");
        };
        let job_id = detail.job.job_id;
        let att_alpha = detail.attempts[0].attempt_id;
        let att_beta = detail.attempts[1].attempt_id;

        // Mark both started (`running`).
        dao.prepare_attempt_for_dispatch(tenant, att_alpha, &cipher, true, now)
            .await
            .unwrap();
        dao.prepare_attempt_for_dispatch(tenant, att_beta, &cipher, true, now)
            .await
            .unwrap();

        // Target beta completes normally with exit 0.
        dao.complete_attempt(&CompleteAttemptInput {
            tenant_id: tenant,
            attempt_id: att_beta,
            process_outcome: ExecProcessOutcome::Exited,
            exit_code: Some(0),
            containment_status: ExecContainmentStatus::ConfirmedClean,
            output_drain_status: ExecOutputDrainStatus::Complete,
            truncated_stdout_bytes: 0,
            truncated_stderr_bytes: 0,
            audit_id: None,
            now: now + Duration::seconds(5),
        })
        .await
        .unwrap();

        // Simulate transient PG outage preventing alpha's completion; reconciliation
        // runs past timeout + grace and records synthetic `unknown` on alpha!
        let (_, settled) = dao
            .reconcile_interrupted_attempts(
                now + Duration::seconds(100),
                60,
                now + Duration::seconds(200),
            )
            .await
            .unwrap();
        assert_eq!(settled, 1);

        let after_reconcile = dao.get_job_detail(tenant, job_id).await.unwrap();
        assert_eq!(after_reconcile.counts.succeeded, 1);
        assert_eq!(after_reconcile.counts.unknown, 1);
        assert!(after_reconcile.job.finished_at.is_some());

        // Delayed authoritative completion arrives for alpha (`exit_code = Some(0)`, `ConfirmedClean`)!
        let superseded = dao
            .complete_attempt(&CompleteAttemptInput {
                tenant_id: tenant,
                attempt_id: att_alpha,
                process_outcome: ExecProcessOutcome::Exited,
                exit_code: Some(0),
                containment_status: ExecContainmentStatus::ConfirmedClean,
                output_drain_status: ExecOutputDrainStatus::Complete,
                truncated_stdout_bytes: 0,
                truncated_stderr_bytes: 0,
                audit_id: Some("audit-alpha-recovered".into()),
                now: now + Duration::seconds(210),
            })
            .await
            .unwrap();
        assert!(superseded.applied_to_run);
        assert_eq!(superseded.derived_status, ExecRunStatus::Succeeded);
        assert!(superseded.job_finished);

        let after_supersede = dao.get_job_detail(tenant, job_id).await.unwrap();
        assert_eq!(after_supersede.counts.succeeded, 2);
        assert_eq!(after_supersede.counts.unknown, 0);
        let alpha_att = after_supersede
            .attempts
            .iter()
            .find(|a| a.attempt_id == att_alpha)
            .unwrap();
        assert_eq!(alpha_att.process_outcome, ExecProcessOutcome::Exited);
        assert_eq!(alpha_att.exit_code, Some(0));
        assert_eq!(
            alpha_att.containment_status,
            ExecContainmentStatus::ConfirmedClean
        );
        assert_eq!(
            alpha_att.audit_id.as_deref(),
            Some("audit-alpha-recovered")
        );

        // Conversely, a late synthetic `Unknown` MUST NOT clobber the authoritative `Exited(0)`!
        let late_unknown = dao
            .complete_attempt(&CompleteAttemptInput {
                tenant_id: tenant,
                attempt_id: att_alpha,
                process_outcome: ExecProcessOutcome::Unknown,
                exit_code: None,
                containment_status: ExecContainmentStatus::Unconfirmed,
                output_drain_status: ExecOutputDrainStatus::Pending,
                truncated_stdout_bytes: 0,
                truncated_stderr_bytes: 0,
                audit_id: None,
                now: now + Duration::seconds(220),
            })
            .await
            .unwrap();
        assert_eq!(late_unknown.derived_status, ExecRunStatus::Succeeded);
        let final_detail = dao.get_job_detail(tenant, job_id).await.unwrap();
        assert_eq!(final_detail.counts.succeeded, 2);
        assert_eq!(final_detail.counts.unknown, 0);
    }

    /// Board B #3: A worker entering `mark_run_running`, `renew_attempt_lease`,
    /// or `prepare_attempt_for_dispatch_with_lease` BEFORE lease expiry with a
    /// pre-lock Rust timestamp that blocks on a `FOR UPDATE` row lock until
    /// AFTER `lease_expires_at` passes MUST be rejected cleanly via live
    /// post-lock PostgreSQL `clock_timestamp()` (NOT `NOW()` or caller `$now`)!
    #[tokio::test]
    async fn pg_lock_wait_past_lease_expiry_rejects_admission_and_renewal_via_clock_timestamp() {
        let Some(env) = IsolatedExecDaoPg::connect().await else {
            eprintln!("MESHHARBOR_PHASE4_PG_URL unset — skipping PG clock_timestamp lock-wait test");
            return;
        };
        let dao = ExecJobsDao::new(&env.db);
        let cipher = ExecSecretCipher::derive_from_server_secret("board-b3-clock-kek");
        let tenant = ObjectId::new();
        let user = ObjectId::new();
        let now = Utc::now();
        let now_ms = now.timestamp_millis() as u64;

        let CreateJobOutcome::Created(detail) = dao
            .create_job_with_outbox(
                &CreateJobInput {
                    tenant_id: tenant,
                    created_by_user_id: user,
                    origin_agent_id: None,
                    origin_proof_json: None,
                    request_id: Uuid::new_v4(),
                    request_digest: [75u8; 32],
                    issued_at_unix_ms: now_ms,
                    expires_at_unix_ms: now_ms + 3_600_000,
                    target_selector: "lock-wait-race".into(),
                    snippet_id: None,
                    snippet_version: None,
                    execution_mode: ExecExecutionMode::ShellTyped,
                    command_display: "echo lockwait".into(),
                    frozen_spec_json: serde_json::json!({}),
                    public_params_json: serde_json::json!({}),
                    shell: "bash".into(),
                    timeout_secs: 60,
                    parallelism: 1,
                    fail_fast: false,
                    runs: vec![
                        CreateJobRunSeed {
                            agent_id: ObjectId::new(),
                            agent_name: "lock-a".into(),
                            dispatch_channel: ExecDispatchChannel::OnlineRpc,
                            initial_status: ExecRunStatus::Queued,
                        },
                        CreateJobRunSeed {
                            agent_id: ObjectId::new(),
                            agent_name: "lock-b".into(),
                            dispatch_channel: ExecDispatchChannel::OnlineRpc,
                            initial_status: ExecRunStatus::Queued,
                        },
                    ],
                    secret_params: BTreeMap::new(),
                    secret_ttl_ms: None,
                    now,
                },
                &cipher,
            )
            .await
            .unwrap()
        else {
            panic!("expected Created");
        };
        let job_id = detail.job.job_id;

        // 1. Worker A claims target 1, and we shorten its lease to 300ms from live PG clock.
        let batch_a = dao
            .claim_pending_outbox_attempts_with_lease(4, "worker-a", 60_000, now)
            .await
            .unwrap();
        assert_eq!(batch_a.len(), 1);
        let run_a_id = batch_a[0].1.run_id;
        let att_a_id = batch_a[0].2.attempt_id;

        sqlx::query(
            "UPDATE exec_job_attempts \
             SET lease_expires_at = clock_timestamp() + interval '300 milliseconds' \
             WHERE attempt_id = $1",
        )
        .bind(att_a_id)
        .execute(env.db.pool())
        .await
        .unwrap();

        // Capture a pre-lock timestamp strictly BEFORE `lease_expires_at`.
        let pre_lock_now = Utc::now() - Duration::seconds(2);

        // 2. Hold `exec_jobs FOR UPDATE` in a separate transaction so Worker A's
        //    admission, renewal, and dispatch-preparation transactions ALL begin
        //    and block BEFORE `lease_expires_at`, then unblock AFTER expiry!
        let mut blocker_tx = env.db.pool().begin().await.unwrap();
        let locked_job: Uuid = sqlx::query_scalar(
            "SELECT job_id FROM exec_jobs WHERE tenant_id = $1 AND job_id = $2 FOR UPDATE",
        )
        .bind(tenant)
        .bind(job_id)
        .fetch_one(&mut *blocker_tx)
        .await
        .unwrap();
        assert_eq!(locked_job, job_id);

        let dao_run = dao.clone();
        let h_running = tokio::spawn(async move {
            dao_run
                .mark_run_running(tenant, run_a_id, att_a_id, Some("worker-a"), pre_lock_now)
                .await
        });
        let dao_renew = dao.clone();
        let h_renew = tokio::spawn(async move {
            dao_renew
                .renew_attempt_lease(tenant, att_a_id, "worker-a", 60_000, pre_lock_now)
                .await
        });
        let dao_prep = dao.clone();
        let cipher_prep = cipher.clone();
        let h_prep = tokio::spawn(async move {
            dao_prep
                .prepare_attempt_for_dispatch_with_lease(
                    tenant,
                    att_a_id,
                    &cipher_prep,
                    Some("worker-a"),
                    false,
                    pre_lock_now,
                )
                .await
        });

        // Hold the lock across the 300ms expiry deadline in real PG wall-clock time!
        tokio::time::sleep(std::time::Duration::from_millis(450)).await;
        blocker_tx.commit().await.unwrap();

        let running_admitted = h_running.await.unwrap().unwrap();
        let renew_ok = h_renew.await.unwrap().unwrap();
        let prep_gate = h_prep.await.unwrap().unwrap();

        assert!(
            !running_admitted,
            "mark_run_running MUST reject claim expired during lock wait via PG clock_timestamp()"
        );
        assert!(
            !renew_ok,
            "renew_attempt_lease MUST reject unstarted claim expired during lock wait via PG clock_timestamp()"
        );
        assert!(
            matches!(prep_gate, AttemptDispatchGate::LeaseLost),
            "prepare_attempt_for_dispatch_with_lease MUST return LeaseLost after lock wait expiry, got {prep_gate:?}"
        );
        assert!(
            !dao.mark_run_unreachable(tenant, run_a_id, att_a_id, Some("worker-a"), pre_lock_now)
                .await
                .unwrap(),
            "mark_run_unreachable MUST reject expired lease even with stale caller timestamp"
        );
        assert!(
            !dao.mark_run_skipped(tenant, run_a_id, att_a_id, Some("worker-a"), pre_lock_now)
                .await
                .unwrap(),
            "mark_run_skipped MUST reject expired lease even with stale caller timestamp"
        );

        // Worker B calling `claim_pending_outbox_attempts_with_lease` (even with stale
        // `pre_lock_now`) evaluates live PG `clock_timestamp()` and cleanly claims target 2!
        let batch_b = dao
            .claim_pending_outbox_attempts_with_lease(4, "worker-b", 60_000, pre_lock_now)
            .await
            .unwrap();
        assert_eq!(batch_b.len(), 1);
        assert_ne!(batch_b[0].2.attempt_id, att_a_id);
    }
}
