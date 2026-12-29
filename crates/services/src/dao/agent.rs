// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! PostgreSQL 17 DAO for the `agents` table.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use meshharbor_db::{Database, sqlx};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::{
    AccessPolicy, Agent, AgentCaps, AgentStatus, ConfigReport, ConsentMode, DesiredConfig,
    DeviceNameState, DisplayInfo, ExecAnchor, ExecPolicy, ExternalAccessPolicy, InstallInfo,
    KeepBusyBrief, KeyRotationOutcome, KeyRotationReport, KeyRotationRequest, OsKind,
    OverlayIdentity, PeerRelayPolicy, SshPolicy, SshServiceEndpoint,
};
use sqlx::{Row, postgres::PgRow};

use super::base::{
    DaoError, DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err,
};

const AGENT_SELECT_COLS: &str = "\
    id, tenant_id, owner_user_id, enrolled_by, machine_id, \
    name, display_name, name_admin_set, name_sync_revision, name_sync_event_seq, \
    name_sync, tags, ephemeral, is_guest, ephemeral_ttl_secs, enroll_key_id, \
    enrolled_with_jti, os, arch, arch_emulated, agent_version, \
    companion_version, ssh_host_pubkey, peer_auth_key, agent_token_hash, token_gen, \
    token_exp, access_policy_rev, peer_relay_revision, status, last_seen_at, \
    last_presence, warm_relay_endpoint, connect_code, connect_code_rotated_at, public_ip, \
    physical_public_ip, physical_seen_at, last_clean_zone_id, last_clean_zone_at, pinned_zone_id, \
    relay_home, gpu_server, keep_busy, displays, capabilities, \
    access_policy, exec_policy, exec_anchor, ssh_service, install, \
    ssh_policy, peer_relay_policy, external_access_policy, desired_config, config_report, \
    key_rotation, key_rotation_report, overlay_identity, routes, advertised_routes, \
    relay_rtt, gpu_inventory, external_contained, external_contained_at, external_contained_reason, \
    external_exposure_epoch, created_at, updated_at, deleted_at";

/// SQL expression that atomically advances `access_policy_rev` when missing or
/// valid (`1..i64::MAX`), while preserving invalid (`<= 0`) or exhausted
/// (`i64::MAX`) counters without blocking restrictions, reassignments, or
/// removals.
const BUMP_ACCESS_POLICY_REV_EXPR: &str = "\
    CASE \
        WHEN access_policy_rev IS NULL THEN 1 \
        WHEN access_policy_rev > 0 AND access_policy_rev < 9223372036854775807 \
        THEN access_policy_rev + 1 \
        ELSE access_policy_rev \
    END";

pub struct AgentDao {
    db: Database,
}

/// Update mode for [`AgentDao::mark_external_contained_with_mode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainmentUpdateMode {
    /// Genuinely new external exposure event: mark all listed agents contained
    /// and strictly bump `external_exposure_epoch`.
    NewExposureEvent,
    /// Idempotent sync against an already-active exposure: update ONLY rows
    /// currently at `external_contained = FALSE`.
    OnlyIfUncontained,
    /// First-time linkage of an already-ended historical invitation: update
    /// ONLY rows at `external_contained = FALSE AND external_exposure_epoch = 0`
    /// so explicit `restore-trust` (`external_exposure_epoch > 0`) is preserved.
    OnlyIfNeverRestored,
}

/// FR-92 P7 — the slice of the agent row a heartbeat read BEFORE it wrote
/// ([`AgentDao::touch_heartbeat`]): what the device last said about keep
/// busy, the name to denormalise into a history row, and the projected
/// name-sync state + RPC words so idle heartbeats can skip redundant
/// `name_sync::reconcile` round trips.
#[derive(Debug, Clone)]
pub struct HeartbeatBefore {
    /// The previous stored brief; `None` = the device had not said (unknown,
    /// never "off").
    pub keep_busy: Option<KeepBusyBrief>,
    pub name: String,
    pub display_name: Option<String>,
    pub name_sync: Option<DeviceNameState>,
    pub rpc_caps: Vec<String>,
}

/// Lightweight projected slice of an agent row for admission revocation probes
/// (~140 B vs ~5.3 KB full `Agent`). Carries every field checked by
/// `auth_agent::refusal_reason_parts`, `generation_refusal`, and
/// `admission::authorize_user_id_watchdog`.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct AgentAdmissionFacts {
    #[serde(rename = "_id", alias = "id")]
    pub id: ObjectId,
    pub tenant_id: ObjectId,
    pub owner_user_id: ObjectId,
    #[serde(default)]
    pub deleted_at: Option<DateTime<Utc>>,
    pub status: AgentStatus,
    #[serde(default)]
    pub token_gen: u32,
}

/// Lightweight projected slice of a live agent row for batched business-zone
/// resolution during netmap fan-out (~120 B vs ~5.3 KB full `Agent`).
#[derive(Debug, Clone, serde::Deserialize)]
pub struct AgentZoneFacts {
    #[serde(rename = "_id", alias = "id")]
    pub id: ObjectId,
    pub tenant_id: ObjectId,
    pub machine_id: String,
    #[serde(default)]
    pub token_gen: u32,
}

/// Lightweight projected slice of a live agent row for `TenantZoneSnapshot`
/// (avoids fetching ~5.3 KB of full JSONB blobs per agent).
#[derive(Debug, Clone)]
pub struct AgentZoneProjection {
    pub id: ObjectId,
    pub machine_id: String,
    pub public_ip: Option<String>,
    pub physical_public_ip: Option<String>,
    pub physical_seen_at: Option<DateTime<Utc>>,
    pub last_clean_zone_id: Option<String>,
    pub pinned_zone_id: Option<String>,
    pub default_route_vpn: bool,
    pub peer_relay_serve: bool,
    pub peer_relay_static_endpoints: Vec<String>,
    pub peer_relay_revision: u64,
}

impl HeartbeatBefore {
    /// The label the device list shows: the admin's friendly name, else the
    /// machine's.
    pub fn label(&self) -> &str {
        self.display_name.as_deref().unwrap_or(&self.name)
    }
}

impl AgentDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    /// `install` is the enroll request's claim, already clamped by the route
    /// (FR-102 P3); `None` = the request did not say, stored as `unknown` so
    /// a row this code created can be told from one that predates it.
    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        &self,
        tenant_id: ObjectId,
        owner_user_id: ObjectId,
        name: String,
        machine_id: String,
        os: OsKind,
        agent_version: String,
        agent_token_hash: String,
        install: Option<InstallInfo>,
    ) -> DaoResult<Agent> {
        Self::create_on(
            self.db.pool(),
            tenant_id,
            owner_user_id,
            name,
            machine_id,
            os,
            agent_version,
            agent_token_hash,
            install,
        )
        .await
    }

    /// Transactional variant of [`Self::create`].
    #[allow(clippy::too_many_arguments)]
    pub async fn create_on<'e, E: sqlx::PgExecutor<'e>>(
        exec: E,
        tenant_id: ObjectId,
        owner_user_id: ObjectId,
        name: String,
        machine_id: String,
        os: OsKind,
        agent_version: String,
        agent_token_hash: String,
        install: Option<InstallInfo>,
    ) -> DaoResult<Agent> {
        let mut agent = Self::new_row(
            tenant_id,
            owner_user_id,
            name,
            machine_id,
            os,
            agent_version,
            agent_token_hash,
            install,
        );
        let id = Self::insert_on(exec, &agent).await?;
        agent.id = Some(id);
        Ok(agent)
    }

    /// FR-51 P2 — create a device that arrived on an EPHEMERAL enrollment
    /// key: same fresh row as [`Self::create`], stamped ephemeral with the
    /// key's TTL and the key's id. There is deliberately no rehydrate
    /// counterpart — an ephemeral enrollment must never revive or take over
    /// an existing row (FR-51 F1), so its caller treats a duplicate-key
    /// refusal as final.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_ephemeral(
        &self,
        tenant_id: ObjectId,
        owner_user_id: ObjectId,
        name: String,
        machine_id: String,
        os: OsKind,
        agent_version: String,
        key_id: ObjectId,
        ttl_secs: Option<u64>,
        install: Option<InstallInfo>,
    ) -> DaoResult<Agent> {
        Self::create_ephemeral_on(
            self.db.pool(),
            tenant_id,
            owner_user_id,
            name,
            machine_id,
            os,
            agent_version,
            key_id,
            ttl_secs,
            install,
        )
        .await
    }

    /// Transactional variant of [`Self::create_ephemeral`].
    #[allow(clippy::too_many_arguments)]
    pub async fn create_ephemeral_on<'e, E: sqlx::PgExecutor<'e>>(
        exec: E,
        tenant_id: ObjectId,
        owner_user_id: ObjectId,
        name: String,
        machine_id: String,
        os: OsKind,
        agent_version: String,
        key_id: ObjectId,
        ttl_secs: Option<u64>,
        install: Option<InstallInfo>,
    ) -> DaoResult<Agent> {
        let mut agent = Self::new_row(
            tenant_id,
            owner_user_id,
            name,
            machine_id,
            os,
            agent_version,
            String::new(),
            install,
        );
        agent.ephemeral = true;
        agent.ephemeral_ttl_secs = ttl_secs;
        agent.enroll_key_id = Some(key_id);
        let id = Self::insert_on(exec, &agent).await?;
        agent.id = Some(id);
        Ok(agent)
    }

    /// Create a fresh auto-enrolled Guest device in strict `ReceiveOnly`
    /// containment (`is_guest = true`, `external_contained = true`,
    /// `external_exposure_epoch = 1`, `ConsentMode::Auto` for owner/admin).
    #[allow(clippy::too_many_arguments)]
    pub async fn create_guest(
        &self,
        agent_id: Option<ObjectId>,
        tenant_id: ObjectId,
        owner_user_id: ObjectId,
        name: String,
        machine_id: String,
        os: OsKind,
        arch: Option<String>,
        agent_version: String,
        agent_token_hash: String,
        ssh_host_pubkey: Option<String>,
        install: Option<InstallInfo>,
    ) -> DaoResult<Agent> {
        Self::create_guest_on(
            self.db.pool(),
            agent_id,
            tenant_id,
            owner_user_id,
            name,
            machine_id,
            os,
            arch,
            agent_version,
            agent_token_hash,
            ssh_host_pubkey,
            install,
        )
        .await
    }

    /// Transactional variant of [`Self::create_guest`] so fresh-device checks
    /// and Guest row insertion run atomically under an advisory lock.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_guest_on<'e, E: sqlx::PgExecutor<'e>>(
        exec: E,
        agent_id: Option<ObjectId>,
        tenant_id: ObjectId,
        owner_user_id: ObjectId,
        name: String,
        machine_id: String,
        os: OsKind,
        arch: Option<String>,
        agent_version: String,
        agent_token_hash: String,
        ssh_host_pubkey: Option<String>,
        install: Option<InstallInfo>,
    ) -> DaoResult<Agent> {
        let mut agent = Self::new_row(
            tenant_id,
            owner_user_id,
            name,
            machine_id,
            os,
            agent_version,
            agent_token_hash,
            install,
        );
        let now = agent.created_at;
        agent.id = agent_id;
        agent.is_guest = true;
        agent.arch = arch.filter(|s| !s.trim().is_empty());
        if let Some(pubkey) = ssh_host_pubkey.filter(|s| !s.trim().is_empty()) {
            agent.ssh_host_pubkey = pubkey;
        }
        agent.external_contained = true;
        agent.external_contained_at = Some(now);
        agent.external_contained_reason = Some("guest_device".to_string());
        agent.external_exposure_epoch = 1;
        agent.access_policy = AccessPolicy {
            consent_mode: Some(ConsentMode::Auto),
            prompt_owner: Some(false),
            ..AccessPolicy::default()
        };
        let id = Self::insert_on(exec, &agent).await?;
        agent.id = Some(id);
        Ok(agent)
    }

    /// Returns `true` if ANY active (`deleted_at IS NULL`) agent row exists for
    /// `machine_id` across ALL tenants (normal, invited, ephemeral, or guest).
    pub async fn has_active_for_machine_id(&self, machine_id: &str) -> DaoResult<bool> {
        Self::has_active_for_machine_id_on(self.db.pool(), machine_id).await
    }

    /// Transactional variant of [`Self::has_active_for_machine_id`].
    pub async fn has_active_for_machine_id_on<'e, E: sqlx::PgExecutor<'e>>(
        exec: E,
        machine_id: &str,
    ) -> DaoResult<bool> {
        let trimmed = machine_id.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM agents WHERE machine_id = $1 AND deleted_at IS NULL)",
        )
        .bind(trimmed)
        .fetch_one(exec)
        .await
        .map_err(map_pg_err)
    }

    /// Acquire the schema-scoped per-`machine_id` transaction advisory lock
    /// shared across ALL enrollment paths (`guest-enroll`, `enroll_agent`, and
    /// `enroll_agent_ephemeral`) so concurrent enrollments on the same physical
    /// machine serialize cleanly.
    pub async fn lock_machine_enrollment_on<'e, E: sqlx::PgExecutor<'e>>(
        exec: E,
        machine_id: &str,
    ) -> DaoResult<()> {
        const LOCK_PREFIX: &str = "agent-enroll-machine:";
        let trimmed = machine_id.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        sqlx::query(
            "SELECT pg_advisory_xact_lock(
                 hashtextextended($1 || current_schema()::text || ':' || $2, 0)
             )",
        )
        .bind(LOCK_PREFIX)
        .bind(trimmed)
        .execute(exec)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// Atomically soft-delete every active (`deleted_at IS NULL`) Guest row for
    /// `machine_id`, bumping `token_gen` so its old guest JWT is immediately
    /// invalidated and returning the retired rows so the caller can disconnect
    /// live sockets and release overlay nodes.
    pub async fn retire_active_guests_by_machine_id(
        &self,
        machine_id: &str,
    ) -> DaoResult<Vec<Agent>> {
        Self::retire_active_guests_by_machine_id_on(self.db.pool(), machine_id).await
    }

    /// Clear the one-shot guest enrollment recovery nonce once a Guest agent
    /// connects for the first time so its enrollment nonce can never be replayed.
    pub async fn clear_guest_enroll_nonce(&self, agent_id: ObjectId) -> DaoResult<bool> {
        let res = sqlx::query(
            "UPDATE agents \
             SET guest_enroll_nonce_hash = NULL, \
                 guest_enroll_nonce_expires_at = NULL \
             WHERE id = $1 \
               AND is_guest = TRUE \
               AND (guest_enroll_nonce_hash IS NOT NULL OR guest_enroll_nonce_expires_at IS NOT NULL)",
        )
        .bind(agent_id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Transactional variant of [`Self::retire_active_guests_by_machine_id`].
    pub async fn retire_active_guests_by_machine_id_on<'e, E: sqlx::PgExecutor<'e>>(
        exec: E,
        machine_id: &str,
    ) -> DaoResult<Vec<Agent>> {
        let trimmed = machine_id.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let now = meshharbor_id::now_ms_truncated();
        let sql = format!(
            "UPDATE agents \
             SET deleted_at = $2, \
                 status = 'unenrolled', \
                 token_gen = token_gen + 1, \
                 updated_at = $2 \
             WHERE machine_id = $1 \
               AND is_guest = TRUE \
               AND deleted_at IS NULL \
             RETURNING {AGENT_SELECT_COLS}"
        );
        let rows = sqlx::query(&sql)
            .bind(trimmed)
            .bind(now)
            .fetch_all(exec)
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_agent).collect()
    }

    /// Insert a fully constructed [`Agent`] row and return its [`ObjectId`].
    pub async fn insert(&self, agent: &Agent) -> DaoResult<ObjectId> {
        Self::insert_on(self.db.pool(), agent).await
    }

    /// Transactional variant of [`Self::insert`].
    pub async fn insert_on<'e, E: sqlx::PgExecutor<'e>>(
        exec: E,
        agent: &Agent,
    ) -> DaoResult<ObjectId> {
        let id = agent.id.unwrap_or_else(ObjectId::new);
        let name_sync_revision = agent.name_sync.as_ref().map_or(0, |s| s.revision);
        let name_sync_event_seq = agent.name_sync.as_ref().map_or(0, |s| s.event_seq);
        let name_sync_json = agent
            .name_sync
            .as_ref()
            .map(PgDaoHelpers::to_jsonb)
            .transpose()?;
        let ephemeral_ttl_secs = agent
            .ephemeral_ttl_secs
            .map(|v| i64::try_from(v).unwrap_or(i64::MAX));
        let token_gen = i64::from(agent.token_gen);
        let access_policy_rev = agent.access_policy_rev;
        let peer_relay_revision = i64::try_from(agent.peer_relay_revision).unwrap_or(i64::MAX);
        let keep_busy_json = agent
            .keep_busy
            .as_ref()
            .map(PgDaoHelpers::to_jsonb)
            .transpose()?;
        let displays_json = PgDaoHelpers::to_jsonb(&agent.displays)?;
        let capabilities_json = PgDaoHelpers::to_jsonb(&agent.capabilities)?;
        let access_policy_json = PgDaoHelpers::to_jsonb(&agent.access_policy)?;
        let exec_policy_json = PgDaoHelpers::to_jsonb(&agent.exec_policy)?;
        let exec_anchor_json = agent
            .exec_anchor
            .as_ref()
            .map(PgDaoHelpers::to_jsonb)
            .transpose()?;
        let ssh_service_json = agent
            .ssh_service
            .as_ref()
            .map(PgDaoHelpers::to_jsonb)
            .transpose()?;
        let install_json = agent
            .install
            .as_ref()
            .map(PgDaoHelpers::to_jsonb)
            .transpose()?;
        let ssh_policy_json = PgDaoHelpers::to_jsonb(&agent.ssh_policy)?;
        let peer_relay_policy_json = PgDaoHelpers::to_jsonb(&agent.peer_relay_policy)?;
        let external_access_policy_json = PgDaoHelpers::to_jsonb(&agent.external_access_policy)?;
        let desired_config_json = PgDaoHelpers::to_jsonb(&agent.desired_config)?;
        let config_report_json = agent
            .config_report
            .as_ref()
            .map(PgDaoHelpers::to_jsonb)
            .transpose()?;
        let key_rotation_json = agent
            .key_rotation
            .as_ref()
            .map(PgDaoHelpers::to_jsonb)
            .transpose()?;
        let key_rotation_report_json = agent
            .key_rotation_report
            .as_ref()
            .map(PgDaoHelpers::to_jsonb)
            .transpose()?;
        let overlay_identity_json = agent
            .overlay_identity
            .as_ref()
            .map(PgDaoHelpers::to_jsonb)
            .transpose()?;
        let relay_rtt_json = agent
            .relay_rtt
            .as_ref()
            .map(PgDaoHelpers::to_jsonb)
            .transpose()?;
        let gpu_inventory_json = agent
            .gpu_inventory
            .as_ref()
            .map(PgDaoHelpers::to_jsonb)
            .transpose()?;
        let external_exposure_epoch =
            i64::try_from(agent.external_exposure_epoch).unwrap_or(i64::MAX);

        sqlx::query(
            "INSERT INTO agents (\
                id, tenant_id, owner_user_id, enrolled_by, machine_id, \
                name, display_name, name_admin_set, name_sync_revision, name_sync_event_seq, \
                name_sync, tags, ephemeral, is_guest, ephemeral_ttl_secs, enroll_key_id, \
                enrolled_with_jti, os, arch, arch_emulated, agent_version, \
                companion_version, ssh_host_pubkey, peer_auth_key, agent_token_hash, token_gen, \
                token_exp, access_policy_rev, peer_relay_revision, status, last_seen_at, \
                last_presence, warm_relay_endpoint, connect_code, connect_code_rotated_at, public_ip, \
                physical_public_ip, physical_seen_at, last_clean_zone_id, last_clean_zone_at, pinned_zone_id, \
                relay_home, gpu_server, keep_busy, displays, capabilities, \
                access_policy, exec_policy, exec_anchor, ssh_service, install, \
                ssh_policy, peer_relay_policy, external_access_policy, desired_config, config_report, \
                key_rotation, key_rotation_report, overlay_identity, routes, advertised_routes, \
                relay_rtt, gpu_inventory, external_contained, external_contained_at, external_contained_reason, \
                external_exposure_epoch, created_at, updated_at, deleted_at\
             ) VALUES (\
                $1, $2, $3, $4, $5, \
                $6, $7, $8, $9, $10, \
                $11, $12, $13, $14, $15, $16, \
                $17, $18, $19, $20, $21, \
                $22, $23, $24, $25, $26, \
                $27, $28, $29, $30, $31, \
                $32, $33, $34, $35, $36, \
                $37, $38, $39, $40, $41, \
                $42, $43, $44, $45, $46, \
                $47, $48, $49, $50, $51, \
                $52, $53, $54, $55, $56, \
                $57, $58, $59, $60, $61, \
                $62, $63, $64, $65, $66, \
                $67, $68, $69, $70\
             )",
        )
        .bind(id)
        .bind(agent.tenant_id)
        .bind(agent.owner_user_id)
        .bind(agent.enrolled_by)
        .bind(&agent.machine_id)
        .bind(&agent.name)
        .bind(agent.display_name.as_deref())
        .bind(agent.name_admin_set)
        .bind(name_sync_revision)
        .bind(name_sync_event_seq)
        .bind(name_sync_json)
        .bind(&agent.tags)
        .bind(agent.ephemeral)
        .bind(agent.is_guest)
        .bind(ephemeral_ttl_secs)
        .bind(agent.enroll_key_id)
        .bind(agent.enrolled_with_jti.as_deref())
        .bind(os_kind_as_str(agent.os))
        .bind(agent.arch.as_deref())
        .bind(agent.arch_emulated)
        .bind(&agent.agent_version)
        .bind(agent.companion_version.as_deref())
        .bind(&agent.ssh_host_pubkey)
        .bind(&agent.peer_auth_key)
        .bind(&agent.agent_token_hash)
        .bind(token_gen)
        .bind(agent.token_exp)
        .bind(access_policy_rev)
        .bind(peer_relay_revision)
        .bind(agent_status_as_str(agent.status))
        .bind(agent.last_seen_at)
        .bind(agent.last_presence.as_deref())
        .bind(agent.warm_relay_endpoint.as_deref())
        .bind(agent.connect_code.as_deref())
        .bind(agent.connect_code_rotated_at)
        .bind(agent.public_ip.as_deref())
        .bind(agent.physical_public_ip.as_deref())
        .bind(agent.physical_seen_at)
        .bind(agent.last_clean_zone_id.as_deref())
        .bind(agent.last_clean_zone_at)
        .bind(agent.pinned_zone_id.as_deref())
        .bind(agent.relay_home.as_deref())
        .bind(agent.gpu_server)
        .bind(keep_busy_json)
        .bind(displays_json)
        .bind(capabilities_json)
        .bind(access_policy_json)
        .bind(exec_policy_json)
        .bind(exec_anchor_json)
        .bind(ssh_service_json)
        .bind(install_json)
        .bind(ssh_policy_json)
        .bind(peer_relay_policy_json)
        .bind(external_access_policy_json)
        .bind(desired_config_json)
        .bind(config_report_json)
        .bind(key_rotation_json)
        .bind(key_rotation_report_json)
        .bind(overlay_identity_json)
        .bind(&agent.routes)
        .bind(&agent.advertised_routes)
        .bind(relay_rtt_json)
        .bind(gpu_inventory_json)
        .bind(agent.external_contained)
        .bind(agent.external_contained_at)
        .bind(agent.external_contained_reason.as_deref())
        .bind(external_exposure_epoch)
        .bind(agent.created_at)
        .bind(agent.updated_at)
        .bind(agent.deleted_at)
        .execute(exec)
        .await
        .map_err(map_pg_err)?;

        Ok(id)
    }

    /// The one place a fresh device row is shaped — both `create` paths call
    /// it, so a new `Agent` field is decided here exactly once. Public so a
    /// module's unit tests can shape a row the same way (FR-133).
    #[allow(clippy::too_many_arguments)]
    pub fn new_row(
        tenant_id: ObjectId,
        owner_user_id: ObjectId,
        name: String,
        machine_id: String,
        os: OsKind,
        agent_version: String,
        agent_token_hash: String,
        install: Option<InstallInfo>,
    ) -> Agent {
        let now = meshharbor_id::now_ms_truncated();
        Agent {
            id: None,
            tenant_id,
            owner_user_id,
            access_policy_rev: Some(1),
            enrolled_by: Some(owner_user_id),
            name: name.clone(),
            display_name: Some(name),
            tags: Vec::new(),
            name_admin_set: false,
            name_sync: None,
            machine_id,
            ephemeral: false,
            is_guest: false,
            ephemeral_ttl_secs: None,
            enroll_key_id: None,
            os,
            arch: None,
            arch_emulated: false,
            agent_version,
            companion_version: None,
            keep_busy: None,
            ssh_host_pubkey: String::new(),
            peer_auth_key: String::new(),
            agent_token_hash,
            token_gen: 0,
            token_exp: None,
            status: AgentStatus::Offline,
            last_seen_at: now,
            last_presence: None,
            warm_relay_endpoint: None,
            displays: Vec::new(),
            capabilities: AgentCaps::default(),
            access_policy: AccessPolicy::default(),
            exec_policy: ExecPolicy::default(),
            exec_anchor: None,
            ssh_service: None,
            enrolled_with_jti: None,
            install: Some(install.unwrap_or_else(InstallInfo::unknown)),
            ssh_policy: SshPolicy::default(),
            peer_relay_policy: Default::default(),
            peer_relay_revision: 0,
            public_ip: None,
            physical_public_ip: None,
            physical_seen_at: None,
            last_clean_zone_id: None,
            last_clean_zone_at: None,
            pinned_zone_id: None,
            external_access_policy: Default::default(),
            connect_code: None,
            connect_code_rotated_at: None,
            desired_config: DesiredConfig::default(),
            config_report: None,
            key_rotation: None,
            key_rotation_report: None,
            overlay_identity: None,
            routes: Vec::new(),
            advertised_routes: Vec::new(),
            relay_home: None,
            relay_rtt: None,
            gpu_server: false,
            gpu_inventory: None,
            external_contained: false,
            external_exposure_epoch: 0,
            external_contained_at: None,
            external_contained_reason: None,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        }
    }

    /// Look up any agent row (live or tombstone) by primary key.
    pub async fn find_by_id(&self, id: ObjectId) -> DaoResult<Agent> {
        Self::find_by_id_on(self.db.pool(), id).await
    }

    /// Read policy on the same connection as an existing row lock.
    pub async fn find_by_id_on<'e, E: sqlx::PgExecutor<'e>>(
        exec: E,
        id: ObjectId,
    ) -> DaoResult<Agent> {
        let sql = format!("SELECT {AGENT_SELECT_COLS} FROM agents WHERE id = $1");
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(exec)
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_agent(&row)
    }

    /// Alias of [`Self::find_any_in_tenant`]: look up any agent (live or tombstone)
    /// scoped to `tenant_id`.
    pub async fn find_by_id_in_tenant(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<Agent> {
        self.find_any_in_tenant(tenant_id, agent_id).await
    }

    /// Locate an agent by `(tenant_id, machine_id)` regardless of soft-delete
    /// state. The unique index on this pair is unconditional, so a soft-deleted
    /// row still occupies the slot — the enroll path calls this to detect that
    /// case and rehydrate via [`Self::rehydrate`] rather than failing with 23505.
    pub async fn find_by_tenant_and_machine(
        &self,
        tenant_id: ObjectId,
        machine_id: &str,
    ) -> DaoResult<Option<Agent>> {
        Self::find_by_tenant_and_machine_on(self.db.pool(), tenant_id, machine_id).await
    }

    /// Transactional variant of [`Self::find_by_tenant_and_machine`].
    pub async fn find_by_tenant_and_machine_on<'e, E: sqlx::PgExecutor<'e>>(
        exec: E,
        tenant_id: ObjectId,
        machine_id: &str,
    ) -> DaoResult<Option<Agent>> {
        let sql = format!(
            "SELECT {AGENT_SELECT_COLS} FROM agents WHERE tenant_id = $1 AND machine_id = $2"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(machine_id)
            .fetch_optional(exec)
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_agent).transpose()
    }

    /// Refresh an existing agent row at re-enrollment time: clear `deleted_at`
    /// (in case the row was soft-deleted), update os / agent_version from the
    /// new enrollment payload, bump `updated_at` and `access_policy_rev`.
    /// Returns the updated row so the caller can issue a fresh agent token against it.
    ///
    /// `name` is refreshed ONLY while `name_admin_set` is unset.
    /// `install` (FR-102 P3) is refreshed only when the re-enrolling request said how.
    pub async fn rehydrate(
        &self,
        agent_id: ObjectId,
        name: &str,
        os: OsKind,
        agent_version: &str,
        install: Option<&InstallInfo>,
    ) -> DaoResult<Agent> {
        self.rehydrate_with_identity(agent_id, name, os, agent_version, install, None)
            .await
    }

    /// For managed enrollments the caller must have verified possession of
    /// the current agent credential. Bind the write to that exact live row.
    /// A concurrent delete or a newly activated policy cannot be ignored.
    pub async fn rehydrate_with_identity(
        &self,
        agent_id: ObjectId,
        name: &str,
        os: OsKind,
        agent_version: &str,
        install: Option<&InstallInfo>,
        verified: Option<&Agent>,
    ) -> DaoResult<Agent> {
        self.rehydrate_from_enrollment(agent_id, name, os, agent_version, install, verified, None)
            .await
    }

    /// Serialize against the first consent as well as later withdrawals. A
    /// consent does not transfer to a new enrollment of the same machine.
    #[allow(clippy::too_many_arguments)]
    pub async fn rehydrate_from_enrollment(
        &self,
        agent_id: ObjectId,
        name: &str,
        os: OsKind,
        agent_version: &str,
        install: Option<&InstallInfo>,
        verified: Option<&Agent>,
        enrollment_jti: Option<&str>,
    ) -> DaoResult<Agent> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let updated = Self::rehydrate_from_enrollment_tx(
            &mut tx,
            agent_id,
            name,
            os,
            agent_version,
            install,
            verified,
            enrollment_jti,
        )
        .await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(updated)
    }

    /// Transactional variant of [`Self::rehydrate_from_enrollment`] so
    /// rehydration participates in the caller's machine-enrollment transaction.
    #[allow(clippy::too_many_arguments)]
    pub async fn rehydrate_from_enrollment_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        agent_id: ObjectId,
        name: &str,
        os: OsKind,
        agent_version: &str,
        install: Option<&InstallInfo>,
        verified: Option<&Agent>,
        enrollment_jti: Option<&str>,
    ) -> DaoResult<Agent> {
        sqlx::query("SELECT id FROM agents WHERE id=$1 FOR UPDATE")
            .bind(agent_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        // Recheck under the host lock. Only the original enrollment can
        // acknowledge an interrupted withdrawal. Dedicated devices leave
        // through the opt-in flow before they can join as another identity.
        let (protected, blocked): (bool, bool) = sqlx::query_as(
            "SELECT EXISTS(SELECT 1 FROM device_management_consents WHERE agent_id=$1),
                    EXISTS(SELECT 1 FROM device_management_consents
                            WHERE agent_id=$1 AND closing_revision IS NOT NULL)
                 OR EXISTS(SELECT 1 FROM device_invites i JOIN managed_intake_requests r
                    ON i.id=r.invite_id WHERE i.agent_id=$1 AND r.state='consumed' AND i.state='enrolled')",
        ).bind(agent_id).fetch_one(&mut **tx).await.map_err(map_pg_err)?;
        if blocked || (protected && (verified.is_none() || enrollment_jti.is_none())) {
            return Err(DaoError::NotFound);
        }
        let now = meshharbor_id::now_ms_truncated();
        let install_json = install.map(PgDaoHelpers::to_jsonb).transpose()?;

        let sql = format!(
            "UPDATE agents \
             SET os = $2, \
                 agent_version = $3, \
                 updated_at = $4, \
                 deleted_at = NULL, \
                 enrolled_with_jti = COALESCE($12::text, enrolled_with_jti), \
                 token_gen = CASE WHEN $13 THEN token_gen+1 ELSE token_gen END, \
                 install = CASE WHEN $5::jsonb IS NOT NULL THEN $5::jsonb ELSE install END, \
                 name = CASE WHEN name_admin_set IS NOT TRUE THEN $6 ELSE name END, \
                 access_policy_rev = {BUMP_ACCESS_POLICY_REV_EXPR} \
             WHERE id = $1 \
               AND (($7::text IS NULL AND NOT EXISTS ( \
                       SELECT 1 FROM management_grants g WHERE g.tenant_id = agents.tenant_id \
                    )) OR (id = $7 AND tenant_id = $8 AND owner_user_id = $9 \
                       AND machine_id = $10 AND token_gen = $11 \
                       AND enrolled_with_jti IS NOT DISTINCT FROM $14::text \
                       AND deleted_at IS NULL AND status IN ('online', 'offline'))) \
             RETURNING {AGENT_SELECT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(agent_id)
            .bind(os_kind_as_str(os))
            .bind(agent_version)
            .bind(now)
            .bind(install_json)
            .bind(name)
            .bind(verified.and_then(|a| a.id))
            .bind(verified.map(|a| a.tenant_id))
            .bind(verified.map(|a| a.owner_user_id))
            .bind(verified.map(|a| a.machine_id.as_str()))
            .bind(verified.map(|a| i64::from(a.token_gen)))
            .bind(enrollment_jti)
            // Rotate on every new registration, including the first one
            // after a legacy login. Routine token renewal never calls this.
            .bind(enrollment_jti.is_some())
            .bind(verified.and_then(|a| a.enrolled_with_jti.as_deref()))
            .fetch_optional(&mut **tx)
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;

        row_to_agent(&row)
    }

    /// FR-104 — fill the initial enrollment once. A re-enrollment that
    /// committed first owns the current registration.
    pub async fn record_enrollment(&self, agent_id: ObjectId, jti: &str) -> DaoResult<bool> {
        Self::record_enrollment_on(self.db.pool(), agent_id, jti).await
    }

    /// Transactional variant of [`Self::record_enrollment`].
    pub async fn record_enrollment_on<'e, E: sqlx::PgExecutor<'e>>(
        exec: E,
        agent_id: ObjectId,
        jti: &str,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let res =
            sqlx::query("UPDATE agents SET enrolled_with_jti = $2, updated_at = $3
                         WHERE id = $1 AND enrolled_with_jti IS NULL AND token_gen = 0")
                .bind(agent_id)
                .bind(jti)
                .bind(now)
                .execute(exec)
                .await
                .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn list_for_tenant(
        &self,
        tenant_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<Agent>> {
        self.list_for_tenant_filtered(tenant_id, None, params).await
    }

    pub async fn list_for_tenant_filtered(
        &self,
        tenant_id: ObjectId,
        owner_user_id: Option<ObjectId>,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<Agent>> {
        self.list_for_tenant_filtered_guests(tenant_id, owner_user_id, true, params)
            .await
    }

    /// Paginated active agents for a tenant with explicit guest-visibility gate
    /// so non-platform-admins never observe `is_guest = TRUE` rows or inflated totals.
    pub async fn list_for_tenant_filtered_guests(
        &self,
        tenant_id: ObjectId,
        owner_user_id: Option<ObjectId>,
        include_guests: bool,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<Agent>> {
        let guest_clause = if include_guests {
            ""
        } else {
            " AND NOT is_guest"
        };
        let (total, rows) = match owner_user_id {
            Some(owner) => {
                // Explicit owner filtering ALWAYS excludes Guest devices so
                // selecting the super-admin's personal account never mixes
                // Guests into their personal device list.
                let total: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM agents \
                     WHERE tenant_id = $1 AND deleted_at IS NULL AND owner_user_id = $2 AND NOT is_guest",
                )
                .bind(tenant_id)
                .bind(owner)
                .fetch_one(self.db.pool())
                .await
                .map_err(map_pg_err)?;

                let sql = format!(
                    "SELECT {AGENT_SELECT_COLS} FROM agents \
                     WHERE tenant_id = $1 AND deleted_at IS NULL AND owner_user_id = $2 AND NOT is_guest \
                     ORDER BY created_at DESC, id DESC \
                     LIMIT $3 OFFSET $4"
                );
                let rows = sqlx::query(&sql)
                    .bind(tenant_id)
                    .bind(owner)
                    .bind(params.limit())
                    .bind(params.offset())
                    .fetch_all(self.db.pool())
                    .await
                    .map_err(map_pg_err)?;
                (total, rows)
            }
            None => {
                let count_sql = format!(
                    "SELECT COUNT(*) FROM agents \
                     WHERE tenant_id = $1 AND deleted_at IS NULL{guest_clause}"
                );
                let total: i64 = sqlx::query_scalar(&count_sql)
                    .bind(tenant_id)
                    .fetch_one(self.db.pool())
                    .await
                    .map_err(map_pg_err)?;

                let sql = format!(
                    "SELECT {AGENT_SELECT_COLS} FROM agents \
                     WHERE tenant_id = $1 AND deleted_at IS NULL{guest_clause} \
                     ORDER BY created_at DESC, id DESC \
                     LIMIT $2 OFFSET $3"
                );
                let rows = sqlx::query(&sql)
                    .bind(tenant_id)
                    .bind(params.limit())
                    .bind(params.offset())
                    .fetch_all(self.db.pool())
                    .await
                    .map_err(map_pg_err)?;
                (total, rows)
            }
        };

        build_agent_page(rows, total, params)
    }

    /// Every non-tombstoned device in the tenant, unpaginated.
    ///
    /// For whole-org operations (archiving revokes them all) rather than UI
    /// lists — those want [`Self::list_for_tenant`] and its pagination.
    pub async fn list_all_active_for_tenant(&self, tenant_id: ObjectId) -> DaoResult<Vec<Agent>> {
        let sql = format!(
            "SELECT {AGENT_SELECT_COLS} FROM agents \
             WHERE tenant_id = $1 AND deleted_at IS NULL"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_agent).collect()
    }

    /// Lightweight projected query for `TenantZoneSnapshot` — fetches only the
    /// scalar zone/egress/relay columns needed for zone resolution without
    /// pulling ~5.3 KB of JSONB blobs per agent.
    pub async fn list_zone_projections_for_tenant(
        &self,
        tenant_id: ObjectId,
    ) -> DaoResult<Vec<AgentZoneProjection>> {
        let rows = sqlx::query(
            "SELECT \
                 id, \
                 machine_id, \
                 public_ip, \
                 physical_public_ip, \
                 physical_seen_at, \
                 last_clean_zone_id, \
                 pinned_zone_id, \
                 COALESCE((capabilities->>'default_route_vpn')::boolean, FALSE) AS default_route_vpn, \
                 COALESCE((peer_relay_policy->>'serve')::boolean, FALSE) AS peer_relay_serve, \
                 COALESCE(peer_relay_policy->'static_endpoints', '[]'::jsonb) AS peer_relay_static_endpoints, \
                 peer_relay_revision \
             FROM agents \
             WHERE tenant_id = $1 AND deleted_at IS NULL",
        )
        .bind(tenant_id)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let static_eps_val: serde_json::Value = row
                .try_get("peer_relay_static_endpoints")
                .map_err(map_pg_err)?;
            let peer_relay_static_endpoints: Vec<String> =
                serde_json::from_value(static_eps_val).unwrap_or_default();
            let rev_i64: i64 = row.try_get("peer_relay_revision").map_err(map_pg_err)?;
            out.push(AgentZoneProjection {
                id: row.try_get("id").map_err(map_pg_err)?,
                machine_id: row.try_get("machine_id").map_err(map_pg_err)?,
                public_ip: row.try_get("public_ip").map_err(map_pg_err)?,
                physical_public_ip: row.try_get("physical_public_ip").map_err(map_pg_err)?,
                physical_seen_at: row.try_get("physical_seen_at").map_err(map_pg_err)?,
                last_clean_zone_id: row.try_get("last_clean_zone_id").map_err(map_pg_err)?,
                pinned_zone_id: row.try_get("pinned_zone_id").map_err(map_pg_err)?,
                default_route_vpn: row.try_get("default_route_vpn").map_err(map_pg_err)?,
                peer_relay_serve: row.try_get("peer_relay_serve").map_err(map_pg_err)?,
                peer_relay_static_endpoints,
                peer_relay_revision: u64::try_from(rev_i64).unwrap_or(0),
            });
        }
        Ok(out)
    }

    /// IDs of every active (non-deleted, non-archived) tenant.
    pub async fn active_tenant_ids(&self) -> DaoResult<Vec<ObjectId>> {
        sqlx::query_scalar(
            "SELECT id FROM tenants WHERE deleted_at IS NULL AND is_archived IS NOT TRUE",
        )
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)
    }

    /// Every active (`deleted_at IS NULL`) device across `tenant_ids`, newest first.
    pub async fn list_all_active_for_tenants(
        &self,
        tenant_ids: &[ObjectId],
    ) -> DaoResult<Vec<Agent>> {
        if tenant_ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT {AGENT_SELECT_COLS} FROM agents \
             WHERE tenant_id = ANY($1::text[]) AND deleted_at IS NULL \
             ORDER BY created_at DESC, id DESC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_ids)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_agent).collect()
    }

    /// Batch-fetch active (`deleted_at IS NULL`) agents by `id`.
    pub async fn list_active_by_ids(&self, ids: &[ObjectId]) -> DaoResult<Vec<Agent>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT {AGENT_SELECT_COLS} FROM agents \
             WHERE id = ANY($1::text[]) AND deleted_at IS NULL"
        );
        let rows = sqlx::query(&sql)
            .bind(ids)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_agent).collect()
    }

    /// Every active (`deleted_at IS NULL`) device across all active (non-deleted,
    /// non-archived) tenants, newest first. Used by platform-admin cross-account
    /// fleet visibility.
    pub async fn list_all_active(&self) -> DaoResult<Vec<Agent>> {
        let sql = format!(
            "SELECT {AGENT_SELECT_COLS} FROM agents \
             WHERE deleted_at IS NULL \
               AND tenant_id IN ( \
                   SELECT id FROM tenants WHERE deleted_at IS NULL AND is_archived IS NOT TRUE \
               ) \
             ORDER BY created_at DESC, id DESC"
        );
        let rows = sqlx::query(&sql)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_agent).collect()
    }

    /// Paginated active (`deleted_at IS NULL`) devices across all active
    /// (non-deleted, non-archived) tenants, optionally narrowed to one owner.
    pub async fn list_all_active_paginated(
        &self,
        owner_user_id: Option<ObjectId>,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<Agent>> {
        let (total, rows) = match owner_user_id {
            Some(owner) => {
                let total: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM agents \
                     WHERE deleted_at IS NULL \
                       AND NOT is_guest \
                       AND owner_user_id = $1 \
                       AND tenant_id IN ( \
                           SELECT id FROM tenants WHERE deleted_at IS NULL AND is_archived IS NOT TRUE \
                       )",
                )
                .bind(owner)
                .fetch_one(self.db.pool())
                .await
                .map_err(map_pg_err)?;

                let sql = format!(
                    "SELECT {AGENT_SELECT_COLS} FROM agents \
                     WHERE deleted_at IS NULL \
                       AND NOT is_guest \
                       AND owner_user_id = $1 \
                       AND tenant_id IN ( \
                           SELECT id FROM tenants WHERE deleted_at IS NULL AND is_archived IS NOT TRUE \
                       ) \
                     ORDER BY created_at DESC, id DESC \
                     LIMIT $2 OFFSET $3"
                );
                let rows = sqlx::query(&sql)
                    .bind(owner)
                    .bind(params.limit())
                    .bind(params.offset())
                    .fetch_all(self.db.pool())
                    .await
                    .map_err(map_pg_err)?;
                (total, rows)
            }
            None => {
                let total: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM agents \
                     WHERE deleted_at IS NULL \
                       AND tenant_id IN ( \
                           SELECT id FROM tenants WHERE deleted_at IS NULL AND is_archived IS NOT TRUE \
                       )",
                )
                .fetch_one(self.db.pool())
                .await
                .map_err(map_pg_err)?;

                let sql = format!(
                    "SELECT {AGENT_SELECT_COLS} FROM agents \
                     WHERE deleted_at IS NULL \
                       AND tenant_id IN ( \
                           SELECT id FROM tenants WHERE deleted_at IS NULL AND is_archived IS NOT TRUE \
                       ) \
                     ORDER BY created_at DESC, id DESC \
                     LIMIT $1 OFFSET $2"
                );
                let rows = sqlx::query(&sql)
                    .bind(params.limit())
                    .bind(params.offset())
                    .fetch_all(self.db.pool())
                    .await
                    .map_err(map_pg_err)?;
                (total, rows)
            }
        };

        build_agent_page(rows, total, params)
    }

    /// FR-88 P1a — `(tenant_id, created_at)` of every device ever enrolled
    /// in any of `tenant_ids`, tombstones included.
    pub async fn enrollments_for_tenants(
        &self,
        tenant_ids: &[ObjectId],
    ) -> DaoResult<Vec<(ObjectId, DateTime<Utc>)>> {
        if tenant_ids.is_empty() {
            return Ok(Vec::new());
        }
        sqlx::query_as("SELECT tenant_id, created_at FROM agents WHERE tenant_id = ANY($1::text[])")
            .bind(tenant_ids)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)
    }

    /// S5 — active (non-tombstoned, non-guest) devices in the tenant, for the plan
    /// device-cap check at enrollment. Auto-enrolled Guest devices do not consume
    /// the super-admin home tenant's plan device quota.
    pub async fn count_active_for_tenant(&self, tenant_id: ObjectId) -> DaoResult<u64> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agents \
             WHERE tenant_id = $1 AND deleted_at IS NULL AND NOT is_guest",
        )
        .bind(tenant_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// The per-device lookup every per-agent route, write and session start
    /// wants: this id, this tenant, and LIVE. A removed device is `NotFound`.
    pub async fn find_live_in_tenant(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<Agent> {
        let sql = format!(
            "SELECT {AGENT_SELECT_COLS} FROM agents \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL"
        );
        let row = sqlx::query(&sql)
            .bind(agent_id)
            .bind(tenant_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_agent(&row)
    }

    /// The per-device lookup that also returns a TOMBSTONE — for revocation
    /// checks and audit views of removed devices.
    pub async fn find_any_in_tenant(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<Agent> {
        let sql =
            format!("SELECT {AGENT_SELECT_COLS} FROM agents WHERE id = $1 AND tenant_id = $2");
        let row = sqlx::query(&sql)
            .bind(agent_id)
            .bind(tenant_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_agent(&row)
    }

    /// Tombstone-aware device lookup within a tenant (includes soft-deleted rows).
    /// Returns `Ok(None)` when the row does not exist in `tenant_id` (e.g. purged
    /// or cross-tenant) and `Err(_)` on DB failure so authorization callers can
    /// fail closed deterministically.
    pub async fn find_in_tenant_including_deleted(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<Option<Agent>> {
        let sql =
            format!("SELECT {AGENT_SELECT_COLS} FROM agents WHERE id = $1 AND tenant_id = $2");
        let row = sqlx::query(&sql)
            .bind(agent_id)
            .bind(tenant_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_agent).transpose()
    }

    /// Projected twin of [`Self::find_any_in_tenant`] for periodic admission
    /// watchdogs that only need revocation/owner facts (~140 B instead of
    /// decoding the full ~5.3 KB `Agent`). Returns tombstones too so deleted
    /// rows still map to `refusal_reason` rather than `NotFound`.
    pub async fn find_admission_facts_in_tenant(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<AgentAdmissionFacts> {
        let row = sqlx::query(
            "SELECT id, tenant_id, owner_user_id, deleted_at, status, token_gen \
             FROM agents \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(agent_id)
        .bind(tenant_id)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?
        .ok_or(DaoError::NotFound)?;

        row_to_admission_facts(&row)
    }

    /// Batched projected admission lookup (`WHERE id = ANY($1::text[])`) for
    /// the single 5s reconciler. Returns tombstones too so deleted agents are
    /// cleanly distinguished from missing IDs.
    pub async fn find_admission_facts_batch(
        &self,
        agent_ids: &[ObjectId],
    ) -> DaoResult<Vec<AgentAdmissionFacts>> {
        if agent_ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT id, tenant_id, owner_user_id, deleted_at, status, token_gen \
             FROM agents \
             WHERE id = ANY($1::text[])",
        )
        .bind(agent_ids)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        rows.iter().map(row_to_admission_facts).collect()
    }

    /// Lightweight projected lookup for `owner_user_id` used by hot overlay
    /// ACL/source resolution instead of decoding the full ~5.3 KB `Agent`.
    pub async fn find_owner_user_id(&self, id: ObjectId) -> DaoResult<ObjectId> {
        sqlx::query_scalar("SELECT owner_user_id FROM agents WHERE id = $1")
            .bind(id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)
    }

    /// Batched projected lookup for `owner_user_id` across a set of agents.
    pub async fn find_owner_user_ids(
        &self,
        ids: &[ObjectId],
    ) -> DaoResult<HashMap<ObjectId, ObjectId>> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let rows: Vec<(ObjectId, ObjectId)> =
            sqlx::query_as("SELECT id, owner_user_id FROM agents WHERE id = ANY($1::text[])")
                .bind(ids)
                .fetch_all(self.db.pool())
                .await
                .map_err(map_pg_err)?;
        Ok(rows.into_iter().collect())
    }

    /// Batched projected lookup of live (`deleted_at IS NULL`) agent identity
    /// facts for business-zone resolution during a single netmap fan-out.
    pub async fn find_live_zone_facts_in_tenant(
        &self,
        tenant_id: ObjectId,
        ids: &[ObjectId],
    ) -> DaoResult<HashMap<ObjectId, AgentZoneFacts>> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let rows = sqlx::query(
            "SELECT id, tenant_id, machine_id, token_gen \
             FROM agents \
             WHERE id = ANY($1::text[]) AND tenant_id = $2 AND deleted_at IS NULL",
        )
        .bind(ids)
        .bind(tenant_id)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let mut out = HashMap::with_capacity(rows.len());
        for row in rows {
            let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
            let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
            let machine_id: String = row.try_get("machine_id").map_err(map_pg_err)?;
            let token_gen_i64: i64 = row.try_get("token_gen").map_err(map_pg_err)?;
            out.insert(
                id,
                AgentZoneFacts {
                    id,
                    tenant_id,
                    machine_id,
                    token_gen: u32::try_from(token_gen_i64).unwrap_or(0),
                },
            );
        }
        Ok(out)
    }

    /// FR-43 P2c — refresh only the capability blob, mid-connection.
    pub async fn update_capabilities(
        &self,
        agent_id: ObjectId,
        capabilities: &AgentCaps,
    ) -> DaoResult<bool> {
        let caps_json = PgDaoHelpers::to_jsonb(capabilities)?;
        let now = meshharbor_id::now_ms_truncated();
        let res = sqlx::query("UPDATE agents SET capabilities = $2, updated_at = $3 WHERE id = $1")
            .bind(agent_id)
            .bind(caps_json)
            .bind(now)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// FR-129 — the device's two-factor state, as it just answered a setup step.
    pub async fn set_two_factor_reported(&self, agent_id: ObjectId, on: bool) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let res = if on {
            sqlx::query(
                "UPDATE agents \
                 SET capabilities = jsonb_set(capabilities, '{two_factor}', 'true'::jsonb, true), \
                     updated_at = $2 \
                 WHERE id = $1",
            )
            .bind(agent_id)
            .bind(now)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?
        } else {
            sqlx::query(
                "UPDATE agents \
                 SET capabilities = capabilities - 'two_factor', \
                     updated_at = $2 \
                 WHERE id = $1",
            )
            .bind(agent_id)
            .bind(now)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?
        };
        Ok(res.rows_affected() > 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_hello(
        &self,
        agent_id: ObjectId,
        agent_version: &str,
        displays: &[DisplayInfo],
        capabilities: &AgentCaps,
        advertised_routes: &[String],
        ssh_host_pubkey: &str,
        peer_auth_key: &str,
        arch: &str,
        arch_emulated: bool,
        conn_id: &str,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let displays_json = PgDaoHelpers::to_jsonb(displays)?;
        let caps_json = PgDaoHelpers::to_jsonb(capabilities)?;

        // Installs `conn_id` inside `name_sync` JSONB, increments `name_sync_event_seq`,
        // preserves `name_sync_revision`, and clears `acked_revision`/`error` in the same
        // atomic write.
        let res = sqlx::query(
            "UPDATE agents \
             SET agent_version = $2, \
                 displays = $3, \
                 capabilities = $4, \
                 advertised_routes = $5, \
                 ssh_host_pubkey = $6, \
                 peer_auth_key = $7, \
                 status = 'online', \
                 last_seen_at = $11, \
                 updated_at = $11, \
                 guest_enroll_nonce_hash = NULL, \
                 guest_enroll_nonce_expires_at = NULL, \
                 arch = CASE WHEN $8 <> '' THEN $8 ELSE arch END, \
                 arch_emulated = CASE WHEN $8 <> '' THEN $9 ELSE arch_emulated END, \
                 name_sync_event_seq = name_sync_event_seq + 1, \
                 name_sync = jsonb_build_object(\
                     'revision', name_sync_revision, \
                     'event_seq', name_sync_event_seq + 1, \
                     'conn_id', $10::text\
                 ) \
             WHERE id = $1",
        )
        .bind(agent_id)
        .bind(agent_version)
        .bind(displays_json)
        .bind(caps_json)
        .bind(advertised_routes)
        .bind(ssh_host_pubkey)
        .bind(peer_auth_key)
        .bind(arch)
        .bind(arch_emulated)
        .bind(conn_id)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }

    /// #2552 — a connection's teardown: `Offline`, but only while the row
    /// still names `conn_id`, the connection that wrote its hello.
    pub async fn mark_offline_if_conn(&self, agent_id: ObjectId, conn_id: &str) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let res = sqlx::query(
            "UPDATE agents \
             SET status = 'offline', last_seen_at = $3, updated_at = $3 \
             WHERE id = $1 AND name_sync->>'conn_id' = $2",
        )
        .bind(agent_id)
        .bind(conn_id)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }

    pub async fn mark_status(&self, agent_id: ObjectId, status: AgentStatus) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let status_str = agent_status_as_str(status);
        let res = if matches!(status, AgentStatus::Quarantined) {
            let sql = format!(
                "UPDATE agents \
                 SET status = $2, \
                     last_seen_at = $3, \
                     updated_at = $3, \
                     access_policy_rev = {BUMP_ACCESS_POLICY_REV_EXPR} \
                 WHERE id = $1"
            );
            sqlx::query(&sql)
                .bind(agent_id)
                .bind(status_str)
                .bind(now)
                .execute(self.db.pool())
                .await
                .map_err(map_pg_err)?
        } else {
            sqlx::query(
                "UPDATE agents SET status = $2, last_seen_at = $3, updated_at = $3 WHERE id = $1",
            )
            .bind(agent_id)
            .bind(status_str)
            .bind(now)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?
        };
        Ok(res.rows_affected() > 0)
    }

    /// Refresh `last_seen_at`, `status = 'online'`, and optional warm-relay /
    /// companion-version / keep-busy state from a periodic agent heartbeat,
    /// returning the pre-update slice ([`HeartbeatBefore`]) atomically in a
    /// single PostgreSQL statement.
    pub async fn touch_heartbeat(
        &self,
        agent_id: ObjectId,
        warm_relay: Option<&str>,
        companion_version: Option<&str>,
        keep_busy: Option<&KeepBusyBrief>,
    ) -> DaoResult<Option<HeartbeatBefore>> {
        let now = meshharbor_id::now_ms_truncated();
        let keep_busy_json = keep_busy.map(PgDaoHelpers::to_jsonb).transpose()?;

        let row = sqlx::query(
            "WITH before AS ( \
                 SELECT id, keep_busy, name, display_name, name_sync, \
                        COALESCE(capabilities->'rpc', '[]'::jsonb) AS rpc_caps \
                 FROM agents \
                 WHERE id = $1 \
                 FOR UPDATE \
             ), \
             updated AS ( \
                 UPDATE agents \
                 SET last_seen_at = $2, \
                     status = 'online', \
                     warm_relay_endpoint = $3, \
                     companion_version = $4, \
                     keep_busy = $5, \
                     updated_at = $2 \
                 FROM before \
                 WHERE agents.id = before.id \
                 RETURNING agents.id \
             ) \
             SELECT before.keep_busy, before.name, before.display_name, \
                    before.name_sync, before.rpc_caps \
             FROM before \
             INNER JOIN updated ON updated.id = before.id",
        )
        .bind(agent_id)
        .bind(now)
        .bind(warm_relay)
        .bind(companion_version)
        .bind(keep_busy_json)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let Some(row) = row else {
            return Ok(None);
        };

        let before_keep_busy: Option<serde_json::Value> =
            row.try_get("keep_busy").map_err(map_pg_err)?;
        let before_name: String = row.try_get("name").map_err(map_pg_err)?;
        let before_display_name: Option<String> =
            row.try_get("display_name").map_err(map_pg_err)?;
        let before_name_sync: Option<serde_json::Value> =
            row.try_get("name_sync").map_err(map_pg_err)?;
        let before_rpc_val: serde_json::Value = row.try_get("rpc_caps").map_err(map_pg_err)?;

        Ok(Some(HeartbeatBefore {
            keep_busy: before_keep_busy.and_then(|v| serde_json::from_value(v).ok()),
            name: before_name,
            display_name: before_display_name,
            name_sync: before_name_sync.and_then(|v| serde_json::from_value(v).ok()),
            rpc_caps: serde_json::from_value::<Vec<String>>(before_rpc_val).unwrap_or_default(),
        }))
    }

    /// Batched HOT-friendly `last_seen_at` flush for connected agents using
    /// PostgreSQL `UNNEST`. Guarded on `a.status = 'online' AND a.deleted_at IS NULL`
    /// (plus matching `conn_id` when non-empty) so delayed heartbeats can NEVER
    /// resurrect disconnected or tombstoned agents (`CodexDesign-1` P0.18).
    pub async fn batch_touch_last_seen(
        &self,
        updates: &[(ObjectId, String, DateTime<Utc>)],
    ) -> DaoResult<u64> {
        if updates.is_empty() {
            return Ok(0);
        }

        let mut dedup: HashMap<ObjectId, (&str, DateTime<Utc>)> =
            HashMap::with_capacity(updates.len());
        for (id, conn_id, ts) in updates {
            dedup
                .entry(*id)
                .and_modify(|cur| {
                    if *ts >= cur.1 {
                        *cur = (conn_id.as_str(), *ts);
                    }
                })
                .or_insert((conn_id.as_str(), *ts));
        }

        let mut ids = Vec::with_capacity(dedup.len());
        let mut conn_ids = Vec::with_capacity(dedup.len());
        let mut timestamps = Vec::with_capacity(dedup.len());
        for (id, (conn_id, ts)) in dedup {
            ids.push(id);
            conn_ids.push(conn_id);
            timestamps.push(ts);
        }

        let res = sqlx::query(
            "UPDATE agents AS a \
             SET last_seen_at = GREATEST(a.last_seen_at, u.last_seen_at), \
                 updated_at = GREATEST(a.updated_at, u.last_seen_at) \
             FROM UNNEST($1::text[], $2::text[], $3::timestamptz[]) \
                  AS u(id, conn_id, last_seen_at) \
             WHERE a.id = u.id \
               AND a.status = 'online' \
               AND a.deleted_at IS NULL \
               AND (u.conn_id = '' OR a.name_sync->>'conn_id' = u.conn_id)",
        )
        .bind(&ids)
        .bind(&conn_ids)
        .bind(&timestamps)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected())
    }

    /// Multi-region relay PoPs: persist the agent's derived `relay_home` and
    /// its full probe table (observability).
    pub async fn set_relay_home(
        &self,
        agent_id: ObjectId,
        relay_home: Option<&str>,
        relay_rtt: &[meshharbor_remote_control::signaling::RelayRegionRtt],
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let rtt_json = PgDaoHelpers::to_jsonb(relay_rtt)?;
        let res = sqlx::query(
            "UPDATE agents \
             SET relay_home = $2, relay_rtt = $3, updated_at = $4 \
             WHERE id = $1",
        )
        .bind(agent_id)
        .bind(relay_home)
        .bind(rtt_json)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// FR-139 — mark or unmark an agent as a GPU server (tenant-scoped).
    pub async fn set_gpu_server(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        gpu_server: bool,
    ) -> DaoResult<bool> {
        Self::set_gpu_server_on(self.db.pool(), tenant_id, agent_id, gpu_server).await
    }

    /// Transactional variant of [`Self::set_gpu_server`].
    pub async fn set_gpu_server_on<'e, E: sqlx::PgExecutor<'e>>(
        exec: E,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        gpu_server: bool,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let res = sqlx::query(
            "UPDATE agents \
             SET gpu_server = $3, updated_at = $4 \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
        )
        .bind(agent_id)
        .bind(tenant_id)
        .bind(gpu_server)
        .bind(now)
        .execute(exec)
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// FR-139 — persist latest static GPU inventory reported by `rc:agent.gpu_inventory`.
    pub async fn set_gpu_inventory(
        &self,
        agent_id: ObjectId,
        inventory: &meshharbor_remote_control::gpu::GpuInventory,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let inv_json = PgDaoHelpers::to_jsonb(inventory)?;
        let res =
            sqlx::query("UPDATE agents SET gpu_inventory = $2, updated_at = $3 WHERE id = $1")
                .bind(agent_id)
                .bind(inv_json)
                .bind(now)
                .execute(self.db.pool())
                .await
                .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// FR-139 — list all live marked GPU servers in a tenant.
    pub async fn list_gpu_servers_in_tenant(&self, tenant_id: ObjectId) -> DaoResult<Vec<Agent>> {
        let sql = format!(
            "SELECT {AGENT_SELECT_COLS} FROM agents \
             WHERE tenant_id = $1 AND gpu_server = TRUE AND deleted_at IS NULL \
             ORDER BY name ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_agent).collect()
    }

    /// List all live marked GPU servers across all active (non-deleted, non-archived)
    /// organizations for PersonalWeb Super-Admin ownership view.
    pub async fn list_all_gpu_servers(&self) -> DaoResult<Vec<Agent>> {
        let cols: String = AGENT_SELECT_COLS
            .split(',')
            .map(|c| format!("a.{}", c.trim()))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT {cols} FROM agents a \
             JOIN tenants t ON t.id = a.tenant_id \
             WHERE a.gpu_server = TRUE AND a.deleted_at IS NULL \
               AND t.deleted_at IS NULL AND NOT t.is_archived \
             ORDER BY a.name ASC"
        );
        let rows = sqlx::query(&sql)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_agent).collect()
    }

    /// Phase A-1 graceful shutdown: bulk-offline the agents whose WSs
    /// this pod held (belt-and-braces behind the per-socket teardowns).
    pub async fn mark_status_many(&self, ids: &[ObjectId], status: AgentStatus) -> DaoResult<u64> {
        if ids.is_empty() {
            return Ok(0);
        }
        let now = meshharbor_id::now_ms_truncated();
        let res = sqlx::query(
            "UPDATE agents \
             SET status = $2, last_seen_at = $3, updated_at = $3 \
             WHERE id = ANY($1::text[])",
        )
        .bind(ids)
        .bind(agent_status_as_str(status))
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected())
    }

    /// P4 — CAS on the `last_presence` broadcast ledger. Returns `true` iff
    /// THIS caller moved the field. Tombstoned rows never match.
    pub async fn set_presence_if_changed(
        &self,
        agent_id: ObjectId,
        presence: &str,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let res = sqlx::query(
            "UPDATE agents \
             SET last_presence = $2, updated_at = $3 \
             WHERE id = $1 \
               AND deleted_at IS NULL \
               AND last_presence IS DISTINCT FROM $2",
        )
        .bind(agent_id)
        .bind(presence)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// P4 — the presence sweeper's scan set: every non-tombstoned row whose
    /// status still claims Online OR whose last broadcast presence was
    /// online/stale. Uses partial indexes `idx_agents_live_status` and
    /// `idx_agents_live_last_presence` (zero full-table scan).
    pub async fn find_presence_scan_set(&self) -> DaoResult<Vec<Agent>> {
        let sql = format!(
            "SELECT {AGENT_SELECT_COLS} FROM agents \
             WHERE deleted_at IS NULL \
               AND (status = 'online' OR last_presence IN ('online', 'stale'))"
        );
        let rows = sqlx::query(&sql)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_agent).collect()
    }

    /// P9 — batched heartbeat freshness for the overlay netmap's presence
    /// check: which of `ids` heartbeated within `within_ms`?
    pub async fn last_seen_fresh(
        &self,
        ids: &[ObjectId],
        within_ms: i64,
    ) -> DaoResult<HashMap<ObjectId, bool>> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let cutoff = meshharbor_id::from_millis(
            meshharbor_id::now_ms_truncated().timestamp_millis() - within_ms,
        );
        let rows: Vec<(ObjectId, DateTime<Utc>)> =
            sqlx::query_as("SELECT id, last_seen_at FROM agents WHERE id = ANY($1::text[])")
                .bind(ids)
                .fetch_all(self.db.pool())
                .await
                .map_err(map_pg_err)?;

        let mut out = HashMap::with_capacity(rows.len());
        for (id, last_seen_at) in rows {
            out.insert(id, last_seen_at > cutoff);
        }
        Ok(out)
    }

    /// Lightweight projected lookup for `(tenant_id, machine_id, name)` used
    /// by hot overlay frame handlers instead of decoding the full ~5.3 KB `Agent`.
    pub async fn find_identity_by_id(&self, id: ObjectId) -> DaoResult<(ObjectId, String, String)> {
        sqlx::query_as("SELECT tenant_id, machine_id, name FROM agents WHERE id = $1")
            .bind(id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)
    }

    pub async fn update_access_policy(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        policy: &AccessPolicy,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let policy_json = PgDaoHelpers::to_jsonb(policy)?;
        let sql = format!(
            "UPDATE agents \
             SET access_policy = $3, \
                 updated_at = $4, \
                 access_policy_rev = {BUMP_ACCESS_POLICY_REV_EXPR} \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL"
        );
        let res = sqlx::query(&sql)
            .bind(agent_id)
            .bind(tenant_id)
            .bind(policy_json)
            .bind(now)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Replace the device's Fleet-RPC policy (gate 3).
    pub async fn update_exec_policy(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        policy: &ExecPolicy,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let policy_json = PgDaoHelpers::to_jsonb(policy)?;
        let res = sqlx::query(
            "UPDATE agents \
             SET exec_policy = $3, updated_at = $4 \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
        )
        .bind(agent_id)
        .bind(tenant_id)
        .bind(policy_json)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Replace the device's meshharbor-SSH policy (gate 3) and bump `access_policy_rev`.
    pub async fn update_ssh_policy(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        policy: &SshPolicy,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let policy_json = PgDaoHelpers::to_jsonb(policy)?;
        let sql = format!(
            "UPDATE agents \
             SET ssh_policy = $3, \
                 updated_at = $4, \
                 access_policy_rev = {BUMP_ACCESS_POLICY_REV_EXPR} \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL"
        );
        let res = sqlx::query(&sql)
            .bind(agent_id)
            .bind(tenant_id)
            .bind(policy_json)
            .bind(now)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn set_exec_anchor(
        &self,
        agent_id: ObjectId,
        anchor: &ExecAnchor,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let anchor_json = PgDaoHelpers::to_jsonb(anchor)?;
        let sql = format!(
            "UPDATE agents \
             SET exec_anchor = $2, \
                 updated_at = $3, \
                 access_policy_rev = {BUMP_ACCESS_POLICY_REV_EXPR} \
             WHERE id = $1"
        );
        let res = sqlx::query(&sql)
            .bind(agent_id)
            .bind(anchor_json)
            .bind(now)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn clear_exec_anchor(&self, agent_id: ObjectId) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let sql = format!(
            "UPDATE agents \
             SET exec_anchor = NULL, \
                 updated_at = $2, \
                 access_policy_rev = {BUMP_ACCESS_POLICY_REV_EXPR} \
             WHERE id = $1"
        );
        let res = sqlx::query(&sql)
            .bind(agent_id)
            .bind(now)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// FR-19 gate 3 — replace the device's org-relay approval.
    pub async fn update_peer_relay_policy(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        policy: &PeerRelayPolicy,
    ) -> DaoResult<bool> {
        Ok(self
            .update_peer_relay_policy_versioned(tenant_id, agent_id, policy)
            .await?
            .is_some())
    }

    fn update_peer_relay_policy_atomic_sql() -> &'static str {
        "UPDATE agents \
         SET peer_relay_policy = CASE \
                 WHEN $5 THEN \
                     CASE \
                         WHEN jsonb_typeof(peer_relay_policy -> 'allowed_same_zone_relay_ids') = 'array' THEN \
                             jsonb_set( \
                                 ($3::jsonb - 'allowed_same_zone_relay_ids'), \
                                 '{allowed_same_zone_relay_ids}', \
                                 peer_relay_policy -> 'allowed_same_zone_relay_ids', \
                                 true \
                             ) \
                         ELSE ($3::jsonb - 'allowed_same_zone_relay_ids') \
                     END \
                 ELSE $3::jsonb \
             END, \
             peer_relay_revision = peer_relay_revision + 1, \
             updated_at = $4 \
         WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL \
         RETURNING peer_relay_revision, peer_relay_policy"
    }

    /// Atomically replace `peer_relay_policy` and increment `peer_relay_revision`,
    /// returning `(revision, persisted_policy)` when a live row matched.
    ///
    /// When `preserve_same_zone_allowlist` is `true` (legacy callers that omit
    /// `allowed_same_zone_relay_ids`), PostgreSQL preserves the row's current
    /// committed `allowed_same_zone_relay_ids` inside the same row-locked `UPDATE`
    /// so concurrent allowlist writes or clears cannot be clobbered or resurrected.
    pub async fn update_peer_relay_policy_atomic(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        policy: &PeerRelayPolicy,
        preserve_same_zone_allowlist: bool,
    ) -> DaoResult<Option<(u64, PeerRelayPolicy)>> {
        let now = meshharbor_id::now_ms_truncated();
        let policy_json = PgDaoHelpers::to_jsonb(policy)?;
        let row = sqlx::query(Self::update_peer_relay_policy_atomic_sql())
            .bind(agent_id)
            .bind(tenant_id)
            .bind(policy_json)
            .bind(now)
            .bind(preserve_same_zone_allowlist)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let rev: i64 = row.try_get("peer_relay_revision").map_err(map_pg_err)?;
        let saved_val: serde_json::Value =
            row.try_get("peer_relay_policy").map_err(map_pg_err)?;
        let saved: PeerRelayPolicy = PgDaoHelpers::from_jsonb(saved_val)?;
        Ok(Some((u64::try_from(rev).unwrap_or(0), saved)))
    }

    /// Atomically replace `peer_relay_policy` and increment `peer_relay_revision`,
    /// returning the new monotonic revision when a live row matched.
    pub async fn update_peer_relay_policy_versioned(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        policy: &PeerRelayPolicy,
    ) -> DaoResult<Option<u64>> {
        Ok(self
            .update_peer_relay_policy_atomic(tenant_id, agent_id, policy, false)
            .await?
            .map(|(rev, _)| rev))
    }

    /// Apply a signed single-use enrollment's explicit relay approval without
    /// replacing any other policy fields. Generation + live-row predicates
    /// prevent approving a removed/revived device from a stale enrollment read.
    pub async fn grant_relay_server(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        token_gen: u32,
    ) -> DaoResult<bool> {
        Self::grant_relay_server_on(self.db.pool(), tenant_id, agent_id, token_gen).await
    }

    /// Transactional variant of [`Self::grant_relay_server`].
    pub async fn grant_relay_server_on<'e, E: sqlx::PgExecutor<'e>>(
        exec: E,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        token_gen: u32,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let res = sqlx::query(
            "UPDATE agents \
             SET peer_relay_policy = jsonb_set(peer_relay_policy, '{serve}', 'true'::jsonb, true), \
                 peer_relay_revision = peer_relay_revision + 1, \
                 updated_at = $4 \
             WHERE id = $1 \
               AND tenant_id = $2 \
               AND deleted_at IS NULL \
               AND token_gen = $3",
        )
        .bind(agent_id)
        .bind(tenant_id)
        .bind(i64::from(token_gen))
        .bind(now)
        .execute(exec)
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() == 1)
    }

    /// FR-128 — the org's approved relays that run a management entry and were
    /// last seen at `public_ip`.
    pub async fn find_management_entries_at(
        &self,
        tenant_id: ObjectId,
        public_ip: &str,
    ) -> DaoResult<Vec<Agent>> {
        let sql = format!(
            "SELECT {AGENT_SELECT_COLS} FROM agents \
             WHERE tenant_id = $1 \
               AND deleted_at IS NULL \
               AND public_ip = $2 \
               AND (peer_relay_policy->>'serve')::boolean IS TRUE \
               AND jsonb_typeof(capabilities->'management_entry_port') = 'number'"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(public_ip)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_agent).collect()
    }

    /// Persist the agent's observed public IP on connect/hello.
    pub async fn update_public_ip(&self, agent_id: ObjectId, public_ip: &str) -> DaoResult<()> {
        if public_ip.is_empty() {
            return Ok(());
        }
        let now = meshharbor_id::now_ms_truncated();
        sqlx::query("UPDATE agents SET public_ip = $2, updated_at = $3 WHERE id = $1")
            .bind(agent_id)
            .bind(public_ip)
            .bind(now)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(())
    }

    /// FR-138 — persist a server-observed physical-uplink egress IP and timestamp
    /// from `POST /api/agent/self/egress-probe`. When `clean_zone_id` is `Some`,
    /// also records `last_clean_zone_id` + `last_clean_zone_at` atomically.
    pub async fn update_physical_egress(
        &self,
        agent_id: ObjectId,
        physical_public_ip: &str,
        seen_at: DateTime<Utc>,
        clean_zone_id: Option<&str>,
    ) -> DaoResult<()> {
        if physical_public_ip.is_empty() {
            return Ok(());
        }
        let now = meshharbor_id::now_ms_truncated();
        if let Some(zid) = clean_zone_id.filter(|s| !s.is_empty()) {
            sqlx::query(
                "UPDATE agents \
                 SET physical_public_ip = $2, \
                     physical_seen_at = $3, \
                     last_clean_zone_id = $4, \
                     last_clean_zone_at = $3, \
                     updated_at = $5 \
                 WHERE id = $1",
            )
            .bind(agent_id)
            .bind(physical_public_ip)
            .bind(seen_at)
            .bind(zid)
            .bind(now)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        } else {
            sqlx::query(
                "UPDATE agents \
                 SET physical_public_ip = $2, \
                     physical_seen_at = $3, \
                     updated_at = $4 \
                 WHERE id = $1",
            )
            .bind(agent_id)
            .bind(physical_public_ip)
            .bind(seen_at)
            .bind(now)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        }
        Ok(())
    }

    /// FR-138 — persist the last logical zone slug resolved cleanly without a VPN.
    pub async fn update_last_clean_zone(
        &self,
        agent_id: ObjectId,
        zone_id: &str,
        seen_at: DateTime<Utc>,
    ) -> DaoResult<()> {
        if zone_id.is_empty() {
            return Ok(());
        }
        let now = meshharbor_id::now_ms_truncated();
        sqlx::query(
            "UPDATE agents \
             SET last_clean_zone_id = $2, last_clean_zone_at = $3, updated_at = $4 \
             WHERE id = $1",
        )
        .bind(agent_id)
        .bind(zone_id)
        .bind(seen_at)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// Backfill `public_ip` from a public STUN `srflx` candidate when the
    /// control connection traversed a local/private proxy without a public IP.
    pub async fn set_public_ip_if_missing(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        public_ip: &str,
    ) -> DaoResult<bool> {
        if public_ip.is_empty() {
            return Ok(false);
        }
        let now = meshharbor_id::now_ms_truncated();
        let res = sqlx::query(
            "UPDATE agents \
             SET public_ip = $3, updated_at = $4 \
             WHERE id = $1 \
               AND tenant_id = $2 \
               AND deleted_at IS NULL \
               AND (public_ip IS NULL OR public_ip = '')",
        )
        .bind(agent_id)
        .bind(tenant_id)
        .bind(public_ip)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Update per-device pinned [`meshharbor_remote_control::models::NetworkZone`]
    /// (`MANAGE_AGENTS`). `None` clears `pinned_zone_id` (Auto mode); `Some(id)`
    /// sets it.
    pub async fn update_pinned_zone_id(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        pinned_zone_id: Option<&str>,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let res = sqlx::query(
            "UPDATE agents \
             SET pinned_zone_id = $3, updated_at = $4 \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
        )
        .bind(agent_id)
        .bind(tenant_id)
        .bind(pinned_zone_id)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() == 1)
    }

    /// Map of `agent_id -> pinned_zone_id` for live agents in `tenant_id` that
    /// currently hold a non-empty `pinned_zone_id`.
    pub async fn list_pinned_zone_ids(
        &self,
        tenant_id: ObjectId,
    ) -> DaoResult<HashMap<ObjectId, String>> {
        let rows: Vec<(ObjectId, String)> = sqlx::query_as(
            "SELECT id, pinned_zone_id FROM agents \
             WHERE tenant_id = $1 \
               AND deleted_at IS NULL \
               AND pinned_zone_id IS NOT NULL \
               AND pinned_zone_id <> ''",
        )
        .bind(tenant_id)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(rows.into_iter().collect())
    }

    /// Every live device the tenant has approved to serve as an org relay.
    pub async fn list_relay_approved(&self, tenant_id: ObjectId) -> DaoResult<Vec<Agent>> {
        let sql = format!(
            "SELECT {AGENT_SELECT_COLS} FROM agents \
             WHERE tenant_id = $1 \
               AND deleted_at IS NULL \
               AND (peer_relay_policy->>'serve')::boolean IS TRUE \
             ORDER BY name ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_agent).collect()
    }

    /// FR-52 gate 2 — replace the device's cross-org access approval.
    pub async fn update_external_access_policy(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        policy: &ExternalAccessPolicy,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let policy_json = PgDaoHelpers::to_jsonb(policy)?;
        let res = sqlx::query(
            "UPDATE agents \
             SET external_access_policy = $3, updated_at = $4 \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(agent_id)
        .bind(tenant_id)
        .bind(policy_json)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// FR-52 — mint or rotate the device's connect code.
    ///
    /// The unique partial index `uq_agents_connect_code` covers tombstones too
    /// so a removed device's code is never recycled.
    pub async fn set_connect_code(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        code: &str,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let res = sqlx::query(
            "UPDATE agents \
             SET connect_code = $3, connect_code_rotated_at = $4, updated_at = $4 \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(agent_id)
        .bind(tenant_id)
        .bind(code)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// FR-52 — resolve a canonical connect code to its live device.
    pub async fn find_by_connect_code(&self, code: &str) -> DaoResult<Option<Agent>> {
        let sql = format!(
            "SELECT {AGENT_SELECT_COLS} FROM agents \
             WHERE connect_code = $1 AND deleted_at IS NULL"
        );
        let row = sqlx::query(&sql)
            .bind(code)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_agent).transpose()
    }

    /// Every live device the tenant has approved for cross-org access.
    pub async fn list_external_approved(&self, tenant_id: ObjectId) -> DaoResult<Vec<Agent>> {
        let sql = format!(
            "SELECT {AGENT_SELECT_COLS} FROM agents \
             WHERE tenant_id = $1 \
               AND deleted_at IS NULL \
               AND (external_access_policy->>'approved')::boolean IS TRUE \
             ORDER BY name ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_agent).collect()
    }

    /// Record the DEVICE's own report on a pushed desired-config.
    pub async fn record_config_report(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        report: &ConfigReport,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let report_json = PgDaoHelpers::to_jsonb(report)?;
        let res = sqlx::query(
            "UPDATE agents \
             SET config_report = $3, updated_at = $4 \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(agent_id)
        .bind(tenant_id)
        .bind(report_json)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// FR-40 — record an operator's standing rotation order on the row.
    pub async fn record_key_rotation_request(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        request: &KeyRotationRequest,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let req_json = PgDaoHelpers::to_jsonb(request)?;
        let res = sqlx::query(
            "UPDATE agents \
             SET key_rotation = $3, updated_at = $4 \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
        )
        .bind(agent_id)
        .bind(tenant_id)
        .bind(req_json)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// FR-40 — stamp the moment an order reached a live socket. Guarded on
    /// `request_id` so a late delivery of a superseded order cannot mark the
    /// current one as delivered.
    pub async fn mark_key_rotation_delivered(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        request_id: &str,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let delivered_json = PgDaoHelpers::to_jsonb(&now)?;
        let res = sqlx::query(
            "UPDATE agents \
             SET key_rotation = jsonb_set(key_rotation, '{delivered_at}', $4::jsonb, true), \
                 updated_at = $5 \
             WHERE id = $1 \
               AND tenant_id = $2 \
               AND key_rotation->>'request_id' = $3",
        )
        .bind(agent_id)
        .bind(tenant_id)
        .bind(request_id)
        .bind(delivered_json)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// FR-40 — record the DEVICE's answer to a key-rotation order. A later
    /// refusal for the same `request_id` cannot overwrite an earlier `rotated`.
    pub async fn record_key_rotation_report(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        report: &KeyRotationReport,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let report_json = PgDaoHelpers::to_jsonb(report)?;
        let res = if report.outcome == KeyRotationOutcome::Rotated {
            sqlx::query(
                "UPDATE agents \
                 SET key_rotation_report = $3, updated_at = $4 \
                 WHERE id = $1 AND tenant_id = $2",
            )
            .bind(agent_id)
            .bind(tenant_id)
            .bind(report_json)
            .bind(now)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?
        } else {
            sqlx::query(
                "UPDATE agents \
                 SET key_rotation_report = $3, updated_at = $4 \
                 WHERE id = $1 \
                   AND tenant_id = $2 \
                   AND ( \
                       key_rotation_report IS NULL \
                       OR COALESCE(key_rotation_report->>'request_id', '') <> $5 \
                       OR COALESCE(key_rotation_report->>'outcome', '') <> 'rotated' \
                   )",
            )
            .bind(agent_id)
            .bind(tenant_id)
            .bind(report_json)
            .bind(now)
            .bind(&report.request_id)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?
        };
        Ok(res.rows_affected() > 0)
    }

    /// FR-40 — record what the device presented at its overlay join.
    pub async fn record_overlay_identity(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        identity: &OverlayIdentity,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let id_json = PgDaoHelpers::to_jsonb(identity)?;
        let res = sqlx::query(
            "UPDATE agents \
             SET overlay_identity = $3, updated_at = $4 \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(agent_id)
        .bind(tenant_id)
        .bind(id_json)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Replace the agent's advertised subnet-router CIDRs (mesh Phase 2).
    pub async fn update_routes(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        routes: &[String],
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let res = sqlx::query(
            "UPDATE agents \
             SET routes = $3, updated_at = $4 \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
        )
        .bind(agent_id)
        .bind(tenant_id)
        .bind(routes)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn rename(&self, tenant: ObjectId, agent: ObjectId, name: &str) -> DaoResult<bool> {
        Ok(self
            .rename_if_revision(tenant, agent, name, None)
            .await?
            .is_some())
    }

    /// Canonical name and revision change in ONE atomic PostgreSQL write.
    /// `None` is the administrator's unconditional new intent; `Some((rev, gen))`
    /// is a host's CAS proposal.
    pub async fn rename_if_revision(
        &self,
        tenant: ObjectId,
        agent: ObjectId,
        name: &str,
        expected: Option<(i64, u32)>,
    ) -> DaoResult<Option<Agent>> {
        let now = meshharbor_id::now_ms_truncated();
        let row = match expected {
            None => {
                let sql = format!(
                    "UPDATE agents \
                     SET name = $3, \
                         name_admin_set = TRUE, \
                         updated_at = $4, \
                         name_sync_revision = name_sync_revision + 1, \
                         name_sync_event_seq = name_sync_event_seq + 1, \
                         name_sync = (COALESCE(name_sync, '{{}}'::jsonb) - 'error') \
                             || jsonb_build_object( \
                                 'revision', name_sync_revision + 1, \
                                 'event_seq', name_sync_event_seq + 1 \
                             ) \
                     WHERE id = $1 \
                       AND tenant_id = $2 \
                       AND deleted_at IS NULL \
                       AND name_sync_revision < 9223372036854775807 \
                     RETURNING {AGENT_SELECT_COLS}"
                );
                sqlx::query(&sql)
                    .bind(agent)
                    .bind(tenant)
                    .bind(name)
                    .bind(now)
                    .fetch_optional(self.db.pool())
                    .await
                    .map_err(map_pg_err)?
            }
            Some((rev, generation)) => {
                if rev < 0 || rev == i64::MAX {
                    return Ok(None);
                }
                let sql = format!(
                    "UPDATE agents \
                     SET name = $3, \
                         name_admin_set = TRUE, \
                         updated_at = $4, \
                         name_sync_revision = name_sync_revision + 1, \
                         name_sync_event_seq = name_sync_event_seq + 1, \
                         name_sync = (COALESCE(name_sync, '{{}}'::jsonb) - 'error') \
                             || jsonb_build_object( \
                                 'revision', name_sync_revision + 1, \
                                 'event_seq', name_sync_event_seq + 1 \
                             ) \
                     WHERE id = $1 \
                       AND tenant_id = $2 \
                       AND deleted_at IS NULL \
                       AND name_sync_revision < 9223372036854775807 \
                       AND name_sync_revision = $5 \
                       AND token_gen = $6 \
                       AND COALESCE(capabilities->'rpc', '[]'::jsonb) @> '[\"device-name-sync\"]'::jsonb \
                       AND NOT (COALESCE(capabilities->'rpc', '[]'::jsonb) @> '[\"organization-name-alias\"]'::jsonb) \
                     RETURNING {AGENT_SELECT_COLS}"
                );
                sqlx::query(&sql)
                    .bind(agent)
                    .bind(tenant)
                    .bind(name)
                    .bind(now)
                    .bind(rev)
                    .bind(i64::from(generation))
                    .fetch_optional(self.db.pool())
                    .await
                    .map_err(map_pg_err)?
            }
        };

        row.as_ref().map(row_to_agent).transpose()
    }

    /// Only the current authenticated socket can acknowledge the CURRENT
    /// canonical name; a late failed ACK cannot downgrade a successful one.
    #[allow(clippy::too_many_arguments)]
    pub async fn acknowledge_name(
        &self,
        tenant: ObjectId,
        agent: ObjectId,
        conn: &str,
        revision: i64,
        name: &str,
        applied: bool,
        error: Option<String>,
    ) -> DaoResult<Option<Agent>> {
        let row = if applied {
            let sql = format!(
                "UPDATE agents \
                 SET name_sync_event_seq = name_sync_event_seq + 1, \
                     name_sync = (COALESCE(name_sync, '{{}}'::jsonb) - 'error') \
                         || jsonb_build_object( \
                             'revision', $5::bigint, \
                             'acked_revision', $5::bigint, \
                             'event_seq', name_sync_event_seq + 1 \
                         ) \
                 WHERE id = $1 \
                   AND tenant_id = $2 \
                   AND deleted_at IS NULL \
                   AND name_sync->>'conn_id' = $3 \
                   AND name = $4 \
                   AND name_sync_revision = $5 \
                 RETURNING {AGENT_SELECT_COLS}"
            );
            sqlx::query(&sql)
                .bind(agent)
                .bind(tenant)
                .bind(conn)
                .bind(name)
                .bind(revision)
                .fetch_optional(self.db.pool())
                .await
                .map_err(map_pg_err)?
        } else {
            let err_msg = error.unwrap_or_else(|| "device persistence failed".into());
            let rev_text = revision.to_string();
            let sql = format!(
                "UPDATE agents \
                 SET name_sync_event_seq = name_sync_event_seq + 1, \
                     name_sync = COALESCE(name_sync, '{{}}'::jsonb) \
                         || jsonb_build_object( \
                             'revision', $5::bigint, \
                             'error', $6::text, \
                             'event_seq', name_sync_event_seq + 1 \
                         ) \
                 WHERE id = $1 \
                   AND tenant_id = $2 \
                   AND deleted_at IS NULL \
                   AND name_sync->>'conn_id' = $3 \
                   AND name = $4 \
                   AND name_sync_revision = $5 \
                   AND (name_sync->>'acked_revision') IS DISTINCT FROM $7 \
                 RETURNING {AGENT_SELECT_COLS}"
            );
            sqlx::query(&sql)
                .bind(agent)
                .bind(tenant)
                .bind(conn)
                .bind(name)
                .bind(revision)
                .bind(err_msg)
                .bind(rev_text)
                .fetch_optional(self.db.pool())
                .await
                .map_err(map_pg_err)?
        };

        row.as_ref().map(row_to_agent).transpose()
    }

    pub async fn name_connected(
        &self,
        tenant: ObjectId,
        agent: ObjectId,
        conn: &str,
    ) -> DaoResult<Option<Agent>> {
        let sql = format!(
            "SELECT {AGENT_SELECT_COLS} FROM agents \
             WHERE id = $1 \
               AND tenant_id = $2 \
               AND deleted_at IS NULL \
               AND name_sync->>'conn_id' = $3"
        );
        let row = sqlx::query(&sql)
            .bind(agent)
            .bind(tenant)
            .bind(conn)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_agent).transpose()
    }

    /// Check whether another LIVE device in `tenant_id` already uses `candidate`
    /// as its effective display name (`display_name` when non-empty, otherwise
    /// `name`), compared case-insensitively.
    pub async fn has_duplicate_display_name(
        &self,
        tenant_id: ObjectId,
        candidate: &str,
        exclude_agent_id: ObjectId,
    ) -> DaoResult<bool> {
        let needle = candidate.trim();
        if needle.is_empty() {
            return Ok(false);
        }
        let rows: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT name, display_name FROM agents \
             WHERE tenant_id = $1 AND deleted_at IS NULL AND id <> $2",
        )
        .bind(tenant_id)
        .bind(exclude_agent_id)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(rows.into_iter().any(|(name, display_name)| {
            let effective = display_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(name.trim());
            effective.eq_ignore_ascii_case(needle)
        }))
    }

    /// Set/clear the friendly display label. Display-only — never propagates
    /// to the overlay/MagicDNS name.
    pub async fn set_display_name(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        display_name: Option<&str>,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let res = sqlx::query(
            "UPDATE agents \
             SET display_name = $3, updated_at = $4 \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
        )
        .bind(agent_id)
        .bind(tenant_id)
        .bind(display_name)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Replace the device's whole tag list (the UI edits it as a set).
    pub async fn set_tags(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        tags: &[String],
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let res = sqlx::query(
            "UPDATE agents \
             SET tags = $3, updated_at = $4 \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
        )
        .bind(agent_id)
        .bind(tenant_id)
        .bind(tags)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// FR-105 — record what this device's SYSTEM service published about its
    /// SSH endpoint. Written only while the row is LIVE and still carries the
    /// anchor the publishing credential named. Periodic same-content republishes
    /// refresh only `published_at` without advancing `access_policy_rev`.
    pub async fn publish_ssh_service(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        endpoint: &SshServiceEndpoint,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let ceiling_json = PgDaoHelpers::to_jsonb(&endpoint.ceiling)?;
        let published_at_json = PgDaoHelpers::to_jsonb(&endpoint.published_at)?;
        let endpoint_json = PgDaoHelpers::to_jsonb(endpoint)?;

        let sql = format!(
            "UPDATE agents \
             SET ssh_service = CASE \
                     WHEN ssh_service IS NOT NULL \
                      AND ssh_service->>'host_pubkey' = $4 \
                      AND ssh_service->'ceiling' = $5::jsonb \
                      AND ssh_service->>'anchor_id' = $3 \
                      AND COALESCE((ssh_service->>'one_command')::boolean, FALSE) = $6 \
                     THEN ssh_service || jsonb_build_object( \
                         'published_at', $7::jsonb, \
                         'one_command', $6::boolean \
                     ) \
                     ELSE $8::jsonb \
                 END, \
                 access_policy_rev = CASE \
                     WHEN ssh_service IS NOT NULL \
                      AND ssh_service->>'host_pubkey' = $4 \
                      AND ssh_service->'ceiling' = $5::jsonb \
                      AND ssh_service->>'anchor_id' = $3 \
                      AND COALESCE((ssh_service->>'one_command')::boolean, FALSE) = $6 \
                     THEN access_policy_rev \
                     WHEN access_policy_rev IS NULL THEN 1 \
                     WHEN access_policy_rev > 0 AND access_policy_rev < 9223372036854775807 \
                     THEN access_policy_rev + 1 \
                     ELSE access_policy_rev \
                 END, \
                 updated_at = $9 \
             WHERE id = $1 \
               AND tenant_id = $2 \
               AND deleted_at IS NULL \
               AND exec_anchor->>'anchor_id' = $3"
        );
        let res = sqlx::query(&sql)
            .bind(agent_id)
            .bind(tenant_id)
            .bind(endpoint.anchor_id.as_str())
            .bind(endpoint.host_pubkey.as_str())
            .bind(ceiling_json)
            .bind(endpoint.one_command)
            .bind(published_at_json)
            .bind(endpoint_json)
            .bind(now)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }

    /// Tombstone a LIVE row: sets `deleted_at = NOW()`, clears `exec_anchor = NULL`,
    /// bumps `token_gen = token_gen + 1` and `access_policy_rev`, and KEEPS
    /// `connect_code` intact so a removed device's code is never recycled.
    /// A repeat on a tombstone matches nothing and reports `false`.
    pub async fn soft_delete(&self, tenant_id: ObjectId, agent_id: ObjectId) -> DaoResult<bool> {
        let sql = format!(
            "UPDATE agents \
             SET deleted_at = NOW(), \
                 exec_anchor = NULL, \
                 token_gen = token_gen + 1, \
                 access_policy_rev = {BUMP_ACCESS_POLICY_REV_EXPR}, \
                 updated_at = NOW() \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL"
        );
        let res = sqlx::query(&sql)
            .bind(agent_id)
            .bind(tenant_id)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// FR-103: record the `exp` (unix seconds) of the token a device just
    /// connected with. `None` clears `token_exp`.
    pub async fn stamp_token_exp(
        &self,
        agent_id: ObjectId,
        exp_unix: Option<i64>,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let token_exp = exp_unix.map(|ts| meshharbor_id::from_millis(ts.saturating_mul(1000)));
        let res = sqlx::query("UPDATE agents SET token_exp = $2, updated_at = $3 WHERE id = $1")
            .bind(agent_id)
            .bind(token_exp)
            .bind(now)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// FR-51 — remove an EPHEMERAL row outright. Guarded on `ephemeral = TRUE`.
    pub async fn hard_delete_ephemeral(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<bool> {
        let res =
            sqlx::query("DELETE FROM agents WHERE id = $1 AND tenant_id = $2 AND ephemeral = TRUE")
                .bind(agent_id)
                .bind(tenant_id)
                .execute(self.db.pool())
                .await
                .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Remove an agent row outright by `(tenant_id, agent_id)`.
    pub async fn hard_delete_by_id(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<bool> {
        let res = sqlx::query("DELETE FROM agents WHERE id = $1 AND tenant_id = $2")
            .bind(agent_id)
            .bind(tenant_id)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Remove a soft-deleted agent tombstone outright by `(tenant_id, agent_id)`.
    /// Guarded on `deleted_at IS NOT NULL` so a concurrent rehydration can never
    /// have its live row deleted.
    pub async fn hard_delete_tombstone_by_id(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<bool> {
        Self::hard_delete_tombstone_by_id_on(self.db.pool(), tenant_id, agent_id).await
    }

    /// Transactional variant of [`Self::hard_delete_tombstone_by_id`].
    pub async fn hard_delete_tombstone_by_id_on<'e, E: sqlx::PgExecutor<'e>>(
        exec: E,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<bool> {
        let res = sqlx::query(
            "DELETE FROM agents WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NOT NULL",
        )
        .bind(agent_id)
        .bind(tenant_id)
        .execute(exec)
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// FR-51 — live, ephemeral rows silent for at least `min_silence_ms`.
    /// Uses partial index `idx_agents_ephemeral_reap`.
    pub async fn find_ephemeral_reap_candidates(
        &self,
        min_silence_ms: i64,
    ) -> DaoResult<Vec<Agent>> {
        let cutoff = meshharbor_id::from_millis(
            meshharbor_id::now_ms_truncated().timestamp_millis() - min_silence_ms,
        );
        let sql = format!(
            "SELECT {AGENT_SELECT_COLS} FROM agents \
             WHERE ephemeral = TRUE AND deleted_at IS NULL AND last_seen_at < $1"
        );
        let rows = sqlx::query(&sql)
            .bind(cutoff)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_agent).collect()
    }

    /// FR-51 — stamp a row ephemeral (with an optional per-device TTL override).
    pub async fn set_ephemeral(
        &self,
        agent_id: ObjectId,
        ttl_secs: Option<u64>,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let ttl = ttl_secs.map(|t| i64::try_from(t).unwrap_or(i64::MAX));
        let res = sqlx::query(
            "UPDATE agents \
             SET ephemeral = TRUE, ephemeral_ttl_secs = $2, updated_at = $3 \
             WHERE id = $1",
        )
        .bind(agent_id)
        .bind(ttl)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Reassign the device owner (a `MANAGE_AGENTS` admin action). Leaves
    /// `enrolled_by` untouched and atomically bumps `access_policy_rev`.
    pub async fn update_owner(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        owner_user_id: ObjectId,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let sql = format!(
            "UPDATE agents \
             SET owner_user_id = $3, \
                 updated_at = $4, \
                 access_policy_rev = {BUMP_ACCESS_POLICY_REV_EXPR} \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL"
        );
        let res = sqlx::query(&sql)
            .bind(agent_id)
            .bind(tenant_id)
            .bind(owner_user_id)
            .bind(now)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Update predicate for [`AgentDao::mark_external_contained_with_mode`].
    ///
    /// - [`ContainmentUpdateMode::NewExposureEvent`]: genuinely new share / invite
    ///   exposure — marks every listed agent contained AND strictly increments
    ///   `external_exposure_epoch` to invalidate pre-exposure `offline_cap`s and
    ///   `ReplyFlows`.
    /// - [`ContainmentUpdateMode::OnlyIfUncontained`]: idempotent sync against an
    ///   already-active exposure — ONLY updates rows still at `external_contained = FALSE`
    ///   so routine syncs never bump epochs or snap active `A -> B` connections.
    /// - [`ContainmentUpdateMode::OnlyIfNeverRestored`]: first-time linkage of an
    ///   already-ended historical invite — ONLY updates rows at
    ///   `external_contained = FALSE AND external_exposure_epoch = 0` so an
    ///   explicit `restore-trust` (`external_exposure_epoch > 0`) is never reversed.
    pub async fn mark_external_contained_with_mode(
        &self,
        agent_ids: &[ObjectId],
        reason: &str,
        now: DateTime<Utc>,
        mode: ContainmentUpdateMode,
    ) -> DaoResult<Vec<ObjectId>> {
        if agent_ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = Self::mark_external_contained_sql(mode);
        let rows = sqlx::query(&sql)
            .bind(agent_ids)
            .bind(now)
            .bind(reason)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter()
            .map(|r| r.try_get("id").map_err(map_pg_err))
            .collect()
    }

    /// Executor-generic variant of [`AgentDao::mark_external_contained_with_mode`]
    /// returning `(agent_id, tenant_id)` pairs directly inside a caller-managed
    /// PostgreSQL transaction.
    pub async fn mark_external_contained_with_mode_on<'e, E>(
        exec: E,
        agent_ids: &[ObjectId],
        reason: &str,
        now: DateTime<Utc>,
        mode: ContainmentUpdateMode,
    ) -> DaoResult<Vec<(ObjectId, ObjectId)>>
    where
        E: sqlx::PgExecutor<'e>,
    {
        if agent_ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = Self::mark_external_contained_returning_pairs_sql(mode);
        let rows = sqlx::query(&sql)
            .bind(agent_ids)
            .bind(now)
            .bind(reason)
            .fetch_all(exec)
            .await
            .map_err(map_pg_err)?;
        rows.iter()
            .map(|r| {
                let id: ObjectId = r.try_get("id").map_err(map_pg_err)?;
                let tid: ObjectId = r.try_get("tenant_id").map_err(map_pg_err)?;
                Ok((id, tid))
            })
            .collect()
    }

    fn containment_update_extra_predicate(mode: ContainmentUpdateMode) -> &'static str {
        match mode {
            ContainmentUpdateMode::NewExposureEvent => "",
            ContainmentUpdateMode::OnlyIfUncontained => " AND external_contained = FALSE",
            ContainmentUpdateMode::OnlyIfNeverRestored => {
                " AND external_contained = FALSE AND external_exposure_epoch = 0"
            }
        }
    }

    /// Build the exact `UPDATE agents ... RETURNING id` statement for `mode`.
    pub fn mark_external_contained_sql(mode: ContainmentUpdateMode) -> String {
        let extra_predicate = Self::containment_update_extra_predicate(mode);
        format!(
            "UPDATE agents \
             SET external_contained = TRUE, \
                 external_contained_at = COALESCE(external_contained_at, $2), \
                 external_contained_reason = $3, \
                 external_exposure_epoch = external_exposure_epoch + 1, \
                 ssh_policy = jsonb_set(COALESCE(ssh_policy, '{{}}'::jsonb), '{{can_originate}}', 'false'::jsonb, true), \
                 exec_policy = jsonb_set(COALESCE(exec_policy, '{{}}'::jsonb), '{{can_originate}}', 'false'::jsonb, true), \
                 access_policy_rev = {BUMP_ACCESS_POLICY_REV_EXPR}, \
                 updated_at = $2 \
             WHERE id = ANY($1){extra_predicate} \
             RETURNING id"
        )
    }

    /// Executor-generic variant of [`AgentDao::mark_external_contained_with_mode`]
    /// returning `(agent_id, tenant_id, external_exposure_epoch)` directly
    /// inside a caller-managed PostgreSQL transaction (R3-#5).
    pub async fn mark_external_contained_with_epochs_on<'e, E>(
        exec: E,
        agent_ids: &[ObjectId],
        reason: &str,
        now: DateTime<Utc>,
        mode: ContainmentUpdateMode,
    ) -> DaoResult<Vec<(ObjectId, ObjectId, u64)>>
    where
        E: sqlx::PgExecutor<'e>,
    {
        if agent_ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = Self::mark_external_contained_returning_epochs_sql(mode);
        let rows = sqlx::query(&sql)
            .bind(agent_ids)
            .bind(now)
            .bind(reason)
            .fetch_all(exec)
            .await
            .map_err(map_pg_err)?;
        rows.iter()
            .map(|r| {
                let id: ObjectId = r.try_get("id").map_err(map_pg_err)?;
                let tid: ObjectId = r.try_get("tenant_id").map_err(map_pg_err)?;
                let epoch_i64: i64 = r.try_get("external_exposure_epoch").map_err(map_pg_err)?;
                Ok((id, tid, u64::try_from(epoch_i64).unwrap_or(0)))
            })
            .collect()
    }

    /// Build the transactional `UPDATE agents ... RETURNING id, tenant_id, external_exposure_epoch`
    /// statement for `mode`.
    pub fn mark_external_contained_returning_epochs_sql(mode: ContainmentUpdateMode) -> String {
        let extra_predicate = Self::containment_update_extra_predicate(mode);
        format!(
            "UPDATE agents \
             SET external_contained = TRUE, \
                 external_contained_at = COALESCE(external_contained_at, $2), \
                 external_contained_reason = $3, \
                 external_exposure_epoch = external_exposure_epoch + 1, \
                 ssh_policy = jsonb_set(COALESCE(ssh_policy, '{{}}'::jsonb), '{{can_originate}}', 'false'::jsonb, true), \
                 exec_policy = jsonb_set(COALESCE(exec_policy, '{{}}'::jsonb), '{{can_originate}}', 'false'::jsonb, true), \
                 access_policy_rev = {BUMP_ACCESS_POLICY_REV_EXPR}, \
                 updated_at = $2 \
             WHERE id = ANY($1){extra_predicate} \
             RETURNING id, tenant_id, external_exposure_epoch"
        )
    }

    /// Build the transactional `UPDATE agents ... RETURNING id, tenant_id` statement for `mode`.
    pub fn mark_external_contained_returning_pairs_sql(mode: ContainmentUpdateMode) -> String {
        let extra_predicate = Self::containment_update_extra_predicate(mode);
        format!(
            "UPDATE agents \
             SET external_contained = TRUE, \
                 external_contained_at = COALESCE(external_contained_at, $2), \
                 external_contained_reason = $3, \
                 external_exposure_epoch = external_exposure_epoch + 1, \
                 ssh_policy = jsonb_set(COALESCE(ssh_policy, '{{}}'::jsonb), '{{can_originate}}', 'false'::jsonb, true), \
                 exec_policy = jsonb_set(COALESCE(exec_policy, '{{}}'::jsonb), '{{can_originate}}', 'false'::jsonb, true), \
                 access_policy_rev = {BUMP_ACCESS_POLICY_REV_EXPR}, \
                 updated_at = $2 \
             WHERE id = ANY($1){extra_predicate} \
             RETURNING id, tenant_id"
        )
    }

    /// Atomically place every agent in `agent_ids` into persistent
    /// `external_contained = TRUE` (`DeviceTrust::ReceiveOnly`), bumping
    /// `external_exposure_epoch` and clearing `can_originate` on both SSH and Exec.
    pub async fn mark_external_contained(
        &self,
        agent_ids: &[ObjectId],
        reason: &str,
        now: DateTime<Utc>,
    ) -> DaoResult<u64> {
        let updated = self
            .mark_external_contained_with_mode(
                agent_ids,
                reason,
                now,
                ContainmentUpdateMode::NewExposureEvent,
            )
            .await?;
        Ok(updated.len() as u64)
    }

    /// Return all live non-guest agent IDs (across all tenants) sharing a non-empty `machine_id`.
    pub async fn find_sibling_ids_by_machine_id(&self, machine_id: &str) -> DaoResult<Vec<ObjectId>> {
        let trimmed = machine_id.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT id FROM agents \
             WHERE machine_id = $1 AND deleted_at IS NULL AND NOT is_guest \
             ORDER BY id ASC",
        )
        .bind(trimmed)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        rows.iter()
            .map(|r| r.try_get("id").map_err(map_pg_err))
            .collect()
    }

    /// Explicitly restore external trust on `agent_id` after all active shares
    /// and device invitations have ended. Clears `external_contained`, bumps
    /// `external_exposure_epoch` so pre-restoration offline caps stay revoked,
    /// and keeps `can_originate = false` until explicitly re-enabled by an admin.
    pub async fn restore_external_trust(
        &self,
        agent_id: ObjectId,
        now: DateTime<Utc>,
    ) -> DaoResult<bool> {
        let restored = Self::restore_external_trust_batch_on(self.db.pool(), &[agent_id], now).await?;
        Ok(!restored.is_empty())
    }

    /// SQL used by [`AgentDao::restore_external_trust_batch_on`] to restore all
    /// eligible host-family enrollments atomically in a single statement.
    ///
    /// For previously-contained rows (`external_contained = TRUE`), clears
    /// containment, strictly increments `external_exposure_epoch`, keeps
    /// `can_originate = false` on both SSH and Exec, and bumps
    /// `access_policy_rev`.
    ///
    /// For already-uncontained siblings (`external_contained = FALSE`, e.g.
    /// epoch-0 siblings stamped during host-family restoration in R3-#6),
    /// stamps `external_exposure_epoch = GREATEST(external_exposure_epoch, 1)`
    /// so delayed historical `self_link` (`OnlyIfNeverRestored`) can never
    /// re-contain the family while preserving their existing trusted
    /// `ssh_policy`, `exec_policy`, and `access_policy_rev` verbatim.
    pub fn restore_external_trust_batch_sql() -> String {
        format!(
            "UPDATE agents \
             SET external_contained = FALSE, \
                 external_contained_at = NULL, \
                 external_contained_reason = NULL, \
                 external_exposure_epoch = CASE \
                     WHEN external_contained THEN external_exposure_epoch + 1 \
                     ELSE GREATEST(external_exposure_epoch, 1) \
                 END, \
                 ssh_policy = CASE \
                     WHEN external_contained THEN jsonb_set(COALESCE(ssh_policy, '{{}}'::jsonb), '{{can_originate}}', 'false'::jsonb, true) \
                     ELSE ssh_policy \
                 END, \
                 exec_policy = CASE \
                     WHEN external_contained THEN jsonb_set(COALESCE(exec_policy, '{{}}'::jsonb), '{{can_originate}}', 'false'::jsonb, true) \
                     ELSE exec_policy \
                 END, \
                 access_policy_rev = CASE \
                     WHEN external_contained THEN {BUMP_ACCESS_POLICY_REV_EXPR} \
                     ELSE access_policy_rev \
                 END, \
                 updated_at = $2 \
             WHERE id = ANY($1) AND deleted_at IS NULL \
             RETURNING id, tenant_id"
        )
    }

    /// Atomically restore external trust across every live agent in `agent_ids`
    /// inside a caller-managed executor or PostgreSQL transaction, returning
    /// every updated `(agent_id, tenant_id)` pair.
    pub async fn restore_external_trust_batch_on<'e, E>(
        exec: E,
        agent_ids: &[ObjectId],
        now: DateTime<Utc>,
    ) -> DaoResult<Vec<(ObjectId, ObjectId)>>
    where
        E: sqlx::PgExecutor<'e>,
    {
        if agent_ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = Self::restore_external_trust_batch_sql();
        let rows = sqlx::query(&sql)
            .bind(agent_ids)
            .bind(now)
            .fetch_all(exec)
            .await
            .map_err(map_pg_err)?;
        rows.iter()
            .map(|r| {
                let id: ObjectId = r.try_get("id").map_err(map_pg_err)?;
                let tid: ObjectId = r.try_get("tenant_id").map_err(map_pg_err)?;
                Ok((id, tid))
            })
            .collect()
    }

    /// Lightweight batched projection of `(external_contained, external_exposure_epoch)`
    /// for all live agents in `tenant_id` (used by overlay netmap and DERP ACL shaping).
    pub async fn list_containment_facts_for_tenant(
        &self,
        tenant_id: ObjectId,
    ) -> DaoResult<HashMap<ObjectId, (bool, u64)>> {
        let rows = sqlx::query(
            "SELECT id, external_contained, external_exposure_epoch \
             FROM agents \
             WHERE tenant_id = $1 AND deleted_at IS NULL",
        )
        .bind(tenant_id)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        let mut out = HashMap::with_capacity(rows.len());
        for r in rows {
            let id: ObjectId = r.try_get("id").map_err(map_pg_err)?;
            let contained: bool = r.try_get("external_contained").map_err(map_pg_err)?;
            let epoch_i64: i64 = r.try_get("external_exposure_epoch").map_err(map_pg_err)?;
            out.insert(id, (contained, u64::try_from(epoch_i64).unwrap_or(0)));
        }
        Ok(out)
    }
}

fn build_agent_page(
    rows: Vec<PgRow>,
    total: i64,
    params: &PaginationParams,
) -> DaoResult<PaginatedResult<Agent>> {
    let items = rows
        .iter()
        .map(row_to_agent)
        .collect::<DaoResult<Vec<_>>>()?;
    let total_u64 = u64::try_from(total).unwrap_or(0);
    let per_page = params.clamped_per_page();
    Ok(PaginatedResult {
        items,
        total: total_u64,
        page: params.page.max(1),
        per_page,
        total_pages: PgDaoHelpers::total_pages(total_u64, per_page),
    })
}

fn row_to_admission_facts(row: &PgRow) -> DaoResult<AgentAdmissionFacts> {
    let status_str: String = row.try_get("status").map_err(map_pg_err)?;
    let token_gen_i64: i64 = row.try_get("token_gen").map_err(map_pg_err)?;
    Ok(AgentAdmissionFacts {
        id: row.try_get("id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        owner_user_id: row.try_get("owner_user_id").map_err(map_pg_err)?,
        deleted_at: row.try_get("deleted_at").map_err(map_pg_err)?,
        status: parse_agent_status(&status_str)?,
        token_gen: u32::try_from(token_gen_i64).unwrap_or(0),
    })
}

fn row_to_agent(row: &PgRow) -> DaoResult<Agent> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let name_sync_revision: i64 = row.try_get("name_sync_revision").map_err(map_pg_err)?;
    let name_sync_event_seq: i64 = row.try_get("name_sync_event_seq").map_err(map_pg_err)?;
    let name_sync_val: Option<serde_json::Value> = row.try_get("name_sync").map_err(map_pg_err)?;
    let name_sync = match PgDaoHelpers::from_opt_jsonb::<DeviceNameState>(name_sync_val)? {
        Some(mut ns) => {
            if name_sync_revision != 0 && ns.revision == 0 {
                ns.revision = name_sync_revision;
            }
            if name_sync_event_seq != 0 && ns.event_seq == 0 {
                ns.event_seq = name_sync_event_seq;
            }
            Some(ns)
        }
        None if name_sync_revision != 0 || name_sync_event_seq != 0 => Some(DeviceNameState {
            revision: name_sync_revision,
            event_seq: name_sync_event_seq,
            acked_revision: None,
            error: None,
        }),
        None => None,
    };

    let ephemeral_ttl_i64: Option<i64> = row.try_get("ephemeral_ttl_secs").map_err(map_pg_err)?;
    let os_str: String = row.try_get("os").map_err(map_pg_err)?;
    let status_str: String = row.try_get("status").map_err(map_pg_err)?;
    let token_gen_i64: i64 = row.try_get("token_gen").map_err(map_pg_err)?;
    let access_policy_rev: Option<i64> = row.try_get("access_policy_rev").map_err(map_pg_err)?;
    let peer_relay_rev_i64: i64 = row.try_get("peer_relay_revision").map_err(map_pg_err)?;

    let keep_busy_val: Option<serde_json::Value> = row.try_get("keep_busy").map_err(map_pg_err)?;
    let displays_val: serde_json::Value = row.try_get("displays").map_err(map_pg_err)?;
    let capabilities_val: serde_json::Value = row.try_get("capabilities").map_err(map_pg_err)?;
    let access_policy_val: serde_json::Value = row.try_get("access_policy").map_err(map_pg_err)?;
    let exec_policy_val: serde_json::Value = row.try_get("exec_policy").map_err(map_pg_err)?;
    let exec_anchor_val: Option<serde_json::Value> =
        row.try_get("exec_anchor").map_err(map_pg_err)?;
    let ssh_service_val: Option<serde_json::Value> =
        row.try_get("ssh_service").map_err(map_pg_err)?;
    let install_val: Option<serde_json::Value> = row.try_get("install").map_err(map_pg_err)?;
    let ssh_policy_val: serde_json::Value = row.try_get("ssh_policy").map_err(map_pg_err)?;
    let peer_relay_policy_val: serde_json::Value =
        row.try_get("peer_relay_policy").map_err(map_pg_err)?;
    let external_access_policy_val: serde_json::Value =
        row.try_get("external_access_policy").map_err(map_pg_err)?;
    let desired_config_val: serde_json::Value =
        row.try_get("desired_config").map_err(map_pg_err)?;
    let config_report_val: Option<serde_json::Value> =
        row.try_get("config_report").map_err(map_pg_err)?;
    let key_rotation_val: Option<serde_json::Value> =
        row.try_get("key_rotation").map_err(map_pg_err)?;
    let key_rotation_report_val: Option<serde_json::Value> =
        row.try_get("key_rotation_report").map_err(map_pg_err)?;
    let overlay_identity_val: Option<serde_json::Value> =
        row.try_get("overlay_identity").map_err(map_pg_err)?;
    let relay_rtt_val: Option<serde_json::Value> = row.try_get("relay_rtt").map_err(map_pg_err)?;
    let gpu_inventory_val: Option<serde_json::Value> =
        row.try_get("gpu_inventory").map_err(map_pg_err)?;
    let external_exposure_epoch_i64: i64 = row
        .try_get("external_exposure_epoch")
        .map_err(map_pg_err)?;

    Ok(Agent {
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        owner_user_id: row.try_get("owner_user_id").map_err(map_pg_err)?,
        access_policy_rev,
        enrolled_by: row.try_get("enrolled_by").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
        name_sync,
        display_name: row.try_get("display_name").map_err(map_pg_err)?,
        tags: row.try_get("tags").map_err(map_pg_err)?,
        name_admin_set: row.try_get("name_admin_set").map_err(map_pg_err)?,
        machine_id: row.try_get("machine_id").map_err(map_pg_err)?,
        ephemeral: row.try_get("ephemeral").map_err(map_pg_err)?,
        is_guest: row.try_get("is_guest").map_err(map_pg_err)?,
        ephemeral_ttl_secs: ephemeral_ttl_i64.and_then(|v| u64::try_from(v).ok()),
        enroll_key_id: row.try_get("enroll_key_id").map_err(map_pg_err)?,
        os: parse_os_kind(&os_str)?,
        arch: row.try_get("arch").map_err(map_pg_err)?,
        arch_emulated: row.try_get("arch_emulated").map_err(map_pg_err)?,
        agent_version: row.try_get("agent_version").map_err(map_pg_err)?,
        companion_version: row.try_get("companion_version").map_err(map_pg_err)?,
        keep_busy: PgDaoHelpers::from_opt_jsonb(keep_busy_val)?,
        ssh_host_pubkey: row.try_get("ssh_host_pubkey").map_err(map_pg_err)?,
        peer_auth_key: row.try_get("peer_auth_key").map_err(map_pg_err)?,
        agent_token_hash: row.try_get("agent_token_hash").map_err(map_pg_err)?,
        token_gen: u32::try_from(token_gen_i64).unwrap_or(0),
        token_exp: row.try_get("token_exp").map_err(map_pg_err)?,
        status: parse_agent_status(&status_str)?,
        last_seen_at: row.try_get("last_seen_at").map_err(map_pg_err)?,
        last_presence: row.try_get("last_presence").map_err(map_pg_err)?,
        warm_relay_endpoint: row.try_get("warm_relay_endpoint").map_err(map_pg_err)?,
        displays: PgDaoHelpers::from_jsonb(displays_val)?,
        capabilities: PgDaoHelpers::from_jsonb(capabilities_val)?,
        access_policy: PgDaoHelpers::from_jsonb(access_policy_val)?,
        exec_policy: PgDaoHelpers::from_jsonb(exec_policy_val)?,
        exec_anchor: PgDaoHelpers::from_opt_jsonb(exec_anchor_val)?,
        ssh_service: PgDaoHelpers::from_opt_jsonb(ssh_service_val)?,
        enrolled_with_jti: row.try_get("enrolled_with_jti").map_err(map_pg_err)?,
        install: PgDaoHelpers::from_opt_jsonb(install_val)?,
        ssh_policy: PgDaoHelpers::from_jsonb(ssh_policy_val)?,
        peer_relay_policy: PgDaoHelpers::from_jsonb(peer_relay_policy_val)?,
        peer_relay_revision: u64::try_from(peer_relay_rev_i64).unwrap_or(0),
        public_ip: row.try_get("public_ip").map_err(map_pg_err)?,
        physical_public_ip: row.try_get("physical_public_ip").map_err(map_pg_err)?,
        physical_seen_at: row.try_get("physical_seen_at").map_err(map_pg_err)?,
        last_clean_zone_id: row.try_get("last_clean_zone_id").map_err(map_pg_err)?,
        last_clean_zone_at: row.try_get("last_clean_zone_at").map_err(map_pg_err)?,
        pinned_zone_id: row.try_get("pinned_zone_id").map_err(map_pg_err)?,
        external_access_policy: PgDaoHelpers::from_jsonb(external_access_policy_val)?,
        connect_code: row.try_get("connect_code").map_err(map_pg_err)?,
        connect_code_rotated_at: row.try_get("connect_code_rotated_at").map_err(map_pg_err)?,
        desired_config: PgDaoHelpers::from_jsonb(desired_config_val)?,
        config_report: PgDaoHelpers::from_opt_jsonb(config_report_val)?,
        key_rotation: PgDaoHelpers::from_opt_jsonb(key_rotation_val)?,
        key_rotation_report: PgDaoHelpers::from_opt_jsonb(key_rotation_report_val)?,
        overlay_identity: PgDaoHelpers::from_opt_jsonb(overlay_identity_val)?,
        routes: row.try_get("routes").map_err(map_pg_err)?,
        advertised_routes: row.try_get("advertised_routes").map_err(map_pg_err)?,
        relay_home: row.try_get("relay_home").map_err(map_pg_err)?,
        relay_rtt: PgDaoHelpers::from_opt_jsonb(relay_rtt_val)?,
        gpu_server: row.try_get("gpu_server").map_err(map_pg_err)?,
        gpu_inventory: PgDaoHelpers::from_opt_jsonb(gpu_inventory_val)?,
        external_contained: row.try_get("external_contained").map_err(map_pg_err)?,
        external_exposure_epoch: u64::try_from(external_exposure_epoch_i64).unwrap_or(0),
        external_contained_at: row.try_get("external_contained_at").map_err(map_pg_err)?,
        external_contained_reason: row
            .try_get("external_contained_reason")
            .map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
        deleted_at: row.try_get("deleted_at").map_err(map_pg_err)?,
    })
}

fn os_kind_as_str(os: OsKind) -> &'static str {
    match os {
        OsKind::Linux => "linux",
        OsKind::Macos => "macos",
        OsKind::Windows => "windows",
        OsKind::Android => "android",
        OsKind::Ios => "ios",
    }
}

fn parse_os_kind(s: &str) -> DaoResult<OsKind> {
    match s {
        "linux" => Ok(OsKind::Linux),
        "macos" => Ok(OsKind::Macos),
        "windows" => Ok(OsKind::Windows),
        "android" => Ok(OsKind::Android),
        "ios" => Ok(OsKind::Ios),
        other => Err(DaoError::Other(format!("unknown agents.os: {other:?}"))),
    }
}

fn agent_status_as_str(status: AgentStatus) -> &'static str {
    match status {
        AgentStatus::Online => "online",
        AgentStatus::Offline => "offline",
        AgentStatus::Unenrolled => "unenrolled",
        AgentStatus::Quarantined => "quarantined",
    }
}

fn parse_agent_status(s: &str) -> DaoResult<AgentStatus> {
    match s {
        "online" => Ok(AgentStatus::Online),
        "offline" => Ok(AgentStatus::Offline),
        "unenrolled" => Ok(AgentStatus::Unenrolled),
        "quarantined" => Ok(AgentStatus::Quarantined),
        other => Err(DaoError::Other(format!("unknown agents.status: {other:?}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_kind_and_status_roundtrip() {
        for os in [
            OsKind::Linux,
            OsKind::Macos,
            OsKind::Windows,
            OsKind::Android,
            OsKind::Ios,
        ] {
            assert_eq!(parse_os_kind(os_kind_as_str(os)).unwrap(), os);
        }
        assert!(parse_os_kind("plan9").is_err());

        for st in [
            AgentStatus::Online,
            AgentStatus::Offline,
            AgentStatus::Unenrolled,
            AgentStatus::Quarantined,
        ] {
            assert_eq!(parse_agent_status(agent_status_as_str(st)).unwrap(), st);
        }
        assert!(parse_agent_status("zombie").is_err());
    }

    #[test]
    fn heartbeat_before_label_prefers_display_name() {
        let hb = HeartbeatBefore {
            keep_busy: None,
            name: "host-a".into(),
            display_name: Some("Lab Box".into()),
            name_sync: None,
            rpc_caps: vec![],
        };
        assert_eq!(hb.label(), "Lab Box");
        let hb2 = HeartbeatBefore {
            display_name: None,
            ..hb
        };
        assert_eq!(hb2.label(), "host-a");
    }

    #[test]
    fn batch_restore_and_transactional_containment_sql_preserve_invariants() {
        let restore_sql = AgentDao::restore_external_trust_batch_sql();
        assert!(restore_sql.contains("SET external_contained = FALSE"));
        assert!(restore_sql.contains("WHEN external_contained THEN external_exposure_epoch + 1"));
        assert!(restore_sql.contains("ELSE GREATEST(external_exposure_epoch, 1)"));
        assert!(restore_sql.contains("'{can_originate}', 'false'::jsonb"));
        assert!(restore_sql.contains("ELSE ssh_policy"));
        assert!(restore_sql.contains("ELSE exec_policy"));
        assert!(restore_sql.contains("WHERE id = ANY($1) AND deleted_at IS NULL"));
        assert!(restore_sql.contains("RETURNING id, tenant_id"));

        let epochs_new = AgentDao::mark_external_contained_returning_epochs_sql(
            ContainmentUpdateMode::NewExposureEvent,
        );
        assert!(epochs_new.contains("WHERE id = ANY($1) RETURNING id, tenant_id, external_exposure_epoch"));

        let pairs_only_uncontained = AgentDao::mark_external_contained_returning_pairs_sql(
            ContainmentUpdateMode::OnlyIfUncontained,
        );
        assert!(pairs_only_uncontained
            .contains("WHERE id = ANY($1) AND external_contained = FALSE RETURNING id, tenant_id"));

        let pairs_never_restored = AgentDao::mark_external_contained_returning_pairs_sql(
            ContainmentUpdateMode::OnlyIfNeverRestored,
        );
        assert!(pairs_never_restored.contains(
            "WHERE id = ANY($1) AND external_contained = FALSE AND external_exposure_epoch = 0 RETURNING id, tenant_id"
        ));
    }

    #[test]
    fn update_peer_relay_policy_atomic_sql_preserves_allowlist_invariants() {
        let sql = AgentDao::update_peer_relay_policy_atomic_sql();
        assert!(sql.contains("WHEN $5 THEN"));
        assert!(sql.contains("jsonb_typeof(peer_relay_policy -> 'allowed_same_zone_relay_ids') = 'array'"));
        assert!(sql.contains("jsonb_set("));
        assert!(sql.contains("($3::jsonb - 'allowed_same_zone_relay_ids')"));
        assert!(sql.contains("'{allowed_same_zone_relay_ids}'"));
        assert!(sql.contains("peer_relay_revision = peer_relay_revision + 1"));
        assert!(sql.contains("WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL"));
        assert!(sql.contains("RETURNING peer_relay_revision, peer_relay_policy"));
    }
}
