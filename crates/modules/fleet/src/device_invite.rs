// SPDX-License-Identifier: AGPL-3.0-only
//! Temporary devices — "invite a device for N hours".
//!
//! A person with `MANAGE_AGENTS` in an organization creates an invitation and
//! reads its 8-digit code to whoever sits at the other machine. That machine
//! redeems the code (`mh join`, or the tray's "Join with an invite code…")
//! WITHOUT any account: the redemption hands it a STANDARD single-use
//! enrollment token minted under the inviter's identity, and the enrollment
//! binds the new device to the invitation. From then on the device is
//! temporary:
//!
//! - only the INVITER (and members holding one of the invitation's extra
//!   roles) may control it or reach it over the mesh, and it may reach nobody:
//!   the overlay ships it only the inviter's devices, and ships it to those
//!   devices with a deny-new-flows ingress rule (replies to their own flows
//!   still pass), whatever the org's ACL posture;
//! - it is removed when the invitation's time is up (the reaper below), when
//!   the inviter revokes the invitation, or when the device leaves itself.
//!
//! What this flow can never do: bind an EXISTING ordinary device (a redemption
//! that would rehydrate a known machine is refused at enrollment), hand out a
//! code twice (`open → redeemed` is a compare-and-set), or let anyone guess
//! codes at speed (per-client and server-wide failure budgets). Codes are
//! stored only as peppered hashes; the token itself is never stored.
//!
//! One device may hold SEVERAL invitations at once. Within one organization
//! they are grants on the device's ONE enrollment there (a second code is
//! redeemed with that enrollment's own credential and attaches to it); across
//! organizations each is a separate enrollment the device holds side by side.
//! The device's access is the union of its live grants, each ending on its
//! own; the device is removed from an organization when its last grant there
//! ends. Every redemption hands the device a private proof of that invitation,
//! which it keeps: when the same machine is (or later becomes) a device of its
//! own owner's organization, it presents the proofs from there, and that
//! organization's admins see which invitations their device accepted. A
//! self-reported machine id never links anything.
use axum::{
    Json,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use meshharbor_core::grants::{self, Capability};
use meshharbor_core::{ApiError, extractors::auth::AuthUser};
use meshharbor_db::models::role::permissions;
use meshharbor_id::{
    DateTimeExt, DbDateTime as DateTime, ObjectId, from_millis, now_ms_truncated,
};
use meshharbor_remote_control::models::{
    ConsentMode, DeviceAccessFeature, DeviceAccessFeatures, InviteWindow,
};
use meshharbor_services::dao::native_ssh_authorization::hash_secret;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, QueryBuilder, Row, postgres::PgRow};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::FleetState;

pub mod managed_redeem;

/// PostgreSQL table; its indexes are declared in `FleetModule::indexes`.
pub const COLLECTION: &str = "device_invites";

const SELECT_COLS: &str = "id, tenant_id, inviter_user_id, label, allow_role_ids, features, \
    features_revision, revocation_pending, activation_pending, code_hash, state, access_until, \
    created_at, redeemed_at, token_jti, agent_id, device_name, device_os, ended_at, end_reason, \
    ended_by, renewals, converted, attached, device_proof_hash, hosts, removal_pending, \
    gpu_server, staged_agent_id, projection_sync_pending, projection_sync_gen";

const SELECT_COLS_DI: &str = "di.id, di.tenant_id, di.inviter_user_id, di.label, di.allow_role_ids, \
    di.features, di.features_revision, di.revocation_pending, di.activation_pending, di.code_hash, \
    di.state, di.access_until, di.created_at, di.redeemed_at, di.token_jti, di.agent_id, \
    di.device_name, di.device_os, di.ended_at, di.end_reason, di.ended_by, di.renewals, \
    di.converted, di.attached, di.device_proof_hash, di.hosts, di.removal_pending, \
    di.gpu_server, di.staged_agent_id, di.projection_sync_pending, di.projection_sync_gen";

/// TTL for the per-instance active-invite index cache. Invalidated synchronously
/// on every invite write (and via cross-pod control events) and refreshed by
/// [`reap_once`], so permanent fleets perform 0 DB reads on invite lookups.
const INVITE_CACHE_TTL: Duration = Duration::from_secs(30);

struct ActiveInviteSnapshot {
    refreshed_at: Instant,
    active_tenants: HashSet<ObjectId>,
    active_agents: HashSet<ObjectId>,
    active_agents_by_tenant: HashMap<ObjectId, HashSet<ObjectId>>,
    /// Per-tenant `(agent_id, joined_at, access_until)` entries for all
    /// `enrolled` temporary invitations so `invite_windows_in_tenant(s)`
    /// serves in 0 DB queries on cache hit while still filtering
    /// `access_until > now` accurately at read time.
    invite_windows_by_tenant: HashMap<ObjectId, Vec<(ObjectId, DateTime, DateTime)>>,
}

/// Instance-owned cache tracking which tenants and agents currently hold active
/// or pending temporary-device invitations so permanent devices bypass DB reads.
pub struct DeviceInviteCache {
    snapshot: parking_lot::RwLock<Option<Arc<ActiveInviteSnapshot>>>,
    epoch: AtomicU64,
    refresh_lock: tokio::sync::Mutex<()>,
    meta_tables_ready: tokio::sync::OnceCell<()>,
    ttl: Duration,
}

impl Default for DeviceInviteCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceInviteCache {
    pub fn new() -> Self {
        Self::with_ttl(INVITE_CACHE_TTL)
    }

    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            snapshot: parking_lot::RwLock::new(None),
            epoch: AtomicU64::new(0),
            refresh_lock: tokio::sync::Mutex::new(()),
            meta_tables_ready: tokio::sync::OnceCell::new(),
            ttl,
        }
    }

    pub fn invalidate(&self) {
        let mut guard = self.snapshot.write();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        *guard = None;
    }

    fn fresh_snapshot(&self) -> Option<Arc<ActiveInviteSnapshot>> {
        if self.ttl.is_zero() {
            return None;
        }
        let guard = self.snapshot.read();
        guard
            .as_ref()
            .filter(|snap| snap.refreshed_at.elapsed() < self.ttl)
            .map(Arc::clone)
    }

    async fn load_or_refresh(
        &self,
        db: &meshharbor_db::Database,
        force: bool,
    ) -> Result<Arc<ActiveInviteSnapshot>, ApiError> {
        if !force && let Some(snap) = self.fresh_snapshot() {
            return Ok(snap);
        }
        let _inflight = self.refresh_lock.lock().await;
        if !force && let Some(snap) = self.fresh_snapshot() {
            return Ok(snap);
        }
        let captured_epoch = self.epoch.load(Ordering::Acquire);
        let rows = storage(
            sqlx::query(
                "SELECT tenant_id, state, removal_pending, agent_id, staged_agent_id, hosts, \
                        redeemed_at, created_at, access_until \
                 FROM device_invites \
                 WHERE state IN ('open', 'redeemed', 'enrolled') \
                    OR removal_pending = TRUE \
                    OR revocation_pending = TRUE \
                    OR activation_pending = TRUE",
            )
            .fetch_all(db.pool())
            .await,
        )?;
        let mut active_tenants = HashSet::new();
        let mut active_agents = HashSet::new();
        let mut active_agents_by_tenant: HashMap<ObjectId, HashSet<ObjectId>> = HashMap::new();
        let mut invite_windows_by_tenant: HashMap<ObjectId, Vec<(ObjectId, DateTime, DateTime)>> =
            HashMap::new();
        for row in &rows {
            let tid: ObjectId = storage(row.try_get("tenant_id"))?;
            let state: String = storage(row.try_get("state"))?;
            let removal_pending: bool = storage(row.try_get("removal_pending"))?;
            let agent_id: Option<ObjectId> = storage(row.try_get("agent_id"))?;
            let staged_agent_id: Option<ObjectId> = storage(row.try_get("staged_agent_id"))?;
            let hosts_val: Value = storage(row.try_get("hosts"))?;
            let hosts: Vec<HostLink> = storage(serde_json::from_value(hosts_val))?;
            let redeemed_at: Option<DateTime> = storage(row.try_get("redeemed_at"))?;
            let created_at: DateTime = storage(row.try_get("created_at"))?;
            let access_until: DateTime = storage(row.try_get("access_until"))?;

            active_tenants.insert(tid);
            if let Some(aid) = agent_id {
                active_agents.insert(aid);
                if state == STATE_ENROLLED || removal_pending {
                    active_agents_by_tenant.entry(tid).or_default().insert(aid);
                }
                if state == STATE_ENROLLED {
                    let joined = redeemed_at.unwrap_or(created_at);
                    invite_windows_by_tenant
                        .entry(tid)
                        .or_default()
                        .push((aid, joined, access_until));
                }
            }
            if let Some(staged) = staged_agent_id {
                active_agents.insert(staged);
            }
            for host in hosts {
                active_agents.insert(host.agent_id);
                active_tenants.insert(host.tenant_id);
            }
        }
        let snap = Arc::new(ActiveInviteSnapshot {
            refreshed_at: Instant::now(),
            active_tenants,
            active_agents,
            active_agents_by_tenant,
            invite_windows_by_tenant,
        });
        if !self.ttl.is_zero() {
            let mut guard = self.snapshot.write();
            if self.epoch.load(Ordering::Acquire) == captured_epoch {
                *guard = Some(Arc::clone(&snap));
            }
        }
        Ok(snap)
    }

    pub async fn refresh(&self, db: &meshharbor_db::Database) -> Result<(), ApiError> {
        if self.ttl.is_zero() {
            return Ok(());
        }
        let _ = self.load_or_refresh(db, true).await?;
        Ok(())
    }

    /// Returns `true` when `tenant_id` definitely has 0 active/pending invites.
    pub async fn tenant_has_no_active_invites(
        &self,
        db: &meshharbor_db::Database,
        tenant_id: ObjectId,
    ) -> Result<bool, ApiError> {
        if let Some(snap) = self.fresh_snapshot() {
            return Ok(!snap.active_tenants.contains(&tenant_id));
        }
        let snap = self.load_or_refresh(db, false).await?;
        Ok(!snap.active_tenants.contains(&tenant_id))
    }

    /// Returns `true` when `agent_id` definitely has 0 active/pending invites
    /// (covering `agent_id`, `staged_agent_id`, and host-scoped `hosts` links).
    pub async fn agent_has_no_active_invites(
        &self,
        db: &meshharbor_db::Database,
        agent_id: ObjectId,
    ) -> Result<bool, ApiError> {
        if let Some(snap) = self.fresh_snapshot() {
            return Ok(!snap.active_agents.contains(&agent_id));
        }
        let snap = self.load_or_refresh(db, false).await?;
        Ok(!snap.active_agents.contains(&agent_id))
    }

    /// Returns all `agent_id`s in `tenant_id` currently bound to an `enrolled`
    /// or `removal_pending` temporary invitation in 0 DB queries on cache hit.
    pub async fn temporary_agent_ids_in_tenant(
        &self,
        db: &meshharbor_db::Database,
        tenant_id: ObjectId,
    ) -> Result<HashSet<ObjectId>, ApiError> {
        if let Some(snap) = self.fresh_snapshot() {
            return Ok(snap
                .active_agents_by_tenant
                .get(&tenant_id)
                .cloned()
                .unwrap_or_default());
        }
        let snap = self.load_or_refresh(db, false).await?;
        Ok(snap
            .active_agents_by_tenant
            .get(&tenant_id)
            .cloned()
            .unwrap_or_default())
    }

    /// Compute live [`InviteWindow`] spans for all `enrolled` devices with
    /// `access_until > now` across `tenant_ids` in 0 DB queries on cache hit.
    pub async fn invite_windows_in_tenants(
        &self,
        db: &meshharbor_db::Database,
        tenant_ids: &[ObjectId],
    ) -> Result<HashMap<ObjectId, InviteWindow>, ApiError> {
        if tenant_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let snap = if let Some(snap) = self.fresh_snapshot() {
            snap
        } else {
            self.load_or_refresh(db, false).await?
        };
        let now = now_ms_truncated();
        let mut spans: HashMap<ObjectId, (DateTime, DateTime)> = HashMap::new();
        for tid in tenant_ids {
            if let Some(entries) = snap.invite_windows_by_tenant.get(tid) {
                for &(agent_id, joined, until) in entries {
                    if until > now {
                        widen_invite_span(&mut spans, agent_id, joined, until);
                    }
                }
            }
        }
        Ok(spans
            .into_iter()
            .map(|(agent_id, (joined, until))| {
                (
                    agent_id,
                    InviteWindow {
                        joined_at: joined.to_rfc3339_utc(),
                        access_until: until.to_rfc3339_utc(),
                    },
                )
            })
            .collect())
    }
}

/// Ensure the auxiliary PostgreSQL tables storing durable feature-revocation
/// metadata (`device_invite_feature_meta`) and service authorization epochs
/// (`device_service_epochs`) exist. Idempotent and cached per `FleetState`.
pub async fn ensure_meta_tables_on_db(db: &meshharbor_db::Database) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS device_invite_feature_meta ( \
             invite_id TEXT PRIMARY KEY, \
             features_updated_at TIMESTAMPTZ, \
             revocation_closed_revision INTEGER, \
             revocation_acked_revision INTEGER, \
             revocation_acked_at TIMESTAMPTZ, \
             revocation_acked_by_agent TEXT \
         )",
    )
    .execute(db.pool())
    .await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS device_service_epochs ( \
             collection TEXT NOT NULL, \
             request_key TEXT NOT NULL, \
             epoch TEXT NOT NULL, \
             created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), \
             PRIMARY KEY (collection, request_key) \
         )",
    )
    .execute(db.pool())
    .await?;
    Ok(())
}

async fn ensure_meta_tables(state: &FleetState) -> Result<(), ApiError> {
    state
        .invite_cache
        .meta_tables_ready
        .get_or_try_init(|| async { storage(ensure_meta_tables_on_db(&state.core.db).await) })
        .await
        .map(|_| ())
}

pub(crate) async fn invalidate_invite_cache(state: &FleetState) {
    state.invite_cache.invalidate();
    crate::ctrl::publish_rc_ctrl(&state.core, "invite_cache_invalidate", json!({})).await;
}

fn row_from_pg(row: &PgRow) -> Result<DeviceInviteRow, sqlx::Error> {
    let features_val: Option<Value> = row.try_get("features")?;
    let features: Option<DeviceAccessFeatures> = match features_val {
        Some(v) if !v.is_null() => Some(serde_json::from_value(v).map_err(|e| {
            sqlx::Error::Decode(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                e.to_string(),
            )))
        })?),
        _ => None,
    };
    let renewals_val: Value = row.try_get("renewals")?;
    let renewals: Vec<Renewal> = serde_json::from_value(renewals_val).map_err(|e| {
        sqlx::Error::Decode(Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            e.to_string(),
        )))
    })?;
    let hosts_val: Value = row.try_get("hosts")?;
    let hosts: Vec<HostLink> = serde_json::from_value(hosts_val).map_err(|e| {
        sqlx::Error::Decode(Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            e.to_string(),
        )))
    })?;
    let features_revision: i32 = row.try_get("features_revision")?;
    Ok(DeviceInviteRow {
        id: row.try_get("id")?,
        tenant_id: row.try_get("tenant_id")?,
        inviter_user_id: row.try_get("inviter_user_id")?,
        label: row.try_get("label")?,
        allow_role_ids: row.try_get("allow_role_ids")?,
        features,
        features_revision: u32::try_from(features_revision).unwrap_or(0),
        revocation_pending: row.try_get("revocation_pending")?,
        activation_pending: row.try_get("activation_pending")?,
        code_hash: row.try_get("code_hash")?,
        state: row.try_get("state")?,
        access_until: row.try_get("access_until")?,
        created_at: row.try_get("created_at")?,
        redeemed_at: row.try_get("redeemed_at")?,
        token_jti: row.try_get("token_jti")?,
        agent_id: row.try_get("agent_id")?,
        device_name: row.try_get("device_name")?,
        device_os: row.try_get("device_os")?,
        ended_at: row.try_get("ended_at")?,
        end_reason: row.try_get("end_reason")?,
        ended_by: row.try_get("ended_by")?,
        renewals,
        converted: row.try_get("converted")?,
        attached: row.try_get("attached")?,
        device_proof_hash: row.try_get("device_proof_hash")?,
        hosts,
        removal_pending: row.try_get("removal_pending")?,
        gpu_server: row.try_get("gpu_server")?,
        staged_agent_id: row.try_get("staged_agent_id")?,
        projection_sync_pending: row.try_get("projection_sync_pending")?,
        projection_sync_gen: row.try_get("projection_sync_gen")?,
    })
}

async fn insert_invite_row<'a>(
    pool: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
    row: &DeviceInviteRow,
) -> Result<(), sqlx::Error> {
    let features_val: Option<Value> = row
        .features
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
    let renewals_val =
        serde_json::to_value(&row.renewals).map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
    let hosts_val =
        serde_json::to_value(&row.hosts).map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
    sqlx::query(
        "INSERT INTO device_invites \
         (id, tenant_id, inviter_user_id, label, allow_role_ids, features, features_revision, \
          revocation_pending, activation_pending, code_hash, state, access_until, created_at, \
          redeemed_at, token_jti, agent_id, device_name, device_os, ended_at, end_reason, \
          ended_by, renewals, converted, attached, device_proof_hash, hosts, removal_pending, \
          gpu_server, staged_agent_id, projection_sync_pending, projection_sync_gen) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, \
                 $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31)",
    )
    .bind(row.id)
    .bind(row.tenant_id)
    .bind(row.inviter_user_id)
    .bind(&row.label)
    .bind(&row.allow_role_ids)
    .bind(features_val)
    .bind(i32::try_from(row.features_revision).unwrap_or(i32::MAX))
    .bind(row.revocation_pending)
    .bind(row.activation_pending)
    .bind(&row.code_hash)
    .bind(&row.state)
    .bind(row.access_until)
    .bind(row.created_at)
    .bind(row.redeemed_at)
    .bind(&row.token_jti)
    .bind(row.agent_id)
    .bind(&row.device_name)
    .bind(&row.device_os)
    .bind(row.ended_at)
    .bind(&row.end_reason)
    .bind(row.ended_by)
    .bind(renewals_val)
    .bind(row.converted)
    .bind(row.attached)
    .bind(&row.device_proof_hash)
    .bind(hosts_val)
    .bind(row.removal_pending)
    .bind(row.gpu_server)
    .bind(row.staged_agent_id)
    .bind(row.projection_sync_pending)
    .bind(row.projection_sync_gen)
    .execute(pool)
    .await?;
    Ok(())
}

/// Push a SQL `WHERE` predicate matching any invite row whose `(agent_id, tenant_id)`
/// or `hosts` JSONB array (indexed by `idx_device_invites_hosts_gin`) contains
/// one of `identities`.
fn push_host_scopes_clause<'a>(
    qb: &mut QueryBuilder<'a, Postgres>,
    alias: &str,
    identities: &[(ObjectId, ObjectId)],
) {
    qb.push("(");
    for (i, &(aid, tid)) in identities.iter().enumerate() {
        if i > 0 {
            qb.push(" OR ");
        }
        qb.push("(");
        qb.push(alias);
        qb.push(".agent_id = ");
        qb.push_bind(aid);
        qb.push(" AND ");
        qb.push(alias);
        qb.push(".tenant_id = ");
        qb.push_bind(tid);
        qb.push(") OR ");
        qb.push(alias);
        qb.push(".hosts @> jsonb_build_array(jsonb_build_object('agent_id', ");
        qb.push_bind(aid.to_hex());
        qb.push(", 'tenant_id', ");
        qb.push_bind(tid.to_hex());
        qb.push("))");
    }
    qb.push(")");
}
/// The enrollment token a redemption hands out (same as an admin-issued one).
const ENROLLMENT_TTL_SECS: u64 = 600;
pub const MIN_ACCESS_SECS: i64 = 600;
pub const MAX_ACCESS_SECS: i64 = 5 * 365 * 86_400;
const MAX_OPEN_PER_TENANT: u64 = 20;
const CODE_DIGITS: usize = 8;
/// Failed redemptions allowed per client, and server-wide, per window. The
/// server-wide budget is what stops a distributed guesser: 10^8 codes against
/// a few hundred guesses per ten minutes.
const FAIL_WINDOW_SECS: i64 = 600;
const MAX_FAILS_PER_CLIENT: u32 = 10;
const MAX_FAILS_TOTAL: u32 = 300;

pub const STATE_OPEN: &str = "open";
pub const STATE_REDEEMED: &str = "redeemed";
pub const STATE_ENROLLED: &str = "enrolled";
pub const STATE_ENDED: &str = "ended";

/// The removal reason a temporary device's end carries (audit + logs).
pub const REASON_EXPIRED: &str = "temporary_expired";
pub const REASON_REVOKED: &str = "temporary_revoked";
pub const REASON_LEFT: &str = "temporary_left";
pub const REASON_REMOVED: &str = "temporary_removed";
/// Ended by an admin of the organization that owns the device (the proof link).
pub const REASON_OWNER_ENDED: &str = "temporary_ended_by_owner";
/// At most this many proofs in one link call.
const MAX_PROOFS: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInviteRow {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub tenant_id: ObjectId,
    pub inviter_user_id: ObjectId,
    #[serde(default)]
    pub label: String,
    /// Members holding any of these roles may also control / reach the device.
    #[serde(default)]
    pub allow_role_ids: Vec<ObjectId>,
    /// The accepting host's ceiling; absent is the legacy invitation, not an
    /// instruction to turn on any previously disabled service.
    #[serde(default)]
    pub features: Option<DeviceAccessFeatures>,
    #[serde(default)]
    pub features_revision: u32,
    #[serde(default)]
    pub revocation_pending: bool,
    /// Local close completed, but authoritative network activation is not yet
    /// confirmed. Persisted independently so a DB failure cannot erase retry state.
    #[serde(default)]
    pub activation_pending: bool,
    pub code_hash: String,
    /// `open` → `redeemed` (token minted) → `enrolled` (device bound) →
    /// `ended`; `open`/`redeemed` may also go straight to `ended`.
    pub state: String,
    pub access_until: DateTime,
    pub created_at: DateTime,
    #[serde(default)]
    pub redeemed_at: Option<DateTime>,
    #[serde(default)]
    pub token_jti: Option<String>,
    #[serde(default)]
    pub agent_id: Option<ObjectId>,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub device_os: Option<String>,
    #[serde(default)]
    pub ended_at: Option<DateTime>,
    #[serde(default)]
    pub end_reason: Option<String>,
    /// Who ended it by hand (a revocation); `None` for a deadline, a device
    /// that left, or a device removed by other means.
    #[serde(default)]
    pub ended_by: Option<ObjectId>,
    /// Every extension of the access period, oldest first.
    #[serde(default)]
    pub renewals: Vec<Renewal>,
    /// `true` for an invitation made FROM an already-enrolled device (it never
    /// had a code anyone could redeem).
    #[serde(default)]
    pub converted: bool,
    /// `true` when the code was redeemed by a device ALREADY temporary in this
    /// organization: the grant attached to its existing enrollment.
    #[serde(default)]
    pub attached: bool,
    /// Hash of the proof the redeeming device holds (see the module docs).
    #[serde(default)]
    pub device_proof_hash: Option<String>,
    /// The device's OWN organizations, proven by the device (`self/link`).
    #[serde(default)]
    pub hosts: Vec<HostLink>,
    /// Ended, but whether its device stays (other grants) or goes (none
    /// left) is not settled yet; the reaper retries until it is. While set,
    /// a device with no live grant left admits nobody.
    #[serde(default)]
    pub removal_pending: bool,
    /// FR-139 — when `true`, the invited device inherits `Agent.gpu_server = true`
    /// upon enrollment/attachment and appears in authorized GPU fleet views.
    #[serde(default)]
    pub gpu_server: bool,
    /// Target `agent_id` of an uncommitted staged `make_temporary` conversion
    /// (kept separate from `agent_id` so the reaper never mistakes an abandoned
    /// stage for a removable device, while still knowing which ordinary device's
    /// overlay projection to repair).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_agent_id: Option<ObjectId>,
    /// Set when an overlay projection/authority refresh still needs to be
    /// synced across pods (retried by `reap_once` until `agent_access_changed`
    /// succeeds).
    #[serde(default)]
    pub projection_sync_pending: bool,
    /// Monotonic generation incremented on every transition that sets
    /// `projection_sync_pending = true`, so an older refresh completing late
    /// can never clear a newer transition's pending retry.
    #[serde(default)]
    pub projection_sync_gen: i64,
}

/// An organization the invited machine belongs to by its own enrollment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostLink {
    pub tenant_id: ObjectId,
    pub agent_id: ObjectId,
    pub linked_at: DateTime,
}

/// One extension of an invitation's access period.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Renewal {
    pub at: DateTime,
    pub by: ObjectId,
    pub previous_until: DateTime,
    pub until: DateTime,
}

/// What the overlay and the controller gates need to know about a temporary
/// device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemporaryGrant {
    pub ssh_port: Option<u16>,
    pub feature_grants: Vec<meshharbor_remote_control::models::DeviceFeatureGrant>,
    /// The oldest live invitation (or, while the device's end is being
    /// settled, the one that ended last).
    pub invite_id: ObjectId,
    /// That invitation's inviter — [`NOBODY`] while the end is being settled.
    pub inviter_user_id: ObjectId,
    /// The inviters of the device's other live invitations.
    pub also_inviter_user_ids: Vec<ObjectId>,
    /// The union of every live invitation's extra roles.
    pub allow_role_ids: Vec<ObjectId>,
    /// The latest deadline among them.
    pub access_until: DateTime,
}

/// No user has the all-zero id: a grant naming it admits nobody.
pub const NOBODY: ObjectId = ObjectId::from_bytes([0; 12]);

impl TemporaryGrant {
    /// May a member with this identity control / reach the device?
    pub fn allows(&self, user_id: Option<ObjectId>, role_ids: &[ObjectId]) -> bool {
        user_id.is_some_and(|u| {
            u != NOBODY && (u == self.inviter_user_id || self.also_inviter_user_ids.contains(&u))
        }) || role_ids.iter().any(|r| self.allow_role_ids.contains(r))
    }

    /// The union of a device's live invitations, oldest first; `None` for none.
    pub fn of(rows: &[DeviceInviteRow]) -> Option<Self> {
        let first = rows.first()?;
        let mut g = TemporaryGrant {
            ssh_port: None,
            feature_grants: Vec::new(),
            invite_id: first.id,
            inviter_user_id: first.inviter_user_id,
            also_inviter_user_ids: Vec::new(),
            allow_role_ids: Vec::new(),
            access_until: first.access_until,
        };
        for r in rows {
            g.feature_grants
                .push(meshharbor_remote_control::models::DeviceFeatureGrant {
                    access_until_ms: Some(r.access_until.timestamp_millis().max(0) as u64),
                    inviter_user_id: r.inviter_user_id,
                    allow_role_ids: r.allow_role_ids.clone(),
                    features: if rows.iter().any(|row| row.revocation_pending) {
                        Some(DeviceAccessFeatures::none())
                    } else {
                        r.features
                    },
                });
            if r.inviter_user_id != g.inviter_user_id
                && !g.also_inviter_user_ids.contains(&r.inviter_user_id)
            {
                g.also_inviter_user_ids.push(r.inviter_user_id);
            }
            for role in &r.allow_role_ids {
                if !g.allow_role_ids.contains(role) {
                    g.allow_role_ids.push(*role);
                }
            }
            if r.access_until > g.access_until {
                g.access_until = r.access_until;
            }
        }
        Some(g)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Create {
    duration_secs: i64,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    allow_role_ids: Vec<String>,
    #[serde(default)]
    gpu_server: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redeem {
    code: String,
    device_name: String,
    device_os: String,
    /// The device's own agent credential IN THE INVITATION'S ORGANIZATION,
    /// when it already holds one there (a temporary device taking a second
    /// invitation from the same organization): the grant attaches to it.
    #[serde(default)]
    attach_token: Option<String>,
    #[serde(default)]
    features: Option<DeviceAccessFeatures>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preview {
    code: String,
}

// SQL helper functions replace the former Mongo collection macro.

fn enabled(state: &FleetState) -> Result<(), ApiError> {
    if state.settings.auth.native_device_invite_enabled {
        Ok(())
    } else {
        Err(ApiError::ServiceUnavailable(
            "Temporary device invitations are disabled on this server".into(),
        ))
    }
}

fn storage<T, E>(r: Result<T, E>) -> Result<T, ApiError> {
    // Driver errors can carry query fields (hashes); never echo them.
    r.map_err(|_| ApiError::ServiceUnavailable("Invitation storage unavailable".into()))
}

fn no_store(status: StatusCode, body: Value) -> Response {
    let mut r = (status, Json(body)).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// Digits only, separators and spaces ignored. `None` for anything else, so a
/// malformed value never reaches the database.
pub fn normalize_code(raw: &str) -> Option<String> {
    let s: String = raw.chars().filter(|c| !matches!(c, '-' | ' ')).collect();
    (s.len() == CODE_DIGITS && s.bytes().all(|b| b.is_ascii_digit())).then_some(s)
}

/// `1234-5678` — how a code is shown and read aloud.
pub fn display_code(normalized: &str) -> String {
    format!("{}-{}", &normalized[..4], &normalized[4..])
}

fn new_code() -> String {
    // 8 OS-random bytes of a v4 UUID (bytes 6 and 8 carry fixed version and
    // variant bits — skipped) → mod 10^8: the bias of 2^64 mod 10^8 is ~5e-12.
    let raw = *uuid::Uuid::new_v4().as_bytes();
    let mut b = [0u8; 8];
    b.copy_from_slice(&[
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[7], raw[9],
    ]);
    format!(
        "{:0width$}",
        u64::from_le_bytes(b) % 100_000_000,
        width = CODE_DIGITS
    )
}

/// Peppered with the server's JWT secret: a leaked row does not hand out its
/// code by enumerating 10^8 hashes.
fn code_hash(state: &FleetState, normalized: &str) -> String {
    hash_secret(
        "device-invite-code",
        &format!("{}\0{normalized}", state.settings.jwt.secret),
    )
}

fn valid_device_name(s: &str) -> bool {
    let n = s.chars().count();
    (1..=64).contains(&n) && !s.chars().any(char::is_control) && s.trim() == s
}

fn valid_os(s: &str) -> bool {
    matches!(s, "windows" | "macos" | "linux" | "android" | "ios")
}

fn valid_label(s: &str) -> bool {
    s.chars().count() <= 64 && !s.chars().any(char::is_control)
}

// ─── redemption throttle ────────────────────────────────────────────────────

struct FailWindow {
    start_ms: i64,
    total: u32,
    per_client: HashMap<String, u32>,
}

static FAILS: std::sync::LazyLock<Mutex<FailWindow>> = std::sync::LazyLock::new(|| {
    Mutex::new(FailWindow {
        start_ms: 0,
        total: 0,
        per_client: HashMap::new(),
    })
});

fn with_window<T>(now_ms: i64, f: impl FnOnce(&mut FailWindow) -> T) -> T {
    let mut w = FAILS.lock().unwrap_or_else(|e| e.into_inner());
    if now_ms - w.start_ms >= FAIL_WINDOW_SECS * 1000 {
        w.start_ms = now_ms;
        w.total = 0;
        w.per_client.clear();
    }
    f(&mut w)
}

fn throttled(client: &str, now_ms: i64) -> bool {
    with_window(now_ms, |w| {
        w.total >= MAX_FAILS_TOTAL
            || w.per_client.get(client).copied().unwrap_or(0) >= MAX_FAILS_PER_CLIENT
    })
}

fn record_failure(client: &str, now_ms: i64) {
    with_window(now_ms, |w| {
        w.total = w.total.saturating_add(1);
        *w.per_client.entry(client.to_string()).or_insert(0) += 1;
    });
}

// ─── the inviter's routes ───────────────────────────────────────────────────

fn parse_tid(raw: &str) -> Result<ObjectId, ApiError> {
    ObjectId::parse_str(raw).map_err(|_| ApiError::BadRequest("Invalid tenant_id".into()))
}

#[derive(Deserialize, Default)]
pub struct ListQuery {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

struct InviteAgentDiag {
    status: &'static str,
    last_seen_ms: Option<i64>,
    ever_connected: bool,
    overlay_joined: bool,
}

fn derive_connection_phase(
    r: &DeviceInviteRow,
    diag: Option<&InviteAgentDiag>,
    now_ms: i64,
) -> &'static str {
    if r.state == STATE_ENDED || r.access_until.timestamp_millis() <= now_ms {
        return "ended";
    }
    if r.state == STATE_OPEN {
        return "waiting_accept";
    }
    if r.state == STATE_REDEEMED {
        return "redeeming";
    }
    // STATE_ENROLLED
    match diag {
        Some(d) => match d.status {
            "online" if d.overlay_joined => "online",
            "online" => "control_only",
            "stale" => "stale",
            "removed" => "offline",
            _ if !d.ever_connected => "registered_never_connected",
            _ => "offline",
        },
        None => "registered_never_connected",
    }
}

const ACTIVE_INVITE_STATES: &[&str] = &[STATE_ENROLLED, STATE_REDEEMED, STATE_OPEN];

fn row_view(r: &DeviceInviteRow) -> Value {
    row_view_with_diag(r, None, now_ms_truncated().timestamp_millis())
}

fn row_view_with_diag(r: &DeviceInviteRow, diag: Option<&InviteAgentDiag>, now_ms: i64) -> Value {
    let connection_phase = derive_connection_phase(r, diag, now_ms);
    let can_make_permanent = r.state == STATE_ENROLLED
        && r.access_until.timestamp_millis() > now_ms
        && r.agent_id.is_some()
        && r.features.is_none();
    json!({
        "id": r.id.to_hex(),
        "tenant_id": r.tenant_id.to_hex(),
        "features": r.features,
        "features_revision": r.features_revision,
        "revocation_pending": r.revocation_pending || r.activation_pending,
        "activation_pending": r.activation_pending,
        "removal_pending": r.removal_pending,
        "inviter_user_id": r.inviter_user_id.to_hex(),
        "label": r.label,
        "allow_role_ids": r.allow_role_ids.iter().map(|x| x.to_hex()).collect::<Vec<_>>(),
        "state": r.state,
        "connection_phase": connection_phase,
        "agent_status": diag.map(|d| d.status),
        "agent_last_seen_ms": diag.and_then(|d| d.last_seen_ms),
        "agent_ever_connected": diag.map(|d| d.ever_connected).unwrap_or(false),
        "overlay_joined": diag.map(|d| d.overlay_joined).unwrap_or(false),
        "can_make_permanent": can_make_permanent,
        "access_until_ms": r.access_until.timestamp_millis(),
        "created_at_ms": r.created_at.timestamp_millis(),
        "agent_id": r.agent_id.map(|a| a.to_hex()),
        "device_name": r.device_name,
        "device_os": r.device_os,
        "redeemed_at_ms": r.redeemed_at.map(|t| t.timestamp_millis()),
        "ended_at_ms": r.ended_at.map(|t| t.timestamp_millis()),
        "end_reason": r.end_reason,
        "ended_by": r.ended_by.map(|x| x.to_hex()),
        "converted": r.converted,
        "attached": r.attached,
        "gpu_server": r.gpu_server,
        "renewals": r.renewals.iter().map(|x| json!({
            "at_ms": x.at.timestamp_millis(),
            "by": x.by.to_hex(),
            "previous_until_ms": x.previous_until.timestamp_millis(),
            "until_ms": x.until.timestamp_millis(),
        })).collect::<Vec<_>>(),
    })
}

/// `POST /api/tenant/{tenant_id}/device-invite` — create an invitation. The
/// code is in this response ONLY.
pub async fn create(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Json(body): Json<Create>,
) -> Result<Response, ApiError> {
    enabled(&state)?;
    let tid = parse_tid(&tenant_id)?;
    crate::agent::require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::MANAGE_AGENTS,
        "MANAGE_AGENTS",
    )
    .await?;
    // An unused invitation has no target yet. Authorize the issuing operator,
    // never the anonymous host that will later redeem the code.
    grants::require_manage(&state.core, tid, auth.user_id).await?;
    if !(MIN_ACCESS_SECS..=MAX_ACCESS_SECS).contains(&body.duration_secs) {
        return Err(ApiError::BadRequest(format!(
            "The access period must be between {} minutes and {} days",
            MIN_ACCESS_SECS / 60,
            MAX_ACCESS_SECS / 86_400
        )));
    }
    let label = body.label.unwrap_or_default().trim().to_string();
    if !valid_label(&label) {
        return Err(ApiError::BadRequest("Invalid label".into()));
    }
    let mut allow_role_ids = Vec::new();
    for r in &body.allow_role_ids {
        let id =
            ObjectId::parse_str(r).map_err(|_| ApiError::BadRequest("Invalid role id".into()))?;
        if !allow_role_ids.contains(&id) {
            allow_role_ids.push(id);
        }
    }
    if allow_role_ids.len() > 10 {
        return Err(ApiError::BadRequest("At most 10 extra roles".into()));
    }
    if state
        .tenants
        .find_by_id(tid)
        .await
        .map(|t| t.is_archived)
        .unwrap_or(false)
    {
        return Err(ApiError::Forbidden(
            "This organization is archived and accepts no devices".into(),
        ));
    }
    let pool = state.core.db.pool();
    let now = now_ms_truncated();
    let open: i64 = storage(
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM device_invites \
             WHERE tenant_id = $1 AND state = $2 AND access_until > $3",
        )
        .bind(tid)
        .bind(STATE_OPEN)
        .bind(now)
        .fetch_one(pool)
        .await,
    )?;
    if open.max(0) as u64 >= MAX_OPEN_PER_TENANT {
        return Err(ApiError::Forbidden(
            "Too many open invitations in this organization; revoke one first".into(),
        ));
    }
    let until_ms = now.timestamp_millis() + body.duration_secs * 1000;
    // A code collides with another OPEN code at ~N/10^8; the partial unique
    // index turns that into an insert error, answered by drawing again.
    for _ in 0..3 {
        let code = new_code();
        let row = DeviceInviteRow {
            id: ObjectId::new(),
            tenant_id: tid,
            inviter_user_id: auth.user_id,
            label: label.clone(),
            allow_role_ids: allow_role_ids.clone(),
            features: None,
            features_revision: 0,
            revocation_pending: false,
            activation_pending: false,
            code_hash: code_hash(&state, &code),
            state: STATE_OPEN.into(),
            access_until: from_millis(until_ms),
            created_at: now,
            redeemed_at: None,
            token_jti: None,
            agent_id: None,
            device_name: None,
            device_os: None,
            ended_at: None,
            end_reason: None,
            ended_by: None,
            renewals: Vec::new(),
            converted: false,
            attached: false,
            device_proof_hash: None,
            hosts: Vec::new(),
            removal_pending: false,
            gpu_server: body.gpu_server,
            staged_agent_id: None,
            projection_sync_pending: false,
            projection_sync_gen: 0,
        };
        if insert_invite_row(pool, &row).await.is_ok() {
            invalidate_invite_cache(&state).await;
            tracing::info!(invite = %row.id, tenant = %tid, inviter = %auth.user_id,
                until_ms, roles = allow_role_ids.len(), "device-invite: created");
            let shown = display_code(&code);
            let mut v = row_view(&row);
            v["code"] = json!(shown);
            v["join_command"] = json!(format!("mh join {shown}"));
            return Ok(no_store(StatusCode::CREATED, v));
        }
    }
    Err(ApiError::ServiceUnavailable(
        "Could not create the invitation; please retry".into(),
    ))
}

/// `GET /api/tenant/{tenant_id}/device-invite` — the org's invitations
/// (codes are never shown again), enriched with live agent connection evidence.
/// Optional `?id=<hex>` fetches a single invitation for live create-dialog polling.
pub async fn list(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    enabled(&state)?;
    let tid = parse_tid(&tenant_id)?;
    crate::agent::require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::MANAGE_AGENTS,
        "MANAGE_AGENTS",
    )
    .await?;
    let pool = state.core.db.pool();
    let id_filter = match query.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_id) => Some(
            ObjectId::parse_str(raw_id)
                .map_err(|_| ApiError::BadRequest("Invalid invitation id".into()))?,
        ),
        None => None,
    };
    let scope_all = query
        .scope
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| s.eq_ignore_ascii_case("all"));
    let is_superadmin = grants::platform::trusted_superadmin_home(&state.core, auth.user_id)
        .await
        .is_some();
    if scope_all && !is_superadmin {
        return Err(ApiError::Forbidden(
            "scope=all requires trusted-workspace super-admin".into(),
        ));
    }
    let now = now_ms_truncated();
    let now_ms = now.timestamp_millis();
    let pg_rows: Vec<PgRow> = if scope_all {
        if let Some(iid) = id_filter {
            let sql = format!(
                "SELECT {SELECT_COLS} FROM device_invites \
                 WHERE id = $1 \
                 ORDER BY created_at DESC LIMIT 500"
            );
            storage(sqlx::query(&sql).bind(iid).fetch_all(pool).await)?
        } else {
            let sql = format!(
                "SELECT {SELECT_COLS} FROM device_invites \
                 ORDER BY created_at DESC LIMIT 500"
            );
            storage(sqlx::query(&sql).fetch_all(pool).await)?
        }
    } else if let Some(iid) = id_filter {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM device_invites \
             WHERE tenant_id = $1 AND id = $2 \
             ORDER BY created_at DESC LIMIT 500"
        );
        storage(sqlx::query(&sql).bind(tid).bind(iid).fetch_all(pool).await)?
    } else {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM device_invites \
             WHERE tenant_id = $1 \
             ORDER BY created_at DESC LIMIT 500"
        );
        storage(sqlx::query(&sql).bind(tid).fetch_all(pool).await)?
    };
    let rows: Vec<DeviceInviteRow> = pg_rows
        .iter()
        .map(|r| storage(row_from_pg(r)))
        .collect::<Result<_, _>>()?;

    // Batch-load live agent diagnostics for all enrolled rows in ONE PostgreSQL
    // query + ONE Redis presence MGET (200 ms budget) so the UI distinguishes
    // "registered but never connected" from "online" and "offline".
    let agent_ids: Vec<ObjectId> = rows
        .iter()
        .filter(|r| r.state == STATE_ENROLLED)
        .filter_map(|r| r.agent_id)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let mut diags: HashMap<ObjectId, InviteAgentDiag> = HashMap::new();
    if !agent_ids.is_empty() {
        let agent_rows = if scope_all {
            storage(
                sqlx::query(
                    "SELECT id, status, last_seen_at, created_at, deleted_at, overlay_identity, capabilities \
                     FROM agents \
                     WHERE id = ANY($1::text[])",
                )
                .bind(&agent_ids)
                .fetch_all(pool)
                .await,
            )?
        } else {
            storage(
                sqlx::query(
                    "SELECT id, status, last_seen_at, created_at, deleted_at, overlay_identity, capabilities \
                     FROM agents \
                     WHERE tenant_id = $1 AND id = ANY($2::text[])",
                )
                .bind(tid)
                .bind(&agent_ids)
                .fetch_all(pool)
                .await,
            )?
        };
        // Fetch live socket owner records: local `local_agent_conns` ALWAYS
        // takes precedence for agents connected to this pod (works both with
        // and without Redis, and immediately reflects same-pod reconnects
        // before Redis presence catches up); fall back to Redis directory for
        // agents owned by other pods.
        let mut live_owners: HashMap<ObjectId, (String, String)> = HashMap::new();
        let mut redis_online: HashSet<ObjectId> = HashSet::new();
        let pod_origin = state.core.pod.origin();
        let mut remote_agent_ids: Vec<ObjectId> = Vec::new();
        for aid in &agent_ids {
            if let Some(conn) = state.local_agent_conns.get(aid) {
                live_owners.insert(*aid, (pod_origin.clone(), conn.value().clone()));
                redis_online.insert(*aid);
            } else {
                remote_agent_ids.push(*aid);
            }
        }
        if !remote_agent_ids.is_empty()
            && let Some(redis) = &state.redis_pubsub
        {
            let hexes: Vec<String> = remote_agent_ids.iter().map(|i| i.to_hex()).collect();
            if let Ok(Ok(vals)) = tokio::time::timeout(
                Duration::from_millis(200),
                redis.agent_presence_get_many(&hexes),
            )
            .await
            {
                for (aid, tok_opt) in remote_agent_ids.iter().zip(vals) {
                    if let Some(tok) = tok_opt {
                        redis_online.insert(*aid);
                        if let Some(owner) =
                            meshharbor_core::cluster::directory::OwnerRecord::parse(&tok)
                        {
                            live_owners.insert(
                                *aid,
                                (format!("{}/{}", owner.pod_id, owner.epoch), owner.extra),
                            );
                        }
                    }
                }
            }
        }
        // Query live overlay nodes for current-connection netmap delivery
        // receipts bound to the current socket owner (`access_connection_id` +
        // `access_connection_origin`).
        let mut netmap_delivered_agents: HashSet<ObjectId> = HashSet::new();
        let node_rows_res = if scope_all {
            sqlx::query(
                "SELECT node_ref_id, access_connection_id, access_connection_origin, \
                        netmap_delivered_connection_id, netmap_delivered_origin \
                 FROM overlay_nodes \
                 WHERE node_ref_kind = 'agent' \
                   AND node_ref_id = ANY($1::text[]) \
                   AND deleted_at IS NULL \
                   AND status = 'online'",
            )
            .bind(&agent_ids)
            .fetch_all(pool)
            .await
        } else {
            sqlx::query(
                "SELECT node_ref_id, access_connection_id, access_connection_origin, \
                        netmap_delivered_connection_id, netmap_delivered_origin \
                 FROM overlay_nodes \
                 WHERE tenant_id = $1 \
                   AND node_ref_kind = 'agent' \
                   AND node_ref_id = ANY($2::text[]) \
                   AND deleted_at IS NULL \
                   AND status = 'online'",
            )
            .bind(tid)
            .bind(&agent_ids)
            .fetch_all(pool)
            .await
        };
        if let Ok(node_rows) = node_rows_res {
            for nd in node_rows {
                let aid: ObjectId = match nd.try_get("node_ref_id") {
                    Ok(id) => id,
                    Err(_) => continue,
                };
                let conn: Option<String> = nd.try_get("access_connection_id").ok().flatten();
                let origin: Option<String> = nd.try_get("access_connection_origin").ok().flatten();
                let delivered: Option<String> =
                    nd.try_get("netmap_delivered_connection_id").ok().flatten();
                let delivered_origin: Option<String> =
                    nd.try_get("netmap_delivered_origin").ok().flatten();
                let conn = conn.as_deref().unwrap_or("");
                let origin = origin.as_deref().unwrap_or("");
                let delivered = delivered.as_deref().unwrap_or("");
                let delivered_origin = delivered_origin.as_deref().unwrap_or("");
                if !conn.is_empty()
                    && conn == delivered
                    && !origin.is_empty()
                    && origin == delivered_origin
                {
                    let owner_ok = match live_owners.get(&aid) {
                        Some((owner_origin, owner_conn)) => {
                            owner_origin == origin && owner_conn == conn
                        }
                        None => false,
                    };
                    if owner_ok {
                        netmap_delivered_agents.insert(aid);
                    }
                }
            }
        }
        for ar in agent_rows {
            let aid: ObjectId = match ar.try_get("id") {
                Ok(id) => id,
                Err(_) => continue,
            };
            let deleted_at: Option<DateTime> = ar.try_get("deleted_at").ok().flatten();
            let last_seen_at: DateTime = match ar.try_get("last_seen_at") {
                Ok(dt) => dt,
                Err(_) => continue,
            };
            let created_at: DateTime = match ar.try_get("created_at") {
                Ok(dt) => dt,
                Err(_) => continue,
            };
            let overlay_identity: Option<Value> = ar.try_get("overlay_identity").ok().flatten();
            if deleted_at.is_some() {
                diags.insert(
                    aid,
                    InviteAgentDiag {
                        status: "removed",
                        last_seen_ms: Some(last_seen_at.timestamp_millis()),
                        ever_connected: last_seen_at > created_at
                            || overlay_identity.as_ref().is_some_and(|v| !v.is_null()),
                        overlay_joined: false,
                    },
                );
                continue;
            }
            let status_str: String = ar.try_get("status").unwrap_or_default();
            let hub_online = state.rc_hub.is_agent_online(aid);
            let redis_fresh = redis_online.contains(&aid);
            let recently_seen =
                status_str == "online" && (now_ms - last_seen_at.timestamp_millis()) < 90_000;
            let status = if hub_online || redis_fresh {
                "online"
            } else if recently_seen {
                "stale"
            } else {
                "offline"
            };
            let overlay_joined = status == "online" && netmap_delivered_agents.contains(&aid);
            let caps: meshharbor_remote_control::models::AgentCaps = ar
                .try_get::<Value, _>("capabilities")
                .ok()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            let ever_connected = status != "offline"
                || overlay_joined
                || last_seen_at > created_at
                || !caps.rpc.is_empty()
                || !caps.hw_encoders.is_empty();
            diags.insert(
                aid,
                InviteAgentDiag {
                    status,
                    last_seen_ms: if ever_connected {
                        Some(last_seen_at.timestamp_millis())
                    } else {
                        None
                    },
                    ever_connected,
                    overlay_joined,
                },
            );
        }
    }

    let active_count: i64 = storage(
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM device_invites \
             WHERE tenant_id = $1 \
               AND state = ANY($2::text[]) \
               AND access_until > $3",
        )
        .bind(tid)
        .bind(ACTIVE_INVITE_STATES)
        .bind(now)
        .fetch_one(pool)
        .await,
    )?;

    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            let diag = r.agent_id.and_then(|aid| diags.get(&aid));
            row_view_with_diag(r, diag, now_ms)
        })
        .collect();
    Ok(Json(json!({
        "items": items,
        "active_count": active_count.max(0) as u64,
        "server_now_ms": now_ms,
    })))
}

/// `DELETE /api/tenant/{tenant_id}/device-invite/{id}` — revoke: the code
/// stops working and a device that joined with it is removed now.
pub async fn revoke(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path((tenant_id, invite_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    // Revocation stays available even if new invitation issuance is disabled,
    // so admins can always terminate existing temporary access immediately.
    let tid = parse_tid(&tenant_id)?;
    let iid =
        ObjectId::parse_str(&invite_id).map_err(|_| ApiError::BadRequest("Invalid id".into()))?;
    crate::agent::require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::MANAGE_AGENTS,
        "MANAGE_AGENTS",
    )
    .await?;
    let sql = format!("SELECT {SELECT_COLS} FROM device_invites WHERE id = $1 AND tenant_id = $2");
    let Some(pg_row) = storage(
        sqlx::query(&sql)
            .bind(iid)
            .bind(tid)
            .fetch_optional(state.core.db.pool())
            .await,
    )?
    else {
        return Err(ApiError::NotFound("No such invitation".into()));
    };
    let row = storage(row_from_pg(&pg_row))?;
    // An inviter can always withdraw their own grant. Ending another
    // operator's grant can remove a device, so require management authority.
    if row.inviter_user_id != auth.user_id {
        if let Some(aid) = row.agent_id.or(row.staged_agent_id) {
            grants::require(&state.core, tid, auth.user_id, aid, Capability::Manage).await?;
        } else {
            grants::require_manage(&state.core, tid, auth.user_id).await?;
        }
    }
    let removed = end_invite_by(&state, &row, REASON_REVOKED, Some(auth.user_id)).await?;
    tracing::info!(invite = %iid, tenant = %tid, user = %auth.user_id, removed,
        "device-invite: revoked");
    Ok(Json(json!({ "ended": true, "device_removed": removed })))
}

/// End an invitation (the reaper's, the device's own and the inviter's end).
/// Returns whether its device was removed — it is when this was its last
/// live grant in the organization; with others left it stays, admitting only
/// what they admit. See [`end_invite_by`].
pub async fn end_invite(
    state: &FleetState,
    row: &DeviceInviteRow,
    reason: &str,
) -> Result<bool, ApiError> {
    end_invite_by(state, row, reason, None).await
}

/// [`end_invite`], recording who ended it by hand.
///
/// The row ends FIRST, flagged `removal_pending`, and only then is the
/// device's fate settled from what is left ([`settle_device`]). Two grants
/// ending at once therefore cannot both see the other as still live and leave
/// a device with none (each settles after its own end, so the last one sees
/// zero). While the flag is set, a device with no live grant admits nobody
/// ([`grant_for_agent`]); a settle that fails keeps the flag, and the reaper
/// retries it.
pub async fn end_invite_by(
    state: &FleetState,
    row: &DeviceInviteRow,
    reason: &str,
    by: Option<ObjectId>,
) -> Result<bool, ApiError> {
    if row.state == STATE_ENDED {
        return Ok(false);
    }
    let now = now_ms_truncated();
    let is_expired = reason == REASON_EXPIRED;
    let pin_target = reason == REASON_REVOKED
        && by.is_some_and(|actor| actor != row.inviter_user_id)
        && grants::configured(&state.core, row.tenant_id).await;
    // Atomically read the true row (including any `agent_id` bound concurrently
    // since `row` was loaded) while flipping state to `ended`. Set
    // `removal_pending` ONLY when `agent_id` is non-null so unbound invites
    // never occupy reaper retry slots.
    let sql = format!(
        "UPDATE device_invites \
         SET state = $2, \
             ended_at = $3, \
             end_reason = $4, \
             ended_by = $5, \
             removal_pending = (agent_id IS NOT NULL), \
             projection_sync_pending = CASE \
                 WHEN agent_id IS NULL AND staged_agent_id IS NOT NULL THEN TRUE \
                 ELSE projection_sync_pending \
             END, \
             projection_sync_gen = CASE \
                 WHEN agent_id IS NULL AND staged_agent_id IS NOT NULL THEN projection_sync_gen + 1 \
                 ELSE projection_sync_gen \
             END \
         WHERE id = $1 \
           AND state <> $2 \
           AND (NOT $6 OR (revocation_pending = FALSE AND activation_pending = FALSE AND access_until <= $3)) \
           AND (NOT $7 OR COALESCE(agent_id, staged_agent_id) IS NOT DISTINCT FROM $8) \
         RETURNING {SELECT_COLS}"
    );
    let updated = storage(
        sqlx::query(&sql)
            .bind(row.id)
            .bind(STATE_ENDED)
            .bind(now)
            .bind(reason)
            .bind(by)
            .bind(is_expired)
            .bind(pin_target)
            .bind(row.agent_id.or(row.staged_agent_id))
            .fetch_optional(state.core.db.pool())
            .await,
    )?;
    let Some(pg_row) = updated else {
        if pin_target {
            return Err(ApiError::Conflict(
                "The invitation changed meanwhile; reload and retry".into(),
            ));
        }
        return Ok(false); // ended or renewed meanwhile
    };
    let after_row = storage(row_from_pg(&pg_row))?;
    invalidate_invite_cache(state).await;
    match after_row.agent_id {
        Some(aid) => settle_device(state, after_row.tenant_id, aid, reason).await,
        None => Ok(false),
    }
}

/// Roll back a newly created UNCOMMITTED (`state == redeemed`, `agent_id == null`)
/// `converted: true` row by atomically ending it with `projection_sync_pending: true`
/// and bumping `projection_sync_gen` BEFORE clearing the overlay mark. That way,
/// even if the process crashes or the mark clear fails, `reap_once` still has a
/// durable repair record targeting `staged_agent_id` — WITHOUT ever deleting or
/// touching the existing ordinary device or an already-committed row.
/// Returns `Ok(Some(new_sync_gen))` ONLY when the staged row was rolled back here.
pub async fn rollback_converted_invite(
    state: &FleetState,
    invite_id: ObjectId,
) -> Result<Option<i64>, ApiError> {
    let now = now_ms_truncated();
    let new_gen: Option<i64> = storage(
        sqlx::query_scalar(
            "UPDATE device_invites \
             SET state = $2, \
                 ended_at = $3, \
                 end_reason = $4, \
                 removal_pending = FALSE, \
                 projection_sync_pending = TRUE, \
                 projection_sync_gen = projection_sync_gen + 1 \
             WHERE id = $1 \
               AND converted = TRUE \
               AND state = $5 \
               AND agent_id IS NULL \
             RETURNING projection_sync_gen",
        )
        .bind(invite_id)
        .bind(STATE_ENDED)
        .bind(now)
        .bind(REASON_REMOVED)
        .bind(STATE_REDEEMED)
        .fetch_optional(state.core.db.pool())
        .await,
    )?;
    if new_gen.is_some() {
        invalidate_invite_cache(state).await;
    }
    Ok(new_gen)
}

/// Inspect the current lifecycle state of an invite row by `_id`:
/// `Ok(Some((state, converted, agent_id)))`, or `Ok(None)` when absent.
pub async fn invite_row_state(
    state: &FleetState,
    invite_id: ObjectId,
) -> Result<Option<(String, bool, Option<ObjectId>)>, ApiError> {
    storage(
        sqlx::query_as(
            "SELECT state, converted, agent_id FROM device_invites WHERE id = $1",
        )
        .bind(invite_id)
        .fetch_optional(state.core.db.pool())
        .await,
    )
}

/// After a grant ended: the device goes if no live grant is left, else the
/// organization's netmaps are fanned again so the ended inviter's devices
/// lose it. Clears `removal_pending` ONLY on the exact rows that were already
/// pending before this settlement started so a newer concurrent grant ending
/// can never lose its retry flag.
pub async fn settle_device(
    state: &FleetState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    reason: &str,
) -> Result<bool, ApiError> {
    let pool = state.core.db.pool();
    let pending_ids: Vec<ObjectId> = storage(
        sqlx::query_scalar(
            "SELECT id FROM device_invites \
             WHERE agent_id = $1 AND removal_pending = TRUE",
        )
        .bind(agent_id)
        .fetch_all(pool)
        .await,
    )?;
    let live: i64 = storage(
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM device_invites \
             WHERE agent_id = $1 AND state = $2",
        )
        .bind(agent_id)
        .bind(STATE_ENROLLED)
        .fetch_one(pool)
        .await,
    )?;
    let mut removed = false;
    if live > 0 {
        state
            .hooks
            .agent_access_changed(tenant_id, agent_id)
            .await
            .map_err(|e| ApiError::ServiceUnavailable(format!("netmaps not refreshed: {e}")))?;
    } else {
        match state.agents.find_by_id(agent_id).await {
            Ok(agent) if agent.deleted_at.is_none() => {
                crate::removal::remove_agent_device(state, &agent, reason).await?;
                removed = true;
            }
            Ok(_) | Err(meshharbor_services::dao::base::DaoError::NotFound) => {}
            Err(e) => {
                // Transient DB error: fail closed and keep `removal_pending = true`
                // so the reaper retries cleanly.
                return Err(e.into());
            }
        }
    }
    if !pending_ids.is_empty() {
        storage(
            sqlx::query(
                "UPDATE device_invites \
                 SET removal_pending = FALSE \
                 WHERE id = ANY($1::text[]) \
                   AND agent_id = $2 \
                   AND removal_pending = TRUE",
            )
            .bind(&pending_ids)
            .bind(agent_id)
            .execute(pool)
            .await,
        )?;
        invalidate_invite_cache(state).await;
    }
    Ok(removed)
}

// ─── the device's redemption ────────────────────────────────────────────────

/// The redemption's client key and throttle answer, shared by preview and
/// redeem (both spend the same failure budget).
fn client_key(
    state: &FleetState,
    peer: SocketAddr,
    headers: &HeaderMap,
) -> Result<String, ApiError> {
    let client = meshharbor_core::client_ip::ConnectionOrigin::capture(
        headers,
        Some(peer),
        &state.settings.app.business_trusted_proxy_cidrs,
        state.settings.app.rate_limit_trusted_hops,
    )
    .client_ip()
    .ok_or_else(|| ApiError::Forbidden("Invitation refused".into()))?;
    Ok(hash_secret("device-invite-client", &client.to_string()))
}

fn slow_down() -> Response {
    let mut r = no_store(
        StatusCode::TOO_MANY_REQUESTS,
        json!({ "error": "slow_down" }),
    );
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("600"));
    r
}

fn invalid_code() -> Response {
    no_store(
        StatusCode::NOT_FOUND,
        json!({ "error": "invalid_code", "message": "This invite code is not valid (it may have expired or been used)" }),
    )
}

/// The open, in-time invitation a code names, or `None` (a failure is
/// recorded against the client).
async fn open_for_code(
    state: &FleetState,
    raw: &str,
    client: &str,
    now: DateTime,
) -> Result<Option<(String, DeviceInviteRow)>, ApiError> {
    let now_ms = now.timestamp_millis();
    let Some(code) = normalize_code(raw) else {
        record_failure(client, now_ms);
        return Ok(None);
    };
    let sql = format!(
        "SELECT {SELECT_COLS} FROM device_invites \
         WHERE code_hash = $1 AND state = $2 AND access_until > $3"
    );
    let row = storage(
        sqlx::query(&sql)
            .bind(code_hash(state, &code))
            .bind(STATE_OPEN)
            .bind(now)
            .fetch_optional(state.core.db.pool())
            .await,
    )?
    .map(|r| storage(row_from_pg(&r)))
    .transpose()?;
    if row.is_none() {
        record_failure(client, now_ms);
        tracing::info!("device-invite: an unknown or spent code was presented");
    }
    Ok(row.map(|r| (code, r)))
}

async fn org_display(state: &FleetState, tid: ObjectId) -> String {
    state
        .tenants
        .find_by_id(tid)
        .await
        .map(|t| t.name)
        .unwrap_or_default()
}

/// A fresh proof for the redeeming device, and the hash the row keeps.
fn new_proof() -> (String, String) {
    let proof = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let h = hash_secret("device-invite-proof", &proof);
    (proof, h)
}

/// `POST /api/native/device-invite/preview` — anonymous, like the redemption:
/// who invites, from which organization, until when. Spends nothing; the
/// device shows it and asks before it redeems.
pub async fn preview(
    State(state): State<FleetState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Preview>,
) -> Result<Response, ApiError> {
    enabled(&state)?;
    let client = client_key(&state, peer, &headers)?;
    let now = now_ms_truncated();
    if throttled(&client, now.timestamp_millis()) {
        return Ok(slow_down());
    }
    let Some((_, row)) = open_for_code(&state, &body.code, &client, now).await? else {
        return Ok(invalid_code());
    };
    Ok(no_store(
        StatusCode::OK,
        json!({
            "tenant_id": row.tenant_id.to_hex(),
            "org": org_display(&state, row.tenant_id).await,
            "inviter": inviter_display(&state, row.inviter_user_id).await,
            "access_until_ms": row.access_until.timestamp_millis(),
            "features_supported": true,
            "gpu_server": row.gpu_server,
            "allow_role_count": row.allow_role_ids.len(),
            "server_now_ms": now.timestamp_millis(),
        }),
    ))
}

/// `POST /api/native/device-invite/redeem` — anonymous; the code is the
/// credential. Answers a single-use enrollment token for the inviter's org —
/// or, when the device proves it is already temporary there
/// (`attach_token`), attaches the grant to that enrollment.
pub async fn redeem(
    State(state): State<FleetState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Redeem>,
) -> Result<Response, ApiError> {
    if body.features.is_some_and(|f| !f.valid()) {
        return Err(ApiError::BadRequest(
            "Desktop control and clipboard require desktop view".into(),
        ));
    }
    enabled(&state)?;
    if !valid_device_name(&body.device_name) || !valid_os(&body.device_os) {
        return Err(ApiError::BadRequest("Invalid device".into()));
    }
    let client = client_key(&state, peer, &headers)?;
    let now = now_ms_truncated();
    if throttled(&client, now.timestamp_millis()) {
        return Ok(slow_down());
    }
    let Some((code, found)) = open_for_code(&state, &body.code, &client, now).await? else {
        return Ok(invalid_code());
    };
    // The device's existing enrollment in this organization, proven by its
    // own credential. Checked BEFORE the code is spent: a device that is an
    // ordinary member there keeps its code for someone else.
    let attach_to = match body.attach_token.as_deref().filter(|t| !t.is_empty()) {
        None => None,
        Some(t) => {
            let claims = state
                .auth
                .verify_agent_token(t)
                .map_err(|_| ApiError::Unauthorized("Device credential refused".into()))?;
            let (aid, tid, agent) = crate::auth_agent::accepted_agent(
                &state,
                &claims.sub,
                &claims.tenant_id,
                Some(claims.generation),
            )
            .await?;
            if tid != found.tenant_id {
                return Err(ApiError::BadRequest(
                    "That credential is for another organization".into(),
                ));
            }
            if grant_for_agent(&state, aid).await?.is_none() {
                return Ok(no_store(
                    StatusCode::CONFLICT,
                    json!({ "error": "already_member", "message": "This device is already a regular device in that organization" }),
                ));
            }
            let family_ids =
                meshharbor_core::containment::collect_host_family_agent_ids(&state.core, aid)
                    .await?;
            meshharbor_core::containment::check_infrastructure_role_conflict(
                &state.core,
                &family_ids,
            )
            .await?;
            Some((aid, agent))
        }
    };
    let (proof, proof_hash) = new_proof();
    // The one-time step: whoever wins this compare-and-set owns the code.
    let next_state = if attach_to.is_some() {
        STATE_ENROLLED
    } else {
        STATE_REDEEMED
    };
    let next_device_name = attach_to
        .as_ref()
        .map(|(_, agent)| agent.name.as_str())
        .unwrap_or(&body.device_name);
    let next_agent_id = attach_to.as_ref().map(|(aid, _)| *aid);
    let next_attached = attach_to.is_some();
    let features_json = body
        .features
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|_| ApiError::Internal("Invalid features".into()))?;
    let sql = format!(
        "UPDATE device_invites \
         SET state = $5, \
             redeemed_at = $4, \
             device_name = $6, \
             device_os = $7, \
             device_proof_hash = $8, \
             features = $9, \
             features_revision = 0, \
             agent_id = COALESCE($10, agent_id), \
             attached = $11 \
         WHERE id = $1 \
           AND code_hash = $2 \
           AND state = $3 \
           AND access_until > $4 \
         RETURNING {SELECT_COLS}"
    );
    let mut tx = match &attach_to {
        Some((id, agent)) => {
            meshharbor_core::containment::begin_invitation_exposure(
                &state.core,
                *id,
                found.tenant_id,
                agent.owner_user_id,
            )
            .await?
        }
        None => storage(state.core.db.pool().begin().await)?,
    };
    let now = now_ms_truncated();
    let won = storage(
        sqlx::query(&sql)
            .bind(found.id)
            .bind(code_hash(&state, &code))
            .bind(STATE_OPEN)
            .bind(now)
            .bind(next_state)
            .bind(next_device_name)
            .bind(&body.device_os)
            .bind(&proof_hash)
            .bind(features_json)
            .bind(next_agent_id)
            .bind(next_attached)
            .fetch_optional(&mut *tx)
            .await,
    )?;
    let Some(pg_row) = won else {
        record_failure(&client, now.timestamp_millis());
        return Ok(invalid_code());
    };
    let row = storage(row_from_pg(&pg_row))?;
    storage(tx.commit().await)?;
    invalidate_invite_cache(&state).await;
    // The inviter must still be allowed to add devices at the moment the
    // credential is minted (a revocation since the invitation wins).
    if let Err(e) = crate::agent::require_permission(
        &state,
        row.tenant_id,
        row.inviter_user_id,
        permissions::MANAGE_AGENTS,
        "MANAGE_AGENTS",
    )
    .await
    {
        let mut ended = row.clone();
        ended.agent_id = attach_to.as_ref().map(|(a, _)| *a);
        let _ = end_invite(&state, &ended, REASON_REVOKED).await;
        return Err(e);
    }
    let inviter = inviter_display(&state, row.inviter_user_id).await;
    let org = org_display(&state, row.tenant_id).await;
    if let Some((aid, attached_agent)) = attach_to {
        // FR-139 — if this invite carries `gpu_server = true`, mark the
        // attached device as a GPU server (fail closed) and push its standing
        // GPU lease immediately if already online.
        if row.gpu_server {
            let marked = state
                .agents
                .set_gpu_server(row.tenant_id, aid, true)
                .await?;
            if !marked {
                return Err(ApiError::ServiceUnavailable(
                    "Attached device could not be marked as a GPU server".into(),
                ));
            }
            crate::invalidate_agent_row_cluster(&state, row.tenant_id, aid).await;
            state.gpu.on_gpu_server_toggled(
                &state.rc_hub,
                aid,
                true,
                attached_agent
                    .capabilities
                    .has_rpc(meshharbor_remote_control::models::RpcCap::Gpu),
            );
        }
        // External-Access Zero-Trust Containment: ensure the entire host family
        // persistently enters containment and re-fans immediately.
        let contained_pairs = meshharbor_core::containment::engage_host_family_containment(
            &state.core,
            aid,
            "device_invite_attach",
            now_ms_truncated(),
        )
        .await?;
        for &(cid, ctid) in &contained_pairs {
            crate::invalidate_agent_row_cluster(&state, ctid, cid).await;
        }
        for &(cid, ctid) in &contained_pairs {
            if let Err(e) = state.hooks.agent_access_changed(ctid, cid).await {
                tracing::warn!(invite = %row.id, agent = %cid, tenant = %ctid, error = %e,
                    "device-invite: attached, but host-family containment refresh failed");
            }
        }
        // The new inviter's devices learn of it on the re-fan; the live gates
        // already admit them. A failed re-fan only delays that visibility.
        if let Err(e) = state.hooks.agent_updated(row.tenant_id, aid).await {
            tracing::warn!(invite = %row.id, agent = %aid, error = %e,
                "device-invite: attached, but the netmaps were not refreshed");
        }
        tracing::info!(invite = %row.id, tenant = %row.tenant_id, agent = %aid,
            "device-invite: redeemed onto the device's existing enrollment");
        return Ok(no_store(
            StatusCode::OK,
            json!({
                "attached": true,
                "features": body.features,
                "features_revision": 0,
                "agent_id": aid.to_hex(),
                "invite_id": row.id.to_hex(),
                "device_proof": proof,
                "tenant_id": row.tenant_id.to_hex(),
                "access_until_ms": row.access_until.timestamp_millis(),
                "inviter": inviter,
                "org": org,
                "gpu_server": row.gpu_server,
            }),
        ));
    }
    let (token, jti) = state
        .auth
        .issue_enrollment_token_with_options(
            row.inviter_user_id,
            row.tenant_id,
            ENROLLMENT_TTL_SECS,
            false,
            false,
            row.gpu_server,
        )
        .map_err(|_| ApiError::ServiceUnavailable("Could not mint an enrollment token".into()))?;
    // Fail closed: an enrollment that cannot be recognised as temporary would
    // produce an ordinary, fully visible device. Require rows_affected == 1
    // so a concurrently revoked/expired row cannot hand out an unbound JWT.
    let jti_upd = storage(
        sqlx::query(
            "UPDATE device_invites SET token_jti = $3 \
             WHERE id = $1 AND state = $2",
        )
        .bind(row.id)
        .bind(STATE_REDEEMED)
        .bind(&jti)
        .execute(state.core.db.pool())
        .await,
    )?;
    if jti_upd.rows_affected() != 1 {
        return Err(ApiError::Conflict(
            "This invitation ended before redemption could complete".into(),
        ));
    }
    if let Err(e) = state
        .enroll_tokens
        .record_issued(&jti, row.tenant_id, row.inviter_user_id, now_ms_truncated())
        .await
    {
        tracing::warn!(invite = %row.id, %jti, error = %e, "device-invite: could not record the issued enrollment token");
    }
    tracing::info!(invite = %row.id, tenant = %row.tenant_id, device = %body.device_name,
        os = %body.device_os, %jti, "device-invite: redeemed for a single-use enrollment token");
    Ok(no_store(
        StatusCode::OK,
        json!({
            "enrollment_token": token,
            "features": body.features,
            "features_revision": 0,
            "expires_in": ENROLLMENT_TTL_SECS,
            "invite_id": row.id.to_hex(),
            "device_proof": proof,
            "tenant_id": row.tenant_id.to_hex(),
            "access_until_ms": row.access_until.timestamp_millis(),
            "inviter": inviter,
            "org": org,
            "gpu_server": row.gpu_server,
        }),
    ))
}

async fn inviter_display(state: &FleetState, uid: ObjectId) -> String {
    match state.users.find_by_id(uid).await {
        Ok(u) if !u.display_name.trim().is_empty() => u.display_name,
        Ok(u) => u.username,
        Err(_) => String::new(),
    }
}

// ─── enrollment binding and lookups ─────────────────────────────────────────

/// The invitation whose redemption minted the token with this `jti`, if any.
///
/// Matches by `token_jti` independently of lifecycle state so a revoked,
/// reaped, or expired invite credential is ALWAYS recognized as an invite
/// credential and rejected — never allowed to fall through to ordinary
/// organization-wide enrollment.
///
/// `Ok(None)` = `jti` was NOT minted by any device invitation.
/// `Err` = either the store is unreadable (fail closed) or the invitation
/// associated with this `jti` is no longer live/redeemed.
pub async fn redeemed_for_jti(
    state: &FleetState,
    jti: &str,
) -> Result<Option<DeviceInviteRow>, ApiError> {
    let sql = format!("SELECT {SELECT_COLS} FROM device_invites WHERE token_jti = $1");
    let Some(pg_row) = storage(
        sqlx::query(&sql)
            .bind(jti)
            .fetch_optional(state.core.db.pool())
            .await,
    )?
    else {
        return Ok(None);
    };
    let row = storage(row_from_pg(&pg_row))?;
    let now = now_ms_truncated();
    if row.state != STATE_REDEEMED || row.access_until <= now {
        return Err(ApiError::Unauthorized(
            "This invitation has expired or was revoked".into(),
        ));
    }
    Ok(Some(row))
}

/// Bind the freshly enrolled device to its invitation (`redeemed →
/// enrolled`) inside an existing caller transaction so guest retirement,
/// replacement agent insertion, invitation binding, and managed consent
/// commit or roll back atomically together.
///
/// Caller MUST call [`invalidate_invite_cache`] after committing `tx` when
/// `Ok(true)` is returned.
pub async fn bind_in_tx(
    state: &FleetState,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    invite_id: ObjectId,
    agent_id: ObjectId,
    tenant_id: ObjectId,
    owner_user_id: ObjectId,
) -> Result<bool, ApiError> {
    meshharbor_core::containment::lock_invitation_exposure_in_tx(
        &state.core,
        tx,
        agent_id,
        tenant_id,
        owner_user_id,
    )
    .await?;
    let now = now_ms_truncated();
    let r = storage(
        sqlx::query(
            "UPDATE device_invites \
             SET state = $4, agent_id = $5 \
             WHERE id = $1 AND state = $2 AND access_until > $3 AND tenant_id = $6",
        )
        .bind(invite_id)
        .bind(STATE_REDEEMED)
        .bind(now)
        .bind(STATE_ENROLLED)
        .bind(agent_id)
        .bind(tenant_id)
        .execute(&mut **tx)
        .await,
    )?;
    if r.rows_affected() == 1 {
        crate::management_consent::bind(state, tx, invite_id, agent_id).await?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Bind the freshly enrolled device to its invitation (`redeemed →
/// enrolled`). `Ok(false)` = the invitation was revoked or expired meanwhile.
pub async fn bind(
    state: &FleetState,
    invite_id: ObjectId,
    agent_id: ObjectId,
    tenant_id: ObjectId,
    owner_user_id: ObjectId,
) -> Result<bool, ApiError> {
    let mut tx = meshharbor_core::containment::begin_invitation_exposure(
        &state.core,
        agent_id,
        tenant_id,
        owner_user_id,
    )
    .await?;
    let now = now_ms_truncated();
    let r = storage(
        sqlx::query(
            "UPDATE device_invites \
             SET state = $4, agent_id = $5 \
             WHERE id = $1 AND state = $2 AND access_until > $3 AND tenant_id = $6",
        )
        .bind(invite_id)
        .bind(STATE_REDEEMED)
        .bind(now)
        .bind(STATE_ENROLLED)
        .bind(agent_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await,
    )?;
    if r.rows_affected() == 1 {
        crate::management_consent::bind(state, &mut tx, invite_id, agent_id).await?;
        storage(tx.commit().await)?;
        invalidate_invite_cache(state).await;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// The device's live invitations, oldest first.
pub async fn live_for_agent(
    state: &FleetState,
    agent_id: ObjectId,
) -> Result<Vec<DeviceInviteRow>, ApiError> {
    if state
        .invite_cache
        .agent_has_no_active_invites(&state.core.db, agent_id)
        .await?
    {
        return Ok(Vec::new());
    }
    let sql = format!(
        "SELECT {SELECT_COLS} FROM device_invites \
         WHERE agent_id = $1 AND state = $2 AND access_until > $3 \
         ORDER BY created_at ASC LIMIT 100"
    );
    let rows = storage(
        sqlx::query(&sql)
            .bind(agent_id)
            .bind(STATE_ENROLLED)
            .bind(now_ms_truncated())
            .fetch_all(state.core.db.pool())
            .await,
    )?;
    rows.iter().map(|r| storage(row_from_pg(r))).collect()
}

/// Is this device temporary, and on whose invitations (their union)? `Err` =
/// the store could not answer — every caller fails CLOSED on it. A device
/// whose last grant ended but whose removal is not settled yet is still
/// temporary, admitting nobody.
pub async fn grant_for_agent(
    state: &FleetState,
    agent_id: ObjectId,
) -> Result<Option<TemporaryGrant>, ApiError> {
    if state
        .invite_cache
        .agent_has_no_active_invites(&state.core.db, agent_id)
        .await?
    {
        return Ok(None);
    }
    let rows = live_for_agent(state, agent_id).await?;
    if let Some(mut g) = TemporaryGrant::of(&rows) {
        let _agent = state.agents.find_by_id(agent_id).await?;
        // The grant API routes the embedded worker to 2222 (service uses its reserved port).
        g.ssh_port = Some(2222);
        return Ok(Some(g));
    }
    let sql = format!(
        "SELECT {SELECT_COLS} FROM device_invites \
         WHERE agent_id = $1 AND (removal_pending = TRUE OR state = $2) \
         LIMIT 1"
    );
    let pending = storage(
        sqlx::query(&sql)
            .bind(agent_id)
            .bind(STATE_ENROLLED)
            .fetch_optional(state.core.db.pool())
            .await,
    )?
    .map(|r| storage(row_from_pg(&r)))
    .transpose()?;
    Ok(pending.map(|r| TemporaryGrant {
        ssh_port: None,
        feature_grants: Vec::new(),
        invite_id: r.id,
        inviter_user_id: NOBODY,
        also_inviter_user_ids: Vec::new(),
        allow_role_ids: Vec::new(),
        access_until: r.access_until,
    }))
}

/// Whether the `"agents"` row carries a non-null `personal_access_owner_id`.
/// Fails closed on DB error.
pub async fn has_personal_access_owner(
    state: &FleetState,
    agent_id: ObjectId,
) -> Result<bool, ApiError> {
    storage(
        sqlx::query_scalar(
            "SELECT EXISTS( \
                 SELECT 1 FROM agents \
                 WHERE id = $1 AND personal_access_owner_id IS NOT NULL \
             )",
        )
        .bind(agent_id)
        .fetch_one(state.core.db.pool())
        .await,
    )
}

fn classify_pure_invite_temporary(
    has_any_invite: bool,
    has_permanent_marker: bool,
    has_personal_owner: bool,
) -> bool {
    has_any_invite && !has_permanent_marker && !has_personal_owner
}

/// Whether `agent_id` is a pure invite-created temporary device: at least one
/// `device_invites` row points at it, none converted an existing permanent
/// device (`converted: true`) or promoted it to permanent, and it has no
/// `personal_access_owner_id`. Fails closed on DB error.
pub async fn is_pure_invite_temporary_agent(
    state: &FleetState,
    agent_id: ObjectId,
) -> Result<bool, ApiError> {
    if has_personal_access_owner(state, agent_id).await? {
        return Ok(false);
    }
    let pool = state.core.db.pool();
    let has_any: bool = storage(
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM device_invites WHERE agent_id = $1)")
            .bind(agent_id)
            .fetch_one(pool)
            .await,
    )?;
    if !has_any {
        return Ok(false);
    }
    let has_permanent: bool = storage(
        sqlx::query_scalar(
            "SELECT EXISTS( \
                 SELECT 1 FROM device_invites \
                 WHERE agent_id = $1 \
                   AND (converted = TRUE OR end_reason = $2) \
             )",
        )
        .bind(agent_id)
        .bind(REASON_MADE_PERMANENT)
        .fetch_one(pool)
        .await,
    )?;
    Ok(classify_pure_invite_temporary(
        has_any,
        has_permanent,
        false,
    ))
}

/// Whether a soft-deleted agent tombstone is a pure former-temporary invite
/// row with no live or pending invitations, safe to hard-delete before
/// re-enrolling a fresh temporary device for the same `machine_id`.
/// Fails closed on DB error.
pub async fn is_stale_former_temporary_tombstone(
    state: &FleetState,
    agent_id: ObjectId,
) -> Result<bool, ApiError> {
    if !is_pure_invite_temporary_agent(state, agent_id).await? {
        return Ok(false);
    }
    let has_live_or_pending: bool = storage(
        sqlx::query_scalar(
            "SELECT EXISTS( \
                 SELECT 1 FROM device_invites \
                 WHERE agent_id = $1 \
                   AND (state <> $2 \
                        OR removal_pending = TRUE \
                        OR revocation_pending = TRUE \
                        OR activation_pending = TRUE) \
             )",
        )
        .bind(agent_id)
        .bind(STATE_ENDED)
        .fetch_one(state.core.db.pool())
        .await,
    )?;
    Ok(!has_live_or_pending)
}

/// All `agent_id`s in `tenant_id` currently bound to an enrolled or
/// pending-removal temporary invitation.
pub async fn temporary_agent_ids_in_tenant(
    state: &FleetState,
    tenant_id: ObjectId,
) -> Result<HashSet<ObjectId>, ApiError> {
    state
        .invite_cache
        .temporary_agent_ids_in_tenant(&state.core.db, tenant_id)
        .await
}

/// Each device in `tenant_id` that is here through a live invitation → its
/// access window: the earliest join among those invitations and the latest
/// deadline (renewals included). Display only — the device lists badge the
/// row with it; no gate reads it.
pub async fn invite_windows_in_tenant(
    state: &FleetState,
    tenant_id: ObjectId,
) -> Result<HashMap<ObjectId, InviteWindow>, ApiError> {
    state
        .invite_cache
        .invite_windows_in_tenants(&state.core.db, &[tenant_id])
        .await
}

/// Batched cross-tenant twin of [`invite_windows_in_tenant`] for the
/// platform-admin cross-account device listing.
pub async fn invite_windows_in_tenants(
    state: &FleetState,
    tenant_ids: &[ObjectId],
) -> Result<HashMap<ObjectId, InviteWindow>, ApiError> {
    state
        .invite_cache
        .invite_windows_in_tenants(&state.core.db, tenant_ids)
        .await
}

/// Fold one live invitation into its device's span: the earliest join, the
/// latest deadline.
fn widen_invite_span(
    spans: &mut HashMap<ObjectId, (DateTime, DateTime)>,
    agent_id: ObjectId,
    joined: DateTime,
    until: DateTime,
) {
    spans
        .entry(agent_id)
        .and_modify(|(j, u)| {
            if joined < *j {
                *j = joined;
            }
            if until > *u {
                *u = until;
            }
        })
        .or_insert((joined, until));
}

/// Pure ceiling decision for a personal-access device (`personal_access_owner_id`
/// set on the agent document): the device's owner and platform admins always
/// retain full capabilities; all other callers get none.
pub(crate) fn personal_access_features_for_caller(
    personal_access_owner_id: ObjectId,
    agent_owner_user_id: Option<ObjectId>,
    caller_user_id: ObjectId,
    is_platform_admin: bool,
) -> DeviceAccessFeatures {
    if is_platform_admin
        || (personal_access_owner_id == caller_user_id
            && agent_owner_user_id == Some(personal_access_owner_id))
    {
        DeviceAccessFeatures::all()
    } else {
        DeviceAccessFeatures::none()
    }
}

async fn cached_member_role_ids(
    state: &FleetState,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<Vec<ObjectId>, ApiError> {
    state
        .core
        .control_cache
        .tenant_members
        .get_or_load(&(tenant_id, user_id), || {
            state.tenants.find_member(tenant_id, user_id)
        })
        .await
        .map(|opt| opt.map(|m| m.role_ids).unwrap_or_default())
        .map_err(|_| ApiError::ServiceUnavailable("Could not verify invitation roles".into()))
}

/// Dedicated management receipts must not become ordinary permissions for
/// the operator's personal account, a role or a later share recipient. Other
/// independently accepted invitations on the same device keep their scope.
async fn ordinary_grants(
    state: &FleetState,
    agent_id: ObjectId,
) -> Result<Vec<DeviceInviteRow>, ApiError> {
    let mut rows = live_for_agent(state, agent_id).await?;
    if !rows.is_empty() {
        let dedicated: Vec<ObjectId> = storage(
            sqlx::query_scalar(
                "SELECT i.id FROM device_invites i
                 JOIN managed_intake_requests r ON r.invite_id=i.id AND r.state='consumed'
                 WHERE i.agent_id=$1",
            )
            .bind(agent_id)
            .fetch_all(state.core.db.pool())
            .await,
        )?;
        for row in &mut rows {
            if dedicated.contains(&row.id) {
                row.features = Some(DeviceAccessFeatures::none());
            }
        }
    }
    Ok(rows)
}

/// The host's ceiling for THIS caller. Never union another inviter's rights.
/// None means an ordinary device with no selected access profile. Legacy
/// invitations retain their old service gates; they do not enable services.
/// This path has no proof of the initiating device. In a configured domain
/// above-policy access is therefore checked only by direct service handlers.
pub async fn features_for_caller(
    state: &FleetState,
    agent_id: ObjectId,
    user_id: ObjectId,
) -> Result<Option<DeviceAccessFeatures>, ApiError> {
    if grants::platform::trusted_superadmin_home(&state.core, user_id)
        .await
        .is_some()
    {
        return Ok(Some(DeviceAccessFeatures::all()));
    }
    if host_revocation_pending(state, agent_id).await? {
        return Ok(Some(DeviceAccessFeatures::none()));
    }
    let is_padmin = crate::management_consent::legacy_operator(state, agent_id, user_id).await;
    if is_padmin {
        return Ok(None);
    }
    let rows = ordinary_grants(state, agent_id).await?;
    if rows.is_empty() {
        if grant_for_agent(state, agent_id).await?.is_some() {
            return Ok(Some(DeviceAccessFeatures::none()));
        }
        let owner_row: Option<(Option<ObjectId>, ObjectId)> = storage(
            sqlx::query_as(
                "SELECT personal_access_owner_id, owner_user_id FROM agents WHERE id = $1",
            )
            .bind(agent_id)
            .fetch_optional(state.core.db.pool())
            .await,
        )?;
        if let Some((Some(owner), agent_owner)) = owner_row {
            return Ok(Some(personal_access_features_for_caller(
                owner,
                Some(agent_owner),
                user_id,
                is_padmin,
            )));
        }
        return Ok(None);
    }
    let roles = cached_member_role_ids(state, rows[0].tenant_id, user_id).await?;
    Ok(Some(selected_for_caller(&rows, user_id, &roles)))
}

/// Pure ceiling decision for a personal-access device accessed via an
/// explicit device share: allowed ONLY when the share's owner IS the device's
/// personal-access owner (never bypassed for platform admins).
pub(crate) fn personal_access_features_for_shared_grant(
    personal_access_owner_id: ObjectId,
    agent_owner_user_id: Option<ObjectId>,
    grant_owner_user_id: ObjectId,
) -> DeviceAccessFeatures {
    personal_access_features_for_caller(
        personal_access_owner_id,
        agent_owner_user_id,
        grant_owner_user_id,
        false,
    )
}

async fn host_removal_pending(
    state: &FleetState,
    agent_id: ObjectId,
) -> Result<bool, ApiError> {
    let (identities, _) = host_family(state, agent_id).await?;
    let mut qb: QueryBuilder<Postgres> =
        QueryBuilder::new("SELECT EXISTS(SELECT 1 FROM device_invites di WHERE di.removal_pending = TRUE AND (");
    if !identities.is_empty() {
        push_host_scopes_clause(&mut qb, "di", &identities);
        qb.push(" OR ");
    }
    qb.push("di.agent_id = ");
    qb.push_bind(agent_id);
    qb.push(" OR di.hosts @> jsonb_build_array(jsonb_build_object('agent_id', ");
    qb.push_bind(agent_id.to_hex());
    qb.push("))))");
    storage(
        qb.build_query_scalar::<bool>()
            .fetch_one(state.core.db.pool())
            .await,
    )
}

fn resolve_shared_grant_features(
    host_frozen: bool,
    live_rows: &[DeviceInviteRow],
    has_pending_or_expired_invite: bool,
    personal_access_owner_id: Option<ObjectId>,
    agent_owner_user_id: Option<ObjectId>,
    grant_owner_user_id: ObjectId,
    owner_roles: &[ObjectId],
) -> Option<DeviceAccessFeatures> {
    if host_frozen {
        return Some(DeviceAccessFeatures::none());
    }
    if !live_rows.is_empty() {
        return Some(selected_for_caller(
            live_rows,
            grant_owner_user_id,
            owner_roles,
        ));
    }
    if has_pending_or_expired_invite {
        return Some(DeviceAccessFeatures::none());
    }
    personal_access_owner_id.map(|owner| {
        personal_access_features_for_shared_grant(owner, agent_owner_user_id, grant_owner_user_id)
    })
}

/// The host's capability ceiling for an explicit device share, evaluated
/// against the share's owner (`grant_owner_user_id`) rather than the external
/// recipient — NEVER bypassing for platform admins.
pub async fn features_for_shared_grant(
    state: &FleetState,
    agent_id: ObjectId,
    grant_owner_user_id: ObjectId,
) -> Result<Option<DeviceAccessFeatures>, ApiError> {
    if host_revocation_pending(state, agent_id).await?
        || host_removal_pending(state, agent_id).await?
    {
        return Ok(Some(DeviceAccessFeatures::none()));
    }
    let rows = ordinary_grants(state, agent_id).await?;
    if !rows.is_empty() {
        let roles = cached_member_role_ids(state, rows[0].tenant_id, grant_owner_user_id).await?;
        return Ok(resolve_shared_grant_features(
            false,
            &rows,
            false,
            None,
            None,
            grant_owner_user_id,
            &roles,
        ));
    }
    let has_pending_or_expired = grant_for_agent(state, agent_id).await?.is_some();
    if has_pending_or_expired {
        return Ok(resolve_shared_grant_features(
            false,
            &[],
            true,
            None,
            None,
            grant_owner_user_id,
            &[],
        ));
    }
    let owner_row: Option<(Option<ObjectId>, ObjectId)> = storage(
        sqlx::query_as(
            "SELECT personal_access_owner_id, owner_user_id FROM agents WHERE id = $1",
        )
        .bind(agent_id)
        .fetch_optional(state.core.db.pool())
        .await,
    )?;
    let (personal_owner, agent_owner) = match owner_row {
        Some((p, o)) => (p, Some(o)),
        None => (None, None),
    };
    Ok(resolve_shared_grant_features(
        false,
        &[],
        false,
        personal_owner,
        agent_owner,
        grant_owner_user_id,
        &[],
    ))
}

fn selected_for_caller(
    rows: &[DeviceInviteRow],
    user: ObjectId,
    roles: &[ObjectId],
) -> DeviceAccessFeatures {
    let mut selected = DeviceAccessFeatures::none();
    if rows
        .iter()
        .any(|row| row.revocation_pending || row.activation_pending || row.removal_pending)
    {
        return selected;
    }
    for row in rows.iter().filter(|r| {
        r.inviter_user_id == user || roles.iter().any(|id| r.allow_role_ids.contains(id))
    }) {
        let f = row.features.unwrap_or_else(DeviceAccessFeatures::all);
        selected.desktop_view |= f.desktop_view;
        selected.desktop_control |= f.desktop_control;
        selected.clipboard |= f.clipboard;
        selected.files |= f.files;
        selected.ssh |= f.ssh;
        selected.exec |= f.exec;
        selected.network |= f.network;
    }
    selected
}

/// An accepted, live invitation already consents to its assigned capabilities.
/// This only fills an unset policy; callers must still enforce all feature,
/// identity, organization and local-agent gates. Ordinary devices stay attended.
pub async fn invite_consent_mode(
    state: &FleetState,
    agent_id: ObjectId,
    user: ObjectId,
    configured: Option<ConsentMode>,
) -> Result<ConsentMode, ApiError> {
    if let Some(mode) = configured {
        return Ok(mode);
    }
    if host_revocation_pending(state, agent_id).await? {
        return Ok(ConsentMode::Prompt);
    }
    let rows = ordinary_grants(state, agent_id).await?;
    if rows.is_empty() {
        return Ok(ConsentMode::Prompt);
    }
    let roles = cached_member_role_ids(state, rows[0].tenant_id, user).await?;
    Ok(
        if selected_for_caller(&rows, user, &roles) != DeviceAccessFeatures::none() {
            ConsentMode::Auto
        } else {
            ConsentMode::Prompt
        },
    )
}

/// Share-path equivalent of [`invite_consent_mode`]: evaluates live invitation
/// consent against the share's owner (`grant_owner_user_id`), failing closed to
/// [`ConsentMode::Prompt`] on pending revocation, activation, or removal.
pub async fn invite_consent_mode_for_share(
    state: &FleetState,
    agent_id: ObjectId,
    grant_owner_user_id: ObjectId,
    configured: Option<ConsentMode>,
) -> Result<ConsentMode, ApiError> {
    if let Some(mode) = configured {
        return Ok(mode);
    }
    if host_revocation_pending(state, agent_id).await?
        || host_removal_pending(state, agent_id).await?
    {
        return Ok(ConsentMode::Prompt);
    }
    let rows = ordinary_grants(state, agent_id).await?;
    if rows.is_empty() {
        return Ok(ConsentMode::Prompt);
    }
    let roles = cached_member_role_ids(state, rows[0].tenant_id, grant_owner_user_id).await?;
    Ok(
        if selected_for_caller(&rows, grant_owner_user_id, &roles) != DeviceAccessFeatures::none() {
            ConsentMode::Auto
        } else {
            ConsentMode::Prompt
        },
    )
}

pub async fn allows_feature(
    state: &FleetState,
    agent_id: ObjectId,
    user: ObjectId,
    feature: DeviceAccessFeature,
) -> Result<bool, ApiError> {
    Ok(features_for_caller(state, agent_id, user)
        .await?
        .is_none_or(|f| f.allows(feature)))
}

pub async fn allows_shared_feature(
    state: &FleetState,
    agent_id: ObjectId,
    grant_owner_user_id: ObjectId,
    feature: DeviceAccessFeature,
) -> Result<bool, ApiError> {
    Ok(features_for_shared_grant(state, agent_id, grant_owner_user_id)
        .await?
        .is_none_or(|f| f.allows(feature)))
}

/// Proof-linked enrollments share a physical host. Freeze the whole family
/// until close/ack, including its primary service and other invitations.
/// One bounded connected component over target and verified host identities.
/// The same closure drives freeze, epoch fencing, and every refan.
async fn host_family(
    state: &FleetState,
    agent_id: ObjectId,
) -> Result<(Vec<(ObjectId, ObjectId)>, Vec<DeviceInviteRow>), ApiError> {
    let agent = match state.agents.find_by_id(agent_id).await {
        Ok(agent) => agent,
        Err(meshharbor_services::dao::base::DaoError::NotFound) => {
            return Ok((Vec::new(), Vec::new()));
        }
        Err(e) => return Err(e.into()),
    };
    let mut identities = vec![(agent_id, agent.tenant_id)];
    loop {
        let mut qb: QueryBuilder<Postgres> =
            QueryBuilder::new(format!("SELECT {SELECT_COLS_DI} FROM device_invites di WHERE "));
        push_host_scopes_clause(&mut qb, "di", &identities);
        qb.push(" ORDER BY di.id ASC LIMIT 101");
        let pg_rows = storage(qb.build().fetch_all(state.core.db.pool()).await)?;
        let rows: Vec<DeviceInviteRow> = pg_rows
            .iter()
            .map(|r| storage(row_from_pg(r)))
            .collect::<Result<_, _>>()?;
        if rows.len() > 100 {
            return Err(ApiError::ServiceUnavailable(
                "Host proof component exceeds verification bound".into(),
            ));
        }
        let before = identities.len();
        for row in &rows {
            if let Some(id) = row.agent_id
                && !identities.contains(&(id, row.tenant_id))
            {
                identities.push((id, row.tenant_id));
            }
            for host in &row.hosts {
                if !identities.contains(&(host.agent_id, host.tenant_id)) {
                    identities.push((host.agent_id, host.tenant_id));
                }
            }
        }
        if identities.len() > 100 {
            return Err(ApiError::ServiceUnavailable(
                "Host proof component exceeds verification bound".into(),
            ));
        }
        if identities.len() == before {
            return Ok((identities, rows));
        }
    }
}

async fn host_change_exists(
    state: &FleetState,
    agent_id: ObjectId,
    since: Option<DateTime>,
) -> Result<bool, ApiError> {
    let (identities, _) = host_family(state, agent_id).await?;
    if identities.is_empty() {
        return Ok(false);
    }
    if since.is_some() {
        ensure_meta_tables(state).await?;
        let at = since.unwrap();
        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT EXISTS( \
                 SELECT 1 FROM device_invites di \
                 LEFT JOIN device_invite_feature_meta m ON m.invite_id = di.id \
                 WHERE ",
        );
        push_host_scopes_clause(&mut qb, "di", &identities);
        qb.push(" AND (di.revocation_pending = TRUE OR di.activation_pending = TRUE OR m.features_updated_at >= ");
        qb.push_bind(at);
        qb.push("))");
        storage(
            qb.build_query_scalar::<bool>()
                .fetch_one(state.core.db.pool())
                .await,
        )
    } else {
        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT EXISTS( \
                 SELECT 1 FROM device_invites di \
                 WHERE (di.revocation_pending = TRUE OR di.activation_pending = TRUE) AND ",
        );
        push_host_scopes_clause(&mut qb, "di", &identities);
        qb.push(")");
        storage(
            qb.build_query_scalar::<bool>()
                .fetch_one(state.core.db.pool())
                .await,
        )
    }
}

/// Opaque revision fence, independent of clocks on different API pods.
pub async fn authorization_epoch(
    state: &FleetState,
    agent_id: ObjectId,
) -> Result<String, ApiError> {
    Ok(authorization_snapshot(state, agent_id).await?.epoch)
}

pub struct AuthorizationSnapshot {
    pub epoch: String,
    pub cleanup_pending: bool,
}

/// Return the refusal cause and the launch fence from the same proof family.
pub async fn authorization_snapshot(
    state: &FleetState,
    agent_id: ObjectId,
) -> Result<AuthorizationSnapshot, ApiError> {
    let (identities, rows) = host_family(state, agent_id).await?;
    if identities.is_empty() {
        return Err(ApiError::NotFound("No such device".into()));
    }
    if rows.len() > 100 {
        return Err(ApiError::ServiceUnavailable(
            "Host proof family exceeds epoch bound".into(),
        ));
    }
    let now = now_ms_truncated();
    let snapshot: Vec<_> = rows.iter().map(|row| json!({
        "id": row.id.to_hex(), "revision": row.features_revision, "pending": row.revocation_pending, "activation_pending": row.activation_pending,
        "active": row.state == STATE_ENROLLED && row.access_until > now,
        "hosts": row.hosts.iter().map(|host| (host.agent_id.to_hex(), host.tenant_id.to_hex())).collect::<Vec<_>>()
    })).collect();
    let epoch = hash_secret(
        "device-access-epoch",
        &serde_json::to_string(&snapshot)
            .map_err(|_| ApiError::Internal("Could not encode authorization epoch".into()))?,
    );
    // Preserve existing service fences on registrations that never opted in.
    let consent = crate::management_consent::epoch(state, agent_id).await?;
    let epoch = if consent.is_empty() {
        epoch
    } else {
        hash_secret("device-consent-epoch", &format!("{epoch}:{consent}"))
    };
    Ok(AuthorizationSnapshot {
        epoch,
        cleanup_pending: rows.iter().any(|r| r.revocation_pending || r.activation_pending),
    })
}

fn validate_service_pending_target(
    collection: &str,
    id_field: &str,
) -> Result<(&'static str, &'static str), ApiError> {
    match (collection, id_field) {
        ("exec_pending", "request_id") => Ok(("exec_pending", "request_id")),
        ("ssh_pending", "grant_id") => Ok(("ssh_pending", "grant_id")),
        _ => Err(ApiError::BadRequest("Unknown service request store".into())),
    }
}

pub async fn stamp_service_epoch(
    state: &FleetState,
    collection: &str,
    id_field: &str,
    id: &str,
    epoch: &str,
) -> Result<(), ApiError> {
    let (table, col) = validate_service_pending_target(collection, id_field)?;
    ensure_meta_tables(state).await?;
    let pool = state.core.db.pool();
    let exists_sql = format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE {col} = $1)");
    let exists: bool = storage(sqlx::query_scalar(&exists_sql).bind(id).fetch_one(pool).await)?;
    if !exists {
        return Err(ApiError::Conflict("Service request disappeared".into()));
    }
    storage(
        sqlx::query(
            "INSERT INTO device_service_epochs (collection, request_key, epoch, created_at) \
             VALUES ($1, $2, $3, NOW()) \
             ON CONFLICT (collection, request_key) \
             DO UPDATE SET epoch = EXCLUDED.epoch, created_at = NOW()",
        )
        .bind(table)
        .bind(id)
        .bind(epoch)
        .execute(pool)
        .await,
    )?;
    Ok(())
}

pub async fn stored_service_epoch_current(
    state: &FleetState,
    agent_id: ObjectId,
    collection: &str,
    id_field: &str,
    id: &str,
) -> Result<bool, ApiError> {
    if host_revocation_pending(state, agent_id).await? {
        return Ok(false);
    }
    let (table, col) = validate_service_pending_target(collection, id_field)?;
    ensure_meta_tables(state).await?;
    let pool = state.core.db.pool();
    let exists_sql =
        format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE agent_id = $1 AND {col} = $2)");
    let exists: bool = storage(
        sqlx::query_scalar(&exists_sql)
            .bind(agent_id)
            .bind(id)
            .fetch_one(pool)
            .await,
    )?;
    if !exists {
        return Ok(false);
    }
    let stored_epoch: Option<String> = storage(
        sqlx::query_scalar(
            "SELECT epoch FROM device_service_epochs \
             WHERE collection = $1 AND request_key = $2",
        )
        .bind(table)
        .bind(id)
        .fetch_optional(pool)
        .await,
    )?;
    if let Some(epoch) = stored_epoch {
        return Ok(epoch == authorization_epoch(state, agent_id).await?);
    }
    // Backward-compatible ordinary requests may predate epochs. Once a host
    // selection changed, no unversioned request may pass, irrespective of clocks.
    if !crate::management_consent::epoch(state, agent_id).await?.is_empty() {
        return Ok(false);
    }
    let (identities, _) = host_family(state, agent_id).await?;
    if identities.is_empty() {
        return Ok(false);
    }
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT EXISTS( \
             SELECT 1 FROM device_invites di \
             JOIN device_invite_feature_meta m ON m.invite_id = di.id \
             WHERE m.features_updated_at IS NOT NULL AND ",
    );
    push_host_scopes_clause(&mut qb, "di", &identities);
    qb.push(")");
    let changed: bool = storage(qb.build_query_scalar::<bool>().fetch_one(pool).await)?;
    Ok(!changed)
}

pub async fn host_revocation_pending(
    state: &FleetState,
    agent_id: ObjectId,
) -> Result<bool, ApiError> {
    host_change_exists(state, agent_id, None).await
}

/// Network projection can install only the newly selected (already closed)
/// profile during activation. Application grants remain frozen by BOTH phases.
pub async fn host_network_revocation_pending(
    state: &FleetState,
    agent_id: ObjectId,
) -> Result<bool, ApiError> {
    let (identities, _) = host_family(state, agent_id).await?;
    if identities.is_empty() {
        return Ok(false);
    }
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT EXISTS( \
             SELECT 1 FROM device_invites di \
             WHERE di.revocation_pending = TRUE AND ",
    );
    push_host_scopes_clause(&mut qb, "di", &identities);
    qb.push(")");
    storage(
        qb.build_query_scalar::<bool>()
            .fetch_one(state.core.db.pool())
            .await,
    )
}

/// Reject work authorized before any proof-linked host capability change,
/// including inserts racing cancellation and service claims on another pod.
pub async fn service_request_is_current(
    state: &FleetState,
    agent_id: ObjectId,
    authorized_at: DateTime,
) -> Result<bool, ApiError> {
    Ok(!host_change_exists(state, agent_id, Some(authorized_at)).await?)
}

/// Re-fan all proof-linked enrollments before acknowledging a selection/ack.
pub async fn refan_host_family(state: &FleetState, agent_id: ObjectId) -> Result<(), ApiError> {
    let (identities, _) = host_family(state, agent_id).await?;
    for (id, tid) in identities {
        match state.agents.find_live_in_tenant(tid, id).await {
            Err(meshharbor_services::dao::base::DaoError::NotFound) => continue,
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        {
            state
                .hooks
                .agent_access_changed(tid, id)
                .await
                .map_err(|_| {
                    ApiError::ServiceUnavailable(
                        "Capabilities saved but host-family network refresh failed".into(),
                    )
                })?;
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeatureRevision {
    expected_revision: u32,
}

/// An anchored SYSTEM service validates a local close request with its own
/// credential. A worker/user-supplied URL or invitation is never authority.
pub async fn service_features_pending(
    State(state): State<FleetState>,
    service: crate::auth_agent::AuthAgentService,
    Path(invite_id): Path<String>,
    Query(query): Query<FeatureRevision>,
) -> Result<Json<Value>, ApiError> {
    // Existing host capability cleanup must still complete if new issuance is off.
    let id = ObjectId::parse_str(&invite_id)
        .map_err(|_| ApiError::NotFound("No pending host capability change".into()))?;
    let expected_rev = i32::try_from(query.expected_revision)
        .map_err(|_| ApiError::NotFound("No pending host capability change".into()))?;
    let sql = format!(
        "SELECT {SELECT_COLS} FROM device_invites \
         WHERE id = $1 \
           AND ((agent_id = $2 AND tenant_id = $3) \
                OR hosts @> jsonb_build_array(jsonb_build_object('agent_id', $4, 'tenant_id', $5))) \
           AND features_revision = $6 \
           AND (revocation_pending = TRUE OR activation_pending = TRUE)"
    );
    let found = storage(
        sqlx::query(&sql)
            .bind(id)
            .bind(service.agent_id)
            .bind(service.tenant_id)
            .bind(service.agent_id.to_hex())
            .bind(service.tenant_id.to_hex())
            .bind(expected_rev)
            .fetch_optional(state.core.db.pool())
            .await,
    )?
    .map(|r| storage(row_from_pg(&r)))
    .transpose()?;
    let row =
        found.ok_or_else(|| ApiError::NotFound("No pending host capability change".into()))?;
    Ok(Json(
        json!({ "invite_id": invite_id, "features_revision": query.expected_revision,
        "revocation_pending": true, "agent_id": row.agent_id.map(|id| id.to_hex()), "tenant_id": row.tenant_id.to_hex(),
        "host_agent_id": service.agent_id.to_hex(), "host_tenant_id": service.tenant_id.to_hex() }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectFeatures {
    features: DeviceAccessFeatures,
    expected_revision: u32,
}

/// Only the bound device may change its accepted ceiling; not the inviter or
/// an organization administrator. Revision fences two stale settings pages.
pub async fn self_features(
    State(state): State<FleetState>,
    agent: crate::auth_agent::AuthAgent,
    Path(invite_id): Path<String>,
    Json(body): Json<SelectFeatures>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    // Hosts must always be able to narrow/update permissions on an existing grant.
    if !body.features.valid() || body.expected_revision >= i32::MAX as u32 {
        return Err(ApiError::BadRequest(
            "Invalid feature selection or revision".into(),
        ));
    }
    let id = ObjectId::parse_str(&invite_id)
        .map_err(|_| ApiError::BadRequest("Invalid invitation id".into()))?;
    ensure_meta_tables(&state).await?;
    let now = now_ms_truncated();
    let expected_rev = body.expected_revision as i32;
    let next_rev = expected_rev + 1;
    let features_json =
        serde_json::to_value(&body.features).map_err(|_| ApiError::Internal("Invalid features".into()))?;
    let pool = state.core.db.pool();
    let mut tx = storage(pool.begin().await)?;
    let changed = storage(
        sqlx::query(
            "UPDATE device_invites \
             SET features = $6, \
                 features_revision = $7, \
                 revocation_pending = TRUE, \
                 activation_pending = FALSE \
             WHERE id = $1 \
               AND agent_id = $2 \
               AND tenant_id = $3 \
               AND state = $4 \
               AND access_until > $5 \
               AND features_revision = $8",
        )
        .bind(id)
        .bind(agent.agent_id)
        .bind(agent.tenant_id)
        .bind(STATE_ENROLLED)
        .bind(now)
        .bind(features_json)
        .bind(next_rev)
        .bind(expected_rev)
        .execute(&mut *tx)
        .await,
    )?;
    if changed.rows_affected() != 1 {
        let _ = tx.rollback().await;
        return Err(ApiError::Conflict(
            "Invitation changed or is not held by this device; reload".into(),
        ));
    }
    storage(
        sqlx::query(
            "INSERT INTO device_invite_feature_meta (invite_id, features_updated_at) \
             VALUES ($1, $2) \
             ON CONFLICT (invite_id) \
             DO UPDATE SET features_updated_at = EXCLUDED.features_updated_at",
        )
        .bind(id)
        .bind(now)
        .execute(&mut *tx)
        .await,
    )?;
    storage(tx.commit().await)?;
    invalidate_invite_cache(&state).await;
    // Cancel stored unconsumed work; a concurrent insert is fenced again at
    // the service claim by its pre-authorization timestamp.
    for table in ["exec_pending", "ssh_pending"] {
        let cancel_sql = format!(
            "UPDATE {table} SET state = 'cancelled' \
             WHERE agent_id = $1 AND tenant_id = $2 AND state = 'pending'"
        );
        storage(
            sqlx::query(&cancel_sql)
                .bind(agent.agent_id)
                .bind(agent.tenant_id)
                .execute(pool)
                .await,
        )?;
    }
    // Existing desktop/file scopes must not retain an obsolete ceiling.
    state.rc_hub.end_agent_sessions(agent.agent_id);
    refan_host_family(&state, agent.agent_id).await?;
    // New authorization is restricted now; do not claim that old SSH/exec
    // processes have ended without a device-side close acknowledgement.
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "invite_id": invite_id, "features": body.features,
            "features_revision": body.expected_revision + 1,
            "revocation_pending": true,
            "message": "New authorization updated; termination of existing sessions is not yet confirmed"
        })),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcknowledgeFeatures {
    expected_revision: u32,
    closed: bool,
}

/// The authenticated host acknowledges its completed local close barrier.
/// Expiry cannot restore an invitation: it only permits finishing cleanup.
pub async fn self_features_ack(
    State(state): State<FleetState>,
    host: crate::auth_agent::AuthAgent,
    Path(invite_id): Path<String>,
    Json(body): Json<AcknowledgeFeatures>,
) -> Result<Json<Value>, ApiError> {
    // Hosts must always be able to acknowledge cleanup on an existing grant.
    if !body.closed {
        return Err(ApiError::BadRequest(
            "Existing sessions must be confirmed closed".into(),
        ));
    }
    let id = ObjectId::parse_str(&invite_id)
        .map_err(|_| ApiError::NotFound("No matching host capability change".into()))?;
    let expected_rev = i32::try_from(body.expected_revision)
        .map_err(|_| ApiError::Conflict("Capability revision changed; close the current revision first".into()))?;
    ensure_meta_tables(&state).await?;
    let pool = state.core.db.pool();
    let host_aid_hex = host.agent_id.to_hex();
    let host_tid_hex = host.tenant_id.to_hex();
    let find_sql = format!(
        "SELECT {SELECT_COLS} FROM device_invites \
         WHERE id = $1 \
           AND ((agent_id = $2 AND tenant_id = $3) \
                OR hosts @> jsonb_build_array(jsonb_build_object('agent_id', $4, 'tenant_id', $5)))"
    );
    let row = storage(
        sqlx::query(&find_sql)
            .bind(id)
            .bind(host.agent_id)
            .bind(host.tenant_id)
            .bind(&host_aid_hex)
            .bind(&host_tid_hex)
            .fetch_optional(pool)
            .await,
    )?
    .map(|r| storage(row_from_pg(&r)))
    .transpose()?
    .ok_or_else(|| ApiError::NotFound("No matching host capability change".into()))?;
    if row.features_revision != body.expected_revision {
        return Err(ApiError::Conflict(
            "Capability revision changed; close the current revision first".into(),
        ));
    }
    let target = row
        .agent_id
        .ok_or_else(|| ApiError::Conflict("Invitation is not enrolled".into()))?;
    // Start from the authenticated host. The former temporary registration
    // may already be gone, in which case it cannot anchor a family lookup.
    // The proven replacement still sees the entire family in both phases.
    // An idempotent ACK must not invalidate a working network a second time.
    if row.revocation_pending || row.activation_pending {
        refan_host_family(&state, host.agent_id).await?;
    }
    if row.revocation_pending {
        let mut tx = storage(pool.begin().await)?;
        let staged = storage(
            sqlx::query(
                "UPDATE device_invites \
                 SET revocation_pending = FALSE, activation_pending = TRUE \
                 WHERE id = $1 \
                   AND ((agent_id = $2 AND tenant_id = $3) \
                        OR hosts @> jsonb_build_array(jsonb_build_object('agent_id', $4, 'tenant_id', $5))) \
                   AND features_revision = $6 \
                   AND revocation_pending = TRUE",
            )
            .bind(id)
            .bind(host.agent_id)
            .bind(host.tenant_id)
            .bind(&host_aid_hex)
            .bind(&host_tid_hex)
            .bind(expected_rev)
            .execute(&mut *tx)
            .await,
        )?;
        if staged.rows_affected() != 1 {
            let _ = tx.rollback().await;
            return Err(ApiError::Conflict(
                "Capability revision changed during close acknowledgement".into(),
            ));
        }
        storage(
            sqlx::query(
                "INSERT INTO device_invite_feature_meta \
                 (invite_id, revocation_closed_revision, revocation_acked_revision, \
                  revocation_acked_at, revocation_acked_by_agent) \
                 VALUES ($1, $2, NULL, NULL, NULL) \
                 ON CONFLICT (invite_id) DO UPDATE SET \
                     revocation_closed_revision = EXCLUDED.revocation_closed_revision, \
                     revocation_acked_revision = NULL, \
                     revocation_acked_at = NULL, \
                     revocation_acked_by_agent = NULL",
            )
            .bind(id)
            .bind(expected_rev)
            .execute(&mut *tx)
            .await,
        )?;
        storage(tx.commit().await)?;
        invalidate_invite_cache(&state).await;
    } else if !row.activation_pending {
        let already_acked: bool = storage(
            sqlx::query_scalar(
                "SELECT EXISTS( \
                     SELECT 1 FROM device_invites di \
                     JOIN device_invite_feature_meta m ON m.invite_id = di.id \
                     WHERE di.id = $1 \
                       AND ((di.agent_id = $2 AND di.tenant_id = $3) \
                            OR di.hosts @> jsonb_build_array(jsonb_build_object('agent_id', $4, 'tenant_id', $5))) \
                       AND di.features_revision = $6 \
                       AND di.revocation_pending = FALSE \
                       AND di.activation_pending = FALSE \
                       AND m.revocation_acked_revision = $6 \
                 )",
            )
            .bind(id)
            .bind(host.agent_id)
            .bind(host.tenant_id)
            .bind(&host_aid_hex)
            .bind(&host_tid_hex)
            .bind(expected_rev)
            .fetch_one(pool)
            .await,
        )?;
        if !already_acked {
            return Err(ApiError::Conflict(
                "Capability revision changed or was never acknowledged".into(),
            ));
        }
    }
    if row.revocation_pending || row.activation_pending {
        // Failure at any read/fan/publication leaves activation_pending durable.
        // No compensation write is required to preserve the retry barrier.
        refan_host_family(&state, host.agent_id).await?;
        let mut tx = storage(pool.begin().await)?;
        let committed = storage(
            sqlx::query(
                "UPDATE device_invites di \
                 SET activation_pending = FALSE \
                 FROM device_invite_feature_meta m \
                 WHERE di.id = $1 \
                   AND m.invite_id = di.id \
                   AND ((di.agent_id = $2 AND di.tenant_id = $3) \
                        OR di.hosts @> jsonb_build_array(jsonb_build_object('agent_id', $4, 'tenant_id', $5))) \
                   AND di.features_revision = $6 \
                   AND di.revocation_pending = FALSE \
                   AND di.activation_pending = TRUE \
                   AND m.revocation_closed_revision = $6",
            )
            .bind(id)
            .bind(host.agent_id)
            .bind(host.tenant_id)
            .bind(&host_aid_hex)
            .bind(&host_tid_hex)
            .bind(expected_rev)
            .execute(&mut *tx)
            .await,
        )?;
        if committed.rows_affected() != 1 {
            let _ = tx.rollback().await;
            return Err(ApiError::Conflict(
                "Capability revision changed during activation".into(),
            ));
        }
        storage(
            sqlx::query(
                "UPDATE device_invite_feature_meta \
                 SET revocation_acked_revision = $2, \
                     revocation_acked_at = $3, \
                     revocation_acked_by_agent = $4 \
                 WHERE invite_id = $1",
            )
            .bind(id)
            .bind(expected_rev)
            .bind(now_ms_truncated())
            .bind(host.agent_id)
            .execute(&mut *tx)
            .await,
        )?;
        storage(tx.commit().await)?;
        invalidate_invite_cache(&state).await;
    }
    if row.access_until <= now_ms_truncated() && row.state != STATE_ENDED {
        end_invite_by(&state, &row, REASON_EXPIRED, None).await?;
        // A reaper may have won the end CAS after ACK; await settlement here
        // too so enrollment_removed describes this response, not a future task.
        settle_device(&state, row.tenant_id, target, REASON_EXPIRED).await?;
    }
    // This field refers to the caller's enrollment, never a historical one
    // whose proof that caller retained after a fresh login.
    let enrollment_removed = host.agent_id == target && match state.agents.find_by_id(target).await {
        Ok(agent) => agent.deleted_at.is_some(),
        Err(meshharbor_services::dao::base::DaoError::NotFound) => true,
        Err(e) => return Err(e.into()),
    };
    Ok(Json(
        json!({ "invite_id": invite_id, "features_revision": body.expected_revision,
        "revocation_pending": false, "enrollment_removed": enrollment_removed }),
    ))
}

pub const REASON_MADE_PERMANENT: &str = "temporary_made_permanent";

/// The device stays, as an ordinary one: end EVERY live invitation of it
/// WITHOUT the removal (the network module unmarks its node and re-fans).
/// Returns how many ended.
pub async fn end_keeping_device(
    state: &FleetState,
    agent_id: ObjectId,
    by: ObjectId,
) -> Result<Vec<(ObjectId, i64)>, ApiError> {
    let pool = state.core.db.pool();
    // An inviter/admin cannot erase a host-selected ceiling by converting
    // the enrollment. The host can leave and personally sign in instead.
    // Fence the transition: only end grants whose `features` is absent/null,
    // collect their exact `(id, projection_sync_gen)` pairs so the overlay
    // unmark and retry-clear are conditional on ONLY the rows ended here,
    // and refuse if any enrolled grant still remains.
    let has_selected: bool = storage(
        sqlx::query_scalar(
            "SELECT EXISTS( \
                 SELECT 1 FROM device_invites \
                 WHERE agent_id = $1 AND state = $2 AND features IS NOT NULL \
             )",
        )
        .bind(agent_id)
        .bind(STATE_ENROLLED)
        .fetch_one(pool)
        .await,
    )?;
    if has_selected {
        return Err(ApiError::Forbidden("A host-selected device must leave its invitation and sign in personally before becoming permanent".into()));
    }
    let now = now_ms_truncated();
    let ended: Vec<(ObjectId, i64)> = storage(
        sqlx::query_as(
            "UPDATE device_invites \
             SET state = $3, \
                 ended_at = $4, \
                 end_reason = $5, \
                 ended_by = $6, \
                 projection_sync_pending = TRUE, \
                 projection_sync_gen = projection_sync_gen + 1 \
             WHERE agent_id = $1 \
               AND state = $2 \
               AND features IS NULL \
             RETURNING id, projection_sync_gen",
        )
        .bind(agent_id)
        .bind(STATE_ENROLLED)
        .bind(STATE_ENDED)
        .bind(now)
        .bind(REASON_MADE_PERMANENT)
        .bind(by)
        .fetch_all(pool)
        .await,
    )?;
    if !ended.is_empty() {
        invalidate_invite_cache(state).await;
    }
    // Post-check: if a host concurrently committed a feature selection or
    // attached another host-scoped invite between pre-check and update, fail
    // closed so the caller NEVER removes the overlay temporary mark.
    let remaining: i64 = storage(
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM device_invites WHERE agent_id = $1 AND state = $2",
        )
        .bind(agent_id)
        .bind(STATE_ENROLLED)
        .fetch_one(pool)
        .await,
    )?;
    if remaining > 0 {
        return Err(ApiError::Forbidden(
            "A host-selected invitation is still active on this device; cannot promote to permanent"
                .into(),
        ));
    }
    Ok(ended)
}

/// The device left by itself (`self/unenroll`, already removed): end every
/// invitation it held.
pub async fn mark_left(state: &FleetState, agent_id: ObjectId) {
    let now = now_ms_truncated();
    match sqlx::query(
        "UPDATE device_invites \
         SET state = $2, ended_at = $3, end_reason = $4 \
         WHERE agent_id = $1 AND state <> $2",
    )
    .bind(agent_id)
    .bind(STATE_ENDED)
    .bind(now)
    .bind(REASON_LEFT)
    .execute(state.core.db.pool())
    .await
    {
        Ok(res) => {
            if res.rows_affected() > 0 {
                invalidate_invite_cache(state).await;
            }
        }
        Err(e) => {
            tracing::warn!(agent = %agent_id, error = %e, "device-invite: could not mark the invitations left");
        }
    }
}

// ─── renewal, conversion, the device's own view ─────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Renew {
    duration_secs: i64,
}

/// `POST /api/tenant/{tenant_id}/device-invite/{id}/renew` — extend the access
/// period by `duration_secs`, counted from the current deadline (or from now,
/// for one already past). A joined device keeps its place.
pub async fn renew(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path((tenant_id, invite_id)): Path<(String, String)>,
    Json(body): Json<Renew>,
) -> Result<Json<Value>, ApiError> {
    enabled(&state)?;
    let tid = parse_tid(&tenant_id)?;
    let iid =
        ObjectId::parse_str(&invite_id).map_err(|_| ApiError::BadRequest("Invalid id".into()))?;
    crate::agent::require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::MANAGE_AGENTS,
        "MANAGE_AGENTS",
    )
    .await?;
    if !(MIN_ACCESS_SECS..=MAX_ACCESS_SECS).contains(&body.duration_secs) {
        return Err(ApiError::BadRequest("Invalid extension".into()));
    }
    let pool = state.core.db.pool();
    let find_sql =
        format!("SELECT {SELECT_COLS} FROM device_invites WHERE id = $1 AND tenant_id = $2");
    let Some(pg_row) = storage(
        sqlx::query(&find_sql)
            .bind(iid)
            .bind(tid)
            .fetch_optional(pool)
            .await,
    )?
    else {
        return Err(ApiError::NotFound("No such invitation".into()));
    };
    let row = storage(row_from_pg(&pg_row))?;
    if row.state == STATE_ENDED {
        return Err(ApiError::Conflict(
            "This invitation has ended; create a new one".into(),
        ));
    }
    // A renewal can reactivate an expired exposure, including a redeemed
    // invitation with host proofs but no bound enrollment. Every reference
    // is in the same family via this invitation, so one live seed suffices.
    let target = row.agent_id.or(row.staged_agent_id);
    let authority = grants::authorize_exposure(&state.core, tid, auth.user_id, target).await?;
    let hosts: Value = storage(pg_row.try_get("hosts"))?;
    let seeds: Vec<_> = match target {
        Some(id) => vec![id],
        None => row.hosts.iter().map(|h| h.agent_id).collect(),
    };
    let seed = if seeds.is_empty() {
        None
    } else {
        let live: Option<(ObjectId, ObjectId, ObjectId)> = storage(
            sqlx::query_as(
                "SELECT id,tenant_id,owner_user_id FROM agents
                 WHERE id=ANY($1) AND deleted_at IS NULL ORDER BY id LIMIT 1",
            )
            .bind(&seeds)
            .fetch_optional(pool)
            .await,
        )?;
        let Some((id, home, owner)) = live else {
            return Err(ApiError::Conflict("Invitation device unavailable".into()));
        };
        if target.is_none()
            && !row
                .hosts
                .iter()
                .any(|h| h.agent_id == id && h.tenant_id == home)
        {
            return Err(ApiError::Conflict("Invitation host changed".into()));
        }
        Some((id, home, owner))
    };
    let mut locked =
        meshharbor_core::containment::begin_authorized_invitation(&state.core, seed, &authority)
            .await?;
    let now_dt = now_ms_truncated();
    let now = now_dt.timestamp_millis();
    let from = row.access_until.timestamp_millis().max(now);
    let until = (from + body.duration_secs * 1000).min(now + MAX_ACCESS_SECS * 1000);
    let until_dt = from_millis(until);
    let renewal = Renewal {
        at: now_dt,
        by: auth.user_id,
        previous_until: row.access_until,
        until: until_dt,
    };
    let renewal_arr = storage(serde_json::to_value(vec![renewal]))?;
    let upd_sql = format!(
        "UPDATE device_invites \
         SET access_until = $4, \
             renewals = renewals || $5::jsonb \
         WHERE id = $1 \
           AND state = $2 \
           AND access_until = $3 \
           AND agent_id IS NOT DISTINCT FROM $6 \
           AND staged_agent_id IS NOT DISTINCT FROM $7 \
           AND tenant_id = $8 AND hosts = $9 \
           AND revocation_pending = $10 AND activation_pending = $11 AND removal_pending = $12 \
         RETURNING {SELECT_COLS}"
    );
    let updated = storage(
        sqlx::query(&upd_sql)
            .bind(iid)
            .bind(&row.state)
            .bind(row.access_until)
            .bind(until_dt)
            .bind(renewal_arr)
            .bind(row.agent_id)
            .bind(row.staged_agent_id)
            .bind(tid)
            .bind(hosts)
            .bind(row.revocation_pending)
            .bind(row.activation_pending)
            .bind(row.removal_pending)
            .fetch_optional(&mut *locked.tx)
            .await,
    )?;
    let Some(fresh_pg) = updated else {
        return Err(ApiError::Conflict(
            "The invitation changed meanwhile; reload and retry".into(),
        ));
    };
    let fresh = storage(row_from_pg(&fresh_pg))?;
    let changed = locked
        .commit_renewal(row.access_until, fresh.access_until)
        .await?;
    invalidate_invite_cache(&state).await;
    for &(aid, home) in &changed {
        crate::invalidate_agent_row_cluster(&state, home, aid).await;
    }
    // Refresh the entire set even when a previous notification failed.
    let mut refresh_failed = false;
    for (aid, home) in changed {
        if let Err(error) = state.hooks.agent_access_changed(home, aid).await {
            tracing::warn!(invite = %iid, agent = %aid, tenant = %home, error = %error,
                "device-invite: renewed but containment refresh failed");
            refresh_failed = true;
        }
    }
    if refresh_failed {
        return Err(ApiError::ServiceUnavailable(
            "Invitation renewed. Host-family network refresh failed. Reload before retrying."
                .into(),
        ));
    }
    tracing::info!(invite = %iid, tenant = %tid, user = %auth.user_id, until_ms = until,
        "device-invite: renewed");
    Ok(Json(row_view(&fresh)))
}

/// Make an ALREADY-ENROLLED device temporary: an invitation row bound to it,
/// with no redeemable code. The caller (the network module, which owns the
/// device's overlay node) marks the node and re-fans the netmaps.
pub async fn create_bound(
    state: &FleetState,
    tenant_id: ObjectId,
    by: ObjectId,
    agent: &meshharbor_remote_control::models::Agent,
    duration_secs: i64,
    allow_role_ids: Vec<ObjectId>,
) -> Result<DeviceInviteRow, ApiError> {
    if !(MIN_ACCESS_SECS..=MAX_ACCESS_SECS).contains(&duration_secs) {
        return Err(ApiError::BadRequest("Invalid access period".into()));
    }
    let agent_id = agent
        .id
        .ok_or_else(|| ApiError::Internal("agent missing _id".into()))?;
    let authority = grants::authorize_exposure(&state.core, tenant_id, by, Some(agent_id)).await?;
    if has_personal_access_owner(state, agent_id).await? {
        return Err(ApiError::Forbidden("A personal device must accept invitations on the host; an administrator cannot convert its owner-only profile".into()));
    }
    if grant_for_agent(state, agent_id).await?.is_some() {
        return Err(ApiError::Conflict(
            "This device is already temporary".into(),
        ));
    }
    let now = now_ms_truncated();
    // Stage the conversion as `redeemed` with `agent_id: None` so an
    // interrupted request or failed overlay mark can NEVER leave an expirable
    // `enrolled` grant whose reaper settlement would remove the ordinary
    // device. Call `commit_converted_invite` only after overlay marking lands.
    let row = DeviceInviteRow {
        id: ObjectId::new(),
        tenant_id,
        inviter_user_id: by,
        label: String::new(),
        allow_role_ids,
        features: None,
        features_revision: 0,
        revocation_pending: false,
        activation_pending: false,
        // Not a code anyone can type: a hash of nothing anyone holds.
        code_hash: hash_secret("device-invite-converted", &uuid::Uuid::new_v4().to_string()),
        state: STATE_REDEEMED.into(),
        access_until: from_millis(now.timestamp_millis() + duration_secs * 1000),
        created_at: now,
        redeemed_at: Some(now),
        token_jti: None,
        agent_id: None,
        device_name: Some(agent.name.clone()),
        device_os: Some(format!("{:?}", agent.os).to_lowercase()),
        ended_at: None,
        end_reason: None,
        ended_by: None,
        renewals: Vec::new(),
        converted: true,
        attached: false,
        device_proof_hash: None,
        hosts: Vec::new(),
        removal_pending: false,
        gpu_server: agent.gpu_server,
        staged_agent_id: Some(agent_id),
        projection_sync_pending: false,
        projection_sync_gen: 0,
    };
    // The staged row already participates in the exposure predicate. Check
    // recovery and insert it in one transaction, before any overlay changes.
    let mut locked = meshharbor_core::containment::begin_authorized_invitation(
        &state.core,
        Some((agent_id, tenant_id, agent.owner_user_id)),
        &authority,
    )
    .await?;
    storage(insert_invite_row(&mut *locked.tx, &row).await)?;
    storage(locked.tx.commit().await)?;
    invalidate_invite_cache(state).await;
    Ok(row)
}

/// Build the [`TemporaryGrant`] projection for a staged converted invite before
/// committing it to `enrolled` so the overlay node can be marked FIRST.
pub fn grant_for_staged_conversion(
    row: &DeviceInviteRow,
    _agent: &meshharbor_remote_control::models::Agent,
) -> TemporaryGrant {
    let mut g = TemporaryGrant::of(std::slice::from_ref(row))
        .expect("single staged conversion row produces a TemporaryGrant");
    g.ssh_port = Some(2222);
    g
}

/// Commit a staged `converted: true` row (`redeemed` -> `enrolled`, binding
/// `agent_id`) ONLY after its overlay mark has been written. Returns
/// `Ok(Some(sync_gen))` on commit so the caller can clear `projection_sync_pending`
/// ONLY for its own generation.
pub async fn commit_converted_invite(
    state: &FleetState,
    invite_id: ObjectId,
    agent_id: ObjectId,
) -> Result<Option<i64>, ApiError> {
    if grant_for_agent(state, agent_id).await?.is_some() {
        return Ok(None);
    }
    let new_gen: Option<i64> = storage(
        sqlx::query_scalar(
            "UPDATE device_invites \
             SET state = $3, \
                 agent_id = $4, \
                 projection_sync_pending = TRUE, \
                 projection_sync_gen = projection_sync_gen + 1 \
             WHERE id = $1 \
               AND converted = TRUE \
               AND state = $2 \
               AND agent_id IS NULL \
             RETURNING projection_sync_gen",
        )
        .bind(invite_id)
        .bind(STATE_REDEEMED)
        .bind(STATE_ENROLLED)
        .bind(agent_id)
        .fetch_optional(state.core.db.pool())
        .await,
    )?;
    if let Some(sync_gen) = new_gen {
        invalidate_invite_cache(state).await;
        tracing::info!(invite = %invite_id, agent = %agent_id,
            "device-invite: existing device made temporary");
        return Ok(Some(sync_gen));
    }
    Ok(None)
}

/// Read `projection_sync_gen` for an invite row.
pub async fn invite_row_sync_gen(
    state: &FleetState,
    invite_id: ObjectId,
) -> Result<Option<i64>, ApiError> {
    storage(
        sqlx::query_scalar("SELECT projection_sync_gen FROM device_invites WHERE id = $1")
            .bind(invite_id)
            .fetch_optional(state.core.db.pool())
            .await,
    )
}

/// Mark an invite row as requiring overlay projection repair/retry (bumping
/// `projection_sync_gen`) — used as a safety net if a late staged mark write
/// happened after the reaper already ended the staged row and cleared the
/// earlier repair flag.
pub async fn mark_projection_sync_pending(
    state: &FleetState,
    invite_id: ObjectId,
) -> Result<(), ApiError> {
    storage(
        sqlx::query(
            "UPDATE device_invites \
             SET projection_sync_pending = TRUE, \
                 projection_sync_gen = projection_sync_gen + 1 \
             WHERE id = $1",
        )
        .bind(invite_id)
        .execute(state.core.db.pool())
        .await,
    )?;
    Ok(())
}

/// Clear `projection_sync_pending` ONLY for the exact `(invite_id, sync_gen)`
/// transitions that completed `refresh_access_authority`, so an older refresh
/// finishing late can never erase a newer transition's pending retry.
pub async fn clear_projection_sync_pending(
    state: &FleetState,
    entries: &[(ObjectId, i64)],
) -> Result<(), ApiError> {
    for &(invite_id, expected_gen) in entries {
        storage(
            sqlx::query(
                "UPDATE device_invites \
                 SET projection_sync_pending = FALSE \
                 WHERE id = $1 \
                   AND projection_sync_pending = TRUE \
                   AND projection_sync_gen = $2",
            )
            .bind(invite_id)
            .bind(expected_gen)
            .execute(state.core.db.pool())
            .await,
        )?;
    }
    Ok(())
}

/// `GET /api/agent/self/temporary` — the device's own view: is it temporary,
/// until when, on whose invitations. The tray shows it; a renewal reaches the
/// device through it. `access_until_ms` / `inviter` are the latest deadline and
/// the first inviter (what a pre-multi-invitation device reads).
pub async fn self_view(
    State(state): State<FleetState>,
    agent: crate::auth_agent::AuthAgent,
) -> Result<Json<Value>, ApiError> {
    // Do NOT short-circuit to `{ "temporary": false }` when
    // `native_device_invite_enabled` is false: disabling new invitation
    // issuance must never tell an already-temporary device that it became
    // permanent (which would erase its local `temporary.json` marker).
    // Expired pending rows are cleanup authority only, never access grants.
    let sql = format!(
        "SELECT {SELECT_COLS} FROM device_invites \
         WHERE agent_id = $1 \
           AND ((state = $2 AND access_until > $3) \
                OR revocation_pending = TRUE \
                OR activation_pending = TRUE) \
         ORDER BY created_at ASC LIMIT 100"
    );
    let pg_rows = storage(
        sqlx::query(&sql)
            .bind(agent.agent_id)
            .bind(STATE_ENROLLED)
            .bind(now_ms_truncated())
            .fetch_all(state.core.db.pool())
            .await,
    )?;
    let rows: Vec<DeviceInviteRow> = pg_rows
        .iter()
        .map(|r| storage(row_from_pg(r)))
        .collect::<Result<_, _>>()?;

    // An ended invitation may outlive its original registration. Reveal only
    // the opaque revision necessary for cleanup to a proof-linked host, never
    // treating that row as a live grant or matching on a name or account.
    let pending_cleanups: Vec<Value> = storage(
        sqlx::query_scalar(
            "SELECT jsonb_build_object('invite_id', i.id, 'features_revision', i.features_revision)
             FROM device_invites i
             WHERE i.state='ended' AND i.ended_at IS NOT NULL AND i.agent_id<>$1
               AND i.features_revision>0 AND (i.revocation_pending OR i.activation_pending)
               AND NOT i.removal_pending
               AND (i.staged_agent_id IS NULL OR (i.converted AND i.staged_agent_id=i.agent_id))
               AND i.hosts @> jsonb_build_array(jsonb_build_object('agent_id', $1::text, 'tenant_id', $2::text))
               AND NOT EXISTS (SELECT 1 FROM agents a WHERE a.id=i.agent_id AND a.deleted_at IS NULL)
             ORDER BY i.id LIMIT 100"
        )
        .bind(agent.agent_id)
        .bind(agent.tenant_id)
        .fetch_all(state.core.db.pool())
        .await,
    )?;

    // No live grant but an end still settling: still temporary (the device
    // keeps its marker, so the removal that follows is a planned end).
    let Some(g) = (match TemporaryGrant::of(&rows) {
        Some(g) => Some(g),
        None => grant_for_agent(&state, agent.agent_id).await?,
    }) else {
        return Ok(Json(json!({ "temporary": false, "pending_cleanups": pending_cleanups })));
    };
    let org = org_display(&state, agent.tenant_id).await;
    let mut grants = Vec::new();
    for r in &rows {
        grants.push(json!({
            "invite_id": r.id.to_hex(),
            "features": r.features,
            "features_revision": r.features_revision,
        "revocation_pending": r.revocation_pending || r.activation_pending,
        "activation_pending": r.activation_pending,
            "inviter": inviter_display(&state, r.inviter_user_id).await,
            "org": org,
            "access_until_ms": r.access_until.timestamp_millis(),
        }));
    }
    Ok(Json(json!({
        "temporary": true,
        "access_until_ms": g.access_until.timestamp_millis(),
        "inviter": inviter_display(&state, g.inviter_user_id).await,
        "org": org,
        "grants": grants,
        "pending_cleanups": pending_cleanups,
    })))
}

/// `POST /api/agent/self/temporary/{invite_id}/leave` — the person at the
/// machine ends ONE invitation. The device stays while others are live.
pub async fn self_leave(
    State(state): State<FleetState>,
    agent: crate::auth_agent::AuthAgent,
    Path(invite_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    // An invited host must always be able to leave an existing invitation even
    // if new invitation issuance is disabled on the server.
    let iid =
        ObjectId::parse_str(&invite_id).map_err(|_| ApiError::BadRequest("Invalid id".into()))?;
    let sql = format!(
        "SELECT {SELECT_COLS} FROM device_invites \
         WHERE id = $1 AND agent_id = $2 AND state = $3"
    );
    let Some(pg_row) = storage(
        sqlx::query(&sql)
            .bind(iid)
            .bind(agent.agent_id)
            .bind(STATE_ENROLLED)
            .fetch_optional(state.core.db.pool())
            .await,
    )?
    else {
        return Err(ApiError::NotFound(
            "No such invitation on this device".into(),
        ));
    };
    let row = storage(row_from_pg(&pg_row))?;
    let removed = end_invite(&state, &row, REASON_LEFT).await?;
    tracing::info!(invite = %iid, agent = %agent.agent_id, removed, "device-invite: the device left one invitation");
    Ok(Json(json!({ "ended": true, "device_removed": removed })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofItem {
    invite_id: String,
    proof: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    proofs: Vec<ProofItem>,
}

/// `POST /api/agent/self/link` — an ORDINARY device presents the proofs of
/// the invitations its machine accepted (now or in the past): its own
/// organization's admins may then see them. Only a proof links; idempotent.
pub async fn self_link(
    State(state): State<FleetState>,
    agent: crate::auth_agent::AuthAgent,
    Json(body): Json<Link>,
) -> Result<Json<Value>, ApiError> {
    enabled(&state)?;
    if body.proofs.len() > MAX_PROOFS {
        return Err(ApiError::BadRequest("Too many proofs".into()));
    }
    if agent.agent.ephemeral || grant_for_agent(&state, agent.agent_id).await?.is_some() {
        return Err(ApiError::Forbidden(
            "Only a device of its own organization links invitations".into(),
        ));
    }
    let now = now_ms_truncated();
    let agent_hex = agent.agent_id.to_hex();
    let parsed_proofs: Vec<(ObjectId, String)> = body
        .proofs
        .iter()
        .filter_map(|p| {
            let iid = ObjectId::parse_str(&p.invite_id).ok()?;
            if p.proof.len() != 64 {
                return None;
            }
            Some((iid, hash_secret("device-invite-proof", &p.proof)))
        })
        .collect();

    // Check infrastructure role conflict ONLY when a proof would attach a new
    // host link onto a live/pending invitation (so routine 10-minute historical
    // proof syncs after explicit trust restoration do not conflict).
    if !parsed_proofs.is_empty() {
        let mut has_pending_active_link = false;
        for (iid, proof_hash) in &parsed_proofs {
            let needs_active_link: bool = storage(
                sqlx::query_scalar(
                    "SELECT EXISTS( \
                         SELECT 1 FROM device_invites \
                         WHERE id = $1 \
                           AND device_proof_hash = $2 \
                           AND NOT (hosts @> jsonb_build_array(jsonb_build_object('agent_id', $3))) \
                           AND ( \
                               (state <> 'ended' AND access_until > $4) \
                               OR revocation_pending = TRUE \
                               OR activation_pending = TRUE \
                               OR removal_pending = TRUE \
                           ) \
                     )",
                )
                .bind(iid)
                .bind(proof_hash)
                .bind(&agent_hex)
                .bind(now)
                .fetch_one(state.core.db.pool())
                .await,
            )?;
            if needs_active_link {
                has_pending_active_link = true;
                break;
            }
        }
        if has_pending_active_link {
            let family_ids = meshharbor_core::containment::collect_host_family_agent_ids(
                &state.core,
                agent.agent_id,
            )
            .await?;
            meshharbor_core::containment::check_infrastructure_role_conflict(
                &state.core,
                &family_ids,
            )
            .await?;
        }
    }

    let mut linked = 0u64;
    let mut linked_active = 0u64;
    let link_arr = storage(serde_json::to_value(vec![HostLink {
        tenant_id: agent.tenant_id,
        agent_id: agent.agent_id,
        linked_at: now,
    }]))?;
    for (iid, proof_hash) in &parsed_proofs {
        let is_active: Option<bool> = storage(
            sqlx::query_scalar(
                "UPDATE device_invites \
                 SET hosts = hosts || $4::jsonb \
                 WHERE id = $1 \
                   AND device_proof_hash = $2 \
                   AND NOT (hosts @> jsonb_build_array(jsonb_build_object('agent_id', $3))) \
                 RETURNING ( \
                     (state <> 'ended' AND access_until > $5) \
                     OR revocation_pending = TRUE \
                     OR activation_pending = TRUE \
                     OR removal_pending = TRUE \
                 )",
            )
            .bind(iid)
            .bind(proof_hash)
            .bind(&agent_hex)
            .bind(&link_arr)
            .bind(now)
            .fetch_optional(state.core.db.pool())
            .await,
        )?;
        if let Some(active) = is_active {
            linked += 1;
            if active {
                linked_active += 1;
            }
        }
    }
    if linked > 0 {
        invalidate_invite_cache(&state).await;
        tracing::info!(agent = %agent.agent_id, tenant = %agent.tenant_id, linked, linked_active,
            "device-invite: the device linked the invitations its machine accepted");
    }
    // Transactional, idempotent containment reconciliation (P1-5):
    // Acquires the exact same ascending-`id` `FOR UPDATE` host-family lock as
    // `restore-trust` and re-evaluates active external exposures UNDER that
    // lock with a fresh timestamp before deciding whether to contain.
    // - Routine 10-minute resync (`linked == 0`) after an invite ends and
    //   `restore-trust` completes sees `has_active_exposure == false` under
    //   the lock -> pure no-op (never re-contains a restored host!).
    // - Routine resync while an active exposure exists under the lock ONLY
    //   transitions still-uncontained family members (`OnlyIfUncontained`),
    //   preserving exposure epoch and active `A -> B` `ReplyFlows`.
    // - Newly linked active invite (`linked_active > 0`) still active under
    //   the lock runs `NewExposureEvent`; if already ended before locking,
    //   falls back to `OnlyIfNeverRestored` (`epoch = 0` only).
    if !parsed_proofs.is_empty() {
        let contained_pairs = meshharbor_core::containment::reconcile_self_link_containment(
            &state.core,
            agent.agent_id,
            "device_invite_host_link",
            linked,
            linked_active,
            now,
        )
        .await?;
        for &(cid, ctid) in &contained_pairs {
            crate::invalidate_agent_row_cluster(&state, ctid, cid).await;
        }
        for &(cid, ctid) in &contained_pairs {
            state
                .hooks
                .agent_access_changed(ctid, cid)
                .await
                .map_err(|_| {
                    ApiError::ServiceUnavailable(
                        "Host link saved but containment network refresh failed".into(),
                    )
                })?;
        }
        if linked > 0 || !contained_pairs.is_empty() {
            refan_host_family(&state, agent.agent_id).await?;
        }
    }
    Ok(Json(json!({ "linked": linked })))
}

// ─── the device owner's view ────────────────────────────────────────────────

fn host_view(
    r: &DeviceInviteRow,
    tid: ObjectId,
    inviter: String,
    org: String,
    names: &HashMap<ObjectId, String>,
) -> Value {
    let host = r.hosts.iter().find(|h| h.tenant_id == tid);
    json!({
        "id": r.id.to_hex(),
        "tenant_id": r.tenant_id.to_hex(),
        "features": r.features,
        "features_revision": r.features_revision,
        "revocation_pending": r.revocation_pending || r.activation_pending,
        "activation_pending": r.activation_pending,
        "host_agent_id": host.map(|h| h.agent_id.to_hex()),
        "host_device_name": host.and_then(|h| names.get(&h.agent_id).cloned()),
        "inviter": inviter,
        "org": org,
        "state": r.state,
        "access_until_ms": r.access_until.timestamp_millis(),
        "created_at_ms": r.created_at.timestamp_millis(),
        "redeemed_at_ms": r.redeemed_at.map(|t| t.timestamp_millis()),
        "ended_at_ms": r.ended_at.map(|t| t.timestamp_millis()),
        "end_reason": r.end_reason,
        "renewals": r.renewals.iter().map(|x| json!({
            "at_ms": x.at.timestamp_millis(),
            "previous_until_ms": x.previous_until.timestamp_millis(),
            "until_ms": x.until.timestamp_millis(),
        })).collect::<Vec<_>>(),
    })
}

/// `GET /api/tenant/{tenant_id}/device-grants` — the invitations this
/// organization's devices accepted from elsewhere (as their machines proved),
/// current and past. Never shows the inviter's private label or ids.
pub async fn host_list(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    enabled(&state)?;
    let tid = parse_tid(&tenant_id)?;
    crate::agent::require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::MANAGE_AGENTS,
        "MANAGE_AGENTS",
    )
    .await?;
    let sql = format!(
        "SELECT {SELECT_COLS} FROM device_invites \
         WHERE hosts @> jsonb_build_array(jsonb_build_object('tenant_id', $1)) \
         ORDER BY created_at DESC LIMIT 500"
    );
    let pg_rows = storage(
        sqlx::query(&sql)
            .bind(tid.to_hex())
            .fetch_all(state.core.db.pool())
            .await,
    )?;
    let rows: Vec<DeviceInviteRow> = pg_rows
        .iter()
        .map(|r| storage(row_from_pg(r)))
        .collect::<Result<_, _>>()?;
    let mut people: HashMap<ObjectId, String> = HashMap::new();
    let mut orgs: HashMap<ObjectId, String> = HashMap::new();
    let mut names: HashMap<ObjectId, String> = HashMap::new();
    let mut items = Vec::new();
    for r in &rows {
        if let std::collections::hash_map::Entry::Vacant(e) = people.entry(r.inviter_user_id) {
            e.insert(inviter_display(&state, r.inviter_user_id).await);
        }
        if let std::collections::hash_map::Entry::Vacant(e) = orgs.entry(r.tenant_id) {
            e.insert(org_display(&state, r.tenant_id).await);
        }
        if let Some(h) = r.hosts.iter().find(|h| h.tenant_id == tid)
            && !names.contains_key(&h.agent_id)
            && let Ok(a) = state.agents.find_by_id(h.agent_id).await
        {
            names.insert(h.agent_id, a.name);
        }
        items.push(host_view(
            r,
            tid,
            people[&r.inviter_user_id].clone(),
            orgs[&r.tenant_id].clone(),
            &names,
        ));
    }
    Ok(Json(json!({ "items": items })))
}

/// `DELETE /api/tenant/{tenant_id}/device-grants/{id}` — the device's owner
/// ends an invitation its machine accepted. The owner's word wins.
pub async fn host_end(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path((tenant_id, invite_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    enabled(&state)?;
    let tid = parse_tid(&tenant_id)?;
    let iid =
        ObjectId::parse_str(&invite_id).map_err(|_| ApiError::BadRequest("Invalid id".into()))?;
    crate::agent::require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::MANAGE_AGENTS,
        "MANAGE_AGENTS",
    )
    .await?;
    let sql = format!(
        "SELECT {SELECT_COLS} FROM device_invites \
         WHERE id = $1 \
           AND hosts @> jsonb_build_array(jsonb_build_object('tenant_id', $2))"
    );
    let Some(pg_row) = storage(
        sqlx::query(&sql)
            .bind(iid)
            .bind(tid.to_hex())
            .fetch_optional(state.core.db.pool())
            .await,
    )?
    else {
        return Err(ApiError::NotFound("No such invitation".into()));
    };
    let row = storage(row_from_pg(&pg_row))?;
    let removed = end_invite_by(&state, &row, REASON_OWNER_ENDED, Some(auth.user_id)).await?;
    tracing::info!(invite = %iid, host_tenant = %tid, user = %auth.user_id, removed,
        "device-invite: ended by the device's owner");
    Ok(Json(json!({ "ended": true, "device_removed": removed })))
}

// ─── the reaper ─────────────────────────────────────────────────────────────

/// One cycle: every invitation whose time is up ends, and its device is
/// removed; an enrolled invitation whose device was removed by other means
/// (an admin delete) ends too. Pub so tests can drive it.
pub async fn reap_once(state: &FleetState) -> anyhow::Result<usize> {
    let pool = state.core.db.pool();
    let now = now_ms_truncated();
    let mut ended = 0;

    // 1. Expired invitations (oldest deadline first) — kept separate from the
    //    orphaned-agent sweep so long-lived enrolled rows can never starve expiry.
    let expired_sql = format!(
        "SELECT {SELECT_COLS} FROM device_invites \
         WHERE state <> $1 \
           AND access_until <= $2 \
           AND revocation_pending = FALSE \
           AND activation_pending = FALSE \
         ORDER BY access_until ASC LIMIT 500"
    );
    let expired_pg = sqlx::query(&expired_sql)
        .bind(STATE_ENDED)
        .bind(now)
        .fetch_all(pool)
        .await?;
    let expired_rows: Vec<DeviceInviteRow> = expired_pg
        .iter()
        .map(row_from_pg)
        .collect::<Result<_, _>>()?;
    for row in expired_rows {
        match end_invite(state, &row, REASON_EXPIRED).await {
            Ok(removed) => {
                ended += 1;
                tracing::info!(invite = %row.id, tenant = %row.tenant_id, agent = ?row.agent_id,
                    reason = REASON_EXPIRED, device_removed = removed, "device-invite: ended");
            }
            Err(e) => {
                tracing::warn!(invite = %row.id, error = ?e, "device-invite: could not end; retrying next cycle");
            }
        }
    }

    // 2. Live enrolled rows whose device was removed externally. Carry the
    //    `id` cursor across cycles so a large stable prefix of live rows can
    //    never starve later orphans. Batch-verify live agents with ANY($1::text[])
    //    instead of N+1 per-row reads!
    static ORPHAN_SWEEP_CURSOR: std::sync::Mutex<Option<ObjectId>> = std::sync::Mutex::new(None);
    let mut last_id: Option<ObjectId> = *ORPHAN_SWEEP_CURSOR
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut wrapped = false;
    for _page in 0..10 {
        let active_pg = if let Some(after) = last_id {
            let sql = format!(
                "SELECT {SELECT_COLS} FROM device_invites \
                 WHERE state = $1 AND access_until > $2 AND id > $3 \
                 ORDER BY id ASC LIMIT 500"
            );
            sqlx::query(&sql)
                .bind(STATE_ENROLLED)
                .bind(now)
                .bind(after)
                .fetch_all(pool)
                .await?
        } else {
            let sql = format!(
                "SELECT {SELECT_COLS} FROM device_invites \
                 WHERE state = $1 AND access_until > $2 \
                 ORDER BY id ASC LIMIT 500"
            );
            sqlx::query(&sql)
                .bind(STATE_ENROLLED)
                .bind(now)
                .fetch_all(pool)
                .await?
        };
        let active_enrolled: Vec<DeviceInviteRow> = active_pg
            .iter()
            .map(row_from_pg)
            .collect::<Result<_, _>>()?;
        let page_len = active_enrolled.len();
        if let Some(last) = active_enrolled.last() {
            last_id = Some(last.id);
        }
        let batch_agent_ids: Vec<ObjectId> = active_enrolled
            .iter()
            .filter_map(|r| r.agent_id)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        if !batch_agent_ids.is_empty() {
            let live_ids: HashSet<ObjectId> = sqlx::query_scalar(
                "SELECT id FROM agents \
                 WHERE id = ANY($1::text[]) AND deleted_at IS NULL",
            )
            .bind(&batch_agent_ids)
            .fetch_all(pool)
            .await?
            .into_iter()
            .collect();
            for row in active_enrolled {
                let Some(aid) = row.agent_id else { continue };
                if live_ids.contains(&aid) {
                    continue;
                }
                match end_invite(state, &row, REASON_REMOVED).await {
                    Ok(removed) => {
                        ended += 1;
                        tracing::info!(invite = %row.id, tenant = %row.tenant_id, agent = ?row.agent_id,
                            reason = REASON_REMOVED, device_removed = removed, "device-invite: ended");
                    }
                    Err(e) => {
                        tracing::warn!(invite = %row.id, error = ?e, "device-invite: could not end; retrying next cycle");
                    }
                }
            }
        }
        if page_len < 500 {
            last_id = None;
            wrapped = true;
            break;
        }
    }
    *ORPHAN_SWEEP_CURSOR
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = if wrapped { None } else { last_id };

    // Clean up abandoned staged conversions (`converted: true, state: redeemed,
    // agent_id: null` older than 60s from a crashed `make_temporary` request)
    // and mark `projection_sync_pending: true` so the repair loop below clears
    // any leftover overlay mark and fans out across pods.
    let stale_stage_cutoff = from_millis(now.timestamp_millis() - 60_000);
    let stale_stage_res = sqlx::query(
        "UPDATE device_invites \
         SET state = $1, \
             ended_at = $2, \
             end_reason = $3, \
             removal_pending = FALSE, \
             projection_sync_pending = TRUE, \
             projection_sync_gen = projection_sync_gen + 1 \
         WHERE converted = TRUE \
           AND state = $4 \
           AND agent_id IS NULL \
           AND created_at <= $5",
    )
    .bind(STATE_ENDED)
    .bind(now)
    .bind(REASON_REMOVED)
    .bind(STATE_REDEEMED)
    .bind(stale_stage_cutoff)
    .execute(pool)
    .await;
    if stale_stage_res.as_ref().is_ok_and(|r| r.rows_affected() > 0) {
        invalidate_invite_cache(state).await;
    }

    // Retry any pending overlay projection & cross-pod authority refreshes
    // (using partial index `idx_device_invites_projection_sync_pending`)
    // with a fair cursor across cycles.
    static PROJECTION_SYNC_CURSOR: std::sync::Mutex<Option<ObjectId>> = std::sync::Mutex::new(None);
    let sync_cursor = *PROJECTION_SYNC_CURSOR
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sync_pg = if let Some(after) = sync_cursor {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM device_invites \
             WHERE projection_sync_pending = TRUE AND id > $1 \
             ORDER BY id ASC LIMIT 100"
        );
        sqlx::query(&sql).bind(after).fetch_all(pool).await?
    } else {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM device_invites \
             WHERE projection_sync_pending = TRUE \
             ORDER BY id ASC LIMIT 100"
        );
        sqlx::query(&sql).fetch_all(pool).await?
    };
    let sync_rows: Vec<DeviceInviteRow> = sync_pg
        .iter()
        .map(row_from_pg)
        .collect::<Result<_, _>>()?;
    let next_sync_cursor = if sync_rows.len() < 100 {
        None
    } else {
        sync_rows.last().map(|r| r.id)
    };
    *PROJECTION_SYNC_CURSOR
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = next_sync_cursor;
    for row in sync_rows {
        let Some(target_aid) = row.agent_id.or(row.staged_agent_id) else {
            let _ =
                clear_projection_sync_pending(state, &[(row.id, row.projection_sync_gen)]).await;
            continue;
        };
        match state
            .hooks
            .agent_access_changed(row.tenant_id, target_aid)
            .await
        {
            Ok(()) => {
                let _ = clear_projection_sync_pending(state, &[(row.id, row.projection_sync_gen)])
                    .await;
            }
            Err(e) => {
                tracing::warn!(
                    invite = %row.id,
                    agent = %target_aid,
                    error = ?e,
                    "device-invite: projection sync still pending; retrying next cycle"
                );
            }
        }
    }

    // Repair any stray unbound rows that carry `removal_pending: true` so they
    // can never starve bound rows out of the 100-row retry cap below.
    let stray_res = sqlx::query(
        "UPDATE device_invites \
         SET removal_pending = FALSE \
         WHERE state = $1 AND removal_pending = TRUE AND agent_id IS NULL",
    )
    .bind(STATE_ENDED)
    .execute(pool)
    .await;
    if stray_res.as_ref().is_ok_and(|r| r.rows_affected() > 0) {
        invalidate_invite_cache(state).await;
    }

    // Ends whose device was not settled (a failed removal or re-fan), using
    // partial index `idx_device_invites_removal_pending`. Carry a fair cursor
    // across cycles so a stable batch of failing rows can never starve later rows.
    static REMOVAL_RETRY_CURSOR: std::sync::Mutex<Option<ObjectId>> = std::sync::Mutex::new(None);
    let retry_cursor = *REMOVAL_RETRY_CURSOR
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let pending_pg = if let Some(after) = retry_cursor {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM device_invites \
             WHERE removal_pending = TRUE AND state = $1 AND agent_id IS NOT NULL AND id > $2 \
             ORDER BY id ASC LIMIT 100"
        );
        sqlx::query(&sql)
            .bind(STATE_ENDED)
            .bind(after)
            .fetch_all(pool)
            .await?
    } else {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM device_invites \
             WHERE removal_pending = TRUE AND state = $1 AND agent_id IS NOT NULL \
             ORDER BY id ASC LIMIT 100"
        );
        sqlx::query(&sql).bind(STATE_ENDED).fetch_all(pool).await?
    };
    let pending: Vec<DeviceInviteRow> = pending_pg
        .iter()
        .map(row_from_pg)
        .collect::<Result<_, _>>()?;
    let next_retry_cursor = if pending.len() < 100 {
        None
    } else {
        pending.last().map(|r| r.id)
    };
    *REMOVAL_RETRY_CURSOR
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = next_retry_cursor;
    for row in pending {
        let Some(aid) = row.agent_id else { continue };
        let reason = row
            .end_reason
            .clone()
            .unwrap_or_else(|| REASON_REMOVED.into());
        if let Err(e) = settle_device(state, row.tenant_id, aid, &reason).await {
            tracing::warn!(invite = %row.id, error = ?e, "device-invite: device still not settled; retrying next cycle");
        }
    }

    // Prune expired service authorization epoch stamps (> 24h) and refresh the
    // per-tenant active-invite short-circuit cache.
    if state.invite_cache.meta_tables_ready.initialized() {
        let _ = sqlx::query(
            "DELETE FROM device_service_epochs WHERE created_at < NOW() - INTERVAL '24 hours'",
        )
        .execute(pool)
        .await;
    }
    let _ = state.invite_cache.refresh(&state.core.db).await;

    Ok(ended)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Several live invitations on one device read as one window: the
    /// earliest join and the latest deadline, whatever order they arrive in.
    #[test]
    fn invite_span_takes_earliest_join_and_latest_deadline() {
        let a = ObjectId::new();
        let b = ObjectId::new();
        let t = from_millis;
        let mut spans = HashMap::new();
        widen_invite_span(&mut spans, a, t(2_000), t(9_000));
        widen_invite_span(&mut spans, a, t(1_000), t(5_000));
        widen_invite_span(&mut spans, a, t(3_000), t(12_000));
        widen_invite_span(&mut spans, b, t(4_000), t(6_000));
        assert_eq!(spans[&a], (t(1_000), t(12_000)));
        assert_eq!(spans[&b], (t(4_000), t(6_000)));
    }

    #[test]
    fn codes_are_eight_digits_and_normalize_leniently() {
        for _ in 0..500 {
            let c = new_code();
            assert_eq!(c.len(), CODE_DIGITS);
            assert!(c.bytes().all(|b| b.is_ascii_digit()));
            let shown = display_code(&c);
            assert_eq!(normalize_code(&shown).as_deref(), Some(c.as_str()));
            assert_eq!(
                normalize_code(&shown.replace('-', " ")).as_deref(),
                Some(c.as_str())
            );
        }
        for bad in [
            "",
            "1234567",
            "123456789",
            "1234-567a",
            "{\"$ne\":1}",
            "１２３４５６７８",
        ] {
            assert_eq!(normalize_code(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_grant_admits_the_inviter_and_its_roles_only() {
        let inviter = ObjectId::new();
        let role = ObjectId::new();
        let g = TemporaryGrant {
            ssh_port: None,
            feature_grants: Vec::new(),
            invite_id: ObjectId::new(),
            inviter_user_id: inviter,
            also_inviter_user_ids: Vec::new(),
            allow_role_ids: vec![role],
            access_until: now_ms_truncated(),
        };
        assert!(g.allows(Some(inviter), &[]));
        assert!(g.allows(Some(ObjectId::new()), &[role]));
        assert!(!g.allows(Some(ObjectId::new()), &[ObjectId::new()]));
        assert!(!g.allows(None, &[]));
    }

    fn row(inviter: ObjectId, roles: Vec<ObjectId>, until_ms: i64) -> DeviceInviteRow {
        DeviceInviteRow {
            id: ObjectId::new(),
            tenant_id: ObjectId::new(),
            inviter_user_id: inviter,
            label: String::new(),
            allow_role_ids: roles,
            features: None,
            features_revision: 0,
            revocation_pending: false,
            activation_pending: false,
            code_hash: String::new(),
            state: STATE_ENROLLED.into(),
            access_until: from_millis(until_ms),
            created_at: now_ms_truncated(),
            redeemed_at: None,
            token_jti: None,
            agent_id: None,
            device_name: None,
            device_os: None,
            ended_at: None,
            end_reason: None,
            ended_by: None,
            renewals: Vec::new(),
            converted: false,
            attached: false,
            device_proof_hash: None,
            hosts: Vec::new(),
            removal_pending: false,
            gpu_server: false,
            staged_agent_id: None,
            projection_sync_pending: false,
            projection_sync_gen: 0,
        }
    }

    #[test]
    fn capability_union_never_borrows_another_inviters_features() {
        let alice = ObjectId::new();
        let bob = ObjectId::new();
        let role = ObjectId::new();
        let mut a = row(alice, vec![], i64::MAX);
        let mut b = row(bob, vec![role], i64::MAX);
        a.features = Some(DeviceAccessFeatures {
            ssh: true,
            ..DeviceAccessFeatures::none()
        });
        b.features = Some(DeviceAccessFeatures {
            exec: true,
            ..DeviceAccessFeatures::none()
        });
        let rows = vec![a, b];
        let f = selected_for_caller(&rows, alice, &[]);
        assert!(f.ssh && !f.exec && !f.network);
        let f = selected_for_caller(&rows, bob, &[]);
        assert!(!f.ssh && f.exec);
        let f = selected_for_caller(&rows, ObjectId::new(), &[role]);
        assert!(!f.ssh && f.exec);
        assert_eq!(
            selected_for_caller(&rows, ObjectId::new(), &[]),
            DeviceAccessFeatures::none()
        );
        let grants = TemporaryGrant::of(&rows).unwrap().feature_grants;
        assert_eq!(grants[0].inviter_user_id, alice);
        assert_eq!(grants[1].features, rows[1].features);
    }

    #[test]
    fn several_invitations_admit_the_union_and_keep_the_latest_deadline() {
        let (a, b, role) = (ObjectId::new(), ObjectId::new(), ObjectId::new());
        let g = TemporaryGrant::of(&[
            row(a, vec![], 1_000),
            row(b, vec![role], 5_000),
            row(a, vec![], 2_000),
        ])
        .unwrap();
        assert_eq!(g.inviter_user_id, a);
        assert_eq!(g.also_inviter_user_ids, vec![b]);
        assert_eq!(g.access_until.timestamp_millis(), 5_000);
        assert!(g.allows(Some(a), &[]) && g.allows(Some(b), &[]));
        assert!(g.allows(Some(ObjectId::new()), &[role]));
        assert!(!g.allows(Some(ObjectId::new()), &[]));
        assert!(TemporaryGrant::of(&[]).is_none());
    }

    #[test]
    fn a_settling_device_admits_nobody() {
        let g = TemporaryGrant {
            ssh_port: None,
            feature_grants: Vec::new(),
            invite_id: ObjectId::new(),
            inviter_user_id: NOBODY,
            also_inviter_user_ids: Vec::new(),
            allow_role_ids: Vec::new(),
            access_until: now_ms_truncated(),
        };
        assert!(!g.allows(Some(NOBODY), &[]));
        assert!(!g.allows(Some(ObjectId::new()), &[ObjectId::new()]));
    }

    #[test]
    fn the_redemption_budget_closes_per_client_and_server_wide() {
        let t0 = 10_000_000_000_000;
        let me = "client-a";
        for _ in 0..MAX_FAILS_PER_CLIENT {
            assert!(!throttled(me, t0));
            record_failure(me, t0);
        }
        assert!(throttled(me, t0), "one client's budget");
        assert!(
            !throttled("client-b", t0),
            "another client still has its own"
        );
        assert!(
            !throttled(me, t0 + FAIL_WINDOW_SECS * 1000),
            "a new window reopens"
        );
    }

    #[test]
    fn pure_invite_temporary_classifier_protects_permanent_converted_and_personal_rows() {
        assert!(classify_pure_invite_temporary(true, false, false));
        assert!(!classify_pure_invite_temporary(false, false, false));
        assert!(!classify_pure_invite_temporary(true, true, false));
        assert!(!classify_pure_invite_temporary(true, false, true));
        assert!(!classify_pure_invite_temporary(true, true, true));
    }

    #[test]
    fn platform_admin_bypasses_personal_access_owner_restriction() {
        let owner = ObjectId::new();
        let other_user = ObjectId::new();
        let platform_admin = ObjectId::new();

        // Non-admin non-owner is blocked on all features.
        let blocked =
            personal_access_features_for_caller(owner, Some(owner), other_user, false);
        assert!(!blocked.allows(DeviceAccessFeature::Exec));
        assert!(!blocked.allows(DeviceAccessFeature::Ssh));
        assert!(!blocked.allows(DeviceAccessFeature::DesktopControl));

        // Owner retains full features.
        let owned = personal_access_features_for_caller(owner, Some(owner), owner, false);
        assert!(owned.allows(DeviceAccessFeature::Exec));
        assert!(owned.allows(DeviceAccessFeature::Ssh));
        assert!(owned.allows(DeviceAccessFeature::DesktopControl));

        // Platform admin bypasses personal_access_owner_id restriction completely.
        let admin =
            personal_access_features_for_caller(owner, Some(owner), platform_admin, true);
        assert!(admin.allows(DeviceAccessFeature::Exec));
        assert!(admin.allows(DeviceAccessFeature::Ssh));
        assert!(admin.allows(DeviceAccessFeature::DesktopControl));
        assert!(admin.allows(DeviceAccessFeature::Files));
    }

    #[test]
    fn shared_grant_personal_access_allows_owner_only_and_refuses_others() {
        let owner = ObjectId::new();
        let other = ObjectId::new();

        // Owner sharing their own personal-access device is allowed.
        let owned = personal_access_features_for_shared_grant(owner, Some(owner), owner);
        assert_eq!(owned, DeviceAccessFeatures::all());

        // Anyone else (or mismatched agent owner) is refused with no bypass.
        assert_eq!(
            personal_access_features_for_shared_grant(owner, Some(owner), other),
            DeviceAccessFeatures::none()
        );
        assert_eq!(
            personal_access_features_for_shared_grant(owner, Some(other), owner),
            DeviceAccessFeatures::none()
        );
        assert_eq!(
            personal_access_features_for_shared_grant(owner, None, owner),
            DeviceAccessFeatures::none()
        );
    }

    #[test]
    fn shared_grant_selected_features_fail_closed_on_pending_flags_and_narrowing() {
        let owner = ObjectId::new();
        let mut live = row(owner, vec![], i64::MAX);
        live.features = Some(DeviceAccessFeatures {
            ssh: true,
            desktop_view: true,
            ..DeviceAccessFeatures::none()
        });
        let f = selected_for_caller(&[live.clone()], owner, &[]);
        assert!(f.allows(DeviceAccessFeature::Ssh));
        assert!(f.allows(DeviceAccessFeature::DesktopView));
        assert!(!f.allows(DeviceAccessFeature::DesktopControl));
        assert!(!f.allows(DeviceAccessFeature::Files));

        // Any pending flag immediately collapses selected features to none.
        for mutate in [
            |r: &mut DeviceInviteRow| r.revocation_pending = true,
            |r: &mut DeviceInviteRow| r.activation_pending = true,
            |r: &mut DeviceInviteRow| r.removal_pending = true,
        ] {
            let mut pending = live.clone();
            mutate(&mut pending);
            assert_eq!(
                selected_for_caller(&[pending], owner, &[]),
                DeviceAccessFeatures::none()
            );
        }

        // Narrowing `ssh` off immediately denies `Ssh` while preserving `DesktopView`.
        let mut narrowed = live;
        narrowed.features = Some(DeviceAccessFeatures {
            desktop_view: true,
            ..DeviceAccessFeatures::none()
        });
        let after = selected_for_caller(&[narrowed], owner, &[]);
        assert!(!after.allows(DeviceAccessFeature::Ssh));
        assert!(after.allows(DeviceAccessFeature::DesktopView));
    }

    #[test]
    fn shared_grant_resolver_covers_invited_expired_frozen_personal_and_ordinary_devices() {
        let owner = ObjectId::new();
        let other = ObjectId::new();
        let mut live = row(owner, vec![], i64::MAX);
        live.features = Some(DeviceAccessFeatures {
            ssh: true,
            desktop_view: true,
            ..DeviceAccessFeatures::none()
        });

        // Ordinary device: no ceiling (`None`).
        assert_eq!(
            resolve_shared_grant_features(false, &[], false, None, Some(owner), owner, &[]),
            None
        );

        // Live invited device: bounded by the owner's invitation features.
        let invited =
            resolve_shared_grant_features(false, &[live.clone()], false, None, Some(owner), owner, &[])
                .unwrap();
        assert!(invited.allows(DeviceAccessFeature::Ssh));
        assert!(invited.allows(DeviceAccessFeature::DesktopView));
        assert!(!invited.allows(DeviceAccessFeature::DesktopControl));
        assert!(!invited.allows(DeviceAccessFeature::Files));

        // Expired / pending-removal invited device: fails closed (`none()`).
        assert_eq!(
            resolve_shared_grant_features(false, &[], true, None, Some(owner), owner, &[]),
            Some(DeviceAccessFeatures::none())
        );

        // Host-family revocation/activation/removal pending: fails closed (`none()`).
        assert_eq!(
            resolve_shared_grant_features(true, &[live.clone()], false, None, Some(owner), owner, &[]),
            Some(DeviceAccessFeatures::none())
        );

        // Unauthorized sharer on an invited device: fails closed (`none()`).
        assert_eq!(
            resolve_shared_grant_features(false, &[live], false, None, Some(owner), other, &[]),
            Some(DeviceAccessFeatures::none())
        );

        // Personal-access device: allows its own owner, refuses anyone else.
        assert_eq!(
            resolve_shared_grant_features(false, &[], false, Some(owner), Some(owner), owner, &[]),
            Some(DeviceAccessFeatures::all())
        );
        assert_eq!(
            resolve_shared_grant_features(false, &[], false, Some(owner), Some(owner), other, &[]),
            Some(DeviceAccessFeatures::none())
        );
    }

    #[test]
    fn expired_enrolled_and_redeemed_invites_report_ended_and_are_excluded_from_active_count() {
        let owner = ObjectId::new();
        let now_ms = 5_000_000;
        let online_diag = InviteAgentDiag {
            status: "online",
            last_seen_ms: Some(now_ms),
            ever_connected: true,
            overlay_joined: true,
        };

        // Expired STATE_ENROLLED must report "ended" and cannot be made permanent.
        let mut expired_enrolled = row(owner, vec![], now_ms);
        expired_enrolled.state = STATE_ENROLLED.into();
        expired_enrolled.agent_id = Some(ObjectId::new());
        assert_eq!(
            derive_connection_phase(&expired_enrolled, Some(&online_diag), now_ms),
            "ended"
        );
        let expired_view = row_view_with_diag(&expired_enrolled, Some(&online_diag), now_ms);
        assert_eq!(expired_view["connection_phase"], "ended");
        assert_eq!(expired_view["can_make_permanent"], false);

        // Expired STATE_REDEEMED must also report "ended".
        let mut expired_redeemed = row(owner, vec![], now_ms - 1);
        expired_redeemed.state = STATE_REDEEMED.into();
        assert_eq!(
            derive_connection_phase(&expired_redeemed, None, now_ms),
            "ended"
        );

        // Live STATE_ENROLLED still reports online and allows make-permanent.
        let mut live_enrolled = row(owner, vec![], now_ms + 60_000);
        live_enrolled.state = STATE_ENROLLED.into();
        live_enrolled.agent_id = Some(ObjectId::new());
        assert_eq!(
            derive_connection_phase(&live_enrolled, Some(&online_diag), now_ms),
            "online"
        );
        let live_view = row_view_with_diag(&live_enrolled, Some(&online_diag), now_ms);
        assert_eq!(live_view["can_make_permanent"], true);

        // Active-count SQL predicate covers all 3 active states and excludes STATE_ENDED.
        assert_eq!(ACTIVE_INVITE_STATES.len(), 3);
        assert!(ACTIVE_INVITE_STATES.contains(&STATE_ENROLLED));
        assert!(ACTIVE_INVITE_STATES.contains(&STATE_REDEEMED));
        assert!(ACTIVE_INVITE_STATES.contains(&STATE_OPEN));
        assert!(!ACTIVE_INVITE_STATES.contains(&STATE_ENDED));
    }

    #[test]
    fn self_link_containment_is_idempotent_and_never_bumps_epoch_or_recontains_restored_hosts() {
        use meshharbor_core::containment::decide_self_link_containment_under_lock;
        use meshharbor_services::dao::agent::ContainmentUpdateMode;

        // 1. Newly linked live/pending invite still active under host-family lock -> full exposure event.
        assert_eq!(
            decide_self_link_containment_under_lock(1, 1, true),
            Some(ContainmentUpdateMode::NewExposureEvent)
        );
        // If that invite already ended before the lock was acquired (e.g. concurrent
        // restore-trust), downgrade to OnlyIfNeverRestored (`epoch = 0` only).
        assert_eq!(
            decide_self_link_containment_under_lock(2, 1, false),
            Some(ContainmentUpdateMode::OnlyIfNeverRestored)
        );

        // 2. Routine 10-minute resync while a live exposure STILL exists under the lock:
        //    must ONLY transition uncontained siblings (`OnlyIfUncontained`) so already-contained
        //    hosts keep their exposure epoch and active `A -> B` ReplyFlows intact.
        assert_eq!(
            decide_self_link_containment_under_lock(0, 0, true),
            Some(ContainmentUpdateMode::OnlyIfUncontained)
        );

        // 3. First-time linkage of an already-ended invite: only contain never-restored hosts
        //    (`external_exposure_epoch = 0`), never overriding explicit `restore-trust`.
        assert_eq!(
            decide_self_link_containment_under_lock(1, 0, false),
            Some(ContainmentUpdateMode::OnlyIfNeverRestored)
        );

        // 4. P1-5 regression: routine 10-minute resync (`linked == 0`) where the final invite
        //    ended and `restore-trust` completed before lock acquisition sees
        //    `has_active_exposure == false` under the lock -> pure no-op (`None`)!
        assert_eq!(decide_self_link_containment_under_lock(0, 0, false), None);
    }
}
