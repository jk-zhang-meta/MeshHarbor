// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-51 P2 — ephemeral enrollment keys (`enrollment_keys`) and their per-use
//! audit trail (`enrollment_key_uses`).
//!
//! The load-bearing method is [`EnrollmentKeyDao::claim_use`]: ONE atomic
//! `UPDATE ... RETURNING` that checks all three liveness conditions (not
//! revoked, not expired, ceiling not reached) and increments `uses` in the
//! same statement — so N racing enrollments can never mint more than
//! `max_uses` devices between them, and a revocation takes effect on the very
//! next use. This is the same arbitrate-with-the-database shape as the
//! overlay block allocator and the `used_tokens` single-use claim.

use chrono::{DateTime, Utc};
use meshharbor_db::{Database, sqlx};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::{EnrollmentKey, EnrollmentKeyUse};
use sqlx::{Row, postgres::PgRow};

use super::base::{DaoResult, map_pg_err};

const KEY_COLS: &str = "\
    id, tenant_id, jti, label, created_by, max_uses, uses, \
    expires_at, revoked_at, ephemeral_ttl_secs, gpu_server, \
    last_used_at, created_at, updated_at";

const USE_COLS: &str = "\
    id, tenant_id, key_id, agent_id, machine_id, machine_name, \
    created_at, removed_at, removal";

pub struct EnrollmentKeyDao {
    db: Database,
}

/// Why [`EnrollmentKeyDao::claim_use`] refused — resolved AFTER the atomic
/// claim missed, purely so the refusal can be audited and reported honestly
/// (the FR-51 stance that an address-starved device must never be
/// indistinguishable from an offline one applies to credentials too).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRefusal {
    /// No live key row carries this `jti` in this tenant.
    Unknown,
    Revoked,
    Expired,
    /// `uses` reached `max_uses`.
    Exhausted,
}

impl KeyRefusal {
    pub fn as_str(&self) -> &'static str {
        match self {
            KeyRefusal::Unknown => "unknown_key",
            KeyRefusal::Revoked => "revoked",
            KeyRefusal::Expired => "expired",
            KeyRefusal::Exhausted => "exhausted",
        }
    }
}

impl EnrollmentKeyDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        &self,
        tenant_id: ObjectId,
        jti: String,
        label: String,
        created_by: ObjectId,
        max_uses: i64,
        expires_at: DateTime<Utc>,
        ephemeral_ttl_secs: Option<u64>,
    ) -> DaoResult<EnrollmentKey> {
        self.create_with_gpu(
            tenant_id,
            jti,
            label,
            created_by,
            max_uses,
            expires_at,
            ephemeral_ttl_secs,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_with_gpu(
        &self,
        tenant_id: ObjectId,
        jti: String,
        label: String,
        created_by: ObjectId,
        max_uses: i64,
        expires_at: DateTime<Utc>,
        ephemeral_ttl_secs: Option<u64>,
        gpu_server: bool,
    ) -> DaoResult<EnrollmentKey> {
        let id = ObjectId::new();
        let now = meshharbor_id::now_ms_truncated();
        let ttl_i64 = ephemeral_ttl_secs.map(|v| i64::try_from(v).unwrap_or(i64::MAX));

        sqlx::query(
            "INSERT INTO enrollment_keys \
             (id, tenant_id, jti, label, created_by, max_uses, uses, \
              expires_at, revoked_at, ephemeral_ttl_secs, gpu_server, \
              last_used_at, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, 0, $7, NULL, $8, $9, NULL, $10, $11)",
        )
        .bind(id)
        .bind(tenant_id)
        .bind(&jti)
        .bind(&label)
        .bind(created_by)
        .bind(max_uses)
        .bind(expires_at)
        .bind(ttl_i64)
        .bind(gpu_server)
        .bind(now)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(EnrollmentKey {
            id: Some(id),
            tenant_id,
            jti,
            label,
            created_by,
            max_uses,
            uses: 0,
            expires_at,
            revoked_at: None,
            ephemeral_ttl_secs,
            gpu_server,
            last_used_at: None,
            created_at: now,
            updated_at: now,
        })
    }

    /// Newest first — the operator's list view. Includes revoked and expired
    /// keys on purpose: a dead key is a record, not clutter, until it ages
    /// out of relevance.
    pub async fn list_for_tenant(&self, tenant_id: ObjectId) -> DaoResult<Vec<EnrollmentKey>> {
        let sql = format!(
            "SELECT {KEY_COLS} \
             FROM enrollment_keys \
             WHERE tenant_id = $1 \
             ORDER BY created_at DESC, id DESC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_key).collect()
    }

    /// Atomically consume one use. `Ok(Some(key))` = the enrollment may
    /// proceed, and the returned row carries the TTL to stamp on the device.
    /// `Ok(None)` = refused — resolve why with [`Self::refusal_reason`].
    ///
    /// All three liveness conditions live INSIDE the SQL `WHERE` predicate, so
    /// there is no read-then-write window: a concurrent revoke, the expiry
    /// instant, or a racing final use each simply make the update match 0 rows.
    pub async fn claim_use(
        &self,
        tenant_id: ObjectId,
        jti: &str,
    ) -> DaoResult<Option<EnrollmentKey>> {
        let now = meshharbor_id::now_ms_truncated();
        let sql = format!(
            "UPDATE enrollment_keys \
             SET uses = uses + 1, \
                 last_used_at = $3, \
                 updated_at = $3 \
             WHERE tenant_id = $1 \
               AND jti = $2 \
               AND revoked_at IS NULL \
               AND expires_at > $3 \
               AND (max_uses IS NULL OR uses < max_uses) \
             RETURNING {KEY_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(jti)
            .bind(now)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        row.as_ref().map(row_to_key).transpose()
    }

    /// Why a [`Self::claim_use`] miss missed — for the audit line and the
    /// caller's response. Read-after-miss is fine here: this only ever
    /// EXPLAINS a refusal that already happened, it grants nothing.
    pub async fn refusal_reason(&self, tenant_id: ObjectId, jti: &str) -> DaoResult<KeyRefusal> {
        let sql = format!(
            "SELECT {KEY_COLS} \
             FROM enrollment_keys \
             WHERE tenant_id = $1 AND jti = $2"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(jti)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        let key = row.as_ref().map(row_to_key).transpose()?;

        let now = meshharbor_id::now_ms_truncated();
        Ok(match key {
            None => KeyRefusal::Unknown,
            Some(k) if k.revoked_at.is_some() => KeyRefusal::Revoked,
            Some(k) if k.expires_at <= now => KeyRefusal::Expired,
            Some(k) if k.uses >= k.max_uses => KeyRefusal::Exhausted,
            // The claim missed but every condition now reads live — a race
            // resolved between the two reads. The caller retries or reports
            // it as transient; calling it anything specific would be a guess.
            Some(_) => KeyRefusal::Unknown,
        })
    }

    /// Revoke — dead from the next use onward, whatever the expiry says.
    /// Scoped to the tenant like every other admin write. Idempotent: `false`
    /// = no live key matched (already revoked, or never existed here).
    pub async fn revoke(&self, tenant_id: ObjectId, key_id: ObjectId) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let res = sqlx::query(
            "UPDATE enrollment_keys \
             SET revoked_at = $3, updated_at = $3 \
             WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL",
        )
        .bind(key_id)
        .bind(tenant_id)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }

    /// P4 — stamp the device's use-row with its removal, closing the
    /// lifecycle record (born → removed) in the one place that survives the
    /// hard delete. Keyed by `agent_id`: ObjectIds are unique across the
    /// deployment, so a device has at most one birth row. Best-effort like
    /// [`Self::record_use`] — `false` (no matching row) is a device that was
    /// never key-minted (DAO-marked in tests, or pre-P2), and that is fine.
    pub async fn record_removal(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        reason: &str,
    ) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let res = sqlx::query(
            "UPDATE enrollment_key_uses \
             SET removed_at = $4, removal = $3 \
             WHERE tenant_id = $1 AND agent_id = $2 AND removed_at IS NULL",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(reason)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }

    /// Control 4 — one audit row per successful use. Best-effort in the
    /// caller (a failed insert is logged, never a refused enrollment: the
    /// atomic claim is the ENFORCEMENT, this row is the RECORD).
    pub async fn record_use(
        &self,
        tenant_id: ObjectId,
        key_id: ObjectId,
        agent_id: ObjectId,
        machine_id: &str,
        machine_name: &str,
    ) -> DaoResult<ObjectId> {
        let id = ObjectId::new();
        let now = meshharbor_id::now_ms_truncated();

        sqlx::query(
            "INSERT INTO enrollment_key_uses \
             (id, tenant_id, key_id, agent_id, machine_id, machine_name, \
              created_at, removed_at, removal) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, NULL, NULL)",
        )
        .bind(id)
        .bind(tenant_id)
        .bind(key_id)
        .bind(agent_id)
        .bind(machine_id)
        .bind(machine_name)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(id)
    }

    /// The use trail for one key, newest first (the P4 detail view; public
    /// now so tests can assert control 4 without raw table reads).
    pub async fn list_uses(
        &self,
        tenant_id: ObjectId,
        key_id: ObjectId,
    ) -> DaoResult<Vec<EnrollmentKeyUse>> {
        let sql = format!(
            "SELECT {USE_COLS} \
             FROM enrollment_key_uses \
             WHERE tenant_id = $1 AND key_id = $2 \
             ORDER BY created_at DESC, id DESC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(key_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_use).collect()
    }
}

fn row_to_key(row: &PgRow) -> DaoResult<EnrollmentKey> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let ttl_i64: Option<i64> = row.try_get("ephemeral_ttl_secs").map_err(map_pg_err)?;
    Ok(EnrollmentKey {
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        jti: row.try_get("jti").map_err(map_pg_err)?,
        label: row.try_get("label").map_err(map_pg_err)?,
        created_by: row.try_get("created_by").map_err(map_pg_err)?,
        max_uses: row.try_get("max_uses").map_err(map_pg_err)?,
        uses: row.try_get("uses").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
        revoked_at: row.try_get("revoked_at").map_err(map_pg_err)?,
        ephemeral_ttl_secs: ttl_i64.and_then(|v| u64::try_from(v).ok()),
        gpu_server: row.try_get("gpu_server").map_err(map_pg_err)?,
        last_used_at: row.try_get("last_used_at").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_use(row: &PgRow) -> DaoResult<EnrollmentKeyUse> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    Ok(EnrollmentKeyUse {
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        key_id: row.try_get("key_id").map_err(map_pg_err)?,
        agent_id: row.try_get("agent_id").map_err(map_pg_err)?,
        machine_id: row.try_get("machine_id").map_err(map_pg_err)?,
        machine_name: row.try_get("machine_name").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        removed_at: row.try_get("removed_at").map_err(map_pg_err)?,
        removal: row.try_get("removal").map_err(map_pg_err)?,
    })
}
