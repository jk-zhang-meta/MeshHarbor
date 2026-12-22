// SPDX-License-Identifier: AGPL-3.0-only
//! The grant ledger; expiry is enforced in queries, not eventual TTL cleanup.

use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    models::{DeviceShareGrant, DeviceSharePermissions},
    sqlx,
};
use meshharbor_id::ObjectId;
use sqlx::{Row, postgres::PgRow};

use super::base::{
    DaoError, DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err,
};

const SELECT_COLS: &str = "\
    id, device_id, tenant_id, owner_user_id, recipient_user_id, \
    permissions, tcp_ports, created_at, expires_at, revoked_at, \
    revision, ssh_account, ssh_recipient_authorized, trusted_share";

pub struct DeviceShareDao {
    db: Database,
}

impl DeviceShareDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn insert(&self, grant: &DeviceShareGrant) -> DaoResult<ObjectId> {
        Self::insert_on(self.db.pool(), grant).await
    }

    /// Executor-generic variant of [`DeviceShareDao::insert`] so callers can
    /// insert the grant inside a caller-managed PostgreSQL transaction holding
    /// the host-family `FOR UPDATE` containment lock (R3-#5).
    pub async fn insert_on<'e, E>(exec: E, grant: &DeviceShareGrant) -> DaoResult<ObjectId>
    where
        E: sqlx::PgExecutor<'e>,
    {
        let id = grant.id.unwrap_or_else(ObjectId::new);
        let permissions_json = PgDaoHelpers::to_jsonb(&grant.permissions)?;
        let tcp_ports: Vec<i32> = grant.tcp_ports.iter().map(|&p| i32::from(p)).collect();
        let revision = i32::try_from(grant.revision)
            .map_err(|_| DaoError::InvalidInput("share revision out of range".into()))?;

        sqlx::query(
            "INSERT INTO device_share_grants \
             (id, device_id, tenant_id, owner_user_id, recipient_user_id, \
              permissions, tcp_ports, created_at, expires_at, revoked_at, \
              revision, ssh_account, ssh_recipient_authorized, trusted_share) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
        )
        .bind(id)
        .bind(grant.device_id)
        .bind(grant.tenant_id)
        .bind(grant.owner_user_id)
        .bind(grant.recipient_user_id)
        .bind(permissions_json)
        .bind(&tcp_ports)
        .bind(grant.created_at)
        .bind(grant.expires_at)
        .bind(grant.revoked_at)
        .bind(revision)
        .bind(grant.ssh_account.as_deref())
        .bind(grant.ssh_recipient_authorized)
        .bind(grant.trusted_share)
        .execute(exec)
        .await
        .map_err(map_pg_err)?;

        Ok(id)
    }

    pub async fn find_by_id(&self, id: ObjectId) -> DaoResult<DeviceShareGrant> {
        let sql = format!("SELECT {SELECT_COLS} FROM device_share_grants WHERE id = $1");
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_grant(&row)
    }

    /// One grant must itself allow the requested operation; no implicit service union.
    pub async fn active_for(
        &self,
        recipient: ObjectId,
        device: ObjectId,
        now: DateTime<Utc>,
    ) -> DaoResult<Vec<DeviceShareGrant>> {
        let sql = format!(
            "SELECT {SELECT_COLS} \
             FROM device_share_grants \
             WHERE recipient_user_id = $1 \
               AND device_id = $2 \
               AND revoked_at IS NULL \
               AND created_at <= $3 \
               AND expires_at > $3 \
             ORDER BY created_at DESC, id DESC \
             LIMIT 128"
        );
        let rows = sqlx::query(&sql)
            .bind(recipient)
            .bind(device)
            .bind(now)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_grant).collect()
    }

    /// All currently active (unrevoked, unexpired) grants received by `recipient`.
    pub async fn list_active_for_recipient(
        &self,
        recipient: ObjectId,
        now: DateTime<Utc>,
    ) -> DaoResult<Vec<DeviceShareGrant>> {
        let sql = format!(
            "SELECT {SELECT_COLS} \
             FROM device_share_grants \
             WHERE recipient_user_id = $1 \
               AND revoked_at IS NULL \
               AND created_at <= $2 \
               AND expires_at > $2 \
             ORDER BY created_at DESC, id DESC \
             LIMIT 256"
        );
        let rows = sqlx::query(&sql)
            .bind(recipient)
            .bind(now)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_grant).collect()
    }

    /// Return `true` iff `device_id` has at least one currently active
    /// (unrevoked, unexpired) share grant that enforces external containment
    /// at `now`. Owner-authorized `trusted_share` grants waive containment only
    /// while the grantor remains the active organization owner.
    pub async fn has_active_untrusted_for_device(
        &self,
        device_id: ObjectId,
        now: DateTime<Utc>,
    ) -> DaoResult<bool> {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS( \
                 SELECT 1 \
                 FROM device_share_grants g \
                 WHERE g.device_id = $1 \
                   AND g.revoked_at IS NULL \
                   AND g.created_at <= $2 \
                   AND g.expires_at > $2 \
                   AND NOT ( \
                       g.trusted_share \
                       AND EXISTS ( \
                           SELECT 1 FROM tenants t \
                           WHERE t.id = g.tenant_id \
                             AND t.owner_id = g.owner_user_id \
                             AND t.deleted_at IS NULL \
                             AND NOT t.is_archived \
                       ) \
                   ) \
             )",
        )
        .bind(device_id)
        .bind(now)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(exists)
    }

    /// Return `true` iff `device_id` has at least one currently active
    /// (unrevoked, unexpired) share grant at `now`.
    pub async fn has_active_for_device(
        &self,
        device_id: ObjectId,
        now: DateTime<Utc>,
    ) -> DaoResult<bool> {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS( \
                 SELECT 1 \
                 FROM device_share_grants \
                 WHERE device_id = $1 \
                   AND revoked_at IS NULL \
                   AND created_at <= $2 \
                   AND expires_at > $2 \
             )",
        )
        .bind(device_id)
        .bind(now)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(exists)
    }

    /// Return `true` iff ANY device in `device_ids` has at least one currently
    /// active (unrevoked, unexpired) share grant at `now`.
    pub async fn has_active_for_devices(
        &self,
        device_ids: &[ObjectId],
        now: DateTime<Utc>,
    ) -> DaoResult<bool> {
        Self::has_active_for_devices_on(self.db.pool(), device_ids, now).await
    }

    /// Executor-generic variant checking ONLY containment-enforcing active share
    /// grants (treating `trusted_share = TRUE` as waiving containment only while
    /// the grantor remains the active organization owner).
    pub async fn has_active_untrusted_for_devices_on<'e, E>(
        exec: E,
        device_ids: &[ObjectId],
        now: DateTime<Utc>,
    ) -> DaoResult<bool>
    where
        E: sqlx::PgExecutor<'e>,
    {
        if device_ids.is_empty() {
            return Ok(false);
        }
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS( \
                 SELECT 1 \
                 FROM device_share_grants g \
                 WHERE g.device_id = ANY($1) \
                   AND g.revoked_at IS NULL \
                   AND g.created_at <= $2 \
                   AND g.expires_at > $2 \
                   AND NOT ( \
                       g.trusted_share \
                       AND EXISTS ( \
                           SELECT 1 FROM tenants t \
                           WHERE t.id = g.tenant_id \
                             AND t.owner_id = g.owner_user_id \
                             AND t.deleted_at IS NULL \
                             AND NOT t.is_archived \
                       ) \
                   ) \
             )",
        )
        .bind(device_ids)
        .bind(now)
        .fetch_one(exec)
        .await
        .map_err(map_pg_err)?;
        Ok(exists)
    }

    /// Executor-generic variant of [`DeviceShareDao::has_active_for_devices`]
    /// so transactional containment checks evaluate active share grants under
    /// the same PostgreSQL transaction lock.
    pub async fn has_active_for_devices_on<'e, E>(
        exec: E,
        device_ids: &[ObjectId],
        now: DateTime<Utc>,
    ) -> DaoResult<bool>
    where
        E: sqlx::PgExecutor<'e>,
    {
        if device_ids.is_empty() {
            return Ok(false);
        }
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS( \
                 SELECT 1 \
                 FROM device_share_grants \
                 WHERE device_id = ANY($1) \
                   AND revoked_at IS NULL \
                   AND created_at <= $2 \
                   AND expires_at > $2 \
             )",
        )
        .bind(device_ids)
        .bind(now)
        .fetch_one(exec)
        .await
        .map_err(map_pg_err)?;
        Ok(exists)
    }

    /// All currently active (unrevoked, unexpired) grants across a batch of devices.
    /// Used by the platform-admin cross-tenant device list so account filtering
    /// includes devices actively shared to an account in one batched query (never N+1).
    pub async fn list_active_for_devices(
        &self,
        device_ids: &[ObjectId],
        now: DateTime<Utc>,
    ) -> DaoResult<Vec<DeviceShareGrant>> {
        if device_ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT {SELECT_COLS} \
             FROM device_share_grants \
             WHERE device_id = ANY($1) \
               AND revoked_at IS NULL \
               AND created_at <= $2 \
               AND expires_at > $2 \
             ORDER BY created_at DESC, id DESC"
        );
        let rows = sqlx::query(&sql)
            .bind(device_ids)
            .bind(now)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_grant).collect()
    }

    /// Paginated shares sent by `owner_user_id`, newest first (`created_at DESC, id DESC`).
    pub async fn list_for_owner(
        &self,
        owner_user_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<DeviceShareGrant>> {
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM device_share_grants WHERE owner_user_id = $1")
                .bind(owner_user_id)
                .fetch_one(self.db.pool())
                .await
                .map_err(map_pg_err)?;

        let sql = format!(
            "SELECT {SELECT_COLS} \
             FROM device_share_grants \
             WHERE owner_user_id = $1 \
             ORDER BY created_at DESC, id DESC \
             LIMIT $2 OFFSET $3"
        );
        let rows = sqlx::query(&sql)
            .bind(owner_user_id)
            .bind(params.limit())
            .bind(params.offset())
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        let items = rows
            .iter()
            .map(row_to_grant)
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

    /// Paginated shares received by `recipient_user_id`, newest first (`created_at DESC, id DESC`).
    pub async fn list_for_recipient(
        &self,
        recipient_user_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<DeviceShareGrant>> {
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM device_share_grants WHERE recipient_user_id = $1",
        )
        .bind(recipient_user_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let sql = format!(
            "SELECT {SELECT_COLS} \
             FROM device_share_grants \
             WHERE recipient_user_id = $1 \
             ORDER BY created_at DESC, id DESC \
             LIMIT $2 OFFSET $3"
        );
        let rows = sqlx::query(&sql)
            .bind(recipient_user_id)
            .bind(params.limit())
            .bind(params.offset())
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        let items = rows
            .iter()
            .map(row_to_grant)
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

    /// Keyset/cursor-paginated shares sent by `owner_user_id`, ordered by
    /// `(created_at DESC, id DESC)` using `idx_device_share_grants_owner_created`.
    pub async fn list_for_owner_cursor(
        &self,
        owner_user_id: ObjectId,
        before: Option<(DateTime<Utc>, ObjectId)>,
        limit: i64,
    ) -> DaoResult<Vec<DeviceShareGrant>> {
        let limit = limit.clamp(1, 100);
        let rows = match before {
            Some((before_ts, before_id)) => {
                let sql = format!(
                    "SELECT {SELECT_COLS} \
                     FROM device_share_grants \
                     WHERE owner_user_id = $1 \
                       AND (created_at, id) < ($2, $3) \
                     ORDER BY created_at DESC, id DESC \
                     LIMIT $4"
                );
                sqlx::query(&sql)
                    .bind(owner_user_id)
                    .bind(before_ts)
                    .bind(before_id)
                    .bind(limit)
                    .fetch_all(self.db.pool())
                    .await
                    .map_err(map_pg_err)?
            }
            None => {
                let sql = format!(
                    "SELECT {SELECT_COLS} \
                     FROM device_share_grants \
                     WHERE owner_user_id = $1 \
                     ORDER BY created_at DESC, id DESC \
                     LIMIT $2"
                );
                sqlx::query(&sql)
                    .bind(owner_user_id)
                    .bind(limit)
                    .fetch_all(self.db.pool())
                    .await
                    .map_err(map_pg_err)?
            }
        };
        rows.iter().map(row_to_grant).collect()
    }

    /// Keyset/cursor-paginated shares received by `recipient_user_id`, ordered by
    /// `(created_at DESC, id DESC)` using `idx_device_share_grants_recipient_created`.
    pub async fn list_for_recipient_cursor(
        &self,
        recipient_user_id: ObjectId,
        before: Option<(DateTime<Utc>, ObjectId)>,
        limit: i64,
    ) -> DaoResult<Vec<DeviceShareGrant>> {
        let limit = limit.clamp(1, 100);
        let rows = match before {
            Some((before_ts, before_id)) => {
                let sql = format!(
                    "SELECT {SELECT_COLS} \
                     FROM device_share_grants \
                     WHERE recipient_user_id = $1 \
                       AND (created_at, id) < ($2, $3) \
                     ORDER BY created_at DESC, id DESC \
                     LIMIT $4"
                );
                sqlx::query(&sql)
                    .bind(recipient_user_id)
                    .bind(before_ts)
                    .bind(before_id)
                    .bind(limit)
                    .fetch_all(self.db.pool())
                    .await
                    .map_err(map_pg_err)?
            }
            None => {
                let sql = format!(
                    "SELECT {SELECT_COLS} \
                     FROM device_share_grants \
                     WHERE recipient_user_id = $1 \
                     ORDER BY created_at DESC, id DESC \
                     LIMIT $2"
                );
                sqlx::query(&sql)
                    .bind(recipient_user_id)
                    .bind(limit)
                    .fetch_all(self.db.pool())
                    .await
                    .map_err(map_pg_err)?
            }
        };
        rows.iter().map(row_to_grant).collect()
    }

    /// Atomically revoke an unrevoked share owned by `owner` at `expected_revision`,
    /// bumping `revision = revision + 1` and returning the updated row.
    pub async fn revoke(
        &self,
        id: ObjectId,
        owner: ObjectId,
        expected_revision: u32,
        now: DateTime<Utc>,
    ) -> DaoResult<Option<DeviceShareGrant>> {
        let Ok(exp_rev) = i32::try_from(expected_revision) else {
            return Ok(None);
        };
        if exp_rev == i32::MAX {
            return Ok(None);
        }

        let sql = format!(
            "UPDATE device_share_grants \
             SET revoked_at = $4, \
                 revision = revision + 1 \
             WHERE id = $1 \
               AND owner_user_id = $2 \
               AND revoked_at IS NULL \
               AND revision = $3 \
             RETURNING {SELECT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(id)
            .bind(owner)
            .bind(exp_rev)
            .bind(now)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        row.as_ref().map(row_to_grant).transpose()
    }
}

fn row_to_grant(row: &PgRow) -> DaoResult<DeviceShareGrant> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let device_id: ObjectId = row.try_get("device_id").map_err(map_pg_err)?;
    let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
    let owner_user_id: ObjectId = row.try_get("owner_user_id").map_err(map_pg_err)?;
    let recipient_user_id: ObjectId = row.try_get("recipient_user_id").map_err(map_pg_err)?;
    let permissions_val: serde_json::Value = row.try_get("permissions").map_err(map_pg_err)?;
    let permissions: DeviceSharePermissions = PgDaoHelpers::from_jsonb(permissions_val)?;
    let raw_ports: Vec<i32> = row.try_get("tcp_ports").map_err(map_pg_err)?;
    let tcp_ports = raw_ports
        .into_iter()
        .map(|p| {
            u16::try_from(p)
                .map_err(|_| DaoError::Other(format!("invalid device_share_grants.tcp_port: {p}")))
        })
        .collect::<DaoResult<Vec<u16>>>()?;
    let created_at: DateTime<Utc> = row.try_get("created_at").map_err(map_pg_err)?;
    let expires_at: DateTime<Utc> = row.try_get("expires_at").map_err(map_pg_err)?;
    let revoked_at: Option<DateTime<Utc>> = row.try_get("revoked_at").map_err(map_pg_err)?;
    let revision_i32: i32 = row.try_get("revision").map_err(map_pg_err)?;
    let revision = u32::try_from(revision_i32).unwrap_or(0);
    let ssh_account: Option<String> = row.try_get("ssh_account").map_err(map_pg_err)?;

    Ok(DeviceShareGrant {
        id: Some(id),
        device_id,
        tenant_id,
        owner_user_id,
        recipient_user_id,
        permissions,
        tcp_ports,
        created_at,
        expires_at,
        revoked_at,
        revision,
        ssh_account,
        ssh_recipient_authorized: row
            .try_get("ssh_recipient_authorized")
            .map_err(map_pg_err)?,
        trusted_share: row.try_get("trusted_share").map_err(map_pg_err)?,
    })
}
