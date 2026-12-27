// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! PostgreSQL DAO for `public_ingress_routes` — edge-forwarded public URL and
//! custom-domain service exposure routes.

use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    models::public_ingress::{IngressAccessMode, PublicIngressRoute, UpstreamScheme},
    sqlx::{self, PgExecutor, Postgres, Row, Transaction},
};
use meshharbor_id::{ObjectId, now_ms_truncated};

use super::base::{DaoError, DaoResult, PgDaoHelpers, map_pg_err};

const SELECT_COLS: &str = "id, tenant_id, service_id, display_name, slug, custom_domain, \
                           edge_agent_id, edge_node_id, upstream_scheme, strip_prefix, \
                           access_mode, password_hash, allowed_user_ids, ip_allowlist, \
                           rate_limit_rpm, enabled, expires_at, requests_total, bytes_in, \
                           bytes_out, active_connections, last_access_at, revision, created_by, \
                           created_at, updated_at";

/// SQL counting ONLY active (enabled and unexpired) routes for a tenant's
/// Public Ingress quota check.
pub const ACTIVE_TENANT_ROUTES_COUNT_SQL: &str =
    "SELECT COUNT(*)::BIGINT FROM public_ingress_routes \
     WHERE tenant_id = $1 AND enabled = TRUE AND (expires_at IS NULL OR expires_at > NOW())";

/// SQL listing routes bound to an edge agent while excluding soft-deleted or
/// archived tenants.
pub const LIST_BY_EDGE_AGENT_SQL: &str =
    "SELECT r.id, r.tenant_id, r.service_id, r.display_name, r.slug, r.custom_domain, \
            r.edge_agent_id, r.edge_node_id, r.upstream_scheme, r.strip_prefix, \
            r.access_mode, r.password_hash, r.allowed_user_ids, r.ip_allowlist, \
            r.rate_limit_rpm, r.enabled, r.expires_at, r.requests_total, r.bytes_in, \
            r.bytes_out, r.active_connections, r.last_access_at, r.revision, r.created_by, \
            r.created_at, r.updated_at \
     FROM public_ingress_routes r \
     INNER JOIN tenants t ON t.id = r.tenant_id \
     WHERE r.edge_agent_id = $1 \
       AND t.deleted_at IS NULL \
       AND NOT t.is_archived \
     ORDER BY r.created_at DESC, r.id DESC";

/// Advisory-lock key serializing concurrent quota-consuming mutations for a tenant.
pub fn tenant_quota_lock_key(tenant_id: ObjectId) -> String {
    format!("public_ingress_quota:{tenant_id}")
}

fn validate_expected_revision(expected_revision: u64) -> DaoResult<i64> {
    i64::try_from(expected_revision)
        .map_err(|_| DaoError::Validation("public ingress revision overflow".to_string()))
}

fn row_to_route(row: &sqlx::postgres::PgRow) -> DaoResult<PublicIngressRoute> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
    let service_id: ObjectId = row.try_get("service_id").map_err(map_pg_err)?;
    let display_name: String = row.try_get("display_name").map_err(map_pg_err)?;
    let slug: String = row.try_get("slug").map_err(map_pg_err)?;
    let custom_domain: Option<String> = row.try_get("custom_domain").map_err(map_pg_err)?;
    let edge_agent_id: ObjectId = row.try_get("edge_agent_id").map_err(map_pg_err)?;
    let edge_node_id: ObjectId = row.try_get("edge_node_id").map_err(map_pg_err)?;
    let upstream_scheme_raw: String = row.try_get("upstream_scheme").map_err(map_pg_err)?;
    let upstream_scheme =
        UpstreamScheme::parse_str(&upstream_scheme_raw).map_err(DaoError::Other)?;
    let strip_prefix: bool = row.try_get("strip_prefix").map_err(map_pg_err)?;
    let access_mode_raw: String = row.try_get("access_mode").map_err(map_pg_err)?;
    let access_mode = IngressAccessMode::parse_str(&access_mode_raw).map_err(DaoError::Other)?;
    let password_hash: Option<String> = row.try_get("password_hash").map_err(map_pg_err)?;
    let allowed_user_ids_val: serde_json::Value =
        row.try_get("allowed_user_ids").map_err(map_pg_err)?;
    let allowed_user_ids: Vec<ObjectId> = PgDaoHelpers::from_jsonb(allowed_user_ids_val)?;
    let ip_allowlist_val: serde_json::Value = row.try_get("ip_allowlist").map_err(map_pg_err)?;
    let ip_allowlist: Vec<String> = PgDaoHelpers::from_jsonb(ip_allowlist_val)?;
    let rate_limit_rpm_i32: i32 = row.try_get("rate_limit_rpm").map_err(map_pg_err)?;
    let rate_limit_rpm = u32::try_from(rate_limit_rpm_i32).unwrap_or(0);
    let enabled: bool = row.try_get("enabled").map_err(map_pg_err)?;
    let expires_at: Option<DateTime<Utc>> = row.try_get("expires_at").map_err(map_pg_err)?;
    let requests_total_i64: i64 = row.try_get("requests_total").map_err(map_pg_err)?;
    let bytes_in_i64: i64 = row.try_get("bytes_in").map_err(map_pg_err)?;
    let bytes_out_i64: i64 = row.try_get("bytes_out").map_err(map_pg_err)?;
    let active_connections_i32: i32 = row.try_get("active_connections").map_err(map_pg_err)?;
    let last_access_at: Option<DateTime<Utc>> =
        row.try_get("last_access_at").map_err(map_pg_err)?;
    let revision_i64: i64 = row.try_get("revision").map_err(map_pg_err)?;
    let created_by: ObjectId = row.try_get("created_by").map_err(map_pg_err)?;
    let created_at: DateTime<Utc> = row.try_get("created_at").map_err(map_pg_err)?;
    let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(map_pg_err)?;

    Ok(PublicIngressRoute {
        id: Some(id),
        tenant_id,
        service_id,
        display_name,
        slug,
        custom_domain,
        edge_agent_id,
        edge_node_id,
        upstream_scheme,
        strip_prefix,
        access_mode,
        password_hash,
        allowed_user_ids,
        ip_allowlist,
        rate_limit_rpm,
        enabled,
        expires_at,
        requests_total: u64::try_from(requests_total_i64).unwrap_or(0),
        bytes_in: u64::try_from(bytes_in_i64).unwrap_or(0),
        bytes_out: u64::try_from(bytes_out_i64).unwrap_or(0),
        active_connections: u32::try_from(active_connections_i32).unwrap_or(0),
        last_access_at,
        revision: u64::try_from(revision_i64).unwrap_or(1),
        created_by,
        created_at,
        updated_at,
    })
}

async fn create_exec<'e, E>(
    executor: E,
    route: &PublicIngressRoute,
) -> DaoResult<PublicIngressRoute>
where
    E: PgExecutor<'e>,
{
    let id = route.id.unwrap_or_else(ObjectId::new);
    let allowed_user_ids_val = PgDaoHelpers::to_jsonb(&route.allowed_user_ids)?;
    let ip_allowlist_val = PgDaoHelpers::to_jsonb(&route.ip_allowlist)?;
    let rate_limit_i32 = i32::try_from(route.rate_limit_rpm).unwrap_or(i32::MAX);
    let active_conn_i32 = i32::try_from(route.active_connections).unwrap_or(i32::MAX);
    let revision_i64 = i64::try_from(route.revision.max(1)).unwrap_or(1);

    let sql = format!(
        "INSERT INTO public_ingress_routes \
             (id, tenant_id, service_id, display_name, slug, custom_domain, \
              edge_agent_id, edge_node_id, upstream_scheme, strip_prefix, \
              access_mode, password_hash, allowed_user_ids, ip_allowlist, rate_limit_rpm, \
              enabled, expires_at, requests_total, bytes_in, bytes_out, \
              active_connections, last_access_at, revision, created_by, \
              created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, \
                 $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26) \
         RETURNING {SELECT_COLS}"
    );

    let row = sqlx::query(&sql)
        .bind(id)
        .bind(route.tenant_id)
        .bind(route.service_id)
        .bind(&route.display_name)
        .bind(&route.slug)
        .bind(&route.custom_domain)
        .bind(route.edge_agent_id)
        .bind(route.edge_node_id)
        .bind(route.upstream_scheme.as_str())
        .bind(route.strip_prefix)
        .bind(route.access_mode.as_str())
        .bind(&route.password_hash)
        .bind(allowed_user_ids_val)
        .bind(ip_allowlist_val)
        .bind(rate_limit_i32)
        .bind(route.enabled)
        .bind(route.expires_at)
        .bind(i64::try_from(route.requests_total).unwrap_or(i64::MAX))
        .bind(i64::try_from(route.bytes_in).unwrap_or(i64::MAX))
        .bind(i64::try_from(route.bytes_out).unwrap_or(i64::MAX))
        .bind(active_conn_i32)
        .bind(route.last_access_at)
        .bind(revision_i64)
        .bind(route.created_by)
        .bind(route.created_at)
        .bind(route.updated_at)
        .fetch_one(executor)
        .await
        .map_err(map_pg_err)?;

    row_to_route(&row)
}

async fn find_by_id_exec<'e, E>(executor: E, id: ObjectId) -> DaoResult<Option<PublicIngressRoute>>
where
    E: PgExecutor<'e>,
{
    let sql = format!("SELECT {SELECT_COLS} FROM public_ingress_routes WHERE id = $1");
    let row = sqlx::query(&sql)
        .bind(id)
        .fetch_optional(executor)
        .await
        .map_err(map_pg_err)?;
    row.as_ref().map(row_to_route).transpose()
}

async fn find_by_service_id_exec<'e, E>(
    executor: E,
    service_id: ObjectId,
) -> DaoResult<Option<PublicIngressRoute>>
where
    E: PgExecutor<'e>,
{
    let sql = format!(
        "SELECT {SELECT_COLS} FROM public_ingress_routes \
         WHERE service_id = $1 \
         ORDER BY created_at DESC \
         LIMIT 1"
    );
    let row = sqlx::query(&sql)
        .bind(service_id)
        .fetch_optional(executor)
        .await
        .map_err(map_pg_err)?;
    row.as_ref().map(row_to_route).transpose()
}

async fn update_with_revision_exec<'e, E>(
    executor: E,
    route: &PublicIngressRoute,
    expected_revision: u64,
) -> DaoResult<Option<PublicIngressRoute>>
where
    E: PgExecutor<'e>,
{
    let Some(id) = route.id else {
        return Err(DaoError::Validation(
            "public_ingress_routes.update requires route.id".to_string(),
        ));
    };
    let expected_i64 = validate_expected_revision(expected_revision)?;
    let allowed_user_ids_val = PgDaoHelpers::to_jsonb(&route.allowed_user_ids)?;
    let ip_allowlist_val = PgDaoHelpers::to_jsonb(&route.ip_allowlist)?;
    let rate_limit_i32 = i32::try_from(route.rate_limit_rpm).unwrap_or(i32::MAX);
    let now = now_ms_truncated();

    let sql = format!(
        "UPDATE public_ingress_routes \
         SET service_id = $3, \
             display_name = $4, \
             slug = $5, \
             custom_domain = $6, \
             edge_agent_id = $7, \
             edge_node_id = $8, \
             upstream_scheme = $9, \
             strip_prefix = $10, \
             access_mode = $11, \
             password_hash = $12, \
             allowed_user_ids = $13, \
             ip_allowlist = $14, \
             rate_limit_rpm = $15, \
             enabled = $16, \
             expires_at = $17, \
             revision = revision + 1, \
             updated_at = $18 \
         WHERE id = $1 AND revision = $2 \
         RETURNING {SELECT_COLS}"
    );
    let row = sqlx::query(&sql)
        .bind(id)
        .bind(expected_i64)
        .bind(route.service_id)
        .bind(&route.display_name)
        .bind(&route.slug)
        .bind(&route.custom_domain)
        .bind(route.edge_agent_id)
        .bind(route.edge_node_id)
        .bind(route.upstream_scheme.as_str())
        .bind(route.strip_prefix)
        .bind(route.access_mode.as_str())
        .bind(&route.password_hash)
        .bind(allowed_user_ids_val)
        .bind(ip_allowlist_val)
        .bind(rate_limit_i32)
        .bind(route.enabled)
        .bind(route.expires_at)
        .bind(now)
        .fetch_optional(executor)
        .await
        .map_err(map_pg_err)?;
    row.as_ref().map(row_to_route).transpose()
}

async fn delete_by_id_exec<'e, E>(
    executor: E,
    id: ObjectId,
) -> DaoResult<Option<PublicIngressRoute>>
where
    E: PgExecutor<'e>,
{
    let sql =
        format!("DELETE FROM public_ingress_routes WHERE id = $1 RETURNING {SELECT_COLS}");
    let row = sqlx::query(&sql)
        .bind(id)
        .fetch_optional(executor)
        .await
        .map_err(map_pg_err)?;
    row.as_ref().map(row_to_route).transpose()
}

async fn count_by_tenant_exec<'e, E>(executor: E, tenant_id: ObjectId) -> DaoResult<u64>
where
    E: PgExecutor<'e>,
{
    let count: i64 = sqlx::query_scalar(ACTIVE_TENANT_ROUTES_COUNT_SQL)
        .bind(tenant_id)
        .fetch_one(executor)
        .await
        .map_err(map_pg_err)?;
    Ok(u64::try_from(count).unwrap_or(0))
}

/// CRUD + telemetry DAO for `public_ingress_routes`.
#[derive(Clone)]
pub struct PublicIngressDao {
    db: Database,
}

impl PublicIngressDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn create(&self, route: &PublicIngressRoute) -> DaoResult<PublicIngressRoute> {
        create_exec(self.db.pool(), route).await
    }

    pub async fn create_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        route: &PublicIngressRoute,
    ) -> DaoResult<PublicIngressRoute> {
        create_exec(&mut **tx, route).await
    }

    pub async fn find_by_id(&self, id: ObjectId) -> DaoResult<Option<PublicIngressRoute>> {
        find_by_id_exec(self.db.pool(), id).await
    }

    pub async fn find_by_id_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: ObjectId,
    ) -> DaoResult<Option<PublicIngressRoute>> {
        find_by_id_exec(&mut **tx, id).await
    }

    pub async fn find_by_slug(&self, slug: &str) -> DaoResult<Option<PublicIngressRoute>> {
        let sql = format!("SELECT {SELECT_COLS} FROM public_ingress_routes WHERE slug = $1");
        let row = sqlx::query(&sql)
            .bind(slug)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_route).transpose()
    }

    pub async fn find_by_domain(&self, domain: &str) -> DaoResult<Option<PublicIngressRoute>> {
        let sql =
            format!("SELECT {SELECT_COLS} FROM public_ingress_routes WHERE custom_domain = $1");
        let row = sqlx::query(&sql)
            .bind(domain)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_route).transpose()
    }

    pub async fn find_by_service_id(
        &self,
        service_id: ObjectId,
    ) -> DaoResult<Option<PublicIngressRoute>> {
        find_by_service_id_exec(self.db.pool(), service_id).await
    }

    pub async fn find_by_service_id_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        service_id: ObjectId,
    ) -> DaoResult<Option<PublicIngressRoute>> {
        find_by_service_id_exec(&mut **tx, service_id).await
    }

    pub async fn list_by_tenant(&self, tenant_id: ObjectId) -> DaoResult<Vec<PublicIngressRoute>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM public_ingress_routes \
             WHERE tenant_id = $1 \
             ORDER BY created_at DESC, id DESC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_route).collect()
    }

    pub async fn count_by_tenant(&self, tenant_id: ObjectId) -> DaoResult<u64> {
        count_by_tenant_exec(self.db.pool(), tenant_id).await
    }

    pub async fn count_by_tenant_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: ObjectId,
    ) -> DaoResult<u64> {
        count_by_tenant_exec(&mut **tx, tenant_id).await
    }

    /// Acquire a PostgreSQL transaction-scoped advisory lock serializing
    /// concurrent quota-consuming Public Ingress route mutations for `tenant_id`.
    pub async fn lock_tenant_quota_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: ObjectId,
    ) -> DaoResult<()> {
        let key = tenant_quota_lock_key(tenant_id);
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(key)
            .execute(&mut **tx)
            .await
            .map_err(map_pg_err)?;
        Ok(())
    }

    /// List all routes across every active (non-deleted, non-archived) tenant.
    pub async fn list_all_active(&self) -> DaoResult<Vec<PublicIngressRoute>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM public_ingress_routes \
             WHERE tenant_id IN ( \
                 SELECT id FROM tenants WHERE deleted_at IS NULL AND is_archived IS NOT TRUE \
             ) \
             ORDER BY created_at DESC, id DESC"
        );
        let rows = sqlx::query(&sql)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_route).collect()
    }

    pub async fn list_by_edge_agent(
        &self,
        edge_agent_id: ObjectId,
    ) -> DaoResult<Vec<PublicIngressRoute>> {
        let rows = sqlx::query(LIST_BY_EDGE_AGENT_SQL)
            .bind(edge_agent_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_route).collect()
    }

    /// Optimistic-concurrency update fenced by `route.revision`, bumping
    /// `revision` and `updated_at` atomically. Returns `Ok(None)` if the row
    /// disappeared or a concurrent writer bumped `revision`.
    pub async fn update(
        &self,
        route: &PublicIngressRoute,
    ) -> DaoResult<Option<PublicIngressRoute>> {
        update_with_revision_exec(self.db.pool(), route, route.revision).await
    }

    /// Optimistic-concurrency update fenced by explicit `expected_revision`.
    pub async fn update_with_revision(
        &self,
        route: &PublicIngressRoute,
        expected_revision: u64,
    ) -> DaoResult<Option<PublicIngressRoute>> {
        update_with_revision_exec(self.db.pool(), route, expected_revision).await
    }

    /// Optimistic-concurrency update inside an open PostgreSQL transaction,
    /// fenced by `WHERE id = $1 AND revision = $2`.
    pub async fn update_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        route: &PublicIngressRoute,
        expected_revision: u64,
    ) -> DaoResult<Option<PublicIngressRoute>> {
        update_with_revision_exec(&mut **tx, route, expected_revision).await
    }

    pub async fn delete_by_id(&self, id: ObjectId) -> DaoResult<Option<PublicIngressRoute>> {
        delete_by_id_exec(self.db.pool(), id).await
    }

    pub async fn delete_by_id_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: ObjectId,
    ) -> DaoResult<Option<PublicIngressRoute>> {
        delete_by_id_exec(&mut **tx, id).await
    }

    /// Atomically add edge-reported traffic deltas and monotonically advance
    /// `last_access_at`.
    pub async fn increment_telemetry(
        &self,
        route_id: ObjectId,
        requests_delta: u64,
        bytes_in_delta: u64,
        bytes_out_delta: u64,
        active_connections: u32,
        last_access_at: Option<DateTime<Utc>>,
    ) -> DaoResult<bool> {
        let req_i64 = i64::try_from(requests_delta).unwrap_or(i64::MAX);
        let in_i64 = i64::try_from(bytes_in_delta).unwrap_or(i64::MAX);
        let out_i64 = i64::try_from(bytes_out_delta).unwrap_or(i64::MAX);
        let active_i32 = i32::try_from(active_connections).unwrap_or(i32::MAX);

        let res = sqlx::query(
            "UPDATE public_ingress_routes \
             SET requests_total = requests_total + $2, \
                 bytes_in = bytes_in + $3, \
                 bytes_out = bytes_out + $4, \
                 active_connections = $5, \
                 last_access_at = CASE \
                     WHEN $6::timestamptz IS NULL THEN last_access_at \
                     WHEN last_access_at IS NULL OR $6::timestamptz > last_access_at THEN $6::timestamptz \
                     ELSE last_access_at \
                 END \
             WHERE id = $1",
        )
        .bind(route_id)
        .bind(req_i64)
        .bind(in_i64)
        .bind(out_i64)
        .bind(active_i32)
        .bind(last_access_at)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_expected_revision_rejects_overflow() {
        assert_eq!(validate_expected_revision(1).unwrap(), 1);
        assert_eq!(validate_expected_revision(42).unwrap(), 42);
        assert!(validate_expected_revision(u64::MAX).is_err());
    }

    #[test]
    fn quota_count_advisory_lock_and_active_tenant_edge_queries_match_invariants() {
        assert!(ACTIVE_TENANT_ROUTES_COUNT_SQL.contains("enabled = TRUE"));
        assert!(
            ACTIVE_TENANT_ROUTES_COUNT_SQL.contains("(expires_at IS NULL OR expires_at > NOW())")
        );

        let tid = ObjectId::new();
        assert_eq!(
            tenant_quota_lock_key(tid),
            format!("public_ingress_quota:{tid}")
        );

        assert!(LIST_BY_EDGE_AGENT_SQL.contains("INNER JOIN tenants t ON t.id = r.tenant_id"));
        assert!(LIST_BY_EDGE_AGENT_SQL.contains("t.deleted_at IS NULL"));
        assert!(LIST_BY_EDGE_AGENT_SQL.contains("NOT t.is_archived"));
        assert!(SELECT_COLS.contains("allowed_user_ids"));
        assert!(LIST_BY_EDGE_AGENT_SQL.contains("r.allowed_user_ids"));
    }
}
