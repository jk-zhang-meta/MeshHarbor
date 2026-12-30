// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! PostgreSQL 17 connection pool, schema-isolated test connections, advisory-locked
//! migrations, and runtime toggle for `overlay_blocks` single-vs-multi-block uniqueness.

use std::time::Duration;

use meshharbor_config::{DatabaseSettings, Settings};
use sqlx::{Executor, PgPool, postgres::PgPoolOptions};
use thiserror::Error;
use tracing::{info, warn};

/// Embedded initial PostgreSQL 17 schema DDL (idempotent).
pub const INITIAL_MIGRATION_SQL: &str = include_str!("../migrations/0001_initial.sql");

/// Embedded External-Access Zero-Trust Containment DDL + backfill (idempotent).
pub const EXTERNAL_CONTAINMENT_MIGRATION_SQL: &str =
    include_str!("../migrations/0002_external_containment.sql");
const MANAGEMENT_GRANTS_SQL: &str = include_str!("../migrations/0003_management_grants.sql");
const RETURN_ACCESS_SQL: &str = include_str!("../migrations/0004_return_access.sql");
const MANAGED_INTAKE_SQL: &str = include_str!("../migrations/0005_managed_intake.sql");
const MANAGEMENT_CONSENT_SQL: &str = include_str!("../migrations/0006_management_consent.sql");
const SHARE_SSH_RECIPIENT_SQL: &str = include_str!("../migrations/0007_share_ssh_recipient.sql");
const GUEST_AGENTS_SQL: &str = include_str!("../migrations/0008_guest_agents.sql");
const TRUSTED_DEVICE_SHARE_SQL: &str = include_str!("../migrations/0009_trusted_device_share.sql");
const VPN_MATRIX_SQL: &str = include_str!("../migrations/0010_vpn_matrix.sql");
const PUBLIC_INGRESS_ALLOWED_USERS_SQL: &str =
    include_str!("../migrations/0011_public_ingress_allowed_users.sql");
const VPN_FABRIC_OVERRIDES_SQL: &str =
    include_str!("../migrations/0012_vpn_fabric_overrides.sql");
const DEVICE_INVITES_STAGED_AGENT_IDX_SQL: &str =
    include_str!("../migrations/0013_device_invites_staged_agent_idx.sql");
const SSH_ACTIVE_LEASES_SQL: &str =
    include_str!("../migrations/0014_ssh_active_leases.sql");
const SSH_SESSION_DIRECTORY_SQL: &str =
    include_str!("../migrations/0015_ssh_session_directory.sql");
const FLEET_EXEC_JOBS_SQL: &str =
    include_str!("../migrations/0016_fleet_exec_jobs.sql");
const EXEC_JOB_ATTEMPT_ORIGIN_SQL: &str =
    include_str!("../migrations/0017_exec_job_attempt_origin.sql");

/// Single-block invariant index name toggled by [`Database::ensure_multi_block_index`].
pub const OVERLAY_BLOCKS_SINGLE_ASSIGNED_INDEX: &str = "uq_overlay_blocks_single_assigned";

/// Lock timeout applied to migration and retention connections so DDL/lock waits are bounded.
pub(crate) const ADMIN_LOCK_TIMEOUT_SQL: &str = "SET lock_timeout = '15s'";

/// Statement timeout applied to migration and retention connections so operations never hang.
pub(crate) const ADMIN_STATEMENT_TIMEOUT_SQL: &str = "SET statement_timeout = '30s'";

pub(crate) async fn apply_admin_timeouts(
    conn: &mut sqlx::pool::PoolConnection<sqlx::Postgres>,
) -> Result<(), sqlx::Error> {
    sqlx::query(ADMIN_LOCK_TIMEOUT_SQL)
        .execute(&mut **conn)
        .await?;
    sqlx::query(ADMIN_STATEMENT_TIMEOUT_SQL)
        .execute(&mut **conn)
        .await?;
    Ok(())
}

pub(crate) async fn reset_admin_timeouts(
    conn: &mut sqlx::pool::PoolConnection<sqlx::Postgres>,
) -> Result<(), sqlx::Error> {
    sqlx::query("RESET statement_timeout")
        .execute(&mut **conn)
        .await?;
    sqlx::query("RESET lock_timeout")
        .execute(&mut **conn)
        .await?;
    Ok(())
}

/// Errors returned by [`Database`] connection, schema, and migration operations.
#[derive(Debug, Error)]
pub enum DbError {
    #[error("PostgreSQL error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("Invalid PostgreSQL schema identifier {0:?}: must match ^[a-z0-9_]{{1,63}}$")]
    InvalidSchema(String),
    #[error("Schema verification failed: {0}")]
    SchemaVerification(String),
}

/// Validate a PostgreSQL schema identifier strictly against `^[a-z0-9_]{1,63}$`.
///
/// This guarantees safe double-quoted interpolation into `SET search_path` and
/// `CREATE SCHEMA` with zero SQL-injection surface.
pub fn validate_schema_ident(schema: &str) -> Result<(), DbError> {
    let valid = !schema.is_empty()
        && schema.len() <= 63
        && schema
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if valid {
        Ok(())
    } else {
        Err(DbError::InvalidSchema(schema.to_string()))
    }
}

/// Derive a logical database name from a PostgreSQL connection URL path.
pub fn derive_db_name_from_url(url: &str) -> String {
    let without_query = url.split('?').next().unwrap_or(url);
    let after_scheme = without_query
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(without_query);
    if let Some((_, path)) = after_scheme.split_once('/') {
        let trimmed = path.trim_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "meshharbor".to_string()
}

/// Shared PostgreSQL 17 database handle wrapping a [`PgPool`].
#[derive(Clone, Debug)]
pub struct Database {
    pool: PgPool,
    db_name: String,
    schema: Option<String>,
}

impl Database {
    /// Connect to PostgreSQL using [`DatabaseSettings`].
    ///
    /// Pool defaults are calibrated for small 1-CPU / 512 MiB PostgreSQL 17 instances
    /// (`max_connections = 12`, `min_connections = 2`, `acquire_timeout = 5s`,
    /// `idle_timeout = 300s`).
    pub async fn connect(settings: &DatabaseSettings) -> Result<Self, DbError> {
        let max_conns = settings.max_pool_size.unwrap_or(12).max(1);
        let min_conns = settings.min_pool_size.unwrap_or(2).min(max_conns);
        let db_name = if settings.name.trim().is_empty() {
            derive_db_name_from_url(&settings.url)
        } else {
            settings.name.trim().to_string()
        };

        let schema = settings
            .schema
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        if let Some(ref s) = schema {
            validate_schema_ident(s)?;
        }

        let pool = build_pool(&settings.url, max_conns, min_conns, schema.clone()).await?;
        let db = Self {
            pool,
            db_name,
            schema,
        };

        if let Some(ref s) = db.schema {
            db.ensure_schema_exists(s).await?;
        }
        db.ping().await?;
        let (actual_db, actual_schema) = db.verify_connected_identity().await?;

        info!(
            db = %db.db_name,
            actual_db = %actual_db,
            schema = actual_schema.as_deref().unwrap_or("public"),
            max_conns,
            min_conns,
            "Connected to PostgreSQL"
        );
        Ok(db)
    }

    /// Connect with strict per-schema isolation (`SET search_path TO "<schema>"`,
    /// explicitly excluding `public`), ideal for parallel integration tests.
    pub async fn connect_with_schema(
        url: &str,
        schema: &str,
        max_conns: u32,
    ) -> Result<Self, DbError> {
        validate_schema_ident(schema)?;
        let max_conns = max_conns.max(1);
        let min_conns = 1.min(max_conns);
        let schema_owned = schema.to_string();
        let pool = build_pool(url, max_conns, min_conns, Some(schema_owned.clone())).await?;
        let db = Self {
            pool,
            db_name: derive_db_name_from_url(url),
            schema: Some(schema_owned),
        };
        db.ensure_schema_exists(schema).await?;
        db.ping().await?;
        db.verify_connected_identity().await?;
        Ok(db)
    }

    /// Wrap an existing [`PgPool`] (for custom pool setups or unit tests).
    pub fn from_pool(pool: PgPool, db_name: impl Into<String>, schema: Option<String>) -> Self {
        Self {
            pool,
            db_name: db_name.into(),
            schema,
        }
    }

    /// Underlying SQLx [`PgPool`].
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Logical database name.
    pub fn name(&self) -> &str {
        &self.db_name
    }

    /// Configured schema override, if any (`None` means connection default / `public`).
    pub fn schema(&self) -> Option<&str> {
        self.schema.as_deref()
    }

    /// Liveness check (`SELECT 1`).
    pub async fn ping(&self) -> Result<(), DbError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    /// Corroborate the live PostgreSQL `current_database()` and `current_schema()`
    /// against any configured schema override so ETL and server targets cannot silently diverge.
    pub async fn verify_connected_identity(&self) -> Result<(String, Option<String>), DbError> {
        let (actual_db, actual_schema): (String, Option<String>) =
            sqlx::query_as("SELECT current_database()::text, current_schema()::text")
                .fetch_one(&self.pool)
                .await?;
        if let Some(ref expected) = self.schema
            && actual_schema.as_deref() != Some(expected.as_str())
        {
            return Err(DbError::SchemaVerification(format!(
                "configured PostgreSQL schema {expected:?} does not match active current_schema()={actual_schema:?} (database={actual_db:?})"
            )));
        }
        Ok((actual_db, actual_schema))
    }

    /// Ensure the configured custom schema exists.
    async fn ensure_schema_exists(&self, schema: &str) -> Result<(), DbError> {
        validate_schema_ident(schema)?;
        let sql = format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\"");
        sqlx::query(&sql).execute(&self.pool).await?;
        Ok(())
    }

    /// Acquire a pooled connection with bounded `lock_timeout` (15 s) and
    /// `statement_timeout` (30 s) and hold the schema-scoped migration advisory lock.
    pub(crate) async fn acquire_migration_conn(
        &self,
    ) -> Result<(sqlx::pool::PoolConnection<sqlx::Postgres>, String), DbError> {
        let lock_key = format!(
            "meshharbor_migrations:{}",
            self.schema.as_deref().unwrap_or("public")
        );
        let mut conn = self.pool.acquire().await?;

        if let Err(e) = apply_admin_timeouts(&mut conn).await {
            let _ = conn.close().await;
            return Err(DbError::Sqlx(e));
        }

        if let Err(e) = sqlx::query("SELECT pg_advisory_lock(hashtext($1))")
            .bind(&lock_key)
            .execute(&mut *conn)
            .await
        {
            if reset_admin_timeouts(&mut conn).await.is_err() {
                let _ = conn.close().await;
            }
            return Err(DbError::Sqlx(e));
        }

        Ok((conn, lock_key))
    }

    /// Reset admin timeouts and release the migration advisory lock. If unlocking
    /// or resetting fails, closes the connection outright so neither a leaked
    /// session lock nor custom timeouts ever return to the pool.
    pub(crate) async fn release_migration_conn(
        mut conn: sqlx::pool::PoolConnection<sqlx::Postgres>,
        lock_key: &str,
    ) {
        let reset_ok = reset_admin_timeouts(&mut conn).await.is_ok();
        let unlocked = match sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock(hashtext($1))")
            .bind(lock_key)
            .fetch_one(&mut *conn)
            .await
        {
            Ok(true) => true,
            Ok(false) => {
                warn!(
                    lock_key,
                    "migration advisory lock was not held on release — closing connection"
                );
                false
            }
            Err(unlock_err) => {
                warn!(
                    error = %unlock_err,
                    lock_key,
                    "failed to release migration advisory lock — closing connection"
                );
                false
            }
        };
        if !unlocked || !reset_ok {
            let _ = conn.close().await;
        }
    }

    /// Apply the idempotent PostgreSQL schema migration under a PostgreSQL
    /// session advisory lock acquired and released on the **same** pooled connection,
    /// bounded by `lock_timeout = '15s'` and `statement_timeout = '30s'`.
    pub async fn run_migrations(&self) -> Result<(), DbError> {
        if let Some(ref schema) = self.schema {
            validate_schema_ident(schema)?;
        }

        let (mut conn, lock_key) = self.acquire_migration_conn().await?;

        let schema_res = if let Some(ref schema) = self.schema {
            let sql = format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\"");
            sqlx::query(&sql).execute(&mut *conn).await
        } else {
            Ok(sqlx::postgres::PgQueryResult::default())
        };

        let migration_res = match schema_res {
            Ok(_) => {
                let _ = sqlx::query("SET client_min_messages = warning")
                    .execute(&mut *conn)
                    .await;
                let res = match sqlx::raw_sql(INITIAL_MIGRATION_SQL)
                    .execute(&mut *conn)
                    .await
                {
                    Ok(_) => sqlx::raw_sql(EXTERNAL_CONTAINMENT_MIGRATION_SQL)
                        .execute(&mut *conn)
                        .await,
                    Err(e) => Err(e),
                };
                let res = match res {
                    Ok(_) => {
                        sqlx::raw_sql(MANAGEMENT_GRANTS_SQL)
                            .execute(&mut *conn)
                            .await
                    }
                    Err(e) => Err(e),
                };
                let res = match res {
                    Ok(_) => sqlx::raw_sql(RETURN_ACCESS_SQL).execute(&mut *conn).await,
                    Err(e) => Err(e),
                };
                let res = match res {
                    Ok(_) => sqlx::raw_sql(MANAGED_INTAKE_SQL).execute(&mut *conn).await,
                    Err(e) => Err(e),
                };
                let res = match res {
                    Ok(_) => sqlx::raw_sql(MANAGEMENT_CONSENT_SQL).execute(&mut *conn).await,
                    Err(e) => Err(e),
                };
                let res = match res {
                    Ok(_) => sqlx::raw_sql(SHARE_SSH_RECIPIENT_SQL).execute(&mut *conn).await,
                    Err(e) => Err(e),
                };
                let res = match res {
                    Ok(_) => sqlx::raw_sql(GUEST_AGENTS_SQL).execute(&mut *conn).await,
                    Err(e) => Err(e),
                };
                let res = match res {
                    Ok(_) => {
                        sqlx::raw_sql(TRUSTED_DEVICE_SHARE_SQL)
                            .execute(&mut *conn)
                            .await
                    }
                    Err(e) => Err(e),
                };
                let res = match res {
                    Ok(_) => sqlx::raw_sql(VPN_MATRIX_SQL).execute(&mut *conn).await,
                    Err(e) => Err(e),
                };
                let res = match res {
                    Ok(_) => {
                        sqlx::raw_sql(PUBLIC_INGRESS_ALLOWED_USERS_SQL)
                            .execute(&mut *conn)
                            .await
                    }
                    Err(e) => Err(e),
                };
                let res = match res {
                    Ok(_) => {
                        sqlx::raw_sql(VPN_FABRIC_OVERRIDES_SQL)
                            .execute(&mut *conn)
                            .await
                    }
                    Err(e) => Err(e),
                };
                let res = match res {
                    Ok(_) => {
                        sqlx::raw_sql(DEVICE_INVITES_STAGED_AGENT_IDX_SQL)
                            .execute(&mut *conn)
                            .await
                    }
                    Err(e) => Err(e),
                };
                let res = match res {
                    Ok(_) => {
                        sqlx::raw_sql(SSH_ACTIVE_LEASES_SQL)
                            .execute(&mut *conn)
                            .await
                    }
                    Err(e) => Err(e),
                };
                let res = match res {
                    Ok(_) => {
                        sqlx::raw_sql(SSH_SESSION_DIRECTORY_SQL)
                            .execute(&mut *conn)
                            .await
                    }
                    Err(e) => Err(e),
                };
                let res = match res {
                    Ok(_) => {
                        sqlx::raw_sql(FLEET_EXEC_JOBS_SQL)
                            .execute(&mut *conn)
                            .await
                    }
                    Err(e) => Err(e),
                };
                let res = match res {
                    Ok(_) => {
                        sqlx::raw_sql(EXEC_JOB_ATTEMPT_ORIGIN_SQL)
                            .execute(&mut *conn)
                            .await
                    }
                    Err(e) => Err(e),
                };
                let _ = sqlx::query("RESET client_min_messages")
                    .execute(&mut *conn)
                    .await;
                res
            }
            Err(e) => Err(e),
        };

        Self::release_migration_conn(conn, &lock_key).await;

        migration_res?;
        info!(
            db = %self.db_name,
            schema = self.schema.as_deref().unwrap_or("public"),
            "PostgreSQL schema migrations applied"
        );
        Ok(())
    }

    /// Toggle the single-assigned-block uniqueness guard on `overlay_blocks`
    /// under the schema-scoped migration advisory lock with bounded timeouts.
    ///
    /// - `multi_block == false`: creates `uq_overlay_blocks_single_assigned`
    ///   (`UNIQUE (network_id) WHERE state = 'assigned'`). Fails loudly if any
    ///   network already owns multiple assigned blocks.
    /// - `multi_block == true`: drops `uq_overlay_blocks_single_assigned` if present.
    pub async fn ensure_multi_block_index(&self, multi_block: bool) -> Result<(), DbError> {
        let (mut conn, lock_key) = self.acquire_migration_conn().await?;

        let res = if multi_block {
            let sql = format!("DROP INDEX IF EXISTS {OVERLAY_BLOCKS_SINGLE_ASSIGNED_INDEX}");
            sqlx::query(&sql).execute(&mut *conn).await
        } else {
            let sql = format!(
                "CREATE UNIQUE INDEX IF NOT EXISTS {OVERLAY_BLOCKS_SINGLE_ASSIGNED_INDEX} \
                 ON overlay_blocks (network_id) WHERE state = 'assigned'"
            );
            sqlx::query(&sql).execute(&mut *conn).await
        };

        Self::release_migration_conn(conn, &lock_key).await;
        res?;

        if multi_block {
            info!("overlay_blocks: multi-block schema — one-block-per-network guard removed");
        } else {
            info!("overlay_blocks: single-block schema — one-block-per-network guard ensured");
        }
        Ok(())
    }
}

async fn build_pool(
    url: &str,
    max_conns: u32,
    min_conns: u32,
    schema: Option<String>,
) -> Result<PgPool, DbError> {
    let mut opts = PgPoolOptions::new()
        .max_connections(max_conns)
        .min_connections(min_conns)
        .acquire_timeout(Duration::from_secs(5))
        .idle_timeout(Duration::from_secs(300));

    if let Some(schema_name) = schema {
        validate_schema_ident(&schema_name)?;
        opts = opts.after_connect(move |conn, _meta| {
            let set_path = format!("SET search_path TO \"{schema_name}\"");
            Box::pin(async move {
                conn.execute(sqlx::query(&set_path)).await?;
                Ok(())
            })
        });
    }

    Ok(opts.connect(url).await?)
}

/// Top-level convenience connector matching the historical `meshharbor_db::connect(&settings)` API.
pub async fn connect(settings: &Settings) -> Result<Database, DbError> {
    Database::connect(&settings.database).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_identifier_validation_is_strict() {
        for ok in ["public", "test_1", "a", "mh_it_0123456789abcdef", &"a".repeat(63)] {
            assert!(validate_schema_ident(ok).is_ok(), "should accept {ok:?}");
        }
        for bad in [
            "",
            "Public",
            "test-1",
            "test.schema",
            "test; DROP TABLE users;--",
            "\"quoted\"",
            "a b",
            &"a".repeat(64),
        ] {
            assert!(validate_schema_ident(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn derives_database_name_from_postgres_url() {
        assert_eq!(
            derive_db_name_from_url("postgres://meshharbor:pw@127.0.0.1:5432/meshharbor"),
            "meshharbor"
        );
        assert_eq!(
            derive_db_name_from_url("postgresql://u:p@host:5432/prod_db?sslmode=require"),
            "prod_db"
        );
        assert_eq!(
            derive_db_name_from_url("postgres://u:p@host:5432"),
            "meshharbor"
        );
    }

    #[test]
    fn external_containment_migration_guards_historical_backfill_once_via_schema_migrations() {
        let sql = EXTERNAL_CONTAINMENT_MIGRATION_SQL;
        let create_table_pos = sql
            .find("CREATE TABLE IF NOT EXISTS schema_migrations")
            .expect("0002 must create schema_migrations ledger table");
        let guard_pos = sql
            .find("IF NOT EXISTS (")
            .expect("0002 must wrap historical backfill in once-only IF NOT EXISTS guard");
        let first_update_pos = sql
            .find("UPDATE agents a")
            .expect("0002 must contain agent backfill UPDATE");
        let last_update_pos = sql
            .rfind("UPDATE agents a")
            .expect("0002 must contain sibling backfill UPDATE");
        let insert_marker_pos = sql
            .find("INSERT INTO schema_migrations (id)")
            .expect("0002 must atomically record backfill completion");
        let end_if_pos = sql
            .find("END IF;")
            .expect("0002 must close once-only IF NOT EXISTS block");
        assert!(create_table_pos < guard_pos);
        assert!(guard_pos < first_update_pos);
        assert!(first_update_pos < last_update_pos);
        assert!(last_update_pos < insert_marker_pos);
        assert!(insert_marker_pos < end_if_pos);
        assert!(sql.contains("'0002_external_containment_backfill'"));
    }
}
