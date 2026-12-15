// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Pure-Rust PostgreSQL 17 schema index & retention metadata and `pg_catalog` verification.
//!
//! FR-69: `crates/core/src/composition.rs` snapshots this plan (plus each mounted
//! module's `IndexSet`s) as plain data so module boundaries remain audited and
//! verifiable against PostgreSQL's live `pg_indexes` catalog at boot.

use std::collections::HashMap;

use serde::Serialize;
use tracing::info;

use crate::connection::{Database, DbError};

/// Canonical case-insensitive email identity persisted in `users.email_identity`.
///
/// Computed deterministically in Rust rather than relying on OS/ICU/musl database
/// collations so uniqueness behaves identically across Linux/musl, glibc, and macOS.
pub fn email_identity_canonical(email: &str) -> String {
    email.trim().to_lowercase()
}

/// Declarative PostgreSQL index specification used for composition snapshots and
/// startup `pg_catalog` verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SchemaIndexSpec {
    pub name: &'static str,
    pub columns: &'static [&'static str],
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unique: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial_where: Option<&'static str>,
    pub method: &'static str,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nulls_not_distinct: bool,
}

/// Declarative TTL retention rule executed by [`crate::retention::sweep_expired_once`].
///
/// - `ttl_secs == 0`: rows expire once `timestamp_column < NOW()` (e.g. `expires_at`, `valid_to`).
/// - `ttl_secs > 0`: rows expire once `timestamp_column < NOW() - ttl_secs` (e.g. audit/stats tables).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RetentionRule {
    pub table: &'static str,
    pub timestamp_column: &'static str,
    pub ttl_secs: u64,
}

/// Optional schema operation applied before verifying an [`IndexSet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IndexOp {
    /// Drop a named index if present (e.g. `uq_overlay_blocks_single_assigned` in multi-block mode).
    DropIndexIfPresent {
        index: &'static str,
        why: &'static str,
    },
    /// Ensure a named partial unique index exists (e.g. `uq_overlay_blocks_single_assigned` in single-block mode).
    EnsureUniquePartialIndex {
        name: &'static str,
        table: &'static str,
        columns: &'static str,
        predicate: &'static str,
        why: &'static str,
    },
}

/// One table's declared indexes, pre-ops, and optional TTL retention rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IndexSet {
    pub collection: &'static str,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pre_ops: Vec<IndexOp>,
    pub indexes: Vec<SchemaIndexSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention: Option<RetentionRule>,
}

/// Core schema plan, recorded in the FR-69 composition baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IndexPlan {
    pub multi_block: bool,
    pub sets: Vec<IndexSet>,
}

pub const fn btree_index(name: &'static str, columns: &'static [&'static str]) -> SchemaIndexSpec {
    SchemaIndexSpec {
        name,
        columns,
        unique: false,
        partial_where: None,
        method: "btree",
        nulls_not_distinct: false,
    }
}

pub const fn unique_index(name: &'static str, columns: &'static [&'static str]) -> SchemaIndexSpec {
    SchemaIndexSpec {
        name,
        columns,
        unique: true,
        partial_where: None,
        method: "btree",
        nulls_not_distinct: false,
    }
}

pub const fn unique_partial_index(
    name: &'static str,
    columns: &'static [&'static str],
    partial_where: &'static str,
) -> SchemaIndexSpec {
    SchemaIndexSpec {
        name,
        columns,
        unique: true,
        partial_where: Some(partial_where),
        method: "btree",
        nulls_not_distinct: false,
    }
}

pub const fn unique_nulls_not_distinct(
    name: &'static str,
    columns: &'static [&'static str],
) -> SchemaIndexSpec {
    SchemaIndexSpec {
        name,
        columns,
        unique: true,
        partial_where: None,
        method: "btree",
        nulls_not_distinct: true,
    }
}

pub const fn partial_index(
    name: &'static str,
    columns: &'static [&'static str],
    partial_where: &'static str,
) -> SchemaIndexSpec {
    SchemaIndexSpec {
        name,
        columns,
        unique: false,
        partial_where: Some(partial_where),
        method: "btree",
        nulls_not_distinct: false,
    }
}

pub const fn gin_index(name: &'static str, columns: &'static [&'static str]) -> SchemaIndexSpec {
    SchemaIndexSpec {
        name,
        columns,
        unique: false,
        partial_where: None,
        method: "gin",
        nulls_not_distinct: false,
    }
}

fn set(
    collection: &'static str,
    indexes: Vec<SchemaIndexSpec>,
    retention: Option<RetentionRule>,
) -> IndexSet {
    IndexSet {
        collection,
        pre_ops: Vec::new(),
        indexes,
        retention,
    }
}

const fn ttl(table: &'static str, timestamp_column: &'static str, ttl_secs: u64) -> Option<RetentionRule> {
    Some(RetentionRule {
        table,
        timestamp_column,
        ttl_secs,
    })
}

/// Core table index plan (FR-69: module-owned tables like `agents`, `remote_sessions`,
/// `overlay_blocks`, `overlay_nodes` are declared by their owning module crates).
pub fn index_plan(multi_block: bool) -> IndexPlan {
    let sets = vec![
        set(
            "tenants",
            vec![
                unique_index("uq_tenants_slug", &["slug"]),
                btree_index("idx_tenants_owner_id", &["owner_id"]),
            ],
            None,
        ),
        set(
            "users",
            vec![
                unique_index("uq_users_email", &["email"]),
                unique_index("uq_users_email_identity", &["email_identity"]),
                unique_index("uq_users_username", &["username"]),
                unique_partial_index(
                    "uq_users_pending_email_change_req_id",
                    &["pending_email_change_request_id"],
                    "pending_email_change_request_id IS NOT NULL",
                ),
                btree_index("idx_users_created_at", &["created_at"]),
                gin_index("idx_users_search_tsv", &["display_name", "username"]),
                gin_index("idx_users_oauth_providers", &["oauth_providers"]),
            ],
            None,
        ),
        set(
            "device_share_grants",
            vec![
                btree_index(
                    "idx_device_share_grants_recipient_device",
                    &["recipient_user_id", "device_id", "revoked_at", "expires_at"],
                ),
                btree_index(
                    "idx_device_share_grants_owner_created",
                    &["owner_user_id", "created_at DESC", "id DESC"],
                ),
                btree_index(
                    "idx_device_share_grants_recipient_created",
                    &["recipient_user_id", "created_at DESC", "id DESC"],
                ),
                btree_index("idx_device_share_grants_device", &["device_id"]),
            ],
            None,
        ),
        set(
            "tenant_members",
            vec![
                unique_index("uq_tenant_members_tenant_user", &["tenant_id", "user_id"]),
                btree_index("idx_tenant_members_user_id", &["user_id"]),
            ],
            None,
        ),
        set(
            "roles",
            vec![
                unique_index("uq_roles_tenant_name", &["tenant_id", "name"]),
                btree_index("idx_roles_tenant_position", &["tenant_id", "position"]),
            ],
            None,
        ),
        set(
            "invites",
            vec![
                unique_index("uq_invites_code", &["code"]),
                btree_index("idx_invites_tenant_status", &["tenant_id", "status"]),
            ],
            None,
        ),
        set(
            "background_tasks",
            vec![
                btree_index(
                    "idx_background_tasks_tenant_user_status",
                    &["tenant_id", "user_id", "status"],
                ),
                btree_index("idx_background_tasks_expires_at", &["expires_at"]),
            ],
            ttl("background_tasks", "expires_at", 0),
        ),
        set(
            "notifications",
            vec![
                btree_index(
                    "idx_notifications_user_read_created",
                    &["user_id", "is_read", "created_at DESC"],
                ),
                btree_index("idx_notifications_tenant_user", &["tenant_id", "user_id"]),
            ],
            None,
        ),
        set(
            "activation_codes",
            vec![
                btree_index("idx_activation_codes_user_id", &["user_id"]),
                btree_index("idx_activation_codes_token", &["token"]),
                btree_index("idx_activation_codes_valid_to", &["valid_to"]),
            ],
            ttl("activation_codes", "valid_to", 0),
        ),
        set(
            "used_tokens",
            vec![btree_index("idx_used_tokens_used_at", &["used_at"])],
            ttl("used_tokens", "used_at", 60 * 60),
        ),
        set(
            "native_user_sessions",
            vec![
                btree_index("idx_native_user_sessions_user_revoked", &["user_id", "revoked_at"]),
                btree_index("idx_native_user_sessions_expires_at", &["expires_at"]),
            ],
            ttl("native_user_sessions", "expires_at", 0),
        ),
        set(
            "native_handoff_tickets",
            vec![
                unique_index("uq_native_handoff_tickets_hash", &["ticket_hash"]),
                btree_index("idx_native_handoff_tickets_native_sid", &["native_sid"]),
                btree_index("idx_native_handoff_tickets_expires_at", &["expires_at"]),
            ],
            ttl("native_handoff_tickets", "expires_at", 0),
        ),
        set(
            "stats_relay",
            vec![
                btree_index("idx_stats_relay_region_ts", &["region", "ts"]),
                btree_index("idx_stats_relay_ts", &["ts"]),
            ],
            ttl("stats_relay", "ts", 7 * 24 * 60 * 60),
        ),
        set(
            "stats_usage",
            vec![
                btree_index("idx_stats_usage_tenant_meter_ts", &["tenant_id", "meter", "ts"]),
                btree_index("idx_stats_usage_ts", &["ts"]),
            ],
            ttl("stats_usage", "ts", 7 * 24 * 60 * 60),
        ),
        set(
            "stats_machine",
            vec![
                btree_index("idx_stats_machine_tenant_ts", &["tenant_id", "ts"]),
                btree_index("idx_stats_machine_tenant_agent_ts", &["tenant_id", "agent_id", "ts"]),
                btree_index("idx_stats_machine_ts", &["ts"]),
            ],
            ttl("stats_machine", "ts", 3 * 24 * 60 * 60),
        ),
        set(
            "ws_sessions",
            vec![
                btree_index("idx_ws_sessions_started_at_desc", &["started_at DESC"]),
                btree_index("idx_ws_sessions_tenant_started", &["tenant_id", "started_at DESC"]),
                btree_index("idx_ws_sessions_user_started", &["user_id", "started_at DESC"]),
                btree_index("idx_ws_sessions_ended_at", &["ended_at"]),
                btree_index("idx_ws_sessions_started_at", &["started_at"]),
            ],
            ttl("ws_sessions", "started_at", 90 * 24 * 60 * 60),
        ),
        set(
            "page_views",
            vec![
                btree_index("idx_page_views_ts_desc", &["ts DESC"]),
                btree_index("idx_page_views_tenant_ts", &["tenant_id", "ts DESC"]),
                btree_index("idx_page_views_path_ts", &["path", "ts DESC"]),
                btree_index("idx_page_views_ts", &["ts"]),
            ],
            ttl("page_views", "ts", 90 * 24 * 60 * 60),
        ),
        set(
            "stats_mesh",
            vec![
                btree_index("idx_stats_mesh_tenant_ts", &["tenant_id", "ts DESC"]),
                btree_index("idx_stats_mesh_ts", &["ts"]),
            ],
            ttl("stats_mesh", "ts", 7 * 24 * 60 * 60),
        ),
        set(
            "stats_events",
            vec![
                btree_index("idx_stats_events_tenant_agent_ts", &["tenant_id", "agent_id", "ts ASC"]),
                btree_index("idx_stats_events_ts", &["ts"]),
            ],
            ttl("stats_events", "ts", 730 * 24 * 60 * 60),
        ),
        set(
            "stats_usage_1h",
            vec![
                btree_index("idx_stats_usage_1h_tenant_ts", &["tenant_id", "ts"]),
                btree_index("idx_stats_usage_1h_tenant_meter_ts", &["tenant_id", "meter", "ts"]),
                btree_index("idx_stats_usage_1h_ts", &["ts"]),
            ],
            ttl("stats_usage_1h", "ts", 90 * 24 * 60 * 60),
        ),
        set(
            "stats_relay_1h",
            vec![
                btree_index("idx_stats_relay_1h_region_ts", &["region", "ts"]),
                btree_index("idx_stats_relay_1h_ts", &["ts"]),
            ],
            ttl("stats_relay_1h", "ts", 90 * 24 * 60 * 60),
        ),
        set(
            "stats_machine_1h",
            vec![
                btree_index("idx_stats_machine_1h_tenant_ts", &["tenant_id", "ts"]),
                btree_index("idx_stats_machine_1h_tenant_agent_ts", &["tenant_id", "agent_id", "ts"]),
                btree_index("idx_stats_machine_1h_ts", &["ts"]),
            ],
            ttl("stats_machine_1h", "ts", 90 * 24 * 60 * 60),
        ),
        set(
            "stats_usage_1d",
            vec![
                btree_index("idx_stats_usage_1d_tenant_ts", &["tenant_id", "ts"]),
                btree_index("idx_stats_usage_1d_tenant_meter_ts", &["tenant_id", "meter", "ts"]),
                btree_index("idx_stats_usage_1d_ts", &["ts"]),
            ],
            ttl("stats_usage_1d", "ts", 730 * 24 * 60 * 60),
        ),
        set(
            "stats_relay_1d",
            vec![
                btree_index("idx_stats_relay_1d_region_ts", &["region", "ts"]),
                btree_index("idx_stats_relay_1d_ts", &["ts"]),
            ],
            ttl("stats_relay_1d", "ts", 730 * 24 * 60 * 60),
        ),
        set(
            "stats_machine_1d",
            vec![
                btree_index("idx_stats_machine_1d_tenant_ts", &["tenant_id", "ts"]),
                btree_index("idx_stats_machine_1d_tenant_agent_ts", &["tenant_id", "agent_id", "ts"]),
                btree_index("idx_stats_machine_1d_ts", &["ts"]),
            ],
            ttl("stats_machine_1d", "ts", 730 * 24 * 60 * 60),
        ),
        set(
            "vpn_user_grants",
            vec![unique_index("uq_vpn_user_grants_tenant_user", &["tenant_id", "user_id"])],
            None,
        ),
        set(
            "vpn_transit_policies",
            vec![
                unique_nulls_not_distinct(
                    "uq_vpn_transit_policies_target",
                    &["tenant_id", "target_exit_node_id", "target_user_id"],
                ),
                btree_index("idx_vpn_transit_policies_tenant_id", &["tenant_id"]),
            ],
            None,
        ),
        set(
            "vpn_user_profiles",
            vec![unique_index("uq_vpn_user_profiles_tenant_user", &["tenant_id", "user_id"])],
            None,
        ),
        set(
            "vpn_gateway_configs",
            vec![
                unique_index("uq_vpn_gateway_configs_tenant_agent", &["tenant_id", "agent_id"]),
                btree_index(
                    "idx_vpn_gateway_configs_tenant_entitlement",
                    &["tenant_id", "entitlement_user_id"],
                ),
            ],
            None,
        ),
    ];

    IndexPlan { multi_block, sets }
}

/// Configure the single-vs-multi-block `overlay_blocks` uniqueness guard and
/// verify all core indexes exist and are valid in PostgreSQL's `pg_catalog`.
///
/// Callers must invoke [`Database::run_migrations`] prior to calling this
/// function so migrations are not replayed twice during startup.
pub async fn ensure_indexes(db: &Database, multi_block: bool) -> Result<(), DbError> {
    db.ensure_multi_block_index(multi_block).await?;
    verify_index_sets(db, &index_plan(multi_block).sets).await?;
    info!(multi_block, "All core PostgreSQL indexes verified");
    Ok(())
}

/// Apply any module [`IndexOp`]s (e.g. toggling `uq_overlay_blocks_single_assigned`)
/// under the schema-scoped migration advisory lock and verify every declared
/// [`SchemaIndexSpec`] exists and is valid in PostgreSQL's `pg_catalog`.
pub async fn apply_index_sets(db: &Database, sets: &[IndexSet]) -> Result<(), DbError> {
    let has_pre_ops = sets.iter().any(|entry| !entry.pre_ops.is_empty());
    if has_pre_ops {
        let (mut conn, lock_key) = db.acquire_migration_conn().await?;
        let mut op_res: Result<(), DbError> = Ok(());
        'ops: for entry in sets {
            for op in &entry.pre_ops {
                if let Err(e) = apply_op(&mut conn, entry.collection, op).await {
                    op_res = Err(e);
                    break 'ops;
                }
            }
        }
        Database::release_migration_conn(conn, &lock_key).await;
        op_res?;
    }
    verify_index_sets(db, sets).await
}

async fn apply_op(
    conn: &mut sqlx::pool::PoolConnection<sqlx::Postgres>,
    table: &str,
    op: &IndexOp,
) -> Result<(), DbError> {
    match op {
        IndexOp::DropIndexIfPresent { index, why } => {
            let sql = format!("DROP INDEX IF EXISTS {index}");
            sqlx::query(&sql).execute(&mut **conn).await?;
            info!("{table}: {why}");
            Ok(())
        }
        IndexOp::EnsureUniquePartialIndex {
            name,
            table: target_table,
            columns,
            predicate,
            why,
        } => {
            let sql = format!(
                "CREATE UNIQUE INDEX IF NOT EXISTS {name} ON {target_table} ({columns}) WHERE {predicate}"
            );
            sqlx::query(&sql).execute(&mut **conn).await?;
            info!("{table}: {why}");
            Ok(())
        }
    }
}

/// Verify via `pg_index` + `pg_class` + `pg_namespace` (scoped strictly to
/// `current_schema()`) that every table and named index in `sets` exists,
/// is valid (`indisvalid = TRUE`) and ready (`indisready = TRUE`), and
/// enforces uniqueness whenever `spec.unique` is true.
pub async fn verify_index_sets(db: &Database, sets: &[IndexSet]) -> Result<(), DbError> {
    let rows: Vec<(String, String, bool, bool, bool)> = sqlx::query_as(
        "SELECT \
             tbl.relname::text AS tablename, \
             idx.relname::text AS indexname, \
             ix.indisvalid, \
             ix.indisready, \
             ix.indisunique \
         FROM pg_index ix \
         JOIN pg_class idx ON idx.oid = ix.indexrelid \
         JOIN pg_class tbl ON tbl.oid = ix.indrelid \
         JOIN pg_namespace ns ON ns.oid = tbl.relnamespace \
         WHERE ns.nspname = current_schema()",
    )
    .fetch_all(db.pool())
    .await?;

    let existing: HashMap<(String, String), (bool, bool, bool)> = rows
        .into_iter()
        .map(|(tbl, idx, valid, ready, unique)| ((tbl, idx), (valid, ready, unique)))
        .collect();
    let mut problems = Vec::new();

    for entry in sets {
        for spec in &entry.indexes {
            match existing.get(&(entry.collection.to_string(), spec.name.to_string())) {
                None => problems.push(format!("{}.{} (missing)", entry.collection, spec.name)),
                Some(&(valid, ready, is_unique)) => {
                    if !valid || !ready {
                        problems.push(format!(
                            "{}.{} (invalid: indisvalid={valid}, indisready={ready})",
                            entry.collection, spec.name
                        ));
                    } else if spec.unique && !is_unique {
                        problems.push(format!(
                            "{}.{} (expected UNIQUE index)",
                            entry.collection, spec.name
                        ));
                    }
                }
            }
        }
    }

    if !problems.is_empty() {
        return Err(DbError::SchemaVerification(format!(
            "PostgreSQL index verification failed in current_schema(): {}",
            problems.join(", ")
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_identity_canonical_trims_and_lowercases() {
        assert_eq!(email_identity_canonical(" Alice@Example.COM "), "alice@example.com");
        assert_eq!(email_identity_canonical("bob@corp.test"), "bob@corp.test");
    }

    #[test]
    fn core_index_plan_is_plain_data_and_independent_of_multi_block() {
        let single = index_plan(false);
        let multi = index_plan(true);
        assert_eq!(single.sets, multi.sets);
        assert!(single.sets.iter().all(|s| s.collection != "overlay_blocks"));
        assert!(!single.multi_block);
        assert!(multi.multi_block);

        let val = serde_json::to_value(&single).expect("serialize IndexPlan");
        assert_eq!(val["multi_block"], false);
        assert!(val["sets"].as_array().is_some_and(|a| !a.is_empty()));
    }
}
