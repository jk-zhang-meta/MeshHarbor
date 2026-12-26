// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use meshharbor_db::{
    Database,
    models::{
        BillingInfo, IntegrationSettings, NotificationLevel, Plan, RcFeaturePolicy, Role, Tenant,
        TenantMember, TenantSettings, role,
    },
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::{ObjectId, now_ms_truncated};

use super::base::{DaoError, DaoResult, PgDaoHelpers, map_pg_err};
use super::role::{ROLE_COLUMNS, row_to_role};

const TENANT_COLUMNS: &str = "id, name, slug, description, icon, owner_id, security_rev, plan, \
    features, settings, billing, integrations, is_archived, created_at, updated_at, deleted_at";

const TENANT_COLUMNS_QUALIFIED: &str = "t.id, t.name, t.slug, t.description, t.icon, t.owner_id, \
    t.security_rev, t.plan, t.features, t.settings, t.billing, t.integrations, t.is_archived, \
    t.created_at, t.updated_at, t.deleted_at";

const MEMBER_COLUMNS: &str = "id, tenant_id, user_id, security_rev, nickname, role_ids, \
    joined_at, is_pending, is_muted, notification_override, invited_by, last_seen_at, \
    created_at, updated_at";

const SECURITY_REV_BUMP_EXPR: &str = "CASE \
    WHEN security_rev IS NULL THEN 1 \
    WHEN security_rev <= 0 OR security_rev >= 9223372036854775807 THEN security_rev \
    ELSE security_rev + 1 \
END";

fn row_to_tenant(row: &PgRow) -> DaoResult<Tenant> {
    let raw_plan: String = row.try_get("plan").map_err(map_pg_err)?;
    let plan: Plan = serde_json::from_value(serde_json::Value::String(raw_plan))?;
    let features_val: serde_json::Value = row.try_get("features").map_err(map_pg_err)?;
    let settings_val: serde_json::Value = row.try_get("settings").map_err(map_pg_err)?;
    let billing_val: serde_json::Value = row.try_get("billing").map_err(map_pg_err)?;
    let billing: Option<BillingInfo> = match billing_val {
        serde_json::Value::Null => None,
        serde_json::Value::Object(ref map) if map.is_empty() => None,
        other => Some(PgDaoHelpers::from_jsonb(other)?),
    };
    let integrations_val: Option<serde_json::Value> =
        row.try_get("integrations").map_err(map_pg_err)?;
    let integrations: Option<IntegrationSettings> =
        PgDaoHelpers::from_opt_jsonb(integrations_val)?;

    Ok(Tenant {
        id: Some(row.try_get("id").map_err(map_pg_err)?),
        name: row.try_get("name").map_err(map_pg_err)?,
        slug: row.try_get("slug").map_err(map_pg_err)?,
        description: row.try_get("description").map_err(map_pg_err)?,
        icon: row.try_get("icon").map_err(map_pg_err)?,
        owner_id: row.try_get("owner_id").map_err(map_pg_err)?,
        security_rev: row.try_get("security_rev").map_err(map_pg_err)?,
        plan,
        features: PgDaoHelpers::from_jsonb(features_val)?,
        settings: PgDaoHelpers::from_jsonb(settings_val)?,
        billing,
        integrations,
        is_archived: row.try_get("is_archived").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
        deleted_at: row.try_get("deleted_at").map_err(map_pg_err)?,
    })
}

fn row_to_member(row: &PgRow) -> DaoResult<TenantMember> {
    let raw_override: Option<String> = row.try_get("notification_override").map_err(map_pg_err)?;
    let notification_override: Option<NotificationLevel> = raw_override
        .map(|s| serde_json::from_value(serde_json::Value::String(s)))
        .transpose()?;

    Ok(TenantMember {
        id: Some(row.try_get("id").map_err(map_pg_err)?),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        user_id: row.try_get("user_id").map_err(map_pg_err)?,
        security_rev: row.try_get("security_rev").map_err(map_pg_err)?,
        nickname: row.try_get("nickname").map_err(map_pg_err)?,
        role_ids: row.try_get("role_ids").map_err(map_pg_err)?,
        joined_at: row.try_get("joined_at").map_err(map_pg_err)?,
        is_pending: row.try_get("is_pending").map_err(map_pg_err)?,
        is_muted: row.try_get("is_muted").map_err(map_pg_err)?,
        notification_override,
        invited_by: row.try_get("invited_by").map_err(map_pg_err)?,
        last_seen_at: row.try_get("last_seen_at").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

/// Exclusive writer boundary for the `tenants` table (preserving `tenant_writer_boundary`
/// discipline), plus tenant membership, managed-role seeding, and startup role reconciliation.
#[derive(Clone)]
pub struct TenantDao {
    db: Database,
}

/// One `(role name, stored mask)` group [`TenantDao::reconcile_managed_roles`]
/// decided about. Returned rather than merely logged so the caller can report
/// what actually changed, and so the arithmetic is assertable without a
/// database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleReconcileGroup {
    pub name: String,
    pub stored: u64,
    /// The definition's mask, or `stored` for a managed row the table does
    /// not own (nothing is owed, and nothing is written).
    pub target: u64,
    /// `stored | target` — what the rows were set to. Equal to `stored` when
    /// nothing was owed.
    pub reconciled: u64,
    pub rows: u64,
}

impl RoleReconcileGroup {
    /// The bits this group gained. Zero for a group already at its
    /// definition, which is what every group reads on a second run.
    pub fn gained(&self) -> u64 {
        self.reconciled & !self.stored
    }
}

impl TenantDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn find_by_id(&self, id: ObjectId) -> DaoResult<Tenant> {
        let sql = format!("SELECT {TENANT_COLUMNS} FROM tenants WHERE id = $1");
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_tenant(&row)
    }

    pub async fn find_by_ids(&self, ids: &[ObjectId]) -> DaoResult<Vec<Tenant>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = format!("SELECT {TENANT_COLUMNS} FROM tenants WHERE id = ANY($1)");
        let rows = sqlx::query(&sql)
            .bind(ids)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_tenant).collect()
    }

    /// Atomically patch a single boolean key inside `tenants.settings` JSONB and
    /// bump `security_rev` (initializing NULL -> 1, leaving invalid/exhausted
    /// sentinels untouched so management remains operational while native
    /// authority stays denied).
    async fn update_security_setting_bool(
        &self,
        tenant_id: ObjectId,
        key: &'static str,
        value: bool,
    ) -> DaoResult<Tenant> {
        let now = now_ms_truncated();
        let sql = format!(
            "UPDATE tenants \
             SET settings = jsonb_set(\
                     COALESCE(settings, '{{}}'::jsonb), \
                     ARRAY[$1::text], \
                     to_jsonb($2::boolean), \
                     true\
                 ), \
                 security_rev = {SECURITY_REV_BUMP_EXPR}, \
                 updated_at = $3 \
             WHERE id = $4 \
             RETURNING {TENANT_COLUMNS}"
        );
        let row = sqlx::query(&sql)
            .bind(key)
            .bind(value)
            .bind(now)
            .bind(tenant_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_tenant(&row)
    }

    /// Phase 2 MagicDNS — set the tenant's overlay DNS domain + upstream
    /// nameservers (`None` domain disables MagicDNS). Patches only those two
    /// keys in `settings` JSONB and intentionally does not bump `security_rev`.
    pub async fn set_magic_dns(
        &self,
        tenant_id: ObjectId,
        domain: Option<String>,
        nameservers: Vec<String>,
    ) -> DaoResult<Tenant> {
        let now = now_ms_truncated();
        let patch = serde_json::json!({
            "magic_dns_domain": domain,
            "magic_dns_nameservers": nameservers,
        });
        let sql = format!(
            "UPDATE tenants \
             SET settings = COALESCE(settings, '{{}}'::jsonb) || $1::jsonb, \
                 updated_at = $2 \
             WHERE id = $3 \
             RETURNING {TENANT_COLUMNS}"
        );
        let row = sqlx::query(&sql)
            .bind(patch)
            .bind(now)
            .bind(tenant_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_tenant(&row)
    }

    /// Archive (or restore) an organization.
    pub async fn set_archived(&self, tenant_id: ObjectId, archived: bool) -> DaoResult<Tenant> {
        let now = now_ms_truncated();
        let sql = format!(
            "UPDATE tenants \
             SET is_archived = $1, \
                 security_rev = {SECURITY_REV_BUMP_EXPR}, \
                 updated_at = $2 \
             WHERE id = $3 \
             RETURNING {TENANT_COLUMNS}"
        );
        let row = sqlx::query(&sql)
            .bind(archived)
            .bind(now)
            .bind(tenant_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_tenant(&row)
    }

    /// Fleet RPC gate 1 — the org-wide kill-switch.
    pub async fn set_remote_exec_enabled(
        &self,
        tenant_id: ObjectId,
        enabled: bool,
    ) -> DaoResult<Tenant> {
        self.update_security_setting_bool(tenant_id, "remote_exec_enabled", enabled)
            .await
    }

    /// FR-94 — refuse Windows commands that could not run as SYSTEM.
    pub async fn set_exec_require_system(
        &self,
        tenant_id: ObjectId,
        required: bool,
    ) -> DaoResult<Tenant> {
        self.update_security_setting_bool(tenant_id, "exec_require_system", required)
            .await
    }

    /// FR-92 — the org's keep-busy settings: the DENY (`false` = allowed) and
    /// default pattern. Each field is written only when `Some(...)`: `None`
    /// leaves the stored value alone; `Some(None)` writes explicit JSON `null`
    /// to clear back to the product default. Intentionally does NOT bump
    /// `security_rev`.
    pub async fn set_keep_busy_settings(
        &self,
        tenant_id: ObjectId,
        denied: Option<bool>,
        default_pattern: Option<Option<String>>,
    ) -> DaoResult<Tenant> {
        let now = now_ms_truncated();
        let mut patch = serde_json::Map::new();
        if let Some(d) = denied {
            patch.insert("keep_busy_denied".to_string(), serde_json::Value::Bool(d));
        }
        if let Some(pattern) = default_pattern {
            patch.insert(
                "keep_busy_default_pattern".to_string(),
                match pattern {
                    Some(p) => serde_json::Value::String(p),
                    None => serde_json::Value::Null,
                },
            );
        }
        let sql = format!(
            "UPDATE tenants \
             SET settings = COALESCE(settings, '{{}}'::jsonb) || $1::jsonb, \
                 updated_at = $2 \
             WHERE id = $3 \
             RETURNING {TENANT_COLUMNS}"
        );
        let row = sqlx::query(&sql)
            .bind(serde_json::Value::Object(patch))
            .bind(now)
            .bind(tenant_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_tenant(&row)
    }

    /// FR-101 P4b — set or clear the org's remote-desktop session limits with
    /// strict 3-state partial JSONB semantics:
    /// - `None`: keep existing key untouched
    /// - `Some(None)`: remove key via `#-` (never writing `null`)
    /// - `Some(Some(secs))`: set key via nested `jsonb_set(COALESCE(settings->'rc_limits', '{}'::jsonb), ...)`
    /// Bumps `security_rev` atomically in the same `UPDATE`.
    pub async fn set_rc_session_limits(
        &self,
        tenant_id: ObjectId,
        max_secs: Option<Option<u32>>,
        idle_secs: Option<Option<u32>>,
    ) -> DaoResult<Tenant> {
        let now = now_ms_truncated();
        let mut bound_secs: Vec<i64> = Vec::new();
        let has_set = matches!(max_secs, Some(Some(_))) || matches!(idle_secs, Some(Some(_)));

        let settings_expr = if !has_set {
            let mut expr = "COALESCE(settings, '{}'::jsonb)".to_string();
            if matches!(max_secs, Some(None)) {
                expr.push_str(" #- '{rc_limits,max_secs}'");
            }
            if matches!(idle_secs, Some(None)) {
                expr.push_str(" #- '{rc_limits,idle_secs}'");
            }
            expr
        } else {
            let mut rc_expr = "COALESCE(\
                CASE WHEN jsonb_typeof(settings->'rc_limits') = 'object' \
                     THEN settings->'rc_limits' END, \
                '{}'::jsonb\
            )"
            .to_string();
            for (key, value) in [("max_secs", max_secs), ("idle_secs", idle_secs)] {
                match value {
                    Some(Some(secs)) => {
                        bound_secs.push(i64::from(secs));
                        let param_idx = 2 + bound_secs.len();
                        rc_expr = format!(
                            "jsonb_set({rc_expr}, '{{{key}}}', to_jsonb(${param_idx}::bigint), true)"
                        );
                    }
                    Some(None) => {
                        rc_expr = format!("({rc_expr}) #- '{{{key}}}'");
                    }
                    None => {}
                }
            }
            format!("jsonb_set(COALESCE(settings, '{{}}'::jsonb), '{{rc_limits}}', {rc_expr}, true)")
        };

        let sql = format!(
            "UPDATE tenants \
             SET settings = {settings_expr}, \
                 security_rev = {SECURITY_REV_BUMP_EXPR}, \
                 updated_at = $1 \
             WHERE id = $2 \
             RETURNING {TENANT_COLUMNS}"
        );
        let mut q = sqlx::query(&sql).bind(now).bind(tenant_id);
        for secs in bound_secs {
            q = q.bind(secs);
        }
        let row = q
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_tenant(&row)
    }

    /// FR-101 P2 — patch individual `settings.rc_session` feature keys inside
    /// SQL without clobbering concurrent fields, bumping `security_rev`.
    pub async fn set_rc_session_policy(
        &self,
        tenant_id: ObjectId,
        clipboard: Option<RcFeaturePolicy>,
        files: Option<RcFeaturePolicy>,
        audio: Option<RcFeaturePolicy>,
    ) -> DaoResult<Tenant> {
        let now = now_ms_truncated();
        let mut patch = serde_json::Map::new();
        for (field, value) in [("clipboard", clipboard), ("files", files), ("audio", audio)] {
            if let Some(v) = value {
                patch.insert(field.to_string(), serde_json::to_value(v)?);
            }
        }
        let sql = format!(
            "UPDATE tenants \
             SET settings = jsonb_set(\
                     COALESCE(settings, '{{}}'::jsonb), \
                     '{{rc_session}}', \
                     COALESCE(\
                         CASE WHEN jsonb_typeof(settings->'rc_session') = 'object' \
                              THEN settings->'rc_session' END, \
                         '{{}}'::jsonb\
                     ) || $1::jsonb, \
                     true\
                 ), \
                 security_rev = {SECURITY_REV_BUMP_EXPR}, \
                 updated_at = $2 \
             WHERE id = $3 \
             RETURNING {TENANT_COLUMNS}"
        );
        let row = sqlx::query(&sql)
            .bind(serde_json::Value::Object(patch))
            .bind(now)
            .bind(tenant_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_tenant(&row)
    }

    /// MeshHarbor SSH's org kill-switch (gate 1).
    pub async fn set_remote_ssh_enabled(
        &self,
        tenant_id: ObjectId,
        enabled: bool,
    ) -> DaoResult<Tenant> {
        self.update_security_setting_bool(tenant_id, "remote_ssh_enabled", enabled)
            .await
    }

    /// FR-51 — the ephemeral-key org switch (gate 1 of the key path).
    pub async fn set_ephemeral_keys_enabled(
        &self,
        tenant_id: ObjectId,
        enabled: bool,
    ) -> DaoResult<Tenant> {
        self.update_security_setting_bool(tenant_id, "ephemeral_keys_enabled", enabled)
            .await
    }

    /// Change the tenant-wide external remote-control gate.
    pub async fn set_external_rc_enabled(
        &self,
        tenant_id: ObjectId,
        enabled: bool,
    ) -> DaoResult<Tenant> {
        self.update_security_setting_bool(tenant_id, "external_rc_enabled", enabled)
            .await
    }

    /// Create a tenant, seed its managed roles, and add `owner_id` as an owner
    /// member inside an existing transaction (preserves `TenantDao` as the single
    /// writer boundary for the `tenants` table while supporting atomic account
    /// provisioning).
    pub async fn create_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        name: String,
        slug: String,
        owner_id: ObjectId,
    ) -> DaoResult<Tenant> {
        let tenant_id = ObjectId::new();
        let now = now_ms_truncated();
        let settings_json = PgDaoHelpers::to_jsonb(&TenantSettings::default())?;

        let insert_tenant_sql = format!(
            "INSERT INTO tenants ({TENANT_COLUMNS}) \
             VALUES (\
                 $1, $2, $3, NULL, NULL, $4, 1, 'free', '[]'::jsonb, $5, \
                 '{{}}'::jsonb, NULL, FALSE, $6, $6, NULL\
             ) RETURNING {TENANT_COLUMNS}"
        );
        let tenant_row = sqlx::query(&insert_tenant_sql)
            .bind(tenant_id)
            .bind(&name)
            .bind(&slug)
            .bind(owner_id)
            .bind(settings_json)
            .bind(now)
            .fetch_one(&mut **tx)
            .await
            .map_err(map_pg_err)?;

        // Seed system-managed roles from MANAGED_ROLES (FR-82 single source of truth).
        let mut owner_role_id: Option<ObjectId> = None;
        let insert_role_sql = format!(
            "INSERT INTO roles ({ROLE_COLUMNS}) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, TRUE, $9, $10, $11, $11)"
        );
        for def in role::MANAGED_ROLES {
            let role_id = ObjectId::new();
            if def.name == "owner" {
                owner_role_id = Some(role_id);
            }
            sqlx::query(&insert_role_sql)
                .bind(role_id)
                .bind(tenant_id)
                .bind(def.name)
                .bind(def.description)
                .bind(def.color.map(|c| c as i32))
                .bind(def.position as i32)
                .bind(def.permissions as i64)
                .bind(def.is_default)
                .bind(def.is_mentionable)
                .bind(def.is_hoisted)
                .bind(now)
                .execute(&mut **tx)
                .await
                .map_err(map_pg_err)?;
        }

        let owner_role_id = owner_role_id.ok_or(DaoError::NotFound)?;
        let owner_role_ids = vec![owner_role_id];
        let member_id = ObjectId::new();
        let insert_member_sql = format!(
            "INSERT INTO tenant_members ({MEMBER_COLUMNS}) \
             VALUES ($1, $2, $3, 1, NULL, $4, $5, FALSE, FALSE, NULL, NULL, NULL, $5, $5)"
        );
        sqlx::query(&insert_member_sql)
            .bind(member_id)
            .bind(tenant_id)
            .bind(owner_id)
            .bind(&owner_role_ids)
            .bind(now)
            .execute(&mut **tx)
            .await
            .map_err(map_pg_err)?;

        row_to_tenant(&tenant_row)
    }

    /// Ensure `owner_id` owns at least one active (non-deleted, non-archived)
    /// personal tenant inside an existing transaction; membership in someone
    /// else's organization does not satisfy this requirement.
    pub async fn ensure_owned_active_tenant_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        owner_id: ObjectId,
        fallback_name: String,
        fallback_slug: String,
    ) -> DaoResult<ObjectId> {
        let existing: Option<ObjectId> = sqlx::query_scalar(
            "SELECT id FROM tenants \
             WHERE owner_id = $1 AND deleted_at IS NULL AND NOT is_archived \
             ORDER BY created_at ASC LIMIT 1",
        )
        .bind(owner_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_pg_err)?;
        if let Some(tid) = existing {
            return Ok(tid);
        }
        let created = self
            .create_in_tx(tx, fallback_name, fallback_slug, owner_id)
            .await?;
        created.id.ok_or(DaoError::NotFound)
    }

    pub async fn create(
        &self,
        name: String,
        slug: String,
        owner_id: ObjectId,
    ) -> DaoResult<Tenant> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let tenant = self.create_in_tx(&mut tx, name, slug, owner_id).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(tenant)
    }

    pub async fn get_role_by_name(&self, tenant_id: ObjectId, name: &str) -> DaoResult<Role> {
        let sql = format!("SELECT {ROLE_COLUMNS} FROM roles WHERE tenant_id = $1 AND name = $2");
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(name)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_role(&row)
    }

    /// Bring every system-managed role in EVERY tenant up to its definition
    /// in `MANAGED_ROLES` (FR-82).
    ///
    /// Additive (`permissions = permissions | definition`), grouped by
    /// `(name, permissions)`, and idempotent on subsequent runs. Records each
    /// changed stratum in `role_reconcile_audit` (best-effort).
    pub async fn reconcile_managed_roles(&self) -> DaoResult<Vec<RoleReconcileGroup>> {
        let rows = sqlx::query(
            "SELECT name, permissions, COUNT(*)::BIGINT AS rows \
             FROM roles \
             WHERE is_managed = TRUE \
             GROUP BY name, permissions",
        )
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let mut strata: Vec<(String, u64, u64)> = Vec::with_capacity(rows.len());
        for row in rows {
            let name: String = row.try_get("name").map_err(map_pg_err)?;
            let stored: i64 = row.try_get("permissions").map_err(map_pg_err)?;
            let count: i64 = row.try_get("rows").map_err(map_pg_err)?;
            strata.push((name, stored.max(0) as u64, count.max(0) as u64));
        }

        let mut groups = Vec::with_capacity(strata.len());
        for (name, stored, row_count) in strata {
            let Some(def) = role::ManagedRole::by_name(&name) else {
                // Not ours to define. Report it; do not touch it.
                groups.push(RoleReconcileGroup {
                    name,
                    stored,
                    target: stored,
                    reconciled: stored,
                    rows: row_count,
                });
                continue;
            };

            let reconciled = stored | def.permissions;
            if reconciled != stored {
                let now = now_ms_truncated();
                sqlx::query(
                    "UPDATE roles \
                     SET permissions = permissions | $1, \
                         updated_at = $2 \
                     WHERE is_managed = TRUE \
                       AND name = $3 \
                       AND permissions = $4",
                )
                .bind(def.permissions as i64)
                .bind(now)
                .bind(&name)
                .bind(stored as i64)
                .execute(self.db.pool())
                .await
                .map_err(map_pg_err)?;

                let gained = reconciled & !stored;
                let gained_names = role::permissions::names(gained);
                let audit_id = ObjectId::new();
                if let Err(e) = sqlx::query(
                    "INSERT INTO role_reconcile_audit \
                         (id, at, version, role, rows, stored, granted, gained, gained_names) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                )
                .bind(audit_id)
                .bind(now)
                .bind(env!("CARGO_PKG_VERSION"))
                .bind(&name)
                .bind(row_count as i64)
                .bind(stored as i64)
                .bind(reconciled as i64)
                .bind(gained as i64)
                .bind(&gained_names)
                .execute(self.db.pool())
                .await
                .map_err(map_pg_err)
                {
                    tracing::warn!(
                        role = %name,
                        error = %e,
                        "managed-role reconcile: the roles were updated but the audit row \
                         could not be written — the grant is applied and unrecorded"
                    );
                }
            }
            groups.push(RoleReconcileGroup {
                name,
                stored,
                target: def.permissions,
                reconciled,
                rows: row_count,
            });
        }

        groups.sort_by(|a, b| a.name.cmp(&b.name).then(a.stored.cmp(&b.stored)));
        Ok(groups)
    }

    pub async fn add_member(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
        role_ids: Vec<ObjectId>,
        invited_by: Option<ObjectId>,
    ) -> DaoResult<TenantMember> {
        let id = ObjectId::new();
        let now = now_ms_truncated();
        let sql = format!(
            "INSERT INTO tenant_members ({MEMBER_COLUMNS}) \
             VALUES ($1, $2, $3, 1, NULL, $4, $5, FALSE, FALSE, NULL, $6, NULL, $5, $5) \
             RETURNING {MEMBER_COLUMNS}"
        );
        let row = sqlx::query(&sql)
            .bind(id)
            .bind(tenant_id)
            .bind(user_id)
            .bind(&role_ids)
            .bind(now)
            .bind(invited_by)
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row_to_member(&row)
    }

    pub async fn find_member(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
    ) -> DaoResult<Option<TenantMember>> {
        let sql = format!(
            "SELECT {MEMBER_COLUMNS} FROM tenant_members WHERE tenant_id = $1 AND user_id = $2"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(user_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_member).transpose()
    }

    pub async fn list_members(&self, tenant_id: ObjectId) -> DaoResult<Vec<TenantMember>> {
        let sql = format!(
            "SELECT {MEMBER_COLUMNS} FROM tenant_members \
             WHERE tenant_id = $1 ORDER BY joined_at ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_member).collect()
    }

    pub async fn find_by_slug(&self, slug: &str) -> DaoResult<Tenant> {
        let sql = format!(
            "SELECT {TENANT_COLUMNS} FROM tenants WHERE slug = $1 AND deleted_at IS NULL"
        );
        let row = sqlx::query(&sql)
            .bind(slug)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_tenant(&row)
    }

    pub async fn find_user_tenants(&self, user_id: ObjectId) -> DaoResult<Vec<Tenant>> {
        let sql = format!(
            "SELECT {TENANT_COLUMNS_QUALIFIED} \
             FROM tenants t \
             INNER JOIN tenant_members m ON m.tenant_id = t.id \
             WHERE m.user_id = $1 AND t.deleted_at IS NULL \
             ORDER BY t.name ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(user_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_tenant).collect()
    }

    /// FR-32 — members in the tenant, for the plan `max_members` gate.
    pub async fn count_members(&self, tenant_id: ObjectId) -> DaoResult<u64> {
        let row = sqlx::query(
            "SELECT COUNT(*)::BIGINT AS total FROM tenant_members WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(row
            .try_get::<i64, _>("total")
            .map_err(map_pg_err)?
            .max(0) as u64)
    }

    pub async fn is_member(&self, tenant_id: ObjectId, user_id: ObjectId) -> DaoResult<bool> {
        let row = sqlx::query(
            "SELECT EXISTS(\
                 SELECT 1 FROM tenant_members WHERE tenant_id = $1 AND user_id = $2\
             ) AS present",
        )
        .bind(tenant_id)
        .bind(user_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        row.try_get("present").map_err(map_pg_err)
    }

    /// FR-11: drop a user's membership row (hard delete).
    pub async fn remove_member(&self, tenant_id: ObjectId, user_id: ObjectId) -> DaoResult<bool> {
        let res =
            sqlx::query("DELETE FROM tenant_members WHERE tenant_id = $1 AND user_id = $2")
                .bind(tenant_id)
                .bind(user_id)
                .execute(self.db.pool())
                .await
                .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn assign_role(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
        role_id: ObjectId,
    ) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let sql = format!(
            "UPDATE tenant_members \
             SET role_ids = CASE \
                     WHEN $1 = ANY(role_ids) THEN role_ids \
                     ELSE array_append(role_ids, $1) \
                 END, \
                 security_rev = {SECURITY_REV_BUMP_EXPR}, \
                 updated_at = $2 \
             WHERE tenant_id = $3 AND user_id = $4"
        );
        let res = sqlx::query(&sql)
            .bind(role_id)
            .bind(now)
            .bind(tenant_id)
            .bind(user_id)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn remove_role(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
        role_id: ObjectId,
    ) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let sql = format!(
            "UPDATE tenant_members \
             SET role_ids = array_remove(role_ids, $1), \
                 security_rev = {SECURITY_REV_BUMP_EXPR}, \
                 updated_at = $2 \
             WHERE tenant_id = $3 AND user_id = $4"
        );
        let res = sqlx::query(&sql)
            .bind(role_id)
            .bind(now)
            .bind(tenant_id)
            .bind(user_id)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn get_member_permissions(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
    ) -> DaoResult<u64> {
        let member_row = sqlx::query(
            "SELECT role_ids FROM tenant_members WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(tenant_id)
        .bind(user_id)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?
        .ok_or(DaoError::NotAMember)?;

        let role_ids: Vec<ObjectId> = member_row.try_get("role_ids").map_err(map_pg_err)?;
        if role_ids.is_empty() {
            return Ok(0);
        }

        let perms_row = sqlx::query(
            "SELECT COALESCE(bit_or(permissions), 0)::BIGINT AS combined \
             FROM roles \
             WHERE id = ANY($1)",
        )
        .bind(&role_ids)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let combined: i64 = perms_row.try_get("combined").map_err(map_pg_err)?;
        Ok(combined as u64)
    }

    /// The role ids a member holds in a tenant (empty if not a member).
    pub async fn member_role_ids(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
    ) -> DaoResult<Vec<ObjectId>> {
        let row = sqlx::query(
            "SELECT role_ids FROM tenant_members WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(tenant_id)
        .bind(user_id)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        match row {
            Some(r) => r.try_get("role_ids").map_err(map_pg_err),
            None => Ok(Vec::new()),
        }
    }

    /// P4 — every member's user id for one tenant, in one query.
    pub async fn member_user_ids(&self, tenant_id: ObjectId) -> DaoResult<Vec<ObjectId>> {
        let rows = sqlx::query("SELECT user_id FROM tenant_members WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(row.try_get("user_id").map_err(map_pg_err)?);
        }
        Ok(out)
    }

    /// FR-88 P1a — `(user_id, tenant_id)` for every membership any of
    /// `user_ids` holds, in one query.
    pub async fn memberships_for_users(
        &self,
        user_ids: &[ObjectId],
    ) -> DaoResult<Vec<(ObjectId, ObjectId)>> {
        if user_ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows =
            sqlx::query("SELECT user_id, tenant_id FROM tenant_members WHERE user_id = ANY($1)")
                .bind(user_ids)
                .fetch_all(self.db.pool())
                .await
                .map_err(map_pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push((
                row.try_get("user_id").map_err(map_pg_err)?,
                row.try_get("tenant_id").map_err(map_pg_err)?,
            ));
        }
        Ok(out)
    }
}
