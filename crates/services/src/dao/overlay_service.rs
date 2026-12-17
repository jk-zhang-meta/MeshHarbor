// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    models::overlay_service::{OverlayService, OverlayServiceBackend, ServiceProto},
    sqlx::{self, PgExecutor, Postgres, Row, Transaction},
};
use meshharbor_id::{ObjectId, now_ms_truncated};

use super::base::{DaoError, DaoResult, PgDaoHelpers, map_pg_err};

const SELECT_COLS: &str = "id, tenant_id, network_id, name, vip_v4, listen_port, proto, \
                           backends, revision, ingress_managed, created_at, updated_at";

fn parse_proto(raw: &str) -> DaoResult<ServiceProto> {
    match raw {
        "tcp" => Ok(ServiceProto::Tcp),
        "udp" => Ok(ServiceProto::Udp),
        other => Err(DaoError::Other(format!(
            "unknown overlay_services.proto value: {other:?}"
        ))),
    }
}

fn row_to_service(row: &sqlx::postgres::PgRow) -> DaoResult<OverlayService> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
    let network_id: ObjectId = row.try_get("network_id").map_err(map_pg_err)?;
    let name: String = row.try_get("name").map_err(map_pg_err)?;
    let vip_v4: String = row.try_get("vip_v4").map_err(map_pg_err)?;
    let listen_port_i32: i32 = row.try_get("listen_port").map_err(map_pg_err)?;
    let listen_port = u16::try_from(listen_port_i32).map_err(|_| {
        DaoError::Other(format!(
            "invalid overlay_services.listen_port: {listen_port_i32}"
        ))
    })?;
    let proto_raw: String = row.try_get("proto").map_err(map_pg_err)?;
    let proto = parse_proto(&proto_raw)?;
    let backends_val: serde_json::Value = row.try_get("backends").map_err(map_pg_err)?;
    let backends: Vec<OverlayServiceBackend> = PgDaoHelpers::from_jsonb(backends_val)?;
    let revision_i64: i64 = row.try_get("revision").map_err(map_pg_err)?;
    let revision = u64::try_from(revision_i64).unwrap_or(0);
    let ingress_managed: bool = row.try_get("ingress_managed").map_err(map_pg_err)?;
    let created_at: DateTime<Utc> = row.try_get("created_at").map_err(map_pg_err)?;
    let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(map_pg_err)?;

    Ok(OverlayService {
        id: Some(id),
        tenant_id,
        network_id,
        name,
        vip_v4,
        listen_port,
        proto,
        backends,
        revision,
        ingress_managed,
        created_at,
        updated_at,
    })
}

async fn find_by_id_exec<'e, E>(
    executor: E,
    tenant_id: ObjectId,
    service_id: ObjectId,
) -> DaoResult<Option<OverlayService>>
where
    E: PgExecutor<'e>,
{
    let sql = format!(
        "SELECT {SELECT_COLS} FROM overlay_services \
         WHERE tenant_id = $1 AND id = $2"
    );
    let row = sqlx::query(&sql)
        .bind(tenant_id)
        .bind(service_id)
        .fetch_optional(executor)
        .await
        .map_err(map_pg_err)?;
    row.as_ref().map(row_to_service).transpose()
}

async fn insert_exec<'e, E>(executor: E, service: &OverlayService) -> DaoResult<OverlayService>
where
    E: PgExecutor<'e>,
{
    let id = service.id.unwrap_or_else(ObjectId::new);
    let revision_i64 = validate_expected_revision(service.revision)?;
    let backends_val = PgDaoHelpers::to_jsonb(&service.backends)?;

    sqlx::query(
        "INSERT INTO overlay_services \
             (id, tenant_id, network_id, name, vip_v4, listen_port, proto, \
              backends, revision, ingress_managed, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(id)
    .bind(service.tenant_id)
    .bind(service.network_id)
    .bind(&service.name)
    .bind(&service.vip_v4)
    .bind(i32::from(service.listen_port))
    .bind(service.proto.as_str())
    .bind(backends_val)
    .bind(revision_i64)
    .bind(service.ingress_managed)
    .bind(service.created_at)
    .bind(service.updated_at)
    .execute(executor)
    .await
    .map_err(map_pg_err)?;

    Ok(inserted_doc_with_id(service, id))
}

async fn update_backends_and_spec_exec<'e, E>(
    executor: E,
    tenant_id: ObjectId,
    service_id: ObjectId,
    expected_revision: u64,
    proto: ServiceProto,
    listen_port: u16,
    backends: Vec<OverlayServiceBackend>,
) -> DaoResult<Option<OverlayService>>
where
    E: PgExecutor<'e>,
{
    let expected_i64 = validate_expected_revision(expected_revision)?;
    let backends_val = PgDaoHelpers::to_jsonb(&backends)?;
    let now = now_ms_truncated();

    let sql = format!(
        "UPDATE overlay_services \
         SET proto = $4, \
             listen_port = $5, \
             backends = $6, \
             updated_at = $7, \
             revision = revision + 1 \
         WHERE id = $1 AND tenant_id = $2 AND revision = $3 \
         RETURNING {SELECT_COLS}"
    );
    let row = sqlx::query(&sql)
        .bind(service_id)
        .bind(tenant_id)
        .bind(expected_i64)
        .bind(proto.as_str())
        .bind(i32::from(listen_port))
        .bind(backends_val)
        .bind(now)
        .fetch_optional(executor)
        .await
        .map_err(map_pg_err)?;
    row.as_ref().map(row_to_service).transpose()
}

async fn delete_by_id_and_revision_exec<'e, E>(
    executor: E,
    tenant_id: ObjectId,
    service_id: ObjectId,
    expected_revision: u64,
) -> DaoResult<bool>
where
    E: PgExecutor<'e>,
{
    let expected_i64 = validate_expected_revision(expected_revision)?;
    let res = sqlx::query(
        "DELETE FROM overlay_services \
         WHERE id = $1 AND tenant_id = $2 AND revision = $3",
    )
    .bind(service_id)
    .bind(tenant_id)
    .bind(expected_i64)
    .execute(executor)
    .await
    .map_err(map_pg_err)?;
    Ok(res.rows_affected() > 0)
}

/// CRUD DAO for `overlay_services` — org-scoped private published services.
#[derive(Clone)]
pub struct OverlayServiceDao {
    db: Database,
}

impl OverlayServiceDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn find_by_id(
        &self,
        tenant_id: ObjectId,
        service_id: ObjectId,
    ) -> DaoResult<Option<OverlayService>> {
        find_by_id_exec(self.db.pool(), tenant_id, service_id).await
    }

    pub async fn find_by_id_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: ObjectId,
        service_id: ObjectId,
    ) -> DaoResult<Option<OverlayService>> {
        find_by_id_exec(&mut **tx, tenant_id, service_id).await
    }

    pub async fn find_by_tenant_and_name(
        &self,
        tenant_id: ObjectId,
        name: &str,
    ) -> DaoResult<Option<OverlayService>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_services \
             WHERE tenant_id = $1 AND name = $2"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(name)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_service).transpose()
    }

    pub async fn list_for_tenant(&self, tenant_id: ObjectId) -> DaoResult<Vec<OverlayService>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_services \
             WHERE tenant_id = $1 \
             ORDER BY name ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_service).collect()
    }

    pub async fn insert(&self, service: &OverlayService) -> DaoResult<OverlayService> {
        insert_exec(self.db.pool(), service).await
    }

    pub async fn insert_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        service: &OverlayService,
    ) -> DaoResult<OverlayService> {
        insert_exec(&mut **tx, service).await
    }

    /// Optimistic-concurrency update fenced by `expected_revision`. Returns
    /// `Ok(None)` if the row disappeared or a concurrent writer bumped `revision`.
    pub async fn update_backends_and_spec(
        &self,
        tenant_id: ObjectId,
        service_id: ObjectId,
        expected_revision: u64,
        proto: ServiceProto,
        listen_port: u16,
        backends: Vec<OverlayServiceBackend>,
    ) -> DaoResult<Option<OverlayService>> {
        update_backends_and_spec_exec(
            self.db.pool(),
            tenant_id,
            service_id,
            expected_revision,
            proto,
            listen_port,
            backends,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_backends_and_spec_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: ObjectId,
        service_id: ObjectId,
        expected_revision: u64,
        proto: ServiceProto,
        listen_port: u16,
        backends: Vec<OverlayServiceBackend>,
    ) -> DaoResult<Option<OverlayService>> {
        update_backends_and_spec_exec(
            &mut **tx,
            tenant_id,
            service_id,
            expected_revision,
            proto,
            listen_port,
            backends,
        )
        .await
    }

    /// Update a service's `vip_v4` during overlay-block renumbering and bump
    /// its revision.
    pub async fn update_vip_v4(
        &self,
        tenant_id: ObjectId,
        service_id: ObjectId,
        vip_v4: &str,
    ) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE overlay_services \
             SET vip_v4 = $3, \
                 updated_at = $4, \
                 revision = revision + 1 \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(service_id)
        .bind(tenant_id)
        .bind(vip_v4)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Atomically remove a service matching `(tenant_id, id, expected_revision)`
    /// so a concurrent update or delete+recreate cannot be wiped out by a
    /// stale removal. Returns `Ok(true)` iff that exact row & revision was deleted.
    pub async fn delete_by_id_and_revision(
        &self,
        tenant_id: ObjectId,
        service_id: ObjectId,
        expected_revision: u64,
    ) -> DaoResult<bool> {
        delete_by_id_and_revision_exec(self.db.pool(), tenant_id, service_id, expected_revision)
            .await
    }

    pub async fn delete_by_id_and_revision_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: ObjectId,
        service_id: ObjectId,
        expected_revision: u64,
    ) -> DaoResult<bool> {
        delete_by_id_and_revision_exec(&mut **tx, tenant_id, service_id, expected_revision).await
    }

    /// Atomically remove a service by `(tenant_id, name)` and return the
    /// removed row so the caller can recycle its `vip_v4` exactly once.
    pub async fn delete_by_tenant_and_name(
        &self,
        tenant_id: ObjectId,
        name: &str,
    ) -> DaoResult<Option<OverlayService>> {
        let sql = format!(
            "DELETE FROM overlay_services \
             WHERE tenant_id = $1 AND name = $2 \
             RETURNING {SELECT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(name)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_service).transpose()
    }
}

fn inserted_doc_with_id(service: &OverlayService, id: ObjectId) -> OverlayService {
    let mut inserted = service.clone();
    inserted.id = Some(id);
    inserted
}

fn validate_expected_revision(expected_revision: u64) -> DaoResult<i64> {
    i64::try_from(expected_revision)
        .map_err(|_| DaoError::Validation("service revision overflow".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_db::models::overlay_service::ServiceTargetModel;

    #[test]
    fn insert_attaches_acknowledged_id_without_reread() {
        let now = now_ms_truncated();
        let tid = ObjectId::new();
        let nid = ObjectId::new();
        let inserted_id = ObjectId::new();
        let draft = OverlayService {
            id: None,
            tenant_id: tid,
            network_id: nid,
            name: "pg".into(),
            vip_v4: "100.64.0.10".into(),
            listen_port: 5432,
            proto: ServiceProto::Tcp,
            backends: vec![OverlayServiceBackend {
                gateway_node_id: ObjectId::new(),
                gateway_agent_id: ObjectId::new(),
                target: ServiceTargetModel::Loopback {
                    port: 5432,
                    bind_ip: Some("127.0.0.2".into()),
                },
                enabled: true,
                owner_user_id: None,
            }],
            revision: 1,
            ingress_managed: false,
            created_at: now,
            updated_at: now,
        };
        let ack = inserted_doc_with_id(&draft, inserted_id);
        assert_eq!(ack.id, Some(inserted_id));
        assert_eq!(ack.name, "pg");
        assert_eq!(ack.vip_v4, "100.64.0.10");
        assert_eq!(ack.revision, 1);
        assert!(!ack.ingress_managed);
    }

    #[test]
    fn validate_expected_revision_rejects_overflow() {
        assert_eq!(validate_expected_revision(4).unwrap(), 4);
        assert!(validate_expected_revision(u64::MAX).is_err());
    }
}
