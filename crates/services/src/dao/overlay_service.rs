// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use bson::{DateTime, doc, oid::ObjectId};
use meshharbor_db::models::overlay_service::{
    OverlayService, OverlayServiceBackend, ServiceProto,
};
use mongodb::{Database, options::ReturnDocument};

use super::base::{BaseDao, DaoError, DaoResult};

/// CRUD DAO for `overlay_services` — org-scoped private published services.
pub struct OverlayServiceDao {
    pub base: BaseDao<OverlayService>,
}

impl OverlayServiceDao {
    pub fn new(db: &Database) -> Self {
        Self {
            base: BaseDao::new(db, OverlayService::COLLECTION),
        }
    }

    pub async fn find_by_tenant_and_name(
        &self,
        tenant_id: ObjectId,
        name: &str,
    ) -> DaoResult<Option<OverlayService>> {
        self.base
            .find_one(doc! { "tenant_id": tenant_id, "name": name })
            .await
    }

    pub async fn list_for_tenant(&self, tenant_id: ObjectId) -> DaoResult<Vec<OverlayService>> {
        self.base
            .find_many(doc! { "tenant_id": tenant_id }, Some(doc! { "name": 1 }))
            .await
    }

    pub async fn insert(&self, service: &OverlayService) -> DaoResult<OverlayService> {
        let id = self.base.insert_one(service).await?;
        Ok(inserted_doc_with_id(service, id))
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
        let expected_i64 = i64::try_from(expected_revision)
            .map_err(|_| DaoError::Validation("service revision overflow".to_string()))?;
        let proto_bson = bson::to_bson(&proto)?;
        let backends_bson = bson::to_bson(&backends)?;
        Ok(self
            .base
            .collection()
            .find_one_and_update(
                doc! {
                    "_id": service_id,
                    "tenant_id": tenant_id,
                    "revision": expected_i64,
                },
                doc! {
                    "$set": {
                        "proto": proto_bson,
                        "listen_port": listen_port as i32,
                        "backends": backends_bson,
                        "updated_at": DateTime::now(),
                    },
                    "$inc": { "revision": 1_i64 },
                },
            )
            .return_document(ReturnDocument::After)
            .await?)
    }

    /// Update a service's `vip_v4` during overlay-block renumbering and bump
    /// its revision.
    pub async fn update_vip_v4(
        &self,
        tenant_id: ObjectId,
        service_id: ObjectId,
        vip_v4: &str,
    ) -> DaoResult<bool> {
        let res = self
            .base
            .collection()
            .update_one(
                doc! { "_id": service_id, "tenant_id": tenant_id },
                doc! {
                    "$set": {
                        "vip_v4": vip_v4,
                        "updated_at": DateTime::now(),
                    },
                    "$inc": { "revision": 1_i64 },
                },
            )
            .await?;
        Ok(res.modified_count > 0)
    }

    /// Atomically remove a service matching `(tenant_id, _id, expected_revision)`
    /// so a concurrent update or delete+recreate cannot be wiped out by a
    /// stale removal. Returns `Ok(true)` iff that exact document & revision was deleted.
    pub async fn delete_by_id_and_revision(
        &self,
        tenant_id: ObjectId,
        service_id: ObjectId,
        expected_revision: u64,
    ) -> DaoResult<bool> {
        let filter = delete_id_revision_filter(tenant_id, service_id, expected_revision)?;
        let res = self.base.collection().delete_one(filter).await?;
        Ok(res.deleted_count > 0)
    }

    /// Atomically remove a service by `(tenant_id, name)` and return the
    /// removed document so the caller can recycle its `vip_v4` exactly once.
    pub async fn delete_by_tenant_and_name(
        &self,
        tenant_id: ObjectId,
        name: &str,
    ) -> DaoResult<Option<OverlayService>> {
        Ok(self
            .base
            .collection()
            .find_one_and_delete(doc! { "tenant_id": tenant_id, "name": name })
            .await?)
    }
}

fn inserted_doc_with_id(service: &OverlayService, id: ObjectId) -> OverlayService {
    let mut inserted = service.clone();
    inserted.id = Some(id);
    inserted
}

fn delete_id_revision_filter(
    tenant_id: ObjectId,
    service_id: ObjectId,
    expected_revision: u64,
) -> DaoResult<bson::Document> {
    let expected_i64 = i64::try_from(expected_revision)
        .map_err(|_| DaoError::Validation("service revision overflow".to_string()))?;
    Ok(doc! {
        "_id": service_id,
        "tenant_id": tenant_id,
        "revision": expected_i64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_db::models::overlay_service::ServiceTargetModel;

    #[test]
    fn insert_attaches_acknowledged_id_without_reread() {
        let now = DateTime::now();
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
            created_at: now,
            updated_at: now,
        };
        let ack = inserted_doc_with_id(&draft, inserted_id);
        assert_eq!(ack.id, Some(inserted_id));
        assert_eq!(ack.name, "pg");
        assert_eq!(ack.vip_v4, "100.64.0.10");
        assert_eq!(ack.revision, 1);
    }

    #[test]
    fn delete_id_revision_filter_pins_id_tenant_and_revision() {
        let tid = ObjectId::new();
        let sid = ObjectId::new();
        let filter = delete_id_revision_filter(tid, sid, 4).unwrap();
        assert_eq!(filter.get_object_id("_id").unwrap(), sid);
        assert_eq!(filter.get_object_id("tenant_id").unwrap(), tid);
        assert_eq!(filter.get_i64("revision").unwrap(), 4);
        assert!(delete_id_revision_filter(tid, sid, u64::MAX).is_err());
    }
}
