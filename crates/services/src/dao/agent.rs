// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use std::collections::HashMap;

use bson::{DateTime, Document, doc, oid::ObjectId};
use meshharbor_remote_control::models::{
    AccessPolicy, Agent, AgentCaps, AgentStatus, DesiredConfig, DisplayInfo, ExecPolicy,
    ExternalAccessPolicy, InstallInfo, OsKind, PeerRelayPolicy, SshPolicy,
};
use mongodb::Database;

use super::base::{BaseDao, DaoResult, PaginatedResult, PaginationParams};

pub struct AgentDao {
    pub base: BaseDao<Agent>,
    db: Database,
}

/// FR-92 P7 — the slice of the agent row a heartbeat read BEFORE it wrote
/// ([`AgentDao::touch_heartbeat`]): what the device last said about keep
/// busy, the name to denormalise into a history row, and the projected
/// name-sync state + RPC words so idle heartbeats can skip redundant
/// `name_sync::reconcile` MongoDB round trips.
#[derive(Debug, Clone)]
pub struct HeartbeatBefore {
    /// The previous stored brief; `None` = the device had not said (unknown,
    /// never "off").
    pub keep_busy: Option<meshharbor_remote_control::models::KeepBusyBrief>,
    pub name: String,
    pub display_name: Option<String>,
    pub name_sync: Option<meshharbor_remote_control::models::DeviceNameState>,
    pub rpc_caps: Vec<String>,
}

/// Lightweight projected slice of an agent row for admission revocation probes
/// (~140 B vs ~5 KB full `Agent`). Carries every field checked by
/// `auth_agent::refusal_reason_parts`, `generation_refusal`, and
/// `admission::authorize_user_id_watchdog`.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct AgentAdmissionFacts {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub tenant_id: ObjectId,
    pub owner_user_id: ObjectId,
    #[serde(default)]
    pub deleted_at: Option<DateTime>,
    pub status: AgentStatus,
    #[serde(default)]
    pub token_gen: u32,
}

/// Lightweight projected slice of a live agent row for batched business-zone
/// resolution during netmap fan-out (~120 B vs ~5 KB full `Agent`).
#[derive(Debug, Clone, serde::Deserialize)]
pub struct AgentZoneFacts {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub tenant_id: ObjectId,
    pub machine_id: String,
    #[serde(default)]
    pub token_gen: u32,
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
        Self {
            base: BaseDao::new(db, Agent::COLLECTION),
            db: db.clone(),
        }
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
        let agent = Self::new_row(
            tenant_id,
            owner_user_id,
            name,
            machine_id,
            os,
            agent_version,
            agent_token_hash,
            install,
        );
        let id = self.base.insert_one(&agent).await?;
        self.base.find_by_id(id).await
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
        let id = self.base.insert_one(&agent).await?;
        self.base.find_by_id(id).await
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
        let now = DateTime::now();
        Agent {
            id: None,
            tenant_id,
            owner_user_id,
            access_policy_rev: Some(1_i64.into()),
            enrolled_by: Some(owner_user_id),
            name: name.clone(),
            display_name: Some(name),
            tags: Vec::new(),
            name_admin_set: false,
            name_sync: None,
            machine_id,
            // FR-51 — permanent unless the ENROLLMENT CREDENTIAL said
            // otherwise (`create_ephemeral` overrides these three from the
            // key; the request body must never be able to set them).
            ephemeral: false,
            ephemeral_ttl_secs: None,
            enroll_key_id: None,
            os,
            // FR-97 P0d — the hello reports it; enrolment never does.
            arch: None,
            arch_emulated: false,
            agent_version,
            // FR-27 — unknown until the device's first heartbeat, for the same
            // reason as the host key below: enrolment never reaches the machine.
            companion_version: None,
            keep_busy: None,
            // Unknown until the device's first hello — enrolment does not
            // reach the machine, so there is nothing to record yet.
            ssh_host_pubkey: String::new(),
            // FR-100 P1a — and the device key is made on the device, at its
            // first hello.
            peer_auth_key: String::new(),
            agent_token_hash,
            // FR-103 — a new row starts at generation 0; only a removal
            // advances it.
            token_gen: 0,
            token_exp: None,
            status: AgentStatus::Offline,
            last_seen_at: now,
            last_presence: None,
            warm_relay_endpoint: None,
            displays: Vec::new(),
            capabilities: AgentCaps::default(),
            access_policy: AccessPolicy::default(),
            // Fleet RPC off on a new device — enabling it is a deliberate
            // admin act, never a side effect of enrollment.
            exec_policy: ExecPolicy::default(),
            // FR-94 — and never anchored by enrolling: anchoring is its own
            // elevated, admin-issued act (`POST /api/agent/anchor`).
            exec_anchor: None,
            // FR-105 — published by the device's SYSTEM service, never here.
            ssh_service: None,
            // FR-104 — stamped by the enroll route once the row exists
            // (`record_enrollment`).
            enrolled_with_jti: None,
            // FR-102 P3 — the request's claim, or `unknown` when it made none.
            // Always `Some` on a row this code creates: `None` is reserved
            // for rows that predate the install trace.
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
            // FR-52 gate 2 closed, and NO connect code. A code is minted on
            // demand rather than at enrollment, so a fleet that never uses
            // this feature carries nothing for it — and until one exists the
            // device is simply unaddressable from outside the org.
            external_access_policy: Default::default(),
            connect_code: None,
            connect_code_rotated_at: None,
            // Nothing requested until an operator asks for something
            // (docs/remote-config.md). A freshly enrolled device must not
            // arrive carrying a config intent nobody wrote.
            desired_config: DesiredConfig::default(),
            // The device has never spoken, so it has said nothing. Distinct
            // from "it said nothing happened" — see `Agent::config_report`.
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
            created_at: now,
            updated_at: now,
            deleted_at: None,
        }
    }

    /// Locate an agent by `(tenant_id, machine_id)` regardless of soft-delete
    /// state. The unique index on this pair is unconditional, so a soft-deleted
    /// row still occupies the slot — the enroll path calls this to detect that
    /// case and rehydrate via [`Self::rehydrate`] rather than failing with E11000.
    pub async fn find_by_tenant_and_machine(
        &self,
        tenant_id: ObjectId,
        machine_id: &str,
    ) -> DaoResult<Option<Agent>> {
        self.base
            .find_one(doc! {
                "tenant_id": tenant_id,
                "machine_id": machine_id,
            })
            .await
    }

    /// Refresh an existing agent row at re-enrollment time: clear `deleted_at`
    /// (in case the row was soft-deleted), update os / agent_version from the
    /// new enrollment payload, bump `updated_at`. Returns the updated row so
    /// the caller can issue a fresh agent token against it.
    ///
    /// `name` is refreshed ONLY while `name_admin_set` is unset: machine-
    /// reported names keep flowing for never-renamed devices, but a re-enroll
    /// must not silently revert an admin rename (it used to — the rename
    /// route existed while every re-enroll clobbered its effect).
    ///
    /// `install` (FR-102 P3) is refreshed only when the re-enrolling request
    /// SAID how it was installed: a re-enroll by an agent from before P3, or
    /// a `meshharbord re-enroll` (which sends nothing), must not downgrade a
    /// known method to `unknown`.
    pub async fn rehydrate(
        &self,
        agent_id: ObjectId,
        name: &str,
        os: OsKind,
        agent_version: &str,
        install: Option<&InstallInfo>,
    ) -> DaoResult<Agent> {
        let os_bson = bson::to_bson(&os).unwrap_or(bson::Bson::Null);
        let mut set = doc! {
            "os": os_bson,
            "agent_version": agent_version,
            "updated_at": DateTime::now(),
            "deleted_at": bson::Bson::Null,
        };
        if let Some(install) = install {
            set.insert(
                "install",
                bson::to_bson(install).unwrap_or(bson::Bson::Null),
            );
        }
        self.update_agent_security_filtered(doc! { "_id": agent_id }, doc! { "$set": set })
            .await?;
        // Second, FILTERED update for the name half — update_by_id can't
        // carry the extra predicate. Matching zero docs (admin-renamed row)
        // is the intended no-op, not an error.
        self.base
            .update_one(
                doc! { "_id": agent_id, "name_admin_set": { "$ne": true } },
                doc! { "$set": { "name": name } },
            )
            .await?;
        self.base.find_by_id(agent_id).await
    }

    /// FR-104 — record which enrollment token enrolled (or revived) this row.
    /// An `anchor: true` token may anchor exactly this device afterwards; a
    /// later enrollment with another token moves the binding to that one.
    pub async fn record_enrollment(&self, agent_id: ObjectId, jti: &str) -> DaoResult<bool> {
        self.base
            .update_by_id(agent_id, doc! { "$set": { "enrolled_with_jti": jti } })
            .await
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
        let mut filter = doc! { "tenant_id": tenant_id, "deleted_at": null };
        if let Some(owner) = owner_user_id {
            filter.insert("owner_user_id", owner);
        }
        self.base
            .find_paginated(filter, Some(doc! { "created_at": -1 }), params)
            .await
    }

    /// Every non-tombstoned device in the tenant, unpaginated.
    ///
    /// For whole-org operations (archiving revokes them all) rather than UI
    /// lists — those want [`Self::list_for_tenant`] and its pagination.
    pub async fn list_all_active_for_tenant(&self, tenant_id: ObjectId) -> DaoResult<Vec<Agent>> {
        self.base
            .find_many(doc! { "tenant_id": tenant_id, "deleted_at": null }, None)
            .await
    }

    /// IDs of every active (non-deleted, non-archived) tenant.
    pub async fn active_tenant_ids(&self) -> DaoResult<Vec<ObjectId>> {
        use futures::TryStreamExt;
        use meshharbor_db::models::Tenant;
        let tenants_coll = self.db.collection::<Document>(Tenant::COLLECTION);
        let mut cursor = tenants_coll
            .find(doc! {
                "deleted_at": null,
                "is_archived": { "$ne": true },
            })
            .projection(doc! { "_id": 1 })
            .await?;
        let mut out = Vec::new();
        while let Some(d) = cursor.try_next().await? {
            if let Ok(id) = d.get_object_id("_id") {
                out.push(id);
            }
        }
        Ok(out)
    }

    /// Every active (`deleted_at: null`) device across `tenant_ids`, newest first.
    pub async fn list_all_active_for_tenants(
        &self,
        tenant_ids: &[ObjectId],
    ) -> DaoResult<Vec<Agent>> {
        if tenant_ids.is_empty() {
            return Ok(Vec::new());
        }
        self.base
            .find_many(
                doc! { "tenant_id": { "$in": tenant_ids }, "deleted_at": null },
                Some(doc! { "created_at": -1 }),
            )
            .await
    }

    /// Every active (`deleted_at: null`) device across all active (non-deleted,
    /// non-archived) tenants, newest first. Used by platform-admin cross-account
    /// fleet visibility.
    pub async fn list_all_active(&self) -> DaoResult<Vec<Agent>> {
        let active_tids = self.active_tenant_ids().await?;
        self.list_all_active_for_tenants(&active_tids).await
    }

    /// Paginated active (`deleted_at: null`) devices across all active
    /// (non-deleted, non-archived) tenants, optionally narrowed to one owner.
    pub async fn list_all_active_paginated(
        &self,
        owner_user_id: Option<ObjectId>,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<Agent>> {
        let active_tids = self.active_tenant_ids().await?;
        if active_tids.is_empty() {
            let per_page = params.clamped_per_page().max(1);
            return Ok(PaginatedResult {
                items: Vec::new(),
                total: 0,
                page: params.page.max(1),
                per_page,
                total_pages: 1,
            });
        }
        let mut filter = doc! { "tenant_id": { "$in": active_tids }, "deleted_at": null };
        if let Some(owner) = owner_user_id {
            filter.insert("owner_user_id", owner);
        }
        self.base
            .find_paginated(filter, Some(doc! { "created_at": -1 }), params)
            .await
    }

    /// FR-88 P1a — `(tenant_id, created_at)` of every device ever enrolled
    /// in any of `tenant_ids`, tombstones included: the activation view asks
    /// whether an org enrolled a device within a window, and a device that
    /// was later removed still answers yes. (An ephemeral row is hard-deleted
    /// by its reaper and is genuinely gone — that under-count is accepted.)
    /// A projection over the raw document, not the typed row: two fields per
    /// device is all the join needs.
    pub async fn enrollments_for_tenants(
        &self,
        tenant_ids: &[ObjectId],
    ) -> DaoResult<Vec<(ObjectId, DateTime)>> {
        use futures::TryStreamExt;
        if tenant_ids.is_empty() {
            return Ok(Vec::new());
        }
        let coll = self.base.collection().clone_with_type::<Document>();
        let mut cursor = coll
            .find(doc! { "tenant_id": { "$in": tenant_ids } })
            .projection(doc! { "_id": 0, "tenant_id": 1, "created_at": 1 })
            .await?;
        let mut out = Vec::new();
        while let Some(d) = cursor.try_next().await? {
            if let (Ok(tid), Ok(at)) = (d.get_object_id("tenant_id"), d.get_datetime("created_at"))
            {
                out.push((tid, *at));
            }
        }
        Ok(out)
    }

    /// S5 — active (non-tombstoned) devices in the tenant, for the plan
    /// device-cap check at enrollment.
    pub async fn count_active_for_tenant(&self, tenant_id: ObjectId) -> DaoResult<u64> {
        self.base
            .count(doc! { "tenant_id": tenant_id, "deleted_at": null })
            .await
    }

    /// The per-device lookup every per-agent route, write and session start
    /// wants: this id, this tenant, and LIVE. A removed device is `NotFound`
    /// here exactly as it is absent from [`Self::list_for_tenant`] — the two
    /// disagreeing was #1821: `GET …/agent/{id}` answered 200 with the whole
    /// tombstone, and every per-device write (config, policies, owner
    /// settings) landed on it, so a stale page could keep editing a device
    /// that no longer existed.
    ///
    /// There is deliberately no un-suffixed `find_in_tenant` any more: a
    /// caller chooses LIVE or [`Self::find_any_in_tenant`] by name, and the
    /// compiler asks the question of every future call site too.
    pub async fn find_live_in_tenant(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<Agent> {
        self.base
            .find_live_by_id_in_tenant(tenant_id, agent_id)
            .await
    }

    /// The per-device lookup that also returns a TOMBSTONE — for the readers
    /// whose job is the tombstone, and nothing else:
    ///
    /// * the revocation checks (`auth_agent`, the agent WS upgrade, DERP) read
    ///   `deleted_at` to tell a device *why* it is refused. The WS one sends
    ///   the typed `rc:goodbye AgentDeleted` the daemon exits 7 on — a plain
    ///   `NotFound` there would drop the socket and leave the device
    ///   reconnecting forever against what reads as a network fault;
    /// * an audit view of a removed device's history, where "removed" must
    ///   not mean "unauditable".
    ///
    /// Never for a write, never for a session start, never for a GET of the
    /// device itself — those are [`Self::find_live_in_tenant`].
    pub async fn find_any_in_tenant(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<Agent> {
        self.base.find_by_id_in_tenant(tenant_id, agent_id).await
    }

    /// Projected twin of [`Self::find_any_in_tenant`] for periodic admission
    /// watchdogs that only need revocation/owner facts (~140 B instead of
    /// decoding the full ~5 KB `Agent` document). Returns tombstones too so
    /// deleted rows still map to `refusal_reason` rather than `NotFound`.
    pub async fn find_admission_facts_in_tenant(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<AgentAdmissionFacts> {
        self.base
            .collection()
            .clone_with_type::<AgentAdmissionFacts>()
            .find_one(doc! { "_id": agent_id, "tenant_id": tenant_id })
            .projection(doc! {
                "_id": 1,
                "tenant_id": 1,
                "owner_user_id": 1,
                "deleted_at": 1,
                "status": 1,
                "token_gen": 1,
            })
            .await?
            .ok_or(super::base::DaoError::NotFound)
    }

    /// Lightweight projected lookup for `owner_user_id` used by hot overlay
    /// ACL/source resolution instead of decoding the full ~5 KB `Agent`.
    pub async fn find_owner_user_id(&self, id: ObjectId) -> DaoResult<ObjectId> {
        #[derive(serde::Deserialize)]
        struct OwnerProjection {
            owner_user_id: ObjectId,
        }

        self.base
            .collection()
            .clone_with_type::<OwnerProjection>()
            .find_one(doc! { "_id": id })
            .projection(doc! { "_id": 0, "owner_user_id": 1 })
            .await?
            .map(|row| row.owner_user_id)
            .ok_or(super::base::DaoError::NotFound)
    }

    /// Batched projected lookup for `owner_user_id` across a set of agents
    /// (one `$in` query instead of N per-recipient reads during netmap fan-out).
    pub async fn find_owner_user_ids(
        &self,
        ids: &[ObjectId],
    ) -> DaoResult<HashMap<ObjectId, ObjectId>> {
        #[derive(serde::Deserialize)]
        struct OwnerRow {
            #[serde(rename = "_id")]
            id: ObjectId,
            owner_user_id: ObjectId,
        }

        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let mut cursor = self
            .base
            .collection()
            .clone_with_type::<OwnerRow>()
            .find(doc! { "_id": { "$in": ids } })
            .projection(doc! { "_id": 1, "owner_user_id": 1 })
            .await?;
        use futures::TryStreamExt;
        let mut out = HashMap::with_capacity(ids.len());
        while let Some(row) = cursor.try_next().await? {
            out.insert(row.id, row.owner_user_id);
        }
        Ok(out)
    }

    /// Batched projected lookup of live (`deleted_at: null`) agent identity
    /// facts for business-zone resolution during a single netmap fan-out.
    pub async fn find_live_zone_facts_in_tenant(
        &self,
        tenant_id: ObjectId,
        ids: &[ObjectId],
    ) -> DaoResult<HashMap<ObjectId, AgentZoneFacts>> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let mut cursor = self
            .base
            .collection()
            .clone_with_type::<AgentZoneFacts>()
            .find(doc! {
                "_id": { "$in": ids },
                "tenant_id": tenant_id,
                "deleted_at": null,
            })
            .projection(doc! {
                "_id": 1,
                "tenant_id": 1,
                "machine_id": 1,
                "token_gen": 1,
            })
            .await?;
        use futures::TryStreamExt;
        let mut out = HashMap::with_capacity(ids.len());
        while let Some(row) = cursor.try_next().await? {
            out.insert(row.id, row);
        }
        Ok(out)
    }

    /// The filter every ADMIN-driven setter below writes through: this row,
    /// in this tenant, and LIVE (#1821). The routes look the device up live
    /// first; this closes the window between that read and the write, and
    /// holds for a caller that never did the read ("a gate applies at every
    /// entry point, or it is a courtesy"). A tombstone matches nothing, so the
    /// setter reports `false` and the removal time it carries stays as it was.
    ///
    /// The DEVICE-written fields (`record_config_report`, the key-rotation
    /// report, the overlay identity) deliberately keep the plain
    /// `{_id, tenant_id}` filter: their writer was already gated by
    /// `auth_agent`, and a report that races the removal is still what the
    /// host said — it is the server's own audit rows that settle a dispute.
    fn live_row(tenant_id: ObjectId, agent_id: ObjectId) -> Document {
        doc! { "_id": agent_id, "tenant_id": tenant_id, "deleted_at": null }
    }

    /// FR-43 P2c — refresh only the capability blob, mid-connection.
    ///
    /// Caps otherwise arrive once, in `rc:agent.hello`, which is too early for
    /// a macOS daemon: it must say hello immediately (being reachable before
    /// anyone logs in is the whole reason its half exists), while the GUI
    /// worker whose `permissions` it reports attaches later — or never, when
    /// nobody is logged in.
    ///
    /// ⚠️ Deliberately narrower than [`Self::update_hello`]: it touches
    /// `capabilities` and nothing else. A heartbeat is not a hello, and letting
    /// it rewrite `agent_version` / `displays` / `ssh_host_pubkey` would let a
    /// frequent message quietly restate things only a reconnect should.
    pub async fn update_capabilities(
        &self,
        agent_id: ObjectId,
        capabilities: &AgentCaps,
    ) -> DaoResult<bool> {
        let caps_bson = bson::to_bson(capabilities).unwrap_or(bson::Bson::Null);
        self.base
            .update_by_id(agent_id, doc! { "$set": { "capabilities": caps_bson } })
            .await
    }

    /// FR-129 — the device's two-factor state, as it just answered a setup step. Its next hello
    /// reports the same (the device is the authority); this only spares the admin page the wait.
    pub async fn set_two_factor_reported(&self, agent_id: ObjectId, on: bool) -> DaoResult<bool> {
        let update = if on {
            doc! { "$set": { "capabilities.two_factor": true } }
        } else {
            doc! { "$unset": { "capabilities.two_factor": "" } }
        };
        self.base.update_by_id(agent_id, update).await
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
        let displays_bson = bson::to_bson(displays).unwrap_or(bson::Bson::Array(vec![]));
        let caps_bson = bson::to_bson(capabilities).unwrap_or(bson::Bson::Null);
        let advertised_bson = bson::to_bson(advertised_routes).unwrap_or(bson::Bson::Array(vec![]));
        // Written on EVERY hello, including when empty. A device that
        // switched SSH off, or downgraded to a build without it, must stop
        // advertising a key it no longer holds — leaving the old value would
        // have clients verifying against an identity that is gone.
        let mut set = doc! {
            "agent_version": agent_version,
            "displays": displays_bson,
            "capabilities": caps_bson,
            "advertised_routes": advertised_bson,
            "ssh_host_pubkey": ssh_host_pubkey,
            // FR-100 P1a — on every hello, the empty string included, for
            // the host key's reason: a rollback to a build without a device
            // key must not leave browsers expecting its signature.
            "peer_auth_key": peer_auth_key,
            "status": bson::to_bson(&AgentStatus::Online).unwrap(),
            "last_seen_at": DateTime::now(),
            // #2552 — the connection that wrote this hello: its teardown
            // writes `Offline` only while the row still names it
            // ([`Self::mark_offline_if_conn`]).
            "conn_id": conn_id,
        };
        // FR-97 P0d — the hardware does not change, so only a hello that
        // reports it writes it: a rollback to an agent predating the field
        // keeps the last value instead of erasing it.
        if !arch.is_empty() {
            set.insert("arch", arch);
            set.insert("arch_emulated", arch_emulated);
        }
        // New connection invalidates the old connection's ACK in the SAME
        // write that installs conn_id, even if later reconciliation fails.
        self.base
            .update_by_id(
                agent_id,
                doc! { "$set": set,
                    "$inc":{"name_sync.event_seq":1_i64},
                    "$unset":{"name_sync.acked_revision":"","name_sync.error":""}
                },
            )
            .await
    }

    /// #2552 — a connection's teardown: `Offline`, but only while the row
    /// still names `conn_id`, the connection that wrote its hello. A newer
    /// hello (a fast reconnect, on this pod or another) has written its own
    /// `conn_id`, so this late write matches nothing and the row stays
    /// `Online`, in whichever order the two writes land. Answers whether it
    /// wrote.
    ///
    /// ⚠️ A row this connection's hello never reached (that write is best
    /// effort) names some other `conn_id`, or none, and is left as it is:
    /// the presence sweep heals it from the heartbeat, as it heals the row a
    /// hard-killed pod leaves `Online`.
    pub async fn mark_offline_if_conn(&self, agent_id: ObjectId, conn_id: &str) -> DaoResult<bool> {
        self.base
            .update_one(
                doc! { "_id": agent_id, "conn_id": conn_id },
                doc! {
                    "$set": {
                        "status": bson::to_bson(&AgentStatus::Offline).unwrap(),
                        "last_seen_at": DateTime::now(),
                    }
                },
            )
            .await
    }

    pub async fn mark_status(&self, agent_id: ObjectId, status: AgentStatus) -> DaoResult<bool> {
        let set = doc! {
            "status": bson::to_bson(&status)?,
            "last_seen_at": DateTime::now(),
        };
        if matches!(status, AgentStatus::Quarantined) {
            return self
                .update_agent_security_filtered(doc! { "_id": agent_id }, doc! { "$set": set })
                .await;
        }
        self.base.update_by_id(agent_id, doc! { "$set": set }).await
    }

    /// Refresh `last_seen_at` from a periodic agent heartbeat. Hello +
    /// mark_status touch the same field, but they only fire at session
    /// boundaries (connect / disconnect); without this method a long-
    /// lived but quiet agent stays at "last_seen = hello time" forever.
    /// 30 s heartbeat cadence on the agent keeps the field fresh enough
    /// that "agent online" can be defined as `last_seen_at > now - 90 s`.
    ///
    /// Phase A-1: also re-asserts `status: Online`. A heartbeat only
    /// arrives over a live registered WS, so Online is definitionally
    /// true — and this bounds any status-clobber race (a displaced
    /// handler's or a late reaper's wrongful `Offline`) to ≤30 s.
    ///
    /// FR-92 P7: ONE `find_one_and_update` that hands back the row as it was
    /// BEFORE this beat ([`HeartbeatBefore`]), so the caller can derive a
    /// keep-busy edge from the previous brief against the new one with no
    /// second round trip. `None` = no row matched (the device was removed
    /// while its socket was still up).
    pub async fn touch_heartbeat(
        &self,
        agent_id: ObjectId,
        warm_relay: Option<&str>,
        companion_version: Option<&str>,
        keep_busy: Option<&meshharbor_remote_control::models::KeepBusyBrief>,
    ) -> DaoResult<Option<HeartbeatBefore>> {
        // C4 stage 2 — the standing warm allocation's relayed address rides
        // the same per-heartbeat write: stored pair-less so a peer can be
        // handed a dial target for this agent without waking its (possibly
        // captured) control WS; `$unset` while no leg is live so a stale
        // address can never be served.
        let mut set = doc! {
            "last_seen_at": DateTime::now(),
            "status": bson::to_bson(&AgentStatus::Online).unwrap(),
        };
        let mut unset = Document::new();
        match warm_relay {
            Some(ep) => {
                set.insert("warm_relay_endpoint", ep);
            }
            None => {
                unset.insert("warm_relay_endpoint", "");
            }
        }
        // FR-27 — the companion version follows the same present/absent rule
        // as the warm leg, and for the same reason: a stale value is worse
        // than none. An agent that stops finding a companion (uninstalled, or
        // a probe that started failing) must clear the field rather than leave
        // the grid asserting a version that is no longer on the host.
        //
        // ⚠️ A PRE-FR-27 agent sends no field at all, which arrives here as
        // `None` and therefore `$unset` — correct, because such an agent also
        // never set it, so there is nothing to erase.
        match companion_version {
            Some(v) => {
                set.insert("companion_version", v);
            }
            None => {
                unset.insert("companion_version", "");
            }
        }
        // FR-92 P5b — keep busy, by the same present/absent rule: a device
        // that stops saying (an older build after a rollback, a supervised
        // Mac's daemon) must read as unknown, not as the last thing it said.
        match keep_busy.and_then(|b| bson::to_bson(b).ok()) {
            Some(b) => {
                set.insert("keep_busy", b);
            }
            None => {
                unset.insert("keep_busy", "");
            }
        }
        // `update_one` would stamp this; a raw find-and-update must itself.
        set.insert("updated_at", DateTime::now());
        let update = if unset.is_empty() {
            doc! { "$set": set }
        } else {
            doc! { "$set": set, "$unset": unset }
        };
        // Projected, so it is read as a plain document: an `Agent` cannot
        // deserialise from three fields.
        let before = self
            .base
            .collection()
            .clone_with_type::<Document>()
            .find_one_and_update(doc! { "_id": agent_id }, update)
            .projection(doc! {
                "keep_busy": 1,
                "name": 1,
                "display_name": 1,
                "name_sync": 1,
                "capabilities.rpc": 1,
            })
            .return_document(mongodb::options::ReturnDocument::Before)
            .await?;
        Ok(before.map(|d| HeartbeatBefore {
            // An unreadable stored brief reads as "the device did not say",
            // the same as an absent one: unknown, never off.
            keep_busy: d
                .get_document("keep_busy")
                .ok()
                .and_then(|b| bson::from_document(b.clone()).ok()),
            name: d.get_str("name").unwrap_or_default().to_string(),
            display_name: d.get_str("display_name").ok().map(str::to_string),
            name_sync: d
                .get_document("name_sync")
                .ok()
                .and_then(|b| bson::from_document(b.clone()).ok()),
            rpc_caps: d
                .get_document("capabilities")
                .ok()
                .and_then(|c| c.get_array("rpc").ok())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
        }))
    }

    /// Multi-region relay PoPs: persist the agent's derived `relay_home` and
    /// its full probe table (observability). Called from the WS probe-report
    /// handler, already hysteresis- and rate-limited there.
    pub async fn set_relay_home(
        &self,
        agent_id: ObjectId,
        relay_home: Option<&str>,
        relay_rtt: &[meshharbor_remote_control::signaling::RelayRegionRtt],
    ) -> DaoResult<bool> {
        let rtt_bson = bson::to_bson(relay_rtt).unwrap_or(bson::Bson::Array(vec![]));
        self.base
            .update_by_id(
                agent_id,
                doc! { "$set": {
                    "relay_home": relay_home,
                    "relay_rtt": rtt_bson,
                    "updated_at": DateTime::now(),
                } },
            )
            .await
    }

    /// FR-139 — mark or unmark an agent as a GPU server (tenant-scoped).
    pub async fn set_gpu_server(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        gpu_server: bool,
    ) -> DaoResult<bool> {
        let res = self
            .base
            .collection()
            .update_one(
                doc! { "_id": agent_id, "tenant_id": tenant_id, "deleted_at": null },
                doc! { "$set": {
                    "gpu_server": gpu_server,
                    "updated_at": DateTime::now(),
                } },
            )
            .await?;
        Ok(res.matched_count > 0)
    }

    /// FR-139 — persist latest static GPU inventory reported by `rc:agent.gpu_inventory`.
    pub async fn set_gpu_inventory(
        &self,
        agent_id: ObjectId,
        inventory: &meshharbor_remote_control::gpu::GpuInventory,
    ) -> DaoResult<bool> {
        let inv_bson = bson::to_bson(inventory).unwrap_or(bson::Bson::Null);
        self.base
            .update_by_id(
                agent_id,
                doc! { "$set": {
                    "gpu_inventory": inv_bson,
                    "updated_at": DateTime::now(),
                } },
            )
            .await
    }

    /// FR-139 — list all live marked GPU servers in a tenant.
    pub async fn list_gpu_servers_in_tenant(&self, tenant_id: ObjectId) -> DaoResult<Vec<Agent>> {
        self.base
            .find_many(
                doc! {
                    "tenant_id": tenant_id,
                    "gpu_server": true,
                    "deleted_at": null,
                },
                Some(doc! { "name": 1 }),
            )
            .await
    }

    /// Phase A-1 graceful shutdown: bulk-offline the agents whose WSs
    /// this pod held (belt-and-braces behind the per-socket teardowns).
    pub async fn mark_status_many(&self, ids: &[ObjectId], status: AgentStatus) -> DaoResult<u64> {
        if ids.is_empty() {
            return Ok(0);
        }
        self.base
            .update_many(
                doc! { "_id": { "$in": ids.to_vec() } },
                doc! { "$set": {
                    "status": bson::to_bson(&status).unwrap(),
                    "last_seen_at": DateTime::now(),
                } },
            )
            .await
    }

    /// P4 — CAS on the `last_presence` broadcast ledger. Returns `true` iff
    /// THIS caller moved the field (i.e. it should fan the `device:presence`
    /// transition out); a concurrent path on any pod that already recorded
    /// the same value loses the race and stays silent. Tombstoned rows never
    /// match — a deleted device must not resurrect as a badge event.
    pub async fn set_presence_if_changed(
        &self,
        agent_id: ObjectId,
        presence: &str,
    ) -> DaoResult<bool> {
        self.base
            .update_one(
                doc! {
                    "_id": agent_id,
                    "deleted_at": null,
                    "last_presence": { "$ne": presence },
                },
                doc! { "$set": { "last_presence": presence } },
            )
            .await
    }

    /// P4 — the presence sweeper's scan set: every non-tombstoned row whose
    /// Mongo status still claims Online OR whose last BROADCAST presence was
    /// online/stale. The second arm is what catches a pod that died without
    /// teardown (its shutdown belt may have flipped `status` while the
    /// ledger still says "online" — the offline event is still owed).
    pub async fn find_presence_scan_set(&self) -> DaoResult<Vec<Agent>> {
        self.base
            .find_many(
                doc! {
                    "deleted_at": null,
                    "$or": [
                        { "status": bson::to_bson(&AgentStatus::Online).unwrap() },
                        { "last_presence": { "$in": ["online", "stale"] } },
                    ],
                },
                None,
            )
            .await
    }

    /// P9 — batched heartbeat freshness for the overlay netmap's presence
    /// check: which of `ids` heartbeated within `within_ms`? One `$in` query;
    /// ids missing from the result read STALE (an orphaned overlay row must
    /// not look dialable).
    pub async fn last_seen_fresh(
        &self,
        ids: &[ObjectId],
        within_ms: i64,
    ) -> DaoResult<HashMap<ObjectId, bool>> {
        #[derive(serde::Deserialize)]
        struct LastSeenProjection {
            #[serde(rename = "_id")]
            id: ObjectId,
            last_seen_at: DateTime,
        }

        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let cutoff = DateTime::from_millis(DateTime::now().timestamp_millis() - within_ms);
        let mut cursor = self
            .base
            .collection()
            .clone_with_type::<LastSeenProjection>()
            .find(doc! { "_id": { "$in": ids } })
            .projection(doc! { "_id": 1, "last_seen_at": 1 })
            .await?;
        use futures::TryStreamExt;
        let mut out = HashMap::with_capacity(ids.len());
        while let Some(row) = cursor.try_next().await? {
            out.insert(row.id, row.last_seen_at > cutoff);
        }
        Ok(out)
    }

    /// Lightweight projected lookup for `(tenant_id, machine_id, name)` used
    /// by hot overlay frame handlers instead of decoding the full ~5 KB
    /// `Agent` document.
    pub async fn find_identity_by_id(
        &self,
        id: ObjectId,
    ) -> DaoResult<(ObjectId, String, String)> {
        #[derive(serde::Deserialize)]
        struct IdentityProjection {
            tenant_id: ObjectId,
            machine_id: String,
            name: String,
        }

        let row = self
            .base
            .collection()
            .clone_with_type::<IdentityProjection>()
            .find_one(doc! { "_id": id })
            .projection(doc! { "_id": 0, "tenant_id": 1, "machine_id": 1, "name": 1 })
            .await?
            .ok_or(super::base::DaoError::NotFound)?;
        Ok((row.tenant_id, row.machine_id, row.name))
    }

    pub async fn update_access_policy(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        policy: &AccessPolicy,
    ) -> DaoResult<bool> {
        self.update_child_access_policy(
            tenant_id,
            agent_id,
            doc! { "access_policy": bson::to_bson(policy)? },
        )
        .await
    }

    /// The policy/owner change and its monotonic counter share one Mongo
    /// update. Invalid/exhausted counters remain invalid, but must not block a
    /// restriction or owner reassignment. No read path repairs them.
    async fn update_child_access_policy(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        mut set: bson::Document,
    ) -> DaoResult<bool> {
        set.insert("updated_at", DateTime::now());
        let valid = doc! { "$and": [
            { "$eq": [{ "$type": "$access_policy_rev" }, "long"] },
            { "$gt": ["$access_policy_rev", 0_i64] },
            { "$lt": ["$access_policy_rev", i64::MAX] },
        ] };
        let collection = self.base.collection();
        for _ in 0..3 {
            let mut incrementing = Self::live_row(tenant_id, agent_id);
            incrementing.insert(
                "$or",
                bson::bson!([
                    { "access_policy_rev": { "$exists": false } },
                    { "$expr": valid.clone() },
                ]),
            );
            if collection
                .update_one(
                    incrementing,
                    doc! { "$set": set.clone(), "$inc": { "access_policy_rev": 1_i64 } },
                )
                .await?
                .matched_count
                > 0
            {
                return Ok(true);
            }
            let mut invalid = Self::live_row(tenant_id, agent_id);
            invalid.insert("access_policy_rev", doc! { "$exists": true });
            invalid.insert("$expr", doc! { "$not": [valid.clone()] });
            if collection
                .update_one(invalid, doc! { "$set": set.clone() })
                .await?
                .matched_count
                > 0
            {
                return Ok(true);
            }
            // A repair may race the two predicates; retry without ever writing
            // an unversioned policy onto a now-valid counter.
            if collection
                .find_one(Self::live_row(tenant_id, agent_id))
                .await?
                .is_none()
            {
                return Ok(false);
            }
        }
        Err(super::base::DaoError::Validation(
            "Agent access policy revision changed; retry".into(),
        ))
    }

    /// Replace the device's Fleet-RPC policy (gate 3). A `MANAGE_AGENTS`
    /// admin action, deliberately separate from `update_access_policy`:
    /// "may watch your screen" and "may run a root shell" must never be
    /// reachable through the same call.
    pub async fn update_exec_policy(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        policy: &ExecPolicy,
    ) -> DaoResult<bool> {
        let policy_bson = bson::to_bson(policy).unwrap_or(bson::Bson::Null);
        self.base
            .update_one(
                Self::live_row(tenant_id, agent_id),
                doc! { "$set": { "exec_policy": policy_bson } },
            )
            .await
    }

    /// Replace the device's meshharbor-SSH policy (gate 3). A `MANAGE_AGENTS`
    /// admin action, exactly like [`Self::update_exec_policy`] — and kept
    /// separate from it so enabling one can never be a side effect of
    /// enabling the other.
    pub async fn update_ssh_policy(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        policy: &SshPolicy,
    ) -> DaoResult<bool> {
        self.update_child_access_policy(
            tenant_id,
            agent_id,
            doc! { "ssh_policy": bson::to_bson(policy)? },
        )
        .await
    }

    /// Filtered device security/identity mutation (`$set` / `$unset` / `$inc`)
    /// that atomically advances `access_policy_rev` when missing or valid, and
    /// preserves raw invalid/exhausted counters without blocking removal,
    /// revival, anchor revocation, or service publication.
    async fn update_agent_security_filtered(
        &self,
        base_filter: Document,
        mut base_update: Document,
    ) -> DaoResult<bool> {
        match base_update.get_document_mut("$set") {
            Ok(set) => {
                set.insert("updated_at", DateTime::now());
            }
            Err(_) => {
                base_update.insert("$set", doc! { "updated_at": DateTime::now() });
            }
        }
        let valid = doc! { "$and": [
            { "$eq": [{ "$type": "$access_policy_rev" }, "long"] },
            { "$gt": ["$access_policy_rev", 0_i64] },
            { "$lt": ["$access_policy_rev", i64::MAX] },
        ] };
        let collection = self.base.collection();
        for _ in 0..3 {
            let mut incrementing = base_filter.clone();
            incrementing.insert(
                "$or",
                bson::bson!([
                    { "access_policy_rev": { "$exists": false } },
                    { "$expr": valid.clone() },
                ]),
            );
            let mut incrementing_update = base_update.clone();
            match incrementing_update.get_document_mut("$inc") {
                Ok(inc) => {
                    inc.insert("access_policy_rev", 1_i64);
                }
                Err(_) => {
                    incrementing_update.insert("$inc", doc! { "access_policy_rev": 1_i64 });
                }
            }
            if collection
                .update_one(incrementing, incrementing_update)
                .await?
                .matched_count
                > 0
            {
                return Ok(true);
            }
            let mut invalid = base_filter.clone();
            invalid.insert("access_policy_rev", doc! { "$exists": true });
            invalid.insert("$expr", doc! { "$not": [valid.clone()] });
            if collection
                .update_one(invalid, base_update.clone())
                .await?
                .matched_count
                > 0
            {
                return Ok(true);
            }
            if collection.find_one(base_filter.clone()).await?.is_none() {
                return Ok(false);
            }
        }
        Err(super::base::DaoError::Validation(
            "Agent access policy revision changed; retry".into(),
        ))
    }

    pub async fn set_exec_anchor(
        &self,
        agent_id: ObjectId,
        anchor: &meshharbor_remote_control::models::ExecAnchor,
    ) -> DaoResult<bool> {
        self.update_agent_security_filtered(
            doc! { "_id": agent_id },
            doc! { "$set": { "exec_anchor": bson::to_bson(anchor)? } },
        )
        .await
    }

    pub async fn clear_exec_anchor(&self, agent_id: ObjectId) -> DaoResult<bool> {
        self.update_agent_security_filtered(
            doc! { "_id": agent_id },
            doc! { "$unset": { "exec_anchor": "" } },
        )
        .await
    }

    /// FR-19 gate 3 — replace the device's org-relay approval. A
    /// `MANAGE_AGENTS` + `EXEC_DEVICE` admin action (`routes::peer_relay`),
    /// kept separate from the exec/SSH setters for the reason they are
    /// separate from each other: approving one power must never be a side
    /// effect of approving another.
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

    /// Atomically replace `peer_relay_policy` and increment `peer_relay_revision`,
    /// returning the new monotonic revision when a live row matched.
    pub async fn update_peer_relay_policy_versioned(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        policy: &PeerRelayPolicy,
    ) -> DaoResult<Option<u64>> {
        use mongodb::options::ReturnDocument;
        let policy_bson = bson::to_bson(policy)?;
        let updated = self
            .base
            .collection()
            .find_one_and_update(
                Self::live_row(tenant_id, agent_id),
                doc! {
                    "$set": {
                        "peer_relay_policy": policy_bson,
                        "updated_at": DateTime::now(),
                    },
                    "$inc": { "peer_relay_revision": 1i64 },
                },
            )
            .return_document(ReturnDocument::After)
            .await?;
        Ok(updated.map(|a| a.peer_relay_revision))
    }

    /// Apply a signed single-use enrollment's explicit relay approval without
    /// replacing any other policy fields. Generation + live-row predicates
    /// prevent approving a removed/revived device from a stale enrollment read.
    /// A matching already-approved row is success too (matched, not modified).
    pub async fn grant_relay_server(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        token_gen: u32,
    ) -> DaoResult<bool> {
        let mut filter = Self::live_row(tenant_id, agent_id);
        if token_gen == 0 {
            // Older rows omit generation and deserialize as zero.
            filter.insert(
                "$or",
                bson::bson!([
                    { "token_gen": 0 }, { "token_gen": { "$exists": false } }
                ]),
            );
        } else {
            filter.insert("token_gen", i64::from(token_gen));
        }
        let result = self
            .base
            .collection()
            .update_one(
                filter,
                doc! {
                    "$set": {
                        "peer_relay_policy.serve": true,
                        "updated_at": DateTime::now(),
                    },
                    "$inc": { "peer_relay_revision": 1i64 },
                },
            )
            .await?;
        Ok(result.matched_count == 1)
    }

    /// FR-128 — the org's approved relays that run a management entry and were last seen at
    /// `public_ip`. A connection from such an address must carry that entry's attestation, or it
    /// takes no address (an entry must not lend its own zone). Scoped to the org and to approved
    /// relays on purpose: `management_entry_port` is the device owner's setting, and an
    /// unapproved device, or another org's, must not be able to strip addresses (and zones)
    /// from everyone behind a shared egress. The caller still checks it is a zone gateway.
    pub async fn find_management_entries_at(
        &self,
        tenant_id: ObjectId,
        public_ip: &str,
    ) -> DaoResult<Vec<Agent>> {
        self.base
            .find_many(
                doc! {
                    "tenant_id": tenant_id,
                    "deleted_at": null,
                    "public_ip": public_ip,
                    "peer_relay_policy.serve": true,
                    "capabilities.management_entry_port": { "$type": "number" },
                },
                None,
            )
            .await
    }

    /// Persist the agent's observed public IP on connect/hello.
    pub async fn update_public_ip(&self, agent_id: ObjectId, public_ip: &str) -> DaoResult<()> {
        if public_ip.is_empty() {
            return Ok(());
        }
        self.base
            .update_by_id(agent_id, doc! { "$set": { "public_ip": public_ip } })
            .await?;
        Ok(())
    }

    /// FR-138 — persist a server-observed physical-uplink egress IP and timestamp
    /// from `POST /api/agent/self/egress-probe`. When `clean_zone_id` is `Some`,
    /// also records `last_clean_zone_id` + `last_clean_zone_at` atomically.
    pub async fn update_physical_egress(
        &self,
        agent_id: ObjectId,
        physical_public_ip: &str,
        seen_at: DateTime,
        clean_zone_id: Option<&str>,
    ) -> DaoResult<()> {
        if physical_public_ip.is_empty() {
            return Ok(());
        }
        let mut set = doc! {
            "physical_public_ip": physical_public_ip,
            "physical_seen_at": seen_at,
        };
        if let Some(zid) = clean_zone_id.filter(|s| !s.is_empty()) {
            set.insert("last_clean_zone_id", zid);
            set.insert("last_clean_zone_at", seen_at);
        }
        self.base
            .update_by_id(agent_id, doc! { "$set": set })
            .await?;
        Ok(())
    }

    /// FR-138 — persist the last logical zone slug resolved cleanly without a VPN.
    pub async fn update_last_clean_zone(
        &self,
        agent_id: ObjectId,
        zone_id: &str,
        seen_at: DateTime,
    ) -> DaoResult<()> {
        if zone_id.is_empty() {
            return Ok(());
        }
        self.base
            .update_by_id(
                agent_id,
                doc! { "$set": {
                    "last_clean_zone_id": zone_id,
                    "last_clean_zone_at": seen_at,
                } },
            )
            .await?;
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
        let mut filter = Self::live_row(tenant_id, agent_id);
        filter.insert(
            "$or",
            bson::bson!([
                { "public_ip": null },
                { "public_ip": "" },
                { "public_ip": { "$exists": false } },
            ]),
        );
        self.base
            .update_one(filter, doc! { "$set": { "public_ip": public_ip } })
            .await
    }

    /// Update per-device pinned [`meshharbor_remote_control::models::NetworkZone`]
    /// (`MANAGE_AGENTS`). `None` unsets `pinned_zone_id` (Auto mode); `Some(id)`
    /// sets it. Matches a live row even when setting the same value.
    pub async fn update_pinned_zone_id(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        pinned_zone_id: Option<&str>,
    ) -> DaoResult<bool> {
        let update = match pinned_zone_id {
            Some(zid) => doc! {
                "$set": {
                    "pinned_zone_id": zid,
                    "updated_at": DateTime::now(),
                },
            },
            None => doc! {
                "$unset": { "pinned_zone_id": "" },
                "$set": { "updated_at": DateTime::now() },
            },
        };
        let result = self
            .base
            .collection()
            .update_one(Self::live_row(tenant_id, agent_id), update)
            .await?;
        Ok(result.matched_count == 1)
    }

    /// Map of `agent_id -> pinned_zone_id` for live agents in `tenant_id` that
    /// currently hold a non-empty `pinned_zone_id`.
    pub async fn list_pinned_zone_ids(
        &self,
        tenant_id: ObjectId,
    ) -> DaoResult<std::collections::HashMap<ObjectId, String>> {
        use futures::TryStreamExt;
        let coll = self.base.collection().clone_with_type::<Document>();
        let mut cursor = coll
            .find(doc! {
                "tenant_id": tenant_id,
                "deleted_at": null,
                "pinned_zone_id": { "$type": "string", "$ne": "" },
            })
            .projection(doc! { "_id": 1, "pinned_zone_id": 1 })
            .await?;
        let mut out = std::collections::HashMap::new();
        while let Some(d) = cursor.try_next().await? {
            if let (Ok(id), Ok(zid)) = (d.get_object_id("_id"), d.get_str("pinned_zone_id")) {
                out.insert(id, zid.to_string());
            }
        }
        Ok(out)
    }

    /// Every live device the tenant has approved to serve as an org relay.
    /// Gate 3 only: whether it is also SERVING is gate 4, read off its
    /// advertised `relay-server` capability, and whether it is online is the
    /// presence path's answer — neither is this row's to give.
    pub async fn list_relay_approved(&self, tenant_id: ObjectId) -> DaoResult<Vec<Agent>> {
        self.base
            .find_many(
                doc! {
                    "tenant_id": tenant_id,
                    "deleted_at": null,
                    "peer_relay_policy.serve": true,
                },
                Some(doc! { "name": 1 }),
            )
            .await
    }

    /// FR-52 gate 2 — replace the device's cross-org access approval. A
    /// `MANAGE_AGENTS` + `REMOTE_CONTROL` admin action
    /// (`routes::external_access`), kept separate from the exec / SSH /
    /// peer-relay setters for the same reason those are separate from each
    /// other: approving one power must never be a side effect of approving
    /// another, and this one admits a stranger.
    pub async fn update_external_access_policy(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        policy: &ExternalAccessPolicy,
    ) -> DaoResult<bool> {
        let policy_bson = bson::to_bson(policy).unwrap_or(bson::Bson::Null);
        self.base
            .update_one(
                doc! { "_id": agent_id, "tenant_id": tenant_id },
                doc! { "$set": { "external_access_policy": policy_bson } },
            )
            .await
    }

    /// FR-52 — mint or rotate the device's connect code.
    ///
    /// Rotation IS the revocation story for a leaked code, so the previous
    /// value is overwritten rather than kept: a code that still resolved after
    /// being rotated away would make rotation cosmetic.
    ///
    /// ⚠️ The unique index on `connect_code` is global and covers tombstones,
    /// so a collision here is a genuine (astronomically unlikely) 60-bit
    /// birthday hit, not a soft-deleted row in the way. The caller retries;
    /// see `routes::external_access::rotate_connect_code`.
    pub async fn set_connect_code(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        code: &str,
    ) -> DaoResult<bool> {
        self.base
            .update_one(
                doc! { "_id": agent_id, "tenant_id": tenant_id },
                doc! { "$set": {
                    "connect_code": code,
                    "connect_code_rotated_at": DateTime::now(),
                } },
            )
            .await
    }

    /// FR-52 — resolve a canonical connect code to its device.
    ///
    /// ⚠️ **Live rows only.** The unique index deliberately covers tombstones
    /// so a code can never be recycled onto a different machine, but a removed
    /// device must not answer: `deleted_at: null` here is what makes removal
    /// final for external callers too, exactly as
    /// `find_live_by_tenant_and_machine` does for re-enrollment.
    ///
    /// ⚠️ Not tenant-scoped, because a stranger types a code with no org
    /// context. That is safe only because the code is not the authorization —
    /// every gate is still evaluated against the row this returns.
    pub async fn find_by_connect_code(&self, code: &str) -> DaoResult<Option<Agent>> {
        self.base
            .find_one(doc! { "connect_code": code, "deleted_at": null })
            .await
    }

    /// Every live device the tenant has approved for cross-org access. Gate 2
    /// only: whether the device itself opted in is gate 3 and lives on the
    /// host, and whether a password is set is gate 4 — neither is this row's
    /// to answer.
    pub async fn list_external_approved(&self, tenant_id: ObjectId) -> DaoResult<Vec<Agent>> {
        self.base
            .find_many(
                doc! {
                    "tenant_id": tenant_id,
                    "deleted_at": null,
                    "external_access_policy.approved": true,
                },
                Some(doc! { "name": 1 }),
            )
            .await
    }

    /// Record the DEVICE's own report on a pushed desired-config
    /// (`docs/remote-config.md`).
    ///
    /// ⚠️ Unlike every other setter on this type, the writer here is the
    /// DEVICE, not an admin — so this must never grow into a general "let the
    /// agent patch its own row" primitive. It writes one field, whose whole
    /// meaning is "this is what the host claims"; `config_audit` holds the
    /// server's own record of what was asked for, and that is the side a
    /// dispute is settled on.
    ///
    /// Last-report-wins: the question this answers is "did the current
    /// revision land?", which is about now, not about history.
    pub async fn record_config_report(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        report: &meshharbor_remote_control::models::ConfigReport,
    ) -> DaoResult<bool> {
        let report_bson = bson::to_bson(report).unwrap_or(bson::Bson::Null);
        self.base
            .update_one(
                doc! { "_id": agent_id, "tenant_id": tenant_id },
                doc! { "$set": { "config_report": report_bson } },
            )
            .await
    }

    /// FR-40 — record an operator's standing rotation order on the row (the
    /// desired state the connect-time reconcile reads). Replaces any earlier
    /// order: a rotation is idempotent in intent, and the report is matched by
    /// `request_id`, so an answer to the superseded order cannot be mistaken
    /// for an answer to this one.
    pub async fn record_key_rotation_request(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        request: &meshharbor_remote_control::models::KeyRotationRequest,
    ) -> DaoResult<bool> {
        let bson = bson::to_bson(request).unwrap_or(bson::Bson::Null);
        self.base
            .update_one(
                Self::live_row(tenant_id, agent_id),
                doc! { "$set": { "key_rotation": bson } },
            )
            .await
    }

    /// FR-40 — stamp the moment an order reached a live socket. Guarded on
    /// the `request_id` so a late delivery of a superseded order cannot mark
    /// the current one as delivered.
    pub async fn mark_key_rotation_delivered(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        request_id: &str,
    ) -> DaoResult<bool> {
        self.base
            .update_one(
                doc! {
                    "_id": agent_id,
                    "tenant_id": tenant_id,
                    "key_rotation.request_id": request_id,
                },
                doc! { "$set": { "key_rotation.delivered_at": bson::DateTime::now() } },
            )
            .await
    }

    /// FR-40 — the DEVICE's answer (same discipline as
    /// [`Self::record_config_report`]: one field, written by the device,
    /// meaning "this is what the host claims"; `key_rotation_audit` holds the
    /// server's own record of what was ordered).
    pub async fn record_key_rotation_report(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        report: &meshharbor_remote_control::models::KeyRotationReport,
    ) -> DaoResult<bool> {
        use meshharbor_remote_control::models::KeyRotationOutcome;

        let bson = bson::to_bson(report).unwrap_or(bson::Bson::Null);
        // P1b — a rotation that happened, happened. A LATER refusal for the
        // SAME order (the duplicate-delivery race: the reconnect re-received
        // the order and the device refused it under its own ceiling) must
        // not overwrite the device's `rotated`. Any report about a different
        // order, and any `rotated`, still replaces. Returns `false` when the
        // write was withheld.
        let filter = if report.outcome == KeyRotationOutcome::Rotated {
            doc! { "_id": agent_id, "tenant_id": tenant_id }
        } else {
            doc! {
                "_id": agent_id,
                "tenant_id": tenant_id,
                "$nor": [ {
                    "key_rotation_report.request_id": &report.request_id,
                    "key_rotation_report.outcome": "rotated",
                } ],
            }
        };
        self.base
            .update_one(filter, doc! { "$set": { "key_rotation_report": bson } })
            .await
    }

    /// FR-40 — what the device presented at its overlay join, as `ws::overlay`
    /// verified it. Stamped on EVERY join (not only after a rotation), so the
    /// row always carries the device's current overlay public key.
    pub async fn record_overlay_identity(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        identity: &meshharbor_remote_control::models::OverlayIdentity,
    ) -> DaoResult<bool> {
        let bson = bson::to_bson(identity).unwrap_or(bson::Bson::Null);
        self.base
            .update_one(
                doc! { "_id": agent_id, "tenant_id": tenant_id },
                doc! { "$set": { "overlay_identity": bson } },
            )
            .await
    }

    /// Replace the agent's advertised subnet-router CIDRs (mesh Phase 2). A
    /// `MANAGE_AGENTS` admin action. Callers pass already validated +
    /// canonicalized CIDR strings (see `normalize_routes` in the agent route
    /// handler); the mesh client longest-prefix-matches a LAN target IP
    /// against these to pick the covering agent. Still gated server-side by
    /// the tenant's `tunnel_policies` — routes only steer the dial, they
    /// don't authorize it.
    pub async fn update_routes(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        routes: &[String],
    ) -> DaoResult<bool> {
        let routes_bson = bson::to_bson(routes).unwrap_or(bson::Bson::Array(vec![]));
        self.base
            .update_one(
                Self::live_row(tenant_id, agent_id),
                doc! { "$set": { "routes": routes_bson } },
            )
            .await
    }

    pub async fn rename(&self, tenant: ObjectId, agent: ObjectId, name: &str) -> DaoResult<bool> {
        Ok(self
            .rename_if_revision(tenant, agent, name, None)
            .await?
            .is_some())
    }

    /// Canonical name and revision change in ONE Mongo write. None is the
    /// administrator's unconditional new intent; Some is a host's CAS proposal.
    pub async fn rename_if_revision(
        &self,
        tenant: ObjectId,
        agent: ObjectId,
        name: &str,
        expected: Option<(i64, u32)>,
    ) -> DaoResult<Option<Agent>> {
        let mut filter = Self::live_row(tenant, agent);
        filter.insert(
            "$or",
            bson::to_bson(&vec![
                doc! {"name_sync.revision":{"$exists":false}},
                doc! {"name_sync.revision":{"$lt":i64::MAX}},
            ])?,
        );
        if let Some((rev, generation)) = expected {
            if rev < 0 || rev == i64::MAX {
                return Ok(None);
            }
            filter.insert("$and", bson::to_bson(&vec![
                if rev == 0 {doc! {"$or":[{"name_sync.revision":0_i64},{"name_sync.revision":{"$exists":false}}]}} else {doc! {"name_sync.revision":rev}},
                if generation == 0 {doc! {"$or":[{"token_gen":0_i64},{"token_gen":{"$exists":false}}]}} else {doc! {"token_gen":i64::from(generation)}},
                doc! {"capabilities.rpc":{"$all":["device-name-sync"],"$nin":["organization-name-alias"]}}
            ])?);
        }
        Ok(self
            .base
            .collection()
            .find_one_and_update(
                filter,
                doc! {
                    "$set":{"name":name,"name_admin_set":true,"updated_at":DateTime::now()},
                    "$inc":{"name_sync.revision":1_i64,"name_sync.event_seq":1_i64},
                    "$unset":{"name_sync.error":""}
                },
            )
            .return_document(mongodb::options::ReturnDocument::After)
            .await?)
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
        let mut filter = Self::live_row(tenant, agent);
        filter.insert("conn_id", conn);
        filter.insert("name", name);
        if revision == 0 {
            filter.insert(
                "$or",
                bson::to_bson(&vec![
                    doc! {"name_sync.revision":0_i64},
                    doc! {"name_sync.revision":{"$exists":false}},
                ])?,
            );
        } else {
            filter.insert("name_sync.revision", revision);
        }
        if !applied {
            filter.insert("name_sync.acked_revision", doc! {"$ne":revision});
        }
        let update = if applied {
            doc! {
                "$set":{"name_sync.revision":revision,"name_sync.acked_revision":revision},
                "$unset":{"name_sync.error":""},"$inc":{"name_sync.event_seq":1_i64}
            }
        } else {
            doc! {
                "$set":{"name_sync.revision":revision,"name_sync.error":error.unwrap_or_else(||"device persistence failed".into())},
                "$inc":{"name_sync.event_seq":1_i64}
            }
        };
        Ok(self
            .base
            .collection()
            .find_one_and_update(filter, update)
            .return_document(mongodb::options::ReturnDocument::After)
            .await?)
    }
    pub async fn name_connected(
        &self,
        tenant: ObjectId,
        agent: ObjectId,
        conn: &str,
    ) -> DaoResult<Option<Agent>> {
        let mut filter = Self::live_row(tenant, agent);
        filter.insert("conn_id", conn);
        self.base.find_one(filter).await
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
        let rows = self
            .base
            .find_many(
                doc! {
                    "tenant_id": tenant_id,
                    "deleted_at": bson::Bson::Null,
                    "_id": { "$ne": exclude_agent_id },
                },
                None,
            )
            .await?;
        Ok(rows.into_iter().any(|a| {
            let effective = a
                .display_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(a.name.trim());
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
        let update = match display_name {
            Some(v) => doc! { "$set": { "display_name": v } },
            None => doc! { "$unset": { "display_name": "" } },
        };
        self.base
            .update_one(Self::live_row(tenant_id, agent_id), update)
            .await
    }

    /// Replace the device's whole tag list (the UI edits it as a set).
    pub async fn set_tags(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        tags: &[String],
    ) -> DaoResult<bool> {
        self.base
            .update_one(
                Self::live_row(tenant_id, agent_id),
                doc! { "$set": { "tags": tags.to_vec() } },
            )
            .await
    }

    /// FR-105 — record what this device's SYSTEM service published about its
    /// SSH endpoint. Written only while the row is LIVE and still carries the
    /// anchor the publishing credential named, so a publish racing a
    /// re-anchor, an un-anchor or a removal writes nothing (`false`).
    ///
    /// Periodic same-content republishes (`REPUBLISH_EVERY = 6h` or daemon
    /// restarts) refresh only `published_at` without advancing
    /// `access_policy_rev`; only a change to `host_pubkey`, `ceiling`,
    /// `anchor_id`, or `one_command` advances the revision.
    pub async fn publish_ssh_service(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        endpoint: &meshharbor_remote_control::models::SshServiceEndpoint,
    ) -> DaoResult<bool> {
        let mut filter = Self::live_row(tenant_id, agent_id);
        filter.insert("exec_anchor.anchor_id", endpoint.anchor_id.as_str());
        let ceiling_bson = bson::to_bson(&endpoint.ceiling)?;
        let endpoint_bson = bson::to_bson(endpoint)?;
        let mut same_fields = doc! {
            "ssh_service.host_pubkey": endpoint.host_pubkey.as_str(),
            "ssh_service.ceiling": ceiling_bson,
            "ssh_service.anchor_id": endpoint.anchor_id.as_str(),
        };
        if endpoint.one_command {
            same_fields.insert("ssh_service.one_command", true);
        } else {
            same_fields.insert(
                "$or",
                bson::bson!([
                    { "ssh_service.one_command": false },
                    { "ssh_service.one_command": { "$exists": false } },
                ]),
            );
        }
        let mut unchanged = filter.clone();
        unchanged.extend(same_fields.clone());
        let mut changed = filter.clone();
        changed.insert("$nor", vec![same_fields]);
        let collection = self.base.collection();
        for _ in 0..3 {
            if collection
                .update_one(
                    unchanged.clone(),
                    doc! {
                        "$set": {
                            "ssh_service.published_at": endpoint.published_at,
                            "ssh_service.one_command": endpoint.one_command,
                            "updated_at": DateTime::now(),
                        }
                    },
                )
                .await?
                .matched_count
                > 0
            {
                return Ok(true);
            }
            if self
                .update_agent_security_filtered(
                    changed.clone(),
                    doc! { "$set": { "ssh_service": endpoint_bson.clone() } },
                )
                .await?
            {
                return Ok(true);
            }
            if collection.find_one(filter.clone()).await?.is_none() {
                return Ok(false);
            }
        }
        Err(super::base::DaoError::Validation(
            "Agent SSH service endpoint changed concurrently; retry".into(),
        ))
    }

    /// Tombstone a LIVE row. `deleted_at` is the removal time and is written
    /// once: a repeat on a tombstone matches nothing and reports `false`
    /// rather than re-stamping it. The route 404s a repeat `DELETE` before
    /// reaching here (#1821); this keeps the removal hooks' and the archive
    /// sweep's calls to the same answer.
    ///
    /// #2133: a removal also ENDS the device's FR-94 exec anchor, in the same
    /// update. Enrolling the same machine again revives this row in place
    /// ([`Self::rehydrate`]), and an anchor left here would revive with it.
    /// The service credential still on the machine's disk would then be
    /// accepted again, with no elevated step. Removing a device must do at
    /// least what un-anchoring it does.
    ///
    /// FR-103: the same update advances `token_gen`, so every agent token
    /// minted before the removal is refused from now on, including after a
    /// revival: re-enrollment mints at the new generation. `rehydrate`
    /// touches neither field, because re-enrolling a LIVE device keeps both.
    pub async fn soft_delete(&self, tenant_id: ObjectId, agent_id: ObjectId) -> DaoResult<bool> {
        self.update_agent_security_filtered(
            Self::live_row(tenant_id, agent_id),
            doc! {
                "$set": { "deleted_at": DateTime::now() },
                "$unset": { "exec_anchor": "" },
                "$inc": { "token_gen": 1 },
            },
        )
        .await
    }

    /// FR-103: record the `exp` (unix seconds) of the token a device just
    /// connected with, for the device list's "credential expires". `None`
    /// clears `token_exp` when the device holds a non-expiring credential.
    /// Best-effort by design: the caller logs a failure and carries on.
    pub async fn stamp_token_exp(
        &self,
        agent_id: ObjectId,
        exp_unix: Option<i64>,
    ) -> DaoResult<bool> {
        let update = match exp_unix {
            Some(ts) => doc! { "$set": { "token_exp": DateTime::from_millis(ts.saturating_mul(1000)) } },
            None => doc! { "$unset": { "token_exp": "" } },
        };
        self.base.update_by_id(agent_id, update).await
    }

    /// FR-51 — remove an EPHEMERAL row outright. The `(tenant_id, machine_id)`
    /// unique index is not partial on `deleted_at`, so a tombstoned ephemeral
    /// row would reserve its random, never-reused machine_id forever — every
    /// reaped CI run would permanently burn an index entry. Guarded on
    /// `ephemeral: true` in the filter so this can never hard-delete a
    /// permanent device, whatever the caller believed about the row.
    pub async fn hard_delete_ephemeral(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<bool> {
        let n = self
            .base
            .hard_delete(doc! {
                "_id": agent_id,
                "tenant_id": tenant_id,
                "ephemeral": true,
            })
            .await?;
        Ok(n > 0)
    }

    /// Remove an agent row outright by `(tenant_id, agent_id)`.
    ///
    /// Used when removing a live pure invite-created temporary device so its
    /// `(tenant_id, machine_id)` unique index slot is freed without setting
    /// `ephemeral: true`. Callers are responsible for verifying the row is not
    /// a permanent, converted, or personal device. For soft-deleted tombstones,
    /// use [`Self::hard_delete_tombstone_by_id`] instead.
    pub async fn hard_delete_by_id(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<bool> {
        let n = self
            .base
            .hard_delete(doc! {
                "_id": agent_id,
                "tenant_id": tenant_id,
            })
            .await?;
        Ok(n > 0)
    }

    fn tombstone_row(tenant_id: ObjectId, agent_id: ObjectId) -> Document {
        doc! {
            "_id": agent_id,
            "tenant_id": tenant_id,
            "deleted_at": { "$ne": bson::Bson::Null },
        }
    }

    /// Remove a soft-deleted agent tombstone outright by `(tenant_id, agent_id)`.
    ///
    /// Guarded on `deleted_at: { $ne: null }` so a concurrent rehydration that
    /// revived the row between lookup and delete can never have its live row
    /// deleted. Used for pre-upgrade stale former-temporary tombstones so their
    /// `(tenant_id, machine_id)` unique index slot is freed cleanly before
    /// inserting a fresh device row.
    pub async fn hard_delete_tombstone_by_id(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<bool> {
        let n = self
            .base
            .hard_delete(Self::tombstone_row(tenant_id, agent_id))
            .await?;
        Ok(n > 0)
    }

    /// FR-51 — rows the reaper should LOOK AT: live, ephemeral, and silent for
    /// at least the floor TTL. Deliberately its own query, never the presence
    /// sweep's scan set — `run_presence_sweep` settles an absent row to
    /// `last_presence: "offline"`, after which it matches neither branch of
    /// `find_presence_scan_set` and is never scanned again, so a reaper hung
    /// off that loop would see each row exactly once and any deadline longer
    /// than one sweep interval would silently never fire.
    ///
    /// This is only the CANDIDATE set (pre-filtered by the 60 s floor so the
    /// fetch stays tiny); the reaper re-checks each row against its own
    /// effective TTL and against live presence before removing anything.
    pub async fn find_ephemeral_reap_candidates(
        &self,
        min_silence_ms: i64,
    ) -> DaoResult<Vec<Agent>> {
        let cutoff = DateTime::from_millis(DateTime::now().timestamp_millis() - min_silence_ms);
        self.base
            .find_many(
                doc! {
                    "ephemeral": true,
                    "deleted_at": null,
                    "last_seen_at": { "$lt": cutoff },
                },
                None,
            )
            .await
    }

    /// FR-51 — stamp a row ephemeral (with an optional per-device TTL
    /// override). P2's enrollment path sets this at CREATE time from the
    /// enrollment key; this setter exists for the reaper's tests and for
    /// backfilling a row minted before its key's flag was honoured. There is
    /// deliberately no inverse: a device never becomes permanent again — the
    /// two directions must not be crossable after the fact.
    pub async fn set_ephemeral(
        &self,
        agent_id: ObjectId,
        ttl_secs: Option<u64>,
    ) -> DaoResult<bool> {
        let ttl_bson = match ttl_secs {
            Some(t) => bson::Bson::Int64(t as i64),
            None => bson::Bson::Null,
        };
        self.base
            .update_by_id(
                agent_id,
                doc! { "$set": { "ephemeral": true, "ephemeral_ttl_secs": ttl_bson } },
            )
            .await
    }

    /// Reassign the device owner (a `MANAGE_AGENTS` admin action). Leaves
    /// `enrolled_by` untouched — that's the audit trail of who first enrolled it.
    pub async fn update_owner(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        owner_user_id: ObjectId,
    ) -> DaoResult<bool> {
        self.update_child_access_policy(
            tenant_id,
            agent_id,
            doc! { "owner_user_id": owner_user_id },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tombstone_row_filter_guards_on_non_null_deleted_at() {
        let tid = ObjectId::new();
        let aid = ObjectId::new();
        let filter = AgentDao::tombstone_row(tid, aid);
        assert_eq!(filter.get_object_id("_id").unwrap(), aid);
        assert_eq!(filter.get_object_id("tenant_id").unwrap(), tid);
        assert_eq!(
            filter.get_document("deleted_at").unwrap(),
            &doc! { "$ne": bson::Bson::Null }
        );
    }
}
