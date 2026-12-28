// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Centralized External-Access Zero-Trust Containment (`DeviceTrust::ReceiveOnly`) PDP.
//!
//! Whenever a device (or any sibling enrollment in its physical `host_family`)
//! is exposed to an external account or organization via `device_share_grants`
//! or `device_invites`, the entire host family persistently enters
//! `external_contained = true` (`DeviceTrust::ReceiveOnly`).
//!
//! All checks in this module are strictly **fail-closed**: any storage error
//! returns `Err(ApiError::ServiceUnavailable(...))` and callers MUST deny.

mod management;
pub use management::owner_has_recovery_on;

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use meshharbor_db::{
    models::DeviceShareGrant,
    sqlx::{self, Row},
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_services::dao::{
    agent::{AgentDao, ContainmentUpdateMode},
    base::PgDaoHelpers,
    device_share::DeviceShareDao,
};
use serde::Deserialize;

use crate::grants::{self, Capability};
use crate::{ApiError, Core};

const HOST_FAMILY_BOUND: usize = 100;
const MAX_HOST_FAMILY_LOCK_RETRIES: usize = 4;

/// Deterministic ascending-`id` row lock shared by EVERY host-family containment
/// and trust-restoration transaction so concurrent `self_link`, `enroll`,
/// `device_share::create`, and `restore-trust` serialize without deadlocks.
pub const LOCK_HOST_FAMILY_AGENTS_SQL: &str = "\
    SELECT id, tenant_id, owner_user_id, deleted_at, external_contained, external_exposure_epoch \
    FROM agents \
    WHERE id = ANY($1) \
    ORDER BY id ASC \
    FOR UPDATE";

/// Active/pending `device_invites` exposure predicate evaluated across a
/// host family (reused both outside and inside `FOR UPDATE` transactions).
/// Uses indexed candidate selection across `agent_id`, `staged_agent_id`, and
/// the GIN `jsonb_path_ops` index on `hosts` instead of expanding every row's JSON.
pub const ACTIVE_INVITE_EXPOSURE_SQL: &str = "\
    WITH candidate_invites AS ( \
        SELECT id FROM device_invites WHERE agent_id = ANY($1) \
        UNION \
        SELECT id FROM device_invites WHERE staged_agent_id = ANY($1) \
        UNION \
        SELECT di.id \
        FROM unnest($1::text[]) AS a(agent_id) \
        JOIN device_invites di \
          ON di.hosts @> jsonb_build_array(jsonb_build_object('agent_id', a.agent_id)) \
    ) \
    SELECT EXISTS( \
        SELECT 1 \
        FROM candidate_invites c \
        JOIN device_invites di ON di.id = c.id \
        WHERE (di.state <> 'ended' AND di.access_until > $2) \
           OR di.revocation_pending = TRUE \
           OR di.activation_pending = TRUE \
           OR di.removal_pending = TRUE \
    )";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LockedHostFamilyMember {
    pub id: ObjectId,
    pub tenant_id: ObjectId,
    pub owner_user_id: ObjectId,
    pub deleted_at: Option<DateTime<Utc>>,
    pub external_contained: bool,
    pub external_exposure_epoch: u64,
}

/// Result of [`engage_host_family_containment_for_share`]: the updated
/// `(agent_id, tenant_id)` pairs plus the exact post-commit
/// `external_exposure_epoch` established on the seed device so
/// [`insert_share_grant_if_still_contained`] can detect any concurrent
/// `restore-trust` that raced during the network ack barrier (R3-#5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngagedContainmentSnapshot {
    pub pairs: Vec<(ObjectId, ObjectId)>,
    pub seed_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostFamilyRestorationPlan {
    /// Sorted unique agent IDs passed to `AgentDao::restore_external_trust_batch_on`
    /// in ONE atomic SQL statement: includes seed + all live contained siblings
    /// + any live uncontained epoch-0 siblings (R3-#6, stamped to epoch >= 1
    /// while preserving their existing policies verbatim).
    pub batch_update_ids: Vec<ObjectId>,
    /// Agent IDs actually restored from containment (seed + previously contained
    /// live siblings), used to populate `HostFamilyTrustRestoreResult::restored_pairs`.
    pub restored_id_set: HashSet<ObjectId>,
    /// Deduplicated live `(agent_id, tenant_id)` pairs across the host family
    /// whose caches and overlay authority must be refreshed after commit.
    pub refresh_pairs: Vec<(ObjectId, ObjectId)>,
}

/// Result of [`restore_host_family_trust`] after atomically committing all
/// eligible host-family restorations inside a single PostgreSQL transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFamilyTrustRestoreResult {
    /// Deduplicated `(agent_id, tenant_id)` rows updated by the batch
    /// `UPDATE agents SET external_contained = FALSE ...`, seed agent first.
    pub restored_pairs: Vec<(ObjectId, ObjectId)>,
    /// Deduplicated live `(agent_id, tenant_id)` pairs across the host family
    /// whose caches and overlay authority must be invalidated and refreshed
    /// AFTER transaction commit (seed first, includes every restored member and
    /// any live sibling that may have inherited cross-tenant `machine_id`
    /// containment).
    pub refresh_pairs: Vec<(ObjectId, ObjectId)>,
}

/// Per-agent containment projection used by overlay netmap shaping, DERP ACL
/// compilation, service registry, VPN, and managed-forward checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ContainmentFact {
    pub contained: bool,
    pub exposure_epoch: u64,
}

/// Active infrastructure role flags collected across a host family before
/// allowing external sharing or device-invitation attachment.
///
/// Regular endpoints (even with SSH, Remote Desktop, GPU server monitoring, or
/// unapproved `advertised_routes`) have all flags `false` and remain shareable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InfrastructureRoleSnapshot {
    pub peer_relay_serve: bool,
    pub has_backbone_edges: bool,
    pub has_agent_routes: bool,
    pub is_exit_node: bool,
    pub has_approved_overlay_routes: bool,
    pub vpn_role_active: bool,
    pub vpn_gateway_active: bool,
    pub managed_forward_ingress: bool,
    pub public_ingress_edge: bool,
}

impl InfrastructureRoleSnapshot {
    /// Returns the human-readable conflict reason if any infrastructure role is active.
    pub fn conflict_reason(&self) -> Option<&'static str> {
        if self.peer_relay_serve || self.has_backbone_edges {
            return Some(
                "Infrastructure node conflict: active org/backbone relay nodes cannot be shared externally or attached to device invitations",
            );
        }
        if self.is_exit_node || self.has_approved_overlay_routes || self.has_agent_routes {
            return Some(
                "Infrastructure node conflict: active subnet router or exit nodes cannot be shared externally or attached to device invitations",
            );
        }
        if self.vpn_role_active || self.vpn_gateway_active {
            return Some(
                "Infrastructure node conflict: active VPN entry, exit, or gateway nodes cannot be shared externally or attached to device invitations",
            );
        }
        if self.managed_forward_ingress {
            return Some(
                "Infrastructure node conflict: active managed-forward ingress nodes cannot be shared externally or attached to device invitations",
            );
        }
        if self.public_ingress_edge {
            return Some(
                "Infrastructure node conflict: active public-ingress edge gateways cannot be shared externally or attached to device invitations",
            );
        }
        None
    }
}

#[derive(Debug, Clone, Deserialize)]
struct InviteHostLink {
    agent_id: ObjectId,
}

fn storage_unavailable(msg: &str) -> ApiError {
    ApiError::ServiceUnavailable(msg.to_string())
}

/// Collect `seed_agent_id` plus every sibling enrollment in its physical
/// `host_family`:
/// - agents sharing any non-empty `machine_id` (across tenants), AND
/// - agents transitively linked via `device_invites.agent_id`,
///   `device_invites.staged_agent_id`, or `device_invites.hosts` entries.
///
/// Bounded by `HOST_FAMILY_BOUND` and fail-closed on DB errors.
pub async fn collect_host_family_agent_ids(
    core: &Core,
    seed_agent_id: ObjectId,
) -> Result<Vec<ObjectId>, ApiError> {
    let err_msg = "Could not verify device host-family membership";
    let mut conn = core
        .db
        .pool()
        .acquire()
        .await
        .map_err(|_| storage_unavailable(err_msg))?;
    collect_host_family_agent_ids_on(&mut conn, seed_agent_id).await
}

async fn collect_host_family_agent_ids_on(
    conn: &mut sqlx::PgConnection,
    seed_agent_id: ObjectId,
) -> Result<Vec<ObjectId>, ApiError> {
    let err_msg = "Could not verify device host-family membership";
    let mut visited: HashSet<ObjectId> = HashSet::new();
    let mut frontier: Vec<ObjectId> = vec![seed_agent_id];
    visited.insert(seed_agent_id);

    while !frontier.is_empty() {
        let batch = std::mem::take(&mut frontier);
        let mut discovered: Vec<ObjectId> = Vec::new();

        // 1. Sibling enrollments sharing a non-empty `machine_id` across tenants.
        let machine_rows = sqlx::query(
            "SELECT DISTINCT machine_id \
             FROM agents \
             WHERE id = ANY($1) \
               AND machine_id <> ''",
        )
        .bind(&batch)
        .fetch_all(&mut *conn)
        .await
        .map_err(|_| storage_unavailable(err_msg))?;
        let machine_ids: Vec<String> = machine_rows
            .iter()
            .filter_map(|r| r.try_get::<String, _>("machine_id").ok())
            .filter(|m| !m.trim().is_empty())
            .collect();
        if !machine_ids.is_empty() {
            let sibling_rows = sqlx::query(
                "SELECT id \
                 FROM agents \
                 WHERE machine_id = ANY($1) \
                   AND machine_id <> '' \
                   AND deleted_at IS NULL \
                   AND NOT is_guest \
                 ORDER BY id ASC \
                 LIMIT $2",
            )
            .bind(&machine_ids)
            .bind((HOST_FAMILY_BOUND + 1) as i64)
            .fetch_all(&mut *conn)
            .await
            .map_err(|_| storage_unavailable(err_msg))?;
            if sibling_rows.len() > HOST_FAMILY_BOUND {
                return Err(storage_unavailable(
                    "Host-family machine_id component exceeds verification bound",
                ));
            }
            for row in sibling_rows {
                let id: ObjectId = row.try_get("id").map_err(|_| storage_unavailable(err_msg))?;
                discovered.push(id);
            }
        }

        // 2. Enrollments linked through `device_invites` (`agent_id`, `staged_agent_id`, `hosts`).
        // Intentionally traverses historical links (no active-only filter) using indexed candidates.
        let invite_rows = sqlx::query(
            "WITH candidate_invites AS ( \
                 SELECT id FROM device_invites WHERE agent_id = ANY($1) \
                 UNION \
                 SELECT id FROM device_invites WHERE staged_agent_id = ANY($1) \
                 UNION \
                 SELECT di.id \
                 FROM unnest($1::text[]) AS a(agent_id) \
                 JOIN device_invites di \
                   ON di.hosts @> jsonb_build_array(jsonb_build_object('agent_id', a.agent_id)) \
             ) \
             SELECT di.agent_id, di.staged_agent_id, di.hosts \
             FROM candidate_invites c \
             JOIN device_invites di ON di.id = c.id \
             ORDER BY di.id ASC \
             LIMIT $2",
        )
        .bind(&batch)
        .bind((HOST_FAMILY_BOUND + 1) as i64)
        .fetch_all(&mut *conn)
        .await
        .map_err(|_| storage_unavailable(err_msg))?;
        if invite_rows.len() > HOST_FAMILY_BOUND {
            return Err(storage_unavailable(
                "Host-family invitation component exceeds verification bound",
            ));
        }
        for row in invite_rows {
            if let Some(aid) = row
                .try_get::<Option<ObjectId>, _>("agent_id")
                .map_err(|_| storage_unavailable(err_msg))?
            {
                discovered.push(aid);
            }
            if let Some(staged) = row
                .try_get::<Option<ObjectId>, _>("staged_agent_id")
                .map_err(|_| storage_unavailable(err_msg))?
            {
                discovered.push(staged);
            }
            let hosts_val: serde_json::Value = row
                .try_get("hosts")
                .map_err(|_| storage_unavailable(err_msg))?;
            let hosts: Vec<InviteHostLink> =
                PgDaoHelpers::from_jsonb(hosts_val).map_err(|_| storage_unavailable(err_msg))?;
            for h in hosts {
                discovered.push(h.agent_id);
            }
        }

        for id in discovered {
            if visited.insert(id) {
                if visited.len() > HOST_FAMILY_BOUND {
                    return Err(storage_unavailable(
                        "Host-family component exceeds verification bound",
                    ));
                }
                frontier.push(id);
            }
        }
    }

    let mut out: Vec<ObjectId> = visited.into_iter().collect();
    out.sort();
    Ok(out)
}

// Keep the single-device and policy inventory lookups consistent even before
// a sibling's persisted containment flag has been reconciled.
const EXPOSED_MACHINE_IDS: &str = "
    SELECT DISTINCT s.machine_id FROM agents s
    WHERE s.machine_id = ANY($1) AND s.machine_id <> '' AND s.deleted_at IS NULL
    AND (
        (s.external_contained = TRUE AND NOT s.is_guest)
        OR EXISTS (
            SELECT 1 FROM device_share_grants g
            WHERE g.device_id = s.id
              AND g.revoked_at IS NULL
              AND g.created_at <= $2
              AND g.expires_at > $2
              AND NOT (
                  g.trusted_share
                  AND EXISTS (
                      SELECT 1 FROM tenants t
                      WHERE t.id = g.tenant_id
                        AND t.owner_id = g.owner_user_id
                        AND t.deleted_at IS NULL
                        AND NOT t.is_archived
                  )
              )
        )
        OR EXISTS (
            SELECT 1 FROM device_invites di
            WHERE (
                di.agent_id = s.id
                OR di.staged_agent_id = s.id
                OR di.hosts @> jsonb_build_array(jsonb_build_object('agent_id', s.id))
            )
            AND (
                (di.state IN ('enrolled', 'redeemed') AND di.access_until > $2)
                OR di.revocation_pending = TRUE
                OR di.activation_pending = TRUE
                OR di.removal_pending = TRUE
            )
        )
    )";

/// Fail-closed check for whether `agent_id` is currently externally contained
/// (`DeviceTrust::ReceiveOnly`).
///
/// Returns `Ok(true)` if ANY of the following holds:
/// 1. The agent row does not exist (fail-closed) OR `agents.external_contained = TRUE`.
/// 2. An active (unrevoked, unexpired) `device_share_grants` row targets `agent_id`.
/// 3. Any live/pending `device_invites` row references `agent_id` (`agent_id`,
///    `staged_agent_id`, or `hosts`).
/// 4. Any live sibling enrollment sharing its non-empty `machine_id` is contained
///    or actively exposed via shares/invites.
///
/// Returns `Err(ApiError::ServiceUnavailable)` on any DB error — callers MUST deny.
pub async fn is_agent_contained(
    core: &Core,
    agent_id: ObjectId,
    now: DateTime<Utc>,
) -> Result<bool, ApiError> {
    let err_msg = "Could not verify device containment state";
    let pool = core.db.pool();

    let row = sqlx::query(
        "SELECT external_contained, is_guest, machine_id FROM agents WHERE id = $1",
    )
    .bind(agent_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| storage_unavailable(err_msg))?;
    let Some(row) = row else {
        // Fail closed when the agent row cannot be found.
        return Ok(true);
    };
    let persisted: bool = row
        .try_get("external_contained")
        .map_err(|_| storage_unavailable(err_msg))?;
    let is_guest: bool = row
        .try_get("is_guest")
        .map_err(|_| storage_unavailable(err_msg))?;
    if persisted || is_guest {
        return Ok(true);
    }

    if DeviceShareDao::new(&core.db)
        .has_active_untrusted_for_device(agent_id, now)
        .await
        .map_err(|_| storage_unavailable(err_msg))?
    {
        return Ok(true);
    }

    let host_probe = serde_json::json!([{ "agent_id": agent_id.to_hex() }]);
    let has_invite: bool = sqlx::query_scalar(
        "SELECT EXISTS( \
             SELECT 1 \
             FROM device_invites \
             WHERE ( \
                 agent_id = $1 \
                 OR staged_agent_id = $1 \
                 OR hosts @> $2::jsonb \
             ) \
             AND ( \
                 (state IN ('enrolled', 'redeemed') AND access_until > $3) \
                 OR revocation_pending = TRUE \
                 OR activation_pending = TRUE \
                 OR removal_pending = TRUE \
             ) \
         )",
    )
    .bind(agent_id)
    .bind(&host_probe)
    .bind(now)
    .fetch_one(pool)
    .await
    .map_err(|_| storage_unavailable(err_msg))?;
    if has_invite {
        return Ok(true);
    }

    let machine_id: String = row
        .try_get("machine_id")
        .map_err(|_| storage_unavailable(err_msg))?;
    let trimmed_mid = machine_id.trim();
    if !trimmed_mid.is_empty() {
        let sibling_exposed = sqlx::query_scalar::<_, String>(EXPOSED_MACHINE_IDS)
            .bind([trimmed_mid])
            .bind(now)
            .fetch_optional(pool)
            .await
            .map_err(|_| storage_unavailable(err_msg))?
            .is_some();
        if sibling_exposed {
            return Ok(true);
        }
    }

    Ok(false)
}

/// Batched, fail-closed lookup of `(contained, exposure_epoch)` for every live
/// agent in `tenant_id` (combining persisted `agents.external_contained`,
/// active `device_share_grants`, live/pending `device_invites`, and cross-tenant
/// `machine_id` siblings).
pub async fn contained_agents_in_tenant(
    core: &Core,
    tenant_id: ObjectId,
    now: DateTime<Utc>,
) -> Result<HashMap<ObjectId, ContainmentFact>, ApiError> {
    let err_msg = "Could not load tenant containment state";
    let pool = core.db.pool();

    let rows = sqlx::query(
        "SELECT id, external_contained, is_guest, external_exposure_epoch, machine_id \
         FROM agents \
         WHERE tenant_id = $1 AND deleted_at IS NULL",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
    .map_err(|_| storage_unavailable(err_msg))?;

    let mut facts: HashMap<ObjectId, ContainmentFact> = HashMap::with_capacity(rows.len());
    let mut all_ids: Vec<ObjectId> = Vec::with_capacity(rows.len());
    let mut uncontained_machines: HashMap<String, Vec<ObjectId>> = HashMap::new();

    for r in rows {
        let id: ObjectId = r.try_get("id").map_err(|_| storage_unavailable(err_msg))?;
        let persisted: bool = r
            .try_get("external_contained")
            .map_err(|_| storage_unavailable(err_msg))?;
        let is_guest: bool = r
            .try_get("is_guest")
            .map_err(|_| storage_unavailable(err_msg))?;
        let epoch_i64: i64 = r
            .try_get("external_exposure_epoch")
            .map_err(|_| storage_unavailable(err_msg))?;
        let raw_epoch = u64::try_from(epoch_i64).unwrap_or(0);
        let contained = persisted || is_guest;
        let epoch = if is_guest {
            raw_epoch.max(1)
        } else {
            raw_epoch
        };
        let machine_id: String = r
            .try_get("machine_id")
            .map_err(|_| storage_unavailable(err_msg))?;
        all_ids.push(id);
        facts.insert(
            id,
            ContainmentFact {
                contained,
                exposure_epoch: epoch,
            },
        );
        if !contained {
            let trimmed = machine_id.trim();
            if !trimmed.is_empty() {
                uncontained_machines
                    .entry(trimmed.to_string())
                    .or_default()
                    .push(id);
            }
        }
    }

    if all_ids.is_empty() {
        return Ok(facts);
    }

    // Active containment-enforcing device_share_grants for any agent in this tenant.
    let shared_rows = sqlx::query(
        "SELECT DISTINCT g.device_id \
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
           )",
    )
    .bind(&all_ids)
    .bind(now)
    .fetch_all(pool)
    .await
    .map_err(|_| storage_unavailable(err_msg))?;
    for r in shared_rows {
        let id: ObjectId = r
            .try_get("device_id")
            .map_err(|_| storage_unavailable(err_msg))?;
        if let Some(f) = facts.get_mut(&id) {
            f.contained = true;
            f.exposure_epoch = f.exposure_epoch.max(1);
        }
    }

    // Live or pending device_invites referencing any agent in this tenant.
    let id_set: HashSet<ObjectId> = all_ids.iter().copied().collect();
    let invite_rows = sqlx::query(
        "WITH candidate_invites AS ( \
             SELECT id FROM device_invites WHERE agent_id = ANY($1) \
             UNION \
             SELECT id FROM device_invites WHERE staged_agent_id = ANY($1) \
             UNION \
             SELECT di.id \
             FROM unnest($1::text[]) AS a(agent_id) \
             JOIN device_invites di \
               ON di.hosts @> jsonb_build_array(jsonb_build_object('agent_id', a.agent_id)) \
         ) \
         SELECT di.agent_id, di.staged_agent_id, di.hosts \
         FROM candidate_invites c \
         JOIN device_invites di ON di.id = c.id \
         WHERE (di.state IN ('enrolled', 'redeemed') AND di.access_until > $2) \
            OR di.revocation_pending = TRUE \
            OR di.activation_pending = TRUE \
            OR di.removal_pending = TRUE",
    )
    .bind(&all_ids)
    .bind(now)
    .fetch_all(pool)
    .await
    .map_err(|_| storage_unavailable(err_msg))?;
    for r in invite_rows {
        if let Some(aid) = r
            .try_get::<Option<ObjectId>, _>("agent_id")
            .map_err(|_| storage_unavailable(err_msg))?
            && let Some(f) = facts.get_mut(&aid)
        {
            f.contained = true;
            f.exposure_epoch = f.exposure_epoch.max(1);
        }
        if let Some(staged) = r
            .try_get::<Option<ObjectId>, _>("staged_agent_id")
            .map_err(|_| storage_unavailable(err_msg))?
            && let Some(f) = facts.get_mut(&staged)
        {
            f.contained = true;
            f.exposure_epoch = f.exposure_epoch.max(1);
        }
        let hosts_val: serde_json::Value = r
            .try_get("hosts")
            .map_err(|_| storage_unavailable(err_msg))?;
        let hosts: Vec<InviteHostLink> =
            PgDaoHelpers::from_jsonb(hosts_val).map_err(|_| storage_unavailable(err_msg))?;
        for h in hosts {
            if id_set.contains(&h.agent_id)
                && let Some(f) = facts.get_mut(&h.agent_id)
            {
                f.contained = true;
                f.exposure_epoch = f.exposure_epoch.max(1);
            }
        }
    }

    // Cross-tenant sibling containment via shared non-empty `machine_id`.
    if !uncontained_machines.is_empty() {
        let mids: Vec<String> = uncontained_machines.keys().cloned().collect();
        let contained_mids = sqlx::query_scalar::<_, String>(EXPOSED_MACHINE_IDS)
            .bind(&mids)
            .bind(now)
            .fetch_all(pool)
            .await
            .map_err(|_| storage_unavailable(err_msg))?;
        for mid in contained_mids {
            if let Some(aids) = uncontained_machines.get(&mid) {
                for aid in aids {
                    if let Some(f) = facts.get_mut(aid) {
                        f.contained = true;
                        f.exposure_epoch = f.exposure_epoch.max(1);
                    }
                }
            }
        }
    }

    Ok(facts)
}

/// Return `true` iff ANY agent in `agent_ids` still has an active
/// `device_share_grants` row or a live/pending `device_invites` row.
/// Used by `restore-trust` to ensure containment cannot be cleared while any
/// external exposure remains active across the host family.
pub async fn has_active_external_exposure(
    core: &Core,
    agent_ids: &[ObjectId],
    now: DateTime<Utc>,
) -> Result<bool, ApiError> {
    if agent_ids.is_empty() {
        return Ok(false);
    }
    let err_msg = "Could not verify active external exposure state";
    let mut conn = core
        .db
        .pool()
        .acquire()
        .await
        .map_err(|_| storage_unavailable(err_msg))?;
    has_active_external_exposure_on(&mut conn, agent_ids, now).await
}

async fn has_active_external_exposure_on(
    conn: &mut sqlx::PgConnection,
    agent_ids: &[ObjectId],
    now: DateTime<Utc>,
) -> Result<bool, ApiError> {
    if agent_ids.is_empty() {
        return Ok(false);
    }
    let err_msg = "Could not verify active external exposure state";
    if DeviceShareDao::has_active_untrusted_for_devices_on(&mut *conn, agent_ids, now)
        .await
        .map_err(|_| storage_unavailable(err_msg))?
    {
        return Ok(true);
    }

    let has_invite: bool = sqlx::query_scalar(ACTIVE_INVITE_EXPOSURE_SQL)
        .bind(agent_ids)
        .bind(now)
        .fetch_one(&mut *conn)
        .await
        .map_err(|_| storage_unavailable(err_msg))?;

    Ok(has_invite)
}

async fn lock_host_family_rows_in_tx(
    conn: &mut sqlx::PgConnection,
    family_ids: &[ObjectId],
) -> Result<Vec<LockedHostFamilyMember>, ApiError> {
    if family_ids.is_empty() {
        return Ok(Vec::new());
    }
    let err_msg = "Could not lock host-family containment rows";
    let rows = sqlx::query(LOCK_HOST_FAMILY_AGENTS_SQL)
        .bind(family_ids)
        .fetch_all(conn)
        .await
        .map_err(|_| storage_unavailable(err_msg))?;
    let mut members = Vec::with_capacity(rows.len());
    for row in rows {
        let epoch_i64: i64 = row
            .try_get("external_exposure_epoch")
            .map_err(|_| storage_unavailable(err_msg))?;
        members.push(LockedHostFamilyMember {
            id: row.try_get("id").map_err(|_| storage_unavailable(err_msg))?,
            tenant_id: row
                .try_get("tenant_id")
                .map_err(|_| storage_unavailable(err_msg))?,
            owner_user_id: row
                .try_get("owner_user_id")
                .map_err(|_| storage_unavailable(err_msg))?,
            deleted_at: row
                .try_get("deleted_at")
                .map_err(|_| storage_unavailable(err_msg))?,
            external_contained: row
                .try_get("external_contained")
                .map_err(|_| storage_unavailable(err_msg))?,
            external_exposure_epoch: u64::try_from(epoch_i64).unwrap_or(0),
        });
    }
    Ok(members)
}

/// Begin a PostgreSQL transaction and lock the closed physical `host_family`
/// in strict global ascending `agents.id` order (`ORDER BY id ASC FOR UPDATE`).
///
/// If a concurrent enrollment or host link expanded the family before our locks
/// were acquired, the transaction is rolled back and retried from scratch so
/// row locks are NEVER acquired out of ascending `id` order (zero deadlocks).
async fn begin_locked_host_family_tx<'a>(
    core: &'a Core,
    seed_agent_id: ObjectId,
    voluntary: Option<(ObjectId, ObjectId)>,
    authority: Option<(&grants::ExposureAuthority, &[(ObjectId, ObjectId)])>,
) -> Result<
    (
        sqlx::Transaction<'a, sqlx::Postgres>,
        Vec<ObjectId>,
        Vec<LockedHostFamilyMember>,
    ),
    ApiError,
> {
    for _ in 0..MAX_HOST_FAMILY_LOCK_RETRIES {
        let mut tx = core
            .db
            .pool()
            .begin()
            .await
            .map_err(|_| storage_unavailable("Could not begin containment transaction"))?;
        let family_ids = collect_host_family_agent_ids_on(&mut tx, seed_agent_id).await?;
        let homes = if voluntary.is_some() || authority.is_some() {
            management::lock_homes(&mut tx, &family_ids, authority.map(|(auth, _)| auth)).await?
        } else {
            Vec::new()
        };
        let locked = lock_host_family_rows_in_tx(&mut tx, &family_ids).await?;
        let verified_ids = collect_host_family_agent_ids_on(&mut tx, seed_agent_id).await?;
        if verified_ids == family_ids {
            if let Some((auth, published)) = authority {
                // A share may have just contained its own paired source.
                // Limit that exception to this committed family and home.
                let just_contained: Vec<_> = locked
                    .iter()
                    .filter(|m| m.external_contained && published.contains(&(m.id, m.tenant_id)))
                    .map(|m| m.id)
                    .collect();
                management::recheck_authority(core, &mut tx, &homes, auth, &just_contained).await?;
            }
            if let Some(expected) = voluntary {
                management::guard(core, &mut tx, &homes, &locked, seed_agent_id, expected).await?;
            }
            return Ok((tx, family_ids, locked));
        }
        let _ = tx.rollback().await;
    }
    Err(storage_unavailable(
        "Host-family membership changed concurrently during containment lock acquisition",
    ))
}

/// Inspect active infrastructure roles across `agent_ids` and return
/// `Err(ApiError::Conflict(...))` if ANY agent in the host family is an active:
/// - org relay / peer relay / backbone relay,
/// - overlay exit node or approved subnet router,
/// - VPN entry/exit node or active VPN gateway,
/// - managed-forward ingress node, OR
/// - active public-ingress edge gateway.
pub async fn check_infrastructure_role_conflict(
    core: &Core,
    agent_ids: &[ObjectId],
) -> Result<(), ApiError> {
    if agent_ids.is_empty() {
        return Ok(());
    }
    let mut conn = core
        .db
        .pool()
        .acquire()
        .await
        .map_err(|_| storage_unavailable("Could not verify device infrastructure roles"))?;
    check_infrastructure_role_conflict_on(&mut conn, agent_ids).await
}

async fn check_infrastructure_role_conflict_on(
    conn: &mut sqlx::PgConnection,
    agent_ids: &[ObjectId],
) -> Result<(), ApiError> {
    let err_msg = "Could not verify device infrastructure roles";

    let mut snap = InfrastructureRoleSnapshot::default();

    // 1. Agent-level relay / backbone / SOCKS subnet-router roles.
    let agent_row = sqlx::query(
        "SELECT \
             COALESCE(BOOL_OR(COALESCE((peer_relay_policy->>'serve')::boolean, FALSE)), FALSE) AS peer_relay_serve, \
             COALESCE(BOOL_OR( \
                 CASE \
                     WHEN jsonb_typeof(peer_relay_policy->'approved_backbone_edges') = 'array' \
                     THEN jsonb_array_length(peer_relay_policy->'approved_backbone_edges') > 0 \
                     ELSE FALSE \
                 END \
             ), FALSE) AS has_backbone_edges, \
             COALESCE(BOOL_OR(cardinality(routes) > 0), FALSE) AS has_agent_routes \
         FROM agents \
         WHERE id = ANY($1) AND deleted_at IS NULL",
    )
    .bind(agent_ids)
    .fetch_one(&mut *conn)
    .await
    .map_err(|_| storage_unavailable(err_msg))?;
    snap.peer_relay_serve = agent_row
        .try_get("peer_relay_serve")
        .map_err(|_| storage_unavailable(err_msg))?;
    snap.has_backbone_edges = agent_row
        .try_get("has_backbone_edges")
        .map_err(|_| storage_unavailable(err_msg))?;
    snap.has_agent_routes = agent_row
        .try_get("has_agent_routes")
        .map_err(|_| storage_unavailable(err_msg))?;

    // 2. Overlay-node exit node, approved subnet routes, and VPN entry/exit roles.
    let overlay_row = sqlx::query(
        "SELECT \
             COALESCE(BOOL_OR(is_exit_node), FALSE) AS is_exit_node, \
             COALESCE(BOOL_OR(cardinality(approved_routes) > 0), FALSE) AS has_approved_overlay_routes, \
             COALESCE(BOOL_OR(vpn_role <> 'none'), FALSE) AS vpn_role_active \
         FROM overlay_nodes \
         WHERE node_ref_kind = 'agent' \
           AND node_ref_id = ANY($1) \
           AND deleted_at IS NULL",
    )
    .bind(agent_ids)
    .fetch_one(&mut *conn)
    .await
    .map_err(|_| storage_unavailable(err_msg))?;
    snap.is_exit_node = overlay_row
        .try_get("is_exit_node")
        .map_err(|_| storage_unavailable(err_msg))?;
    snap.has_approved_overlay_routes = overlay_row
        .try_get("has_approved_overlay_routes")
        .map_err(|_| storage_unavailable(err_msg))?;
    snap.vpn_role_active = overlay_row
        .try_get("vpn_role_active")
        .map_err(|_| storage_unavailable(err_msg))?;

    // 3. Active VPN gateway config.
    snap.vpn_gateway_active = sqlx::query_scalar(
        "SELECT EXISTS( \
             SELECT 1 \
             FROM vpn_gateway_configs \
             WHERE agent_id = ANY($1) \
               AND enabled = TRUE \
               AND gateway_mode <> 'off' \
         )",
    )
    .bind(agent_ids)
    .fetch_one(&mut *conn)
    .await
    .map_err(|_| storage_unavailable(err_msg))?;

    // 4. Active managed-forward ingress node.
    snap.managed_forward_ingress = sqlx::query_scalar(
        "SELECT EXISTS( \
             SELECT 1 \
             FROM managed_forwards \
             WHERE deleted_at IS NULL \
               AND COALESCE(spec->>'desired', 'enabled') <> 'disabled' \
               AND (spec->>'ingress_agent_id') = ANY($1) \
         )",
    )
    .bind(agent_ids)
    .fetch_one(&mut *conn)
    .await
    .map_err(|_| storage_unavailable(err_msg))?;

    // 5. Active public-ingress edge gateway.
    snap.public_ingress_edge = sqlx::query_scalar(
        "SELECT EXISTS( \
             SELECT 1 \
             FROM public_ingress_routes \
             WHERE edge_agent_id = ANY($1) \
               AND enabled = TRUE \
               AND (expires_at IS NULL OR expires_at > NOW()) \
         )",
    )
    .bind(agent_ids)
    .fetch_one(&mut *conn)
    .await
    .map_err(|_| storage_unavailable(err_msg))?;

    if let Some(reason) = snap.conflict_reason() {
        return Err(ApiError::Conflict(reason.to_string()));
    }
    Ok(())
}

/// Atomically engage persistent `external_contained = TRUE` containment across
/// `seed_agent_id` and its entire physical `host_family`, bumping
/// `external_exposure_epoch`, disabling `can_originate` on both SSH and Exec,
/// and invalidating local agent row caches.
///
/// Returns every affected `(agent_id, tenant_id)` pair so the caller can
/// broadcast cluster invalidations and trigger immediate overlay/netmap re-fanout.
pub async fn engage_host_family_containment(
    core: &Core,
    seed_agent_id: ObjectId,
    reason: &str,
    now: DateTime<Utc>,
) -> Result<Vec<(ObjectId, ObjectId)>, ApiError> {
    engage_host_family_containment_with_mode(
        core,
        seed_agent_id,
        reason,
        now,
        ContainmentUpdateMode::NewExposureEvent,
    )
    .await
}

/// Idempotent host-family containment reconciliation: transitions ONLY
/// currently-uncontained members (`external_contained = FALSE`) into
/// containment, leaving already-contained members untouched so routine
/// synchronization never increments `external_exposure_epoch` or clears active
/// `ReplyFlows`.
///
/// Returns ONLY the `(agent_id, tenant_id)` pairs that actually transitioned.
pub async fn ensure_host_family_containment(
    core: &Core,
    seed_agent_id: ObjectId,
    reason: &str,
    now: DateTime<Utc>,
) -> Result<Vec<(ObjectId, ObjectId)>, ApiError> {
    engage_host_family_containment_with_mode(
        core,
        seed_agent_id,
        reason,
        now,
        ContainmentUpdateMode::OnlyIfUncontained,
    )
    .await
}

/// First-time linkage containment for an already-ended historical invitation:
/// transitions ONLY members that are uncontained AND have never had trust
/// explicitly restored (`external_exposure_epoch = 0`).
pub async fn engage_host_family_containment_if_never_restored(
    core: &Core,
    seed_agent_id: ObjectId,
    reason: &str,
    now: DateTime<Utc>,
) -> Result<Vec<(ObjectId, ObjectId)>, ApiError> {
    engage_host_family_containment_with_mode(
        core,
        seed_agent_id,
        reason,
        now,
        ContainmentUpdateMode::OnlyIfNeverRestored,
    )
    .await
}

/// Pure post-lock decision for `self_link` containment reconciliation.
///
/// Evaluated ONLY AFTER acquiring the ordered host-family `FOR UPDATE` lock
/// and re-checking active external exposure (`device_share_grants` and
/// `device_invites`) inside the transaction:
/// - Routine 10-minute resync (`linked_total == 0`) with NO active exposure
///   under the lock returns `None` — even if an active invite existed earlier
///   before a concurrent `restore-trust` completed — preventing stale resyncs
///   from re-containing restored hosts (P1-5).
/// - Routine resync while an active exposure genuinely exists under the lock
///   returns `Some(OnlyIfUncontained)` so already-contained hosts keep their
///   exposure epoch and active `A -> B` `ReplyFlows`.
/// - Newly linked live/pending invite (`linked_active > 0`) still active under
///   the lock returns `Some(NewExposureEvent)`.
/// - Any newly linked invite whose active exposure already ended before lock
///   acquisition returns `Some(OnlyIfNeverRestored)` (`epoch = 0` only), so
///   explicit `restore-trust` (`epoch > 0`) is never reversed.
pub fn decide_self_link_containment_under_lock(
    linked_total: u64,
    linked_active: u64,
    has_active_exposure: bool,
) -> Option<ContainmentUpdateMode> {
    if linked_active > 0 && has_active_exposure {
        Some(ContainmentUpdateMode::NewExposureEvent)
    } else if has_active_exposure {
        Some(ContainmentUpdateMode::OnlyIfUncontained)
    } else if linked_total > 0 {
        Some(ContainmentUpdateMode::OnlyIfNeverRestored)
    } else {
        None
    }
}

/// Pure post-lock guard for [`ensure_host_family_containment`]: only apply
/// `OnlyIfUncontained` if under the host-family `FOR UPDATE` lock either an
/// active external exposure exists OR at least one live sibling is still
/// `external_contained = TRUE`. Prevents a stalled inheritance check from
/// re-containing a host family that was concurrently restored.
pub(crate) fn should_ensure_uncontained_under_lock(
    locked_members: &[LockedHostFamilyMember],
    has_active_exposure: bool,
) -> bool {
    has_active_exposure
        || locked_members
            .iter()
            .any(|m| m.deleted_at.is_none() && m.external_contained)
}

/// Pure post-lock planner for [`restore_host_family_trust`].
///
/// Validates active-exposure absence and ownership across the entire locked
/// host family BEFORE any row is modified, returning a [`HostFamilyRestorationPlan`]
/// that:
/// 1. Updates seed + all live contained siblings + any live uncontained epoch-0
///    siblings (R3-#6) atomically in ONE batch `UPDATE` statement inside the
///    transaction (uncontained epoch-0 siblings receive
///    `external_exposure_epoch = GREATEST(external_exposure_epoch, 1)` while
///    preserving their `ssh_policy` / `exec_policy` verbatim so delayed
///    first-time historical `self_link` can never re-contain the family).
/// 2. Tracks `restored_id_set` (seed + previously contained live siblings) for
///    `restored_pairs`.
/// 3. Lists all deduplicated live `(agent_id, tenant_id)` pairs (seed first)
///    for post-commit cache invalidation and overlay authority refresh.
pub(crate) fn plan_host_family_restoration(
    seed_agent_id: ObjectId,
    seed_tenant_id: ObjectId,
    caller_user_id: ObjectId,
    is_platform_admin: bool,
    has_active_exposure: bool,
    locked_members: &[LockedHostFamilyMember],
) -> Result<HostFamilyRestorationPlan, ApiError> {
    if has_active_exposure {
        return Err(ApiError::Conflict(
            "Cannot restore device trust while an active device share or invitation exists for \
             this device or its host family"
                .into(),
        ));
    }

    let seed = locked_members
        .iter()
        .find(|m| m.id == seed_agent_id && m.tenant_id == seed_tenant_id && m.deleted_at.is_none())
        .ok_or_else(|| ApiError::NotFound("Agent not found".into()))?;
    if !is_platform_admin && seed.owner_user_id != caller_user_id {
        return Err(ApiError::Forbidden(
            "Only the device owner or a platform administrator may restore device trust".into(),
        ));
    }

    let mut batch_update_ids: Vec<ObjectId> = vec![seed.id];
    let mut restored_id_set: HashSet<ObjectId> = HashSet::from([seed.id]);
    let mut refresh_pairs: Vec<(ObjectId, ObjectId)> = vec![(seed.id, seed.tenant_id)];
    let mut seen_refresh: HashSet<(ObjectId, ObjectId)> =
        HashSet::from([(seed.id, seed.tenant_id)]);

    for member in locked_members {
        if member.id == seed.id || member.deleted_at.is_some() {
            continue;
        }
        if member.external_contained {
            if !is_platform_admin && member.owner_user_id != caller_user_id {
                return Err(ApiError::Conflict(
                    "Another live enrollment on this physical machine belongs to a different \
                     owner and remains externally contained"
                        .into(),
                ));
            }
            batch_update_ids.push(member.id);
            restored_id_set.insert(member.id);
        } else if member.external_exposure_epoch == 0 {
            // R3-#6: Stamp `external_exposure_epoch = GREATEST(epoch, 1)` on
            // already-uncontained epoch-0 siblings inside the same atomic batch
            // UPDATE (preserving their existing SSH/Exec policies verbatim) so
            // delayed first-time historical `self_link` (`OnlyIfNeverRestored`)
            // can never match them and re-contain the family via `machine_id`.
            batch_update_ids.push(member.id);
        }
        if seen_refresh.insert((member.id, member.tenant_id)) {
            refresh_pairs.push((member.id, member.tenant_id));
        }
    }

    batch_update_ids.sort();
    batch_update_ids.dedup();
    Ok(HostFamilyRestorationPlan {
        batch_update_ids,
        restored_id_set,
        refresh_pairs,
    })
}

/// Pure post-lock verification for [`insert_share_grant_if_still_contained`] (R3-#5).
///
/// Ensures that between `engage_host_family_containment_for_share` committing
/// (followed by the network ack barrier) and inserting the `device_share_grants`
/// row, no concurrent `restore-trust` lifted containment, no exposure epoch
/// change occurred on the target device, and no uncontained live sibling joined
/// the physical host family.
pub(crate) fn verify_host_family_still_contained_for_share(
    seed_agent_id: ObjectId,
    expected_seed_epoch: u64,
    locked_members: &[LockedHostFamilyMember],
) -> Result<(), ApiError> {
    let seed = locked_members
        .iter()
        .find(|m| m.id == seed_agent_id && m.deleted_at.is_none())
        .ok_or_else(|| {
            ApiError::Conflict("Device is no longer available for external sharing".into())
        })?;
    if !seed.external_contained || seed.external_exposure_epoch != expected_seed_epoch {
        return Err(ApiError::Conflict(
            "Device trust state changed concurrently while creating the share; please retry".into(),
        ));
    }
    if locked_members
        .iter()
        .any(|m| m.deleted_at.is_none() && !m.external_contained)
    {
        return Err(ApiError::Conflict(
            "Host-family containment state changed concurrently while creating the share; please retry"
                .into(),
        ));
    }
    Ok(())
}

/// Keep these locks until the invitation first references this enrollment.
/// Post-commit reconciliation is intentionally unconditional, even if an older
/// invitation, self-link or a concurrent security action has already exposed it.
pub async fn begin_invitation_exposure(
    core: &Core,
    agent_id: ObjectId,
    tenant_id: ObjectId,
    owner_user_id: ObjectId,
) -> Result<sqlx::Transaction<'_, sqlx::Postgres>, ApiError> {
    let (tx, _, _) =
        begin_locked_host_family_tx(core, agent_id, Some((tenant_id, owner_user_id)), None).await?;
    Ok(tx)
}

/// Same host-family & management-home lock set as [`begin_invitation_exposure`],
/// acquired inside an existing caller transaction (using savepoints for bounded
/// lock-set retries) so guest retirement, replacement enrollment, and
/// invitation binding commit or roll back atomically together.
pub async fn lock_invitation_exposure_in_tx(
    core: &Core,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    agent_id: ObjectId,
    tenant_id: ObjectId,
    owner_user_id: ObjectId,
) -> Result<(), ApiError> {
    use sqlx::Acquire as _;
    for _ in 0..MAX_HOST_FAMILY_LOCK_RETRIES {
        let mut sp = tx
            .begin()
            .await
            .map_err(|_| storage_unavailable("Could not begin containment savepoint"))?;
        let family_ids = collect_host_family_agent_ids_on(&mut sp, agent_id).await?;
        let homes = management::lock_homes(&mut sp, &family_ids, None).await?;
        let locked = lock_host_family_rows_in_tx(&mut sp, &family_ids).await?;
        let verified_ids = collect_host_family_agent_ids_on(&mut sp, agent_id).await?;
        if verified_ids == family_ids {
            management::guard(
                core,
                &mut sp,
                &homes,
                &locked,
                agent_id,
                (tenant_id, owner_user_id),
            )
            .await?;
            sp.commit()
                .await
                .map_err(|_| storage_unavailable("Could not release containment savepoint"))?;
            return Ok(());
        }
        let _ = sp.rollback().await;
    }
    Err(storage_unavailable(
        "Host-family membership changed concurrently during containment lock acquisition",
    ))
}

/// The invitation write and any renewed containment share the same lock set.
pub struct AuthorizedInvitation<'a> {
    pub tx: sqlx::Transaction<'a, sqlx::Postgres>,
    live_family: Vec<ObjectId>,
}

impl AuthorizedInvitation<'_> {
    /// Commit a successful renewal CAS. Reactivation must persist ReceiveOnly
    /// on every live enrollment, including historical links which the current
    /// invitation does not list directly. Active extensions preserve epochs.
    pub async fn commit_renewal(
        mut self,
        previous_until: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<Vec<(ObjectId, ObjectId)>, ApiError> {
        let now = now_ms_truncated();
        if until <= now {
            return Err(ApiError::Conflict("Renewal expired before commit".into()));
        }
        let changed = if previous_until <= now && !self.live_family.is_empty() {
            check_infrastructure_role_conflict_on(&mut self.tx, &self.live_family).await?;
            AgentDao::mark_external_contained_with_mode_on(
                &mut *self.tx,
                &self.live_family,
                "device_invite_renew",
                now,
                ContainmentUpdateMode::OnlyIfUncontained,
            )
            .await
            .map_err(|_| storage_unavailable("Could not persist renewed containment"))?
        } else {
            Vec::new()
        };
        self.tx
            .commit()
            .await
            .map_err(|_| storage_unavailable("Could not commit invitation renewal"))?;
        Ok(changed)
    }
}

/// Guard an administrator's conversion or renewal. A redeemed invitation can
/// already link a host in another home before an enrollment is bound.
pub async fn begin_authorized_invitation<'a>(
    core: &'a Core,
    seed: Option<(ObjectId, ObjectId, ObjectId)>,
    authority: &grants::ExposureAuthority,
) -> Result<AuthorizedInvitation<'a>, ApiError> {
    if let Some(target) = authority.target
        && !seed.is_some_and(|(id, tid, _)| target == id && tid == authority.tenant)
    {
        return Err(grants::denied());
    }
    if let Some((id, tid, owner)) = seed {
        let (tx, _, members) =
            begin_locked_host_family_tx(core, id, Some((tid, owner)), Some((authority, &[])))
                .await?;
        let live_family = members
            .into_iter()
            .filter(|m| m.deleted_at.is_none())
            .map(|m| m.id)
            .collect();
        return Ok(AuthorizedInvitation { tx, live_family });
    }
    // An unbound invitation still needs a first-policy activation fence.
    let mut tx = core.db.pool().begin().await.map_err(grants::unavailable)?;
    let homes = management::lock_homes(&mut tx, &[], Some(authority)).await?;
    management::recheck_authority(core, &mut tx, &homes, authority, &[]).await?;
    Ok(AuthorizedInvitation {
        tx,
        live_family: Vec::new(),
    })
}

/// Engage host-family containment for a new `device_share_grants` creation and
/// return the exact committed `seed_epoch` so [`insert_share_grant_if_still_contained`]
/// can verify under the same ordered `FOR UPDATE` lock that no concurrent
/// `restore-trust` intervened during the network refresh barrier (R3-#5).
pub async fn engage_host_family_containment_for_share(
    core: &Core,
    seed_agent_id: ObjectId,
    tenant_id: ObjectId,
    owner_user_id: ObjectId,
    reason: &str,
    now: DateTime<Utc>,
    authority: &grants::ExposureAuthority,
) -> Result<EngagedContainmentSnapshot, ApiError> {
    if authority.tenant != tenant_id
        || authority.actor != owner_user_id
        || authority.target != Some(seed_agent_id)
    {
        return Err(grants::denied());
    }
    let (mut tx, family_ids, _locked_members) = begin_locked_host_family_tx(
        core,
        seed_agent_id,
        Some((tenant_id, owner_user_id)),
        Some((authority, &[])),
    )
    .await?;
    let check_now = now.max(now_ms_truncated());
    let updated_with_epochs = AgentDao::mark_external_contained_with_epochs_on(
        &mut *tx,
        &family_ids,
        reason,
        check_now,
        ContainmentUpdateMode::NewExposureEvent,
    )
    .await
    .map_err(|_| storage_unavailable("Could not persist external containment state"))?;

    let Some(seed_epoch) = updated_with_epochs
        .iter()
        .find(|&&(aid, _, _)| aid == seed_agent_id)
        .map(|&(_, _, epoch)| epoch)
    else {
        let _ = tx.rollback().await;
        return Err(ApiError::Conflict(
            "Device is no longer available for external sharing".into(),
        ));
    };

    tx.commit()
        .await
        .map_err(|_| storage_unavailable("Could not commit external containment state"))?;

    let pairs = order_pairs_seed_first_dedup(
        seed_agent_id,
        updated_with_epochs
            .into_iter()
            .map(|(aid, tid, _)| (aid, tid))
            .collect(),
    );
    for &(aid, tid) in &pairs {
        core.control_cache.invalidate_agent_row(tid, aid);
    }
    Ok(EngagedContainmentSnapshot { pairs, seed_epoch })
}

/// Atomically re-verify host-family containment under the shared ascending-`id`
/// `FOR UPDATE` lock and insert `grant` inside that same PostgreSQL transaction
/// (R3-#5).
///
/// Serializes linearly with [`restore_host_family_trust`]:
/// - If `restore-trust` won the lock first, containment is cleared / epoch
///   bumped, so this refuses `409 Conflict` without inserting any grant row.
/// - If this wins the lock first, the active grant row is committed before
///   `restore-trust` acquires the lock, so `restore-trust` observes the active
///   grant and refuses `409 Conflict`.
pub async fn insert_share_grant_if_still_contained(
    core: &Core,
    grant: &DeviceShareGrant,
    snapshot: &EngagedContainmentSnapshot,
    authority: &grants::ExposureAuthority,
) -> Result<ObjectId, ApiError> {
    if authority.tenant != grant.tenant_id
        || authority.actor != grant.owner_user_id
        || authority.target != Some(grant.device_id)
        || (grant.ssh_recipient_authorized
            && (!authority.can_authorize_ssh_recipient() || !grant.valid_ssh_recipient_scope()))
    {
        return Err(grants::denied());
    }
    let (mut tx, family_ids, locked_members) = begin_locked_host_family_tx(
        core,
        grant.device_id,
        None,
        Some((authority, &snapshot.pairs)),
    )
    .await?;
    verify_host_family_still_contained_for_share(
        grant.device_id,
        snapshot.seed_epoch,
        &locked_members,
    )?;
    if !locked_members.iter().any(|m| {
        m.id == grant.device_id
            && m.tenant_id == grant.tenant_id
            && m.owner_user_id == grant.owner_user_id
    }) {
        return Err(ApiError::Conflict(
            "Device ownership changed during sharing".into(),
        ));
    }
    if grant.expires_at <= now_ms_truncated() {
        let _ = tx.rollback().await;
        return Err(ApiError::BadRequest(
            "Share expiration elapsed before grant could be committed".into(),
        ));
    }
    if grant.ssh_recipient_authorized {
        // The network refresh released the first lock. Re-read the device
        // and organization inside this second, ordered critical section.
        let current = AgentDao::find_by_id_on(&mut *tx, grant.device_id).await?;
        let eligible: bool = sqlx::query_scalar(
            "SELECT EXISTS (
               SELECT 1 FROM tenants t JOIN users u ON u.id=$3
               WHERE t.id=$1 AND t.owner_id=$2 AND t.deleted_at IS NULL AND NOT t.is_archived
                 AND t.settings @> '{\"remote_ssh_enabled\":true}'::jsonb
                 AND NOT (t.settings @> '{\"mfa_required\":true}'::jsonb)
                 AND u.deleted_at IS NULL AND u.is_verified AND NOT u.is_mfa_enabled
                 AND u.account_approval->>'state'='approved')",
        )
        .bind(grant.tenant_id)
        .bind(grant.owner_user_id)
        .bind(grant.recipient_user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(grants::unavailable)?;
        let invited: bool = sqlx::query_scalar(ACTIVE_INVITE_EXPOSURE_SQL)
            .bind(&family_ids)
            .bind(now_ms_truncated())
            .fetch_one(&mut *tx)
            .await
            .map_err(grants::unavailable)?;
        if invited
            || !eligible
            || !crate::device_share::permits_ssh_recipient(&current, grant.recipient_user_id)
        {
            return Err(grants::denied());
        }
    }
    let id = DeviceShareDao::insert_on(&mut *tx, grant).await?;
    tx.commit()
        .await
        .map_err(|_| storage_unavailable("Could not commit device share grant"))?;
    Ok(id)
}

/// Atomically insert an owner-authorized trusted share grant (`trusted_share = true`)
/// under the ordered host-family lock without engaging ReceiveOnly containment or
/// blocking on active infrastructure roles (relay/VPN/router).
///
/// Still enforces:
/// - live management/exposure authority recheck inside the transaction,
/// - active non-deleted, non-quarantined, non-guest, non-ephemeral device owned by `grant.owner_user_id`,
/// - no cross-tenant / cross-owner live sibling enrollments on the same physical host,
/// - no pinned management device or active/pairable management controller in the host family,
/// - live tenant ownership (`tenants.owner_id = grant.owner_user_id`), non-pending owner membership,
///   and active verified recipient inside the transaction,
/// - absence of any active/pending device invitation across the host family,
/// - full in-transaction eligibility check when `ssh_recipient_authorized` is set.
pub async fn insert_trusted_share_grant(
    core: &Core,
    grant: &DeviceShareGrant,
    authority: &grants::ExposureAuthority,
) -> Result<ObjectId, ApiError> {
    if !grant.trusted_share
        || authority.tenant != grant.tenant_id
        || authority.actor != grant.owner_user_id
        || authority.target != Some(grant.device_id)
        || !authority.can_authorize_trusted_share()
        || (grant.ssh_recipient_authorized
            && (!authority.can_authorize_ssh_recipient() || !grant.valid_ssh_recipient_scope()))
    {
        return Err(grants::denied());
    }
    let (mut tx, family_ids, locked_members) =
        begin_locked_host_family_tx(core, grant.device_id, None, Some((authority, &[]))).await?;
    let mut seed_present = false;
    let mut live_ids: Vec<ObjectId> = Vec::new();
    for m in &locked_members {
        if m.deleted_at.is_some() {
            continue;
        }
        if m.id == grant.device_id {
            seed_present = true;
        }
        // P1-1: Never waive containment across a physical host shared with
        // another tenant or owner.
        if m.tenant_id != grant.tenant_id || m.owner_user_id != grant.owner_user_id {
            return Err(ApiError::Conflict(
                "Physical host has another enrollment belonging to a different tenant or owner; \
                 cannot create a trusted share"
                    .into(),
            ));
        }
        // P0-1: Never allow trusted-sharing a pinned management controller.
        if grants::management_pins(core, m.tenant_id)?
            .is_some_and(|(_, devs)| devs.contains(&m.id))
        {
            return Err(ApiError::Forbidden(
                "Pinned management devices cannot be shared as trusted shares".into(),
            ));
        }
        live_ids.push(m.id);
    }
    if !seed_present {
        return Err(ApiError::Conflict(
            "Device ownership changed during sharing".into(),
        ));
    }
    // P0-1: Never allow trusted-sharing an active/pending paired management source.
    let has_active_pairing: bool = sqlx::query_scalar(
        "SELECT EXISTS( \
             SELECT 1 FROM management_pairings \
             WHERE agent_id = ANY($1) AND expires_at > NOW() \
         )",
    )
    .bind(&live_ids)
    .fetch_one(&mut *tx)
    .await
    .map_err(grants::unavailable)?;
    if has_active_pairing {
        return Err(ApiError::Forbidden(
            "Active paired management devices cannot be shared as trusted shares".into(),
        ));
    }
    let mgmt_policy: Option<(i64, sqlx::types::Json<grants::Policy>)> = sqlx::query_as(
        "SELECT revision, policy FROM management_grants WHERE tenant_id = $1 FOR SHARE",
    )
    .bind(grant.tenant_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(grants::unavailable)?;
    if let Some((_, sqlx::types::Json(policy))) = mgmt_policy
        && live_ids
            .iter()
            .any(|&aid| policy.can_pair(grant.owner_user_id, aid))
    {
        return Err(ApiError::Forbidden(
            "Management-grant source devices cannot be shared as trusted shares".into(),
        ));
    }
    let current = AgentDao::find_by_id_on(&mut *tx, grant.device_id).await?;
    if current.deleted_at.is_some()
        || current.is_guest
        || current.ephemeral
        || current.status == meshharbor_remote_control::models::AgentStatus::Quarantined
    {
        return Err(ApiError::Forbidden(
            "Only an active permanent device owned by you may be shared as trusted".into(),
        ));
    }
    if grant.expires_at <= now_ms_truncated() {
        let _ = tx.rollback().await;
        return Err(ApiError::BadRequest(
            "Share expiration elapsed before grant could be committed".into(),
        ));
    }
    // P1-2: Unconditionally recheck tenant ownership, active non-pending owner
    // membership, and verified/admitted recipient inside the transaction.
    let approval_required = core.settings.auth.account_approval.enabled;
    let bootstrap_owner = core
        .settings
        .auth
        .account_approval
        .owner_user_id
        .as_deref()
        .unwrap_or("");
    let parties_ok: bool = sqlx::query_scalar(
        "SELECT EXISTS ( \
             SELECT 1 \
             FROM tenants t \
             JOIN tenant_members m ON m.tenant_id = t.id AND m.user_id = $2 AND NOT m.is_pending \
             JOIN users owner_u ON owner_u.id = $2 AND owner_u.deleted_at IS NULL AND owner_u.is_verified \
             JOIN users recip_u ON recip_u.id = $3 AND recip_u.deleted_at IS NULL AND recip_u.is_verified \
             WHERE t.id = $1 AND t.owner_id = $2 AND t.deleted_at IS NULL AND NOT t.is_archived \
               AND (NOT $4 OR recip_u.id = $5 OR recip_u.account_approval->>'state' = 'approved') \
               AND (NOT $4 OR owner_u.id = $5 OR owner_u.account_approval->>'state' = 'approved') \
         )",
    )
    .bind(grant.tenant_id)
    .bind(grant.owner_user_id)
    .bind(grant.recipient_user_id)
    .bind(approval_required)
    .bind(bootstrap_owner)
    .fetch_one(&mut *tx)
    .await
    .map_err(grants::unavailable)?;
    if !parties_ok {
        return Err(grants::denied());
    }
    let invited: bool = sqlx::query_scalar(ACTIVE_INVITE_EXPOSURE_SQL)
        .bind(&family_ids)
        .bind(now_ms_truncated())
        .fetch_one(&mut *tx)
        .await
        .map_err(grants::unavailable)?;
    if invited {
        return Err(ApiError::Forbidden(
            "An invited device cannot create a trusted share".into(),
        ));
    }
    if grant.ssh_recipient_authorized {
        let eligible: bool = sqlx::query_scalar(
            "SELECT EXISTS (
               SELECT 1 FROM tenants t JOIN users u ON u.id=$3
               WHERE t.id=$1 AND t.owner_id=$2 AND t.deleted_at IS NULL AND NOT t.is_archived
                 AND t.settings @> '{\"remote_ssh_enabled\":true}'::jsonb
                 AND NOT (t.settings @> '{\"mfa_required\":true}'::jsonb)
                 AND u.deleted_at IS NULL AND u.is_verified AND NOT u.is_mfa_enabled
                 AND u.account_approval->>'state'='approved')",
        )
        .bind(grant.tenant_id)
        .bind(grant.owner_user_id)
        .bind(grant.recipient_user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(grants::unavailable)?;
        if !eligible
            || !crate::device_share::permits_ssh_recipient(&current, grant.recipient_user_id)
        {
            return Err(grants::denied());
        }
    }
    let id = DeviceShareDao::insert_on(&mut *tx, grant).await?;
    tx.commit()
        .await
        .map_err(|_| storage_unavailable("Could not commit device share grant"))?;
    Ok(id)
}

fn order_pairs_seed_first_dedup(
    seed_agent_id: ObjectId,
    pairs: Vec<(ObjectId, ObjectId)>,
) -> Vec<(ObjectId, ObjectId)> {
    let mut seen: HashSet<(ObjectId, ObjectId)> = HashSet::with_capacity(pairs.len());
    let mut deduped: Vec<(ObjectId, ObjectId)> = Vec::with_capacity(pairs.len());
    for p in pairs {
        if seen.insert(p) {
            deduped.push(p);
        }
    }
    deduped.sort_by_key(|&(aid, tid)| (aid != seed_agent_id, aid, tid));
    deduped
}

/// A single host can have both managed and legacy enrollments. Authorize
/// each live device in its own tenant, before holding row locks or a pooled
/// transaction: live grant evaluation performs its own containment reads.
async fn authorize_restoration(
    core: &Core,
    seed_agent_id: ObjectId,
    actor: ObjectId,
) -> Result<HashSet<(ObjectId, ObjectId)>, ApiError> {
    let ids = collect_host_family_agent_ids(core, seed_agent_id).await?;
    let pairs: Vec<(ObjectId, ObjectId)> = sqlx::query_as(
        "SELECT id, tenant_id FROM agents WHERE id = ANY($1) AND deleted_at IS NULL",
    )
    .bind(&ids)
    .fetch_all(core.db.pool())
    .await
    .map_err(|_| storage_unavailable("Could not verify device host-family membership"))?;
    for &(aid, tid) in &pairs {
        grants::require(core, tid, actor, aid, Capability::Manage).await?;
    }
    Ok(pairs.into_iter().collect())
}

/// Atomically restore external trust across `seed_agent_id` and ALL eligible
/// contained siblings in its physical `host_family` inside ONE PostgreSQL
/// transaction holding ascending-`id` `FOR UPDATE` row locks.
///
/// The transaction commits ALL updated rows BEFORE any local cache invalidation
/// or caller-driven network refresh runs, so multi-enrollment cross-tenant
/// refreshes never observe another sibling still marked `external_contained = TRUE`
/// (P1-4) and serialize cleanly against concurrent `self_link` resyncs (P1-5).
pub async fn restore_host_family_trust(
    core: &Core,
    seed_agent_id: ObjectId,
    seed_tenant_id: ObjectId,
    caller_user_id: ObjectId,
    is_platform_admin: bool,
    now: DateTime<Utc>,
) -> Result<HostFamilyTrustRestoreResult, ApiError> {
    let is_trusted_superadmin =
        grants::platform::trusted_superadmin_home(core, caller_user_id)
            .await
            .is_some();
    let authorized = authorize_restoration(core, seed_agent_id, caller_user_id).await?;
    let (mut tx, family_ids, locked_members) =
        begin_locked_host_family_tx(core, seed_agent_id, None, None).await?;
    let seed_is_guest: bool = sqlx::query_scalar(
        "SELECT is_guest FROM agents WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
    )
    .bind(seed_agent_id)
    .bind(seed_tenant_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| storage_unavailable("Could not verify guest containment state"))?
    .unwrap_or(false);
    if seed_is_guest && !is_trusted_superadmin {
        let _ = tx.rollback().await;
        return Err(ApiError::Conflict(
            "Guest devices remain receive-only until enrolled into an account".into(),
        ));
    }
    let check_now = now.max(now_ms_truncated());
    let has_active_exposure =
        has_active_external_exposure_on(&mut tx, &family_ids, check_now).await?;
    let plan = plan_host_family_restoration(
        seed_agent_id,
        seed_tenant_id,
        caller_user_id,
        is_platform_admin,
        has_active_exposure,
        &locked_members,
    )?;
    // This includes all live siblings (including epoch-only writes). Reject
    // an expanding or re-bound family instead of mutating an unchecked row.
    if !plan
        .refresh_pairs
        .iter()
        .all(|pair| authorized.contains(pair))
    {
        return Err(ApiError::Conflict(
            "Device enrollments changed during trust restoration; retry".into(),
        ));
    }

    let updated_pairs =
        AgentDao::restore_external_trust_batch_on(&mut *tx, &plan.batch_update_ids, check_now)
            .await
            .map_err(|_| storage_unavailable("Could not restore external trust state"))?;
    tx.commit()
        .await
        .map_err(|_| storage_unavailable("Could not commit external trust restoration"))?;

    let restored_pairs = order_pairs_seed_first_dedup(
        seed_agent_id,
        updated_pairs
            .iter()
            .copied()
            .filter(|(aid, _)| plan.restored_id_set.contains(aid))
            .collect(),
    );
    let mut all_refresh = plan.refresh_pairs;
    all_refresh.extend_from_slice(&updated_pairs);
    let refresh_pairs = order_pairs_seed_first_dedup(seed_agent_id, all_refresh);

    for &(aid, tid) in &refresh_pairs {
        core.control_cache.invalidate_agent_row(tid, aid);
    }

    Ok(HostFamilyTrustRestoreResult {
        restored_pairs,
        refresh_pairs,
    })
}

/// Transactional host-family containment reconciliation for `device_invite::self_link`.
///
/// Acquires the same ascending-`id` `FOR UPDATE` host-family lock as
/// [`restore_host_family_trust`], re-evaluates active external exposures under
/// that lock with a fresh timestamp, and updates only when
/// [`decide_self_link_containment_under_lock`] selects a mode.
pub async fn reconcile_self_link_containment(
    core: &Core,
    seed_agent_id: ObjectId,
    reason: &str,
    linked_total: u64,
    linked_active: u64,
    now: DateTime<Utc>,
) -> Result<Vec<(ObjectId, ObjectId)>, ApiError> {
    let (mut tx, family_ids, _locked_members) =
        begin_locked_host_family_tx(core, seed_agent_id, None, None).await?;
    let check_now = now.max(now_ms_truncated());
    let has_active_exposure =
        has_active_external_exposure_on(&mut tx, &family_ids, check_now).await?;
    let Some(mode) =
        decide_self_link_containment_under_lock(linked_total, linked_active, has_active_exposure)
    else {
        let _ = tx.rollback().await;
        return Ok(Vec::new());
    };

    let updated_pairs =
        AgentDao::mark_external_contained_with_mode_on(&mut *tx, &family_ids, reason, check_now, mode)
            .await
            .map_err(|_| storage_unavailable("Could not persist external containment state"))?;
    tx.commit()
        .await
        .map_err(|_| storage_unavailable("Could not commit external containment state"))?;

    let updated_pairs = order_pairs_seed_first_dedup(seed_agent_id, updated_pairs);
    for &(aid, tid) in &updated_pairs {
        core.control_cache.invalidate_agent_row(tid, aid);
    }
    Ok(updated_pairs)
}

/// Atomically evaluate and persist host-family external containment inside an
/// existing enrollment transaction (using savepoints for bounded lock-set
/// retries) so guest retirement, replacement agent insert/rehydrate, invite
/// binding, and containment mutations commit or roll back atomically together.
///
/// - When `is_invite == true`, unconditionally engages `NewExposureEvent`
///   containment (`device_invite_enroll`) across the locked host family.
/// - When `is_invite == false`, evaluates active external exposures and
///   existing sibling containment under the lock, transitioning only currently
///   uncontained members (`OnlyIfUncontained`, `host_family_inherit`).
///
/// Caller MUST perform cache invalidation and `hooks.agent_access_changed`
/// strictly AFTER `tx.commit()` succeeds.
pub async fn apply_enrollment_containment_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    seed_agent_id: ObjectId,
    is_invite: bool,
    now: DateTime<Utc>,
) -> Result<Vec<(ObjectId, ObjectId)>, ApiError> {
    use sqlx::Acquire as _;
    for _ in 0..MAX_HOST_FAMILY_LOCK_RETRIES {
        let mut sp = tx
            .begin()
            .await
            .map_err(|_| storage_unavailable("Could not begin containment savepoint"))?;
        let family_ids = collect_host_family_agent_ids_on(&mut sp, seed_agent_id).await?;
        let locked_members = lock_host_family_rows_in_tx(&mut sp, &family_ids).await?;
        let verified_ids = collect_host_family_agent_ids_on(&mut sp, seed_agent_id).await?;
        if verified_ids != family_ids {
            let _ = sp.rollback().await;
            continue;
        }
        let check_now = now.max(now_ms_truncated());
        let (mode, reason) = if is_invite {
            (
                ContainmentUpdateMode::NewExposureEvent,
                "device_invite_enroll",
            )
        } else {
            let has_active_exposure =
                has_active_external_exposure_on(&mut sp, &family_ids, check_now).await?;
            if !should_ensure_uncontained_under_lock(&locked_members, has_active_exposure) {
                sp.commit().await.map_err(|_| {
                    storage_unavailable("Could not release containment savepoint")
                })?;
                return Ok(Vec::new());
            }
            (
                ContainmentUpdateMode::OnlyIfUncontained,
                "host_family_inherit",
            )
        };
        let updated_pairs = AgentDao::mark_external_contained_with_mode_on(
            &mut *sp,
            &family_ids,
            reason,
            check_now,
            mode,
        )
        .await
        .map_err(|_| storage_unavailable("Could not persist external containment state"))?;
        sp.commit()
            .await
            .map_err(|_| storage_unavailable("Could not release containment savepoint"))?;
        return Ok(order_pairs_seed_first_dedup(seed_agent_id, updated_pairs));
    }
    Err(storage_unavailable(
        "Host-family membership changed concurrently during containment lock acquisition",
    ))
}

async fn engage_host_family_containment_with_mode(
    core: &Core,
    seed_agent_id: ObjectId,
    reason: &str,
    now: DateTime<Utc>,
    mode: ContainmentUpdateMode,
) -> Result<Vec<(ObjectId, ObjectId)>, ApiError> {
    let (mut tx, family_ids, locked_members) =
        begin_locked_host_family_tx(core, seed_agent_id, None, None).await?;
    let check_now = now.max(now_ms_truncated());
    if mode == ContainmentUpdateMode::OnlyIfUncontained {
        let has_active_exposure =
            has_active_external_exposure_on(&mut tx, &family_ids, check_now).await?;
        if !should_ensure_uncontained_under_lock(&locked_members, has_active_exposure) {
            let _ = tx.rollback().await;
            return Ok(Vec::new());
        }
    }

    let updated_pairs =
        AgentDao::mark_external_contained_with_mode_on(&mut *tx, &family_ids, reason, check_now, mode)
            .await
            .map_err(|_| storage_unavailable("Could not persist external containment state"))?;
    tx.commit()
        .await
        .map_err(|_| storage_unavailable("Could not commit external containment state"))?;

    let updated_pairs = order_pairs_seed_first_dedup(seed_agent_id, updated_pairs);
    for &(aid, tid) in &updated_pairs {
        core.control_cache.invalidate_agent_row(tid, aid);
    }
    Ok(updated_pairs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infrastructure_role_conflict_allows_regular_endpoint() {
        let regular = InfrastructureRoleSnapshot::default();
        assert_eq!(regular.conflict_reason(), None);
    }

    #[test]
    fn infrastructure_role_conflict_rejects_every_infrastructure_role() {
        let cases = [
            InfrastructureRoleSnapshot {
                peer_relay_serve: true,
                ..Default::default()
            },
            InfrastructureRoleSnapshot {
                has_backbone_edges: true,
                ..Default::default()
            },
            InfrastructureRoleSnapshot {
                has_agent_routes: true,
                ..Default::default()
            },
            InfrastructureRoleSnapshot {
                is_exit_node: true,
                ..Default::default()
            },
            InfrastructureRoleSnapshot {
                has_approved_overlay_routes: true,
                ..Default::default()
            },
            InfrastructureRoleSnapshot {
                vpn_role_active: true,
                ..Default::default()
            },
            InfrastructureRoleSnapshot {
                vpn_gateway_active: true,
                ..Default::default()
            },
            InfrastructureRoleSnapshot {
                managed_forward_ingress: true,
                ..Default::default()
            },
            InfrastructureRoleSnapshot {
                public_ingress_edge: true,
                ..Default::default()
            },
        ];
        for snap in cases {
            assert!(
                snap.conflict_reason().is_some(),
                "infrastructure role {snap:?} MUST be rejected"
            );
        }
    }

    #[test]
    fn containment_update_mode_sql_gates_idempotent_sync_and_restored_trust() {
        let new_sql = AgentDao::mark_external_contained_sql(ContainmentUpdateMode::NewExposureEvent);
        assert!(new_sql.contains("WHERE id = ANY($1) RETURNING id"));
        assert!(!new_sql.contains("external_contained = FALSE"));

        let idempotent_sql =
            AgentDao::mark_external_contained_sql(ContainmentUpdateMode::OnlyIfUncontained);
        assert!(idempotent_sql.contains("WHERE id = ANY($1) AND external_contained = FALSE RETURNING id"));

        let never_restored_sql =
            AgentDao::mark_external_contained_sql(ContainmentUpdateMode::OnlyIfNeverRestored);
        assert!(never_restored_sql.contains(
            "WHERE id = ANY($1) AND external_contained = FALSE AND external_exposure_epoch = 0 RETURNING id"
        ));
    }

    #[test]
    fn host_family_lock_and_exposure_sql_enforce_deterministic_order_and_predicates() {
        // Shared ascending-id FOR UPDATE lock prevents deadlocks between
        // concurrent restore-trust, self_link, and containment writes.
        assert!(LOCK_HOST_FAMILY_AGENTS_SQL.contains("WHERE id = ANY($1)"));
        assert!(LOCK_HOST_FAMILY_AGENTS_SQL.contains("ORDER BY id ASC FOR UPDATE"));

        // Active-invite check evaluated under the transaction lock covers
        // agent_id, staged_agent_id, indexed JSONB hosts containment, expiry, and pending flags.
        assert!(ACTIVE_INVITE_EXPOSURE_SQL.contains("agent_id = ANY($1)"));
        assert!(ACTIVE_INVITE_EXPOSURE_SQL.contains("staged_agent_id = ANY($1)"));
        assert!(ACTIVE_INVITE_EXPOSURE_SQL.contains(
            "di.hosts @> jsonb_build_array(jsonb_build_object('agent_id', a.agent_id))"
        ));
        assert!(ACTIVE_INVITE_EXPOSURE_SQL.contains("di.state <> 'ended' AND di.access_until > $2"));
        assert!(ACTIVE_INVITE_EXPOSURE_SQL.contains("di.revocation_pending = TRUE"));
        assert!(ACTIVE_INVITE_EXPOSURE_SQL.contains("di.activation_pending = TRUE"));
        assert!(ACTIVE_INVITE_EXPOSURE_SQL.contains("di.removal_pending = TRUE"));
        assert!(EXPOSED_MACHINE_IDS.contains("s.machine_id <> ''"));
    }

    #[test]
    fn p1_4_plan_host_family_restoration_batches_all_cross_tenant_siblings_and_checks_auth() {
        let alice = ObjectId::new();
        let bob = ObjectId::new();
        let t1 = ObjectId::new();
        let t2 = ObjectId::new();
        let t3 = ObjectId::new();
        let t4 = ObjectId::new();
        let a1 = ObjectId::new();
        let a2 = ObjectId::new();
        let a3 = ObjectId::new();
        let a4_deleted = ObjectId::new();

        let mk = |id, tenant_id, owner_user_id, deleted_at, external_contained, epoch| {
            LockedHostFamilyMember {
                id,
                tenant_id,
                owner_user_id,
                deleted_at,
                external_contained,
                external_exposure_epoch: epoch,
            }
        };

        // 1. Multi-tenant host family: A1 (T1, contained, epoch=1) + A2 (T2, contained, epoch=1) +
        //    A3 (T3, already uncontained live sibling, epoch=2) + A4 (T4, soft-deleted contained).
        //    Planner must batch BOTH A1 and A2 into one restore update AND include
        //    all live siblings (A1, A2, A3) in post-commit refresh_pairs (skipping deleted A4).
        let members = vec![
            mk(a1, t1, alice, None, true, 1),
            mk(a2, t2, alice, None, true, 1),
            mk(a3, t3, alice, None, false, 2),
            mk(a4_deleted, t4, bob, Some(now_ms_truncated()), true, 1),
        ];
        let plan = plan_host_family_restoration(a1, t1, alice, false, false, &members)
            .expect("eligible multi-tenant host family restores atomically");
        let mut expected_restore = vec![a1, a2];
        expected_restore.sort();
        assert_eq!(plan.batch_update_ids, expected_restore);
        assert_eq!(plan.restored_id_set, HashSet::from([a1, a2]));
        assert_eq!(plan.refresh_pairs.len(), 3);
        assert_eq!(plan.refresh_pairs[0], (a1, t1));
        assert!(plan.refresh_pairs.contains(&(a2, t2)));
        assert!(plan.refresh_pairs.contains(&(a3, t3)));
        assert!(!plan.refresh_pairs.iter().any(|(id, _)| *id == a4_deleted));

        // 2. Active external exposure under lock MUST abort the whole restoration.
        let err = plan_host_family_restoration(a1, t1, alice, true, true, &members)
            .expect_err("active exposure must refuse restore");
        assert!(matches!(err, ApiError::Conflict(_)));

        // 3. Foreign-owned live contained sibling blocks non-admin restore (restores NOTHING),
        //    while platform admin is permitted to restore all contained siblings together.
        let cross_owner = vec![
            mk(a1, t1, alice, None, true, 1),
            mk(a2, t2, bob, None, true, 1),
        ];
        assert!(matches!(
            plan_host_family_restoration(a1, t1, alice, false, false, &cross_owner),
            Err(ApiError::Conflict(_))
        ));
        let padmin_plan = plan_host_family_restoration(a1, t1, alice, true, false, &cross_owner)
            .expect("platform admin can atomically restore cross-owner siblings");
        let mut expected_both = vec![a1, a2];
        expected_both.sort();
        assert_eq!(padmin_plan.batch_update_ids, expected_both);
        assert_eq!(padmin_plan.refresh_pairs.len(), 2);

        // 4. Non-owner cannot restore seed agent unless platform admin.
        assert!(matches!(
            plan_host_family_restoration(a1, t1, bob, false, false, &members),
            Err(ApiError::Forbidden(_))
        ));
    }

    #[test]
    fn r3_6_restore_stamps_epoch_zero_uncontained_siblings_preventing_historical_self_link_recontainment() {
        let alice = ObjectId::new();
        let bob = ObjectId::new();
        let t1 = ObjectId::new();
        let t2 = ObjectId::new();
        let t3 = ObjectId::new();
        let t4 = ObjectId::new();
        let a1_contained = ObjectId::new();
        let a2_uncontained_epoch0 = ObjectId::new();
        let a3_uncontained_epoch3 = ObjectId::new();
        let a4_deleted_epoch0 = ObjectId::new();

        let members = vec![
            LockedHostFamilyMember {
                id: a1_contained,
                tenant_id: t1,
                owner_user_id: alice,
                deleted_at: None,
                external_contained: true,
                external_exposure_epoch: 1,
            },
            // Already-uncontained sibling still at epoch 0 (even owned by bob):
            // must be stamped to epoch >= 1 in the SAME batch UPDATE (preserving its
            // existing SSH/Exec policies verbatim) so a delayed first-time historical
            // `self_link` (`OnlyIfNeverRestored`, `epoch = 0`) can NEVER re-contain it
            // and drag A1 back into containment via `machine_id`.
            LockedHostFamilyMember {
                id: a2_uncontained_epoch0,
                tenant_id: t2,
                owner_user_id: bob,
                deleted_at: None,
                external_contained: false,
                external_exposure_epoch: 0,
            },
            // Already-uncontained sibling with epoch > 0 needs no DB write, only refresh.
            LockedHostFamilyMember {
                id: a3_uncontained_epoch3,
                tenant_id: t3,
                owner_user_id: alice,
                deleted_at: None,
                external_contained: false,
                external_exposure_epoch: 3,
            },
            // Soft-deleted epoch-0 row is skipped completely.
            LockedHostFamilyMember {
                id: a4_deleted_epoch0,
                tenant_id: t4,
                owner_user_id: alice,
                deleted_at: Some(now_ms_truncated()),
                external_contained: false,
                external_exposure_epoch: 0,
            },
        ];

        let plan = plan_host_family_restoration(a1_contained, t1, alice, false, false, &members)
            .expect("uncontained epoch-0 sibling must be stamped without blocking restore");

        let mut expected_batch = vec![a1_contained, a2_uncontained_epoch0];
        expected_batch.sort();
        assert_eq!(
            plan.batch_update_ids, expected_batch,
            "batch UPDATE must include uncontained epoch-0 sibling so GREATEST(epoch, 1) stamps it"
        );
        assert_eq!(
            plan.restored_id_set,
            HashSet::from([a1_contained]),
            "restored_id_set tracks rows lifted out of containment (not already-uncontained epoch-stamped rows)"
        );
        assert_eq!(plan.refresh_pairs.len(), 3);
        assert!(plan.refresh_pairs.contains(&(a1_contained, t1)));
        assert!(plan.refresh_pairs.contains(&(a2_uncontained_epoch0, t2)));
        assert!(plan.refresh_pairs.contains(&(a3_uncontained_epoch3, t3)));
    }

    #[test]
    fn r3_5_share_grant_guard_rejects_concurrent_restore_epoch_change_or_uncontained_sibling() {
        let alice = ObjectId::new();
        let t1 = ObjectId::new();
        let t2 = ObjectId::new();
        let a1 = ObjectId::new();
        let a2 = ObjectId::new();
        let a3_deleted = ObjectId::new();

        let mk = |id, tenant_id, deleted_at, external_contained, epoch| LockedHostFamilyMember {
            id,
            tenant_id,
            owner_user_id: alice,
            deleted_at,
            external_contained,
            external_exposure_epoch: epoch,
        };

        // 1. Seed and all live siblings still contained with exact seed epoch -> OK.
        let ok_family = vec![
            mk(a1, t1, None, true, 5),
            mk(a2, t2, None, true, 2),
            mk(a3_deleted, t2, Some(now_ms_truncated()), false, 0),
        ];
        assert!(verify_host_family_still_contained_for_share(a1, 5, &ok_family).is_ok());

        // 2. Concurrent `restore-trust` cleared containment during the 5s ack barrier -> 409 Conflict!
        let restored_family = vec![mk(a1, t1, None, false, 6), mk(a2, t2, None, false, 3)];
        assert!(matches!(
            verify_host_family_still_contained_for_share(a1, 5, &restored_family),
            Err(ApiError::Conflict(_))
        ));

        // 3. Restore + re-contain bumped seed epoch -> 409 Conflict (epoch mismatch)!
        let bumped_family = vec![mk(a1, t1, None, true, 7), mk(a2, t2, None, true, 4)];
        assert!(matches!(
            verify_host_family_still_contained_for_share(a1, 5, &bumped_family),
            Err(ApiError::Conflict(_))
        ));

        // 4. Newly enrolled uncontained sibling appeared during ack barrier -> 409 Conflict!
        let uncontained_sib = vec![mk(a1, t1, None, true, 5), mk(a2, t2, None, false, 0)];
        assert!(matches!(
            verify_host_family_still_contained_for_share(a1, 5, &uncontained_sib),
            Err(ApiError::Conflict(_))
        ));

        // 5. Seed deleted before insert -> 409 Conflict!
        let deleted_seed = vec![mk(a1, t1, Some(now_ms_truncated()), true, 5)];
        assert!(matches!(
            verify_host_family_still_contained_for_share(a1, 5, &deleted_seed),
            Err(ApiError::Conflict(_))
        ));
    }

    #[test]
    fn p1_5_under_lock_self_link_and_ensure_never_recontain_restored_host() {
        // Exact P1-5 race: routine 10-minute `self_link` (`linked_total = 0`)
        // observed an active invite earlier, paused while the invite ended and
        // `restore-trust` committed, and now re-evaluates `has_active_exposure = false`
        // under the host-family `FOR UPDATE` lock -> MUST be a pure no-op (`None`).
        assert_eq!(decide_self_link_containment_under_lock(0, 0, false), None);

        // Routine resync while an active exposure STILL exists under the lock
        // only updates uncontained rows (never bumps epoch on contained ones).
        assert_eq!(
            decide_self_link_containment_under_lock(0, 0, true),
            Some(ContainmentUpdateMode::OnlyIfUncontained)
        );

        // Newly linked active invite still active under lock -> full NewExposureEvent.
        assert_eq!(
            decide_self_link_containment_under_lock(1, 1, true),
            Some(ContainmentUpdateMode::NewExposureEvent)
        );

        // Newly linked invite that already ended before lock acquisition:
        // downgrade to OnlyIfNeverRestored (`epoch = 0` only) so a completed
        // `restore-trust` (`epoch > 0`) is never reversed.
        assert_eq!(
            decide_self_link_containment_under_lock(1, 1, false),
            Some(ContainmentUpdateMode::OnlyIfNeverRestored)
        );
        assert_eq!(
            decide_self_link_containment_under_lock(1, 0, false),
            Some(ContainmentUpdateMode::OnlyIfNeverRestored)
        );
        assert_eq!(
            decide_self_link_containment_under_lock(1, 0, true),
            Some(ContainmentUpdateMode::OnlyIfUncontained)
        );

        // Host-family inheritance guard (`ensure_host_family_containment`):
        // if all locked members are uncontained and no active exposure remains
        // under the lock, do NOT re-contain.
        let restored_member = LockedHostFamilyMember {
            id: ObjectId::new(),
            tenant_id: ObjectId::new(),
            owner_user_id: ObjectId::new(),
            deleted_at: None,
            external_contained: false,
            external_exposure_epoch: 2,
        };
        assert!(!should_ensure_uncontained_under_lock(&[restored_member.clone()], false));
        assert!(should_ensure_uncontained_under_lock(&[restored_member.clone()], true));
        let mut still_contained = restored_member;
        still_contained.external_contained = true;
        assert!(should_ensure_uncontained_under_lock(&[still_contained], false));
    }
}
