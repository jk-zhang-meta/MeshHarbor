// SPDX-License-Identifier: AGPL-3.0-only
//! Optional, deployment-pinned trust for separately owned organizations.
//! Owners cannot add links in the grant editor. Ordinary membership, network
//! access and inventory are never inherited by a share recipient.
use super::*;
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Domain {
    administrator: ObjectId,
    homes: BTreeMap<ObjectId, Home>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Home {
    tenant: ObjectId,
    devices: BTreeSet<ObjectId>,
}

pub(super) struct Link {
    pub home: ObjectId,
    owner: Option<ObjectId>,
    devices: BTreeSet<ObjectId>,
    is_admin_direct: bool,
}

impl Link {
    pub async fn valid_checked(
        &self,
        core: &Core,
        target: ObjectId,
        actor: ObjectId,
        source: ObjectId,
        allow_db_mgmt_source: bool,
    ) -> Result<bool, ApiError> {
        if !self.devices.contains(&source) && !allow_db_mgmt_source {
            return Ok(false);
        }
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM tenants h, tenants t
             WHERE h.id=$1 AND h.owner_id=$2 AND NOT h.is_archived AND h.deleted_at IS NULL
             AND t.id=$3 AND NOT t.is_archived AND t.deleted_at IS NULL
             AND ($5 OR $4::text IS NULL OR (t.owner_id=$4 AND EXISTS (
                 SELECT 1 FROM management_grants g WHERE g.tenant_id=t.id))))",
        )
        .bind(self.home)
        .bind(actor)
        .bind(target)
        .bind(self.owner)
        .bind(self.is_admin_direct)
        .fetch_one(core.db.pool())
        .await
        .map_err(unavailable)
    }

    pub async fn valid(
        &self,
        core: &Core,
        target: ObjectId,
        actor: ObjectId,
        source: ObjectId,
        allow_db_mgmt_source: bool,
    ) -> bool {
        self.valid_checked(core, target, actor, source, allow_db_mgmt_source)
            .await
            .unwrap_or(false)
    }
}

fn domain(core: &Core) -> Result<Option<Domain>, ApiError> {
    let Some(raw) = core.settings.auth.management_domain.as_deref() else {
        return Ok(None);
    };
    let d: Domain = serde_json::from_str(raw).map_err(|_| denied())?;
    let mut tenants = BTreeSet::new();
    let mut sources = BTreeSet::new();
    if !core.platform_admins.contains(&d.administrator)
        || !d.homes.contains_key(&d.administrator)
        || !d.homes.values().all(|h| {
            tenants.insert(h.tenant)
                && !h.devices.is_empty()
                && h.devices.iter().all(|id| sources.insert(*id))
        })
    {
        return Err(denied());
    }
    Ok(Some(d))
}

pub(super) fn managed(core: &Core, tid: ObjectId) -> Result<bool, ApiError> {
    Ok(domain(core)?.is_some_and(|d| d.homes.values().any(|h| h.tenant == tid)))
}

/// Direct operator access only applies with a pinned home source and a live
/// destination. A recipient always needs a separate, named device grant.
/// The latter must already have passed the device-share PDP.
pub(super) fn link(
    core: &Core,
    target: ObjectId,
    actor: ObjectId,
    shared_by: Option<ObjectId>,
) -> Result<Option<Link>, ApiError> {
    let Some(mut d) = domain(core)? else {
        return Ok(None);
    };
    let Some(home) = d.homes.remove(&actor) else {
        return Ok(None);
    };
    if home.tenant == target {
        return Ok(None);
    }
    let owner = d
        .homes
        .iter()
        .find_map(|(&id, h)| (h.tenant == target).then_some(id));
    match shared_by {
        None if actor == d.administrator => (),
        // An explicit share from outside the managed domain still needs
        // the recipient's original home proof and application ceiling.
        Some(sharer) if owner.is_none() || Some(sharer) == owner => (),
        _ if owner.is_none() => return Ok(None),
        _ => return Err(denied()),
    }
    let is_admin_direct = shared_by.is_none() && actor == d.administrator;
    Ok(Some(Link {
        home: home.tenant,
        owner,
        devices: home.devices,
        is_admin_direct,
    }))
}

/// Resolve a direct administrator's proof scope from server configuration.
/// A browser-supplied destination can never choose the source authority.
pub fn authority_tenant(
    core: &Core,
    target: ObjectId,
    actor: ObjectId,
) -> Result<ObjectId, ApiError> {
    Ok(link(core, target, actor, None)?.map_or(target, |link| link.home))
}

pub(crate) fn management_pins(
    core: &Core,
    tid: ObjectId,
) -> Result<Option<(ObjectId, BTreeSet<ObjectId>)>, ApiError> {
    Ok(domain(core)?.and_then(|d| {
        d.homes
            .into_iter()
            .find_map(|(owner, home)| (home.tenant == tid).then_some((owner, home.devices)))
    }))
}

/// Pure in-memory lookup of pinned management device IDs for an already
/// verified active (non-deleted, non-archived) tenant and its `owner_id`.
/// Fails closed to an empty set if `management_domain` is unset or invalid.
pub fn management_devices_for_active_tenant(
    core: &Core,
    tid: ObjectId,
    owner_id: ObjectId,
) -> BTreeSet<ObjectId> {
    match management_pins(core, tid) {
        Ok(Some((pinned_owner, devices))) if pinned_owner == owner_id => devices,
        _ => BTreeSet::new(),
    }
}

/// Destination protection is independent of a manager's online status.
/// Unifies static `management_domain` pins AND DB-configured `management_grants`
/// management devices across ALL accounts (ordinary and superadmin). A stale
/// static tenant pin still fails closed rather than turning its devices into peers.
pub async fn management_devices(
    core: &Core,
    tid: ObjectId,
) -> Result<Option<BTreeSet<ObjectId>>, ApiError> {
    let mut devices = BTreeSet::new();
    if let Some((owner, pins)) = management_pins(core, tid)? {
        let valid = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM tenants WHERE id=$1 AND owner_id=$2 AND NOT is_archived AND deleted_at IS NULL)",
        )
        .bind(tid)
        .bind(owner)
        .fetch_one(core.db.pool())
        .await
        .map_err(unavailable)?;
        if !valid {
            return Err(denied());
        }
        devices.extend(pins);
    }
    if let Some((revision, policy)) = load(core, tid).await?
        && revision > 0
    {
        let db_devices = policy.management_devices();
        if !db_devices.is_empty() {
            let active = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM tenants WHERE id=$1 AND NOT is_archived AND deleted_at IS NULL)",
            )
            .bind(tid)
            .fetch_one(core.db.pool())
            .await
            .map_err(unavailable)?;
            if active {
                devices.extend(db_devices);
            }
        }
    }
    if devices.is_empty() {
        Ok(None)
    } else {
        Ok(Some(devices))
    }
}

/// Batched single-query lookup of unified management device IDs (union of
/// static `management_domain` pins and DB `management_grants` policies) for
/// a map of already-loaded active tenants (`tenant_id -> owner_user_id`).
pub async fn management_devices_for_tenants(
    core: &Core,
    active_tenants: &std::collections::HashMap<ObjectId, ObjectId>,
) -> Result<std::collections::HashMap<ObjectId, BTreeSet<ObjectId>>, ApiError> {
    let mut out: std::collections::HashMap<ObjectId, BTreeSet<ObjectId>> =
        std::collections::HashMap::new();
    if active_tenants.is_empty() {
        return Ok(out);
    }
    for (&tid, &owner_id) in active_tenants {
        let pins = management_devices_for_active_tenant(core, tid, owner_id);
        if !pins.is_empty() {
            out.entry(tid).or_default().extend(pins);
        }
    }
    let tids: Vec<ObjectId> = active_tenants.keys().copied().collect();
    let rows: Vec<(ObjectId, Json<Policy>)> = sqlx::query_as(
        "SELECT tenant_id, policy FROM management_grants WHERE tenant_id = ANY($1) AND revision > 0",
    )
    .bind(&tids)
    .fetch_all(core.db.pool())
    .await
    .map_err(unavailable)?;
    for (tid, Json(policy)) in rows {
        let db_ids = policy.management_devices();
        if !db_ids.is_empty() {
            out.entry(tid).or_default().extend(db_ids);
        }
    }
    Ok(out)
}

pub(super) fn administrator_id(core: &Core) -> Result<Option<ObjectId>, ApiError> {
    Ok(domain(core)?.map(|d| d.administrator))
}

pub(super) fn administrator(core: &Core, actor: ObjectId) -> Result<Option<ObjectId>, ApiError> {
    Ok(domain(core)?
        .filter(|d| actor == d.administrator)
        .map(|d| d.homes[&actor].tenant))
}

pub(super) fn pinned(core: &Core, home: ObjectId, actor: ObjectId, source: ObjectId) -> bool {
    domain(core).is_ok_and(|d| {
        d.is_some_and(|d| {
            d.homes
                .get(&actor)
                .is_some_and(|h| h.tenant == home && h.devices.contains(&source))
        })
    })
}

pub(super) fn home_for_actor(
    core: &Core,
    actor: ObjectId,
) -> Result<Option<(ObjectId, BTreeSet<ObjectId>)>, ApiError> {
    Ok(domain(core)?.and_then(|mut d| d.homes.remove(&actor).map(|h| (h.tenant, h.devices))))
}
