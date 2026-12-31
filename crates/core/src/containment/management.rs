// SPDX-License-Identifier: AGPL-3.0-only
//! A voluntary exposure may not consume an owner's last recoverable source.
//! This guard runs BEFORE the exposure is recorded. Mandatory containment of
//! an already exposed machine must always remain available.

use super::*;
use meshharbor_db::sqlx::types::Json;
use std::collections::BTreeSet;

pub(super) struct Home {
    id: ObjectId,
    owner: ObjectId,
    active: bool,
}

/// Serialize only the family and the caller's authority in a single order
/// before taking agent locks. Grant saves take this same tenant lock, including
/// the first save when there is no management_grants row to lock yet.
pub(super) async fn lock_homes(
    conn: &mut sqlx::PgConnection,
    family: &[ObjectId],
    authority: Option<&grants::ExposureAuthority>,
) -> Result<Vec<Home>, ApiError> {
    let scopes = authority.map(|a| [a.tenant, a.home]);
    let rows: Vec<(ObjectId, ObjectId, bool)> = sqlx::query_as(
        "SELECT t.id,t.owner_id,t.deleted_at IS NULL AND NOT t.is_archived
           FROM tenants t
          WHERE t.id IN (SELECT tenant_id FROM agents WHERE id=ANY($1) AND deleted_at IS NULL)
             OR t.id=ANY($2)
          ORDER BY t.id FOR UPDATE OF t",
    )
    .bind(family)
    .bind(scopes.as_ref().map_or(&[][..], |s| &s[..]))
    .fetch_all(conn)
    .await
    .map_err(grants::unavailable)?;
    Ok(rows
        .into_iter()
        .map(|(id, owner, active)| Home { id, owner, active })
        .collect())
}

async fn family_exposed(
    conn: &mut sqlx::PgConnection,
    family: &[ObjectId],
) -> Result<bool, ApiError> {
    if has_active_external_exposure_on(conn, family, now_ms_truncated()).await? {
        return Ok(true);
    }
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM agents
          WHERE id=ANY($1) AND deleted_at IS NULL AND external_contained)",
    )
    .bind(family)
    .fetch_one(conn)
    .await
    .map_err(grants::unavailable)
}

pub(super) async fn recheck_authority(
    core: &Core,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    homes: &[Home],
    authority: &grants::ExposureAuthority,
    just_contained: &[ObjectId],
) -> Result<(), ApiError> {
    for id in [authority.tenant, authority.home] {
        let home = homes
            .iter()
            .find(|h| h.id == id && h.active)
            .ok_or_else(grants::denied)?;
        if grants::management_pins(core, id)?.is_some_and(|(owner, _)| owner != home.owner) {
            return Err(grants::denied());
        }
        if id == authority.home && id != authority.tenant && home.owner != authority.actor {
            return Err(grants::denied());
        }
    }
    if let Some(source) = authority.recheck(tx, just_contained).await?
        && !just_contained.contains(&source)
    {
        let family = collect_host_family_agent_ids_on(tx, source).await?;
        if family_exposed(tx, &family).await? {
            return Err(grants::denied());
        }
    }
    Ok(())
}

struct Recovery<'a> {
    tid: ObjectId,
    owner: ObjectId,
    policy: &'a grants::Policy,
    revision: i64,
    pins: Option<BTreeSet<ObjectId>>,
}

impl<'a> Recovery<'a> {
    fn new(
        core: &Core,
        tid: ObjectId,
        owner: ObjectId,
        policy: &'a grants::Policy,
        revision: i64,
    ) -> Result<Self, ApiError> {
        let pins = match grants::management_pins(core, tid)? {
            Some((pinned_owner, devices)) if pinned_owner == owner => Some(devices),
            Some(_) => return Err(grants::denied()),
            None => None,
        };
        Ok(Self {
            tid,
            owner,
            policy,
            revision,
            pins,
        })
    }

    fn permitted(&self, id: ObjectId) -> bool {
        self.pins
            .as_ref()
            .is_none_or(|ids| ids.contains(&id) || self.policy.management_devices().contains(&id))
            && self.policy.can_pair(self.owner, id)
            && self
                .policy
                .evaluate(self.owner, id, id, self.revision, |_, _| {})
                .allows(Capability::Manage)
    }

    // Check the live enrollment on this transaction, including pending invites
    // and a sibling's exposure before its persisted flag has been reconciled.
    async fn available(
        &self,
        conn: &mut sqlx::PgConnection,
        id: ObjectId,
    ) -> Result<bool, ApiError> {
        if !self.permitted(id) {
            return Ok(false);
        }
        let machine: Option<String> =
            sqlx::query_scalar(&format!("{} FOR SHARE OF a,m,u", grants::LIVE_SOURCE))
                .bind(id)
                .bind(self.tid)
                .bind(self.owner)
                .fetch_optional(&mut *conn)
                .await
                .map_err(grants::unavailable)?;
        let Some(machine) = machine else {
            return Ok(false);
        };
        let now = now_ms_truncated();
        if has_active_external_exposure_on(conn, &[id], now).await? {
            return Ok(false);
        }
        let exposed = sqlx::query_scalar::<_, String>(EXPOSED_MACHINE_IDS)
            .bind([machine.trim()])
            .bind(now)
            .fetch_optional(conn)
            .await
            .map_err(grants::unavailable)?;
        Ok(exposed.is_none())
    }

    async fn remaining(
        &self,
        conn: &mut sqlx::PgConnection,
        excluded: &[ObjectId],
        required: Option<ObjectId>,
    ) -> Result<bool, ApiError> {
        // Only a qualifying, owner-held row can witness recovery. Avoid locking
        // the fleet or presuming that somebody else's membership is a fallback.
        let ids: Vec<ObjectId> = sqlx::query_scalar(
            "SELECT id FROM agents WHERE tenant_id=$1 AND owner_user_id=$2
             AND deleted_at IS NULL AND NOT external_contained AND NOT ephemeral
             AND status IN ('online','offline') AND btrim(machine_id)<>''
             AND NOT (id=ANY($3)) ORDER BY id",
        )
        .bind(self.tid)
        .bind(self.owner)
        .bind(excluded)
        .fetch_all(&mut *conn)
        .await
        .map_err(grants::unavailable)?;
        for id in ids {
            if required.is_some_and(|source| source != id) || !self.available(conn, id).await? {
                continue;
            }
            // A proof link may join different machine IDs across homes.
            let family = collect_host_family_agent_ids_on(conn, id).await?;
            if !family.iter().any(|other| excluded.contains(other))
                && !family_exposed(conn, &family).await?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Called by the policy writer after locking this active home and its owner.
/// Concurrent voluntary exposure cannot invalidate the first save's recovery check.
pub async fn owner_has_recovery_on(
    core: &Core,
    conn: &mut sqlx::PgConnection,
    tenant: ObjectId,
    owner: ObjectId,
    policy: &grants::Policy,
    revision: i64,
    approving_source: Option<ObjectId>,
) -> Result<bool, ApiError> {
    Recovery::new(core, tenant, owner, policy, revision)?
        .remaining(conn, &[], approving_source)
        .await
}

pub(super) async fn guard(
    core: &Core,
    conn: &mut sqlx::PgConnection,
    homes: &[Home],
    members: &[LockedHostFamilyMember],
    seed: ObjectId,
    expected: (ObjectId, ObjectId),
) -> Result<(), ApiError> {
    let (tenant, owner) = expected;
    if !homes.iter().any(|h| h.id == tenant && h.active)
        || !members.iter().any(|m| {
            m.id == seed
                && m.deleted_at.is_none()
                && m.tenant_id == tenant
                && m.owner_user_id == owner
        })
        || members
            .iter()
            .any(|m| m.deleted_at.is_none() && !homes.iter().any(|h| h.id == m.tenant_id))
    {
        return Err(ApiError::Conflict(
            "Device ownership or home changed. Retry the operation.".into(),
        ));
    }
    let excluded: Vec<_> = members.iter().map(|m| m.id).collect();
    for home in homes.iter().filter(|h| h.active) {
        let row: Option<(i64, Json<grants::Policy>)> = sqlx::query_as(
            "SELECT revision,policy FROM management_grants WHERE tenant_id=$1 FOR SHARE",
        )
        .bind(home.id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(grants::unavailable)?;
        let Some((revision, Json(policy))) = row else {
            continue;
        };
        let recovery = Recovery::new(core, home.id, home.owner, &policy, revision)?;
        for member in members.iter().filter(|m| {
            m.tenant_id == home.id
                && m.owner_user_id == home.owner
                && m.deleted_at.is_none()
                && !m.external_contained
        }) {
            if recovery.available(conn, member.id).await? {
                if !recovery.remaining(conn, &excluded, None).await? {
                    return Err(ApiError::Conflict(
                        "Keep another pairable owner device with Manage permission on a different machine before sharing this device.".into(),
                    ));
                }
                break;
            }
        }
    }
    Ok(())
}
