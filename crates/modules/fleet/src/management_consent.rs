// SPDX-License-Identifier: AGPL-3.0-only
//! A management role proves who is asking. Only the receiving enrollment
//! supplies consent. Never derive it from ownership, login, or an invite code.
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
};
use meshharbor_core::{
    ApiError, admission,
    grants::{self, unavailable},
};
use meshharbor_db::models::user::AccountApproval;
use meshharbor_id::ObjectId;
use meshharbor_services::dao::native_ssh_authorization::hash_secret;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, Postgres, Row, Transaction, types::Json as DbJson};

use crate::{
    FleetState,
    auth_agent::{self, AuthAgent},
    device_invite,
    managed_intake::{self, Offer},
};

fn conflict() -> ApiError {
    ApiError::Conflict("Management authorization changed. Review this device again.".into())
}

fn denied() -> ApiError {
    ApiError::Forbidden("This device cannot grant management access".into())
}

fn digest(domain: &str, value: Value) -> String {
    hash_secret(domain, &value.to_string())
}

fn revision(binding: &str, counter: i64, eligible: bool, closing: bool) -> String {
    digest(
        "device-management-revision",
        json!([binding, counter, eligible, closing]),
    )
}

struct Consent {
    operator_id: ObjectId,
    operator_label: String,
    invite_id: Option<ObjectId>,
    enrollment: String,
    binding: String,
    counter: i64,
    enabled: bool,
    closing: Option<String>,
}

async fn stored(conn: &mut PgConnection, agent: ObjectId) -> Result<Option<Consent>, ApiError> {
    sqlx::query(
        "SELECT operator_id,operator_label,invite_id,enrollment,binding,revision,enabled,closing_revision
           FROM device_management_consents WHERE agent_id=$1"
    ).bind(agent).try_map(|row: sqlx::postgres::PgRow| Ok(Consent {
        operator_id: row.try_get("operator_id")?,
        operator_label: row.try_get("operator_label")?,
        invite_id: row.try_get("invite_id")?,
        enrollment: row.try_get("enrollment")?,
        binding: row.try_get("binding")?,
        counter: row.try_get("revision")?,
        enabled: row.try_get("enabled")?,
        closing: row.try_get("closing_revision")?,
    })).fetch_optional(conn).await.map_err(unavailable)
}

struct Snapshot {
    agent: ObjectId,
    tenant: ObjectId,
    name: String,
    enrollment: String,
    binding: String,
    kind: &'static str,
    dedicated: Option<ObjectId>,
    offer: Option<Offer>,
    eligible: bool,
    saved: Option<Consent>,
}

impl Snapshot {
    fn revision(&self) -> String {
        revision(
            &self.binding,
            self.saved.as_ref().map_or(0, |c| c.counter),
            self.eligible,
            self.saved.as_ref().is_some_and(|c| c.closing.is_some()),
        )
    }

    fn active(&self) -> bool {
        self.eligible
            && self.saved.as_ref().is_some_and(|c| {
                c.enabled
                    && c.closing.is_none()
                    && c.binding == self.binding
                    && c.enrollment == self.enrollment
                    && c.invite_id == self.dedicated
                    && self
                        .offer
                        .as_ref()
                        .is_some_and(|offer| offer.operator_id == c.operator_id)
            })
    }

    fn can_enable(&self) -> bool {
        self.eligible
            && self.dedicated.is_none()
            && self.withdrawable().is_none()
            && self.saved.as_ref().is_none_or(|c| c.closing.is_none())
    }

    fn withdrawable(&self) -> Option<&Consent> {
        self.saved.as_ref().filter(|c| {
            c.enrollment == self.enrollment
                && c.invite_id == self.dedicated
                && (c.enabled || c.closing.is_some())
        })
    }

    fn reply(&self, removed: Option<bool>) -> Response {
        // On an operator change, the only available action deals with the
        // previous operator. Present the replacement only after withdrawal.
        let withdrawable = self.withdrawable();
        let operator = withdrawable
            .map(|c| c.operator_label.as_str())
            .or_else(|| self.offer.as_ref().map(|o| o.operator.as_str()))
            .or_else(|| {
                self.saved
                    .as_ref()
                    .filter(|c| c.enrollment == self.enrollment)
                    .map(|c| c.operator_label.as_str())
            })
            .unwrap_or_default();
        let mut body = json!({
            "agent_id": self.agent, "tenant_id": self.tenant, "device_name":self.name,
            "operator": operator, "kind":self.kind, "active": self.active(),
            "can_enable":self.can_enable(), "revision":self.revision(),
            "can_withdraw":withdrawable.is_some(),
            "cleanup_pending":withdrawable.is_some_and(|c| c.closing.is_some())
        });
        if let Some(invite) = self.dedicated {
            body["invite_id"] = json!(invite);
            if let Some(removed) = removed {
                body["device_removed"] = json!(removed);
            }
        }
        ([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
    }
}

/// Read the authoritative registration, including its enrollment nonce. A
/// normal token renewal does not change that nonce. Writers serialize on the
/// agent even for the first opt-in, when no consent row exists to lock.
async fn snapshot(
    state: &FleetState,
    conn: &mut PgConnection,
    agent: ObjectId,
    actor: Option<&AuthAgent>,
    binding_invite: Option<ObjectId>,
    frozen: bool,
) -> Result<Snapshot, ApiError> {
    let row = sqlx::query(
        "SELECT a.tenant_id,a.owner_user_id,a.token_gen,a.machine_id,a.enrolled_with_jti,
                a.personal_access_owner_id,extract(epoch FROM a.created_at)::text AS created,
                coalesce(nullif(a.display_name,''),a.name) AS name,u.account_approval,
                NOT a.ephemeral AND btrim(a.machine_id)<>'' AND a.token_gen>=0
                  AND (a.token_exp IS NULL OR a.token_exp>clock_timestamp())
                  AND (a.personal_access_owner_id IS NULL OR a.personal_access_owner_id=a.owner_user_id)
                  AND t.deleted_at IS NULL AND NOT t.is_archived AS eligible,
                (SELECT id FROM tenant_members WHERE tenant_id=t.id AND user_id=u.id
                    AND NOT is_pending FOR SHARE) AS member_id
           FROM agents a JOIN tenants t ON t.id=a.tenant_id
           JOIN users u ON u.id=a.owner_user_id AND u.deleted_at IS NULL
          WHERE a.id=$1 AND a.deleted_at IS NULL AND a.status IN ('online','offline')
          FOR SHARE OF a,t,u"
    ).bind(agent).fetch_optional(&mut *conn).await.map_err(unavailable)?
        .ok_or_else(|| ApiError::Unauthorized("Registration is no longer active".into()))?;
    let tenant: ObjectId = row.try_get("tenant_id").map_err(unavailable)?;
    let owner: ObjectId = row.try_get("owner_user_id").map_err(unavailable)?;
    let generation: i64 = row.try_get("token_gen").map_err(unavailable)?;
    let machine: String = row.try_get("machine_id").map_err(unavailable)?;
    let jti: Option<String> = row.try_get("enrolled_with_jti").map_err(unavailable)?;
    let personal: Option<ObjectId> = row
        .try_get("personal_access_owner_id")
        .map_err(unavailable)?;
    let created: String = row.try_get("created").map_err(unavailable)?;
    let member: Option<ObjectId> = row.try_get("member_id").map_err(unavailable)?;
    let approval: DbJson<AccountApproval> = row.try_get("account_approval").map_err(unavailable)?;
    admission::require_user_facts(
        &state.core,
        owner,
        approval.state,
        false,
        approval.revision,
        None,
    )?;
    if let Some(auth) = actor
        && (auth.agent_id != agent
            || auth.tenant_id != tenant
            || auth.agent.owner_user_id != owner
            || i64::from(auth.agent.token_gen) != generation
            || auth.agent.machine_id != machine
            || auth.agent.enrolled_with_jti != jti)
    {
        return Err(denied());
    }

    // A removed operator or changed terms deny new access but must never
    // prevent the host from withdrawing an earlier decision.
    let offer = managed_intake::offer_on(state, conn).await.ok();
    let saved = stored(conn, agent).await?;
    let mut dedicated = binding_invite.or_else(|| saved.as_ref().and_then(|c| c.invite_id));
    let rows = sqlx::query(
        "SELECT i.id,i.inviter_user_id,i.tenant_id,i.state,i.token_jti,
                i.converted OR i.end_reason IS NOT DISTINCT FROM 'temporary_made_permanent' AS permanent,
                i.revocation_pending OR i.activation_pending OR i.removal_pending
                  OR i.projection_sync_pending OR i.agent_id IS NULL AS frozen,
                i.state='enrolled' AND i.ended_at IS NULL AND i.access_until>clock_timestamp() AS live,
                jsonb_build_array(i.id,i.tenant_id,i.inviter_user_id,i.state,i.features_revision,
                    i.features,extract(epoch FROM i.access_until),i.converted,i.attached,i.token_jti) AS scope,
                r.id AS receipt,r.revision AS terms,
                r.tenant_id=i.tenant_id AND r.operator_id=i.inviter_user_id AND r.state='consumed'
                  AND NOT i.attached AND NOT i.converted AND i.agent_id=$1 AS exact_receipt
           FROM device_invites i LEFT JOIN managed_intake_requests r ON r.invite_id=i.id
          WHERE i.agent_id=$1 OR (i.staged_agent_id=$1 AND (i.state<>'ended'
             OR i.projection_sync_pending OR i.removal_pending OR i.revocation_pending OR i.activation_pending))
          ORDER BY i.id FOR SHARE OF i"
    ).bind(agent).fetch_all(&mut *conn).await.map_err(unavailable)?;
    let mut scopes = Vec::new();
    let mut eligible = row.try_get::<bool, _>("eligible").map_err(unavailable)?
        && member.is_some()
        && !frozen
        && offer.is_some();
    let mut live = false;
    let mut permanent = personal.is_some() || rows.is_empty();
    let mut receipt_valid = false;
    for invite in rows {
        let id: ObjectId = invite.try_get("id").map_err(unavailable)?;
        let inviter: ObjectId = invite.try_get("inviter_user_id").map_err(unavailable)?;
        let org: ObjectId = invite.try_get("tenant_id").map_err(unavailable)?;
        let active: bool = invite.try_get("live").map_err(unavailable)?;
        let state: String = invite.try_get("state").map_err(unavailable)?;
        let receipt: Option<ObjectId> = invite.try_get("receipt").map_err(unavailable)?;
        let scope: Value = invite.try_get("scope").map_err(unavailable)?;
        permanent |= invite
            .try_get::<bool, _>("permanent")
            .map_err(unavailable)?;
        live |= active;
        eligible &= org == tenant
            && !invite.try_get::<bool, _>("frozen").map_err(unavailable)?
            && (active || state == device_invite::STATE_ENDED);
        if let Some(receipt) = receipt {
            let terms: String = invite.try_get("terms").map_err(unavailable)?;
            let nonce: Option<String> = invite.try_get("token_jti").map_err(unavailable)?;
            let exact: bool = invite.try_get("exact_receipt").map_err(unavailable)?;
            eligible &= dedicated.is_none_or(|original| original == id);
            dedicated = Some(id);
            receipt_valid = exact
                && active
                && personal.is_none()
                && jti.is_some()
                && jti == nonce
                && owner == inviter
                && offer.as_ref().is_some_and(|o| {
                    o.tenant_id == org && o.operator_id == inviter && o.revision == terms
                });
            scopes.push(json!([scope, receipt, terms]));
        } else {
            scopes.push(scope);
        }
    }
    let kind = if dedicated.is_some() {
        eligible &= receipt_valid;
        "managed"
    } else if live || !permanent {
        eligible &= live;
        "invite"
    } else {
        "account"
    };
    let enrollment = digest(
        "device-management-enrollment",
        json!([
            agent, tenant, owner, generation, machine, personal, created, jti
        ]),
    );
    let binding = digest(
        "device-management-binding",
        json!([
            enrollment,
            member,
            kind,
            dedicated,
            scopes,
            offer.as_ref().map(|o| &o.revision)
        ]),
    );
    Ok(Snapshot {
        agent,
        tenant,
        name: row.try_get("name").map_err(unavailable)?,
        enrollment,
        binding,
        kind,
        dedicated,
        offer,
        eligible,
        saved,
    })
}

/// Only the native, approved receipt can take this path. A normal invitation
/// never creates a consent row. The enrollment and receipt commit together.
pub async fn bind(
    state: &FleetState,
    tx: &mut Transaction<'_, Postgres>,
    invite_id: ObjectId,
    agent_id: ObjectId,
) -> Result<(), ApiError> {
    let receipt = sqlx::query_scalar::<_, String>(
        "SELECT state FROM managed_intake_requests WHERE invite_id=$1 FOR SHARE",
    )
    .bind(invite_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(unavailable)?;
    let Some(receipt) = receipt else {
        return Ok(());
    };
    if receipt != "consumed" {
        return Err(denied());
    }
    // Recheck the newly created enrollment under the same transaction that
    // spends the receipt. Never enable a different name, OS or credential.
    let updated = sqlx::query(
        "UPDATE agents a SET enrolled_with_jti=i.token_jti
         FROM device_invites i JOIN managed_intake_requests r ON r.invite_id=i.id
         WHERE a.id=$1 AND i.id=$2 AND i.agent_id=a.id AND i.tenant_id=a.tenant_id
           AND a.owner_user_id=r.operator_id AND r.tenant_id=a.tenant_id
           AND r.state='consumed' AND a.name=r.device_name AND a.os=r.device_os
           AND i.device_name=r.device_name AND i.device_os=r.device_os
           AND a.enrolled_with_jti IS NULL AND i.token_jti IS NOT NULL",
    ).bind(agent_id).bind(invite_id).execute(&mut **tx).await.map_err(unavailable)?;
    if updated.rows_affected() != 1 {
        return Err(denied());
    }
    let s = snapshot(state, tx, agent_id, None, Some(invite_id), false).await?;
    if s.saved.is_some() || !s.eligible || s.dedicated != Some(invite_id) {
        return Err(denied());
    }
    enable(tx, &s).await
}

async fn enable(conn: &mut PgConnection, s: &Snapshot) -> Result<(), ApiError> {
    let offer = s.offer.as_ref().ok_or_else(denied)?;
    let updated = sqlx::query(
        "INSERT INTO device_management_consents AS c
           (agent_id,tenant_id,operator_id,operator_label,invite_id,enrollment,binding,revision,enabled)
         SELECT $1,$2,$3,$4,$5,$6,$7,1,true
          WHERE NOT EXISTS (
            SELECT 1 FROM device_invites WHERE agent_id=$1 AND state='enrolled'
              AND (access_until<=clock_timestamp() OR ended_at IS NOT NULL
                   OR revocation_pending OR activation_pending OR removal_pending)
          )
         ON CONFLICT (agent_id) DO UPDATE SET
           tenant_id=EXCLUDED.tenant_id,operator_id=EXCLUDED.operator_id,
           operator_label=EXCLUDED.operator_label,enrollment=EXCLUDED.enrollment,binding=EXCLUDED.binding,
           revision=c.revision+1,enabled=true,changed_at=clock_timestamp()
         WHERE c.invite_id IS NULL AND EXCLUDED.invite_id IS NULL AND c.closing_revision IS NULL
           AND c.revision=$8"
    ).bind(s.agent).bind(s.tenant).bind(offer.operator_id).bind(&offer.operator)
        .bind(s.dedicated).bind(&s.enrollment).bind(&s.binding)
        .bind(s.saved.as_ref().map_or(0, |c| c.counter))
        .execute(conn).await.map_err(unavailable)?;
    if updated.rows_affected() != 1 {
        return Err(conflict());
    }
    Ok(())
}

/// A receipt and a withdrawn decision both permanently exclude role-only
/// legacy fallback. An unavailable policy must not expand the caller's scope.
pub async fn has_history(state: &FleetState, agent: ObjectId) -> Result<bool, ApiError> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM device_management_consents WHERE agent_id=$1)
             OR EXISTS(SELECT 1 FROM device_invites i JOIN managed_intake_requests r ON r.invite_id=i.id
                         WHERE i.agent_id=$1 AND r.state='consumed')"
    ).bind(agent).fetch_one(state.core.db.pool()).await.map_err(unavailable)
}

pub async fn legacy_operator(state: &FleetState, agent: ObjectId, user: ObjectId) -> bool {
    state.core.settings.auth.management_domain.is_none()
        && meshharbor_core::guards::is_platform_admin(&state.core, user)
        && matches!(has_history(state, agent).await, Ok(false))
}

/// A registration that never opted in keeps the pre-existing empty fence.
async fn decision(state: &FleetState, agent: ObjectId) -> Result<(bool, String), ApiError> {
    if !has_history(state, agent).await? {
        return Ok((false, String::new()));
    }
    let frozen = device_invite::host_revocation_pending(state, agent).await?;
    let mut tx = state.core.db.pool().begin().await.map_err(unavailable)?;
    let s = match snapshot(state, &mut tx, agent, None, None, frozen).await {
        Ok(s) => s,
        Err(ApiError::Unauthorized(_)) => {
            return Ok((false, digest("device-management-absent", json!(agent))));
        }
        Err(e) => return Err(e),
    };
    tx.commit().await.map_err(unavailable)?;
    let active = s.active();
    Ok((
        active,
        digest("device-management-epoch", json!([s.revision(), active])),
    ))
}

/// Only the target's current decision. It does not establish the caller.
pub async fn authorized(state: &FleetState, agent_id: ObjectId) -> Result<bool, ApiError> {
    Ok(decision(state, agent_id).await?.0)
}

pub async fn epoch(state: &FleetState, agent_id: ObjectId) -> Result<String, ApiError> {
    Ok(decision(state, agent_id).await?.1)
}

/// Verify that the target device is live, not quarantined, and belongs to an
/// active (non-deleted, non-archived) organization.
async fn target_is_manageable(state: &FleetState, agent_id: ObjectId) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(
             SELECT 1
             FROM agents a
             JOIN tenants t ON t.id = a.tenant_id
             WHERE a.id = $1
               AND a.deleted_at IS NULL
               AND a.status <> 'quarantined'
               AND t.deleted_at IS NULL
               AND NOT t.is_archived
         )",
    )
    .bind(agent_id)
    .fetch_one(state.core.db.pool())
    .await
    .unwrap_or(false)
}

/// Super-admin direct management authority:
/// - When `origin = Some(origin_agent_id)`: ALWAYS verifies via the canonical
///   `superadmin_management_device_checked` predicate (enforcing both managed
///   domain pinning and unmanaged fail-closed `management_grants` rules).
/// - When `origin = None` (browser): requires `grants::platform::operator` in
///   managed deployments or `legacy_operator` when `management_domain` is unset.
/// - Always requires a live, non-quarantined target in an active tenant.
pub async fn operator(
    state: &FleetState,
    agent_id: ObjectId,
    user_id: ObjectId,
    origin: Option<ObjectId>,
) -> bool {
    if !target_is_manageable(state, agent_id).await {
        return false;
    }
    if let Some(origin_agent_id) = origin {
        let Ok(origin_agent) = state.agents.find_by_id(origin_agent_id).await else {
            return false;
        };
        if origin_agent.deleted_at.is_some() || origin_agent.owner_user_id != user_id {
            return false;
        }
        return matches!(
            grants::platform::superadmin_management_device_checked(
                &state.core,
                user_id,
                origin_agent.tenant_id,
                origin_agent_id,
            )
            .await,
            Ok(Some(_))
        );
    }
    if state.core.settings.auth.management_domain.is_none() {
        return legacy_operator(state, agent_id, user_id).await;
    }
    grants::platform::operator(&state.core, user_id, None).await
}

pub async fn get(
    State(state): State<FleetState>,
    agent: AuthAgent,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    auth_agent::prove_current_enrollment(&state, &headers, &agent.agent).await?;
    // A fault in proof-family cleanup disables new opt-in. It must not
    // suppress the local withdrawal control.
    let frozen = device_invite::host_revocation_pending(&state, agent.agent_id)
        .await
        .unwrap_or(true);
    let mut tx = state.core.db.pool().begin().await.map_err(unavailable)?;
    let s = snapshot(&state, &mut tx, agent.agent_id, Some(&agent), None, frozen).await?;
    tx.commit().await.map_err(unavailable)?;
    Ok(s.reply(None))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Choice {
    revision: String,
    enabled: bool,
}

pub async fn set(
    State(state): State<FleetState>,
    agent: AuthAgent,
    headers: HeaderMap,
    Json(body): Json<Choice>,
) -> Result<Response, ApiError> {
    auth_agent::prove_current_enrollment(&state, &headers, &agent.agent).await?;
    if body.revision.len() != 64 {
        return Err(conflict());
    }
    let frozen = device_invite::host_revocation_pending(&state, agent.agent_id)
        .await
        .unwrap_or(true);
    let mut tx = state.core.db.pool().begin().await.map_err(unavailable)?;
    sqlx::query("SELECT id FROM agents WHERE id=$1 FOR UPDATE")
        .bind(agent.agent_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?
        .ok_or_else(denied)?;
    let mut s = snapshot(&state, &mut tx, agent.agent_id, Some(&agent), None, frozen).await?;
    if body.enabled {
        if s.revision() != body.revision || !s.can_enable() {
            return Err(conflict());
        }
        enable(&mut tx, &s).await?;
        s.saved = stored(&mut tx, s.agent).await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(s.reply(None))
    } else {
        withdraw(&mut tx, &s, &body.revision).await?;
        s.saved = stored(&mut tx, s.agent).await?;
        tx.commit().await.map_err(unavailable)?;
        finish_withdrawal(&state, &mut s).await
    }
}

/// Fence the old authorization *before* any network notification. A pending
/// close is durable and retryable, but never a route to enabling management.
async fn withdraw(conn: &mut PgConnection, s: &Snapshot, expected: &str) -> Result<(), ApiError> {
    let saved = s.withdrawable().ok_or_else(conflict)?;
    if let Some(previous) = &saved.closing {
        return if previous == expected || s.revision() == expected {
            Ok(())
        } else {
            Err(conflict())
        };
    }
    // The operator may have disappeared since the person opened the panel.
    // The old revision may still *withdraw* this precise enrollment once.
    if !saved.enabled
        || (s.revision() != expected
            && revision(&saved.binding, saved.counter, true, false) != expected)
    {
        return Err(conflict());
    }
    let result = sqlx::query(
        "UPDATE device_management_consents
            SET enabled=false,revision=revision+1,closing_revision=$4,changed_at=clock_timestamp()
          WHERE agent_id=$1 AND tenant_id=$2 AND revision=$3 AND enabled",
    )
    .bind(s.agent)
    .bind(s.tenant)
    .bind(saved.counter)
    .bind(expected)
    .execute(&mut *conn)
    .await
    .map_err(unavailable)?;
    if result.rows_affected() != 1 {
        return Err(conflict());
    }

    // A normal local grant for another user is independent of the operator.
    // Match server-issued request IDs, not a caller's display name.
    sqlx::query(
        "WITH revoked AS (
             DELETE FROM management_claims WHERE tenant_id=$1 AND target_id=$2 AND user_id=$3
             RETURNING request_id,capability
         ), cancel_ssh AS (
             UPDATE ssh_pending SET state='cancelled' WHERE tenant_id=$1 AND agent_id=$2
               AND state='pending' AND grant_id IN (SELECT request_id FROM revoked WHERE capability='Ssh')
         )
         UPDATE exec_pending SET state='cancelled' WHERE tenant_id=$1 AND agent_id=$2
           AND state='pending' AND request_id IN (SELECT request_id FROM revoked WHERE capability='Exec')"
    ).bind(s.tenant).bind(s.agent).bind(saved.operator_id)
        .execute(&mut *conn).await.map_err(unavailable)?;
    if let Some(invite) = saved.invite_id {
        // Match self_leave's terminal state atomically with the authorization
        // fence. Its normal removal reaper owns recovery if this process exits.
        sqlx::query(
            "UPDATE device_invites SET state='ended',ended_at=clock_timestamp(),
                    end_reason=$4,ended_by=NULL,removal_pending=true
              WHERE id=$1 AND agent_id=$2 AND tenant_id=$3 AND state='enrolled'",
        )
        .bind(invite)
        .bind(s.agent)
        .bind(s.tenant)
        .bind(device_invite::REASON_LEFT)
        .execute(conn)
        .await
        .map_err(unavailable)?;
    }
    Ok(())
}

async fn finish_withdrawal(state: &FleetState, s: &mut Snapshot) -> Result<Response, ApiError> {
    let saved = s.saved.as_mut().ok_or_else(conflict)?;
    let pool = state.core.db.pool();
    // Separate transaction: the denial must be visible to live rechecks and
    // survive a failed notification. Only one retry can own settlement.
    let mut tx = pool.begin().await.map_err(unavailable)?;
    sqlx::query(
        "SELECT agent_id FROM device_management_consents WHERE agent_id=$1 AND revision=$2
          AND NOT enabled AND closing_revision IS NOT NULL FOR UPDATE NOWAIT",
    )
    .bind(s.agent)
    .bind(saved.counter)
    .fetch_optional(&mut *tx)
    .await
    .map_err(unavailable)?
    .ok_or_else(conflict)?;

    state.rc_hub.end_agent_sessions(s.agent);
    if s.dedicated.is_some() {
        state.invite_cache.invalidate();
        crate::ctrl::publish_rc_ctrl(&state.core, "invite_cache_invalidate", json!({})).await;
    }
    state
        .hooks
        .agent_access_changed(s.tenant, s.agent)
        .await
        .map_err(|_| {
            ApiError::ServiceUnavailable("Management disabled. Retry session cleanup.".into())
        })?;
    let mut removed = false;
    if let Some(invite) = s.dedicated {
        let pending = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM device_invites WHERE id=$1 AND agent_id=$2
             AND tenant_id=$3 AND removal_pending AND state='ended')",
        )
        .bind(invite)
        .bind(s.agent)
        .bind(s.tenant)
        .fetch_one(&mut *tx)
        .await
        .map_err(unavailable)?;
        if pending {
            device_invite::settle_device(state, s.tenant, s.agent, device_invite::REASON_LEFT)
                .await?;
        }
        removed = sqlx::query_scalar(
            "SELECT NOT EXISTS(SELECT 1 FROM agents WHERE id=$1 AND tenant_id=$2 AND deleted_at IS NULL)"
        ).bind(s.agent).bind(s.tenant).fetch_one(&mut *tx).await.map_err(unavailable)?;
    }
    // A snapshot taken while cleanup was pending must never become usable
    // to opt in later. Give the settled state its own durable generation.
    saved.counter = sqlx::query_scalar(
        "UPDATE device_management_consents SET closing_revision=NULL,
                revision=revision+1, changed_at=clock_timestamp()
          WHERE agent_id=$1 AND revision=$2 AND NOT enabled AND closing_revision IS NOT NULL
          RETURNING revision",
    )
    .bind(s.agent)
    .bind(saved.counter)
    .fetch_optional(&mut *tx)
    .await
    .map_err(unavailable)?
    .ok_or_else(conflict)?;
    saved.closing = None;
    // If another invitation keeps this device registered, its scope (and
    // thus its revision) changed when the dedicated invitation ended.
    let reply = if s.dedicated.is_some() && !removed {
        let after = snapshot(state, &mut tx, s.agent, None, None, false).await?;
        if after.enrollment != s.enrollment {
            return Err(conflict());
        }
        after.reply(Some(false))
    } else {
        s.reply(Some(removed))
    };
    tx.commit().await.map_err(unavailable)?;
    Ok(reply)
}
