// SPDX-License-Identifier: AGPL-3.0-only
//! Rebuild the complete policy on every use. Only the recipient's browser
//! acts here. An exposed device is never passed to grants as a trusted origin.
use super::{Rule, denied, unavailable};
use crate::{NetworkState, routes::agent_ssh};
use chrono::{DateTime, Utc};
use meshharbor_core::{
    ApiError, admission, containment, device_share,
    grants::{
        self, Capability,
        shared_login::{self, Selection, SshAuthority},
    },
};
use meshharbor_db::models::{
    DeviceShareOperation, device_share::valid_share_account, role::permissions,
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_mod_fleet::device_invite;
use meshharbor_remote_control::models::{
    Agent, AgentStatus, DeviceAccessFeature, DeviceAccessFeatures, OsKind, RpcCap, SshAccountMode,
    SshMode,
};
use serde_json::{Value, json};
use sqlx::Row;

const SSH_ROLES: i64 = (permissions::SSH_DEVICE | permissions::ADMINISTRATOR) as i64;

#[derive(serde::Serialize)]
pub(super) struct Stamp {
    generations: Value,
    scope: Value,
}

pub(super) struct Source {
    pub agent: Agent,
    pub policy: SshAuthority,
    pub revision: u32,
    pub account: Option<String>,
    approved_recipient: bool,
    pub family: Vec<ObjectId>,
    pub until: DateTime<Utc>,
    pub stamp: Stamp,
}

pub(super) struct Target {
    pub agent: Agent,
    pub revision: i64,
    pub stamp: Stamp,
}

/// The sender's tenant/member records must also be live. Only the actual
/// recipient's memberships can contribute roles, and never across a share.
async fn endpoint(
    state: &NetworkState,
    actor: ObjectId,
    agent: &Agent,
    shared: bool,
) -> Result<Stamp, ApiError> {
    let id = agent.id.ok_or_else(denied)?;
    let tid = agent.tenant_id;
    let owner = agent.owner_user_id;
    if agent.deleted_at.is_some()
        || agent.ephemeral
        || !matches!(agent.status, AgentStatus::Online | AgentStatus::Offline)
        || agent.machine_id.trim().is_empty()
        || agent.ssh_host_pubkey.trim().is_empty()
        || !matches!(agent.os, OsKind::Linux | OsKind::Macos)
        || !agent.capabilities.has_rpc(RpcCap::Ssh)
        || !agent.capabilities.has_rpc(RpcCap::SshConsent)
        || agent_ssh::routes_ssh_via_service(state, agent, SshAccountMode::Named, false)
    {
        return Err(denied());
    }
    let tenant = state.tenants.find_by_id(tid).await.map_err(|_| denied())?;
    let member = state
        .tenants
        .find_member(tid, owner)
        .await
        .map_err(|_| denied())?
        .ok_or_else(denied)?;
    let user = state.users.find_by_id(owner).await.map_err(|_| denied())?;
    admission::require_user(&state.core, &user, None).map_err(|_| denied())?;
    if !user.is_verified
        || user.id != Some(owner)
        || member.is_pending
        || member.user_id != owner
        || member.tenant_id != tid
        || tenant.deleted_at.is_some()
        || tenant.is_archived
        || !tenant.settings.remote_ssh_enabled
        || tenant.settings.mfa_required
        || (!shared && (actor != owner || actor != tenant.owner_id || user.is_mfa_enabled))
    {
        return Err(denied());
    }

    let (gates, _) = agent.ssh_policy.clone().split();
    let (roles, role_state) = if shared {
        // A recipient can only rely on the individual SSH share, never on
        // role grants in the sender's organization.
        // authorize_grant checked the same caller list as the SSH session.
        if gates.mode != SshMode::On {
            return Err(denied());
        }
        (Vec::new(), Value::Null)
    } else {
        // Roles have no permission revision column. Capture their PostgreSQL
        // row version plus UTC update time so off/on never restores a rule.
        // A metadata edit to a role supplying SSH or administrator rights also
        // invalidates the rule. Edits to unrelated roles do not.
        let (roles, perms, versions): (Vec<ObjectId>, i64, Value) = sqlx::query_as(
            "SELECT COALESCE(array_agg(v.id ORDER BY v.id),'{}'), COALESCE(bit_or(v.permissions),0),
             COALESCE(jsonb_agg(jsonb_build_array(v.id,v.xmin::text,v.updated_at AT TIME ZONE 'UTC')
               ORDER BY v.id) FILTER (WHERE (v.permissions & $3)<>0),'[]'::jsonb)
             FROM roles v WHERE v.tenant_id=$1 AND v.id=ANY($2)",
        )
        .bind(tid)
        .bind(&member.role_ids)
        .bind(SSH_ROLES)
        .fetch_one(state.db.pool())
        .await
        .map_err(unavailable)?;
        agent_ssh::authorize_policy_gates(
            true,
            tenant.settings.remote_ssh_enabled,
            false,
            perms as u64,
            &gates,
            actor,
            &roles,
        )
        .map_err(|_| denied())?;
        let state = json!([roles, perms, versions]);
        (roles, state)
    };
    let access = &agent.access_policy;
    if (!access.allowed_user_ids.is_empty() || !access.allowed_role_ids.is_empty())
        && !access.allowed_user_ids.contains(&actor)
        && !roles.iter().any(|r| access.allowed_role_ids.contains(r))
    {
        return Err(denied());
    }
    let epoch = device_invite::authorization_epoch(&state.fleet, id)
        .await
        .map_err(|_| denied())?;
    // Deliberately omit presence, display names and other non-authority data.
    // None of these values is serialized into API responses or stored raw.
    Ok(Stamp {
        // Also compared against both live rows in current() at handoff.
        generations: json!([
            id,
            tid,
            owner,
            agent.machine_id,
            agent.token_gen,
            agent.external_exposure_epoch,
            agent.external_contained,
            agent.ssh_host_pubkey,
            agent.access_policy_revision().ok_or_else(denied)?,
            user.security_revision().ok_or_else(denied)?,
            member.id.ok_or_else(denied)?,
            member.security_revision().ok_or_else(denied)?,
            tenant.owner_id,
            tenant.security_revision().ok_or_else(denied)?,
            role_state
        ]),
        scope: json!({
            "user":[user.account_approval,user.is_mfa_enabled,state.settings.auth.account_approval.enabled],
            "member":[member.joined_at,member.role_ids],
            "enrollment":[agent.created_at,agent.os,agent.peer_auth_key],
            "access":[epoch,agent.access_policy,agent.ssh_policy],
        }),
    })
}

pub(super) async fn target(
    state: &NetworkState,
    actor: ObjectId,
    id: ObjectId,
) -> Result<Target, ApiError> {
    let agent = state
        .fleet
        .agents
        .find_by_id(id)
        .await
        .map_err(|_| denied())?;
    let tid = agent.tenant_id;
    if agent.id != Some(id)
        || agent.owner_user_id != actor
        || agent.external_contained
        || !agent_ssh::is_supported_public_key(&agent.ssh_host_pubkey)
        || !agent.capabilities.has_rpc(RpcCap::SharedSessionLease)
        || !agent.capabilities.has_rpc(RpcCap::SharedSshStream)
        || grants::authority_tenant(&state.core, tid, actor)? != tid
    {
        return Err(denied());
    }
    let rights = grants::access(&state.core, tid, actor, None, id).await;
    // The legacy all-bits result does not establish a paired device.
    let revision = rights
        .revision()
        .filter(|&v| v > 0)
        .ok_or_else(grants::denied)?;
    if !rights.allows(Capability::Manage) || !rights.allows(Capability::Ssh) {
        return Err(grants::denied());
    }
    let now = now_ms_truncated();
    if containment::is_agent_contained(&state.core, id, now).await?
        || device_invite::is_pure_invite_temporary_agent(&state.fleet, id).await?
        || device_share::invite_ceiling_for_owner(&state.core, id, tid, actor, now)
            .await
            .map_err(|_| denied())?
            .is_some()
    {
        return Err(denied());
    }
    let stamp = endpoint(state, actor, &agent, false).await?;
    Ok(Target {
        agent,
        revision,
        stamp,
    })
}

pub(super) async fn source(
    state: &NetworkState,
    actor: ObjectId,
    kind: &str,
    source_id: ObjectId,
) -> Result<Source, ApiError> {
    let (agent, revision, account, approved_recipient, until, authority, policy) = match kind {
        "share" => {
            let access = device_share::authorize_grant(
                &state.core,
                actor,
                source_id,
                DeviceShareOperation::Ssh,
            )
            .await
            .map_err(|_| denied())?;
            let g = &access.grant;
            if g.owner_user_id == actor
                || g.revision >= i32::MAX as u32
                || !g.permissions.valid()
                || !g.ssh_account.as_deref().is_some_and(valid_share_account)
            {
                return Err(denied());
            }
            let policy = shared_login::ssh_authority(&state.core, actor, &access).await?;
            let authority = json!([g, access.effective_expires_at]);
            (
                access.agent,
                g.revision,
                g.ssh_account.clone(),
                g.ssh_recipient_authorized,
                access.effective_expires_at,
                authority,
                policy,
            )
        }
        "invite" if state.settings.auth.native_device_invite_enabled => {
            // Test the exact row before applying host-wide ceilings. Neither a
            // second invitation nor an allowed role can supply a missing bit.
            let row = sqlx::query(
                "SELECT agent_id,tenant_id,features_revision,features,access_until,
                   jsonb_build_array(created_at AT TIME ZONE 'UTC',redeemed_at AT TIME ZONE 'UTC',
                         access_until AT TIME ZONE 'UTC',features_revision,features,
                         allow_role_ids,hosts,converted,attached,projection_sync_gen) AS scope
                 FROM device_invites
                 WHERE id=$1 AND inviter_user_id=$2 AND state='enrolled'
                   AND agent_id IS NOT NULL AND ended_at IS NULL AND staged_agent_id IS NULL
                   AND created_at<=now() AND access_until>now()
                   AND features_revision>=0 AND features_revision<2147483647
                   AND NOT (activation_pending OR revocation_pending OR removal_pending
                            OR projection_sync_pending)",
            )
            .bind(source_id)
            .bind(actor)
            .fetch_optional(state.db.pool())
            .await
            .map_err(unavailable)?
            .ok_or_else(denied)?;
            let id: ObjectId = row.try_get("agent_id").map_err(unavailable)?;
            let tid: ObjectId = row.try_get("tenant_id").map_err(unavailable)?;
            let revision: i32 = row.try_get("features_revision").map_err(unavailable)?;
            let until: DateTime<Utc> = row.try_get("access_until").map_err(unavailable)?;
            let scope: Value = row.try_get("scope").map_err(unavailable)?;
            let features: Option<sqlx::types::Json<DeviceAccessFeatures>> =
                row.try_get("features").map_err(unavailable)?;
            if !features.is_some_and(|f| f.valid() && f.ssh) {
                return Err(denied());
            }
            let rights = grants::access(&state.core, tid, actor, None, id).await;
            if !rights.allows(Capability::Ssh)
                || rights.revision().is_none()
                || grants::authority_tenant(&state.core, tid, actor)? != tid
            {
                return Err(grants::denied());
            }
            let agent = state
                .fleet
                .agents
                .find_by_id(id)
                .await
                .map_err(|_| denied())?;
            if agent.id != Some(id) || agent.tenant_id != tid || agent.owner_user_id != actor {
                return Err(denied());
            }
            let ceiling = device_share::invite_ceiling_for_owner(
                &state.core,
                id,
                tid,
                actor,
                now_ms_truncated(),
            )
            .await
            .map_err(|_| denied())?
            .ok_or_else(denied)?;
            let allowed_until = ceiling
                .deadline_for(DeviceShareOperation::Ssh)
                .ok_or_else(denied)?;
            (
                agent,
                revision as u32,
                None,
                false,
                until.min(allowed_until),
                scope,
                SshAuthority {
                    home: tid,
                    revision: rights.revision(),
                    selection: Selection::Invitation,
                },
            )
        }
        _ => return Err(denied()),
    };
    let device = agent.id.ok_or_else(denied)?;
    if !agent.external_contained
        || agent.external_exposure_epoch == 0
        || until <= now_ms_truncated()
        || !device_invite::allows_shared_feature(
            &state.fleet,
            device,
            agent.owner_user_id,
            DeviceAccessFeature::Ssh,
        )
        .await
        .map_err(|_| denied())?
    {
        return Err(denied());
    }
    let mut stamp = endpoint(state, actor, &agent, kind == "share").await?;
    let mut family = containment::collect_host_family_agent_ids(&state.core, device).await?;
    family.sort_unstable();
    stamp.scope = json!([authority, stamp.scope, family]);
    Ok(Source {
        agent,
        policy,
        revision,
        account,
        approved_recipient,
        family,
        until,
        stamp,
    })
}

/// Detect a revocation, owner change, policy write or new enrollment racing
/// the individual policy reads. Both generations and the precise authorizing
/// row must still agree at a single PostgreSQL snapshot. This also rejects
/// invalid raw counters that legacy DAO readers normalize to zero.
pub(super) async fn current<'e>(
    db: impl sqlx::PgExecutor<'e>,
    rule: &Rule,
    hash: &[u8],
    source: &Source,
    target: &Target,
) -> Result<(), ApiError> {
    // These lookup keys live for this statement only. A second browser on
    // the same controller cannot substitute for the approving browser.
    let target_proof = shared_login::browser_lookup(target.agent.tenant_id)?;
    let source_proof = source
        .policy
        .revision
        .map(|_| shared_login::browser_lookup(source.policy.home))
        .transpose()?;
    let (route, member, member_rev) = match source.policy.selection {
        Selection::Member { id, revision } => ("member", Some(id), revision),
        Selection::Independent => ("independent", None, None),
        Selection::Fallback => ("fallback", None, None),
        Selection::Managed => ("managed", None, None),
        Selection::Linked {
            managed_sender: true,
        } => ("linked-managed", None, None),
        Selection::Linked {
            managed_sender: false,
        } => ("linked", None, None),
        Selection::Invitation => ("invite", None, None),
    };
    let caps = [
        RpcCap::Ssh,
        RpcCap::SshConsent,
        RpcCap::SharedSessionLease,
        RpcCap::SharedSshStream,
    ];
    let live: bool = sqlx::query_scalar(
        r#"WITH required(home,revision,proof) AS (
             VALUES ($6::text,$7::bigint,$12::text),($13::text,$14::bigint,$15::text)
           ), sender_member AS (
             SELECT id,security_rev FROM tenant_members
             WHERE tenant_id=$8 AND user_id=$1 AND NOT is_pending
           ), owned AS (
             SELECT t.id FROM tenants t JOIN management_grants g ON g.tenant_id=t.id
             WHERE t.owner_id=$1
           )
         SELECT EXISTS (
          SELECT 1 FROM return_access_rules r
          WHERE r.actor_id=$1 AND r.id=$2 AND r.authority_hash=$3
            AND r.revoked_at IS NULL AND r.expires_at>clock_timestamp()
            AND (SELECT revision FROM management_grants WHERE tenant_id=$13)
                IS NOT DISTINCT FROM $14
            AND CASE $16::text
              WHEN 'member' THEN $13=$8 AND EXISTS (SELECT 1 FROM sender_member
                WHERE id=$17 AND security_rev IS NOT DISTINCT FROM $18)
              WHEN 'independent' THEN $13<>$8 AND NOT EXISTS(SELECT 1 FROM sender_member)
                AND (SELECT array_agg(id) FROM owned)=ARRAY[$13]
              WHEN 'fallback' THEN $13=$8 AND NOT EXISTS(SELECT 1 FROM sender_member)
                AND NOT EXISTS(SELECT 1 FROM owned)
              WHEN 'managed' THEN $13=$8
              WHEN 'linked' THEN $13<>$8 AND EXISTS(SELECT 1 FROM owned WHERE id=$13)
              WHEN 'linked-managed' THEN $13<>$8 AND EXISTS(SELECT 1 FROM owned WHERE id=$13)
                AND EXISTS(SELECT 1 FROM management_grants WHERE tenant_id=$8)
              WHEN 'invite' THEN $13=$8 AND r.source_kind='invite'
              ELSE FALSE END
            AND NOT EXISTS (
              SELECT 1 FROM required q WHERE q.revision IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM management_pairings p
                JOIN management_grants g ON g.tenant_id=p.tenant_id AND g.revision=p.revision
                JOIN tenants t ON t.id=p.tenant_id AND t.deleted_at IS NULL AND NOT t.is_archived
                JOIN agents a ON a.id=p.agent_id AND a.tenant_id=t.id AND a.owner_user_id=p.user_id
                JOIN users u ON u.id=p.user_id AND u.deleted_at IS NULL
                JOIN tenant_members m ON m.id=p.member_id AND m.user_id=u.id AND m.tenant_id=t.id
                WHERE p.digest=q.proof AND p.tenant_id=q.home AND p.revision=q.revision
                  AND p.user_id=$1 AND NOT p.pending AND p.expires_at>clock_timestamp()
                  AND u.security_rev IS NOT DISTINCT FROM p.user_rev AND NOT m.is_pending
                  AND m.security_rev IS NOT DISTINCT FROM p.member_rev
                  AND a.machine_id=p.machine_id AND btrim(a.machine_id)<>'' AND a.token_gen=p.token_gen
                  AND a.external_exposure_epoch=p.exposure_epoch AND NOT a.external_contained
                  AND a.deleted_at IS NULL AND NOT a.ephemeral AND a.status IN ('online','offline')
                  AND NOT EXISTS (
                    SELECT 1 FROM agents s WHERE s.machine_id=a.machine_id AND s.deleted_at IS NULL
                    AND (s.external_contained OR EXISTS (
                      SELECT 1 FROM device_share_grants d WHERE d.device_id=s.id AND d.revoked_at IS NULL
                       AND NOT (d.trusted_share AND EXISTS (
                         SELECT 1 FROM tenants dt WHERE dt.id=d.tenant_id AND dt.owner_id=d.owner_user_id
                           AND dt.deleted_at IS NULL AND NOT dt.is_archived))
                       AND d.created_at<=clock_timestamp() AND d.expires_at>clock_timestamp())
                    OR EXISTS (
                      SELECT 1 FROM device_invites i WHERE (i.agent_id=s.id OR i.staged_agent_id=s.id
                       OR i.hosts @> jsonb_build_array(jsonb_build_object('agent_id',s.id)))
                       AND ((i.state<>'ended' AND i.access_until>clock_timestamp())
                         OR i.activation_pending OR i.revocation_pending OR i.removal_pending))))
                FOR SHARE OF p))
            AND (SELECT count(*)=2
                 FROM agents a
                 JOIN users u ON u.id=a.owner_user_id AND u.deleted_at IS NULL AND u.is_verified
                 JOIN tenants t ON t.id=a.tenant_id AND t.deleted_at IS NULL AND NOT t.is_archived
                 JOIN tenant_members m ON m.tenant_id=t.id AND m.user_id=u.id AND NOT m.is_pending
                 WHERE a.id IN (r.device_id,r.target_id)
                   AND a.deleted_at IS NULL AND a.status IN ('online','offline') AND NOT a.ephemeral
                   AND (a.id<>r.target_id OR a.capabilities->'rpc' @> $20::jsonb)
                   AND jsonb_build_array(a.id,t.id,u.id,a.machine_id,a.token_gen,
                       a.external_exposure_epoch,a.external_contained,a.ssh_host_pubkey,
                       a.access_policy_rev,u.security_rev,m.id,m.security_rev,t.owner_id,t.security_rev,
                       CASE WHEN a.id=r.device_id AND r.source_kind='share' THEN NULL::jsonb ELSE
                         (SELECT jsonb_build_array(COALESCE(array_agg(v.id ORDER BY v.id),'{}'),
                           COALESCE(bit_or(v.permissions),0),
                           COALESCE(jsonb_agg(jsonb_build_array(v.id,v.xmin::text,v.updated_at AT TIME ZONE 'UTC')
                             ORDER BY v.id) FILTER (WHERE (v.permissions & $19)<>0),'[]'::jsonb))
                          FROM roles v WHERE v.tenant_id=t.id AND v.id=ANY(m.role_ids))
                       END)
                       = CASE WHEN a.id=r.device_id THEN $4::jsonb ELSE $5::jsonb END)
            AND ((r.source_kind='share' AND EXISTS (
                    SELECT 1 FROM device_share_grants s
                    WHERE s.id=r.source_id AND s.device_id=r.device_id AND s.recipient_user_id=r.actor_id
                      AND s.tenant_id=$8 AND s.owner_user_id=$9 AND s.revision=$10 AND s.ssh_account=$11
                      AND s.ssh_recipient_authorized=$21
                      AND s.permissions @> '{"ssh":true}' AND s.revoked_at IS NULL AND s.expires_at>=r.expires_at))
              OR (r.source_kind='invite' AND EXISTS (
                    SELECT 1 FROM device_invites i
                    WHERE i.id=r.source_id AND i.agent_id=r.device_id AND i.inviter_user_id=r.actor_id
                      AND i.tenant_id=$8 AND i.features_revision=$10 AND i.features @> '{"ssh":true}'
                      AND i.state='enrolled' AND i.ended_at IS NULL AND i.access_until>=r.expires_at
                      AND NOT (i.revocation_pending OR i.activation_pending OR i.removal_pending
                               OR i.projection_sync_pending))))
        )"#)
        .bind(rule.actor).bind(rule.id).bind(hash)
        .bind(&source.stamp.generations).bind(&target.stamp.generations)
        .bind(target.agent.tenant_id).bind(target.revision)
        .bind(source.agent.tenant_id).bind(source.agent.owner_user_id)
        .bind(source.revision as i32).bind(&source.account)
        .bind(target_proof).bind(source.policy.home).bind(source.policy.revision)
        .bind(source_proof).bind(route).bind(member).bind(member_rev)
        .bind(SSH_ROLES).bind(json!(caps.map(RpcCap::wire)))
        .bind(source.approved_recipient)
        .fetch_one(db).await.map_err(unavailable)?;
    if live { Ok(()) } else { Err(denied()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;
    use meshharbor_services::dao::agent::AgentDao;

    fn fixture() -> (Rule, Source, Target) {
        let now = now_ms_truncated();
        let rule = Rule {
            id: ObjectId::new(),
            actor: ObjectId::new(),
            kind: "share".into(),
            source_id: ObjectId::new(),
            device: ObjectId::new(),
            target: ObjectId::new(),
            account: "bob".into(),
            created: now,
            expires: now + TimeDelta::minutes(5),
        };
        let agent = |owner, id, machine: &str| {
            let mut row = AgentDao::new_row(
                ObjectId::new(),
                owner,
                "test".into(),
                machine.into(),
                OsKind::Linux,
                String::new(),
                String::new(),
                None,
            );
            row.id = Some(id);
            row
        };
        let stamp = || Stamp {
            generations: json!([1]),
            scope: json!(["ssh"]),
        };
        let source = Source {
            agent: agent(ObjectId::new(), rule.device, "first"),
            policy: SshAuthority {
                home: ObjectId::new(),
                selection: Selection::Independent,
                revision: Some(1),
            },
            revision: 1,
            account: Some("guest".into()),
            approved_recipient: false,
            family: vec![rule.device],
            until: rule.expires,
            stamp: stamp(),
        };
        let target = Target {
            agent: agent(rule.actor, rule.target, "second"),
            revision: 1,
            stamp: stamp(),
        };
        (rule, source, target)
    }

    #[test]
    fn authority_changes_require_a_new_rule_but_display_changes_do_not() {
        let (mut rule, mut source, mut target) = fixture();
        let original = rule.binding(&source, &target).unwrap();
        target.agent.display_name = Some("renamed".into());
        assert_eq!(rule.binding(&source, &target).unwrap(), original);
        source.revision += 1;
        assert_ne!(rule.binding(&source, &target).unwrap(), original);
        source.revision -= 1;
        source.account = Some("another".into());
        assert_ne!(rule.binding(&source, &target).unwrap(), original);
        source.account = Some("guest".into());
        target.revision += 1;
        assert_ne!(rule.binding(&source, &target).unwrap(), original);
        target.revision -= 1;
        let original_home = source.policy.home;
        source.policy.home = ObjectId::new();
        assert_ne!(rule.binding(&source, &target).unwrap(), original);
        source.policy.home = original_home;
        source.policy.revision = Some(2);
        assert_ne!(rule.binding(&source, &target).unwrap(), original);
        source.policy.revision = Some(1);
        source.policy.selection = Selection::Invitation;
        assert_ne!(rule.binding(&source, &target).unwrap(), original);
        source.policy.selection = Selection::Independent;
        target.stamp.generations = json!([2]);
        assert_ne!(rule.binding(&source, &target).unwrap(), original);
        target.stamp.generations = json!([1]);
        assert_eq!(rule.binding(&source, &target).unwrap(), original);
        rule.source_id = ObjectId::new();
        assert_ne!(rule.binding(&source, &target).unwrap(), original);
    }

    #[test]
    fn rule_rejects_other_accounts_same_host_and_borrowed_lifetime() {
        let (mut rule, mut source, mut target) = fixture();
        target.agent.ssh_policy.account_mode = SshAccountMode::Named;
        target.agent.ssh_policy.account = Some(rule.account.clone());
        assert!(rule.binding(&source, &target).is_ok());
        rule.account = "mallory".into();
        assert!(rule.binding(&source, &target).is_err());
        rule.account = "bob".into();
        source.family.push(rule.target);
        assert!(rule.binding(&source, &target).is_err());
        source.family.pop();
        source.until -= TimeDelta::seconds(1);
        assert!(rule.binding(&source, &target).is_err());
        source.until = rule.expires;
        target.agent.machine_id.clone_from(&source.agent.machine_id);
        assert!(rule.binding(&source, &target).is_err());
    }
}
