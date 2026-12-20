// SPDX-License-Identifier: AGPL-3.0-only
//! A recipient's stored choice of return SSH target. A rule alone is never a
//! credential. The live parent, recipient approval and endpoint lease are
//! enforced by the caller, under the original approving browser's proof.
use super::Recipient;
use crate::NetworkState;
use axum::{
    Json,
    extract::{Path, State},
};
use chrono::{DateTime, TimeDelta, Utc};
use meshharbor_core::ApiError;
use meshharbor_db::models::device_share::valid_share_account;
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::{Agent, SshAccountMode};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Row, postgres::PgRow};
use std::collections::{BTreeMap, BTreeSet};

mod policy;
use policy::{Source, Target};

const MAX_SECS: i64 = 30 * 24 * 60 * 60;
const MAX_RULES: i64 = 128;

pub(super) struct Approved {
    pub id: ObjectId,
    pub source_kind: String,
    pub source_id: ObjectId,
    pub device_id: ObjectId,
    pub source_tenant: ObjectId,
    pub source_revision: u32,
    pub source_account: Option<String>,
    pub recipient_policy_revision: i64,
    pub target: Agent,
    pub ssh_account: String,
    pub expires_at_ms: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Create {
    source_kind: String,
    source_id: String,
    target_id: String,
    ssh_account: String,
    expires_in_secs: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Revoke {}

fn unavailable(_: sqlx::Error) -> ApiError {
    ApiError::ServiceUnavailable("SSH return authorization unavailable".into())
}

fn denied() -> ApiError {
    ApiError::Forbidden("This SSH return rule is not authorized".into())
}

fn parse_id(raw: &str) -> Result<ObjectId, ApiError> {
    ObjectId::parse_str(raw)
        .ok()
        .filter(|id| id.to_hex() == raw)
        .ok_or_else(|| ApiError::BadRequest("Expected a lowercase 24-digit hexadecimal ID".into()))
}

fn valid_account(account: &str) -> bool {
    valid_share_account(account) && !matches!(account, "root" | "system" | "meshharbor")
}

fn name(agent: &Agent) -> &str {
    agent
        .display_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&agent.name)
}

struct Rule {
    id: ObjectId,
    actor: ObjectId,
    kind: String,
    source_id: ObjectId,
    device: ObjectId,
    target: ObjectId,
    account: String,
    created: DateTime<Utc>,
    expires: DateTime<Utc>,
}

impl Rule {
    fn decode(row: PgRow) -> Result<(Self, Vec<u8>), sqlx::Error> {
        Ok((
            Self {
                id: row.try_get("id")?,
                actor: row.try_get("actor_id")?,
                kind: row.try_get("source_kind")?,
                source_id: row.try_get("source_id")?,
                device: row.try_get("device_id")?,
                target: row.try_get("target_id")?,
                account: row.try_get("ssh_account")?,
                created: row.try_get("created_at")?,
                expires: row.try_get("expires_at")?,
            },
            row.try_get("authority_hash")?,
        ))
    }

    /// Bind the immutable choice AND the authority under which it was made.
    /// A new grant to the same host, a re-enrollment or a permission change
    /// needs a new rule. The digest contains no session or pairing proof.
    fn binding(&self, source: &Source, target: &Target) -> Result<[u8; 32], ApiError> {
        let now = now_ms_truncated();
        let policy = &target.agent.ssh_policy;
        if self.created > now
            || self.expires <= now
            || self.expires > self.created + TimeDelta::seconds(MAX_SECS)
            || self.expires > source.until
            || self.actor != target.agent.owner_user_id
            || Some(self.device) != source.agent.id
            || Some(self.target) != target.agent.id
            || self.device == self.target
            || source.family.contains(&self.target)
            || source.agent.machine_id.trim() == target.agent.machine_id.trim()
            || !valid_account(&self.account)
            || (policy.account_mode == SshAccountMode::Named
                && policy.account.as_deref() != Some(self.account.as_str()))
        {
            return Err(denied());
        }
        let data = json!([
            "ssh-return-v2",
            self.id,
            self.actor,
            self.kind,
            self.source_id,
            self.device,
            self.target,
            self.account,
            self.created,
            self.expires,
            source.stamp,
            source.policy,
            source.revision,
            source.account,
            target.stamp,
            target.revision
        ]);
        Ok(*blake3::hash(data.to_string().as_bytes()).as_bytes())
    }
}

// Actor is a required SQL predicate, even when looking up a unique rule ID.
async fn active(
    state: &NetworkState,
    actor: ObjectId,
    id: Option<ObjectId>,
) -> Result<Vec<(Rule, Vec<u8>)>, ApiError> {
    sqlx::query(
        "SELECT * FROM return_access_rules
        WHERE actor_id=$1 AND ($2::text IS NULL OR id=$2)
          AND revoked_at IS NULL AND expires_at>now() AND created_at<=now()
        ORDER BY created_at DESC, id LIMIT $3",
    )
    .bind(actor)
    .bind(id)
    .bind(MAX_RULES)
    .fetch_all(state.db.pool())
    .await
    .map_err(unavailable)?
    .into_iter()
    .map(Rule::decode)
    .collect::<Result<_, _>>()
    .map_err(unavailable)
}

pub(super) async fn authorize(
    state: &NetworkState,
    actor: ObjectId,
    rule_id: ObjectId,
) -> Result<Approved, ApiError> {
    let (rule, hash) = active(state, actor, Some(rule_id))
        .await?
        .pop()
        .ok_or_else(denied)?;
    let target = policy::target(state, actor, rule.target).await?;
    let source = policy::source(state, actor, &rule.kind, rule.source_id).await?;
    if rule.binding(&source, &target)?.as_slice() != hash {
        return Err(denied());
    }
    policy::current(state.db.pool(), &rule, &hash, &source, &target).await?;
    Ok(Approved {
        id: rule.id,
        source_kind: rule.kind,
        source_id: rule.source_id,
        device_id: rule.device,
        source_tenant: source.agent.tenant_id,
        source_revision: source.revision,
        source_account: source.account,
        recipient_policy_revision: target.revision,
        target: target.agent,
        ssh_account: rule.account,
        expires_at_ms: rule.expires.timestamp_millis(),
    })
}

pub(super) async fn create(
    State(state): State<NetworkState>,
    Recipient(auth): Recipient,
    Json(body): Json<Create>,
) -> Result<Json<Value>, ApiError> {
    let actor = auth.user_id;
    if !matches!(body.source_kind.as_str(), "share" | "invite")
        || !valid_account(&body.ssh_account)
        || !(1..=MAX_SECS).contains(&body.expires_in_secs)
    {
        return Err(ApiError::BadRequest("Expected an SSH source, a non-root POSIX account and a duration of 1 second to 30 days".into()));
    }
    let source_id = parse_id(&body.source_id)?;
    let target_id = parse_id(&body.target_id)?;
    let target = policy::target(&state, actor, target_id).await?;
    let source = policy::source(&state, actor, &body.source_kind, source_id).await?;
    let created = now_ms_truncated();
    let rule = Rule {
        id: ObjectId::new(),
        actor,
        kind: body.source_kind,
        source_id,
        device: source.agent.id.ok_or_else(denied)?,
        target: target_id,
        account: body.ssh_account,
        created,
        expires: source
            .until
            .min(created + TimeDelta::seconds(body.expires_in_secs)),
    };
    // Serialize only same-recipient creators. The rule row retains the original
    // actor, scope, creation and revocation times for audit.
    let mut tx = state.db.pool().begin().await.map_err(unavailable)?;
    sqlx::query(
        "SELECT id FROM users WHERE id=$1 AND deleted_at IS NULL
          AND COALESCE((account_approval->>'revision')::bigint,0)=$2 FOR NO KEY UPDATE",
    )
    .bind(actor)
    .bind(i64::from(auth.claims.approval_revision))
    .fetch_optional(&mut *tx)
    .await
    .map_err(unavailable)?
    .ok_or_else(denied)?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM return_access_rules
        WHERE actor_id=$1 AND revoked_at IS NULL AND expires_at>now()",
    )
    .bind(actor)
    .fetch_one(&mut *tx)
    .await
    .map_err(unavailable)?;
    if count >= MAX_RULES {
        return Err(ApiError::Conflict(
            "Revoke an existing SSH return rule first".into(),
        ));
    }
    let hash = rule.binding(&source, &target)?;
    sqlx::query("INSERT INTO return_access_rules
        (id,actor_id,source_kind,source_id,device_id,target_id,ssh_account,created_at,expires_at,authority_hash)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)")
        .bind(rule.id).bind(actor).bind(&rule.kind).bind(rule.source_id)
        .bind(rule.device).bind(rule.target).bind(&rule.account).bind(rule.created)
        .bind(rule.expires).bind(hash.as_slice())
        .execute(&mut *tx).await.map_err(unavailable)?;
    policy::current(&mut *tx, &rule, &hash, &source, &target).await?;
    tx.commit().await.map_err(unavailable)?;
    Ok(Json(json!({"id":rule.id.to_hex()})))
}

pub(super) async fn revoke(
    State(state): State<NetworkState>,
    Recipient(auth): Recipient,
    Path(raw): Path<String>,
    Json(_): Json<Revoke>,
) -> Result<Json<Value>, ApiError> {
    let id = parse_id(&raw)?;
    // Do not require a live parent, target, or management pairing to withdraw.
    let result = sqlx::query(
        "UPDATE return_access_rules SET revoked_at=COALESCE(revoked_at, now())
        WHERE actor_id=$1 AND id=$2",
    )
    .bind(auth.user_id)
    .bind(id)
    .execute(state.db.pool())
    .await
    .map_err(unavailable)?;
    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound("SSH return rule not found".into()));
    }
    Ok(Json(json!({"ok":true})))
}

pub(super) async fn list(
    State(state): State<NetworkState>,
    Recipient(auth): Recipient,
) -> Result<Json<Value>, ApiError> {
    let actor = auth.user_id;
    let records = active(&state, actor, None).await?;
    // Include the endpoints of every existing rule even in a large fleet.
    // Never derive a display name from an invalid parent or a moved device.
    let ids: Vec<ObjectId> = sqlx::query_scalar(
        "SELECT a.id FROM agents a JOIN tenants t ON t.id=a.tenant_id
         JOIN management_grants g ON g.tenant_id=t.id
         WHERE a.owner_user_id=$1 AND t.owner_id=$1 AND a.deleted_at IS NULL
           AND NOT a.external_contained AND NOT a.ephemeral AND a.os IN ('linux','macos')
         ORDER BY a.id DESC LIMIT 256",
    )
    .bind(actor)
    .fetch_all(state.db.pool())
    .await
    .map_err(unavailable)?;
    let ids: BTreeSet<_> = ids
        .into_iter()
        .chain(records.iter().map(|(r, _)| r.target))
        .collect();
    let mut targets = BTreeMap::new();
    for id in ids {
        if let Ok(target) = policy::target(&state, actor, id).await {
            targets.insert(id, target);
        }
    }
    let mut sources = BTreeMap::new();
    if !targets.is_empty() {
        let entries: Vec<(String, ObjectId)> = sqlx::query_as(
            "SELECT 'share' AS kind, id FROM device_share_grants
                WHERE recipient_user_id=$1 AND revoked_at IS NULL AND expires_at>now()
                  AND permissions @> '{\"ssh\":true}'
             UNION ALL SELECT 'invite', id FROM device_invites
                WHERE inviter_user_id=$1 AND state='enrolled' AND access_until>now()
             ORDER BY id DESC LIMIT 256",
        )
        .bind(actor)
        .fetch_all(state.db.pool())
        .await
        .map_err(unavailable)?;
        let entries: BTreeSet<_> = entries
            .into_iter()
            .chain(records.iter().map(|(r, _)| (r.kind.clone(), r.source_id)))
            .collect();
        for (kind, id) in entries {
            if let Ok(source) = policy::source(&state, actor, &kind, id).await {
                sources.insert((kind, id), source);
            }
        }
    }
    let mut rules = Vec::new();
    for (rule, hash) in records {
        let source = sources
            .get(&(rule.kind.clone(), rule.source_id))
            .filter(|s| s.agent.id == Some(rule.device));
        let target = targets.get(&rule.target);
        let available = source
            .zip(target)
            .and_then(|(s, t)| rule.binding(s, t).ok())
            .is_some_and(|current| current.as_slice() == hash);
        rules.push(json!({
            "id":rule.id.to_hex(), "source_kind":rule.kind, "source_id":rule.source_id.to_hex(),
            "device_id":rule.device.to_hex(), "source_name":source.map_or("", |s| name(&s.agent)),
            "target_id":rule.target.to_hex(), "target_name":target.map_or("", |t| name(&t.agent)),
            "ssh_account":rule.account, "expires_at_ms":rule.expires.timestamp_millis(), "available":available,
        }));
    }
    let sources: Vec<_> = sources
        .into_iter()
        .map(|((kind, id), s)| {
            json!({
                "kind":kind, "id":id.to_hex(), "device_id":s.agent.id.map(|id| id.to_hex()),
                "name":name(&s.agent), "expires_at_ms":s.until.timestamp_millis(),
            })
        })
        .collect();
    let targets: Vec<_> = targets.into_iter().map(|(id,t)| json!({
        "id":id.to_hex(), "name":name(&t.agent), "os":t.agent.os,
        "online":state.fleet.rc_hub.is_agent_online(id) && state.fleet.rc_hub.agent_org(id)==Some(t.agent.tenant_id),
    })).collect();
    Ok(Json(
        json!({"actor_id":actor.to_hex(),"sources":sources, "targets":targets, "rules":rules}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_lowercase_ids_only() {
        let raw = "abcdef0123456789abcdef01";
        assert_eq!(parse_id(raw).unwrap().to_hex(), raw);
        for bad in [raw.to_uppercase(), raw[..23].into(), format!("{raw}\n")] {
            assert!(parse_id(&bad).is_err());
        }
    }

    #[test]
    fn named_account_never_implies_a_service_or_default_login() {
        for bad in [
            "",
            "0",
            "root",
            "system",
            "meshharbor",
            "alice ",
            "-alice",
            "alice@host",
            "a/b",
            "a\n",
            &"a".repeat(33),
        ] {
            assert!(!valid_account(bad));
        }
        for ok in ["alice", "_member", "bob-42", &"a".repeat(32)] {
            assert!(valid_account(ok));
        }
    }

    #[test]
    fn rule_scope_accepts_no_identity_or_service_override() {
        assert!(
            serde_json::from_value::<Create>(json!({
                "source_kind":"share", "source_id":"a", "target_id":"b", "ssh_account":"member",
                "expires_in_secs":60, "actor_id":"another", "port":22,
            }))
            .is_err()
        );
        assert!(serde_json::from_value::<Revoke>(json!({"actor_id":"someone"})).is_err());
    }
}
