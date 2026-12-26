// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor #20 slice 1 — the managed forward intent API
//! (`crate::managed_forward`). `MANAGE_AGENTS` in the tenant for every verb,
//! viewing included: a forward exposes a listener. Create and update run the
//! dry-run plan and store nothing unless it passes (422 with the plan
//! otherwise); an update or delete names the revision it read (409 when
//! stale). Nothing is applied to a node yet: every forward reads
//! `applied: not_applied`, `verified: unverified`.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use meshharbor_core::guards::require_permission;
use meshharbor_core::{ApiError, extractors::auth::AuthUser};
use meshharbor_db::models::role::permissions;
use meshharbor_id::{DateTimeExt, ObjectId, now_ms_truncated};
use serde::{Deserialize, Serialize};

use crate::NetworkState;
use crate::managed_forward::{self, Desired, ForwardSpec, ManagedForward, Plan};

async fn gate(
    state: &NetworkState,
    tenant_id: &str,
    auth: &AuthUser,
) -> Result<ObjectId, ApiError> {
    let tid = ObjectId::parse_str(tenant_id)
        .map_err(|_| ApiError::BadRequest("Invalid tenant_id".to_string()))?;
    require_permission(
        state,
        tid,
        auth.user_id,
        permissions::MANAGE_AGENTS,
        "MANAGE_AGENTS",
    )
    .await?;
    Ok(tid)
}

fn parse_id(id: &str) -> Result<ObjectId, ApiError> {
    ObjectId::parse_str(id).map_err(|_| ApiError::BadRequest("Invalid id".to_string()))
}

/// The four layers v039 keeps apart. `applied` is the ingress agent's own
/// ack for THIS revision: `applied` (listening), `failed` (with `error`),
/// `pending` (pushed or awaiting a capable agent), or `not_applied` for a
/// disabled forward. `verified` (a scoped probe) is a later slice.
#[derive(Serialize)]
pub struct Status {
    pub desired: Desired,
    pub applied: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub verified: &'static str,
}

#[derive(Serialize)]
pub struct ForwardView {
    pub id: String,
    pub revision: u64,
    pub spec: ForwardSpec,
    pub status: Status,
    pub created_at: String,
    pub updated_at: String,
}

impl From<&ManagedForward> for ForwardView {
    fn from(f: &ManagedForward) -> Self {
        ForwardView {
            id: f.id.to_hex(),
            revision: f.revision,
            spec: f.spec.clone(),
            status: {
                let current = f.applied.as_ref().filter(|a| a.revision == f.revision);
                Status {
                    desired: f.spec.desired,
                    applied: match (f.spec.desired, current) {
                        (Desired::Disabled, _) => "not_applied",
                        (_, Some(a)) if a.listening => "applied",
                        (_, Some(_)) => "failed",
                        (_, None) => "pending",
                    },
                    error: current.and_then(|a| a.error.clone()),
                    verified: "unverified",
                }
            },
            created_at: f.created_at.to_rfc3339_utc(),
            updated_at: f.updated_at.to_rfc3339_utc(),
        }
    }
}

#[derive(Serialize)]
pub struct MutationResponse {
    pub forward: Option<ForwardView>,
    pub plan: Plan,
}

/// v039's verified layer, from the ingress node's own report: `verified`
/// when a fresh inventory received AFTER the ack shows the forward in effect,
/// `drift` when that inventory lacks it, `unverified` otherwise (no ack, no
/// newer fresh inventory, or an nft rule list that is not complete). In
/// effect means a listener on the bind address and port (userspace), or the
/// owned table's DNAT rule for that address and port to the destination
/// (nft).
fn verify(
    view: &mut ForwardView,
    f: &ManagedForward,
    inv: Option<&crate::net_inventory::InventoryRow>,
) {
    let Some(a) = f
        .applied
        .as_ref()
        .filter(|a| a.revision == f.revision && a.listening)
    else {
        return;
    };
    let Some(row) = inv.filter(|r| r.fresh(now_ms_truncated()) && r.received_at > a.at) else {
        return;
    };
    let bind: Option<std::net::IpAddr> = f.spec.bind_addr.parse().ok();
    let seen = match f.spec.backend {
        crate::managed_forward::ForwardBackend::Userspace => {
            row.inventory.listeners.items.iter().any(|l| {
                l.proto == f.spec.proto
                    && l.port == f.spec.port
                    && l.addr
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|x| x.is_unspecified() || Some(x) == bind)
            })
        }
        crate::managed_forward::ForwardBackend::Nft => {
            let rules = &row.inventory.firewall_rules;
            let seen = rules
                .items
                .iter()
                .any(|r| crate::managed_forward::is_nft_rule_of(r, &f.spec));
            if !seen
                && rules.state != meshharbor_remote_control::net_inventory::SectionState::Complete
            {
                return;
            }
            seen
        }
    };
    view.status.verified = if seen { "verified" } else { "drift" };
}

async fn view_of(state: &NetworkState, tid: ObjectId, f: &ManagedForward) -> ForwardView {
    let mut v: ForwardView = f.into();
    if let Ok(agent) = ObjectId::parse_str(&f.spec.ingress_agent_id) {
        let inv = crate::net_inventory::get(state, tid, agent)
            .await
            .ok()
            .flatten();
        verify(&mut v, f, inv.as_ref());
    }
    v
}

#[derive(Serialize)]
pub struct ListResponse {
    pub items: Vec<ForwardView>,
}

/// Re-send the ingress agent its whole set, off the request path.
fn push_ingress(state: &NetworkState, tid: ObjectId, agent: &str) {
    if let Ok(agent) = ObjectId::parse_str(agent) {
        let state = state.clone();
        tokio::spawn(async move { managed_forward::push_to(&state, tid, agent).await });
    }
}

fn internal(e: impl std::fmt::Display) -> ApiError {
    ApiError::Internal(format!("managed forward: {e}"))
}

/// POST /plan — the dry run alone; nothing is stored.
pub async fn plan(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Json(spec): Json<ForwardSpec>,
) -> Result<Json<Plan>, ApiError> {
    let tid = gate(&state, &tenant_id, &auth).await?;
    let is_superadmin =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, auth.user_id)
            .await
            .is_some();
    Ok(Json(
        managed_forward::plan_with_opts(&state, tid, &spec, None, is_superadmin).await,
    ))
}

pub async fn list(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
) -> Result<Json<ListResponse>, ApiError> {
    let tid = gate(&state, &tenant_id, &auth).await?;
    let rows = managed_forward::list(&state, tid).await.map_err(internal)?;
    // One inventory read per tenant, not per forward.
    let invs = crate::net_inventory::list(&state, tid)
        .await
        .unwrap_or_default();
    let items = rows
        .iter()
        .map(|f| {
            let mut v: ForwardView = f.into();
            let inv = invs
                .iter()
                .find(|r| r.agent_id.to_hex() == f.spec.ingress_agent_id);
            verify(&mut v, f, inv);
            v
        })
        .collect();
    Ok(Json(ListResponse { items }))
}

pub async fn get(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, id)): Path<(String, String)>,
) -> Result<Json<ForwardView>, ApiError> {
    let tid = gate(&state, &tenant_id, &auth).await?;
    let f = managed_forward::get(&state, tid, parse_id(&id)?)
        .await
        .map_err(internal)?
        .ok_or_else(|| ApiError::NotFound("Managed forward not found".to_string()))?;
    Ok(Json(view_of(&state, tid, &f).await))
}

pub async fn create(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Json(spec): Json<ForwardSpec>,
) -> Result<(StatusCode, Json<MutationResponse>), ApiError> {
    let tid = gate(&state, &tenant_id, &auth).await?;
    let is_superadmin =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, auth.user_id)
            .await
            .is_some();
    let plan = managed_forward::plan_with_opts(&state, tid, &spec, None, is_superadmin).await;
    if !plan.ok {
        return Ok((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(MutationResponse {
                forward: None,
                plan,
            }),
        ));
    }
    let now = now_ms_truncated();
    let f = ManagedForward {
        id: ObjectId::new(),
        tenant_id: tid,
        revision: 1,
        spec,
        created_by: auth.user_id,
        created_at: now,
        updated_at: now,
        deleted_at: None,
        applied: None,
    };
    let spec_json = serde_json::to_value(&f.spec).map_err(internal)?;
    sqlx::query(
        "INSERT INTO managed_forwards \
             (id, tenant_id, revision, spec, created_by, created_at, updated_at, deleted_at, applied) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(f.id)
    .bind(f.tenant_id)
    .bind(i64::try_from(f.revision).unwrap_or(1))
    .bind(spec_json)
    .bind(f.created_by)
    .bind(f.created_at)
    .bind(f.updated_at)
    .bind(f.deleted_at)
    .bind(Option::<serde_json::Value>::None)
    .execute(state.core.db.pool())
    .await
    .map_err(internal)?;
    if is_superadmin {
        let _ = managed_forward::set_forward_superadmin_authorized(
            state.core.db.pool(),
            f.id,
            true,
        )
        .await;
    }
    managed_forward::audit(&state, tid, f.id, auth.user_id, "create", 1, Some(&plan)).await;
    push_ingress(&state, tid, &f.spec.ingress_agent_id);
    Ok((
        StatusCode::CREATED,
        Json(MutationResponse {
            forward: Some((&f).into()),
            plan,
        }),
    ))
}

#[derive(Deserialize)]
pub struct UpdateRequest {
    pub expected_revision: u64,
    pub spec: ForwardSpec,
}

pub async fn update(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, id)): Path<(String, String)>,
    Json(body): Json<UpdateRequest>,
) -> Result<(StatusCode, Json<MutationResponse>), ApiError> {
    let tid = gate(&state, &tenant_id, &auth).await?;
    let id = parse_id(&id)?;
    let cur = managed_forward::get(&state, tid, id)
        .await
        .map_err(internal)?
        .ok_or_else(|| ApiError::NotFound("Managed forward not found".to_string()))?;
    if cur.revision != body.expected_revision {
        return Err(ApiError::Conflict(format!(
            "stale revision: {} is current",
            cur.revision
        )));
    }
    let is_superadmin =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, auth.user_id)
            .await
            .is_some();
    let plan = managed_forward::plan_with_opts(&state, tid, &body.spec, Some(id), is_superadmin).await;
    if !plan.ok {
        return Ok((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(MutationResponse {
                forward: None,
                plan,
            }),
        ));
    }
    let next = cur.revision + 1;
    let spec_json = serde_json::to_value(&body.spec).map_err(internal)?;
    // Conditional on the revision read, so two racing editors cannot both win.
    let res = sqlx::query(
        "UPDATE managed_forwards \
         SET spec = $1, revision = $2, updated_at = $3 \
         WHERE id = $4 AND tenant_id = $5 AND revision = $6 AND deleted_at IS NULL",
    )
    .bind(spec_json)
    .bind(i64::try_from(next).unwrap_or(i64::MAX))
    .bind(now_ms_truncated())
    .bind(id)
    .bind(tid)
    .bind(i64::try_from(cur.revision).unwrap_or(i64::MAX))
    .execute(state.core.db.pool())
    .await
    .map_err(internal)?;
    if res.rows_affected() == 0 {
        return Err(ApiError::Conflict("stale revision".to_string()));
    }
    managed_forward::audit(&state, tid, id, auth.user_id, "update", next, Some(&plan)).await;
    push_ingress(&state, tid, &cur.spec.ingress_agent_id);
    if body.spec.ingress_agent_id != cur.spec.ingress_agent_id {
        push_ingress(&state, tid, &body.spec.ingress_agent_id);
    }
    let f = managed_forward::get(&state, tid, id)
        .await
        .map_err(internal)?
        .ok_or_else(|| internal("vanished"))?;
    Ok((
        StatusCode::OK,
        Json(MutationResponse {
            forward: Some((&f).into()),
            plan,
        }),
    ))
}

#[derive(Deserialize)]
pub struct DeleteQuery {
    pub expected_revision: u64,
}

pub async fn delete(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, id)): Path<(String, String)>,
    Query(q): Query<DeleteQuery>,
) -> Result<StatusCode, ApiError> {
    let tid = gate(&state, &tenant_id, &auth).await?;
    let id = parse_id(&id)?;
    let ingress_agent_id: Option<String> = sqlx::query_scalar(
        "UPDATE managed_forwards \
         SET deleted_at = $1 \
         WHERE id = $2 AND tenant_id = $3 AND revision = $4 AND deleted_at IS NULL \
         RETURNING spec->>'ingress_agent_id'",
    )
    .bind(now_ms_truncated())
    .bind(id)
    .bind(tid)
    .bind(i64::try_from(q.expected_revision).unwrap_or(i64::MAX))
    .fetch_optional(state.core.db.pool())
    .await
    .map_err(internal)?;
    let Some(ingress_agent_id) = ingress_agent_id else {
        return match managed_forward::get(&state, tid, id)
            .await
            .map_err(internal)?
        {
            Some(f) => Err(ApiError::Conflict(format!(
                "stale revision: {} is current",
                f.revision
            ))),
            None => Err(ApiError::NotFound("Managed forward not found".to_string())),
        };
    };
    managed_forward::audit(
        &state,
        tid,
        id,
        auth.user_id,
        "delete",
        q.expected_revision,
        None,
    )
    .await;
    if !ingress_agent_id.is_empty() {
        push_ingress(&state, tid, &ingress_agent_id);
    }
    Ok(StatusCode::NO_CONTENT)
}
