// SPDX-License-Identifier: AGPL-3.0-only
//! Make an already-enrolled device temporary (`fleet::device_invite`): bind
//! an invitation to it, mark its overlay node, and re-fan the org's netmaps so
//! every device that may no longer see it gets an explicit remove.
use axum::{
    Json,
    extract::{Path, State},
};
use meshharbor_id::ObjectId;
use meshharbor_core::guards::require_permission;
use meshharbor_core::{ApiError, extractors::auth::AuthUser};
use meshharbor_db::models::role::permissions;
use meshharbor_mod_fleet::device_invite;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::NetworkState;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MakeTemporary {
    duration_secs: i64,
    #[serde(default)]
    allow_role_ids: Vec<String>,
}

/// `POST /api/tenant/{tenant_id}/agent/{agent_id}/temporary`
pub async fn make_temporary(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, agent_id)): Path<(String, String)>,
    Json(body): Json<MakeTemporary>,
) -> Result<Json<Value>, ApiError> {
    if !state.settings.auth.native_device_invite_enabled {
        return Err(ApiError::ServiceUnavailable(
            "Temporary devices are disabled on this server".into(),
        ));
    }
    let tid = ObjectId::parse_str(&tenant_id)
        .map_err(|_| ApiError::BadRequest("Invalid tenant_id".into()))?;
    let aid = ObjectId::parse_str(&agent_id)
        .map_err(|_| ApiError::BadRequest("Invalid agent_id".into()))?;
    require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::MANAGE_AGENTS,
        "MANAGE_AGENTS",
    )
    .await?;
    let mut roles = Vec::new();
    for r in &body.allow_role_ids {
        roles.push(
            ObjectId::parse_str(r).map_err(|_| ApiError::BadRequest("Invalid role id".into()))?,
        );
    }
    let agent = state
        .fleet
        .agents
        .find_by_id(aid)
        .await
        .map_err(|_| ApiError::NotFound("No such device".into()))?;
    if agent.tenant_id != tid || agent.deleted_at.is_some() {
        return Err(ApiError::NotFound("No such device".into()));
    }
    if agent.ephemeral {
        return Err(ApiError::Conflict(
            "An ephemeral device cannot be made temporary".into(),
        ));
    }
    let family_ids =
        meshharbor_core::containment::collect_host_family_agent_ids(&state.core, aid).await?;
    meshharbor_core::containment::check_infrastructure_role_conflict(&state.core, &family_ids)
        .await?;
    let row = device_invite::create_bound(
        &state.fleet,
        tid,
        auth.user_id,
        &agent,
        body.duration_secs,
        roles,
    )
    .await?;
    let staged_grant = device_invite::grant_for_staged_conversion(&row, &agent);
    let mark = crate::overlay::temporary_mark_of(&staged_grant);
    let node = match state.overlay_nodes.find_live_by_agent(tid, aid).await {
        Ok(n) => n,
        Err(_) => {
            if let Err(rb) = device_invite::rollback_converted_invite(&state.fleet, row.id).await {
                tracing::error!(invite = %row.id, agent = %aid, error = ?rb, "temporary: rollback failed after overlay lookup error");
            }
            return Err(ApiError::ServiceUnavailable(
                "Overlay storage unavailable".into(),
            ));
        }
    };
    let marked_nid = match &node {
        Some(n) => {
            let Some(nid) = n.id else {
                if let Err(rb) =
                    device_invite::rollback_converted_invite(&state.fleet, row.id).await
                {
                    tracing::error!(invite = %row.id, agent = %aid, error = ?rb, "temporary: rollback failed after missing node id");
                }
                return Err(ApiError::Internal("node missing _id".into()));
            };
            // Reserve a monotonic authority revision BEFORE writing the staged
            // mark so an older in-flight `store_access_projection` writer can
            // never overwrite the staged mark before conversion commits.
            let stage_rev = crate::overlay::reserve_access_revision(&state, tid)
                .await
                .map_err(|_| ApiError::ServiceUnavailable("Overlay storage unavailable".into()))?;
            match state
                .overlay_nodes
                .set_temporary_if_unmarked(nid, &mark, stage_rev)
                .await
            {
                Ok(true) => Some(nid),
                Ok(false) => {
                    // Already marked by a concurrent conversion or active temporary
                    // grant: NEVER overwrite or clear the winner's mark.
                    if let Ok(Some(rb_gen)) =
                        device_invite::rollback_converted_invite(&state.fleet, row.id).await
                    {
                        let _ = device_invite::clear_projection_sync_pending(
                            &state.fleet,
                            &[(row.id, rb_gen)],
                        )
                        .await;
                    }
                    return Err(ApiError::Conflict(
                        "This device is already temporary".into(),
                    ));
                }
                Err(_) => {
                    match device_invite::rollback_converted_invite(&state.fleet, row.id).await {
                        Ok(Some(rb_gen)) => {
                            if state
                                .overlay_nodes
                                .clear_temporary_if_invite(nid, row.id)
                                .await
                                .is_ok()
                            {
                                let _ = device_invite::clear_projection_sync_pending(
                                    &state.fleet,
                                    &[(row.id, rb_gen)],
                                )
                                .await;
                            }
                        }
                        Ok(None) => {}
                        Err(rb) => {
                            tracing::error!(invite = %row.id, agent = %aid, error = ?rb, "temporary: rollback failed after set_temporary_if_unmarked error");
                        }
                    }
                    return Err(ApiError::ServiceUnavailable(
                        "Could not mark the device".into(),
                    ));
                }
            }
        }
        // Not on the overlay yet: its node is born marked at its first join.
        None => None,
    };
    // Commit the staged row (`redeemed` -> `enrolled`, binding `agent_id`) ONLY
    // after the revision-fenced overlay mark succeeded. On any failure or
    // ambiguous error, ONLY roll back an UNCOMMITTED staged row (keeping a
    // durable `projection_sync_pending` record until mark cleanup succeeds).
    let commit_sync_gen = match device_invite::commit_converted_invite(&state.fleet, row.id, aid)
        .await
    {
        Ok(Some(sync_gen)) => sync_gen,
        Ok(None) => {
            match device_invite::rollback_converted_invite(&state.fleet, row.id).await {
                Ok(Some(rb_gen)) => {
                    let cleared = match marked_nid {
                        Some(nid) => state
                            .overlay_nodes
                            .clear_temporary_if_invite(nid, row.id)
                            .await
                            .is_ok(),
                        None => true,
                    };
                    if cleared {
                        let _ = device_invite::clear_projection_sync_pending(
                            &state.fleet,
                            &[(row.id, rb_gen)],
                        )
                        .await;
                    }
                }
                Ok(None) => {
                    // The reaper may have ended this staged row BEFORE we
                    // wrote `marked_nid` late. Still attempt to clear our
                    // exact `row.id` mark, and if clearing fails re-arm
                    // `projection_sync_pending` so the reaper repairs it.
                    if let Some(nid) = marked_nid
                        && state
                            .overlay_nodes
                            .clear_temporary_if_invite(nid, row.id)
                            .await
                            .is_err()
                    {
                        let _ =
                            device_invite::mark_projection_sync_pending(&state.fleet, row.id).await;
                    }
                }
                Err(_) => {
                    if let Some(nid) = marked_nid {
                        let _ = state
                            .overlay_nodes
                            .clear_temporary_if_invite(nid, row.id)
                            .await;
                        let _ =
                            device_invite::mark_projection_sync_pending(&state.fleet, row.id).await;
                    }
                }
            }
            return Err(ApiError::Conflict(
                "This device is already temporary".into(),
            ));
        }
        Err(e) => {
            match device_invite::rollback_converted_invite(&state.fleet, row.id).await {
                Ok(Some(rb_gen)) => {
                    let cleared = match marked_nid {
                        Some(nid) => state
                            .overlay_nodes
                            .clear_temporary_if_invite(nid, row.id)
                            .await
                            .is_ok(),
                        None => true,
                    };
                    if cleared {
                        let _ = device_invite::clear_projection_sync_pending(
                            &state.fleet,
                            &[(row.id, rb_gen)],
                        )
                        .await;
                    }
                    return Err(e);
                }
                _ => {
                    // Ambiguous commit error: check whether MongoDB actually
                    // committed `row.id` before clearing anything.
                    if let Ok(Some((ref st, true, Some(_)))) =
                        device_invite::invite_row_state(&state.fleet, row.id).await
                        && st == device_invite::STATE_ENROLLED
                        && let Ok(Some(sync_gen)) =
                            device_invite::invite_row_sync_gen(&state.fleet, row.id).await
                    {
                        sync_gen
                    } else {
                        // Not committed (e.g., ended by reaper before a late
                        // mark): clear our exact `row.id` mark and re-arm
                        // repair if needed.
                        if let Some(nid) = marked_nid
                            && state
                                .overlay_nodes
                                .clear_temporary_if_invite(nid, row.id)
                                .await
                                .is_err()
                        {
                            let _ =
                                device_invite::mark_projection_sync_pending(&state.fleet, row.id)
                                    .await;
                        }
                        return Err(e);
                    }
                }
            }
        }
    };
    // External-Access Zero-Trust Containment: persistently contain the entire
    // host family BEFORE refreshing network authority so every peer receives
    // `reply_only_peer = true`, `ingress_rules = Some([])`, KWG withdrawal,
    // and the bumped `origin_exposure_epoch`.
    let contained_pairs = meshharbor_core::containment::engage_host_family_containment(
        &state.core,
        aid,
        "device_invite_convert",
        meshharbor_id::now_ms_truncated(),
    )
    .await?;
    for &(cid, ctid) in &contained_pairs {
        meshharbor_mod_fleet::invalidate_agent_row_cluster(&state.fleet, ctid, cid).await;
    }
    // Always run the monotonic revision-fenced projection & checked cross-pod
    // publication AFTER committing (even when `node` was initially None, in
    // case a first join created the node concurrently, or an earlier projection
    // raced with the pre-commit mark). If propagation fails, leave
    // `projection_sync_pending: true` for reaper retry and fail closed (503).
    if let Err(e) = crate::overlay::refresh_access_authority(&state, tid, aid).await {
        tracing::warn!(
            tenant = %tid,
            agent = %aid,
            invite = %row.id,
            error = %e,
            "temporary: committed conversion but cluster authority refresh failed; reaper will retry"
        );
        return Err(ApiError::ServiceUnavailable(
            "Temporary policy saved, but cluster propagation failed; retrying automatically".into(),
        ));
    }
    // Also refresh any sibling enrollments in other tenants (same host family).
    for &(cid, ctid) in &contained_pairs {
        if cid == aid && ctid == tid {
            continue;
        }
        if let Err(e) = crate::overlay::refresh_access_authority(&state, ctid, cid).await {
            tracing::warn!(
                tenant = %ctid,
                agent = %cid,
                invite = %row.id,
                error = %e,
                "temporary: sibling containment refresh failed"
            );
        }
    }
    let _ =
        device_invite::clear_projection_sync_pending(&state.fleet, &[(row.id, commit_sync_gen)])
            .await;
    let marked = marked_nid.is_some()
        || state
            .overlay_nodes
            .find_live_by_agent(tid, aid)
            .await
            .ok()
            .flatten()
            .is_some();
    tracing::info!(tenant = %tid, agent = %aid, invite = %row.id, by = %auth.user_id, marked,
        "temporary: existing device made temporary");
    Ok(Json(json!({
        "invite_id": row.id.to_hex(),
        "access_until_ms": row.access_until.timestamp_millis(),
        "overlay_marked": marked,
    })))
}

/// `DELETE /api/tenant/{tenant_id}/agent/{agent_id}/temporary` — make a
/// temporary device an ordinary one again (it stays enrolled). The
/// invitation ends first, so its gates open before the node is unmarked; a
/// node left marked is refused at its next join until this is retried.
pub async fn make_permanent(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, agent_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    if !state.settings.auth.native_device_invite_enabled {
        return Err(ApiError::ServiceUnavailable(
            "Temporary devices are disabled on this server".into(),
        ));
    }
    let tid = ObjectId::parse_str(&tenant_id)
        .map_err(|_| ApiError::BadRequest("Invalid tenant_id".into()))?;
    let aid = ObjectId::parse_str(&agent_id)
        .map_err(|_| ApiError::BadRequest("Invalid agent_id".into()))?;
    require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::MANAGE_AGENTS,
        "MANAGE_AGENTS",
    )
    .await?;
    meshharbor_core::grants::require(
        &state.core,
        tid,
        auth.user_id,
        aid,
        meshharbor_core::grants::Capability::Manage,
    )
    .await?;
    let agent = state
        .fleet
        .agents
        .find_by_id(aid)
        .await
        .map_err(|_| ApiError::NotFound("No such device".into()))?;
    if agent.tenant_id != tid || agent.deleted_at.is_some() {
        return Err(ApiError::NotFound("No such device".into()));
    }
    let node = state
        .overlay_nodes
        .find_live_by_agent(tid, aid)
        .await
        .map_err(|_| ApiError::ServiceUnavailable("Overlay storage unavailable".into()))?;
    let grant = device_invite::grant_for_agent(&state.fleet, aid).await?;
    let (invite_for_log, clear_entries): (Option<ObjectId>, Vec<(ObjectId, i64)>) = match grant {
        Some(g) => {
            // Every live invitation ends (an ordinary device has none).
            let ended = device_invite::end_keeping_device(&state.fleet, aid, auth.user_id).await?;
            if ended.is_empty() {
                return Err(ApiError::Conflict(
                    "The invitation changed meanwhile; retry".into(),
                ));
            }
            (Some(g.invite_id), ended)
        }
        None => {
            let Some(existing_mark) = node.as_ref().and_then(|n| n.temporary.as_ref()) else {
                return Err(ApiError::Conflict("This device is not temporary".into()));
            };
            // Only treat an existing mark as an idempotent retry when its
            // invite row is ALREADY ended or deleted — NEVER clear a live
            // staged conversion (`STATE_REDEEMED`) or active grant!
            match device_invite::invite_row_state(&state.fleet, existing_mark.invite_id).await? {
                Some((ref st, _, _)) if st == device_invite::STATE_REDEEMED => {
                    return Err(ApiError::Conflict(
                        "A temporary conversion is currently in progress; retry".into(),
                    ));
                }
                Some((ref st, _, _)) if st == device_invite::STATE_ENROLLED => {
                    return Err(ApiError::Conflict(
                        "The invitation changed meanwhile; retry".into(),
                    ));
                }
                _ => {
                    let g =
                        device_invite::invite_row_sync_gen(&state.fleet, existing_mark.invite_id)
                            .await?
                            .unwrap_or(0);
                    (None, vec![(existing_mark.invite_id, g)])
                }
            }
        }
    };
    let clear_invite_ids: Vec<ObjectId> = clear_entries.iter().map(|(id, _)| *id).collect();
    let mut cleared_overlay = false;
    if let Some(nid) = node.as_ref().and_then(|n| n.id) {
        cleared_overlay = state
            .overlay_nodes
            .clear_temporary_if_any_invite(nid, &clear_invite_ids)
            .await
            .map_err(|_| ApiError::ServiceUnavailable("Could not unmark the device".into()))?;
    }
    // Always fence against a concurrent invite attach or conversion that
    // committed after `end_keeping_device` (even when `node` was initially
    // None): re-read grants, re-apply via `refresh_access_authority` (fenced
    // & cross-pod checked), and refuse with 409 Conflict.
    if device_invite::grant_for_agent(&state.fleet, aid)
        .await?
        .is_some()
    {
        crate::overlay::refresh_access_authority(&state, tid, aid)
            .await
            .map_err(|_| {
                ApiError::ServiceUnavailable(
                    "Could not re-apply temporary isolation after concurrent attach".into(),
                )
            })?;
        return Err(ApiError::Conflict(
            "A new temporary invitation attached concurrently; device remains temporary".into(),
        ));
    }
    if let Err(e) = crate::overlay::refresh_access_authority(&state, tid, aid).await {
        tracing::warn!(
            tenant = %tid,
            agent = %aid,
            invite = ?invite_for_log,
            error = %e,
            "temporary: device marked permanent but cluster authority refresh failed; reaper will retry"
        );
        return Err(ApiError::ServiceUnavailable(
            "Permanent status saved, but cluster propagation failed; retrying automatically".into(),
        ));
    }
    let _ = device_invite::clear_projection_sync_pending(&state.fleet, &clear_entries).await;
    let _ = cleared_overlay;
    tracing::info!(tenant = %tid, agent = %aid, invite = ?invite_for_log, by = %auth.user_id,
        "temporary: device made permanent");
    Ok(Json(json!({ "permanent": true })))
}
