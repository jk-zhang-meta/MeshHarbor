// SPDX-License-Identifier: AGPL-3.0-only
//! The desktop applicant holds a short-lived ticket after local consent and a
//! separate, paired operator decision. Never mint an open numeric invitation.
use super::*;

const MANAGEMENT_SECONDS: i64 = 3 * 365 * 86_400;
const ACTIVATION_SECONDS: u64 = 90;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedRedeem {
    code: String,
    device_name: String,
    device_os: String,
}

pub async fn redeem(
    State(state): State<FleetState>,
    _: crate::managed_intake::Client,
    Json(body): Json<ManagedRedeem>,
) -> Result<Response, ApiError> {
    enabled(&state)?;
    if !valid_device_name(&body.device_name)
        || !matches!(body.device_os.as_str(), "windows" | "linux" | "macos")
    {
        return Err(ApiError::BadRequest("Invalid desktop registration".into()));
    }
    let mut tx = storage(state.core.db.pool().begin().await)?;
    let id = ObjectId::new();
    let (tenant_id, operator) = crate::managed_intake::consume(
        &state,
        &mut tx,
        &body.code,
        &body.device_name,
        &body.device_os,
        id,
    )
    .await?;
    let offer = crate::managed_intake::offer_on(&state, &mut tx).await?;
    if offer.tenant_id != tenant_id || offer.operator_id != operator {
        return Err(ApiError::Conflict("Management destination changed".into()));
    }
    // Exactly the management services in the consent text. No membership,
    // forwarding, outbound role or permission to attach to an existing agent.
    let features = DeviceAccessFeatures {
        desktop_view: true,
        desktop_control: true,
        clipboard: true,
        files: true,
        ssh: true,
        exec: true,
        network: false,
    };
    let (token, jti) = state
        .auth
        .issue_enrollment_token_with_options(
            operator,
            tenant_id,
            ACTIVATION_SECONDS,
            false,
            false,
            false,
        )
        .map_err(|_| ApiError::ServiceUnavailable("Cannot activate registration".into()))?;
    let now = now_ms_truncated();
    let (proof, proof_hash) = new_proof();
    let row = DeviceInviteRow {
        id,
        tenant_id,
        inviter_user_id: operator,
        label: "Platform management".into(),
        allow_role_ids: vec![],
        features: Some(features),
        features_revision: 0,
        revocation_pending: false,
        activation_pending: false,
        code_hash: hash_secret("consumed-managed-receipt", &id.to_hex()),
        state: STATE_REDEEMED.into(),
        access_until: from_millis(now.timestamp_millis() + MANAGEMENT_SECONDS * 1000),
        created_at: now,
        redeemed_at: Some(now),
        token_jti: Some(jti.clone()),
        agent_id: None,
        device_name: Some(body.device_name),
        device_os: Some(body.device_os),
        ended_at: None,
        end_reason: None,
        ended_by: None,
        renewals: vec![],
        converted: false,
        attached: false,
        device_proof_hash: Some(proof_hash),
        hosts: vec![],
        removal_pending: false,
        gpu_server: false,
        staged_agent_id: None,
        projection_sync_pending: false,
        projection_sync_gen: 0,
    };
    // There must be no instant when the token could be used for an ordinary
    // registration. The ticket and redeemed invite commit together.
    storage(insert_invite_row(&mut *tx, &row).await)?;
    storage(tx.commit().await)?;
    invalidate_invite_cache(&state).await;
    if state.enroll_tokens.record_issued(&jti, tenant_id, operator, now).await.is_err() {
        tracing::warn!(invite = %id, "Could not record managed enrollment issuance");
    }
    tracing::info!(invite = %id, tenant = %tenant_id, "Voluntary management activation issued");
    Ok(no_store(
        StatusCode::OK,
        json!({
            "enrollment_token": token, "attached": false,
            "features": features, "features_revision": 0,
            "expires_in": ACTIVATION_SECONDS,
            "invite_id": id.to_hex(), "device_proof": proof,
            "tenant_id": tenant_id.to_hex(),
            "access_until_ms": row.access_until.timestamp_millis(),
            "inviter": offer.operator,
            "org": org_display(&state, tenant_id).await,
            "gpu_server": false,
        }),
    ))
}
