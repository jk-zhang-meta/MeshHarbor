// SPDX-License-Identifier: AGPL-3.0-only
//! Public, voluntary intake. The device retains the only polling proof.
use super::*;
use axum::{
    body::Bytes,
    extract::{ConnectInfo, FromRequestParts},
    http::{HeaderMap, request::Parts},
};
use meshharbor_core::{client_ip::ConnectionOrigin, rate_limit::RateLimiter};
use meshharbor_services::dao::native_ssh_authorization::random_code;
use std::{net::SocketAddr, sync::LazyLock};

const MAX_CLIENT: i64 = 5;
const MAX_GLOBAL: i64 = 256;
static LIMITS: LazyLock<RateLimiter> = LazyLock::new(RateLimiter::new);
static GLOBAL: LazyLock<ObjectId> = LazyLock::new(ObjectId::new);

fn limited() -> Response {
    reply(StatusCode::TOO_MANY_REQUESTS, json!({"error":"slow_down"}))
}

pub struct Client(String);

impl FromRequestParts<FleetState> for Client {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &FleetState) -> Result<Self, Response> {
        let ConnectInfo(peer) = ConnectInfo::<SocketAddr>::from_request_parts(parts, state)
            .await
            .map_err(|_| grants::denied().into_response())?;
        let ip = ConnectionOrigin::capture(
            &parts.headers,
            Some(peer),
            &state.settings.app.business_trusted_proxy_cidrs,
            state.settings.app.rate_limit_trusted_hops,
        )
        .client_ip()
        .ok_or_else(|| grants::denied().into_response())?;
        let hash = hash_secret("managed-intake-client", &ip.to_string());
        let key = ObjectId::parse_str(&hash[..24]).map_err(|_| disabled().into_response())?;
        if !LIMITS.check_bounded(*GLOBAL, *GLOBAL, 6000) || !LIMITS.check_bounded(*GLOBAL, key, 300)
        {
            return Err(limited());
        }
        Ok(Client(hash))
    }
}

pub async fn offer(State(state): State<FleetState>, _: Client) -> Result<Response, ApiError> {
    Ok(reply(StatusCode::OK, json!(current_offer(&state).await?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    device_name: String,
    device_os: String,
    revision: String,
    accepted: bool,
}

pub async fn create(
    State(state): State<FleetState>,
    Client(client): Client,
    Json(body): Json<Registration>,
) -> Result<Response, ApiError> {
    enabled(&state)?;
    if !body.accepted
        || !secret_format(&body.revision)
        || !(1..=64).contains(&body.device_name.chars().count())
        || body.device_name.trim() != body.device_name
        || body.device_name.chars().any(char::is_control)
        || !matches!(body.device_os.as_str(), "windows" | "macos" | "linux")
    {
        return Err(ApiError::BadRequest(
            "Explicit consent and valid device information are required".into(),
        ));
    }
    let mut tx = state.core.db.pool().begin().await.map_err(unavailable)?;
    // Serialize only intake allocation, across pods sharing this schema.
    // Polling, cancellation and redemption never need this lock.
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('managed-intake:'||current_schema()::text,0))",
    )
    .execute(&mut *tx)
    .await
    .map_err(unavailable)?;
    let offer = offer_on(&state, &mut tx).await?;
    if body.revision != offer.revision {
        return Err(conflict());
    }
    // Preserve consumed records for the enrollment's consent check. Keep an
    // expired request briefly so a late poll receives an explicit expiry.
    sqlx::query(
        "DELETE FROM managed_intake_requests WHERE state<>'consumed'
                 AND expires_at<now()-interval '1 hour'",
    )
    .execute(&mut *tx)
    .await
    .map_err(unavailable)?;
    let (mine, total): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE client_hash=$1),count(*) FROM managed_intake_requests
          WHERE state IN ('waiting','approved') AND expires_at>clock_timestamp()",
    )
    .bind(&client)
    .fetch_one(&mut *tx)
    .await
    .map_err(unavailable)?;
    if mine >= MAX_CLIENT || total >= MAX_GLOBAL {
        return Ok(limited());
    }
    let id = ObjectId::new();
    let proof = hash_secret("managed-intake-random", &random_code());
    let expires: DbDateTime = sqlx::query_scalar(
        "INSERT INTO managed_intake_requests
          (id,tenant_id,operator_id,revision,device_name,device_os,client_hash,proof_digest,
           state,created_at,expires_at)
         SELECT $1,$2,$3,$4,$5,$6,$7,$8,'waiting',stamp,stamp+interval '600 seconds'
           FROM (SELECT clock_timestamp() AS stamp) s
         RETURNING expires_at",
    )
    .bind(id)
    .bind(offer.tenant_id)
    .bind(offer.operator_id)
    .bind(offer.revision)
    .bind(body.device_name)
    .bind(body.device_os)
    .bind(client)
    .bind(hash_secret("managed-intake-proof", &proof))
    .fetch_one(&mut *tx)
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    Ok(reply(
        StatusCode::CREATED,
        json!({
            "request_id":id,"expires_at":expires,"expires_in":600,"proof":proof
        }),
    ))
}

fn proof_digest(headers: &HeaderMap) -> Result<String, ApiError> {
    let invalid = || ApiError::Unauthorized("Registration proof required".into());
    let all = headers.get_all(header::AUTHORIZATION);
    let mut fields = all.iter();
    let (scheme, proof) = fields
        .next()
        .and_then(|h| h.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .ok_or_else(invalid)?;
    if fields.next().is_some() || !scheme.eq_ignore_ascii_case("bearer") || !secret_format(proof) {
        return Err(invalid());
    }
    Ok(hash_secret("managed-intake-proof", proof))
}

pub async fn poll(
    State(state): State<FleetState>,
    _: Client,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    update(&state, &id, &headers, &body, false).await
}

pub async fn cancel(
    State(state): State<FleetState>,
    _: Client,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    update(&state, &id, &headers, &body, true).await
}

async fn update(
    state: &FleetState,
    raw_id: &str,
    headers: &HeaderMap,
    body: &[u8],
    withdraw: bool,
) -> Result<Response, ApiError> {
    if !body.is_empty() {
        return Err(ApiError::BadRequest("Expected an empty body".into()));
    }
    let digest = proof_digest(headers)?;
    let id = request_id(raw_id)?;
    let mut tx = state.core.db.pool().begin().await.map_err(unavailable)?;
    let (status, tenant, actor, revision, expired) =
        sqlx::query_as::<_, (String, ObjectId, ObjectId, String, bool)>(
            "SELECT state,tenant_id,operator_id,revision,expires_at<=clock_timestamp()
           FROM managed_intake_requests WHERE id=$1 AND proof_digest=$2 FOR UPDATE",
        )
        .bind(id)
        .bind(digest)
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| ApiError::NotFound("Registration not found".into()))?;
    match status.as_str() {
        "consumed" => return Err(conflict()),
        "cancelled" | "expired" | "rejected" => {
            return Ok(reply(StatusCode::OK, json!({"state":status})));
        }
        "waiting" | "approved" => {}
        _ => return Err(conflict()),
    }
    // Withdrawal always works, even if the grant, deployment or feature has
    // since changed. Never issue a second ticket after a terminal transition.
    let next = if expired {
        "expired"
    } else if withdraw || !state.settings.auth.native_device_invite_enabled {
        "cancelled"
    } else {
        let offer = offer_on(state, &mut tx).await?;
        if (tenant, actor) != (offer.tenant_id, offer.operator_id) || revision != offer.revision {
            "cancelled"
        } else {
            status.as_str()
        }
    };
    let payload = match next {
        "waiting" => json!({"state":"waiting"}),
        "approved" => {
            let code = hash_secret("managed-intake-random", &random_code());
            let issued = sqlx::query(
                "UPDATE managed_intake_requests SET activation_digest=$2,
                   activation_expires_at=least(expires_at,clock_timestamp()+interval '90 seconds')
                  WHERE id=$1 AND state='approved' AND expires_at>clock_timestamp()",
            )
            .bind(id)
            .bind(hash_secret("managed-intake-activation", &code))
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
            if issued.rows_affected() == 1 {
                json!({"state":"approved","activation_code":code})
            } else {
                json!({"state":"expired"})
            }
        }
        _ => {
            sqlx::query(
                "UPDATE managed_intake_requests SET state=$2,
                         activation_digest=NULL,activation_expires_at=NULL WHERE id=$1",
            )
            .bind(id)
            .bind(next)
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
            json!({"state":next})
        }
    };
    tx.commit().await.map_err(unavailable)?;
    Ok(reply(StatusCode::OK, payload))
}
