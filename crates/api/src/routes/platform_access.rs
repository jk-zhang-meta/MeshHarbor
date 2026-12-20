// SPDX-License-Identifier: AGPL-3.0-only
//! Opt-in platform session. PersonalWeb and the regular application use the
//! same account, device and confirmation checks. Never infer them from Origin.
use axum::{
    Json,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use meshharbor_core::{
    ApiError, Core,
    extractors::auth::AuthUser,
    grants::{denied, platform},
    rate_limit::RateLimiter,
};
use std::sync::LazyLock;

static CONFIRM: LazyLock<RateLimiter> = LazyLock::new(RateLimiter::new);

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirmation {
    code: String,
}

pub async fn get(State(core): State<Core>, auth: AuthUser) -> Result<Response, ApiError> {
    let status = platform::status(&core, auth.user_id).await?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(status)).into_response())
}

pub async fn confirm(
    State(core): State<Core>,
    auth: AuthUser,
    Json(body): Json<Confirmation>,
) -> Result<Response, ApiError> {
    if !CONFIRM.check_bounded(auth.user_id, auth.user_id, 10) {
        return Err(denied());
    }
    let (token, status) = platform::confirm(&core, auth.user_id, &body.code).await?;
    Ok((
        [
            (
                header::SET_COOKIE,
                platform::cookie(&token, platform::SECONDS),
            ),
            (header::CACHE_CONTROL, "no-store".into()),
        ],
        Json(status),
    )
        .into_response())
}

pub async fn leave(State(core): State<Core>, auth: AuthUser) -> Result<Response, ApiError> {
    platform::leave(&core, auth.user_id).await?;
    Ok((
        StatusCode::NO_CONTENT,
        [
            (header::SET_COOKIE, platform::cookie("", 0)),
            (header::CACHE_CONTROL, "no-store".into()),
        ],
    )
        .into_response())
}
