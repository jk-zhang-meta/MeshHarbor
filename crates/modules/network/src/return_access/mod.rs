// SPDX-License-Identifier: AGPL-3.0-only
//! A received device never acquires an account credential or an outbound route.
//! Its single work shell can ask for an SSH stream. The recipient has to select
//! an exact pre-existing rule and approve that request in their own browser.
mod broker;
mod parents;
mod rules;
mod transport;

use crate::NetworkState;
use axum::{
    Router,
    extract::DefaultBodyLimit,
    routing::{get, post},
};
pub(crate) use broker::Broker;
use meshharbor_core::ApiError;
use meshharbor_id::ObjectId;
pub(crate) use parents::{invite_context, shared_context};
pub(crate) use transport::Permit;

fn denied() -> ApiError {
    ApiError::Forbidden("No matching live SSH return approval".into())
}

fn parse_id(raw: &str) -> Result<ObjectId, ApiError> {
    ObjectId::parse_str(raw)
        .ok()
        .filter(|id| id.to_hex() == raw)
        .ok_or_else(denied)
}

pub(super) fn routes() -> Router<NetworkState> {
    Router::new()
        .route("/return-access", get(rules::list))
        .route("/return-access/rules", post(rules::create))
        .route("/return-access/rules/{id}/revoke", post(rules::revoke))
        .route(
            "/return-access/rules/{id}/approve",
            post(transport::approve),
        )
        .route("/return-access/ssh/requests", post(transport::start))
        .route("/return-access/ssh/requests/{id}", get(transport::poll))
        .route(
            "/return-access/ssh/requests/{id}/ws",
            get(transport::connect),
        )
        .layer(DefaultBodyLimit::max(4096))
        .layer(axum::middleware::map_response(
            |mut r: axum::response::Response| async move {
                r.headers_mut().insert(
                    axum::http::header::CACHE_CONTROL,
                    axum::http::HeaderValue::from_static("private, no-store"),
                );
                r
            },
        ))
}

/// A second tab can replace the login cookie without replacing the user named
/// in this tab's UI. The header is only a consistency check. The authenticated
/// principal and current browser pairing remain the only source of authority.
struct Recipient(meshharbor_core::extractors::auth::AuthUser);

impl axum::extract::FromRequestParts<NetworkState> for Recipient {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &NetworkState,
    ) -> Result<Self, Self::Rejection> {
        let user =
            meshharbor_core::extractors::auth::AuthUser::from_request_parts(parts, state).await?;
        let mut expected = parts.headers.get_all("x-meshharbor-return-actor").iter();
        if expected.next().and_then(|v| v.to_str().ok()) != Some(user.user_id.to_hex().as_str())
            || expected.next().is_some()
        {
            return Err(ApiError::Conflict(
                "Account changed. Refresh the SSH return view.".into(),
            ));
        }
        Ok(Self(user))
    }
}
