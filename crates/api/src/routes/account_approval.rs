// SPDX-License-Identifier: AGPL-3.0-only
//! Optional central account review, deliberately independent of tenant membership.
use axum::{
    Json,
    extract::{Path, Query, State},
};
use meshharbor_core::{ApiError, Core, extractors::auth::AuthUser};
use meshharbor_db::models::{AccountApproval, AccountApprovalState, User};
use meshharbor_id::ObjectId;
use meshharbor_services::dao::base::{DaoError, PaginationParams, map_pg_err};
use serde::{Deserialize, Serialize};
use sqlx::Row;

#[derive(Serialize)]
pub struct ApprovalStatus {
    pub user_id: String,
    pub username: String,
    pub email: String,
    pub state: AccountApprovalState,
    pub revision: u32,
    pub email_verified: bool,
}
impl From<User> for ApprovalStatus {
    fn from(u: User) -> Self {
        Self {
            user_id: u.id.map(|id| id.to_hex()).unwrap_or_default(),
            username: u.username,
            email: u.email,
            state: u.account_approval.state,
            revision: u.account_approval.revision,
            email_verified: u.is_verified,
        }
    }
}

/// Password proof reveals only the caller's own state and never grants app access.
/// This endpoint is mounted behind the existing credential brute-force limiter.
pub async fn status(
    State(core): State<Core>,
    Json(body): Json<super::auth::LoginRequest>,
) -> Result<Json<ApprovalStatus>, ApiError> {
    if !core.settings.auth.account_approval.enabled {
        return Err(ApiError::NotFound("Account approval not enabled".into()));
    }
    let user = super::auth::password_identity(&core, &body).await?;
    Ok(Json(user.into()))
}

fn require_owner(core: &Core, auth: &AuthUser) -> Result<ObjectId, ApiError> {
    let owner = meshharbor_core::admission::owner_id(&core.settings.auth.account_approval)?
        .ok_or_else(|| ApiError::NotFound("Account approval not enabled".into()))?;
    if owner != auth.user_id || !operator_scope(core, auth.user_id) {
        return Err(ApiError::Forbidden(
            "Only the configured approval owner may review accounts".into(),
        ));
    }
    Ok(owner)
}

fn operator_scope(core: &Core, user: ObjectId) -> bool {
    core.settings.auth.management_domain.is_none()
        || meshharbor_core::guards::is_platform_admin(core, user)
}

#[derive(Serialize)]
pub struct ApprovalAccess {
    pub enabled: bool,
    pub is_owner: bool,
}

/// Discover the caller's central-review capability without exposing the owner
/// identity or any other account. Tenant/platform-admin roles do not confer it.
pub async fn access(
    State(core): State<Core>,
    auth: AuthUser,
) -> Result<Json<ApprovalAccess>, ApiError> {
    let policy = &core.settings.auth.account_approval;
    let owner = meshharbor_core::admission::owner_id(policy)?;
    Ok(Json(ApprovalAccess {
        enabled: policy.enabled,
        is_owner: owner == Some(auth.user_id) && operator_scope(&core, auth.user_id),
    }))
}

#[derive(Deserialize, Default)]
pub struct ApprovalListQuery {
    pub page: Option<u64>,
    pub per_page: Option<u64>,
    pub state: Option<AccountApprovalState>,
}
impl ApprovalListQuery {
    fn pagination(&self) -> Result<PaginationParams, ApiError> {
        let page = self.page.unwrap_or(1).max(1);
        let per_page = self.per_page.unwrap_or(25).clamp(1, 100);
        // Offset is signed in PostgreSQL. Check before multiplication, including
        // debug builds, and never wrap a requested page back to earlier users.
        if (page - 1)
            .checked_mul(per_page)
            .is_none_or(|skip| skip > i64::MAX as u64)
        {
            return Err(ApiError::BadRequest("Page is out of range".into()));
        }
        Ok(PaginationParams {
            page,
            per_page,
            before: None,
        })
    }
}

/// SQL predicate on `account_approval->>'state'` for the central review queue.
///
/// The bootstrap owner (`id <> $1`) and soft-deleted rows (`deleted_at IS NULL`)
/// are always excluded by the outer `WHERE` clause.
fn queue_state_sql(state: Option<AccountApprovalState>) -> &'static str {
    match state {
        None => {
            "(account_approval->>'state' IS NULL \
             OR account_approval->>'state' IN ('pending', 'legacy_unreviewed'))"
        }
        Some(AccountApprovalState::LegacyUnreviewed) => {
            "(account_approval->>'state' IS NULL \
             OR account_approval->>'state' = 'legacy_unreviewed')"
        }
        Some(AccountApprovalState::Pending) => "account_approval->>'state' = 'pending'",
        Some(AccountApprovalState::Approved) => "account_approval->>'state' = 'approved'",
        Some(AccountApprovalState::Rejected) => "account_approval->>'state' = 'rejected'",
        Some(AccountApprovalState::Suspended) => "account_approval->>'state' = 'suspended'",
    }
}

#[derive(Serialize)]
pub struct ApprovalQueue {
    pub items: Vec<ApprovalStatus>,
    pub total: u64,
    pub page: u64,
}

pub async fn list(
    State(core): State<Core>,
    auth: AuthUser,
    Query(query): Query<ApprovalListQuery>,
) -> Result<Json<ApprovalQueue>, ApiError> {
    let owner = require_owner(&core, &auth)?;
    let page = query.pagination()?;
    let state_clause = queue_state_sql(query.state);
    let offset = ((page.page - 1) * page.per_page) as i64;
    let limit = page.per_page as i64;

    let count_sql = format!(
        "SELECT COUNT(*)::BIGINT FROM users WHERE deleted_at IS NULL AND id <> $1 AND {state_clause}"
    );
    let total: i64 = sqlx::query_scalar(&count_sql)
        .bind(owner)
        .fetch_one(core.db.pool())
        .await
        .map_err(map_pg_err)?;

    let list_sql = format!(
        "SELECT id, username, email, account_approval, is_verified \
         FROM users \
         WHERE deleted_at IS NULL AND id <> $1 AND {state_clause} \
         ORDER BY created_at ASC \
         LIMIT $2 OFFSET $3"
    );
    let rows = sqlx::query(&list_sql)
        .bind(owner)
        .bind(limit)
        .bind(offset)
        .fetch_all(core.db.pool())
        .await
        .map_err(map_pg_err)?;

    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
        let username: String = row.try_get("username").map_err(map_pg_err)?;
        let email: String = row.try_get("email").map_err(map_pg_err)?;
        let approval_json: serde_json::Value =
            row.try_get("account_approval").map_err(map_pg_err)?;
        let approval: AccountApproval =
            serde_json::from_value(approval_json).map_err(DaoError::Json)?;
        let is_verified: bool = row.try_get("is_verified").map_err(map_pg_err)?;
        items.push(ApprovalStatus {
            user_id: id.to_hex(),
            username,
            email,
            state: approval.state,
            revision: approval.revision,
            email_verified: is_verified,
        });
    }

    Ok(Json(ApprovalQueue {
        items,
        total: u64::try_from(total).unwrap_or(0),
        page: page.page,
    }))
}

#[derive(Deserialize)]
pub struct ReviewRequest {
    pub state: AccountApprovalState,
    pub expected_revision: u32,
}
fn reviewable(state: AccountApprovalState) -> bool {
    matches!(
        state,
        AccountApprovalState::Approved
            | AccountApprovalState::Rejected
            | AccountApprovalState::Suspended
    )
}

pub async fn review(
    State(core): State<Core>,
    auth: AuthUser,
    Path(user_id): Path<String>,
    Json(body): Json<ReviewRequest>,
) -> Result<Json<ApprovalStatus>, ApiError> {
    let owner = require_owner(&core, &auth)?;
    let id = ObjectId::parse_str(&user_id)
        .map_err(|_| ApiError::BadRequest("Invalid user ID".into()))?;
    if id == owner {
        return Err(ApiError::BadRequest(
            "The bootstrap owner is managed by deployment configuration".into(),
        ));
    }
    if !reviewable(body.state) {
        return Err(ApiError::BadRequest(
            "Review must approve, reject, or suspend".into(),
        ));
    }
    if !core
        .users
        .review_account_approval(id, body.expected_revision, body.state, owner)
        .await?
    {
        return Err(ApiError::Conflict(
            "Account missing, deleted, or review revision changed".into(),
        ));
    }
    meshharbor_core::admission::invalidate_user_admission(&core, id);
    crate::state::publish_cache_invalidation(
        &core,
        serde_json::json!({ "kind": "user_revoked", "user_id": id.to_hex() }),
    )
    .await;
    // User JWTs are invalidated by the new revision on their next admission check.
    // Existing direct data-plane sessions require explicit network revocation work.
    tracing::info!(reviewer = %owner, user_id = %id, state = ?body.state, "Account admission reviewed");
    Ok(Json(core.users.find_by_id(id).await?.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn approval_query_parses_real_urlencoded_pagination() {
        let uri = axum::http::Uri::from_static("/?state=approved&page=1&per_page=25");
        let Query(query) = Query::<ApprovalListQuery>::try_from_uri(&uri).expect("valid UI query");
        assert_eq!(query.pagination().unwrap().page, 1);
        assert_eq!(query.pagination().unwrap().per_page, 25);
        assert_eq!(query.state, Some(AccountApprovalState::Approved));
    }
    #[test]
    fn approval_query_defaults_clamps_and_rejects_overflow() {
        for (url, page, size) in [
            ("/", 1, 25),
            ("/?page=0&per_page=0", 1, 1),
            ("/?per_page=101", 1, 100),
        ] {
            let uri: axum::http::Uri = url.parse().unwrap();
            let Query(query) = Query::<ApprovalListQuery>::try_from_uri(&uri).unwrap();
            let p = query.pagination().unwrap();
            assert_eq!((p.page, p.per_page), (page, size));
        }
        let uri = axum::http::Uri::from_static("/?page=18446744073709551615&per_page=100");
        let Query(query) = Query::<ApprovalListQuery>::try_from_uri(&uri).unwrap();
        assert!(query.pagination().is_err());
        for url in ["/?state=owner", "/?page=-1", "/?per_page=wrong"] {
            let uri: axum::http::Uri = url.parse().unwrap();
            assert!(Query::<ApprovalListQuery>::try_from_uri(&uri).is_err());
        }
    }
    #[test]
    fn review_queue_defaults_to_pending_and_legacy_excluding_owner_and_deleted() {
        let clause = queue_state_sql(None);
        assert!(clause.contains("IS NULL"));
        assert!(clause.contains("'pending'"));
        assert!(clause.contains("'legacy_unreviewed'"));
        assert!(!clause.contains("'approved'"));
        assert!(!clause.contains("'rejected'"));
        assert!(!clause.contains("'suspended'"));
    }

    #[test]
    fn explicit_review_tabs_never_include_other_states() {
        for (state, label) in [
            (AccountApprovalState::Pending, "'pending'"),
            (AccountApprovalState::Approved, "'approved'"),
            (AccountApprovalState::Rejected, "'rejected'"),
            (AccountApprovalState::Suspended, "'suspended'"),
        ] {
            let clause = queue_state_sql(Some(state));
            assert_eq!(clause, format!("account_approval->>'state' = {label}"));
            assert!(!clause.contains("IS NULL"));
        }
    }

    #[test]
    fn legacy_review_tab_includes_documents_without_approval_state() {
        let clause = queue_state_sql(Some(AccountApprovalState::LegacyUnreviewed));
        assert!(clause.contains("IS NULL"));
        assert!(clause.contains("'legacy_unreviewed'"));
        assert!(!clause.contains("'pending'"));
    }
    #[test]
    fn account_approval_review_rejects_pending_or_legacy_as_decisions() {
        assert!(!reviewable(AccountApprovalState::Pending));
        assert!(!reviewable(AccountApprovalState::LegacyUnreviewed));
        for state in [
            AccountApprovalState::Approved,
            AccountApprovalState::Rejected,
            AccountApprovalState::Suspended,
        ] {
            assert!(reviewable(state));
        }
    }
}
