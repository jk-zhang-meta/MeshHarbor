// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use std::collections::HashMap;

use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    indexes::email_identity_canonical,
    models::{
        AccountApproval, AccountApprovalState, MAX_TUTORIAL_CHAPTER_ID_LEN, MAX_TUTORIAL_CHAPTERS,
        NotificationPrefs, OAuthProvider, Presence, SignupAttribution, TutorialState, User,
        UserStatusInfo,
    },
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use serde::Deserialize;

use super::base::{DaoError, DaoResult, PgDaoHelpers, map_pg_err};

pub(crate) const USER_COLUMNS: &str = "id, security_rev, email, unverified_email, username, \
    display_name, avatar, bio, password_hash, status, presence, locale, timezone, is_verified, \
    account_approval, is_mfa_enabled, last_active_at, oauth_providers, notification_preferences, \
    tutorial, signup_attribution, created_at, updated_at, deleted_at";

const SECURITY_REV_BUMP_EXPR: &str = "CASE \
    WHEN security_rev IS NULL THEN 1 \
    WHEN security_rev <= 0 OR security_rev >= 9223372036854775807 THEN security_rev \
    ELSE security_rev + 1 \
END";

fn presence_to_str(presence: &Presence) -> &'static str {
    match presence {
        Presence::Online => "online",
        Presence::Idle => "idle",
        Presence::Dnd => "dnd",
        Presence::Offline => "offline",
        Presence::Invisible => "invisible",
    }
}

pub(crate) fn row_to_user(row: &PgRow) -> DaoResult<User> {
    let status_val: serde_json::Value = row.try_get("status").map_err(map_pg_err)?;
    let raw_presence: String = row.try_get("presence").map_err(map_pg_err)?;
    let presence: Presence = serde_json::from_value(serde_json::Value::String(raw_presence))?;
    let approval_val: serde_json::Value = row.try_get("account_approval").map_err(map_pg_err)?;
    let oauth_val: serde_json::Value = row.try_get("oauth_providers").map_err(map_pg_err)?;
    let notif_val: serde_json::Value = row
        .try_get("notification_preferences")
        .map_err(map_pg_err)?;
    let tutorial_val: serde_json::Value = row.try_get("tutorial").map_err(map_pg_err)?;
    let attribution_val: Option<serde_json::Value> =
        row.try_get("signup_attribution").map_err(map_pg_err)?;

    Ok(User {
        id: Some(row.try_get("id").map_err(map_pg_err)?),
        security_rev: row.try_get("security_rev").map_err(map_pg_err)?,
        email: row.try_get("email").map_err(map_pg_err)?,
        unverified_email: row.try_get("unverified_email").map_err(map_pg_err)?,
        username: row.try_get("username").map_err(map_pg_err)?,
        display_name: row.try_get("display_name").map_err(map_pg_err)?,
        avatar: row.try_get("avatar").map_err(map_pg_err)?,
        bio: row.try_get("bio").map_err(map_pg_err)?,
        password_hash: row.try_get("password_hash").map_err(map_pg_err)?,
        status: PgDaoHelpers::from_jsonb(status_val)?,
        presence,
        locale: row.try_get("locale").map_err(map_pg_err)?,
        timezone: row.try_get("timezone").map_err(map_pg_err)?,
        is_verified: row.try_get("is_verified").map_err(map_pg_err)?,
        account_approval: PgDaoHelpers::from_jsonb(approval_val)?,
        is_mfa_enabled: row.try_get("is_mfa_enabled").map_err(map_pg_err)?,
        last_active_at: row.try_get("last_active_at").map_err(map_pg_err)?,
        oauth_providers: PgDaoHelpers::from_jsonb(oauth_val)?,
        notification_preferences: PgDaoHelpers::from_jsonb(notif_val)?,
        tutorial: PgDaoHelpers::from_jsonb(tutorial_val)?,
        signup_attribution: PgDaoHelpers::from_opt_jsonb(attribution_val)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
        deleted_at: row.try_get("deleted_at").map_err(map_pg_err)?,
    })
}

/// Lightweight projected slice of a `User` row for admission checks
/// (avoids decoding full profile, OAuth providers, and preferences).
#[derive(Debug, Clone, Deserialize)]
pub struct UserAdmissionFacts {
    #[serde(rename = "_id", alias = "id")]
    pub id: ObjectId,
    #[serde(default)]
    pub account_approval: AccountApproval,
    #[serde(default)]
    pub deleted_at: Option<DateTime<Utc>>,
}

/// Domain for addresses that are recorded but **not owned**.
///
/// `.invalid` is reserved by RFC 2606 precisely so it can never be delegated,
/// so nothing here can collide with, or be mistaken for, a real address — and
/// mail to it cannot leave the building.
const UNPROVEN_EMAIL_DOMAIN: &str = "unverified.invalid";

/// Placeholder `email` for an account created from an OAuth identity whose
/// address the provider did not verify.
///
/// Deterministic in the provider identity so the same identity maps to the
/// same row rather than accumulating one per sign-in (step 1 catches it first
/// in practice; this makes the index agree).
fn unverified_placeholder_email(provider: &str, provider_id: &str) -> String {
    let id: String = provider_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("{provider}-{id}@{UNPROVEN_EMAIL_DOMAIN}")
}

/// Placeholder `email` for an account whose unproven claim on a real address
/// was evicted in favour of an identity that proved it. Keyed on the account's
/// own id, which is unique by construction.
fn evicted_placeholder_email(user_id: &ObjectId) -> String {
    format!("unclaimed-{}@{UNPROVEN_EMAIL_DOMAIN}", user_id.to_hex())
}

#[derive(Clone)]
pub struct UserDao {
    db: Database,
}

/// Six hex characters that differ from one call to the next, for the
/// username an OAuth sign-up is given (`<display name>_<suffix>`).
///
/// ⚠️ This used to be the FIRST six characters of a fresh `ObjectId`, which
/// are the top three bytes of its timestamp — the same value for 256 seconds.
/// Two OAuth sign-ups with the same display name inside that window collided
/// on `username`, and the retry loop below re-rolled the *same* suffix five
/// times and refused the second person. Found by FR-88's callback test, which
/// creates two "Callback" accounts seconds apart. The LAST six characters are
/// the id's counter: it advances on every id this process mints and starts
/// at a random value per process, so consecutive calls never repeat and two
/// pods disagree with overwhelming probability.
fn username_suffix() -> String {
    ObjectId::new().to_hex()[18..].to_string()
}

/// What an OAuth sign-in resolved to ([`UserDao::find_or_create_by_oauth`]).
#[derive(Debug, Clone)]
pub struct OAuthSignIn {
    pub user: User,
    /// True when THIS sign-in created the account (step 3 of the resolution)
    /// rather than finding or linking one. FR-88 — the callback's redirect
    /// carries it as `#signup=1` so the SPA can count a sign-up, and it is
    /// the branch the parked attribution was applied on.
    pub created: bool,
}

/// FR-88 — the projection [`UserDao::signups_between`] reads: the join key
/// and the attribution, nothing that identifies the person.
#[derive(Debug, Clone, Deserialize)]
pub struct SignupRow {
    #[serde(rename = "_id", alias = "id")]
    pub id: ObjectId,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub signup_attribution: Option<SignupAttribution>,
}

/// The most sign-ups one activation query loads. Far above any window this
/// deployment has seen; a ceiling, not a page size.
pub const MAX_SIGNUP_ROWS: i64 = 100_000;

/// FR-11: what the member grid needs per user, batched.
#[derive(Debug, Clone)]
pub struct MemberFacts {
    pub display_name: String,
    pub username: String,
    pub email: String,
}

impl UserDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn find_by_id(&self, id: ObjectId) -> DaoResult<User> {
        let sql = format!("SELECT {USER_COLUMNS} FROM users WHERE id = $1");
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_user(&row)
    }

    pub async fn find_by_ids(&self, ids: &[ObjectId]) -> DaoResult<Vec<User>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = format!("SELECT {USER_COLUMNS} FROM users WHERE id = ANY($1)");
        let rows = sqlx::query(&sql)
            .bind(ids)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_user).collect()
    }

    /// List all non-deleted users on the platform (for flat super-admin Accounts console).
    pub async fn list_all_active(&self) -> DaoResult<Vec<User>> {
        let sql = format!(
            "SELECT {USER_COLUMNS} FROM users \
             WHERE deleted_at IS NULL \
             ORDER BY created_at ASC, id ASC"
        );
        let rows = sqlx::query(&sql)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_user).collect()
    }

    /// List all active (non-deleted, approved/non-suspended) users on the platform.
    /// Used by platform-admin cross-tenant VPN grant selection so admins can grant
    /// hub VPN access directly to isolated-tenant accounts.
    pub async fn list_active_approved(&self, approval_required: bool) -> DaoResult<Vec<User>> {
        let sql = if approval_required {
            format!(
                "SELECT {USER_COLUMNS} FROM users \
                 WHERE deleted_at IS NULL \
                   AND account_approval->>'state' = 'approved' \
                 ORDER BY created_at ASC, id ASC"
            )
        } else {
            format!(
                "SELECT {USER_COLUMNS} FROM users \
                 WHERE deleted_at IS NULL \
                   AND COALESCE(account_approval->>'state', '') NOT IN ('rejected', 'suspended') \
                 ORDER BY created_at ASC, id ASC"
            )
        };
        let rows = sqlx::query(&sql)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_user).collect()
    }

    async fn insert_user_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        user: &User,
    ) -> DaoResult<User> {
        let id = user.id.unwrap_or_else(ObjectId::new);
        let email_identity = email_identity_canonical(&user.email);
        let status_json = PgDaoHelpers::to_jsonb(&user.status)?;
        let approval_json = PgDaoHelpers::to_jsonb(&user.account_approval)?;
        let oauth_json = PgDaoHelpers::to_jsonb(&user.oauth_providers)?;
        let notif_json = PgDaoHelpers::to_jsonb(&user.notification_preferences)?;
        let tutorial_json = PgDaoHelpers::to_jsonb(&user.tutorial)?;
        let attribution_json = user
            .signup_attribution
            .as_ref()
            .map(PgDaoHelpers::to_jsonb)
            .transpose()?;

        let sql = format!(
            "INSERT INTO users (\
                id, security_rev, email, email_identity, unverified_email, username, \
                display_name, avatar, bio, password_hash, status, presence, locale, timezone, \
                is_verified, account_approval, is_mfa_enabled, last_active_at, oauth_providers, \
                notification_preferences, tutorial, signup_attribution, created_at, updated_at, \
                deleted_at\
             ) VALUES (\
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, \
                $17, $18, $19, $20, $21, $22, $23, $24, $25\
             ) RETURNING {USER_COLUMNS}"
        );
        let row = sqlx::query(&sql)
            .bind(id)
            .bind(user.security_rev)
            .bind(&user.email)
            .bind(&email_identity)
            .bind(user.unverified_email.as_deref())
            .bind(&user.username)
            .bind(&user.display_name)
            .bind(user.avatar.as_deref())
            .bind(user.bio.as_deref())
            .bind(user.password_hash.as_deref())
            .bind(status_json)
            .bind(presence_to_str(&user.presence))
            .bind(&user.locale)
            .bind(&user.timezone)
            .bind(user.is_verified)
            .bind(approval_json)
            .bind(user.is_mfa_enabled)
            .bind(user.last_active_at)
            .bind(oauth_json)
            .bind(notif_json)
            .bind(tutorial_json)
            .bind(attribution_json)
            .bind(user.created_at)
            .bind(user.updated_at)
            .bind(user.deleted_at)
            .fetch_one(&mut **tx)
            .await
            .map_err(map_pg_err)?;

        row_to_user(&row)
    }

    async fn insert_user(&self, user: &User) -> DaoResult<User> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let created = self.insert_user_in_tx(&mut tx, user).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(created)
    }

    /// Create an operator-approved password account inside an existing transaction.
    ///
    /// Leaves `is_verified = false` so mailbox ownership is still proved via the
    /// standard activation flow rather than trusted from an admin-entered string.
    pub async fn create_approved_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        email: String,
        username: String,
        display_name: String,
        password_hash: String,
        reviewer: ObjectId,
    ) -> DaoResult<User> {
        let now = now_ms_truncated();
        let user = User {
            id: Some(ObjectId::new()),
            security_rev: Some(1_i64),
            email,
            unverified_email: None,
            username,
            display_name,
            avatar: None,
            bio: None,
            password_hash: Some(password_hash),
            status: UserStatusInfo::default(),
            presence: Presence::Offline,
            locale: "en-US".to_string(),
            timezone: "UTC".to_string(),
            is_verified: false,
            account_approval: AccountApproval {
                state: AccountApprovalState::Approved,
                reviewed_by: Some(reviewer),
                reviewed_at: Some(now),
                revision: 1,
            },
            is_mfa_enabled: false,
            last_active_at: None,
            oauth_providers: Vec::new(),
            notification_preferences: NotificationPrefs::default(),
            tutorial: TutorialState::default(),
            signup_attribution: None,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        self.insert_user_in_tx(tx, &user).await
    }

    /// Create a password account.
    ///
    /// FR-88 — `attribution` is the sanitised campaign the sign-up arrived
    /// with (`meshharbor_core::attribution::sanitize`'s output, or `None`). It is
    /// written HERE, with the row, and by nothing else afterwards.
    pub async fn create(
        &self,
        email: String,
        username: String,
        display_name: String,
        password_hash: String,
        attribution: Option<SignupAttribution>,
    ) -> DaoResult<User> {
        let now = now_ms_truncated();
        let user = User {
            id: Some(ObjectId::new()),
            security_rev: Some(1_i64),
            email,
            unverified_email: None,
            username,
            display_name,
            avatar: None,
            bio: None,
            password_hash: Some(password_hash),
            status: UserStatusInfo::default(),
            presence: Presence::Offline,
            locale: "en-US".to_string(),
            timezone: "UTC".to_string(),
            is_verified: false,
            account_approval: AccountApproval::pending(),
            is_mfa_enabled: false,
            last_active_at: None,
            oauth_providers: Vec::new(),
            notification_preferences: NotificationPrefs::default(),
            tutorial: TutorialState::default(),
            signup_attribution: attribution,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };

        self.insert_user(&user).await
    }

    pub async fn mark_verified(&self, user_id: ObjectId) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let sql = format!(
            "UPDATE users \
             SET is_verified = TRUE, \
                 security_rev = {SECURITY_REV_BUMP_EXPR}, \
                 updated_at = $1 \
             WHERE id = $2"
        );
        let res = sqlx::query(&sql)
            .bind(now)
            .bind(user_id)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn set_mfa_enabled(&self, user_id: ObjectId, enabled: bool) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let sql = format!(
            "UPDATE users \
             SET is_mfa_enabled = $1, \
                 security_rev = {SECURITY_REV_BUMP_EXPR}, \
                 updated_at = $2 \
             WHERE id = $3"
        );
        let res = sqlx::query(&sql)
            .bind(enabled)
            .bind(now)
            .bind(user_id)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn set_password_hash(
        &self,
        user_id: ObjectId,
        password_hash: String,
    ) -> DaoResult<bool> {
        let now = now_ms_truncated();
        // Atomically bump BOTH `security_rev` (native/delegated sessions) AND
        // `account_approval.revision` (browser access & refresh JWTs) while
        // preserving the existing `account_approval.state` and reviewer metadata.
        let sql = format!(
            "UPDATE users \
             SET password_hash = $1, \
                 security_rev = {SECURITY_REV_BUMP_EXPR}, \
                 account_approval = jsonb_set(\
                     COALESCE(account_approval, '{{\"state\":\"legacy_unreviewed\",\"revision\":0}}'::jsonb),\
                     '{{revision}}',\
                     to_jsonb(COALESCE((account_approval->>'revision')::bigint, 0) + 1),\
                     true\
                 ), \
                 updated_at = $2 \
             WHERE id = $3 \
               AND deleted_at IS NULL \
               AND COALESCE((account_approval->>'revision')::bigint, 0) < 4294967295"
        );
        let res = sqlx::query(&sql)
            .bind(password_hash)
            .bind(now)
            .bind(user_id)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn soft_delete(&self, user_id: ObjectId) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let sql = format!(
            "UPDATE users \
             SET deleted_at = $1, \
                 security_rev = {SECURITY_REV_BUMP_EXPR}, \
                 updated_at = $1 \
             WHERE id = $2 AND deleted_at IS NULL"
        );
        let res = sqlx::query(&sql)
            .bind(now)
            .bind(user_id)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Compare-and-set an explicit owner's review inside an existing transaction.
    pub async fn review_account_approval_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        user_id: ObjectId,
        expected_revision: u32,
        state: AccountApprovalState,
        reviewer: ObjectId,
    ) -> DaoResult<bool> {
        let next = expected_revision
            .checked_add(1)
            .ok_or_else(|| DaoError::Validation("Approval revision exhausted".into()))?;
        let now = now_ms_truncated();
        let approval_json = PgDaoHelpers::to_jsonb(&AccountApproval {
            state,
            reviewed_by: Some(reviewer),
            reviewed_at: Some(now),
            revision: next,
        })?;

        let sql = format!(
            "UPDATE users \
             SET account_approval = $1, \
                 security_rev = {SECURITY_REV_BUMP_EXPR}, \
                 updated_at = $2 \
             WHERE id = $3 \
               AND deleted_at IS NULL \
               AND COALESCE((account_approval->>'revision')::bigint, 0) = $4"
        );
        let res = sqlx::query(&sql)
            .bind(approval_json)
            .bind(now)
            .bind(user_id)
            .bind(i64::from(expected_revision))
            .execute(&mut **tx)
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Compare-and-set an explicit owner's review; legacy missing revisions are zero.
    pub async fn review_account_approval(
        &self,
        user_id: ObjectId,
        expected_revision: u32,
        state: AccountApprovalState,
        reviewer: ObjectId,
    ) -> DaoResult<bool> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let updated = self
            .review_account_approval_in_tx(&mut tx, user_id, expected_revision, state, reviewer)
            .await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(updated)
    }

    /// Projected admission slice for delegated-credential and watchdog checks
    /// (avoids decoding full `User` profile, OAuth providers, and preferences).
    pub async fn find_admission_facts(&self, user_id: ObjectId) -> DaoResult<UserAdmissionFacts> {
        let row = sqlx::query("SELECT id, account_approval, deleted_at FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;

        let approval_val: serde_json::Value =
            row.try_get("account_approval").map_err(map_pg_err)?;
        Ok(UserAdmissionFacts {
            id: row.try_get("id").map_err(map_pg_err)?,
            account_approval: PgDaoHelpers::from_jsonb(approval_val)?,
            deleted_at: row.try_get("deleted_at").map_err(map_pg_err)?,
        })
    }

    pub async fn find_by_email(&self, email: &str) -> DaoResult<User> {
        let canonical = email_identity_canonical(email);
        let sql = format!(
            "SELECT {USER_COLUMNS} FROM users WHERE email_identity = $1 AND deleted_at IS NULL"
        );
        let row = sqlx::query(&sql)
            .bind(&canonical)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_user(&row)
    }

    pub async fn find_by_username(&self, username: &str) -> DaoResult<User> {
        let sql =
            format!("SELECT {USER_COLUMNS} FROM users WHERE username = $1 AND deleted_at IS NULL");
        let row = sqlx::query(&sql)
            .bind(username)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_user(&row)
    }

    pub async fn update_presence(&self, user_id: ObjectId, presence: Presence) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE users \
             SET presence = $1, last_active_at = $2, updated_at = $2 \
             WHERE id = $3",
        )
        .bind(presence_to_str(&presence))
        .bind(now)
        .bind(user_id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Resolve an OAuth sign-in to a user: by provider identity first,
    /// then — only when the provider PROVED the address
    /// (`email_verified`) — by email, else create a fresh account.
    ///
    /// The gate is the nOAuth fix: Microsoft's multi-tenant endpoint
    /// returns a `mail` attribute any tenant admin can set to an
    /// arbitrary address, so treating it as an account key let a hostile
    /// tenant claim someone else's account. An unverified identity still
    /// signs in — it just gets its own account instead of inheriting one.
    ///
    /// The one invariant everything here serves:
    ///
    /// > **`users.email` holds an address only if that account proved it.**
    ///
    /// It is a unique index, so it is not merely a contact field — it is a
    /// *reservation*, and it is what invites and account-linking key off.
    /// Three consequences, all of which used to be violated:
    ///
    /// - An unverified assertion never lands in `email`; it goes to
    ///   `unverified_email` and the row takes a `.invalid` placeholder
    ///   ([`unverified_placeholder_email`]). Otherwise a hostile tenant could
    ///   reserve an address it does not own, block the real owner's sign-up,
    ///   and collect invites addressed to it.
    /// - Linking (step 2) requires the *target* account to be verified too. A
    ///   one-sided check is not enough: an attacker who registers with a
    ///   password as `victim@corp` and never activates leaves an unproven
    ///   account holding the address, and the victim's later Google sign-in
    ///   would be merged straight into it — password included.
    /// - When a proven identity meets an unproven claim on the same address,
    ///   the claim is **evicted**, not merged (step 2b). Safe by construction:
    ///   an unverified account cannot have been used, because password login
    ///   refuses it and it owns no verified provider identity.
    ///
    /// On top of those three, step 2c refuses an UNVERIFIED identity whose
    /// asserted address already belongs to someone — a UX choice rather than a
    /// security control, since the placeholder already makes that case safe.
    /// See the comment there before touching it.
    ///
    /// FR-88 — `attribution` is applied ONLY on the create branch (step 3).
    /// A sign-in that resolves to an existing account, by provider identity
    /// or by a proven address, keeps whatever that account recorded when it
    /// was created — including nothing. The callback collects the parked
    /// value before it knows which branch this takes, so the choice is made
    /// here, where the branch is — and reported back as
    /// [`OAuthSignIn::created`], which is also what the redirect's
    /// `#signup=1` means.
    #[allow(clippy::too_many_arguments)]
    pub async fn find_or_create_by_oauth(
        &self,
        provider: &str,
        provider_id: &str,
        email: &str,
        display_name: &str,
        avatar_url: Option<&str>,
        email_verified: bool,
        attribution: Option<SignupAttribution>,
    ) -> DaoResult<OAuthSignIn> {
        let found = |user: User| OAuthSignIn {
            user,
            created: false,
        };

        // 1. Try to find user by OAuth provider + provider_id (hits GIN jsonb_path_ops index).
        let probe = serde_json::json!([{
            "provider": provider,
            "provider_id": provider_id,
        }]);
        let find_oauth_sql = format!(
            "SELECT {USER_COLUMNS} \
             FROM users \
             WHERE oauth_providers @> $1::jsonb \
               AND deleted_at IS NULL \
             LIMIT 1"
        );
        if let Some(row) = sqlx::query(&find_oauth_sql)
            .bind(probe)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
        {
            return Ok(found(row_to_user(&row)?));
        }

        // 2. Resolve by address — ONLY for one the provider proved.
        if email_verified {
            match self.find_by_email(email).await {
                // 2a. Held by an account that proved it: link and sign in.
                Ok(user) if user.is_verified => {
                    let already_linked = user
                        .oauth_providers
                        .iter()
                        .any(|p| p.provider == provider && p.provider_id == provider_id);
                    if !already_linked {
                        let oauth = OAuthProvider {
                            provider: provider.to_string(),
                            provider_id: provider_id.to_string(),
                            access_token: None,
                            refresh_token: None,
                        };
                        let oauth_arr = PgDaoHelpers::to_jsonb(&[&oauth])?;
                        let now = now_ms_truncated();
                        let link_sql = format!(
                            "UPDATE users \
                             SET oauth_providers = COALESCE(oauth_providers, '[]'::jsonb) || $1::jsonb, \
                                 security_rev = {SECURITY_REV_BUMP_EXPR}, \
                                 updated_at = $2 \
                             WHERE id = $3 \
                             RETURNING {USER_COLUMNS}"
                        );
                        let row = sqlx::query(&link_sql)
                            .bind(oauth_arr)
                            .bind(now)
                            .bind(user.id.unwrap())
                            .fetch_one(self.db.pool())
                            .await
                            .map_err(map_pg_err)?;
                        return Ok(found(row_to_user(&row)?));
                    }
                    return Ok(found(user));
                }
                // 2b. Held WITHOUT proof. Evict the unproven claim and fall through to create.
                Ok(squatter) => {
                    let holder = squatter.id.unwrap();
                    let evicted_email = evicted_placeholder_email(&holder);
                    let evicted_identity = email_identity_canonical(&evicted_email);
                    let now = now_ms_truncated();
                    let evict_sql = format!(
                        "UPDATE users \
                         SET email = $1, \
                             email_identity = $2, \
                             unverified_email = $3, \
                             security_rev = {SECURITY_REV_BUMP_EXPR}, \
                             updated_at = $4 \
                         WHERE id = $5"
                    );
                    sqlx::query(&evict_sql)
                        .bind(&evicted_email)
                        .bind(&evicted_identity)
                        .bind(&squatter.email)
                        .bind(now)
                        .bind(holder)
                        .execute(self.db.pool())
                        .await
                        .map_err(map_pg_err)?;
                    tracing::warn!(
                        evicted_user = %holder,
                        provider,
                        "oauth: address was held by an unverified account; \
                         evicted the unproven claim in favour of the \
                         provider-verified identity"
                    );
                }
                Err(DaoError::NotFound) => {}
                Err(e) => return Err(e),
            }
        }

        // 2c. Unverified identity asserting an already-taken address: refuse for UX clarity.
        if self.find_by_email(email).await.is_ok() {
            return Err(DaoError::DuplicateKey {
                constraint: Some("uq_users_email_identity".into()),
                detail: format!(
                    "an account already exists for {email} and {provider} did not \
                     verify the address — sign in with your existing credentials"
                ),
            });
        }

        // 3. Create new user — generate unique username with retry on collision
        let now = now_ms_truncated();
        let base_username: String = display_name
            .to_lowercase()
            .replace(' ', "_")
            .chars()
            .filter(|c| c.is_alphanumeric() || *c == '_')
            .collect();

        let (stored_email, unverified_email) = if email_verified {
            (email.to_string(), None)
        } else {
            (
                unverified_placeholder_email(provider, provider_id),
                Some(email.to_string()),
            )
        };

        let user_template = |uname: String| User {
            id: Some(ObjectId::new()),
            security_rev: Some(1_i64),
            email: stored_email.clone(),
            unverified_email: unverified_email.clone(),
            username: uname,
            display_name: display_name.to_string(),
            avatar: avatar_url.map(|s| s.to_string()),
            bio: None,
            password_hash: None,
            status: UserStatusInfo::default(),
            presence: Presence::Offline,
            locale: "en-US".to_string(),
            timezone: "UTC".to_string(),
            is_verified: email_verified,
            account_approval: AccountApproval::pending(),
            is_mfa_enabled: false,
            last_active_at: None,
            oauth_providers: vec![OAuthProvider {
                provider: provider.to_string(),
                provider_id: provider_id.to_string(),
                access_token: None,
                refresh_token: None,
            }],
            notification_preferences: NotificationPrefs::default(),
            tutorial: TutorialState::default(),
            signup_attribution: attribution.clone(),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };

        // Retry up to 5 times with different suffixes on username collision only.
        let mut last_duplicate: Option<String> = None;
        for _ in 0..5 {
            let username = format!("{}_{}", base_username, username_suffix());
            let user = user_template(username);
            match self.insert_user(&user).await {
                Ok(created_user) => {
                    return Ok(OAuthSignIn {
                        user: created_user,
                        created: true,
                    });
                }
                Err(err) if err.is_duplicate_key() => {
                    if !err.is_duplicate_key_on("uq_users_username")
                        && !err.is_duplicate_key_on("username")
                    {
                        return Err(err);
                    }
                    last_duplicate = Some(err.to_string());
                }
                Err(e) => return Err(e),
            }
        }

        Err(DaoError::DuplicateKey {
            constraint: Some("uq_users_username".into()),
            detail: format!(
                "could not generate a unique username after 5 attempts; last collision: {}",
                last_duplicate.as_deref().unwrap_or("<no detail>")
            ),
        })
    }

    /// FR-88 P1a — every live account created in `[since, until)`, with the
    /// two things the activation view joins on: when it was created and what
    /// it recorded about where it came from. Counts only downstream; no
    /// name, address or anything else leaves this projection.
    ///
    /// Bounded by [`MAX_SIGNUP_ROWS`] so a careless window cannot pull the
    /// whole table into memory; the caller reports the truncation.
    pub async fn signups_between(
        &self,
        since: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> DaoResult<Vec<SignupRow>> {
        let rows = sqlx::query(
            "SELECT id, created_at, signup_attribution \
             FROM users \
             WHERE created_at >= $1 AND created_at < $2 AND deleted_at IS NULL \
             ORDER BY created_at ASC \
             LIMIT $3",
        )
        .bind(since)
        .bind(until)
        .bind(MAX_SIGNUP_ROWS)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let attr_val: Option<serde_json::Value> =
                row.try_get("signup_attribution").map_err(map_pg_err)?;
            out.push(SignupRow {
                id: row.try_get("id").map_err(map_pg_err)?,
                created_at: row.try_get("created_at").map_err(map_pg_err)?,
                signup_attribution: PgDaoHelpers::from_opt_jsonb(attr_val)?,
            });
        }
        Ok(out)
    }

    /// Batch-fetch display names for a list of user IDs.
    /// Returns a HashMap mapping ObjectId → display_name (falls back to username).
    pub async fn find_display_names(
        &self,
        user_ids: &[ObjectId],
    ) -> DaoResult<HashMap<ObjectId, String>> {
        let mut result = HashMap::new();
        if user_ids.is_empty() {
            return Ok(result);
        }

        let rows = sqlx::query(
            "SELECT id, display_name, username \
             FROM users \
             WHERE id = ANY($1) AND deleted_at IS NULL",
        )
        .bind(user_ids)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        for row in rows {
            let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
            let display_name: String = row.try_get("display_name").map_err(map_pg_err)?;
            let username: String = row.try_get("username").map_err(map_pg_err)?;
            let name = if display_name.is_empty() {
                username
            } else {
                display_name
            };
            if !name.is_empty() {
                result.insert(id, name);
            }
        }
        Ok(result)
    }

    /// FR-11: the member grid's batch — display name (username fallback),
    /// username and EMAIL per user id. Email exposure is deliberate here:
    /// the caller is the tenant-member list, and members of an org see each
    /// other's addresses (that is what the page is for).
    pub async fn find_member_facts(
        &self,
        user_ids: &[ObjectId],
    ) -> DaoResult<HashMap<ObjectId, MemberFacts>> {
        let mut result = HashMap::new();
        if user_ids.is_empty() {
            return Ok(result);
        }

        let rows = sqlx::query(
            "SELECT id, display_name, username, email \
             FROM users \
             WHERE id = ANY($1) AND deleted_at IS NULL",
        )
        .bind(user_ids)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        for row in rows {
            let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
            let display_name: String = row.try_get("display_name").map_err(map_pg_err)?;
            let username: String = row.try_get("username").map_err(map_pg_err)?;
            let email: String = row.try_get("email").map_err(map_pg_err)?;
            let name = if display_name.is_empty() {
                username.clone()
            } else {
                display_name
            };
            result.insert(
                id,
                MemberFacts {
                    display_name: name,
                    username,
                    email,
                },
            );
        }
        Ok(result)
    }

    pub async fn update_profile(
        &self,
        user_id: ObjectId,
        display_name: Option<String>,
        bio: Option<String>,
        avatar: Option<String>,
        locale: Option<String>,
        timezone: Option<String>,
    ) -> DaoResult<bool> {
        if display_name.is_none()
            && bio.is_none()
            && avatar.is_none()
            && locale.is_none()
            && timezone.is_none()
        {
            return Ok(false);
        }

        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE users \
             SET display_name = COALESCE($1, display_name), \
                 bio = COALESCE($2, bio), \
                 avatar = COALESCE($3, avatar), \
                 locale = COALESCE($4, locale), \
                 timezone = COALESCE($5, timezone), \
                 updated_at = $6 \
             WHERE id = $7",
        )
        .bind(display_name.as_deref())
        .bind(bio.as_deref())
        .bind(avatar.as_deref())
        .bind(locale.as_deref())
        .bind(timezone.as_deref())
        .bind(now)
        .bind(user_id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// FR-12 P3 — write the caller's tutorial state.
    ///
    /// Deliberately NOT folded into `update_profile`: that route is the
    /// user-editable profile (name, bio, avatar, locale), and this is app
    /// state the tutorial owns.
    ///
    /// `done` REPLACES rather than unions, because the checkboxes can be
    /// un-ticked and a union would make un-ticking impossible to express.
    ///
    /// `seen` only ever SETS the timestamp — passing `Some(false)` is a no-op.
    pub async fn set_tutorial_state(
        &self,
        user_id: ObjectId,
        done: Option<Vec<String>>,
        seen: Option<bool>,
    ) -> DaoResult<bool> {
        let mut patch = serde_json::Map::new();
        let now = now_ms_truncated();

        if let Some(list) = done {
            let mut clean: Vec<String> = list
                .into_iter()
                .filter(|c| !c.is_empty() && c.len() <= MAX_TUTORIAL_CHAPTER_ID_LEN)
                .collect();
            clean.dedup();
            clean.truncate(MAX_TUTORIAL_CHAPTERS);
            patch.insert("done".to_string(), serde_json::to_value(&clean)?);
        }

        if seen == Some(true) {
            patch.insert("seen_at".to_string(), serde_json::to_value(now)?);
        }

        if patch.is_empty() {
            return Ok(false);
        }

        let res = sqlx::query(
            "UPDATE users \
             SET tutorial = COALESCE(tutorial, '{}'::jsonb) || $1::jsonb, \
                 updated_at = $2 \
             WHERE id = $3",
        )
        .bind(serde_json::Value::Object(patch))
        .bind(now)
        .bind(user_id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The whole point of the placeholder: it satisfies the unique index
    /// without reserving anything a real person could ever hold.
    #[test]
    fn placeholders_land_in_the_reserved_invalid_tld() {
        let ms = unverified_placeholder_email("microsoft", "00000000-1111-2222-3333-444444444444");
        assert!(
            ms.ends_with("@unverified.invalid"),
            "placeholder must be undeliverable: {ms}"
        );
        let evicted = evicted_placeholder_email(&ObjectId::new());
        assert!(evicted.ends_with("@unverified.invalid"), "{evicted}");
    }

    /// A hostile provider controls `provider_id`. If it could smuggle an `@`
    /// or a domain separator through, it could aim the placeholder at a real
    /// address and re-open exactly the reservation this prevents.
    #[test]
    fn a_hostile_provider_id_cannot_escape_the_placeholder_domain() {
        for hostile in [
            "victim@corp.example",
            "x@corp.example#",
            "a\"b@c",
            "..@..",
            "sub.domain",
        ] {
            let got = unverified_placeholder_email("microsoft", hostile);
            assert_eq!(
                got.matches('@').count(),
                1,
                "exactly one @ separator, got {got}"
            );
            assert!(
                got.ends_with("@unverified.invalid"),
                "must stay in the reserved domain, got {got}"
            );
        }
    }

    /// Deterministic per identity — a re-sign-in must map to the same row
    /// rather than pile up one account per visit.
    #[test]
    fn the_same_identity_always_yields_the_same_placeholder() {
        let a = unverified_placeholder_email("microsoft", "oid-1");
        let b = unverified_placeholder_email("microsoft", "oid-1");
        assert_eq!(a, b);
    }

    /// Two sign-ups with the same display name inside one second must get
    /// different usernames, or the second person is refused (see
    /// [`username_suffix`] for the 256-second window this used to have).
    #[test]
    fn username_suffixes_differ_between_consecutive_calls() {
        let suffixes: Vec<String> = (0..20).map(|_| username_suffix()).collect();
        let unique: std::collections::HashSet<&String> = suffixes.iter().collect();
        assert_eq!(
            unique.len(),
            suffixes.len(),
            "repeated suffix: {suffixes:?}"
        );
        assert!(
            suffixes
                .iter()
                .all(|s| s.len() == 6 && s.bytes().all(|b| b.is_ascii_hexdigit())),
            "{suffixes:?}"
        );
    }

    /// Distinct identities must not collide, or the second one's insert fails
    /// against the unique index and that user simply cannot sign in.
    #[test]
    fn distinct_identities_do_not_collide() {
        let seen = [
            unverified_placeholder_email("microsoft", "oid-1"),
            unverified_placeholder_email("microsoft", "oid-2"),
            unverified_placeholder_email("github", "oid-1"),
            evicted_placeholder_email(&ObjectId::new()),
            evicted_placeholder_email(&ObjectId::new()),
        ];
        let unique: std::collections::HashSet<&String> = seen.iter().collect();
        assert_eq!(unique.len(), seen.len(), "placeholders collided: {seen:?}");
    }
}
