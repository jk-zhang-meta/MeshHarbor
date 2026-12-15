// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Shared PostgreSQL DAO error types, SQLSTATE mapping, pagination, and JSONB/ILIKE helpers.

use meshharbor_db::{DbError, sqlx};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DaoError {
    #[error("PostgreSQL error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Duplicate key (constraint={constraint:?}): {detail}")]
    DuplicateKey {
        constraint: Option<String>,
        detail: String,
    },
    #[error("Entity not found")]
    NotFound,
    #[error("Invalid input: {0}")]
    InvalidInput(String),
    #[error("Conflict: {0}")]
    Conflict(String),
    #[error("Forbidden: {0}")]
    Forbidden(String),
    /// FR-82 — "not in this tenant", distinct from a permission refusal all
    /// the way to the wire (`ApiError::NotAMember` ⇒ `error: "not_a_member"`).
    #[error("Forbidden: Not a member")]
    NotAMember,
    #[error("Validation: {0}")]
    Validation(String),
    #[error("{0}")]
    Other(String),
}

impl From<DbError> for DaoError {
    fn from(err: DbError) -> Self {
        match err {
            DbError::Sqlx(e) => map_pg_err(e),
            other => Self::Other(other.to_string()),
        }
    }
}

pub type DaoResult<T> = Result<T, DaoError>;

impl DaoError {
    /// Whether this error is a PostgreSQL unique-constraint violation (`23505`).
    pub fn is_duplicate_key(&self) -> bool {
        matches!(self, Self::DuplicateKey { .. })
    }

    /// Constraint or unique index name reported by PostgreSQL on `23505`.
    pub fn duplicate_key_constraint(&self) -> Option<&str> {
        match self {
            Self::DuplicateKey { constraint, .. } => constraint.as_deref(),
            _ => None,
        }
    }

    /// Conservatively check whether a `DuplicateKey` collided on `constraint_or_field`.
    ///
    /// Matches either:
    /// 1. Exact PostgreSQL constraint/index name (`constraint == Some(constraint_or_field)`), OR
    /// 2. Exact column name in PostgreSQL's `Key (col1, col2)=(...) already exists.` detail.
    ///
    /// Conservative by construction (#613): returns `false` on non-duplicate errors,
    /// unknown/unparseable details, or mere prefix matches (`"email"` never matches
    /// `"email_verified"`), so retry loops never retry collisions they cannot resolve.
    pub fn is_duplicate_key_on(&self, constraint_or_field: &str) -> bool {
        let Self::DuplicateKey { constraint, detail } = self else {
            return false;
        };
        if constraint_or_field.is_empty() {
            return false;
        }
        if constraint.as_deref() == Some(constraint_or_field) {
            return true;
        }
        duplicate_key_field_matches(detail, constraint_or_field)
    }
}

/// Map a [`sqlx::Error`] into the canonical [`DaoError`] domain variant.
///
/// - `RowNotFound` → [`DaoError::NotFound`]
/// - SQLSTATE `23505` (`unique_violation`) → [`DaoError::DuplicateKey`] with exact
///   PostgreSQL constraint name and `DETAIL` line (`Key (...)=(...) already exists.`).
/// - SQLSTATE `23503` (`foreign_key_violation`) → [`DaoError::Conflict`]
/// - SQLSTATE `23514` (`check_violation`) → [`DaoError::InvalidInput`]
/// - Everything else → [`DaoError::Sqlx`]
pub fn map_pg_err(err: sqlx::Error) -> DaoError {
    match err {
        sqlx::Error::RowNotFound => DaoError::NotFound,
        sqlx::Error::Database(ref db_err) => {
            let code = db_err.code();
            let constraint = db_err.constraint().map(str::to_string);
            let detail = db_err
                .try_downcast_ref::<sqlx::postgres::PgDatabaseError>()
                .and_then(|pg| pg.detail())
                .map(str::to_string)
                .unwrap_or_else(|| db_err.message().to_string());

            match code.as_deref() {
                Some("23505") => DaoError::DuplicateKey { constraint, detail },
                Some("23503") => DaoError::Conflict(format!(
                    "foreign key violation (constraint={constraint:?}): {detail}"
                )),
                Some("23514") => DaoError::InvalidInput(format!(
                    "check constraint violation (constraint={constraint:?}): {detail}"
                )),
                _ => DaoError::Sqlx(err),
            }
        }
        other => DaoError::Sqlx(other),
    }
}

/// Whether `err` is a transient PostgreSQL transaction conflict that callers may
/// safely retry from the start of the transaction:
/// - `40001` (`serialization_failure`)
/// - `40P01` (`deadlock_detected`)
pub fn is_retryable_tx_error(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db_err) => matches!(
            db_err.code().as_deref(),
            Some("40001") | Some("40P01")
        ),
        _ => false,
    }
}

/// Convenience wrapper over [`is_retryable_tx_error`] for [`DaoError`].
pub fn is_retryable_dao_error(err: &DaoError) -> bool {
    matches!(err, DaoError::Sqlx(e) if is_retryable_tx_error(e))
}

/// Parse PostgreSQL `DETAIL: Key (col1, col2)=(v1, v2) already exists.` and test
/// exact membership of `field`.
pub fn duplicate_key_field_matches(detail: &str, field: &str) -> bool {
    if field.is_empty() {
        return false;
    }
    let Some(cols_part) = detail
        .split_once("Key (")
        .and_then(|(_, rest)| rest.split_once(")="))
        .map(|(cols, _)| cols)
    else {
        return false;
    };
    cols_part
        .split(',')
        .any(|col| col.trim().trim_matches('"') == field)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaginationParams {
    #[serde(default = "default_page")]
    pub page: u64,
    #[serde(default = "default_per_page")]
    pub per_page: u64,
    /// ISO 8601 timestamp — return only items created before this date
    #[serde(default)]
    pub before: Option<String>,
}

impl Default for PaginationParams {
    fn default() -> Self {
        Self {
            page: default_page(),
            per_page: default_per_page(),
            before: None,
        }
    }
}

fn default_page() -> u64 {
    1
}

fn default_per_page() -> u64 {
    25
}

const MAX_PER_PAGE: u64 = 100;

impl PaginationParams {
    /// Normalized 1-indexed page number (`>= 1`).
    pub fn clamped_page(&self) -> u64 {
        self.page.max(1)
    }

    /// Clamp `per_page` to [`MAX_PER_PAGE`] to prevent abuse.
    pub fn clamped_per_page(&self) -> u64 {
        self.per_page.clamp(1, MAX_PER_PAGE)
    }

    /// SQL `LIMIT` argument derived from [`Self::clamped_per_page`].
    pub fn limit(&self) -> i64 {
        self.clamped_per_page() as i64
    }

    /// SQL `OFFSET` argument (1-indexed page, saturating safely at `i64::MAX`
    /// so PostgreSQL never receives a negative `OFFSET`).
    pub fn offset(&self) -> i64 {
        let page = self.clamped_page();
        let raw = (page - 1).saturating_mul(self.clamped_per_page());
        i64::try_from(raw).unwrap_or(i64::MAX)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaginatedResult<T> {
    pub items: Vec<T>,
    pub total: u64,
    pub page: u64,
    pub per_page: u64,
    pub total_pages: u64,
}

/// Shared PostgreSQL DAO encoding, decoding, and pattern-escaping helpers.
pub struct PgDaoHelpers;

impl PgDaoHelpers {
    /// Serialize a typed Rust value into a `serde_json::Value` suitable for a
    /// PostgreSQL `JSONB` parameter (`sqlx::types::Json` or direct `serde_json::Value`).
    pub fn to_jsonb<T: Serialize + ?Sized>(value: &T) -> DaoResult<serde_json::Value> {
        Ok(serde_json::to_value(value)?)
    }

    /// Strip PostgreSQL-forbidden NUL (`\0`) codepoints from a string without
    /// allocating when none are present.
    pub fn strip_nul_str(s: &str) -> std::borrow::Cow<'_, str> {
        if s.contains('\0') {
            std::borrow::Cow::Owned(s.replace('\0', ""))
        } else {
            std::borrow::Cow::Borrowed(s)
        }
    }

    /// Recursively remove NUL (`\0`) characters from all string values and
    /// object keys in `value` so PostgreSQL `JSONB` never rejects the payload
    /// with SQLSTATE `22P05` (`unsupported Unicode escape sequence`).
    pub fn strip_nul_in_json(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::String(s) => {
                if s.contains('\0') {
                    s.retain(|c| c != '\0');
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    Self::strip_nul_in_json(item);
                }
            }
            serde_json::Value::Object(map) => {
                let has_nul_key = map.keys().any(|k| k.contains('\0'));
                if has_nul_key {
                    let old = std::mem::take(map);
                    for (mut k, mut v) in old {
                        if k.contains('\0') {
                            k.retain(|c| c != '\0');
                        }
                        Self::strip_nul_in_json(&mut v);
                        map.insert(k, v);
                    }
                } else {
                    for v in map.values_mut() {
                        Self::strip_nul_in_json(v);
                    }
                }
            }
            serde_json::Value::Null
            | serde_json::Value::Bool(_)
            | serde_json::Value::Number(_) => {}
        }
    }

    /// Serialize `value` into a `JSONB`-safe `serde_json::Value` with all
    /// embedded `\0` bytes stripped from strings and object keys.
    pub fn to_jsonb_sanitized<T: Serialize + ?Sized>(value: &T) -> DaoResult<serde_json::Value> {
        let mut val = serde_json::to_value(value)?;
        Self::strip_nul_in_json(&mut val);
        Ok(val)
    }

    /// Deserialize a PostgreSQL `JSONB` `serde_json::Value` into a typed Rust struct.
    pub fn from_jsonb<T: DeserializeOwned>(value: serde_json::Value) -> DaoResult<T> {
        Ok(serde_json::from_value(value)?)
    }

    /// Deserialize an optional PostgreSQL `JSONB` column into `Option<T>`.
    pub fn from_opt_jsonb<T: DeserializeOwned>(
        value: Option<serde_json::Value>,
    ) -> DaoResult<Option<T>> {
        match value {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(v) => Ok(Some(serde_json::from_value(v)?)),
        }
    }

    /// Escape user input for PostgreSQL `ILIKE $1 ESCAPE '\'`, neutralizing
    /// `\`, `%`, and `_` so search patterns stay strictly literal.
    pub fn escape_ilike(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        for c in input.chars() {
            match c {
                '\\' | '%' | '_' => {
                    out.push('\\');
                    out.push(c);
                }
                other => out.push(other),
            }
        }
        out
    }

    /// Wrap escaped user input as `%<escaped>%` for `ILIKE $1 ESCAPE '\'`.
    pub fn ilike_contains(input: &str) -> String {
        format!("%{}%", Self::escape_ilike(input))
    }

    /// Compute total page count for pagination metadata.
    pub fn total_pages(total: u64, per_page: u64) -> u64 {
        if per_page > 0 {
            total.div_ceil(per_page)
        } else {
            0
        }
    }
}

/// Free-function alias for [`PgDaoHelpers::to_jsonb`].
pub fn to_jsonb<T: Serialize>(value: &T) -> DaoResult<serde_json::Value> {
    PgDaoHelpers::to_jsonb(value)
}

/// Free-function alias for [`PgDaoHelpers::from_jsonb`].
pub fn from_jsonb<T: DeserializeOwned>(value: serde_json::Value) -> DaoResult<T> {
    PgDaoHelpers::from_jsonb(value)
}

/// Free-function alias for [`PgDaoHelpers::escape_ilike`].
pub fn escape_ilike(input: &str) -> String {
    PgDaoHelpers::escape_ilike(input)
}

/// Escape regex metacharacters for callers constructing literal regexes.
pub fn escape_regex(input: &str) -> String {
    input
        .chars()
        .flat_map(|c| {
            if ".*+?^${}()|[]\\".contains(c) {
                vec!['\\', c]
            } else {
                vec![c]
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_key_matching_is_exact_and_conservative() {
        let email_err = DaoError::DuplicateKey {
            constraint: Some("uq_users_email_identity".into()),
            detail: "Key (email_identity)=(victim@corp.example) already exists.".into(),
        };
        assert!(email_err.is_duplicate_key());
        assert_eq!(
            email_err.duplicate_key_constraint(),
            Some("uq_users_email_identity")
        );
        assert!(email_err.is_duplicate_key_on("uq_users_email_identity"));
        assert!(email_err.is_duplicate_key_on("email_identity"));
        assert!(
            !email_err.is_duplicate_key_on("email"),
            "prefix of column name must not falsely match"
        );
        assert!(!email_err.is_duplicate_key_on("username"));

        let compound = DaoError::DuplicateKey {
            constraint: Some("uq_agents_tenant_machine".into()),
            detail: "Key (tenant_id, machine_id)=(t1, m1) already exists.".into(),
        };
        assert!(compound.is_duplicate_key_on("uq_agents_tenant_machine"));
        assert!(compound.is_duplicate_key_on("tenant_id"));
        assert!(compound.is_duplicate_key_on("machine_id"));
        assert!(!compound.is_duplicate_key_on("machine"));

        let unknown = DaoError::DuplicateKey {
            constraint: None,
            detail: "duplicate key violation".into(),
        };
        assert!(!unknown.is_duplicate_key_on("username"));
        assert!(!unknown.is_duplicate_key_on(""));
        assert!(!DaoError::NotFound.is_duplicate_key_on("username"));
    }

    #[test]
    fn escape_ilike_neutralizes_wildcards_and_escape_char() {
        assert_eq!(PgDaoHelpers::escape_ilike("plain"), "plain");
        assert_eq!(PgDaoHelpers::escape_ilike("100%_a\\b"), r"100\%\_a\\b");
        assert_eq!(PgDaoHelpers::ilike_contains("a_b"), r"%a\_b%");
    }

    #[test]
    fn pagination_clamps_limit_and_computes_offset() {
        let p = PaginationParams {
            page: 0,
            per_page: 500,
            before: None,
        };
        assert_eq!(p.clamped_page(), 1);
        assert_eq!(p.clamped_per_page(), 100);
        assert_eq!(p.limit(), 100);
        assert_eq!(p.offset(), 0);

        let p2 = PaginationParams {
            page: 3,
            per_page: 25,
            before: None,
        };
        assert_eq!(p2.limit(), 25);
        assert_eq!(p2.offset(), 50);
        assert_eq!(PgDaoHelpers::total_pages(51, 25), 3);

        // P2-18: extreme page numbers must saturate at i64::MAX, never wrap negative
        let huge = PaginationParams {
            page: u64::MAX,
            per_page: 100,
            before: None,
        };
        assert_eq!(huge.offset(), i64::MAX);

        let boundary = PaginationParams {
            page: (i64::MAX as u64) + 2,
            per_page: 1,
            before: None,
        };
        assert_eq!(boundary.offset(), i64::MAX);
    }

    #[test]
    fn to_jsonb_sanitized_strips_embedded_nul_bytes() {
        let mut v = serde_json::json!({
            "stdout": "hello\0world\0",
            "nested": ["a\0b", {"k\0ey": "v\0al"}],
            "exit_code": 0
        });
        PgDaoHelpers::strip_nul_in_json(&mut v);
        assert_eq!(v["stdout"], "helloworld");
        assert_eq!(v["nested"][0], "ab");
        assert_eq!(v["nested"][1]["key"], "val");
        assert_eq!(v["exit_code"], 0);
    }

    #[test]
    fn map_pg_err_maps_row_not_found() {
        assert!(matches!(
            map_pg_err(sqlx::Error::RowNotFound),
            DaoError::NotFound
        ));
        assert!(!is_retryable_tx_error(&sqlx::Error::RowNotFound));
    }
}
