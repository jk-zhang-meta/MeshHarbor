// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-102 P9b — `session_feedback`: a person's rating of one remote session
//! (spec §3f, D10), the `remote` module's table.
//!
//! One row per session **per person** — the unique index on
//! `(session_id, user_id)` is the arbiter, so two posts by one person for one
//! session (a double click, two tabs) store one and answer the other
//! `AlreadyRated`, while the controller and each watcher of a session rate it
//! once each: a rating is one person's experience. Rows carry a thumb, reason
//! codes and ids, never text. They expire after 25 months (the retention
//! sweeper on `ts`) and go with the user ([`SessionFeedbackDao::purge_user`]
//! is the one call an account deletion makes for them; no account hard-delete
//! path exists today, so retention is what bounds them for now).

use meshharbor_db::{
    Database,
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::{FeedbackRating, SessionFeedback};

use super::base::{DaoError, DaoResult, map_pg_err};

fn row_to_feedback(row: PgRow) -> DaoResult<SessionFeedback> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let rating_raw: String = row.try_get("rating").map_err(map_pg_err)?;
    let rating = FeedbackRating::parse(&rating_raw)
        .ok_or_else(|| DaoError::InvalidInput(format!("unknown feedback rating: {rating_raw}")))?;

    Ok(SessionFeedback {
        id: Some(id),
        session_id: row.try_get("session_id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        user_id: row.try_get("user_id").map_err(map_pg_err)?,
        agent_id: row.try_get("agent_id").map_err(map_pg_err)?,
        rating,
        reasons: row.try_get("reasons").map_err(map_pg_err)?,
        ts: row.try_get("ts").map_err(map_pg_err)?,
    })
}

pub struct SessionFeedbackDao {
    db: Database,
}

/// What [`SessionFeedbackDao::record`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    Stored(ObjectId),
    /// This person already rated this session; nothing was written.
    AlreadyRated,
}

impl SessionFeedbackDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    /// Insert one rating. A duplicate on `(session_id, user_id)` —
    /// `uq_session_feedback_session_user` — is `AlreadyRated`; a duplicate on
    /// anything else is the error it is.
    pub async fn record(&self, feedback: &SessionFeedback) -> DaoResult<Recorded> {
        let id = feedback.id.unwrap_or_else(ObjectId::new);
        let res = sqlx::query(
            "INSERT INTO session_feedback ( \
                id, session_id, tenant_id, user_id, agent_id, rating, reasons, ts \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(id)
        .bind(feedback.session_id)
        .bind(feedback.tenant_id)
        .bind(feedback.user_id)
        .bind(feedback.agent_id)
        .bind(feedback.rating.as_str())
        .bind(&feedback.reasons)
        .bind(feedback.ts)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err);

        match res {
            Ok(_) => Ok(Recorded::Stored(id)),
            Err(err)
                if err.is_duplicate_key_on("uq_session_feedback_session_user")
                    || (err.is_duplicate_key_on("session_id")
                        && err.is_duplicate_key_on("user_id")) =>
            {
                Ok(Recorded::AlreadyRated)
            }
            Err(err) => Err(err),
        }
    }

    /// One person's rating of one session, when there is one.
    pub async fn find_for_session_and_user(
        &self,
        session_id: ObjectId,
        user_id: ObjectId,
    ) -> DaoResult<Option<SessionFeedback>> {
        let row = sqlx::query(
            "SELECT id, session_id, tenant_id, user_id, agent_id, rating, reasons, ts \
             FROM session_feedback \
             WHERE session_id = $1 AND user_id = $2",
        )
        .bind(session_id)
        .bind(user_id)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        row.map(row_to_feedback).transpose()
    }

    /// Everything one person ever answered, removed — spec principle 7: rows
    /// never outlive their owner. Idempotent.
    pub async fn purge_user(&self, user_id: ObjectId) -> DaoResult<u64> {
        let res = sqlx::query("DELETE FROM session_feedback WHERE user_id = $1")
            .bind(user_id)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        Ok(res.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use meshharbor_id::{ObjectId, now_ms_truncated};
    use meshharbor_remote_control::models::{
        FEEDBACK_REASONS, FeedbackRating, SessionFeedback, SessionFeedbackRequest,
    };

    /// The vocabulary is the whole of what can be stored: a thumb and codes,
    /// deduplicated in vocabulary order; anything else is a code back.
    #[test]
    fn a_request_validates_to_the_vocabulary_and_nothing_else() {
        let ok = SessionFeedbackRequest {
            rating: "down".into(),
            reasons: vec!["other".into(), "lag".into(), "lag".into()],
        };
        assert_eq!(
            ok.validate().unwrap(),
            (
                FeedbackRating::Down,
                vec!["lag".to_string(), "other".to_string()]
            )
        );
        let up = SessionFeedbackRequest {
            rating: "up".into(),
            reasons: vec![],
        };
        assert_eq!(up.validate().unwrap(), (FeedbackRating::Up, vec![]));
        let bad_rating = SessionFeedbackRequest {
            rating: "meh".into(),
            reasons: vec![],
        };
        assert_eq!(bad_rating.validate(), Err("unknown_rating"));
        let bad_reason = SessionFeedbackRequest {
            rating: "down".into(),
            reasons: vec!["the host was slow today".into()],
        };
        assert_eq!(bad_reason.validate(), Err("unknown_reason"));
        let too_many = SessionFeedbackRequest {
            rating: "down".into(),
            reasons: vec!["lag".into(); FEEDBACK_REASONS.len() + 1],
        };
        assert_eq!(too_many.validate(), Err("too_many_reasons"));
        // An eighth key — a comment — fails the parse itself.
        assert!(
            serde_json::from_str::<SessionFeedbackRequest>(
                r#"{"rating":"up","reasons":[],"comment":"my password is hunter2"}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<SessionFeedbackRequest>(r#"{"rating":"up"}"#).is_ok(),
            "reasons default to none"
        );
    }

    /// The stored shape round-trips with the thumb as its wire spelling.
    #[test]
    fn a_row_round_trips() {
        let row = SessionFeedback {
            id: None,
            session_id: ObjectId::new(),
            tenant_id: ObjectId::new(),
            user_id: ObjectId::new(),
            agent_id: ObjectId::new(),
            rating: FeedbackRating::Down,
            reasons: vec!["lag".into()],
            ts: now_ms_truncated(),
        };
        let val = serde_json::to_value(&row).unwrap();
        assert_eq!(val["rating"].as_str().unwrap(), "down");
        assert!(val.get("_id").is_none());
        let back: SessionFeedback = serde_json::from_value(val).unwrap();
        assert_eq!(back, row);
        assert_eq!(SessionFeedback::MIN_SESSION_SECS, 30);
        assert_eq!(SessionFeedback::TTL_SECONDS, 25 * 30 * 86_400);
    }
}
