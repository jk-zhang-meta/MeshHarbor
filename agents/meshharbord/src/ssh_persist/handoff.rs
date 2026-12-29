// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Zero-credential-on-argv `HandoffTransaction` manager for Native Terminal handoff.
//!
//! Lifecycle contract:
//! 1. `CreateHandoff`: mints a non-authorizing rendezvous UUID `handoff_id`, bound to
//!    `(account_epoch, principal_id, session_key, expected_writer_gen)` with
//!    `prepare_ttl = 30s` and `status_retention_ttl = 300s`.
//! 2. `ClaimHandoffRecipient`: independently authenticated local caller proves
//!    matching `(principal_id, account_epoch)`; atomically transitions
//!    `Pending -> Prepared { recipient_binding_id, recipient_pid }` with strict
//!    single consumption (`409 AlreadyClaimed` on second caller, `410 Expired` after
//!    `prepare_ttl`).
//! 3. `CommitHandoff`: commits on `pty-host` consuming that exact `recipient_binding_id`,
//!    transitioning `Prepared -> Committed { new_writer_gen }`.
//! 4. `QueryHandoffStatus`: retains terminal `Committed | Expired | Aborted` outcomes
//!    for `300s` (`HANDOFF_STATUS_RETENTION_TTL_MS`) so lost commit replies are always
//!    deterministically recoverable without blind writer-authority reclaim.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Mutex;

use meshharbor_node_core::session::{
    HANDOFF_STATUS_RETENTION_TTL_MS, HandoffState, HandoffTransaction, SessionKey, WriterLease,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Hard cap on simultaneously tracked/retained local handoff records.
pub const MAX_TRACKED_HANDOFFS: usize = 1_024;

/// Authenticated local caller identity verified over OS-ACL-protected LocalAPI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalCallerAuth {
    pub principal_id: String,
    pub account_epoch: u64,
}

/// Authoritative result returned by the target `ssh-pty-host` during async handoff commit (`Board A F2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostCommitHandoffOutcome {
    Committed {
        new_writer_gen: u64,
    },
    /// Host parked ownership transfer behind an in-flight OS write; transaction stays
    /// tracked as pending-quiescence (NEVER reported as a terminal failure!) until
    /// reconciled via host query or promotion event.
    PendingQuiescence {
        writer_gen: u64,
        binding_gen: u64,
        blocked_since_ms: u64,
    },
}

/// Typed domain errors for [`HandoffManager`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HandoffError {
    #[error("handoff transaction not found")]
    NotFound,
    #[error("unauthorized handoff caller: {0}")]
    Unauthorized(String),
    #[error("handoff transaction was already claimed")]
    AlreadyClaimed,
    #[error("handoff prepare TTL expired")]
    Expired,
    #[error("invalid handoff state: {0}")]
    InvalidState(String),
    #[error("too many active handoff transactions")]
    CapacityExceeded,
}

#[derive(Debug)]
struct HandoffStore {
    current_principal_id: String,
    current_account_epoch: u64,
    records: HashMap<Uuid, HandoffTransaction>,
    in_flight_commits: HashSet<Uuid>,
    /// Tracks transactions whose commit reached `ssh-pty-host` and is parked in
    /// `QuiescencePending` or awaiting lost-reply reconciliation (`Board A F2`).
    pending_host_commits: HashMap<Uuid, (u64, u64, u64)>,
    /// Retained committed lease details (`(lease, confirmed_input_offset)`) for 300s status recovery.
    committed_leases: HashMap<Uuid, (WriterLease, u64)>,
}

/// Local-daemon owner of transactional native-terminal handoffs.
#[derive(Debug)]
pub struct HandoffManager {
    inner: Mutex<HandoffStore>,
}

impl HandoffManager {
    pub fn new(principal_id: impl Into<String>, account_epoch: u64) -> Self {
        Self {
            inner: Mutex::new(HandoffStore {
                current_principal_id: principal_id.into(),
                current_account_epoch: account_epoch,
                records: HashMap::new(),
                in_flight_commits: HashSet::new(),
                pending_host_commits: HashMap::new(),
                committed_leases: HashMap::new(),
            }),
        }
    }

    /// Current authenticated local `(principal_id, account_epoch)`.
    pub fn current_auth(&self) -> LocalCallerAuth {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        LocalCallerAuth {
            principal_id: guard.current_principal_id.clone(),
            account_epoch: guard.current_account_epoch,
        }
    }

    /// Advance local account epoch (e.g. account switch or logout), immediately
    /// aborting any in-flight `Pending`/`Prepared` handoffs from prior epochs.
    pub fn set_active_account(
        &self,
        principal_id: impl Into<String>,
        account_epoch: u64,
        now_ms: u64,
    ) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let new_principal = principal_id.into();
        let changed = guard.current_account_epoch != account_epoch
            || guard.current_principal_id != new_principal;
        guard.current_principal_id = new_principal;
        guard.current_account_epoch = account_epoch;
        if changed {
            for tx in guard.records.values_mut() {
                if matches!(tx.state, HandoffState::Pending | HandoffState::Prepared { .. })
                    && tx.account_epoch != account_epoch
                {
                    tx.state = HandoffState::Aborted {
                        reason: "account_epoch_changed".to_string(),
                    };
                    tx.status_retention_until_unix_ms = tx
                        .status_retention_until_unix_ms
                        .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                }
            }
        }
    }

    /// Create a fresh `Pending` handoff transaction returning a non-authorizing UUID.
    pub fn create_handoff(
        &self,
        caller: &LocalCallerAuth,
        session_key: SessionKey,
        expected_writer_gen: u64,
        now_ms: u64,
    ) -> Result<HandoffTransaction, HandoffError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_expired_retention(&mut guard.records, now_ms);
        Self::verify_active_caller(&guard, caller)?;
        if guard.records.len() >= MAX_TRACKED_HANDOFFS {
            return Err(HandoffError::CapacityExceeded);
        }
        let tx = HandoffTransaction::new(
            caller.account_epoch,
            caller.principal_id.clone(),
            session_key,
            expected_writer_gen,
            now_ms,
        );
        guard.records.insert(tx.handoff_id, tx.clone());
        Ok(tx)
    }

    /// Single-consumption claim transitioning `Pending -> Prepared { recipient_binding_id, recipient_pid }`.
    pub fn claim_recipient(
        &self,
        handoff_id: Uuid,
        caller: &LocalCallerAuth,
        recipient_pid: u32,
        now_ms: u64,
    ) -> Result<HandoffTransaction, HandoffError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_expired_retention(&mut guard.records, now_ms);
        Self::verify_active_caller(&guard, caller)?;

        let tx = guard
            .records
            .get_mut(&handoff_id)
            .ok_or(HandoffError::NotFound)?;
        Self::verify_tx_ownership(tx, caller)?;

        match &tx.state {
            HandoffState::Pending => {
                if tx.is_prepare_expired(now_ms) {
                    tx.state = HandoffState::Expired;
                    tx.status_retention_until_unix_ms = tx
                        .status_retention_until_unix_ms
                        .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                    return Err(HandoffError::Expired);
                }
                tx.state = HandoffState::Prepared {
                    recipient_binding_id: Uuid::new_v4(),
                    recipient_pid,
                };
                Ok(tx.clone())
            }
            HandoffState::Prepared { .. } | HandoffState::Committed { .. } => {
                Err(HandoffError::AlreadyClaimed)
            }
            HandoffState::Expired => Err(HandoffError::Expired),
            HandoffState::Aborted { reason } => {
                Err(HandoffError::InvalidState(format!("aborted: {reason}")))
            }
        }
    }

    /// Commit a `Prepared` handoff consuming that exact `recipient_binding_id` on `pty-host`.
    ///
    /// `commit_on_host` receives `(session_key, expected_writer_gen, recipient_binding_id)`
    /// and returns the authoritative `new_writer_gen` minted by `pty-host`.
    pub fn commit_handoff<F>(
        &self,
        handoff_id: Uuid,
        caller: &LocalCallerAuth,
        recipient_binding_id: Uuid,
        now_ms: u64,
        commit_on_host: F,
    ) -> Result<HandoffTransaction, HandoffError>
    where
        F: FnOnce(SessionKey, u64, Uuid) -> Result<u64, String>,
    {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_expired_retention(&mut guard.records, now_ms);
        Self::verify_active_caller(&guard, caller)?;

        let tx = guard
            .records
            .get_mut(&handoff_id)
            .ok_or(HandoffError::NotFound)?;
        Self::verify_tx_ownership(tx, caller)?;

        match &tx.state {
            HandoffState::Prepared {
                recipient_binding_id: bound_id,
                ..
            } => {
                if *bound_id != recipient_binding_id {
                    return Err(HandoffError::InvalidState(
                        "recipient_binding_id mismatch".to_string(),
                    ));
                }
                if tx.is_prepare_expired(now_ms) {
                    tx.state = HandoffState::Expired;
                    tx.status_retention_until_unix_ms = tx
                        .status_retention_until_unix_ms
                        .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                    return Err(HandoffError::Expired);
                }
                let new_writer_gen =
                    commit_on_host(tx.session_key, tx.expected_writer_gen, recipient_binding_id)
                        .map_err(HandoffError::InvalidState)?;
                tx.state = HandoffState::Committed { new_writer_gen };
                tx.status_retention_until_unix_ms = tx
                    .status_retention_until_unix_ms
                    .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                Ok(tx.clone())
            }
            HandoffState::Pending => Err(HandoffError::InvalidState(
                "handoff has not been claimed yet".to_string(),
            )),
            HandoffState::Committed { .. } => Err(HandoffError::InvalidState(
                "handoff already committed".to_string(),
            )),
            HandoffState::Expired => Err(HandoffError::Expired),
            HandoffState::Aborted { reason } => {
                Err(HandoffError::InvalidState(format!("aborted: {reason}")))
            }
        }
    }

    /// Async variant of [`Self::commit_handoff`] that validates state under the mutex,
    /// releases the mutex while executing the real IPC commit against `ssh-pty-host`
    /// (`SessionArbiter`), handles BOTH immediate commit AND `QuiescencePending` delayed
    /// promotion cleanly without reporting a bogus failure (`Board A F2`), and re-validates
    /// before finalizing `Committed { new_writer_gen }` with 300s status retention.
    pub async fn commit_handoff_async<F, Fut>(
        &self,
        handoff_id: Uuid,
        caller: &LocalCallerAuth,
        recipient_binding_id: Uuid,
        now_ms: u64,
        commit_on_host: F,
    ) -> Result<(HandoffTransaction, bool), HandoffError>
    where
        F: FnOnce(Uuid, SessionKey, u64, Uuid) -> Fut,
        Fut: Future<Output = Result<HostCommitHandoffOutcome, String>>,
    {
        let (session_key, expected_writer_gen) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            Self::gc_expired_retention(&mut guard.records, now_ms);
            Self::verify_active_caller(&guard, caller)?;
            if guard.in_flight_commits.contains(&handoff_id) {
                return Err(HandoffError::InvalidState(
                    "handoff commit already in flight".to_string(),
                ));
            }
            let already_submitted = guard.pending_host_commits.contains_key(&handoff_id);
            let tx = guard
                .records
                .get_mut(&handoff_id)
                .ok_or(HandoffError::NotFound)?;
            Self::verify_tx_ownership(tx, caller)?;
            match &tx.state {
                HandoffState::Prepared {
                    recipient_binding_id: bound_id,
                    ..
                } => {
                    if *bound_id != recipient_binding_id {
                        return Err(HandoffError::InvalidState(
                            "recipient_binding_id mismatch".to_string(),
                        ));
                    }
                    // Allow retry/reconciliation of an already-submitted host commit even
                    // if the 30s prepare TTL ticked while waiting on OS write quiescence!
                    if !already_submitted && tx.is_prepare_expired(now_ms) {
                        tx.state = HandoffState::Expired;
                        tx.status_retention_until_unix_ms = tx
                            .status_retention_until_unix_ms
                            .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                        return Err(HandoffError::Expired);
                    }
                    let info = (tx.session_key, tx.expected_writer_gen);
                    guard.in_flight_commits.insert(handoff_id);
                    info
                }
                HandoffState::Pending => {
                    return Err(HandoffError::InvalidState(
                        "handoff has not been claimed yet".to_string(),
                    ));
                }
                HandoffState::Committed { .. } => {
                    return Ok((tx.clone(), false));
                }
                HandoffState::Expired => return Err(HandoffError::Expired),
                HandoffState::Aborted { reason } => {
                    return Err(HandoffError::InvalidState(format!("aborted: {reason}")));
                }
            }
        };

        struct InFlightGuard<'a> {
            mgr: &'a HandoffManager,
            id: Uuid,
        }
        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                self.mgr
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .in_flight_commits
                    .remove(&self.id);
            }
        }
        let _in_flight = InFlightGuard {
            mgr: self,
            id: handoff_id,
        };

        let host_res =
            commit_on_host(handoff_id, session_key, expected_writer_gen, recipient_binding_id)
                .await;

        let host_outcome = host_res.map_err(HandoffError::InvalidState)?;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::verify_active_caller(&guard, caller)?;
        let tx = guard
            .records
            .get_mut(&handoff_id)
            .ok_or(HandoffError::NotFound)?;
        Self::verify_tx_ownership(tx, caller)?;
        match (&tx.state, host_outcome) {
            (
                HandoffState::Prepared {
                    recipient_binding_id: bound_id,
                    ..
                },
                HostCommitHandoffOutcome::Committed { new_writer_gen },
            ) if *bound_id == recipient_binding_id => {
                tx.state = HandoffState::Committed { new_writer_gen };
                tx.status_retention_until_unix_ms = tx
                    .status_retention_until_unix_ms
                    .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                let out = tx.clone();
                guard.pending_host_commits.remove(&handoff_id);
                Ok((out, false))
            }
            (
                HandoffState::Prepared {
                    recipient_binding_id: bound_id,
                    ..
                },
                HostCommitHandoffOutcome::PendingQuiescence {
                    writer_gen,
                    binding_gen,
                    blocked_since_ms,
                },
            ) if *bound_id == recipient_binding_id => {
                tx.status_retention_until_unix_ms = tx
                    .status_retention_until_unix_ms
                    .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                let out = tx.clone();
                guard
                    .pending_host_commits
                    .insert(handoff_id, (writer_gen, binding_gen, blocked_since_ms));
                Ok((out, true))
            }
            (HandoffState::Committed { .. }, _) => Ok((tx.clone(), false)),
            (HandoffState::Expired, _) => Err(HandoffError::Expired),
            (HandoffState::Aborted { reason }, _) => {
                Err(HandoffError::InvalidState(format!("aborted: {reason}")))
            }
            _ => Err(HandoffError::InvalidState(
                "handoff state changed concurrently during commit".to_string(),
            )),
        }
    }

    /// Reconcile a `Prepared` or quiescence-pending transaction against the host's
    /// authoritative `handoff_id` outcome (called on status query AND quiescence promotion
    /// events so delayed promotion or lost host replies always resolve cleanly — `Board A F2`).
    pub fn apply_reconciled_host_outcome(
        &self,
        handoff_id: Uuid,
        now_ms: u64,
        committed_writer_gen: Option<u64>,
        rejected_reason: Option<String>,
    ) -> Option<HandoffTransaction> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let tx = guard.records.get_mut(&handoff_id)?;
        if !matches!(tx.state, HandoffState::Prepared { .. }) {
            return Some(tx.clone());
        }
        if let Some(new_writer_gen) = committed_writer_gen {
            tx.state = HandoffState::Committed { new_writer_gen };
            tx.status_retention_until_unix_ms = tx
                .status_retention_until_unix_ms
                .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
            let out = tx.clone();
            guard.pending_host_commits.remove(&handoff_id);
            return Some(out);
        }
        if let Some(reason) = rejected_reason {
            tx.state = HandoffState::Aborted { reason };
            tx.status_retention_until_unix_ms = tx
                .status_retention_until_unix_ms
                .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
            let out = tx.clone();
            guard.pending_host_commits.remove(&handoff_id);
            return Some(out);
        }
        Some(tx.clone())
    }

    /// Whether `handoff_id` is currently waiting on host quiescence promotion.
    pub fn is_quiescence_pending(&self, handoff_id: Uuid) -> Option<(u64, u64, u64)> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending_host_commits
            .get(&handoff_id)
            .copied()
    }

    /// Record the committed [`WriterLease`] + `confirmed_input_offset` for `handoff_id`
    /// so `POST /commit` and `GET /handoff/{id}` return complete authoritative lease metadata.
    pub fn record_committed_lease(
        &self,
        handoff_id: Uuid,
        lease: WriterLease,
        confirmed_input_offset: u64,
    ) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .committed_leases
            .insert(handoff_id, (lease, confirmed_input_offset));
    }

    /// Look up any retained committed [`WriterLease`] + `confirmed_input_offset` for `handoff_id`.
    pub fn committed_lease(&self, handoff_id: Uuid) -> Option<(WriterLease, u64)> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.committed_leases.get(&handoff_id).cloned()
    }

    /// Abort a non-terminal handoff transaction and retain the terminal outcome for `300s`.
    pub fn abort_handoff(
        &self,
        handoff_id: Uuid,
        caller: &LocalCallerAuth,
        reason: impl Into<String>,
        now_ms: u64,
    ) -> Result<HandoffTransaction, HandoffError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_expired_retention(&mut guard.records, now_ms);
        Self::verify_active_caller(&guard, caller)?;

        let tx = guard
            .records
            .get_mut(&handoff_id)
            .ok_or(HandoffError::NotFound)?;
        Self::verify_tx_ownership(tx, caller)?;

        match &tx.state {
            HandoffState::Pending | HandoffState::Prepared { .. } => {
                tx.state = HandoffState::Aborted {
                    reason: reason.into(),
                };
                tx.status_retention_until_unix_ms = tx
                    .status_retention_until_unix_ms
                    .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                Ok(tx.clone())
            }
            HandoffState::Committed { .. } => Err(HandoffError::InvalidState(
                "cannot abort already-committed handoff".to_string(),
            )),
            HandoffState::Expired | HandoffState::Aborted { .. } => Ok(tx.clone()),
        }
    }

    /// Query current or retained terminal handoff status (retained `300s` for lost-reply recovery).
    pub fn query_status(
        &self,
        handoff_id: Uuid,
        caller: &LocalCallerAuth,
        now_ms: u64,
    ) -> Result<HandoffTransaction, HandoffError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_expired_retention(&mut guard.records, now_ms);
        Self::verify_active_caller(&guard, caller)?;

        let is_pending_host_commit = guard.pending_host_commits.contains_key(&handoff_id);
        let tx = guard
            .records
            .get_mut(&handoff_id)
            .ok_or(HandoffError::NotFound)?;
        Self::verify_tx_ownership(tx, caller)?;

        if matches!(tx.state, HandoffState::Pending | HandoffState::Prepared { .. })
            && !is_pending_host_commit
            && tx.is_prepare_expired(now_ms)
        {
            tx.state = HandoffState::Expired;
            tx.status_retention_until_unix_ms = tx
                .status_retention_until_unix_ms
                .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
        }
        Ok(tx.clone())
    }

    fn verify_active_caller(
        store: &HandoffStore,
        caller: &LocalCallerAuth,
    ) -> Result<(), HandoffError> {
        if caller.account_epoch != store.current_account_epoch {
            return Err(HandoffError::Unauthorized(format!(
                "account_epoch mismatch: caller {}, active {}",
                caller.account_epoch, store.current_account_epoch
            )));
        }
        if caller.principal_id != store.current_principal_id {
            return Err(HandoffError::Unauthorized(format!(
                "principal_id mismatch: caller {}",
                caller.principal_id
            )));
        }
        Ok(())
    }

    fn verify_tx_ownership(
        tx: &HandoffTransaction,
        caller: &LocalCallerAuth,
    ) -> Result<(), HandoffError> {
        if tx.account_epoch != caller.account_epoch {
            return Err(HandoffError::Unauthorized(format!(
                "transaction account_epoch {} does not match caller {}",
                tx.account_epoch, caller.account_epoch
            )));
        }
        if tx.principal_id != caller.principal_id {
            return Err(HandoffError::Unauthorized(
                "transaction principal_id mismatch".to_string(),
            ));
        }
        Ok(())
    }

    fn gc_expired_retention(records: &mut HashMap<Uuid, HandoffTransaction>, now_ms: u64) {
        records.retain(|_, tx| tx.is_status_retained(now_ms));
    }
}

pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_id::ObjectId;
    use meshharbor_node_core::session::{
        ControlOutcome, HANDOFF_PREPARE_TTL_MS, SESSION_PROTOCOL_REVISION, SessionControlIntent,
        SessionControlRequest,
    };
    use std::sync::Arc;

    fn sample_key() -> SessionKey {
        SessionKey {
            agent_id: ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        }
    }

    #[test]
    fn single_consumption_race_allows_exactly_one_claimer_and_returns_409_to_second() {
        let mgr = Arc::new(HandoffManager::new("user-alice", 42));
        let auth = LocalCallerAuth {
            principal_id: "user-alice".into(),
            account_epoch: 42,
        };
        let t0 = 1_000_000u64;
        let created = mgr.create_handoff(&auth, sample_key(), 3, t0).unwrap();
        assert_eq!(created.state, HandoffState::Pending);

        // Concurrent claim race from 8 competing callers: strictly 1 succeeds, 7 get AlreadyClaimed.
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for pid in 1000u32..1008 {
            let m = Arc::clone(&mgr);
            let b = Arc::clone(&barrier);
            let a = auth.clone();
            let id = created.handoff_id;
            handles.push(std::thread::spawn(move || {
                b.wait();
                m.claim_recipient(id, &a, pid, t0 + 500)
            }));
        }
        let mut successes = 0usize;
        let mut already_claimed = 0usize;
        for h in handles {
            match h.join().unwrap() {
                Ok(tx) => {
                    assert!(matches!(tx.state, HandoffState::Prepared { .. }));
                    successes += 1;
                }
                Err(HandoffError::AlreadyClaimed) => already_claimed += 1,
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }
        assert_eq!(successes, 1);
        assert_eq!(already_claimed, 7);
    }

    #[test]
    fn rejects_wrong_account_epoch_and_wrong_principal_id() {
        let mgr = HandoffManager::new("user-alice", 10);
        let alice = LocalCallerAuth {
            principal_id: "user-alice".into(),
            account_epoch: 10,
        };
        let wrong_epoch = LocalCallerAuth {
            principal_id: "user-alice".into(),
            account_epoch: 11,
        };
        let wrong_principal = LocalCallerAuth {
            principal_id: "user-bob".into(),
            account_epoch: 10,
        };
        let t0 = 2_000_000u64;
        let tx = mgr.create_handoff(&alice, sample_key(), 1, t0).unwrap();

        assert!(matches!(
            mgr.claim_recipient(tx.handoff_id, &wrong_epoch, 2001, t0 + 100),
            Err(HandoffError::Unauthorized(_))
        ));
        assert!(matches!(
            mgr.claim_recipient(tx.handoff_id, &wrong_principal, 2002, t0 + 100),
            Err(HandoffError::Unauthorized(_))
        ));
        assert!(matches!(
            mgr.query_status(tx.handoff_id, &wrong_principal, t0 + 100),
            Err(HandoffError::Unauthorized(_))
        ));
    }

    #[test]
    fn enforces_prepare_ttl_expiry_and_300s_lost_reply_status_recovery() {
        let mgr = HandoffManager::new("user-alice", 7);
        let auth = LocalCallerAuth {
            principal_id: "user-alice".into(),
            account_epoch: 7,
        };
        let t0 = 5_000_000u64;

        // 1. Prepare TTL (30s) expiry returns Expired (HTTP 410), while status stays retained for 300s!
        let exp_tx = mgr.create_handoff(&auth, sample_key(), 2, t0).unwrap();
        assert_eq!(
            mgr.claim_recipient(exp_tx.handoff_id, &auth, 3001, t0 + HANDOFF_PREPARE_TTL_MS),
            Err(HandoffError::Expired)
        );
        let status_after_200s = mgr
            .query_status(exp_tx.handoff_id, &auth, t0 + 200_000)
            .unwrap();
        assert_eq!(status_after_200s.state, HandoffState::Expired);

        // 2. Full commit integrated with live SessionArbiter + lost-reply recovery 250s later!
        let key = sample_key();
        let mut arbiter = crate::ssh_pty_host::arbiter::SessionArbiter::new(key, 120, 40);
        let caller_id = crate::ssh_pty_host::arbiter::CallerIdentity {
            principal_id: "user-alice".into(),
            device_label: Some("desktop".into()),
        };
        let attach_req = SessionControlRequest {
            protocol_revision: SESSION_PROTOCOL_REVISION,
            request_id: Uuid::new_v4(),
            issued_at_unix_ms: t0,
            expires_at_unix_ms: t0 + 60_000,
            request_digest: [0u8; 32],
            session: key,
            intent: SessionControlIntent::Attach {
                quiesce_wait_ms: 500,
            },
        }
        .with_computed_digest();
        let (out, _) = arbiter.handle_control(&attach_req, caller_id.clone(), t0);
        let initial_gen = match out {
            ControlOutcome::Granted { lease } => lease.writer_gen,
            other => panic!("expected Granted, got {other:?}"),
        };

        let tx = mgr
            .create_handoff(&auth, key, initial_gen, t0 + 1_000)
            .unwrap();
        let prepared = mgr
            .claim_recipient(tx.handoff_id, &auth, 4242, t0 + 2_000)
            .unwrap();
        let bound_id = match prepared.state {
            HandoffState::Prepared {
                recipient_binding_id,
                recipient_pid,
            } => {
                assert_eq!(recipient_pid, 4242);
                recipient_binding_id
            }
            other => panic!("expected Prepared, got {other:?}"),
        };

        // Wrong binding ID rejected before touching arbiter.
        assert!(matches!(
            mgr.commit_handoff(tx.handoff_id, &auth, Uuid::new_v4(), t0 + 3_000, |_, _, _| Ok(99)),
            Err(HandoffError::InvalidState(_))
        ));

        // Exact recipient_binding_id commits on SessionArbiter!
        let committed = mgr
            .commit_handoff(tx.handoff_id, &auth, bound_id, t0 + 3_000, |skey, exp_gen, rbid| {
                arbiter.register_handoff_recipient(
                    rbid,
                    crate::ssh_pty_host::arbiter::CallerIdentity {
                        principal_id: "user-alice".into(),
                        device_label: Some("native-terminal".into()),
                    },
                );
                let handoff_req = SessionControlRequest {
                    protocol_revision: SESSION_PROTOCOL_REVISION,
                    request_id: Uuid::new_v4(),
                    issued_at_unix_ms: t0 + 3_000,
                    expires_at_unix_ms: t0 + 63_000,
                    request_digest: [0u8; 32],
                    session: skey,
                    intent: SessionControlIntent::Handoff {
                        expected_writer_gen: exp_gen,
                        deadline_ms: 3_000,
                        recipient_binding_id: rbid,
                    },
                }
                .with_computed_digest();
                let (ho_out, _) =
                    arbiter.handle_control(&handoff_req, caller_id.clone(), t0 + 3_000);
                let pending_id = match ho_out {
                    ControlOutcome::HandoffPending { handoff_id, .. } => handoff_id,
                    other => return Err(format!("unexpected handoff initiate outcome: {other:?}")),
                };
                let Some((ack_out, _)) =
                    arbiter.acknowledge_handoff(pending_id, exp_gen, t0 + 3_100)
                else {
                    return Err("acknowledge_handoff returned None".into());
                };
                match ack_out {
                    ControlOutcome::HandoffCommitted { lease } => Ok(lease.writer_gen),
                    other => Err(format!("unexpected handoff commit outcome: {other:?}")),
                }
            })
            .unwrap();
        assert_eq!(
            committed.state,
            HandoffState::Committed {
                new_writer_gen: initial_gen + 1
            }
        );

        // Lost-reply recovery: Desktop queries 250s later (well past 30s prepare_ttl, within 300s retention!).
        let recovered = mgr
            .query_status(tx.handoff_id, &auth, t0 + 250_000)
            .unwrap();
        assert_eq!(
            recovered.state,
            HandoffState::Committed {
                new_writer_gen: initial_gen + 1
            }
        );

        // Past 300s status retention TTL -> purged cleanly (404 NotFound).
        assert_eq!(
            mgr.query_status(
                tx.handoff_id,
                &auth,
                t0 + 3_000 + HANDOFF_STATUS_RETENTION_TTL_MS + 1,
            ),
            Err(HandoffError::NotFound)
        );
    }
}
