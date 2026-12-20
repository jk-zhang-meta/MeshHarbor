// SPDX-License-Identifier: AGPL-3.0-only
//! Process-local on purpose. A restart, pod change or loss of the original
//! control connection fails closed. Never persist a work hint or poll token.
use super::{denied, parents::Parent, transport::Permit};
use meshharbor_core::{AgentCtx, ApiError};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_mod_fleet::hub::ControlConnection;
use meshharbor_remote_control::models::ssh_limits;
use meshharbor_remote_control::signaling::ReturnContext;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::{sync::watch, time::Instant};

pub(super) type Fingerprint = [u8; 32];
pub(super) const WINDOW: u64 = 120;
const LIMIT: usize = 512;
pub(super) fn fingerprint(purpose: &[u8], value: &str) -> Fingerprint {
    Sha256::new()
        .chain_update(purpose)
        .chain_update(value)
        .finalize()
        .into()
}

#[derive(Default)]
pub(crate) struct Broker(Mutex<Store>);

#[derive(Default)]
struct Store {
    parents: HashMap<Fingerprint, Entry>,
    requests: HashMap<ObjectId, Request>,
    approvals: HashMap<ObjectId, Quota>,
}

struct Entry {
    work: Arc<Work>,
    open: watch::Sender<Option<Instant>>,
    starts: Quota,
    open_by: Instant,
}

impl Entry {
    fn live(&self, now: Instant, ms: i64) -> bool {
        self.work.parent.until > ms && (*self.open.borrow()).unwrap_or(self.open_by) > now
    }
}

pub(super) struct Work {
    pub parent: Parent,
    open: watch::Receiver<Option<Instant>>,
}
impl Work {
    pub fn active(&self) -> bool {
        self.parent.until > now_ms_truncated().timestamp_millis()
            && self.open.has_changed().is_ok()
            && self.open.borrow().is_some_and(|end| end > Instant::now())
    }

    pub async fn closed(&self) {
        let mut rx = self.open.clone();
        loop {
            let Some(end) = *rx.borrow_and_update() else {
                return;
            };
            if !matches!(tokio::time::timeout_at(end, rx.changed()).await, Ok(Ok(()))) {
                return;
            }
        }
    }
}

pub(crate) struct Registration {
    broker: Arc<Broker>,
    key: Fingerprint,
    pub(crate) connection: ControlConnection,
}
impl Drop for Registration {
    fn drop(&mut self) {
        if let Ok(mut store) = self.broker.lock() {
            store.remove(&self.key);
        }
    }
}

#[derive(Default)]
struct Quota {
    since: Option<Instant>,
    count: usize,
}
impl Quota {
    fn expired(&self) -> bool {
        self.since
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(60))
    }
    fn charge(&mut self, max: usize) -> Result<(), ApiError> {
        if self.expired() {
            self.since = Some(Instant::now());
            self.count = 0;
        }
        if self.count >= max {
            return Err(denied());
        }
        self.count += 1;
        Ok(())
    }
}

struct Request {
    context: Fingerprint,
    code: Fingerprint,
    poll: Fingerprint,
    deadline: Instant,
    pending: Arc<Pending>,
    approval: Option<Arc<Permit>>,
    polls: Quota,
}
pub(super) struct Pending {
    pub id: ObjectId,
    pub work: Arc<Work>,
    pub public_key: String,
    pub session_secs: u64,
}

#[derive(serde::Serialize)]
pub(super) struct Started {
    pub request_id: String,
    pub code: String,
    pub poll_token: String,
    pub expires_in_secs: u64,
}
impl Store {
    fn remove(&mut self, key: &Fingerprint) {
        self.parents.remove(key);
        self.requests.retain(|_, r| &r.context != key);
    }
    fn prune(&mut self) {
        let now = Instant::now();
        let ms = now_ms_truncated().timestamp_millis();
        self.parents.retain(|_, entry| entry.live(now, ms));
        self.requests
            .retain(|_, r| r.deadline > Instant::now() && r.pending.work.active());
        self.approvals.retain(|_, v| !v.expired());
    }
}

impl Broker {
    fn lock(&self) -> Result<MutexGuard<'_, Store>, ApiError> {
        self.0.lock().map_err(|_| denied())
    }

    pub(super) fn register(
        self: &Arc<Self>,
        parent: Parent,
    ) -> Option<(ReturnContext, Registration)> {
        let raw = hex::encode(rand::random::<[u8; 32]>());
        let key = fingerprint(b"context", &raw);
        let mut s = self.lock().ok()?;
        s.prune();
        if parent.until <= now_ms_truncated().timestamp_millis()
            || s.parents.len() >= LIMIT
            || s.parents.contains_key(&key)
        {
            return None;
        }
        let connection = parent.connection.clone();
        let (open, rx) = watch::channel(None);
        s.parents.insert(
            key,
            Entry {
                work: Arc::new(Work { parent, open: rx }),
                open,
                starts: Quota::default(),
                open_by: Instant::now() + Duration::from_secs(ssh_limits::GRANT_TTL_SECS),
            },
        );
        Some((
            ReturnContext(raw),
            Registration {
                broker: self.clone(),
                key,
                connection,
            },
        ))
    }

    pub(crate) fn disconnect(&self, ctx: &AgentCtx) {
        if let Ok(mut s) = self.lock() {
            s.parents
                .retain(|_, e| !e.work.parent.connection.matches(ctx));
            s.prune();
        }
    }

    // Only the authenticated target socket may open or close the *existing*
    // grant. Activity cannot mint a context, resurrect it, or change its user.
    pub(crate) fn activity(&self, ctx: &AgentCtx, grant: &str, active: bool) {
        let Ok(mut s) = self.lock() else {
            return;
        };
        let Some((&key, entry)) = s.parents.iter().find(|(_, e)| {
            let p = &e.work.parent;
            p.grant == grant && p.connection.matches(ctx)
        }) else {
            return;
        };
        let now = Instant::now();
        if active && entry.live(now, now_ms_truncated().timestamp_millis()) {
            entry.open.send_replace(Some(now + Duration::from_secs(6)));
        } else {
            s.remove(&key);
        }
    }

    pub(super) async fn candidate(&self, context: &Fingerprint) -> Result<Arc<Work>, ApiError> {
        let work = {
            let mut s = self.lock()?;
            let e = s
                .parents
                .get_mut(context)
                .filter(|e| e.live(Instant::now(), now_ms_truncated().timestamp_millis()))
                .ok_or_else(denied)?;
            e.starts.charge(6)?;
            e.work.clone()
        };
        // An exec can start its first command before the first work report
        // arrives. Only a previously issued, unopened context may wait.
        let mut rx = work.open.clone();
        if rx.borrow().is_none() {
            let _ =
                tokio::time::timeout(Duration::from_secs(2), rx.wait_for(Option::is_some)).await;
        }
        work.active().then_some(work).ok_or_else(denied)
    }

    pub(super) fn start(
        &self,
        key: Fingerprint,
        work: Arc<Work>,
        public_key: String,
        session_secs: u64,
    ) -> Result<Started, ApiError> {
        let mut s = self.lock()?;
        s.prune();
        if s.requests.len() >= LIMIT
            || !work.active()
            || !s
                .parents
                .get(&key)
                .is_some_and(|e| Arc::ptr_eq(&work, &e.work))
            || s.requests.values().filter(|e| e.context == key).count() >= 4
        {
            return Err(denied());
        }
        let code = hex::encode_upper(rand::random::<[u8; 6]>());
        let poll = hex::encode(rand::random::<[u8; 32]>());
        let id = ObjectId::new();
        let hash = fingerprint(b"code", &code);
        if s.requests.contains_key(&id) || s.requests.values().any(|r| r.code == hash) {
            return Err(denied());
        }
        let pending = Arc::new(Pending {
            id,
            work,
            public_key,
            session_secs,
        });
        s.requests.insert(
            id,
            Request {
                context: key,
                code: hash,
                poll: fingerprint(b"poll", &poll),
                deadline: Instant::now() + Duration::from_secs(WINDOW),
                pending,
                approval: None,
                polls: Quota::default(),
            },
        );
        Ok(Started {
            request_id: id.to_hex(),
            code,
            poll_token: format!("mhpol_{poll}"),
            expires_in_secs: WINDOW,
        })
    }

    pub(super) fn pending(&self, actor: ObjectId, code: &str) -> Result<Arc<Pending>, ApiError> {
        let mut s = self.lock()?;
        s.prune();
        if s.approvals.len() >= LIMIT && !s.approvals.contains_key(&actor) {
            return Err(denied());
        }
        s.approvals.entry(actor).or_default().charge(12)?;
        let hash = fingerprint(b"code", code);
        s.requests
            .values()
            .find(|r| {
                r.code == hash && r.approval.is_none() && r.pending.work.parent.actor == actor
            })
            .map(|r| r.pending.clone())
            .ok_or_else(denied)
    }

    pub(super) fn approve(
        &self,
        pending: &Arc<Pending>,
        approval: Arc<Permit>,
    ) -> Result<(), ApiError> {
        let mut s = self.lock()?;
        s.prune();
        let r = s
            .requests
            .get_mut(&pending.id)
            .filter(|r| Arc::ptr_eq(&r.pending, pending) && r.approval.is_none())
            .ok_or_else(denied)?;
        r.approval = Some(approval);
        Ok(())
    }

    pub(super) fn poll(
        &self,
        id: ObjectId,
        token: &Fingerprint,
    ) -> Result<Option<Arc<Permit>>, ApiError> {
        let mut s = self.lock()?;
        s.prune();
        let r = s
            .requests
            .get_mut(&id)
            .filter(|r| &r.poll == token)
            .ok_or_else(denied)?;
        r.polls.charge(45)?;
        Ok(r.approval.clone())
    }

    // Compare and remove under the same lock, after all async checks.
    pub(super) fn consume(&self, id: ObjectId, approval: &Arc<Permit>) -> Result<(), ApiError> {
        let mut s = self.lock()?;
        s.prune();
        if !s
            .requests
            .get(&id)
            .and_then(|r| r.approval.as_ref())
            .is_some_and(|a| Arc::ptr_eq(a, approval))
        {
            return Err(denied());
        }
        s.requests.remove(&id);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
