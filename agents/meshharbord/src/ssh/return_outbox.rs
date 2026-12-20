// SPDX-License-Identifier: MPL-2.0
//! A WS queue can be slower than a work process. Queue one inert marker per
//! grant. Resolve it only after the original writer becomes ready to send.

use meshharbor_remote_control::signaling::ClientMsg;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::mpsc, time::Instant};

pub(super) const HEARTBEAT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct ReturnWorkOutbox {
    tx: mpsc::WeakSender<ClientMsg>,
    // Some(t) is the latest heartbeat. None is a terminal close.
    pending: Arc<Mutex<HashMap<String, Option<Instant>>>>,
}

impl ReturnWorkOutbox {
    #[cfg(test)]
    pub(crate) async fn next(&self, rx: &mut mpsc::Receiver<ClientMsg>) -> Option<ClientMsg> {
        while let Some(marker) = rx.recv().await {
            if let Some(status) = self.dispatch(&marker, std::convert::identity) {
                return Some(status);
            }
        }
        None
    }

    pub(crate) fn new(tx: &mpsc::Sender<ClientMsg>) -> Self {
        Self {
            tx: tx.downgrade(),
            pending: Default::default(),
        }
    }

    #[cfg(feature = "ssh-server")]
    pub(super) fn report(&self, grant_id: &str, active: bool) {
        let Some(tx) = self.tx.upgrade() else {
            return;
        };
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let latest = active.then(Instant::now);
        if let Some(state) = pending.get_mut(grant_id) {
            if state.is_some() {
                *state = latest;
            }
            return;
        }
        // At most the queue capacity plus one marker waiting for WS readiness.
        // If no marker can be queued, there is no old activation for this grant
        // waiting to be sent. A lost close then expires at the server.
        if pending.len() <= tx.max_capacity()
            && tx
                .try_send(ClientMsg::ReturnWork {
                    grant_id: grant_id.to_owned(),
                    active: false,
                })
                .is_ok()
        {
            pending.insert(grant_id.to_owned(), latest);
        }
    }

    /// Only a nonblocking serializer and Sink::start_send may run inside
    /// this callback. A concurrent process exit either supersedes a queued
    /// heartbeat or follows a frame already handed to the socket.
    pub(crate) fn dispatch<T>(
        &self,
        marker: &ClientMsg,
        send: impl FnOnce(ClientMsg) -> T,
    ) -> Option<T> {
        let ClientMsg::ReturnWork {
            grant_id,
            active: false,
        } = marker
        else {
            return None;
        };
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let state = pending.remove(grant_id)?;
        if state.is_some_and(|t| t.elapsed() >= HEARTBEAT) {
            return None;
        }
        Some(send(ClientMsg::ReturnWork {
            grant_id: grant_id.clone(),
            active: state.is_some(),
        }))
    }
}
