// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Bounded idle connection pool for LocalAPI polling and read commands.
//!
//! Keeps at most [`MAX_IDLE_CLIENTS`] persistent `meshharbor_localapi::Client`
//! connections ready for reuse across background tray watchers, consent
//! polling, companion heartbeats, and read-only UI commands so idle operation
//! opens ~0 fresh OS pipes/sockets per minute instead of ~158/min, without
//! serializing concurrent RPCs or risking half-framed connections on timeout.

use std::future::Future;
use std::pin::Pin;
use std::sync::{LazyLock, Mutex};

use meshharbor_localapi as localapi;

const MAX_IDLE_CLIENTS: usize = 2;

static IDLE_CLIENTS: LazyLock<Mutex<Vec<localapi::Client>>> =
    LazyLock::new(|| Mutex::new(Vec::with_capacity(MAX_IDLE_CLIENTS)));

fn pop_idle() -> Option<localapi::Client> {
    IDLE_CLIENTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .pop()
}

fn push_idle(client: localapi::Client) {
    let mut guard = IDLE_CLIENTS.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() < MAX_IDLE_CLIENTS {
        guard.push(client);
    }
}

/// Drop all cached idle LocalAPI connections (called after daemon restart,
/// auth/service lifecycle transitions, or transport disconnect).
pub(crate) fn clear() {
    IDLE_CLIENTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

/// Returns `true` when `err` indicates a broken/closed IPC transport rather
/// than a valid framed daemon `Response::Error` (`ErrorKind::Other`).
pub(crate) fn is_transport_error(err: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    if matches!(
        err.kind(),
        ErrorKind::UnexpectedEof
            | ErrorKind::BrokenPipe
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::NotConnected
            | ErrorKind::WriteZero
            | ErrorKind::TimedOut
    ) {
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(109 | 232 | 233)) {
        // ERROR_BROKEN_PIPE (109), ERROR_NO_DATA (232), ERROR_PIPE_NOT_CONNECTED (233)
        return true;
    }
    false
}

/// Collapse non-transport daemon errors (e.g. unknown verb on older daemon or
/// feature refused) into `Ok(None)` while propagating broken-pipe transport
/// errors so [`with_client`] can discard and redial the connection.
pub(crate) fn opt_non_transport<T>(res: std::io::Result<T>) -> std::io::Result<Option<T>> {
    match res {
        Ok(v) => Ok(Some(v)),
        Err(e) if is_transport_error(&e) => Err(e),
        Err(_) => Ok(None),
    }
}

/// Run an async LocalAPI exchange using a pooled persistent connection.
///
/// If a previously idle connection fails with a transport error (e.g. daemon
/// restarted while idle), the pool is cleared and `op` is retried once on a
/// freshly dialed connection. If the caller drops/cancels the returned future
/// mid-exchange (such as on timeout), the checked-out client is dropped rather
/// than returned to the pool so framing can never desynchronize.
pub(crate) async fn with_client<T, F>(mut op: F) -> std::io::Result<T>
where
    F: for<'a> FnMut(
        &'a mut localapi::Client,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<T>> + Send + 'a>>,
{
    if let Some(mut client) = pop_idle() {
        match op(&mut client).await {
            Ok(val) => {
                push_idle(client);
                return Ok(val);
            }
            Err(err) if !is_transport_error(&err) => {
                // Daemon returned a framed Response::Error; stream stays synced.
                push_idle(client);
                return Err(err);
            }
            Err(_) => {
                // Cached connection went stale (daemon restart/shutdown); redial once.
                clear();
            }
        }
    }

    let mut fresh = localapi::connect().await?;
    let res = op(&mut fresh).await;
    match &res {
        Ok(_) => push_idle(fresh),
        Err(err) if !is_transport_error(err) => push_idle(fresh),
        Err(_) => {}
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    #[test]
    fn classifies_transport_vs_framed_daemon_errors() {
        assert!(is_transport_error(&std::io::Error::new(
            ErrorKind::UnexpectedEof,
            "eof"
        )));
        assert!(is_transport_error(&std::io::Error::new(
            ErrorKind::BrokenPipe,
            "broken"
        )));
        assert!(is_transport_error(&std::io::Error::new(
            ErrorKind::ConnectionReset,
            "reset"
        )));
        assert!(!is_transport_error(&std::io::Error::other(
            "unknown variant"
        )));
        assert!(!is_transport_error(&std::io::Error::new(
            ErrorKind::PermissionDenied,
            "refused"
        )));
    }

    #[test]
    fn opt_non_transport_propagates_broken_pipe_and_swallows_daemon_errors() {
        assert_eq!(opt_non_transport(Ok(42)).unwrap(), Some(42));
        assert_eq!(
            opt_non_transport::<i32>(Err(std::io::Error::other("unsupported"))).unwrap(),
            None
        );
        assert!(
            opt_non_transport::<i32>(Err(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "closed"
            )))
            .is_err()
        );
    }
}
