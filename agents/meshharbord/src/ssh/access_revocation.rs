// SPDX-License-Identifier: MPL-2.0
//! A device access change stops all existing SSH activity. The change may
//! itself publish a new grant. Only a newly prepared, explicitly named shared
//! stream whose every forward is reauthorized can use the new policy. A
//! session or principal revocation, or any other organization stop, still wins.
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
    time::Instant,
};

/// Process-local identity created on receipt of an authenticated policy refresh.
/// It is never sent over the wire or accepted from an SSH client.
pub(crate) struct SharedRefresh(Arc<()>);

struct Stop {
    until: Instant,
    explicit_until: Option<Instant>,
    refresh: Option<SharedRefresh>,
}

static STOPS: LazyLock<Mutex<HashMap<String, Stop>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

pub(super) fn record(org: &str, until: Instant, access_changed: bool) {
    let mut stops = STOPS.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    stops.retain(|_, stop| stop.until > now);
    let stop = stops.entry(org.to_owned()).or_insert(Stop {
        until,
        explicit_until: None,
        refresh: None,
    });
    stop.until = stop.until.max(until);
    if access_changed {
        // A subsequent refresh must never shorten a concurrent administrative stop.
        stop.refresh = Some(SharedRefresh(Arc::new(())));
    } else {
        stop.explicit_until = Some(stop.explicit_until.map_or(until, |old| old.max(until)));
        stop.refresh = None;
    }
}

/// Called once at setup, before the agent sends its prepared acknowledgement.
/// A connection begun before or during an explicit stop cannot cross the stop.
pub(crate) fn at_setup(org: &str) -> Option<SharedRefresh> {
    let stops = STOPS.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    let stop = stops.get(org)?;
    if stop.until <= now || stop.explicit_until.is_some_and(|end| end > now) {
        return None;
    }
    Some(SharedRefresh(stop.refresh.as_ref()?.0.clone()))
}

/// Compare at the existing atomic live-registration check. An in-flight setup
/// from a previous policy cannot be refreshed by a later policy change.
pub(super) fn revoked(org: &str, prepared: Option<&SharedRefresh>) -> bool {
    let mut stops = STOPS.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    stops.retain(|_, stop| stop.until > now);
    let Some(stop) = stops.get(org) else {
        return false;
    };
    if stop.explicit_until.is_some_and(|end| end > now) {
        return true;
    }
    !matches!((&stop.refresh, prepared), (Some(active), Some(captured)) if Arc::ptr_eq(&active.0, &captured.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_does_not_reopen_old_or_unscoped_sessions() {
        let org = "scope-refresh-generation";
        let end = Instant::now() + super::super::revoked_tombstone_ttl();
        let old = at_setup(org);
        assert!(!revoked(org, None));
        record(org, end, true);
        assert!(revoked(org, old.as_ref()));
        assert!(revoked(org, None));
        let first = at_setup(org).unwrap();
        assert!(!revoked(org, Some(&first)));
        record(org, end, true);
        assert!(revoked(org, Some(&first)));
        let second = at_setup(org).unwrap();
        assert!(!revoked(org, Some(&second)));
        record(org, end, false);
        assert!(revoked(org, Some(&second)));
        record(org, end, true);
        assert!(at_setup(org).is_none());
        assert!(revoked(org, None));
    }

    #[test]
    fn only_a_matching_policy_refresh_can_release_a_new_named_stream() {
        let org = "scope-refresh-named";
        let revoke = |scope, principal, session, reason| {
            super::super::revoke_classic_sessions(org, scope, principal, session, reason)
        };
        revoke("org", None, None, Some("agent_access_changed"));
        let prepared = at_setup(org).unwrap();
        let blocked = |id, p| {
            super::super::revoked_at_registration(org, Some(id), p, "fixture", Some(&prepared))
        };
        assert!(!blocked("fresh", "recipient"));
        assert!(super::super::is_grant_or_principal_revoked(
            org,
            Some("plain"),
            "recipient",
            "fixture"
        ));
        revoke("session", None, Some("fresh"), None);
        assert!(blocked("fresh", "recipient"));
        assert!(!blocked("other", "recipient"));
        revoke("principal", Some("recipient"), None, None);
        assert!(blocked("other", "recipient"));
        assert!(!blocked("other", "another"));
        revoke("org", None, None, Some("org_ssh_disabled"));
        assert!(blocked("other", "another"));
        assert!(at_setup(org).is_none());
        revoke("org", None, None, Some("agent_access_changed"));
        assert!(at_setup(org).is_none());
    }
}
