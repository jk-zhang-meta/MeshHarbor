// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-19 — org-relay: framing, and the reachability responder.
//!
//! * [`wire`] — Geneve framing and the shape rules (P1a, #816). Re-exported at
//!   this level so call sites read `orgrelay::is_org_relay_shaped(..)`.
//! * [`responder`] — the P1 **bind-only** reachability responder: it answers
//!   probes and forwards nothing. There is no session table and no data path
//!   here; those arrive with P2.

pub mod backbone;
pub mod bind;
pub mod client;
pub mod demotion;
pub(crate) mod discovery;
pub mod hostility;
pub mod member;
pub mod prober;
pub mod responder;
pub mod server;
pub mod session;
mod wire;

pub use wire::*;

/// The default org-relay UDP port.
///
/// **3478, measured rather than chosen.** FR-19's E2E-3 sent Geneve-shaped
/// probes from three fleet clients to a responder on a public host: the
/// corp-managed, symmetric-NAT host the feature exists for reached **3478 and
/// no other port** — 11000 (coturn's relay band) and 41641 (a high port) both
/// failed outright. The reference design's suggested high port would have been
/// unreachable by its own target population.
pub const DEFAULT_RELAY_SERVER_PORT: u16 = 3478;

/// Runtime override set when the control plane pushes `rc:overlay.peer_relay_serve`:
/// `0` = unset (fall back to env / startup config), `1` = `false`, `2` = `true`.
static RUNTIME_RELAY_SERVER_OVERRIDE: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(0);

/// FR-127 — a protected device never serves as a relay, whatever its config, its env or the
/// control plane's `rc:overlay.peer_relay_serve` says. Set once at startup from the config.
static DEVICE_PROTECTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_device_protected(on: bool) {
    DEVICE_PROTECTED.store(on, std::sync::atomic::Ordering::SeqCst);
}

pub fn device_protected() -> bool {
    DEVICE_PROTECTED.load(std::sync::atomic::Ordering::SeqCst)
}

pub fn set_runtime_relay_server_enabled(enabled: Option<bool>) {
    let val = match enabled {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    };
    RUNTIME_RELAY_SERVER_OVERRIDE.store(val, std::sync::atomic::Ordering::SeqCst);
}

/// Is this node offering itself as an org relay?
///
/// **Opt-in**: only `1|true|yes|on` or a live admin push enables it.
pub fn relay_server_enabled() -> bool {
    if device_protected() {
        return false;
    }
    match RUNTIME_RELAY_SERVER_OVERRIDE.load(std::sync::atomic::Ordering::SeqCst) {
        1 => false,
        2 => true,
        _ => crate::env::flag("RELAY_SERVER_ENABLED", false),
    }
}

/// The configured listen port, falling back to [`DEFAULT_RELAY_SERVER_PORT`].
///
/// An unparseable or out-of-range value falls back rather than failing: the
/// config surface already validates and rejects at set time, so a bad value
/// here means someone hand-edited the file, and refusing to listen at all
/// would be a worse answer than listening where the fleet expects.
pub fn relay_server_port() -> u16 {
    crate::env::node_env("RELAY_SERVER_PORT")
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|p| *p != 0)
        .unwrap_or(DEFAULT_RELAY_SERVER_PORT)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The default is a field measurement, so pin it: changing it silently
    /// would strand the only population this feature can serve.
    #[test]
    fn default_port_is_the_measured_one() {
        assert_eq!(DEFAULT_RELAY_SERVER_PORT, 3478);
    }
}
