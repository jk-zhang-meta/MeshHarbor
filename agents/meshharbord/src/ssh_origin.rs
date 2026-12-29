// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! The **originating** side of MeshHarbor SSH — this device asking the server for
//! a session on another one (`mh ssh <device>`).
//!
//! Deliberately separate from [`crate::ssh`], which is the SERVING side. That
//! module only exists in builds with an overlay feature (no overlay ⇒ no
//! address to serve SSH on), but the answer to a request we originated arrives
//! on the plain control WS and must be deliverable in ANY build — so the
//! waiter registry lives here, ungated.
//!
//! Mirrors `exec::expect_response` exactly: register a oneshot under the
//! request id BEFORE sending, hand the receiver to the caller, and let a guard
//! deregister on drop so an abandoned caller cannot leak a slot that a later
//! id could be delivered into.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};

use base64::Engine as _;
use ring::signature::KeyPair as _;
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

/// What the server answered. Either a place to dial or a refusal — never
/// both, and never neither.
#[derive(Debug, Default, Clone)]
pub struct SshGrantAnswer {
    pub address: Option<String>,
    pub port: Option<u16>,
    /// The target's SSH host public key (P6a). `None` = the device reported
    /// none, i.e. it cannot prove itself. NOT "any key is fine".
    pub host_pubkey: Option<String>,
    pub grant_id: Option<String>,
    pub expires_at_ms: Option<u64>,
    pub error: Option<String>,
    /// FR-129 — the target refused on two-factor (its wire spelling).
    pub two_factor: Option<String>,
    /// FR-141 — whether the grant allows persistent resumable SSH PTYs.
    pub resume: bool,
    /// MeshHarbor v7.9.0 — whether both ends & server grant authorize `BulkProtocol::V3`.
    pub bulk_v3_allowed: bool,
    /// MeshHarbor v7.9.0 — server-issued bounded Bulk V3 capability grant (kept daemon-internal;
    /// NEVER forwarded verbatim over LocalAPI).
    pub bulk_v3_grant: Option<meshharbor_remote_control::signaling::BulkV3Grant>,
    /// MeshHarbor v7.20.0 — isolated single-device WebSocket bridge ticket when
    /// `mh ssh <device>` resolved to a received cross-account device share.
    pub shared_bridge: Option<tunnel_core::localapi::LocalSharedSshBridge>,
}

type Pending = HashMap<String, oneshot::Sender<SshGrantAnswer>>;
type SignalingSinks = HashMap<String, (u64, mpsc::Sender<meshharbor_remote_control::ClientMsg>)>;

static PENDING: OnceLock<Mutex<Pending>> = OnceLock::new();
static SIGNALING_SINKS: OnceLock<Mutex<SignalingSinks>> = OnceLock::new();
static NEXT_SINK_GEN: AtomicU64 = AtomicU64::new(1);

/// RAII guard unregistering a tenant's active control-WS outbound sink on disconnect.
pub struct SshOriginSignalingSinkGuard {
    tenant_id: String,
    generation: u64,
}

impl Drop for SshOriginSignalingSinkGuard {
    fn drop(&mut self) {
        if let Some(map) = SIGNALING_SINKS.get() {
            let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
            if g.get(&self.tenant_id)
                .is_some_and(|(gen_id, _)| *gen_id == self.generation)
            {
                g.remove(&self.tenant_id);
            }
        }
    }
}

/// Bind a live control-WS outbound channel for `tenant_id` so the controlling daemon can
/// request server-verified account-level SSH grants (`ClientMsg::SshRequest`) for remote
/// QUIC interactive sessions (`Board A N4`).
pub fn register_signaling_sink(
    tenant_id: &str,
    outbound_tx: mpsc::Sender<meshharbor_remote_control::ClientMsg>,
) -> SshOriginSignalingSinkGuard {
    let generation = NEXT_SINK_GEN.fetch_add(1, Ordering::AcqRel);
    let map = SIGNALING_SINKS.get_or_init(|| Mutex::new(HashMap::new()));
    map.lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(tenant_id.to_owned(), (generation, outbound_tx));
    SshOriginSignalingSinkGuard {
        tenant_id: tenant_id.to_owned(),
        generation,
    }
}

fn current_signaling_sink(
    tenant_id: &str,
) -> Option<mpsc::Sender<meshharbor_remote_control::ClientMsg>> {
    SIGNALING_SINKS
        .get()?
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(tenant_id)
        .map(|(_, tx)| tx.clone())
}

/// Server-verified ephemeral Ed25519 grant obtained via `ClientMsg::SshRequest` ->
/// `ServerMsg::SshResponse` (`Board A N4`).
#[derive(Clone)]
pub struct AcquiredRemoteSessionGrant {
    pub grant_id: String,
    pub pkcs8_der: Zeroizing<Vec<u8>>,
    pub expires_at_ms: u64,
}

/// Encode a 32-byte raw Ed25519 public key into standard OpenSSH `ssh-ed25519 <base64>` form.
pub fn encode_openssh_ed25519_public_key(raw_pub: &[u8]) -> Result<String, String> {
    if raw_pub.len() != 32 {
        return Err(format!(
            "ed25519 public key must be 32 bytes, got {}",
            raw_pub.len()
        ));
    }
    let alg = b"ssh-ed25519";
    let mut blob = Vec::with_capacity(4 + alg.len() + 4 + raw_pub.len());
    blob.extend_from_slice(&(alg.len() as u32).to_be_bytes());
    blob.extend_from_slice(alg);
    blob.extend_from_slice(&(raw_pub.len() as u32).to_be_bytes());
    blob.extend_from_slice(raw_pub);
    Ok(format!(
        "ssh-ed25519 {}",
        base64::engine::general_purpose::STANDARD.encode(&blob)
    ))
}

/// Parse an OpenSSH `ssh-ed25519 <base64> [comment]` public key string into its exact 32-byte
/// raw Ed25519 verifying key. Fails closed on any other key type or trailing/truncated bytes.
pub fn parse_openssh_ed25519_public_key(openssh: &str) -> Result<[u8; 32], String> {
    let mut parts = openssh.split_whitespace();
    let kind = parts
        .next()
        .ok_or_else(|| "empty OpenSSH public key".to_string())?;
    if kind != "ssh-ed25519" {
        return Err(format!("unsupported OpenSSH key type `{kind}`"));
    }
    let b64 = parts
        .next()
        .ok_or_else(|| "missing base64 key blob in OpenSSH public key".to_string())?;
    let blob = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| format!("invalid base64 in OpenSSH public key: {e}"))?;
    if blob.len() < 4 {
        return Err("truncated OpenSSH public key blob".into());
    }
    let alg_len = u32::from_be_bytes(blob[0..4].try_into().unwrap()) as usize;
    if blob.len() < 4 + alg_len + 4 {
        return Err("truncated OpenSSH algorithm header".into());
    }
    if &blob[4..4 + alg_len] != b"ssh-ed25519" {
        return Err("OpenSSH blob algorithm header is not ssh-ed25519".into());
    }
    let key_off = 4 + alg_len;
    let key_len = u32::from_be_bytes(blob[key_off..key_off + 4].try_into().unwrap()) as usize;
    if key_len != 32 || blob.len() != key_off + 4 + 32 {
        return Err("invalid Ed25519 key payload length in OpenSSH blob".into());
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&blob[key_off + 4..key_off + 4 + 32]);
    Ok(raw)
}

/// Request a fresh server-verified account-level SSH grant (`ClientMsg::SshRequest` ->
/// `ServerMsg::SshResponse`) bound to a freshly generated ephemeral Ed25519 keypair (`Board A N4`).
///
/// Fails closed whenever the control-WS signaling connection is offline, the server refuses
/// the request (RBAC/2FA/ACL), or the returned grant does not allow interactive resume.
pub async fn request_remote_session_grant(
    tenant_id: &str,
    target_agent_id: &str,
    session_secs: u64,
) -> Result<AcquiredRemoteSessionGrant, String> {
    let Some(sink) = current_signaling_sink(tenant_id) else {
        return Err(
            "remote_grant_unavailable: control-plane signaling connection is offline".into(),
        );
    };
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| "failed generating ephemeral Ed25519 keypair".to_string())?;
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| "failed loading generated Ed25519 keypair".to_string())?;
    let public_key = encode_openssh_ed25519_public_key(kp.public_key().as_ref())?;

    let request_id = meshharbor_id::ObjectId::new().to_hex();
    let (_guard, rx) = expect_response(&request_id);
    if sink
        .send(meshharbor_remote_control::ClientMsg::SshRequest {
            request_id: request_id.clone(),
            target: target_agent_id.to_string(),
            public_key,
            session_secs,
            two_factor_code: None,
            supports_shared_bridge: false,
        })
        .await
        .is_err()
    {
        return Err(
            "remote_grant_unavailable: control-plane signaling channel closed while requesting grant"
                .into(),
        );
    }

    let answer = match tokio::time::timeout(std::time::Duration::from_secs(15), rx).await {
        Ok(Ok(a)) => a,
        Ok(Err(_)) => {
            return Err("remote_grant_unavailable: signaling waiter dropped".into());
        }
        Err(_) => {
            return Err(format!(
                "remote_grant_timeout: server did not answer SSH grant request for {target_agent_id} within 15s"
            ));
        }
    };
    if let Some(err) = answer.error {
        return Err(format!("remote_grant_denied: {err}"));
    }
    if let Some(tf) = answer.two_factor {
        return Err(format!("remote_grant_two_factor_required: {tf}"));
    }
    if !answer.resume {
        return Err("remote_grant_resume_forbidden: server grant does not authorize persistent session resume".into());
    }
    let grant_id = answer
        .grant_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "remote_grant_missing: server response omitted grant_id".to_string())?;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let expires_at_ms = answer
        .expires_at_ms
        .unwrap_or_else(|| now_ms.saturating_add(60_000));
    if expires_at_ms <= now_ms {
        return Err("remote_grant_expired: server grant arrived already expired".into());
    }
    Ok(AcquiredRemoteSessionGrant {
        grant_id,
        pkcs8_der: Zeroizing::new(pkcs8.as_ref().to_vec()),
        expires_at_ms,
    })
}

fn lock_pending() -> MutexGuard<'static, Pending> {
    PENDING
        .get_or_init(|| Mutex::new(HashMap::new()))
        // A panic while holding this lock would otherwise poison every later
        // SSH request for the life of the process; the map itself is plain
        // data, so recovering is strictly better than propagating.
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Register a waiter for `request_id`. Call this BEFORE sending the request —
/// a fast answer could otherwise arrive with nowhere to go.
pub fn expect_response(request_id: &str) -> (PendingGuard, oneshot::Receiver<SshGrantAnswer>) {
    let (tx, rx) = oneshot::channel();
    lock_pending().insert(request_id.to_string(), tx);
    (
        PendingGuard {
            request_id: request_id.to_string(),
        },
        rx,
    )
}

/// Deliver an answer to whoever is parked on `request_id`. An unknown id means
/// that caller already gave up — dropping is correct, not an error.
pub fn deliver(request_id: &str, answer: SshGrantAnswer) {
    if let Some(tx) = lock_pending().remove(request_id) {
        let _ = tx.send(answer);
    }
}

/// Deregisters its request id on drop, so an abandoned caller can't leak a
/// slot that a later id-reuse would deliver into.
pub struct PendingGuard {
    request_id: String,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        lock_pending().remove(&self.request_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_answer_reaches_the_waiter() {
        let (_g, rx) = expect_response("r1");
        deliver(
            "r1",
            SshGrantAnswer {
                address: Some("100.65.4.30".into()),
                host_pubkey: Some("ssh-ed25519 AAAA".into()),
                ..Default::default()
            },
        );
        let got = rx.await.expect("waiter still registered");
        assert_eq!(got.address.as_deref(), Some("100.65.4.30"));
        assert!(got.host_pubkey.is_some());
    }

    #[tokio::test]
    async fn a_dropped_guard_frees_the_slot() {
        // The failure this prevents: an abandoned request id staying in the
        // map, so a LATER request that happened to reuse it would be answered
        // into a channel nobody reads — and the real caller would hang.
        let (guard, _rx) = expect_response("r2");
        drop(guard);
        assert!(
            lock_pending().get("r2").is_none(),
            "the slot must be gone once its caller has"
        );
        // Delivering to nobody is a no-op, never a panic.
        deliver("r2", SshGrantAnswer::default());
    }

    #[tokio::test]
    async fn two_requests_do_not_cross() {
        let (_g1, rx1) = expect_response("a");
        let (_g2, rx2) = expect_response("b");
        deliver(
            "b",
            SshGrantAnswer {
                grant_id: Some("for-b".into()),
                ..Default::default()
            },
        );
        assert_eq!(rx2.await.unwrap().grant_id.as_deref(), Some("for-b"));
        // `a` is still parked and untouched.
        assert!(lock_pending().contains_key("a"));
        drop(rx1);
    }
}
