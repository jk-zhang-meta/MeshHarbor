// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! One-shot P-256 ECDH + HKDF-SHA256 + AES-256-GCM end-to-end encryption
//! client for recording replay events, recording exports, and deep Tier-2
//! recording search replies (Board A F16).
//!
//! Wire & key derivation contract matches `crates/localapi/src/session_stream.rs`
//! and `ui/src/components/terminal/sessionE2ee.ts` byte-for-byte:
//! - `salt = client_nonce(16) || agent_nonce(16)`
//! - `info = RECORDING_E2EE_INFO_PREFIX ("meshharbor-recording-e2ee:") || context_utf8`
//! - `key  = HKDF-SHA256(ikm = ECDH-P256(client_priv, agent_pub), salt, info, 32)`
//! - `nonce = RECORDING_E2EE_NONCE_PREFIX ("REC\0") || 1u64.to_be_bytes()`
//! - `AAD  = info`

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tunnel_core::localapi::session_stream::{
    RECORDING_E2EE_HANDSHAKE_LABEL, RECORDING_E2EE_INFO_PREFIX, RECORDING_E2EE_NONCE_PREFIX,
};
use uuid::Uuid;

struct Aes256KeyLen;

impl KeyType for Aes256KeyLen {
    fn len(&self) -> usize {
        32
    }
}

/// Opaque one-shot encrypted recording/search reply envelope returned by an agent
/// via the Control Plane without exposing plaintext bytes to the coordinating server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingE2eeEnvelope {
    pub agent_pub_b64: String,
    pub agent_nonce_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_auth_sig_b64: Option<String>,
    pub ciphertext_b64: String,
}

/// Ephemeral one-shot P-256 client keypair + 16-byte nonce for recording replay,
/// export, and Tier-2 search requests.
pub struct RecordingE2eeClientKeypair {
    private_key: EphemeralPrivateKey,
    pub_bytes: Vec<u8>,
    pub_key_b64: String,
    nonce_bytes: [u8; 16],
    nonce_b64: String,
}

impl RecordingE2eeClientKeypair {
    /// Generate a fresh ephemeral P-256 keypair and 16-byte random nonce using `ring`.
    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let private_key = EphemeralPrivateKey::generate(&ECDH_P256, &rng)
            .map_err(|_| anyhow!("failed generating ephemeral P-256 keypair"))?;
        let public_key = private_key
            .compute_public_key()
            .map_err(|_| anyhow!("failed computing ephemeral P-256 public key"))?;
        let pub_bytes = public_key.as_ref().to_vec();
        if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
            bail!("unexpected P-256 uncompressed public point length {}", pub_bytes.len());
        }
        let mut nonce_bytes = [0u8; 16];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| anyhow!("failed generating 16-byte recording E2EE client nonce"))?;
        let pub_key_b64 = BASE64_STANDARD.encode(&pub_bytes);
        let nonce_b64 = BASE64_STANDARD.encode(nonce_bytes);
        Ok(Self {
            private_key,
            pub_bytes,
            pub_key_b64,
            nonce_bytes,
            nonce_b64,
        })
    }

    pub fn pub_key_b64(&self) -> &str {
        &self.pub_key_b64
    }

    pub fn nonce_b64(&self) -> &str {
        &self.nonce_b64
    }

    /// Decrypt and authenticate one opaque recording/search envelope locally.
    pub fn open_bytes(
        self,
        envelope: &RecordingE2eeEnvelope,
        context_utf8: &str,
        peer_auth_key: Option<&str>,
    ) -> Result<Vec<u8>> {
        let agent_pub_bytes = decode_uncompressed_p256_point(&envelope.agent_pub_b64, "agent")?;
        let agent_nonce_bytes = decode_nonce16(&envelope.agent_nonce_b64, "agent")?;
        let mut ciphertext = BASE64_STANDARD
            .decode(envelope.ciphertext_b64.trim().as_bytes())
            .context("decoding recording E2EE ciphertext_b64")?;
        if ciphertext.len() < 16 {
            bail!("recording E2EE ciphertext truncated (missing 16-byte AES-GCM tag)");
        }

        if let Some(pk) = peer_auth_key.map(str::trim).filter(|s| !s.is_empty())
            && meshharbor_remote_control::signaling::peer_auth_key_is_well_formed(pk)
        {
            let sig = envelope
                .peer_auth_sig_b64
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("recording E2EE envelope missing required peer-auth signature"))?;
            let transcript = build_recording_handshake_transcript(
                context_utf8,
                &self.pub_bytes,
                &agent_pub_bytes,
                &self.nonce_bytes,
                &agent_nonce_bytes,
            );
            if !meshharbor_remote_control::signaling::peer_auth_verify(pk, &transcript, sig) {
                bail!("recording E2EE peer-auth signature verification failed");
            }
        }

        let info = build_recording_info(context_utf8);
        let peer_pub = UnparsedPublicKey::new(&ECDH_P256, &agent_pub_bytes);
        let client_nonce = self.nonce_bytes;

        let aead_key_bytes: [u8; 32] =
            agree_ephemeral(self.private_key, &peer_pub, |shared_secret| {
                derive_recording_aead_key(shared_secret, &client_nonce, &agent_nonce_bytes, &info)
            })
            .map_err(|_| anyhow!("P-256 ECDH key agreement failed"))??;

        let unbound = UnboundKey::new(&AES_256_GCM, &aead_key_bytes)
            .map_err(|_| anyhow!("failed initializing AES-256-GCM key"))?;
        let key = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key(build_recording_nonce());
        let plaintext = key
            .open_in_place(nonce, Aad::from(info.as_slice()), &mut ciphertext)
            .map_err(|_| anyhow!("recording E2EE AES-256-GCM authentication/decryption failed"))?;
        Ok(plaintext.to_vec())
    }

    /// Decrypt one opaque envelope and deserialize its UTF-8 JSON payload.
    pub fn open_json<T: DeserializeOwned>(
        self,
        envelope: &RecordingE2eeEnvelope,
        context_utf8: &str,
        peer_auth_key: Option<&str>,
    ) -> Result<T> {
        let bytes = self.open_bytes(envelope, context_utf8, peer_auth_key)?;
        serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing decrypted E2EE JSON payload for `{context_utf8}`"))
    }
}

/// Canonical context string for one-shot recording replay events, matching
/// `meshharbord::ssh_persist::e2ee` & `ui/src/api/terminal.ts` byte-for-byte
/// (`{request_id}:{session_id}:events`).
pub fn recording_events_context(request_id: &str, session_id: Uuid) -> String {
    let req = request_id.trim();
    if req.is_empty() {
        format!("{session_id}:events")
    } else {
        format!("{req}:{session_id}:events")
    }
}

/// Canonical context string for one-shot recording export (`cast` or `mhrec`),
/// matching `{request_id}:{session_id}:{format}`.
pub fn recording_export_context(request_id: &str, session_id: Uuid, format: &str) -> String {
    let fmt = format.trim().to_ascii_lowercase();
    let req = request_id.trim();
    if req.is_empty() {
        format!("{session_id}:{fmt}")
    } else {
        format!("{req}:{session_id}:{fmt}")
    }
}

/// Canonical context string for one-shot Tier-2 deep recording search,
/// matching `{request_id}:search` (falling back to `search:{agent_id}` when absent).
pub fn recording_search_context(request_id: &str, agent_id: &str) -> String {
    let req = request_id.trim();
    if req.is_empty() {
        format!("search:{}", agent_id.trim())
    } else {
        format!("{req}:search")
    }
}

/// Build the HKDF `info` and AES-GCM `AAD` bytes:
/// `RECORDING_E2EE_INFO_PREFIX || context_utf8`.
pub fn build_recording_info(context_utf8: &str) -> Vec<u8> {
    let mut info = Vec::with_capacity(RECORDING_E2EE_INFO_PREFIX.len() + context_utf8.len());
    info.extend_from_slice(RECORDING_E2EE_INFO_PREFIX);
    info.extend_from_slice(context_utf8.as_bytes());
    info
}

/// Build the fixed 12-byte one-shot AES-256-GCM nonce: `b"REC\0" || 1u64.to_be_bytes()`.
pub fn build_recording_nonce() -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(&RECORDING_E2EE_NONCE_PREFIX);
    nonce[4..12].copy_from_slice(&1u64.to_be_bytes());
    nonce
}

/// Build the peer-auth handshake transcript for one-shot recording E2EE replies.
pub fn build_recording_handshake_transcript(
    context_utf8: &str,
    client_pub: &[u8],
    agent_pub: &[u8],
    client_nonce: &[u8; 16],
    agent_nonce: &[u8; 16],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        RECORDING_E2EE_HANDSHAKE_LABEL.len()
            + context_utf8.len()
            + client_pub.len()
            + agent_pub.len()
            + 32,
    );
    out.extend_from_slice(RECORDING_E2EE_HANDSHAKE_LABEL);
    out.extend_from_slice(context_utf8.as_bytes());
    out.extend_from_slice(client_pub);
    out.extend_from_slice(agent_pub);
    out.extend_from_slice(client_nonce);
    out.extend_from_slice(agent_nonce);
    out
}

fn derive_recording_aead_key(
    shared_secret: &[u8],
    client_nonce: &[u8; 16],
    agent_nonce: &[u8; 16],
    info: &[u8],
) -> Result<[u8; 32]> {
    let mut salt_bytes = [0u8; 32];
    salt_bytes[0..16].copy_from_slice(client_nonce);
    salt_bytes[16..32].copy_from_slice(agent_nonce);
    let salt = Salt::new(HKDF_SHA256, &salt_bytes);
    let prk = salt.extract(shared_secret);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, Aes256KeyLen)
        .map_err(|_| anyhow!("HKDF-SHA256 expand failed"))?;
    let mut key = [0u8; 32];
    okm.fill(&mut key)
        .map_err(|_| anyhow!("HKDF-SHA256 key material fill failed"))?;
    Ok(key)
}

fn decode_uncompressed_p256_point(b64: &str, label: &str) -> Result<Vec<u8>> {
    let bytes = BASE64_STANDARD
        .decode(b64.trim().as_bytes())
        .with_context(|| format!("decoding {label} P-256 public key base64"))?;
    if bytes.len() != 65 || bytes[0] != 0x04 {
        bail!("invalid {label} uncompressed P-256 public point");
    }
    Ok(bytes)
}

fn decode_nonce16(b64: &str, label: &str) -> Result<[u8; 16]> {
    let bytes = BASE64_STANDARD
        .decode(b64.trim().as_bytes())
        .with_context(|| format!("decoding {label} 16-byte nonce base64"))?;
    if bytes.len() != 16 {
        bail!("invalid {label} nonce length {} (expected 16)", bytes.len());
    }
    let mut arr = [0u8; 16];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

/// Seal a plaintext payload to a requesting client's ephemeral P-256 keypair using
/// the exact one-shot Stage 0 recording E2EE parameters (agent-side counterpart for
/// roundtrip verification and unit tests).
pub fn seal_recording_envelope_for_client(
    client_pub_b64: &str,
    client_nonce_b64: &str,
    context_utf8: &str,
    plaintext: &[u8],
    peer_auth_sig_b64: Option<String>,
) -> Result<RecordingE2eeEnvelope> {
    let client_pub_bytes = decode_uncompressed_p256_point(client_pub_b64, "client")?;
    let client_nonce = decode_nonce16(client_nonce_b64, "client")?;

    let rng = SystemRandom::new();
    let agent_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng)
        .map_err(|_| anyhow!("failed generating ephemeral agent P-256 keypair"))?;
    let agent_pub = agent_priv
        .compute_public_key()
        .map_err(|_| anyhow!("failed computing ephemeral agent P-256 public key"))?;
    let agent_pub_bytes = agent_pub.as_ref().to_vec();
    let mut agent_nonce = [0u8; 16];
    rng.fill(&mut agent_nonce)
        .map_err(|_| anyhow!("failed generating 16-byte agent nonce"))?;

    let info = build_recording_info(context_utf8);
    let peer_pub = UnparsedPublicKey::new(&ECDH_P256, &client_pub_bytes);
    let aead_key_bytes: [u8; 32] = agree_ephemeral(agent_priv, &peer_pub, |shared_secret| {
        derive_recording_aead_key(shared_secret, &client_nonce, &agent_nonce, &info)
    })
    .map_err(|_| anyhow!("agent P-256 ECDH key agreement failed"))??;

    let unbound = UnboundKey::new(&AES_256_GCM, &aead_key_bytes)
        .map_err(|_| anyhow!("failed initializing AES-256-GCM key"))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(build_recording_nonce());
    let mut buf = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(info.as_slice()), &mut buf)
        .map_err(|_| anyhow!("recording E2EE AES-256-GCM encryption failed"))?;

    Ok(RecordingE2eeEnvelope {
        agent_pub_b64: BASE64_STANDARD.encode(&agent_pub_bytes),
        agent_nonce_b64: BASE64_STANDARD.encode(agent_nonce),
        peer_auth_sig_b64,
        ciphertext_b64: BASE64_STANDARD.encode(&buf),
    })
}

/// Extract a [`RecordingE2eeEnvelope`] from a JSON object when present.
pub fn extract_envelope_from_json(val: &serde_json::Value) -> Option<RecordingE2eeEnvelope> {
    let target = val
        .get("e2ee")
        .or_else(|| val.get("encrypted"))
        .filter(|v| v.is_object())
        .unwrap_or(val);
    let agent_pub_b64 = target.get("agent_pub_b64")?.as_str()?.trim().to_string();
    let agent_nonce_b64 = target.get("agent_nonce_b64")?.as_str()?.trim().to_string();
    let ciphertext_b64 = target.get("ciphertext_b64")?.as_str()?.trim().to_string();
    if agent_pub_b64.is_empty() || agent_nonce_b64.is_empty() || ciphertext_b64.is_empty() {
        return None;
    }
    let peer_auth_sig_b64 = target
        .get("peer_auth_sig_b64")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Some(RecordingE2eeEnvelope {
        agent_pub_b64,
        agent_nonce_b64,
        peer_auth_sig_b64,
        ciphertext_b64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    #[test]
    fn recording_e2ee_seal_and_open_roundtrip_with_known_contexts() {
        let sid = Uuid::parse_str("11111111-2222-4333-8444-555555555555").unwrap();
        let contexts = [
            recording_events_context("req-1", sid),
            recording_export_context("req-2", sid, "cast"),
            recording_export_context("req-3", sid, "mhrec"),
            recording_search_context("req-4", "507f1f77bcf86cd799439011"),
        ];

        assert_eq!(
            contexts[0],
            "req-1:11111111-2222-4333-8444-555555555555:events"
        );
        assert_eq!(
            contexts[1],
            "req-2:11111111-2222-4333-8444-555555555555:cast"
        );
        assert_eq!(
            contexts[2],
            "req-3:11111111-2222-4333-8444-555555555555:mhrec"
        );
        assert_eq!(contexts[3], "req-4:search");

        for ctx in &contexts {
            let client = RecordingE2eeClientKeypair::generate().unwrap();
            let payload = serde_json::json!({
                "context": ctx,
                "events": [{"offset_ms": 42, "data": "hello e2ee\n"}],
            });
            let raw = serde_json::to_vec(&payload).unwrap();
            let env = seal_recording_envelope_for_client(
                client.pub_key_b64(),
                client.nonce_b64(),
                ctx,
                &raw,
                None,
            )
            .unwrap();
            assert!(!env.ciphertext_b64.contains("hello e2ee"));

            let opened: serde_json::Value = client.open_json(&env, ctx, None).unwrap();
            assert_eq!(opened, payload);
        }
    }

    #[test]
    fn recording_e2ee_rejects_wrong_context_and_tampered_ciphertext() {
        let sid = Uuid::new_v4();
        let ctx_ok = recording_events_context("req-ok", sid);
        let ctx_wrong = recording_export_context("req-ok", sid, "cast");

        let client1 = RecordingE2eeClientKeypair::generate().unwrap();
        let env = seal_recording_envelope_for_client(
            client1.pub_key_b64(),
            client1.nonce_b64(),
            &ctx_ok,
            br#"{"secret":"payload"}"#,
            None,
        )
        .unwrap();
        assert!(client1.open_bytes(&env, &ctx_wrong, None).is_err());

        let client2 = RecordingE2eeClientKeypair::generate().unwrap();
        let mut tampered = seal_recording_envelope_for_client(
            client2.pub_key_b64(),
            client2.nonce_b64(),
            &ctx_ok,
            br#"{"secret":"payload"}"#,
            None,
        )
        .unwrap();
        let mut ct = BASE64_STANDARD
            .decode(tampered.ciphertext_b64.as_bytes())
            .unwrap();
        ct[0] ^= 0xff;
        tampered.ciphertext_b64 = BASE64_STANDARD.encode(&ct);
        assert!(client2.open_bytes(&tampered, &ctx_ok, None).is_err());
    }

    #[test]
    fn recording_e2ee_verifies_optional_peer_auth_signature() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let signing_key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap();
        let device_pub_b64 = BASE64_STANDARD.encode(signing_key.public_key().as_ref());

        let ctx = "recording:11111111-2222-4333-8444-555555555555:events";
        let client = RecordingE2eeClientKeypair::generate().unwrap();
        let mut env = seal_recording_envelope_for_client(
            client.pub_key_b64(),
            client.nonce_b64(),
            ctx,
            br#"{"events":[]}"#,
            None,
        )
        .unwrap();

        let agent_pub_bytes = BASE64_STANDARD.decode(&env.agent_pub_b64).unwrap();
        let agent_nonce_bytes = decode_nonce16(&env.agent_nonce_b64, "agent").unwrap();
        let transcript = build_recording_handshake_transcript(
            ctx,
            &client.pub_bytes,
            &agent_pub_bytes,
            &client.nonce_bytes,
            &agent_nonce_bytes,
        );
        let sig = signing_key.sign(&rng, &transcript).unwrap();
        env.peer_auth_sig_b64 = Some(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.as_ref()),
        );

        let opened = client
            .open_bytes(&env, ctx, Some(&device_pub_b64))
            .expect("valid peer-auth signature must succeed");
        assert_eq!(opened, br#"{"events":[]}"#);

        // Tampered signature must fail closed.
        let client_bad = RecordingE2eeClientKeypair::generate().unwrap();
        let mut env_bad = seal_recording_envelope_for_client(
            client_bad.pub_key_b64(),
            client_bad.nonce_b64(),
            ctx,
            br#"{"events":[]}"#,
            Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x11u8; 64])),
        )
        .unwrap();
        env_bad.peer_auth_sig_b64 =
            Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x22u8; 64]));
        assert!(
            client_bad
                .open_bytes(&env_bad, ctx, Some(&device_pub_b64))
                .is_err()
        );
    }
}
