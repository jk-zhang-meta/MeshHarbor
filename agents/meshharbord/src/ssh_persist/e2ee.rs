// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Agent-side end-to-end encryption (`P-256 ECDH + HKDF-SHA256 + AES-256-GCM`)
//! with optional `peer_auth` P-256 ECDSA transcript signing (`Board A F16`, `Board B #7`).
//!
//! Matches `crates/localapi/src/session_stream.rs`, `ui/src/components/terminal/sessionE2ee.ts`,
//! and `agents/meshharbor-cli/src/ssh_session/e2ee.rs` byte-for-byte so zero terminal or
//! recording plaintext ever crosses the Control Plane server.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use tunnel_core::localapi::session_stream::{
    CipherDirection, CipherHandshakePayload, RECORDING_E2EE_HANDSHAKE_LABEL,
    RECORDING_E2EE_INFO_PREFIX, RECORDING_E2EE_NONCE_PREFIX, SESSION_E2EE_HANDSHAKE_LABEL,
    SESSION_E2EE_INFO_C2S_PREFIX, SESSION_E2EE_INFO_S2C_PREFIX, SESSION_E2EE_NONCE_C2S_PREFIX,
    SESSION_E2EE_NONCE_S2C_PREFIX, SessionStreamFrame, session_e2ee_mode_byte,
};
use uuid::Uuid;

struct Aes256KeyLen;

impl KeyType for Aes256KeyLen {
    fn len(&self) -> usize {
        32
    }
}

/// Opaque one-shot encrypted recording/search reply returned over the Control Plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedRecordingPayload {
    pub agent_pub_b64: String,
    pub agent_nonce_b64: String,
    pub peer_auth_sig_b64: Option<String>,
    pub ciphertext_b64: String,
}

/// Bidirectional per-stream AES-256-GCM cipher state established directly between
/// a browser/client and this target agent over an opaque server relay.
pub struct SessionStreamE2eeAgent {
    stream_id: Uuid,
    session_id: Uuid,
    mode_byte: u8,
    key_c2s: LessSafeKey,
    key_s2c: LessSafeKey,
    next_s2c_seq: u64,
    last_c2s_seq: u64,
}

impl SessionStreamE2eeAgent {
    /// Complete the agent side of a [`CipherHandshakePayload`] exchange, deriving
    /// direction-separated `key_c2s` and `key_s2c` AES-256-GCM keys via P-256 ECDH +
    /// HKDF-SHA256 and optionally signing the handshake transcript with `device_key`.
    pub fn accept_client_handshake(
        client_hs: &CipherHandshakePayload,
        stream_id: Uuid,
        session_id: Uuid,
        mode: &str,
        device_key: Option<&crate::peer_auth::DeviceKey>,
    ) -> Result<(Self, CipherHandshakePayload), String> {
        if client_hs.role != "client" {
            return Err(format!(
                "unexpected CipherHandshake role {:?} (expected \"client\")",
                client_hs.role
            ));
        }
        let client_pub_bytes = decode_uncompressed_p256_point(&client_hs.pub_key_b64, "client")?;
        let client_nonce = decode_nonce16(&client_hs.nonce_b64, "client")?;
        let mode_byte = session_e2ee_mode_byte(mode);

        let rng = SystemRandom::new();
        let agent_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng)
            .map_err(|_| "failed generating ephemeral agent P-256 keypair".to_string())?;
        let agent_pub = agent_priv
            .compute_public_key()
            .map_err(|_| "failed computing ephemeral agent P-256 public key".to_string())?;
        let agent_pub_bytes = agent_pub.as_ref().to_vec();
        if agent_pub_bytes.len() != 65 || agent_pub_bytes[0] != 0x04 {
            return Err("unexpected agent P-256 public key shape".into());
        }
        let mut agent_nonce = [0u8; 16];
        rng.fill(&mut agent_nonce)
            .map_err(|_| "failed generating 16-byte agent handshake nonce".to_string())?;

        let peer_auth_sig_b64 = device_key.and_then(|dk| {
            let transcript = build_session_handshake_transcript(
                stream_id,
                session_id,
                mode_byte,
                &client_pub_bytes,
                &agent_pub_bytes,
                &client_nonce,
                &agent_nonce,
            );
            dk.sign(&transcript).map(|sig| URL_SAFE_NO_PAD.encode(sig))
        });

        let mut salt_bytes = [0u8; 32];
        salt_bytes[0..16].copy_from_slice(&client_nonce);
        salt_bytes[16..32].copy_from_slice(&agent_nonce);

        let mut binding_suffix = Vec::with_capacity(33);
        binding_suffix.extend_from_slice(stream_id.as_bytes());
        binding_suffix.extend_from_slice(session_id.as_bytes());
        binding_suffix.push(mode_byte);

        let mut info_c2s =
            Vec::with_capacity(SESSION_E2EE_INFO_C2S_PREFIX.len() + binding_suffix.len());
        info_c2s.extend_from_slice(SESSION_E2EE_INFO_C2S_PREFIX);
        info_c2s.extend_from_slice(&binding_suffix);

        let mut info_s2c =
            Vec::with_capacity(SESSION_E2EE_INFO_S2C_PREFIX.len() + binding_suffix.len());
        info_s2c.extend_from_slice(SESSION_E2EE_INFO_S2C_PREFIX);
        info_s2c.extend_from_slice(&binding_suffix);

        let peer_pub = UnparsedPublicKey::new(&ECDH_P256, &client_pub_bytes);
        let (c2s_key_bytes, s2c_key_bytes): ([u8; 32], [u8; 32]) =
            agree_ephemeral(agent_priv, &peer_pub, |shared_secret| {
                let k_c2s = hkdf_expand_32(shared_secret, &salt_bytes, &info_c2s)?;
                let k_s2c = hkdf_expand_32(shared_secret, &salt_bytes, &info_s2c)?;
                Ok::<_, String>((k_c2s, k_s2c))
            })
            .map_err(|_| "P-256 ECDH key agreement failed".to_string())??;

        let key_c2s = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &c2s_key_bytes)
                .map_err(|_| "failed initializing C2S AES-256-GCM key".to_string())?,
        );
        let key_s2c = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &s2c_key_bytes)
                .map_err(|_| "failed initializing S2C AES-256-GCM key".to_string())?,
        );

        let agent_hello = CipherHandshakePayload {
            role: "agent".to_string(),
            pub_key_b64: BASE64_STANDARD.encode(&agent_pub_bytes),
            nonce_b64: BASE64_STANDARD.encode(agent_nonce),
            peer_auth_sig_b64,
        };

        Ok((
            Self {
                stream_id,
                session_id,
                mode_byte,
                key_c2s,
                key_s2c,
                next_s2c_seq: 1,
                last_c2s_seq: 0,
            },
            agent_hello,
        ))
    }

    /// Encrypt one inner [`SessionStreamFrame`] with `key_s2c` and wrap it inside an
    /// outer opaque [`SessionStreamFrameKind::CipherPayload`] frame (`AgentToClient`).
    pub fn encrypt_agent_frame(
        &mut self,
        inner_frame: &SessionStreamFrame,
        account_epoch: u64,
    ) -> Result<SessionStreamFrame, String> {
        let seq = self.next_s2c_seq;
        self.next_s2c_seq = self
            .next_s2c_seq
            .checked_add(1)
            .ok_or_else(|| "S2C cipher sequence number exhausted".to_string())?;

        let mut buf = inner_frame
            .encode()
            .map_err(|e| format!("encode inner frame before E2EE: {e}"))?;
        let nonce_bytes = build_stream_nonce(CipherDirection::AgentToClient, seq);
        let aad_bytes = build_stream_aad(
            self.stream_id,
            self.session_id,
            self.mode_byte,
            CipherDirection::AgentToClient,
            seq,
        );
        self.key_s2c
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(aad_bytes.as_slice()),
                &mut buf,
            )
            .map_err(|_| "S2C AES-256-GCM encryption failed".to_string())?;

        Ok(SessionStreamFrame::cipher_payload(
            account_epoch,
            self.stream_id,
            CipherDirection::AgentToClient,
            seq,
            &buf,
        ))
    }

    /// Decrypt and authenticate one inbound outer `CipherPayload` frame (`ClientToAgent`),
    /// enforcing strict monotonic `seq` anti-replay and decoding the inner [`SessionStreamFrame`].
    pub fn decrypt_client_frame(
        &mut self,
        outer_frame: &SessionStreamFrame,
    ) -> Result<SessionStreamFrame, String> {
        let (dir, seq, ct) = outer_frame
            .decode_cipher_payload()
            .map_err(|e| format!("decode outer CipherPayload: {e}"))?;
        if dir != CipherDirection::ClientToAgent {
            return Err(format!(
                "invalid inbound CipherDirection {dir:?} (expected ClientToAgent)"
            ));
        }
        if seq <= self.last_c2s_seq {
            return Err(format!(
                "replayed or out-of-order inbound CipherPayload seq={seq} (last={})",
                self.last_c2s_seq
            ));
        }

        let nonce_bytes = build_stream_nonce(CipherDirection::ClientToAgent, seq);
        let aad_bytes = build_stream_aad(
            self.stream_id,
            self.session_id,
            self.mode_byte,
            CipherDirection::ClientToAgent,
            seq,
        );
        let mut buf = ct.to_vec();
        let plaintext = self
            .key_c2s
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(aad_bytes.as_slice()),
                &mut buf,
            )
            .map_err(|_| "C2S AES-256-GCM decryption/authentication failed".to_string())?;

        self.last_c2s_seq = seq;

        let inner = SessionStreamFrame::decode(plaintext)
            .map_err(|e| format!("decode decrypted inner SessionStreamFrame: {e}"))?;
        if inner.stream_id != self.stream_id {
            return Err(format!(
                "decrypted inner stream_id {} mismatches outer {}",
                inner.stream_id, self.stream_id
            ));
        }
        Ok(inner)
    }
}

/// Seal a one-shot recording replay / export / search JSON payload directly to a
/// requesting client's ephemeral P-256 public key + 16-byte nonce (`Board A F16`).
pub fn seal_recording_payload_for_client(
    client_pub_b64: &str,
    client_nonce_b64: &str,
    context_utf8: &str,
    plaintext: &[u8],
    device_key: Option<&crate::peer_auth::DeviceKey>,
) -> Result<SealedRecordingPayload, String> {
    let client_pub_bytes = decode_uncompressed_p256_point(client_pub_b64, "client")?;
    let client_nonce = decode_nonce16(client_nonce_b64, "client")?;

    let rng = SystemRandom::new();
    let agent_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng)
        .map_err(|_| "failed generating ephemeral agent P-256 keypair".to_string())?;
    let agent_pub = agent_priv
        .compute_public_key()
        .map_err(|_| "failed computing ephemeral agent P-256 public key".to_string())?;
    let agent_pub_bytes = agent_pub.as_ref().to_vec();
    if agent_pub_bytes.len() != 65 || agent_pub_bytes[0] != 0x04 {
        return Err("unexpected agent P-256 public key shape".into());
    }
    let mut agent_nonce = [0u8; 16];
    rng.fill(&mut agent_nonce)
        .map_err(|_| "failed generating 16-byte agent recording nonce".to_string())?;

    let peer_auth_sig_b64 = device_key.and_then(|dk| {
        let transcript = build_recording_handshake_transcript(
            context_utf8,
            &client_pub_bytes,
            &agent_pub_bytes,
            &client_nonce,
            &agent_nonce,
        );
        dk.sign(&transcript).map(|sig| URL_SAFE_NO_PAD.encode(sig))
    });

    let mut salt_bytes = [0u8; 32];
    salt_bytes[0..16].copy_from_slice(&client_nonce);
    salt_bytes[16..32].copy_from_slice(&agent_nonce);

    let mut info = Vec::with_capacity(RECORDING_E2EE_INFO_PREFIX.len() + context_utf8.len());
    info.extend_from_slice(RECORDING_E2EE_INFO_PREFIX);
    info.extend_from_slice(context_utf8.as_bytes());

    let peer_pub = UnparsedPublicKey::new(&ECDH_P256, &client_pub_bytes);
    let aead_key_bytes: [u8; 32] = agree_ephemeral(agent_priv, &peer_pub, |shared_secret| {
        hkdf_expand_32(shared_secret, &salt_bytes, &info)
    })
    .map_err(|_| "recording E2EE P-256 ECDH key agreement failed".to_string())??;

    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &aead_key_bytes)
            .map_err(|_| "failed initializing recording AES-256-GCM key".to_string())?,
    );
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[0..4].copy_from_slice(&RECORDING_E2EE_NONCE_PREFIX);
    nonce_bytes[4..12].copy_from_slice(&1u64.to_be_bytes());

    let mut buf = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(info.as_slice()),
        &mut buf,
    )
    .map_err(|_| "recording AES-256-GCM encryption failed".to_string())?;

    Ok(SealedRecordingPayload {
        agent_pub_b64: BASE64_STANDARD.encode(&agent_pub_bytes),
        agent_nonce_b64: BASE64_STANDARD.encode(agent_nonce),
        peer_auth_sig_b64,
        ciphertext_b64: BASE64_STANDARD.encode(&buf),
    })
}

fn build_stream_nonce(dir: CipherDirection, seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    let prefix = match dir {
        CipherDirection::ClientToAgent => SESSION_E2EE_NONCE_C2S_PREFIX,
        CipherDirection::AgentToClient => SESSION_E2EE_NONCE_S2C_PREFIX,
    };
    nonce[0..4].copy_from_slice(&prefix);
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

fn build_stream_aad(
    stream_id: Uuid,
    session_id: Uuid,
    mode_byte: u8,
    dir: CipherDirection,
    seq: u64,
) -> [u8; 42] {
    let mut aad = [0u8; 42];
    aad[0..16].copy_from_slice(stream_id.as_bytes());
    aad[16..32].copy_from_slice(session_id.as_bytes());
    aad[32] = mode_byte;
    aad[33] = dir as u8;
    aad[34..42].copy_from_slice(&seq.to_be_bytes());
    aad
}

fn build_session_handshake_transcript(
    stream_id: Uuid,
    session_id: Uuid,
    mode_byte: u8,
    client_pub: &[u8],
    agent_pub: &[u8],
    client_nonce: &[u8; 16],
    agent_nonce: &[u8; 16],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        SESSION_E2EE_HANDSHAKE_LABEL.len() + 16 + 16 + 1 + client_pub.len() + agent_pub.len() + 32,
    );
    out.extend_from_slice(SESSION_E2EE_HANDSHAKE_LABEL);
    out.extend_from_slice(stream_id.as_bytes());
    out.extend_from_slice(session_id.as_bytes());
    out.push(mode_byte);
    out.extend_from_slice(client_pub);
    out.extend_from_slice(agent_pub);
    out.extend_from_slice(client_nonce);
    out.extend_from_slice(agent_nonce);
    out
}

fn build_recording_handshake_transcript(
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

fn hkdf_expand_32(shared_secret: &[u8], salt_bytes: &[u8], info: &[u8]) -> Result<[u8; 32], String> {
    let salt = Salt::new(HKDF_SHA256, salt_bytes);
    let prk = salt.extract(shared_secret);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, Aes256KeyLen)
        .map_err(|_| "HKDF-SHA256 expand failed".to_string())?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| "HKDF-SHA256 key fill failed".to_string())?;
    Ok(out)
}

fn decode_uncompressed_p256_point(b64: &str, label: &str) -> Result<Vec<u8>, String> {
    let bytes = BASE64_STANDARD
        .decode(b64.trim().as_bytes())
        .map_err(|e| format!("decode {label} P-256 public key base64: {e}"))?;
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err(format!(
            "invalid {label} uncompressed P-256 public key (len={})",
            bytes.len()
        ));
    }
    Ok(bytes)
}

fn decode_nonce16(b64: &str, label: &str) -> Result<[u8; 16], String> {
    let bytes = BASE64_STANDARD
        .decode(b64.trim().as_bytes())
        .map_err(|e| format!("decode {label} 16-byte nonce base64: {e}"))?;
    if bytes.len() != 16 {
        return Err(format!(
            "invalid {label} nonce length {} (expected 16)",
            bytes.len()
        ));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
pub(crate) struct TestSessionStreamE2eeClient {
    stream_id: Uuid,
    session_id: Uuid,
    mode_byte: u8,
    c2s_key: LessSafeKey,
    s2c_key: LessSafeKey,
    next_c2s_seq: u64,
}

#[cfg(test)]
pub(crate) struct TestSessionStreamE2eeClientInit {
    priv_key: EphemeralPrivateKey,
    cli_nonce: [u8; 16],
}

#[cfg(test)]
impl TestSessionStreamE2eeClient {
    pub(crate) fn begin_handshake() -> Result<(TestSessionStreamE2eeClientInit, CipherHandshakePayload), String> {
        let rng = SystemRandom::new();
        let priv_key = EphemeralPrivateKey::generate(&ECDH_P256, &rng)
            .map_err(|_| "ephemeral P-256 keygen failed".to_string())?;
        let pub_bytes = priv_key
            .compute_public_key()
            .map_err(|_| "compute public key failed".to_string())?
            .as_ref()
            .to_vec();
        let mut cli_nonce = [0u8; 16];
        rng.fill(&mut cli_nonce)
            .map_err(|_| "nonce fill failed".to_string())?;
        let payload = CipherHandshakePayload {
            role: "client".into(),
            pub_key_b64: BASE64_STANDARD.encode(&pub_bytes),
            nonce_b64: BASE64_STANDARD.encode(cli_nonce),
            peer_auth_sig_b64: None,
        };
        Ok((TestSessionStreamE2eeClientInit { priv_key, cli_nonce }, payload))
    }

    pub(crate) fn complete_handshake(
        init: TestSessionStreamE2eeClientInit,
        agent_hs: &CipherHandshakePayload,
        stream_id: Uuid,
        session_id: Uuid,
        mode: &str,
    ) -> Result<Self, String> {
        let mode_byte = session_e2ee_mode_byte(mode);
        let agent_pub = decode_uncompressed_p256_point(&agent_hs.pub_key_b64, "agent")?;
        let agent_nonce = decode_nonce16(&agent_hs.nonce_b64, "agent")?;
        let mut salt = [0u8; 32];
        salt[0..16].copy_from_slice(&init.cli_nonce);
        salt[16..32].copy_from_slice(&agent_nonce);
        let mut suffix = Vec::with_capacity(33);
        suffix.extend_from_slice(stream_id.as_bytes());
        suffix.extend_from_slice(session_id.as_bytes());
        suffix.push(mode_byte);
        let mut info_c2s = SESSION_E2EE_INFO_C2S_PREFIX.to_vec();
        info_c2s.extend_from_slice(&suffix);
        let mut info_s2c = SESSION_E2EE_INFO_S2C_PREFIX.to_vec();
        info_s2c.extend_from_slice(&suffix);
        let peer_pub = UnparsedPublicKey::new(&ECDH_P256, &agent_pub);
        let (k_c2s, k_s2c) = agree_ephemeral(init.priv_key, &peer_pub, |ss| {
            Ok::<_, String>((
                hkdf_expand_32(ss, &salt, &info_c2s)?,
                hkdf_expand_32(ss, &salt, &info_s2c)?,
            ))
        })
        .map_err(|_| "client ECDH failed".to_string())??;
        let c2s_key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &k_c2s).map_err(|_| "c2s key".to_string())?,
        );
        let s2c_key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &k_s2c).map_err(|_| "s2c key".to_string())?,
        );
        Ok(Self {
            stream_id,
            session_id,
            mode_byte,
            c2s_key,
            s2c_key,
            next_c2s_seq: 1,
        })
    }

    pub(crate) fn encrypt_client_frame(
        &mut self,
        inner: &SessionStreamFrame,
        account_epoch: u64,
    ) -> Result<SessionStreamFrame, String> {
        let seq = self.next_c2s_seq;
        self.next_c2s_seq += 1;
        let mut buf = inner.encode().map_err(|e| e.to_string())?;
        self.c2s_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(build_stream_nonce(CipherDirection::ClientToAgent, seq)),
                Aad::from(
                    build_stream_aad(
                        self.stream_id,
                        self.session_id,
                        self.mode_byte,
                        CipherDirection::ClientToAgent,
                        seq,
                    )
                    .as_slice(),
                ),
                &mut buf,
            )
            .map_err(|_| "encrypt client frame failed".to_string())?;
        Ok(SessionStreamFrame::cipher_payload(
            account_epoch,
            self.stream_id,
            CipherDirection::ClientToAgent,
            seq,
            &buf,
        ))
    }

    pub(crate) fn decrypt_agent_frame(
        &mut self,
        outer: &SessionStreamFrame,
    ) -> Result<SessionStreamFrame, String> {
        let (dir, seq, ct) = outer.decode_cipher_payload().map_err(|e| e.to_string())?;
        let mut buf = ct.to_vec();
        let pt = self
            .s2c_key
            .open_in_place(
                Nonce::assume_unique_for_key(build_stream_nonce(dir, seq)),
                Aad::from(
                    build_stream_aad(self.stream_id, self.session_id, self.mode_byte, dir, seq)
                        .as_slice(),
                ),
                &mut buf,
            )
            .map_err(|_| "decrypt agent frame failed".to_string())?;
        SessionStreamFrame::decode(pt).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_core::localapi::session_stream::SessionStreamFrameKind;

    #[test]
    fn stream_e2ee_bidirectional_roundtrip_and_anti_replay() {
        let stream_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();
        let mode = "attach";
        let mode_byte = session_e2ee_mode_byte(mode);
        let rng = SystemRandom::new();

        // Simulate browser ephemeral keypair.
        let cli_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng).unwrap();
        let cli_pub = cli_priv.compute_public_key().unwrap().as_ref().to_vec();
        let mut cli_nonce = [0u8; 16];
        rng.fill(&mut cli_nonce).unwrap();
        let client_hs = CipherHandshakePayload {
            role: "client".into(),
            pub_key_b64: BASE64_STANDARD.encode(&cli_pub),
            nonce_b64: BASE64_STANDARD.encode(cli_nonce),
            peer_auth_sig_b64: None,
        };

        let (mut agent_e2ee, agent_hs) =
            SessionStreamE2eeAgent::accept_client_handshake(
                &client_hs,
                stream_id,
                session_id,
                mode,
                None,
            )
            .expect("agent handshake");
        assert_eq!(agent_hs.role, "agent");

        // Derive client-side matching keys exactly like WebCrypto `sessionE2ee.ts`.
        let agent_pub = decode_uncompressed_p256_point(&agent_hs.pub_key_b64, "agent").unwrap();
        let agent_nonce = decode_nonce16(&agent_hs.nonce_b64, "agent").unwrap();
        let mut salt = [0u8; 32];
        salt[0..16].copy_from_slice(&cli_nonce);
        salt[16..32].copy_from_slice(&agent_nonce);
        let mut suffix = Vec::new();
        suffix.extend_from_slice(stream_id.as_bytes());
        suffix.extend_from_slice(session_id.as_bytes());
        suffix.push(mode_byte);
        let mut info_c2s = SESSION_E2EE_INFO_C2S_PREFIX.to_vec();
        info_c2s.extend_from_slice(&suffix);
        let mut info_s2c = SESSION_E2EE_INFO_S2C_PREFIX.to_vec();
        info_s2c.extend_from_slice(&suffix);

        let peer_pub = UnparsedPublicKey::new(&ECDH_P256, &agent_pub);
        let (k_c2s_b, k_s2c_b) = agree_ephemeral(cli_priv, &peer_pub, |ss| {
            Ok::<_, String>((
                hkdf_expand_32(ss, &salt, &info_c2s)?,
                hkdf_expand_32(ss, &salt, &info_s2c)?,
            ))
        })
        .unwrap()
        .unwrap();
        let cli_c2s = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &k_c2s_b).unwrap());
        let cli_s2c = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &k_s2c_b).unwrap());

        // Agent -> Client encrypted Output frame.
        let inner_out = SessionStreamFrame::output(1, stream_id, 1, 0, b"secret-terminal-bytes");
        let outer_out = agent_e2ee.encrypt_agent_frame(&inner_out, 1).unwrap();
        assert_eq!(outer_out.kind, SessionStreamFrameKind::CipherPayload);
        assert!(
            !outer_out
                .payload
                .windows(b"secret-terminal-bytes".len())
                .any(|w| w == b"secret-terminal-bytes"),
            "outer ciphertext must never contain plaintext terminal bytes"
        );
        let (dir, seq, ct) = outer_out.decode_cipher_payload().unwrap();
        assert_eq!(dir, CipherDirection::AgentToClient);
        assert_eq!(seq, 1);
        let mut dec_buf = ct.to_vec();
        let pt = cli_s2c
            .open_in_place(
                Nonce::assume_unique_for_key(build_stream_nonce(dir, seq)),
                Aad::from(build_stream_aad(stream_id, session_id, mode_byte, dir, seq).as_slice()),
                &mut dec_buf,
            )
            .unwrap();
        assert_eq!(SessionStreamFrame::decode(pt).unwrap(), inner_out);

        // Client -> Agent encrypted Input frame.
        let inner_in =
            SessionStreamFrame::new(SessionStreamFrameKind::Input, 1, stream_id, 1, b"ls\n".to_vec());
        let mut in_buf = inner_in.encode().unwrap();
        cli_c2s
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(build_stream_nonce(CipherDirection::ClientToAgent, 1)),
                Aad::from(
                    build_stream_aad(
                        stream_id,
                        session_id,
                        mode_byte,
                        CipherDirection::ClientToAgent,
                        1,
                    )
                    .as_slice(),
                ),
                &mut in_buf,
            )
            .unwrap();
        let outer_in =
            SessionStreamFrame::cipher_payload(1, stream_id, CipherDirection::ClientToAgent, 1, &in_buf);
        let decrypted_in = agent_e2ee.decrypt_client_frame(&outer_in).unwrap();
        assert_eq!(decrypted_in, inner_in);

        // Anti-replay: re-sending seq=1 MUST fail closed!
        assert!(agent_e2ee.decrypt_client_frame(&outer_in).is_err());
    }

    #[test]
    fn recording_e2ee_seals_for_client_and_matches_cli_decryptor() {
        let rng = SystemRandom::new();
        let cli_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng).unwrap();
        let cli_pub = cli_priv.compute_public_key().unwrap().as_ref().to_vec();
        let mut cli_nonce = [0u8; 16];
        rng.fill(&mut cli_nonce).unwrap();

        let ctx = "req-1:11111111-2222-4333-8444-555555555555:events";
        let secret_json = br#"{"events":[{"offset_ms":10,"data":"top-secret-output"}]}"#;
        let sealed = seal_recording_payload_for_client(
            &BASE64_STANDARD.encode(&cli_pub),
            &BASE64_STANDARD.encode(cli_nonce),
            ctx,
            secret_json,
            None,
        )
        .expect("seal recording payload");
        assert!(!sealed.ciphertext_b64.contains("top-secret-output"));

        let agent_pub = decode_uncompressed_p256_point(&sealed.agent_pub_b64, "agent").unwrap();
        let agent_nonce = decode_nonce16(&sealed.agent_nonce_b64, "agent").unwrap();
        let mut salt = [0u8; 32];
        salt[0..16].copy_from_slice(&cli_nonce);
        salt[16..32].copy_from_slice(&agent_nonce);
        let mut info = RECORDING_E2EE_INFO_PREFIX.to_vec();
        info.extend_from_slice(ctx.as_bytes());
        let peer_pub = UnparsedPublicKey::new(&ECDH_P256, &agent_pub);
        let key_bytes = agree_ephemeral(cli_priv, &peer_pub, |ss| hkdf_expand_32(ss, &salt, &info))
            .unwrap()
            .unwrap();
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key_bytes).unwrap());
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&RECORDING_E2EE_NONCE_PREFIX);
        nonce[4..12].copy_from_slice(&1u64.to_be_bytes());
        let mut ct = BASE64_STANDARD.decode(&sealed.ciphertext_b64).unwrap();
        let pt = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(info.as_slice()),
                &mut ct,
            )
            .unwrap();
        assert_eq!(pt, secret_json);
    }

    #[test]
    fn webcrypto_hkdf_and_aes_gcm_known_answer_vector_matches_browser_byte_for_byte() {
        let fixed_secret = [0x42u8; 32];
        let mut salt = [0u8; 32];
        salt[0..16].fill(0x11);
        salt[16..32].fill(0x22);
        let mut info = RECORDING_E2EE_INFO_PREFIX.to_vec();
        info.extend_from_slice(b"req-1:sid-1:events");

        let key_bytes = hkdf_expand_32(&fixed_secret, &salt, &info).expect("hkdf expand");
        assert_eq!(
            hex::encode(key_bytes),
            "1aa498e00b1cf6c00a8b5f2395096f556868e316e833fd0144a993f5c523be99"
        );

        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key_bytes).unwrap());
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&RECORDING_E2EE_NONCE_PREFIX);
        nonce[4..12].copy_from_slice(&1u64.to_be_bytes());
        let mut buf = br#"{"ok":true,"msg":"hello-e2ee"}"#.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(info.as_slice()),
            &mut buf,
        )
        .unwrap();
        assert_eq!(
            hex::encode(&buf),
            "6969c7857335b4de3d9dda68a743b4a2ce740e1d9001cbb0a29cdfc77ed924eafe306322cf701b781e1095d2b01d"
        );
    }
}
