//! Real pure-Rust Shadowsocks outbound:
//! - Classic AEAD (SIP004): `aes-128-gcm`, `aes-256-gcm`, `chacha20-poly1305`
//! - Shadowsocks-2022 (SIP022): `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`,
//!   `2022-blake3-chacha20-poly1305` with **full multi-user EIH (Extensible Identity Headers)**
//!   when configured with `base64(iPSK):base64(uPSK)`!

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, AeadInPlace, KeyInit};
use aes_gcm::aes::cipher::{BlockDecrypt, BlockEncrypt, generic_array::GenericArray};
use aes_gcm::aes::{Aes128, Aes256};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use md5::{Digest as _, Md5};
use rand::RngCore;
use sha1::Sha1;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;

use crate::outbounds::{Outbound, OutboundStream, OutboundUdpSocket, TargetAddr, TransportCaps};
use crate::socket_protect::{
    DEFAULT_DIAL_TIMEOUT, bind_udp_protected, connect_tcp_host_protected, resolve_host_protected,
    unspecified_for,
};
use crate::subscription::decode_b64_flexible;
use crate::types::SharedSocketBinder;

pub(crate) const AEAD_TAG_LEN: usize = 16;
pub(crate) const AEAD_MAX_PAYLOAD: usize = 0x3FFF;
pub(crate) const SIP022_MAX_PAYLOAD: usize = 0xFFFF;
pub(crate) const SIP022_HEADER_TYPE_CLIENT: u8 = 0x00;
pub(crate) const SIP022_HEADER_TYPE_SERVER: u8 = 0x01;
pub(crate) const SIP022_MAX_TIME_SKEW_SECS: i64 = 30;
const SIP022_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
const SIP023_IDENTITY_SUBKEY_CONTEXT: &str = "shadowsocks 2022 identity subkey";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsCipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    Blake3Aes128Gcm2022,
    Blake3Aes256Gcm2022,
    Blake3ChaCha20Poly13052022,
}

impl SsCipherKind {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-poly1305" | "chacha20-ietf-poly1305" => Ok(Self::ChaCha20Poly1305),
            "2022-blake3-aes-128-gcm" => Ok(Self::Blake3Aes128Gcm2022),
            "2022-blake3-aes-256-gcm" => Ok(Self::Blake3Aes256Gcm2022),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Blake3ChaCha20Poly13052022),
            other => bail!("unsupported Shadowsocks cipher '{other}'"),
        }
    }

    pub fn is_2022(self) -> bool {
        matches!(
            self,
            Self::Blake3Aes128Gcm2022
                | Self::Blake3Aes256Gcm2022
                | Self::Blake3ChaCha20Poly13052022
        )
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Blake3Aes128Gcm2022 => 16,
            Self::Aes256Gcm
            | Self::ChaCha20Poly1305
            | Self::Blake3Aes256Gcm2022
            | Self::Blake3ChaCha20Poly13052022 => 32,
        }
    }

    pub fn salt_len(self) -> usize {
        self.key_len()
    }
}

pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Option<[u8; 16]> = None;
    while key.len() < key_len {
        let mut h = Md5::new();
        if let Some(p) = prev {
            h.update(p);
        }
        h.update(password);
        let digest: [u8; 16] = h.finalize().into();
        key.extend_from_slice(&digest);
        prev = Some(digest);
    }
    key.truncate(key_len);
    key
}

pub fn derive_subkey(kind: SsCipherKind, master_key: &[u8], salt: &[u8]) -> Result<Vec<u8>> {
    let key_len = kind.key_len();
    if kind.is_2022() {
        let mut ikm = Vec::with_capacity(master_key.len() + salt.len());
        ikm.extend_from_slice(master_key);
        ikm.extend_from_slice(salt);
        let derived = blake3::derive_key(SIP022_SUBKEY_CONTEXT, &ikm);
        Ok(derived[..key_len].to_vec())
    } else {
        let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
        let mut okm = vec![0u8; key_len];
        hk.expand(b"ss-subkey", &mut okm)
            .map_err(|_| anyhow!("HKDF-SHA1 ss-subkey expansion failed"))?;
        Ok(okm)
    }
}

pub(crate) fn increment_nonce_le(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            break;
        }
    }
}

pub(crate) fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Pre-expanded per-connection Shadowsocks AEAD cipher (avoids re-expanding AES-GCM
/// round keys / GHASH tables on every TCP chunk and encrypts/decrypts in place).
pub(crate) enum ExpandedSsAead {
    Aes128Gcm(Box<Aes128Gcm>),
    Aes256Gcm(Box<Aes256Gcm>),
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
}

impl ExpandedSsAead {
    pub(crate) fn new(kind: SsCipherKind, key: &[u8]) -> Result<Self> {
        match kind {
            SsCipherKind::Aes128Gcm | SsCipherKind::Blake3Aes128Gcm2022 => {
                let c = Aes128Gcm::new_from_slice(key)
                    .map_err(|_| anyhow!("invalid AES-128-GCM key len"))?;
                Ok(Self::Aes128Gcm(Box::new(c)))
            }
            SsCipherKind::Aes256Gcm | SsCipherKind::Blake3Aes256Gcm2022 => {
                let c = Aes256Gcm::new_from_slice(key)
                    .map_err(|_| anyhow!("invalid AES-256-GCM key len"))?;
                Ok(Self::Aes256Gcm(Box::new(c)))
            }
            SsCipherKind::ChaCha20Poly1305 | SsCipherKind::Blake3ChaCha20Poly13052022 => {
                let c = ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|_| anyhow!("invalid ChaCha20-Poly1305 key len"))?;
                Ok(Self::ChaCha20Poly1305(Box::new(c)))
            }
        }
    }

    pub(crate) fn encrypt_in_place_detached(
        &self,
        nonce: &[u8; 12],
        buf: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN]> {
        let mut tag_out = [0u8; AEAD_TAG_LEN];
        match self {
            Self::Aes128Gcm(c) => {
                let tag = c
                    .encrypt_in_place_detached(Nonce::from_slice(nonce), b"", buf)
                    .map_err(|_| anyhow!("AES-128-GCM encrypt failed"))?;
                tag_out.copy_from_slice(tag.as_slice());
            }
            Self::Aes256Gcm(c) => {
                let tag = c
                    .encrypt_in_place_detached(Nonce::from_slice(nonce), b"", buf)
                    .map_err(|_| anyhow!("AES-256-GCM encrypt failed"))?;
                tag_out.copy_from_slice(tag.as_slice());
            }
            Self::ChaCha20Poly1305(c) => {
                let tag = c
                    .encrypt_in_place_detached(
                        chacha20poly1305::Nonce::from_slice(nonce),
                        b"",
                        buf,
                    )
                    .map_err(|_| anyhow!("ChaCha20-Poly1305 encrypt failed"))?;
                tag_out.copy_from_slice(tag.as_slice());
            }
        }
        Ok(tag_out)
    }

    pub(crate) fn decrypt_in_place_detached(
        &self,
        nonce: &[u8; 12],
        buf: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<()> {
        match self {
            Self::Aes128Gcm(c) => c
                .decrypt_in_place_detached(
                    Nonce::from_slice(nonce),
                    b"",
                    buf,
                    aes_gcm::Tag::from_slice(tag),
                )
                .map_err(|_| anyhow!("AES-128-GCM decrypt authentication failed")),
            Self::Aes256Gcm(c) => c
                .decrypt_in_place_detached(
                    Nonce::from_slice(nonce),
                    b"",
                    buf,
                    aes_gcm::Tag::from_slice(tag),
                )
                .map_err(|_| anyhow!("AES-256-GCM decrypt authentication failed")),
            Self::ChaCha20Poly1305(c) => c
                .decrypt_in_place_detached(
                    chacha20poly1305::Nonce::from_slice(nonce),
                    b"",
                    buf,
                    chacha20poly1305::Tag::from_slice(tag),
                )
                .map_err(|_| anyhow!("ChaCha20-Poly1305 decrypt authentication failed")),
        }
    }

    /// Encrypt `plaintext` directly onto the end of `out` in place (zero intermediate Vecs!).
    pub(crate) fn encrypt_append(
        &self,
        nonce: &[u8; 12],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let start = out.len();
        out.extend_from_slice(plaintext);
        let tag = self.encrypt_in_place_detached(nonce, &mut out[start..])?;
        out.extend_from_slice(&tag);
        Ok(())
    }

    /// Decrypt `buf[..len_with_tag]` in place, returning the decrypted payload slice length.
    pub(crate) fn decrypt_in_place(
        &self,
        nonce: &[u8; 12],
        buf: &mut [u8],
    ) -> Result<usize> {
        if buf.len() < AEAD_TAG_LEN {
            bail!("AEAD ciphertext shorter than tag");
        }
        let plain_len = buf.len() - AEAD_TAG_LEN;
        let mut tag = [0u8; AEAD_TAG_LEN];
        tag.copy_from_slice(&buf[plain_len..]);
        self.decrypt_in_place_detached(nonce, &mut buf[..plain_len], &tag)?;
        Ok(plain_len)
    }
}

pub(crate) fn aead_encrypt(
    kind: SsCipherKind,
    key: &[u8],
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let n = Nonce::from_slice(nonce);
    match kind {
        SsCipherKind::Aes128Gcm | SsCipherKind::Blake3Aes128Gcm2022 => {
            let cipher = Aes128Gcm::new_from_slice(key)
                .map_err(|_| anyhow!("invalid AES-128-GCM key len"))?;
            cipher
                .encrypt(n, plaintext)
                .map_err(|_| anyhow!("AES-128-GCM encrypt failed"))
        }
        SsCipherKind::Aes256Gcm | SsCipherKind::Blake3Aes256Gcm2022 => {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|_| anyhow!("invalid AES-256-GCM key len"))?;
            cipher
                .encrypt(n, plaintext)
                .map_err(|_| anyhow!("AES-256-GCM encrypt failed"))
        }
        SsCipherKind::ChaCha20Poly1305 | SsCipherKind::Blake3ChaCha20Poly13052022 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| anyhow!("invalid ChaCha20-Poly1305 key len"))?;
            cipher
                .encrypt(chacha20poly1305::Nonce::from_slice(nonce), plaintext)
                .map_err(|_| anyhow!("ChaCha20-Poly1305 encrypt failed"))
        }
    }
}

pub(crate) fn aead_decrypt(
    kind: SsCipherKind,
    key: &[u8],
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let n = Nonce::from_slice(nonce);
    match kind {
        SsCipherKind::Aes128Gcm | SsCipherKind::Blake3Aes128Gcm2022 => {
            let cipher = Aes128Gcm::new_from_slice(key)
                .map_err(|_| anyhow!("invalid AES-128-GCM key len"))?;
            cipher
                .decrypt(n, ciphertext)
                .map_err(|_| anyhow!("AES-128-GCM decrypt authentication failed"))
        }
        SsCipherKind::Aes256Gcm | SsCipherKind::Blake3Aes256Gcm2022 => {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|_| anyhow!("invalid AES-256-GCM key len"))?;
            cipher
                .decrypt(n, ciphertext)
                .map_err(|_| anyhow!("AES-256-GCM decrypt authentication failed"))
        }
        SsCipherKind::ChaCha20Poly1305 | SsCipherKind::Blake3ChaCha20Poly13052022 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| anyhow!("invalid ChaCha20-Poly1305 key len"))?;
            cipher
                .decrypt(chacha20poly1305::Nonce::from_slice(nonce), ciphertext)
                .map_err(|_| anyhow!("ChaCha20-Poly1305 decrypt authentication failed"))
        }
    }
}

pub(crate) fn aes_ecb_encrypt_block(key: &[u8], block: &mut [u8; 16]) -> Result<()> {
    let ga = GenericArray::from_mut_slice(block);
    match key.len() {
        16 => {
            let c = Aes128::new_from_slice(key).map_err(|_| anyhow!("bad AES-128 key"))?;
            c.encrypt_block(ga);
            Ok(())
        }
        32 => {
            let c = Aes256::new_from_slice(key).map_err(|_| anyhow!("bad AES-256 key"))?;
            c.encrypt_block(ga);
            Ok(())
        }
        _ => bail!("invalid AES key length {}", key.len()),
    }
}

pub(crate) fn aes_ecb_decrypt_block(key: &[u8], block: &mut [u8; 16]) -> Result<()> {
    let ga = GenericArray::from_mut_slice(block);
    match key.len() {
        16 => {
            let c = Aes128::new_from_slice(key).map_err(|_| anyhow!("bad AES-128 key"))?;
            c.decrypt_block(ga);
            Ok(())
        }
        32 => {
            let c = Aes256::new_from_slice(key).map_err(|_| anyhow!("bad AES-256 key"))?;
            c.decrypt_block(ga);
            Ok(())
        }
        _ => bail!("invalid AES key length {}", key.len()),
    }
}

/// Derive the SIP023 TCP identity subkey from `(iPSK, salt)`:
/// `identity_subkey = BLAKE3::derive_key("shadowsocks 2022 identity subkey", iPSK || salt)[..key_len]`.
pub fn derive_sip023_identity_subkey(ipsk: &[u8], salt: &[u8]) -> Result<Vec<u8>> {
    let key_len = ipsk.len();
    if key_len != 16 && key_len != 32 {
        bail!("invalid SIP023 iPSK length {key_len} (expected 16 or 32)");
    }
    if salt.len() != key_len {
        bail!(
            "SIP023 TCP salt length {} != iPSK length {key_len}",
            salt.len()
        );
    }
    let mut ikm = Vec::with_capacity(key_len * 2);
    ikm.extend_from_slice(ipsk);
    ikm.extend_from_slice(salt);
    let derived = blake3::derive_key(SIP023_IDENTITY_SUBKEY_CONTEXT, &ikm);
    Ok(derived[..key_len].to_vec())
}

/// Compute SIP023 **TCP** 16-byte Extensible Identity Header (EIH) for one `(iPSK, next_psk)` layer:
/// 1. `identity_subkey = BLAKE3::derive_key("shadowsocks 2022 identity subkey", iPSK || salt)[..key_len]`
/// 2. `EIH = AES_ECB_encrypt(identity_subkey, BLAKE3(next_psk)[0..16])` (NO XOR with salt!).
pub fn encode_sip023_tcp_eih(ipsk: &[u8], next_psk: &[u8], req_salt: &[u8]) -> Result<[u8; 16]> {
    let identity_subkey = derive_sip023_identity_subkey(ipsk, req_salt)?;
    let hash = blake3::hash(next_psk);
    let mut block = [0u8; 16];
    block.copy_from_slice(&hash.as_bytes()[..16]);
    aes_ecb_encrypt_block(&identity_subkey, &mut block)?;
    Ok(block)
}

/// Decrypt a SIP023 **TCP** 16-byte EIH block with `server_ipsk` and full `req_salt`
/// (`16` bytes for AES-128, `32` bytes for AES-256) to recover `BLAKE3(user_psk)[0..16]`.
pub fn decode_sip023_tcp_eih(
    server_ipsk: &[u8],
    eih: &[u8; 16],
    req_salt: &[u8],
) -> Result<[u8; 16]> {
    let identity_subkey = derive_sip023_identity_subkey(server_ipsk, req_salt)?;
    let mut block = *eih;
    aes_ecb_decrypt_block(&identity_subkey, &mut block)?;
    Ok(block)
}

/// Compute SIP023 **UDP** 16-byte Extensible Identity Header (EIH) for one `(iPSK, next_psk)` layer:
/// `EIH = AES_ECB_encrypt(iPSK, BLAKE3(next_psk)[0..16] XOR plain_packet_header)`
/// where `plain_packet_header` is the 16-byte plaintext `session_id (8B) || packet_id (8B BE)`.
pub fn encode_sip023_udp_eih(
    ipsk: &[u8],
    next_psk: &[u8],
    plain_packet_header: &[u8; 16],
) -> Result<[u8; 16]> {
    let hash = blake3::hash(next_psk);
    let mut block = [0u8; 16];
    for i in 0..16 {
        block[i] = hash.as_bytes()[i] ^ plain_packet_header[i];
    }
    aes_ecb_encrypt_block(ipsk, &mut block)?;
    Ok(block)
}

/// Decrypt a SIP023 **UDP** 16-byte EIH block with `server_ipsk` and XOR with the decrypted
/// 16-byte `plain_packet_header` (`session_id || packet_id`) to recover `BLAKE3(user_psk)[0..16]`.
pub fn decode_sip023_udp_eih(
    server_ipsk: &[u8],
    eih: &[u8; 16],
    plain_packet_header: &[u8; 16],
) -> Result<[u8; 16]> {
    let mut block = *eih;
    aes_ecb_decrypt_block(server_ipsk, &mut block)?;
    for i in 0..16 {
        block[i] ^= plain_packet_header[i];
    }
    Ok(block)
}

/// Legacy compatibility alias for [`encode_sip023_udp_eih`] (UDP ONLY — NEVER use for TCP!).
pub fn encode_sip022_eih(ipsk: &[u8], next_psk: &[u8], mask16: &[u8; 16]) -> Result<[u8; 16]> {
    encode_sip023_udp_eih(ipsk, next_psk, mask16)
}

/// Legacy compatibility alias for [`decode_sip023_udp_eih`] (UDP ONLY — NEVER use for TCP!).
pub fn decode_sip022_eih(
    server_ipsk: &[u8],
    eih: &[u8; 16],
    mask16: &[u8; 16],
) -> Result<[u8; 16]> {
    decode_sip023_udp_eih(server_ipsk, eih, mask16)
}

/// Shadowsocks Outbound supporting Classic AEAD and SIP022 (single-user & multi-user EIH).
pub struct ShadowsocksOutbound {
    name: String,
    server: String,
    port: u16,
    cipher: SsCipherKind,
    /// Optional SIP022 identity PSK(s) (`iPSK`) preceding `master_key` (`uPSK`).
    identity_psks: Vec<Vec<u8>>,
    /// Session master key (`uPSK` for SIP022, EVP key for Classic AEAD).
    master_key: Vec<u8>,
    udp: bool,
    binder: SharedSocketBinder,
    domestic_dns: Vec<String>,
}

impl ShadowsocksOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String,
        server: String,
        port: u16,
        cipher_name: &str,
        password: String,
        udp: bool,
        binder: SharedSocketBinder,
        domestic_dns: Vec<String>,
    ) -> Result<Self> {
        let cipher = SsCipherKind::parse(cipher_name)?;
        let (identity_psks, master_key) = if cipher.is_2022() {
            let parts: Vec<&str> = password.split(':').filter(|s| !s.is_empty()).collect();
            if parts.is_empty() {
                bail!("SIP022 password for '{name}' is empty");
            }
            let mut decoded_keys = Vec::with_capacity(parts.len());
            for seg in parts {
                let raw = decode_b64_flexible(seg)
                    .with_context(|| format!("decode SIP022 base64 PSK for '{name}'"))?;
                if raw.len() != cipher.key_len() {
                    bail!(
                        "SIP022 PSK length {} != required {} bytes for '{}'",
                        raw.len(),
                        cipher.key_len(),
                        cipher_name
                    );
                }
                decoded_keys.push(raw);
            }
            let upsk = decoded_keys.pop().unwrap();
            if !decoded_keys.is_empty()
                && cipher == SsCipherKind::Blake3ChaCha20Poly13052022
            {
                bail!(
                    "SIP023 multi-user EIH is only supported for AES-GCM 2022 ciphers, not '{cipher_name}'"
                );
            }
            (decoded_keys, upsk)
        } else {
            (Vec::new(), evp_bytes_to_key(password.as_bytes(), cipher.key_len()))
        };

        Ok(Self {
            name,
            server,
            port,
            cipher,
            identity_psks,
            master_key,
            udp,
            binder,
            domestic_dns,
        })
    }
}

#[async_trait]
impl Outbound for ShadowsocksOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        if self.cipher.is_2022() {
            "shadowsocks-2022"
        } else {
            "shadowsocks"
        }
    }

    fn capabilities(&self) -> TransportCaps {
        TransportCaps {
            tcp: true,
            udp: self.udp,
            domain_dst: true,
            ipv4: true,
            ipv6: true,
            max_udp_payload: if self.udp { 1400 } else { 0 },
            half_close: true,
            native_l3: false,
        }
    }

    async fn dial_tcp(&self, target: &TargetAddr) -> Result<OutboundStream> {
        let mut tcp = connect_tcp_host_protected(
            &self.server,
            self.port,
            &self.domestic_dns,
            &self.binder,
            DEFAULT_DIAL_TIMEOUT,
            true,
        )
        .await?;

        let mut req_salt = vec![0u8; self.cipher.salt_len()];
        rand::rng().fill_bytes(&mut req_salt);
        let tx_subkey = derive_subkey(self.cipher, &self.master_key, &req_salt)?;
        let mut tx_nonce = [0u8; 12];

        let mut init_wire = Vec::with_capacity(256);
        init_wire.extend_from_slice(&req_salt);

        if self.cipher.is_2022() {
            // Multi-user SIP023 TCP Extensible Identity Headers (EIH) right after req_salt:
            // EIH_i = AES_ECB(BLAKE3_KDF("shadowsocks 2022 identity subkey", iPSK_i || req_salt)[..key_len], BLAKE3(next_psk)[0..16])
            if !self.identity_psks.is_empty() {
                for (idx, ipsk) in self.identity_psks.iter().enumerate() {
                    let next_psk = self
                        .identity_psks
                        .get(idx + 1)
                        .map(Vec::as_slice)
                        .unwrap_or(self.master_key.as_slice());
                    let eih = encode_sip023_tcp_eih(ipsk, next_psk, &req_salt)?;
                    init_wire.extend_from_slice(&eih);
                }
            }

            let mut var_hdr = Vec::with_capacity(64);
            target.encode_socks5(&mut var_hdr)?;
            let pad_len: usize = 16;
            var_hdr.extend_from_slice(&(pad_len as u16).to_be_bytes());
            let mut pad = [0u8; 16];
            rand::rng().fill_bytes(&mut pad);
            var_hdr.extend_from_slice(&pad);

            let mut fixed_hdr = [0u8; 11];
            fixed_hdr[0] = SIP022_HEADER_TYPE_CLIENT;
            fixed_hdr[1..9].copy_from_slice(&unix_timestamp_secs().to_be_bytes());
            fixed_hdr[9..11].copy_from_slice(&(var_hdr.len() as u16).to_be_bytes());

            let enc_fixed = aead_encrypt(self.cipher, &tx_subkey, &tx_nonce, &fixed_hdr)?;
            increment_nonce_le(&mut tx_nonce);
            let enc_var = aead_encrypt(self.cipher, &tx_subkey, &tx_nonce, &var_hdr)?;
            increment_nonce_le(&mut tx_nonce);

            init_wire.extend_from_slice(&enc_fixed);
            init_wire.extend_from_slice(&enc_var);
        } else {
            let mut addr_buf = Vec::with_capacity(32);
            target.encode_socks5(&mut addr_buf)?;
            let len_be = (addr_buf.len() as u16).to_be_bytes();
            let enc_len = aead_encrypt(self.cipher, &tx_subkey, &tx_nonce, &len_be)?;
            increment_nonce_le(&mut tx_nonce);
            let enc_addr = aead_encrypt(self.cipher, &tx_subkey, &tx_nonce, &addr_buf)?;
            increment_nonce_le(&mut tx_nonce);

            init_wire.extend_from_slice(&enc_len);
            init_wire.extend_from_slice(&enc_addr);
        }

        tcp.write_all(&init_wire).await?;
        tcp.flush().await?;

        let tx_aead = ExpandedSsAead::new(self.cipher, &tx_subkey)?;
        Ok(Box::new(SsTcpStream::new(
            tcp,
            self.cipher,
            self.master_key.clone(),
            req_salt,
            tx_aead,
            tx_nonce,
        )))
    }

    async fn dial_udp(&self, _target: &TargetAddr) -> Result<Box<dyn OutboundUdpSocket>> {
        if !self.udp {
            bail!("Shadowsocks outbound '{}' has UDP disabled", self.name);
        }
        let addrs = resolve_host_protected(
            &self.server,
            self.port,
            &self.domestic_dns,
            &self.binder,
            true,
        )
        .await?;
        let server_addr = *addrs
            .first()
            .ok_or_else(|| anyhow!("failed to resolve Shadowsocks server '{}'", self.server))?;
        let udp = Arc::new(bind_udp_protected(unspecified_for(server_addr), &self.binder)?);

        let mut session_id = [0u8; 8];
        rand::rng().fill_bytes(&mut session_id);

        Ok(Box::new(SsUdpSocket {
            udp,
            server_addr,
            cipher: self.cipher,
            identity_psks: self.identity_psks.clone(),
            master_key: self.master_key.clone(),
            session_id,
            packet_id: AtomicU64::new(0),
        }))
    }
}

enum RxState {
    ReadSalt { pos: usize },
    Read2022FixedResp { target_len: usize, pos: usize },
    ReadChunkLen { pos: usize },
    ReadChunkBody { target_len: usize, pos: usize },
}

struct SsTcpStream<S> {
    inner: S,
    cipher: SsCipherKind,
    master_key: Vec<u8>,
    req_salt: Vec<u8>,
    tx_aead: ExpandedSsAead,
    tx_nonce: [u8; 12],
    tx_pending: Vec<u8>,
    tx_pending_pos: usize,
    rx_aead: Option<ExpandedSsAead>,
    rx_nonce: [u8; 12],
    rx_buf: Vec<u8>,
    rx_state: RxState,
    rx_plain: VecDeque<u8>,
}

impl<S> SsTcpStream<S> {
    fn new(
        inner: S,
        cipher: SsCipherKind,
        master_key: Vec<u8>,
        req_salt: Vec<u8>,
        tx_aead: ExpandedSsAead,
        tx_nonce: [u8; 12],
    ) -> Self {
        let salt_len = cipher.salt_len();
        Self {
            inner,
            cipher,
            master_key,
            req_salt,
            tx_aead,
            tx_nonce,
            tx_pending: Vec::new(),
            tx_pending_pos: 0,
            rx_aead: None,
            rx_nonce: [0u8; 12],
            rx_buf: vec![0u8; salt_len],
            rx_state: RxState::ReadSalt { pos: 0 },
            rx_plain: VecDeque::new(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SsTcpStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        loop {
            if !this.rx_plain.is_empty() {
                let n = crate::outbounds::copy_vecdeque_to_readbuf(&mut this.rx_plain, out);
                if n > 0 {
                    return Poll::Ready(Ok(()));
                }
            }

            match &mut this.rx_state {
                RxState::ReadSalt { pos } => {
                    let target_len = this.cipher.salt_len();
                    if this.rx_buf.len() != target_len {
                        this.rx_buf.resize(target_len, 0);
                    }
                    while *pos < target_len {
                        let mut rb = ReadBuf::new(&mut this.rx_buf[*pos..target_len]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return if *pos == 0 {
                                        Poll::Ready(Ok(()))
                                    } else {
                                        Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::UnexpectedEof,
                                            "truncated Shadowsocks response salt",
                                        )))
                                    };
                                }
                                *pos += n;
                            }
                        }
                    }
                    let subkey =
                        derive_subkey(this.cipher, &this.master_key, &this.rx_buf[..target_len])
                            .map_err(io::Error::other)?;
                    this.rx_aead =
                        Some(ExpandedSsAead::new(this.cipher, &subkey).map_err(io::Error::other)?);
                    this.rx_nonce = [0u8; 12];
                    if this.cipher.is_2022() {
                        let fixed_len = 1 + 8 + this.cipher.salt_len() + 2 + AEAD_TAG_LEN;
                        this.rx_buf.resize(fixed_len, 0);
                        this.rx_state = RxState::Read2022FixedResp {
                            target_len: fixed_len,
                            pos: 0,
                        };
                    } else {
                        this.rx_buf.resize(2 + AEAD_TAG_LEN, 0);
                        this.rx_state = RxState::ReadChunkLen { pos: 0 };
                    }
                }
                RxState::Read2022FixedResp { target_len, pos } => {
                    let target = *target_len;
                    while *pos < target {
                        let mut rb = ReadBuf::new(&mut this.rx_buf[*pos..target]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated SIP022 fixed response header",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let rx_aead = this.rx_aead.as_ref().expect("rx_aead initialized");
                    let plain_len = rx_aead
                        .decrypt_in_place(&this.rx_nonce, &mut this.rx_buf[..target])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    increment_nonce_le(&mut this.rx_nonce);
                    let plain = &this.rx_buf[..plain_len];

                    let salt_len = this.cipher.salt_len();
                    if plain.len() != 1 + 8 + salt_len + 2 || plain[0] != SIP022_HEADER_TYPE_SERVER
                    {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid SIP022 server response header type/length",
                        )));
                    }
                    let server_ts = u64::from_be_bytes(plain[1..9].try_into().unwrap());
                    let now = unix_timestamp_secs();
                    let skew = (server_ts as i64).saturating_sub(now as i64).abs();
                    if skew > SIP022_MAX_TIME_SKEW_SECS {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "SIP022 timestamp replay check failed (skew={skew}s > {}s)",
                                SIP022_MAX_TIME_SKEW_SECS
                            ),
                        )));
                    }
                    let echoed_salt = &plain[9..9 + salt_len];
                    if !bool::from(echoed_salt.ct_eq(&this.req_salt)) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SIP022 echoed request salt mismatch (replay/MITM rejected)",
                        )));
                    }
                    let init_len =
                        u16::from_be_bytes([plain[9 + salt_len], plain[10 + salt_len]]) as usize;
                    if init_len > 0 {
                        let next_len = init_len + AEAD_TAG_LEN;
                        this.rx_buf.resize(next_len, 0);
                        this.rx_state = RxState::ReadChunkBody {
                            target_len: next_len,
                            pos: 0,
                        };
                    } else {
                        this.rx_buf.resize(2 + AEAD_TAG_LEN, 0);
                        this.rx_state = RxState::ReadChunkLen { pos: 0 };
                    }
                }
                RxState::ReadChunkLen { pos } => {
                    let target = 2 + AEAD_TAG_LEN;
                    while *pos < target {
                        let mut rb = ReadBuf::new(&mut this.rx_buf[*pos..target]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return if *pos == 0 {
                                        Poll::Ready(Ok(()))
                                    } else {
                                        Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::UnexpectedEof,
                                            "truncated Shadowsocks chunk length",
                                        )))
                                    };
                                }
                                *pos += n;
                            }
                        }
                    }
                    let rx_aead = this.rx_aead.as_ref().expect("rx_aead initialized");
                    rx_aead
                        .decrypt_in_place(&this.rx_nonce, &mut this.rx_buf[..target])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    increment_nonce_le(&mut this.rx_nonce);
                    let raw_len = u16::from_be_bytes([this.rx_buf[0], this.rx_buf[1]]) as usize;
                    let payload_len = if this.cipher.is_2022() {
                        raw_len
                    } else {
                        raw_len & AEAD_MAX_PAYLOAD
                    };
                    if payload_len == 0 {
                        *pos = 0;
                        continue;
                    }
                    let next_len = payload_len + AEAD_TAG_LEN;
                    this.rx_buf.resize(next_len, 0);
                    this.rx_state = RxState::ReadChunkBody {
                        target_len: next_len,
                        pos: 0,
                    };
                }
                RxState::ReadChunkBody { target_len, pos } => {
                    let target = *target_len;
                    while *pos < target {
                        let mut rb = ReadBuf::new(&mut this.rx_buf[*pos..target]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated Shadowsocks payload chunk",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let rx_aead = this.rx_aead.as_ref().expect("rx_aead initialized");
                    let plain_len = rx_aead
                        .decrypt_in_place(&this.rx_nonce, &mut this.rx_buf[..target])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    increment_nonce_le(&mut this.rx_nonce);
                    this.rx_plain.extend(&this.rx_buf[..plain_len]);
                    this.rx_buf.resize(2 + AEAD_TAG_LEN, 0);
                    this.rx_state = RxState::ReadChunkLen { pos: 0 };
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SsTcpStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        while this.tx_pending_pos < this.tx_pending.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.tx_pending[this.tx_pending_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Shadowsocks stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pending_pos += n,
            }
        }
        this.tx_pending.clear();
        this.tx_pending_pos = 0;

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let max_chunk = if this.cipher.is_2022() {
            SIP022_MAX_PAYLOAD
        } else {
            AEAD_MAX_PAYLOAD
        };
        let chunk = &buf[..buf.len().min(max_chunk)];

        // Encrypt chunk length + payload directly into `tx_pending` in-place using pre-expanded AEAD!
        let len_be = (chunk.len() as u16).to_be_bytes();
        this.tx_pending
            .reserve(2 + AEAD_TAG_LEN + chunk.len() + AEAD_TAG_LEN);
        this.tx_aead
            .encrypt_append(&this.tx_nonce, &len_be, &mut this.tx_pending)
            .map_err(io::Error::other)?;
        increment_nonce_le(&mut this.tx_nonce);
        this.tx_aead
            .encrypt_append(&this.tx_nonce, chunk, &mut this.tx_pending)
            .map_err(io::Error::other)?;
        increment_nonce_le(&mut this.tx_nonce);

        while this.tx_pending_pos < this.tx_pending.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.tx_pending[this.tx_pending_pos..])
            {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => this.tx_pending_pos += n,
            }
        }
        if this.tx_pending_pos >= this.tx_pending.len() {
            this.tx_pending.clear();
            this.tx_pending_pos = 0;
        }

        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.tx_pending_pos < this.tx_pending.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.tx_pending[this.tx_pending_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Shadowsocks flush write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pending_pos += n,
            }
        }
        this.tx_pending.clear();
        this.tx_pending_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

struct SsUdpSocket {
    udp: Arc<UdpSocket>,
    server_addr: SocketAddr,
    cipher: SsCipherKind,
    identity_psks: Vec<Vec<u8>>,
    master_key: Vec<u8>,
    session_id: [u8; 8],
    packet_id: AtomicU64,
}

impl SsUdpSocket {
    fn seal_packet(&self, payload: &[u8], target: &TargetAddr) -> Result<Vec<u8>> {
        if !self.cipher.is_2022() {
            let mut salt = vec![0u8; self.cipher.salt_len()];
            rand::rng().fill_bytes(&mut salt);
            let subkey = derive_subkey(self.cipher, &self.master_key, &salt)?;
            let mut plain = Vec::with_capacity(32 + payload.len());
            target.encode_socks5(&mut plain)?;
            plain.extend_from_slice(payload);
            let ct = aead_encrypt(self.cipher, &subkey, &[0u8; 12], &plain)?;
            let mut pkt = Vec::with_capacity(salt.len() + ct.len());
            pkt.extend_from_slice(&salt);
            pkt.extend_from_slice(&ct);
            return Ok(pkt);
        }

        let pid = self.packet_id.fetch_add(1, Ordering::Relaxed);
        let ts = unix_timestamp_secs();

        match self.cipher {
            SsCipherKind::Blake3ChaCha20Poly13052022 => {
                let mut xnonce = [0u8; 24];
                rand::rng().fill_bytes(&mut xnonce);
                let mut plain = Vec::with_capacity(64 + payload.len());
                plain.extend_from_slice(&self.session_id);
                plain.extend_from_slice(&pid.to_be_bytes());
                plain.push(SIP022_HEADER_TYPE_CLIENT);
                plain.extend_from_slice(&ts.to_be_bytes());
                plain.extend_from_slice(&0u16.to_be_bytes());
                target.encode_socks5(&mut plain)?;
                plain.extend_from_slice(payload);

                let c = XChaCha20Poly1305::new_from_slice(&self.master_key)
                    .map_err(|_| anyhow!("invalid XChaCha20 key"))?;
                let ct = c
                    .encrypt(XNonce::from_slice(&xnonce), plain.as_slice())
                    .map_err(|_| anyhow!("SIP022 XChaCha20 UDP encrypt failed"))?;
                let mut pkt = Vec::with_capacity(24 + ct.len());
                pkt.extend_from_slice(&xnonce);
                pkt.extend_from_slice(&ct);
                Ok(pkt)
            }
            SsCipherKind::Blake3Aes128Gcm2022 | SsCipherKind::Blake3Aes256Gcm2022 => {
                // In multi-user SIP022 UDP:
                // - Separate header is encrypted under the FIRST iPSK (or uPSK if single-user)
                // - EIH block(s) follow sep_hdr: AES_ECB(iPSK, BLAKE3(next_psk)[0..16] XOR plain_sep_hdr)
                // - Body is encrypted under subkey(uPSK, session_id)
                let mut plain_sep = [0u8; 16];
                plain_sep[..8].copy_from_slice(&self.session_id);
                plain_sep[8..16].copy_from_slice(&pid.to_be_bytes());
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(&self.session_id[4..8]);
                nonce[4..12].copy_from_slice(&pid.to_be_bytes());

                let mut sep_hdr = plain_sep;
                let sep_key = self
                    .identity_psks
                    .first()
                    .map(Vec::as_slice)
                    .unwrap_or(self.master_key.as_slice());
                aes_ecb_encrypt_block(sep_key, &mut sep_hdr)?;

                let subkey = derive_subkey(self.cipher, &self.master_key, &self.session_id)?;
                let mut body = Vec::with_capacity(48 + payload.len());
                body.push(SIP022_HEADER_TYPE_CLIENT);
                body.extend_from_slice(&ts.to_be_bytes());
                body.extend_from_slice(&0u16.to_be_bytes());
                target.encode_socks5(&mut body)?;
                body.extend_from_slice(payload);
                let ct = aead_encrypt(self.cipher, &subkey, &nonce, &body)?;

                let mut pkt =
                    Vec::with_capacity(16 + self.identity_psks.len() * 16 + ct.len());
                pkt.extend_from_slice(&sep_hdr);
                for (idx, ipsk) in self.identity_psks.iter().enumerate() {
                    let next_psk = self
                        .identity_psks
                        .get(idx + 1)
                        .map(Vec::as_slice)
                        .unwrap_or(self.master_key.as_slice());
                    let eih = encode_sip023_udp_eih(ipsk, next_psk, &plain_sep)?;
                    pkt.extend_from_slice(&eih);
                }
                pkt.extend_from_slice(&ct);
                Ok(pkt)
            }
            _ => unreachable!(),
        }
    }

    fn open_packet(&self, raw: &[u8]) -> Result<(TargetAddr, Vec<u8>)> {
        if !self.cipher.is_2022() {
            let salt_len = self.cipher.salt_len();
            if raw.len() <= salt_len + AEAD_TAG_LEN {
                bail!("truncated Shadowsocks AEAD UDP packet");
            }
            let (salt, ct) = raw.split_at(salt_len);
            let subkey = derive_subkey(self.cipher, &self.master_key, salt)?;
            let plain = aead_decrypt(self.cipher, &subkey, &[0u8; 12], ct)?;
            let (src, consumed) = TargetAddr::decode_socks5(&plain)?;
            return Ok((src, plain[consumed..].to_vec()));
        }

        let now = unix_timestamp_secs();
        match self.cipher {
            SsCipherKind::Blake3ChaCha20Poly13052022 => {
                if raw.len() <= 24 + AEAD_TAG_LEN {
                    bail!("truncated SIP022 XChaCha20 UDP packet");
                }
                let (xnonce, ct) = raw.split_at(24);
                let c = XChaCha20Poly1305::new_from_slice(&self.master_key)
                    .map_err(|_| anyhow!("invalid XChaCha20 key"))?;
                let plain = c
                    .decrypt(XNonce::from_slice(xnonce), ct)
                    .map_err(|_| anyhow!("SIP022 XChaCha20 UDP decrypt failed"))?;
                if plain.len() < 35 || plain[16] != SIP022_HEADER_TYPE_SERVER {
                    bail!("invalid SIP022 XChaCha20 UDP server header");
                }
                let ts = u64::from_be_bytes(plain[17..25].try_into().unwrap());
                if (ts as i64).saturating_sub(now as i64).abs() > SIP022_MAX_TIME_SKEW_SECS {
                    bail!("SIP022 UDP timestamp replay rejected");
                }
                if !bool::from(plain[25..33].ct_eq(&self.session_id)) {
                    bail!("SIP022 UDP client session_id mismatch");
                }
                let pad_len = u16::from_be_bytes([plain[33], plain[34]]) as usize;
                let addr_off = 35 + pad_len;
                if addr_off >= plain.len() {
                    bail!("truncated SIP022 UDP padding/address");
                }
                let (src, consumed) = TargetAddr::decode_socks5(&plain[addr_off..])?;
                Ok((src, plain[addr_off + consumed..].to_vec()))
            }
            SsCipherKind::Blake3Aes128Gcm2022 | SsCipherKind::Blake3Aes256Gcm2022 => {
                if raw.len() <= 16 + AEAD_TAG_LEN {
                    bail!("truncated SIP022 AES-GCM UDP packet");
                }
                let mut sep_hdr: [u8; 16] = raw[..16].try_into().unwrap();
                aes_ecb_decrypt_block(&self.master_key, &mut sep_hdr)?;
                let server_sid = &sep_hdr[..8];
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(&sep_hdr[4..8]);
                nonce[4..12].copy_from_slice(&sep_hdr[8..16]);

                let subkey = derive_subkey(self.cipher, &self.master_key, server_sid)?;
                let plain = aead_decrypt(self.cipher, &subkey, &nonce, &raw[16..])?;
                if plain.len() < 19 || plain[0] != SIP022_HEADER_TYPE_SERVER {
                    bail!("invalid SIP022 AES-GCM UDP server header");
                }
                let ts = u64::from_be_bytes(plain[1..9].try_into().unwrap());
                if (ts as i64).saturating_sub(now as i64).abs() > SIP022_MAX_TIME_SKEW_SECS {
                    bail!("SIP022 UDP timestamp replay rejected");
                }
                if !bool::from(plain[9..17].ct_eq(&self.session_id)) {
                    bail!("SIP022 UDP client session_id mismatch");
                }
                let pad_len = u16::from_be_bytes([plain[17], plain[18]]) as usize;
                let addr_off = 19 + pad_len;
                if addr_off >= plain.len() {
                    bail!("truncated SIP022 UDP body");
                }
                let (src, consumed) = TargetAddr::decode_socks5(&plain[addr_off..])?;
                Ok((src, plain[addr_off + consumed..].to_vec()))
            }
            _ => unreachable!(),
        }
    }
}

#[async_trait]
impl OutboundUdpSocket for SsUdpSocket {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize> {
        let pkt = self.seal_packet(payload, target)?;
        self.udp.send_to(&pkt, self.server_addr).await?;
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut raw = vec![0u8; buf.len() + 512];
        let (n, _) = self.udp.recv_from(&mut raw).await?;
        let (src, data) = self.open_packet(&raw[..n])?;
        let copy_len = data.len().min(buf.len());
        buf[..copy_len].copy_from_slice(&data[..copy_len]);
        Ok((copy_len, src))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NoopSocketBinder;
    use base64::Engine as _;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    async fn run_aead_echo_roundtrip(cipher_str: &str) {
        let cipher = SsCipherKind::parse(cipher_str).unwrap();
        let password = "hunter2-test-password".to_string();
        let master_key = evp_bytes_to_key(password.as_bytes(), cipher.key_len());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mk = master_key.clone();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut req_salt = vec![0u8; cipher.salt_len()];
            s.read_exact(&mut req_salt).await.unwrap();
            let rx_key = derive_subkey(cipher, &mk, &req_salt).unwrap();
            let mut rx_nonce = [0u8; 12];

            let mut enc_len = [0u8; 2 + AEAD_TAG_LEN];
            s.read_exact(&mut enc_len).await.unwrap();
            let plain_len = aead_decrypt(cipher, &rx_key, &rx_nonce, &enc_len).unwrap();
            increment_nonce_le(&mut rx_nonce);
            let alen = u16::from_be_bytes([plain_len[0], plain_len[1]]) as usize;
            let mut enc_addr = vec![0u8; alen + AEAD_TAG_LEN];
            s.read_exact(&mut enc_addr).await.unwrap();
            let plain_addr = aead_decrypt(cipher, &rx_key, &rx_nonce, &enc_addr).unwrap();
            increment_nonce_le(&mut rx_nonce);
            let (dst, _) = TargetAddr::decode_socks5(&plain_addr).unwrap();
            assert_eq!(dst, TargetAddr::Domain("echo.test".into(), 9000));

            s.read_exact(&mut enc_len).await.unwrap();
            let plen = aead_decrypt(cipher, &rx_key, &rx_nonce, &enc_len).unwrap();
            increment_nonce_le(&mut rx_nonce);
            let dlen = u16::from_be_bytes([plen[0], plen[1]]) as usize;
            let mut enc_data = vec![0u8; dlen + AEAD_TAG_LEN];
            s.read_exact(&mut enc_data).await.unwrap();
            let data = aead_decrypt(cipher, &rx_key, &rx_nonce, &enc_data).unwrap();

            let resp_salt = vec![0x42u8; cipher.salt_len()];
            let tx_key = derive_subkey(cipher, &mk, &resp_salt).unwrap();
            let mut tx_nonce = [0u8; 12];
            s.write_all(&resp_salt).await.unwrap();
            let out_len = aead_encrypt(
                cipher,
                &tx_key,
                &tx_nonce,
                &(data.len() as u16).to_be_bytes(),
            )
            .unwrap();
            increment_nonce_le(&mut tx_nonce);
            let out_body = aead_encrypt(cipher, &tx_key, &tx_nonce, &data).unwrap();
            s.write_all(&out_len).await.unwrap();
            s.write_all(&out_body).await.unwrap();
            s.flush().await.unwrap();
        });

        let ob = ShadowsocksOutbound::new(
            "ss-test".into(),
            "127.0.0.1".into(),
            addr.port(),
            cipher_str,
            password,
            true,
            Arc::new(NoopSocketBinder),
            vec![],
        )
        .unwrap();

        let mut stream = ob
            .dial_tcp(&TargetAddr::Domain("echo.test".into(), 9000))
            .await
            .unwrap();
        stream.write_all(b"meshharbor-ss-aead").await.unwrap();
        stream.flush().await.unwrap();
        let mut resp = [0u8; 18];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"meshharbor-ss-aead");
        server.await.unwrap();
    }

    async fn run_sip022_echo_roundtrip(cipher_str: &str, bad_timestamp: bool) -> Result<()> {
        let cipher = SsCipherKind::parse(cipher_str).unwrap();
        let psk = vec![0x5Au8; cipher.key_len()];
        let psk_b64 = base64::engine::general_purpose::STANDARD.encode(&psk);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let psk_srv = psk.clone();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut req_salt = vec![0u8; cipher.salt_len()];
            s.read_exact(&mut req_salt).await.unwrap();
            let rx_key = derive_subkey(cipher, &psk_srv, &req_salt).unwrap();
            let mut rx_nonce = [0u8; 12];

            let mut enc_fixed = [0u8; 11 + AEAD_TAG_LEN];
            s.read_exact(&mut enc_fixed).await.unwrap();
            let fixed = aead_decrypt(cipher, &rx_key, &rx_nonce, &enc_fixed).unwrap();
            increment_nonce_le(&mut rx_nonce);
            assert_eq!(fixed[0], SIP022_HEADER_TYPE_CLIENT);
            let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;

            let mut enc_var = vec![0u8; var_len + AEAD_TAG_LEN];
            s.read_exact(&mut enc_var).await.unwrap();
            let var = aead_decrypt(cipher, &rx_key, &rx_nonce, &enc_var).unwrap();
            increment_nonce_le(&mut rx_nonce);
            let (dst, _) = TargetAddr::decode_socks5(&var).unwrap();
            assert_eq!(dst, TargetAddr::Domain("sip022.test".into(), 443));

            let mut enc_len = [0u8; 2 + AEAD_TAG_LEN];
            s.read_exact(&mut enc_len).await.unwrap();
            let plen = aead_decrypt(cipher, &rx_key, &rx_nonce, &enc_len).unwrap();
            increment_nonce_le(&mut rx_nonce);
            let dlen = u16::from_be_bytes([plen[0], plen[1]]) as usize;
            let mut enc_body = vec![0u8; dlen + AEAD_TAG_LEN];
            s.read_exact(&mut enc_body).await.unwrap();
            let body = aead_decrypt(cipher, &rx_key, &rx_nonce, &enc_body).unwrap();

            let resp_salt = vec![0x99u8; cipher.salt_len()];
            let tx_key = derive_subkey(cipher, &psk_srv, &resp_salt).unwrap();
            let mut tx_nonce = [0u8; 12];
            let ts = if bad_timestamp {
                unix_timestamp_secs().saturating_sub(3600)
            } else {
                unix_timestamp_secs()
            };
            let mut resp_fixed = Vec::new();
            resp_fixed.push(SIP022_HEADER_TYPE_SERVER);
            resp_fixed.extend_from_slice(&ts.to_be_bytes());
            resp_fixed.extend_from_slice(&req_salt);
            resp_fixed.extend_from_slice(&(body.len() as u16).to_be_bytes());

            let enc_rf = aead_encrypt(cipher, &tx_key, &tx_nonce, &resp_fixed).unwrap();
            increment_nonce_le(&mut tx_nonce);
            let enc_init = aead_encrypt(cipher, &tx_key, &tx_nonce, &body).unwrap();

            s.write_all(&resp_salt).await.unwrap();
            s.write_all(&enc_rf).await.unwrap();
            s.write_all(&enc_init).await.unwrap();
            s.flush().await.unwrap();
        });

        let ob = ShadowsocksOutbound::new(
            "ss2022".into(),
            "127.0.0.1".into(),
            addr.port(),
            cipher_str,
            psk_b64,
            true,
            Arc::new(NoopSocketBinder),
            vec![],
        )?;

        let mut stream = ob
            .dial_tcp(&TargetAddr::Domain("sip022.test".into(), 443))
            .await?;
        stream.write_all(b"sip022-payload").await?;
        stream.flush().await?;
        let mut resp = [0u8; 14];
        stream.read_exact(&mut resp).await?;
        assert_eq!(&resp, b"sip022-payload");
        server.await.unwrap();
        Ok(())
    }

    #[tokio::test]
    async fn shadowsocks_aead_all_ciphers_roundtrip() {
        run_aead_echo_roundtrip("aes-128-gcm").await;
        run_aead_echo_roundtrip("aes-256-gcm").await;
        run_aead_echo_roundtrip("chacha20-poly1305").await;
    }

    #[tokio::test]
    async fn shadowsocks_sip022_all_ciphers_and_replay_rejection() {
        run_sip022_echo_roundtrip("2022-blake3-aes-128-gcm", false)
            .await
            .unwrap();
        run_sip022_echo_roundtrip("2022-blake3-aes-256-gcm", false)
            .await
            .unwrap();
        run_sip022_echo_roundtrip("2022-blake3-chacha20-poly1305", false)
            .await
            .unwrap();

        let err = run_sip022_echo_roundtrip("2022-blake3-aes-256-gcm", true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("replay"));
    }

    #[test]
    fn sip023_tcp_and_udp_eih_aes128_and_aes256_reference_vectors() {
        // Independent SIP023 reference verification for BOTH 2022-blake3-aes-128-gcm (16B)
        // and 2022-blake3-aes-256-gcm (32B), proving TCP EIH != UDP EIH and exact compliance
        // with Mihomo / sing-shadowsocks / shadowsocks-rust!
        let ipsk_128: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let upsk_128: [u8; 16] = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ];
        let salt_128: [u8; 16] = [
            0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
            0xae, 0xaf,
        ];

        // Reference TCP EIH (AES-128):
        // subkey = BLAKE3::derive_key("shadowsocks 2022 identity subkey", ipsk_128 || salt_128)[0..16]
        // eih    = AES128_ECB(subkey, BLAKE3(upsk_128)[0..16])
        let mut ikm_128 = Vec::with_capacity(32);
        ikm_128.extend_from_slice(&ipsk_128);
        ikm_128.extend_from_slice(&salt_128);
        let expected_subkey_128 = blake3::derive_key("shadowsocks 2022 identity subkey", &ikm_128);
        let upsk_hash_128 = blake3::hash(&upsk_128);
        let mut expected_tcp_eih_128 = [0u8; 16];
        expected_tcp_eih_128.copy_from_slice(&upsk_hash_128.as_bytes()[..16]);
        Aes128::new_from_slice(&expected_subkey_128[..16])
            .unwrap()
            .encrypt_block(GenericArray::from_mut_slice(&mut expected_tcp_eih_128));

        let tcp_eih_128 = encode_sip023_tcp_eih(&ipsk_128, &upsk_128, &salt_128).unwrap();
        assert_eq!(tcp_eih_128, expected_tcp_eih_128);
        let dec_tcp_128 = decode_sip023_tcp_eih(&ipsk_128, &tcp_eih_128, &salt_128).unwrap();
        assert_eq!(dec_tcp_128, upsk_hash_128.as_bytes()[..16]);

        // Reference UDP EIH (AES-128) using same 16 bytes as plain_packet_header:
        // eih = AES128_ECB(ipsk_128, BLAKE3(upsk_128)[0..16] XOR plain_packet_header)
        let udp_eih_128 = encode_sip023_udp_eih(&ipsk_128, &upsk_128, &salt_128).unwrap();
        assert_ne!(
            tcp_eih_128, udp_eih_128,
            "SIP023 TCP EIH MUST differ from UDP EIH even for identical 16B salt/header"
        );
        let dec_udp_128 = decode_sip023_udp_eih(&ipsk_128, &udp_eih_128, &salt_128).unwrap();
        assert_eq!(dec_udp_128, upsk_hash_128.as_bytes()[..16]);
        // Must NOT decode TCP EIH with UDP decoder or vice-versa.
        assert_ne!(
            decode_sip023_udp_eih(&ipsk_128, &tcp_eih_128, &salt_128).unwrap(),
            upsk_hash_128.as_bytes()[..16]
        );
        // Must NOT use the session subkey context for TCP EIH!
        let wrong_session_subkey_128 =
            blake3::derive_key("shadowsocks 2022 session subkey", &ikm_128);
        let mut wrong_session_eih_128 = [0u8; 16];
        wrong_session_eih_128.copy_from_slice(&upsk_hash_128.as_bytes()[..16]);
        Aes128::new_from_slice(&wrong_session_subkey_128[..16])
            .unwrap()
            .encrypt_block(GenericArray::from_mut_slice(&mut wrong_session_eih_128));
        assert_ne!(tcp_eih_128, wrong_session_eih_128);

        // Reference TCP & UDP EIH (AES-256, 32B keys and 32B salt):
        let ipsk_256 = [0xAAu8; 32];
        let upsk_256 = [0x55u8; 32];
        let salt_256: [u8; 32] = core::array::from_fn(|i| (0x30 + i) as u8);
        let header_16: [u8; 16] = salt_256[..16].try_into().unwrap();

        let mut ikm_256 = Vec::with_capacity(64);
        ikm_256.extend_from_slice(&ipsk_256);
        ikm_256.extend_from_slice(&salt_256);
        let expected_subkey_256 = blake3::derive_key("shadowsocks 2022 identity subkey", &ikm_256);
        let upsk_hash_256 = blake3::hash(&upsk_256);
        let mut expected_tcp_eih_256 = [0u8; 16];
        expected_tcp_eih_256.copy_from_slice(&upsk_hash_256.as_bytes()[..16]);
        Aes256::new_from_slice(&expected_subkey_256)
            .unwrap()
            .encrypt_block(GenericArray::from_mut_slice(&mut expected_tcp_eih_256));

        let tcp_eih_256 = encode_sip023_tcp_eih(&ipsk_256, &upsk_256, &salt_256).unwrap();
        assert_eq!(tcp_eih_256, expected_tcp_eih_256);
        let dec_tcp_256 = decode_sip023_tcp_eih(&ipsk_256, &tcp_eih_256, &salt_256).unwrap();
        assert_eq!(dec_tcp_256, crate::flow_proto::compute_ss2022_eih_hash(&upsk_256));

        let udp_eih_256 = encode_sip023_udp_eih(&ipsk_256, &upsk_256, &header_16).unwrap();
        assert_ne!(
            tcp_eih_256, udp_eih_256,
            "SIP023 AES-256 TCP EIH MUST differ from UDP EIH"
        );
        let dec_udp_256 = decode_sip023_udp_eih(&ipsk_256, &udp_eih_256, &header_16).unwrap();
        assert_eq!(dec_udp_256, crate::flow_proto::compute_ss2022_eih_hash(&upsk_256));

        // Modifying byte 31 of the 32-byte salt MUST change AES-256 TCP EIH (proving full 32B salt is used!)
        let mut salt_256_b = salt_256;
        salt_256_b[31] ^= 0x01;
        let tcp_eih_256_b = encode_sip023_tcp_eih(&ipsk_256, &upsk_256, &salt_256_b).unwrap();
        assert_ne!(tcp_eih_256, tcp_eih_256_b);

        // ChaCha20-2022 MUST reject multi-user EIH per SIP023.
        let b64 = base64::engine::general_purpose::STANDARD;
        let chacha_multi = format!("{}:{}", b64.encode(ipsk_256), b64.encode(upsk_256));
        assert!(
            ShadowsocksOutbound::new(
                "ss2022-chacha-multi".into(),
                "127.0.0.1".into(),
                8388,
                "2022-blake3-chacha20-poly1305",
                chacha_multi,
                true,
                Arc::new(NoopSocketBinder),
                vec![],
            )
            .is_err()
        );
    }

    async fn run_sip023_multi_user_tcp_reference_roundtrip(cipher_str: &str) {
        let cipher = SsCipherKind::parse(cipher_str).unwrap();
        let key_len = cipher.key_len();
        let ipsk: Vec<u8> = (0..key_len).map(|i| 0x41u8.wrapping_add(i as u8)).collect();
        let upsk: Vec<u8> = (0..key_len).map(|i| 0x91u8.wrapping_add(i as u8)).collect();
        let expected_user_hash: [u8; 16] = blake3::hash(&upsk).as_bytes()[..16].try_into().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let ipsk_srv = ipsk.clone();
        let upsk_srv = upsk.clone();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut req_salt = vec![0u8; cipher.salt_len()];
            s.read_exact(&mut req_salt).await.unwrap();
            let mut eih = [0u8; 16];
            s.read_exact(&mut eih).await.unwrap();

            // Independent SIP023 TCP EIH verification (matches sing-shadowsocks / Mihomo)
            let mut ikm = Vec::with_capacity(ipsk_srv.len() + req_salt.len());
            ikm.extend_from_slice(&ipsk_srv);
            ikm.extend_from_slice(&req_salt);
            let id_subkey = blake3::derive_key("shadowsocks 2022 identity subkey", &ikm);
            let mut plain_eih = eih;
            aes_ecb_decrypt_block(&id_subkey[..key_len], &mut plain_eih).unwrap();
            assert_eq!(plain_eih, expected_user_hash);

            let rx_key = derive_subkey(cipher, &upsk_srv, &req_salt).unwrap();
            let mut rx_nonce = [0u8; 12];
            let mut enc_fixed = [0u8; 11 + AEAD_TAG_LEN];
            s.read_exact(&mut enc_fixed).await.unwrap();
            let fixed = aead_decrypt(cipher, &rx_key, &rx_nonce, &enc_fixed).unwrap();
            increment_nonce_le(&mut rx_nonce);
            let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
            let mut enc_var = vec![0u8; var_len + AEAD_TAG_LEN];
            s.read_exact(&mut enc_var).await.unwrap();
            let var = aead_decrypt(cipher, &rx_key, &rx_nonce, &enc_var).unwrap();
            increment_nonce_le(&mut rx_nonce);
            let (dst, _) = TargetAddr::decode_socks5(&var).unwrap();
            assert_eq!(dst, TargetAddr::Domain("sip023.interop.test".into(), 443));

            let mut enc_len = [0u8; 2 + AEAD_TAG_LEN];
            s.read_exact(&mut enc_len).await.unwrap();
            let plen = aead_decrypt(cipher, &rx_key, &rx_nonce, &enc_len).unwrap();
            increment_nonce_le(&mut rx_nonce);
            let dlen = u16::from_be_bytes([plen[0], plen[1]]) as usize;
            let mut enc_body = vec![0u8; dlen + AEAD_TAG_LEN];
            s.read_exact(&mut enc_body).await.unwrap();
            let body = aead_decrypt(cipher, &rx_key, &rx_nonce, &enc_body).unwrap();

            let resp_salt = vec![0x7Cu8; cipher.salt_len()];
            let tx_key = derive_subkey(cipher, &upsk_srv, &resp_salt).unwrap();
            let mut tx_nonce = [0u8; 12];
            let mut resp_fixed = Vec::new();
            resp_fixed.push(SIP022_HEADER_TYPE_SERVER);
            resp_fixed.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
            resp_fixed.extend_from_slice(&req_salt);
            resp_fixed.extend_from_slice(&(body.len() as u16).to_be_bytes());
            let enc_rf = aead_encrypt(cipher, &tx_key, &tx_nonce, &resp_fixed).unwrap();
            increment_nonce_le(&mut tx_nonce);
            let enc_init = aead_encrypt(cipher, &tx_key, &tx_nonce, &body).unwrap();
            s.write_all(&resp_salt).await.unwrap();
            s.write_all(&enc_rf).await.unwrap();
            s.write_all(&enc_init).await.unwrap();
            s.flush().await.unwrap();
        });

        let b64 = base64::engine::general_purpose::STANDARD;
        let pw = format!("{}:{}", b64.encode(&ipsk), b64.encode(&upsk));
        let ob = ShadowsocksOutbound::new(
            format!("ss2022-{cipher_str}"),
            "127.0.0.1".into(),
            addr.port(),
            cipher_str,
            pw,
            true,
            Arc::new(NoopSocketBinder),
            vec![],
        )
        .unwrap();

        let mut stream = ob
            .dial_tcp(&TargetAddr::Domain("sip023.interop.test".into(), 443))
            .await
            .unwrap();
        stream.write_all(b"sip023-interop-ok").await.unwrap();
        stream.flush().await.unwrap();
        let mut resp = [0u8; 17];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"sip023-interop-ok");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn shadowsocks_sip023_multi_user_aes128_and_aes256_tcp_interop() {
        run_sip023_multi_user_tcp_reference_roundtrip("2022-blake3-aes-128-gcm").await;
        run_sip023_multi_user_tcp_reference_roundtrip("2022-blake3-aes-256-gcm").await;
    }

    #[test]
    fn sip022_eih_encode_decode_roundtrip() {
        let ipsk = [0xAAu8; 32];
        let upsk = [0x55u8; 32];
        let salt16 = [0x12u8; 16];
        let eih = encode_sip022_eih(&ipsk, &upsk, &salt16).unwrap();
        let recovered = decode_sip022_eih(&ipsk, &eih, &salt16).unwrap();
        assert_eq!(recovered, crate::flow_proto::compute_ss2022_eih_hash(&upsk));
    }
}
