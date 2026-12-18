// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Pinned-key verification of the release `.asc` sidecars.
//!
//! Since the self-hosted release channel this is the update anchor on EVERY
//! platform, Windows included (`updater::download_asset`): Windows used to be
//! anchored by Authenticode + a signer-name check
//! (`code_signature::verify_publisher`), which no artifact this project
//! builds can satisfy (unsigned by policy, `docs/local-build.md`). Before
//! that, the `.deb` and `.pkg` had no equivalent: their SHA256 arrives in the SAME manifest, from the SAME
//! origin, as the download URL — a transport check, not a tamper anchor —
//! so anything able to serve the manifest could serve matching "proof".
//! Every release since rc.458 ships detached GPG signatures, but a key
//! fetched from the release is that same-channel failure again. This
//! module is the missing half: the release signing key is **compiled into
//! the binary**, and the updater refuses a Linux/macOS artifact whose
//! `.asc` does not verify against it.
//!
//! It lives in `tunnel-core` since FR-97 P6b, so the tunnel CLI's
//! `mh self-update` refuses its own artifacts the same way, on every
//! OS. The agent re-exports it as `meshharbord::pgp_verify`.
//!
//! Scope is deliberately narrow — this is NOT an OpenPGP implementation.
//! It verifies exactly the shape our CI emits (`gpg --armor --detach-sign`
//! with an ed25519 key): one v4 signature packet, class 0x00 (binary
//! document), algorithm 22 (EdDSA), SHA-256 or SHA-512. Anything else is
//! refused with a message naming what was found. The actual cryptography
//! is `ring`'s ed25519 (already in this workspace's graph — the tunnel
//! stack is ring-only by invariant) plus `sha2`; the code here only
//! parses RFC 4880 framing and builds the v4 hash trailer.
//!
//! Key rotation requires a new binary: the pin is compiled in. Normally a
//! release containing the new pin is signed by the still-held old key first.
//! On 2026-12-18 the user explicitly authorized replacing the unavailable
//! 2026-11-14 key and a one-time controlled bootstrap. There is NO overlap or
//! disabled check: old-pin clients refuse new-key signatures until externally
//! upgraded once.

use anyhow::{Context, Result, bail};

/// The ed25519 public point of the release SIGNING subkey, pinned.
///
/// User-authorized replacement generated 2026-12-18. Signing subkey
/// `C1C8755E7D7FAB495FEA70D59E801C82C6280A46` (key id `9E801C82C6280A46`),
/// certified by the certify-only primary
/// `01E81A1DA8FE2322671B4C9CA2B62EF3F63E8667`. Secret material never enters
/// this repository. This replaces the unavailable 2026-11-14 signing subkey
/// `8DA83F223C23F4EE02B86FF30CB5688FB46980E8`; no old-key overlap is possible.
/// Existing clients require the explicitly authorized one-time controlled
/// bootstrap, retaining their configuration, identity and installation scope.
/// Subsequent built-in updates must pass this new pin normally.
///
/// The canonical armored key lives at
/// `scripts/signing/gpg/meshharbor-release-pubkey.asc`;
/// `pinned_key_matches_committed_pubkey` re-derives this constant from that
/// file so the two can never drift silently.
pub const PINNED_RELEASE_SIGNING_KEY: [u8; 32] = [
    0xfe, 0xdf, 0x04, 0x14, 0x78, 0x01, 0x96, 0x85, 0x3e, 0xd9, 0x4c, 0x28, 0xe1, 0xf7, 0x53, 0x1c,
    0xdc, 0x55, 0xe8, 0x29, 0xb0, 0x4f, 0x1a, 0x98, 0xbb, 0x99, 0xb6, 0xdc, 0x54, 0xcd, 0x01, 0x8a,
];

/// Verify `artifact` against the armored detached signature `asc`, using
/// the pinned release key. The error is the refusal reason, ready for the
/// updater's fail-closed path.
pub fn verify_release_artifact(artifact: &[u8], asc: &str) -> Result<()> {
    verify_detached(artifact, asc, &PINNED_RELEASE_SIGNING_KEY)
}

/// Strip the ASCII armor (RFC 4880 §6.2) and return the binary payload.
/// The CRC-24 line is verified when present — it catches truncation and
/// copy-paste damage with a better message than "bad signature".
fn dearmor(asc: &str) -> Result<Vec<u8>> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    let mut in_body = false;
    let mut seen_begin = false;
    let mut b64 = String::new();
    let mut crc_line: Option<String> = None;
    for line in asc.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with("-----BEGIN PGP ") {
            seen_begin = true;
            continue;
        }
        if line.starts_with("-----END PGP ") {
            break;
        }
        if !seen_begin {
            continue;
        }
        if !in_body {
            // Armor headers run until the first empty line. A body with no
            // headers starts immediately, so a base64-looking line before
            // any empty line is the body too.
            if line.is_empty() {
                in_body = true;
                continue;
            }
            if line.contains(": ") {
                continue; // Version:, Comment:, …
            }
            in_body = true;
        }
        if let Some(crc) = line.strip_prefix('=') {
            crc_line = Some(crc.to_string());
            continue;
        }
        b64.push_str(line);
    }
    if !seen_begin {
        bail!("not an ASCII-armored PGP block (no BEGIN line)");
    }
    let data = STANDARD
        .decode(b64.as_bytes())
        .context("armor body is not valid base64")?;
    if let Some(crc) = crc_line {
        let want = STANDARD
            .decode(crc.as_bytes())
            .context("armor CRC line is not valid base64")?;
        let got = crc24(&data);
        if want.len() != 3 || want != got {
            bail!("armor CRC-24 mismatch — the signature file is corrupt or truncated");
        }
    }
    Ok(data)
}

/// CRC-24 as specified in RFC 4880 §6.1.
fn crc24(data: &[u8]) -> Vec<u8> {
    const INIT: u32 = 0x00B7_04CE;
    const POLY: u32 = 0x0186_4CFB;
    let mut crc = INIT;
    for &b in data {
        crc ^= (b as u32) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= POLY;
            }
        }
    }
    vec![(crc >> 16) as u8, (crc >> 8) as u8, crc as u8]
}

/// The pieces of a v4 signature packet the verification needs.
struct SigPacket {
    hash_algo: u8,
    /// The hashed-subpackets region VERBATIM (its bytes are part of the
    /// signed data — reserialising would break the signature).
    hashed_subpackets: Vec<u8>,
    /// High 16 bits of the expected digest — a cheap pre-check that turns
    /// "bad signature" into "wrong digest" when the artifact was swapped.
    left16: [u8; 2],
    /// The ed25519 signature, R ‖ S, each MPI left-padded to 32 bytes.
    signature: [u8; 64],
}

/// Parse the single signature packet our CI emits. Multi-packet input is
/// refused: a detached signature file with trailing packets is not ours.
fn parse_signature_packet(data: &[u8]) -> Result<SigPacket> {
    let mut r = Reader(data);

    // Packet header. gpg emits old-format tag 2 here; accept old format
    // with 1/2/4-byte lengths and new format with 1/2/5-byte lengths.
    let ctb = r.u8().context("empty signature data")?;
    if ctb & 0x80 == 0 {
        bail!("not an OpenPGP packet (bad CTB 0x{ctb:02x})");
    }
    let (tag, body_len) = if ctb & 0x40 == 0 {
        // Old format: tag in bits 5..2, length type in bits 1..0.
        let tag = (ctb >> 2) & 0x0f;
        let len = match ctb & 0x03 {
            0 => r.u8()? as usize,
            1 => r.u16()? as usize,
            2 => r.u32()? as usize,
            _ => bail!("indeterminate-length packet is not a detached signature"),
        };
        (tag, len)
    } else {
        // New format: tag in bits 5..0, then a variable-length length.
        let tag = ctb & 0x3f;
        let first = r.u8()?;
        let len = match first {
            0..=191 => first as usize,
            192..=223 => {
                let second = r.u8()?;
                (((first as usize) - 192) << 8) + second as usize + 192
            }
            255 => r.u32()? as usize,
            _ => bail!("partial-length packet is not a detached signature"),
        };
        (tag, len)
    };
    if tag != 2 {
        bail!("expected a signature packet (tag 2), found tag {tag}");
    }
    let body = r.take(body_len).context("signature packet truncated")?;
    if !r.0.is_empty() {
        bail!(
            "trailing data after the signature packet ({} bytes) — not a plain detached signature",
            r.0.len()
        );
    }
    let mut b = Reader(body);

    let version = b.u8()?;
    if version != 4 {
        bail!("unsupported signature version {version} (our releases sign v4)");
    }
    let sig_class = b.u8()?;
    if sig_class != 0x00 {
        bail!("unsupported signature class 0x{sig_class:02x} (expected 0x00, binary document)");
    }
    let pk_algo = b.u8()?;
    if pk_algo != 22 {
        bail!("unsupported public-key algorithm {pk_algo} (expected 22, EdDSA/ed25519)");
    }
    let hash_algo = b.u8()?;
    if hash_algo != 8 && hash_algo != 10 {
        bail!("unsupported hash algorithm {hash_algo} (expected SHA-256 or SHA-512)");
    }
    let hashed_len = b.u16()? as usize;
    let hashed_subpackets = b
        .take(hashed_len)
        .context("hashed subpackets truncated")?
        .to_vec();
    let unhashed_len = b.u16()? as usize;
    let _ = b
        .take(unhashed_len)
        .context("unhashed subpackets truncated")?;
    let left16 = [b.u8()?, b.u8()?];

    // Two MPIs (R, S), each ≤ 32 bytes for ed25519, left-padded to 32.
    let mut signature = [0u8; 64];
    for half in 0..2 {
        let bits = b.u16()? as usize;
        let bytes = bits.div_ceil(8);
        if bytes > 32 {
            bail!("signature MPI is {bytes} bytes — not an ed25519 scalar");
        }
        let mpi = b.take(bytes).context("signature MPI truncated")?;
        signature[half * 32 + (32 - bytes)..half * 32 + 32].copy_from_slice(mpi);
    }

    Ok(SigPacket {
        hash_algo,
        hashed_subpackets,
        left16,
        signature,
    })
}

/// Verify `artifact` against an armored detached signature with an explicit
/// key — the pin-free core, so tests can use a throwaway fixture key.
fn verify_detached(artifact: &[u8], asc: &str, pubkey: &[u8; 32]) -> Result<()> {
    let packet = dearmor(asc)?;
    let sig = parse_signature_packet(&packet)?;

    // RFC 4880 §5.2.4 — the digest covers the artifact, then the signature
    // packet's own v4 prefix through the hashed subpackets, then a final
    // trailer of 0x04 0xFF and the byte count of that prefix.
    let hashed_len = sig.hashed_subpackets.len();
    let mut trailer = Vec::with_capacity(6 + hashed_len + 6);
    trailer.push(0x04); // version
    trailer.push(0x00); // class: binary document
    trailer.push(22); // pk algo: EdDSA
    trailer.push(sig.hash_algo);
    trailer.extend_from_slice(&(hashed_len as u16).to_be_bytes());
    trailer.extend_from_slice(&sig.hashed_subpackets);
    let prefix_len = trailer.len() as u32;
    trailer.extend_from_slice(&[0x04, 0xFF]);
    trailer.extend_from_slice(&prefix_len.to_be_bytes());

    let digest: Vec<u8> = match sig.hash_algo {
        8 => {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(artifact);
            h.update(&trailer);
            h.finalize().to_vec()
        }
        10 => {
            use sha2::{Digest, Sha512};
            let mut h = Sha512::new();
            h.update(artifact);
            h.update(&trailer);
            h.finalize().to_vec()
        }
        other => bail!("unsupported hash algorithm {other}"),
    };

    if digest[..2] != sig.left16 {
        bail!(
            "digest prefix mismatch (expected {:02x}{:02x}, computed {:02x}{:02x}) — \
             the signature is for DIFFERENT bytes than this artifact",
            sig.left16[0],
            sig.left16[1],
            digest[0],
            digest[1]
        );
    }

    // OpenPGP EdDSA signs the HASH VALUE (the ed25519 message input is the
    // digest itself, not the raw artifact).
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, pubkey)
        .verify(&digest, &sig.signature)
        .map_err(|_| {
            anyhow::anyhow!(
                "ed25519 signature verification FAILED against the pinned release key — \
                 this artifact was not signed by MeshHarbor Release Signing"
            )
        })
}

/// Tiny cursor over a byte slice; every read is bounds-checked so a
/// truncated or hostile `.asc` degrades to an error, never a panic.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Result<u8> {
        let (&b, rest) = self.0.split_first().context("unexpected end of packet")?;
        self.0 = rest;
        Ok(b)
    }
    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            bail!(
                "unexpected end of packet (wanted {n} bytes, have {})",
                self.0.len()
            );
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A throwaway ed25519 key + a message it signed, generated once with
    /// gpg 2.4.8 in an isolated GNUPGHOME (2026-08-26). The key exists
    /// nowhere else; these bytes are test vectors, not secrets.
    const FIXTURE_MSG: &[u8] = b"meshharbor pgp_verify fixture message v1\n";
    const FIXTURE_KEY: [u8; 32] = [
        0x33, 0x84, 0x7b, 0x0e, 0x3c, 0xe9, 0x79, 0xba, 0xb0, 0x87, 0xfa, 0xd6, 0xce, 0xd4, 0x99,
        0x26, 0x7c, 0xea, 0xf2, 0x07, 0xe3, 0x24, 0x04, 0x97, 0xcb, 0xcb, 0x3f, 0x6a, 0x29, 0x23,
        0x1c, 0x02,
    ];
    const FIXTURE_ASC: &str = "-----BEGIN PGP SIGNATURE-----\n\n\
iHUEABYKAB0WIQT5HAAzcK+uvp6HPP9btTenQXlVcAUCavAr5AAKCRBbtTenQXlV\n\
cOQUAP4+Pzaeo/BJuXb1y7QGSXA41nWXaAAA2u5R0xCtACRK0QEAtHrUeLxTe9Y4\n\
LSPRvB0G9xGjssS7PG6iG4Tedn3r8g4=\n\
=lGyI\n\
-----END PGP SIGNATURE-----\n";

    /// Public proof signed by the replacement subkey on 2026-12-18. Only
    /// message/signature bytes are fixtures; no secret material is embedded.
    const PINNED_KEY_VECTOR_MSG: &[u8] = b"MeshHarbor authorized signing-key rotation 2026-12-18\n";
    const PINNED_KEY_VECTOR_ASC: &str = "-----BEGIN PGP SIGNATURE-----\n\n\
iHUEABYKAB0WIQTByHVefX+rSV/qcNWegByCxigKRgUCayVYrAAKCRCegByCxigK\n\
RlLiAQCXJyR7h7vJlr4yImW6wUK0IjvL1wX5GhUW1rdtfm45/wD/YaxTxpLJdtLr\n\
a2dIt3Vyav4FRmXV95SMtj+FNOh/Zws=\n\
=Nsbo\n\
-----END PGP SIGNATURE-----\n";
    const RESTORED_KEY_VECTOR_ASC: &str = "-----BEGIN PGP SIGNATURE-----\n\n\
iHUEABYKAB0WIQTByHVefX+rSV/qcNWegByCxigKRgUCayVYrQAKCRCegByCxigK\n\
RmOvAP9Q758B0ajD9q+uAEe4e6hbG2ZJ1gO54tAlzdsO4iCTHwEA4cpdPVIl0Caf\n\
rUO2UQ4RMGtAELcRuuVJaFOp3nOLaAI=\n\
=C+Du\n\
-----END PGP SIGNATURE-----\n";
    const PREVIOUS_KEY_VECTOR_MSG: &[u8] = b"MeshHarbor authorized signing-key rotation 2026-11-14\n";
    const PREVIOUS_KEY_VECTOR_ASC: &str = "-----BEGIN PGP SIGNATURE-----\n\n\
iHUEABYKAB0WIQSNqD8iPCP07gK4b/MMtWiPtGmA6AUCaviAewAKCRAMtWiPtGmA\n\
6HcyAQDHAnYiXcmTKwzct4XX+SMd2p7ZyPHoCanBoqK7DTqV1gEAjLKYQ0KrQuus\n\
8qSYQw7lxMhxnxkfssnmKSCkJ2vPyw4=\n\
=O6ux\n\
-----END PGP SIGNATURE-----\n";

    #[test]
    fn a_signature_by_the_pinned_key_verifies_and_a_flipped_byte_fails() {
        verify_release_artifact(PINNED_KEY_VECTOR_MSG, PINNED_KEY_VECTOR_ASC)
            .expect("our own release signature must verify against the pin");
        let mut flipped = PINNED_KEY_VECTOR_MSG.to_vec();
        flipped[0] ^= 0x01;
        verify_release_artifact(&flipped, PINNED_KEY_VECTOR_ASC)
            .expect_err("a flipped byte must be refused");
        // And the fixture key's signature is still foreign to the pin.
        verify_release_artifact(FIXTURE_MSG, FIXTURE_ASC)
            .expect_err("a signature by any other key must be refused");
    }

    #[test]
    fn replacement_key_has_no_implicit_old_key_overlap() {
        let previous_key: [u8; 32] = [
            0xd7, 0x4a, 0xba, 0xf1, 0x3e, 0xc3, 0x2b, 0x85, 0x2e, 0x6c, 0x56, 0x50, 0xcd, 0xf8,
            0x36, 0x8d, 0xf9, 0x81, 0x00, 0x8c, 0x38, 0xd9, 0x9a, 0x62, 0x4f, 0x88, 0x43, 0xe7,
            0x77, 0xc1, 0xa0, 0xd2,
        ];
        verify_detached(PINNED_KEY_VECTOR_MSG, PINNED_KEY_VECTOR_ASC, &previous_key)
            .expect_err("old pin must refuse the replacement signature before bootstrap");
        verify_release_artifact(PREVIOUS_KEY_VECTOR_MSG, PREVIOUS_KEY_VECTOR_ASC)
            .expect_err("new pin must not silently retain trust in the unavailable key");
    }

    #[test]
    fn restored_replacement_key_public_proof_verifies() {
        verify_release_artifact(PINNED_KEY_VECTOR_MSG, RESTORED_KEY_VECTOR_ASC)
            .expect("public proof from the restored key must verify");
    }

    #[test]
    fn fixture_signature_verifies() {
        verify_detached(FIXTURE_MSG, FIXTURE_ASC, &FIXTURE_KEY)
            .expect("the fixture must verify against its own key");
    }

    #[test]
    fn tampered_artifact_is_refused() {
        let mut msg = FIXTURE_MSG.to_vec();
        msg[0] ^= 0x01;
        let err = verify_detached(&msg, FIXTURE_ASC, &FIXTURE_KEY)
            .expect_err("a flipped artifact byte must fail");
        // The left16 pre-check catches it with the sharper message.
        assert!(err.to_string().contains("digest prefix mismatch"), "{err}");
    }

    #[test]
    fn tampered_signature_is_refused() {
        // Flip one bit inside the base64 body (the CRC then also disagrees —
        // corruption must be caught no matter which check sees it first).
        let tampered = FIXTURE_ASC.replace("cOQUAP4+", "cOQUAP4/");
        verify_detached(FIXTURE_MSG, &tampered, &FIXTURE_KEY)
            .expect_err("a tampered signature body must fail");
    }

    #[test]
    fn wrong_key_is_refused() {
        let err = verify_detached(FIXTURE_MSG, FIXTURE_ASC, &PINNED_RELEASE_SIGNING_KEY)
            .expect_err("the fixture must NOT verify against the release key");
        assert!(err.to_string().contains("FAILED"), "{err}");
    }

    #[test]
    fn garbage_inputs_error_cleanly() {
        assert!(verify_detached(b"x", "not armor at all", &FIXTURE_KEY).is_err());
        assert!(
            verify_detached(
                b"x",
                "-----BEGIN PGP SIGNATURE-----\n\naGVsbG8=\n-----END PGP SIGNATURE-----\n",
                &FIXTURE_KEY
            )
            .is_err()
        );
        // Truncated mid-packet: valid armor, short body.
        assert!(
            verify_detached(
                b"x",
                "-----BEGIN PGP SIGNATURE-----\n\niHU=\n-----END PGP SIGNATURE-----\n",
                &FIXTURE_KEY
            )
            .is_err()
        );
    }

    /// The pin and the committed pubkey file must agree. This walks just
    /// enough of the key's packet framing (test-only — runtime never parses
    /// keys) to reach the SIGNING SUBKEY's ed25519 point: primary key
    /// packet (tag 6), user id (13), certification sig (2), subkey (14).
    #[test]
    fn pinned_key_matches_committed_pubkey() {
        let armored = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../scripts/signing/gpg/meshharbor-release-pubkey.asc"
        ));
        let data = dearmor(armored).expect("committed pubkey must dearmor");
        let mut r = Reader(&data);
        let mut subkey_point: Option<[u8; 32]> = None;
        while !r.0.is_empty() {
            let ctb = r.u8().unwrap();
            assert_ne!(ctb & 0x80, 0, "bad CTB in committed key");
            let (tag, len) = if ctb & 0x40 == 0 {
                let tag = (ctb >> 2) & 0x0f;
                let len = match ctb & 0x03 {
                    0 => r.u8().unwrap() as usize,
                    1 => r.u16().unwrap() as usize,
                    _ => panic!("unexpected length type in committed key"),
                };
                (tag, len)
            } else {
                let tag = ctb & 0x3f;
                let first = r.u8().unwrap();
                let len = match first {
                    0..=191 => first as usize,
                    192..=223 => (((first as usize) - 192) << 8) + r.u8().unwrap() as usize + 192,
                    255 => r.u32().unwrap() as usize,
                    _ => panic!("unexpected new-format length"),
                };
                (tag, len)
            };
            let body = r.take(len).unwrap();
            if tag == 14 {
                // v4, created(4), algo 22, oid-len, oid, MPI bitlen(2), 0x40, point.
                assert_eq!(body[0], 4, "subkey version");
                assert_eq!(body[5], 22, "subkey algo must be EdDSA");
                let oid_len = body[6] as usize;
                let mpi_start = 7 + oid_len + 2;
                assert_eq!(body[mpi_start], 0x40, "expected compressed-point prefix");
                let mut point = [0u8; 32];
                point.copy_from_slice(&body[mpi_start + 1..mpi_start + 33]);
                subkey_point = Some(point);
            }
        }
        let point = subkey_point.expect("committed key must contain a signing subkey");
        assert_eq!(
            point, PINNED_RELEASE_SIGNING_KEY,
            "the pinned constant no longer matches scripts/signing/gpg/meshharbor-release-pubkey.asc — \
             if the key was rotated on purpose, update the pin AND read the rotation note in the \
             module docs; a silent mismatch would freeze every Linux/macOS update"
        );
    }

    /// Verifies a REAL published artifact against the real pin. `#[ignore]`
    /// because it needs release files this repo does not carry:
    ///
    /// ```text
    /// # any artifact published with scripts/release-local.sh, plus its .asc
    /// MESHHARBOR_TEST_ARTIFACT=/srv/meshharbor-releases/agent-v0.4.152/meshharbord-0.4.152-x86_64-unknown-linux-gnu.deb \
    ///   cargo test -p meshharbor-tunnel-core --lib -- --ignored real_published_asc
    /// ```
    #[test]
    #[ignore = "needs a published release artifact; see the doc comment"]
    fn real_published_asc_verifies_and_a_flipped_byte_fails() {
        let artifact = std::env::var("MESHHARBOR_TEST_ARTIFACT")
            .expect("set MESHHARBOR_TEST_ARTIFACT to a downloaded release artifact");
        let bytes = std::fs::read(&artifact).expect("reading the artifact");
        let asc = std::fs::read_to_string(format!("{artifact}.asc"))
            .expect("reading the .asc next to the artifact");

        verify_release_artifact(&bytes, &asc)
            .expect("a genuine release artifact must verify against the pin");

        let mut flipped = bytes;
        let mid = flipped.len() / 2;
        flipped[mid] ^= 0x01;
        verify_release_artifact(&flipped, &asc)
            .expect_err("a flipped byte in the middle must be refused");
    }
}
