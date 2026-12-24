//! Pure-Rust TLS 1.3 **XTLS-REALITY** inbound server (`VlessRealityServer`).
//!
//! - Validates client REALITY `legacy_session_id` via X25519 ECDH + HKDF-SHA256 `"REALITY"`
//!   + AES-256-GCM(AAD = zeroed-sid ClientHello), checking timestamp skew and `short_id`.
//! - **Active-prober indistinguishability**: ANY unauthenticated connection, bad `short_id`,
//!   wrong key, or non-TLS probe is transparently proxied verbatim to `fallback_addr`
//!   (real `dest_sni` server)!
//! - Authenticated clients complete TLS 1.3 with an ephemeral Ed25519 certificate carrying
//!   `HMAC-SHA512(auth_key, ed25519_pubkey)`, authenticate their VLESS UUID against
//!   [`NodeAuthTable`], and route TCP/UDP through [`IngressRouter`] with live revocation!

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, anyhow, bail};
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha512;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::flow_proto::NodeAuthTable;
use crate::ingress::{
    INGRESS_HANDSHAKE_TIMEOUT, INGRESS_MAX_CONCURRENT_CONNS, IngressRouter, IngressServerHandle,
    RELAY_TCP_BUF_SIZE, relay_tcp_with_quota_and_carrier,
};
use crate::outbounds::vless::{
    RealityTlsStream, TLS_CS_AES_128_GCM_SHA256, Tls13CipherSuite, TrafficCipher, VLESS_CMD_TCP,
    VLESS_CMD_UDP, build_reality_temp_cert, derive_reality_auth_key, read_tls_record,
    read_vless_request_header,
};
use crate::types::CancelToken;

const REALITY_MAX_TIME_SKEW_SECS: i64 = 120;
const REALITY_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct VlessRealityServerConfig {
    pub listen_addr: SocketAddr,
    pub server_private_key: [u8; 32],
    pub allowed_short_ids: Vec<[u8; 8]>,
    pub dest_sni: String,
    /// Real upstream website / decoy destination for unauthenticated probers.
    pub fallback_addr: SocketAddr,
    /// Optional target Exit node ID when running as an Entry ingress server.
    pub default_exit_id: Option<String>,
}

pub struct VlessRealityServer;

impl VlessRealityServer {
    pub async fn start(
        cfg: VlessRealityServerConfig,
        auth_table: Arc<NodeAuthTable>,
        router: Arc<IngressRouter>,
    ) -> Result<IngressServerHandle> {
        let listener = TcpListener::bind(cfg.listen_addr)
            .await
            .with_context(|| format!("bind VlessRealityServer on {}", cfg.listen_addr))?;
        let local_addr = listener.local_addr()?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_notify = Arc::new(Notify::new());
        let cancel = CancelToken::new();
        let cfg = Arc::new(cfg);

        let sf = Arc::clone(&stop_flag);
        let sn = Arc::clone(&stop_notify);
        let cancel_loop = cancel.clone();
        let conn_sem = Arc::new(Semaphore::new(INGRESS_MAX_CONCURRENT_CONNS));
        let task = tokio::spawn(async move {
            let mut children = tokio::task::JoinSet::new();
            while !sf.load(Ordering::Relaxed) {
                while children.try_join_next().is_some() {}
                let permit = tokio::select! {
                    biased;
                    _ = cancel_loop.cancelled() => break,
                    _ = sn.notified() => break,
                    _ = children.join_next(), if !children.is_empty() => continue,
                    res = Arc::clone(&conn_sem).acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };
                tokio::select! {
                    biased;
                    _ = cancel_loop.cancelled() => break,
                    _ = sn.notified() => break,
                    res = listener.accept() => {
                        match res {
                            Ok((stream, peer)) => {
                                let _ = stream.set_nodelay(true);
                                let c = Arc::clone(&cfg);
                                let a = Arc::clone(&auth_table);
                                let r = Arc::clone(&router);
                                let cancel_conn = cancel_loop.clone();
                                children.spawn(async move {
                                    let _permit = permit;
                                    tokio::select! {
                                        biased;
                                        _ = cancel_conn.cancelled() => {}
                                        res = handle_reality_conn(stream, peer.ip(), c, a, r) => {
                                            if let Err(e) = res {
                                                tracing::debug!(
                                                    peer = %peer,
                                                    error = %e,
                                                    "VlessRealityServer connection ended with error"
                                                );
                                            }
                                        }
                                    }
                                });
                            }
                            Err(e) => {
                                tracing::debug!(%e, "VlessRealityServer accept error");
                            }
                        }
                    }
                }
            }
            children.abort_all();
            while children.join_next().await.is_some() {}
        });

        Ok(IngressServerHandle::new(
            local_addr,
            stop_flag,
            stop_notify,
            cancel,
            None,
            vec![task],
        ))
    }
}

struct ParsedRealityClientHello {
    client_random: [u8; 32],
    enc_sid: [u8; 32],
    sid_offset: usize,
    client_eph_pub: [u8; 32],
}

fn parse_client_hello_for_reality(hs: &[u8]) -> Option<ParsedRealityClientHello> {
    if hs.len() < 4 + 2 + 32 + 1 + 32 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let body_end = (4 + hs_len).min(hs.len());
    let mut pos = 4 + 2;
    if pos + 32 >= body_end {
        return None;
    }
    let client_random: [u8; 32] = hs[pos..pos + 32].try_into().ok()?;
    pos += 32;

    let sid_len = hs[pos] as usize;
    pos += 1;
    if sid_len != 32 || pos + 32 > body_end {
        return None;
    }
    let sid_offset = pos;
    let enc_sid: [u8; 32] = hs[pos..pos + 32].try_into().ok()?;
    pos += 32;

    if pos + 2 > body_end {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos = pos.checked_add(2 + cs_len)?;
    if pos >= body_end {
        return None;
    }
    let comp_len = hs[pos] as usize;
    pos = pos.checked_add(1 + comp_len)?;
    if pos + 2 > body_end {
        return None;
    }
    let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(body_end);

    let mut client_x25519: Option<[u8; 32]> = None;
    while pos + 4 <= ext_end {
        let et = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let el = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + el > ext_end {
            return None;
        }
        if et == 0x0033 && el >= 2 {
            // key_share client list: [list_len: 2][group: 2, key_len: 2, key_bytes]...
            let mut kp = pos + 2;
            let kend = pos + el;
            while kp + 4 <= kend {
                let grp = u16::from_be_bytes([hs[kp], hs[kp + 1]]);
                let klen = u16::from_be_bytes([hs[kp + 2], hs[kp + 3]]) as usize;
                kp += 4;
                if kp + klen > kend {
                    break;
                }
                if grp == 0x001D && klen == 32 {
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&hs[kp..kp + 32]);
                    client_x25519 = Some(pk);
                    break;
                }
                kp += klen;
            }
        }
        pos += el;
    }

    Some(ParsedRealityClientHello {
        client_random,
        enc_sid,
        sid_offset,
        client_eph_pub: client_x25519?,
    })
}

async fn transparent_fallback(mut client: TcpStream, raw_initial: &[u8], fallback: SocketAddr) {
    if let Ok(Ok(mut upstream)) = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect(fallback),
    )
    .await
    {
        if !raw_initial.is_empty() {
            if upstream.write_all(raw_initial).await.is_err() {
                return;
            }
        }
        let _ = tokio::io::copy_bidirectional_with_sizes(
            &mut client,
            &mut upstream,
            RELAY_TCP_BUF_SIZE,
            RELAY_TCP_BUF_SIZE,
        )
        .await;
    }
}

async fn handle_reality_conn(
    mut stream: TcpStream,
    client_ip: IpAddr,
    cfg: Arc<VlessRealityServerConfig>,
    auth_table: Arc<NodeAuthTable>,
    router: Arc<IngressRouter>,
) -> Result<()> {
    let handshake_deadline = tokio::time::Instant::now() + INGRESS_HANDSHAKE_TIMEOUT;
    // Buffer initial bytes so we can replay them verbatim to `fallback_addr` on any probe!
    let mut raw_init = vec![0u8; 5];
    if tokio::time::timeout_at(handshake_deadline, stream.read_exact(&mut raw_init))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_none()
    {
        return Ok(());
    }
    if raw_init[0] != 0x16 || raw_init[1] != 0x03 {
        // Non-TLS probe (e.g. plain HTTP GET) -> transparent fallback!
        transparent_fallback(stream, &raw_init, cfg.fallback_addr).await;
        return Ok(());
    }
    let rec_len = u16::from_be_bytes([raw_init[3], raw_init[4]]) as usize;
    if rec_len == 0 || rec_len > 16384 {
        transparent_fallback(stream, &raw_init, cfg.fallback_addr).await;
        return Ok(());
    }
    let mut ch_hs = vec![0u8; rec_len];
    if tokio::time::timeout_at(handshake_deadline, stream.read_exact(&mut ch_hs))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_none()
    {
        return Ok(());
    }
    raw_init.extend_from_slice(&ch_hs);

    let Some(parsed) = parse_client_hello_for_reality(&ch_hs) else {
        transparent_fallback(stream, &raw_init, cfg.fallback_addr).await;
        return Ok(());
    };

    // Attempt XTLS-REALITY SessionID decryption
    let server_static = X25519StaticSecret::from(cfg.server_private_key);
    let client_eph_pub = X25519PublicKey::from(parsed.client_eph_pub);
    let shared = server_static.diffie_hellman(&client_eph_pub);
    let Ok(auth_key) = derive_reality_auth_key(shared.as_bytes(), &parsed.client_random[..20])
    else {
        transparent_fallback(stream, &raw_init, cfg.fallback_addr).await;
        return Ok(());
    };

    let mut aad_ch = ch_hs.clone();
    aad_ch[parsed.sid_offset..parsed.sid_offset + 32].fill(0);
    let aead = Aes256Gcm::new_from_slice(&auth_key).unwrap();
    let Ok(plain_sid) = aead.decrypt(
        Nonce::from_slice(&parsed.client_random[20..32]),
        Payload {
            msg: &parsed.enc_sid,
            aad: &aad_ch,
        },
    ) else {
        // Unauthenticated TLS client or prober -> transparent fallback to real dest_sni!
        transparent_fallback(stream, &raw_init, cfg.fallback_addr).await;
        return Ok(());
    };

    if plain_sid.len() != 16 {
        transparent_fallback(stream, &raw_init, cfg.fallback_addr).await;
        return Ok(());
    }

    let client_ts = u32::from_be_bytes(plain_sid[4..8].try_into().unwrap()) as i64;
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    if (now_ts - client_ts).abs() > REALITY_MAX_TIME_SKEW_SECS {
        transparent_fallback(stream, &raw_init, cfg.fallback_addr).await;
        return Ok(());
    }

    let got_sid: [u8; 8] = plain_sid[8..16].try_into().unwrap();
    let sid_allowed = cfg
        .allowed_short_ids
        .iter()
        .any(|allowed| bool::from(allowed.ct_eq(&got_sid)));
    if !sid_allowed {
        transparent_fallback(stream, &raw_init, cfg.fallback_addr).await;
        return Ok(());
    }

    // REALITY SessionID authenticated! Complete TLS 1.3 handshake with ephemeral X25519 + Ed25519 temp cert.
    let mut srv_eph_seed = [0u8; 32];
    rand::rng().fill_bytes(&mut srv_eph_seed);
    let srv_eph = X25519StaticSecret::from(srv_eph_seed);
    let srv_eph_pub = X25519PublicKey::from(&srv_eph);
    let suite = Tls13CipherSuite::Aes128GcmSha256;

    let mut sh_exts = Vec::with_capacity(64);
    sh_exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]);
    sh_exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1D, 0x00, 0x20]);
    sh_exts.extend_from_slice(srv_eph_pub.as_bytes());

    let mut srv_random = [0u8; 32];
    rand::rng().fill_bytes(&mut srv_random);
    let mut sh_body = Vec::with_capacity(128);
    sh_body.extend_from_slice(&[0x03, 0x03]);
    sh_body.extend_from_slice(&srv_random);
    sh_body.push(32);
    sh_body.extend_from_slice(&parsed.enc_sid);
    sh_body.extend_from_slice(&TLS_CS_AES_128_GCM_SHA256.to_be_bytes());
    sh_body.push(0x00);
    sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
    sh_body.extend_from_slice(&sh_exts);

    let mut sh_hs = vec![
        0x02,
        ((sh_body.len() >> 16) & 0xFF) as u8,
        ((sh_body.len() >> 8) & 0xFF) as u8,
        (sh_body.len() & 0xFF) as u8,
    ];
    sh_hs.extend_from_slice(&sh_body);

    let mut rec = vec![
        0x16,
        0x03,
        0x03,
        ((sh_hs.len() >> 8) & 0xFF) as u8,
        (sh_hs.len() & 0xFF) as u8,
    ];
    rec.extend_from_slice(&sh_hs);
    stream.write_all(&rec).await?;

    let mut transcript = Vec::with_capacity(4096);
    transcript.extend_from_slice(&ch_hs);
    transcript.extend_from_slice(&sh_hs);

    let hs_shared = srv_eph.diffie_hellman(&client_eph_pub);
    let zero_key = vec![0u8; suite.hash_len()];
    let empty_hash = suite.hash(&[]);
    let early = suite.hkdf_extract(&zero_key, &zero_key);
    let d1 = suite.derive_secret(&early, b"derived", &empty_hash)?;
    let hs_secret = suite.hkdf_extract(&d1, hs_shared.as_bytes());
    let th1 = suite.hash(&transcript);
    let c_hs_sec = suite.derive_secret(&hs_secret, b"c hs traffic", &th1)?;
    let s_hs_sec = suite.derive_secret(&hs_secret, b"s hs traffic", &th1)?;
    let mut s_hs_c = TrafficCipher::from_traffic_secret(suite, &s_hs_sec)?;
    let mut c_hs_c = TrafficCipher::from_traffic_secret(suite, &c_hs_sec)?;

    // 1. EncryptedExtensions
    let ee = vec![0x08, 0, 0, 2, 0, 0];
    transcript.extend_from_slice(&ee);

    // 2. Temporary Ed25519 Certificate with HMAC-SHA512(auth_key, ed_pub)
    let mut ed_seed = [0u8; 32];
    rand::rng().fill_bytes(&mut ed_seed);
    let ed_sign = SigningKey::from_bytes(&ed_seed);
    let ed_pub = ed_sign.verifying_key().to_bytes();
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&auth_key)
        .map_err(|_| anyhow!("HMAC-SHA512 init failed"))?;
    mac.update(&ed_pub);
    let hmac_sig: [u8; 64] = mac.finalize().into_bytes().into();
    let cert_der = build_reality_temp_cert(&ed_pub, &hmac_sig);

    let mut cert_body = vec![0x00];
    let entry_len = 3 + cert_der.len() + 2;
    cert_body.extend_from_slice(&[
        ((entry_len >> 16) & 0xFF) as u8,
        ((entry_len >> 8) & 0xFF) as u8,
        (entry_len & 0xFF) as u8,
    ]);
    cert_body.extend_from_slice(&[
        ((cert_der.len() >> 16) & 0xFF) as u8,
        ((cert_der.len() >> 8) & 0xFF) as u8,
        (cert_der.len() & 0xFF) as u8,
    ]);
    cert_body.extend_from_slice(&cert_der);
    cert_body.extend_from_slice(&[0x00, 0x00]);
    let mut cert_msg = vec![
        0x0B,
        ((cert_body.len() >> 16) & 0xFF) as u8,
        ((cert_body.len() >> 8) & 0xFF) as u8,
        (cert_body.len() & 0xFF) as u8,
    ];
    cert_msg.extend_from_slice(&cert_body);
    transcript.extend_from_slice(&cert_msg);

    // 3. CertificateVerify signed by temporary Ed25519 key
    let th_cv = suite.hash(&transcript);
    let mut to_sign = vec![0x20u8; 64];
    to_sign.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    to_sign.extend_from_slice(&th_cv);
    let sig = ed_sign.sign(&to_sign).to_bytes();
    let mut cv_msg = vec![0x0F, 0, 0, 68, 0x08, 0x07, 0x00, 0x40];
    cv_msg.extend_from_slice(&sig);
    transcript.extend_from_slice(&cv_msg);

    // 4. Server Finished
    let sf_key = suite.hkdf_expand_label(&s_hs_sec, b"finished", &[], suite.hash_len())?;
    let th_sf = suite.hash(&transcript);
    let sf_mac = suite.hmac_verify_data(&sf_key, &th_sf)?;
    let mut sf_msg = vec![0x14, 0, 0, sf_mac.len() as u8];
    sf_msg.extend_from_slice(&sf_mac);
    transcript.extend_from_slice(&sf_msg);

    let mut flight = Vec::with_capacity(ee.len() + cert_msg.len() + cv_msg.len() + sf_msg.len());
    flight.extend_from_slice(&ee);
    flight.extend_from_slice(&cert_msg);
    flight.extend_from_slice(&cv_msg);
    flight.extend_from_slice(&sf_msg);
    let enc_flight = s_hs_c.encrypt_record(0x16, &flight)?;
    stream.write_all(&enc_flight).await?;
    stream.flush().await?;

    // Read & verify Client Finished within remaining pre-auth handshake deadline
    let sf_hash = suite.hash(&transcript);
    tokio::time::timeout_at(handshake_deadline, async {
        loop {
            let (hdr, body) = read_tls_record(&mut stream).await?;
            if hdr[0] == 0x14 {
                continue;
            }
            if hdr[0] != 0x17 {
                bail!("unexpected record type waiting for Client Finished");
            }
            let (ct, plain) = c_hs_c.decrypt_record(hdr, &body)?;
            if ct != 0x16 || plain.len() < 4 || plain[0] != 0x14 {
                bail!("expected Client Finished handshake message");
            }
            let fin_len = ((plain[1] as usize) << 16)
                | ((plain[2] as usize) << 8)
                | (plain[3] as usize);
            if plain.len() < 4 + fin_len {
                bail!("truncated Client Finished handshake message");
            }
            let c_fin_key =
                suite.hkdf_expand_label(&c_hs_sec, b"finished", &[], suite.hash_len())?;
            let expected_c_mac = suite.hmac_verify_data(&c_fin_key, &sf_hash)?;
            if !bool::from(expected_c_mac.as_slice().ct_eq(&plain[4..4 + fin_len])) {
                bail!("REALITY Client Finished MAC mismatch");
            }
            return Ok::<(), anyhow::Error>(());
        }
    })
    .await
    .map_err(|_| anyhow!("REALITY Client Finished timeout"))??;

    // Derive application keys & wrap into encrypted RealityTlsStream
    let d2 = suite.derive_secret(&hs_secret, b"derived", &empty_hash)?;
    let master = suite.hkdf_extract(&d2, &zero_key);
    let c_ap = suite.derive_secret(&master, b"c ap traffic", &sf_hash)?;
    let s_ap = suite.derive_secret(&master, b"s ap traffic", &sf_hash)?;
    let mut tls_stream = RealityTlsStream::new(
        stream,
        TrafficCipher::from_traffic_secret(suite, &s_ap)?,
        TrafficCipher::from_traffic_secret(suite, &c_ap)?,
    );

    // Read VLESS v0 request header and authenticate UUID against NodeAuthTable
    let (uuid, cmd, target) = tokio::time::timeout_at(
        handshake_deadline,
        read_vless_request_header(&mut tls_stream),
    )
    .await
    .map_err(|_| anyhow!("VLESS request header handshake timeout"))??;
    let initial_exit = if router.is_exit_only() {
        cfg.default_exit_id.as_deref().or_else(|| router.node_id())
    } else {
        cfg.default_exit_id.as_deref()
    };
    let initial_require_direct = router.is_exit_only();
    let (user, mut revoke) = auth_table
        .authenticate_vless_uuid_for_peer(&uuid, initial_exit, initial_require_direct, client_ip)
        .map_err(|st| anyhow!("VLESS UUID auth failed ({st:?})"))?;

    // Resolve per-flow Entry->Exit transit vs direct Exit egress policy (enforcing allow_direct_exit!)
    let peer_is_transit = auth_table.is_authorized_public_transit_peer(&user.user_id, client_ip);
    let (effective_exit, require_direct) = router.resolve_public_flow_policy_for_peer(
        &user,
        cfg.default_exit_id.as_deref(),
        &target,
        peer_is_transit,
    )?;
    revoke.narrow_scope(effective_exit, require_direct);
    if !revoke.is_valid() {
        bail!("VLESS flow rejected by direct-exit or exit-grant policy");
    }

    let mut permit = auth_table
        .check_and_acquire_flow(&user.user_id, Some(client_ip))
        .map_err(|reason| anyhow!("VLESS quota/limit rejected: {reason}"))?;
    if router.is_public_flow_transit(&user, cfg.default_exit_id.as_deref(), &target) {
        permit.set_billable(false);
    }
    let permit = Arc::new(permit);

    match cmd {
        VLESS_CMD_TCP => {
            let mut outbound = router
                .dispatch_tcp_checked_with_peer_and_permit(
                    &user,
                    cfg.default_exit_id.as_deref(),
                    &target,
                    require_direct,
                    Some(client_ip),
                    Some(Arc::clone(&permit)),
                )
                .await?;
            // Send VLESS v0 response header `[version=0, addons_len=0]`
            tls_stream.write_all(&[0x00, 0x00]).await?;
            tls_stream.flush().await?;
            relay_tcp_with_quota_and_carrier(
                &mut tls_stream,
                &mut outbound,
                &mut revoke,
                &permit,
                Some(auth_table.carrier_meter().as_ref()),
            )
            .await;
        }
        VLESS_CMD_UDP => {
            let udp = router
                .dispatch_udp_checked(
                    &user,
                    cfg.default_exit_id.as_deref(),
                    &target,
                    require_direct,
                )
                .await?;
            tls_stream.write_all(&[0x00, 0x00]).await?;
            tls_stream.flush().await?;
            let (mut rd, mut wr) = tokio::io::split(tls_stream);
            let udp: Arc<dyn crate::outbounds::OutboundUdpSocket> = Arc::from(udp);
            let started = Instant::now();
            let last_activity_ms = AtomicU64::new(0);

            let upstream = async {
                loop {
                    if auth_table.is_carrier_hard_exhausted() {
                        break;
                    }
                    let mut lb = [0u8; 2];
                    if rd.read_exact(&mut lb).await.is_err() {
                        break;
                    }
                    let n = u16::from_be_bytes(lb) as usize;
                    let mut data = vec![0u8; n];
                    if rd.read_exact(&mut data).await.is_err() {
                        break;
                    }
                    last_activity_ms
                        .store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                    if !permit.consume_tx(data.len()).await {
                        break;
                    }
                    if udp.send_to(&data, &target).await.is_err() {
                        break;
                    }
                    if !auth_table.record_carrier_bytes(data.len() as u64, 0) {
                        break;
                    }
                }
            };
            let downstream = async {
                let mut rbuf = vec![0u8; 4096];
                loop {
                    if auth_table.is_carrier_hard_exhausted() {
                        break;
                    }
                    match udp.recv_from(&mut rbuf).await {
                        Ok((n, _src)) => {
                            last_activity_ms
                                .store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                            if !permit.consume_rx(n).await {
                                break;
                            }
                            if n <= u16::MAX as usize {
                                let mut frame = Vec::with_capacity(2 + n);
                                frame.extend_from_slice(&(n as u16).to_be_bytes());
                                frame.extend_from_slice(&rbuf[..n]);
                                if wr.write_all(&frame).await.is_err() {
                                    break;
                                }
                                let _ = wr.flush().await;
                                if !auth_table.record_carrier_bytes(0, n as u64) {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
            };
            let idle_watchdog = async {
                loop {
                    let now_ms = started.elapsed().as_millis() as u64;
                    let last_ms = last_activity_ms.load(Ordering::Relaxed);
                    let elapsed = Duration::from_millis(now_ms.saturating_sub(last_ms));
                    if elapsed >= REALITY_UDP_IDLE_TIMEOUT {
                        break;
                    }
                    tokio::time::sleep(REALITY_UDP_IDLE_TIMEOUT - elapsed).await;
                }
            };
            tokio::select! {
                _ = revoke.cancelled() => {}
                _ = idle_watchdog => {}
                _ = upstream => {}
                _ = downstream => {}
            }
        }
        other => bail!("unsupported VLESS command 0x{other:02x}"),
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow_proto::{UserVpnGrant, derive_vless_uuid, now_unix_ms};
    use crate::ingress::IngressNodeRole;
    use crate::outbounds::Outbound;
    use crate::outbounds::vless::VlessOutbound;
    use crate::subscription::RealityConfig;
    use crate::types::{NoopSocketBinder, TargetAddr};
    use base64::Engine as _;
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr};
    use uuid::Uuid;

    #[tokio::test]
    async fn vless_reality_server_client_handshake_and_prober_fallback() {
        // 1. Decoy fallback website (simulating real dest_sni server)
        let decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_addr = decoy.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = decoy.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nREAL-DECOY")
                        .await;
                });
            }
        });

        // 2. Target echo destination behind Exit
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let priv_bytes = [0x31u8; 32];
        let srv_static = X25519StaticSecret::from(priv_bytes);
        let srv_pub = X25519PublicKey::from(&srv_static);
        let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(srv_pub.as_bytes());
        let short_id = [0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 0];

        let token = [0x55u8; 32];
        let vless_uuid = Uuid::from_bytes(derive_vless_uuid(&token));
        let auth = NodeAuthTable::new();
        let mut exits = HashSet::new();
        exits.insert("exit-sg".to_string());
        auth.upsert_with_raw_token(
            &token,
            UserVpnGrant {
                user_id: "bob".into(),
                credential_rev: 3,
                allowed_exit_ids: exits,
                allow_direct_exit: true,
                expires_at_ms: now_unix_ms() + 60_000,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
        );

        let router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "exit-sg".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        router.set_dns_override("app.target.test", IpAddr::V4(Ipv4Addr::LOCALHOST));

        let srv = VlessRealityServer::start(
            VlessRealityServerConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                server_private_key: priv_bytes,
                allowed_short_ids: vec![short_id],
                dest_sni: "www.apple.com".into(),
                fallback_addr: decoy_addr,
                default_exit_id: None,
            },
            Arc::clone(&auth),
            router,
        )
        .await
        .unwrap();

        // A. Genuine VLESS-REALITY client completes full TLS 1.3 handshake + echoes payload
        let client = VlessOutbound::new(
            "reality-cli".into(),
            "127.0.0.1".into(),
            srv.local_addr().port(),
            &vless_uuid.to_string(),
            None,
            true,
            Some("www.apple.com".into()),
            false,
            vec![],
            "tcp".into(),
            None,
            None,
            Some(RealityConfig {
                public_key: pub_b64,
                short_id: "cafebabe".into(),
                server_name: "www.apple.com".into(),
                fingerprint: None,
            }),
            true,
            Arc::new(NoopSocketBinder),
            vec![],
        )
        .unwrap();

        let mut s = client
            .dial_tcp(&TargetAddr::Domain("app.target.test".into(), echo_port))
            .await
            .unwrap();
        s.write_all(b"reality-e2e-pass").await.unwrap();
        s.flush().await.unwrap();
        let mut resp = [0u8; 16];
        s.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"reality-e2e-pass");

        // B. Unauthenticated active prober gets transparently proxied to decoy website!
        let mut probe = TcpStream::connect(srv.local_addr()).await.unwrap();
        probe
            .write_all(b"GET / HTTP/1.1\r\nHost: www.apple.com\r\n\r\n")
            .await
            .unwrap();
        let mut pbuf = vec![0u8; 128];
        let n = probe.read(&mut pbuf).await.unwrap();
        let text = std::str::from_utf8(&pbuf[..n]).unwrap();
        assert!(text.contains("REAL-DECOY"), "expected decoy fallback, got: {text}");

        srv.stop().await;
    }
}
