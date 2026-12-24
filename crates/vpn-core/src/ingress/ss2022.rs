//! Pure-Rust **Shadowsocks-2022 (SIP022)** Multi-User EIH TCP + UDP ingress server.
//!
//! - Uses `2022-blake3-aes-256-gcm` (or `2022-blake3-aes-128-gcm`) with a server
//!   identity PSK (`server_ipsk`).
//! - Decrypts the 16-byte Extensible Identity Header (EIH) on every TCP connection
//!   and UDP datagram, recovering `BLAKE3(user_psk)[0..16]` and authenticating the
//!   user against [`NodeAuthTable`].
//! - Routes TCP & UDP to Exit egress or Entry -> Exit `MHVF1`, immediately cancelling
//!   active flows on user/exit revocation!

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, Semaphore, mpsc};

use crate::flow_proto::NodeAuthTable;
use crate::ingress::{
    INGRESS_HANDSHAKE_TIMEOUT, INGRESS_MAX_CONCURRENT_CONNS, INGRESS_MAX_UDP_SESSIONS,
    IngressRouter, IngressServerHandle, relay_tcp_with_quota_and_carrier,
};
use crate::outbounds::copy_vecdeque_to_readbuf;
use crate::outbounds::shadowsocks::{
    AEAD_TAG_LEN, ExpandedSsAead, SIP022_HEADER_TYPE_CLIENT, SIP022_HEADER_TYPE_SERVER,
    SIP022_MAX_PAYLOAD, SIP022_MAX_TIME_SKEW_SECS, SsCipherKind, aead_decrypt, aead_encrypt,
    aes_ecb_decrypt_block, aes_ecb_encrypt_block, decode_sip023_tcp_eih, decode_sip023_udp_eih,
    derive_subkey, increment_nonce_le, unix_timestamp_secs,
};
use crate::types::{AmortizedIdleState, CancelToken, SupervisedUdpFlowTable, TargetAddr};

const SS2022_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct Shadowsocks2022ServerConfig {
    pub listen_addr: SocketAddr,
    pub cipher: SsCipherKind,
    /// Server identity PSK (`iPSK`, 32 bytes for `2022-blake3-aes-256-gcm`, 16 for AES-128).
    pub server_ipsk: Vec<u8>,
    pub default_exit_id: Option<String>,
    pub enable_udp: bool,
}

pub struct Shadowsocks2022Server;

impl Shadowsocks2022Server {
    pub async fn start(
        cfg: Shadowsocks2022ServerConfig,
        auth_table: Arc<NodeAuthTable>,
        router: Arc<IngressRouter>,
    ) -> Result<IngressServerHandle> {
        if !matches!(
            cfg.cipher,
            SsCipherKind::Blake3Aes128Gcm2022 | SsCipherKind::Blake3Aes256Gcm2022
        ) {
            bail!("Shadowsocks2022Server EIH requires 2022-blake3-aes-128-gcm or 2022-blake3-aes-256-gcm");
        }
        if cfg.server_ipsk.len() != cfg.cipher.key_len() {
            bail!(
                "server_ipsk length {} != cipher key length {}",
                cfg.server_ipsk.len(),
                cfg.cipher.key_len()
            );
        }

        let (listener, local_addr, udp_sock) = if cfg.enable_udp && cfg.listen_addr.port() == 0 {
            let mut bound = None;
            let mut last_err = None;
            for _ in 0..16 {
                let tcp = TcpListener::bind(cfg.listen_addr)
                    .await
                    .with_context(|| format!("bind Shadowsocks2022Server TCP on {}", cfg.listen_addr))?;
                let addr = tcp.local_addr()?;
                match UdpSocket::bind(addr).await {
                    Ok(udp) => {
                        bound = Some((tcp, addr, Some(Arc::new(udp))));
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                    }
                }
            }
            match bound {
                Some(triple) => triple,
                None => {
                    return Err(anyhow!(
                        "bind Shadowsocks2022Server TCP+UDP ephemeral pair on {}: {}",
                        cfg.listen_addr,
                        last_err.map(|e| e.to_string()).unwrap_or_else(|| "exhausted retries".into())
                    ));
                }
            }
        } else {
            let listener = TcpListener::bind(cfg.listen_addr)
                .await
                .with_context(|| format!("bind Shadowsocks2022Server TCP on {}", cfg.listen_addr))?;
            let local_addr = listener.local_addr()?;
            let udp_sock = if cfg.enable_udp {
                Some(Arc::new(
                    UdpSocket::bind(local_addr)
                        .await
                        .with_context(|| format!("bind Shadowsocks2022Server UDP on {local_addr}"))?,
                ))
            } else {
                None
            };
            (listener, local_addr, udp_sock)
        };

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_notify = Arc::new(Notify::new());
        let cancel = CancelToken::new();
        let cfg = Arc::new(cfg);

        let mut tasks = Vec::new();

        // TCP accept loop
        let sf = Arc::clone(&stop_flag);
        let sn = Arc::clone(&stop_notify);
        let cancel_tcp = cancel.clone();
        let c_tcp = Arc::clone(&cfg);
        let a_tcp = Arc::clone(&auth_table);
        let r_tcp = Arc::clone(&router);
        let conn_sem = Arc::new(Semaphore::new(INGRESS_MAX_CONCURRENT_CONNS));
        tasks.push(tokio::spawn(async move {
            let mut children = tokio::task::JoinSet::new();
            while !sf.load(Ordering::Relaxed) {
                while children.try_join_next().is_some() {}
                let permit = tokio::select! {
                    biased;
                    _ = cancel_tcp.cancelled() => break,
                    _ = sn.notified() => break,
                    _ = children.join_next(), if !children.is_empty() => continue,
                    res = Arc::clone(&conn_sem).acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };
                tokio::select! {
                    biased;
                    _ = cancel_tcp.cancelled() => break,
                    _ = sn.notified() => break,
                    res = listener.accept() => {
                        if let Ok((stream, peer)) = res {
                            let _ = stream.set_nodelay(true);
                            let c = Arc::clone(&c_tcp);
                            let a = Arc::clone(&a_tcp);
                            let r = Arc::clone(&r_tcp);
                            let cancel_conn = cancel_tcp.clone();
                            children.spawn(async move {
                                let _permit = permit;
                                tokio::select! {
                                    biased;
                                    _ = cancel_conn.cancelled() => {}
                                    res = handle_ss2022_tcp(stream, peer.ip(), c, a, r) => {
                                        if let Err(e) = res {
                                            tracing::debug!(
                                                peer = %peer,
                                                error = %e,
                                                "Shadowsocks2022Server TCP connection ended with error"
                                            );
                                        }
                                    }
                                }
                            });
                        }
                    }
                }
            }
            children.abort_all();
            while children.join_next().await.is_some() {}
        }));

        // UDP receive loop (optional)
        if let Some(udp) = udp_sock {
            let sf = Arc::clone(&stop_flag);
            let sn = Arc::clone(&stop_notify);
            let cancel_udp = cancel.clone();
            tasks.push(tokio::spawn(async move {
                run_ss2022_udp(udp, cfg, auth_table, router, sf, sn, cancel_udp).await;
            }));
        }

        Ok(IngressServerHandle::new(
            local_addr,
            stop_flag,
            stop_notify,
            cancel,
            None,
            tasks,
        ))
    }
}

async fn handle_ss2022_tcp(
    mut stream: TcpStream,
    client_ip: IpAddr,
    cfg: Arc<Shadowsocks2022ServerConfig>,
    auth_table: Arc<NodeAuthTable>,
    router: Arc<IngressRouter>,
) -> Result<()> {
    let handshake_deadline = tokio::time::Instant::now() + INGRESS_HANDSHAKE_TIMEOUT;
    let salt_len = cfg.cipher.salt_len();
    let mut req_salt = vec![0u8; salt_len];
    let mut eih = [0u8; 16];
    tokio::time::timeout_at(handshake_deadline, async {
        stream.read_exact(&mut req_salt).await?;
        stream.read_exact(&mut eih).await?;
        Ok::<(), io::Error>(())
    })
    .await
    .map_err(|_| anyhow!("SS2022 pre-auth salt/EIH handshake timeout"))??;
    let user_hash = decode_sip023_tcp_eih(&cfg.server_ipsk, &eih, &req_salt)?;

    let initial_exit = if router.is_exit_only() {
        cfg.default_exit_id.as_deref().or_else(|| router.node_id())
    } else {
        cfg.default_exit_id.as_deref()
    };
    let initial_require_direct = router.is_exit_only();
    let (user, user_psk, mut revoke) = auth_table
        .authenticate_ss2022_eih_for_peer(&user_hash, initial_exit, initial_require_direct, client_ip)
        .map_err(|st| anyhow!("SS2022 EIH auth failed ({st:?})"))?;
    let mut permit = auth_table
        .check_and_acquire_flow(&user.user_id, Some(client_ip))
        .map_err(|reason| anyhow!("SS2022 quota/limit rejected: {reason}"))?;

    let upsk = &user_psk[..cfg.cipher.key_len()];
    let rx_subkey = derive_subkey(cfg.cipher, upsk, &req_salt)?;
    let mut rx_nonce = [0u8; 12];

    // Decrypt fixed client header: [type=0(1B) | ts(8B BE) | var_len(2B BE)]
    let mut enc_fixed = [0u8; 11 + AEAD_TAG_LEN];
    tokio::time::timeout_at(handshake_deadline, stream.read_exact(&mut enc_fixed))
        .await
        .map_err(|_| anyhow!("SS2022 fixed header handshake timeout"))??;
    let fixed = aead_decrypt(cfg.cipher, &rx_subkey, &rx_nonce, &enc_fixed)?;
    increment_nonce_le(&mut rx_nonce);
    if fixed.len() != 11 || fixed[0] != SIP022_HEADER_TYPE_CLIENT {
        bail!("invalid SS2022 client fixed header");
    }
    let ts = u64::from_be_bytes(fixed[1..9].try_into().unwrap());
    let now = unix_timestamp_secs();
    if (ts as i64).saturating_sub(now as i64).abs() > SIP022_MAX_TIME_SKEW_SECS {
        bail!("SS2022 client timestamp replay rejected");
    }
    let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
    if var_len == 0 || var_len > 4096 {
        bail!("invalid SS2022 variable header length {var_len}");
    }

    // Decrypt variable header: [SOCKS5 target | pad_len(2B BE) | padding | optional initial payload]
    let mut enc_var = vec![0u8; var_len + AEAD_TAG_LEN];
    tokio::time::timeout_at(handshake_deadline, stream.read_exact(&mut enc_var))
        .await
        .map_err(|_| anyhow!("SS2022 variable header handshake timeout"))??;
    let var = aead_decrypt(cfg.cipher, &rx_subkey, &rx_nonce, &enc_var)?;
    increment_nonce_le(&mut rx_nonce);
    let (target, consumed) = TargetAddr::decode_socks5(&var)?;
    if consumed + 2 > var.len() {
        bail!("truncated SS2022 variable header padding");
    }
    let pad_len = u16::from_be_bytes([var[consumed], var[consumed + 1]]) as usize;
    let init_payload_off = consumed + 2 + pad_len;
    if init_payload_off > var.len() {
        bail!("invalid SS2022 padding length");
    }
    let init_payload = var[init_payload_off..].to_vec();

    // Enforce per-flow Entry->Exit transit vs direct Exit egress policy (including allow_direct_exit!)
    let peer_is_transit = auth_table.is_authorized_public_transit_peer(&user.user_id, client_ip);
    let (effective_exit, require_direct) = router.resolve_public_flow_policy_for_peer(
        &user,
        cfg.default_exit_id.as_deref(),
        &target,
        peer_is_transit,
    )?;
    revoke.narrow_scope(effective_exit, require_direct);
    if !revoke.is_valid() {
        bail!("SS2022 TCP flow rejected by direct-exit or exit-grant policy");
    }

    if router.is_public_flow_transit(&user, cfg.default_exit_id.as_deref(), &target) {
        permit.set_billable(false);
    }
    let permit = Arc::new(permit);

    // Dial target via IngressRouter (Exit egress or Entry -> Exit transit)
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
    if !init_payload.is_empty() {
        if !permit.consume_tx(init_payload.len()).await {
            return Ok(());
        }
        outbound.write_all(&init_payload).await?;
        if !auth_table.record_carrier_bytes(init_payload.len() as u64, 0) {
            return Ok(());
        }
    }

    // Prepare SIP022 server response salt & AEAD cipher; defer writing the fixed
    // response header until the first upstream payload chunk so `initial_payload_len > 0`
    // carries the first chunk directly at nonce=1 (strictly required by SIP022 /
    // sing-shadowsocks / mihomo / shadowsocks-rust / Shadowrocket).
    let mut resp_salt = vec![0u8; salt_len];
    rand::rng().fill_bytes(&mut resp_salt);
    let tx_subkey = derive_subkey(cfg.cipher, upsk, &resp_salt)?;
    let tx_nonce = [0u8; 12];

    let mut ss_stream = Ss2022ServerTcpStream {
        inner: stream,
        rx_aead: ExpandedSsAead::new(cfg.cipher, &rx_subkey)?,
        rx_nonce,
        tx_aead: ExpandedSsAead::new(cfg.cipher, &tx_subkey)?,
        tx_nonce,
        pending_resp_header: Some((resp_salt, req_salt)),
        rx_buf: vec![0u8; 2 + AEAD_TAG_LEN],
        rx_state: SrvRxState::ReadLen { pos: 0 },
        rx_plain: VecDeque::new(),
        tx_pending: Vec::new(),
        tx_pending_pos: 0,
    };

    relay_tcp_with_quota_and_carrier(
        &mut ss_stream,
        &mut outbound,
        &mut revoke,
        &permit,
        Some(auth_table.carrier_meter().as_ref()),
    )
    .await;
    Ok(())
}

enum SrvRxState {
    ReadLen { pos: usize },
    ReadBody { target_len: usize, pos: usize },
}

struct Ss2022ServerTcpStream {
    inner: TcpStream,
    rx_aead: ExpandedSsAead,
    rx_nonce: [u8; 12],
    tx_aead: ExpandedSsAead,
    tx_nonce: [u8; 12],
    /// `(resp_salt, req_salt)` deferred until the first non-empty response payload write.
    pending_resp_header: Option<(Vec<u8>, Vec<u8>)>,
    rx_buf: Vec<u8>,
    rx_state: SrvRxState,
    rx_plain: VecDeque<u8>,
    tx_pending: Vec<u8>,
    tx_pending_pos: usize,
}

impl AsyncRead for Ss2022ServerTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.rx_plain.is_empty() {
                let n = copy_vecdeque_to_readbuf(&mut this.rx_plain, out);
                if n > 0 {
                    return Poll::Ready(Ok(()));
                }
            }
            match &mut this.rx_state {
                SrvRxState::ReadLen { pos } => {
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
                                            "truncated SS2022 length",
                                        )))
                                    };
                                }
                                *pos += n;
                            }
                        }
                    }
                    this.rx_aead
                        .decrypt_in_place(&this.rx_nonce, &mut this.rx_buf[..target])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    increment_nonce_le(&mut this.rx_nonce);
                    let dlen = u16::from_be_bytes([this.rx_buf[0], this.rx_buf[1]]) as usize;
                    if dlen == 0 {
                        *pos = 0;
                        continue;
                    }
                    let next_len = dlen + AEAD_TAG_LEN;
                    this.rx_buf.resize(next_len, 0);
                    this.rx_state = SrvRxState::ReadBody {
                        target_len: next_len,
                        pos: 0,
                    };
                }
                SrvRxState::ReadBody { target_len, pos } => {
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
                                        "truncated SS2022 payload",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let plain_len = this
                        .rx_aead
                        .decrypt_in_place(&this.rx_nonce, &mut this.rx_buf[..target])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    increment_nonce_le(&mut this.rx_nonce);
                    this.rx_plain.extend(&this.rx_buf[..plain_len]);
                    this.rx_buf.resize(2 + AEAD_TAG_LEN, 0);
                    this.rx_state = SrvRxState::ReadLen { pos: 0 };
                }
            }
        }
    }
}

impl AsyncWrite for Ss2022ServerTcpStream {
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
                        "SS2022 write zero",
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
        let chunk = &buf[..buf.len().min(SIP022_MAX_PAYLOAD)];
        if let Some((resp_salt, req_salt)) = this.pending_resp_header.take() {
            let mut resp_fixed = Vec::with_capacity(1 + 8 + req_salt.len() + 2);
            resp_fixed.push(SIP022_HEADER_TYPE_SERVER);
            resp_fixed.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
            resp_fixed.extend_from_slice(&req_salt);
            resp_fixed.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            this.tx_pending.reserve(
                resp_salt.len() + resp_fixed.len() + AEAD_TAG_LEN + chunk.len() + AEAD_TAG_LEN,
            );
            this.tx_pending.extend_from_slice(&resp_salt);
            this.tx_aead
                .encrypt_append(&this.tx_nonce, &resp_fixed, &mut this.tx_pending)
                .map_err(io::Error::other)?;
            increment_nonce_le(&mut this.tx_nonce);
            this.tx_aead
                .encrypt_append(&this.tx_nonce, chunk, &mut this.tx_pending)
                .map_err(io::Error::other)?;
            increment_nonce_le(&mut this.tx_nonce);
        } else {
            this.tx_pending
                .reserve(2 + AEAD_TAG_LEN + chunk.len() + AEAD_TAG_LEN);
            this.tx_aead
                .encrypt_append(
                    &this.tx_nonce,
                    &(chunk.len() as u16).to_be_bytes(),
                    &mut this.tx_pending,
                )
                .map_err(io::Error::other)?;
            increment_nonce_le(&mut this.tx_nonce);
            this.tx_aead
                .encrypt_append(&this.tx_nonce, chunk, &mut this.tx_pending)
                .map_err(io::Error::other)?;
            increment_nonce_le(&mut this.tx_nonce);
        }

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
                        "SS2022 flush write zero",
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

async fn run_ss2022_udp(
    udp: Arc<UdpSocket>,
    cfg: Arc<Shadowsocks2022ServerConfig>,
    auth_table: Arc<NodeAuthTable>,
    router: Arc<IngressRouter>,
    stop_flag: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    listener_cancel: CancelToken,
) {
    let udp_sem = Arc::new(Semaphore::new(INGRESS_MAX_UDP_SESSIONS));
    let mut sessions: SupervisedUdpFlowTable<(SocketAddr, [u8; 8]), (Vec<u8>, TargetAddr)> =
        SupervisedUdpFlowTable::new(udp_sem);
    let mut children = tokio::task::JoinSet::new();
    let mut buf = vec![0u8; 4096];

    while !stop_flag.load(Ordering::Relaxed) {
        while children.try_join_next().is_some() {}
        let (n, peer) = tokio::select! {
            biased;
            _ = listener_cancel.cancelled() => break,
            _ = stop_notify.notified() => break,
            _ = sessions.recv_completed() => continue,
            _ = children.join_next(), if !children.is_empty() => continue,
            res = udp.recv_from(&mut buf) => match res {
                Ok(v) => v,
                Err(_) => continue,
            }
        };
        if n <= 32 + AEAD_TAG_LEN {
            continue;
        }

        // Decrypt sep_hdr with server_ipsk, then decrypt 16B EIH to recover user_hash
        let mut plain_sep: [u8; 16] = buf[..16].try_into().unwrap();
        if aes_ecb_decrypt_block(&cfg.server_ipsk, &mut plain_sep).is_err() {
            continue;
        }
        let eih: [u8; 16] = buf[16..32].try_into().unwrap();
        let Ok(user_hash) = decode_sip023_udp_eih(&cfg.server_ipsk, &eih, &plain_sep) else {
            continue;
        };
        let initial_exit = if router.is_exit_only() {
            cfg.default_exit_id.as_deref().or_else(|| router.node_id())
        } else {
            cfg.default_exit_id.as_deref()
        };
        let initial_require_direct = router.is_exit_only();
        let (user, user_psk, mut revoke) = match auth_table.authenticate_ss2022_eih_for_peer(
            &user_hash,
            initial_exit,
            initial_require_direct,
            peer.ip(),
        ) {
            Ok(v) => v,
            Err(status) => {
                tracing::debug!(
                    peer = %peer,
                    ?status,
                    require_direct = initial_require_direct,
                    "Shadowsocks2022Server UDP EIH auth rejected"
                );
                continue;
            }
        };

        let client_sid: [u8; 8] = plain_sep[..8].try_into().unwrap();
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&plain_sep[4..8]);
        nonce[4..12].copy_from_slice(&plain_sep[8..16]);

        let upsk = user_psk[..cfg.cipher.key_len()].to_vec();
        let Ok(subkey) = derive_subkey(cfg.cipher, &upsk, &client_sid) else {
            continue;
        };
        let Ok(plain) = aead_decrypt(cfg.cipher, &subkey, &nonce, &buf[32..n]) else {
            continue;
        };
        if plain.len() < 11 || plain[0] != SIP022_HEADER_TYPE_CLIENT {
            continue;
        }
        let ts = u64::from_be_bytes(plain[1..9].try_into().unwrap());
        if (ts as i64)
            .saturating_sub(unix_timestamp_secs() as i64)
            .abs()
            > SIP022_MAX_TIME_SKEW_SECS
        {
            continue;
        }
        let pad_len = u16::from_be_bytes([plain[9], plain[10]]) as usize;
        let addr_off = 11 + pad_len;
        if addr_off >= plain.len() {
            continue;
        }
        let Ok((target, consumed)) = TargetAddr::decode_socks5(&plain[addr_off..]) else {
            continue;
        };
        let payload = plain[addr_off + consumed..].to_vec();

        let key = (peer, client_sid);
        if let Some(tx) = sessions.get_live(&key) {
            let _ = tx.try_send((payload, target));
            continue;
        }

        let Some(sem_permit) = sessions.try_acquire_permit() else {
            tracing::debug!(%peer, "Shadowsocks2022Server UDP session dropped: session cap reached");
            continue;
        };
        let Ok(permit) = auth_table.check_and_acquire_flow(&user.user_id, Some(peer.ip())) else {
            drop(sem_permit);
            continue;
        };

        let (tx, mut rx) = mpsc::channel::<(Vec<u8>, TargetAddr)>(32);
        let _ = tx.try_send((payload, target.clone()));
        let (_gen, flow_cancel, flow_guard) = sessions.register(key, tx, sem_permit);

        let udp_srv = Arc::clone(&udp);
        let auth_c = Arc::clone(&auth_table);
        let router_c = Arc::clone(&router);
        let cipher = cfg.cipher;
        let default_exit_id = cfg.default_exit_id.clone();
        let target0 = target;

        let cancel_worker = listener_cancel.clone();
        children.spawn(async move {
            let _guard = flow_guard;
            let peer_is_transit =
                auth_c.is_authorized_public_transit_peer(&user.user_id, peer.ip());
            let (effective_exit, require_direct) = match router_c
                .resolve_public_flow_policy_for_peer(
                    &user,
                    default_exit_id.as_deref(),
                    &target0,
                    peer_is_transit,
                ) {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::debug!(
                        peer = %peer,
                        user_id = %user.user_id,
                        target = %target0.host_port_string(),
                        error = %e,
                        "Shadowsocks2022Server UDP session denied by policy"
                    );
                    return;
                }
            };
            revoke.narrow_scope(effective_exit, require_direct);
            if !revoke.is_valid() {
                return;
            }
            // P1-5 + P1-6 + P1-7: Race listener cancel, flow cancel, and revocation against
            // the ENTIRE dial + relay lifecycle and bound dial/send timeouts!
            tokio::select! {
                biased;
                _ = cancel_worker.cancelled() => {}
                _ = flow_cancel.cancelled() => {}
                _ = revoke.cancelled() => {}
                _ = async {
                    let egress = match tokio::time::timeout(
                        INGRESS_HANDSHAKE_TIMEOUT,
                        router_c.dispatch_udp_checked(
                            &user,
                            default_exit_id.as_deref(),
                            &target0,
                            require_direct,
                        ),
                    )
                    .await
                    {
                        Ok(Ok(u)) => u,
                        Ok(Err(e)) => {
                            tracing::debug!(
                                peer = %peer,
                                user_id = %user.user_id,
                                target = %target0.host_port_string(),
                                error = %e,
                                "Shadowsocks2022Server UDP dispatch failed"
                            );
                            return;
                        }
                        Err(_) => {
                            tracing::debug!(
                                peer = %peer,
                                user_id = %user.user_id,
                                target = %target0.host_port_string(),
                                "Shadowsocks2022Server UDP dispatch timed out"
                            );
                            return;
                        }
                    };
                    let mut server_sid = [0u8; 8];
                    rand::rng().fill_bytes(&mut server_sid);
                    let pid_counter = AtomicU64::new(0);
                    let Ok(tx_subkey) = derive_subkey(cipher, &upsk, &server_sid) else {
                        return;
                    };
                    let mut rbuf = vec![0u8; 4096];
                    let (mut idle_state, deadline) =
                        AmortizedIdleState::new(SS2022_UDP_IDLE_TIMEOUT);
                    let idle_sleep = tokio::time::sleep_until(deadline);
                    tokio::pin!(idle_sleep);

                    loop {
                        tokio::select! {
                            _ = &mut idle_sleep => {
                                if idle_state.check_expired(idle_sleep.as_mut()) {
                                    break;
                                }
                            }
                            msg = rx.recv() => {
                                let Some((data, dst)) = msg else { break };
                                if auth_c.is_carrier_hard_exhausted() {
                                    break;
                                }
                                idle_state.record_activity(idle_sleep.as_mut());
                                if !permit.consume_tx(data.len()).await {
                                    break;
                                }
                                if !matches!(
                                    tokio::time::timeout(
                                        INGRESS_HANDSHAKE_TIMEOUT,
                                        egress.send_to(&data, &dst),
                                    )
                                    .await,
                                    Ok(Ok(_))
                                ) {
                                    break;
                                }
                                if !auth_c.record_carrier_bytes(data.len() as u64, 0) {
                                    break;
                                }
                            }
                            res = egress.recv_from(&mut rbuf) => {
                                match res {
                                    Ok((n, src)) => {
                                        if auth_c.is_carrier_hard_exhausted() {
                                            break;
                                        }
                                        idle_state.record_activity(idle_sleep.as_mut());
                                        if !permit.consume_rx(n).await {
                                            break;
                                        }
                                        let pid = pid_counter.fetch_add(1, Ordering::Relaxed);
                                        let mut sep = [0u8; 16];
                                        sep[..8].copy_from_slice(&server_sid);
                                        sep[8..16].copy_from_slice(&pid.to_be_bytes());
                                        let mut nonce = [0u8; 12];
                                        nonce[..4].copy_from_slice(&server_sid[4..8]);
                                        nonce[4..12].copy_from_slice(&pid.to_be_bytes());
                                        if aes_ecb_encrypt_block(&upsk, &mut sep).is_err() {
                                            break;
                                        }
                                        let mut body = Vec::with_capacity(48 + n);
                                        body.push(SIP022_HEADER_TYPE_SERVER);
                                        body.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
                                        body.extend_from_slice(&client_sid);
                                        body.extend_from_slice(&0u16.to_be_bytes());
                                        if src.encode_socks5(&mut body).is_err() {
                                            continue;
                                        }
                                        body.extend_from_slice(&rbuf[..n]);
                                        if let Ok(ct) = aead_encrypt(cipher, &tx_subkey, &nonce, &body) {
                                            let mut pkt = Vec::with_capacity(16 + ct.len());
                                            pkt.extend_from_slice(&sep);
                                            pkt.extend_from_slice(&ct);
                                            if !matches!(
                                                tokio::time::timeout(
                                                    INGRESS_HANDSHAKE_TIMEOUT,
                                                    udp_srv.send_to(&pkt, peer),
                                                )
                                                .await,
                                                Ok(Ok(_))
                                            ) {
                                                break;
                                            }
                                            if !auth_c.record_carrier_bytes(0, n as u64) {
                                                break;
                                            }
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                } => {}
            }
        });
    }
    sessions.cancel_all();
    children.abort_all();
    while children.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow_proto::{UserVpnGrant, derive_ss2022_user_psk, now_unix_ms};
    use crate::ingress::IngressNodeRole;
    use crate::outbounds::Outbound;
    use crate::outbounds::shadowsocks::ShadowsocksOutbound;
    use crate::types::{NoopSocketBinder, TargetAddr};
    use base64::Engine as _;
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr};

    #[tokio::test]
    async fn shadowsocks_2022_multi_user_eih_server_client_tcp_and_udp_loopback() {
        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo.accept().await {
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

        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], src).await;
            }
        });

        let server_ipsk = vec![0xA1u8; 32];
        let token = [0x66u8; 32];
        let user_psk = derive_ss2022_user_psk(&token);

        let auth = NodeAuthTable::new();
        let mut exits = HashSet::new();
        exits.insert("exit-hk".to_string());
        auth.upsert_with_raw_token(
            &token,
            UserVpnGrant {
                user_id: "dave".into(),
                credential_rev: 1,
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
                node_id: "exit-hk".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        router.set_dns_override("ss2022.dest.test", IpAddr::V4(Ipv4Addr::LOCALHOST));

        let srv = Shadowsocks2022Server::start(
            Shadowsocks2022ServerConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                cipher: SsCipherKind::Blake3Aes256Gcm2022,
                server_ipsk: server_ipsk.clone(),
                default_exit_id: None,
                enable_udp: true,
            },
            Arc::clone(&auth),
            router,
        )
        .await
        .unwrap();

        let b64 = base64::engine::general_purpose::STANDARD;
        let multi_user_pw = format!("{}:{}", b64.encode(&server_ipsk), b64.encode(user_psk));

        let cli = ShadowsocksOutbound::new(
            "ss2022-eih".into(),
            "127.0.0.1".into(),
            srv.local_addr().port(),
            "2022-blake3-aes-256-gcm",
            multi_user_pw,
            true,
            Arc::new(NoopSocketBinder),
            vec![],
        )
        .unwrap();

        // TCP EIH roundtrip
        let mut s = cli
            .dial_tcp(&TargetAddr::Domain("ss2022.dest.test".into(), tcp_port))
            .await
            .unwrap();
        s.write_all(b"eih-tcp-works!").await.unwrap();
        s.flush().await.unwrap();
        let mut echo_buf = [0u8; 14];
        s.read_exact(&mut echo_buf).await.unwrap();
        assert_eq!(&echo_buf, b"eih-tcp-works!");

        // UDP EIH roundtrip
        let udp_target = TargetAddr::Domain("ss2022.dest.test".into(), udp_port);
        let u = cli.dial_udp(&udp_target).await.unwrap();
        u.send_to(b"eih-udp-works!", &udp_target).await.unwrap();
        let mut ubuf = [0u8; 64];
        let (n, _) = u.recv_from(&mut ubuf).await.unwrap();
        assert_eq!(&ubuf[..n], b"eih-udp-works!");

        // Revoked user EIH rejected on new connection!
        auth.revoke_user("dave");
        let mut s2 = cli
            .dial_tcp(&TargetAddr::Domain("ss2022.dest.test".into(), tcp_port))
            .await
            .unwrap();
        let _ = s2.write_all(b"after-revoke").await;
        let mut b2 = [0u8; 16];
        let r2 = s2.read(&mut b2).await;
        assert!(matches!(r2, Ok(0) | Err(_)));

        srv.stop().await;
    }

    #[tokio::test]
    async fn shadowsocks_2022_tcp_server_rejects_udp_masked_eih_and_accepts_sip023_tcp_eih() {
        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    while let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let server_ipsk = vec![0xC3u8; 32];
        let token = [0x77u8; 32];
        let user_psk = derive_ss2022_user_psk(&token);

        let auth = NodeAuthTable::new();
        auth.upsert_with_raw_token(
            &token,
            UserVpnGrant {
                user_id: "sip023-user".into(),
                credential_rev: 1,
                allowed_exit_ids: HashSet::from(["exit-hk".to_string()]),
                allow_direct_exit: true,
                expires_at_ms: now_unix_ms() + 60_000,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
        );
        let router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "exit-hk".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        let srv = Shadowsocks2022Server::start(
            Shadowsocks2022ServerConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                cipher: SsCipherKind::Blake3Aes256Gcm2022,
                server_ipsk: server_ipsk.clone(),
                default_exit_id: None,
                enable_udp: false,
            },
            Arc::clone(&auth),
            router,
        )
        .await
        .unwrap();

        // 1. Sending the legacy buggy UDP-style masked EIH on TCP MUST be rejected!
        {
            let mut raw = TcpStream::connect(srv.local_addr()).await.unwrap();
            let req_salt = [0x21u8; 32];
            let salt16: [u8; 16] = req_salt[..16].try_into().unwrap();
            let bad_udp_style_eih =
                crate::outbounds::shadowsocks::encode_sip023_udp_eih(&server_ipsk, &user_psk, &salt16)
                    .unwrap();
            raw.write_all(&req_salt).await.unwrap();
            raw.write_all(&bad_udp_style_eih).await.unwrap();
            raw.flush().await.unwrap();
            let mut resp = [0u8; 16];
            let res = raw.read(&mut resp).await;
            assert!(
                matches!(res, Ok(0) | Err(_)),
                "TCP server MUST reject legacy UDP-masked EIH, got {res:?}"
            );
        }

        // 2. Sending a raw SIP023-compliant TCP EIH (`identity subkey` KDF, NO salt XOR) MUST succeed!
        {
            let mut raw = TcpStream::connect(srv.local_addr()).await.unwrap();
            let req_salt = [0x42u8; 32];
            let mut ikm = Vec::with_capacity(64);
            ikm.extend_from_slice(&server_ipsk);
            ikm.extend_from_slice(&req_salt);
            let id_subkey = blake3::derive_key("shadowsocks 2022 identity subkey", &ikm);
            let mut eih: [u8; 16] = blake3::hash(&user_psk).as_bytes()[..16].try_into().unwrap();
            aes_ecb_encrypt_block(&id_subkey, &mut eih).unwrap();

            let tx_subkey = derive_subkey(SsCipherKind::Blake3Aes256Gcm2022, &user_psk, &req_salt).unwrap();
            let mut tx_nonce = [0u8; 12];
            let mut var_hdr = Vec::new();
            TargetAddr::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), tcp_port))
                .encode_socks5(&mut var_hdr)
                .unwrap();
            var_hdr.extend_from_slice(&0u16.to_be_bytes());
            var_hdr.extend_from_slice(b"raw-sip023-ok");

            let mut fixed_hdr = [0u8; 11];
            fixed_hdr[0] = SIP022_HEADER_TYPE_CLIENT;
            fixed_hdr[1..9].copy_from_slice(&unix_timestamp_secs().to_be_bytes());
            fixed_hdr[9..11].copy_from_slice(&(var_hdr.len() as u16).to_be_bytes());
            let enc_fixed =
                aead_encrypt(SsCipherKind::Blake3Aes256Gcm2022, &tx_subkey, &tx_nonce, &fixed_hdr)
                    .unwrap();
            increment_nonce_le(&mut tx_nonce);
            let enc_var =
                aead_encrypt(SsCipherKind::Blake3Aes256Gcm2022, &tx_subkey, &tx_nonce, &var_hdr)
                    .unwrap();

            raw.write_all(&req_salt).await.unwrap();
            raw.write_all(&eih).await.unwrap();
            raw.write_all(&enc_fixed).await.unwrap();
            raw.write_all(&enc_var).await.unwrap();
            raw.flush().await.unwrap();

            let mut resp_salt = [0u8; 32];
            raw.read_exact(&mut resp_salt).await.unwrap();
            let rx_subkey =
                derive_subkey(SsCipherKind::Blake3Aes256Gcm2022, &user_psk, &resp_salt).unwrap();
            let mut rx_nonce = [0u8; 12];
            let mut enc_rf = [0u8; 1 + 8 + 32 + 2 + AEAD_TAG_LEN];
            raw.read_exact(&mut enc_rf).await.unwrap();
            let rf = aead_decrypt(SsCipherKind::Blake3Aes256Gcm2022, &rx_subkey, &rx_nonce, &enc_rf)
                .unwrap();
            increment_nonce_le(&mut rx_nonce);
            assert_eq!(rf[0], SIP022_HEADER_TYPE_SERVER);
            assert_eq!(&rf[9..41], &req_salt);

            // SIP022 spec: fixed response header MUST carry non-zero `init_len`
            // matching the first payload chunk encrypted directly at nonce=1.
            let init_len = u16::from_be_bytes([rf[41], rf[42]]) as usize;
            assert_eq!(init_len, b"raw-sip023-ok".len());
            let mut enc_init = vec![0u8; init_len + AEAD_TAG_LEN];
            raw.read_exact(&mut enc_init).await.unwrap();
            let body =
                aead_decrypt(SsCipherKind::Blake3Aes256Gcm2022, &rx_subkey, &rx_nonce, &enc_init)
                    .unwrap();
            increment_nonce_le(&mut rx_nonce);
            assert_eq!(&body, b"raw-sip023-ok");

            // Second chunk on the same stream uses standard `[AEAD(len)] + [AEAD(body)]`.
            increment_nonce_le(&mut tx_nonce);
            let msg2 = b"-chunk2";
            let enc_l2 = aead_encrypt(
                SsCipherKind::Blake3Aes256Gcm2022,
                &tx_subkey,
                &tx_nonce,
                &(msg2.len() as u16).to_be_bytes(),
            )
            .unwrap();
            increment_nonce_le(&mut tx_nonce);
            let enc_b2 =
                aead_encrypt(SsCipherKind::Blake3Aes256Gcm2022, &tx_subkey, &tx_nonce, msg2)
                    .unwrap();
            raw.write_all(&enc_l2).await.unwrap();
            raw.write_all(&enc_b2).await.unwrap();
            raw.flush().await.unwrap();

            let mut enc_rl2 = [0u8; 2 + AEAD_TAG_LEN];
            raw.read_exact(&mut enc_rl2).await.unwrap();
            let rl2 =
                aead_decrypt(SsCipherKind::Blake3Aes256Gcm2022, &rx_subkey, &rx_nonce, &enc_rl2)
                    .unwrap();
            increment_nonce_le(&mut rx_nonce);
            let dlen2 = u16::from_be_bytes([rl2[0], rl2[1]]) as usize;
            let mut enc_rb2 = vec![0u8; dlen2 + AEAD_TAG_LEN];
            raw.read_exact(&mut enc_rb2).await.unwrap();
            let body2 =
                aead_decrypt(SsCipherKind::Blake3Aes256Gcm2022, &rx_subkey, &rx_nonce, &enc_rb2)
                    .unwrap();
            assert_eq!(&body2, msg2);
        }

        srv.stop().await;
    }
}
