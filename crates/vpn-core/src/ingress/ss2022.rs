//! Pure-Rust **Shadowsocks-2022 (SIP022)** Multi-User EIH TCP + UDP ingress server.
//!
//! - Uses `2022-blake3-aes-256-gcm` (or `2022-blake3-aes-128-gcm`) with a server
//!   identity PSK (`server_ipsk`).
//! - Decrypts the 16-byte Extensible Identity Header (EIH) on every TCP connection
//!   and UDP datagram, recovering `BLAKE3(user_psk)[0..16]` and authenticating the
//!   user against [`NodeAuthTable`].
//! - Routes TCP & UDP to Exit egress or Entry -> Exit `MHVF1`, immediately cancelling
//!   active flows on user/exit revocation!

use std::collections::HashMap;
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
use tokio::sync::{Mutex, Notify, mpsc};

use crate::flow_proto::{AuthenticatedUser, FlowRevokeWatch, NodeAuthTable};
use crate::ingress::{IngressRouter, IngressServerHandle, relay_tcp_with_quota};
use crate::outbounds::copy_vecdeque_to_readbuf;
use crate::outbounds::shadowsocks::{
    AEAD_TAG_LEN, SIP022_HEADER_TYPE_CLIENT, SIP022_HEADER_TYPE_SERVER, SIP022_MAX_PAYLOAD,
    SIP022_MAX_TIME_SKEW_SECS, SsCipherKind, aead_decrypt, aead_encrypt, aes_ecb_decrypt_block,
    aes_ecb_encrypt_block, decode_sip022_eih, derive_subkey, increment_nonce_le,
    unix_timestamp_secs,
};
use crate::types::TargetAddr;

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
        let cfg = Arc::new(cfg);

        let mut tasks = Vec::new();

        // TCP accept loop
        let sf = Arc::clone(&stop_flag);
        let sn = Arc::clone(&stop_notify);
        let c_tcp = Arc::clone(&cfg);
        let a_tcp = Arc::clone(&auth_table);
        let r_tcp = Arc::clone(&router);
        tasks.push(tokio::spawn(async move {
            while !sf.load(Ordering::Relaxed) {
                tokio::select! {
                    _ = sn.notified() => break,
                    res = listener.accept() => {
                        if let Ok((stream, peer)) = res {
                            let _ = stream.set_nodelay(true);
                            let c = Arc::clone(&c_tcp);
                            let a = Arc::clone(&a_tcp);
                            let r = Arc::clone(&r_tcp);
                            tokio::spawn(async move {
                                if let Err(e) =
                                    handle_ss2022_tcp(stream, peer.ip(), c, a, r).await
                                {
                                    tracing::debug!(
                                        peer = %peer,
                                        error = %e,
                                        "Shadowsocks2022Server TCP connection ended with error"
                                    );
                                }
                            });
                        }
                    }
                }
            }
        }));

        // UDP receive loop (optional)
        if let Some(udp) = udp_sock {
            let sf = Arc::clone(&stop_flag);
            let sn = Arc::clone(&stop_notify);
            tasks.push(tokio::spawn(async move {
                run_ss2022_udp(udp, cfg, auth_table, router, sf, sn).await;
            }));
        }

        Ok(IngressServerHandle::new(
            local_addr,
            stop_flag,
            stop_notify,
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
    let salt_len = cfg.cipher.salt_len();
    let mut req_salt = vec![0u8; salt_len];
    stream.read_exact(&mut req_salt).await?;

    // Read 16-byte SIP022 EIH and map to NodeAuthTable user!
    let mut eih = [0u8; 16];
    stream.read_exact(&mut eih).await?;
    let salt16: [u8; 16] = req_salt[..16].try_into().unwrap();
    let user_hash = decode_sip022_eih(&cfg.server_ipsk, &eih, &salt16)?;

    let initial_exit = if router.is_exit_only() {
        cfg.default_exit_id.as_deref().or_else(|| router.node_id())
    } else {
        cfg.default_exit_id.as_deref()
    };
    let initial_require_direct = router.is_exit_only();
    let (user, user_psk, mut revoke) = auth_table
        .authenticate_ss2022_eih_checked(&user_hash, initial_exit, initial_require_direct)
        .map_err(|st| anyhow!("SS2022 EIH auth failed ({st:?})"))?;
    let mut permit = auth_table
        .check_and_acquire_flow(&user.user_id, Some(client_ip))
        .map_err(|reason| anyhow!("SS2022 quota/limit rejected: {reason}"))?;

    let upsk = &user_psk[..cfg.cipher.key_len()];
    let rx_subkey = derive_subkey(cfg.cipher, upsk, &req_salt)?;
    let mut rx_nonce = [0u8; 12];

    // Decrypt fixed client header: [type=0(1B) | ts(8B BE) | var_len(2B BE)]
    let mut enc_fixed = [0u8; 11 + AEAD_TAG_LEN];
    stream.read_exact(&mut enc_fixed).await?;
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
    stream.read_exact(&mut enc_var).await?;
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
    let (effective_exit, require_direct) =
        router.resolve_public_flow_policy(&user, cfg.default_exit_id.as_deref(), &target)?;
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
    }

    // Send SIP022 server response salt + encrypted fixed response header (init_len=0)
    let mut resp_salt = vec![0u8; salt_len];
    rand::rng().fill_bytes(&mut resp_salt);
    let tx_subkey = derive_subkey(cfg.cipher, upsk, &resp_salt)?;
    let mut tx_nonce = [0u8; 12];

    let mut resp_fixed = Vec::with_capacity(1 + 8 + salt_len + 2);
    resp_fixed.push(SIP022_HEADER_TYPE_SERVER);
    resp_fixed.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
    resp_fixed.extend_from_slice(&req_salt);
    resp_fixed.extend_from_slice(&0u16.to_be_bytes()); // init_len = 0
    let enc_rf = aead_encrypt(cfg.cipher, &tx_subkey, &tx_nonce, &resp_fixed)?;
    increment_nonce_le(&mut tx_nonce);

    stream.write_all(&resp_salt).await?;
    stream.write_all(&enc_rf).await?;
    stream.flush().await?;

    let mut ss_stream = Ss2022ServerTcpStream {
        inner: stream,
        cipher: cfg.cipher,
        rx_subkey,
        rx_nonce,
        tx_subkey,
        tx_nonce,
        rx_state: SrvRxState::ReadLen {
            buf: [0u8; 2 + AEAD_TAG_LEN],
            pos: 0,
        },
        rx_plain: VecDeque::new(),
        tx_pending: Vec::new(),
        tx_pending_pos: 0,
    };

    relay_tcp_with_quota(&mut ss_stream, &mut outbound, &mut revoke, &permit).await;
    Ok(())
}

enum SrvRxState {
    ReadLen { buf: [u8; 2 + AEAD_TAG_LEN], pos: usize },
    ReadBody { buf: Vec<u8>, pos: usize },
}

struct Ss2022ServerTcpStream {
    inner: TcpStream,
    cipher: SsCipherKind,
    rx_subkey: Vec<u8>,
    rx_nonce: [u8; 12],
    tx_subkey: Vec<u8>,
    tx_nonce: [u8; 12],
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
                SrvRxState::ReadLen { buf, pos } => {
                    while *pos < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*pos..]);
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
                    let plen = aead_decrypt(this.cipher, &this.rx_subkey, &this.rx_nonce, buf)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    increment_nonce_le(&mut this.rx_nonce);
                    let dlen = u16::from_be_bytes([plen[0], plen[1]]) as usize;
                    if dlen == 0 {
                        *pos = 0;
                        continue;
                    }
                    this.rx_state = SrvRxState::ReadBody {
                        buf: vec![0u8; dlen + AEAD_TAG_LEN],
                        pos: 0,
                    };
                }
                SrvRxState::ReadBody { buf, pos } => {
                    while *pos < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*pos..]);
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
                    let plain = aead_decrypt(this.cipher, &this.rx_subkey, &this.rx_nonce, buf)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    increment_nonce_le(&mut this.rx_nonce);
                    this.rx_plain.extend(plain);
                    this.rx_state = SrvRxState::ReadLen {
                        buf: [0u8; 2 + AEAD_TAG_LEN],
                        pos: 0,
                    };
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
        let enc_len = aead_encrypt(
            this.cipher,
            &this.tx_subkey,
            &this.tx_nonce,
            &(chunk.len() as u16).to_be_bytes(),
        )
        .map_err(io::Error::other)?;
        increment_nonce_le(&mut this.tx_nonce);
        let enc_body = aead_encrypt(this.cipher, &this.tx_subkey, &this.tx_nonce, chunk)
            .map_err(io::Error::other)?;
        increment_nonce_le(&mut this.tx_nonce);

        this.tx_pending.reserve(enc_len.len() + enc_body.len());
        this.tx_pending.extend_from_slice(&enc_len);
        this.tx_pending.extend_from_slice(&enc_body);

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
) {
    let sessions: Arc<Mutex<HashMap<(SocketAddr, [u8; 8]), mpsc::Sender<(Vec<u8>, TargetAddr)>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; 4096];

    while !stop_flag.load(Ordering::Relaxed) {
        let (n, peer) = tokio::select! {
            _ = stop_notify.notified() => break,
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
        let Ok(user_hash) = decode_sip022_eih(&cfg.server_ipsk, &eih, &plain_sep) else {
            continue;
        };
        let initial_exit = if router.is_exit_only() {
            cfg.default_exit_id.as_deref().or_else(|| router.node_id())
        } else {
            cfg.default_exit_id.as_deref()
        };
        let initial_require_direct = router.is_exit_only();
        let (user, user_psk, revoke) = match auth_table.authenticate_ss2022_eih_checked(
            &user_hash,
            initial_exit,
            initial_require_direct,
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
        let tx = {
            let mut map = sessions.lock().await;
            if let Some(existing) = map.get(&key) {
                if !existing.is_closed() {
                    Some(existing.clone())
                } else {
                    map.remove(&key);
                    spawn_ss2022_udp_session(
                        peer,
                        client_sid,
                        cfg.cipher,
                        upsk,
                        &target,
                        &udp,
                        user,
                        &auth_table,
                        &router,
                        cfg.default_exit_id.clone(),
                        revoke,
                        &mut map,
                    )
                }
            } else {
                spawn_ss2022_udp_session(
                    peer,
                    client_sid,
                    cfg.cipher,
                    upsk,
                    &target,
                    &udp,
                    user,
                    &auth_table,
                    &router,
                    cfg.default_exit_id.clone(),
                    revoke,
                    &mut map,
                )
            }
        };
        if let Some(tx) = tx {
            let _ = tx.try_send((payload, target));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_ss2022_udp_session(
    peer: SocketAddr,
    client_sid: [u8; 8],
    cipher: SsCipherKind,
    upsk: Vec<u8>,
    init_target: &TargetAddr,
    udp_srv: &Arc<UdpSocket>,
    user: AuthenticatedUser,
    auth_table: &Arc<NodeAuthTable>,
    router: &Arc<IngressRouter>,
    default_exit_id: Option<String>,
    mut revoke: FlowRevokeWatch,
    map: &mut HashMap<(SocketAddr, [u8; 8]), mpsc::Sender<(Vec<u8>, TargetAddr)>>,
) -> Option<mpsc::Sender<(Vec<u8>, TargetAddr)>> {
    let permit = auth_table
        .check_and_acquire_flow(&user.user_id, Some(peer.ip()))
        .ok()?;
    let (tx, mut rx) = mpsc::channel::<(Vec<u8>, TargetAddr)>(32);
    map.insert((peer, client_sid), tx.clone());
    let udp_srv = Arc::clone(udp_srv);
    let router = Arc::clone(router);
    let target0 = init_target.clone();

    tokio::spawn(async move {
        let (effective_exit, require_direct) = match router.resolve_public_flow_policy(
            &user,
            default_exit_id.as_deref(),
            &target0,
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
        let egress = match router
            .dispatch_udp_checked(
                &user,
                default_exit_id.as_deref(),
                &target0,
                require_direct,
            )
            .await
        {
            Ok(u) => u,
            Err(e) => {
                tracing::debug!(
                    peer = %peer,
                    user_id = %user.user_id,
                    target = %target0.host_port_string(),
                    error = %e,
                    "Shadowsocks2022Server UDP dispatch failed"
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

        loop {
            tokio::select! {
                _ = revoke.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs(60)) => break,
                msg = rx.recv() => {
                    let Some((data, dst)) = msg else { break };
                    if !permit.consume_tx(data.len()).await {
                        break;
                    }
                    if egress.send_to(&data, &dst).await.is_err() {
                        break;
                    }
                }
                res = egress.recv_from(&mut rbuf) => {
                    match res {
                        Ok((n, src)) => {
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
                                if udp_srv.send_to(&pkt, peer).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });

    Some(tx)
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
}
