// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Verification tests for the 3-part `-L/-R/-D` port-forward contract:
//! 1. Listener continuity across reconnects (bound port survives carrier drop/reinstall).
//! 2. Resumable accepted-connection survival ONLY over resumable upstream.
//! 3. Explicit clean close on non-resumable drop without silent byte replay.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, watch};
use tunnel_core::flow_listener::{Carry, FlowListener, HoldPolicy};

struct ContractCarrier {
    id: usize,
    alive: Arc<AtomicBool>,
    drop_notify: Arc<Notify>,
    carried_non_resumable: Arc<AtomicUsize>,
    carried_resumable: Arc<AtomicUsize>,
    upstream_bytes_received: Arc<AtomicUsize>,
}

impl ContractCarrier {
    fn new(id: usize) -> Arc<Self> {
        Arc::new(Self {
            id,
            alive: Arc::new(AtomicBool::new(true)),
            drop_notify: Arc::new(Notify::new()),
            carried_non_resumable: Arc::new(AtomicUsize::new(0)),
            carried_resumable: Arc::new(AtomicUsize::new(0)),
            upstream_bytes_received: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn kill_carrier(&self) {
        self.alive.store(false, Ordering::Release);
        self.drop_notify.notify_waiters();
    }
}

impl Carry for ContractCarrier {
    fn carry(&self, mut tcp: TcpStream, _peer_addr: SocketAddr) {
        self.carried_non_resumable.fetch_add(1, Ordering::AcqRel);
        let alive = Arc::clone(&self.alive);
        let notify = Arc::clone(&self.drop_notify);
        let rx_bytes = Arc::clone(&self.upstream_bytes_received);
        let cid = self.id;
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            loop {
                if !alive.load(Ordering::Acquire) {
                    // Explicit clean close (EOF/shutdown) on non-resumable carrier drop!
                    let _ = tcp.shutdown().await;
                    break;
                }
                tokio::select! {
                    _ = notify.notified() => {
                        let _ = tcp.shutdown().await;
                        break;
                    }
                    res = tcp.read(&mut buf) => {
                        match res {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                rx_bytes.fetch_add(n, Ordering::AcqRel);
                                let reply = format!("c{cid}:{}", String::from_utf8_lossy(&buf[..n]));
                                if tcp.write_all(reply.as_bytes()).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });
    }

    fn carry_resumable(
        &self,
        mut tcp: TcpStream,
        _peer_addr: SocketAddr,
        mut carrier_watch: watch::Receiver<Option<Arc<Self>>>,
    ) {
        self.carried_resumable.fetch_add(1, Ordering::AcqRel);
        let mut current_id = self.id;
        let mut current_alive = Arc::clone(&self.alive);
        let mut current_notify = Arc::clone(&self.drop_notify);
        let mut current_rx = Arc::clone(&self.upstream_bytes_received);
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            loop {
                if !current_alive.load(Ordering::Acquire) {
                    // Wait for a replacement resumable carrier without closing `tcp`!
                    loop {
                        if carrier_watch.changed().await.is_err() {
                            let _ = tcp.shutdown().await;
                            return;
                        }
                        if let Some(next) = carrier_watch.borrow_and_update().clone()
                            && next.alive.load(Ordering::Acquire)
                        {
                            current_id = next.id;
                            current_alive = Arc::clone(&next.alive);
                            current_notify = Arc::clone(&next.drop_notify);
                            current_rx = Arc::clone(&next.upstream_bytes_received);
                            break;
                        }
                    }
                }
                tokio::select! {
                    _ = current_notify.notified() => continue,
                    res = tcp.read(&mut buf) => {
                        match res {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                current_rx.fetch_add(n, Ordering::AcqRel);
                                let reply = format!("r{current_id}:{}", String::from_utf8_lossy(&buf[..n]));
                                if tcp.write_all(reply.as_bytes()).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });
    }
}

#[tokio::test]
async fn part1_listener_continuity_survives_carrier_disconnect_and_reconnect() {
    let listener = FlowListener::<ContractCarrier>::bind(
        0,
        HoldPolicy {
            max_held: 8,
            max_wait: Duration::from_secs(5),
        },
    )
    .await
    .expect("bind flow listener");
    listener.set_resumable_upstream(false);
    let addr = listener.local_addr();

    // First carrier online -> serves conn 1.
    let c1 = ContractCarrier::new(1);
    listener.install(Arc::clone(&c1));
    let mut s1 = TcpStream::connect(addr).await.expect("connect on c1");
    s1.write_all(b"ping1").await.unwrap();
    let mut buf = [0u8; 32];
    let n = s1.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"c1:ping1");

    // Carrier drops -> listener stays bound! New client dialing during outage is held (no ECONNREFUSED).
    listener.clear();
    c1.kill_carrier();
    let mut s2 = TcpStream::connect(addr)
        .await
        .expect("listener must stay bound during carrier reconnect");
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(listener.held(), 1);

    // Reconnect installs carrier 2 -> held connection handed over cleanly.
    let c2 = ContractCarrier::new(2);
    let handed = listener.install(Arc::clone(&c2));
    assert_eq!(handed, 1);
    s2.write_all(b"ping2").await.unwrap();
    let n2 = s2.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n2], b"c2:ping2");
}

#[tokio::test]
async fn part2_resumable_accepted_connection_survives_only_over_resumable_upstream() {
    let listener = FlowListener::<ContractCarrier>::bind(
        0,
        HoldPolicy {
            max_held: 8,
            max_wait: Duration::from_secs(5),
        },
    )
    .await
    .unwrap();
    listener.set_resumable_upstream(true);
    let addr = listener.local_addr();

    let c1 = ContractCarrier::new(1);
    listener.install(Arc::clone(&c1));

    let mut conn = TcpStream::connect(addr).await.unwrap();
    conn.write_all(b"partA").await.unwrap();
    let mut buf = [0u8; 32];
    let n1 = conn.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n1], b"r1:partA");

    // Transient upstream drop & replacement while accepted connection stays open.
    listener.clear();
    c1.kill_carrier();
    let c2 = ContractCarrier::new(2);
    listener.install(Arc::clone(&c2));

    // Same accepted TCP connection continues seamlessly on replacement resumable carrier.
    conn.write_all(b"partB").await.unwrap();
    let n2 = conn.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n2], b"r2:partB");
    assert_eq!(c1.upstream_bytes_received.load(Ordering::Acquire), 5);
    assert_eq!(c2.upstream_bytes_received.load(Ordering::Acquire), 5);
}

#[tokio::test]
async fn part3_non_resumable_drop_closes_explicitly_without_silent_byte_replay() {
    let listener = FlowListener::<ContractCarrier>::bind(
        0,
        HoldPolicy {
            max_held: 8,
            max_wait: Duration::from_secs(5),
        },
    )
    .await
    .unwrap();
    listener.set_resumable_upstream(false);
    let addr = listener.local_addr();

    let c1 = ContractCarrier::new(1);
    listener.install(Arc::clone(&c1));

    let mut conn = TcpStream::connect(addr).await.unwrap();
    conn.write_all(b"mutate-once").await.unwrap();
    let mut buf = [0u8; 32];
    let n1 = conn.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n1], b"c1:mutate-once");
    assert_eq!(c1.upstream_bytes_received.load(Ordering::Acquire), 11);

    // Non-resumable carrier drops & a new carrier is installed on the listener.
    listener.clear();
    c1.kill_carrier();
    let c2 = ContractCarrier::new(2);
    listener.install(Arc::clone(&c2));

    // The already-accepted connection MUST observe explicit clean EOF — NEVER silently replayed onto c2!
    let eof_n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
        .await
        .expect("must close explicitly without hanging")
        .expect("clean EOF");
    assert_eq!(eof_n, 0, "non-resumable drop must deliver clean EOF");
    assert_eq!(
        c2.upstream_bytes_received.load(Ordering::Acquire),
        0,
        "bytes from dropped non-resumable connection must NEVER replay onto replacement carrier"
    );
}
