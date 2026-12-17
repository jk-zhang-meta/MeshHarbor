//! Integration virtual-link simulation suite for BBRv1 + RFC 8985 RACK/TLP.
//!
//! Runs against the non-`#[cfg(test)]` build of `smoltcp` so `build.rs` config
//! features (notably `assembler-max-segment-count-32`, matching production
//! `tunnel-core`) take full effect!

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::BinaryHeap;

use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use smoltcp::iface::{Config, Interface, SocketSet, SocketStorage};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, CongestionControl, Socket, SocketBuffer, State};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Packet, TcpPacket};

const IP_SENDER: IpAddress = IpAddress::v4(10, 42, 0, 1);
const IP_RECEIVER: IpAddress = IpAddress::v4(10, 42, 0, 2);

#[derive(Eq, PartialEq)]
struct WirePacket {
    deliver_at: Instant,
    order: u64,
    data: Vec<u8>,
}

impl Ord for WirePacket {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        (self.deliver_at, self.order).cmp(&(other.deliver_at, other.order))
    }
}

impl PartialOrd for WirePacket {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

struct LinkConfig {
    bandwidth_bps: u64,
    one_way_delay_us: u64,
    queue_bytes: usize,
    loss_rate: f64,
    seed: u64,
}

impl Default for LinkConfig {
    fn default() -> Self {
        Self {
            bandwidth_bps: 12_500_000, // 100 Mbps
            one_way_delay_us: 20_000,  // 40 ms RTT
            queue_bytes: 1_048_576,    // 1 MiB bottleneck queue
            loss_rate: 0.0,
            seed: 0xB1B2_0001,
        }
    }
}

struct SimLink {
    cfg: LinkConfig,
    rng: ChaCha20Rng,
    busy_until: Instant,
    heap: BinaryHeap<Reverse<WirePacket>>,
    next_order: u64,
    tx_count: usize,
    data_pkt_count: usize,
    dropped_random: usize,
    dropped_queue: usize,
}

impl SimLink {
    fn new(cfg: LinkConfig) -> Self {
        let rng = ChaCha20Rng::seed_from_u64(cfg.seed);
        Self {
            cfg,
            rng,
            busy_until: Instant::ZERO,
            heap: BinaryHeap::new(),
            next_order: 0,
            tx_count: 0,
            data_pkt_count: 0,
            dropped_random: 0,
            dropped_queue: 0,
        }
    }

    fn tcp_payload_len(pkt: &[u8]) -> usize {
        if let Ok(ip) = Ipv4Packet::new_checked(pkt)
            && let Ok(tcp) = TcpPacket::new_checked(ip.payload())
        {
            return tcp.payload().len();
        }
        0
    }

    fn enqueue(&mut self, now: Instant, data: Vec<u8>) {
        self.tx_count += 1;
        let payload_len = Self::tcp_payload_len(&data);
        if payload_len > 0 {
            self.data_pkt_count += 1;
        }
        if self.cfg.loss_rate > 0.0
            && payload_len > 0
            && self.rng.r#gen::<f64>() < self.cfg.loss_rate
        {
            self.dropped_random += 1;
            return;
        }

        let tx_us = ((data.len() as u128).saturating_mul(1_000_000))
            .div_ceil(self.cfg.bandwidth_bps.max(1) as u128) as u64;
        let backlog_us = if self.busy_until > now {
            (self.busy_until - now).total_micros()
        } else {
            0
        };
        let queued_bytes =
            ((backlog_us as u128 * self.cfg.bandwidth_bps as u128) / 1_000_000u128) as usize;
        if queued_bytes + data.len() > self.cfg.queue_bytes {
            self.dropped_queue += 1;
            return;
        }

        let depart_at = self.busy_until.max(now) + Duration::from_micros(tx_us);
        self.busy_until = depart_at;
        let deliver_at = depart_at + Duration::from_micros(self.cfg.one_way_delay_us);
        self.next_order += 1;
        self.heap.push(Reverse(WirePacket {
            deliver_at,
            order: self.next_order,
            data,
        }));
    }

    fn pop_ready(&mut self, now: Instant) -> Option<Vec<u8>> {
        if let Some(Reverse(top)) = self.heap.peek()
            && top.deliver_at <= now
        {
            return Some(self.heap.pop().unwrap().0.data);
        }
        None
    }

    fn next_event(&self) -> Option<Instant> {
        self.heap.peek().map(|Reverse(p)| p.deliver_at)
    }
}

struct SimRxToken(Vec<u8>);
impl RxToken for SimRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct SimTxToken<'a>(&'a RefCell<SimLink>, Instant);
impl<'a> TxToken for SimTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.borrow_mut().enqueue(self.1, buf);
        res
    }
}

struct SimDevice<'a> {
    rx: &'a RefCell<SimLink>,
    tx: &'a RefCell<SimLink>,
}

impl<'a> Device for SimDevice<'a> {
    type RxToken<'b>
        = SimRxToken
    where
        Self: 'b;
    type TxToken<'b>
        = SimTxToken<'b>
    where
        Self: 'b;

    fn receive(&mut self, timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.borrow_mut().pop_ready(timestamp)?;
        Some((SimRxToken(pkt), SimTxToken(self.tx, timestamp)))
    }

    fn transmit(&mut self, timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(SimTxToken(self.tx, timestamp))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps.checksum = ChecksumCapabilities::ignored();
        caps
    }
}

#[derive(Clone, Copy)]
struct Profile {
    cc: CongestionControl,
    pacing: bool,
    sack: bool,
    rack: bool,
    tlp: bool,
    buf_bytes: usize,
}

impl Profile {
    fn bbr_full() -> Self {
        Self {
            cc: CongestionControl::Bbr,
            pacing: true,
            sack: true,
            rack: true,
            tlp: true,
            buf_bytes: 2 * 1024 * 1024,
        }
    }

    fn cubic_baseline() -> Self {
        Self {
            cc: CongestionControl::Cubic,
            pacing: true,
            sack: true,
            rack: false,
            tlp: false,
            buf_bytes: 2 * 1024 * 1024,
        }
    }
}

struct ResultStats {
    mbs: f64,
    mbps: f64,
    dropped_random: usize,
    dropped_queue: usize,
}

fn run_bulk(
    profile: Profile,
    fwd: SimLink,
    rev: SimLink,
    total_bytes: usize,
    max_sim: Duration,
) -> ResultStats {
    assert!(
        smoltcp::config::ASSEMBLER_MAX_SEGMENT_COUNT >= 32,
        "integration sim expects assembler-max-segment-count-32 (got {})",
        smoltcp::config::ASSEMBLER_MAX_SEGMENT_COUNT
    );

    let link_fwd = RefCell::new(fwd);
    let link_rev = RefCell::new(rev);
    let mut dev_s = SimDevice {
        rx: &link_rev,
        tx: &link_fwd,
    };
    let mut dev_r = SimDevice {
        rx: &link_fwd,
        tx: &link_rev,
    };

    let mut now = Instant::ZERO;
    let mut iface_s = Interface::new(Config::new(HardwareAddress::Ip), &mut dev_s, now);
    iface_s.update_ip_addrs(|a| a.push(IpCidr::new(IP_SENDER, 24)).unwrap());
    let mut iface_r = Interface::new(Config::new(HardwareAddress::Ip), &mut dev_r, now);
    iface_r.update_ip_addrs(|a| a.push(IpCidr::new(IP_RECEIVER, 24)).unwrap());

    let mk_sock = |rx_len: usize, tx_len: usize| {
        let mut s = Socket::new(
            SocketBuffer::new(vec![0u8; rx_len]),
            SocketBuffer::new(vec![0u8; tx_len]),
        );
        s.set_congestion_control(profile.cc);
        s.set_pacing_enabled(profile.pacing);
        s.set_sack_recovery_enabled(profile.sack);
        s.set_rack_enabled(profile.rack);
        s.set_tlp_enabled(profile.tlp);
        s.set_min_rto(Duration::from_millis(200));
        s.set_nagle_enabled(false);
        s
    };

    let mut sock_s = mk_sock(64 * 1024, profile.buf_bytes);
    let mut sock_r = mk_sock(profile.buf_bytes, 64 * 1024);
    sock_r.listen(9000).unwrap();
    sock_s
        .connect(iface_s.context(), (IP_RECEIVER, 9000), 40000)
        .unwrap();

    let mut store_s = [SocketStorage::EMPTY; 1];
    let mut set_s = SocketSet::new(&mut store_s[..]);
    let h_s = set_s.add(sock_s);

    let mut store_r = [SocketStorage::EMPTY; 1];
    let mut set_r = SocketSet::new(&mut store_r[..]);
    let h_r = set_r.add(sock_r);

    let mut sent = 0usize;
    let mut recvd = 0usize;
    let mut data_start = None;
    let mut last_sig = None;

    while recvd < total_bytes {
        assert!(
            now <= Instant::ZERO + max_sim,
            "bulk transfer timed out at {now}: {recvd}/{total_bytes}"
        );

        iface_s.poll(now, &mut dev_s, &mut set_s);
        {
            let s = set_s.get_mut::<tcp::Socket>(h_s);
            if s.state() == State::Established {
                if data_start.is_none() {
                    data_start = Some(now);
                }
                while sent < total_bytes && s.can_send() {
                    let rem = total_bytes - sent;
                    let n = s
                        .send(|b| {
                            let k = b.len().min(rem);
                            (k, k)
                        })
                        .unwrap();
                    if n == 0 {
                        break;
                    }
                    sent += n;
                }
            }
        }
        iface_s.poll(now, &mut dev_s, &mut set_s);

        iface_r.poll(now, &mut dev_r, &mut set_r);
        {
            let r = set_r.get_mut::<tcp::Socket>(h_r);
            while r.can_recv() {
                let n = r.recv(|b| (b.len(), b.len())).unwrap();
                if n == 0 {
                    break;
                }
                recvd += n;
            }
        }
        iface_r.poll(now, &mut dev_r, &mut set_r);
        if recvd >= total_bytes {
            break;
        }

        let d_s = iface_s.poll_delay(now, &set_s);
        let d_r = iface_r.poll_delay(now, &set_r);
        let next = [
            link_fwd.borrow().next_event(),
            link_rev.borrow().next_event(),
            d_s.map(|d| now + d),
            d_r.map(|d| now + d),
        ]
        .into_iter()
        .flatten()
        .min()
        .expect("simulation stalled");

        let sig = (
            now,
            sent,
            recvd,
            link_fwd.borrow().tx_count,
            link_rev.borrow().tx_count,
            set_s.get::<tcp::Socket>(h_s).send_queue(),
        );
        if next <= now {
            assert_ne!(last_sig, Some(sig), "MECHANICAL LIVELOCK at t={now}");
            last_sig = Some(sig);
        } else {
            last_sig = None;
            now = next;
        }
    }

    let elapsed_us = (now - data_start.unwrap_or(Instant::ZERO))
        .total_micros()
        .max(1);
    let bps = (recvd as f64) * 1_000_000.0 / (elapsed_us as f64);
    let lf = link_fwd.borrow();
    ResultStats {
        mbs: bps / (1024.0 * 1024.0),
        mbps: bps * 8.0 / 1_000_000.0,
        dropped_random: lf.dropped_random,
        dropped_queue: lf.dropped_queue,
    }
}

#[test]
fn prod_assembler32_clean_and_lossy_bbr_vs_cubic() {
    // 1. Clean 40ms, 0% loss, 100 Mbps (16 MiB steady-state transfer)
    let clean_bytes = 16 * 1024 * 1024;
    let bbr_clean = run_bulk(
        Profile::bbr_full(),
        SimLink::new(LinkConfig::default()),
        SimLink::new(LinkConfig::default()),
        clean_bytes,
        Duration::from_secs(10),
    );
    let cub_clean = run_bulk(
        Profile::cubic_baseline(),
        SimLink::new(LinkConfig::default()),
        SimLink::new(LinkConfig::default()),
        clean_bytes,
        Duration::from_secs(10),
    );
    eprintln!(
        "[ASM32 CLEAN 40ms 0% 100Mbps] BBR={:.2} MB/s ({:.1} Mbps, qdrop={}) vs CUBIC={:.2} MB/s ({:.1} Mbps, qdrop={}) ratio={:.2}x",
        bbr_clean.mbs,
        bbr_clean.mbps,
        bbr_clean.dropped_queue,
        cub_clean.mbs,
        cub_clean.mbps,
        cub_clean.dropped_queue,
        bbr_clean.mbs / cub_clean.mbs
    );
    assert!(bbr_clean.mbs >= 0.95 * cub_clean.mbs);

    // 2. 3%, 5%, 7% random loss at 40ms, 100 Mbps (8 MiB each)
    for (loss, min_ratio, seed) in [
        (0.03, 2.5, 0x3003_0001u64),
        (0.05, 2.5, 0x5005_0001u64),
        (0.07, 2.5, 0x7007_0001u64),
    ] {
        let bytes = 8 * 1024 * 1024;
        let mk_fwd = || {
            SimLink::new(LinkConfig {
                loss_rate: loss,
                seed,
                ..LinkConfig::default()
            })
        };
        let bbr = run_bulk(
            Profile::bbr_full(),
            mk_fwd(),
            SimLink::new(LinkConfig::default()),
            bytes,
            Duration::from_secs(30),
        );
        let cub = run_bulk(
            Profile::cubic_baseline(),
            mk_fwd(),
            SimLink::new(LinkConfig::default()),
            bytes,
            Duration::from_secs(60),
        );
        let ratio = bbr.mbs / cub.mbs;
        eprintln!(
            "[ASM32 LOSS 40ms {:.0}% 100Mbps] BBR+RACK+TLP={:.2} MB/s ({:.1} Mbps, rdrop={}, qdrop={}) vs CUBIC={:.2} MB/s ({:.1} Mbps) ratio={:.2}x",
            loss * 100.0,
            bbr.mbs,
            bbr.mbps,
            bbr.dropped_random,
            bbr.dropped_queue,
            cub.mbs,
            cub.mbps,
            ratio
        );
        assert!(
            ratio >= min_ratio,
            "at {:.0}% loss BBR+RACK+TLP ({:.2} MB/s) must be >= {:.1}x CUBIC ({:.2} MB/s), got {:.2}x",
            loss * 100.0,
            bbr.mbs,
            min_ratio,
            cub.mbs,
            ratio
        );
    }

    // 3. High-BDP 150ms, 1% loss, 100 Mbps (4 MiB so CUBIC finishes within virtual budget)
    let mk_hbdp = || {
        SimLink::new(LinkConfig {
            bandwidth_bps: 12_500_000,
            one_way_delay_us: 75_000,
            queue_bytes: 3 * 1024 * 1024,
            loss_rate: 0.01,
            seed: 0x1500_0001,
        })
    };
    let mut pb = Profile::bbr_full();
    pb.buf_bytes = 4 * 1024 * 1024;
    let mut pc = Profile::cubic_baseline();
    pc.buf_bytes = 4 * 1024 * 1024;
    let bbr_hi = run_bulk(
        pb,
        mk_hbdp(),
        SimLink::new(LinkConfig {
            bandwidth_bps: 12_500_000,
            one_way_delay_us: 75_000,
            queue_bytes: 3 * 1024 * 1024,
            loss_rate: 0.0,
            seed: 0x1500_0002,
        }),
        4 * 1024 * 1024,
        Duration::from_secs(30),
    );
    let cub_hi = run_bulk(
        pc,
        mk_hbdp(),
        SimLink::new(LinkConfig {
            bandwidth_bps: 12_500_000,
            one_way_delay_us: 75_000,
            queue_bytes: 3 * 1024 * 1024,
            loss_rate: 0.0,
            seed: 0x1500_0002,
        }),
        4 * 1024 * 1024,
        Duration::from_secs(120),
    );
    let hi_ratio = bbr_hi.mbs / cub_hi.mbs;
    eprintln!(
        "[ASM32 HIGH-BDP 150ms 1% 100Mbps] BBR+RACK+TLP={:.2} MB/s ({:.1} Mbps) vs CUBIC={:.2} MB/s ({:.1} Mbps) ratio={:.2}x",
        bbr_hi.mbs, bbr_hi.mbps, cub_hi.mbs, cub_hi.mbps, hi_ratio
    );
    assert!(hi_ratio >= 2.5);
}
