// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Stats PR-5 — heartbeat telemetry sampler.
//!
//! Fills the [`AgentSysStats`] block on `rc:agent.heartbeat`: agent-process
//! rss/cpu (the historically hardcoded-zero fields), host-total cumulative
//! network counters (the server derives rates from successive samples), and
//! the overlay carrier tallies + median peer RTT read from the runtime's
//! published [`OverlayView`] — the richest telemetry on the host, which
//! previously never left the LocalAPI socket.
//!
//! Sampling is cheap and synchronous; the 30 s heartbeat cadence satisfies
//! sysinfo's minimum CPU-measurement interval (the first tick reports 0%).

use meshharbor_remote_control::signaling::{AgentSysStats, PeerLink};
use tunnel_core::localapi::{ConnectionType, OverlayView, PeerInfo};

/// How this node currently reaches a peer, as ONE label.
///
/// `ConnectionType` has no `Derp` variant — DERP is a relay flavour only
/// the relay-detail fields distinguish — so the split lives here, used by
/// both the aggregate counters and the per-edge report. The TOP-LEVEL
/// `relay_kind` (carrier consolidation) is preferred; the forensics block
/// is the fallback for a runtime that predates it.
fn carrier_label(p: &PeerInfo) -> &'static str {
    match p.connection {
        ConnectionType::Direct => "direct",
        ConnectionType::Relay => {
            let kind = p
                .relay_kind
                .as_deref()
                .or_else(|| p.debug.as_ref().and_then(|d| d.relay_kind.as_deref()));
            if kind == Some("derp") {
                "derp"
            } else {
                "relay"
            }
        }
        ConnectionType::Tunnel => "tunnel",
        ConnectionType::Blocked => "blocked",
        ConnectionType::Offline => "offline",
    }
}

/// The relay qualifier the CLI shows after `relay:` — `turn/udp`,
/// `derp/tcp`, or just the kind when the transport is unknown (wave 4).
/// `None` for anything that isn't relayed, so a direct edge never carries
/// a stale flavour.
fn relay_qualifier(p: &PeerInfo) -> Option<String> {
    if !matches!(p.connection, ConnectionType::Relay) {
        return None;
    }
    let kind = p
        .relay_kind
        .as_deref()
        .or_else(|| p.debug.as_ref().and_then(|d| d.relay_kind.as_deref()))?;
    Some(match p.relay_transport.as_deref() {
        Some(t) => format!("{kind}/{t}"),
        None => kind.to_string(),
    })
}

pub struct SysSampler {
    #[cfg(not(target_os = "linux"))]
    sys: sysinfo::System,
    #[cfg(not(target_os = "linux"))]
    networks: sysinfo::Networks,
    #[cfg(not(target_os = "linux"))]
    pid: Option<sysinfo::Pid>,
    #[cfg(target_os = "linux")]
    page_size: u64,
    #[cfg(target_os = "linux")]
    clk_tck: f64,
    #[cfg(target_os = "linux")]
    prev_cpu: Option<(u64, std::time::Instant)>,
}

impl Default for SysSampler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_statm_rss_mb(statm: &str, page_size: u64) -> u32 {
    let rss_pages = statm
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let bytes = rss_pages.saturating_mul(page_size);
    (bytes / (1024 * 1024)).min(u64::from(u32::MAX)) as u32
}

/// Parse `(utime + stime)` clock ticks from `/proc/self/stat`, locating the
/// last `')'` so process names containing spaces or parentheses parse safely.
#[cfg(any(target_os = "linux", test))]
fn parse_linux_stat_cpu_ticks(stat: &str) -> Option<u64> {
    let rparen = stat.rfind(')')?;
    let mut fields = stat[rparen + 1..].split_whitespace();
    // After `)`, field 3 (state) is index 0; utime is field 14 (index 11) and
    // stime is field 15 (index 12).
    let utime = fields.nth(11)?.parse::<u64>().ok()?;
    let stime = fields.next()?.parse::<u64>().ok()?;
    Some(utime.saturating_add(stime))
}

/// Sum cumulative `(rx_bytes, tx_bytes)` across all interfaces in `/proc/net/dev`.
#[cfg(any(target_os = "linux", test))]
fn parse_linux_net_dev(net_dev: &str) -> (u64, u64) {
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    for line in net_dev.lines().skip(2) {
        let Some((_iface, rest)) = line.split_once(':') else {
            continue;
        };
        let mut cols = rest.split_whitespace();
        let rx = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        // Column 0 is rx_bytes; column 8 (7 further skips) is tx_bytes.
        let tx = cols.nth(7).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        rx_total = rx_total.saturating_add(rx);
        tx_total = tx_total.saturating_add(tx);
    }
    (rx_total, tx_total)
}

impl SysSampler {
    pub fn new() -> Self {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `sysconf(_SC_PAGESIZE)` and `sysconf(_SC_CLK_TCK)` are
            // standard POSIX read-only queries with no preconditions.
            let page_size = match unsafe { libc::sysconf(libc::_SC_PAGESIZE) } {
                n if n > 0 => n as u64,
                _ => 4096,
            };
            let clk_tck = match unsafe { libc::sysconf(libc::_SC_CLK_TCK) } {
                n if n > 0 => n as f64,
                _ => 100.0,
            };
            Self {
                page_size,
                clk_tck,
                prev_cpu: None,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self {
                sys: sysinfo::System::new(),
                networks: sysinfo::Networks::new_with_refreshed_list(),
                pid: sysinfo::get_current_pid().ok(),
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn sample_proc_and_net(&mut self) -> (u32, f32, u64, u64) {
        let rss_mb = std::fs::read_to_string("/proc/self/statm")
            .ok()
            .map(|s| parse_linux_statm_rss_mb(&s, self.page_size))
            .unwrap_or(0);

        let now = std::time::Instant::now();
        let cpu_pct = std::fs::read_to_string("/proc/self/stat")
            .ok()
            .and_then(|s| parse_linux_stat_cpu_ticks(&s))
            .map(|ticks| {
                let pct = match self.prev_cpu {
                    Some((prev_ticks, prev_at)) => {
                        let dt = now.saturating_duration_since(prev_at).as_secs_f64();
                        if dt > 0.0 {
                            let delta = ticks.saturating_sub(prev_ticks) as f64;
                            let val = (delta / self.clk_tck / dt) * 100.0;
                            if val.is_finite() && val >= 0.0 {
                                val as f32
                            } else {
                                0.0
                            }
                        } else {
                            0.0
                        }
                    }
                    None => 0.0,
                };
                self.prev_cpu = Some((ticks, now));
                pct
            })
            .unwrap_or(0.0);

        let (net_rx_bytes, net_tx_bytes) = std::fs::read_to_string("/proc/net/dev")
            .ok()
            .map(|s| parse_linux_net_dev(&s))
            .unwrap_or((0, 0));

        (rss_mb, cpu_pct, net_rx_bytes, net_tx_bytes)
    }

    #[cfg(not(target_os = "linux"))]
    fn sample_proc_and_net(&mut self) -> (u32, f32, u64, u64) {
        let (rss_mb, cpu_pct) = match self.pid {
            Some(pid) => {
                self.sys
                    .refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]), true);
                match self.sys.process(pid) {
                    Some(p) => (
                        (p.memory() / (1024 * 1024)).min(u64::from(u32::MAX)) as u32,
                        p.cpu_usage(),
                    ),
                    None => (0, 0.0),
                }
            }
            None => (0, 0.0),
        };

        self.networks.refresh(true);
        let mut net_rx_bytes = 0u64;
        let mut net_tx_bytes = 0u64;
        for (_name, data) in self.networks.iter() {
            net_rx_bytes = net_rx_bytes.saturating_add(data.total_received());
            net_tx_bytes = net_tx_bytes.saturating_add(data.total_transmitted());
        }
        (rss_mb, cpu_pct, net_rx_bytes, net_tx_bytes)
    }

    /// `tunnel_bytes` is `(rx, tx)` summed across this daemon's live tunnel
    /// forwards — passed in rather than read here so telemetry stays free of
    /// a dependency on the tunnel client hub.
    pub fn sample(&mut self, view: &OverlayView, tunnel_bytes: (u64, u64)) -> AgentSysStats {
        let (rss_mb, cpu_pct, net_rx_bytes, net_tx_bytes) = self.sample_proc_and_net();

        let (mut direct, mut relay, mut derp) = (0u32, 0u32, 0u32);
        let mut rtts: Vec<u32> = Vec::new();
        // Wave 2: the same walk also emits the per-peer EDGES the org
        // dashboard graphs. Offline/blocked peers are reported too (as
        // their own carrier kinds) — a mesh drawing needs to show the
        // peer we cannot reach, which is exactly the interesting case.
        let mut links: Vec<PeerLink> = Vec::with_capacity(view.peers.len());
        // Wave 3: per-edge IP-data volume, summed into the agent total. The
        // counters live on the installed carrier, so a peer with none
        // (offline/blocked) contributes zero rather than being skipped —
        // the edge still belongs on the graph.
        let mut overlay_rx_bytes = 0u64;
        let mut overlay_tx_bytes = 0u64;
        for p in &view.peers {
            let carrier = carrier_label(p);
            let (tx, rx) = p.debug.as_ref().map(|d| (d.tx, d.rx)).unwrap_or((0, 0));
            overlay_tx_bytes = overlay_tx_bytes.saturating_add(tx);
            overlay_rx_bytes = overlay_rx_bytes.saturating_add(rx);
            links.push(PeerLink {
                node: p.node_id.clone(),
                carrier: carrier.to_string(),
                rtt_ms: p.rtt_ms,
                stalled: p.stalled,
                tx,
                rx,
                relay: relay_qualifier(p),
            });
            if !p.online {
                continue;
            }
            match carrier {
                "direct" => direct += 1,
                "derp" => derp += 1,
                "relay" => relay += 1,
                _ => {}
            }
            if let Some(r) = p.rtt_ms {
                rtts.push(r);
            }
        }
        rtts.sort_unstable();
        let peer_rtt_ms = (!rtts.is_empty()).then(|| rtts[rtts.len() / 2]);

        AgentSysStats {
            rss_mb,
            cpu_pct,
            net_rx_bytes,
            net_tx_bytes,
            direct,
            relay,
            derp,
            peer_rtt_ms,
            overlay_rx_bytes,
            overlay_tx_bytes,
            tunnel_rx_bytes: tunnel_bytes.0,
            tunnel_tx_bytes: tunnel_bytes.1,
            links,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_core::localapi::{PeerCarrierDebug, PeerInfo};

    fn peer_with_relay(kind: &str, transport: Option<&str>) -> PeerInfo {
        let mut p = peer(true, ConnectionType::Relay, Some(30), None);
        p.relay_kind = Some(kind.into());
        p.relay_transport = transport.map(Into::into);
        p
    }

    fn peer_with_bytes(
        online: bool,
        conn: ConnectionType,
        rtt: Option<u32>,
        kind: Option<&str>,
        tx: u64,
        rx: u64,
    ) -> PeerInfo {
        let mut p = peer(online, conn, rtt, kind);
        if let Some(d) = p.debug.as_mut() {
            d.tx = tx;
            d.rx = rx;
        }
        p
    }

    fn peer(online: bool, conn: ConnectionType, rtt: Option<u32>, kind: Option<&str>) -> PeerInfo {
        PeerInfo {
            node_id: "n".into(),
            name: "p".into(),
            org: String::new(),
            overlay_ip: Some("100.64.0.9".into()),
            overlay_ip6: None,
            online,
            connection: conn,
            upgrading: false,
            stalled: false,
            rtt_ms: rtt,
            last_seen_ms: None,
            agent_id: None,
            relay_local: None,
            relay_dst: None,
            relay_kind: None,
            relay_transport: None,
            relay_server: None,
            why: None,
            probes: Vec::new(),
            debug: kind.map(|k| PeerCarrierDebug {
                tier: "relay".into(),
                path: None,
                initiated: true,
                hs_done: true,
                local: None,
                dst: None,
                tx: 0,
                rx: 0,
                last_rx_age_s: 0,
                relay_kind: Some(k.into()),
                rx_denied: 0,
                rx_denied_noroute: 0,
                rx_would_deny: 0,
            }),
        }
    }

    #[test]
    fn carrier_tallies_and_median_rtt() {
        let mut s = SysSampler::new();
        let view = OverlayView {
            path_trials: None,
            self_ip: Some("100.64.0.7".into()),
            self_ip6: None,
            overlay_socks5_port: None,
            peers: vec![
                peer(true, ConnectionType::Direct, Some(10), None),
                peer(true, ConnectionType::Relay, Some(50), Some("turn")),
                peer(true, ConnectionType::Relay, Some(90), Some("derp")),
                peer(true, ConnectionType::Relay, None, None), // no debug → TURN
                peer(false, ConnectionType::Direct, Some(999), None), // offline: ignored
            ],
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };
        let out = s.sample(&view, (0, 0));
        assert_eq!(out.direct, 1);
        assert_eq!(out.relay, 2);
        assert_eq!(out.derp, 1);
        assert_eq!(out.peer_rtt_ms, Some(50)); // median of [10, 50, 90]
        // Wave 2: the same walk emits one EDGE per peer — including the
        // offline one, which a mesh drawing must show rather than omit.
        assert_eq!(out.links.len(), 5);
        let carriers: Vec<&str> = out.links.iter().map(|l| l.carrier.as_str()).collect();
        assert_eq!(
            carriers,
            vec!["direct", "relay", "derp", "relay", "direct"],
            "carrier labels split DERP out of the Relay variant"
        );
        assert_eq!(out.links[0].rtt_ms, Some(10));
    }

    /// A peer we cannot reach is still an edge — with its own carrier
    /// label — but never counts as a live carrier.
    #[test]
    fn unreachable_peers_are_edges_not_carriers() {
        let mut s = SysSampler::new();
        let view = OverlayView {
            path_trials: None,
            self_ip: Some("100.64.0.7".into()),
            self_ip6: None,
            overlay_socks5_port: None,
            peers: vec![
                peer(true, ConnectionType::Direct, Some(10), None),
                peer(false, ConnectionType::Offline, None, None),
                peer(false, ConnectionType::Blocked, None, None),
            ],
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };
        let out = s.sample(&view, (0, 0));
        assert_eq!(out.links.len(), 3);
        assert_eq!(out.links[1].carrier, "offline");
        assert_eq!(out.links[2].carrier, "blocked");
        assert_eq!(out.direct, 1);
        assert_eq!(out.relay + out.derp, 0);
    }

    /// Wave 3 — per-edge volume rides each link, and the agent total is
    /// exactly their sum. A peer with no installed carrier contributes
    /// zero rather than being dropped, so the edge count is unaffected.
    #[test]
    fn overlay_volume_sums_across_edges() {
        let mut s = SysSampler::new();
        let view = OverlayView {
            path_trials: None,
            self_ip: Some("100.64.0.7".into()),
            self_ip6: None,
            overlay_socks5_port: None,
            peers: vec![
                peer_with_bytes(
                    true,
                    ConnectionType::Relay,
                    Some(10),
                    Some("turn"),
                    100,
                    200,
                ),
                peer_with_bytes(true, ConnectionType::Relay, Some(20), Some("derp"), 30, 7),
                // No debug block at all → no carrier → contributes nothing.
                peer(false, ConnectionType::Offline, None, None),
            ],
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };
        let out = s.sample(&view, (0, 0));
        assert_eq!(out.links.len(), 3);
        assert_eq!(out.links[0].tx, 100);
        assert_eq!(out.links[0].rx, 200);
        assert_eq!(out.links[2].tx, 0, "carrier-less peer reports zero volume");
        assert_eq!(out.overlay_tx_bytes, 130);
        assert_eq!(out.overlay_rx_bytes, 207);
    }

    /// Wave 4 — each relay edge carries the CLI's qualifier (`turn/udp`,
    /// `derp/tcp`); the top-level fields are authoritative and the carrier
    /// split follows them, with the forensics block only as fallback.
    #[test]
    fn relay_edges_carry_the_qualified_flavour() {
        let mut s = SysSampler::new();
        let view = OverlayView {
            path_trials: None,
            self_ip: Some("100.64.0.7".into()),
            self_ip6: None,
            overlay_socks5_port: None,
            peers: vec![
                peer_with_relay("turn", Some("udp")),
                peer_with_relay("derp", Some("tcp")),
                // Kind without transport degrades like the CLI: `turn`,
                // never an invented protocol.
                peer_with_relay("turn", None),
                // Direct peers carry NO qualifier, even if a stale kind
                // lingers from a previous carrier.
                {
                    let mut p = peer(true, ConnectionType::Direct, Some(5), None);
                    p.relay_kind = Some("turn".into());
                    p
                },
                // Pre-consolidation runtime: only the debug block knows.
                peer(true, ConnectionType::Relay, Some(60), Some("derp")),
            ],
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };
        let out = s.sample(&view, (0, 0));
        assert_eq!(out.links[0].relay.as_deref(), Some("turn/udp"));
        assert_eq!(out.links[0].carrier, "relay");
        assert_eq!(out.links[1].relay.as_deref(), Some("derp/tcp"));
        assert_eq!(
            out.links[1].carrier, "derp",
            "top-level relay_kind must drive the derp split"
        );
        assert_eq!(out.links[2].relay.as_deref(), Some("turn"));
        assert_eq!(
            out.links[3].relay, None,
            "direct edge never carries a flavour"
        );
        assert_eq!(out.links[4].relay.as_deref(), Some("derp"));
        assert_eq!(
            out.links[4].carrier, "derp",
            "debug fallback still splits derp"
        );
    }

    #[test]
    fn linux_procfs_parsers_handle_parens_spaces_statm_and_net_dev() {
        assert_eq!(parse_linux_statm_rss_mb("10000 8192 500 1 0 1 0\n", 4096), 32);
        // Process name with spaces and nested parentheses before field 3 (`S`).
        let stat = "12345 (my (weird) proc) S 1 2 3 4 5 6 7 8 9 10 150 75 0 0 20 0 1 0 999";
        assert_eq!(parse_linux_stat_cpu_ticks(stat), Some(225));
        let net_dev = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000       10    0    0    0     0          0         0     2000       10    0    0    0     0       0          0
  eth0: 50000     100    0    0    0     0          0         0    80000      200    0    0    0     0       0          0
";
        assert_eq!(parse_linux_net_dev(net_dev), (51_000, 82_000));
    }
}
