// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Peer-establishment half of [`OverlayRuntime`] — split out of `runtime.rs`
//! (rc.284, pure move): the direct-tier LAN context, the netmap
//! install/evict pipeline, make-before-break upgrade probes, the
//! direct/public/srflx installers, and the carrier-health sweep. A child
//! module of `runtime`, so the moved code keeps private-field access and
//! `use super::*` inherits the parent's import block unchanged.

use super::*;

/// #22 — the re-init-pressure window and threshold. A healthy peer
/// initiates a rekey about once per ~120 s (plus a stray retry on a lossy
/// hop: ≤2 initiations per window); a peer that cannot hear our responses
/// retries every ~5 s (boringtun's rekey timeout), i.e. ≥12 per window —
/// the two populations never overlap at 5. The 08-18 zombie-leg wedge's
/// rebirthing floor (fresh init burst every ~70 s carrier life) also
/// clears 5 comfortably.
const REINIT_WINDOW: Duration = Duration::from_secs(60);
const REINIT_PRESSURE_MIN: u32 = 5;

/// rc.131/132/143 — direct LAN carrier context: one UDP socket per LAN
/// interface (each bound to that interface IP — rc.143), this node's LAN IPs
/// across ALL interfaces (for the same-subnet test), and the `IP:port`
/// endpoints we advertise (one per interface socket) so a multi-homed peer can
/// reach us on whichever subnet it shares with us.
#[derive(Default)]
pub(super) struct DirectCtx {
    /// One UDP socket bound to EACH usable LAN interface IP (rc.143 — NOT
    /// `0.0.0.0`). Binding to the specific address forces egress out that NIC,
    /// so a same-subnet peer is reached over the LAN even when a full-tunnel VPN
    /// has hijacked the default route (a `0.0.0.0` socket sent the reply out the
    /// VPN and the peer never got it). A peer is served by the socket whose
    /// interface IP shares its /24.
    pub(super) socks: Vec<(Ipv4Addr, Arc<UdpSocket>)>,
    pub(super) my_ips: Vec<Ipv4Addr>,
    /// FR-139 — usable LAN interfaces with real clamped subnet prefixes.
    pub(super) my_lan_ifaces: Vec<direct::LanIface>,
    /// FR-139 — outbound-only visible LAN prefixes on Mirrored WSL2 guests
    /// (never bound, never advertised; used for wildcard LAN dialing and
    /// host-IP self-exclusion).
    pub(super) visible_lan: direct::VisibleLan,
    pub(super) endpoints: Vec<String>,
    /// Phase A (`public_direct_enabled`) — a single `0.0.0.0:0` socket used to
    /// DIAL a peer's public endpoint. Unbound to any interface so the OS routing
    /// table picks the egress NIC for each public destination (a per-interface
    /// socket bound to a private LAN IP would need us to know which NIC holds
    /// the default route on a multi-homed host). Its demux loop catches the
    /// exit's replies (keyed by the exit's public source). `None` when the
    /// public-direct tier is off. We do NOT advertise this socket's address (a
    /// peer reaches US on our per-interface PUBLIC socket, already advertised in
    /// `endpoints` since a public NIC IP passes `is_usable_lan_ipv4`).
    pub(super) public_sock: Option<Arc<UdpSocket>>,
    /// FR-139 — true if `public_sock` is pinned via `IP_UNICAST_IF` (cannot route `127.0.0.1`).
    pub(super) public_sock_pinned: bool,
    /// FR-139 — whether this host may probe same-host `127.0.0.1` loopback candidates.
    pub(super) loopback_eligible: bool,
    /// Phase C — the interface socket that owns our FIRST advertised srflx
    /// candidate (`srflx_endpoints[0]`), paired with that candidate string. To
    /// hole-punch a NAT'd peer we must dial its srflx from THIS socket, so our
    /// outbound WG INITs ride the same NAT mapping we advertised (opening our
    /// filter toward the peer). Distinct from `public_sock` (the Phase A
    /// public-NIC dialer, an unbound `0.0.0.0` socket): a punch requires the
    /// mapping-owning socket, not an arbitrary egress one. `None` when the srflx
    /// tier is off or no public srflx was gathered. Set after the startup
    /// srflx gather (which returns each candidate with its socket).
    pub(super) punch: Option<(String, Arc<UdpSocket>)>,
    /// Phase C — OUR probed NAT mapping type (`"cone"` / `"symmetric"`), or
    /// `None` when unknown. Set at the startup gather (probing the punch socket
    /// against two STUN targets). `install_peers` reads it to skip a srflx punch
    /// only when BOTH ends are symmetric.
    pub(super) my_nat: Option<String>,
    /// §6 item 5 — the IPv6 direct socket (`[::]:port`, V6ONLY) and the global
    /// IPv6 addresses it is advertised under. `None` / empty when
    /// `OVERLAY_IPV6` is off or the host has no global IPv6.
    pub(super) v6: Option<Arc<UdpSocket>>,
    pub(super) my_v6: Vec<std::net::Ipv6Addr>,
}

impl DirectCtx {
    /// Real LAN interfaces with clamped prefixes, synthesizing `/24` entries
    /// from `my_ips` when a synthetic test constructed `DirectCtx` without
    /// populating `my_lan_ifaces`.
    pub(super) fn effective_lan_ifaces(&self) -> Vec<direct::LanIface> {
        if !self.my_lan_ifaces.is_empty() {
            return self.my_lan_ifaces.clone();
        }
        self.my_ips
            .iter()
            .copied()
            .map(direct::LanIface::from_ip_default_24)
            .collect()
    }

    /// All local IPv4 addresses belonging to this host (owned LAN NICs plus
    /// Mirrored WSL2 host-visible NICs), used strictly for self-address
    /// exclusion so we never dial ourselves or the mirrored Windows host IP.
    pub(super) fn all_self_ips(&self) -> Vec<Ipv4Addr> {
        let mut out = self.my_ips.clone();
        for ip in self.visible_lan.ips() {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        out
    }

    /// The socket a srflx-tier dial to `dst` rides: the IPv6 socket for an
    /// IPv6 peer, else the punch socket (whose NAT mapping we advertised).
    pub(super) fn srflx_sock(&self, dst: SocketAddr) -> Option<Arc<UdpSocket>> {
        if dst.is_ipv6() {
            self.v6.clone()
        } else {
            self.punch.as_ref().map(|(_, s)| s.clone())
        }
    }
}

/// rc.225 — did a netmap upsert change the peer's DIRECT-dial endpoints (its
/// LAN addresses or srflx mappings)? Deliberately ignores `endpoints` (the
/// relay-advert bucket — it churns on every re-allocation and says nothing
/// about direct reachability). A `true` here resets the peer's monitor state
/// (`PathMonitor::on_endpoint_change` — penalties, strikes AND quality): new
/// ports/addresses = new dial conditions, so the old evidence is stale. Pure.
pub(super) fn direct_endpoints_changed(old: &NetmapPeer, new: &NetmapPeer) -> bool {
    old.lan_endpoints != new.lan_endpoints || old.srflx_endpoints != new.srflx_endpoints
}

/// P3 PR-B — one peer's direct-tier candidates (extracted verbatim from
/// `install_peers`, where PR-A computed them inline). PR-E: these ARE the
/// dial targets now — the monitor's `decide()` is the only selection filter
/// on top. Endpoint / feature-flag / hairpin checks are availability, never
/// score. Pure reads.
pub(super) struct DirectCandidates {
    /// Best LAN-tier candidate (loopback / same-subnet / routed LAN).
    /// rc.204 — advertised endpoints come strictly from the provenance-pure
    /// `lan_endpoints` bucket (never the `endpoints` union that carries
    /// trickled coturn-RELAYED addresses). FR-139 — upgraded from a single
    /// first-match tuple to [`super::super::candidates::LanCandidate`] so
    /// Disco-verified paths (including learned hints, Mirrored WSL wildcard
    /// LAN dials, routed LANs, and loopback) share one typed seam.
    pub(super) lan: Option<super::super::candidates::LanCandidate>,
    /// Phase A — the peer's PUBLIC NIC endpoint (its join-time bucket),
    /// dialable WITHOUT STUN because the peer's NIC holds a public IP.
    /// Dialed over the shared `public_sock` (arbitrary egress is fine — the
    /// peer has no NAT filter). Gated by the feature flag + the egress
    /// socket's existence.
    pub(super) public: Option<std::net::SocketAddr>,
    /// Phase C — the peer's srflx (its STUN-learned public NAT mapping),
    /// dialed over the PUNCH socket (the one that owns OUR advertised srflx)
    /// so our INITs ride our advertised mapping and open our NAT's filter
    /// toward the peer — the mutual hole-punch. Skipped when BOTH ends are
    /// symmetric (a punch can't work — save the futile 12 s attempt + the
    /// strike) and for the P8 same-NAT hairpin with a LAN candidate present.
    /// Lowest direct tier.
    pub(super) srflx: Option<std::net::SocketAddr>,
}

/// How many consecutive failed LAN probes disprove the "the peer's LAN
/// candidate actually works" premise of the P8 hairpin gate. 2026-08-15
/// field (home mesh with client isolation): same-subnet client↔client
/// traffic was DEAD at the AP — raw UDP and ICMP both directions — while
/// the candidates stayed advertised, and mesh-node roaming made it FLAP
/// (a 03:17 LAN handshake worked; by 07:10 the same path was black). With
/// presence treated as usability, the gate suppressed the srflx hairpin —
/// the only direct tier a same-NAT pair has there — so pairs demoted
/// during a VPN window stayed relay-locked until a daemon restart.
pub(super) const LAN_DEAD_STRIKES: u32 = 3;

/// F2 — the tee decision: copy a peer's data onto `/derp` only while a
/// business or Major proof for it has gone unanswered past
/// [`STANDBY_ARM_AFTER`], and only to a peer that takes copies. A healthy
/// path answers within one RTT, so the recurring proofs of a healthy one-way
/// stream never copy anything.
/// #279 — settle a pending poke: `(answered, data_pending)`. A business proof
/// on a direct carrier needs its handshake answered AND an authenticated
/// transport datagram since the poke (`OVERLAY_BUSINESS_DATA_PROOF=0` restores
/// the handshake-only answer). Every other proof is the handshake alone.
pub(super) fn poke_settled(
    wg: &WgDevice,
    pubkey: &[u8; 32],
    is_direct: bool,
    p: PokeArm,
) -> (bool, bool) {
    let hs = wg.peer_initiator_hs_answered(pubkey, p.at);
    let data_pending = hs
        && p.from_business
        && !p.from_confirm
        && is_direct
        && super::business_data_proof()
        && !wg.peer_data_rx_since(pubkey, p.at);
    (hs && !data_pending, data_pending)
}

#[cfg(test)]
pub(super) fn standby_tee_wanted(
    poke: Option<PokeArm>,
    answered: bool,
    capable: bool,
    now: Instant,
) -> bool {
    standby_tee_wanted_with_arm(poke, answered, capable, now, STANDBY_ARM_AFTER)
}

pub(super) fn standby_tee_wanted_with_arm(
    poke: Option<PokeArm>,
    answered: bool,
    capable: bool,
    now: Instant,
    arm_after: Duration,
) -> bool {
    capable
        && !answered
        && poke.is_some_and(|p| {
            (p.from_business || p.from_major)
                && now.saturating_duration_since(p.at) >= arm_after
        })
}

/// F6 — the whole tee decision. F2's proof-gated copies, or the early
/// standby (business unanswered for `EARLY_STANDBY_AFTER`, running until the
/// proof that follows is answered), or the peer's own copies arriving ahead
/// of its direct packets (the reciprocal window, which needs no hello: a
/// peer that copies to us takes copies).
#[cfg(test)]
pub(super) fn standby_tee_decision(
    poke: Option<PokeArm>,
    answered: bool,
    capable: bool,
    early: bool,
    reciprocal: bool,
    now: Instant,
) -> bool {
    standby_tee_decision_with_arm(
        poke,
        answered,
        capable,
        early,
        reciprocal,
        now,
        STANDBY_ARM_AFTER,
    )
}

pub(super) fn standby_tee_decision_with_arm(
    poke: Option<PokeArm>,
    answered: bool,
    capable: bool,
    early: bool,
    reciprocal: bool,
    now: Instant,
    arm_after: Duration,
) -> bool {
    reciprocal
        || (early && capable && !answered)
        || standby_tee_wanted_with_arm(poke, answered, capable, now, arm_after)
}

/// FR-139 — enumerate all advertised LAN candidates for `cfg` against `ctx`.
/// Multi-homed peers can advertise several subnets; returning every match lets
/// Disco validate and rank them instead of committing blindly to `[0]`.
pub(super) fn gather_lan_candidates(
    ctx: &DirectCtx,
    cfg: &PeerConfig,
) -> Vec<super::super::candidates::LanCandidate> {
    use super::super::candidates::{LanCandidate, LanEgress};
    if cfg.backbone_only {
        return Vec::new();
    }
    let owned_ifaces = ctx.effective_lan_ifaces();
    let exclude_ips = ctx.all_self_ips();
    let same_nat = direct::shares_public_nat_ip(
        ctx.punch.as_ref().map(|(s, _)| s.as_str()),
        &cfg.srflx_endpoints,
    );
    let routed_egress = if ctx.public_sock.is_some() {
        Some(LanEgress::Wildcard)
    } else {
        ctx.socks.first().map(|(ip, _)| LanEgress::Owned(*ip))
    };
    let mut out = Vec::new();
    // 1. Owned LAN interfaces (per-interface sockets) + routed RFC 1918.
    for matched in
        direct::pick_lan_candidates(&owned_ifaces, &exclude_ips, &cfg.lan_endpoints, same_nat)
    {
        let cand = match matched {
            direct::MatchedLan::Subnet { local_ip, dst } => LanCandidate::subnet(local_ip, dst),
            direct::MatchedLan::Routed { dst } => match routed_egress {
                Some(egress) => LanCandidate::routed(egress, dst),
                None => continue,
            },
        };
        if !out.iter().any(|c: &LanCandidate| c.dst == cand.dst) {
            out.push(cand);
        }
    }
    // 2. Mirrored WSL2 visible host LAN prefixes: dial sibling LAN peers over
    //    the wildcard `public_sock` without binding or advertising host IPs,
    //    and strictly excluding the host's own mirrored IP.
    if ctx.public_sock.is_some() && !ctx.visible_lan.is_empty() {
        for matched in direct::pick_lan_candidates(
            ctx.visible_lan.ifaces(),
            &exclude_ips,
            &cfg.lan_endpoints,
            false,
        ) {
            if let direct::MatchedLan::Subnet { dst, .. } = matched
                && !out.iter().any(|c: &LanCandidate| c.dst == dst)
            {
                out.push(LanCandidate::wildcard_subnet(dst));
            }
        }
    }
    // 3. Same-host loopback (`127.0.0.1`) candidates on Windows hosts and
    //    Mirrored WSL2 guests via unpinned wildcard `public_sock` (Disco-gated).
    //    Only emit when the peer plausibly lives on THIS host (shares a host
    //    LAN IP or our public srflx IP, or our own addresses are unknown in a
    //    synthetic test) — avoids flooding 18-24 dead 127.0.0.1 probes at
    //    remote peers across the internet.
    if direct::loopback_direct_enabled()
        && ctx.loopback_eligible
        && !ctx.public_sock_pinned
        && let Some(ps) = &ctx.public_sock
        && peer_possibly_same_host(ctx, cfg)
    {
        let my_pub_port = ps.local_addr().ok().map(|a| a.port());
        for cand in super::super::candidates::loopback_candidates(
            &cfg.lan_endpoints,
            &cfg.srflx_endpoints,
            my_pub_port,
            direct::direct_port(),
        ) {
            if !out.iter().any(|c: &LanCandidate| c.dst == cand.dst) {
                out.push(cand);
            }
        }
    }
    out
}

/// True when `cfg` could plausibly be running on the same physical host as
/// `ctx` (e.g. Windows host + Mirrored WSL2 guest sharing host LAN IPs or the
/// same NAT public IPv4). When `ctx` has neither local LAN IPs nor a gathered
/// srflx (synthetic tests or early startup), falls back to `true`.
fn peer_possibly_same_host(ctx: &DirectCtx, cfg: &PeerConfig) -> bool {
    let self_ips = ctx.all_self_ips();
    let my_srflx_ip = ctx
        .punch
        .as_ref()
        .and_then(|(s, _)| s.parse::<std::net::SocketAddr>().ok())
        .map(|sa| sa.ip());
    if self_ips.is_empty() && my_srflx_ip.is_none() {
        return true;
    }
    if cfg.lan_endpoints.iter().any(|ep| {
        ep.parse::<std::net::SocketAddr>().ok().is_some_and(|sa| {
            matches!(sa.ip(), std::net::IpAddr::V4(v4) if self_ips.contains(&v4))
        })
    }) {
        return true;
    }
    if let Some(my_pub) = my_srflx_ip
        && cfg.srflx_endpoints.iter().any(|ep| {
            ep.parse::<std::net::SocketAddr>()
                .ok()
                .is_some_and(|sa| sa.ip() == my_pub)
        })
    {
        return true;
    }
    false
}

/// FR-139 — classify an authenticated inbound Disco ping source into a
/// `(LanEgress, LanPathKind)` candidate hint, or `None` if not a local/LAN
/// source we have an egress socket for.
pub(super) fn classify_inbound_lan_hint(
    ctx: &DirectCtx,
    src: std::net::SocketAddr,
) -> Option<(
    super::super::candidates::LanEgress,
    super::super::candidates::LanPathKind,
)> {
    use super::super::candidates::{LanEgress, LanPathKind};
    let std::net::SocketAddr::V4(sa) = src else {
        return None;
    };
    let ip = *sa.ip();
    if ip.is_loopback() {
        return (direct::loopback_direct_enabled()
            && ctx.loopback_eligible
            && !ctx.public_sock_pinned
            && ctx.public_sock.is_some())
        .then_some((LanEgress::Wildcard, LanPathKind::Loopback));
    }
    if !direct::is_usable_lan_ipv4(ip) || ctx.all_self_ips().contains(&ip) {
        return None;
    }
    let ifaces = ctx.effective_lan_ifaces();
    if let Some(iface) = ifaces.iter().find(|me| me.same_prefix(ip)) {
        return Some((LanEgress::Owned(iface.ip), LanPathKind::Subnet));
    }
    if ctx.public_sock.is_some() && ctx.visible_lan.ifaces().iter().any(|me| me.same_prefix(ip)) {
        return Some((LanEgress::Wildcard, LanPathKind::Subnet));
    }
    if !direct::is_public_v4(ip) && ctx.public_sock.is_some() {
        return Some((LanEgress::Wildcard, LanPathKind::Routed));
    }
    None
}

pub(super) fn resolve_direct_candidates(
    direct_ctx: Option<&DirectCtx>,
    cfg: &PeerConfig,
    rot: CandidateRotation,
) -> DirectCandidates {
    resolve_direct_candidates_with(direct_ctx, cfg, rot, None, Instant::now())
}

pub(super) fn resolve_direct_candidates_with(
    direct_ctx: Option<&DirectCtx>,
    cfg: &PeerConfig,
    rot: CandidateRotation,
    planner: Option<&super::super::candidates::CandidatePlanner>,
    now: Instant,
) -> DirectCandidates {
    // MeshHarbor #21 — a cross-border peer is never dialed directly, whatever
    // a candidate list might say.
    let direct_ctx = direct_ctx.filter(|_| !cfg.backbone_only);
    let lan = direct_ctx.and_then(|ctx| {
        let advertised = gather_lan_candidates(ctx, cfg);
        match planner {
            Some(p) => p.best_lan(
                &cfg.public_key,
                &advertised,
                &ctx.my_ips,
                ctx.public_sock.is_some(),
                now,
            ),
            None => advertised.into_iter().find(|c| !c.requires_disco),
        }
    });
    let public = direct_ctx.and_then(|ctx| {
        (direct::public_direct_enabled() && ctx.public_sock.is_some())
            .then(|| {
                let exclude = ctx.all_self_ips();
                direct::pick_public_endpoint_rotated(&exclude, &cfg.lan_endpoints, rot.public)
            })
            .flatten()
    });
    // The hairpin gate takes LAN health, not LAN presence: a candidate that
    // keeps failing its probes ([`LAN_DEAD_STRIKES`]) no longer counts as
    // "the tier that actually works", and the hairpin punch unlocks. The
    // LAN candidate itself keeps being dialed — if the AP starts forwarding
    // again (mesh roam), its strikes clear and the premise is restored.
    let lan_usable = lan.is_some() && rot.lan < LAN_DEAD_STRIKES;
    // §6 item 5 — both ends with global IPv6: dial that first. No NAT, so no
    // NAT-type or hairpin gate; after `V6_FIRST_STRIKES` failures (a stateful
    // firewall that never opens) the IPv4 srflx below takes over.
    let srflx_v6 = direct_ctx.and_then(|ctx| {
        (direct::srflx_enabled() && ctx.v6.is_some() && rot.srflx < direct::V6_FIRST_STRIKES)
            .then(|| direct::pick_v6_endpoint_rotated(&ctx.my_v6, &cfg.srflx_endpoints, rot.srflx))
            .flatten()
    });
    let srflx = srflx_v6.or_else(|| {
        direct_ctx.and_then(|ctx| {
            (direct::srflx_enabled()
                && ctx.punch.is_some()
                && direct::srflx_punch_worth_trying(
                    ctx.my_nat.as_deref(),
                    cfg.srflx_nat.as_deref(),
                )
                && !direct::srflx_hairpin_pointless(
                    ctx.punch.as_ref().map(|(s, _)| s.as_str()),
                    &cfg.srflx_endpoints,
                    lan_usable,
                ))
            .then(|| {
                let exclude = ctx.all_self_ips();
                direct::pick_public_endpoint_rotated(&exclude, &cfg.srflx_endpoints, rot.srflx)
            })
            .flatten()
        })
    });
    DirectCandidates { lan, public, srflx }
}

/// A2 — per-tier dial-attempt offsets for multi-candidate rotation: the
/// PathMonitor's strike count per (peer, tier), so each failed probe advances
/// [`direct::pick_public_endpoint_rotated`] to the peer's next advertised
/// candidate and a success (strikes reset) returns to the primary. Default
/// (zeros) = today's first-candidate behavior.
#[derive(Default, Clone, Copy)]
pub(super) struct CandidateRotation {
    pub public: u32,
    pub srflx: u32,
    /// LAN-tier strike count — not a rotation offset (the LAN pick is the
    /// single same-subnet match): [`resolve_direct_candidates`] reads it as
    /// the LAN-health input to the P8 hairpin gate ([`LAN_DEAD_STRIKES`]).
    pub lan: u32,
}

// The stable-port binder MOVED to `direct::bind_direct_socket` (multi-org v2:
// the shared carrier plane binds the same way, and `direct` is the module both
// can reach). Re-exported so the call sites here and the band-walk lock test
// in `runtime::tests` keep their `bind_direct_socket` /
// `establish::bind_direct_socket` paths.
pub(super) use crate::overlay::direct::bind_direct_socket;

/// bind-to-interface-by-route (Phase 1, `OVERLAY_BIND_BY_ROUTE`) — pick the
/// egress socket for a LAN direct carrier/probe to `dst`. Tailscale's
/// `net/netns` `bindToInterfaceByRoute` adapted to meshharbor's per-interface
/// sockets: when the gate is on, the OS route table is consulted via the
/// `connect()`-trick ([`direct::os_src_ip_for`]) + [`direct::classify_egress`]
/// so the chosen socket matches the interface that actually reaches `dst` (an
/// on-link `/24` beats a full-tunnel VPN's `/1` split-default), and it is
/// re-pinned to its CURRENT ifindex (fresh — a VPN connect since startup can't
/// leave a stale `IP_UNICAST_IF` pin). Falls back to the same-subnet pick
/// (today's behaviour) when the gate is off, the query is inconclusive, or the
/// OS routes `dst` off our interfaces; the working relay + the MBB probe
/// machinery catch a one-way path from there, so this never skips direct.
/// `None` only when no socket is bound for the subnet at all.
pub(super) async fn lan_egress_socket(
    ctx: &DirectCtx,
    local_ip: Ipv4Addr,
    dst: std::net::SocketAddr,
) -> Option<Arc<UdpSocket>> {
    let pick = |ip: Ipv4Addr| {
        ctx.socks
            .iter()
            .find(|(i, _)| *i == ip)
            .map(|(_, s)| s.clone())
    };
    let same_subnet = pick(local_ip);
    if !direct::bind_by_route_enabled() {
        return same_subnet;
    }
    let socket_ips: Vec<Ipv4Addr> = ctx.socks.iter().map(|(ip, _)| *ip).collect();
    let chosen_ip = match direct::classify_egress(direct::os_src_ip_for(dst).await, &socket_ips) {
        direct::Egress::Use(ip) => {
            if ip != local_ip {
                info!(%local_ip, chosen = %ip, %dst, "overlay: bind-by-route picked the OS-routed egress interface (≠ the same-subnet pick)");
            }
            ip
        }
        direct::Egress::Foreign => {
            info!(%local_ip, %dst, "overlay: bind-by-route — OS routes this LAN dst off our interfaces (VPN-captured?); keeping same-subnet socket (relay/MBB catches a one-way path)");
            local_ip
        }
        direct::Egress::Loop => {
            info!(%local_ip, %dst, "overlay: bind-by-route — route resolves into our own overlay TUN; keeping same-subnet socket");
            local_ip
        }
        direct::Egress::Unknown => local_ip,
    };
    let sock = pick(chosen_ip).or(same_subnet)?;
    // Re-pin egress to the CURRENT ifindex of the chosen interface (freshly
    // read — the pin computed at `setup_direct` can go stale after a VPN
    // connect). No-op off Windows / when `if-addrs` supplies no index.
    if let Some(ix) = direct::ifindex_for(chosen_ip) {
        direct::force_egress_interface(&sock, ix);
    }
    Some(sock)
}

/// FR-139 — resolve the egress socket for any [`super::super::candidates::LanEgress`]:
/// per-interface socket (with bind-by-route) for `Owned(local_ip)`, or the
/// shared wildcard `public_sock` for `Wildcard` (Mirrored WSL outbound LAN and
/// same-host loopback).
pub(super) async fn lan_egress_socket_for(
    ctx: &DirectCtx,
    egress: super::super::candidates::LanEgress,
    dst: std::net::SocketAddr,
) -> Option<Arc<UdpSocket>> {
    match egress {
        super::super::candidates::LanEgress::Owned(local_ip) => {
            lan_egress_socket(ctx, local_ip, dst).await
        }
        super::super::candidates::LanEgress::Wildcard => ctx.public_sock.clone(),
    }
}

/// rc.208 — an in-flight make-before-break upgrade probe. The candidate direct
/// carrier lives as a shadow `Tunn` in [`WgDevice::probes`] (keyed by `pubkey`);
/// THIS is the runtime-side metadata the promote/expire sweep needs. While it is
/// present, `by_node[node]` still points at the peer's ACTIVE (relay) carrier —
/// routing is untouched — and [`OverlayRuntime::sweep_upgrade_probes`] either
/// promotes it (handshake latched → cut over to direct) or drops it (past the
/// tier's [`DirectTier::handshake_deadline`] → keep relay). See
/// [`crate::overlay::direct::make_before_break_enabled`].
pub(super) struct UpgradeProbe {
    pub(super) pubkey: [u8; 32],
    pub(super) overlay_ip: Ipv4Addr,
    /// The direct endpoint the probe dials (the promoted carrier's off-link
    /// exit-exemption dst for `Public`/`Srflx`).
    pub(super) dst: std::net::SocketAddr,
    /// Which direct tier is being probed — drives the deadline + CC1 cooldown.
    pub(super) tier: DirectTier,
    /// When the probe was started — for the tier handshake deadline.
    pub(super) since: Instant,
    /// rc.276 diagnostics — `true` for an outbound MBB upgrade probe (we
    /// dialed), `false` for an accepted inbound dial held as a probe. Carried
    /// into `Installed.initiated` on promote.
    pub(super) initiated: bool,
    /// rc.276 diagnostics — the probe socket's local address, carried into
    /// `Installed.carrier_local` on promote.
    pub(super) local: Option<std::net::SocketAddr>,
}

impl OverlayRuntime {
    fn apply_multipath_promotion(e: &mut Installed, wg: &WgDevice, kind: RelayKind) {
        let (local, dst) = wg.peer_relay_addrs(&e.pubkey);
        *e = Installed {
            initiated: e.initiated,
            hs_done: true,
            relay_kind: Some(kind),
            carrier_local: local,
            carrier_dst: dst,
            relay_local: local,
            relay_dst: dst,
            rx_denied: e.rx_denied,
            rx_denied_noroute: e.rx_denied_noroute,
            rx_would_deny: e.rx_would_deny,
            ..Installed::base(e.pubkey, e.overlay_ip, DirectTier::Relay, Instant::now())
        };
    }

    /// B8 runs on the existing scout clock. Coordinator allocations stay
    /// owned while their exact carrier is retained by the active peer.
    pub(super) async fn sweep_multipath(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        relay: &mut Option<RelayCoordinator>,
    ) -> bool {
        if !wg.multipath_enabled() {
            return false;
        }
        let allowed = by_node
            .iter()
            .filter(|(id, _)| relay.as_ref().is_some_and(|r| r.holds_org_session(id)))
            .map(|(_, e)| e.pubkey)
            .collect();
        let changes = wg.poll_multipath(&allowed).await;
        let mut promoted = false;
        for (key, kind) in changes {
            if let Some((nid, e)) = by_node.iter_mut().find(|(_, e)| e.pubkey == key) {
                if let Some(kind) = kind {
                    Self::apply_multipath_promotion(e, wg, kind);
                    promoted = true;
                } else if e.is_direct
                    && let Some(r) = relay.as_mut()
                {
                    r.forget(nid);
                }
            }
        }
        promoted
    }
    /// rc.137/139 — find carriers that are one-way / dead and repair them.
    /// Health is LOCK-FREE: each sweep snapshots `(tx, rx)` (atomic reads — no
    /// `Tunn` lock, so it can't stall the packet path like the rc.136
    /// handshake-age check did); a carrier where **tx climbed but rx stayed
    /// flat** for [`BAD_SWEEPS_TO_FALLBACK`] consecutive sweeps is dead (we're
    /// sending, nothing comes back). The repair depends on the carrier kind:
    /// - **direct** → fall back to relay (the LAN path only LOOKED viable —
    ///   corp VPN route hijack, Wi-Fi AP/client isolation, asymmetric firewall);
    ///   the monitor's suppression penalty keeps the next netmap from
    ///   re-upgrading it (PR-E: `PathMonitor::on_death` is the bookkeeping).
    /// - **relay** (rc.139) → refresh it: the peer almost certainly
    ///   re-allocated its coturn port (restart/churn) and we're dialing a stale
    ///   one. Re-request so we re-allocate + re-dial the peer's CURRENT address
    ///   ([`RELAY_REFRESH_COOLDOWN`] bounds two ends ping-ponging).
    ///
    /// Run the fallback health pass and immediately repair a real removal.
    /// The establish walk supplies the existing DERP floor and coordinates
    /// better tiers; a healthy pass does not add any walk or retry work.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn sweep_and_repair_carriers(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        relay: &mut Option<RelayCoordinator>,
        tun: &Arc<dyn TunIo>,
        relay_refresh_cooldown: &mut HashMap<ObjectId, Instant>,
        current_peers: &HashMap<ObjectId, NetmapPeer>,
        force_poke: ForcedPoke,
        direct_ctx: Option<&DirectCtx>,
        upgrade_probes: &mut HashMap<ObjectId, UpgradeProbe>,
        relay_bq: &mut RelayBuildQueue,
    ) -> bool {
        let carrier_lost = self
            .sweep_carrier_health(
                wg,
                by_node,
                relay,
                tun,
                relay_refresh_cooldown,
                current_peers,
                force_poke,
            )
            .await;
        if carrier_lost {
            let peers: Vec<NetmapPeer> = current_peers.values().cloned().collect();
            self.install_peers(
                wg,
                by_node,
                relay,
                tun,
                &peers,
                direct_ctx,
                upgrade_probes,
                relay_bq,
                "carrier-loss",
            )
            .await;
        }
        carrier_lost
    }

    /// Sample business traffic independently of the five-second health bucket.
    /// This lane may start proof, but never settles proof or judges a carrier.
    pub(super) fn scout_business_traffic(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        samples: &mut HashMap<ObjectId, BusinessTrafficSample>,
    ) -> bool {
        wg.tick_on_demand();
        let on_demand_on = wg.on_demand_config().enabled;
        let mut view_changed = false;
        samples.retain(|nid, _| by_node.contains_key(nid));
        let now = Instant::now();
        for (nid, e) in by_node.iter_mut() {
            let hs_done = wg.peer_handshake_done(&e.pubkey).unwrap_or(false);
            if on_demand_on && e.hs_done != hs_done {
                e.hs_done = hs_done;
                if let Some((tx, rx)) = wg.peer_traffic(&e.pubkey) {
                    e.last_traffic = (tx, rx);
                    e.primary_traffic = wg.peer_primary_traffic(&e.pubkey).unwrap_or((tx, rx));
                }
                if wg.peer_is_dormant_or_waking(&e.pubkey) == Some(true) {
                    e.stalled = false;
                    e.bad_sweeps = 0;
                    e.poke = None;
                }
                view_changed = true;
            }
            if wg.peer_is_dormant_or_waking(&e.pubkey) == Some(true)
                || !hs_done
                || now.saturating_duration_since(e.since) < crate::overlay::lifecycle::DIRECT_GRACE
            {
                samples.remove(nid);
                e.confirm_due = None;
                continue;
            }
            // #280 — an answered handshake still waiting for its keepalive
            // (direct carriers only): book when it comes due using the
            // SRTT-scaled responder confirmation window.
            let confirm_deadline =
                crate::overlay::lifecycle::adaptive_responder_confirm_deadline(e.last_rtt_ms);
            e.confirm_due = (e.is_direct && super::responder_confirm())
                .then(|| wg.peer_responder_unconfirmed_age(&e.pubkey))
                .flatten()
                .map(|age| now + confirm_deadline.saturating_sub(age));
            let Some(traffic) = wg.peer_business_traffic(&e.pubkey) else {
                samples.remove(nid);
                continue;
            };
            let previous = samples.get(nid).copied();
            let mut retapped = previous.and_then(|s| s.retapped);
            // §6.3 F1 — a business proof still unanswered after the
            // SRTT-scaled retap delay gets ONE fresh initiation, so its
            // window judges two attempts (works on both direct and relay
            // carriers so silent relay blackholes also get a second try).
            let retap_after =
                crate::overlay::lifecycle::adaptive_business_retap_after(e.last_rtt_ms);
            if let Some(p) = e.poke
                && p.from_business
                && !p.from_major
                && super::business_poke_fast()
                && retapped != Some(p.at)
                && now.saturating_duration_since(p.at) >= retap_after
                && !wg.peer_initiator_hs_answered(&e.pubkey, p.at)
                && wg.retap_carrier_revalidation(&e.pubkey)
            {
                retapped = Some(p.at);
                info!(peer = %nid, tier = ?e.tier, is_direct = e.is_direct,
                    "overlay: business proof still unanswered — second initiation");
            }
            let (pending, arm) = match previous {
                Some(prev) if prev.installed_at == e.since && traffic.1 == prev.traffic.1 => {
                    super::business_scout_step(prev.pending, traffic.0 > prev.traffic.0)
                }
                _ => (false, false),
            };
            samples.insert(
                *nid,
                BusinessTrafficSample {
                    installed_at: e.since,
                    traffic,
                    retapped,
                    pending,
                },
            );
            if !arm {
                continue;
            }
            // Do not settle answered proofs here: the normal sweep remains
            // their only consumer. In particular, a healthy one-way stream
            // cannot turn this faster sampler into a per-second rekey loop.
            if e.poke.is_some_and(|p| p.from_major || p.from_business) {
                continue;
            }
            if wg.request_carrier_revalidation(&e.pubkey) {
                e.poke = Some(PokeArm {
                    at: now,
                    from_major: false,
                    from_business: true,
                    from_confirm: false,
                });
                e.proof_tx_mark = Some((now, traffic.0));
                info!(peer = %nid, tier = ?e.tier, is_direct = e.is_direct,
                    "overlay: unanswered business traffic — fast validation of the carrier");
            }
        }
        view_changed
    }

    /// F5 — the business watch. Arms the same business proof the scout
    /// does, once business traffic has gone unanswered for the SRTT-scaled
    /// [`super::business_watch_window`], sampling every
    /// [`super::BUSINESS_WATCH_TICK`] instead of every second. Covers BOTH
    /// direct and relay carriers so silent relay blackholes are probed
    /// promptly instead of stalling for 45–90 s.
    pub(super) fn watch_business_traffic(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        samples: &mut HashMap<ObjectId, super::BusinessWatchSample>,
    ) -> bool {
        let Some(window) = super::business_watch_window() else {
            return false;
        };
        samples.retain(|nid, _| by_node.contains_key(nid));
        let now = Instant::now();
        let mut armed = false;
        for (nid, e) in by_node.iter_mut() {
            if wg.peer_is_dormant_or_waking(&e.pubkey) == Some(true)
                || !wg.peer_handshake_done(&e.pubkey).unwrap_or(false)
                || now.saturating_duration_since(e.since) < crate::overlay::lifecycle::DIRECT_GRACE
            {
                samples.remove(nid);
                continue;
            }
            let Some((tx, rx)) = wg.peer_business_traffic(&e.pubkey) else {
                samples.remove(nid);
                continue;
            };
            let s = samples
                .entry(*nid)
                .or_insert_with(|| super::BusinessWatchSample::new(e.since, tx, rx));
            if e.poke.is_some() {
                // A proof is already out: the scout and the sweep own it. Keep
                // the sample fresh so its settlement starts a new window.
                *s = super::BusinessWatchSample::new(e.since, tx, rx);
                continue;
            }
            let peer_window = super::adaptive_business_watch_window(window, e.last_rtt_ms);
            if !super::business_watch_step(s, e.since, tx, rx, now, peer_window) {
                continue;
            }
            if wg.request_carrier_revalidation(&e.pubkey) {
                e.poke = Some(PokeArm {
                    at: now,
                    from_major: false,
                    from_business: true,
                    from_confirm: false,
                });
                e.proof_tx_mark = Some((now, tx));
                armed = true;
                info!(peer = %nid, tier = ?e.tier, is_direct = e.is_direct,
                    watch_ms = peer_window.as_millis() as u64,
                    "overlay: unanswered business traffic — fast validation of the carrier");
            }
        }
        armed
    }

    /// F2 — standby upkeep, once per scout tick. Every peer on a direct
    /// carrier keeps a standby sink (a rebuilt peer gets a new one) and hears
    /// our `STANDBY_HELLO` every [`STANDBY_HELLO_EVERY`], sent only while that
    /// carrier is direct so an older receiver never sees it on `/derp`. A
    /// peer that left its direct carrier has its standby route retired. The
    /// tees themselves are [`Self::arm_standby_tees`].
    pub(super) async fn sweep_standby(
        &self,
        wg: &mut WgDevice,
        by_node: &HashMap<ObjectId, Installed>,
        mux: &Arc<crate::transport::derp::DerpMux>,
        standby: &mut HashMap<[u8; 32], Option<Instant>>,
    ) {
        let now = Instant::now();
        let direct: std::collections::HashSet<[u8; 32]> = by_node
            .values()
            .filter(|e| e.is_direct)
            .map(|e| e.pubkey)
            .collect();
        // Item 3 — a session moved onto a relay in place keeps the sink it had
        // on its direct carrier: the peer may copy to us for a while yet (it
        // falls at its own verdict), and those copies — like its plain
        // `/derp` data when we have left `/derp` for another relay — are
        // sealed for this very session. A peer REPLACED on the relay has no
        // sink and is retired as before. No hello while off direct, and the
        // next direct carrier says its hello at once.
        let rehomed: std::collections::HashSet<[u8; 32]> = by_node
            .values()
            .filter(|e| {
                !e.is_direct
                    && e.relay_kind != Some(RelayKind::Org)
                    && wg.has_standby_sink(&e.pubkey)
            })
            .map(|e| e.pubkey)
            .collect();
        standby.retain(|pk, last| {
            if rehomed.contains(pk) {
                *last = None;
                return true;
            }
            let keep = direct.contains(pk);
            if !keep {
                mux.clear_standby(pk);
            }
            keep
        });
        for e in by_node.values().filter(|e| e.is_direct) {
            if !wg.has_standby_sink(&e.pubkey) {
                wg.attach_standby_sink(
                    &e.pubkey,
                    mux.standby_route(e.pubkey),
                    super::early_standby_enabled().then(|| mux.clone()),
                );
            }
            if wg.peer_is_dormant(&e.pubkey) == Some(true) {
                continue;
            }
            let last = standby.entry(e.pubkey).or_insert(None);
            if last.is_none_or(|t| now.saturating_duration_since(t) >= STANDBY_HELLO_EVERY) {
                let frame = crate::overlay::disco::standby_hello(
                    &e.pubkey,
                    &self.keypair.secret,
                    &self.keypair.public,
                );
                if wg
                    .sender()
                    .send_disco_raw(&e.pubkey, &frame)
                    .await
                    .is_some()
                {
                    *last = Some(now);
                }
            }
        }
        self.arm_standby_tees(wg, by_node, mux);
    }

    /// F2 — the tee of each direct peer, on the scout tick and every
    /// [`STANDBY_WATCH_TICK`] while a proof is pending: copies flow while a
    /// proof stays unanswered past [`STANDBY_ARM_AFTER`], to a peer whose
    /// hello is fresh, and stop the moment it is answered.
    pub(super) fn arm_standby_tees(
        &self,
        wg: &WgDevice,
        by_node: &HashMap<ObjectId, Installed>,
        mux: &Arc<crate::transport::derp::DerpMux>,
    ) {
        let now = Instant::now();
        for e in by_node.values().filter(|e| e.is_direct) {
            // #279 — a proof still waiting for DATA keeps the tee on, so
            // business rides DERP while the direct data path is judged.
            let answered = e
                .poke
                .is_some_and(|p| poke_settled(wg, &e.pubkey, e.is_direct, p).0);
            let capable = crate::overlay::disco::standby_capable(&e.pubkey, now);
            let arm_after = super::adaptive_standby_arm_after(e.last_rtt_ms);
            let tee = standby_tee_decision_with_arm(
                e.poke,
                answered,
                capable,
                e.early_standby,
                wg.peer_standby_reciprocal(&e.pubkey),
                now,
                arm_after,
            );
            wg.set_standby_tee(&e.pubkey, tee.then(|| mux.clone()));
        }
    }

    /// F6 — the early standby: flag each established direct carrier whose
    /// business traffic has gone unanswered for [`EARLY_STANDBY_AFTER`]
    /// (exactly: the first send after the last receive), so its copies start
    /// now rather than after the F5 proof and F2's arm delay; and unflag it
    /// when business rx moves again or the proof that followed is answered.
    /// It arms no proof and judges nothing. Not while a proof is already out
    /// (F2 owns those copies) and not for [`EARLY_STANDBY_HOLDOFF`] after an
    /// answered one (a one-way stream on a live path).
    ///
    /// Returns `(changed, pending)`: a flag moved (the caller re-decides the
    /// tees), and some carrier is still inside its window (the caller keeps
    /// the fast tick running).
    pub(super) fn watch_early_standby(
        &self,
        wg: &WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
    ) -> (bool, bool) {
        let now = Instant::now();
        let (mut changed, mut pending) = (false, false);
        for (nid, e) in by_node.iter_mut() {
            let unanswered = (e.is_direct
                && wg.peer_handshake_done(&e.pubkey) == Some(true)
                && wg.peer_is_dormant_or_waking(&e.pubkey) != Some(true)
                && now.saturating_duration_since(e.since)
                    >= crate::overlay::lifecycle::DIRECT_GRACE)
                .then(|| wg.peer_unanswered_for(&e.pubkey))
                .flatten();
            let Some(waited) = unanswered else {
                if e.early_standby {
                    e.early_standby = false;
                    changed = true;
                    debug!(peer = %nid, "overlay: early standby off — business rx is back");
                }
                continue;
            };
            if e.early_standby {
                if e.poke
                    .is_some_and(|p| poke_settled(wg, &e.pubkey, e.is_direct, p).0)
                {
                    e.early_standby = false;
                    changed = true;
                }
                continue;
            }
            if e.poke.is_some()
                || e.biz_proof_ok_at.is_some_and(|t| {
                    now.saturating_duration_since(t) < super::EARLY_STANDBY_HOLDOFF
                })
            {
                continue;
            }
            let early_after = super::adaptive_early_standby_after(e.last_rtt_ms);
            if waited >= early_after {
                e.early_standby = true;
                changed = true;
                let waited_ms = waited.as_millis() as u64;
                // A peer that answers slower than the window (not a dead one)
                // lands here on every exchange, so emit INFO at most once per
                // 5 minutes per carrier and DEBUG in between.
                const EARLY_STANDBY_INFO_LOG_GAP: Duration = Duration::from_secs(300);
                if e.early_standby_logged.is_none_or(|t| {
                    now.saturating_duration_since(t) >= EARLY_STANDBY_INFO_LOG_GAP
                }) {
                    e.early_standby_logged = Some(now);
                    info!(peer = %nid, tier = ?e.tier, waited_ms,
                        "overlay: business traffic unanswered — copying onto /derp ahead of the proof (early standby)");
                } else {
                    debug!(peer = %nid, tier = ?e.tier, waited_ms, "overlay: early standby on");
                }
            } else {
                pending = true;
            }
        }
        (changed, pending)
    }

    /// F6 — one pass of the early-standby lane: flags, then the tees if a
    /// flag moved. `true` while some carrier is inside its window.
    pub(super) fn early_standby_pass(
        &self,
        wg: &WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        relay: &Option<RelayCoordinator>,
    ) -> bool {
        let (changed, pending) = self.watch_early_standby(wg, by_node);
        if changed && let Some(mux) = relay.as_ref().and_then(|r| r.derp_mux_handle()) {
            self.arm_standby_tees(wg, by_node, &mux);
        }
        pending
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn sweep_carrier_health(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        relay: &mut Option<RelayCoordinator>,
        tun: &Arc<dyn TunIo>,
        relay_refresh_cooldown: &mut HashMap<ObjectId, Instant>,
        current_peers: &HashMap<ObjectId, NetmapPeer>,
        force_poke: ForcedPoke,
    ) -> bool {
        let now = Instant::now();
        wg.tick_on_demand();
        let mut carrier_lost = false;
        // P3 PR-A — the shadow monitor consumes the same env read the legacy
        // escalation table does, at the same moment.
        let mbb = crate::overlay::direct::make_before_break_enabled();
        let mut dead: Vec<(ObjectId, DirectTier, DeathReason)> = Vec::new();
        let one_way_step = FALLBACK_TICK.saturating_sub(Duration::from_millis(500));
        for (nid, e) in by_node.iter_mut() {
            let Some((tx, rx)) = wg.peer_primary_traffic(&e.pubkey) else {
                continue;
            };
            let (last_tx, last_rx) = if wg.multipath_enabled() {
                e.primary_traffic
            } else {
                e.last_traffic
            };
            let tx_unanswered = tx > last_tx && rx == last_rx;
            let cadence_elapsed = e
                .last_one_way_sample_at
                .is_none_or(|at| now.saturating_duration_since(at) >= one_way_step);
            // Allow an immediate 0 → 1 transition on the first unanswered
            // business packet so verification pokes arm without delay, while
            // throttling subsequent strikes (1 → 2 → 3) to the normal ~5 s
            // health-sweep cadence so 100 ms accelerated sweeps for another
            // peer cannot falsely convict an unrelated carrier in 300 ms.
            let sample_one_way = (e.bad_sweeps == 0 && tx_unanswered) || cadence_elapsed;
            if rx > last_rx {
                e.primary_traffic = (tx, rx);
                e.last_traffic = wg.peer_traffic(&e.pubkey).unwrap_or((tx, rx));
                e.last_one_way_sample_at = None;
            } else if sample_one_way && tx_unanswered {
                e.primary_traffic = (tx, rx);
                e.last_traffic = wg.peer_traffic(&e.pubkey).unwrap_or((tx, rx));
                e.last_one_way_sample_at = Some(now);
            } else if cadence_elapsed {
                e.primary_traffic = (tx, rx);
                e.last_traffic = wg.peer_traffic(&e.pubkey).unwrap_or((tx, rx));
            }
            // P3b-3 / rc.206 — "last heard from this peer" advances on ANY
            // authenticated inbound packet, INCLUDING content-free WG keepalives.
            // The IP-data `rx` counter alone froze on a mostly-idle-but-alive
            // carrier (its only inbound is keepalives → `TunnResult::Done`, which
            // never touches `rx`), so the rx-staleness rule would have reaped a
            // healthy idle link. `peer_take_rx_any` drains the
            // keepalive-inclusive liveness counter (single-consumer; the sweep is
            // the only reader). Advance BEFORE building the tick inputs so a
            // freshly installed peer's first inbound already registers.
            let heard = wg.peer_take_rx_any(&e.pubkey) > 0;
            if heard {
                e.last_rx_at = now;
            }
            // Passive loss of the peer's stream, by what our side rides
            // (`rx_loss`; the runtime reports closed ORG windows). Pass
            // `e.carrier_gen` so same-`Via` Direct roams/reinstalls cleanly
            // fence loss windows.
            if let Some(counters) = wg.peer_rx_loss(&e.pubkey) {
                let via = super::rx_loss::Via::of(e.is_direct, e.relay_kind);
                self.shadow(|s| {
                    s.rx_loss
                        .note_with_gen(*nid, via, e.carrier_gen, counters, now)
                });
            }
            // #22 — re-init pressure: accumulate the peer's authenticated
            // handshake INITIATIONS in a rolling window. Judged below when
            // arming revalidation; drained here so the counter can't grow
            // unread.
            let reinits = wg.peer_take_reinits(&e.pubkey) as u32;
            if now.saturating_duration_since(e.reinit_window_from) > REINIT_WINDOW {
                e.reinit_window_from = now;
                e.reinit_recent = 0;
            }
            e.reinit_recent = e.reinit_recent.saturating_add(reinits);
            // P4 — snapshot the ingress-ACL denial counter for the LocalAPI
            // view. Monotonic, so a plain read (not a drain like `rx_any`).
            e.rx_denied = wg.peer_rx_denied(&e.pubkey);
            e.rx_denied_noroute = wg.peer_rx_denied_noroute(&e.pubkey);
            e.rx_would_deny = wg.peer_rx_would_deny(&e.pubkey);
            // The peer exists (peer_traffic answered just above, no await in
            // between), so the latch read always answers too — the `else` is
            // unreachable belt-and-braces.
            let Some(handshake_done) = wg.peer_handshake_done(&e.pubkey) else {
                continue;
            };
            let org_session_gone = e.relay_kind == Some(RelayKind::Org)
                && relay.as_ref().is_some_and(|r| !r.holds_org_session(nid));
            let hard_dead = wg.peer_carrier_dead(&e.pubkey).unwrap_or(false) || org_session_gone;
            // MeshHarbor B6 — while a peer is intentionally `Dormant` or `Waking`
            // (or was `Dormant` at any point since the previous health sweep, and
            // its carrier is not `hard_dead`), periodic keepalives and handshake
            // timers are suspended or re-establishing by design. Keep its liveness
            // clocks fresh and skip `carrier_tick` / `should_poke` while `Dormant`
            // or `Waking` so `sweep_carrier_health` never convicts or tears down a
            // dormant or waking peer (`不反复拆建`).
            let was_dormant = wg.take_peer_dormant_since_last_sweep(&e.pubkey);
            let dormant_or_waking = wg.peer_is_dormant_or_waking(&e.pubkey) == Some(true);
            if (dormant_or_waking || was_dormant) && !hard_dead {
                e.last_rx_at = now;
                e.since = now;
                e.bad_sweeps = 0;
                e.stalled = false;
                e.hs_done = handshake_done;
                e.poke = None;
                e.reinit_recent = 0;
                e.reinit_window_from = now;
                if dormant_or_waking {
                    continue;
                }
            }
            // Stage 2 — settle any pending active-revalidation poke: answered
            // iff an INITIATOR-role handshake completed at-or-after the poke
            // instant (the only signal that proves OUR outbound works — see
            // `PeerStats::hs_response_at`). An answered poke clears, re-arming
            // the triggers; an unanswered one rides into the tick, which
            // kills it once the tier's handshake-deadline window closes.
            let poke = e.poke.map(|p| {
                let (mut answered, mut data_pending) = poke_settled(wg, &e.pubkey, e.is_direct, p);
                if data_pending
                    && !super::business_data_owed(
                        e.proof_tx_mark,
                        p.at,
                        wg.peer_business_traffic(&e.pubkey).map(|t| t.0),
                    )
                {
                    // Handshake answered and no business sent since the
                    // proof armed: the path is proven, nothing is owed.
                    (answered, data_pending) = (true, false);
                }
                PokeState {
                    since_poke: now.saturating_duration_since(p.at),
                    answered,
                    from_major: p.from_major,
                    from_business: p.from_business,
                    data_pending,
                }
            });
            let data_pending_age = poke
                .as_ref()
                .filter(|p| p.data_pending)
                .map(|p| p.since_poke);
            // Diagnostic — capture poke state before `poke` moves into
            // `carrier_tick` (see `OVERLAY_SESSION_TRACE`).
            let trace_poke = poke
                .as_ref()
                .map(|p| (p.since_poke, p.answered, p.from_major));
            if let Some(p) = poke.as_ref().filter(|p| p.answered) {
                if let Some(arm) = e.poke.filter(|a| a.from_confirm) {
                    wg.peer_retire_responder_unconfirmed(&e.pubkey, arm.at);
                    info!(peer = %nid, tier = ?e.tier,
                        "overlay: our verification round trip completed — the unconfirmed answered handshake was a lost keepalive, direct carrier kept (#280)");
                }
                e.poke = None;
                // F6 — the path is alive: no early copies for a while (the
                // traffic that armed this proof is one-way, not lost).
                e.early_standby = false;
                if p.from_business {
                    e.biz_proof_ok_at = Some(now);
                }
            }
            // P2 — every rule that can kill this carrier lives in ONE pure
            // transition (`lifecycle::carrier_tick`): the per-tier handshake
            // deadline (Phase C / rc.204 / rc.223), the rc.206 rx-staleness
            // backstop, the rc.137 one-way counter, the rc.181 hard-dead fast
            // path, the Stage 2 poke verdict, the warm-up grace, and the relay
            // refresh holdoff. This loop only gathers inputs and applies the
            // verdict.
            let since_last_rx = now.saturating_duration_since(e.last_rx_at);
            let has_live_floor = !e.is_direct
                || match (
                    relay.as_ref(),
                    current_peers.get(nid).and_then(peer_config_from_netmap),
                ) {
                    (Some(r), Some(cfg)) => r.can_rehome_direct(nid, &cfg),
                    // Real runtimes always install peers from `current_peers`
                    // and hold a `RelayCoordinator` in `CarrierMode::Relay`.
                    // Only standalone sweep unit tests call `sweep_carrier_health`
                    // with `relay=None` and an empty `current_peers` map.
                    (None, None) => true,
                    _ => false,
                };
            let v = carrier_tick(&HealthInputs {
                business_poke_window: crate::overlay::lifecycle::adaptive_business_poke_deadline(
                    super::business_poke_window(),
                    e.last_rtt_ms,
                ),
                major_poke_window: crate::overlay::lifecycle::adaptive_major_poke_deadline(
                    e.last_rtt_ms,
                ),
                relay_business_poke_window:
                    crate::overlay::lifecycle::adaptive_relay_business_poke_deadline(e.last_rtt_ms),
                tier: e.tier,
                is_direct: e.is_direct,
                // An ORG carrier lives only as long as its session: once the
                // server revoked it (or it expired), it is dead before any
                // send trips the latch.
                hard_dead,
                handshake_done,
                since_install: e.since.elapsed(),
                since_last_rx,
                traffic: (tx, rx),
                last_traffic: (last_tx, last_rx),
                bad_sweeps: e.bad_sweeps,
                relay_refresh_held: !org_session_gone
                    && relay_refresh_cooldown
                        .get(nid)
                        .is_some_and(|&until| until > now),
                poke,
                has_live_floor,
                sample_one_way,
            });
            // Diagnostic — per-carrier health/poke trace (see
            // `OVERLAY_SESSION_TRACE`). Shows why a uni-directional carrier
            // isn't being revalidated: proof_age vs POKE_PROOF, rx silence,
            // whether a poke is stuck pending, and the tick's death verdict.
            //
            // Covers RELAY carriers too. It was `&& e.is_direct` until
            // 2026-08-25, which made the one place this trace is most needed
            // the one place it could not fire: a VPN transition kills the
            // REMOTE end's relay carrier, and that end sees nothing at all for
            // the ~15 s (`BAD_SWEEPS_TO_FALLBACK` × the 5 s tick) it spends
            // accumulating one-way strikes — then emits a single conviction
            // line. Reading a real capture of that window, the strike
            // accumulation was simply invisible, so "was the carrier silent,
            // or was rx advancing on a carrier we weren't sending on?" could
            // not be answered from the log at all. It is off by default, so
            // widening it costs nothing until a lab run asks for it.
            if crate::overlay::direct::session_trace_enabled() {
                let proof_age = wg
                    .peer_initiator_hs_age(&e.pubkey)
                    .map_or(e.since.elapsed(), |a| a.min(e.since.elapsed()));
                tracing::info!(
                    peer = %nid,
                    overlay_ip = %e.overlay_ip,
                    tier = ?e.tier,
                    // Which plane this line is about. Without these two a
                    // relay line and a direct line are indistinguishable, and
                    // the poke/proof fields below mean different things on
                    // each — `tier` alone does not say it (`Relay` is a tier,
                    // but a DERP carrier and a TURN one are both `Relay`).
                    is_direct = e.is_direct,
                    relay_kind = ?e.relay_kind,
                    hs_done = handshake_done,
                    since_rx_s = since_last_rx.as_secs(),
                    proof_age_s = proof_age.as_secs(),
                    poke_pending = e.poke.is_some(),
                    poke_since_s = trace_poke.map(|(s, _, _)| s.as_secs()),
                    poke_answered = trace_poke.map(|(_, a, _)| a),
                    // #26 — which window this poke is judged on: a
                    // net-change-armed poke convicts at MAJOR_POKE_DEADLINE
                    // instead of the tier's establish-sized deadline.
                    poke_netchange = trace_poke.map(|(_, _, n)| n),
                    // A2 round-2 — the one-way inputs: does tx-DATA advance
                    // (tx>last_tx) while rx-DATA stays flat (rx==last_rx)?
                    // That's what must accumulate `bad_sweeps` → OneWay demote.
                    tx,
                    rx,
                    dtx = tx.saturating_sub(last_tx),
                    drx = rx.saturating_sub(last_rx),
                    bad_sweeps_in = e.bad_sweeps,
                    bad_sweeps_out = v.bad_sweeps,
                    death = ?v.death,
                    "overlay: session-trace (carrier health)"
                );
            }
            // P3 PR-A — feed the sweep's evidence to the shadow monitor:
            // heard-this-sweep (Q credit), a stored one-way strike (Q debit),
            // and the strike-clear (a direct carrier genuinely receiving also
            // grades any recent monitor refusal of this tier as harmful).
            {
                let tier = e.tier;
                let old_bad = e.bad_sweeps;
                self.shadow(|s| {
                    if heard {
                        s.mon.on_heard(nid, tier);
                    }
                    if v.bad_sweeps > old_bad {
                        s.mon.on_bad_sweep(nid, tier);
                    }
                    if v.clear_tier_strikes {
                        s.mon.on_healthy_rx(nid, tier);
                        s.establishment(nid, tier, now);
                    }
                });
            }
            e.bad_sweeps = v.bad_sweeps;
            // rc.275 honesty — stamp the display verdict (CLI `stalled`);
            // reap decisions stay with `carrier_tick` below.
            e.stalled = crate::overlay::lifecycle::carrier_stalled(
                e.since.elapsed(),
                handshake_done,
                v.bad_sweeps,
            );
            // rc.276 diagnostics — mirror the latch for the peers debug view.
            e.hs_done = handshake_done;
            // B5 — sync the carrier's stalled/bad-sweep state into the WG
            // router so Subnet-Router HA fails over to a healthy standby
            // router immediately when this carrier degrades.
            wg.set_peer_router_stalled(&e.pubkey, e.stalled || v.bad_sweeps > 0);
            // Unresponsive-peer backoff — a relay carrier that completed its
            // handshake proves the peer alive: forget its death streak so
            // future re-requests are immediate again.
            if !e.is_direct
                && handshake_done
                && let Some(c) = relay.as_mut()
            {
                c.clear_death_streak(nid);
            }
            // #22 — a peer we HEARD this sweep is not asleep: void any
            // active relay-death defer for it (the defer exists for silent
            // peers; an audible peer whose pair still churns will never
            // re-request from ITS side if its own leg round-trips — the
            // 08-18 mutual-defer wedge).
            if heard && let Some(c) = relay.as_mut() {
                c.note_peer_audible(nid);
            }
            // PR-E — the strike-clear (CC1: the carrier's OWN tier only)
            // lives in the monitor now (`on_healthy_rx`, fed just above).
            // Net-change acceleration — an OS addr/iface event this tick is
            // itself the suspicion: skip the silence/proof waits and
            // revalidate every established DIRECT carrier NOW. A healthy
            // carrier answers within a handshake round; a captured-route
            // casualty dies at `MAJOR_POKE_DEADLINE` instead of ~90 s
            // later (winhost-a CP-connect, 2026-08-15). Relay carriers are
            // exempt — they ride TCP/TLS and have their own refresh logic.
            //
            // #26 — this RE-ARMS over a poke already in flight, so it is
            // hoisted out of the `last_poke_at.is_none()` branch it used to
            // live in. Two reasons, both load-bearing: a poke armed by the
            // silence/proof triggers moments before a VPN connect otherwise
            // kept its 12–30 s tier deadline (a hole exactly one poke-window
            // wide, and the pre-#26 arming skipped it entirely), and the tight
            // window is only honest against a FRESH initiation — boringtun's
            // last re-send of an in-flight poke can already be ~5 s old.
            // An unanswered business packet is evidence to VERIFY the path
            // (direct OR relay!) before TCP backs off and silent relay
            // blackholes stall for 45–90 s. Healthy one-way traffic answers
            // the rekey probe without switching carriers.
            let unanswered_traffic = handshake_done && v.bad_sweeps > 0;
            let forced =
                force_poke != ForcedPoke::No && should_poke_on_netchange(handshake_done);
            let business_rearm =
                unanswered_traffic && e.poke.is_some_and(|p| !p.from_major && !p.from_business);
            // #280 — beside the one transition: an answered handshake the
            // initiator never confirmed on this direct carrier. Without a live
            // fallback floor (`!has_live_floor`), never convict on a single lost
            // confirmation keepalive directly — require active verification.
            let unconfirmed = if v.death.is_none()
                && super::responder_confirm()
                && (has_live_floor || super::responder_verify())
                && !hard_dead
            {
                let age = wg.peer_responder_unconfirmed_age(&e.pubkey);
                crate::overlay::lifecycle::responder_unconfirmed(
                    e.is_direct,
                    handshake_done,
                    e.since.elapsed(),
                    age,
                )
                .then_some(age)
                .flatten()
            } else {
                None
            };
            // #280 — the confirmation is ONE keepalive: verify with our own
            // round trip before convicting (`super::responder_verify`). A
            // business or Major proof already out judges this path within its
            // own window, so it is not doubled.
            let unconfirmed = match unconfirmed {
                Some(age) if super::responder_verify() => {
                    if e.poke.is_some_and(|p| p.from_business || p.from_major) {
                        None
                    } else if wg.request_carrier_revalidation(&e.pubkey) {
                        e.poke = Some(PokeArm {
                            at: now,
                            from_major: false,
                            from_business: true,
                            from_confirm: true,
                        });
                        info!(
                            peer = %nid, tier = ?e.tier, unconfirmed_ms = age.as_millis() as u64,
                            "overlay: a handshake we answered is unconfirmed on the direct carrier — verifying with our own round trip before convicting (#280)"
                        );
                        None
                    } else {
                        Some(age)
                    }
                }
                other => other,
            };
            if let Some(age) = unconfirmed {
                warn!(
                    peer = %nid, tier = ?e.tier, unconfirmed_ms = age.as_millis() as u64,
                    "overlay: a handshake we answered was never confirmed on the direct carrier (the initiator's keepalive did not arrive — one-way path) — rebuilding via relay (#280)"
                );
            }
            let death = v.death.or(unconfirmed.map(|_| DeathReason::OneWay));
            if let Some(reason) = death {
                if let Some(age) = data_pending_age.filter(|_| reason == DeathReason::OneWay) {
                    warn!(
                        peer = %nid, tier = ?e.tier, waited_ms = age.as_millis() as u64,
                        "overlay: business proof — the handshake answered but no data came back on the direct carrier (one-way data path) — rebuilding via relay (#279)"
                    );
                }
                match wg
                    .multipath_primary_failed(
                        &e.pubkey,
                        relay.as_ref().is_some_and(|r| r.holds_org_session(nid)),
                    )
                    .await
                {
                    crate::overlay::wg::MultipathFailure::Promoted(kind) => {
                        Self::apply_multipath_promotion(e, wg, kind);
                        self.notify_carrier_healed();
                        carrier_lost = true;
                    }
                    crate::overlay::wg::MultipathFailure::Pending => {}
                    crate::overlay::wg::MultipathFailure::Unavailable => {
                        dead.push((*nid, e.tier, reason))
                    }
                }
            } else if forced {
                if wg.request_carrier_revalidation(&e.pubkey) {
                    let rearmed = e.poke.is_some();
                    // Only a MAJOR earns the tight conviction window — see
                    // `ForcedPoke::AddrIface` for why the chatty cause must not.
                    let from_major = force_poke == ForcedPoke::Major;
                    e.poke = Some(PokeArm {
                        at: now,
                        from_major,
                        from_business: false,
                        from_confirm: false,
                    });
                    // FR-68 — each poke re-keys a peer and can demote a healthy
                    // direct carrier, so this is what turns "the mesh feels
                    // unstable" into a number. ~100/min was #1237's signature.
                    crate::evidence::FORCED_REVALIDATIONS
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    info!(
                        peer = %nid, tier = ?e.tier,
                        silent_s = since_last_rx.as_secs(),
                        rearmed, from_major,
                        "overlay: net-change — revalidating direct carrier now (forced rekey poke)"
                    );
                }
            } else if business_rearm {
                if wg.request_carrier_revalidation(&e.pubkey) {
                    e.poke = Some(PokeArm {
                        at: now,
                        from_major: false,
                        from_business: true,
                        from_confirm: false,
                    });
                    e.proof_tx_mark = wg.peer_business_traffic(&e.pubkey).map(|t| (now, t.0));
                    info!(peer = %nid, tier = ?e.tier,
                        "overlay: existing proof rearmed for unanswered business traffic");
                }
            } else if e.poke.is_none() {
                // Stage 2 — arm an active revalidation for a SURVIVOR when the
                // passive signals can't prove it either way: silent past
                // `POKE_SILENCE_AFTER`, or no initiator-role handshake within
                // `POKE_PROOF_AFTER` (`since_proof` counts from install for a
                // carrier we never initiated on). One in-flight poke per
                // carrier; boringtun retries the initiation every ~5 s on its
                // own.
                let since_proof = wg
                    .peer_initiator_hs_age(&e.pubkey)
                    .map_or(e.since.elapsed(), |age| age.min(e.since.elapsed()));
                // #22 — re-init pressure: the peer is retrying its handshake
                // at the ~5 s failure cadence against our ESTABLISHED
                // session, which means it cannot hear our responses on the
                // path it uses. Force the round-trip proof through OUR leg
                // now; if ours is the dead one the poke goes unanswered and
                // the tick's deadline convicts in seconds instead of the
                // ~30 min the proof-age trigger took on 08-18. rx-silence
                // can never catch this: the re-inits themselves keep
                // `last_rx_at` fresh.
                let pressured = handshake_done && e.reinit_recent >= REINIT_PRESSURE_MIN;
                if (pressured
                    || unanswered_traffic
                    || should_poke(handshake_done, false, since_last_rx, since_proof))
                    && wg.request_carrier_revalidation(&e.pubkey)
                {
                    // Business data on an established direct path gets a
                    // liveness-sized window. Periodic/pressure-only pokes keep
                    // the original establishment deadline.
                    e.poke = Some(PokeArm {
                        at: now,
                        from_major: false,
                        from_business: unanswered_traffic,
                        from_confirm: false,
                    });
                    e.proof_tx_mark = wg.peer_business_traffic(&e.pubkey).map(|t| (now, t.0));
                    if pressured {
                        info!(
                            peer = %nid, tier = ?e.tier,
                            reinits_in_window = e.reinit_recent,
                            "overlay: peer re-initiating rapidly against an established session — our outbound may be one-way; revalidating now (#22)"
                        );
                        e.reinit_recent = 0;
                        e.reinit_window_from = now;
                    } else if unanswered_traffic {
                        info!(
                            peer = %nid, tier = ?e.tier,
                            bad_sweeps = v.bad_sweeps,
                            "overlay: unanswered business traffic — verifying the direct carrier now"
                        );
                    } else {
                        debug!(
                            peer = %nid, tier = ?e.tier,
                            silent_s = since_last_rx.as_secs(), proof_age_s = since_proof.as_secs(),
                            "overlay: revalidating carrier (forced rekey poke)"
                        );
                    }
                }
            }
        }
        for (nid, tier, reason) in dead {
            let Some(e) = by_node.remove(&nid) else {
                continue;
            };
            carrier_lost = true;
            // P3 PR-A — a death is path-selection evidence: the monitor books
            // the strike + suppression penalty (≡ the cooldown insert below)
            // and slams the tier's quality. The tripwire then proves the
            // penalty math actually made the tier ineligible — the sweep-
            // surface half of the shadow comparison (a full decide() compare
            // happens at the next install_peers walk, which is where legacy
            // itself re-selects).
            self.shadow(|s| {
                s.mon.on_death(&nid, tier, reason, mbb, now);
                // Stage 2 — a RekeyUnanswered death deliberately books NO
                // penalty (see `PathMonitor::on_death`), so the tier is
                // legitimately still eligible and the tripwire would
                // false-fire its MODEL-BUG warning on every poke death.
                if tier.is_direct() && !matches!(reason, DeathReason::RekeyUnanswered) {
                    s.assert_ineligible(&nid, tier, now);
                }
            });
            // Item 3 — a direct carrier whose session is LIVE falls onto the
            // DERP floor IN PLACE: the session, its `/32` route and its
            // standby sink stay, and only the transport moves. Replacing the
            // peer instead (below) starts a new `Tunn`, whose first handshake
            // over the relay was a second stall of 1.0–2.7 s on every fall,
            // and threw away the session the peer's standby copies are sealed
            // for (lab 2026-11-12, 40/40 breaks). The floor is built here
            // rather than by the carrier-loss walk that follows, which then
            // finds a relay incumbent and goes straight to its upgrade probe.
            let rehomed = if tier.is_direct() && e.hs_done {
                self.rehome_dead_direct(wg, by_node, relay, current_peers, &nid, &e)
                    .await
            } else if !tier.is_direct()
                && e.relay_kind == Some(crate::overlay::relay_link::RelayKind::Org)
                && wg.restore_org_floor(&e.pubkey)
            {
                let traffic = wg.peer_traffic(&e.pubkey).unwrap_or((0, 0));
                by_node.insert(
                    nid,
                    Installed {
                        initiated: true,
                        hs_done: true,
                        last_traffic: traffic,
                        primary_traffic: wg.peer_primary_traffic(&e.pubkey).unwrap_or(traffic),
                        relay_kind: Some(crate::overlay::relay_link::RelayKind::Derp),
                        ..Installed::base(e.pubkey, e.overlay_ip, DirectTier::Relay, now)
                    },
                );
                true
            } else {
                false
            };
            if rehomed {
                self.notify_carrier_healed();
                info!(peer = %nid, tier = ?tier, reason = reason.as_str(),
                    "overlay: carrier convicted — live session kept on /derp floor in place (no new handshake)");
            } else {
                wg.remove_peer(&e.pubkey).await;
                // A carrier REPAIR, not an eviction (the relay is re-requested
                // below), so it deliberately does NOT go through `evict_peer` —
                // forgetting the monitor evidence/probe here would undo proven behaviour.
                // It does need the recycled-address guard.
                del_peer_route_if_unowned(tun, by_node, e.overlay_ip).await;
            }
            if tier.is_direct() {
                // PR-E — `PathMonitor::on_death` (fed above) IS the failure
                // bookkeeping now: strike + suppression penalty on the
                // carrier's OWN tier (CC1), escalating to the sticky regime
                // at the same thresholds the legacy maps used. Only the
                // operator-greppable log lines remain here, keyed off the
                // monitor's strike state — strings preserved verbatim.
                let tier_name = match tier {
                    DirectTier::Srflx => "srflx",
                    DirectTier::Public => "public",
                    _ => "LAN",
                };
                let (fails, sticky) = self
                    .shadow(|s| (s.mon.strikes(&nid, tier), s.mon.is_sticky(&nid, tier, mbb)))
                    .unwrap_or((0, false));
                if sticky {
                    warn!(
                        peer = %nid, tier = tier_name, fails,
                        "overlay: direct carrier failed repeatedly — pinning this peer to relay for the session"
                    );
                } else if reason == DeathReason::RekeyUnanswered {
                    // Stage 2 — active proof: 2–3 forced-rekey initiations
                    // went unanswered. No strike booked (the rebuild supplies
                    // fresh evidence itself), so a re-upgrade may re-attempt
                    // direct immediately — its failure is what books.
                    //
                    // #26 — `from_major` says WHICH window convicted: a
                    // Major-armed poke judges a SINGLE initiation over
                    // `MAJOR_POKE_DEADLINE`, every other poke judges 2–3 over
                    // the tier deadline. If the tight window ever proves too
                    // eager in the field, this is the line that shows it
                    // (Major convictions immediately followed by a successful
                    // direct re-upgrade of the same pair).
                    warn!(
                        peer = %nid, tier = tier_name,
                        from_major = e.poke.is_some_and(|p| p.from_major),
                        "overlay: established direct carrier failed active revalidation (forced rekey unanswered — path filtered / VPN / NAT rebind?) — rebuilding via relay"
                    );
                } else if reason == DeathReason::RxStale {
                    // rc.206 — an ESTABLISHED direct carrier that went silent
                    // (peer roamed / NAT rebind / path died mid-session), not a
                    // never-punched one. Distinct message so field logs separate
                    // "died" from "never established". A re-upgrade re-punches
                    // once the cooldown clears; the fail count usually clears on
                    // the first receiving sweep after that, so a one-off death
                    // doesn't march toward the sticky pin.
                    warn!(
                        peer = %nid, tier = tier_name,
                        "overlay: established direct carrier went silent (no keepalive within the rx-stale deadline — peer roamed / NAT rebind / path died) — rebuilding via relay"
                    );
                } else {
                    warn!(
                        peer = %nid, tier = tier_name,
                        "overlay: direct carrier didn't establish (firewall / VPN / AP-isolation / unpunchable NAT?) — falling back to relay"
                    );
                }
            } else {
                relay_refresh_cooldown.insert(nid, now + RELAY_REFRESH_COOLDOWN);
                // P2 — relay side: HardDead > RxStale > else ("one-way" covers
                // both OneWay and a relay HandshakeDeadline, as pre-P2).
                // The kind rides every conviction line (field 2026-08-16: a
                // dead DERP carrier convicted under "stale coturn port?" and
                // sent the diagnosis hunting through coturn for hours).
                //
                // #28 — and so does the SENTENCE. A DERP carrier is raw WG over
                // the pubkey-addressed `/derp` WS: it has no coturn allocation,
                // no relayed port, nothing to re-allocate. Adding `kind=` in
                // 2026-08-16 made the truth available; it did not stop the
                // message itself from asserting a TURN diagnosis, and the
                // message is what a human greps and reads first.
                let is_derp = e.relay_kind == Some(crate::overlay::relay_link::RelayKind::Derp);
                let rebuild = if is_derp {
                    "rebuilding the /derp carrier"
                } else {
                    "re-allocating"
                };
                if reason == DeathReason::HardDead {
                    let cause = if is_derp {
                        "/derp WS closed under it"
                    } else {
                        "TURNS/TCP reset / QUIC-over-TURN lost"
                    };
                    warn!(
                        peer = %nid, kind = ?e.relay_kind,
                        "overlay: relay carrier send hard-errored ({cause}) — {rebuild}"
                    );
                } else if reason == DeathReason::RekeyUnanswered {
                    // Stage 2 — the relay accepted our sends (no hard error)
                    // but repeated forced-rekey initiations never completed:
                    // the classic silently-dead allocation, now caught by
                    // active proof instead of the 90 s rx-stale wait — and
                    // caught EVEN when the peer's own inbound traffic keeps
                    // rx moving (the one-way class no passive rule can see;
                    // field 2026-08-08, winhost-a→devbox via a raw-dialed srflx).
                    let cause = if is_derp {
                        "one-way over /derp"
                    } else {
                        "one-way or dead allocation"
                    };
                    warn!(
                        peer = %nid, kind = ?e.relay_kind,
                        "overlay: relay carrier failed active revalidation (forced rekey unanswered — {cause}) — {rebuild}"
                    );
                } else if reason == DeathReason::RxStale {
                    // rc.206 — a relay carrier that stopped delivering with no
                    // send-error to trip `hard_dead` (silently-dropped coturn
                    // allocation / a dead worker the send path can't detect).
                    let cause = if is_derp {
                        "the relay is not delivering the peer's frames to us"
                    } else {
                        "coturn allocation dropped?"
                    };
                    warn!(
                        peer = %nid, kind = ?e.relay_kind,
                        "overlay: relay carrier went silent (no keepalive within the rx-stale deadline — {cause}) — {rebuild}"
                    );
                } else {
                    // #28 — the one-way class is where the wrong sentence hurt
                    // most, because on DERP it has a completely different
                    // cause: nothing of ours is coming BACK, which means the
                    // peer is not on `/derp` with us (its own WS down, or —
                    // pre-#27 — it simply never followed us here). Re-running a
                    // coturn hunt for that is wasted field time.
                    let cause = if is_derp {
                        "the peer is not reachable over /derp — its WS may be down, or it has not followed us onto DERP"
                    } else {
                        "stale coturn port?"
                    };
                    warn!(
                        peer = %nid, kind = ?e.relay_kind,
                        "overlay: relay carrier one-way ({cause}) — {rebuild}"
                    );
                }
            }
            // (Re)request the relay now (don't wait for the next netmap). For a
            // relay refresh we first forget the stale allocation so a fresh one
            // is made; a direct→relay fall has no prior allocation to forget.
            if let (Some(coord), Some(np)) = (relay.as_mut(), current_peers.get(&nid))
                && let Some(cfg) = peer_config_from_netmap(np)
            {
                // Dialer honesty — a NEVER-HANDSHOOK death of a TURN carrier
                // while WE were the raw-UDP DIALER is evidence about OUR
                // egress (the dial toward the anchor's relay-band port never
                // landed). ONLY that class books: a worked-then-died link
                // (RxStale/OneWay/RekeyUnanswered/HardDead) is the peer's or
                // the allocation's death — booking those latched half the
                // fleet during the rc.393 rolling update, when every restart
                // wave killed working links everywhere. Two distinct peers
                // latch not-dialer-capable (dialer.rs adds start-grace and
                // recency guards on top), the mirror sync below flips this
                // org's role inputs the same cycle, and the periodic srflx
                // advert carries the verdict to peers + server.
                if reason == DeathReason::HandshakeDeadline
                    && e.relay_kind == Some(crate::overlay::relay_link::RelayKind::Turn)
                    && coord.was_dialer_for(&nid)
                {
                    crate::overlay::dialer::note_dialer_conviction(nid);
                }
                coord.set_udp_dialer_ok(crate::overlay::dialer::udp_dialer_ok());
                coord.set_relay_band_udp(
                    crate::overlay::netcheck::current_fresh().and_then(|v| v.relay_band_udp),
                );
                // #24 — the carrier is gone either way, so the birth-floor
                // bookkeeping is stale NOW. `forget` (relay deaths only)
                // used to be the sole path that cleared it, which left a
                // floored→direct→dead peer permanently unable to re-floor:
                // the establish walk's `!is_floored()` gate saw a floor that
                // no longer existed and fell through to a ladder that, with
                // no srflx and no dialer role, could not build either.
                // Item 3 — not when the session was just moved onto that
                // very floor: it IS the installed carrier again.
                if !rehomed {
                    coord.clear_floor(&nid);
                }
                let dead_org = e.relay_kind == Some(crate::overlay::relay_link::RelayKind::Org);
                if !tier.is_direct() {
                    if dead_org {
                        // A convicted ORG carrier's cached `org_sessions` entry
                        // holds the dead `OrgRelayConn` (`s.conn.is_some()`).
                        // `forget` alone deliberately keeps `org_sessions` for
                        // the session-accept → bind handshake, so leaving it
                        // behind makes `relay_strategy()` keep selecting
                        // `OrgRelay` while `org_request_bind()` silently no-ops
                        // on `s.conn.is_some()`, wedging same-zone pairs (and
                        // paced line peers) in `blocked` until the 1 h session
                        // TTL expires. Always close and drop the dead session.
                        coord.drop_dead_org_session(&nid);
                    } else {
                        coord.forget(&nid);
                    }
                }
                // U1 — ship the death as evidence with the re-request: the
                // dead carrier's relay flavour (None for a direct→relay fall)
                // + the typed reason, so the server's churn escalation can
                // log/act on WHAT died instead of inferring from timing.
                coord.note_refresh_context(nid, e.relay_kind, reason.as_str());
                // Ask the server for a fresh ORG session when ANY ORG carrier
                // dies (both cross-zone `backbone_only` lines and same-zone
                // pairs): on `backbone_only`, a line peer has no other carrier;
                // on same-zone pairs, a `SingleRelay(false)` dialer's plain
                // `coord.request` sends zero wire messages, whereas
                // `request_org_fallback` immediately revokes/demotes the dead
                // relay and re-mints for both ends. If paced (`ORG_FALLBACK_GAP`),
                // `drop_dead_org_session` above already cleared the stale
                // `s.conn`, so falling through to `coord.request` cleanly runs
                // the normal ladder instead of wedging on a no-op bind.
                let peer_supports_org = current_peers
                    .get(&nid)
                    .is_some_and(|p| p.supports_org_relay);
                if rehomed {
                    if !coord.strategy_is_derp(&nid, &cfg) {
                        coord
                            .request_for_peer(nid, cfg, peer_supports_org, now)
                            .await;
                    }
                } else if !(dead_org && coord.request_org_fallback(nid, now).await) {
                    coord
                        .request_for_peer(nid, cfg, peer_supports_org, now)
                        .await;
                }
            }
        }
        // P3 PR-A — the 10-min shadow summary rides the 5 s sweep cadence.
        self.shadow(|s| s.maybe_summary(now));
        carrier_lost
    }

    /// Item 3 — the death half: build `nid`'s DERP floor and move the
    /// convicted direct peer's live session onto it. `false`, with the floor
    /// bookkeeping left clear, when the switch is off, the netmap no longer
    /// names this key at this address, the floor is withheld (mux down, peer
    /// not floor-capable, a cross-border line) or the device refuses; the
    /// caller then replaces the peer as before.
    async fn rehome_dead_direct(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        relay: &mut Option<RelayCoordinator>,
        current_peers: &HashMap<ObjectId, NetmapPeer>,
        nid: &ObjectId,
        e: &Installed,
    ) -> bool {
        // Asked before the floor is built, so a peer that cannot be moved
        // costs the coordinator nothing.
        if !super::inplace_relay_enabled() || !wg.peer_rehomable(&e.pubkey).await {
            return false;
        }
        let Some(coord) = relay.as_mut() else {
            return false;
        };
        let Some(cfg) = current_peers
            .get(nid)
            .and_then(peer_config_from_netmap)
            .filter(|c| c.public_key == e.pubkey && c.overlay_ip == e.overlay_ip)
        else {
            return false;
        };
        // The entry may still say "floored" from before the direct promote
        // (the death tail clears the same stale bookkeeping).
        coord.clear_floor(nid);
        let Some(link) = coord.build_floor(*nid, &cfg) else {
            return false;
        };
        if self.rehome_onto_relay(wg, by_node, &link).await {
            return true;
        }
        coord.clear_floor(nid);
        false
    }

    /// Item 3 — move the live session of `link`'s peer onto `link`'s relay
    /// carrier (DERP or raw TURN) in place
    /// ([`WgDevice::rehome_peer_onto_relay`]) and book the peer as that relay
    /// entry. The end `install_built` would have made the initiator starts a
    /// fresh handshake over the relay, so a far end that replaced its session
    /// re-syncs as it always did. `false` = nothing changed.
    pub(super) async fn rehome_onto_relay(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        link: &ReadyLink,
    ) -> bool {
        if !super::inplace_relay_enabled()
            || link.relay_kind == RelayKind::Org
            || link.carrier.is_direct()
        {
            return false;
        }
        let initiate = self.keypair.public.to_bytes() < link.public_key;
        if !wg
            .rehome_peer_onto_relay(&link.public_key, link.carrier.clone(), initiate)
            .await
        {
            return false;
        }
        wg.set_peer_relay_role(&link.public_key, link.relay_kind == RelayKind::Derp, false);
        let (relay_local, relay_dst) = match &link.relay_parts {
            Some((conn, dst)) => (conn.local_addr().ok(), Some(*dst)),
            None => (None, None),
        };
        let traffic = wg.peer_traffic(&link.public_key).unwrap_or((0, 0));
        by_node.insert(
            link.node_id,
            Installed {
                initiated: true,
                hs_done: true,
                last_traffic: traffic,
                primary_traffic: wg.peer_primary_traffic(&link.public_key).unwrap_or(traffic),
                carrier_local: relay_local,
                carrier_dst: relay_dst,
                relay_kind: Some(link.relay_kind),
                relay_local,
                relay_dst,
                ..Installed::base(
                    link.public_key,
                    link.overlay_ip,
                    DirectTier::Relay,
                    Instant::now(),
                )
            },
        );
        true
    }

    /// rc.131 — bind the shared direct-carrier socket + discover our LAN
    /// endpoint. Only in Relay mode (Direct mode is the loopback test/helper
    /// path) and when `MESHHARBORD_OVERLAY_DIRECT` isn't disabled. `None` if
    /// disabled, not relay mode, the bind fails, or there's no usable LAN IP
    /// (offline / CGNAT-only) — the node then stays relay-only as before.
    pub(super) async fn setup_direct(&self) -> Option<DirectCtx> {
        if !matches!(self.mode, CarrierMode::Relay) || !direct::direct_enabled() {
            return None;
        }
        // Multi-org v2 — plane mode: the process-wide socket set is bound
        // ONCE by the plane; this runtime consumes a view of it instead of
        // binding its own (the per-runtime band race this replaces). The
        // punch socket + NAT class are stamped by the plane-side gather.
        if let Some(plane) = &self.carrier_plane {
            let v = plane.ensure_bound().await?;
            return Some(DirectCtx {
                socks: v.socks,
                my_ips: v.my_ips,
                my_lan_ifaces: v.my_lan_ifaces,
                visible_lan: v.visible_lan,
                endpoints: v.endpoints,
                public_sock: v.public_sock,
                public_sock_pinned: v.public_sock_pinned,
                loopback_eligible: direct::loopback_host_eligible(),
                punch: None,
                my_nat: None,
                v6: v.v6,
                my_v6: v.my_v6,
            });
        }
        let ifaces = direct::gather_lan_ifaces();
        let my_ips: Vec<Ipv4Addr> = ifaces.iter().map(|i| i.ip).collect();
        let public_only = my_ips.is_empty() && direct::wsl_mirrored_guest();
        let visible_lan = if public_only {
            direct::VisibleLan::gather()
        } else {
            direct::VisibleLan::default()
        };
        if my_ips.is_empty() && !public_only {
            info!("overlay: no usable LAN interface; direct path off (relay only)");
            return None;
        }
        // rc.143 — bind ONE socket per interface IP (to that IP, not 0.0.0.0);
        // rc.144 — ALSO pin egress to that NIC via IP_UNICAST_IF, because on
        // Windows a source-IP bind alone doesn't force the egress interface (the
        // route does), so a full-tunnel VPN's default route otherwise steals the
        // send and same-WiFi direct oscillates. Advertise each socket's own
        // `ip:port`; the peer dials whichever shares its subnet, and both sides
        // then send/receive over that interface's pinned socket.
        // Stable direct port (rc.307): bind every direct socket to the SAME
        // port across restarts/rebuilds so the carrier's UDP 5-tuple is
        // reproducible — stateful corp firewalls (Check Point) grandfather
        // flows that predate their VPN session table, and only a matching
        // 5-tuple keeps riding that grandfathered session after a rebuild.
        // 0 = ephemeral (pre-rc.307 behavior). See `direct::direct_port`.
        let stable_port = direct::direct_port();
        let mut socks: Vec<(Ipv4Addr, Arc<UdpSocket>)> = Vec::new();
        let mut endpoints: Vec<String> = Vec::new();
        for iface in &ifaces {
            let ip = iface.ip;
            let Some(s) = bind_direct_socket(ip, stable_port, "lan").await else {
                continue;
            };
            if let Some(idx) = iface.ifindex {
                direct::force_egress_interface(&s, idx);
            }
            match s.local_addr() {
                Ok(local) => {
                    endpoints.push(format!("{ip}:{}", local.port()));
                    socks.push((ip, Arc::new(s)));
                }
                Err(e) => {
                    warn!(%ip, %e, "overlay: direct socket local_addr failed; skipping")
                }
            }
        }
        if socks.is_empty() && !public_only {
            info!("overlay: no bindable LAN interface; direct path off (relay only)");
            return None;
        }
        info!(
            endpoints = ?endpoints,
            "overlay: advertising direct LAN endpoints (per-interface sockets; same-subnet peers dial direct)"
        );
        // Phase A/B — a single unbound socket to DIAL peers' public endpoints
        // (the OS picks egress per-destination). Shared by the public-direct
        // tier (peer's public NIC) AND the srflx tier (peer's NAT mapping), so
        // it's bound when EITHER is on. Best-effort: a bind failure just leaves
        // both public-dial tiers off (relay still works).
        let mut public_sock_pinned = false;
        let public_sock = if direct::public_direct_enabled() || direct::srflx_enabled() {
            // Stable-port twin on its OWN band: a wildcard bind collides with
            // the interface-specific LAN binds above on the same port (no
            // SO_REUSEADDR — unsafe double-delivery semantics on Windows
            // UDP), and the offset keeps a LAN band walk from ever running
            // into it. `direct_port` caps the base so this can't overflow.
            let public_port = if stable_port != 0 {
                stable_port + direct::PUBLIC_DIAL_PORT_OFFSET
            } else {
                0
            };
            match bind_direct_socket(Ipv4Addr::UNSPECIFIED, public_port, "public-dial").await {
                Some(s) => {
                    // VPN-bypass: pin this `0.0.0.0` public/srflx dialer's egress
                    // to the physical uplink so it leaves the real NIC instead
                    // of a full-tunnel corp VPN's captured default.
                    if let Some(ix) = direct::vpn_bypass_ifindex() {
                        direct::force_egress_interface(&s, ix);
                        public_sock_pinned = true;
                        info!(
                            ifindex = ix,
                            "overlay: VPN-bypass — public-dial egress pinned to the physical uplink"
                        );
                    }
                    info!(
                        public_direct = direct::public_direct_enabled(),
                        srflx = direct::srflx_enabled(),
                        "overlay: public-dial egress socket ON (NAT-traversal Phase A/B)"
                    );
                    Some(Arc::new(s))
                }
                None => {
                    warn!("overlay: public-dial egress socket bind failed; public/srflx tiers off");
                    None
                }
            }
        } else {
            None
        };
        if public_only && public_sock.is_none() {
            info!("overlay: WSL2 mirrored guest without public-dial socket; direct path off");
            return None;
        }
        let (v6, my_v6) = bind_v6_direct(stable_port).await;
        Some(DirectCtx {
            socks,
            my_ips,
            my_lan_ifaces: ifaces,
            visible_lan,
            endpoints,
            public_sock,
            public_sock_pinned,
            loopback_eligible: direct::loopback_host_eligible(),
            // Set after the startup srflx gather (Phase C) once we know which
            // interface socket owns our first advertised srflx candidate + the
            // NAT-type probe on it.
            punch: None,
            my_nat: None,
            v6,
            my_v6,
        })
    }

    /// Tear one peer's carrier down: WG peer, crypto-routes, OS `/32`, relay
    /// coordination, queued builds/allocations and any in-flight upgrade probe.
    ///
    /// THE single teardown for every eviction path (delta `removes`, the
    /// full-netmap prune, resume-from-suspend) so the three can't drift apart.
    /// Returns the removed [`Installed`], if the peer was installed at all.
    ///
    /// `by_node.remove` happens FIRST so [`del_peer_route_if_unowned`] sees only
    /// survivors when it decides whether the OS route is still claimed.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn remove_peer_state(
        &self,
        node_id: ObjectId,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        tun: &Arc<dyn TunIo>,
        relay: &mut Option<RelayCoordinator>,
        relay_bq: &mut RelayBuildQueue,
        alloc_q: Option<&mut RelayAllocQueue>,
        upgrade_probes: &mut HashMap<ObjectId, UpgradeProbe>,
        os_route: PeerRoute,
    ) -> Option<Installed> {
        let removed = by_node.remove(&node_id);
        self.service_udp_demux.teardown_peer(
            self.effective_tenant_id(),
            node_id,
            crate::overlay::service_udp_demux::TeardownReason::PeerDisconnected,
        );
        if let Some(e) = &removed {
            self.planner(|pl| pl.forget_peer(&e.pubkey));
            let old_subnets: Vec<crate::overlay::router::Cidr> = if os_route == PeerRoute::Drop {
                wg.peer_subnets(&e.pubkey)
                    .into_iter()
                    .filter(|c| !c.is_default_route())
                    .collect()
            } else {
                Vec::new()
            };
            wg.remove_peer(&e.pubkey).await;
            if os_route == PeerRoute::Drop {
                del_peer_route_if_unowned(tun, by_node, e.overlay_ip).await;
                for old_c in old_subnets {
                    if !wg.any_peer_claims_subnet(&old_c) {
                        tun.del_cidr_route(&old_c.to_string()).await;
                    }
                }
            }
        }
        let removed_org = removed
            .as_ref()
            .is_some_and(|e| e.relay_kind == Some(RelayKind::Org));
        if let Some(r) = relay.as_mut() {
            if removed_org {
                r.drop_dead_org_session(&node_id);
            } else {
                r.forget(&node_id);
            }
        }
        // rc.211 — drop any in-flight off-loop relay build (stale on arrival).
        relay_bq.invalidate(&node_id);
        if let Some(q) = alloc_q {
            q.invalidate(&node_id);
        }
        // rc.208 — drop any in-flight make-before-break probe (its shadow
        // carrier + demux registration).
        if let Some(pr) = upgrade_probes.remove(&node_id) {
            wg.drop_direct_probe(&pr.pubkey).await;
        }
        removed
    }

    /// Re-establish a peer stuck on an **established DERP** carrier whose
    /// strategy inputs have since improved (the peer's — or our own — srflx
    /// arrived after the link was built), so the pair moves DERP → TURN.
    ///
    /// Called only from the installed-on-relay arm of [`Self::install_peers`],
    /// and only on the paths that would otherwise KEEP the relay: a direct tier
    /// beats every relay tier, so an available direct upgrade always wins and
    /// this never competes with it. `RelayCoordinator::derp_regrade_due` owns
    /// the decision (and its cooldown); this owns the mechanics, which mirror
    /// the P7 force-DERP teardown/rebuild in the other direction.
    ///
    /// Returns whether a regrade was performed.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn maybe_regrade_derp(
        &self,
        node_id: ObjectId,
        cfg: &PeerConfig,
        pk: &[u8; 32],
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        tun: &Arc<dyn TunIo>,
        relay: &mut Option<RelayCoordinator>,
        relay_bq: &mut RelayBuildQueue,
        upgrade_probes: &mut HashMap<ObjectId, UpgradeProbe>,
        now: Instant,
    ) -> bool {
        // Only an installed DERP carrier is in scope, and never while a
        // make-before-break direct probe is in flight — that probe may be about
        // to retire the relay entirely, and tearing the peer down here would
        // drop its shadow carrier with it.
        if by_node.get(&node_id).and_then(|e| e.relay_kind)
            != Some(crate::overlay::relay_link::RelayKind::Derp)
            || wg.has_direct_probe(pk)
        {
            return false;
        }
        if !relay
            .as_mut()
            .is_some_and(|r| r.derp_regrade_due(&node_id, cfg, now))
        {
            return false;
        }
        info!(
            peer = %node_id,
            "overlay relay: DERP no longer the best tier for this pair (srflx settled since it was built) — re-establishing"
        );
        // `PeerRoute::Keep`: the peer's overlay IP is unchanged and we reinstall
        // immediately, so dropping and re-adding its OS route would only blip
        // the data path.
        self.remove_peer_state(
            node_id,
            wg,
            by_node,
            tun,
            relay,
            relay_bq,
            None,
            upgrade_probes,
            PeerRoute::Keep,
        )
        .await;
        if let Some(r) = relay.as_mut() {
            r.request(node_id, cfg.clone()).await;
            // A DERP→single-relay DIALER build can complete synchronously off
            // the netmap we already hold; an ANCHOR/both-allocate needs the
            // server's grant and lands later via the alloc queue.
            if let Some(link) = r.maybe_complete(node_id, cfg) {
                self.install_ready(wg, by_node, tun, link, relay_bq).await;
            }
        }
        true
    }

    /// A full EVICTION: [`Self::remove_peer_state`] plus the netmap/monitor
    /// bookkeeping that only makes sense when the peer is GONE (as opposed to
    /// being re-installed).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn evict_peer(
        &self,
        node_id: ObjectId,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        tun: &Arc<dyn TunIo>,
        relay: &mut Option<RelayCoordinator>,
        relay_bq: &mut RelayBuildQueue,
        alloc_q: &mut RelayAllocQueue,
        upgrade_probes: &mut HashMap<ObjectId, UpgradeProbe>,
        current_peers: &mut HashMap<ObjectId, NetmapPeer>,
        relay_refresh_cooldown: &mut HashMap<ObjectId, Instant>,
    ) {
        current_peers.remove(&node_id);
        // P3 PR-A — drop the monitor's per-peer state.
        self.shadow(|s| s.mon.on_peer_removed(&node_id));
        let removed = self
            .remove_peer_state(
                node_id,
                wg,
                by_node,
                tun,
                relay,
                relay_bq,
                Some(alloc_q),
                upgrade_probes,
                PeerRoute::Drop,
            )
            .await;
        // Keyed by node id and never pruned otherwise, so a long-lived daemon
        // accumulated an entry per peer that ever churned (the monitor's
        // per-peer state is dropped by `on_peer_removed` above).
        relay_refresh_cooldown.remove(&node_id);
        if let Some(r) = relay.as_mut() {
            r.reset_generic_request_backoff(&node_id);
        }
        self.path_trial_managed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&node_id);
        if let Some(ref e) = removed {
            wg.clear_pending_wake_queue(&e.pubkey);
        }
        if removed.is_some() {
            info!(peer = %node_id, "overlay: peer removed");
        }
    }

    /// Retire any installed non-backbone carrier (direct LAN / public / srflx,
    /// TURN, or DERP) and cancel any pending direct probe or TURN allocation
    /// for peers whose netmap entry has `backbone_only == true`.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn retire_forbidden_backbone_carriers(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        tun: &Arc<dyn TunIo>,
        relay: &mut Option<RelayCoordinator>,
        relay_bq: &mut RelayBuildQueue,
        alloc_q: &mut RelayAllocQueue,
        upgrade_probes: &mut HashMap<ObjectId, UpgradeProbe>,
        current_peers: &HashMap<ObjectId, NetmapPeer>,
    ) {
        let backbone_ids: Vec<ObjectId> = current_peers
            .iter()
            .filter(|(_, p)| p.backbone_only)
            .map(|(id, _)| *id)
            .collect();
        for nid in backbone_ids {
            alloc_q.invalidate(&nid);
            relay_bq.invalidate(&nid);
            if let Some(pr) = upgrade_probes.remove(&nid) {
                wg.drop_direct_probe(&pr.pubkey).await;
                self.shadow(|s| s.mon.on_probe_aborted(&nid));
            }
            if let Some(np) = current_peers.get(&nid)
                && let Some(cfg) = peer_config_from_netmap(np)
            {
                if wg.has_direct_probe(&cfg.public_key) {
                    wg.drop_direct_probe(&cfg.public_key).await;
                    self.shadow(|s| s.mon.on_probe_aborted(&nid));
                }
                if by_node
                    .get(&nid)
                    .is_some_and(|e| e.is_direct || e.relay_kind != Some(RelayKind::Org))
                {
                    let pk = by_node[&nid].pubkey;
                    let old_subnets: Vec<crate::overlay::router::Cidr> = wg
                        .peer_subnets(&pk)
                        .into_iter()
                        .filter(|c| !c.is_default_route())
                        .collect();
                    info!(
                        peer = %nid,
                        overlay_ip = %cfg.overlay_ip,
                        "overlay: peer requires backbone_only — retiring non-backbone carrier"
                    );
                    self.remove_peer_state(
                        nid,
                        wg,
                        by_node,
                        tun,
                        relay,
                        relay_bq,
                        Some(alloc_q),
                        upgrade_probes,
                        PeerRoute::Keep,
                    )
                    .await;
                    for old_c in old_subnets {
                        if !cfg.subnets.contains(&old_c) && !wg.any_peer_claims_subnet(&old_c) {
                            tun.del_cidr_route(&old_c.to_string()).await;
                        }
                    }
                    self.path_trial_managed
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&nid);
                    self.shadow(|s| s.mon.on_peer_removed(&nid));
                }
            }
            if let Some(r) = relay.as_mut() {
                r.clear_non_backbone_state(&nid);
            }
        }
    }

    /// Reconcile the netmap into installed peers. NOT-yet-installed: Direct
    /// mode → build the loopback/test carrier; Relay mode → a DIRECT LAN
    /// carrier when the peer advertises a same-subnet endpoint (rc.131/134 — N
    /// peers share one socket via the device's source-address demux), else the
    /// coturn relay coordination. ALREADY-installed on RELAY but a same-subnet
    /// endpoint has since appeared → UPGRADE to direct (rc.134 re-evaluation:
    /// a peer first seen before its endpoint arrived would otherwise stay on
    /// relay forever). A peer whose direct tier is monitor-suppressed (it just
    /// failed — rc.136) is kept on relay regardless of a same-subnet endpoint.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn install_peers(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        relay: &mut Option<RelayCoordinator>,
        tun: &Arc<dyn TunIo>,
        peers: &[NetmapPeer],
        direct_ctx: Option<&DirectCtx>,
        upgrade_probes: &mut HashMap<ObjectId, UpgradeProbe>,
        relay_bq: &mut RelayBuildQueue,
        trigger: &'static str,
    ) {
        let now = Instant::now();
        // rc.208 — make-before-break: probe a relay→direct upgrade instead of
        // tearing the relay down speculatively. Read once per call.
        let make_before_break = crate::overlay::direct::make_before_break_enabled();
        // FR-33 P2 — the host's captured LAN prefixes, read once per walk: a
        // peer whose LAN candidate lies in one is reported to the monitor
        // below, which refuses the LAN tier outright (`on_lan_capture`). No
        // handle (monitor off / platform without one) = no captures = no gate.
        let lan_captures: Vec<crate::overlay::netstate::LanCapture> =
            crate::overlay::netstate::handle()
                .map(|h| h.snapshot().lan_captures.clone())
                .unwrap_or_default();
        for np in peers {
            // P9 — presence: never dial / probe / relay-request a peer the
            // server marked unreachable (ghost enrollment, stale heartbeat,
            // clean leave). An already-installed carrier is left alone — the
            // data plane outlives a control-plane hiccup and the health sweep
            // owns its lifecycle; removal still arrives via the leave delta.
            // B5 — if an admin updates or revokes `approved_routes` on a router
            // while its control-plane presence is `reachable: false`, still
            // reconcile its subnets on any already-installed carrier so
            // withdrawn CIDRs are immediately removed from the WG router/TUN.
            if !np.reachable {
                if let Some(e) = by_node.get(&np.node_id)
                    && let Some(cfg) = peer_config_from_netmap(np)
                    && e.pubkey == cfg.public_key
                    && e.overlay_ip == cfg.overlay_ip
                {
                    self.reconcile_peer_subnets(wg, tun, np.node_id, e.pubkey, &cfg.subnets)
                        .await;
                }
                continue;
            }
            let Some(cfg) = peer_config_from_netmap(np) else {
                continue;
            };
            // PR-E — the candidates ARE the dial targets: tier suppression
            // (rc.136 + CC1 in monitor form — per-tier penalties that never
            // cross-poison, escalating at the same thresholds) lives entirely
            // in `decide()`'s eligibility plane, applied via the action
            // gating below. This also closes the soak-#2 residual coupling
            // (a legacy cooldown withholding a dst the monitor held
            // eligible).
            // A2 — rotate multi-candidate dials by the monitor's strike
            // count: each failed probe advances to the peer's next advertised
            // public/srflx candidate (success resets strikes → primary).
            let rot = self
                .shadow(|s| CandidateRotation {
                    public: s.mon.strikes(&np.node_id, DirectTier::Public),
                    srflx: s.mon.strikes(&np.node_id, DirectTier::Srflx),
                    lan: s.mon.strikes(&np.node_id, DirectTier::Lan),
                })
                .unwrap_or_default();
            let cands = self
                .planner(|pl| resolve_direct_candidates_with(direct_ctx, &cfg, rot, Some(pl), now));
            // FR-33 P2 — a LAN candidate inside a captured prefix is a dial
            // the OS has already said it will misroute; hand the verdict to
            // the monitor so `decide` never proposes it and `why` names it.
            let lan_captured = cands.lan.is_some_and(|c| match c.dst {
                std::net::SocketAddr::V4(sa) => {
                    !sa.ip().is_loopback()
                        && lan_captures.iter().any(|cap| cap.contains_v4(*sa.ip()))
                }
                std::net::SocketAddr::V6(_) => false,
            });
            self.shadow(|s| s.mon.on_lan_capture(&np.node_id, lan_captured));
            let direct_dst = cands.lan;
            let phase_a_dst = cands.public;
            let srflx_dst = cands.srflx;

            // Multi-org P2a: the peer's OVERLAY IP changed under a stable
            // node_id — the tenant-block renumber (P2b) re-IPs nodes, and
            // everything we hold (crypto-route, peer /32, defended route) is
            // keyed to the OLD address. Pre-P2a this upsert was a silent
            // no-op: the already-installed short-circuits below kept the
            // stale /32 + router entry alive and the new IP was never
            // installed. Tear down FIRST (so the copy-out below reads None →
            // clean install); `PeerRoute::Drop` (vs the key-rotation arm's
            // `Keep`) because the OLD address's route must go — install
            // re-adds the new one, and Drop's other-claimant guard protects a
            // recycled address already owned by a different live peer.
            if let Some((old_ip, old_pk)) =
                by_node.get(&np.node_id).map(|e| (e.overlay_ip, e.pubkey))
                && old_ip != cfg.overlay_ip
            {
                let old_subnets: Vec<crate::overlay::router::Cidr> = wg
                    .peer_subnets(&old_pk)
                    .into_iter()
                    .filter(|c| !c.is_default_route())
                    .collect();
                warn!(peer = %np.node_id, old_ip = %old_ip, new_ip = %cfg.overlay_ip,
                    "overlay: peer's overlay IP changed (renumber) — reinstalling its carrier");
                self.remove_peer_state(
                    np.node_id,
                    wg,
                    by_node,
                    tun,
                    relay,
                    relay_bq,
                    None,
                    upgrade_probes,
                    PeerRoute::Drop,
                )
                .await;
                for old_c in old_subnets {
                    if !cfg.subnets.contains(&old_c) && !wg.any_peer_claims_subnet(&old_c) {
                        tun.del_cidr_route(&old_c.to_string()).await;
                    }
                }
            }
            // Copy-out the installed carrier's shape (all Copy), so the by_node
            // borrow ends before any mutation below.
            let installed = by_node
                .get(&np.node_id)
                .map(|e| (e.is_direct, e.pubkey, e.tier, e.public_direct_dst));
            // The node's WG identity CHANGED under a stable node_id: the daemon
            // rotated its key, or the netmap row is the stale remains of a
            // different machine. Either way everything we hold — Tunn,
            // crypto-route, demux registration, relay coordination, in-flight
            // probe — is keyed to the OLD key and is dead. Tear it down and fall
            // through to a clean install; without this the already-installed
            // short-circuits below kept the orphaned peer alive AND kept the old
            // key accepted inbound forever.
            let installed = match installed {
                Some((_, pk, _, _)) if pk != cfg.public_key => {
                    let old_subnets: Vec<crate::overlay::router::Cidr> = wg
                        .peer_subnets(&pk)
                        .into_iter()
                        .filter(|c| !c.is_default_route())
                        .collect();
                    warn!(peer = %np.node_id, overlay_ip = %cfg.overlay_ip,
                        "overlay: peer's WG public key changed — reinstalling its carrier");
                    // No alloc_q here (install_peers doesn't take one) and none
                    // needed: `relay.forget` inside makes a landing `AllocDone`
                    // a no-op for this node.
                    self.remove_peer_state(
                        np.node_id,
                        wg,
                        by_node,
                        tun,
                        relay,
                        relay_bq,
                        None,
                        upgrade_probes,
                        PeerRoute::Keep,
                    )
                    .await;
                    for old_c in old_subnets {
                        if !cfg.subnets.contains(&old_c) && !wg.any_peer_claims_subnet(&old_c) {
                            tun.del_cidr_route(&old_c.to_string()).await;
                        }
                    }
                    None
                }
                other => other,
            };
            // Cross-border `backbone_only`: immediately retire any installed
            // non-orgrelay carrier (direct / TURN / DERP) and cancel any
            // pending direct probe or non-backbone relay state before
            // establishing the backbone org-relay path.
            if cfg.backbone_only {
                self.planner(|pl| pl.forget_peer(&cfg.public_key));
                if let Some(pr) = upgrade_probes.remove(&np.node_id) {
                    wg.drop_direct_probe(&pr.pubkey).await;
                    self.shadow(|s| s.mon.on_probe_aborted(&np.node_id));
                } else if wg.has_direct_probe(&cfg.public_key) {
                    wg.drop_direct_probe(&cfg.public_key).await;
                    self.shadow(|s| s.mon.on_probe_aborted(&np.node_id));
                }
            }
            let installed = match installed {
                Some((_, pk, _, _))
                    if cfg.backbone_only
                        && by_node.get(&np.node_id).is_some_and(|e| {
                            e.is_direct || e.relay_kind != Some(RelayKind::Org)
                        }) =>
                {
                    let old_subnets: Vec<crate::overlay::router::Cidr> = wg
                        .peer_subnets(&pk)
                        .into_iter()
                        .filter(|c| !c.is_default_route())
                        .collect();
                    info!(
                        peer = %np.node_id,
                        overlay_ip = %cfg.overlay_ip,
                        "overlay: peer is backbone_only — retiring non-backbone carrier"
                    );
                    self.remove_peer_state(
                        np.node_id,
                        wg,
                        by_node,
                        tun,
                        relay,
                        relay_bq,
                        None,
                        upgrade_probes,
                        PeerRoute::Keep,
                    )
                    .await;
                    for old_c in old_subnets {
                        if !cfg.subnets.contains(&old_c) && !wg.any_peer_claims_subnet(&old_c) {
                            tun.del_cidr_route(&old_c.to_string()).await;
                        }
                    }
                    self.path_trial_managed
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&np.node_id);
                    self.shadow(|s| s.mon.on_peer_removed(&np.node_id));
                    None
                }
                other => other,
            };
            if cfg.backbone_only {
                relay_bq.invalidate(&np.node_id);
                if let Some(r) = relay.as_mut() {
                    r.clear_non_backbone_state(&np.node_id);
                }
            }
            // B5 — reconcile an already-installed peer's approved subnet routes
            // in-place (and withdraw OS CIDR routes only when no remaining HA
            // router claims them) before any short-circuit `continue` below.
            if let Some((_, pk, _, _)) = installed {
                self.reconcile_peer_subnets(wg, tun, np.node_id, pk, &cfg.subnets)
                    .await;
            }
            // The negotiated bilateral trial owns carrier selection, but only
            // AFTER authoritative key/IP reconciliation above. Never allow the
            // legacy relay-to-direct upgrader to split the two-member decision.
            if installed.is_some()
                && self
                    .path_trial_managed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(&np.node_id)
            {
                continue;
            }
            if let Some((_, pk, _, _)) = installed
                && wg.peer_is_dormant(&pk) == Some(true)
            {
                continue;
            }
            // P3 PR-A — the shadow monitor's answer to the SAME question this
            // walk is about to answer, computed up-front; every decision exit
            // below records the legacy outcome against it (`record`). Legacy
            // stays authoritative — this is instrumentation only. Inert in
            // Direct/test carrier mode and when the monitor is off.
            let relay_available = self
                .control_ws_attached
                .load(std::sync::atomic::Ordering::Relaxed)
                || relay.as_ref().is_some_and(|r| r.has_live_derp_or_warm());
            self.shadow(|s| s.mon.set_relay_available(relay_available));
            let avail = path::TierAvailability {
                lan: cands.lan.is_some(),
                public: cands.public.is_some(),
                srflx: cands.srflx.is_some(),
                relay: relay_available,
            };
            let incumbent = match installed {
                Some((true, _, tier, _)) => path::Incumbent::Direct(tier),
                Some((false, _, _, _)) => path::Incumbent::Relay,
                None => path::Incumbent::None,
            };
            let monitor_action = matches!(self.mode, CarrierMode::Relay)
                .then(|| {
                    self.shadow(|s| {
                        // B2 — demotion executes only in `on` mode; shadow
                        // counts separately below.
                        let demote_on = s.demote == path::DemoteMode::On;
                        s.mon.decide(
                            &np.node_id,
                            incumbent,
                            avail,
                            make_before_break,
                            now,
                            demote_on,
                        )
                    })
                })
                .flatten();
            let record = |surface: &'static str, legacy: path::PathAction| {
                if let Some(m) = monitor_action {
                    self.shadow(|s| {
                        s.compare(surface, trigger, &np.node_id, Some(legacy), Some(m), now)
                    });
                }
            };
            // P3 PR-C — ON mode: the monitor's decision is AUTHORITATIVE. It
            // gates the legacy walk below instead of duplicating it: for a
            // committed single-tier action only that tier stays dialable, so
            // the same install/probe machinery executes exactly the monitor's
            // choice; Keep/Relay clear every direct tier (fall through to
            // relay / no-op). Two deliberate exemptions:
            // * already-direct incumbents keep their dsts — the D10 re-dial
            //   is execution-layer (dial-target freshness, not selection);
            // * P9 probe-first fresh-LAN keeps ALL dsts — the walk needs the
            //   LAN candidate for the probe AND the fallback tiers for the
            //   working carrier, exactly like legacy.
            // The legacy cooldown state keeps being written throughout (the
            // shadow-revert safety rail); `record` still runs, so pilot
            // volume shows in the summaries (compares are monitor-vs-monitor
            // there — the fleet's shadow mode carries the real divergence
            // telemetry until PR-D).
            // PR-E — the monitor's decision gates the walk UNCONDITIONALLY
            // (there is no legacy selector any more; `PathMonMode` is
            // telemetry-only).
            let (direct_dst, phase_a_dst, srflx_dst) = if monitor_action.is_some() {
                match (incumbent, monitor_action) {
                    (path::Incumbent::Direct(_), _) => (direct_dst, phase_a_dst, srflx_dst),
                    (path::Incumbent::None, Some(path::PathAction::Probe(DirectTier::Lan))) => {
                        (direct_dst, phase_a_dst, srflx_dst)
                    }
                    (_, Some(path::PathAction::Probe(DirectTier::Lan)))
                    | (_, Some(path::PathAction::Install(DirectTier::Lan))) => {
                        (direct_dst, None, None)
                    }
                    (_, Some(path::PathAction::Probe(DirectTier::Public)))
                    | (_, Some(path::PathAction::Install(DirectTier::Public))) => {
                        (None, phase_a_dst, None)
                    }
                    (_, Some(path::PathAction::Probe(DirectTier::Srflx)))
                    | (_, Some(path::PathAction::Install(DirectTier::Srflx))) => {
                        (None, None, srflx_dst)
                    }
                    _ => (None, None, None),
                }
            } else {
                (direct_dst, phase_a_dst, srflx_dst)
            };
            match installed {
                Some((true, pk, tier, inst_dst)) => {
                    if wg.peer_is_dormant(&pk) == Some(true) {
                        record("install_peers:keep_direct", path::PathAction::Keep);
                        continue;
                    }
                    // D10 — a zombie srflx punch (installed but never handshook)
                    // whose advertised srflx has since CHANGED: re-dial the fresh
                    // mapping NOW, without booking a strike (the old dst is
                    // known-stale — not evidence the pair can't punch). Otherwise
                    // a srflx re-trickle sits ignored on an already-direct peer
                    // until the handshake deadline tears it down (~100 s later),
                    // and books a bogus strike doing so.
                    if tier == DirectTier::Srflx
                        && !wg.peer_handshake_done(&pk).unwrap_or(true)
                        && let (Some(ctx), Some(fresh)) = (direct_ctx, srflx_dst)
                        && inst_dst != Some(fresh)
                    {
                        // P3 PR-C (soak #1 finding) — a D10 re-dial refreshes
                        // the DIAL TARGET of the current tier (Srflx→Srflx),
                        // so it is NOT a tier-selection event: counted, never
                        // compared (PR-A's compare here produced 50+/host/45 h
                        // of false "divergence"). Permanently execution-layer.
                        self.shadow(|s| s.stats.d10_redials += 1);
                        info!(peer = %np.node_id, old = ?inst_dst, new = %fresh, "overlay: srflx changed under a pending punch — re-dialing fresh mapping");
                        wg.remove_peer(&pk).await;
                        self.install_srflx_direct(wg, by_node, tun, ctx, np.node_id, &cfg, fresh)
                            .await;
                    } else if let Some(path::PathAction::Probe(target)) = monitor_action
                        && target != tier
                        && !wg.has_direct_probe(&pk)
                    {
                        // B2 (on) — voluntary demotion: the monitor found a
                        // sustained margin-sized score deficit against an
                        // eligible alternative. MBB-probe it — the incumbent
                        // keeps carrying traffic until the probe latches
                        // (`sweep_upgrade_probes` promotes tier-agnostically).
                        let probe_target = match target {
                            DirectTier::Lan => {
                                if let (Some(ctx), Some(cand)) = (direct_ctx, direct_dst) {
                                    lan_egress_socket_for(ctx, cand.egress, cand.dst)
                                        .await
                                        .map(|s| (s, cand.dst))
                                } else {
                                    None
                                }
                            }
                            DirectTier::Public => {
                                if let (Some(ctx), Some(dst)) = (direct_ctx, phase_a_dst) {
                                    ctx.public_sock.clone().map(|s| (s, dst))
                                } else {
                                    None
                                }
                            }
                            DirectTier::Srflx => {
                                if let (Some(ctx), Some(dst)) = (direct_ctx, srflx_dst) {
                                    ctx.srflx_sock(dst).map(|s| (s, dst))
                                } else {
                                    None
                                }
                            }
                            DirectTier::Relay => None,
                        };
                        if let Some((sock, dst)) = probe_target {
                            record("install_peers:demote", path::PathAction::Probe(target));
                            info!(
                                peer = %np.node_id, from = ?tier, to = ?target,
                                "overlay pathmon[demote]: sustained score deficit — probing better tier (incumbent held until latch)"
                            );
                            self.start_upgrade_probe(
                                wg,
                                upgrade_probes,
                                np.node_id,
                                &cfg,
                                sock,
                                dst,
                                target,
                                now,
                            )
                            .await;
                        } else {
                            record("install_peers:keep_direct", path::PathAction::Keep);
                        }
                    } else {
                        // B2 shadow — count the would-be demotion without
                        // acting (its own by_class lane + rate-limited log).
                        // The Relay class stays advisory even in `on` mode
                        // (decide returns it, but execution is deferred —
                        // the death path owns actual direct→relay moves).
                        if let path::Incumbent::Direct(cur) = incumbent {
                            self.shadow(|s| {
                                let advisory_relay =
                                    matches!(monitor_action, Some(path::PathAction::Relay));
                                if (s.demote == path::DemoteMode::Shadow || advisory_relay)
                                    && let Some(would) =
                                        s.mon.demote_candidate(&np.node_id, cur, avail, now)
                                {
                                    s.note_shadow_demote(&np.node_id, would, now);
                                }
                            });
                        }
                        // B3 — mid-tier upward probing: a HEALTHY established
                        // srflx/public incumbent probes an eligible HIGHER
                        // tier at most once per 120 s (the monitor books the
                        // spacing at candidate time). Same MBB execution as
                        // the demote branch above; mutually exclusive with it
                        // by construction (a demote Probe took the branch
                        // above; here decide said Keep).
                        let upward_target: Option<DirectTier> = if wg.has_direct_probe(&pk) {
                            None
                        } else {
                            self.shadow(|s| {
                                if !s.upward {
                                    return None;
                                }
                                let path::Incumbent::Direct(cur) = incumbent else {
                                    return None;
                                };
                                s.mon.upward_candidate(&np.node_id, cur, avail, now)
                            })
                            .flatten()
                        };
                        if let Some(target) = upward_target {
                            let probe_target = match target {
                                DirectTier::Lan => {
                                    if let (Some(ctx), Some(cand)) = (direct_ctx, direct_dst) {
                                        lan_egress_socket_for(ctx, cand.egress, cand.dst)
                                            .await
                                            .map(|s| (s, cand.dst))
                                    } else {
                                        None
                                    }
                                }
                                DirectTier::Public => {
                                    if let (Some(ctx), Some(dst)) = (direct_ctx, phase_a_dst) {
                                        ctx.public_sock.clone().map(|s| (s, dst))
                                    } else {
                                        None
                                    }
                                }
                                DirectTier::Srflx => {
                                    if let (Some(ctx), Some(dst)) = (direct_ctx, srflx_dst) {
                                        ctx.srflx_sock(dst).map(|s| (s, dst))
                                    } else {
                                        None
                                    }
                                }
                                DirectTier::Relay => None,
                            };
                            if let Some((sock, dst)) = probe_target {
                                self.shadow(|s| {
                                    let c =
                                        s.stats.by_class.entry("midtier_upward").or_insert((0, 0));
                                    c.0 += 1;
                                });
                                info!(
                                    peer = %np.node_id, from = ?tier, to = ?target,
                                    "overlay pathmon[upward]: higher tier eligible — probing (incumbent held until latch)"
                                );
                                self.start_upgrade_probe(
                                    wg,
                                    upgrade_probes,
                                    np.node_id,
                                    &cfg,
                                    sock,
                                    dst,
                                    target,
                                    now,
                                )
                                .await;
                                continue; // counted as midtier_upward, not keep
                            }
                        }
                        // P3 PR-A (F14) — the already-direct fall-through IS a
                        // decision (keep the incumbent); record it so the
                        // shadow compare covers this arm too.
                        record("install_peers:keep_direct", path::PathAction::Keep);
                    }
                    continue; // already direct (LAN / public / srflx)
                }
                Some((false, pk, _, _)) => {
                    if wg.peer_is_dormant(&pk) == Some(true) {
                        record("install_peers:upgrade", path::PathAction::Keep);
                        continue;
                    }
                    // Installed on RELAY — upgrade to the best available direct
                    // tier now that an endpoint has appeared: LAN > public-NIC >
                    // srflx punch.
                    //
                    // rc.208 make-before-break: when enabled, install the
                    // candidate direct carrier as a SHADOW PROBE (keyed by the
                    // same pubkey; its own `Tunn` in `WgDevice::probes`) while the
                    // working relay keeps routing. `sweep_upgrade_probes` cuts
                    // over only once the probe's handshake latches (proof the path
                    // works both ways), and drops it — leaving the relay
                    // untouched — if it never does. This kills the ~15-38 s
                    // per-upgrade freeze the destructive path below caused on a
                    // peer that can only relay (same-NAT AP-isolation / no
                    // hairpin). Skip if a probe for this peer is already in flight.
                    if make_before_break {
                        // Resolve the best available direct tier's (socket, dst):
                        // LAN > public-NIC > srflx punch — same precedence as the
                        // destructive path. Skip if a probe is already in flight.
                        let probe_target = if wg.has_direct_probe(&pk) {
                            None
                        } else if let (Some(ctx), Some(cand)) = (direct_ctx, direct_dst) {
                            // LAN tier — bind-by-route egress selection (Phase 1) + FR-139 wildcard egress.
                            lan_egress_socket_for(ctx, cand.egress, cand.dst)
                                .await
                                .map(|s| (s, cand.dst, DirectTier::Lan))
                        } else if let (Some(ctx), Some(dst)) = (direct_ctx, phase_a_dst) {
                            ctx.public_sock
                                .clone()
                                .map(|s| (s, dst, DirectTier::Public))
                        } else if let (Some(ctx), Some(dst)) = (direct_ctx, srflx_dst) {
                            ctx.srflx_sock(dst).map(|s| (s, dst, DirectTier::Srflx))
                        } else {
                            None
                        };
                        if let Some((sock, dst, tier)) = probe_target {
                            record("install_peers:upgrade", path::PathAction::Probe(tier));
                            self.start_upgrade_probe(
                                wg,
                                upgrade_probes,
                                np.node_id,
                                &cfg,
                                sock,
                                dst,
                                tier,
                                now,
                            )
                            .await;
                        } else {
                            // P3 PR-A — no probe target (all tiers cooling /
                            // unavailable, or one already in flight) = keep
                            // the relay; record the decision.
                            record("install_peers:upgrade", path::PathAction::Keep);
                            // …but "keep the relay" must not mean "keep the
                            // WRONG relay tier": a DERP carrier built while the
                            // pair looked both-UDP-blocked is re-graded here
                            // once srflx says otherwise.
                            self.maybe_regrade_derp(
                                np.node_id,
                                &cfg,
                                &pk,
                                wg,
                                by_node,
                                tun,
                                relay,
                                relay_bq,
                                upgrade_probes,
                                now,
                            )
                            .await;
                        }
                        continue;
                    }
                    // Pre-rc.208 destructive upgrade (break-before-make): tears the
                    // relay down first, then handshakes over the (unproven) direct
                    // path. Kept as the default until make-before-break is
                    // field-proven per-host.
                    if let (Some(ctx), Some(cand)) = (direct_ctx, direct_dst) {
                        let dst = cand.dst;
                        record(
                            "install_peers:upgrade",
                            path::PathAction::Install(DirectTier::Lan),
                        );
                        info!(peer = %np.node_id, %dst, "overlay: upgrading relay peer to direct LAN carrier");
                        wg.remove_peer(&pk).await;
                        if let Some(r) = relay.as_mut() {
                            r.forget(&np.node_id);
                        }
                        // rc.211 — a direct carrier supersedes any relay build
                        // still in flight for this peer; drop it on arrival.
                        relay_bq.invalidate(&np.node_id);
                        self.install_direct(wg, by_node, tun, ctx, np.node_id, &cfg, cand)
                            .await;
                    } else if let (Some(ctx), Some(dst)) = (direct_ctx, phase_a_dst) {
                        record(
                            "install_peers:upgrade",
                            path::PathAction::Install(DirectTier::Public),
                        );
                        info!(peer = %np.node_id, %dst, "overlay: upgrading relay peer to direct-to-public carrier");
                        wg.remove_peer(&pk).await;
                        if let Some(r) = relay.as_mut() {
                            r.forget(&np.node_id);
                        }
                        // rc.211 — a direct carrier supersedes any relay build
                        // still in flight for this peer; drop it on arrival.
                        relay_bq.invalidate(&np.node_id);
                        self.install_public_direct(wg, by_node, tun, ctx, np.node_id, &cfg, dst)
                            .await;
                    } else if let (Some(ctx), Some(dst)) = (direct_ctx, srflx_dst) {
                        record(
                            "install_peers:upgrade",
                            path::PathAction::Install(DirectTier::Srflx),
                        );
                        info!(peer = %np.node_id, %dst, "overlay: upgrading relay peer to srflx hole-punch carrier");
                        wg.remove_peer(&pk).await;
                        if let Some(r) = relay.as_mut() {
                            r.forget(&np.node_id);
                        }
                        // rc.211 — a direct carrier supersedes any relay build
                        // still in flight for this peer; drop it on arrival.
                        relay_bq.invalidate(&np.node_id);
                        self.install_srflx_direct(wg, by_node, tun, ctx, np.node_id, &cfg, dst)
                            .await;
                    } else {
                        // P3 PR-A — nothing dialable: the relay stays. Same as
                        // the make-before-break arm above — the relay staying
                        // still leaves the DERP-vs-TURN question to re-ask.
                        record("install_peers:upgrade", path::PathAction::Keep);
                        self.maybe_regrade_derp(
                            np.node_id,
                            &cfg,
                            &pk,
                            wg,
                            by_node,
                            tun,
                            relay,
                            relay_bq,
                            upgrade_probes,
                            now,
                        )
                        .await;
                    }
                    continue;
                }
                None => {}
            }

            match &self.mode {
                CarrierMode::Direct(links) => {
                    if cfg.backbone_only {
                        continue;
                    }
                    let Some(carrier) = links.build_carrier(&cfg).await else {
                        debug!(peer = %np.node_id, "overlay: no carrier built; retry next netmap");
                        continue;
                    };
                    self.install_ready(
                        wg,
                        by_node,
                        tun,
                        ReadyLink {
                            node_id: np.node_id,
                            public_key: cfg.public_key,
                            overlay_ip: cfg.overlay_ip,
                            carrier,
                            relay_parts: None,
                            extra_permission_targets: Vec::new(),
                            supports_quic: cfg.supports_quic,
                            single_relay: None,
                            relay_kind: RelayKind::Turn,
                            subnets: cfg.subnets.clone(),
                        },
                        relay_bq,
                    )
                    .await;
                }
                CarrierMode::Relay => {
                    // Phase A2 (overlay v3) — DERP floor at birth, BEFORE any
                    // direct-tier pick: a fresh pair with nothing installed
                    // gets the derp carrier IMMEDIATELY (both ends
                    // floor-capable, mux alive), the better-tier coordination
                    // fires in the SAME pass, and the direct tiers arrive as
                    // MBB upgrade probes OVER the floor on the next walks
                    // (the relay-installed arm never inspects relay_kind).
                    // Placement is load-bearing: the fresh walk short-circuits
                    // at the first dialable direct tier — field 2026-08-17,
                    // rc.398: corplap's dead srflx punch looped 12 s deadlines
                    // forever, the relay arm was never reached, and the pair
                    // sat carrier-less. The floor must come FIRST so a wrong
                    // direct guess costs an upgrade-probe, never the carrier.
                    // A withheld floor (mux down / peer not capable) falls
                    // through to the whole ladder unchanged; DERP-strategy
                    // pairs skip the redundant TURN request.
                    // rc.412 (#24) — the gate is `is_derping`, NOT
                    // `is_tracking`. This walk only sees peers with NO
                    // installed carrier, and "carrier-less while a better
                    // tier coordinates" is the exact state the floor exists
                    // to cover — the block itself fires `coord.request(...)`
                    // right below, so floor-plus-in-flight-request is the
                    // designed combination, not a conflict. Gating on
                    // `is_tracking` instead starved the pairs that need it
                    // most: `request` for a `SingleRelay(false)` dialer just
                    // inserts into `dialing` and returns — no allocation, no
                    // wire message, nothing that can time out — so a peer
                    // whose anchor never advertises `R` stayed tracked, and
                    // therefore floor-less, forever (winhost-a's secondary org
                    // under corp VPN, 2026-08-19: four peers blocked from the
                    // moment the VPN killed their direct carriers, while the
                    // one peer on a Derp strategy stayed healthy). A DERPING
                    // peer is still excluded — its link is the same carrier
                    // over the same mux, arriving via `maybe_complete`.
                    // rc.414 (#25) — REPAIR stale floor bookkeeping instead of
                    // obeying it. `floored` asserts "the birth floor IS this
                    // peer's installed carrier", and this block is reached
                    // ONLY when nothing is installed (the `match installed`
                    // above `continue`s for every installed shape). So a
                    // `floored` entry seen HERE is stale by construction —
                    // whatever dropped the carrier failed to clear it (an
                    // `install_ready` that did not take, a teardown path that
                    // bypassed `forget`/`clear_floor`, …). Treating it as
                    // authoritative is what stranded peers permanently:
                    // rc.413's field probe on winhost-a found peers `blocked`
                    // with ZERO "floor WITHHELD" lines and 111 successful
                    // floor installs, i.e. `build_floor` was never even
                    // CALLED for them — they were skipped by this gate.
                    // Clearing lets the floor rebuild, and a rebuild that
                    // keeps failing simply retries next walk instead of
                    // giving up for the process's life.
                    if let Some(coord) = relay.as_mut()
                        && coord.clear_floor(&np.node_id)
                    {
                        warn!(
                            peer = %np.node_id,
                            "overlay relay: repaired STALE floor bookkeeping — the peer was \
                             marked floored with no installed carrier, which blocked its \
                             floor from ever rebuilding; rebuilding now"
                        );
                    }
                    if let Some(coord) = relay.as_mut()
                        && coord.clear_stale_bound_org_session(&np.node_id)
                    {
                        warn!(
                            peer = %np.node_id,
                            "overlay relay: repaired STALE bound org-relay session — the peer \
                             had no installed carrier while holding a bound org conn, which \
                             blocked re-coordination; dropping stale session now"
                        );
                    }
                    // rc.415 (#25) — an in-flight TURN grant no longer blocks
                    // the floor. This was the LAST gate standing between a
                    // carrier-less peer and its floor, and the field convicted
                    // it directly: rc.414 on winhost-a + winhost-b logged
                    // `repairs=0` (so stale bookkeeping was NOT the cause) and
                    // every single withhold line read "a TURN grant is already
                    // in flight for it".
                    //
                    // Under a corp VPN that grant CHURNS — UDP allocations to
                    // the relay band time out and retry for tens of seconds at
                    // a time (winhost-a: repeated "pinned UDP TURN allocate timed
                    // out" against :3478 AND :443 before TLS:443 finally took)
                    // — so `in_flight` is occupied on essentially every walk
                    // and the peer waits out the entire churn with NO carrier.
                    // That is precisely the outage the floor exists to prevent,
                    // and precisely the pairs that need it most.
                    //
                    // Safe by the same argument as the tracking gate: this walk
                    // only ever sees carrier-less peers, and the block already
                    // fires `coord.request(...)` right below, so floor-plus-
                    // in-flight-grant is the DESIGNED combination. When the
                    // grant lands, `install_ready` replaces the floor
                    // MBB-style and the TURN link clears the floor bookkeeping.
                    // rc.416 (#25) — and NOT gated on `is_derping` either.
                    // That exclusion (rc.412) rested on "a derping peer's link
                    // is the same carrier over the same mux, arriving via
                    // `maybe_complete`, so flooring it is pure duplication" —
                    // true ONLY if the coordination actually completes. It has
                    // the identical flaw as the `is_tracking` gate it replaced:
                    // `derping` has NO timeout. `request` for a Derp strategy
                    // just does `derping.insert(...)` and returns, and the
                    // entry is cleared only by `maybe_complete`/`forget`. When
                    // the trickle that would drive `maybe_complete` never
                    // arrives, the peer starves — field: winhost-a → devbox sat
                    // blocked for 70+ min on rc.415 while this very branch
                    // logged "coordinating a DERP link of its own" every 5 min.
                    //
                    // Since the floor IS that DERP link, building it directly
                    // is not duplication — it is the same carrier, delivered
                    // now instead of never. `build_floor` clears the `derping`
                    // entry it satisfies.
                    if let Some(coord) = relay.as_mut()
                        && let Some(link) = coord.build_floor(np.node_id, &cfg)
                    {
                        let t0 = Instant::now();
                        self.install_ready(wg, by_node, tun, link, relay_bq).await;
                        warn_if_slow("install_ready(floor)", t0);
                        if !coord.strategy_is_derp(&np.node_id, &cfg) {
                            coord.request(np.node_id, cfg.clone()).await;
                        }
                        // Birth probe — the `continue` below skips the fresh
                        // path's LAN probe-first, which left a LAN pair on the
                        // floor until the next re-upgrade walk (~30 s, F0).
                        // Probe off the floor now: make-before-break, so a
                        // dead LAN candidate costs only the probe deadline. A
                        // server DERP pin still wins, as it does on the walk.
                        if make_before_break
                            && crate::overlay::direct::birth_lan_probe_enabled()
                            && wg.peer_is_dormant(&cfg.public_key) != Some(true)
                            && !wg.has_direct_probe(&cfg.public_key)
                            && !self
                                .shadow(|s| s.mon.forced_derp_active(&np.node_id, now))
                                .unwrap_or(false)
                            && let (Some(ctx), Some(cand)) = (direct_ctx, direct_dst)
                            && let Some(sock) =
                                lan_egress_socket_for(ctx, cand.egress, cand.dst).await
                        {
                            record(
                                "install_peers:birth",
                                path::PathAction::Probe(DirectTier::Lan),
                            );
                            self.start_upgrade_probe(
                                wg,
                                upgrade_probes,
                                np.node_id,
                                &cfg,
                                sock,
                                cand.dst,
                                DirectTier::Lan,
                                now,
                            )
                            .await;
                        }
                        continue;
                    }
                    // rc.416 (#25) — reaching here means `build_floor` itself
                    // refused, and it reports its own reason (rc.413). Both
                    // pre-gates are gone now: the in-flight TURN grant
                    // (rc.415) and the derping exclusion (rc.416), each
                    // convicted in the field by the line it was made to emit.
                    // P9 — fresh-install LAN is PROBE-FIRST under make-before-
                    // break: a same-/24 match is only a HINT the peer is on
                    // this LAN. Two sites on a vendor-default subnet
                    // (192.168.68.0/24 Deco, 192.168.1.0/24 …) false-match, and
                    // the "same subnet" dial is then dead air — field
                    // 2026-07-28: corp peers advertised another city's
                    // 192.168.68.x and every fresh install burned the 12 s LAN
                    // deadline with NO carrier, repeatedly. So: shadow-probe
                    // the LAN candidate and keep walking the fallback chain
                    // (public → srflx → relay) for the working carrier in the
                    // SAME pass; `sweep_upgrade_probes` cuts over the moment
                    // the probe latches (ms on a genuine LAN) and books CC1 if
                    // it never does. The destructive install remains when
                    // nothing else is dialable (airgapped pure-LAN mesh — a
                    // wrong guess costs nothing there) and when MBB is
                    // env-disabled.
                    let defer_on_demand = wg.on_demand_config().enabled
                        && wg.on_demand_config().defer_initial_handshake;
                    let lan_probe_first = make_before_break
                        && !defer_on_demand
                        && direct_dst.is_some()
                        && (phase_a_dst.is_some()
                            || srflx_dst.is_some()
                            || (relay.is_some() && relay_available));
                    let mut lan_probing = false;
                    if lan_probe_first {
                        if wg.has_direct_probe(&cfg.public_key) {
                            // In flight from an earlier pass — walk the
                            // fallback chain quietly (the monitor holds Keep
                            // while a probe runs; no compare on this pass).
                            lan_probing = true;
                        } else if let (Some(ctx), Some(cand)) = (direct_ctx, direct_dst)
                            && let Some(sock) =
                                lan_egress_socket_for(ctx, cand.egress, cand.dst).await
                        {
                            record(
                                "install_peers:fresh",
                                path::PathAction::Probe(DirectTier::Lan),
                            );
                            self.start_upgrade_probe(
                                wg,
                                upgrade_probes,
                                np.node_id,
                                &cfg,
                                sock,
                                cand.dst,
                                DirectTier::Lan,
                                now,
                            )
                            .await;
                            lan_probing = true;
                        }
                    }
                    if !lan_probing && let (Some(ctx), Some(cand)) = (direct_ctx, direct_dst) {
                        record(
                            "install_peers:fresh",
                            path::PathAction::Install(DirectTier::Lan),
                        );
                        // Same-subnet → LAN direct, skip the relay. Forget any
                        // pending relay request so a late grant can't later
                        // clobber the direct carrier.
                        if let Some(r) = relay.as_mut() {
                            r.forget(&np.node_id);
                        }
                        // rc.211 — a direct carrier supersedes any relay build
                        // still in flight for this peer; drop it on arrival.
                        relay_bq.invalidate(&np.node_id);
                        self.install_direct(wg, by_node, tun, ctx, np.node_id, &cfg, cand)
                            .await;
                    } else if let (Some(ctx), Some(dst)) = (direct_ctx, phase_a_dst) {
                        if !lan_probing {
                            record(
                                "install_peers:fresh",
                                path::PathAction::Install(DirectTier::Public),
                            );
                        }
                        // Phase A — peer's NIC is public: dial it directly, skip
                        // the relay. Same forget-the-pending-relay guard.
                        if let Some(r) = relay.as_mut() {
                            r.forget(&np.node_id);
                        }
                        // rc.211 — a direct carrier supersedes any relay build
                        // still in flight for this peer; drop it on arrival.
                        relay_bq.invalidate(&np.node_id);
                        self.install_public_direct(wg, by_node, tun, ctx, np.node_id, &cfg, dst)
                            .await;
                    } else if let (Some(ctx), Some(dst)) = (direct_ctx, srflx_dst) {
                        if !lan_probing {
                            record(
                                "install_peers:fresh",
                                path::PathAction::Install(DirectTier::Srflx),
                            );
                        }
                        // Phase C — both NAT'd: hole-punch the peer's srflx from
                        // the punch socket, skip the relay.
                        if let Some(r) = relay.as_mut() {
                            r.forget(&np.node_id);
                        }
                        // rc.211 — a direct carrier supersedes any relay build
                        // still in flight for this peer; drop it on arrival.
                        relay_bq.invalidate(&np.node_id);
                        self.install_srflx_direct(wg, by_node, tun, ctx, np.node_id, &cfg, dst)
                            .await;
                    } else if let Some(coord) = relay.as_mut() {
                        // P3 PR-A — every sub-case below (mid-build, complete,
                        // request, tracking) is the same decision: the relay
                        // tier carries this peer.
                        if !lan_probing {
                            record("install_peers:fresh", path::PathAction::Relay);
                        }
                        // rc.211 — a carrier for this peer is mid-BUILD off-loop:
                        // post-`try_build` the coordinator no longer tracks it, so
                        // without this guard `!is_tracking` would re-`request` a
                        // DUPLICATE coordination during the 8 s QUIC window.
                        if relay_bq.in_flight.contains_key(&np.node_id) {
                            continue;
                        }
                        if let Some(link) = coord.maybe_complete(np.node_id, &cfg) {
                            let t0 = Instant::now();
                            self.install_ready(wg, by_node, tun, link, relay_bq).await;
                            warn_if_slow("install_ready(maybe_complete)", t0);
                        } else if !coord.is_tracking(&np.node_id) {
                            // Prefer dedicated ORG-only fallback for confirmed
                            // ORG-capable `backbone_only` peers; otherwise use
                            // the standard symmetric pair_key coordination path.
                            coord
                                .request_for_peer(
                                    np.node_id,
                                    cfg,
                                    np.supports_org_relay,
                                    Instant::now(),
                                )
                                .await;
                        }
                    }
                }
            }
        }
    }

    /// rc.208 make-before-break — start a shadow direct-carrier PROBE for a peer
    /// currently on relay: register the demux + hand the candidate carrier to
    /// [`WgDevice::start_direct_probe`] (its own `Tunn`, NOT in the routing map),
    /// and record the [`UpgradeProbe`] metadata the promote/expire sweep reads.
    /// Does NOT touch `by_node` or the relay allocation — routing stays on relay
    /// until [`Self::sweep_upgrade_probes`] promotes this on a latched handshake.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn start_upgrade_probe(
        &self,
        wg: &mut WgDevice,
        upgrade_probes: &mut HashMap<ObjectId, UpgradeProbe>,
        node_id: ObjectId,
        cfg: &PeerConfig,
        sock: Arc<UdpSocket>,
        dst: std::net::SocketAddr,
        tier: DirectTier,
        now: Instant,
    ) {
        // P3 PR-A — mirror the probe start (per-peer serialization + the
        // global cap + the F2 LAN attempt marker live in the monitor).
        self.shadow(|s| s.mon.on_probe_started(&node_id, tier, now));
        wg.ensure_direct_demux(sock.clone());
        // Outbound upgrade: WE dial the peer, so initiate the handshake.
        // rc.276 diagnostics — capture before `sock` moves into the device.
        let probe_local = sock.local_addr().ok();
        wg.start_direct_probe(sock, cfg.public_key, cfg.overlay_ip, dst, true)
            .await;
        upgrade_probes.insert(
            node_id,
            UpgradeProbe {
                pubkey: cfg.public_key,
                overlay_ip: cfg.overlay_ip,
                dst,
                tier,
                since: now,
                initiated: true,
                local: probe_local,
            },
        );
        info!(
            peer = %node_id, overlay_ip = %cfg.overlay_ip, %dst, ?tier,
            "overlay: make-before-break — probing direct upgrade (relay held; cuts over only if the probe handshakes)"
        );
    }

    /// rc.208 make-before-break — drive in-flight upgrade probes each fallback
    /// tick. For each probe: PROMOTE it (swap the direct carrier in, drop the
    /// relay, retag `by_node` as direct, clear the tier's strikes) the moment its
    /// handshake latches; or, past the tier's [`DirectTier::handshake_deadline`],
    /// DROP it (keep the relay, book a tier failure — CC1, like the health
    /// sweep's fallback). The active carrier never stalls either way. No-op when
    /// no probes are in flight.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn sweep_upgrade_probes(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        relay: &mut Option<RelayCoordinator>,
        tun: &Arc<dyn TunIo>,
        upgrade_probes: &mut HashMap<ObjectId, UpgradeProbe>,
        relay_bq: &mut RelayBuildQueue,
    ) {
        if upgrade_probes.is_empty() {
            return;
        }
        let now = Instant::now();
        // P3 PR-A — same env read the legacy escalation table uses.
        let mbb = crate::overlay::direct::make_before_break_enabled();
        let mut settled: Vec<ObjectId> = Vec::new();
        for (nid, p) in upgrade_probes.iter() {
            if self
                .path_trial_managed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(nid)
            {
                continue;
            }
            // P2 — the promote/expire/wait decision is the pure
            // `lifecycle::probe_tick`; this loop executes the disposition.
            let verdict = probe_tick(
                wg.probe_handshake_done(&p.pubkey) == Some(true),
                now.duration_since(p.since),
                p.tier,
                p.initiated,
            );
            if verdict == ProbeVerdict::Promote {
                // P3 PR-B — read the probe's REAL latch latency (recv-path
                // `handshake_at` stamp minus the probe start) BEFORE the
                // promote moves the probe out of the probes map.
                let latency_ms = wg
                    .probe_handshake_latency_ms(&p.pubkey, p.since)
                    .map(|ms| ms as f64);
                // Bidirectional direct proven → cut over. `promote_direct_probe`
                // drops the old relay carrier; forget its coturn allocation and
                // retag `by_node` as the direct tier.
                let retained_kind = by_node.get(nid).and_then(|e| e.relay_kind);
                if wg
                    .promote_direct_probe_multipath(&p.pubkey, retained_kind)
                    .await
                {
                    // P3 PR-A — the latch is the tier's proof: Q credit +
                    // strike clear in the monitor (≡ the `*_fails.remove`
                    // below), and any recent monitor refusal of this tier
                    // grades as harmful.
                    self.shadow(|s| {
                        s.mon.on_probe_result(
                            nid,
                            p.tier,
                            path::ProbeOutcome::Latched { latency_ms },
                            mbb,
                            now,
                        );
                        s.establishment(nid, p.tier, now);
                    });
                    if !wg.retains_multipath_carrier(&p.pubkey)
                        && let Some(r) = relay.as_mut()
                    {
                        r.forget(nid);
                    }
                    // P9 — a fresh-install LAN probe can latch while the
                    // fallback relay build is still in flight; drop that build
                    // so its late completion can't clobber the direct carrier
                    // (same rc.211 rule as the destructive installs).
                    relay_bq.invalidate(nid);
                    let off_link = matches!(p.tier, DirectTier::Public | DirectTier::Srflx);
                    let lan_path_kind = (p.tier == DirectTier::Lan).then(|| {
                        self.planner(|pl| pl.kind_for(&p.pubkey, p.dst))
                            .unwrap_or_else(|| {
                                if p.dst.ip().is_loopback() {
                                    super::super::candidates::LanPathKind::Loopback
                                } else {
                                    super::super::candidates::LanPathKind::Subnet
                                }
                            })
                    });
                    by_node.insert(
                        *nid,
                        Installed {
                            initiated: p.initiated,
                            hs_done: true, // promote fires on the latched handshake
                            carrier_local: p.local,
                            carrier_dst: Some(p.dst),
                            public_direct_dst: off_link.then_some(p.dst),
                            lan_path_kind,
                            ..Installed::base(p.pubkey, p.overlay_ip, p.tier, now)
                        },
                    );
                    tun.add_peer_route(p.overlay_ip).await.ok();
                    // PR-E — the latch already cleared the tier's strikes in
                    // the monitor (`on_probe_result(Latched)`, fed above).
                    // `probe_ms` is how long THIS probe took to latch; paired
                    // with the `waited_ms` on each preceding failure it gives
                    // total time-to-converge without timestamp arithmetic —
                    // the metric any cadence tuning has to move.
                    info!(
                        peer = %nid, overlay_ip = %p.overlay_ip, tier = ?p.tier,
                        probe_ms = now.saturating_duration_since(p.since).as_millis() as u64,
                        "overlay: make-before-break — direct carrier promoted (relay held throughout; zero stall)"
                    );
                } else {
                    // P3 PR-A — probe slot vanished under us (abnormal): free
                    // the monitor's mirror without booking a verdict.
                    self.shadow(|s| s.mon.on_probe_aborted(nid));
                }
                settled.push(*nid);
            } else if verdict == ProbeVerdict::Expire {
                // Probe never latched within the deadline → direct unreachable.
                // Drop it, KEEP the relay, book the failure on the tier (CC1 —
                // mirrors `sweep_carrier_health`'s direct→relay bookkeeping so a
                // repeatedly-failing tier still escalates to its sticky deny and
                // stops re-probing).
                //
                // P3 PR-A — the expiry books the monitor's strike + penalty (≡
                // the cooldown insert below); F1: NO quality event (the
                // penalty already encodes the failure). Tripwire: the tier
                // must be ineligible immediately after.
                self.shadow(|s| {
                    s.mon
                        .on_probe_result(nid, p.tier, path::ProbeOutcome::Expired, mbb, now);
                    s.assert_ineligible(nid, p.tier, now);
                });
                // Read the probe's counters BEFORE dropping it: this is the
                // only moment the answer exists.
                //
                // `saw_inbound` splits a failure into the two cases that imply
                // DIFFERENT fixes, which the bare "did not handshake" line
                // could not distinguish:
                //   false ⇒ nothing came back at all — the two ends' probe
                //           windows are not aligned (a cadence/phase problem);
                //   true  ⇒ the far end answered but no session latched — the
                //           handshake deadline is too tight for this path.
                // Field 2026-08-13: winhost-a took 4 attempts / ~4.7 min to
                // promote a 4 ms LAN path and the log could not say which.
                let saw_inbound = wg.probe_saw_inbound(&p.pubkey);
                let waited_ms = now.saturating_duration_since(p.since).as_millis() as u64;
                wg.drop_direct_probe(&p.pubkey).await;
                let tier_name = match p.tier {
                    DirectTier::Srflx => "srflx",
                    DirectTier::Public => "public",
                    _ => "LAN",
                };
                info!(
                    peer = %nid, tier = tier_name, dst = %p.dst, waited_ms, saw_inbound,
                    "overlay: make-before-break — direct probe did not handshake within deadline; kept relay (no stall)"
                );
                settled.push(*nid);
            }
        }
        for nid in settled {
            upgrade_probes.remove(&nid);
        }
    }

    /// rc.134 — install a peer over the SHARED direct-LAN socket (demuxed by
    /// source address, so any number of same-subnet peers coexist — no more
    /// "one direct peer" cap). Both ends initiate (bilateral hole-punch,
    /// rc.133). Adds the `/32` route + records it as `direct` in `by_node`.
    #[allow(clippy::too_many_arguments)]
    /// rc.134 — install a peer over the shared, interface-bound direct-LAN
    /// socket (source-demuxed, so any number of same-subnet peers coexist).
    /// The egress socket is chosen by [`lan_egress_socket`] (bind-by-route when
    /// enabled). Both ends initiate (bilateral hole-punch); records the `/32`
    /// route + `by_node` as `direct` / `Lan`.
    pub(super) async fn install_direct(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        tun: &Arc<dyn TunIo>,
        ctx: &DirectCtx,
        node_id: ObjectId,
        cfg: &PeerConfig,
        cand: super::super::candidates::LanCandidate,
    ) {
        let dst = cand.dst;
        // Use the socket bound to the interface that shares the peer's subnet
        // (rc.143) so send/receive stay on the right NIC past a full-tunnel VPN,
        // or the shared wildcard dialer for Mirrored WSL / loopback (FR-139).
        let Some(sock) = lan_egress_socket_for(ctx, cand.egress, dst).await else {
            warn!(peer = %node_id, egress = ?cand.egress, "overlay: no socket bound for the matching LAN egress; skipping direct");
            return;
        };
        // P3 PR-A — record the install (switch time + the F2 LAN marker).
        self.shadow(|s| {
            s.mon
                .on_installed(&node_id, DirectTier::Lan, Instant::now())
        });
        wg.ensure_direct_demux(sock.clone());
        wg.add_direct_peer(sock.clone(), cfg.public_key, cfg.overlay_ip, dst, true)
            .await;
        by_node.insert(
            node_id,
            Installed {
                initiated: true,
                carrier_local: sock.local_addr().ok(),
                carrier_dst: Some(dst),
                lan_path_kind: Some(cand.kind),
                ..Installed::base(
                    cfg.public_key,
                    cfg.overlay_ip,
                    DirectTier::Lan,
                    Instant::now(),
                )
            },
        );
        if let Err(e) = tun.add_peer_route(cfg.overlay_ip).await {
            debug!(peer = %node_id, %e, "overlay: /32 peer route not installed (ok on clean hosts)");
        }
        // Phase 1 — if this peer is an approved subnet router, route its CIDRs
        // to it (router allowed_ips + OS route).
        self.install_subnets(wg, tun, node_id, cfg.public_key, &cfg.subnets)
            .await;
        info!(peer = %node_id, overlay_ip = %cfg.overlay_ip, %dst, "overlay: direct LAN carrier (same subnet) — skipping relay");
    }

    /// Phase A — install a peer over the **direct-to-public** carrier: dial its
    /// public NIC endpoint over the shared `public_sock` (a `0.0.0.0` socket, so
    /// the OS picks the egress NIC per-destination), demuxed by source like any
    /// direct peer. Bilateral init (a direct carrier initiates on both ends,
    /// `install_ready` semantics — the peer either dials us back symmetrically
    /// or, if NAT'd, accepts our dial and replies over the mapping our INIT
    /// opened). Records `public_direct_dst` so the health sweep tiers it and the
    /// exit-node exemption pins its IP (never self-wedge).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn install_public_direct(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        tun: &Arc<dyn TunIo>,
        ctx: &DirectCtx,
        node_id: ObjectId,
        cfg: &PeerConfig,
        dst: std::net::SocketAddr,
    ) {
        let Some(sock) = ctx.public_sock.clone() else {
            warn!(peer = %node_id, "overlay: public-direct requested but no egress socket; skipping");
            return;
        };
        // P3 PR-A — record the install (switch time).
        self.shadow(|s| {
            s.mon
                .on_installed(&node_id, DirectTier::Public, Instant::now())
        });
        wg.ensure_direct_demux(sock.clone());
        // rc.276 diagnostics — capture before `sock` moves into the device.
        let carrier_local = sock.local_addr().ok();
        wg.add_direct_peer(sock, cfg.public_key, cfg.overlay_ip, dst, true)
            .await;
        by_node.insert(
            node_id,
            Installed {
                initiated: true,
                carrier_local,
                carrier_dst: Some(dst),
                public_direct_dst: Some(dst),
                ..Installed::base(
                    cfg.public_key,
                    cfg.overlay_ip,
                    DirectTier::Public,
                    Instant::now(),
                )
            },
        );
        if let Err(e) = tun.add_peer_route(cfg.overlay_ip).await {
            debug!(peer = %node_id, %e, "overlay: /32 peer route not installed (ok on clean hosts)");
        }
        self.install_subnets(wg, tun, node_id, cfg.public_key, &cfg.subnets)
            .await;
        info!(peer = %node_id, overlay_ip = %cfg.overlay_ip, %dst, "overlay: direct-to-public carrier (NAT-traversal Phase A) — skipping relay");
    }

    /// Phase C — install a peer over the **srflx hole-punch** carrier: dial its
    /// STUN-learned public mapping from the PUNCH socket (`ctx.punch`, the
    /// interface socket that owns our own first advertised srflx), so our
    /// outbound WG INITs ride the same NAT mapping we advertised — opening our
    /// NAT's filter toward the peer's srflx while the peer's bilateral INITs open
    /// theirs toward ours (the mutual hole-punch). This is the crux difference
    /// from [`install_public_direct`], which dials via the arbitrary-egress
    /// `public_sock`: a punch REQUIRES the mapping-owning socket. Records
    /// `public_direct_dst` (off-link ⇒ exit-node exemption) and `tier = Srflx`
    /// (its own cooldown + the tight handshake deadline). No punch socket (srflx
    /// off / none gathered) ⇒ skip, and the caller falls through to relay.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn install_srflx_direct(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        tun: &Arc<dyn TunIo>,
        ctx: &DirectCtx,
        node_id: ObjectId,
        cfg: &PeerConfig,
        dst: std::net::SocketAddr,
    ) {
        let Some(sock) = ctx.srflx_sock(dst) else {
            warn!(peer = %node_id, %dst, "overlay: srflx punch requested but no socket for its family; skipping");
            return;
        };
        // P3 PR-A — record the install (switch time).
        self.shadow(|s| {
            s.mon
                .on_installed(&node_id, DirectTier::Srflx, Instant::now())
        });
        wg.ensure_direct_demux(sock.clone());
        // rc.276 diagnostics — capture before `sock` moves into the device.
        let carrier_local = sock.local_addr().ok();
        wg.add_direct_peer(sock, cfg.public_key, cfg.overlay_ip, dst, true)
            .await;
        by_node.insert(
            node_id,
            Installed {
                initiated: true,
                carrier_local,
                carrier_dst: Some(dst),
                public_direct_dst: Some(dst),
                ..Installed::base(
                    cfg.public_key,
                    cfg.overlay_ip,
                    DirectTier::Srflx,
                    Instant::now(),
                )
            },
        );
        if let Err(e) = tun.add_peer_route(cfg.overlay_ip).await {
            debug!(peer = %node_id, %e, "overlay: /32 peer route not installed (ok on clean hosts)");
        }
        self.install_subnets(wg, tun, node_id, cfg.public_key, &cfg.subnets)
            .await;
        info!(peer = %node_id, overlay_ip = %cfg.overlay_ip, %dst, "overlay: srflx hole-punch carrier (NAT-traversal Phase C) — skipping relay");
    }
    /// Install a ready carrier as a WG peer, add its `/32` route, and record
    /// it (pubkey + IP) for later removal.
    pub(super) async fn install_ready(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        tun: &Arc<dyn TunIo>,
        link: ReadyLink,
        relay_bq: &mut RelayBuildQueue,
    ) {
        // P3 PR-A — a relay install is a switch too (production mode only:
        // the Direct/test carrier mode funnels loopback links through here,
        // which aren't relay-tier decisions).
        if matches!(self.mode, CarrierMode::Relay) {
            self.shadow(|s| {
                s.mon
                    .on_installed(&link.node_id, DirectTier::Relay, Instant::now())
            });
        }
        // Handshake direction. RELAY carriers use a deterministic single
        // initiator (the lexicographically smaller pubkey dials; both ends
        // compute it identically) — fine because the relay forwards both ways.
        //
        // rc.133 — DIRECT carriers need BOTH ends to initiate (bilateral
        // hole-punch). A direct WG init is an UNSOLICITED inbound UDP on the
        // responder's PHYSICAL interface, which default Windows Firewall drops
        // (field: two same-LAN hosts, direct carrier built but
        // HANDSHAKE(REKEY_TIMEOUT) forever). When both ends initiate, each
        // side's outbound init opens a stateful firewall hole for the other's
        // inbound, so the handshake completes. The relay path never hit this
        // because its ciphertext rides the agent's OWN outbound TURN
        // connection (already a stateful hole).
        // Optional QUIC-over-TURN upgrade of a relay carrier (opt-in, default
        // OFF via `overlay_quic_enabled`). QUIC's congestion control smooths the
        // relay's buffer-bloat latency spikes and its keepalive holds the TURN
        // permission fresh. On ANY handshake failure/timeout we fall back to the
        // already-built raw relay carrier, so the upgrade can only improve —
        // never break — the link.
        //
        // rc.199 — mutual coturn permission bootstrap for EVERY relay carrier
        // (raw, QUIC, or QUIC-fallback-to-raw). coturn only relays a peer's
        // datagrams to this allocation once it holds a *permission* for that
        // peer's relayed address, and a permission is opened by SENDING to it
        // (the webrtc-rs `turn` client lazily CreatePermission's the dst on the
        // first `send_to`). The relay carrier uses a single WG initiator (the
        // lexicographically-smaller pubkey), so without this the RESPONDER never
        // sends first → its allocation never opens a permission for the initiator
        // → coturn silently drops the WG handshake INIT → HANDSHAKE(REKEY_TIMEOUT)
        // forever. This is exactly why the cross-NAT relay never completed in the
        // field (P5 exit-node bring-up 2026-07-19: relay LINK ready + peer
        // installed, yet the handshake timed out for every peer); the DIRECT path
        // always worked precisely because it needs no coturn permission. Both
        // ends build a carrier and send this stray `\x00`, so BOTH permissions are
        // open before the handshake. `quic_relay` already does its own `\x00`
        // internally (wg.rs); this covers the raw + QUIC-fallback paths, which
        // previously shipped WITHOUT it (the wg.rs relay tests only passed because
        // they do the bootstrap by hand). The 1-byte datagram is below WG's
        // minimum message size, so boringtun ignores it.
        if let Some((conn, dst)) = &link.relay_parts {
            // W6 phase-2 — visible + measured (was `let _ =`): the send blocks
            // on CreatePermission, so its latency is the permission RTT and
            // its error means coturn drops this peer's inbound wholesale.
            let _ = crate::overlay::wg::assert_relay_permission(conn, *dst, "install").await;
        }
        // Phase D — a single-relay link FORCES the QUIC carrier, ignoring the
        // `OVERLAY_QUIC` opt-in: a raw `Carrier::Relay` discards the recv source
        // (wg.rs recv), so the anchor would reply to the dialer's ADVERTISED
        // srflx port — wrong under a symmetric NAT (per-destination mapping) —
        // and the handshake dies. Only quinn's server consumes the observed
        // path. Symmetric on both ends: any build that advertises
        // `supports_relay_single` carries this rule, so the pair can't split
        // QUIC/raw (see `ReadyLink::single_relay`).
        //
        // A DERP link (`relay_kind == Derp`) is explicitly EXCLUDED from QUIC:
        // it's raw WG over the pubkey-addressed WS relay, and the pubkey pinning
        // makes the raw recv-source discard correct. QUIC-over-DERP would be
        // QUIC-over-TCP (double-reliable, HOL-on-HOL) and is untested — v1 stays
        // raw (A2). The gate below is belt-and-suspenders: a DERP link already
        // sets `single_relay: None` + `supports_quic: false`, but the explicit
        // `Turn` check keeps a future field-add from silently upgrading it.
        let want_quic = link.relay_parts.is_some()
            && link.relay_kind == RelayKind::Turn
            && (link.single_relay.is_some() || (overlay_quic_enabled() && link.supports_quic));
        if want_quic {
            // rc.211 — the QUIC-over-TURN rendezvous (up to QUIC_BUILD_TIMEOUT
            // = 8 s) runs OFF-LOOP: awaiting it here head-of-line-blocked the
            // `tun.read_packet()` arm for its full duration — the field-proven
            // 1–2 s overlay RTT plateaus (S1 watchdog: five 8.06 s stalls named
            // `install_ready(quic-build)` in one 150 s run on a churny host).
            // The spawned build sends its result to the `built_rx` select! arm,
            // which commits via `install_built` (µs). `quic_relay` sends the
            // `\x00` permission bootstrap itself; on failure the builder sends
            // one for the raw fallback (mirrors the pre-split inline probe).
            //
            // QUIC role. For a SINGLE-RELAY link the ANCHOR must serve — its
            // allocation is the rendezvous, and only the server-on-the-
            // allocation replies to coturn's observed sources. With UDP-aware
            // anchor selection the anchor may hold the LARGER pubkey, so the
            // pubkey rule would invert the roles and deadlock (the anchor
            // would QUIC-connect toward the dialer's srflx, which that
            // socket's NAT filter drops). Both-allocate keeps the pubkey rule
            // (deterministic, both ends agree; either allocation can serve).
            let (conn, dst) = link.relay_parts.clone().unwrap();
            let am_server = match link.single_relay {
                Some(anchor) => anchor,
                None => self.keypair.public.to_bytes() < link.public_key,
            };
            let min_datagram = self.mtu as usize + WG_OVERHEAD;
            let epoch = relay_bq.stamp(link.node_id);
            let tx = relay_bq.tx.clone();
            // W6 phase 3 — RAW-FIRST (default): commit the already-built raw
            // carrier NOW and run the rendezvous in the background with the
            // 90 s window. Field 2026-08-15 (winhost-a on VPN): health-sweep
            // REBUILDS are not netmap-synchronized, so two independent 8 s
            // windows on ~60 s retry clocks overlapped ~11% of the time
            // (22/201 carrier-ups) — and the pair sat DARK for the whole
            // window on every dead-carrier rebuild. Raw-first removes the
            // dark window; the upgrade commits through the normal BuiltRelay
            // path, whose epoch guard drops it if a direct promotion (or any
            // newer build) landed meanwhile.
            let raw_first = super::super::direct::quic_async_enabled();
            let bg_link = link.clone();
            if raw_first {
                self.install_built(wg, by_node, tun, link, None).await;
            }
            tokio::spawn(async move {
                let link = bg_link;
                // W6 phase-2 — the ANCHOR permits EVERY distinct public srflx
                // IP the dialer advertises (permissions are IP-scoped): a
                // multi-homed dialer's raw dial socket picks its source by
                // route, and a permission for only the FIRST advertised IP
                // silently drops the whole dial at coturn. Off-loop by
                // construction (this spawn), so the permission RTTs cannot
                // stall the runtime.
                for t in &link.extra_permission_targets {
                    let _ = crate::overlay::wg::assert_relay_permission(&conn, *t, "anchor-extra")
                        .await;
                }
                let quic = if raw_first {
                    // The SERVER holds one continuous accept for the whole
                    // window; the CLIENT retries connect attempts inside it,
                    // so any single overlap suffices.
                    let deadline = tokio::time::Instant::now() + QUIC_UPGRADE_DEADLINE;
                    let mut last_err: Option<anyhow::Error> = None;
                    loop {
                        let window = if am_server {
                            deadline.saturating_duration_since(tokio::time::Instant::now())
                        } else {
                            QUIC_BUILD_TIMEOUT
                        };
                        if window.is_zero() {
                            break None;
                        }
                        match Carrier::quic_relay(
                            conn.clone(),
                            dst,
                            am_server,
                            min_datagram,
                            window,
                        )
                        .await
                        {
                            Ok(q) => {
                                info!(peer = %link.node_id, %dst, am_server,
                                      "overlay: QUIC-over-TURN carrier up (background upgrade)");
                                break Some(q);
                            }
                            Err(e) => last_err = Some(e),
                        }
                        if tokio::time::Instant::now() + QUIC_BUILD_TIMEOUT + QUIC_UPGRADE_RETRY_GAP
                            > deadline
                        {
                            break None;
                        }
                        tokio::time::sleep(QUIC_UPGRADE_RETRY_GAP).await;
                    }
                    .or_else(|| {
                        // Raw is ALREADY live — this is a missed upgrade, not
                        // a fallback: one line at the end of the window, with
                        // the last attempt's rendezvous diagnostics.
                        info!(peer = %link.node_id, single_relay = ?link.single_relay, am_server,
                              e = %last_err.map(|e| e.to_string()).unwrap_or_default(),
                              "overlay: QUIC upgrade did not rendezvous within the window — staying on raw relay");
                        None
                    })
                } else {
                    // Legacy (OVERLAY_QUIC_ASYNC=off): one blocking-window
                    // attempt, raw committed only afterwards.
                    match Carrier::quic_relay(
                        conn.clone(),
                        dst,
                        am_server,
                        min_datagram,
                        QUIC_BUILD_TIMEOUT,
                    )
                    .await
                    {
                        Ok(q) => {
                            info!(peer = %link.node_id, %dst, am_server, "overlay: QUIC-over-TURN carrier up");
                            Some(q)
                        }
                        Err(e) => {
                            // For a single-relay link the raw fallback only carries
                            // for cone-ish dialers (port-preserving mapping); a
                            // symmetric dialer stays dark until the health sweep
                            // re-coordinates.
                            warn!(peer = %link.node_id, %e, single_relay = ?link.single_relay, am_server,
                                  "overlay: QUIC carrier build failed; using raw relay");
                            // Permission bootstrap for the raw fallback (the QUIC
                            // attempt sent its own, but re-assert — it's 1 byte).
                            // W6 phase-2: measured — if THIS one succeeds after the
                            // build's failed, the failed permission explains rx=0.
                            let _ = crate::overlay::wg::assert_relay_permission(
                                &conn,
                                dst,
                                "raw-fallback",
                            )
                            .await;
                            None
                        }
                    }
                };
                // Raw-first: only a SUCCESSFUL upgrade needs a commit — the
                // raw carrier is already installed, and re-sending it would
                // re-install (re-handshake) the peer for nothing.
                if raw_first && quic.is_none() {
                    return;
                }
                // Receiver dropped ⇒ runtime exited; the build is moot.
                let _ = tx.send(BuiltRelay { epoch, link, quic }).await;
            });
            return;
        }
        self.install_built(wg, by_node, tun, link, None).await;
    }

    /// #27 — act on one unroutable inbound `/derp` frame: FOLLOW that peer onto
    /// DERP, because a peer only relays to us once it has demoted, so we are
    /// holding a carrier it has abandoned. Returns `true` when a carrier was
    /// actually installed (the caller then re-reconciles + republishes).
    ///
    /// Extracted from the select arm so the decision is testable: the arm is
    /// glue, and every gate below is a rule.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn demote_follow(
        &self,
        pk: [u8; 32],
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        relay: &mut Option<RelayCoordinator>,
        tun: &Arc<dyn TunIo>,
        current_peers: &HashMap<ObjectId, NetmapPeer>,
        relay_bq: &mut RelayBuildQueue,
        cooldown: &mut HashMap<ObjectId, Instant>,
    ) -> bool {
        // Resolve against the CURRENT netmap. An unknown pubkey is ignored
        // outright, so this can never act on a node we don't already carry —
        // the first and cheapest bound on the signal.
        let Some((nid, cfg)) = current_peers.iter().find_map(|(nid, np)| {
            peer_config_from_netmap(np)
                .filter(|c| c.public_key == pk)
                .map(|c| (*nid, c))
        }) else {
            debug!(
                "overlay relay: unroutable /derp frame from a pubkey not in our netmap — ignored"
            );
            return false;
        };
        // ORG has an explicit fresh active-floor protocol. A pk-only mux
        // notice cannot distinguish old ciphertext from current peer intent.
        if by_node
            .get(&nid)
            .is_some_and(|e| e.relay_kind == Some(RelayKind::Org))
        {
            return false;
        }
        // #34 — a carrier we JUST promoted is not evidence of disagreement.
        //
        // The peer has to complete its own probe → latch → cutover, which was
        // measured at 4.2-7.4 s on a healthy LAN. Until it does, it is still
        // sending over the relay, and those frames are exactly what this
        // handler reads as "the peer relays instead". Caught live 2026-08-26:
        //
        //   22:59:01  accepted inbound direct handshake as a PROBE
        //   22:59:06  direct carrier PROMOTED (relay held throughout)
        //   22:59:06  peer is relaying to us over /derp — following it (demote-follow)
        //
        // Promote and follow in the SAME SECOND, on a pair whose peer had just
        // INITIATED the direct handshake — i.e. a peer that demonstrably wanted
        // direct. Every such round also books a `relayed_instead` strike, and
        // #31 escalates the hold-down 3→6→12→15 min, so the pair ends up
        // pinned to a relay for a quarter of an hour by its own convergence.
        //
        // A promotion is therefore given a grace period: comfortably longer
        // than the observed latch, short enough that a peer which genuinely
        // stays on the relay is still followed within a sweep or two.
        if by_node
            .get(&nid)
            .is_some_and(|e| e.is_direct && e.since.elapsed() < PROMOTE_FOLLOW_GRACE)
        {
            debug!(
                peer = %nid,
                "overlay relay: /derp frame within the promote grace — the peer is still \
                 cutting over, not disagreeing"
            );
            return false;
        }
        // Already on DERP ⇒ nothing to follow. This is the ordinary shape of a
        // repeat notice: the peer keeps relaying until we converge, and frames
        // already in flight when we flipped still arrive.
        if by_node
            .get(&nid)
            .is_some_and(|e| e.relay_kind == Some(crate::overlay::relay_link::RelayKind::Derp))
        {
            return false;
        }
        let now = Instant::now();
        if cooldown.get(&nid).is_some_and(|&t| now < t) {
            return false;
        }
        let Some(coord) = relay.as_mut() else {
            return false;
        };
        cooldown.insert(nid, now + DERP_FOLLOW_COOLDOWN);
        let was = by_node.get(&nid).map(|e| e.tier);
        match coord.follow_peer_to_derp(nid, cfg) {
            Some(link) => {
                warn!(
                    peer = %nid, ?was,
                    "overlay relay: peer is relaying to us over /derp while we hold another carrier — following it onto DERP now (demote-follow)"
                );
                // #29 — and SUPPRESS the tier we are leaving. Otherwise
                // make-before-break re-promotes it the moment its probe
                // latches, the peer keeps relaying, and the two mechanisms flap
                // the pair on MBB's cadence (field 2026-08-25: every 60 s for
                // hours, from the minute #27 shipped). A latched probe proves
                // the path CARRIES; it says nothing about whether the peer
                // intends to use it, and the peer's own frames are the better
                // evidence. Decaying, so direct returns on its own.
                if let Some(t) = was.filter(|t| t.is_direct()) {
                    let mbb = crate::overlay::direct::make_before_break_enabled();
                    self.shadow(|s| s.mon.on_peer_relayed_instead(&nid, t, mbb, Instant::now()));
                }
                self.install_ready(wg, by_node, tun, link, relay_bq).await;
                true
            }
            None => {
                debug!(
                    peer = %nid,
                    "overlay relay: demote-follow declined (no mux / mux down / peer lacks derp) — the walk retries"
                );
                false
            }
        }
    }

    /// rc.211 — commit an already-BUILT relay/test carrier as a WG peer: the
    /// µs-fast install half of the old `install_ready` (`wg.add_peer` + `/32`
    /// route + subnets + bookkeeping). `quic: Some` = the off-loop QUIC build
    /// succeeded; `None` = raw carrier (no-QUIC link, or QUIC fallback).
    pub(super) async fn install_built(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        tun: &Arc<dyn TunIo>,
        link: ReadyLink,
        quic: Option<Arc<Carrier>>,
    ) {
        if link.relay_kind == RelayKind::Org && wg.org_recovery_held(&link.public_key) {
            return;
        }
        let (relay_local, relay_dst) = match &link.relay_parts {
            Some((conn, dst)) => (conn.local_addr().ok(), Some(*dst)),
            None => (None, None),
        };
        let quic_built = quic.as_ref().map(|_| ());
        let carrier = quic.unwrap_or_else(|| link.carrier.clone());
        if link.relay_kind == RelayKind::Org
            && by_node.get(&link.node_id).is_some_and(|e| {
                e.pubkey == link.public_key
                    && e.overlay_ip == link.overlay_ip
                    && e.relay_kind == Some(RelayKind::Derp)
            })
        {
            if wg
                .start_org_upgrade(link.public_key, link.overlay_ip, carrier)
                .await
            {
                let node_id = link.node_id;
                by_node
                    .get_mut(&node_id)
                    .expect("incumbent checked")
                    .org_upgrade = Some((link, Instant::now()));
            }
            return;
        }
        // Item 3 — a raw relay link (DERP, TURN) landing on a peer that still
        // holds a LIVE session — on its direct carrier (the demote-follow, a
        // server DERP pin) or on another relay (the floor giving way to a
        // TURN link, and the follow back when the peer stays on `/derp`):
        // move that session onto the link in place rather than replace it.
        // A far end that moved its own half needs no handshake; one that
        // replaced it (an older build) is re-synced by the initiating end's
        // fresh handshake, as before. Not an ORG session, whose upgrade and
        // follow are their own protocol (above), and not a QUIC stream.
        if quic_built.is_none()
            && by_node.get(&link.node_id).is_some_and(|e| {
                e.pubkey == link.public_key
                    && e.overlay_ip == link.overlay_ip
                    && e.relay_kind != Some(RelayKind::Org)
            })
            && self.rehome_onto_relay(wg, by_node, &link).await
        {
            self.reconcile_peer_subnets(wg, tun, link.node_id, link.public_key, &link.subnets)
                .await;
            info!(peer = %link.node_id, overlay_ip = %link.overlay_ip, kind = ?link.relay_kind,
                "overlay: peer's live session moved onto the relay link in place (no new handshake)");
            return;
        }
        let initiate = carrier.is_direct() || self.keypair.public.to_bytes() < link.public_key;
        let is_direct = carrier.is_direct();
        wg.add_peer(link.public_key, link.overlay_ip, carrier, initiate);
        wg.set_peer_relay_role(
            &link.public_key,
            link.relay_kind == RelayKind::Derp,
            link.relay_kind == RelayKind::Org,
        );
        by_node.insert(
            link.node_id,
            Installed {
                // rc.276 — every install_ready carrier is a flow WE built
                // (our allocation / dialer socket / DERP WS / loopback).
                initiated: true,
                carrier_local: relay_local,
                carrier_dst: relay_dst,
                relay_kind: (!is_direct).then_some(link.relay_kind),
                relay_local,
                relay_dst,
                // A relay carrier, or the loopback carrier used in Direct/test
                // mode. Test loopback carriers are direct → Lan (no off-link
                // handshake deadline); coturn carriers → Relay.
                ..Installed::base(
                    link.public_key,
                    link.overlay_ip,
                    if is_direct {
                        DirectTier::Lan
                    } else {
                        DirectTier::Relay
                    },
                    Instant::now(),
                )
            },
        );
        // Host `/32` so overlay traffic to this peer beats any colliding
        // less-specific route on the uplink (e.g. a carrier CGNAT /10).
        // Best-effort — clean hosts route fine via the connected /10.
        if let Err(e) = tun.add_peer_route(link.overlay_ip).await {
            debug!(peer = %link.node_id, %e, "overlay: /32 peer route not installed (ok on clean hosts)");
        }
        // Phase 1 / B5 — subnet-router peer: reconcile its approved CIDRs so
        // mid-build route withdrawals/additions and active split-default `/1`
        // routes are preserved cleanly.
        self.reconcile_peer_subnets(wg, tun, link.node_id, link.public_key, &link.subnets)
            .await;
        info!(peer = %link.node_id, overlay_ip = %link.overlay_ip, initiate, "overlay: peer installed");
    }

    pub(super) fn sweep_authenticated_derp_follow(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        relay: &mut Option<RelayCoordinator>,
        current_peers: &HashMap<ObjectId, NetmapPeer>,
    ) -> bool {
        let mut changed = false;
        for (nid, e) in by_node.iter_mut() {
            if e.relay_kind != Some(RelayKind::Org) {
                continue;
            }
            if !current_peers
                .get(nid)
                .and_then(peer_config_from_netmap)
                .is_some_and(|p| p.public_key == e.pubkey && p.overlay_ip == e.overlay_ip)
            {
                wg.cancel_derp_follow(&e.pubkey);
                continue;
            }
            if !wg.poll_derp_follow(&e.pubkey) {
                continue;
            }
            let (local, dst) = wg.peer_relay_addrs(&e.pubkey);
            let traffic = wg.peer_traffic(&e.pubkey).unwrap_or((0, 0));
            *e = Installed {
                hs_done: wg.peer_handshake_done(&e.pubkey) == Some(true),
                initiated: true,
                relay_kind: Some(RelayKind::Derp),
                last_traffic: traffic,
                relay_local: local,
                relay_dst: dst,
                carrier_local: local,
                carrier_dst: dst,
                org_recovery_until: wg.org_recovery_until(&e.pubkey),
                org_recovery_needs_query: true,
                ..Installed::base(e.pubkey, e.overlay_ip, DirectTier::Relay, Instant::now())
            };
            if let Some(r) = relay.as_mut() {
                r.org_bind_failed(nid);
            }
            info!(peer = %nid, "overlay relay: authenticated fresh active-DERP proof — restored retained floor");
            changed = true;
        }
        changed
    }

    /// Settle only an authorized candidate tied to the current key/IP and
    /// incumbent. A failed or revoked candidate never withdraws the floor.
    pub(super) fn sweep_org_upgrades(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        relay: &mut Option<RelayCoordinator>,
        current_peers: &HashMap<ObjectId, NetmapPeer>,
    ) -> bool {
        let mut changed = false;
        for (nid, e) in by_node.iter_mut() {
            let Some((link, since)) = e.org_upgrade.as_ref() else {
                continue;
            };
            let current = current_peers
                .get(nid)
                .and_then(peer_config_from_netmap)
                .is_some_and(|p| {
                    p.public_key == link.public_key && p.overlay_ip == link.overlay_ip
                });
            if !current
                || wg.org_recovery_held(&e.pubkey)
                || e.org_recovery_needs_query
                || since.elapsed() >= DirectTier::Relay.handshake_deadline()
            {
                wg.cancel_org_upgrade(&e.pubkey);
                e.org_upgrade = None;
                if let Some(r) = relay.as_mut() {
                    r.org_bind_failed(nid);
                }
                info!(peer = %nid, "overlay relay: ORG candidate did not settle; DERP retained");
                continue;
            }
            if !wg.promote_org_upgrade(&e.pubkey) {
                continue;
            }
            let (link, _) = e.org_upgrade.take().expect("candidate checked");
            let (local, dst) = link
                .relay_parts
                .as_ref()
                .map(|(c, d)| (c.local_addr().ok(), Some(*d)))
                .unwrap_or((None, None));
            *e = Installed {
                hs_done: true,
                initiated: true,
                relay_kind: Some(RelayKind::Org),
                relay_local: local,
                relay_dst: dst,
                carrier_local: local,
                carrier_dst: dst,
                ..Installed::base(
                    link.public_key,
                    link.overlay_ip,
                    DirectTier::Relay,
                    Instant::now(),
                )
            };
            info!(peer = %nid, "overlay relay: ORG carrier promoted after authenticated WG response (DERP receive retained)");
            changed = true;
        }
        changed
    }

    /// R3 — the socket half of a direct-plane rebuild: tear down everything
    /// referencing the old sockets, retire their demux slots (freeing the
    /// stable-port band — the ports only close when the LAST Arc drops, and
    /// carriers, the pump mirror, probes and the demux all hold clones),
    /// mint a fresh stun-events channel, bind the new plane, and register
    /// its demux loops. Returns the new keepalive event receiver.
    ///
    /// The caller owns the rest of the ordered sequence (join → gather →
    /// coordinator swap → keepalive respawn → `install_peers`) because those
    /// touch `run()`'s loop locals. The caller must ALSO abort the srflx
    /// keepalive BEFORE calling (it owns a punch-socket Arc by value).
    #[allow(clippy::too_many_arguments)]
    /// Steps 1-2 of the R3 rebuild, shared with the carrier-plane Teardown
    /// step (P1-d): every direct carrier and in-flight upgrade probe dies —
    /// their `Carrier`/pump/timer-task Arcs pin the old sockets, and the
    /// plane may only re-bind once every engine has released them.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn teardown_direct_carriers(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        upgrade_probes: &mut HashMap<ObjectId, UpgradeProbe>,
        relay: &mut Option<RelayCoordinator>,
        relay_bq: &mut RelayBuildQueue,
        alloc_q: &mut RelayAllocQueue,
        tun: &Arc<dyn TunIo>,
    ) {
        // 1. Direct carriers die first — the shared teardown also drops each
        //    peer's in-flight probe.
        let direct_nids: Vec<ObjectId> = by_node
            .iter()
            .filter(|(_, e)| e.is_direct)
            .map(|(n, _)| *n)
            .collect();
        for nid in direct_nids {
            self.remove_peer_state(
                nid,
                wg,
                by_node,
                tun,
                relay,
                relay_bq,
                Some(alloc_q),
                upgrade_probes,
                PeerRoute::Drop,
            )
            .await;
        }
        // 2. Probes on RELAY peers also ride the old sockets — drop them
        //    without a verdict (the plane vanished under them; that says
        //    nothing about the tier).
        let probe_nids: Vec<ObjectId> = upgrade_probes.keys().copied().collect();
        for nid in probe_nids {
            if let Some(p) = upgrade_probes.remove(&nid) {
                wg.drop_direct_probe(&p.pubkey).await;
                self.shadow(|s| s.mon.on_probe_aborted(&nid));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn rebuild_direct_plane_sockets(
        &self,
        wg: &mut WgDevice,
        by_node: &mut HashMap<ObjectId, Installed>,
        upgrade_probes: &mut HashMap<ObjectId, UpgradeProbe>,
        relay: &mut Option<RelayCoordinator>,
        relay_bq: &mut RelayBuildQueue,
        alloc_q: &mut RelayAllocQueue,
        tun: &Arc<dyn TunIo>,
        direct_ctx: &mut Option<DirectCtx>,
    ) -> Option<mpsc::Receiver<crate::transport::stun::StunInbound>> {
        // 1+2 — every direct carrier and in-flight probe dies first (their
        //    Arcs pin the old sockets).
        self.teardown_direct_carriers(wg, by_node, upgrade_probes, relay, relay_bq, alloc_q, tun)
            .await;
        // 3. Retire the old demux slots (aborts their recv loops) and drop
        //    the plane's own Arcs — with 1+2 done, the ports actually free.
        if let Some(old) = direct_ctx.take() {
            for (_ip, s) in &old.socks {
                if let Ok(a) = s.local_addr() {
                    wg.retire_direct_socket(a);
                }
            }
            if let Some(ps) = &old.public_sock
                && let Ok(a) = ps.local_addr()
            {
                wg.retire_direct_socket(a);
            }
            if let Some(s6) = &old.v6
                && let Ok(a) = s6.local_addr()
            {
                wg.retire_direct_socket(a);
            }
        }
        // 4. Fresh stun-events channel: the old receiver died with the
        //    keepalive task; retired loops keep the dead sender, and every
        //    loop registered below clones the new one.
        let stun_rx = wg.replace_stun_events();
        // 5. Bind the new plane (the stable-port binder tolerates the old
        //    binds' lingering close with its ~900 ms retry window) and wire
        //    its demux loops eagerly, exactly like startup.
        *direct_ctx = self.setup_direct().await;
        if let Some(ctx) = direct_ctx.as_ref()
            && (direct::public_direct_enabled() || direct::srflx_enabled())
        {
            for (_ip, s) in &ctx.socks {
                wg.ensure_direct_demux(s.clone());
            }
            if let Some(ps) = &ctx.public_sock {
                wg.ensure_direct_demux(ps.clone());
            }
            if let Some(s6) = &ctx.v6 {
                wg.ensure_direct_demux(s6.clone());
            }
        }
        // 6. Every direct-tier measurement was made through sockets that no
        //    longer exist — reset that evidence (relay evidence survives).
        self.shadow(|s| s.mon.on_local_rebuild());
        self.planner(|pl| pl.on_local_rebuild());
        Some(stun_rx)
    }

    /// R1 — one srflx gather + advertise pass, extracted VERBATIM from
    /// `run()`'s startup inline block so the direct-plane rebuild (R3) can
    /// re-run it mid-session; [`setup_direct`](Self::setup_direct) is the
    /// bind half of the same split. Behaviour is identical to the inline
    /// original: gate on `srflx_gather_active`, resolve a STUN server
    /// excluding our own IPs, gather within [`SRFLX_GATHER_BUDGET`], pick the
    /// FIRST pair as the punch socket, probe our NAT type on it, stamp
    /// `ctx.punch`/`ctx.my_nat`, publish `srflx_status`, and advertise via
    /// `ClientMsg::OverlaySrflx`.
    ///
    /// Ordering contracts (both load-bearing):
    /// * call AFTER the join for this plane — the server's (re-)join handler
    ///   CLEARS `srflx_endpoints`, so a gather advertised before the join is
    ///   erased by it;
    /// * call BEFORE the demux loops start reading these sockets — the STUN
    ///   replies ride the very sockets the overlay will use (the mapping has
    ///   to match), and a recv loop would steal them.
    pub(super) async fn gather_and_advertise_srflx(
        &mut self,
        direct_ctx: &mut Option<DirectCtx>,
        stun_urls: &[String],
    ) -> SrflxGather {
        let mut out = SrflxGather {
            stun_server: None,
            advertised: Vec::new(),
            my_nat: None,
        };
        // Multi-org v2 — plane mode: ONE gather + NAT probe for the whole
        // process (the plane's recv loops own the sockets, so per-runtime
        // raw-socket STUN would be stolen anyway). Each runtime still
        // advertises on ITS OWN control WS, after ITS OWN join — preserving
        // the server-side join-clears-srflx ordering contract per org.
        if let Some(plane) = self.carrier_plane.clone() {
            let shared = plane
                .ensure_srflx(stun_urls, &self.keypair.secret.to_bytes())
                .await;
            if let Some(ctx) = direct_ctx.as_mut() {
                ctx.punch = shared.punch.clone();
                ctx.my_nat = shared.my_nat.clone();
            }
            self.srflx_status = Some(crate::localapi::SrflxStatus {
                candidates: shared.candidates.clone(),
                stun_server: shared.stun_server.map(|s| s.to_string()),
                nat: shared.my_nat.clone(),
                via_public_dial: shared.via_public_dial,
                error: shared.error.clone(),
                portmap: shared.portmap.clone(),
            });
            if !shared.candidates.is_empty() {
                let _ = self
                    .outbound
                    .send(ClientMsg::OverlaySrflx {
                        candidates: shared.candidates.clone(),
                        nat: shared.my_nat.clone(),
                        udp_dialer_ok: Some(crate::overlay::dialer::udp_dialer_ok()),
                    })
                    .await;
            }
            out.stun_server = shared.stun_server;
            out.advertised = shared.candidates;
            out.my_nat = shared.my_nat;
            return out;
        }
        if !direct::srflx_gather_active() {
            return out;
        }
        let socks = direct_ctx
            .as_ref()
            .map(|c| c.socks.clone())
            .unwrap_or_default();
        // Our own interface IPs — excluded as STUN targets so a fleet host
        // co-located with a coturn worker doesn't STUN itself (→ hairpin →
        // false UDP-blocked). See `direct::resolve_stun_server`.
        let own_ips: Vec<Ipv4Addr> = socks.iter().map(|(ip, _)| *ip).collect();
        if socks.is_empty() || stun_urls.is_empty() {
            return out;
        }
        match direct::resolve_stun_server(stun_urls, &own_ips).await {
            Some(stun_server) => {
                out.stun_server = Some(stun_server);
                let pairs = tokio::time::timeout(
                    SRFLX_GATHER_BUDGET,
                    direct::gather_srflx(&socks, stun_server, SRFLX_ATTEMPT_TIMEOUT),
                )
                .await
                .unwrap_or_default();
                if pairs.is_empty() {
                    // WARN, not debug. This exact line was `debug!` when the
                    // srflx tier died fleet-wide on 2026-08-06 (coturn
                    // replying with TTL=1, so every forwarded reply was
                    // dropped before FORWARD) — and nothing above DEBUG said
                    // a word while every pair in the mesh silently degraded
                    // to the DERP carrier. Once per gather pass, so it can't
                    // become log spam.
                    warn!(
                        %stun_server,
                        sockets = socks.len(),
                        "overlay: srflx gather yielded NO public candidate — this node \
                         cannot hole-punch and every peer will read it as UDP-blocked \
                         (pairs fall back to the relay/DERP tier). Check that the STUN \
                         server answers UDP from the internet."
                    );
                    self.srflx_status = Some(crate::localapi::SrflxStatus {
                        candidates: Vec::new(),
                        stun_server: Some(stun_server.to_string()),
                        nat: None,
                        via_public_dial: false,
                        error: Some(format!(
                            "STUN yielded no public candidate from {stun_server} \
                             ({} socket(s) probed)",
                            socks.len()
                        )),
                        portmap: None,
                    });
                } else {
                    // The FIRST pair is the punch socket: its candidate is
                    // advertised at index 0, which the peer's dial-side
                    // (`pick_public_endpoint`) picks first — so both ends
                    // agree on the mapping to punch.
                    let punch = pairs.first().cloned();
                    // Phase C — probe OUR NAT type on the punch socket (two
                    // distinct STUN targets), BEFORE its demux loop starts
                    // (same socket-read race as the gather). A peer skips the
                    // punch only when BOTH ends are symmetric; `None`
                    // (unknown) stays optimistic.
                    let my_nat = if let Some((_, ps)) = &punch {
                        let targets = direct::resolve_stun_targets(stun_urls, &own_ips).await;
                        direct::probe_nat_type(ps, &targets, SRFLX_ATTEMPT_TIMEOUT)
                            .await
                            .map(str::to_string)
                    } else {
                        None
                    };
                    out.my_nat = my_nat.clone();
                    if let (Some(ctx), Some(first)) = (direct_ctx.as_mut(), punch) {
                        ctx.punch = Some(first);
                        ctx.my_nat = my_nat.clone();
                    }
                    let mut candidates: Vec<String> = pairs.into_iter().map(|(c, _)| c).collect();
                    // §6 item 5 — after the IPv4 ones, so `[0]` stays the
                    // punch mapping the keepalive compares against.
                    if let Some(ctx) = direct_ctx.as_ref() {
                        candidates.extend(v6_adverts(ctx.v6.as_ref(), &ctx.my_v6));
                    }
                    out.advertised = candidates.clone();
                    self.srflx_status = Some(crate::localapi::SrflxStatus {
                        candidates: candidates.clone(),
                        stun_server: Some(stun_server.to_string()),
                        nat: my_nat.clone(),
                        via_public_dial: false,
                        error: None,
                        // The keepalive maps the gateway port later; legacy
                        // mode's status keeps this startup snapshot.
                        portmap: None,
                    });
                    info!(?candidates, ?my_nat, %stun_server, "overlay: advertising srflx candidates (NAT-traversal Phase B/C)");
                    let _ = self
                        .outbound
                        .send(ClientMsg::OverlaySrflx {
                            candidates,
                            nat: my_nat,
                            udp_dialer_ok: Some(crate::overlay::dialer::udp_dialer_ok()),
                        })
                        .await;
                }
            }
            None => {
                // Also promoted from debug! — same reasoning as the
                // no-candidate arm: with no STUN server the entire srflx tier
                // is off for this pass, which is a fleet-level fact, not a
                // detail.
                warn!(
                    urls = ?stun_urls,
                    "overlay: no resolvable STUN server — srflx tier OFF this run; \
                     this node will read as UDP-blocked to every peer"
                );
                self.srflx_status = Some(crate::localapi::SrflxStatus {
                    candidates: Vec::new(),
                    stun_server: None,
                    nat: None,
                    via_public_dial: false,
                    error: Some(format!("no resolvable STUN server among {stun_urls:?}")),
                    portmap: None,
                });
            }
        }
        out
    }

    /// Reconcile `srflx` discovery when a full-netmap replacement changes
    /// `stun_urls`: clear stale candidates/NAT state, query ONLY the new
    /// `stun_urls` through the demux STUN sink (never racing active socket
    /// recv loops), and advertise the updated (or cleared) `OverlaySrflx`.
    pub(super) async fn reconfigure_srflx_on_stun_change(
        &mut self,
        direct_ctx: &mut Option<DirectCtx>,
        stun_urls: &[String],
        stun_sink: Option<
            &Arc<tokio::sync::Mutex<mpsc::Receiver<crate::transport::stun::StunInbound>>>,
        >,
    ) -> SrflxGather {
        let mut out = SrflxGather {
            stun_server: None,
            advertised: Vec::new(),
            my_nat: None,
        };
        if let Some(ctx) = direct_ctx.as_mut() {
            ctx.punch = None;
            ctx.my_nat = None;
        }
        self.srflx_status = None;
        if let Some(plane) = self.carrier_plane.clone() {
            let shared = plane
                .reconfigure_srflx(stun_urls, &self.keypair.secret.to_bytes())
                .await;
            if let Some(ctx) = direct_ctx.as_mut() {
                ctx.punch = shared.punch.clone();
                ctx.my_nat = shared.my_nat.clone();
            }
            self.srflx_status = Some(crate::localapi::SrflxStatus {
                candidates: shared.candidates.clone(),
                stun_server: shared.stun_server.map(|s| s.to_string()),
                nat: shared.my_nat.clone(),
                via_public_dial: shared.via_public_dial,
                error: shared.error.clone(),
                portmap: shared.portmap.clone(),
            });
            let _ = self
                .outbound
                .send(ClientMsg::OverlaySrflx {
                    candidates: shared.candidates.clone(),
                    nat: shared.my_nat.clone(),
                    udp_dialer_ok: Some(crate::overlay::dialer::advertised_dialer_ok()),
                })
                .await;
            out.stun_server = shared.stun_server;
            out.advertised = shared.candidates;
            out.my_nat = shared.my_nat;
            return out;
        }
        let socks = direct_ctx
            .as_ref()
            .map(|c| c.socks.clone())
            .unwrap_or_default();
        let public_sock = direct_ctx.as_ref().and_then(|c| c.public_sock.clone());
        if !direct::srflx_gather_active()
            || (socks.is_empty() && public_sock.is_none())
            || stun_urls.is_empty()
            || stun_sink.is_none()
        {
            let _ = self
                .outbound
                .send(ClientMsg::OverlaySrflx {
                    candidates: Vec::new(),
                    nat: None,
                    udp_dialer_ok: Some(crate::overlay::dialer::advertised_dialer_ok()),
                })
                .await;
            return out;
        }
        let sink = stun_sink.expect("checked Some above");
        let own_ips: Vec<Ipv4Addr> = socks.iter().map(|(ip, _)| *ip).collect();
        let Some(stun_server) = direct::resolve_stun_server(stun_urls, &own_ips).await else {
            self.srflx_status = Some(crate::localapi::SrflxStatus {
                candidates: Vec::new(),
                stun_server: None,
                nat: None,
                via_public_dial: false,
                error: Some(format!("no resolvable STUN server among {stun_urls:?}")),
                portmap: None,
            });
            let _ = self
                .outbound
                .send(ClientMsg::OverlaySrflx {
                    candidates: Vec::new(),
                    nat: None,
                    udp_dialer_ok: Some(crate::overlay::dialer::advertised_dialer_ok()),
                })
                .await;
            return out;
        };
        out.stun_server = Some(stun_server);
        let mut rx = sink.lock().await;
        while rx.try_recv().is_ok() {}
        let mut via_public_dial = false;
        let mut pairs = tokio::time::timeout(SRFLX_GATHER_BUDGET, async {
            let mut pairs: Vec<(String, Arc<UdpSocket>)> = Vec::new();
            for (_ip, sock) in &socks {
                if let Ok(SocketAddr::V4(s)) = crate::transport::stun::srflx_query_via_sink(
                    sock,
                    &mut rx,
                    stun_server,
                    SRFLX_ATTEMPT_TIMEOUT,
                )
                .await
                    && direct::is_public_v4(*s.ip())
                {
                    let ep = SocketAddr::V4(s).to_string();
                    if !pairs.iter().any(|(e, _)| e == &ep) {
                        pairs.push((ep, sock.clone()));
                    }
                }
            }
            pairs
        })
        .await
        .unwrap_or_default();
        if pairs.is_empty()
            && (direct::vpn_vantage_enabled() || socks.is_empty())
            && let Some(ps) = public_sock.as_ref()
            && let Ok(SocketAddr::V4(s)) = crate::transport::stun::srflx_query_via_sink(
                ps,
                &mut rx,
                stun_server,
                SRFLX_ATTEMPT_TIMEOUT,
            )
            .await
            && direct::is_public_v4(*s.ip())
        {
            via_public_dial = true;
            pairs.push((SocketAddr::V4(s).to_string(), ps.clone()));
        }
        if pairs.is_empty() {
            drop(rx);
            self.srflx_status = Some(crate::localapi::SrflxStatus {
                candidates: Vec::new(),
                stun_server: Some(stun_server.to_string()),
                nat: None,
                via_public_dial: false,
                error: Some(format!(
                    "STUN yielded no public candidate from {stun_server} ({} socket(s) probed)",
                    socks.len()
                )),
                portmap: None,
            });
            let _ = self
                .outbound
                .send(ClientMsg::OverlaySrflx {
                    candidates: Vec::new(),
                    nat: None,
                    udp_dialer_ok: Some(crate::overlay::dialer::advertised_dialer_ok()),
                })
                .await;
            return out;
        }
        let punch = pairs.first().cloned();
        let my_nat = if let Some((_, ps)) = &punch {
            let targets = direct::resolve_stun_targets(stun_urls, &own_ips).await;
            let typing_targets = direct::exclude_self_vantages(&targets);
            if typing_targets.len() >= 2 {
                let mut mappings = Vec::with_capacity(typing_targets.len());
                for t in &typing_targets {
                    if let Ok(m) = crate::transport::stun::srflx_query_via_sink(
                        ps,
                        &mut rx,
                        *t,
                        SRFLX_ATTEMPT_TIMEOUT,
                    )
                    .await
                    {
                        mappings.push(m);
                    }
                }
                direct::classify_nat_mappings(&mappings).map(str::to_string)
            } else {
                None
            }
        } else {
            None
        };
        drop(rx);
        out.my_nat = my_nat.clone();
        if let (Some(ctx), Some(first)) = (direct_ctx.as_mut(), punch) {
            ctx.punch = Some(first);
            ctx.my_nat = my_nat.clone();
        }
        let mut candidates: Vec<String> = pairs.into_iter().map(|(c, _)| c).collect();
        if let Some(ctx) = direct_ctx.as_ref() {
            candidates.extend(v6_adverts(ctx.v6.as_ref(), &ctx.my_v6));
        }
        out.advertised = candidates.clone();
        self.srflx_status = Some(crate::localapi::SrflxStatus {
            candidates: candidates.clone(),
            stun_server: Some(stun_server.to_string()),
            nat: my_nat.clone(),
            via_public_dial,
            error: None,
            portmap: None,
        });
        let _ = self
            .outbound
            .send(ClientMsg::OverlaySrflx {
                candidates,
                nat: my_nat,
                udp_dialer_ok: Some(crate::overlay::dialer::advertised_dialer_ok()),
            })
            .await;
        out
    }
}

/// §6 item 5 — bind the IPv6 direct socket when this host has a global IPv6
/// and the srflx tier is on. Shared with the carrier plane's bind.
pub(in crate::overlay) async fn bind_v6_direct(
    port: u16,
) -> (Option<Arc<UdpSocket>>, Vec<std::net::Ipv6Addr>) {
    if !(direct::ipv6_enabled() && direct::srflx_enabled()) {
        return (None, Vec::new());
    }
    let my_v6 = direct::gather_global_v6();
    if my_v6.is_empty() {
        return (None, my_v6);
    }
    match direct::bind_direct_socket_v6(port, "ipv6").await {
        Some(s) => {
            info!(addrs = ?my_v6, port = s.local_addr().map(|a| a.port()).unwrap_or(0),
                "overlay: IPv6 direct socket ON — global addresses advertised as srflx candidates");
            (Some(Arc::new(s)), my_v6)
        }
        None => {
            warn!("overlay: IPv6 direct socket bind failed; IPv6 candidates off");
            (None, Vec::new())
        }
    }
}

/// §6 item 5 — the srflx candidates for the IPv6 socket, if any.
pub(in crate::overlay) fn v6_adverts(
    v6: Option<&Arc<UdpSocket>>,
    my_v6: &[std::net::Ipv6Addr],
) -> Vec<String> {
    match v6.and_then(|s| s.local_addr().ok()) {
        Some(a) => direct::v6_candidates(my_v6, a.port()),
        None => Vec::new(),
    }
}

/// §6 item 5 — re-derive the IPv6 part of a srflx advert from the host's
/// CURRENT global addresses, keeping the IPv4 entries (and `[0]`). A
/// privacy-address rotation or a PPPoE prefix change then reaches peers within
/// one keepalive tick, without a plane rebuild: the socket is bound to `[::]`,
/// so only the advert moves. `true` when it changed.
pub(in crate::overlay) fn refresh_v6_adverts(
    cands: &mut Vec<String>,
    v6: Option<&Arc<UdpSocket>>,
) -> bool {
    if v6.is_none() {
        return false;
    }
    replace_v6_tail(cands, v6_adverts(v6, &direct::gather_global_v6()))
}

fn replace_v6_tail(cands: &mut Vec<String>, fresh: Vec<String>) -> bool {
    let is_v6 = |c: &String| c.trim_start().starts_with('[');
    if cands.iter().filter(|c| is_v6(c)).eq(fresh.iter()) {
        return false;
    }
    cands.retain(|c| !is_v6(c));
    cands.extend(fresh);
    true
}

/// R1 — outcome of one [`gather_and_advertise_srflx`] pass: the pinned STUN
/// server, the advertised candidates, and the probed NAT class — exactly the
/// three loop locals `run()` used to fill inline. The keepalive task and the
/// reattach restore read these.
///
/// [`gather_and_advertise_srflx`]: OverlayRuntime::gather_and_advertise_srflx
pub(super) struct SrflxGather {
    pub(super) stun_server: Option<SocketAddr>,
    pub(super) advertised: Vec<String>,
    pub(super) my_nat: Option<String>,
}

#[cfg(test)]
mod tests {
    //! First tests in this file (2026-08-14 debt audit: 2,378 prod LOC,
    //! zero tests) — seeded at the decision helper the W5 srflx work edits
    //! next: `resolve_direct_candidates` gates which direct tiers get
    //! dialed at all, and each case below encodes a shipped field lesson.

    use super::*;

    fn peer(lan: &[&str], srflx: &[&str], nat: Option<&str>) -> PeerConfig {
        PeerConfig {
            public_key: [7u8; 32],
            overlay_ip: Ipv4Addr::new(100, 65, 4, 9),
            name: "t".into(),
            subnets: vec![],
            endpoints: vec![],
            lan_endpoints: lan.iter().map(|s| s.to_string()).collect(),
            srflx_endpoints: srflx.iter().map(|s| s.to_string()).collect(),
            srflx_nat: nat.map(|s| s.to_string()),
            udp_dialer_ok: None,
            relay_band_udp: None,
            supports_quic: false,
            supports_relay_single: false,
            supports_derp: false,
            supports_forced_derp: false,
            supports_derp_floor: false,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            relay_strategy: None,
            relay_home: None,
            warm_relay_endpoint: None,
            backbone_only: false,
            reply_only_peer: false,
            origin_exposure_epoch: None,
        }
    }

    async fn ctx(punch_candidate: Option<&str>, my_nat: Option<&str>) -> DirectCtx {
        let punch = match punch_candidate {
            Some(c) => {
                let s = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                Some((c.to_string(), s))
            }
            None => None,
        };
        DirectCtx {
            socks: vec![],
            my_ips: vec![Ipv4Addr::new(192, 168, 68, 126)],
            endpoints: vec![],
            public_sock: None,
            punch,
            my_nat: my_nat.map(|s| s.to_string()),
            v6: None,
            my_v6: vec![],
            ..Default::default()
        }
    }

    /// §6 item 5 — both ends with global IPv6: the srflx tier dials IPv6
    /// first, even when both IPv4 NATs are symmetric (no NAT on IPv6), and
    /// falls back to the IPv4 rules after `V6_FIRST_STRIKES`.
    /// §6 item 5 — an address change rewrites only the IPv6 tail; the IPv4
    /// entries, `[0]` among them, stay put, and no change is no re-advert.
    #[test]
    fn a_v6_address_change_rewrites_only_the_v6_tail() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<String>>();
        let mut c = s(&[
            "203.0.113.7:1111",
            "198.51.100.2:9",
            "[2001:db8:1::5]:45200",
        ]);
        assert!(
            !replace_v6_tail(&mut c, s(&["[2001:db8:1::5]:45200"])),
            "unchanged"
        );
        assert!(replace_v6_tail(
            &mut c,
            s(&["[2001:db8:2::5]:45200", "[2001:db8:2::6]:45200"])
        ));
        assert_eq!(
            c,
            s(&[
                "203.0.113.7:1111",
                "198.51.100.2:9",
                "[2001:db8:2::5]:45200",
                "[2001:db8:2::6]:45200"
            ])
        );
        assert!(replace_v6_tail(&mut c, Vec::new()), "IPv6 gone");
        assert_eq!(c, s(&["203.0.113.7:1111", "198.51.100.2:9"]));
    }

    #[tokio::test]
    async fn srflx_dials_ipv6_first_and_falls_back_to_ipv4() {
        let mut c = ctx(Some("94.130.141.98:43648"), Some("symmetric")).await;
        let Ok(s6) = UdpSocket::bind("[::1]:0").await else {
            return; // no IPv6 in this sandbox
        };
        c.v6 = Some(Arc::new(s6));
        c.my_v6 = vec!["2001:db8::1".parse().unwrap()];
        let p = peer(
            &[],
            &["37.63.112.129:43649", "[2001:db8::2]:45200"],
            Some("symmetric"),
        );
        let first = resolve_direct_candidates(Some(&c), &p, CandidateRotation::default());
        assert_eq!(first.srflx, Some("[2001:db8::2]:45200".parse().unwrap()));
        let rot = CandidateRotation {
            srflx: direct::V6_FIRST_STRIKES,
            ..Default::default()
        };
        let after = resolve_direct_candidates(Some(&c), &p, rot);
        assert_eq!(
            after.srflx, None,
            "then the IPv4 rules: both symmetric, no punch"
        );
        let cone = peer(
            &[],
            &["37.63.112.129:43649", "[2001:db8::2]:45200"],
            Some("cone"),
        );
        let after = resolve_direct_candidates(Some(&c), &cone, rot);
        assert_eq!(after.srflx, Some("37.63.112.129:43649".parse().unwrap()));
        let v4_only = peer(&[], &["37.63.112.129:43649"], Some("cone"));
        let plain = resolve_direct_candidates(Some(&c), &v4_only, CandidateRotation::default());
        assert_eq!(
            plain.srflx,
            Some("37.63.112.129:43649".parse().unwrap()),
            "an IPv4-only peer is unchanged"
        );
        assert!(
            c.srflx_sock("[2001:db8::2]:1".parse().unwrap())
                .unwrap()
                .local_addr()
                .unwrap()
                .is_ipv6()
        );
        assert!(
            c.srflx_sock("37.63.112.129:1".parse().unwrap())
                .unwrap()
                .local_addr()
                .unwrap()
                .is_ipv4()
        );
    }

    #[tokio::test]
    async fn srflx_tier_needs_a_punch_socket() {
        let p = peer(&[], &["37.63.112.129:43649"], Some("cone"));
        let none = resolve_direct_candidates(
            Some(&ctx(None, Some("cone")).await),
            &p,
            CandidateRotation::default(),
        );
        assert!(
            none.srflx.is_none(),
            "no punch socket -> no srflx dial (the srflx-NONE victim state)"
        );
        let some = resolve_direct_candidates(
            Some(&ctx(Some("5.5.5.5:1"), Some("cone")).await),
            &p,
            CandidateRotation::default(),
        );
        assert_eq!(some.srflx, Some("37.63.112.129:43649".parse().unwrap()));
    }

    #[tokio::test]
    async fn srflx_skipped_only_when_both_ends_are_symmetric() {
        let c = ctx(Some("5.5.5.5:1"), Some("symmetric")).await;
        let both = resolve_direct_candidates(
            Some(&c),
            &peer(&[], &["37.63.112.129:43649"], Some("symmetric")),
            CandidateRotation::default(),
        );
        assert!(both.srflx.is_none(), "symmetric<->symmetric cannot punch");
        let one_cone = resolve_direct_candidates(
            Some(&c),
            &peer(&[], &["37.63.112.129:43649"], Some("cone")),
            CandidateRotation::default(),
        );
        assert!(one_cone.srflx.is_some(), "one cone end keeps the punch");
    }

    #[tokio::test]
    async fn same_nat_hairpin_suppresses_srflx_only_when_a_lan_path_exists() {
        // The peer's srflx shares OUR public IP (same NAT). With a
        // same-subnet LAN candidate the punch is pointless; WITHOUT one it
        // must stay — the #436 lesson: a phantom LAN candidate wrongly
        // suppressed srflx and the pair was left with no direct tier at all.
        let c = ctx(Some("37.63.112.129:43649"), Some("cone")).await;
        let with_lan = resolve_direct_candidates(
            Some(&c),
            &peer(
                &["192.168.68.4:43648"],
                &["37.63.112.129:43610"],
                Some("cone"),
            ),
            CandidateRotation::default(),
        );
        assert!(with_lan.lan.is_some());
        assert!(
            with_lan.srflx.is_none(),
            "hairpin + LAN present -> srflx suppressed"
        );
        let without_lan = resolve_direct_candidates(
            Some(&c),
            &peer(&[], &["37.63.112.129:43610"], Some("cone")),
            CandidateRotation::default(),
        );
        assert!(
            without_lan.srflx.is_some(),
            "hairpin WITHOUT a LAN candidate keeps srflx"
        );
    }

    #[tokio::test]
    async fn dead_lan_strikes_unlock_the_hairpin_punch() {
        // 2026-08-15 field: an AP with client isolation (or cross-node mesh
        // roaming) leaves the peer's LAN candidate advertised but DEAD —
        // every tier=Lan probe reads saw_inbound=false while raw same-subnet
        // UDP + ICMP measure dead both directions. Presence-as-usability
        // suppressed the hairpin srflx dial, so same-NAT pairs demoted
        // during a VPN window sat relay-locked forever (a restart's fresh
        // punch matrix was the only way out). After LAN_DEAD_STRIKES failed
        // LAN probes the hairpin must unlock — while the LAN candidate
        // keeps being dialed so a recovered AP path clears the strikes.
        let c = ctx(Some("37.63.112.129:43650"), Some("cone")).await;
        let p = peer(
            &["192.168.68.106:43650"],
            &["37.63.112.129:43721"],
            Some("cone"),
        );
        let below = resolve_direct_candidates(
            Some(&c),
            &p,
            CandidateRotation {
                lan: LAN_DEAD_STRIKES - 1,
                ..Default::default()
            },
        );
        assert!(
            below.srflx.is_none(),
            "below the threshold the LAN premise still holds"
        );
        let dead = resolve_direct_candidates(
            Some(&c),
            &p,
            CandidateRotation {
                lan: LAN_DEAD_STRIKES,
                ..Default::default()
            },
        );
        assert!(dead.lan.is_some(), "the LAN candidate keeps being probed");
        assert_eq!(
            dead.srflx,
            Some("37.63.112.129:43721".parse().unwrap()),
            "a dead LAN unlocks the hairpin srflx dial"
        );
    }

    #[tokio::test]
    async fn public_tier_stays_off_under_the_default_flag() {
        let mut c = ctx(None, None).await;
        c.public_sock = Some(Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()));
        let got = resolve_direct_candidates(
            Some(&c),
            &peer(&["5.9.157.221:43648"], &[], None),
            CandidateRotation::default(),
        );
        assert!(got.public.is_none(), "OVERLAY_PUBLIC_DIRECT is default-OFF");
    }

    #[test]
    fn standby_copies_wait_for_an_unanswered_proof() {
        // F2 — `standby_tee_wanted`: nothing without a pending proof, nothing
        // for a young one, copies for one unanswered past STANDBY_ARM_AFTER,
        // none once answered, none to a peer that takes no copies, none for
        // a proof that is neither business nor Major.
        let now = Instant::now();
        let old = now - STANDBY_ARM_AFTER - Duration::from_millis(1);
        let business = |at| {
            Some(PokeArm {
                at,
                from_major: false,
                from_business: true,
                from_confirm: false,
            })
        };
        assert!(!standby_tee_wanted(None, false, true, now));
        assert!(!standby_tee_wanted(business(now), false, true, now));
        assert!(standby_tee_wanted(business(old), false, true, now));
        assert!(!standby_tee_wanted(business(old), true, true, now));
        assert!(!standby_tee_wanted(business(old), false, false, now));
        let major = Some(PokeArm {
            at: old,
            from_major: true,
            from_business: false,
            from_confirm: false,
        });
        assert!(standby_tee_wanted(major, false, true, now));
        let other = Some(PokeArm {
            at: old,
            from_major: false,
            from_business: false,
            from_confirm: false,
        });
        assert!(!standby_tee_wanted(other, false, true, now));
    }

    /// F6 — the tee decision beside F2's: the early flag copies with no
    /// proof out (to a capable peer, until a proof is answered), and a
    /// reciprocal window copies whatever else is true.
    #[test]
    fn early_and_reciprocal_standby_copy_without_a_proof() {
        let now = Instant::now();
        let d = |poke, answered, capable, early, recip| {
            standby_tee_decision(poke, answered, capable, early, recip, now)
        };
        assert!(
            !d(None, false, true, false, false),
            "nothing asks for copies"
        );
        assert!(d(None, false, true, true, false), "early: no proof needed");
        assert!(
            !d(None, false, false, true, false),
            "early: a capable peer only"
        );
        let young = Some(PokeArm {
            at: now,
            from_major: false,
            from_business: true,
            from_confirm: false,
        });
        assert!(
            d(young, false, true, true, false),
            "early copies bridge F2's arm delay once the proof is out"
        );
        assert!(
            !d(young, true, true, true, false),
            "an answered proof stops the early copies"
        );
        assert!(
            d(None, false, false, false, true),
            "reciprocal: no hello needed"
        );
        assert!(
            d(young, true, true, false, true),
            "reciprocal: whatever else"
        );
    }

    /// F6 — the early standby flags a direct carrier once its business
    /// traffic has been unanswered for `EARLY_STANDBY_AFTER`, and only then:
    /// not inside the window (it reports `pending` instead, which keeps the
    /// fast tick running), not on a young carrier, not while a proof is out,
    /// not for `EARLY_STANDBY_HOLDOFF` after an answered proof. Business rx
    /// coming back clears it. It never arms a proof.
    #[tokio::test]
    async fn early_standby_flags_unanswered_business_at_its_window() {
        let kp = WgKeypair::generate();
        let pk = WgKeypair::generate().public.to_bytes();
        let (tx, _rx) = mpsc::channel(16);
        let tun: Arc<dyn TunIo> = Arc::new(NoopTun);
        let tf: TunFactory = {
            let t = tun.clone();
            Box::new(move |_, _, _| Ok(t.clone()))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), tx, tf, 1280);
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let ip = Ipv4Addr::new(100, 64, 9, 41);
        wg.add_direct_peer(sock, pk, ip, "127.0.0.1:9".parse().unwrap(), true)
            .await;
        wg.test_latch_handshake_done(&pk);
        let nid = ObjectId::new();
        let aged = Instant::now() - Duration::from_secs(20);
        let mut by_node = HashMap::from([(nid, Installed::base(pk, ip, DirectTier::Lan, aged))]);
        let after = super::super::EARLY_STANDBY_AFTER;

        assert_eq!(rt.watch_early_standby(&wg, &mut by_node), (false, false));
        // The clock is real (ms on the process clock): stamp "sent just now"
        // and let the window run out.
        wg.test_set_unanswered_for(&pk, Some(Duration::ZERO));
        tokio::time::sleep(after / 4).await;
        assert_eq!(
            rt.watch_early_standby(&wg, &mut by_node),
            (false, true),
            "inside the window: pending, not flagged"
        );
        assert!(!by_node[&nid].early_standby);
        tokio::time::sleep(after).await;
        assert_eq!(rt.watch_early_standby(&wg, &mut by_node), (true, false));
        assert!(by_node[&nid].early_standby, "flagged at the window");
        assert!(by_node[&nid].poke.is_none(), "and no proof armed by it");
        assert_eq!(
            rt.watch_early_standby(&wg, &mut by_node),
            (false, false),
            "it stays flagged, quietly"
        );
        wg.test_set_unanswered_for(&pk, None);
        assert_eq!(rt.watch_early_standby(&wg, &mut by_node), (true, false));
        assert!(!by_node[&nid].early_standby, "business rx is back");

        // Held off: a proof is out, a proof was answered recently, or the
        // carrier is still inside its warm-up.
        wg.test_set_unanswered_for(&pk, Some(Duration::ZERO));
        tokio::time::sleep(after + Duration::from_millis(20)).await;
        by_node.get_mut(&nid).unwrap().poke = Some(PokeArm {
            at: Instant::now(),
            from_major: false,
            from_business: true,
            from_confirm: false,
        });
        assert_eq!(rt.watch_early_standby(&wg, &mut by_node), (false, false));
        by_node.get_mut(&nid).unwrap().poke = None;
        by_node.get_mut(&nid).unwrap().biz_proof_ok_at = Some(Instant::now());
        assert_eq!(rt.watch_early_standby(&wg, &mut by_node), (false, false));
        by_node.get_mut(&nid).unwrap().biz_proof_ok_at =
            Some(Instant::now() - super::super::EARLY_STANDBY_HOLDOFF - Duration::from_secs(1));
        by_node.get_mut(&nid).unwrap().since = Instant::now();
        assert_eq!(
            rt.watch_early_standby(&wg, &mut by_node),
            (false, false),
            "a carrier inside its warm-up is not watched"
        );
        by_node.get_mut(&nid).unwrap().since = aged;
        assert_eq!(rt.watch_early_standby(&wg, &mut by_node), (true, false));
        assert!(
            by_node[&nid].early_standby,
            "past the holdoff it flags again"
        );
    }

    #[tokio::test]
    async fn lan_candidate_comes_from_the_shared_slash24_only() {
        let c = ctx(None, None).await;
        let on_link = resolve_direct_candidates(
            Some(&c),
            &peer(&["192.168.68.4:43648"], &[], None),
            CandidateRotation::default(),
        );
        assert_eq!(
            on_link.lan,
            Some(crate::overlay::candidates::LanCandidate::subnet(
                Ipv4Addr::new(192, 168, 68, 126),
                "192.168.68.4:43648".parse().unwrap(),
            ))
        );
        let off_link = resolve_direct_candidates(
            Some(&c),
            &peer(&["10.0.0.4:43648"], &[], None),
            CandidateRotation::default(),
        );
        assert!(off_link.lan.is_none());
    }

    /// MeshHarbor #21 — a backbone-only peer is never dialed, even with
    /// candidates that would be dialed for any other peer.
    /// FR-139 — a same-NAT cross-VLAN RFC 1918 peer yields a routed LAN
    /// candidate that is NEVER handed to WireGuard on silence, and becomes
    /// selectable only after a fresh source-matched Disco pong.
    #[tokio::test]
    async fn fr139_routed_lan_requires_disco_pong_before_wg_dial() {
        use crate::overlay::candidates::{CandidatePlanner, LanPathKind};
        use crate::overlay::disco::DiscoInbound;

        let mut c = ctx(Some("198.51.100.7:43648"), Some("cone")).await;
        c.public_sock = Some(Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()));
        let p = peer(&["10.42.0.9:43648"], &["198.51.100.7:43656"], Some("cone"));
        let t0 = Instant::now();
        let mut planner = CandidatePlanner::default();

        // Silence -> never dialed as LAN.
        let silent = resolve_direct_candidates_with(
            Some(&c),
            &p,
            CandidateRotation::default(),
            Some(&planner),
            t0,
        );
        assert!(
            silent.lan.is_none(),
            "routed RFC 1918 must require Disco pong"
        );

        // Planner schedules the routed candidate for Disco probing.
        let adv = gather_lan_candidates(&c, &p);
        assert_eq!(adv.len(), 1);
        assert_eq!(adv[0].kind, LanPathKind::Routed);
        assert!(adv[0].requires_disco);
        planner.record_sent([7; 8], p.public_key, adv[0], t0);
        planner.on_pong(&DiscoInbound {
            sender: p.public_key,
            nonce: [7; 8],
            src: adv[0].dst,
            observed: None,
            at: t0 + Duration::from_millis(2),
        });

        let verified = resolve_direct_candidates_with(
            Some(&c),
            &p,
            CandidateRotation::default(),
            Some(&planner),
            t0 + Duration::from_millis(5),
        );
        let chosen = verified
            .lan
            .expect("Disco-verified routed LAN becomes dialable");
        assert_eq!(chosen.kind, LanPathKind::Routed);
        assert_eq!(chosen.dst, "10.42.0.9:43648".parse().unwrap());
    }

    /// FR-139 — a Mirrored WSL2 guest keeps zero bound/advertised LAN sockets
    /// (preventing host socket starvation & phantom adverts), never dials its
    /// Windows host's mirrored LAN IP, and dials sibling LAN peers over the
    /// wildcard `public_sock`.
    #[tokio::test]
    async fn fr139_mirrored_wsl_visible_lan_dials_sibling_via_wildcard_never_host_ip() {
        use crate::overlay::candidates::{LanEgress, LanPathKind};

        let public_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let host_ip = Ipv4Addr::new(192, 168, 10, 50);
        let c = DirectCtx {
            socks: vec![],
            my_ips: vec![],
            endpoints: vec![],
            visible_lan: direct::VisibleLan::from_ifaces(vec![direct::LanIface {
                ip: host_ip,
                prefix_len: 24,
                ifindex: None,
            }]),
            public_sock: Some(public_sock.clone()),
            ..Default::default()
        };
        assert!(c.socks.is_empty() && c.endpoints.is_empty() && c.my_ips.is_empty());

        // Host's own mirrored IP must NEVER be dialed as a LAN candidate.
        let win_host = peer(&["192.168.10.50:43648"], &[], None);
        assert!(
            gather_lan_candidates(&c, &win_host).is_empty(),
            "mirrored guest must never dial host's mirrored LAN IP"
        );
        assert!(
            resolve_direct_candidates(Some(&c), &win_host, Default::default())
                .lan
                .is_none()
        );

        // Sibling LAN peer on same Wi-Fi IS matched via wildcard public_sock.
        let sibling = peer(&["192.168.10.42:43648"], &[], None);
        let chosen = resolve_direct_candidates(Some(&c), &sibling, Default::default())
            .lan
            .expect("sibling LAN peer must resolve over VisibleLan");
        assert_eq!(chosen.dst, "192.168.10.42:43648".parse().unwrap());
        assert_eq!(chosen.egress, LanEgress::Wildcard);
        assert_eq!(chosen.kind, LanPathKind::Subnet);
        assert!(!chosen.requires_disco);

        let egress = lan_egress_socket_for(&c, chosen.egress, chosen.dst)
            .await
            .expect("wildcard egress resolves to public_sock");
        assert!(Arc::ptr_eq(&egress, &public_sock));
    }

    /// FR-139 — two carrier planes on `127.0.0.1` with zero advertised
    /// `lan_endpoints` discover each other via loopback Disco, promote
    /// `tier=lan path=loopback`, exchange encrypted WireGuard data, and never
    /// emit a loopback exit-route exemption. Also verifies `public_sock_pinned`
    /// suppresses loopback candidates.
    #[tokio::test]
    async fn fr139_two_planes_on_loopback_discover_and_establish_lan_loopback_path() {
        use crate::overlay::candidates::{CandidatePlanner, LanPathKind};
        use crate::overlay::carrier_plane::CarrierPlane;
        use crate::overlay::disco::Prober;

        let kp_a = WgKeypair::generate();
        let kp_b = WgKeypair::generate();
        let (mut dev_a, _tun_rx_a) = WgDevice::new(kp_a.secret.clone());
        let (mut dev_b, mut tun_rx_b) = WgDevice::new(kp_b.secret.clone());

        let plane_a = CarrierPlane::new();
        let plane_b = CarrierPlane::new();
        let mut disco_rx_a = dev_a.take_disco_events().expect("disco rx a");
        dev_a.set_plane(plane_a.attach(dev_a.plane_hooks()));
        dev_b.set_plane(plane_b.attach(dev_b.plane_hooks()));

        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_b = sock_b.local_addr().unwrap();
        let _t_a = plane_a.adopt_socket(sock_a.clone());
        let _t_b = plane_b.adopt_socket(sock_b.clone());

        // Authorize peers in netmap (zero advertised lan_endpoints; B's port
        // is learned from its srflx advert, exactly like Mirrored WSL2).
        let mk_np = |kp: &WgKeypair, ip: &str, srflx: Vec<String>| NetmapPeer {
            node_id: ObjectId::new(),
            overlay_ip: ip.into(),
            name: String::new(),
            wg_public_key: kp.public_base64(),
            endpoints: vec![],
            lan_endpoints: vec![],
            srflx_endpoints: srflx,
            srflx_nat: Some("cone".into()),
            caps: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            reachable: true,
            supports_quic: false,
            supports_relay_single: false,
            supports_derp: false,
            supports_forced_derp: false,
            supports_derp_floor: false,
            supports_org_relay: false,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            relay_strategy: None,
            prefer_relay_ms: None,
            routes: vec![],
            agent_id: None,
            ingress_rules: None,
            ingress_rules_preview: None,
            kwg_pubkey: None,
            kwg_port: None,
            kwg_ip: None,
            backbone_only: false,
            reply_only_peer: false,
            allow_routed_replies: false,
            origin_exposure_epoch: None,
        };
        let np_b = mk_np(
            &kp_b,
            "100.64.0.2",
            vec![format!("198.51.100.9:{}", addr_b.port())],
        );
        let np_a = mk_np(&kp_a, "100.64.0.1", vec![]);
        dev_a.sync_peer_ingress(&HashMap::from([(np_b.node_id, np_b.clone())]));
        dev_b.sync_peer_ingress(&HashMap::from([(np_a.node_id, np_a.clone())]));

        let cfg_b = peer_config_from_netmap(&np_b).unwrap();
        let ctx_a = DirectCtx {
            public_sock: Some(sock_a.clone()),
            loopback_eligible: true,
            ..Default::default()
        };

        // Pinned public_sock must suppress loopback candidates.
        let ctx_pinned = DirectCtx {
            public_sock: Some(sock_a.clone()),
            public_sock_pinned: true,
            loopback_eligible: true,
            ..Default::default()
        };
        assert!(
            gather_lan_candidates(&ctx_pinned, &cfg_b).is_empty(),
            "IP_UNICAST_IF-pinned public_sock must skip loopback probing"
        );

        let mut planner = CandidatePlanner::default();
        let t0 = Instant::now();
        // Silence -> loopback candidate requires Disco pong first.
        assert!(
            resolve_direct_candidates_with(
                Some(&ctx_a),
                &cfg_b,
                CandidateRotation::default(),
                Some(&planner),
                t0,
            )
            .lan
            .is_none()
        );

        let adv = gather_lan_candidates(&ctx_a, &cfg_b);
        let target = adv
            .iter()
            .copied()
            .find(|c| c.dst == addr_b)
            .expect("B's loopback port must appear in loopback candidates");
        assert_eq!(target.kind, LanPathKind::Loopback);

        let mut prober = Prober::new();
        let (nonce, frame) = prober.next_ping(&cfg_b.public_key, &kp_a.secret, &kp_a.public);
        let sent_at = Instant::now();
        sock_a.send_to(&frame, target.dst).await.unwrap();
        planner.record_sent(nonce, cfg_b.public_key, target, sent_at);

        let pong = tokio::time::timeout(Duration::from_secs(2), disco_rx_a.recv())
            .await
            .expect("disco pong arrived over 127.0.0.1")
            .expect("channel open");
        let hit = planner.on_pong(&pong).expect("loopback pong verified");
        assert_eq!(hit.kind, LanPathKind::Loopback);

        let chosen = resolve_direct_candidates_with(
            Some(&ctx_a),
            &cfg_b,
            CandidateRotation::default(),
            Some(&planner),
            Instant::now(),
        )
        .lan
        .expect("verified loopback candidate must be selected");
        assert_eq!(chosen.dst, addr_b);
        assert_eq!(chosen.kind, LanPathKind::Loopback);

        // Install carriers and verify real WG packet delivery over 127.0.0.1.
        dev_a
            .add_direct_peer(
                sock_a.clone(),
                kp_b.public.to_bytes(),
                Ipv4Addr::new(100, 64, 0, 2),
                addr_b,
                true,
            )
            .await;
        dev_b
            .add_direct_peer(
                sock_b.clone(),
                kp_a.public.to_bytes(),
                Ipv4Addr::new(100, 64, 0, 1),
                sock_a.local_addr().unwrap(),
                false,
            )
            .await;
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&[100, 64, 0, 1]);
        pkt[16..20].copy_from_slice(&[100, 64, 0, 2]);
        let sender_a = dev_a.sender();
        for _ in 0..10 {
            let _ = sender_a.send_ip_packet(&pkt).await;
            if let Ok(Some(got)) =
                tokio::time::timeout(Duration::from_millis(150), tun_rx_b.recv()).await
            {
                assert_eq!(got, pkt);
                break;
            }
        }
        assert!(
            dev_a.peer_handshake_done(&kp_b.public.to_bytes()) == Some(true),
            "WireGuard handshake over 127.0.0.1 must latch"
        );

        // Diagnostic view reports tier=lan, path=loopback, and exit exemptions
        // never include 127.0.0.1.
        let mut by_node = HashMap::new();
        by_node.insert(
            np_b.node_id,
            Installed {
                initiated: true,
                hs_done: true,
                carrier_local: sock_a.local_addr().ok(),
                carrier_dst: Some(addr_b),
                lan_path_kind: Some(chosen.kind),
                ..Installed::base(
                    kp_b.public.to_bytes(),
                    Ipv4Addr::new(100, 64, 0, 2),
                    DirectTier::Lan,
                    Instant::now(),
                )
            },
        );
        let view = build_overlay_view(
            "100.64.0.1",
            &by_node,
            &HashMap::from([(np_b.node_id, np_b)]),
            &HashMap::new(),
            Instant::now(),
            1_700_000_000_000,
            &HashMap::new(),
        );
        let dbg = view.peers[0].debug.as_ref().expect("carrier debug");
        assert_eq!(dbg.tier, "lan");
        assert_eq!(dbg.path.as_deref(), Some("loopback"));

        let exemptions = exit_exemption_set(&[], &by_node);
        assert!(
            exemptions.iter().all(|ip| !ip.is_loopback()),
            "loopback exit peer must never install a 127.0.0.1 exemption route"
        );
        assert!(exemptions.is_empty());
    }

    #[tokio::test]
    async fn a_backbone_only_peer_has_no_direct_candidate() {
        let c = ctx(Some("5.5.5.5:1"), Some("cone")).await;
        let mut p = peer(
            &["192.168.68.4:43648"],
            &["37.63.112.129:43649"],
            Some("cone"),
        );
        let open = resolve_direct_candidates(Some(&c), &p, CandidateRotation::default());
        assert!(
            open.lan.is_some() && open.srflx.is_some(),
            "control: both tiers dial"
        );
        p.backbone_only = true;
        let line = resolve_direct_candidates(Some(&c), &p, CandidateRotation::default());
        assert!(line.lan.is_none() && line.public.is_none() && line.srflx.is_none());
    }

    struct NoopTun;
    #[async_trait::async_trait]
    impl TunIo for NoopTun {
        async fn read_packet(&self) -> std::io::Result<Vec<u8>> {
            std::future::pending().await
        }
        async fn write_packet(&self, _: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Item 3 fixture — our `wg` holds a LIVE direct session with a real peer
    /// device, which initiated it: our own initiator stamp stays unset, so a
    /// proof armed on it is unanswered. With it a coordinator over a live
    /// `/derp` mux, a netmap entry that makes the peer floor-capable, and the
    /// standby sink every direct peer carries.
    struct LivePair {
        rt: OverlayRuntime,
        wg: WgDevice,
        _peer_wg: WgDevice,
        relay: Option<RelayCoordinator>,
        mux: Arc<crate::transport::derp::DerpMux>,
        mux_out: mpsc::Receiver<crate::transport::derp::OutboundFrame>,
        by_node: HashMap<ObjectId, Installed>,
        current_peers: HashMap<ObjectId, NetmapPeer>,
        nid: ObjectId,
        pk: [u8; 32],
        ip: Ipv4Addr,
        tun: Arc<dyn TunIo>,
        _keep: (mpsc::Receiver<ClientMsg>, mpsc::Receiver<Vec<u8>>),
    }

    async fn live_direct_pair() -> LivePair {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let pk = peer_kp.public.to_bytes();
        let (ip, my_ip) = (Ipv4Addr::new(100, 64, 9, 31), Ipv4Addr::new(100, 64, 9, 30));
        let (out_tx, out_rx) = mpsc::channel::<ClientMsg>(64);
        let tun: Arc<dyn TunIo> = Arc::new(NoopTun);
        let tf: TunFactory = {
            let t = tun.clone();
            Box::new(move |_, _, _| Ok(t.clone()))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx.clone(), tf, 1280);
        let (mux, mux_out) = crate::transport::derp::DerpMux::new(kp.public.to_bytes());
        let relay = Some(RelayCoordinator::new(
            out_tx,
            kp.public.to_bytes(),
            true,
            vec![],
            Some(mux.clone()),
        ));
        let (mut wg, tun_rx) = WgDevice::new(kp.secret.clone());
        let (mut peer_wg, _peer_rx) = WgDevice::new(peer_kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (addr, peer_addr) = (sock.local_addr().unwrap(), peer_sock.local_addr().unwrap());
        wg.ensure_direct_demux(sock.clone());
        peer_wg.ensure_direct_demux(peer_sock.clone());
        wg.add_direct_peer(sock, pk, ip, peer_addr, false).await;
        peer_wg
            .add_direct_peer(peer_sock, kp.public.to_bytes(), my_ip, addr, true)
            .await;
        for _ in 0..100 {
            if wg.is_connected(&pk).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(wg.is_connected(&pk).await, "the direct session came up");
        assert!(wg.attach_standby_sink(&pk, mux.standby_route(pk), None));
        let mut np = super::super::tests::peer(&peer_kp, &ip.to_string());
        np.supports_derp = true;
        np.supports_derp_floor = true;
        let nid = np.node_id;
        LivePair {
            rt,
            wg,
            _peer_wg: peer_wg,
            relay,
            mux,
            mux_out,
            by_node: HashMap::new(),
            current_peers: HashMap::from([(nid, np)]),
            nid,
            pk,
            ip,
            tun,
            _keep: (out_rx, tun_rx),
        }
    }

    /// Item 3 — a convicted direct carrier with a live session falls onto the
    /// DERP floor IN PLACE: the peer stays installed as a DERP relay entry on
    /// the SAME `Tunn`, so what leaves on `/derp` next is data of the live
    /// session and not a handshake that must first cross the relay (the
    /// 1.0–2.7 s second stall of every fall, lab 2026-11-12). The sweep
    /// still reports the loss, so the repair walk runs and probes direct
    /// again; and the entry keeps its standby sink, so a peer that has not
    /// fallen yet is still heard.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_convicted_direct_carrier_falls_onto_the_derp_floor_in_place() {
        let mut f = live_direct_pair().await;
        let tunn = f.wg.test_tunn_id(&f.pk);
        let now = Instant::now();
        f.by_node.insert(
            f.nid,
            Installed {
                since: now - Duration::from_secs(20),
                last_rx_at: now,
                poke: Some(PokeArm {
                    at: now
                        - crate::overlay::lifecycle::BUSINESS_POKE_DEADLINE
                        - Duration::from_secs(1),
                    from_major: false,
                    from_business: true,
                    from_confirm: false,
                }),
                ..Installed::base(f.pk, f.ip, DirectTier::Lan, now)
            },
        );
        let mut refresh = HashMap::new();
        let lost =
            f.rt.sweep_carrier_health(
                &mut f.wg,
                &mut f.by_node,
                &mut f.relay,
                &f.tun,
                &mut refresh,
                &f.current_peers,
                ForcedPoke::No,
            )
            .await;
        assert!(lost, "still a lost carrier: the repair walk must run");
        let e = f.by_node.get(&f.nid).expect("the peer stays installed");
        assert!(!e.is_direct && e.tier == DirectTier::Relay);
        assert_eq!(e.relay_kind, Some(RelayKind::Derp));
        assert_eq!(
            f.wg.test_tunn_id(&f.pk),
            tunn,
            "the same Tunn: no new session has to handshake over the relay"
        );
        assert!(
            f.relay.as_ref().unwrap().is_floored(&f.nid),
            "booked as this peer's floor"
        );

        // The next business packet leaves on /derp as DATA, at once.
        let mut pkt = vec![0u8; 20 + 64];
        pkt[0] = 0x45;
        pkt[3] = 84;
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&Ipv4Addr::new(100, 64, 9, 30).octets());
        pkt[16..20].copy_from_slice(&f.ip.octets());
        assert!(f.wg.send_to_peer(&f.pk, &pkt).await, "the session seals");
        let data = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let (_, frame) = f.mux_out.recv().await.expect("mux open");
                if frame[..32] == f.pk && frame.len() > 32 + 32 && frame[32..36] == [4, 0, 0, 0] {
                    break frame;
                }
            }
        })
        .await
        .expect("a data frame of the live session on /derp");
        assert!(data.len() >= 32 + 32 + pkt.len());

        // The sink it had on direct stays, with no hello while off direct.
        assert!(f.wg.has_standby_sink(&f.pk));
        let mut standby = HashMap::from([(f.pk, Some(Instant::now()))]);
        f.rt.sweep_standby(&mut f.wg, &f.by_node, &f.mux, &mut standby)
            .await;
        assert_eq!(standby.get(&f.pk), Some(&None), "kept, and no hello");
        let drops = f.mux.standby_drops();
        let mut copy = f.pk.to_vec();
        copy.extend_from_slice(crate::transport::derp::STANDBY_MAGIC);
        copy.extend_from_slice(&[4, 0, 0, 0]);
        copy.extend_from_slice(&[7u8; 60]);
        f.mux.deliver(&copy);
        assert_eq!(
            f.mux.standby_drops(),
            drops,
            "a late copy from the peer still has a sink"
        );
    }

    /// Item 3 — the demote-follow lands on the same in-place move: a peer
    /// relaying to us over `/derp` while we hold a live direct session with
    /// it has moved ITS half of that session, so ours follows on the same
    /// `Tunn` instead of answering with a new one.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_demote_follow_moves_the_live_session_onto_derp_in_place() {
        let mut f = live_direct_pair().await;
        let tunn = f.wg.test_tunn_id(&f.pk);
        f.by_node.insert(
            f.nid,
            Installed::base(
                f.pk,
                f.ip,
                DirectTier::Lan,
                Instant::now() - PROMOTE_FOLLOW_GRACE - Duration::from_secs(1),
            ),
        );
        let (tx, _rx) = mpsc::channel(4);
        let mut bq = RelayBuildQueue {
            in_flight: HashMap::new(),
            epoch: 0,
            tx,
        };
        let mut cooldown = HashMap::new();
        assert!(
            f.rt.demote_follow(
                f.pk,
                &mut f.wg,
                &mut f.by_node,
                &mut f.relay,
                &f.tun,
                &f.current_peers,
                &mut bq,
                &mut cooldown,
            )
            .await
        );
        let e = &f.by_node[&f.nid];
        assert!(!e.is_direct);
        assert_eq!(e.relay_kind, Some(RelayKind::Derp));
        assert_eq!(f.wg.test_tunn_id(&f.pk), tunn, "followed on the same Tunn");
        assert!(f.wg.has_standby_sink(&f.pk));
    }

    /// MeshHarbor B6 — a `Dormant` peer must never be convicted or poked by
    /// `sweep_carrier_health` or `scout_business_traffic` (`不反复拆建`), even
    /// when `since` and `last_rx_at` are artificially aged past every
    /// `HandshakeDeadline` and `RxStale` threshold; yet a `hard_dead` carrier
    /// is still reaped immediately.
    #[tokio::test]
    async fn b6_dormant_peer_survives_carrier_health_sweep_without_teardown_or_poke() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let pk = peer_kp.public.to_bytes();
        let nid = ObjectId::new();
        let ip = Ipv4Addr::new(100, 64, 9, 9);

        let (tx, _rx) = mpsc::channel(16);
        let tun: Arc<dyn TunIo> = Arc::new(NoopTun);
        let tf: TunFactory = {
            let t = tun.clone();
            Box::new(move |_, _, _| Ok(t.clone()))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), tx, tf, 1280);

        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        wg.set_on_demand_config(crate::overlay::on_demand::OnDemandConfig::enabled(
            Duration::from_millis(200),
        ));

        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let dst_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = dst_sock.local_addr().unwrap();
        wg.ensure_direct_demux(sock.clone());
        wg.add_direct_peer(sock, pk, ip, dst, true).await;
        assert_eq!(wg.peer_is_dormant(&pk), Some(true));

        let ancient = Instant::now() - Duration::from_secs(600);
        let mut inst = Installed::base(pk, ip, DirectTier::Lan, ancient);
        inst.last_rx_at = ancient;
        inst.bad_sweeps = 2;
        inst.poke = Some(PokeArm {
            at: ancient,
            from_major: true,
            from_business: true,
            from_confirm: false,
        });
        let mut by_node = HashMap::from([(nid, inst)]);
        let mut relay = None;
        let mut cooldown = HashMap::new();
        let current_peers = HashMap::new();
        let mut samples = HashMap::new();

        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        assert!(
            samples.is_empty(),
            "dormant peer is skipped by business scout"
        );

        let lost = rt
            .sweep_carrier_health(
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &mut cooldown,
                &current_peers,
                ForcedPoke::Major,
            )
            .await;
        assert!(
            !lost,
            "dormant peer must not be convicted by sweep_carrier_health"
        );
        assert!(by_node.contains_key(&nid), "dormant peer stays installed");
        let e = &by_node[&nid];
        assert_eq!(e.bad_sweeps, 0);
        assert!(!e.stalled);
        assert!(e.poke.is_none(), "stale poke cleared while dormant");
        assert_eq!(
            wg.peer_on_demand_snapshot(&pk).unwrap().wire_tx_packets,
            0,
            "sweep_carrier_health must not emit any poke packet on a dormant peer"
        );
    }

    /// MeshHarbor B6 R2 — when a peer wakes on a direct NAT carrier whose
    /// UDP pinhole has expired during `Dormant`, `check_and_note_waking_timeout`
    /// marks the carrier `hard_dead` once `waking_timeout` (default 6 s)
    /// elapses, and `sweep_carrier_health` immediately convicts and removes
    /// the dead direct carrier instead of waiting 90 s (`WAKING_CONNECTION_EXPIRED_GRACE_NS`).
    #[tokio::test]
    async fn b6_waking_timeout_marks_carrier_dead_and_triggers_immediate_health_sweep_conviction() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let pk = peer_kp.public.to_bytes();
        let nid = ObjectId::new();
        let ip = Ipv4Addr::new(100, 64, 9, 10);

        let (tx, _rx) = mpsc::channel(16);
        let tun: Arc<dyn TunIo> = Arc::new(NoopTun);
        let tf: TunFactory = {
            let t = tun.clone();
            Box::new(move |_, _, _| Ok(t.clone()))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), tx, tf, 1280);

        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        wg.set_on_demand_config(
            crate::overlay::on_demand::OnDemandConfig::enabled(Duration::from_millis(200))
                .with_waking_timeout(Duration::from_millis(120)),
        );

        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let blackhole_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = blackhole_sock.local_addr().unwrap();
        wg.ensure_direct_demux(sock.clone());
        wg.add_direct_peer(sock, pk, ip, dst, true).await;
        assert_eq!(wg.peer_is_dormant(&pk), Some(true));

        let inst = Installed::base(pk, ip, DirectTier::Srflx, Instant::now());
        let mut by_node = HashMap::from([(nid, inst)]);
        let mut relay = None;
        let mut cooldown = HashMap::new();
        let current_peers = HashMap::new();

        // Trigger outbound wakeup (`Dormant -> Waking`) with a business IPv4 packet.
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[3] = 28;
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[100, 64, 9, 1]);
        pkt[16..20].copy_from_slice(&ip.octets());
        assert!(wg.send_ip_packet(&pkt).await);
        assert_eq!(
            wg.peer_on_demand_phase(&pk),
            Some(crate::overlay::on_demand::OnDemandPhase::Waking)
        );

        // Before `waking_timeout` (120 ms) elapses, `sweep_carrier_health` keeps the waking carrier.
        let lost_early = rt
            .sweep_carrier_health(
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &mut cooldown,
                &current_peers,
                ForcedPoke::No,
            )
            .await;
        assert!(
            !lost_early,
            "waking peer before waking_timeout must not be convicted"
        );
        assert!(by_node.contains_key(&nid));

        // Wait past `waking_timeout` (120 ms): `tick_on_demand` inside
        // `sweep_carrier_health` marks the carrier `hard_dead` and convicts it
        // immediately, while preserving the buffered wakeup packet in
        // `pending_wake_queues` for the fallback carrier install.
        tokio::time::sleep(Duration::from_millis(160)).await;
        let lost_after = rt
            .sweep_carrier_health(
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &mut cooldown,
                &current_peers,
                ForcedPoke::No,
            )
            .await;
        assert!(
            lost_after,
            "waking peer past waking_timeout must be convicted immediately for relay fallback"
        );
        assert!(!by_node.contains_key(&nid));
    }

    /// MeshHarbor B6 R2 — an inbound `HandshakeInit` that wakes a `Dormant`
    /// peer must not increment `reinit_seen` (`#22` rapid re-initiation
    /// pressure against an established session), and `scout_business_traffic`
    /// must immediately synchronize `Installed::hs_done` and return `true`
    /// (`view_changed`) on both `Active -> Dormant` (`hs_done: true -> false`)
    /// and `Dormant -> Active` (`hs_done: false -> true`) transitions.
    #[tokio::test]
    async fn b6_dormant_inbound_wake_does_not_trip_reinit_pressure_and_scout_syncs_hs_done() {
        let kp_a = WgKeypair::generate();
        let kp_b = WgKeypair::generate();
        let pk_a = kp_a.public.to_bytes();
        let pk_b = kp_b.public.to_bytes();
        let nid_a = ObjectId::new();
        let ip_a = Ipv4Addr::new(100, 64, 9, 21);
        let ip_b = Ipv4Addr::new(100, 64, 9, 22);

        let (tx, _rx) = mpsc::channel(16);
        let tun: Arc<dyn TunIo> = Arc::new(NoopTun);
        let tf: TunFactory = {
            let t = tun.clone();
            Box::new(move |_, _, _| Ok(t.clone()))
        };
        let rt_b = OverlayRuntime::new_relay(kp_b.clone(), tx, tf, 1280);

        let (mut wg_a, _rx_a) = WgDevice::new(kp_a.secret.clone());
        let (mut wg_b, _rx_b) = WgDevice::new(kp_b.secret.clone());
        let cfg = crate::overlay::on_demand::OnDemandConfig::enabled(Duration::from_millis(120));
        wg_a.set_on_demand_config(cfg);
        wg_b.set_on_demand_config(cfg);

        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();
        wg_a.ensure_direct_demux(sock_a.clone());
        wg_b.ensure_direct_demux(sock_b.clone());
        wg_a.add_direct_peer(sock_a.clone(), pk_b, ip_b, addr_b, true)
            .await;
        wg_b.add_direct_peer(sock_b.clone(), pk_a, ip_a, addr_a, true)
            .await;

        let mut inst_a = Installed::base(pk_a, ip_a, DirectTier::Srflx, Instant::now());
        inst_a.hs_done = false;
        let mut by_node = HashMap::from([(nid_a, inst_a)]);
        let mut samples = HashMap::new();

        // Repeatedly wake `wg_b` from `Dormant` via outbound packet from `wg_a`
        // (6 times > REINIT_PRESSURE_THRESHOLD = 5) and verify `wg_b` never
        // accumulates `reinit_seen` from legitimate dormant wakeups.
        for _ in 0..6 {
            assert_eq!(wg_b.peer_is_dormant(&pk_a), Some(true));
            let mut pkt = vec![0u8; 28];
            pkt[0] = 0x45;
            pkt[3] = 28;
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&ip_a.octets());
            pkt[16..20].copy_from_slice(&ip_b.octets());
            assert!(wg_a.send_ip_packet(&pkt).await);

            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if wg_b.peer_handshake_done(&pk_a) == Some(true) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(wg_b.peer_handshake_done(&pk_a), Some(true));
            assert_eq!(
                wg_b.peer_take_reinits(&pk_a),
                0,
                "inbound HandshakeInit waking a Dormant peer must not bump reinit_seen"
            );

            // `scout_business_traffic` immediately observes `hs_done: false -> true`.
            assert!(
                rt_b.scout_business_traffic(&mut wg_b, &mut by_node, &mut samples),
                "scout_business_traffic must report view_changed on Dormant -> Active"
            );
            assert!(by_node[&nid_a].hs_done);

            // Wait for both peers to return to `Dormant`.
            let d_deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < d_deadline {
                if wg_a.peer_is_dormant(&pk_b) == Some(true)
                    && wg_b.peer_is_dormant(&pk_a) == Some(true)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(wg_b.peer_is_dormant(&pk_a), Some(true));
            assert!(
                rt_b.scout_business_traffic(&mut wg_b, &mut by_node, &mut samples),
                "scout_business_traffic must report view_changed on Active -> Dormant"
            );
            assert!(!by_node[&nid_a].hs_done);
        }
    }

    #[tokio::test]
    async fn backbone_only_flip_immediately_retires_established_direct_carrier_and_pending_probes()
    {
        let mut f = live_direct_pair().await;
        let now = Instant::now();
        f.by_node.insert(
            f.nid,
            Installed {
                hs_done: true,
                ..Installed::base(f.pk, f.ip, DirectTier::Lan, now)
            },
        );
        assert!(
            f.by_node[&f.nid].is_direct,
            "precondition: peer has an established healthy direct carrier"
        );
        assert!(f.wg.is_connected(&f.pk).await);
        assert!(f.wg.peer_handshake_done(&f.pk).is_some());

        // Also seed an in-flight direct upgrade probe so reconciliation must drop both.
        let probe_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let probe_dst_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let probe_dst = probe_dst_sock.local_addr().unwrap();
        let cfg_before = peer_config_from_netmap(&f.current_peers[&f.nid]).unwrap();
        let mut upgrade_probes = HashMap::new();
        f.rt.start_upgrade_probe(
            &mut f.wg,
            &mut upgrade_probes,
            f.nid,
            &cfg_before,
            probe_sock,
            probe_dst,
            DirectTier::Lan,
            now,
        )
        .await;
        assert!(f.wg.has_direct_probe(&f.pk));
        assert!(upgrade_probes.contains_key(&f.nid));

        // Flip peer to stripped `backbone_only = true` (simulating cross_border_restricted = true).
        let mut restricted_peer = f.current_peers[&f.nid].clone();
        restricted_peer.backbone_only = true;
        restricted_peer.endpoints.clear();
        restricted_peer.lan_endpoints.clear();
        restricted_peer.srflx_endpoints.clear();
        restricted_peer.supports_derp = false;
        restricted_peer.supports_derp_floor = false;
        restricted_peer.supports_forced_derp = false;
        restricted_peer.supports_relay_single = false;
        restricted_peer.relay_strategy = None;
        f.current_peers.insert(f.nid, restricted_peer.clone());

        let (tx, _rx) = mpsc::channel(4);
        let mut relay_bq = RelayBuildQueue {
            in_flight: HashMap::new(),
            epoch: 0,
            tx,
        };
        f.rt.install_peers(
            &mut f.wg,
            &mut f.by_node,
            &mut f.relay,
            &f.tun,
            &[restricted_peer],
            None,
            &mut upgrade_probes,
            &mut relay_bq,
            "netmap",
        )
        .await;

        assert!(
            !f.by_node.contains_key(&f.nid),
            "established direct carrier MUST be immediately retired when backbone_only flips true"
        );
        assert!(
            f.wg.peer_handshake_done(&f.pk).is_none(),
            "direct WG peer MUST be removed from WgDevice"
        );
        assert!(
            !f.wg.has_direct_probe(&f.pk) && !upgrade_probes.contains_key(&f.nid),
            "pending direct upgrade probe MUST be cancelled"
        );
    }

    #[tokio::test]
    async fn pending_turn_build_without_installed_carrier_is_invalidated_and_rejected_on_backbone_only_full_and_delta()
     {
        let mut f = live_direct_pair().await;
        // Ensure NO carrier is installed (`by_node` empty) when an off-loop TURN build is pending.
        f.by_node.clear();
        f.wg.remove_peer(&f.pk).await;

        let mut restricted_peer = f.current_peers[&f.nid].clone();
        restricted_peer.backbone_only = true;
        restricted_peer.endpoints.clear();
        restricted_peer.lan_endpoints.clear();
        restricted_peer.srflx_endpoints.clear();
        f.current_peers.insert(f.nid, restricted_peer.clone());

        let (tx, _rx) = mpsc::channel(4);
        let mut relay_bq = RelayBuildQueue {
            in_flight: HashMap::new(),
            epoch: 0,
            tx,
        };
        let (atx, _arx) = mpsc::channel(4);
        let mut alloc_q = RelayAllocQueue {
            in_flight: HashMap::new(),
            epoch: 0,
            tx: atx,
        };
        let mut upgrade_probes = HashMap::new();

        // 1. Full/delta netmap `retire_forbidden_backbone_carriers` with `by_node` empty:
        //    must invalidate pending `relay_bq` epoch!
        let ep_delta = relay_bq.stamp(f.nid);
        assert!(relay_bq.in_flight.contains_key(&f.nid));
        f.rt.retire_forbidden_backbone_carriers(
            &mut f.wg,
            &mut f.by_node,
            &f.tun,
            &mut f.relay,
            &mut relay_bq,
            &mut alloc_q,
            &mut upgrade_probes,
            &f.current_peers,
        )
        .await;
        assert!(
            !super::should_commit_built_relay(
                &mut relay_bq,
                &f.current_peers,
                &f.rt.path_trial_managed,
                f.nid,
                ep_delta,
                RelayKind::Turn,
            ),
            "pending TURN build must be invalidated by retire_forbidden_backbone_carriers even with no installed carrier"
        );

        // 2. Full/delta `install_peers` with `by_node` empty: must also invalidate `relay_bq`!
        let ep_full = relay_bq.stamp(f.nid);
        f.rt.install_peers(
            &mut f.wg,
            &mut f.by_node,
            &mut f.relay,
            &f.tun,
            &[restricted_peer],
            None,
            &mut upgrade_probes,
            &mut relay_bq,
            "netmap",
        )
        .await;
        assert!(!relay_bq.take_if_current(&f.nid, ep_full));

        // 3. Even if an epoch token were still current on arrival, `should_commit_built_relay`
        //    rejects non-Org completions (`Turn` and `Derp`) for `backbone_only` peers while allowing `Org`.
        let ep_turn = relay_bq.stamp(f.nid);
        assert!(!super::super::should_commit_built_relay(
            &mut relay_bq,
            &f.current_peers,
            &f.rt.path_trial_managed,
            f.nid,
            ep_turn,
            RelayKind::Turn,
        ));
        let ep_derp = relay_bq.stamp(f.nid);
        assert!(!super::super::should_commit_built_relay(
            &mut relay_bq,
            &f.current_peers,
            &f.rt.path_trial_managed,
            f.nid,
            ep_derp,
            RelayKind::Derp,
        ));
        let ep_org = relay_bq.stamp(f.nid);
        assert!(super::should_commit_built_relay(
            &mut relay_bq,
            &f.current_peers,
            &f.rt.path_trial_managed,
            f.nid,
            ep_org,
            RelayKind::Org,
        ));
    }

    #[test]
    fn installed_carrier_gen_increments_and_fences_same_via_direct_roam() {
        let now = Instant::now();
        let peer = ObjectId::new();
        let pk = [7u8; 32];
        let ip = Ipv4Addr::new(100, 64, 0, 7);

        let first = Installed::base(pk, ip, DirectTier::Lan, now);
        let roamed = Installed::base(pk, ip, DirectTier::Public, now + Duration::from_secs(1));
        assert!(
            roamed.carrier_gen > first.carrier_gen,
            "every carrier install/roam must bump carrier_gen monotonically ({} -> {})",
            first.carrier_gen,
            roamed.carrier_gen
        );

        let mut rx_loss = super::rx_loss::RxLoss::default();
        rx_loss.note_with_gen(
            peer,
            super::rx_loss::Via::Direct,
            first.carrier_gen,
            (100, 100),
            now,
        );
        rx_loss.note_with_gen(
            peer,
            super::rx_loss::Via::Direct,
            first.carrier_gen,
            (400, 250),
            now + Duration::from_secs(1),
        );
        // Same-Via Direct roam bumps `carrier_gen` -> transition delta with a
        // huge apparent loss jump is fenced rather than triggering a false suspect.
        rx_loss.note_with_gen(
            peer,
            super::rx_loss::Via::Direct,
            roamed.carrier_gen,
            (1500, 500),
            now + Duration::from_secs(3),
        );
        assert!(
            rx_loss
                .direct_loss_suspect_at(&peer, now + Duration::from_secs(3))
                .is_none(),
            "same-Via Direct roam with bumped carrier_gen must fence the prior loss window"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn relay_blackhole_triggers_fast_business_poke_and_convicts_in_seconds() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = super::super::tests::MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let ip = Ipv4Addr::new(100, 64, 0, 88);
        let pk = peer_kp.public.to_bytes();
        wg.add_direct_peer(sock.clone(), pk, ip, dead, true).await;
        wg.test_latch_handshake_done(&pk);

        let nid = ObjectId::from_bytes([88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut by_node = HashMap::new();
        by_node.insert(
            nid,
            Installed {
                since: Instant::now() - Duration::from_secs(30),
                last_rx_at: Instant::now(),
                relay_kind: Some(RelayKind::Derp),
                ..Installed::base(pk, ip, DirectTier::Relay, Instant::now())
            },
        );
        assert!(!by_node[&nid].is_direct);

        // Unanswered business traffic on a RELAY carrier arms a fast business poke.
        let mut samples = HashMap::new();
        wg.test_set_ip_traffic(&pk, 10, 10);
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        wg.test_set_ip_traffic(&pk, 11, 10);
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        wg.test_set_ip_traffic(&pk, 12, 10);
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        assert!(
            by_node[&nid].poke.is_some_and(|p| p.from_business),
            "relay carrier with unanswered business traffic must arm a fast business poke"
        );

        // Age the unanswered relay poke just past RELAY_BUSINESS_POKE_DEADLINE (~6 s,
        // far below 45 s handshake deadline and 90 s rx-stale): sweep convicts it.
        by_node.get_mut(&nid).unwrap().poke.as_mut().unwrap().at =
            Instant::now() - crate::overlay::lifecycle::RELAY_BUSINESS_POKE_DEADLINE
                - Duration::from_millis(50);
        let tun: Arc<dyn TunIo> = tun_mock;
        let mut relay_refresh = HashMap::new();
        let mut relay: Option<RelayCoordinator> = None;
        let current_peers: HashMap<ObjectId, NetmapPeer> = HashMap::new();
        let lost = rt
            .sweep_carrier_health(
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &mut relay_refresh,
                &current_peers,
                ForcedPoke::No,
            )
            .await;
        assert!(lost, "silent relay blackhole must convict promptly");
        assert!(!by_node.contains_key(&nid));
    }

    #[test]
    fn high_rtt_direct_carrier_scales_business_watch_and_early_standby() {
        let base = super::super::BUSINESS_WATCH_UNANSWERED;
        assert_eq!(super::super::adaptive_business_watch_window(base, None), base);
        assert!(
            super::super::adaptive_business_watch_window(base, Some(1_000))
                >= Duration::from_millis(2_000),
            "1000 ms RTT must not false-arm at 400 ms"
        );
        assert!(
            super::super::adaptive_early_standby_after(Some(1_200))
                >= Duration::from_millis(2_400)
        );
        assert!(
            super::super::adaptive_standby_arm_after(Some(1_200))
                >= Duration::from_millis(2_000)
        );
    }
}
