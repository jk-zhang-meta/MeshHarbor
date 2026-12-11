# FR-142 — A member whose network cuts its UDP reaches its org relay over `/derp`

## Status

In progress — claimed 2026-12-11. P1–P3 implemented and unit-tested; field
verification pending.

## Goal

A device on a network that lets UDP flows start and then cuts them (a campus
or hotel middlebox, a DPI box) must still reach peers in another
`router_only` zone. Today it cannot: its org-relay leg binds, dies seconds
later, re-mints, and the pair shows `blocked` to the other zone, because a
cross-zone pair has no DERP floor under it.

## Field evidence (2026-12-11)

A temporary device on a campus network in Europe, zone `non-cn`, showed
`blocked` to every CN-zone peer. From the device:

| Probe (device → non-CN gateway) | Result |
|---|---|
| UDP `:3478`, org-relay probes only (64 B / 700 ms) | echoes for 5.1 s, then nothing |
| UDP `:3478`, probes + 10 pps data (WG-shaped or random) | dies after the first echo (0.4 s) |
| plain TCP echo on a high port, with or without the `MHRLY1` preamble | dies after ~1 KB (0.4–0.6 s); the socket still reads "connected" |
| TLS, self-signed, no SNI | dies after ~12.6 KB (4.2 s) |
| TLS, self-signed, SNI = the product domain | dies after ~4 KB (1.2 s) |
| the centre's `/derp` (valid certificate) | sustained; in-zone peers ride `relay:derp/tcp` at 366–461 ms |

The same probes from a control host completed their 10 s runs. Second
gateway, same pattern. The device's log over one hour: 1357 hard-errored
relay sends, 298 `REKEY_TIMEOUT` handshakes, 37 "management path: entry
unreachable".

**Conclusion.** The network sustains only TLS to well-known, validly
certified services. A gateway TCP or TLS hop — the first design, reviewed and
approved — would die there just like the UDP leg did. The one transport this
device keeps is its existing `/derp` socket to the centre.

## Key design

```mermaid
sequenceDiagram
    participant M as Member (UDP cut)
    participant C as Centre /derp
    participant G as Member's zone gateway (org relay)
    participant P as Other member / backbone
    Note over M: 2 UDP carriers died < 30 s after bind, within 120 s<br/>→ UDP to org relays marked hostile (5 → 30 min)
    M->>C: [G pubkey ‖ RMORGR01 ‖ Bind]
    C->>G: [M pubkey ‖ RMORGR01 ‖ Bind]
    Note over G: side source = 100::/64 address from (M pubkey, VNI)<br/>same RelayServer, same HMAC bind, same session table
    G->>C: [M pubkey ‖ RMORGM01 ‖ Challenge]
    C->>M: [G pubkey ‖ RMORGM01 ‖ Challenge]
    M->>G: Answer (via C)
    M-->>P: WG ciphertext ⇄ G ⇄ UDP member / backbone
```

1. **Transport.** A member leg rides the member's own `/derp` mux, addressed
   to the relay node's WG public key (the DERP identity). Two magics keep the
   frames out of every other consumer
   (`crates/tunnel-core/src/transport/derp.rs`): `RMORGR01` member → relay
   (to the relay server's sink, `DerpMux::set_org_relay_sink`) and `RMORGM01`
   relay → member (to the session route `DerpMux::org_member_route(relay,
   vni)`). A miss is a counted drop (`org_drops`), never `Unrouted` — that
   would send the runtime after a WG peer that never demoted.
2. **The centre still carries ciphertext only.** The bytes are the org-relay
   frames the member would have sent over UDP: control MACs and WireGuard
   ciphertext. The DERP ACL is unchanged
   (`crates/modules/network/src/derp_acl.rs` `permits`): a member's leg relay
   is its own zone's gateway, so the same-zone rule admits it; a
   `central_relay_denied` (strict CN) device holds no `/derp` socket and never
   takes this path.
3. **The relay server is the same server.** `RelayServer::with_side_channel`
   (`crates/tunnel-core/src/overlay/orgrelay/server.rs`) adds one bounded
   ingress to its single serve loop. A side member's source is
   `side_addr(pubkey, vni)`, a stable IPv6 address in `100::/64` (RFC 6666
   discard-only). The relay's UDP socket is IPv4, so no datagram can carry
   such a source, and the loop rejects one if it ever did; the side channel
   accepts nothing else. Bind, HMAC, cookies, rate limits, sessions and the
   backbone are untouched; a frame to a side address leaves by the side
   channel with `try_send`, so a slow `/derp` costs frames, never the loop.
4. **The daemon bridges** (`agents/meshharbord/src/relay_server.rs`
   `derp_bridge_loop`): every 2 s it finds the primary org's mux (weakly held;
   a restart replaces it) and arms the sink; it maps side address → pubkey
   (≤ 8192, 10 min idle); it advertises `org-relay-derp` only while the
   listener is up AND its sink is on a live mux (`derp_bridge_ready`).
5. **The server offers it only to a relay that can take it.**
   `RpcCap::OrgRelayDerp` (`org-relay-derp`, equality-matched like every
   verb) is recorded per connection in the fleet hub
   (`set_agent_org_relay_derp_support`, hello and heartbeat).
   `member_message` (`crates/modules/network/src/org_relay.rs`) reads it LIVE
   for each member's own leg relay at every push and sets
   `relay_derp_bridge` on `rc:overlay.relay_session` (omitted when false, so
   the wire is unchanged for every existing session). An older relay never
   receives a `RMORGR01` frame — its mux would read it as a demoted peer.
6. **The member decides, from its own evidence**
   (`crates/tunnel-core/src/overlay/orgrelay/hostility.rs`): a UDP carrier
   that dies < 30 s after its bind is an early death, and so is a UDP bind no
   endpoint answered (a first-packet blackhole never lets a carrier bind); 2
   within 120 s mark UDP hostile for 5 min, doubling to 30 min on each
   re-mark; a UDP carrier whose relay is still heard ≥ 60 s after its bind
   contradicts the mark and clears it with the backoff (age alone does not:
   an idle leg on a cut flow just grows old); a major network change clears
   everything. **Never
   ratchet:** when the mark lapses the next bind tries UDP again.
7. **No same-session cutover.** While marked, a session that offers the
   bridge binds over `/derp` first (`spawn_org_bind`), then UDP if that
   fails. The existing death path stays as is (drop the session → re-request
   → a fresh session binds over `/derp`). Rebinding a live session onto a new
   transport would overwrite the relay's `bound[i]` — a cutover the relay
   cannot tell from an attack.
8. **No false blame.** A `/derp` leg's death, and a UDP death while the mark
   is on and the bridge is available, are not reported as
   `org_relay_dead`: the relay is fine, the path was cut. Reporting it would
   steer the pair away from the one relay it can use.
9. **Rendering.** A `/derp` leg is `RelayKind::Org` with
   `RelayTransport::Tcp`: `mh peers` shows `relay:org/tcp`.
10. **Carrier class at the centre.** A bridged frame wraps WireGuard (or the
    relay's bind exchange), so the centre's `/derp` exempts it from the
    ~3 Mbit/s tunnel shaper meant for QUIC tunnels
    (`crates/remote_control/src/derp_frame.rs` `org_bridge_inner`); for the
    relay allowance it is bulk only when it wraps WG transport data. Loss on
    a `/derp` leg is never reported as `sustained_udp_loss`.

### Review (Codex, static) — what was taken, what was not

| Finding | Decision |
|---|---|
| Bridge readiness never re-announced after the hello | fixed: the heartbeat compares it |
| A retiring bridge could clear its replacement's sink | fixed: clear only a matching sender |
| `/derp` try could eat the UDP bind window | fixed: UDP gets the remainder |
| One identity could fill the side-member table | fixed: ≤ 256 per `/derp` identity |
| Age alone cleared the mark | fixed: the relay must be heard ≥ 60 s in |
| `/derp`-leg loss booked as UDP loss | fixed: not reported, no demotion |
| Tunnel shaper caps the bridge at ~3 Mbit/s | fixed: carrier class at the centre |
| Side → UDP forward could stall the relay loop | fixed: `try_send_to` |
| Old build reached during a rollback | accepted: discarded or a brief DERP follow, self-heals (see the doc's rollback note) |
| A dead bridge keeps winning the next mint | accepted for v1: `/derp` binds that fail fall through to UDP, whose failures are reported as before |
| Pod split between member and gateway `/derp` | not applicable to the single-pod deployment; follow-up for multi-pod |
| `mh peers --json` shows a synthetic endpoint | cosmetic; follow-up |

## Phases

| Phase | What | Kill switch | Status |
|---|---|---|---|
| P1 | Wire: `org-relay-derp` verb, `relay_derp_bridge` on the push, hub flag, live per-leg computation | relay stops advertising (`MESHHARBORD_OVERLAY_ORG_RELAY_DERP=0` on the relay) | implemented, unit-tested |
| P2 | Relay: side channel in `RelayServer`, daemon bridge, honest advertisement | same, on the relay | implemented, unit-tested |
| P3 | Member: hostility tracker, `/derp` leg (`DerpLeg`, `bind_derp`, `OrgRelayConn::over_derp`), bind order, no-blame death | `MESHHARBORD_OVERLAY_ORG_RELAY_DERP=0` on the member: never marks, binds UDP only | implemented, unit-tested |
| P4 | Field: a UDP-hostile device ↔ CN-zone peer, shown failing on the current deploy first | — | pending |
| P5 | Docs: `docs/overlay-org-relay-derp-bridge.md`, `docs/README.md` row | — | pending |

## Acceptance criteria

- [ ] AC1 — On a device whose network cuts UDP flows to org relays (field, or
      a test device with an nftables rule dropping UDP flows after a few
      packets), a peer in another `router_only` zone goes from `blocked` on
      the current deploy to connected (`relay:org/tcp`) after the roll; both
      runs recorded.
- [ ] AC2 — The same device's log shows the mark ("this network cuts our UDP
      flows to org relays") and, after the backoff, a UDP retry (never
      ratchet).
- [ ] AC3 — A device on a healthy network never marks: its org-relay legs
      stay `relay:org` (UDP), checked on a fleet sample after the roll.
- [ ] AC4 — A relay that is not serving the bridge (older build, or kill
      switch) never gets a `RMORGR01` frame: the server omits
      `relay_derp_bridge` for it (unit-tested; field: hub flag read on a
      gateway with the switch off).
- [ ] AC5 — Docs: `docs/overlay-org-relay-derp-bridge.md` in house style
      (mermaid, tables, `file:line` anchors) and a `docs/README.md` index row.

## Open decisions

- Per-gateway real TLS certificates (a gateway TCP hop the network would
  keep) — out of scope; `/derp` already exists and is already trusted.
- Path trials (`OverlayPathTrialStart`) carry their own grant and stay
  UDP-only in v1.

## Out of scope

- Strict CN-zone devices: they hold no `/derp` socket by design (FR-124).
- Same-session transport cutover.
- Persisting the hostility mark across restarts.

## Field verification log

| When (SGT) | Build | Test | Result |
|---|---|---|---|
| 2026-12-11 16:50–17:20 | 0.6.1 | flow-kill probes from the affected device (table above) | UDP, TCP and self-signed TLS all cut within seconds; centre `/derp` sustained |
