# FR-142 — A member whose network cuts its UDP reaches its org relay over `/derp`

## Status

In progress — claimed 2026-12-11. P1–P3 shipped in **0.6.2** (server deployed
and agent published 2026-12-11 18:30–18:33 SGT; every zone gateway rolled
by 19:10). AC1, AC2 and AC5 verified in the field; AC3–AC4 open (see the field log
and [Known gaps](#known-gaps-field-062)).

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
| P4 | Field: a UDP-hostile device ↔ CN-zone peer, shown failing on the current deploy first | — | AC1, AC2 passed on 0.6.2 (2026-12-11); AC3–AC4 open |
| P5 | Docs: `docs/overlay-org-relay-derp-bridge.md`, `docs/README.md` row | — | done |

## Acceptance criteria

- [x] AC1 — On a device whose network cuts UDP flows to org relays (field, or
      a test device with an nftables rule dropping UDP flows after a few
      packets), a peer in another `router_only` zone goes from `blocked` on
      the current deploy to connected (`relay:org/tcp`) after the roll; both
      runs recorded. *(2026-12-11, 0.6.2: in-network flow cut 0/21 `blocked`
      with the member's switch off → 21/21 `relay:org/tcp` with it on;
      first-packet block 20/21. The local send-refusal variant is a known
      gap, below.)*
- [x] AC2 — The same device's log shows the mark ("this network cuts our UDP
      flows to org relays") and, after the backoff, a UDP retry (never
      ratchet).
      *(2026-12-11: marked 19:29:38 SGT, lapsed 19:34:38; all three CN-zone
      peers back on `relay:org/udp` at 20:29:26, when their `/derp` sessions
      ended, with no new mark. The retry waits for the next bind — gap G4.)*
- [ ] AC3 — A device on a healthy network never marks: its org-relay legs
      stay `relay:org` (UDP), checked on a fleet sample after the roll.
- [ ] AC4 — A relay that is not serving the bridge (older build, or kill
      switch) never gets a `RMORGR01` frame: the server omits
      `relay_derp_bridge` for it (unit-tested; field: hub flag read on a
      gateway with the switch off).
- [x] AC5 — Docs: `docs/overlay-org-relay-derp-bridge.md` in house style
      (mermaid, tables, `file:line` anchors) and a `docs/README.md` index row.
      *(2 mermaid diagrams, 15 anchors, index row — 2026-12-11.)*

## Open decisions

- Per-gateway real TLS certificates (a gateway TCP hop the network would
  keep) — out of scope; `/derp` already exists and is already trusted.
- Path trials (`OverlayPathTrialStart`) carry their own grant and stay
  UDP-only in v1.

## Out of scope

- Strict CN-zone devices: they hold no `/derp` socket by design (FR-124).
- Same-session transport cutover.
- Persisting the hostility mark across restarts.

## Known gaps (field, 0.6.2)

| # | Gap | Evidence | Cost today | Next step |
|---|---|---|---|---|
| G1 | **A local send refusal is not booked.** A host firewall that lets a flow's first packets out and then refuses the socket's sends (`EPERM`) kills the leg through the health sweep's *send hard-errored* path (`runtime/establish.rs`, `DeathReason::HardDead` → `drop_dead_org_session`), which never reaches `scan_org_liveness`, so the mark is never set | 0.6.2, 18:43–18:48 SGT: output-side `ct original packets gt 3` rule → every org leg hard-errored every ~35 s, no mark, the CN peer `blocked` (0/22) | Same as 0.6.1 for that variant. An in-network cut (what DPI does) and a first-packet block are both covered | Have the UDP leg record that its last send failed with an OS refusal (not our own `close()`, which also fails sends after a revoke), and book that death as early in the `HardDead` branch. Not a fix to rush: a revoke-closed young session must not count |
| G2 | **`/derp` legs use the UDP liveness round.** A round of 3 unanswered binds (~1.6 s) convicts a `/derp` leg on an ordinary TCP stall | 4 `/derp`-leg deaths in 6 min on the test node while marked (ages 37–268 s); each re-bound over `/derp` at once, so probes still read 20/21 | A brief blip per death | A longer round for `over_derp` legs |
| G3 | **One restart-time mark on a healthy gateway.** A CN gateway marked once 8 s after its own restart: two sessions to the other CN gateway's relay went silent 5 s after their bind, while that relay installed 92 re-minted sessions in 20 s | 19:05:42 SGT, during the release roll; the mark lapsed at 19:10:42 and the gateway had 0 `relay:org/tcp` legs at the AC3 check | ≤ 5 min of `/derp`-first binds to bridged relays, on a restart | Find why those binds went unanswered before choosing a fix (a start grace would delay the real case at boot) |
| G4 | **A lapse changes only the next bind.** Once the network heals and the mark lapses, a healthy `/derp` leg is kept until its session ends (`MAX_LIFETIME_SECS`, 1 h), so the pair stays on the slower path that long. Not a ratchet, but not the relentless re-upgrade the other tiers get | 19:29–20:29 SGT (AC2 run): mark lapsed 19:34:38; all three CN peers still `relay:org/tcp` at 19:50:55, back on `relay:org/udp` at 20:29:26 (session end) | Up to 1 h at `/derp` latency (here ~230 ms against ~123 ms) after the network heals | On lapse, re-request the org session of every pair whose leg is `/derp`, make-before-break: bind UDP and keep `/derp` until the UDP leg answers |

## Field verification log

| When (SGT) | Build | Test | Result |
|---|---|---|---|
| 2026-12-11 16:50–17:20 | 0.6.1 | flow-kill probes from the affected device (table above) | UDP, TCP and self-signed TLS all cut within seconds; centre `/derp` sustained |
| 2026-12-11 17:56–17:58 | 0.6.1 (current deploy) | **AC1 control.** A non-CN-zone Linux node (userspace netstack mode) gets a temporary nftables rule letting each UDP flow to `:3478` send only 3 packets (auto-removed); its peer is a CN-zone node | `ping` 0/100; the peer reads `blocked`; 1 553 packets dropped by the rule. After removal the pair took ~4 min to come back (`relay:org/udp`, 115 ms) |
| 2026-12-11 18:03–18:05 | 0.6.1 (current deploy) | AC1 control again with the userspace probe (`mh ping` every ~13 s for 2 min; plain `ping` is not meaningful in netstack mode) | `mh ping` **0/9**; the peer reads `stalled`; 2 097 drops. Healthy baseline minutes earlier: 6/6 at ~115 ms |
| 2026-12-11 18:30–18:40 | 0.6.2 | Server deployed (18:30), agent published (18:33); the six non-CN gateways rolled one at a time, the Centre's second gateway last | Each back in ≤ 6 s with `server connected`; all six advertise `org-relay-derp` (read from the server's capability record) and log "taking members over /derp"; fleet 25/27 online before and after |
| 2026-12-11 18:43–18:48 | 0.6.2 | Test node on 0.6.2, healthy baseline `mh ping` 6/6 at ~123 ms `relay:org/udp`. **Output-side** rule again (`udp dport 3478 ct original packets gt 3 drop`: from the 4th packet the node's own sends fail with `EPERM`) | **Still `blocked`, 0/22.** Every org leg "send hard-errored" every ~35 s and no mark was set — gap G1. After removal ~4 min to `relay:org/udp`, as on 0.6.1 |
| 2026-12-11 18:53–18:57 | 0.6.2 | **AC1 after.** **Input-side** rule (`udp sport 3478 ct reply packets gt 3 drop`: the relay's replies stop after 3 while our sends still succeed — the in-network cut the affected device showed) | Mark 7 s after the rule ("this network cuts our UDP flows…", `backoff_s=300`); every CN-zone peer `relay:org/tcp` from the first probe at +10 s; **`mh ping` 21/21** (190–326 ms, against 123 ms over UDP); 397 drops |
| 2026-12-11 18:58–19:02 | 0.6.2 | First-packet block (`udp dport 3478 drop`: no UDP to any relay at all) | Mark ("drops our UDP binds") at +5 s; `relay:org/tcp` from +23 s; **20/21** (the miss was the probe at +13 s) |
| 2026-12-11 19:02–19:10 | 0.6.2 | CN gateways, the Centre gateway and the IPLC line node rolled one at a time | All back in ≤ 6 s; fleet 25/27 online, 11 on 0.6.2 |
| 2026-12-11 19:10–19:13 | 0.6.2 | Post-roll sweep from a member: `mh exec` + overlay ping to 9 nodes; **AC3 sample** of the 10 gateways (marks in the log, `relay:org/tcp` vs `relay:org/udp` legs) | exec 9/9, overlay ping 8/9 at first — the miss, a CN peer momentarily `stalled`, answered 3/3 at 57 ms on re-check. 9 gateways never marked, 0 `relay:org/tcp`, 11–23 UDP org legs each; one CN gateway marked once at its own restart — gap G3 |
| 2026-12-11 19:16–19:26 | 0.6.2, member switch **off** | **AC1 control on the same build.** `MESHHARBORD_OVERLAY_ORG_RELAY_DERP=0` on the test node (systemd drop-in under `/run`, auto-undo timer), the same input-side rule | **0/21, `blocked` throughout**; 5 730 drops. Switch removed and daemon restarted: `relay:org/udp` 124 ms within 30 s |
| 2026-12-11 19:29–19:51 | 0.6.2 | **AC2.** The input-side rule for 70 s, then removed; the three CN-zone peers' carriers read every 20 s for 20 min | Mark at +7 s (`backoff_s=300`), all three `relay:org/tcp` by +10 s; rule off at +70 s; the mark lapsed at 19:34:38, but all three stayed `relay:org/tcp` through 19:50:55 — their `/derp` legs stayed healthy (one unrelated `/derp`-leg death in the window), and a lapse changes only the next bind. Gap G4; AC2 open |
| 2026-12-11 20:29 | 0.6.2 | AC2, continued: the same three peers read once their `/derp` sessions reached their lifetime | All three `relay:org/udp`, `mh ping` 118 ms; no new mark since 19:29:39 — the UDP retry came with the next bind (never ratchet); AC2 ticked, G4 stands |
