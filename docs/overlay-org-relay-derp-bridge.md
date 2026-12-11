# Org relay over `/derp` — when a member's network cuts its UDP

Some networks let a UDP flow start and then cut it: the first packets pass, a
bind succeeds, and a few seconds later the flow is gone for good, whatever it
carries. Others drop UDP from the first packet. On such a network an org-relay
member leg ([peer relays](peer-relays.md)) binds, dies, re-mints and dies again,
and a pair in another `router_only` zone — which has no DERP floor under it —
shows `blocked`.

FR-142 gives that member one more transport for its leg: the `/derp` socket it
already holds to the centre. The relay is the same relay, the session is the
same session, the bind is the same bind. Only the wire under the member's leg
changes.

> Design record and field evidence:
> [`fr/FR-142-udp-hostile-hop-derp-bridge.md`](fr/FR-142-udp-hostile-hop-derp-bridge.md).

```mermaid
flowchart LR
    M["member<br/>(UDP cut)"]
    C["centre /derp<br/>(ciphertext only)"]
    subgraph G["zone gateway (org relay)"]
        B["derp_bridge_loop"]
        R["RelayServer<br/>same session table"]
    end
    P["other member<br/>or backbone"]
    M -- "RMORGR01 frames" --> C
    C -- "RMORGR01" --> B
    B -- "side datagram<br/>src 100::/64" --> R
    R -- "UDP 3478" --> P
    R -- "side frame" --> B
    B -- "RMORGM01" --> C
    C -- "RMORGM01" --> M
```

## Why `/derp`, not a gateway TCP hop

The field case cut plain TCP after ~1 KB and self-signed TLS after 4–12 KB, as
well as UDP; only TLS to the centre's validly certified `/derp` survived. A
gateway TCP or TLS listener would have died like the UDP leg. `/derp` is
already open on every floor-capable node, already authorized per zone, and
already carries only ciphertext.

## The pieces

| Piece | Where | What it does |
|---|---|---|
| Org magics | `crates/tunnel-core/src/transport/derp.rs:214` | `RMORGR01` member → relay, `RMORGM01` relay → member; `org_frame_vni` reads the VNI from the org-relay header |
| Mux routing | `derp.rs:772` `deliver_org` | before every other consumer: member frames to the relay sink, relay frames to the `(relay key, VNI)` route; a miss is a counted drop (`org_drops`), never `Unrouted` |
| Send | `derp.rs:750` `send_org` | `[dst ‖ magic ‖ frame]`; a full queue is loss (Ok), a down WS is an error the carrier sees |
| Side channel | `crates/tunnel-core/src/overlay/orgrelay/server.rs:285` `with_side_channel` | one bounded ingress into the relay's single serve loop (`server.rs:578`); a frame to a side address leaves by `try_send` |
| Side address | `server.rs:220` `side_addr` | `100::/64` (RFC 6666 discard-only) + hash(member key, VNI); the UDP socket is IPv4, so no datagram can carry one, and the loop rejects one that did |
| Member leg | `crates/tunnel-core/src/overlay/orgrelay/client.rs:423` `DerpLeg`, `:211` `bind_derp` | the same bind (`bind_on`) over a `CtrlPath`; `OrgRelayConn::over_derp` renders `relay:org/tcp` |
| Hostility mark | `crates/tunnel-core/src/overlay/orgrelay/hostility.rs:42` | early deaths and failed UDP binds → a backoff mark (below) |
| Bind order | `crates/tunnel-core/src/overlay/runtime.rs:1500` `org_bind_derp_leg`, `:1515` `spawn_org_bind` | while marked and offered: `/derp` first, then UDP |
| No false blame | `crates/tunnel-core/src/overlay/relay_link.rs:2337` | a `/derp` leg's death, or a UDP death while the bridge was available, is not reported as `org_relay_dead` |
| Bridge | `agents/meshharbord/src/relay_server.rs:165` `derp_bridge_loop` | finds the primary org's mux every 2 s (weakly held), arms the sink, maps side address → key (≤ 8192, ≤ 256 per `/derp` identity, 10 min idle); a retiring bridge clears only its OWN sink (`clear_org_relay_sink_if`) |
| Centre classifier | `crates/remote_control/src/derp_frame.rs` `org_bridge_inner`, `crates/modules/network/src/derp.rs:830` | a bridged frame is carrier traffic: exempt from the ~3 Mbit/s tunnel shaper; for the relay allowance, bulk only when it wraps WG transport data |
| Honest capability | `relay_server.rs:139` `derp_bridge_ready`, `agents/meshharbord/src/encode/caps.rs:662`, `agents/meshharbord/src/signaling.rs` `relay_derp_bridge_ready` | `org-relay-derp` only with `relay-server`, only while the sink is on a live mux; the heartbeat re-announces every change (the bridge arms after the hello) |
| Wire verb | `crates/remote_control/src/models.rs:1200` | `RpcCap::OrgRelayDerp`, equality-matched |
| Server offer | `crates/modules/fleet/src/hub.rs:4562`, `crates/modules/network/src/org_relay.rs:6154` `member_message` | the flag is read LIVE for member *i*'s own leg relay at every push; `relay_derp_bridge` is omitted when false (`crates/remote_control/src/signaling.rs:4464`) |
| Kill switch | `crates/tunnel-core/src/overlay/direct.rs:1786` | `MESHHARBORD_OVERLAY_ORG_RELAY_DERP=0` — a member never marks; a relay never advertises |

## The mark

```mermaid
stateDiagram-v2
    [*] --> Clear
    Clear --> Clear: early death or failed UDP bind (1st in 120 s)
    Clear --> Marked: 2nd within 120 s → mark for backoff (5 min, ×2, ≤ 30 min)
    Marked --> Clear: backoff lapses → next bind tries UDP (never ratchet)
    Marked --> Clear: a UDP carrier's relay heard ≥ 60 s after its bind (contradicts the mark; backoff resets)
    Marked --> Clear: major network change (everything resets)
```

| Evidence | Counts as |
|---|---|
| UDP carrier dies < 30 s after its bind | early death |
| UDP bind: no endpoint answered | early death |
| UDP carrier dies ≥ 30 s after its bind | nothing |
| UDP carrier's relay heard ≥ 60 s after its bind | clears the mark and the backoff — the relay must still be *speaking*; an idle leg on a cut flow merely grows old |
| `/derp` leg dies | nothing (and not reported as a relay death) |
| loss on a `/derp` leg | nothing: not reported as `sustained_udp_loss`, no local demotion (a TCP queue is not the relay's UDP edge) |

> ⚠️ The mark lives in process memory only. A restart starts clear, which costs
> at most two early deaths to re-learn.

## What it never changes

- **Healthy networks:** no early deaths, no mark, no `/derp` leg. Every
  existing session's wire is byte-identical (`relay_derp_bridge` is skipped
  when false).
- **Strict CN-zone devices:** they hold no `/derp` socket (FR-124
  `central_relay_denied`), so `org_bind_derp_leg` never finds a live mux.
- **Older relays:** a relay that does not advertise `org-relay-derp` is never
  offered, so its mux never sees an org magic it would read as a demoted peer.
- **Same-session cutover:** none. A live session's transport is never
  switched; a death drops the session and the next one binds the new way.
- **The bind window:** a `/derp` try is capped at 10 s and UDP gets only
  what is left of the grant's window (≥ 3 s per endpoint), never a fresh one.

> ⚠️ **Rollback window.** If a gateway is rolled BACK to a build without the
> bridge while a member still holds a session that offered it, the member's
> `RMORGR01` frames reach an old mux: boringtun or QUIC discards them, or —
> with no route for the member — the old gateway follows the member onto
> DERP for that pair. Harmless and transient: the leg dies, the re-request
> is minted against the gateway's new caps (no `org-relay-derp`), and the
> next bind is UDP.

## Reading it in the field

| Where | Look for |
|---|---|
| member log | `this network cuts our UDP flows to org relays` / `drops our UDP binds` (the mark, with `backoff_s`); `org-relay bound over /derp` |
| `mh peers` on the member | `relay:org/tcp` for the cross-zone peer |
| relay log | `taking members over /derp on the primary org's socket` once per mux |
| server | the relay's `org-relay-derp` word in its caps |
