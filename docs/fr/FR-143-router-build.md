# FR-143 — MeshHarbor on a home router

## Status

In progress — claimed 2026-12-12. P1–P4 and P6 done and field-verified on one
router; P5 (the LAN behind the router) is built but not tested.

## Goal

A home router can be a device of the org: always on, at the edge of the LAN, and
reachable without a relay where the network allows it. The Linux package cannot
run there: the firmware is musl, has no systemd, and offers a few MiB of flash.

## Field evidence (2026-12-12)

An OpenWrt-based arm64 consumer router: kernel 6.6, 1.8 GB RAM, 16.5 MB free in
`/data`, squashfs root, `/etc` in RAM, PPPoE uplink behind carrier NAT.

The first router build connected to every online peer, all through the org relay:

| Measurement | Before P2 | After P2 |
|---|---|---|
| LAN host → router, plain ICMP (reference) | 0.43 ms | 0.43 ms |
| LAN host → router, `mh ping` | 51 ms, `relay:org/udp` | 0.6–0.8 ms, `direct` |
| srflx candidates | none ("cannot hole-punch") | public IPv4 (cone) and IPv6 |
| Peers on `direct`, of 27 online | 0 | 13 |
| Same-zone gateway → router | relay | 35.6 ms, direct |

**Cause.** `lan_iface_denied` matched `br-lan` by its `br-` prefix, and
`linux_tunnel_iface` matched `pppoe-wan` by its PPP link type.

## Key design

- **One static binary.** Feature `router` = overlay (TUN and netstack) + SSH +
  vendored OpenSSL. Profile `router` optimises for size, except for the crates
  on the packet path.
- **Flash holds the compressed program, RAM runs it.** 11.6 MB instead of 36 MB.
- **The boot hook is an fw3 script include**, the one persistent place these
  routers run at boot that needs no change to a system file.
- **Structure before name.** A bridge is a LAN when sysfs shows a physical member
  (`lan_bridge_at`). PPPoE is told apart by netifd's device name, because the
  kernel reports the same link type for every PPP device.

## Phases

| Phase | What | Kill switch | Status |
|---|---|---|---|
| P1 | Static musl build: feature and profile `router` | — | done |
| P2 | LAN bridge and PPPoE uplink detection | `MESHHARBORD_OVERLAY_LAN_IFACE_FILTER=0` turns the whole filter off | done, field-verified |
| P3 | `packaging/openwrt`: install, boot, update, uninstall | `/data/meshharbor/disabled` | done, field-verified except a real reboot (AC4) and full removal (AC8) |
| P4 | Userspace mode on a live router | stop the service | done, field-verified |
| P5 | Subnet router for the LAN behind it | remove `lan-access`; withdraw the route | built, not tested; needs the owner's decision |
| P6 | Docs: [`docs/router.md`](../router.md), `docs/README.md` row | — | done |

## Acceptance criteria

- [x] AC1 — The static build runs on the router with no library from its
  firmware, and the daemon connects and reaches its peers.
- [x] AC2 — A host on the router's LAN reaches it `direct` in about the LAN's
  own round-trip time, shown relayed on the build without P2.
- [x] AC3 — Installing leaves the router's iptables rules, policy rules and main
  routing table unchanged (checksums before and after).
- [ ] AC4 — After a real reboot the daemon comes back on its own. Running the
  boot hook with the RAM files removed started it in 4 s; a reboot is the
  owner's to choose.
- [x] AC5 — An update with `install.sh` keeps the identity, with 5.8 MB free in
  `/data` (less than the program needs). `uninstall.sh --keep-identity` removes
  the process, the RAM files, the service and the fw3 include, and a reinstall
  comes back as the same device.
- [ ] AC6 — A mesh device elsewhere reaches a LAN host behind the router (P5).
- [ ] AC8 — `uninstall.sh` without the flag, which also deletes
  `/data/meshharbor`, leaves nothing behind. Not run.
- [x] AC7 — Docs: `docs/router.md` with diagram, linked from `docs/README.md`.

## Open decisions

- Whether the LAN behind the router is opened to the mesh, and to which devices.
  An approved route goes to every device the zones allow.

## Out of scope

- Self-update on the router, 32-bit and MIPS routers, an `.ipk` package, a page
  in the router's own admin UI.

## Known gaps

- `ssh_shared_stream`'s test
  `shared_ssh_pty_hup_ignore_revocation_kills_owned_parent_and_child` fails on
  the build host, on unmodified master as well (2 of 2 runs). Not caused here.
