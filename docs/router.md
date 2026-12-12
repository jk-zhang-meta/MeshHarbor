# MeshHarbor on a home router

**FR-143** (spec: [`docs/fr/FR-143-router-build.md`](fr/FR-143-router-build.md)).
The daemon as one static program for OpenWrt-class arm64 routers: the mesh, the
SSH server and Fleet RPC, with no desktop, media or input code. The router
becomes an ordinary device of the org.

| | Router build | Linux package |
|---|---|---|
| C library | musl, linked statically | glibc |
| Size | 36 MB, 11.6 MB as `.xz` | not built for small flash |
| Started by | procd | systemd |
| Program runs from | RAM | disk |
| Updates | by hand, same script | self-update |
| Remote desktop | no | yes |

## What the router needs

- arm64, with procd, `uci`, fw3 and `unxz`.
- A persistent `/data` with about 14 MB free: the compressed program plus the
  2 MiB `install.sh` leaves for the router's own settings.
- About 100 MB of free RAM: 36 MB for the program file, 60 MB for the process.

`install.sh` checks all but the RAM and stops before it writes anything.

## How it starts

On these routers `/etc` is RAM and is rebuilt at every boot, so a service file
placed there is gone after a restart. The firewall config is persistent, and
fw3 runs the scripts it names. That is the boot hook.

```mermaid
flowchart LR
    boot["boot or firewall reload"] --> fw3["fw3 runs the include<br/>firewall.meshharbor"]
    fw3 --> sh["/data/meshharbor/boot.sh"]
    sh --> chk{"checksum<br/>matches?"}
    chk -- no --> log["log it, do not start"]
    chk -- yes --> ram["unpack to /tmp/meshharbor"]
    ram --> init["write /etc/init.d/meshharbord"]
    init --> procd["procd starts and<br/>supervises the daemon"]
```

`boot.sh` does nothing that is already done, so a firewall reload does not
restart a running daemon.

| Path | Holds | Storage |
|---|---|---|
| `/data/meshharbor/meshharbord.xz`, `program.sha256` | the program and its checksum | flash |
| `/data/meshharbor/config.toml`, `peer-auth/` | the identity and settings | flash |
| `/data/meshharbor/overlay` | link to the netmap cache below | flash (the link) |
| `/tmp/meshharbor/` | running program, logs, netmap cache | RAM |

The netmap cache is rewritten often, so it stays off the flash. The server sends
a new netmap after a restart.

The daemon runs with `oom_score_adj` 700: when memory runs out, the kernel ends
it before anything that carries the household's internet.

## Build

```bash
rustup target add aarch64-unknown-linux-musl     # plus zig and cargo-zigbuild
cargo zigbuild --locked --profile router --target aarch64-unknown-linux-musl \
  -p meshharbord --features router
xz -9e -k target/aarch64-unknown-linux-musl/router/meshharbord
```

Copy `meshharbord.xz` and the files of `agents/meshharbord/packaging/openwrt/`
into one directory and add the checksum:

```bash
sha256sum meshharbord.xz > program.sha256
```

## Install, enroll, update, remove

On the router, as root, from that directory:

```bash
sh install.sh
HOME=/tmp/meshharbor/home /tmp/meshharbor/meshharbord \
  --config /data/meshharbor/config.toml \
  enroll --server <url> --token - --name <label> --overlay   # token on stdin
```

Then set these top-level keys in `/data/meshharbor/config.toml` and start it
with `/etc/init.d/meshharbord start`:

```toml
auto_update = false          # the updater expects a .deb or a systemd install
netstack_socks_port = 19080  # userspace mode: no interface, no route, no firewall rule
```

- **Use**: `/data/meshharbor/mh status`, `mh peers`, `mh ping <device>`.
- **Update**: run the new package's `install.sh`. The identity stays.
- **Pause**: create `/data/meshharbor/disabled`, then stop the service.
- **Remove**: `/data/meshharbor/uninstall.sh` (`--keep-identity` keeps the config).

### SSH and remote commands

Both are off until the device and an administrator allow them, as on any device:

```bash
/data/meshharbor/mh config set exec_enabled true
/data/meshharbor/mh config set ssh_enabled true
/etc/init.d/meshharbord restart
```

Then the administrator turns on the device's exec and SSH policies. Sessions run
as root: these routers have no other account. `mh scp` and `mh sftp` use the
daemon's own SFTP server.

These routers have no `bash`. A command that asks for `bash`, which is what the
server sends when nobody chose a shell, runs in `sh` there (`bash_or_sh`,
`agents/meshharbord/src/exec.rs`).

## LAN and uplink detection

The interface rules in `crates/tunnel-core/src/overlay/direct.rs` drop virtual
adapters, because no peer can reach their addresses. On a router two names that
look virtual are the real network:

| Interface | Looks like | Is | Rule |
|---|---|---|---|
| `br-lan` | a container bridge (`br-*`) | the LAN | a bridge with a physical member, directly or under a VLAN, is a LAN (`iface_denied`) |
| `pppoe-wan` | a PPP VPN | the ISP line | a `pppoe-*` device is the uplink (`linux_pppoe_uplink`) |

⚠️ Without these the router has no LAN address, so it opens no direct socket and
gathers no public candidate: every peer, the ones on its own LAN included,
reaches it through a relay. Container bridges, other PPP devices and tunnels
stay excluded.

## The LAN behind the router stays private

Only the router itself is on the mesh. The package creates no interface, route
or forwarding rule, so mesh devices cannot reach the other hosts of the LAN. To
put one of those on the mesh, install MeshHarbor on it.
