---
title: CLI reference
description: Every meshharbor command — status, peers, why, netcheck, forwards, routes, exec, ssh, cp, ssh-config and diagnostics — with the flags that actually exist.
tags: [reference, cli, commands, tunnels, diagnostics]
order: 1
---

`mh` is the command-line tool. On a machine that also runs the agent it is
a thin shim onto the agent's own command surface, so the two can never disagree
about their version.

:::warning `--agent` takes the hex device id
`--agent` on `forward`, `socks5` and `route add` takes the **hex device id** from
the dashboard; a name is not resolved there, and passing one fails in a way that
looks like the device is missing rather than like a bad argument. The target of
`exec`, `ssh` and `ping` is different: it takes a device name, a dashboard
display name or the hex id — see Remote access below.
:::

## Status and inspection

| Command | Does |
|---|---|
| `mh status` | This machine: id, version, mode, mesh address, server connection — **and** the mesh state per organization |
| `mh peers` | Every peer the local agent sees, with its live connection type |
| `mh peers --display-name` | The same table, with the dashboard display name in NAME where one is set (`--json` gains a `display_name` per peer) |
| `mh peers <name>…` | Only those peers — each a device name or a display name, in the order given |
| `mh why <peer>` | Why **one** peer rides the path it does: the ladder, each tier's eligibility, and any hold-down overriding the ranking |
| `mh netcheck` | This machine's measured network capability: reachability, relay verdict, floor health, NAT class |
| `mh flows` | Flows the local agent is currently running |
| `mh logs --tail <n>` | Tail the agent's log, resolved **by** the agent — the path differs per process and platform |
| `mh ping <peer>` | Reachability over the mesh — by device name, display name or overlay address |

:::tip `why` is the command to reach for on a relay question
`peers` tells you a pair is relayed. `why` tells you which tier was eligible,
what it scored, and whether something is holding the decision down — which is
the difference between knowing and guessing.
:::

:::warning `mh logs --grep` reads a bounded tail
It searches a slice of the end of the log, not all of it. **A negative result is
not proof of absence.**
:::

## Tunnels

```bash
mh forward --agent <id> --local 5432 --remote localhost:5432
mh forward --agent <id> --local 5432 --remote db.internal:5432 --daemon
mh socks5  --agent <id> --local 1080
mh socks5  --local 1080                  # mesh mode: omit --agent
mh kill <flow-id>
```

| Flag | Means |
|---|---|
| `--agent` | Hex device id of the far end. On `socks5`, **omitting** it selects mesh mode |
| `--local` | Local port to listen on, bound to loopback |
| `--remote` | `host:port` the far end dials |
| `--daemon` | Hand the flow to the local agent so it outlives this command |

Both commands stay in the foreground without `--daemon`; `Ctrl-C` tears down.

## Declared routes

Forwards the agent re-establishes on every start:

```bash
mh route add --agent <id> --local 5432 --remote localhost:5432
mh route ls
mh route enable <id>
mh route disable <id>
mh route rm <id>
```

## Remote access

```bash
mh exec <device> -- <command>              # <device>: device name, display name or hex id
mh ssh [user@]<device> [-- <ssh-args>...] # interactive PTY / remote command / -L -D -J -W forwarding
mh cp [-r] [--sync] <src>... <dst>        # unified transfer, tree sync & remote-to-remote copy
mh cp --ls <device>:<path>                # remote ops: --ls, --stat, --tree, --hash, --mkdir, --mv, --rm
mh ssh-config <enable|sync|status|disable> # manage ~/.ssh/meshharbor/config & known_hosts
mh proxy [--grant] <host> [port]          # OpenSSH ProxyCommand over TUN or netstack (default port 2222)
mh ping <device>
```

:::note Unified `mh cp` & retired commands
`mh scp`, `mh sftp`, and `mh rdp` have been removed from the CLI. Use `mh cp`
for all file transfers, incremental directory sync (`--sync`, `-c`, `--delete`),
remote-to-remote copies, and remote SFTP operations (`--ls`, `--stat`, `--tree`,
`--hash`, `--mkdir`, `--mv`, `--rm`), and use Desktop/Web remote control for
graphical desktop sessions.
:::

:::tip How a device selector is read
A hex id or an address is used as is. A device **name** — the one the machine
reported, or the admin-set name — is resolved by the server, as it always was.
A dashboard **display name** is resolved by the CLI from your org's device list,
only when no device name matches it (exactly first, then ignoring case), and
when two devices share one the command refuses and lists both rather than
guessing. `mh proxy` resolves device names, `<name>.mh`, `<name>.meshharbor`,
MagicDNS names, and overlay IPs across both TUN and netstack SOCKS5.
:::

:::danger On Windows, quote-containing arguments to `exec` can be lost
An argument with spaces can arrive at the far end empty. The tell is a blank
line or a zero-byte file rather than an error. Prefer `mh ssh` when the
command has arguments that need quoting.
:::

`mh ssh-config enable` prepends a managed `Include ~/.ssh/meshharbor/config` block
to `~/.ssh/config` and generates per-device `Host <device> <device>.mh` entries
using `ProxyCommand mh proxy %h %p` and verified `known_hosts` so stock `ssh`,
`git`, `rsync`, VS Code Remote-SSH, and JetBrains work out of the box. Passing
`--grant` to `mh proxy` authorizes an SSH grant and caches the verified host
key before opening the TCP tunnel. For grant-managed interactive shells (with
`<user>@<device>`, session resume, and Unix `ControlMaster` multiplexing), use
`mh ssh`.

## Diagnostics

```bash
mh diag host                  # evidence bundle from one device
mh diag pair <other-agent-id> # both ends, side by side
mh diagnose --agent <id>      # probe MTU, candidates and relay status from HERE
```

:::tip `diag` and `diagnose` are different tools
`diagnose` probes **from this machine**. `diag` runs a canned, OS-appropriate
evidence set **on the target devices** — adapters, routes, firewall posture,
carrier state, recent warnings — which is what a "why is this pair relayed?"
question actually needs.
:::

## Configuration and identity

```bash
mh config ls
mh config set <key> <value>
mh config clear <key>
mh rename <new-name>
mh enroll --server <url> --token <token> --name <name>
mh self-update
```

:::warning `self-update` refuses on a machine that runs the agent
There the installer owns the whole node stack and `mh` is a shim with
nothing of its own to update. It is the real updater only on tunnel-only
machines.
:::

## Organizations

```bash
mh org ls
mh org overlay <org> tun
mh org set-primary <org>
mh org rm <org>
```

## Getting help

Every command takes `--help`, and that is authoritative for the version you have
installed:

```bash
mh --help
mh forward --help
```
