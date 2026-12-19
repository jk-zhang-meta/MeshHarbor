# meshharbor-desktop — the companion app

**Status:** FR-84 ([#1633](https://github.com/jk-zhang-meta/MeshHarbor/issues/1633)) — every
phase merged; field verification rides `agent-v0.4.103` (the FR's field-verification log
records each result).

`meshharbor-desktop` is the tray + window app a person uses on an enrolled machine. It is a
**thin client of the local daemon**: every number it shows and every change it makes goes
through the LocalAPI to `meshharbord`, which runs as SYSTEM / root (or as the user, for a
per-user install). The companion never holds a device credential and never fetches device
data from the server on its own — when it needs server data (the devices this machine can see),
the daemon fetches it with the device's agent token and hands it over. The one thing it does
hold is the signed-in person's own account session, in the OS vault, which is what opens a
remote screen already signed in (§14).

It is also one of the consent **prompt surfaces** (FR-27): when the daemon cannot draw a
native panel, the companion shows the "someone wants to view your screen" prompt.

| | |
|---|---|
| Crate | `agents/meshharbor-desktop` (Tauri 2; Rust in `src/`, a plain-JS front in `src/front/`, no bundler) |
| Window | one 1100×740 main window (close = hide to tray) + two always-on-top panels (consent, "being viewed") |
| Talks to | the LocalAPI only — `\\.\pipe\meshharbor` on Windows, a Unix socket elsewhere |
| Ships in | the agent release (standalone EXE on Windows; on Linux a `.deb` and an `.rpm`, each for x86_64 and aarch64 (FR-93 P6d, P6e; §10.1); the `.pkg` on macOS) |

## 1. Where it sits

```mermaid
flowchart LR
    subgraph host["the enrolled machine"]
        D["meshharbor-desktop<br/>(the person's session)"]
        CLI["meshharbor (CLI)"]
        API["LocalAPI<br/>pipe / socket"]
        R["meshharbord<br/>(SYSTEM / root / user)"]
        D -- "JSON request per connection" --> API
        CLI --> API
        API --> R
    end
    R -- "agent token<br/>/api/agent/self/*" --> S[("meshharbor server")]
    R -- "control WS (rc:*)" --> S
```

⚠️ The LocalAPI is the trust boundary. On Windows its SDDL grants **SYSTEM, Administrators
and Interactive Users** at medium integrity (`crates/localapi/src/lib.rs:1973`): any person
logged in at the machine can call it, a sandboxed low-integrity process cannot. Everything
below that lets the companion *change* something is therefore something any interactive user
can do — which is why the device-side rules (the `files_dir` SYSTEM rule, the visibility rule
on the Devices page) are enforced in the daemon and on the server, never in the page.

## 2. The pages

Hash routes in `src/front/app.js`; one `<section id="view-*">` per page. The install matrix
(vmtest, FR-61) asserts that every `#view-<name>` renders — keep those ids.

| Page | Route | What it shows | Data (LocalAPI) | Refresh |
|---|---|---|---|---|
| Overview | `#/overview` | this device (name, overlay IPs, server, service, versions), exit node, updates | `Status` (via the shared device view) | on the 2 s device-view tick |
| Devices | `#/devices` | the devices this machine's mesh can see: a server-side grid (search, sort, paging, column chooser) and the mesh graph — see §6 | `Devices` / `Mesh` (daemon-proxied), live connection cells from `Peers` | list 30 s and mesh 60 s while visible; peers 2 s |
| Recordings | `#/recordings` | local and remote screen recordings (FR-85) | FR-85's verbs | on entry |
| Routes | `#/tunnels` | declared routes (`[[tunnel_routes]]`) and live forwards, with add / edit / enable / disable / remove | `RouteList` + `Flows` on **one** connection; `RouteAdd` / `RouteUpdate` / `RouteSetEnabled` / `RouteRemove` | 2 s while visible |
| Settings | `#/settings` | the config surface, grouped (§5); device name; service; the log | `ConfigGet` / `ConfigSet`, `SetDeviceName`, `TailLog` | on entry |
| Onboarding | `#/onboarding` | enrol (server, name, token) or re-enrol | in-process enrolment | — |
| Welcome | `#/welcome` | the first-run tour — see §10 | `Status`, `ConfigSet`, `RestartDaemon`, the files commands | while a step waits |

## 3. The LocalAPI, and why the Routes page used to blink

Every companion request opens the pipe **fresh**, sends one JSON request (or a short batch
on one connection) and closes. Five things poll it at once in a running companion:

| Poller | Where | Interval | Connections per tick |
|---|---|---|---|
| service status | `src/front/app.js:166` | 10 s | 0 (reads config, runs `meshharbord service status`) |
| device view (`Status` + `Peers`) | `src/front/app.js:168` → `cmd_device_view`, `src/commands.rs:254` | 2 s | 1 |
| Routes (`RouteList` + `Flows`) | `src/front/tunnels.js:512` → `cmd_tunnels_view`, `src/commands.rs:1051` | 2 s, visible only | 1 |
| consent (in-window) | `src/front/consent.js:148` | 1.5 s | 1 |
| consent watcher (Rust) | `src/main.rs` | 750 ms | 1 |

**What went wrong (field, 2026-09-25):** the Routes page's tables appeared and disappeared
every few seconds while the daemon's data was steady. Three raw back-to-back opens of the
pipe — exactly what the Rust client does — failed the 2nd open with `ERROR_PIPE_BUSY` (231)
**60 of 60 times**: the server kept **one** listening instance and created the next only
after `connect()` returned. The companion opened three connections in the same millisecond
every 2 s; the client retried once after 50 ms; and the two Routes commands turned the
loser's error into an empty list, which the page painted as "no routes".

⚠️ A .NET `NamedPipeClientStream.Connect(0)` probe of the same pipe reported 90/90 OK — it
calls `WaitNamedPipe` first, and `0` there means the server's *default* wait (50 ms). A
probe that waits cannot see a gap a non-waiting client falls into.

**The fix, in three layers:**

```mermaid
sequenceDiagram
    participant P as Routes page
    participant C as cmd_tunnels_view
    participant Pipe as \\.\pipe\meshharbor (pool of 4)
    participant D as meshharbord
    P->>C: refresh (seq = n)
    C->>Pipe: open (PIPE_BUSY → back off 5…160 ms, ≤ 315 ms)
    Pipe->>D: RouteList
    D-->>C: routes
    C->>D: Flows (same connection)
    D-->>C: flows
    C-->>P: {available, reason, routes, flows}
    Note over P: n older than the newest applied? drop.<br/>available = false? keep the last good data,<br/>show "unavailable since … · N failures · reason"
```

1. **The page never paints an error as data.** `cmd_tunnels_view` answers
   `{available, reason, routes, flows}` from one connection; `tunnels.js` keeps the last good
   data on a failure and says why (`noteUnavailable`, `src/front/tunnels.js:98`), drops a
   response older than the newest it applied, and patches rows in place keyed by route id /
   flow id (`routeRows`, `:48`) so a button never moves under the cursor. Refresh failures
   are also written to the companion's own log (`src/desktop_log.rs`, capped at 2 MiB,
   one rolled generation).
2. **The pipe always has a spare.** `serve_windows_at` (`crates/localapi/src/lib.rs:2066`)
   binds the first instance (retrying while another process holds the name), then runs a
   pool of accept tasks (`accept_pipe`, `:1953`), each owning one listening instance and
   re-creating it before handing a connected one off. Default 4
   (`DEFAULT_PIPE_POOL`, `:1702`); config `localapi_pipe_pool` (1–16) — **`1` is the kill
   switch** and reproduces the old single-instance behaviour.
3. **The client backs off instead of giving up.** `pipe_busy_backoff` (`:2276`) retries a
   busy pipe at 5, 10, 20, 40, 80, 160 ms (≤ 315 ms in total); any other error (the daemon
   is not running) returns at once.

A route can now be **edited** in place: `RouteUpdate` replaces the descriptor in one save
under the config write lock and restarts its flow; an invalid replacement is refused and the
old route keeps running (`agents/meshharbord/src/tunnel/route_reconciler.rs:437`). A daemon
that predates the verb answers "bad request", which the companion shows as *"The device
service predates route editing"* (`src/commands.rs:1100`), never as a blank page.

⚠️ A route whose edit keeps the **same local port** restarts its listener on that port. If
the old listener is still held (the #1035 class — a listener outliving the flow that owned
it), the new flow retries on its backoff until the port frees.

**A route's state is the port's truth (#1685).** `active` is shown only once the route's
tunnel session is up and its local listener is **bound** — the daemon flips it from the bind
itself (`tunnel_core::driver::ListeningHook`), not from `rc:tunnel.opened`, which the server
also answers for a node whose data plane then fails to come up. Until then the page shows
`connecting` (first attempt in flight) or `retrying (N, next in Ss) — <last error>` (the
session failed N times in a row), and appends `· device offline` when the Devices data
already knows the target is offline. Field, 2026-09-25: three routes to an offline laptop
read `active` with nothing listening while the daemon log looped `tunnel session failed;
retrying`. The wire keeps its state words and adds fields (`flow_id`, `attempts`), so a
companion older than the fix shows those routes as `pending` / `retrying in Ss: <error>`
rather than losing the page to a tag it cannot parse; a companion from the fix on shows a
state word it does not know (a newer daemon) as that word, never as an error
(`stateLabel`, `src/front/tunnels.js`).

## 4. Polling rules every page follows

- **Poll only while visible.** A page's own timer runs only while its view is the current
  one; re-entering a view never stacks a second timer. The one exception is the shared
  device view (2 s), which the sidebar status dot and the Overview both read.
- **One connection per refresh.** A page that needs two answers asks for both on one
  connection (`cmd_device_view`, `cmd_tunnels_view`).
- **Stale-while-error.** A failed refresh never replaces data with an empty state; it keeps
  the last good data and says how long it has been stale and why.
- **A sequence guard.** A response older than the newest applied is dropped.
- **Keyed rows.** Rows are patched in place by a stable key; `replaceChildren` on every tick
  destroys focus, hover and in-flight clicks.

## 5. Settings, grouped

The config surface (`crates/agent-core/src/config_surface.rs`) is one table of
`KeyMeta { key, kind, group, tier, live, description }` (`:181`) — adding a key without
saying which group and tier it belongs to, and whether the daemon applies it live, does not
compile.

| Group | Example keys | Default state |
|---|---|---|
| **Essentials** (every `tier = essential` key, shown first) | `overlay_enabled`, `auto_grant_session`, `exec_enabled`, `remote_config_enabled`, `ssh_enabled`, `encoder_preference`, `power_policy`, `auto_update` | **open** |
| Access & consent · Private network · Network carriers & relays · Routing & adapter · Tunnels & SOCKS · MeshHarbor SSH · Remote desktop · Capture & input · Video encoding · Video rate & latency · Files · Device & service | the other ~140 keys | collapsed |

- **`restart_required` is per key.** `live = true` only where the daemon really applies a
  change at once — `exec_enabled` and `remote_config_enabled` (the LocalAPI `ConfigSet`
  re-seeds them through `adopt_local`). Every other key is read once at startup.
- **"Modified"** compares a value with the key's built-in default, computed from a config
  that contains nothing but the identity fields (`builtin_default`, `:1481`).
- A daemon that predates the grouping sends entries without `group`; the page falls back to
  the flat list.
- Every new agent knob is registered here (the standing rule): the `config.rs` field, the
  `KeyMeta` entry, the `current_value` / `apply` arms, and a set/echo test.

## 6. What the companion may know about other devices

The Devices page shows **the devices this machine's overlay netmap already carries, plus
itself** — never the organisation's inventory. The companion cannot sign in as a user, so the
daemon asks the server with its **agent token**:

| Route | Auth | Returns |
|---|---|---|
| `GET /api/agent/self/devices?page&per_page&q&sort&dir&kind` | agent JWT (status-checked on every use) | `VisibleDevicesPage` — rows with display name, name, OS, version, presence, overlay IP, MagicDNS, tags, reachability, `is_self`; plus `overlay` (`ok` / `no_node` / `no_network` / `unavailable`) and `acl_mode` |
| `GET /api/agent/self/mesh` | agent JWT | the web dashboard's mesh payload, restricted to the same set, with a server-computed `label` per node and `self_node_id`; `{"enabled": false}` when stats are off |

How the set is computed (`crates/api/src/routes/agent_self.rs:107`):

```mermaid
flowchart TD
    A["agent token → tenant + agent"] --> B{"network module mounted?"}
    B -- no --> Z["self only · overlay = unavailable"]
    B -- yes --> C{"overlay network exists?<br/>(read-only lookup)"}
    C -- no --> Z2["self only · no_network"]
    C -- yes --> E{"this device has a live node?"}
    E -- no --> Z3["self only · no_node"]
    E -- yes --> F["shape_full_netmap(self node)<br/>= the exact join-time ACL shaping"]
    F --> G["visible = self ∪ netmap peers"]
```

- **The same code decides both.** `shape_full_netmap`
  (`crates/modules/network/src/overlay.rs:2390`) was extracted from the overlay join and is
  what the join itself now calls, so the list can never show a peer the netmap withholds:
  ACL `off` / `warn` list every live node, `enforce` only the shaped set.
- ⚠️ **The device's node is found before any ACL read.** Loading the ACL can create the
  tenant's overlay network if it is missing; a GET must never allocate one.
- **What never leaves the server:** machine ids, owner ids, WireGuard keys and key epochs,
  consent settings, codecs. Those fields are blanked *before* search runs, so `q` cannot be
  used to probe them. Search, sort and paging are the web grid's own
  (`parse_query` / `apply_query`, `crates/api/src/routes/device.rs:289`, `:331`), so the two
  grids cannot drift.
- Proven by a negative control: with visibility taken from every live node instead of the
  shaped netmap, the enforce test leaks a withheld peer and fails
  (`crates/tests/src/agent_self_tests.rs`).

### The companion's side

```mermaid
sequenceDiagram
    participant G as Devices page (grid.js, mesh.js)
    participant L as LocalAPI
    participant V as meshharbord self_view
    participant S as /api/agent/self/*
    G->>L: Devices {org, page, per_page, q, sort, dir}
    L->>V: cache hit (≤ 10 s)? answer it
    V->>S: GET with THAT org's agent token (10 s timeout)
    S-->>V: VisibleDevicesPage
    V-->>G: DevicesPage — or Upstream {code, message}
    Note over G: live connection / RTT cells come from the local<br/>Peers poll (2 s), joined on the overlay node id
```

- **The daemon proxies, per org.** `agents/meshharbord/src/self_view.rs` keeps each org's server
  URL and agent token (the token is redacted from `Debug` and never logged) and asks with
  the right one. Answers are cached — 10 s for a page, 20 s for the mesh, 32 entries, one
  request in flight per key — so the companion, the CLI and re-renders share a fetch.
- **A failure has a name, never an empty list.** `Response::Upstream { code }`:
  `server_unreachable` (connect, TLS, timeout), `unauthorized` (401), `unsupported_server`
  (404 — a server older than the route), `module_unmounted` (the server's own 503),
  `rate_limited` (429), `server_error`, `unknown_org`, `org_disabled`.
- **The page.** `front/grid.js` is the web grid's model ported to plain JS: server sort keys,
  debounced search, pager, and a column chooser (show / hide, drag, ▲/▼) remembered per org
  in `localStorage`. `front/mesh.js` draws the web dashboard's ring graph in plain SVG; its
  pure helpers `front/mesh-util.js` are **generated** from `ui/src/utils/mesh.ts`, and a
  Vitest check fails when the copy is stale. The list refreshes every 30 s only while the
  view is visible (60 → 120 s back-off after an error, the last page kept on screen).
- **Older sides still work.** A daemon that predates the verbs, or a server without the
  routes, gets the pre-FR-84 peers table with a one-line note to update. `overlay:
  "no_node"` shows this device and the "private network is off" hint; ACL `enforce` with no
  visible peers says so.
- **From a terminal:** `mh devices [--org L] [-q TEXT] [--sort KEY] [--desc]
  [--page N] [--per-page N] [--json]`.

### A two-half Mac asks its root half (FR-97 P2g)

A Mac with both halves (FR-43) is **two devices**, and only the root half is on the private
network: only root can hold a utun. The companion talks to the per-user half, whose own answer
is `no_node`, so the page listed the Mac and nothing else. The per-user half now asks the root
half for the machine's view, over a person socket the root half serves the console user:

```mermaid
sequenceDiagram
    participant G as Devices page
    participant U as per-user half (the console user)
    participant S as /api/agent/self/*
    participant R as root half (/var/run/meshharbor-person/<uid>.sock)
    G->>U: Devices / Mesh
    U->>S: with ITS token
    S-->>U: itself only · overlay = no_node
    U->>R: the same request (5 s)
    R->>S: with the root half's token
    S-->>R: the netmap's devices · overlay = ok
    R-->>U: DevicesPage
    U-->>G: the root half's answer, when it is `ok`, its own otherwise
```

- **Only a `no_node` answer off root asks** (`person_socket::machine_view_wanted`), and only an
  `ok` answer replaces it (`machine_view_usable`). A root half that is missing, older, switched
  off (`MESHHARBORD_PERSON_SOCKET=0`) or itself off the network leaves the per-user half's own
  answer on screen, as before. So does a socket served by anyone but root
  (`localapi::connect_unix_served_by_root`).
- **"This device" is the root half's row.** The per-user half's own row has no node, so the
  machine's netmap does not carry it, and it is not in the list.
- **The live view comes from the root half too (FR-97 P2h).** The Connection column and the
  Overview page read `Peers` and `Status`, which the half answered from its own overlay. It
  runs none, so before P2h a Mac showed:
  - `—` in the Connection column, with the dot falling back to the server's presence;
  - no online count and "(no overlay IP)" on Overview, with no MagicDNS or exit line.

  Both requests now pass through one async hook (`LocalApiState::status_view` /
  `peers_view`, which default to the sync reads). When the half holds no overlay address of
  its own (`person_socket::network_view_wanted`), its hook answers:
  - `Peers` with the root half's peers, as the person socket serves them: the link (online,
    direct or relayed and over what, round trip) without any endpoint;
  - `Status` with its own name, version and server link, plus the root half's overlay
    addresses, exit status and MagicDNS (`person_socket::with_machine_network`).

  A root half that is slow to answer (1.5 s) leaves the half's own answer on screen for that
  poll.
- The root half's person socket, its directory and the uid check: §12 and the
  [security baseline](security-baseline.md) §4.

## 7. Apply now — restarting the service from the companion

Most settings are read once at startup, so saving one is not the same as applying it. The
Settings page collects the saved restart-required keys in a bar with an **Apply now** button;
`mh restart` is the same thing from a terminal. Both send `Request::RestartDaemon`
(`crates/localapi/src/lib.rs:1361`), and **the daemon decides**.

It restarts only when it can prove that something will start it again — exiting an
unsupervised `meshharbord run` would take the device offline for good:

| How the daemon runs | How it knows (`agents/meshharbord/src/supervision.rs:193`) | Leaves with | Who starts it again |
|---|---|---|---|
| Windows service (SCM host) | the host passes `run --supervisor scm` | `0` — the host respawns 0 at once | the service host |
| Windows Scheduled Task (per-user) | the task passes `run --supervisor task` | `9` | **the caller**: the task's `IgnoreNew` policy drops a start while the old process is still exiting, so the companion / CLI runs `meshharbord service start` every 3 s until a new process answers |
| systemd | `INVOCATION_ID` **and** `/proc/self/cgroup` puts the process inside one of our units, **and** `systemctl show` says this process is the unit's main PID and its restart policy restarts exit `9` | `9` | systemd |
| launchd | `XPC_SERVICE_NAME` starts with `fans.itachi.meshharbor.` | `9` — `KeepAlive{SuccessfulExit:false}` relaunches only a non-zero exit | launchd |
| the macOS supervisor (FR-43) | the worker's `--supervised` flag | `9` | the supervisor |
| anything else | — | **refused** | — |

`9` is `RESTART_REQUESTED_EXIT_CODE` (`agents/meshharbord/src/watchdog.rs:190`); it is outside
systemd's `RestartPreventExitStatus=7 8`, and the SCM host maps it to *respawn* as well.

```mermaid
sequenceDiagram
    participant C as companion / mh restart
    participant D as meshharbord (old process)
    participant S as supervisor
    participant N as meshharbord (new process)
    C->>D: RestartDaemon {reason}
    D->>D: decide: supervised? enabled? recording? < 30 s since the last?
    D-->>C: DaemonRestarting {supervisor, restart_by, exit_code, pid, started_at_ms, restart_within_s}
    Note over D: shutdown starts only after the answer is written
    D->>D: the auto-updater's graceful path (clean shutdown recorded, exit routes purged, virtual desktop torn down)
    D->>S: exit(code)
    S->>N: start
    C->>N: Status until a DIFFERENT pid + start time answers
```

- **It is not a crash.** The restart leaves through the same internal shutdown an auto-update
  uses, so the clean shutdown is recorded and the crash / rollback accounting never sees it
  (`exit_for_requested_restart`, `agents/meshharbord/src/main.rs:1619`).
- ⚠️ **A virtual-desktop host reaps its own desktop before it exits (#1684).** On Linux the
  daemon may run a virtual desktop (Xvfb + WM + apps, `MESHHARBORD_VIRTUAL_DESKTOP=1`), and under
  systemd `KillMode=control-group` whatever it spawned that outlives it — the desktop's
  setsid'd `at-spi-bus-launcher` grandchild, which **ignores SIGTERM** — keeps the unit's
  cgroup non-empty until systemd SIGKILLs it after `TimeoutStopSec` (90 s), then pays
  `RestartSec`: a `mh restart` took **96 s**. So every graceful exit now tears the whole
  desktop tree down (`virtual_desktop::teardown`, `agents/meshharbord/src/virtual_desktop.rs`) —
  the tree is spawned into its own process group, and teardown unions the group members with
  the parent-link closure of the daemon's direct children (which reaches a setsid'd
  grandchild, since `setsid` changes the session and group but never the parent), SIGTERMs,
  waits a 2 s grace, then SIGKILLs the remainder. systemd then finds an empty cgroup and
  relaunches after `RestartSec` (~5 s). ⚠️ It SIGKILLs **as root**, so it never signals a
  recycled pid: the daemon's own children are reaped only **after the last signal** (an
  unreaped zombie keeps its pid — and, for Xvfb, the desktop's pgid — reserved), and any
  other pid is signalled only after its `/proc` **starttime** is re-read and matches the
  snapshot that selected it (`same_process`). Both rules are unit-tested against a scripted
  process table (`kill_tree_signals_everything_before_it_reaps_anything`,
  `kill_tree_never_signals_a_recycled_pid`).
- **The wait follows the supervisor.** A caller waits for the relaunched daemon at least as
  long as the supervisor says a stop + relaunch can take — under systemd,
  `TimeoutStopSec + RestartSec`, read from `systemctl show` and carried as the additive
  `restart_within_s` in `DaemonRestarting` — plus a margin, never below the 60 s floor and
  never past 10 minutes (`localapi::restart_wait`, `RESTART_WAIT_CAP`: a unit with
  `TimeoutStopSec=1h` must not make `mh restart` hang for an hour). Before this, a fixed
  60 s wait was shorter than the supervisor's
  worst case, so the CLI reported failure on a restart that had in fact worked. `restart_within_s`
  is absent for every non-systemd supervisor and from an older daemon, where the wait stays 60 s.
- **Refusals are named and shown verbatim:** no supervisor it can prove,
  `local_restart_enabled = false` (read on every request, so turning it off applies to the
  very next one), a screen recording in progress (FR-85), a previous restart less than 30 s
  ago (`RESTART_MIN_INTERVAL`, persisted next to the config, so it also bounds a loop across
  processes), and on the macOS supervisor a worker younger than 30 s.
- **"Back" means a new process.** The companion waits for a different pid **and** start time
  (`cmd_restart_wait`, `src/commands.rs:943`) — the leaving process keeps answering for a
  moment, and Windows can hand the relaunched daemon the old pid.
- ⚠️ **This is local only.** Remote configuration never restarts a daemon: a server push is
  persisted and reported as *applied-pending-restart*, and there is no server message that
  restarts anything (`docs/remote-config.md` §7b).

## 8. What this device can encode

The Overview's **Hardware video encoding** card is a codec × backend matrix — H.264, HEVC,
AV1 and VP9 against NVENC, QSV, AMF, VideoToolbox, VAAPI, D3D12, Vulkan, Media Foundation and
the software encoders — with the chroma each cell produced (4:2:0 / 4:4:4), denied cells
struck through, and how long the probe took.

- It asks `Request::EncoderCaps`, which answers from the probe's **cached** result only
  (`caps::cached()`, `agents/meshharbord/src/encode/caps.rs:48`). The capability probe runs in
  child processes (vendor driver code) at the first server hello; a control-surface poll
  must never be what launches it — locked by `not_probed_never_triggers_a_probe`.
- Three states: `ready` (the matrix), `not_probed` (the daemon has not connected yet — the
  card polls every 5 s while the Overview is visible, then stops), `unsupported` (a build
  with no video encoder). An older service gets a one-line "update the service" instead.
- `denied` is the effective `encoder_cells_deny` list (env, config or built-in), shown
  because a denied cell is never opened by the probe or a session, so it could not appear in
  the matrix otherwise. The resolved `encoder_preference` is shown under it.
- It is the same data `meshharbord caps` prints and the server's `AgentCaps` carries; see
  [encoders.md](encoders.md) for what a cell means and why a probe proves an open, not a
  session.

## 9. Where files dropped from a remote viewer land

The Overview's **Incoming files** card shows where a file a controller drops onto this
screen will land **right now**, with **Open folder**, **Change…** (the native folder picker,
which can create a folder) and **Use default**. The setting is `files_dir`; unset, the ladder
is the active user's Downloads, then the service's own fallback. It is **live**: every
transfer reads the current value, so a change needs no restart.

⚠️ `files_dir` is a security control, because the daemon writing the file can be SYSTEM or
root and the LocalAPI admits any interactive user. The rules
(`crates/agent-core/src/files_dir.rs`):

| Rule | Why |
|---|---|
| Absolute, or `~\…` — expanded against the **active** user's profile when a file arrives | one machine-wide setting stays right for whoever is signed in |
| No device / kernel-namespace paths (`\\?\GLOBALROOT`, `\\.\…`), no admin or device shares, no `..` | none of those is a folder a person meant |
| No name Windows silently rewrites (a trailing dot or space, `:stream`) | `C:\Windows.\Temp` would otherwise pass the system-folder check |
| Not under the system folders (`%WINDIR%`, `%ProgramFiles%`, `/etc`, `/usr`, `/bin`, `/System`, …) | remote-supplied files must never land where the OS executes from |
| **When the writer is SYSTEM or root, inside the active user's profile — and refused when no profile is known** | otherwise a non-admin user could make SYSTEM write remote-supplied files anywhere |
| Links resolved and re-checked; an unresolvable link is refused for a privileged writer | a junction must not carry the path outside the rules |
| Creatable and writable | a folder that cannot take the file is a failed drop later |

- Checked **when set** (the daemon refuses the `ConfigSet` with the reason, which the card
  shows verbatim) **and when used** (`download_dir()` re-validates per transfer and falls back
  to the default ladder with a warning — the check that holds even if `config.toml` was
  edited by hand).
- Only the **console user** may change it through the LocalAPI: an RDP user on the same
  machine must not choose where the console user's incoming files land. A SYSTEM shell
  (`mh exec`, SSH) can still edit the config file; the use-time check applies.
- The Status the companion shows is refreshed off the request path, so a Downloads folder
  redirected to an offline share cannot stall the 2 s poll.

### 9.1 A Linux system install writes the file as the person at the screen (FR-97 P3d)

A root daemon serves the session of whoever is at seat0, and "the active user's Downloads"
used to mean root's own ladder: with no XDG Downloads for root, the file landed in **`/tmp`,
owned `root:root`** (measured on 0.4.143, FR-97 §8). It now lands in the person's Downloads
and is **born theirs**:

```mermaid
flowchart TD
    B["files:begin"] --> Q{"root on Linux,<br/>and a person at seat0?"}
    Q -- "yes" --> P["FsAs::Person<br/>(companion::seat0_user, uid 0 refused)"]
    Q -- "no, or MESHHARBORD_FILES_AS_SEAT_USER=0" --> D["FsAs::Daemon<br/>files_dir, or the ladder"]
    P --> F["their files_dir (inside THEIR home),<br/>else XDG_DOWNLOAD_DIR, else ~/Downloads, else ~"]
    F --> S["every path step on a blocking thread<br/>under their fsuid, fsgid and groups"]
    S --> R["staging, data file, final rename,<br/>resume, cancel, orphan sweep"]
```

| What | Where (`agents/meshharbord/src/files.rs`) | Why |
|---|---|---|
| Who writes | `FsAs` (`:223-294`), chosen once in `begin` and carried by the transfer and by `PARTIAL_REGISTRY`'s `PartialEntry` (`:556-559`) | the end-time rename, a resume and a cancel act as whoever staged the partial, even after a user switch |
| How | `FsAs::run` → `crate::fs_identity::FsIdentity` (FR-85's guard, moved out of `recording`) | Linux checks every open, create and unlink against the thread's fsuid, fsgid and groups; root's bypass capabilities leave with the fsuid |
| Their folder | `person_downloads` / `xdg_download_dir` (`:310-343`) | `user-dirs.dirs` is the person's to write, so only a folder inside their home is taken |
| The staging | `create_dir` and `create_new`, never reuse (`begin_as`) | a folder or a link planted where the staging goes refuses the begin |

⚠️ **Never as root followed by a `chown`.** In a folder the person owns, a link they planted
would be followed with root's rights, and the staging folder's `meta.json`, which a resume reads
and whose `dest_dir` the final rename trusts, is theirs to edit. Under their identity, a tampered
`meta.json` reaches nothing they could not write themselves. A root-only test
(`seat_user_tests::as_root`, run under `sudo` in CI) plants a link into a `0700 root` folder and
shows the begin refused, with a control proving root's own rights go straight through it.

⚠️ "The person" is seat0's (`companion::seat0_user`, FR-97 P5a), never whoever asked: an xrdp
session sits on no seat. With nobody at seat0, the daemon's own ladder applies, as before.
Downloads and browsing (the host → viewer direction) still read as the daemon.

## 10. Starting after install, and the Welcome flow

Every install path ends with the daemon starting, so the **daemon** opens the companion —
once per install, into the signed-in user's session, with `--first-run`
(`agents/meshharbord/src/companion/launch_once.rs`). Who does it on each platform, the login
start, the marker that makes it one-shot, and why an upgrade is *adopted* rather than
launched into are in [installation.md](installation.md) §"After install: the companion
opens". The rules that matter here:

- ⚠️ **No inherited handles.** A companion the daemon starts gets none of the daemon's
  handles: `CreateProcessW` with `bInheritHandles = FALSE`, detached, and outside the
  daemon's job object where that is allowed
  (`agents/meshharbord/src/win_service/companion_spawn.rs:98`). Before this, a companion
  spawned by a daemon worker could outlive it holding the worker's handles — the #1035
  signature, tunnel ports held by a process whose parent was already gone. A route that
  cannot bind its port for two minutes now logs who holds it.
- **Per-machine Windows launches from the service host, with the console user's own,
  non-elevated token** — never from a worker that may run elevated.
- **The companion decides what to show** (`agents/meshharbor-desktop/src/first_run.rs:63`):
  it reads its own arguments on the first launch too (`--first-run`, `--autostart`,
  `--view=<name>`) and a per-user `desktop-state.json` (`first_run_done`, the start-at-login
  opt-out; `crates/agent-core/src/desktop_state.rs`). A missing or unreadable file is a
  first run. Until the tour is finished or skipped it shows at every start; afterwards a
  login start stays in the tray.

**The Welcome** (`front/welcome.js`) is six steps — this device · the private network ·
who may view this screen · files you receive · start at login · done:

```mermaid
flowchart LR
    A["This device<br/>(enrolled as … on …)"] --> B["Private network<br/>what it is · what it changes · Enable"]
    B --> C["Who may view this screen<br/>ask me before someone connects"]
    C --> D["Files you receive<br/>§9"]
    D --> E["Start at login"]
    E --> F["Done → Overview"]
```

- **Enable** on the private network writes `overlay_enabled`, then uses the same restart
  flow as Settings' Apply now (`window.MeshHarbor.restartDaemon`, `front/settings.js`) and
  waits up to a minute for the overlay address. A per-user install cannot create the
  WireGuard adapter, so it is offered **userspace mode** instead: `netstack_socks_port` on a
  free port (never a hard-coded one a declared route may already hold), explained as "apps
  reach the mesh through SOCKS5 on 127.0.0.1:<port>; remote desktop needs nothing".
- Every refusal from the daemon — Apply now's, `files_dir`'s — is shown verbatim, and a
  service too old for a step says so and points at the manual way instead.
- The tour can be reopened from the tray and from Settings.
- The whole device can opt out: `companion_autostart = false` stops the post-install launch
  and removes the Windows login start. On a multi-user server that is the switch to use —
  the machine-wide login start opens a companion in every interactive session.

### 10.1 The Linux packages (FR-93 P6d, P6e)

Before P6d the companion shipped as an x86_64 `.deb` only, so a system install on Fedora,
the RHEL family or openSUSE, and every aarch64 host (Asahi, Ampere), had no consent prompt
and no "being viewed" banner. The release now carries four Linux packages, built from the same
binary per architecture:

| | x86_64 | aarch64 |
|---|---|---|
| `.deb` (`cargo deb`) | `meshharbor-desktop-<v>-x86_64-unknown-linux-gnu.deb` | `meshharbor-desktop-<v>-aarch64-unknown-linux-gnu.deb` |
| `.rpm` (`cargo generate-rpm`) | `meshharbor-desktop-<v>-x86_64-unknown-linux-gnu.rpm` | `meshharbor-desktop-<v>-aarch64-unknown-linux-gnu.rpm` |

```mermaid
flowchart LR
  B["cargo build -p meshharbor-desktop<br/>(Ubuntu 22.04: the oldest glibc we support)"] --> D["cargo deb"]
  B --> R["cargo generate-rpm<br/>requires written out"]
  R --> G{"guard: every DT_NEEDED<br/>soname required? no ICU,<br/>no meshharbord? the arch?"}
  G -- yes --> U["the release: .deb, .rpm, .sha256, .asc"]
  G -- no --> F["the job fails"]
```

- ⚠️ **The `.rpm`'s requires are written out** in `agents/meshharbor-desktop/Cargo.toml`
  (`auto-req = "no"`). `cargo generate-rpm`'s discovery runs `ldd`, which names the build host's
  *transitive* libraries, Ubuntu 22.04's ICU 70 among them, and no Fedora satisfies those. The
  list is the binary's own `DT_NEEDED`, by soname (the spelling every RPM distro provides), plus
  `libayatana-appindicator3.so.1`, which the tray dlopens. A hand-kept list drifts, so the
  release job reads both back: a library the binary links that the package does not require
  fails the job.
- There is **no `meshharbord` require** in the `.rpm`: those hosts install the daemon from the
  tarball, not a package. The `.deb` keeps its `Depends: meshharbord`.
- `install.sh` picks the package by the host's tools: `dpkg` takes the `.deb`; otherwise `rpm` with
  `dnf`, `zypper` or `yum` takes the `.rpm`, and the package manager pulls webkit2gtk, GTK and the
  tray library from the distro's repositories. zypper needs `--allow-unsigned-rpm` for a local
  package; the sha256 is checked first.
- The daemon reports the installed companion's version from `dpkg-query`, else from
  `rpm -q --qf '%{VERSION}'` (`companion.rs`, `installed_version_inner`).
- Every asset is signed (`.asc`) like the daemon's. The server's daemon-first ordering
  (`agent_release::order_assets_daemon_first`) keys on the `meshharbor-desktop-` prefix, so an
  `.rpm` sorts after the daemon's packages too. The daemon's own picker never takes a companion
  package: it matches the daemon's `.deb` and `.tar.gz` only. From FR-117 the updater moves an
  INSTALLED companion package to the daemon's version through a picker of its own (§13).

## 11. Testing it

- **Unit:** `cargo test -p meshharbor-desktop` (the Rust side), `cargo test -p meshharbor-localapi
  --lib` (the pipe pool and backoff, including the back-to-back-open test that fails with 231
  on the single-instance server), `cargo test -p meshharbord --lib route_reconciler`.
- **The front without a daemon:** serve `src/front/` over loopback with a fake
  `window.__TAURI__` that answers the commands from fixtures, and drive it in a browser.
  That is how the Routes page (stale-while-error, the sequence guard, stable rows, edit) and
  the grouped Settings were verified before they shipped.
- **The install matrix:** vmtest's `desktop` check asserts every view renders on fresh
  Windows and Linux installs.

⚠️ A browser tab driven by automation can be a **background** tab (`visibilityState:
"hidden"`): timers are throttled to once a minute after a while and synthetic mouse presses
are dropped. Script clicks through the page (`element.click()`) or run timing checks right
after a reload.

## 12. The session banner and the red frame (FR-27 P9)

On macOS and Linux the companion IS the "Being viewed by …" indicator (Windows draws its own,
in the daemon, `indicator/win.rs`). P9 gives it the Windows badge's manners:

⚠️ **Only where the companion can reach its daemon.** On a Linux **system** install the
daemon's own LocalAPI is root-only (`/var/run/meshharbor`, 0700, and the socket 0600), and the
companion runs as the desktop user. Until FR-27 P11 it read "Service offline". There was no
banner, no Disconnect, and on Wayland no companion consent prompt (measured 2026-10-09;
#1911).

**P11 fixes it** without widening that ACL. The root daemon also serves a **person socket**
at the person's own `/run/user/<uid>/meshharbor.sock`, which is the path the companion already
tries first:
- it is theirs, mode 0600, and only they or root may connect (`SO_PEERCRED`);
- it follows the active graphical session's user;
- it serves the safety surface: status, the sessions viewing the screen, their Disconnect,
  consent, the recording state and keep busy (FR-92); and, since FR-97 P2g, the Devices page
  and the mesh, read-only (§6); since P2h, the peers too, without the endpoints of either end
  or of a relay, the carrier snapshot, the path decision or the probes (`localapi::person_view`).

Everything else on it is refused with a pointer to `sudo meshharbor …`, so the companion's other
views show that refusal on a system install. The kill switch is `MESHHARBORD_PERSON_SOCKET=0`.

A Mac's root half serves its console user one as well (FR-97 P2g), at
`/var/run/meshharbor-person/<uid>.sock` in a directory only root writes: there the per-user half
is the person's own daemon already, and what it asks the root half for is the machine's
private-network view (§6).

⚠️ **A session the compositor says nothing about starts the companion** (FR-93 P6g). On
Wayland the desktop's own screen-sharing indicator (GNOME's pill, KDE's tray icon) shows for
the portal and mutter arms, but the DRM arm reads the scanout below the compositor, so neither
appears. A session that needs no prompt also never started the companion, so nothing at the
screen said anyone was watching. Now each pump, once its capture opens on DRM, starts the
companion (`companion::ensure_running`), whose banner lists every live session. Where no
companion can run, the daemon posts a notification instead: *"This screen is being viewed —
Alice is viewing this screen and can use its keyboard and mouse."*, with **Disconnect**, which
ends the session as the banner's does. The notification stays on screen (critical urgency),
comes down with the session, and stays down for that session once the person closes it.
The kill switch is `MESHHARBORD_VIEWING_NOTICE=0`.
A per-user install, and a supervised Mac through its worker (FR-43), never had this problem.

⚠️ **The banner waits while the desktop's own dialog asks** (FR-93 P6h). A per-user Wayland
session that the portal must ask about (KDE's *Remote Control*, a portal's *Share screen*) is
registered the moment it connects, and the banner used to come up then. It said "Being viewed"
while nothing was shared yet. On a desktop that centres new windows, it also sat right over the
dialog the person had to answer. Measured on Plasma 6.6, its **Disconnect** sat beside the
dialog's **Approve**. Now the capture open's wait hook marks its session `asking` while that
dialog is the wait (`agents/meshharbord/src/peer.rs:5577`, `AskingMark`
`agents/meshharbord/src/rc_sessions.rs:42`). The LocalAPI row carries the mark (`asking`,
`crates/localapi/src/lib.rs:1140`), and the banner comes up only for a session that sees the
screen (`wants_banner`, `agents/meshharbor-desktop/src/main.rs:322`). The mark goes
when the open does, whether the dialog was approved, denied or timed out, so a dialog nobody
answers still ends with the banner. The kill switch is `MESHHARBORD_BANNER_WAITS_FOR_DIALOG=0`.

⚠️ **On a system install this banner is what lets a Wayland desktop be captured by itself**
(FR-95 P2, [`linux-capture.md`](linux-capture.md) §1.2.1). With no capture key set, a root
daemon switches DRM and `uinput` on for the person's session on screen only where that
person can be told: the companion runs for them, or their session's notification server
shows buttons. That is checked live, at every capture open (`indicator::notify::can_tell`).
An installed companion that is not running does not count on its own. Without either,
nothing switches on, and the viewer's hint says so. `MESHHARBORD_VIEWING_NOTICE=0` therefore
also keeps a system install's Wayland capture opt-in.

| | Behaviour | Where |
|---|---|---|
| Shown | when a session starts, for at least `FIRST_SHOW` (4 s), **without taking focus** | `panels.rs:115`, `:393` |
| Hides | 2.5 s after the pointer leaves it (`HIDE_DELAY`) | `panels.rs:54` |
| Comes back | after the pointer rests within 4 px of the top edge for 1.2 s (`TOP_ZONE`, `REVEAL_DWELL`) — the Windows badge's numbers | `panels.rs:50-52` |
| Stays | while a recording runs, this device's or a controller's (`tray::recording_now`) | `tray.rs:239` |
| Moves | by dragging its body (`data-tauri-drag-region`, unchanged) | `front/panel-viewing.html` |
| Frame | a 2 px red frame round the main screen for the whole session — four click-through strips (macOS) | `panels.rs:490` |

```mermaid
stateDiagram-v2
    [*] --> Shown: a session starts
    Shown --> Hidden: pointer away 2.5 s<br/>(after the 4 s first show,<br/>nothing recording)
    Hidden --> Shown: pointer rests at the top 1.2 s
    Hidden --> Shown: a recording starts
    Shown --> [*]: the session ends (banner and frame go)
```

The decision is a pure state machine (`Reveal::step`, `panels.rs:262`) fed every 120 ms by a
watch thread; its six unit tests are the spec.

⚠️ **On macOS `show()` makes a window KEY**, whatever `focused(false)` said when it was built.
Every session's banner therefore took key status from the window the person was using, and
their next click into it was spent making it key again and did nothing else (measured
2026-10-06: the first click into meshharbor-desktop after each new session was lost). The banner
is now brought up with `orderFrontRegardless` (`show_without_focus`, `panels.rs:409`), the way
the native consent panel shows itself.

⚠️ **The pointer cannot always be read** (a Wayland session keeps it to itself, and under
Xwayland it is not trusted, §12.2). Then the banner never hides: one that tucked itself away
with no way back would be worse than one that stays.

⚠️ **Both the banner and the frame appear in the captured stream on macOS.** Our capture is
`CGDisplayStream`, which ignores `NSWindowSharingNone`; the flag is set anyway and becomes
true the day capture moves to ScreenCaptureKit (FR-27's deviations). The controller sees a red
frame round a Mac's screen during a session; that was the operator's call (2026-10-06).

Kill switches, each on its own: `MESHHARBOR_DESKTOP_BANNER_AUTOHIDE=0` (the banner stays, as
before P9) and `MESHHARBOR_DESKTOP_FRAME=0` (no frame).

### 12.1 The banner's Disconnect (FR-27 P10)

The banner's **Disconnect** ends every live session (`panel-viewing.js` sends one
LocalAPI `RcDisconnect` per session, `cmd_rc_disconnect`) — and since P10 it ends them
**for good**: control ends at the click (no more input, clipboard, files or frames),
the daemon tells the server `host_disconnect` before it closes the peer,
the viewer is told "The person at the device ended the session." and stays
disconnected, and coming back is an explicit Reconnect on the viewer's side, through
consent like any new session. Before P10 the viewer read the closed peer as an ordinary
drop and was back within ~3 s of being sent away (measured on this banner, 0.4.119,
2026-10-08). The mechanism, the ordering it relies on and the version matrix are in
`docs/remote-control.md` §11.5; the companion itself did not change — the fix is in the
daemon's arm that every Disconnect surface reaches, so the Windows badge gets it too.

On a supervised Mac the session lives in the GUI worker (FR-43), and so does the
Disconnect: the worker's `host_disconnect` rides the delegation link to the daemon's
WS, the way the session's answer did.

**A one-row Mac (FR-43 P3b).** When the personal enrollment was promoted, the worker holds
no enrollment and binds no LocalAPI socket, so the app reaches the root daemon's person
socket, and the daemon's own registry never sees a delegated session. The worker therefore
lists its sessions to the daemon, and the daemon answers for both:

```mermaid
sequenceDiagram
    participant A as desktop app (the person)
    participant R as root daemon (person socket)
    participant W as GUI worker (no enrollment)
    W->>R: WorkerSessions [the live list, on attach and on each change]
    A->>R: RcSessions
    R-->>A: its own sessions + the worker's
    A->>R: RcDisconnect <id>
    R->>W: Disconnect <id> (only an id the worker listed)
    W->>W: registry.disconnect → the session ends, host_disconnect upstream
    W->>R: WorkerSessions [without it]
```

| Rule | Anchor |
|---|---|
| sent only when the list changes (polled each second), and once on every attach so a restarted daemon is told | `agents/meshharbord/src/delegate_worker.rs:514` |
| the daemon's own entry wins for one id; a detached worker's list is cleared | `agents/meshharbord/src/localapi_state.rs:2338`; `agents/meshharbord/src/delegate.rs` (the frame loop's end) |
| a Disconnect is relayed only for a session the worker listed, never for an arbitrary id | `agents/meshharbord/src/delegate.rs:805` |

### 12.2 Pinned to the top on Wayland (#2286)

`position_top_centre` (`panels.rs:432`) asks for the top centre of the primary monitor.
Windows, macOS and X11 grant it. **A Wayland compositor ignores it**, because a client
cannot place its own window there. Measured on Plasma 6.6 and GNOME (2026-10-16), both put
the banner in the middle of the screen for the whole session. That is where the controller
was working, and on Linux the banner is in the captured stream too. Each desktop now gets
the one placement it allows a client (`agents/meshharbor-desktop/src/pin.rs`):

| Desktop | How the banner gets to the top | Where |
|---|---|---|
| **KDE Plasma** (Wayland) | A KWin script, loaded into the running KWin over D-Bus (`org.kde.kwin.Scripting`). It finds the banner by its title (`BANNER_TITLE`), puts it at the top centre of its screen, 48 px down, and keeps it above everything and out of the task switchers. It places the banner again each time it maps, because a hidden banner comes back as a new window. Nothing is written to the person's KWin configuration, and the script goes when that KWin does. | `pin.rs:120`, the script `pin.rs:82` |
| **GNOME** (Wayland) | mutter offers no placement, no layer-shell and no scripting. The companion runs under **Xwayland** instead (`GDK_BACKEND=x11`), where an X11 window places itself and stays above. It is set as `main`'s first statement: GTK reads it when it starts, and an environment variable may only be set while no other thread exists. | `pin.rs:63`, `agents/meshharbor-desktop/src/main.rs:53` |
| X11, Windows, macOS | Unchanged: the window places itself. | `panels.rs:432` |

```mermaid
flowchart LR
    A[the banner is shown] --> D{the session}
    D -- X11 · Windows · macOS --> T[it places itself<br/>position_top_centre]
    D -- KDE on Wayland --> K[a KWin script, over D-Bus,<br/>places it and keeps it above]
    D -- GNOME on Wayland --> X[the companion runs under Xwayland,<br/>so it places itself]
```

⚠️ **Under Xwayland the banner never tucks itself away.** Its pointer is known only over X11
windows. At GNOME's top bar it reads wherever it last was, so the top-edge gesture that brings
a hidden banner back would never be seen. The pointer is treated as unreadable there
(`Sample::read`, `panels.rs:208`), and an unreadable pointer keeps the banner up (§12).

⚠️ **A non-resizable GTK window takes its webview's natural height.** The banner asked for
76 px and came out 198 px tall, the rest of it empty. On Linux the panels are resizable with
min = max, which is the same fixed size without that (`panels.rs:318-324`).

⚠️ **On Linux the consent window goes in the middle, not at the top.** The daemon's own X11
consent panel holds the top centre (`agents/meshharbord/src/indicator/x11.rs`). With the
companion on Xwayland, a consent window placed there too landed right under it when both
were asking. `WebviewWindow::center` put the window's corner at the middle under Xwayland at
2×, half a window off, so the centre is computed the way the top centre is
(`position_centre`, `panels.rs:369`).

Measured on Fedora Asahi Remix 42 (an Apple M2 Pro Mac mini), 2026-10-16:

| Session | The banner | Its Disconnect | The consent window |
|---|---|---|---|
| Plasma 6.6 (KWin 6.6.4) | 360×76 at the top centre, above the other windows | ended the session (`host_disconnect`) | — |
| GNOME, at 2× | `720x152+1688+96` (360×76 logical, 48 down), still there after its first show | ended the session | centred, clear of the daemon's panel; **Approve** on each granted its own session |

The kill switch is `MESHHARBOR_DESKTOP_BANNER_PIN=0`. It loads no KWin script, and on GNOME the
companion stays on native Wayland.

## 13. One version: the companion follows the daemon (FR-117)

After an update a device runs one version: the daemon (`meshharbord`), the CLI (`mh`) and the
companion (`meshharbor-desktop`). Each OS packages the companion differently, so each keeps it in
step differently:

| OS | How the companion ships | What moves it with the daemon |
|---|---|---|
| Windows | a standalone EXE beside the daemon, in neither MSI | `refresh_if_stale` (`agents/meshharbord/src/companion.rs:960`): at the start of the process that owns it (#1686), and from FR-117 P2 again every 4 h (`refresh_periodically`, `companion.rs:79`) |
| macOS | inside the daemon's `.pkg` (`/Applications/MeshHarbor.app`) | the same `.pkg`: one install moves both |
| Linux | its own `.deb`, or `.rpm` (§10.1) | FR-117 P1: the root update owner moves the package (`companion/package_sync.rs`) |

The CLI needs nothing of its own: it ships inside every daemon package (the MSI's `mh.exe`
shim, the `.pkg`, the `.deb`, and the tarball, where `usr/bin/mh` is a required member).

**Why Linux needed it.** The companion's package is installed once, by `install.sh` or the wizard,
from a release asset. There is no apt or dnf repository, so nothing ever upgraded it. **Update
all** moved the daemon and left the companion behind, and the grid showed the skew: a Fedora
Asahi box read `v0.4.147 · desktop v0.4.139` on 2026-10-20. `refresh_if_stale` had been
Windows-only on the false premise that apt upgrades the companion.

```mermaid
flowchart TD
    S([the root update owner:<br/>at its start, every check,<br/>an operator's push]) --> K{MESHHARBORD_COMPANION_SYNC=0?}
    K -->|yes| N0[nothing]
    K -->|no| Q{meshharbor-desktop<br/>installed? dpkg / rpm}
    Q -->|no| N1[nothing: headless stays headless]
    Q -->|yes| V{its version vs<br/>this daemon's}
    V -->|equal| N2[nothing]
    V -->|newer| N3[logged once, never a downgrade]
    V -->|older| F[release agent-v OWN: the companion<br/>for this arch, .deb for dpkg, .rpm for rpm]
    F --> D[download_asset: digest, the pinned key,<br/>the version binding]
    D --> I[the host's package manager,<br/>needrestart suspended]
    I --> P[stop the companions on the replaced<br/>image; start one in the session<br/>where one was stopped]
```

- **Who:** the process that installs updates as root on this host, so a person is never asked for
  a password. That is a system install's root daemon, or a per-user install's root update
  helper (FR-96). A per-user daemon that sees the skew wakes its helper. Mechanics:
  [linux-self-update.md](linux-self-update.md#the-desktop-companion-follows-the-daemon-fr-117).
- **What it reads:** `installed_package` (`companion.rs:367`) asks dpkg, then rpm. ⚠️ dpkg's
  answer counts only for an INSTALLED package (`dpkg_installed_version`,
  `companion/package_sync.rs:56`). `dpkg-query -W` also answers, with a version, for one that was
  removed with its config kept, and a companion a person removed must stay removed.
- **Never a downgrade, never a new install** (`plan`, `package_sync.rs:79`). A companion newer
  than the daemon is someone's deliberate install, and the next daemon update catches up. A host
  with no companion stays without one.
- ⚠️ **The picker is a positive match** on `meshharbor-desktop-…-unknown-linux-gnu.<deb|rpm>`
  (`pick_asset`, `package_sync.rs:103`), the mirror of the daemon picker's `is_daemon_asset`. So
  the two can never take each other's package (§10.1's freeze, one axis over).
- **A running companion is restarted** (`restart_replaced`, `package_sync.rs:412`). The package
  manager renames the new binary over the old, so a running companion's `/proc/<pid>/exe` reads
  `… (deleted)` (`is_replaced_companion`). Those are stopped, and a new one starts in the
  graphical session where one was stopped, through FR-27's `systemd_run_command`, as the Windows
  swap does (#1686). A companion that was not running stays stopped.
- **The grid catches up at once:** the sync drops `installed_version`'s 10-minute cache
  (`forget_installed_version`, `companion.rs:322`).
- **Kill switch:** `MESHHARBORD_COMPANION_SYNC=0` turns off FR-117's two additions, the Linux sync and
  the Windows retry. Windows' refresh at start is older and stays.

## 14. Where a remote screen opens

**Connect** on the Devices page (`cmd_open_remote`, `commands.rs:2066`), the tray's **Open
MeshHarbor** and a viewer link followed inside the account window all end in one function,
`open_authenticated_web` (`commands.rs:1859`). On every OS the page gets a window of its own,
already signed in. Which window is the only thing that differs:

| OS | The window | Engine | How it starts | With no Chromium-family browser |
|---|---|---|---|---|
| Windows | the companion's own (`meshharbor-web`, 1280×800; one window, a second Connect navigates it) | WebView2 | `open_web_window_for_server` (`commands.rs:1741`), on the main thread | does not arise: WebView2 is part of the system |
| macOS | an **app window** of Chrome, Edge, Chromium or Brave: no tabs, no address bar, the page's title in the title bar | that browser's | `/usr/bin/open -n -a <bundle> --args --app=<url>` | a tab of the default browser |
| Linux | the same, of `google-chrome`, `microsoft-edge`, `chromium` or `brave-browser` | that browser's | `<launcher> --app=<url>` | a tab of the default browser |

Which browser and which command line is `meshharbor_node_core::app_window`
(`crates/agent-core/src/app_window.rs`): `find_browser` (`:81`) and `launch_command` (`:135`)
are pure and take the platform as an argument, so both platforms' rules are tested on any host;
`open` (`:191`) runs the result. It lives in node-core because the companion crate links the
system webview and builds only where that is installed.

- **Which browser.** The first of Chrome, Edge, Chromium, Brave that is installed. The order is
  between browsers, not between folders: on macOS a Chrome in `~/Applications` wins over an Edge
  in `/Applications`. On Linux a launcher counts when it is on `PATH` or is one of Flatpak's
  exported launchers (`/var/lib/flatpak/exports/bin`, `~/.local/share/flatpak/exports/bin`:
  neither is on `PATH`). A relative `PATH` entry never names the browser.
- **Why not the system webview.** The viewer decodes video with WebCodecs (`VideoDecoder`,
  `EncodedVideoChunk`, `RTCRtpScriptTransform`, VP9 4:4:4 and HEVC: `ui/src/workers/rc-*-worker.ts`)
  over WebRTC, and has only ever been proven on Chromium. WebKitGTK keeps WebRTC off unless the
  embedder turns on a setting it marks experimental (`enable-webrtc`), so Linux has no system
  webview to rely on for it. WKWebView has the APIs, but nobody has run the viewer's VP9 4:4:4
  and HEVC paths there, and one engine on all three platforms is worth more than owning the
  window. The account window (`account_window.rs`), which shows lists
  and no video, is the system webview on every OS.
- **The fallback says so.** `cmd_open_remote` answers a `WebSurface` (`commands.rs:1811`):
  `window`, `app_window` or `browser_tab`. On `browser_tab` the Devices page shows "The remote
  screen opened in a tab of your default browser. Install Chrome, Edge, Chromium or Brave and it
  opens in a window of its own." (`viewerNoteFor`, `front/devices.js:89`), and `desktop.log`
  carries the reason: no such browser, or the one found did not start.

⚠️ **macOS starts the browser through LaunchServices, never the bundle's executable.** A process
started as a child inherits its starter as the *responsible process*, and macOS asks and records
that process's privacy decisions (Local Network, camera, screen recording) under the responsible
one's name. When the browser was not running, the instance the companion starts is the person's
browser from then on. Measured on macOS 27 with `responsibility_get_pid_responsible_for_pid`:
started directly, Chrome's responsible process was the process tree that started it; started
through `open`, it was Chrome itself. `-n` is required: without it `open` only activates a
running browser and drops the arguments; with it the second instance hands its command line to
the running one and exits, and the window opens there.

⚠️ **No `--window-size`.** A browser that was not running reads it for every window it opens
until it quits, the person's ordinary ones included. The browser picks the size.

⚠️ **It is the person's own browser profile.** Every Connect opens a new window (Windows reuses
its one), the session cookie lands in that profile exactly as it did in the default-browser tab,
and the window is listed under the browser in the Dock or task bar. The RDP bridge
(`window.__MESHHARBOR_DESKTOP_BRIDGE__`) exists only in the Windows window; elsewhere the page
offers RDP the way it does in any browser.

### Signed in already

The window never shows a login page, and no credential is ever in a URL or on a command line.
The mechanism is the same on all three OSes:

```mermaid
sequenceDiagram
    participant C as companion
    participant V as OS vault
    participant S as server
    participant W as the window (WebView2 / app window / tab)
    C->>V: this account's refresh token (the tray's Sign in… put it there)
    C->>S: POST /api/auth/refresh
    S-->>C: access token
    C->>C: bind 127.0.0.1:<port>, route /open/<nonce>
    C->>S: POST /api/native/handoff {target, form_origin: http://127.0.0.1:<port>}
    S-->>C: one-use ticket (60 s at most), post_url
    C->>W: open http://127.0.0.1:<port>/open/<nonce>
    W->>C: GET /open/<nonce>
    C-->>W: a page that posts the ticket to post_url
    W->>S: POST /api/native/handoff/consume (Origin: the loopback origin)
    S-->>W: session cookies + 303 /native-session-complete
    W->>S: POST /api/native/handoff/complete
    S-->>W: the target: /tenant/<tid>/agent/<aid>/remote
```

- `user_account::prepare` (`user_account.rs:148`) does the companion's half; the listener is
  `BrowserHandoff` (`crates/agent-core/src/user_session.rs:298`), bound **before** the server
  authorizes that exact origin. The server's half is `handoff_issue` / `handoff_consume` /
  `handoff_complete` (`crates/api/src/routes/native_session.rs:577`, `:627`, `:711`).
- The launch URL carries no ticket and no session, so it is harmless in a process list. The
  ticket is single-use and bound to the loopback origin that asked for it.
- Nobody signed in from the tray: Connect answers "Sign in to your account once from the tray
  before opening a web session", and nothing opens. Device enrollment is not a user login.

### Connect under device grants (7.13)

An organization with a management grants policy admits a remote session only from a window
**paired** to one of the account's own devices: the pairing is how the server knows which
device a browser session opens from, and the policy is written per device. The companion's
handoff request carries no browser cookie, so before 7.13 the server refused it (HTTP 403) and
Connect opened nothing. Since 7.13 the companion pairs its own window:

```mermaid
sequenceDiagram
    participant C as companion
    participant D as this device's daemon (LocalAPI)
    participant S as server
    participant W as the window
    C->>S: POST /api/native/handoff {remote target}
    S-->>C: 403 (grants: no paired device)
    C->>D: GrantsPairForTenant {tenant}
    D->>S: POST /api/agent/self/grants/pair (the device's own token)
    S-->>D: one-time code (180 s)
    D-->>C: the code
    C->>S: POST /api/native/handoff {remote target, pairing_code}
    S->>S: redeem the code, check the target under that pairing
    S-->>C: ticket + pairing_token
    C-->>W: a page that posts ticket + pairing_token
    W->>S: POST /api/native/handoff/consume
    S-->>W: session cookies + the pairing cookie + 303
```

- **Who may ask the daemon for a code.** `may_pair_grants` (`crates/localapi/src/lib.rs`):
  the person at the device's own screen without elevation, or root / SYSTEM / an elevated
  administrator as before. On Windows that is a process in the active console session whose
  account is not a service account, so a Remote Desktop session still needs elevation. On a
  system install on a Mac or Linux it is the person socket's person, and on Linux only when
  `seat0`'s active session is theirs (`companion.rs` `seat0_is`): the person socket follows the
  first active graphical session, and a seatless xrdp session is one. ⚠️ This is a deliberate
  trade: any process running as the signed-in person on a device the policy lets pair can
  obtain a pairing for that person's account. The server still decides whether the device may
  pair at all (its owner, uncontained, untagged, named by a grant), and only the owner's
  signed-in account can redeem the code.
- **A refusal leaves nothing behind.** `handoff_issue` revokes the pairing it minted when the
  target check or the ticket write fails (`crates/api/src/routes/native_session.rs`).
- **One pairing per companion run.** `paired_handoff` (`user_account.rs`) keeps the answered
  token in memory, keyed by server, account and organization, and sends it as `pairing_token`
  on later Connects. A token the server no longer accepts falls back to a fresh code, and
  the cached one is replaced only when the new pairing is accepted. Each companion start
  therefore leaves one earlier pairing behind until it expires or the policy changes (open:
  keep the token in the OS vault).
- **Limits.** One account may ask for 12 paired handoffs a minute; past that the server
  answers 503, which the companion does not treat as a reason to pair again.
- **Old pairs.** A 7.12 server rejects the unknown `pairing_code` field on the retry, and the
  companion reports the first refusal, so a 7.13 companion against it fails as 7.12 did. A
  7.12 companion never sends one.
- **Lifetime.** A pairing lasts until it is unpaired, the policy changes, or its device or
  account does. `PAIR_SECONDS` is 400 days, the longest lifetime browsers keep a cookie. A live
  session rechecks its pairing every two seconds (`grant_sessions.rs`), so before 7.13 a
  session open across the 7-day expiry was ended at that moment.
- **The cookie's name (7.14).** The pairing cookie is `__Secure-mh_management-<organization>`.
  Through 7.13 it carried the `__Host-` prefix, which a browser accepts only with `Path=/`. A
  deployment under a path prefix has its proxy rewrite every cookie path
  (`proxy_cookie_path / /meshharbor/`), so the browser dropped the cookie: the server held
  the pairing, the browser never showed it, and the account window fell back to "sign in"
  on every Connect. A browser paired on a root-mounted 7.13 server pairs once more after the
  upgrade. A published service (`/s/<slug>`) neither receives this cookie nor may set it
  (`public_ingress_proxy.rs`).

### A machine whose config the companion cannot read

Opening a page needs this device's server (and, for a viewer link, its tenant). A per-user
install reads them from its config. A **system install on macOS or Linux** keeps the config for
root alone (it holds the device's tokens) while the companion runs as the person at the screen,
so there the file never answers. `enrollment_sources` (`commands.rs:1961`) therefore
reads the file as a probe and, when it tells nothing, asks the device service for its own
`Status`, whose `orgs` rows carry each enrollment's server and tenant and are served on the
person socket (§6). Three pure decisions sit on top of it, each unit-tested:

| Who asks | Decision | From the file | From the service | Neither |
|---|---|---|---|---|
| Connect (`cmd_open_remote`) | `remote_target_from` (`:2097`) | the named org's server and tenant | the same, from its `orgs` row | an error that names the service |
| tray **Open MeshHarbor**, **Sign out**, the invite preview, the administrator-rights card | `primary_server_from` (`:1996`) | `server_url` | the primary row's server | "This device isn't enrolled yet" |
| the account window (`cmd_open_account`) | `account_centre_from` (`:2118`) | `server_url` | the primary row's server | the default centre, or an error when a file is there and unreadable |

- **A config that loads is the answer, right or wrong.** The service is asked only when the file
  cannot be read; a loaded file with a bad server is refused, not papered over.
- Before this, on such a machine Connect ended at "Loading config: …", Open MeshHarbor and Sign
  out at "This device isn't enrolled yet", and nothing opened (field, a promoted MacBook on
  0.4.181).
- ⚠️ **The companion probes this config, it does not run on it**: these reads and the tray's
  account watch (every few seconds) use `config::read_if_present`. `config::load` is the
  daemon's reader, and logs "the host must be re-enrolled" at ERROR for a file it cannot read:
  through it, a healthy system install wrote that line to `desktop.log` fifteen times a minute.

**Testing it.** `cargo test -p meshharbor-node-core --lib app_window` (the browser choice and the
command line, both platforms, on any host); `node agents/meshharbor-desktop/tests/devices-viewer-note.cjs`
(what the page says).

### Proxy settings for web views (FR-135)

The companion reads the device's `use_system_proxy` key (or `MESHHARBOR_USE_SYSTEM_PROXY=1`) at
startup (`agents/meshharbor-desktop/src/main.rs:59`), before any thread or web view exists, and
applies the same direct-by-default rule to its embedded web views (`agents/meshharbor-desktop/src/web_proxy.rs`):

| Platform | Engine | Behaviour when `use_system_proxy` is off (default) | Anchor |
|---|---|---|---|
| Windows | WebView2 | Appends `--no-proxy-server` to `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` (keeping wry's default flags and any user args) so every WebView2 window in the process skips the system proxy | `web_proxy.rs:30-56`, `main.rs:60-61` |
| Linux | WebKitGTK | Sets `NetworkProxyMode::NoProxy` on the window's `WebsiteDataManager` in `setup` and on newly created account windows | `web_proxy.rs:62-76`, `main.rs:240-242`, `account_window.rs:130-131` |
| macOS | WKWebView | Not bypassed: WebKit's `proxyConfigurations` (macOS 14+) configures custom proxies and offers no "direct / ignore system proxy" mode, so WKWebView follows the macOS system proxy (the companion's own Rust HTTP calls still skip proxies via `http_client`) | `web_proxy.rs:11` |
