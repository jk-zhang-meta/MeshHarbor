---
title: SSH without sshd
description: Get a real shell on any enrolled machine by its mesh address — with no sshd installed, no port bound and no firewall rule, on Linux, macOS and Windows.
tags: [network, ssh, security, access-control, windows, linux, macos]
order: 7
---

MeshHarbor can serve SSH on a machine that **runs no `sshd`, binds no port and
needs no firewall rule** — including Windows, where an SSH server is usually a
separate project.

```bash
mh ssh dev-box
mh ssh alice@dev-box
mh ssh-config enable && ssh dev-box.mh
```

## Why there is no listening port

The agent intercepts SSH traffic **below the operating system's socket layer**:
packets addressed to the machine's own mesh address on the SSH port are diverted
into the agent before the OS ever sees them.

That is not cleverness for its own sake — it is what makes the feature possible
at all:

:::badges
- **Binding a port often fails** icon:warning — on a machine that already runs `sshd`, the port is taken for every local address.
- **Nothing for security software to kill** icon:shield — there is no `sshd` process for an endpoint agent to terminate.
- **Unreachable off-mesh by construction** icon:network — not "closed by a firewall rule" but "there is nothing listening at all".
:::

It also means it works on locked-down corporate machines where installing an SSH
server is not permitted, and on Windows, which it serves the same way it serves
everything else.

## What works

:::cards
- **Interactive shells** icon:terminal — A real terminal with resize handling and reconnect resume on Linux, macOS and Windows (`mh ssh [user@]<device>`).
- **Commands** icon:check — `mh ssh dev-box -- uptime` and `mh ssh alice@dev-box`.
- **File transfer & sync** icon:copy — Unified `mh cp` (`-r`, `--sync`, remote-to-remote, `--ls`, `--stat`, `--tree`, `--hash`, `--mkdir`, `--mv`, `--rm`) replacing legacy `mh scp` and `mh sftp`.
- **Port forwarding & multiplexing** icon:network — `-L` local forwards, `-J` jump hosts, `-D` dynamic SOCKS, `-W` stdio forwarding, and Unix `ControlMaster` multiplexing, plus `mh ssh-config enable` for stock `ssh`/`git`/`rsync`/IDE tools.
:::

:::warning `-R` remote forwarding is deliberately not implemented
It would make the machine bind a listening socket — the exact thing this design
exists to avoid — and it is redundant here, because the client is itself a mesh
node and can be reached directly.
:::

## Turning it on

For ordinary SSH access, all four checks below must pass. A device can also
opt into [platform management](/docs/security/device-policies/) on a configured
deployment. That separate authorization still requires a usable local SSH
service and a working route.

:::steps
1. **The organization** enables remote SSH. It is a separate switch from remote command execution.
2. **The user** has the SSH permission. Also separate — and not included in the default administrator role.
3. **The device** has an SSH policy allowing it.
4. **The machine itself** has SSH enabled in its own configuration, with an authorised key list. Enabling SSH without listing a key grants nobody anything.
:::

:::danger The machine's own setting is the one that survives a compromised server
Gate 4 exists precisely because the server cannot write it. Every other gate is
a policy the control plane enforces; the last one is a decision the machine
holds. That is what makes the whole chain worth having.
:::

## Which account a session runs as

A session runs as **what was actually asked for, never more**. The device
decides which accounts are permitted, and an unset value means *authenticate,
then run nothing* — rather than quietly handing over a root shell.

An unparseable setting is a refusal, not a fallback.

| Account mode | Linux and macOS | Windows |
|---|---|---|
| `daemon` | root | the agent's own account: SYSTEM on a service install, the signed-in user on an attended one |
| `named` | that local account | refused: becoming another user needs their password |
| `console_user` | the person signed in at the machine's own screen | the user signed in at the console |

`console_user` is refused while nobody is signed in at the screen, and never
means root. On Linux "the screen" is the machine's own seat, so someone in a
remote desktop session does not count; on a Mac it is whoever is logged in to
the desktop. The session gets that person's account, not their desktop
session, so a program that needs the desktop (a window, a notification) does
not reach their screen.

A person's session, `named` or `console_user`, starts in their home folder (on
Windows, their profile), as an ordinary SSH server starts it. That holds for the
shell, a command and file transfers, so `mh cp file node:` lands in the home. If
the home is missing or cannot be entered, the session starts in `/` instead of
failing.

## Port forwarding is default-deny

:::warning An empty forward allow-list means *nowhere*, not *anywhere*
This is the opposite of the tunnel path, and the reason is worth understanding: a
tunnel flow was already authorised by the server before it reached the machine,
so an empty local list sensibly means "no extra restriction". An SSH
`direct-tcpip` channel has **no server in the path at all** — so an empty list
must mean nothing is permitted, or every SSH session would be a silent open pivot
into whatever that machine can reach.
:::

Refusals tell the client whether it was **policy** or an **unreachable
destination**, so you can act on the difference. The reason text stays in the
machine's log, because it names internal topology.

:::tip `-J` needs the *jump* host to allow the final target
A jump-host hop is authorised by the machine doing the jumping, not by your
client. If `-J` is refused, the allow-list you need to change is on the jump
host.
:::

## Consent

Depending on the device's policy, a session may prompt the person at the machine
before it starts. The prompt fires when the session is **redeemed**, not when it
is authorised, so a refusal can explain itself on your terminal instead of
appearing as an unexplained rejected connection — and you are told a wait is
happening rather than left looking at a hang.

## What gets recorded

Two separate records, deliberately not merged:

| Record | Written by | Is |
|---|---|---|
| **The decision** | The server | Authoritative — who asked, for what, and whether it was granted or refused, with the reason |
| **The activity** | The machine | A *claim* by the host: sessions opened and closed, commands run, forwards attempted |

:::warning An empty activity log is not evidence of inactivity
Activity reporting is a machine-side setting that defaults to off, so a machine
that does not report looks exactly like an idle one. The server's own decision
log is what survives a machine that lies.
:::

:::danger Session contents are never recorded
No keystroke stream, no command output. Recording a terminal would mean shipping
whatever an operator typed — passwords into `sudo`, credentials into a database
client — off the machine, which is the opposite of what this product promises.
:::

## SSH after an invitation changes

A successful peer ping proves the route can carry a ping. The target still
has to accept the SSH request and apply its current network rules.

- **Previous invitation change pending.** The original invitation can still
  be closing after the device signs in again. Keep the target online. It
  retries cleanup and reports when the change has taken effect. An authorized
  platform operator can use **Devices → Pending enrollment → Pending
  permission cleanup** to match the device ID and request a retry. This
  may interrupt active work. Only the target can confirm completion.
- **Management source denied.** Use an approved management device or its
  paired browser. Check the selected account and the device's current
  platform authorization.
- **Access changed during setup.** Refresh the device, then open a fresh
  connection with `mh ssh --no-resume <device>`.
- **Caller not allowed.** Check the target's SSH policy and the relevant
  invitation or share. A new invitation code will not finish an older
  cleanup.

## Return from a shared or invited SSH session

If you receive a device share or invite a device, SSH access to it is one-way
by default. You can allow one of your own SSH sessions on that machine to
connect back to **one of your devices as one system user**.

1. Pair your browser with an approved management device in your own account.
   Open **Invitations & sharing → SSH return access** in the personal view.
2. Choose the incoming SSH share or SSH-enabled invitation, a Linux or macOS
   target you own, and an existing non-root system user on that target. Save
   a rule for one hour, one day, seven days or 30 days. The rule ends earlier
   if the original share or invitation expires.
3. Start a fresh SSH connection to the source. Only its first shell or
   command can request a return connection.
   - For a share, run `mh share-ssh --share <grant-id> --browser-approve`.
   - For an invitation on Linux or macOS, run
     `MESHHARBOR_SSH_MUX=0 mh ssh --no-resume <device>` to avoid reusing
     an existing OpenSSH connection. On Windows, use `mh ssh --no-resume <device>`.

   Inside that shell, run `mh return-ssh` for a shell on the target or
   `mh return-ssh -- id -un` to check the target system user.
4. In your paired browser, review the source, target and system user. Enter
   the 12-digit hexadecimal code shown in **your** session. It expires in
   two minutes. Approve only a request that you just made.

Each connection needs a new approval. The default session lasts at most
15 minutes. Use `mh return-ssh --session-secs 300` for a five-minute limit.
The original SSH session must stay open. Ending it, revoking the rule or
removing the browser pairing stops renewal. An active stream may take a few
seconds to close. A reconnect requires a new request.

The rule grants no other MeshHarbor service, forwarding or membership.
A shell can run programs and access everything the target OS user can
access. Use dedicated accounts on both ends. The host administrator and
processes running under the same OS account can interfere with an active
session. Keep personal credentials, host drive mounts and administrator
privileges away from a shared work account.

Sharing a management device suspends its ability to initiate management.
The server protects the last eligible manager. After you withdraw the share,
review the device and explicitly restore trust before using it to manage
other machines again.
