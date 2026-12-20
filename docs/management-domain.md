# Management devices and platform access

## Deployment

The optional `auth.management_domain` setting is a JSON string with an
`administrator` user ID and a `homes` map keyed by user ID. Each map value has
one `tenant` ID and a nonempty `devices` array of enrolled agent IDs. Use
lowercase 24-hex IDs. Configure it on every API replica. Keep the actual map
in the operator's private runtime configuration.

The administrator must also be in the platform administrator allowlist.
Each home owner needs a positive-revision management policy with a
device-specific posture, a recovery device and both positive and negative
checks. Domain pins limit which sources can administer the organization.
A policy can narrow the assigned permissions. Pinning alone grants none.
Missing policies on declared homes deny protected actions. Omit the entire
setting on deployments using only local membership and local policies.

The API host, database and deployment authority are trusted. Exposure of a
management machine can allow an operator to act with its granted capabilities.
Sharing, inviting or removing it invalidates its use as a management source.
Revoke its admission, remove the pin and review outstanding sessions if its
trust changes. Keep a separate working recovery device.

## Using the product

The normal web view shows personal access. Use **Platform management** to
switch views. Both the direct web app and an authorized embedded workspace
require the same signed-in administrator, a browser pairing and a fresh code
from the paired device. Use `mh grants pair --tenant <home-id>` on that
device. The first code pairs the browser. Generate another code on the same
device for the short confirmation. Codes expire in three minutes and can be
redeemed once. Platform access expires in 15 minutes. Leaving it revokes the
confirmation while preserving the original pairing.

Native command dispatch uses the device's authenticated enrollment. A
bare device name or ID resolves inside the current organization. To explicitly
target a different organization from a pinned platform device, use
`mh exec <tenant-id>/<agent-id> -- <command>`. It requires the live service.
It adds no membership, overlay route or offline capability. SSH and SFTP
network addresses retain their organization scope.

| Initiator | Destination | Admission |
| --- | --- | --- |
| Personal manager | Its own devices | Local policy and target capabilities |
| Ordinary device | Same organization's ordinary devices | Published services under existing network rules. Privileged actions require an explicit application grant |
| Ordinary device | A management device | No initiated connection. Permitted return traffic stays available |
| Invited or externally shared device | Other devices on either side | Receive-only isolation applies to the whole shared host |
| Named recipient | Shared device | Active share, target features and recipient source permissions must all allow the requested action |
| Confirmed platform administrator | Active organization | Pinned source, explicit platform context and live capabilities |

Use **Invitations** to manage incoming and outgoing access. Existing grants
retain their recipients, features and expiry. The operator's personal and
platform inventories are selected separately. A shared-device session stays
subject to the named grant. A platform administrator can instead use the
explicit direct management view for that device.

For a named SSH share, use the invitation page's `mh share-ssh --login`
command. Check the displayed server and grant before entering the code.
Run `mh grants pair` on the recipient's approved device and enter the fresh
code at the private terminal prompt. A managed login returns a short bearer
for that grant and revision alone, with no refresh or browser cookies.
The earlier of one hour and the configured access lifetime applies. The
device, current policy, holder permissions and share must still authorize
the session on renewal. A managed recipient needs the updated CLI.
Deployments without management grants keep their existing login behavior.

## Rollout checks

Upgrade the online management clients before enforcing directional overlay
maps. Older clients can drop forwarded replies. Check a new full map, direct
and routed return traffic, ordinary service reachability, a refused reverse
connection and a successful approved action. On a disconnected client verify
the current version and fresh map when it returns.

Before switching policies, check outstanding interactive sessions and
validate both forward and inverse changes against the same baseline. Keep
the previous application available until health, session, grant and download
checks pass. A revision change invalidates prior service renewals. Reconcile
in-flight activity before reverting. Never restore a stale snapshot over
new grants, pairings or administrative activity.
