// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD

export interface RawDesktopGrantFeatures {
  desktop_view?: boolean
  desktop_control?: boolean
  clipboard?: boolean
  files?: boolean
  ssh?: boolean
  exec?: boolean
  network?: boolean
}

export interface RawDesktopGrantInfo {
  invite_id?: string
  inviter?: string
  org?: string
  access_until_ms?: number
  features?: RawDesktopGrantFeatures | string | null
  features_revision?: number
  revocation_pending?: boolean
  // Legacy flat fields (tests/compat only)
  id?: string
  org_name?: string
}

export type RawDesktopGrantEntry = [string, RawDesktopGrantInfo] | RawDesktopGrantInfo

export interface RawDesktopInvitationsPayload {
  own_account?: boolean
  grants?: RawDesktopGrantEntry[] | null
}

export interface NormalizedDesktopInvitation {
  id: string
  agent_id?: string
  org_name: string
  inviter?: string
  features: string
  access_until_ms?: number
}

export function formatGrantFeatures(
  features: RawDesktopGrantFeatures | string | null | undefined,
): string {
  if (!features) return ''
  if (typeof features === 'string') return features.trim()
  const enabled: string[] = []
  if (features.desktop_view) enabled.push('desktop_view')
  if (features.desktop_control) enabled.push('desktop_control')
  if (features.files) enabled.push('files')
  if (features.clipboard) enabled.push('clipboard')
  if (features.ssh) enabled.push('ssh')
  if (features.exec) enabled.push('exec')
  if (features.network) enabled.push('network')
  return enabled.join(', ')
}

/**
 * Normalize Rust `cmd_invitations` payload (`{ own_account, grants: Vec<(String, GrantInfo)> }`)
 * into a flat UI-ready array where `id` is ALWAYS `grant.invite_id` for `cmd_leave`.
 */
export function normalizeDesktopInvitations(
  payload: RawDesktopInvitationsPayload | null | undefined,
): NormalizedDesktopInvitation[] {
  const rawGrants = payload?.grants
  if (!Array.isArray(rawGrants)) return []
  const out: NormalizedDesktopInvitation[] = []
  for (const entry of rawGrants) {
    let agentId: string | undefined
    let grant: RawDesktopGrantInfo | null = null
    if (Array.isArray(entry) && entry.length >= 2 && entry[1] && typeof entry[1] === 'object') {
      agentId = typeof entry[0] === 'string' ? entry[0] : undefined
      grant = entry[1] as RawDesktopGrantInfo
    } else if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
      grant = entry as RawDesktopGrantInfo
    }
    if (!grant) continue
    const id = String(grant.invite_id ?? grant.id ?? '').trim()
    if (!id) continue
    const inviter = typeof grant.inviter === 'string' ? grant.inviter.trim() : ''
    const org = String(grant.org ?? grant.org_name ?? '').trim()
    const orgName = org || inviter || id
    const features = formatGrantFeatures(grant.features)
    out.push({
      id,
      agent_id: agentId,
      org_name: orgName,
      inviter: inviter || undefined,
      features,
      access_until_ms:
        typeof grant.access_until_ms === 'number' && Number.isFinite(grant.access_until_ms)
          ? grant.access_until_ms
          : undefined,
    })
  }
  return out
}
