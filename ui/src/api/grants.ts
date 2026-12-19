// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
export const grantPath = (tenantId: string) => `/tenant/${encodeURIComponent(tenantId)}/grants`

export const capabilities = [
  'ssh', 'exec', 'files', 'desktop_view', 'desktop_control', 'clipboard', 'manage', 'share',
] as const
type Capability = (typeof capabilities)[number]

export interface GrantPolicy {
  groups: Record<string, string[]>
  tags: Record<string, string[]>
  postures: Record<string, { devices: string[] }>
  grants: { src: string[], dst: string[], src_posture?: string[], app: Capability[] }[]
  tests: {
    user_id: string
    device_id?: string | null
    target_id: string
    app: Capability | null
    allow: boolean
  }[]
}

export interface PairingStatus {
  paired: boolean
  paired_device_id: string | null
  paired_until: number | null
}

export interface GrantsSnapshot extends PairingStatus {
  revision: number
  policy: GrantPolicy | null
  owner_id: string
  can_write: boolean
  users: { id: string, name: string }[]
  devices: { id: string, name: string, os: string, contained: boolean }[]
}

export interface GrantCheck {
  passed: boolean
  results: { allow: boolean, matched: number[] }[]
}
