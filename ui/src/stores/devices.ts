// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { ref } from 'vue'
import { defineStore } from 'pinia'
import { api } from '@/api/client'
import type { GeoLevel } from '@/utils/deviceLocation'
import { mergeNameSync, type NameSync } from '@/utils/nameSync'
import type { ZoneSource } from '@/utils/deviceLocation'
import type { InviteWindow } from '@/utils/inviteWindow'

/**
 * The unified devices-grid feed (`GET /tenant/{tid}/device`): agents +
 * tunnel clients as one server-paginated / searched / sorted row set,
 * joined server-side to overlay nodes + the tenant's MagicDNS domain.
 *
 * This store is the grid's ROW SOURCE only. Actions (dialogs, policies,
 * update pushes) keep operating on the full `Agent` objects from
 * `useAgentStore` — the grid looks them up by id when it needs the rich
 * fields (consent selects, codec chips).
 */

export type DevicePresence = 'online' | 'stale' | 'offline'
export type DevicePresenceFilter = 'online' | 'stale' | 'offline' | 'unhealthy'
export type DeviceAccessFilter = 'owned' | 'invited' | 'ephemeral'
export type DeviceOsFilter = 'linux' | 'windows' | 'macos' | 'android' | 'ios'
export type DeviceRoleFilter =
  | 'vpn_exit'
  | 'vpn_entry'
  | 'vpn'
  | 'relay'
  | 'gpu'
  | 'overlay'
  | 'no_overlay'
export type DeviceVersionStateFilter = 'outdated' | 'current'

export interface DeviceOwnerFacet {
  user_id: string
  email?: string | null
  display_name?: string | null
  username?: string | null
  count: number
}

export interface FacetBucket {
  value: string
  label?: string | null
  count: number
}

export interface DeviceListFacets {
  total: number
  online: number
  stale: number
  offline: number
  owned: number
  invited: number
  ephemeral: number
  vpn_nodes: number
  vpn_exits: number
  vpn_entries: number
  relay_nodes: number
  gpu_servers: number
  outdated: number
  with_overlay: number
  without_overlay: number
  os_counts: FacetBucket[]
  country_counts: FacetBucket[]
  zone_counts: FacetBucket[]
  tag_counts: FacetBucket[]
}

export interface DeviceRow {
  kind: 'agent' | 'tunnel_client'
  id: string
  tenant_id?: string
  tenant_name?: string | null
  owner_user_id: string
  owner_email?: string | null
  owner_display_name?: string | null
  owner_username?: string | null
  name: string
  name_sync?: NameSync
  display_name?: string
  tags?: string[]
  machine_id: string
  os: string
  version: string
  status: string
  presence: DevicePresence
  is_online: boolean
  last_seen_at: string
  created_at: string
  overlay_ip?: string
  overlay_node_id?: string
  magic_dns_name?: string
  magic_dns_fqdn?: string
  /** FR-40 — the node's overlay (WireGuard) PUBLIC key + epoch, so an operator
   *  can SEE a rotation land. */
  overlay_public_key?: string
  overlay_key_epoch?: number
  /** FR-51 — enrolled as temporary: reaped after silence, removed outright on
   *  a clean stop; a later enrollment is a NEW device. Present only when true. */
  ephemeral?: boolean
  /** Present only for a device in this org through a live invitation: when it
   *  joined and when its access ends (RFC 3339) — the union of its live
   *  invitations. Omitted by older servers. */
  invite?: InviteWindow
  /** Observed public IP + FR-138 physical-uplink IP + GeoIP hierarchy and MMDB coordinates (FR-136 P6). */
  public_ip?: string | null
  physical_public_ip?: string | null
  physical_seen_at?: string | null
  default_route_vpn?: boolean
  country_code?: string | null
  country?: string | null
  region?: string | null
  city?: string | null
  lat?: number | null
  lon?: number | null
  accuracy_radius_km?: number | null
  geo_level?: GeoLevel | null
  /** Per-device logical network zone assignment (`null`/absent = Auto, string = Pinned) & server-resolved zone. */
  pinned_zone_id?: string | null
  effective_zone_id?: string | null
  effective_zone_name?: string | null
  zone_source?: ZoneSource | null
  /** FR-139 — marked as a GPU server and optional detected hardware inventory. */
  gpu_server?: boolean
  gpu_inventory?: import('@/api/gpu').GpuInventory | null
  /** Smart Mesh VPN node role (`entry` | `exit` | `both`), omitted when none. */
  vpn_role?: 'entry' | 'exit' | 'both' | string | null
  is_relay?: boolean
  is_outdated?: boolean
}

interface DeviceListResponse {
  items: DeviceRow[]
  total: number
  page: number
  per_page: number
  total_pages: number
  owners?: DeviceOwnerFacet[]
  facets?: DeviceListFacets | null
}

export interface DeviceFetchOpts {
  page?: number
  perPage?: number
  q?: string
  sort?: string
  dir?: 'asc' | 'desc'
  kind?: 'agent' | 'tunnel_client'
  ownerUserId?: string
  scope?: 'all' | 'tenant'
  presence?: DevicePresenceFilter
  access?: DeviceAccessFilter
  os?: DeviceOsFilter
  role?: DeviceRoleFilter
  versionState?: DeviceVersionStateFilter
  version?: string
  country?: string
  zone?: string
  tag?: string
}

export const useDeviceStore = defineStore('devices', () => {
  const items = ref<DeviceRow[]>([])
  const owners = ref<DeviceOwnerFacet[]>([])
  const facets = ref<DeviceListFacets | null>(null)
  const total = ref(0)
  const page = ref(1)
  const perPage = ref(25)
  const totalPages = ref(1)
  const loading = ref(false)
  const error = ref<string | null>(null)
  // Monotonic guard: a slow page-1 response must not clobber page-2 rows.
  let fetchSeq = 0

  async function fetchDevices(tenantId: string, opts: DeviceFetchOpts = {}) {
    loading.value = true
    error.value = null
    const seq = ++fetchSeq
    try {
      const params = new URLSearchParams()
      params.set('page', String(opts.page ?? page.value))
      params.set('per_page', String(opts.perPage ?? perPage.value))
      const q = opts.q?.trim()
      if (q) params.set('q', q)
      if (opts.sort) params.set('sort', opts.sort)
      if (opts.dir) params.set('dir', opts.dir)
      if (opts.kind) params.set('kind', opts.kind)
      const ownerUserId = opts.ownerUserId?.trim()
      if (ownerUserId) params.set('owner_user_id', ownerUserId)
      if (opts.scope) params.set('scope', opts.scope)
      if (opts.presence) params.set('presence', opts.presence)
      if (opts.access) params.set('access', opts.access)
      if (opts.os) params.set('os', opts.os)
      if (opts.role) params.set('role', opts.role)
      if (opts.versionState) params.set('version_state', opts.versionState)
      const version = opts.version?.trim()
      if (version) params.set('version', version)
      const country = opts.country?.trim()
      if (country) params.set('country', country)
      const zone = opts.zone?.trim()
      if (zone) params.set('zone', zone)
      const tag = opts.tag?.trim()
      if (tag) params.set('tag', tag)
      const data = await api.get<DeviceListResponse>(
        `/tenant/${tenantId}/device?${params.toString()}`,
      )
      if (seq !== fetchSeq) return // a newer fetch superseded this one
      items.value = data.items.map((incoming) => {
        const current = items.value.find((row) => row.id === incoming.id && row.kind === incoming.kind)
        return current ? mergeNameSync(current, incoming) : incoming
      })
      owners.value = Array.isArray(data.owners) ? data.owners : []
      facets.value = data.facets ?? null
      total.value = data.total
      page.value = data.page
      perPage.value = data.per_page
      totalPages.value = data.total_pages
    } catch (e) {
      if (seq === fetchSeq) error.value = (e as Error).message
      throw e
    } finally {
      if (seq === fetchSeq) loading.value = false
    }
  }

  /** Patch presence in place from the `device:presence` WS event (agents
   *  only — tunnel clients never appear in it). Unknown ids are ignored;
   *  the next fetch converges. */
  function applyPresence(updates?: Array<{ agent_id: string; presence?: DevicePresence }>) {
    if (!updates?.length) return
    for (const u of updates) {
      const row = items.value.find((r) => r.kind === 'agent' && r.id === u.agent_id)
      if (row && u.presence) {
        row.presence = u.presence
        row.is_online = u.presence === 'online'
      }
    }
  }

  /** Merge a fresh row (e.g. from an edit response) into the current page. */
  function patchRow(partial: Partial<DeviceRow> & { id: string }, unverifiedSave = false) {
    const row = items.value.find((r) => r.id === partial.id)
    if (row) {
      if (unverifiedSave) Object.assign(row, partial, { name_sync: undefined })
      else Object.assign(row, mergeNameSync(row, partial))
    }
  }

  return {
    items,
    owners,
    facets,
    total,
    page,
    perPage,
    totalPages,
    loading,
    error,
    fetchDevices,
    applyPresence,
    patchRow,
  }
})
