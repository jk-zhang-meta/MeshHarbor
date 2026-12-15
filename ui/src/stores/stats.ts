// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { defineStore } from 'pinia'
import { ref, watch } from 'vue'
import { api } from '@/api/client'
import { useTenantStore } from './tenant'

// Wire shapes mirror crates/api/src/routes/stats.rs. Every series point
// carries `t` (unix SECONDS) plus plain numbers — the server never leaks
// BSON dates/ObjectIds into these payloads.
export interface SeriesPoint {
  t: number
  [k: string]: number | null | undefined
}

export interface TenantOverview {
  enabled: boolean
  machines?: { online: number; total: number }
  spark_machines?: SeriesPoint[]
}

export interface SeriesPayload {
  enabled: boolean
  range?: string
  series?: SeriesPoint[]
  /** machines endpoint: per-agent totals over the window */
  agents?: Array<{
    agent_id: string
    online_minutes?: number
    cpu_pct?: number | null
    peer_rtt_ms?: number | null
  }>
  /** machines endpoint: per-agent presence intervals for the uptime strip */
  uptime?: Array<{
    agent_id: string
    name?: string
    /** FR-116 D4 — the admin's friendly name; null when the device has none. */
    display_name?: string | null
    intervals: Array<{ from: number; to: number; presence: string }>
  }>
  /** machines endpoint: overlay + tunnel BYTES moved per bucket (wave 3).
   *  Empty until the fleet ships the reporting agent — an empty series is
   *  "no data", which a zero line would misrepresent as "no traffic". */
  volume?: SeriesPoint[]
}

export interface RelayCurrent {
  enabled: boolean
  regions_enabled?: boolean
  regions?: Array<{
    id: string
    enabled: boolean
    monitored: boolean
    /** stats endpoints behind the region (>1 = aggregated multi-worker) */
    workers?: number
    busy: boolean
  }>
  latest?: Array<SeriesPoint & { region?: string; healthy?: boolean }>
  agent_rtt?: Array<{ region: string; rtt_avg_ms: number; agents: number }>
}

/**
 * FR-20 P5 - per-org metered cost.
 *
 * `null` is meaningful everywhere in this payload and must survive to the
 * screen: a `cost` of null is *not priced*, a meter with `monitored: false`
 * is *not measured*, and a null `relayed_fraction` means *nobody reported*.
 * Rendering any of them as 0 states something the server did not measure -
 * and 0 cost additionally implies 100% margin, which is the number an
 * operator would actually act on.
 */
export interface CostMeter {
  total: number | null
  cost: number | null
  monitored?: boolean
  why?: string
}

export interface CostOrg {
  tenant_id: string
  name?: string
  slug?: string
  seats: number
  meters: Record<string, CostMeter>
  cost: number | null
}

export interface CostPayload {
  enabled: boolean
  range?: string
  window_secs?: number
  currency?: string | null
  priced?: boolean
  unit_costs?: Record<string, number | null>
  meters?: Record<string, CostMeter>
  orgs?: CostOrg[]
  /** carrier mix by CONNECTION, agent-reported - an alarm, never a bill */
  carrier_mix?: {
    direct: number
    relay: number
    derp: number
    relayed_fraction: number | null
    basis?: string
    window?: string
  } | null
}

export interface OrgsPayload {
  enabled: boolean
  tenants?: Array<{ id: string; name: string; slug?: string }>
  machines?: Array<{ tenant_id: string; total: number; online: number }>
  /** membership counts — activity signal for hiding test orgs */
  members?: Array<{ tenant_id: string; members: number }>
}

export interface MeshPayload {
  enabled: boolean
  center?: { id: string; name: string; country_code?: string | null }
  /** overlay nodes — edges are keyed by these ids */
  nodes?: Array<{
    id: string
    agent_id_hex?: string
    name?: string
    overlay_ip?: string
    relay_home?: string | null
    status?: string
    last_seen_at?: string | null
  }>
  /** agent rows carry presence + version, joined by hex id */
  agents?: Array<{
    id: string
    name?: string
    /** FR-11: admin-set display label (mesh chart prefers it). */
    display_name?: string
    last_presence?: string
    agent_version?: string
    relay_home?: string | null
    os?: string
    /** Optional FR-134 path-to-centre field when reported by newer servers. */
    management_path?: {
      mode: string
      gateway_name?: string | null
      entries?: string[]
    } | null
  }>
  edges?: Array<{
    kind: string
    from: string
    to: string
    carrier: string
    rtt_ms?: number | null
    stalled?: boolean
    reports?: number
    /** Wave 4 — each end's own view of the pair. `node` is the reporter;
     *  `carrier`/`relay` is how it reaches the other end, so a pair that
     *  is direct one way and relayed the other arrives as two entries. */
    ends?: Array<{
      node: string
      carrier: string
      /** CLI-style qualifier: `turn/udp` / `derp/tcp`; null pre-wave-4. */
      relay?: string | null
      rtt_ms?: number | null
      stalled?: boolean
    }>
  }>
}

export interface UsersPayload {
  enabled: boolean
  range?: string
  /** false = no GeoIP database configured ⇒ countries read "unknown" */
  geoip?: boolean
  /** The loaded database's own type (`DBIP-Country-Lite`, …), null with none.
   *  Picks the credit its licence asks for (`utils/geoipCredit.ts`, #1896). */
  geoip_database?: string | null
  series?: SeriesPoint[]
  browsers?: Array<{ key: string; sessions: number }>
  platforms?: Array<{ key: string; sessions: number }>
  countries?: Array<{ key: string; sessions: number }>
  orgs?: Array<{
    tenant_id: string
    sessions: number
    users: number
    connected_minutes: number
  }>
  pages?: Array<{ path: string; views: number; users: number }>
  durations?: Array<{ bucket: string; sessions: number }>
}

// ── Wave 3 — per-user usage. Mirrors crates/api/src/routes/usage.rs. ──

/** One activity class's totals. `bytes_known: false` means the bytes were
 *  never measured — render an em dash, NOT a zero. */
export interface UsageClass {
  minutes: number
  bytes: number
  sessions: number
  devices: number
  bytes_known: boolean
}

export interface UsageUserRow {
  user_id: string
  name: string
  rc: UsageClass
  tunnel: UsageClass
  total_minutes: number
  /** Platform scope only — which orgs this user was active in. */
  orgs?: Array<{ tenant_id: string; name: string }>
}

export interface UsagePayload {
  enabled: boolean
  range?: string
  /** False when the range outruns the 90-day remote_audit TTL, so the UI
   *  can say watcher history is incomplete rather than implying none. */
  watchers_complete?: boolean
  users?: UsageUserRow[]
}

export interface UsageViewingWindow {
  session_id: string
  agent_id: string
  agent_name?: string
  /** FR-116 D4 — the admin's friendly name; null when the device has none. */
  agent_display_name?: string | null
  tenant_id: string
  tenant_name?: string
  started_at: number
  ended_at?: number | null
  seconds: number
  role: 'controller' | 'watcher'
  bytes?: number
  bytes_known?: boolean
}

export interface UsageDetailPayload {
  enabled: boolean
  range?: string
  watchers_complete?: boolean
  user?: { user_id: string; name: string }
  totals?: {
    rc_minutes: number
    rc_bytes: number
    tunnel_minutes: number
    tunnel_bytes: number
  }
  /** The headline: every window this user spent looking at a screen. */
  viewing?: UsageViewingWindow[]
  tunnels?: Array<{
    session_id?: string
    agent_id?: string
    agent_name?: string
    agent_display_name?: string | null
    tenant_id?: string
    tenant_name?: string
    started_at: number
    ended_at: number
    seconds: number
    events: number
    bytes?: number
    /** Per SESSION: flows that closed before wave 3 carry no count. */
    bytes_known: boolean
  }>
  truncated?: boolean
}

export const useStatsStore = defineStore('stats', () => {
  // Cached snapshots the dashboard panels poll into. Query-tab payloads
  // are returned to the caller (view-local state) — they're range-keyed
  // and short-lived, caching them here would just go stale.
  const overview = ref<TenantOverview | null>(null)
  const overviewTenantId = ref<string | null>(null)
  const relayCurrent = ref<RelayCurrent | null>(null)
  const mesh = ref<MeshPayload | null>(null)
  const meshTenantId = ref<string | null>(null)
  const error = ref<string | null>(null)

  const tenantStore = useTenantStore()

  // P1-25: Independent per-resource request generations + tenant ownership so
  // switching Tenant A -> B never lets delayed Tenant A stats (resolve or reject)
  // overwrite or clear Tenant B's cached dashboard/globe statistics.
  let overviewSeq = 0
  let overviewRequestedTenantId: string | null = null
  let meshSeq = 0
  let meshRequestedTenantId: string | null = null
  let relayCurrentSeq = 0

  watch(
    () => tenantStore.current?.id ?? null,
    (nextTid) => {
      if (overviewTenantId.value !== null && overviewTenantId.value !== nextTid) {
        overview.value = null
        overviewTenantId.value = null
      }
      if (overviewRequestedTenantId !== null && overviewRequestedTenantId !== nextTid) {
        overviewSeq += 1
        overviewRequestedTenantId = null
      }
      if (meshTenantId.value !== null && meshTenantId.value !== nextTid) {
        mesh.value = null
        meshTenantId.value = null
      }
      if (meshRequestedTenantId !== null && meshRequestedTenantId !== nextTid) {
        meshSeq += 1
        meshRequestedTenantId = null
      }
    },
    { flush: 'sync' },
  )

  async function fetchOverview(
    tenantId: string,
    opts?: { signal?: AbortSignal },
  ): Promise<TenantOverview | null> {
    const currentTidAtStart = tenantStore.current?.id ?? null
    if (currentTidAtStart !== null && currentTidAtStart !== tenantId) {
      return null
    }
    const seq = ++overviewSeq
    overviewRequestedTenantId = tenantId
    if (overviewTenantId.value !== null && overviewTenantId.value !== tenantId) {
      overview.value = null
      overviewTenantId.value = null
    }
    const isStale = () => {
      if (seq !== overviewSeq || overviewRequestedTenantId !== tenantId) return true
      const currentTid = tenantStore.current?.id ?? null
      return currentTid !== null && currentTid !== tenantId
    }
    try {
      const path = `/tenant/${tenantId}/stats/overview`
      const data = opts?.signal
        ? await api.get<TenantOverview>(path, { signal: opts.signal })
        : await api.get<TenantOverview>(path)
      if (isStale()) return null
      overview.value = data
      overviewTenantId.value = tenantId
      error.value = null
      return overview.value
    } catch (e) {
      if (isStale()) return null
      // 404 = not a member / stats hidden — treat as "no panel", never throw
      // into the dashboard.
      error.value = e instanceof Error ? e.message : 'overview failed'
      overview.value = null
      overviewTenantId.value = null
      return null
    }
  }

  async function fetchMachines(tenantId: string, range: string): Promise<SeriesPayload> {
    return api.get<SeriesPayload>(`/tenant/${tenantId}/stats/machines?range=${range}`)
  }
  async function fetchTunnels(tenantId: string, range: string): Promise<SeriesPayload> {
    return api.get<SeriesPayload>(`/tenant/${tenantId}/stats/tunnels?range=${range}`)
  }

  /** Overlay topology for the dashboard mesh graph (member-visible). */
  async function fetchMesh(
    tenantId: string,
    opts?: { signal?: AbortSignal },
  ): Promise<MeshPayload | null> {
    const currentTidAtStart = tenantStore.current?.id ?? null
    if (currentTidAtStart !== null && currentTidAtStart !== tenantId) {
      return null
    }
    const seq = ++meshSeq
    meshRequestedTenantId = tenantId
    if (meshTenantId.value !== null && meshTenantId.value !== tenantId) {
      mesh.value = null
      meshTenantId.value = null
    }
    const isStale = () => {
      if (seq !== meshSeq || meshRequestedTenantId !== tenantId) return true
      const currentTid = tenantStore.current?.id ?? null
      return currentTid !== null && currentTid !== tenantId
    }
    try {
      const path = `/tenant/${tenantId}/stats/mesh`
      const data = opts?.signal
        ? await api.get<MeshPayload>(path, { signal: opts.signal })
        : await api.get<MeshPayload>(path)
      if (isStale()) return null
      mesh.value = data
      meshTenantId.value = tenantId
      error.value = null
      return mesh.value
    } catch (e) {
      if (isStale()) return null
      // 404 = not a member / stats off — the panel just doesn't render.
      error.value = e instanceof Error ? e.message : 'mesh failed'
      mesh.value = null
      meshTenantId.value = null
      return null
    }
  }

  // ── platform admin ────────────────────────────────────────────────────
  async function fetchRelayCurrent(opts?: { signal?: AbortSignal }): Promise<RelayCurrent | null> {
    const seq = ++relayCurrentSeq
    try {
      const path = '/admin/stats/relay/current'
      const data = opts?.signal
        ? await api.get<RelayCurrent>(path, { signal: opts.signal })
        : await api.get<RelayCurrent>(path)
      if (seq !== relayCurrentSeq) return null
      relayCurrent.value = data
      error.value = null
      return relayCurrent.value
    } catch (e) {
      if (seq !== relayCurrentSeq) return null
      error.value = e instanceof Error ? e.message : 'relay current failed'
      relayCurrent.value = null
      return null
    }
  }
  async function fetchRelayHistory(region: string, range: string): Promise<SeriesPayload> {
    return api.get<SeriesPayload>(
      `/admin/stats/relay/history?region=${encodeURIComponent(region)}&range=${range}`,
    )
  }
  async function fetchOrgs(): Promise<OrgsPayload> {
    return api.get<OrgsPayload>('/admin/stats/orgs')
  }
  async function fetchCost(range: string): Promise<CostPayload> {
    return api.get<CostPayload>(`/admin/stats/cost?range=${range}`)
  }
  async function fetchUsers(range: string): Promise<UsersPayload> {
    return api.get<UsersPayload>(`/admin/stats/users?range=${range}`)
  }
  async function fetchAdminMachines(tenantId: string, range: string): Promise<SeriesPayload> {
    return api.get<SeriesPayload>(`/admin/stats/machines?tenant_id=${tenantId}&range=${range}`)
  }

  // ── Wave 3 — per-user usage ──────────────────────────────────────────
  async function fetchTenantUsage(tenantId: string, range: string): Promise<UsagePayload> {
    return api.get<UsagePayload>(`/tenant/${tenantId}/stats/usage?range=${range}`)
  }
  async function fetchTenantUsageDetail(
    tenantId: string,
    userId: string,
    range: string,
  ): Promise<UsageDetailPayload> {
    return api.get<UsageDetailPayload>(
      `/tenant/${tenantId}/stats/usage/${userId}?range=${range}`,
    )
  }
  async function fetchAdminUsage(range: string, tenantId?: string): Promise<UsagePayload> {
    const t = tenantId ? `tenant_id=${tenantId}&` : ''
    return api.get<UsagePayload>(`/admin/stats/usage?${t}range=${range}`)
  }
  async function fetchAdminUsageDetail(
    userId: string,
    range: string,
    tenantId?: string,
  ): Promise<UsageDetailPayload> {
    const t = tenantId ? `tenant_id=${tenantId}&` : ''
    return api.get<UsageDetailPayload>(`/admin/stats/usage/${userId}?${t}range=${range}`)
  }

  return {
    overview,
    overviewTenantId,
    relayCurrent,
    mesh,
    meshTenantId,
    error,
    fetchOverview,
    fetchMachines,
    fetchTunnels,
    fetchMesh,
    fetchRelayCurrent,
    fetchRelayHistory,
    fetchOrgs,
    fetchCost,
    fetchUsers,
    fetchAdminMachines,
    fetchTenantUsage,
    fetchTenantUsageDetail,
    fetchAdminUsage,
    fetchAdminUsageDetail,
  }
})
