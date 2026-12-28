// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { computed, ref } from 'vue'
import { currentBuildTarget, isTauriRuntime } from '@/platform'
import { resetKeepAliveViews } from '@/composables/useKeepAliveState'

export interface DesktopStatusReport {
  enrolled?: boolean
  personal_enrolled?: boolean
  has_invitations?: boolean
  is_guest?: boolean
  agent_id?: string | null
  tenant_id?: string | null
  server_url?: string | null
  device_name?: string | null
  agent_version?: string
  service_running?: boolean
  service_kind?: string
  attention?: string | null
}

export interface DesktopAccountState {
  revision?: number
  auth_epoch?: number
  phase?: string
  signed_in?: boolean
  mode?: string
  connection_state?: string
  email?: string | null
  server_url?: string | null
  account?: { email?: string | null; username?: string | null; display_name?: string | null } | null
  pending_user_code?: string | null
  pending_verification_url?: string | null
  active_profile_id?: string | null
}

export interface DesktopDeviceItem {
  id: string
  name: string
  display_name?: string | null
  os?: string
  version?: string
  agent_version?: string
  status?: string
  presence?: string
  is_online?: boolean
  reachable?: boolean
  is_self?: boolean
  is_relay?: boolean
  is_outdated?: boolean
  vpn_role?: string | null
  last_seen_at?: string | null
  overlay_ip?: string | null
  overlay_node_id?: string | null
  magic_dns_name?: string | null
  public_ip?: string | null
  physical_public_ip?: string | null
  country_code?: string | null
  country?: string | null
  region?: string | null
  city?: string | null
  lat?: number | null
  lon?: number | null
  accuracy_radius_km?: number | null
  geo_level?: 'coords' | 'city' | 'region' | 'country' | 'unknown' | null
  effective_zone_id?: string | null
  effective_zone_name?: string | null
  relay_home?: string | null
  tags?: string[]
  has_gpu?: boolean
  gpu_server?: boolean
  gpu_count?: number
  role?: string
  is_guest?: boolean
  tenant_id?: string | null
}

export interface DesktopMeshEdgeEnd {
  node: string
  carrier: string
  relay?: string | null
  rtt_ms?: number | null
  stalled?: boolean
}

export interface DesktopMeshView {
  org?: string
  enabled?: boolean
  center?: { id: string; name: string } | null
  nodes: Array<{
    id: string
    label?: string
    name?: string
    overlay_ip?: string
    agent_id_hex?: string | null
    relay_home?: string | null
    status?: string
  }>
  agents: Array<{
    id: string
    name?: string
    display_name?: string | null
    last_presence?: string
    agent_version?: string
    relay_home?: string | null
    os?: string
  }>
  edges: Array<{
    kind?: string
    from: string
    to: string
    carrier: string
    rtt_ms?: number | null
    stalled?: boolean
    reports?: number
    ends?: DesktopMeshEdgeEnd[]
  }>
  self_node_id?: string | null
  overlay?: string
  acl_mode?: string
}

export interface DesktopEncoderCaps {
  available?: boolean
  codecs?: string[]
  hardware?: string[]
  summary?: string | null
  [key: string]: unknown
}

export interface DesktopDeviceView {
  available?: boolean
  status?: {
    connected?: boolean
    overlay_ip?: string | null
    node_id?: string | null
  } | null
  peers?: Array<{
    node_id?: string
    agent_id?: string | null
    name?: string
    overlay_ip?: string | null
    online?: boolean
    connection?: string | null
    stalled?: boolean
    upgrading?: boolean
    relay_kind?: string | null
    rtt_ms?: number | null
  }>
}

interface TauriCore {
  invoke: <T = unknown>(cmd: string, args?: Record<string, unknown>) => Promise<T>
}

export function isDesktopApp(): boolean {
  return currentBuildTarget() === 'desktop' || isTauriRuntime()
}

export async function invokeDesktop<T = unknown>(
  cmd: string,
  args: Record<string, unknown> = {},
): Promise<T> {
  const g = (globalThis as unknown as { __TAURI__?: { core?: TauriCore } }).__TAURI__
  if (!g?.core?.invoke) {
    throw new Error(`Desktop IPC unavailable (${cmd})`)
  }
  return g.core.invoke<T>(cmd, args)
}

const status = ref<DesktopStatusReport | null>(null)
const accountState = ref<DesktopAccountState | null>(null)
const deviceView = ref<DesktopDeviceView | null>(null)
const devices = ref<DesktopDeviceItem[]>([])
const mesh = ref<DesktopMeshView | null>(null)
const encoderCaps = ref<DesktopEncoderCaps | null>(null)
const loadingStatus = ref(false)
const loadingDevices = ref(false)
const loadingMesh = ref(false)
const contextEpoch = ref(0)

let observedAuthEpoch: number | null = null
let statusSeq = 0
let deviceViewSeq = 0
let devicesSeq = 0
let meshSeq = 0
let statusInFlight: { promise: Promise<void>; epoch: number } | null = null
let deviceViewInFlight: { promise: Promise<DesktopDeviceView | null>; epoch: number } | null = null
let devicesInFlight: { promise: Promise<DesktopDeviceItem[]>; epoch: number } | null = null
let meshInFlight: { promise: Promise<DesktopMeshView | null>; epoch: number } | null = null
let lastStatusAt = -Infinity
let lastDevicesAt = -Infinity
let lastMeshAt = -Infinity
let lastDeviceViewAt = -Infinity
let hasLoadedDevices = false
let initialized = false
let listenersInstalled = false

const DESKTOP_SWR_FRESH_MS = 3_000

function monotonicNow(): number {
  return typeof performance !== 'undefined' && typeof performance.now === 'function'
    ? performance.now()
    : Date.now()
}

/**
 * Deterministically purge all cached account/device/peer state and fence every
 * in-flight async IPC request across sign-out or profile/account switches.
 */
export function clearDesktopAccountCaches(nextAuthEpoch?: number | null): void {
  contextEpoch.value += 1
  statusSeq += 1
  deviceViewSeq += 1
  devicesSeq += 1
  meshSeq += 1
  statusInFlight = null
  deviceViewInFlight = null
  devicesInFlight = null
  meshInFlight = null
  lastStatusAt = -Infinity
  lastDevicesAt = -Infinity
  lastMeshAt = -Infinity
  lastDeviceViewAt = -Infinity
  hasLoadedDevices = false
  resetKeepAliveViews()
  if (typeof nextAuthEpoch === 'number' && Number.isFinite(nextAuthEpoch) && nextAuthEpoch > 0) {
    const clean = Math.trunc(nextAuthEpoch)
    observedAuthEpoch = observedAuthEpoch === null ? clean : Math.max(observedAuthEpoch, clean)
  }
  status.value = null
  accountState.value = null
  deviceView.value = null
  devices.value = []
  mesh.value = null
  loadingStatus.value = false
  loadingDevices.value = false
  loadingMesh.value = false
}

function ensureAccountResetListeners(): void {
  if (listenersInstalled || typeof window === 'undefined') return
  listenersInstalled = true
  const onCleared = (ev: Event) => {
    const detail = (ev as CustomEvent<{ epoch?: unknown }> | null)?.detail
    const nextEpoch =
      typeof detail?.epoch === 'number' && Number.isFinite(detail.epoch) && detail.epoch > 0
        ? Math.trunc(detail.epoch)
        : null
    clearDesktopAccountCaches(nextEpoch)
    if (initialized && isTauriRuntime()) {
      void refreshDesktopStatus().then(() => Promise.all([refreshDesktopDevices(), refreshDesktopMesh()]))
    }
  }
  window.addEventListener('mh:account-cleared', onCleared)
  window.addEventListener('mh:session-ended', onCleared)
}

function normalizeDevices(raw: unknown): DesktopDeviceItem[] {
  if (!raw || typeof raw !== 'object') return []
  const rec = raw as Record<string, unknown>
  const list = Array.isArray(rec.items)
    ? rec.items
    : Array.isArray(rec.devices)
      ? rec.devices
      : Array.isArray(raw)
        ? raw
        : []
  const out: DesktopDeviceItem[] = []
  for (const entry of list) {
    if (!entry || typeof entry !== 'object') continue
    const d = entry as Record<string, unknown>
    const id = String(d.id ?? d.agent_id ?? '').trim()
    if (!id) continue
    const name = String(d.display_name || d.name || id)
    const presence = String(d.presence ?? d.status ?? '').toLowerCase()
    const rawGeoLevel = typeof d.geo_level === 'string' ? d.geo_level : null
    const geoLevel =
      rawGeoLevel === 'coords' ||
      rawGeoLevel === 'city' ||
      rawGeoLevel === 'region' ||
      rawGeoLevel === 'country' ||
      rawGeoLevel === 'unknown'
        ? rawGeoLevel
        : null
    out.push({
      id,
      name: String(d.name ?? name),
      display_name: typeof d.display_name === 'string' ? d.display_name : null,
      os: typeof d.os === 'string' ? d.os : undefined,
      version:
        typeof d.version === 'string'
          ? d.version
          : typeof d.agent_version === 'string'
            ? d.agent_version
            : undefined,
      status: typeof d.status === 'string' ? d.status : presence || undefined,
      presence: presence || undefined,
      is_online: typeof d.is_online === 'boolean' ? d.is_online : presence === 'online',
      reachable: typeof d.reachable === 'boolean' ? d.reachable : undefined,
      is_self: Boolean(d.is_self),
      is_relay: Boolean(d.is_relay),
      is_outdated: Boolean(d.is_outdated),
      vpn_role: typeof d.vpn_role === 'string' ? d.vpn_role : null,
      last_seen_at: typeof d.last_seen_at === 'string' ? d.last_seen_at : null,
      overlay_ip: typeof d.overlay_ip === 'string' ? d.overlay_ip : null,
      overlay_node_id: typeof d.overlay_node_id === 'string' ? d.overlay_node_id : null,
      magic_dns_name: typeof d.magic_dns_name === 'string' ? d.magic_dns_name : null,
      public_ip: typeof d.public_ip === 'string' ? d.public_ip : null,
      physical_public_ip: typeof d.physical_public_ip === 'string' ? d.physical_public_ip : null,
      country_code: typeof d.country_code === 'string' ? d.country_code : null,
      country: typeof d.country === 'string' ? d.country : null,
      region: typeof d.region === 'string' ? d.region : null,
      city: typeof d.city === 'string' ? d.city : null,
      lat: typeof d.lat === 'number' && Number.isFinite(d.lat) ? d.lat : null,
      lon: typeof d.lon === 'number' && Number.isFinite(d.lon) ? d.lon : null,
      accuracy_radius_km:
        typeof d.accuracy_radius_km === 'number' && Number.isFinite(d.accuracy_radius_km)
          ? d.accuracy_radius_km
          : null,
      geo_level: geoLevel,
      effective_zone_id: typeof d.effective_zone_id === 'string' ? d.effective_zone_id : null,
      effective_zone_name: typeof d.effective_zone_name === 'string' ? d.effective_zone_name : null,
      relay_home: typeof d.relay_home === 'string' ? d.relay_home : null,
      tags: Array.isArray(d.tags) ? d.tags.map(String) : [],
      has_gpu: Boolean(d.has_gpu || d.gpu_server),
      gpu_count: typeof d.gpu_count === 'number' ? d.gpu_count : undefined,
      role: typeof d.role === 'string' ? d.role : undefined,
      is_guest: Boolean(d.is_guest),
      tenant_id: typeof d.tenant_id === 'string' ? d.tenant_id : null,
    })
  }
  return out
}

export async function refreshDesktopStatus(opts?: { force?: boolean }): Promise<void> {
  if (!isTauriRuntime()) return
  ensureAccountResetListeners()
  const startEpoch = contextEpoch.value
  if (!opts?.force) {
    if (statusInFlight && statusInFlight.epoch === startEpoch) return statusInFlight.promise
    if (status.value && monotonicNow() - lastStatusAt < DESKTOP_SWR_FRESH_MS) return
  }
  const reqSeq = ++statusSeq
  loadingStatus.value = true
  const run = (async () => {
    try {
      const [st, acct] = await Promise.allSettled([
        invokeDesktop<DesktopStatusReport>('cmd_status'),
        invokeDesktop<DesktopAccountState>('cmd_account_state'),
        refreshDesktopDeviceView({ force: opts?.force }),
      ])
      if (contextEpoch.value !== startEpoch || reqSeq !== statusSeq) return

      if (acct.status === 'fulfilled' && acct.value) {
        const incoming =
          typeof acct.value.auth_epoch === 'number' && Number.isFinite(acct.value.auth_epoch)
            ? Math.trunc(acct.value.auth_epoch)
            : null
        if (incoming !== null && observedAuthEpoch !== null && incoming < observedAuthEpoch) {
          return
        }
        if (incoming !== null && observedAuthEpoch !== null && incoming > observedAuthEpoch) {
          // Account epoch advanced while main window was live (e.g. tray profile switch).
          // Discard concurrent `st`/`view` from the prior epoch and refetch under the new fence.
          clearDesktopAccountCaches(incoming)
          accountState.value = acct.value
          void refreshDesktopStatus({ force: true }).then(() => refreshDesktopDevices({ force: true }))
          return
        }
        if (incoming !== null) {
          observedAuthEpoch = incoming
        }
        accountState.value = acct.value
      } else if (acct.status === 'rejected') {
        accountState.value = null
      }
      if (st.status === 'fulfilled' && st.value) status.value = st.value
      else if (st.status === 'rejected') status.value = null
      lastStatusAt = monotonicNow()
    } finally {
      if (contextEpoch.value === startEpoch && reqSeq === statusSeq) {
        loadingStatus.value = false
      }
    }
  })()
  statusInFlight = { promise: run, epoch: startEpoch }
  try {
    await run
  } finally {
    if (statusInFlight?.promise === run) statusInFlight = null
  }
}

/**
 * Lightweight local-only refresh of `cmd_device_view` (daemon peer RTT & carrier).
 * Safe to call on a short live-telemetry interval without touching the cloud API.
 */
export async function refreshDesktopDeviceView(opts?: { force?: boolean }): Promise<DesktopDeviceView | null> {
  if (!isTauriRuntime()) return null
  ensureAccountResetListeners()
  const startEpoch = contextEpoch.value
  if (!opts?.force) {
    if (deviceViewInFlight && deviceViewInFlight.epoch === startEpoch) {
      return deviceViewInFlight.promise
    }
    if (deviceView.value && monotonicNow() - lastDeviceViewAt < DESKTOP_SWR_FRESH_MS) {
      return deviceView.value
    }
  }
  const reqSeq = ++deviceViewSeq
  const run = (async (): Promise<DesktopDeviceView | null> => {
    try {
      const view = await invokeDesktop<DesktopDeviceView>('cmd_device_view')
      if (contextEpoch.value !== startEpoch || reqSeq !== deviceViewSeq) return null
      if (view) {
        deviceView.value = view
        lastDeviceViewAt = monotonicNow()
      }
      return deviceView.value
    } catch {
      return deviceView.value
    }
  })()
  deviceViewInFlight = { promise: run, epoch: startEpoch }
  try {
    return await run
  } finally {
    if (deviceViewInFlight?.promise === run) deviceViewInFlight = null
  }
}

export async function refreshDesktopDevices(opts?: { force?: boolean }): Promise<DesktopDeviceItem[]> {
  if (!isTauriRuntime()) return []
  ensureAccountResetListeners()
  const startEpoch = contextEpoch.value
  if (!opts?.force) {
    if (devicesInFlight && devicesInFlight.epoch === startEpoch) return devicesInFlight.promise
    if (hasLoadedDevices && monotonicNow() - lastDevicesAt < DESKTOP_SWR_FRESH_MS) {
      return devices.value
    }
  }
  const reqSeq = ++devicesSeq
  loadingDevices.value = true
  const run = (async (): Promise<DesktopDeviceItem[]> => {
    try {
      let list: DesktopDeviceItem[] = []
      try {
        const page = await invokeDesktop<unknown>('cmd_devices', { page: 1, perPage: 100 })
        if (contextEpoch.value !== startEpoch || reqSeq !== devicesSeq) return []
        list = normalizeDevices(page)
      } catch {
        if (contextEpoch.value !== startEpoch || reqSeq !== devicesSeq) return []
      }
      if (list.length === 0) {
        try {
          const owned = await invokeDesktop<unknown>('cmd_owned_account_devices')
          if (contextEpoch.value !== startEpoch || reqSeq !== devicesSeq) return []
          list = normalizeDevices(owned)
        } catch {
          if (contextEpoch.value !== startEpoch || reqSeq !== devicesSeq) return []
        }
      }
      if (list.length === 0 && deviceView.value?.peers?.length) {
        const prevById = new Map(devices.value.map((d) => [d.id, d]))
        const prevByNode = new Map(
          devices.value
            .filter((d) => Boolean(d.overlay_node_id))
            .map((d) => [d.overlay_node_id!, d]),
        )
        const prevByIp = new Map(
          devices.value
            .filter((d) => Boolean(d.overlay_ip))
            .map((d) => [d.overlay_ip!, d]),
        )
        list = deviceView.value.peers
          .filter((p) => p.node_id || p.name)
          .map((p, idx) => {
            const cached =
              (p.agent_id ? prevById.get(p.agent_id) : undefined) ??
              (p.node_id ? prevByNode.get(p.node_id) ?? prevById.get(p.node_id) : undefined) ??
              (p.overlay_ip ? prevByIp.get(p.overlay_ip) : undefined)
            const online = Boolean(p.online)
            if (cached) {
              return {
                ...cached,
                is_online: online,
                presence: online ? 'online' : 'offline',
                overlay_ip: p.overlay_ip ?? cached.overlay_ip ?? null,
                overlay_node_id: p.node_id ?? cached.overlay_node_id ?? null,
              }
            }
            return {
              id: p.agent_id || p.node_id || `peer-${idx}`,
              name: p.name || p.overlay_ip || `Peer ${idx + 1}`,
              is_online: online,
              presence: online ? 'online' : 'offline',
              overlay_ip: p.overlay_ip ?? null,
              overlay_node_id: p.node_id ?? null,
            }
          })
      }
      if (contextEpoch.value !== startEpoch || reqSeq !== devicesSeq) return []
      devices.value = list
      hasLoadedDevices = true
      lastDevicesAt = monotonicNow()
      return list
    } finally {
      if (contextEpoch.value === startEpoch && reqSeq === devicesSeq) {
        loadingDevices.value = false
      }
    }
  })()
  devicesInFlight = { promise: run, epoch: startEpoch }
  try {
    return await run
  } finally {
    if (devicesInFlight?.promise === run) devicesInFlight = null
  }
}

export async function refreshDesktopMesh(opts?: { force?: boolean }): Promise<DesktopMeshView | null> {
  if (!isTauriRuntime()) return null
  ensureAccountResetListeners()
  const startEpoch = contextEpoch.value
  if (!opts?.force) {
    if (meshInFlight && meshInFlight.epoch === startEpoch) return meshInFlight.promise
    if (mesh.value && monotonicNow() - lastMeshAt < DESKTOP_SWR_FRESH_MS) return mesh.value
  }
  const reqSeq = ++meshSeq
  loadingMesh.value = true
  const run = (async (): Promise<DesktopMeshView | null> => {
    try {
      const res = await invokeDesktop<DesktopMeshView>('cmd_mesh')
      if (contextEpoch.value !== startEpoch || reqSeq !== meshSeq) return null
      mesh.value = res ?? null
      lastMeshAt = monotonicNow()
      return mesh.value
    } catch {
      if (contextEpoch.value !== startEpoch || reqSeq !== meshSeq) return null
      return mesh.value
    } finally {
      if (contextEpoch.value === startEpoch && reqSeq === meshSeq) {
        loadingMesh.value = false
      }
    }
  })()
  meshInFlight = { promise: run, epoch: startEpoch }
  try {
    return await run
  } finally {
    if (meshInFlight?.promise === run) meshInFlight = null
  }
}

export async function refreshDesktopEncoderCaps(): Promise<DesktopEncoderCaps | null> {
  if (!isTauriRuntime()) return null
  try {
    const res = await invokeDesktop<DesktopEncoderCaps>('cmd_encoder_caps')
    encoderCaps.value = res ?? null
    return encoderCaps.value
  } catch {
    return encoderCaps.value
  }
}

export function useDesktopContext() {
  if (isTauriRuntime()) {
    ensureAccountResetListeners()
    if (!initialized) {
      initialized = true
      void refreshDesktopStatus().then(() => Promise.all([refreshDesktopDevices(), refreshDesktopMesh()]))
      void refreshDesktopEncoderCaps()
    }
  }

  const deviceName = computed(() => status.value?.device_name || 'MeshHarbor')
  const accountEmail = computed(
    () => accountState.value?.account?.email || accountState.value?.email || null,
  )
  const isSignedIn = computed(() => {
    const mode = String(accountState.value?.mode || '').toLowerCase()
    return Boolean(
      accountState.value?.signed_in ||
        mode === 'signedin' ||
        mode === 'signed_in' ||
        status.value?.personal_enrolled,
    )
  })
  const desktopTenantId = computed(() => status.value?.tenant_id || '')

  return {
    status,
    accountState,
    deviceView,
    devices,
    mesh,
    encoderCaps,
    contextEpoch,
    loadingStatus,
    loadingDevices,
    loadingMesh,
    deviceName,
    accountEmail,
    isSignedIn,
    desktopTenantId,
    refreshDesktopStatus,
    refreshDesktopDeviceView,
    refreshDesktopDevices,
    refreshDesktopMesh,
    refreshDesktopEncoderCaps,
    clearDesktopAccountCaches,
  }
}
