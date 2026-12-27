// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { computed, ref } from 'vue'
import { currentBuildTarget, isTauriRuntime } from '@/platform'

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
  overlay_ip?: string | null
  magic_dns_name?: string | null
  tags?: string[]
  has_gpu?: boolean
  gpu_server?: boolean
  gpu_count?: number
  role?: string
  is_guest?: boolean
  tenant_id?: string | null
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
    name?: string
    overlay_ip?: string | null
    online?: boolean
    connection?: string | null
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
const loadingStatus = ref(false)
const loadingDevices = ref(false)
const contextEpoch = ref(0)

let observedAuthEpoch: number | null = null
let statusSeq = 0
let devicesSeq = 0
let initialized = false
let listenersInstalled = false

/**
 * Deterministically purge all cached account/device/peer state and fence every
 * in-flight async IPC request across sign-out or profile/account switches.
 */
export function clearDesktopAccountCaches(nextAuthEpoch?: number | null): void {
  contextEpoch.value += 1
  statusSeq += 1
  devicesSeq += 1
  if (typeof nextAuthEpoch === 'number' && Number.isFinite(nextAuthEpoch) && nextAuthEpoch > 0) {
    const clean = Math.trunc(nextAuthEpoch)
    observedAuthEpoch = observedAuthEpoch === null ? clean : Math.max(observedAuthEpoch, clean)
  }
  status.value = null
  accountState.value = null
  deviceView.value = null
  devices.value = []
  loadingStatus.value = false
  loadingDevices.value = false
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
    if (isTauriRuntime()) {
      void refreshDesktopStatus().then(() => refreshDesktopDevices())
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
      overlay_ip: typeof d.overlay_ip === 'string' ? d.overlay_ip : null,
      magic_dns_name: typeof d.magic_dns_name === 'string' ? d.magic_dns_name : null,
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

export async function refreshDesktopStatus(): Promise<void> {
  if (!isTauriRuntime()) return
  ensureAccountResetListeners()
  const startEpoch = contextEpoch.value
  const reqSeq = ++statusSeq
  loadingStatus.value = true
  try {
    const [st, acct, view] = await Promise.allSettled([
      invokeDesktop<DesktopStatusReport>('cmd_status'),
      invokeDesktop<DesktopAccountState>('cmd_account_state'),
      invokeDesktop<DesktopDeviceView>('cmd_device_view'),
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
        void refreshDesktopStatus().then(() => refreshDesktopDevices())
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
    if (view.status === 'fulfilled' && view.value) deviceView.value = view.value
    else if (view.status === 'rejected') deviceView.value = null
  } finally {
    if (contextEpoch.value === startEpoch && reqSeq === statusSeq) {
      loadingStatus.value = false
    }
  }
}

export async function refreshDesktopDevices(): Promise<DesktopDeviceItem[]> {
  if (!isTauriRuntime()) return []
  ensureAccountResetListeners()
  const startEpoch = contextEpoch.value
  const reqSeq = ++devicesSeq
  loadingDevices.value = true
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
      list = deviceView.value.peers
        .filter((p) => p.node_id || p.name)
        .map((p, idx) => ({
          id: p.node_id || `peer-${idx}`,
          name: p.name || p.overlay_ip || `Peer ${idx + 1}`,
          is_online: Boolean(p.online),
          presence: p.online ? 'online' : 'offline',
          overlay_ip: p.overlay_ip ?? null,
        }))
    }
    if (contextEpoch.value !== startEpoch || reqSeq !== devicesSeq) return []
    devices.value = list
    return list
  } finally {
    if (contextEpoch.value === startEpoch && reqSeq === devicesSeq) {
      loadingDevices.value = false
    }
  }
}

export function useDesktopContext() {
  ensureAccountResetListeners()
  if (!initialized && isTauriRuntime()) {
    initialized = true
    void refreshDesktopStatus().then(() => refreshDesktopDevices())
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
    contextEpoch,
    loadingStatus,
    loadingDevices,
    deviceName,
    accountEmail,
    isSignedIn,
    desktopTenantId,
    refreshDesktopStatus,
    refreshDesktopDevices,
    clearDesktopAccountCaches,
  }
}
