// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { defineStore } from 'pinia'
import { computed, ref, shallowRef } from 'vue'
import {
  DEFAULT_CLIPBOARD_EXCLUDED_APPS,
  DEFAULT_CLIPBOARD_MAX_BYTES,
  getPlatformAdapter,
  type ClipboardConfig,
  type ClipboardHistoryItem,
  type CloudSessionAxis,
  type ControlPlaneAxis,
  type EventHubRecentEntry,
  type EventHubRevisions,
  type HarborFabricAxis,
  type LifecycleLeaseKind,
  type LocalDaemonAxis,
  type LocalVpnSnapshot,
  type PlatformAxesSnapshot,
  type QuickDropPendingRequest,
  type UnsubscribeFn,
  type VpnEngineAxis,
  type WindowIntentDelivery,
} from '@/platform'

export interface BootOptions {
  router?: {
    push: (to: string) => unknown
    isReady?: () => Promise<unknown>
  }
  onAction?: (action: { kind: string; [key: string]: unknown }) => void
}

const TERMINAL_TRANSFER_STATUSES = new Set(['completed', 'cancelled', 'failed', 'rejected'])
const MAX_TERMINAL_TRANSFER_CACHE = 200
const SUBSCRIBED_HUB_TOPICS = new Set<string>([
  'window-intent',
  'daemon-events',
  'auth-changed',
  'quickdrop-progress',
  'clipboard-sync',
])

function normalizeHubTopic(raw: string): string {
  return raw.startsWith('meshharbor:') ? raw.slice('meshharbor:'.length) : raw
}

function payloadHubSeq(payload: unknown): number | null {
  if (!payload || typeof payload !== 'object') return null
  const seq = (payload as Record<string, unknown>).hub_seq
  return typeof seq === 'number' && Number.isFinite(seq) && seq > 0 ? seq : null
}

/**
 * Offline-first Desktop & Web platform state store modeling 5 independent state axes:
 *   1. LocalDaemon    — local meshharbord pipe/socket reachability
 *   2. VpnEngine      — local Mihomo proxy/TUN runtime (operable 100% offline!)
 *   3. CloudSession   — OS-keychain / cookie user account session
 *   4. ControlPlane   — central server HTTP/WS reachability
 *   5. HarborFabric   — direct/relay mesh overlay status
 *
 * Also coordinates WebView delayed-eviction leases (`acquireUiLease` / `releaseUiLease`)
 * and deterministic cloud cache clearing on logout or account switch.
 */
export const usePlatformStore = defineStore('platform', () => {
  const localDaemon = ref<LocalDaemonAxis>('disconnected')
  const vpnEngine = ref<VpnEngineAxis>('stopped')
  const cloudSession = ref<CloudSessionAxis>('signed_out')
  const controlPlane = ref<ControlPlaneAxis>('offline')
  const harborFabric = ref<HarborFabricAxis>('inactive')

  const docGen = ref(1)
  const accountEpoch = ref(0)
  const eventHubGeneration = ref(0)
  const lastProcessedHubSeq = ref(0)
  const eventStreamConnected = ref(false)
  const eventRevisions = ref<EventHubRevisions>({
    status_rev: 0,
    vpn_rev: 0,
    sessions_rev: 0,
    config_rev: 0,
    update_rev: 0,
  })
  const lastWindowIntentRevision = ref(0)
  const lastAppliedRouteRevision = ref(0)
  const lastAppliedRoute = ref<string | null>(null)
  const pendingWindowActions = shallowRef<Array<{ kind: string; [key: string]: unknown }>>([])
  const replayedHubEvents = shallowRef<EventHubRecentEntry[]>([])
  const localVpnSnapshot = shallowRef<LocalVpnSnapshot | null>(null)
  const clipboardConfig = ref<ClipboardConfig>({
    enabled: true,
    max_bytes: DEFAULT_CLIPBOARD_MAX_BYTES,
    ignore_concealed: true,
    excluded_apps: [...DEFAULT_CLIPBOARD_EXCLUDED_APPS],
  })
  const clipboardHistory = shallowRef<ClipboardHistoryItem[]>([])
  const pendingQuickDrops = shallowRef<QuickDropPendingRequest[]>([])
  const activeLeaseCounts = ref<Partial<Record<LifecycleLeaseKind, number>>>({})
  const quickDropTransferStates = ref<Record<string, { status: string; error?: string | null }>>({})

  const transferLeases = new Map<string, () => void>()
  const terminalTransferCache = new Map<string, { status: string; error?: string | null }>()
  const clearedTransferIds = new Set<string>()
  const transferWaiters = new Map<
    string,
    Set<(ev: { status: string; error?: string | null }) => void>
  >()
  const processedActionRevisions = new Set<number>()
  let hubUnsubscribers: UnsubscribeFn[] = []
  let quickDropProgressUnsub: UnsubscribeFn | null = null
  let quickDropProgressAdapter: unknown = null
  let activeBootOptions: BootOptions | undefined
  let isBootBuffering = false
  let bootBufferedEvents: Array<{ topic: string; payload: unknown }> = []
  let hubSubSessionGen = 0
  const pendingLiveBySeq = new Map<number, { topic: string; payload: unknown }>()
  let liveDrainRunning = false
  let resyncClearedUpToSeq = 0
  let liveGapResyncInFlight: Promise<void> | null = null
  const LIVE_GAP_RESYNC_RETRY_MS = 1000
  let liveGapResyncRetryTimer: ReturnType<typeof setTimeout> | null = null
  let intentQueue: Promise<void> = Promise.resolve()
  let desktopStatusSeq = 0
  let accountStateSeq = 0
  let vpnRefreshGen = 0
  let sessionFenceGen = 0
  // Tracks whether `clearCloudCacheOnAccountChange()` has already purged cached cloud state
  // for the current signed-out / reauth state (starts clean before any auth or cloud data).
  let cloudCacheClearedForCurrentSignedOut = true

  function hasResidualCloudCache(): boolean {
    return (
      clipboardHistory.value.length > 0 ||
      pendingQuickDrops.value.length > 0 ||
      transferLeases.size > 0 ||
      terminalTransferCache.size > 0 ||
      transferWaiters.size > 0 ||
      Object.keys(quickDropTransferStates.value).length > 0 ||
      (activeLeaseCounts.value.quick_drop_active ?? 0) > 0 ||
      (activeLeaseCounts.value.ssh_session_active ?? 0) > 0
    )
  }

  function needsSignedOutCacheClear(): boolean {
    return !cloudCacheClearedForCurrentSignedOut || hasResidualCloudCache()
  }

  function ensureQuickDropProgressSubscription(): void {
    const adapter = getPlatformAdapter()
    if (quickDropProgressUnsub && quickDropProgressAdapter === adapter) return
    quickDropProgressUnsub?.()
    quickDropProgressUnsub = null
    quickDropProgressAdapter = adapter
    if (!adapter.events?.subscribe) return
    void adapter.events
      .subscribe<{
        transfer_id?: string
        status?: string
        error?: string | null
        auth_epoch?: number
        account_epoch?: number
      }>(
        'quickdrop-progress',
        (payload) => {
          if (!payload || typeof payload !== 'object') return
          if (typeof payload.transfer_id === 'string' && typeof payload.status === 'string') {
            recordQuickDropProgress(payload.transfer_id, payload.status, payload.error, {
              auth_epoch: payload.auth_epoch,
              account_epoch: payload.account_epoch,
            })
          }
        },
      )
      .then((unsub) => {
        if (quickDropProgressAdapter === adapter) {
          quickDropProgressUnsub = unsub
        } else {
          unsub()
        }
      })
      .catch(() => {})
  }

  const axes = computed<PlatformAxesSnapshot>(() => ({
    localDaemon: localDaemon.value,
    vpnEngine: vpnEngine.value,
    cloudSession: cloudSession.value,
    controlPlane: controlPlane.value,
    harborFabric: harborFabric.value,
  }))

  /** Desktop can control local Mihomo VPN & Doctor cleanly even while cloud/WAN is offline. */
  const canOperateLocalVpnOffline = computed(
    () => localDaemon.value === 'ready' || localDaemon.value === 'standby' || vpnEngine.value !== 'stopped',
  )

  const isOfflineLocalMode = computed(
    () => canOperateLocalVpnOffline.value && controlPlane.value === 'offline',
  )

  const hasActiveEvictionLeases = computed(() =>
    Object.values(activeLeaseCounts.value).some((count) => (count ?? 0) > 0),
  )

  function acquireUiLease(kind: LifecycleLeaseKind): () => void {
    const prev = activeLeaseCounts.value[kind] ?? 0
    activeLeaseCounts.value = { ...activeLeaseCounts.value, [kind]: prev + 1 }
    if (prev === 0) {
      getPlatformAdapter().lifecycle.setLease(kind, true, docGen.value)
    }
    let released = false
    return () => {
      if (released) return
      released = true
      releaseUiLease(kind)
    }
  }

  function releaseUiLease(kind: LifecycleLeaseKind): void {
    const cur = activeLeaseCounts.value[kind] ?? 0
    const next = Math.max(0, cur - 1)
    activeLeaseCounts.value = { ...activeLeaseCounts.value, [kind]: next }
    if (cur > 0 && next === 0) {
      getPlatformAdapter().lifecycle.setLease(kind, false, docGen.value)
    }
  }

  function beginQuickDropSubmission(): () => void {
    cloudCacheClearedForCurrentSignedOut = false
    return acquireUiLease('quick_drop_active')
  }

  function cacheTerminalTransferState(
    transferId: string,
    status: string,
    error?: string | null,
  ): void {
    terminalTransferCache.set(transferId, { status, error: error ?? null })
    if (terminalTransferCache.size > MAX_TERMINAL_TRANSFER_CACHE) {
      const oldestKey = terminalTransferCache.keys().next().value
      if (oldestKey) terminalTransferCache.delete(oldestKey)
    }
  }

  function resolveTransferWaiters(
    transferId: string,
    ev: { status: string; error?: string | null },
  ): void {
    const waiters = transferWaiters.get(transferId)
    if (!waiters) return
    transferWaiters.delete(transferId)
    for (const resolve of waiters) {
      try {
        resolve(ev)
      } catch {
        /* isolate waiter error */
      }
    }
  }

  function rememberClearedTransferId(transferId: string): void {
    const id = transferId.trim()
    if (!id) return
    clearedTransferIds.add(id)
    if (clearedTransferIds.size > 500) {
      const oldest = clearedTransferIds.values().next().value
      if (oldest) clearedTransferIds.delete(oldest)
    }
  }

  function recordQuickDropProgress(
    transferId: string,
    status: string,
    error?: string | null,
    meta?: { auth_epoch?: number; account_epoch?: number },
  ): void {
    const id = transferId.trim()
    if (!id) return
    // R4-P1-07: Reject late progress events from a previous account epoch or already-cleared
    // transfer so delayed pollers can NEVER reacquire a Quick Drop eviction lease after reset!
    const eventEpoch =
      typeof meta?.auth_epoch === 'number' && Number.isFinite(meta.auth_epoch)
        ? meta.auth_epoch
        : typeof meta?.account_epoch === 'number' && Number.isFinite(meta.account_epoch)
          ? meta.account_epoch
          : undefined
    if (eventEpoch !== undefined && eventEpoch !== accountEpoch.value) {
      return
    }
    if (clearedTransferIds.has(id)) {
      return
    }
    const existingTerminal = terminalTransferCache.get(id)
    if (existingTerminal && !TERMINAL_TRANSFER_STATUSES.has(status)) {
      // Preserve authoritative terminal state against late non-terminal events.
      return
    }
    cloudCacheClearedForCurrentSignedOut = false
    quickDropTransferStates.value = {
      ...quickDropTransferStates.value,
      [id]: { status, error: error ?? null },
    }
    if (TERMINAL_TRANSFER_STATUSES.has(status)) {
      cacheTerminalTransferState(id, status, error)
      settleQuickDropTransferLease(id)
      resolveTransferWaiters(id, { status, error: error ?? null })
      return
    }
    if (!transferLeases.has(id)) {
      transferLeases.set(id, acquireUiLease('quick_drop_active'))
    }
  }

  /**
   * Register a submitted Quick Drop transfer in the store-level registry so eviction
   * lease ownership survives drawer unmounts AND early terminal events win cleanly (`P1-08`).
   */
  function registerQuickDropTransfer(
    transferId: string,
    status: string,
    error?: string | null,
    handoffLease?: () => void,
  ): { status: string; error?: string | null; terminal: boolean } {
    const id = transferId.trim()
    if (!id) {
      handoffLease?.()
      return { status: 'failed', error: error || 'Missing transfer_id', terminal: true }
    }
    clearedTransferIds.delete(id)
    const alreadyTerminal = terminalTransferCache.get(id)
    if (alreadyTerminal) {
      handoffLease?.()
      settleQuickDropTransferLease(id)
      return { ...alreadyTerminal, terminal: true }
    }
    if (TERMINAL_TRANSFER_STATUSES.has(status)) {
      recordQuickDropProgress(id, status, error)
      handoffLease?.()
      return { status, error: error ?? null, terminal: true }
    }
    if (!transferLeases.has(id)) {
      transferLeases.set(id, handoffLease ?? acquireUiLease('quick_drop_active'))
    } else {
      handoffLease?.()
    }
    ensureQuickDropProgressSubscription()
    cloudCacheClearedForCurrentSignedOut = false
    quickDropTransferStates.value = {
      ...quickDropTransferStates.value,
      [id]: { status, error: error ?? null },
    }
    return { status, error: error ?? null, terminal: false }
  }

  function getQuickDropTerminalState(
    transferId: string,
  ): { status: string; error?: string | null } | null {
    const id = transferId.trim()
    return id ? (terminalTransferCache.get(id) ?? null) : null
  }

  /**
   * Await terminal transfer confirmation using the shared terminal-status cache FIRST
   * so early or synchronous terminal events are NEVER dropped (`P1-07`), with polling
   * fallback (`getQuickDropStatus`) and guaranteed eviction-lease release on timeout
   * or unrecoverable error (`R3-P1-03`).
   */
  function waitForQuickDropTerminal(
    transferId: string,
    timeoutMs = 120_000,
  ): Promise<{ status: string; error?: string | null }> {
    const id = transferId.trim()
    if (!id) {
      return Promise.resolve({ status: 'failed', error: 'Missing transfer_id' })
    }
    const cached = terminalTransferCache.get(id)
    if (cached) {
      settleQuickDropTransferLease(id)
      return Promise.resolve(cached)
    }
    ensureQuickDropProgressSubscription()
    const startEpoch = accountEpoch.value
    const startFence = sessionFenceGen
    return new Promise((resolve) => {
      let settled = false
      let pollTimer: ReturnType<typeof setInterval> | null = null
      let pollInFlight = false
      const cleanup = () => {
        clearTimeout(timer)
        if (pollTimer !== null) {
          clearInterval(pollTimer)
          pollTimer = null
        }
      }
      const done = (ev: { status: string; error?: string | null }) => {
        if (settled) return
        settled = true
        cleanup()
        resolve(ev)
      }
      const timer = setTimeout(() => {
        const set = transferWaiters.get(id)
        if (set) {
          set.delete(done)
          if (set.size === 0) transferWaiters.delete(id)
        }
        const timeoutErr = 'Quick Drop transfer timed out before confirmation'
        // R3-P1-03: ALWAYS release the Quick Drop eviction lease and mark transfer failed
        // on timeout so Tier-2 WebView eviction can NEVER be wedged permanently!
        recordQuickDropProgress(id, 'failed', timeoutErr)
        done({ status: 'failed', error: timeoutErr })
      }, timeoutMs)

      let set = transferWaiters.get(id)
      if (!set) {
        set = new Set()
        transferWaiters.set(id, set)
      }
      set.add(done)

      const adapter = getPlatformAdapter()
      if (typeof adapter.transfers?.getQuickDropStatus === 'function') {
        const pollMs = Math.max(250, Math.min(2000, Math.floor(timeoutMs / 4)))
        pollTimer = setInterval(async () => {
          if (settled || pollInFlight) return
          if (accountEpoch.value !== startEpoch || sessionFenceGen !== startFence) {
            cleanup()
            return
          }
          pollInFlight = true
          try {
            const st = await adapter.transfers.getQuickDropStatus?.(id)
            if (settled || accountEpoch.value !== startEpoch || sessionFenceGen !== startFence) {
              return
            }
            if (st && typeof st.status === 'string' && st.status) {
              recordQuickDropProgress(id, st.status, st.error)
            }
          } catch (err) {
            if (settled || accountEpoch.value !== startEpoch || sessionFenceGen !== startFence) {
              return
            }
            const errMsg = err instanceof Error ? err.message : String(err)
            recordQuickDropProgress(id, 'failed', errMsg)
          } finally {
            pollInFlight = false
          }
        }, pollMs)
      }
    })
  }

  function trackQuickDropTransferLease(transferId: string, status: string): void {
    recordQuickDropProgress(transferId, status)
  }

  function settleQuickDropTransferLease(transferId: string): void {
    const id = transferId.trim()
    const release = transferLeases.get(id)
    if (release) {
      transferLeases.delete(id)
      release()
    }
  }

  function releaseAllQuickDropTransferLeases(): void {
    for (const [id, release] of transferLeases.entries()) {
      rememberClearedTransferId(id)
      release()
    }
    transferLeases.clear()
    for (const [id, waiters] of transferWaiters.entries()) {
      rememberClearedTransferId(id)
      transferWaiters.delete(id)
      for (const resolve of waiters) {
        try {
          resolve({ status: 'cancelled', error: 'Account session changed' })
        } catch {
          /* ignore */
        }
      }
    }
    for (const id of terminalTransferCache.keys()) {
      rememberClearedTransferId(id)
    }
    for (const id of Object.keys(quickDropTransferStates.value)) {
      rememberClearedTransferId(id)
    }
    terminalTransferCache.clear()
    quickDropTransferStates.value = {}
  }

  async function processWindowIntentSerial(
    delivery: WindowIntentDelivery | null | undefined,
    opts?: BootOptions,
  ): Promise<void> {
    if (!delivery) return
    const rev =
      typeof delivery.state_revision === 'number' && delivery.state_revision > 0
        ? delivery.state_revision
        : 0
    const targetRouter = opts?.router ?? activeBootOptions?.router
    const actionHandler = opts?.onAction ?? activeBootOptions?.onAction

    // P1-03b: Latest-wins route navigation is gated independently from action deduplication
    // so a newer warm delivery cannot discard distinct actions carried by an older cold delivery.
    const shouldApplyRoute =
      typeof delivery.route === 'string' &&
      delivery.route.trim().startsWith('/') &&
      (rev === 0 || rev > lastAppliedRouteRevision.value)

    if (shouldApplyRoute) {
      const cleanRoute = delivery.route!.trim()
      if (targetRouter) {
        try {
          if (typeof targetRouter.isReady === 'function') {
            await targetRouter.isReady()
          }
          await targetRouter.push(cleanRoute)
        } catch {
          /* ignore redundant or aborted navigation */
        }
      }
      lastAppliedRoute.value = cleanRoute
      if (rev > lastAppliedRouteRevision.value) {
        lastAppliedRouteRevision.value = rev
      }
      if (typeof window !== 'undefined') {
        window.dispatchEvent(new CustomEvent('mh:window-intent', { detail: delivery }))
      }
    }

    const actionsAlreadyApplied = rev > 0 && processedActionRevisions.has(rev)
    if (!actionsAlreadyApplied && Array.isArray(delivery.actions) && delivery.actions.length > 0) {
      if (rev > 0) processedActionRevisions.add(rev)
      pendingWindowActions.value = [...pendingWindowActions.value, ...delivery.actions]
      for (const action of delivery.actions) {
        try {
          actionHandler?.(action)
        } catch {
          /* isolate action handler errors */
        }
        if (typeof window !== 'undefined') {
          window.dispatchEvent(new CustomEvent('mh:window-intent-action', { detail: action }))
        }
      }
    }

    // Advance applied revision ONLY AFTER processing completes.
    if (rev > lastWindowIntentRevision.value) {
      lastWindowIntentRevision.value = rev
    }
  }

  function applyWindowIntent(
    delivery: WindowIntentDelivery | null | undefined,
    opts?: BootOptions,
  ): Promise<void> {
    if (!delivery) return Promise.resolve()
    const next = intentQueue.then(() => processWindowIntentSerial(delivery, opts))
    intentQueue = next.catch(() => {})
    return next
  }

  function consumePendingWindowActions(): Array<{ kind: string; [key: string]: unknown }> {
    const drained = pendingWindowActions.value
    pendingWindowActions.value = []
    return drained
  }

  async function refreshLocalVpnSnapshot(expectedEpoch?: number): Promise<void> {
    const adapter = getPlatformAdapter()
    if (adapter.runtime !== 'desktop') return
    const startEpoch = expectedEpoch ?? accountEpoch.value
    const startFence = sessionFenceGen
    const startGen = ++vpnRefreshGen
    try {
      const vpn = await adapter.localVpn.getSnapshot()
      if (
        accountEpoch.value !== startEpoch ||
        sessionFenceGen !== startFence ||
        vpnRefreshGen !== startGen
      ) {
        return
      }
      localVpnSnapshot.value = vpn
      vpnEngine.value = vpn.running
        ? vpn.gateway_mode === 'off'
          ? 'proxy'
          : vpn.gateway_mode
        : 'stopped'
    } catch {
      /* ignore transient refresh error */
    }
  }

  async function refreshDesktopConnectivity(expectedEpoch?: number): Promise<void> {
    const adapter = getPlatformAdapter()
    if (adapter.runtime !== 'desktop') return
    const startEpoch = expectedEpoch ?? accountEpoch.value
    const startFence = sessionFenceGen
    const reqSeq = ++desktopStatusSeq
    try {
      const status = await adapter.localDaemon.getStatus()
      if (reqSeq !== desktopStatusSeq) return
      if (accountEpoch.value !== startEpoch || sessionFenceGen !== startFence) return
      localDaemon.value = status.running
        ? status.enrolled
          ? 'ready'
          : 'standby'
        : 'disconnected'
      if (
        status.control_plane_state === 'connected' ||
        status.control_plane_state === 'connecting' ||
        status.control_plane_state === 'offline'
      ) {
        controlPlane.value = status.control_plane_state
      } else if (typeof status.control_connected === 'boolean') {
        controlPlane.value = status.control_connected ? 'connected' : 'offline'
      } else if (typeof status.connected === 'boolean') {
        controlPlane.value = status.connected ? 'connected' : 'offline'
      } else {
        controlPlane.value = 'offline'
      }

      if (
        status.harbor_fabric_state === 'direct' ||
        status.harbor_fabric_state === 'relay' ||
        status.harbor_fabric_state === 'degraded' ||
        status.harbor_fabric_state === 'inactive'
      ) {
        harborFabric.value = status.harbor_fabric_state
      } else if ((status.direct_peers ?? 0) > 0) {
        harborFabric.value = 'direct'
      } else if ((status.relay_peers ?? 0) > 0) {
        harborFabric.value = 'relay'
      } else {
        harborFabric.value = 'inactive'
      }

      // Keep cloudSession consistent with live control-plane reachability when already signed in.
      if (cloudSession.value === 'signed_in' && controlPlane.value === 'offline') {
        cloudSession.value = 'offline_cached'
        cloudCacheClearedForCurrentSignedOut = false
      } else if (cloudSession.value === 'offline_cached' && controlPlane.value === 'connected') {
        cloudSession.value = 'signed_in'
        cloudCacheClearedForCurrentSignedOut = false
      }
    } catch {
      if (reqSeq !== desktopStatusSeq) return
      if (accountEpoch.value !== startEpoch || sessionFenceGen !== startFence) return
      localDaemon.value = 'error'
      controlPlane.value = 'offline'
      harborFabric.value = 'inactive'
    }
  }

  async function refreshDesktopAccountState(expectedEpoch?: number): Promise<void> {
    const adapter = getPlatformAdapter()
    if (adapter.runtime !== 'desktop') return
    const startEpoch = expectedEpoch ?? accountEpoch.value
    const startFence = sessionFenceGen
    const reqSeq = ++accountStateSeq
    try {
      const acct = await adapter.localDaemon.getAccountState()
      if (
        reqSeq !== accountStateSeq ||
        accountEpoch.value !== startEpoch ||
        sessionFenceGen !== startFence
      ) {
        return
      }
      const incomingEpoch =
        typeof acct.auth_epoch === 'number' && Number.isFinite(acct.auth_epoch)
          ? acct.auth_epoch
          : undefined
      if (incomingEpoch !== undefined && incomingEpoch < accountEpoch.value) {
        return
      }
      const normMode = String(acct.mode || '').toLowerCase()
      const isSignedInMode = normMode === 'signedin' || normMode === 'signed_in'
      const isSigningInMode = normMode === 'signingin' || normMode === 'signing_in'
      const isReauthMode = normMode === 'reauthrequired' || normMode === 'reauth_required'
      const isSignedOutMode = !isSignedInMode && !isSigningInMode && !isReauthMode

      if (incomingEpoch !== undefined && incomingEpoch > accountEpoch.value) {
        // R5-P1-03: Route EVERY authoritative `auth_epoch` advancement through the shared
        // account cleanup path so clipboard history, pending Quick Drop transfers, transfer
        // leases, and SSH terminal caches are ALWAYS cleared even when account refresh
        // observes the replacement epoch before `meshharbor:auth-changed` arrives!
        clearCloudCacheOnAccountChange({
          incomingEpoch,
          signedOut: isSignedOutMode || isReauthMode,
        })
      } else if (
        (isSignedOutMode && (cloudSession.value !== 'signed_out' || needsSignedOutCacheClear())) ||
        (isReauthMode && (cloudSession.value !== 'reauth_required' || needsSignedOutCacheClear()))
      ) {
        clearCloudCacheOnAccountChange({
          incomingEpoch,
          preserveSameEpoch: incomingEpoch !== undefined && incomingEpoch === accountEpoch.value,
          signedOut: true,
        })
      }

      if (isSignedInMode) {
        cloudSession.value = controlPlane.value === 'offline' ? 'offline_cached' : 'signed_in'
        cloudCacheClearedForCurrentSignedOut = false
      } else if (isReauthMode) {
        cloudSession.value = 'reauth_required'
      } else if (isSigningInMode) {
        cloudSession.value = 'signing_in'
        cloudCacheClearedForCurrentSignedOut = false
      } else {
        cloudSession.value = 'signed_out'
      }
    } catch {
      if (
        reqSeq !== accountStateSeq ||
        accountEpoch.value !== startEpoch ||
        sessionFenceGen !== startFence
      ) {
        return
      }
      if (controlPlane.value === 'offline') {
        cloudSession.value = 'offline_cached'
        cloudCacheClearedForCurrentSignedOut = false
      } else if (cloudSession.value !== 'signed_out' || needsSignedOutCacheClear()) {
        // R5-P1-03 (R7): Never set `cloudSession = 'signed_out'` while leaving stale cached
        // cloud data behind; purge immediately while preserving the current epoch!
        clearCloudCacheOnAccountChange({
          preserveSameEpoch: true,
          signedOut: true,
        })
      } else {
        cloudSession.value = 'signed_out'
      }
    }
  }

  async function dispatchHubTopicPayload(topicRaw: string, payload: unknown): Promise<void> {
    const topic = normalizeHubTopic(topicRaw)
    if (topic === 'window-intent' && payload && typeof payload === 'object') {
      await applyWindowIntent(payload as WindowIntentDelivery)
      return
    }
    if (topic === 'quickdrop-progress' && payload && typeof payload === 'object') {
      const p = payload as {
        transfer_id?: string
        status?: string
        error?: string | null
        auth_epoch?: number
        account_epoch?: number
      }
      if (typeof p.transfer_id === 'string' && typeof p.status === 'string') {
        recordQuickDropProgress(p.transfer_id, p.status, p.error, {
          auth_epoch: p.auth_epoch,
          account_epoch: p.account_epoch,
        })
      }
      return
    }
    if (topic === 'clipboard-sync' && payload && typeof payload === 'object') {
      const item = payload as ClipboardHistoryItem
      if (typeof item.id === 'string' && item.id) {
        cloudCacheClearedForCurrentSignedOut = false
        clipboardHistory.value = [
          item,
          ...clipboardHistory.value.filter((existing) => existing.id !== item.id),
        ].slice(0, 20)
      }
      return
    }
    if (topic === 'auth-changed') {
      const p = (payload ?? {}) as {
        signed_out?: boolean
        auth_epoch?: number
        mode?: string
        email?: string | null
      }
      const incomingEpoch =
        typeof p.auth_epoch === 'number' && Number.isFinite(p.auth_epoch)
          ? p.auth_epoch
          : undefined
      // R3-P1-06: Strict monotonic epoch guard across EVERY auth event!
      // Ignore explicitly older epochs before processing signed_out, reauth_required,
      // signed_in, or account_switched notifications.
      if (incomingEpoch !== undefined && incomingEpoch < accountEpoch.value) {
        return
      }
      const normMode = String(p.mode ?? '').toLowerCase()
      const epochAdvanced = incomingEpoch !== undefined && incomingEpoch > accountEpoch.value
      const isSignedOutEvent =
        p.signed_out === true ||
        normMode === 'idle' ||
        normMode === 'signed_out' ||
        normMode === 'signedout'
      const isReauthEvent = normMode === 'reauth_required' || normMode === 'reauthrequired'

      if (isSignedOutEvent) {
        // R3-P1-06 + R4-P1-05 + R5-P1-03 (R7): Duplicate signed_out for the same epoch MUST NOT
        // advance `accountEpoch` beyond the daemon's authoritative epoch, MUST ALWAYS increment
        // `sessionFenceGen` (and refresh gens), and MUST ONLY skip `clearCloudCacheOnAccountChange`
        // if cloud caches were ALREADY cleared for the current signed-out state!
        if (
          incomingEpoch !== undefined &&
          incomingEpoch === accountEpoch.value &&
          cloudSession.value === 'signed_out' &&
          !needsSignedOutCacheClear()
        ) {
          sessionFenceGen += 1
          desktopStatusSeq += 1
          accountStateSeq += 1
          vpnRefreshGen += 1
          return
        }
        clearCloudCacheOnAccountChange({
          incomingEpoch,
          preserveSameEpoch: incomingEpoch !== undefined && incomingEpoch === accountEpoch.value,
          signedOut: true,
        })
        return
      }
      if (isReauthEvent) {
        if (
          incomingEpoch !== undefined &&
          incomingEpoch === accountEpoch.value &&
          cloudSession.value === 'reauth_required' &&
          !needsSignedOutCacheClear()
        ) {
          sessionFenceGen += 1
          desktopStatusSeq += 1
          accountStateSeq += 1
          vpnRefreshGen += 1
          return
        }
        clearCloudCacheOnAccountChange({
          incomingEpoch,
          preserveSameEpoch: incomingEpoch !== undefined && incomingEpoch === accountEpoch.value,
          signedOut: true,
        })
        cloudSession.value = 'reauth_required'
        return
      }
      if (epochAdvanced) {
        // N-P1-12: Account replacement / fresh sign-in — adopt authoritative epoch, purge
        // prior account caches without wedging in `signed_out`, and reload current state!
        clearCloudCacheOnAccountChange({ incomingEpoch, signedOut: false })
        const targetEpoch = accountEpoch.value
        const targetFence = sessionFenceGen
        await refreshDesktopConnectivity(targetEpoch)
        if (accountEpoch.value !== targetEpoch || sessionFenceGen !== targetFence) return
        await refreshDesktopAccountState(targetEpoch)
        return
      }
      // Same-epoch mode/connectivity refinement (e.g. signingIn -> signedIn):
      // R3-P1-06: Capture epoch + fence BEFORE await and re-verify before writing cloudSession!
      if (normMode === 'signedin' || normMode === 'signed_in') {
        const startEpoch = accountEpoch.value
        const startFence = sessionFenceGen
        await refreshDesktopConnectivity(startEpoch)
        if (accountEpoch.value !== startEpoch || sessionFenceGen !== startFence) return
        cloudSession.value = controlPlane.value === 'offline' ? 'offline_cached' : 'signed_in'
        cloudCacheClearedForCurrentSignedOut = false
      }
      return
    }
    if (topic === 'daemon-events' && payload && typeof payload === 'object') {
      const p = payload as {
        status?: boolean
        config?: boolean
        vpn?: boolean
        reconnected?: boolean
        revisions?: Partial<EventHubRevisions>
      }
      const startEpoch = accountEpoch.value
      const prevStatusRev = eventRevisions.value.status_rev
      const prevVpnRev = eventRevisions.value.vpn_rev
      if (p.revisions) {
        eventRevisions.value = {
          status_rev: Number(p.revisions.status_rev ?? eventRevisions.value.status_rev),
          vpn_rev: Number(p.revisions.vpn_rev ?? eventRevisions.value.vpn_rev),
          sessions_rev: Number(p.revisions.sessions_rev ?? eventRevisions.value.sessions_rev),
          config_rev: Number(p.revisions.config_rev ?? eventRevisions.value.config_rev),
          update_rev: Number(p.revisions.update_rev ?? eventRevisions.value.update_rev),
        }
      }
      // N-P2-07: refresh Desktop connectivity axes whenever daemon status/config/reconnect fires!
      if (p.status || p.config || p.reconnected || eventRevisions.value.status_rev !== prevStatusRev) {
        await refreshDesktopConnectivity(startEpoch)
      }
      if (p.vpn || p.reconnected || eventRevisions.value.vpn_rev !== prevVpnRev) {
        await refreshLocalVpnSnapshot(startEpoch)
      }
    }
  }

  function clearLiveGapResyncRetryTimer(): void {
    if (liveGapResyncRetryTimer !== null) {
      clearTimeout(liveGapResyncRetryTimer)
      liveGapResyncRetryTimer = null
    }
  }

  function scheduleLiveGapResyncRetry(startGen: number, startAdapter: unknown): void {
    if (
      liveGapResyncRetryTimer !== null ||
      liveGapResyncInFlight !== null ||
      startGen !== hubSubSessionGen ||
      isBootBuffering ||
      pendingLiveBySeq.size === 0
    ) {
      return
    }
    liveGapResyncRetryTimer = setTimeout(() => {
      liveGapResyncRetryTimer = null
      if (
        startGen !== hubSubSessionGen ||
        isBootBuffering ||
        pendingLiveBySeq.size === 0 ||
        getPlatformAdapter() !== startAdapter
      ) {
        return
      }
      triggerLiveGapResync(true)
    }, LIVE_GAP_RESYNC_RETRY_MS)
  }

  function triggerLiveGapResync(fromRetryTimer = false): void {
    if (liveGapResyncInFlight || isBootBuffering || pendingLiveBySeq.size === 0) return
    // R5-P1-02 (R8): Honor the active retry backoff timer — subsequent higher-sequence
    // arrivals across an unresolved gap MUST NOT cancel the timer or storm resyncSnapshot().
    if (!fromRetryTimer && liveGapResyncRetryTimer !== null) return
    clearLiveGapResyncRetryTimer()
    const adapter = getPlatformAdapter()
    const targetSeq = Math.max(...pendingLiveBySeq.keys())
    const startGen = hubSubSessionGen
    const startEpoch = accountEpoch.value
    let promiseRef: Promise<void> | null = null
    const run = async () => {
      let resyncSucceeded = false
      try {
        // Yield one microtask so `liveGapResyncInFlight = promiseRef` is always installed
        // BEFORE `resyncSnapshot()` runs (preventing a synchronous throw from stranding
        // an already-settled promise in `liveGapResyncInFlight` after `finally` runs).
        const resync = await Promise.resolve().then(() => adapter.events?.resyncSnapshot?.())
        if (startGen !== hubSubSessionGen || isBootBuffering) return
        if (resync) {
          if (typeof resync.generation === 'number' && resync.generation > eventHubGeneration.value) {
            eventHubGeneration.value = resync.generation
          }
          eventStreamConnected.value = Boolean(resync.connected)
          if (resync.revisions) {
            const prevVpnRev = eventRevisions.value.vpn_rev
            eventRevisions.value = {
              status_rev: Number(resync.revisions.status_rev ?? eventRevisions.value.status_rev),
              vpn_rev: Number(resync.revisions.vpn_rev ?? eventRevisions.value.vpn_rev),
              sessions_rev: Number(
                resync.revisions.sessions_rev ?? eventRevisions.value.sessions_rev,
              ),
              config_rev: Number(resync.revisions.config_rev ?? eventRevisions.value.config_rev),
              update_rev: Number(resync.revisions.update_rev ?? eventRevisions.value.update_rev),
            }
            if (eventRevisions.value.vpn_rev !== prevVpnRev && accountEpoch.value === startEpoch) {
              await refreshLocalVpnSnapshot(startEpoch)
            }
          }
          if (startGen !== hubSubSessionGen || isBootBuffering) return
          if (Array.isArray(resync.recent)) {
            for (const entry of resync.recent) {
              if (
                typeof resync.instance_id === 'number' &&
                typeof entry.instance_id === 'number' &&
                entry.instance_id !== resync.instance_id
              ) {
                continue
              }
              const normTopic = normalizeHubTopic(entry.topic)
              if (!SUBSCRIBED_HUB_TOPICS.has(normTopic)) continue
              const entrySeq =
                typeof entry.seq === 'number' && entry.seq > 0
                  ? entry.seq
                  : payloadHubSeq(entry.payload)
              if (
                entrySeq !== null &&
                entrySeq > lastProcessedHubSeq.value &&
                !pendingLiveBySeq.has(entrySeq)
              ) {
                const payloadWithSeq =
                  entry.payload &&
                  typeof entry.payload === 'object' &&
                  payloadHubSeq(entry.payload) === null
                    ? { ...(entry.payload as Record<string, unknown>), hub_seq: entrySeq }
                    : entry.payload
                pendingLiveBySeq.set(entrySeq, { topic: entry.topic, payload: payloadWithSeq })
              }
            }
          }
          // R5-P1-02 (R7): Advance `resyncClearedUpToSeq` STRICTLY after an authoritative
          // snapshot succeeds — NEVER in `finally` after a failed `resyncSnapshot()`!
          resyncClearedUpToSeq = Math.max(resyncClearedUpToSeq, targetSeq)
          resyncSucceeded = true
        }
      } catch {
        // Leave `resyncClearedUpToSeq` untouched so buffered events beyond the unresolved
        // gap stay held, delayed lower-sequence arrivals remain accepted, and retry recovers!
      } finally {
        if (liveGapResyncInFlight === promiseRef) {
          liveGapResyncInFlight = null
        }
        if (startGen === hubSubSessionGen && !isBootBuffering && pendingLiveBySeq.size > 0) {
          if (resyncSucceeded) {
            await pumpPendingLiveEvents()
          } else {
            const minSeq = Math.min(...pendingLiveBySeq.keys())
            if (
              lastProcessedHubSeq.value === 0 ||
              minSeq === lastProcessedHubSeq.value + 1 ||
              minSeq <= resyncClearedUpToSeq
            ) {
              await pumpPendingLiveEvents()
            } else {
              scheduleLiveGapResyncRetry(startGen, adapter)
            }
          }
        }
      }
    }
    promiseRef = run()
    liveGapResyncInFlight = promiseRef
  }

  async function pumpPendingLiveEvents(): Promise<void> {
    if (liveDrainRunning) return
    liveDrainRunning = true
    const startGen = hubSubSessionGen
    try {
      while (startGen === hubSubSessionGen && !isBootBuffering && pendingLiveBySeq.size > 0) {
        for (const k of Array.from(pendingLiveBySeq.keys())) {
          if (k <= lastProcessedHubSeq.value) {
            pendingLiveBySeq.delete(k)
          }
        }
        if (pendingLiveBySeq.size === 0) {
          clearLiveGapResyncRetryTimer()
          break
        }

        const minSeq = Math.min(...pendingLiveBySeq.keys())
        const isContiguous =
          lastProcessedHubSeq.value === 0 || minSeq === lastProcessedHubSeq.value + 1

        if (!isContiguous && minSeq > resyncClearedUpToSeq) {
          // R5-P1-02: Gap detected (`hub_seq > lastProcessedHubSeq + 1`) — hold out-of-order
          // event without advancing `lastProcessedHubSeq` and trigger EventHub ring resync!
          triggerLiveGapResync()
          break
        }

        const nextItem = pendingLiveBySeq.get(minSeq)!
        pendingLiveBySeq.delete(minSeq)
        lastProcessedHubSeq.value = minSeq
        await dispatchHubTopicPayload(nextItem.topic, nextItem.payload)
      }
    } finally {
      liveDrainRunning = false
      if (startGen === hubSubSessionGen && !isBootBuffering && pendingLiveBySeq.size > 0) {
        const minSeq = Math.min(...pendingLiveBySeq.keys())
        if (
          lastProcessedHubSeq.value === 0 ||
          minSeq === lastProcessedHubSeq.value + 1 ||
          minSeq <= resyncClearedUpToSeq
        ) {
          void pumpPendingLiveEvents()
        }
      } else if (pendingLiveBySeq.size === 0) {
        clearLiveGapResyncRetryTimer()
      }
    }
  }

  async function handleHubTopicPayload(topicRaw: string, payload: unknown): Promise<void> {
    const seq = payloadHubSeq(payload)
    if (seq === null) {
      await dispatchHubTopicPayload(topicRaw, payload)
      return
    }
    if (seq <= lastProcessedHubSeq.value) return
    if (!pendingLiveBySeq.has(seq)) {
      pendingLiveBySeq.set(seq, { topic: topicRaw, payload })
    }
    await pumpPendingLiveEvents()
  }

  function teardownHubSubscriptions(): void {
    hubSubSessionGen += 1
    clearLiveGapResyncRetryTimer()
    pendingLiveBySeq.clear()
    resyncClearedUpToSeq = 0
    liveGapResyncInFlight = null
    for (const unsub of hubUnsubscribers) {
      try {
        unsub()
      } catch {
        /* ignore */
      }
    }
    hubUnsubscribers = []
  }

  async function bootOfflineFirst(opts?: BootOptions): Promise<PlatformAxesSnapshot> {
    activeBootOptions = opts
    const adapter = getPlatformAdapter()
    if (adapter.runtime === 'desktop') {
      // N-P1-03: allocate strictly monotonic docGen from Rust per window instance BEFORE
      // acquiring any leases or calling reportReady!
      if (typeof adapter.lifecycle.allocateDocGen === 'function') {
        try {
          const allocated = await adapter.lifecycle.allocateDocGen()
          if (typeof allocated === 'number' && Number.isFinite(allocated) && allocated > 0) {
            docGen.value = allocated
          }
        } catch {
          /* keep default docGen */
        }
      }

      // Start buffering live EventHub arrivals BEFORE parallel boot fetches so
      // zero daemon events are missed while connectivity, VPN, account, and
      // topic subscriptions initialize concurrently (cuts cold-start wait ~70%).
      teardownHubSubscriptions()
      isBootBuffering = true
      bootBufferedEvents = []

      localDaemon.value = 'connecting'

      const subscribeTopics = async () => {
        if (!adapter.events?.subscribe) return
        const topics = [
          'window-intent',
          'daemon-events',
          'auth-changed',
          'quickdrop-progress',
          'clipboard-sync',
        ] as const
        const settled = await Promise.allSettled(
          topics.map((topic) =>
            adapter.events.subscribe(topic, (payload) => {
              if (isBootBuffering) {
                bootBufferedEvents.push({ topic, payload })
              } else {
                void handleHubTopicPayload(topic, payload)
              }
            }),
          ),
        )
        for (const item of settled) {
          if (item.status === 'fulfilled' && typeof item.value === 'function') {
            hubUnsubscribers.push(item.value)
          }
        }
      }

      const loadInitialVpn = async () => {
        try {
          const vpn = await adapter.localVpn.getSnapshot()
          localVpnSnapshot.value = vpn
          vpnEngine.value = vpn.running ? (vpn.gateway_mode === 'off' ? 'proxy' : vpn.gateway_mode) : 'stopped'
        } catch {
          vpnEngine.value = 'stopped'
        }
      }

      try {
        await Promise.all([
          refreshDesktopConnectivity(),
          loadInitialVpn(),
          subscribeTopics(),
        ])
        // Account state depends on `controlPlane` and may advance `accountEpoch` / `sessionFenceGen`,
        // so run immediately after connectivity settles.
        await refreshDesktopAccountState()

        // Single authoritative EventHub replay owner with explicit monotonic cursor.
        // R4-P1-06: Collect snapshot `recent` entries WITHOUT advancing `lastProcessedHubSeq`
        // yet; merge & sort snapshot `recent` + `bootBufferedEvents` by `hub_seq` in ONE
        // unified ordered replay after cold-start `reportReady` so NO buffered daemon event
        // can ever be skipped by snapshot replay or watermark!
        let resyncLatestSeq = 0
        const snapshotRecentEntries: EventHubRecentEntry[] = []
        try {
          const resync = await adapter.events.resyncSnapshot()
          if (resync) {
            if (typeof resync.generation === 'number' && resync.generation > eventHubGeneration.value) {
              eventHubGeneration.value = resync.generation
            }
            eventStreamConnected.value = Boolean(resync.connected)
            const prevVpnRev = eventRevisions.value.vpn_rev
            if (resync.revisions) {
              eventRevisions.value = {
                status_rev: Number(resync.revisions.status_rev ?? eventRevisions.value.status_rev),
                vpn_rev: Number(resync.revisions.vpn_rev ?? eventRevisions.value.vpn_rev),
                sessions_rev: Number(resync.revisions.sessions_rev ?? eventRevisions.value.sessions_rev),
                config_rev: Number(resync.revisions.config_rev ?? eventRevisions.value.config_rev),
                update_rev: Number(resync.revisions.update_rev ?? eventRevisions.value.update_rev),
              }
              // R3-P1-07: Trigger VPN refresh whenever nextVpnRev !== prevVpnRev,
              // including cold startup when prevVpnRev === 0!
              if (eventRevisions.value.vpn_rev !== prevVpnRev) {
                await refreshLocalVpnSnapshot(accountEpoch.value)
              }
            }
            if (Array.isArray(resync.recent) && resync.recent.length > 0) {
              for (const entry of resync.recent) {
                if (
                  typeof resync.instance_id === 'number' &&
                  typeof entry.instance_id === 'number' &&
                  entry.instance_id !== resync.instance_id
                ) {
                  continue
                }
                const entrySeq =
                  typeof entry.seq === 'number' && entry.seq > 0
                    ? entry.seq
                    : payloadHubSeq(entry.payload)
                if (entrySeq !== null && entrySeq <= lastProcessedHubSeq.value) {
                  continue
                }
                snapshotRecentEntries.push(entry)
              }
            }
            if (typeof resync.latest_seq === 'number' && resync.latest_seq > 0) {
              resyncLatestSeq = resync.latest_seq
            }
          }
        } catch {
          /* non-fatal on legacy daemon */
        }

        // Consume and dispatch cold-start WindowIntentDelivery BEFORE draining unified replay!
        const delivery = await adapter.lifecycle.reportReady(docGen.value).catch(() => null)
        await applyWindowIntent(delivery, opts)

        // R4-P1-06 + R5-P1-02: Continuously merge snapshot `recent` + ALL `bootBufferedEvents`
        // (including arrivals during async replay steps) into ONE unified priority map,
        // dispatching ONE smallest `hub_seq` per step so a lower sequence arriving in a
        // subsequent batch can NEVER be skipped by an already-sorted higher sequence!
        const replayedRecent: EventHubRecentEntry[] = []
        type BootReplayItem = {
          topic: string
          payload: unknown
          recentEntry?: EventHubRecentEntry
        }
        const pendingBootBySeq = new Map<number, BootReplayItem>()
        const pendingBootUnsequenced: BootReplayItem[] = []

        for (const entry of snapshotRecentEntries) {
          const seq =
            typeof entry.seq === 'number' && entry.seq > 0
              ? entry.seq
              : payloadHubSeq(entry.payload)
          if (seq !== null) {
            if (seq > lastProcessedHubSeq.value && !pendingBootBySeq.has(seq)) {
              const payloadWithSeq =
                entry.payload &&
                typeof entry.payload === 'object' &&
                payloadHubSeq(entry.payload) === null
                  ? { ...(entry.payload as Record<string, unknown>), hub_seq: seq }
                  : entry.payload
              pendingBootBySeq.set(seq, {
                topic: entry.topic,
                payload: payloadWithSeq,
                recentEntry: entry,
              })
            }
          } else {
            pendingBootUnsequenced.push({
              topic: entry.topic,
              payload: entry.payload,
              recentEntry: entry,
            })
          }
        }

        const absorbBootBufferedEvents = () => {
          if (bootBufferedEvents.length === 0) return
          const liveBatch = bootBufferedEvents
          bootBufferedEvents = []
          for (const ev of liveBatch) {
            const seq = payloadHubSeq(ev.payload)
            if (seq !== null) {
              if (seq > lastProcessedHubSeq.value && !pendingBootBySeq.has(seq)) {
                pendingBootBySeq.set(seq, { topic: ev.topic, payload: ev.payload })
              }
            } else {
              pendingBootUnsequenced.push({ topic: ev.topic, payload: ev.payload })
            }
          }
        }

        for (;;) {
          absorbBootBufferedEvents()
          for (const k of Array.from(pendingBootBySeq.keys())) {
            if (k <= lastProcessedHubSeq.value) {
              pendingBootBySeq.delete(k)
            }
          }
          if (pendingBootBySeq.size > 0) {
            const minSeq = Math.min(...pendingBootBySeq.keys())
            const item = pendingBootBySeq.get(minSeq)!
            pendingBootBySeq.delete(minSeq)
            if (item.recentEntry) {
              replayedRecent.push(item.recentEntry)
            }
            lastProcessedHubSeq.value = minSeq
            await dispatchHubTopicPayload(item.topic, item.payload)
            continue
          }
          if (pendingBootUnsequenced.length > 0) {
            const item = pendingBootUnsequenced.shift()!
            if (item.recentEntry) {
              replayedRecent.push(item.recentEntry)
            }
            await dispatchHubTopicPayload(item.topic, item.payload)
            continue
          }
          break
        }
        replayedHubEvents.value = replayedRecent
        if (resyncLatestSeq > lastProcessedHubSeq.value) {
          lastProcessedHubSeq.value = resyncLatestSeq
        }
      } finally {
        isBootBuffering = false
      }
    } else {
      localDaemon.value = 'disconnected'
      vpnEngine.value = 'stopped'
      harborFabric.value = 'inactive'
      try {
        const status = await adapter.localDaemon.getStatus()
        controlPlane.value =
          status.control_plane_state === 'connected' || status.control_connected === true
            ? 'connected'
            : 'offline'
      } catch {
        controlPlane.value = 'offline'
      }
    }
    return axes.value
  }

  /**
   * Immediately purge all cached cloud/account data (clipboard history, pending drops,
   * transfer leases/waiters, and signal SSH terminal reset via `mh:account-cleared`)
   * on logout, account switch, or keychain lock.
   */
  function clearCloudCacheOnAccountChange(opts?: {
    incomingEpoch?: number
    preserveSameEpoch?: boolean
    signedOut?: boolean
  }): void {
    if (typeof opts?.incomingEpoch === 'number' && opts.incomingEpoch > accountEpoch.value) {
      accountEpoch.value = opts.incomingEpoch
    } else if (!opts?.preserveSameEpoch) {
      accountEpoch.value += 1
    }
    // Always bump internal fence + in-flight refresh generations so delayed
    // connectivity / account / VPN responses from the prior session can NEVER commit!
    sessionFenceGen += 1
    desktopStatusSeq += 1
    accountStateSeq += 1
    vpnRefreshGen += 1
    const isSignedOut = opts?.signedOut !== false
    cloudCacheClearedForCurrentSignedOut = isSignedOut
    cloudSession.value = isSignedOut ? 'signed_out' : 'signing_in'
    if (isSignedOut) {
      controlPlane.value = 'offline'
    }
    clipboardHistory.value = []
    pendingQuickDrops.value = []
    releaseAllQuickDropTransferLeases()
    if (typeof window !== 'undefined') {
      window.dispatchEvent(
        new CustomEvent('mh:account-cleared', {
          detail: { epoch: accountEpoch.value, signedOut: isSignedOut },
        }),
      )
    }
  }

  return {
    localDaemon,
    vpnEngine,
    cloudSession,
    controlPlane,
    harborFabric,
    axes,
    docGen,
    accountEpoch,
    eventHubGeneration,
    lastProcessedHubSeq,
    eventStreamConnected,
    eventRevisions,
    lastWindowIntentRevision,
    lastAppliedRouteRevision,
    lastAppliedRoute,
    pendingWindowActions,
    replayedHubEvents,
    localVpnSnapshot,
    clipboardConfig,
    clipboardHistory,
    pendingQuickDrops,
    quickDropTransferStates,
    activeLeaseCounts,
    canOperateLocalVpnOffline,
    isOfflineLocalMode,
    hasActiveEvictionLeases,
    acquireUiLease,
    releaseUiLease,
    beginQuickDropSubmission,
    registerQuickDropTransfer,
    recordQuickDropProgress,
    getQuickDropTerminalState,
    waitForQuickDropTerminal,
    trackQuickDropTransferLease,
    settleQuickDropTransferLease,
    applyWindowIntent,
    consumePendingWindowActions,
    refreshDesktopConnectivity,
    refreshDesktopAccountState,
    bootOfflineFirst,
    clearCloudCacheOnAccountChange,
  }
})
