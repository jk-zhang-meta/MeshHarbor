// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import {
  computed,
  onActivated,
  onBeforeUnmount,
  onDeactivated,
  onMounted,
  readonly,
  ref,
  shallowRef,
  watch,
  type Ref,
} from 'vue'
import { clearAllSwrCaches } from './useAsyncResource'

/**
 * Curated top-level views allowed inside the bounded LRU `<KeepAlive>`.
 *
 * STRICTLY EXCLUDED (never cached — must tear down cleanly on leave):
 * - Live remote/watch/embed sessions (`RemoteControl`, `SharedRemoteView`,
 *   `MonitorWatchView`, `DeviceVpnPanelView`, `NetworkGlobeView`)
 * - Param-remounted user profiles (`ProfileView`, `ProfileEditView`)
 * - Ephemeral auth / onboarding / consent / invite / legal / 404 flows
 *   (`DesktopOnboardingView`, `DeviceLoginView`, `AccountApprovalView`, ...)
 */
const superAdminKeepAliveViews: string[] =
  typeof __MH_ENABLE_SUPERADMIN__ !== 'undefined'
    ? __MH_ENABLE_SUPERADMIN__
      ? ['PlatformAccountsView', 'ObservabilityView']
      : []
    : ['PlatformAccountsView', 'ObservabilityView']

export const KEEP_ALIVE_INCLUDE: string[] = [
  // Desktop local-first primary tabs
  'DesktopOverviewView',
  'DesktopDevicesView',
  'DesktopVpnView',
  'DesktopGameBoostView',
  'DesktopSafeBrowserView',
  'DesktopSharingView',
  'DesktopGpuView',
  'DesktopSettingsView',
  // Shared Desktop + Web feature modules
  'QuickDropView',
  'ClipboardView',
  'ForwardsView',
  'AlertsView',
  // Web primary workspace tabs (NetworkPanel & OrganizationPanel intentionally
  // excluded because their child admin sections bind tenantId in onMounted)
  'DashboardView',
  'TenantDashboard',
  'PersonalDevicesView',
  'DevicesView',
  'SharingInvitationsView',
  'GpuServersView',
  'VpnView',
  'WebGameBoostView',
  'PublicIngressView',
  'MonitoringPanel',
  ...superAdminKeepAliveViews,
]

/** Safe nested tabs cached inside `MonitoringPanel.vue`'s inner `<router-view>`. */
export const MONITORING_KEEP_ALIVE_INCLUDE: string[] = [
  'LiveMonitoringTab',
  'MonitoringHistoryTab',
  'ExecAuditSection',
  'AlertsView',
]

/** Bounded LRU cap on Web to keep DOM memory & WebGL2 contexts bounded. */
export const KEEP_ALIVE_MAX = 6

/**
 * Desktop has 12 fixed cacheable sidebar views (plus excluded onboarding/remote/auth).
 * Keeping all 12 warm prevents touring sibling tabs from evicting and rebuilding
 * the 3D globe or VPN workspace; `keepAliveEpoch` still evicts all on account switch.
 */
export const KEEP_ALIVE_MAX_DESKTOP = 12

export function resolveKeepAliveMax(isDesktop: boolean): number {
  return isDesktop ? KEEP_ALIVE_MAX_DESKTOP : KEEP_ALIVE_MAX
}

const keepAliveEpoch = ref(0)
let listenersInstalled = false

function ensureEpochListeners(): void {
  if (listenersInstalled || typeof window === 'undefined') return
  listenersInstalled = true
  const onReset = () => {
    keepAliveEpoch.value += 1
  }
  window.addEventListener('mh:account-cleared', onReset)
  window.addEventListener('mh:session-ended', onReset)
}

/**
 * Reactive epoch key for `<KeepAlive>` eviction. Bumping this destroys all
 * cached view instances immediately (e.g., on sign-out, account switch, or
 * Personal <-> Super-Admin transition) without coupling `KeyedRouterView` to
 * Pinia.
 */
export function useKeepAliveEpoch(): Readonly<Ref<number>> {
  ensureEpochListeners()
  return readonly(keepAliveEpoch)
}

/** Atomically evicts every `<KeepAlive>` view AND every SWR cache entry. */
export function resetKeepAliveViews(): void {
  ensureEpochListeners()
  clearAllSwrCaches()
  keepAliveEpoch.value += 1
}

/**
 * Tracks whether the current view is actively visible (not deactivated inside
 * `<KeepAlive>` and not unmounted). Use to gate `route.query` / `route.params`
 * watchers and pause background timers/listeners while hidden.
 */
export function useViewActive() {
  const isActive = ref(true)
  const activateCbs: Array<() => void> = []
  const deactivateCbs: Array<() => void> = []

  onMounted(() => {
    isActive.value = true
  })

  onActivated(() => {
    isActive.value = true
    for (const cb of activateCbs) cb()
  })

  onDeactivated(() => {
    isActive.value = false
    for (const cb of deactivateCbs) cb()
  })

  onBeforeUnmount(() => {
    isActive.value = false
  })

  return {
    isActive: readonly(isActive),
    onActivate(cb: () => void) {
      activateCbs.push(cb)
    },
    onDeactivate(cb: () => void) {
      deactivateCbs.push(cb)
    },
  }
}

export interface DeferredMountOptions {
  /** Number of animation frames to wait before flipping `ready` to `true` (default 1). */
  frames?: number
  /** Resolve immediately under unit tests so existing jsdom assertions stay deterministic. */
  immediateInTest?: boolean
}

/**
 * Schedules `cb` AFTER the current frame's paint opportunity completes
 * (`requestAnimationFrame` -> `MessageChannel` / `setTimeout(0)` macrotask).
 *
 * Unlike a bare single `requestAnimationFrame` — which runs BEFORE style,
 * layout, and paint of the current frame — crossing into a post-rAF macrotask
 * lets the lightweight shell commit and paint first, then runs heavy mounts
 * or background revalidation on the next turn. Returns an idempotent cancel fn.
 */
export function scheduleAfterPaint(cb: () => void): () => void {
  let cancelled = false
  let rafId: number | null = null
  let timerId: ReturnType<typeof setTimeout> | null = null
  let channel: MessageChannel | null = null

  const cancel = () => {
    cancelled = true
    if (rafId !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(rafId)
      rafId = null
    }
    if (timerId !== null) {
      clearTimeout(timerId)
      timerId = null
    }
    if (channel) {
      channel.port1.onmessage = null
      channel = null
    }
  }

  const runAfterPaintTask = () => {
    if (cancelled) return
    if (typeof MessageChannel === 'function') {
      channel = new MessageChannel()
      channel.port1.onmessage = () => {
        if (channel) {
          channel.port1.onmessage = null
          channel = null
        }
        if (!cancelled) cb()
      }
      channel.port2.postMessage(null)
    } else {
      timerId = setTimeout(() => {
        timerId = null
        if (!cancelled) cb()
      }, 0)
    }
  }

  if (typeof requestAnimationFrame === 'function') {
    rafId = requestAnimationFrame(() => {
      rafId = null
      runAfterPaintTask()
    })
  } else {
    runAfterPaintTask()
  }

  return cancel
}

/**
 * Frame-slicing helper: lets lightweight chrome/headers/KPIs commit and paint
 * on frame 0, then mounts heavy subtrees (WebGL globe, D3 charts, dense tables)
 * genuinely AFTER that paint opportunity without stalling sidebar click feedback.
 */
export function useDeferredMount(options: DeferredMountOptions = {}): Readonly<Ref<boolean>> {
  const frames = Math.max(0, Math.trunc(options.frames ?? 1))
  const immediateInTest = options.immediateInTest ?? true
  const isTestEnv =
    typeof import.meta !== 'undefined' &&
    Boolean((import.meta as unknown as { env?: { MODE?: string; VITEST?: boolean } }).env?.MODE === 'test' ||
      (import.meta as unknown as { env?: { VITEST?: boolean } }).env?.VITEST)

  const shouldResolveSync =
    frames === 0 ||
    (immediateInTest && isTestEnv) ||
    typeof requestAnimationFrame !== 'function'

  const ready = ref(shouldResolveSync)
  let rafId: number | null = null
  let cancelPostPaint: (() => void) | null = null
  let cancelled = false

  const cancel = () => {
    if (rafId !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(rafId)
      rafId = null
    }
    if (cancelPostPaint) {
      cancelPostPaint()
      cancelPostPaint = null
    }
  }

  const schedule = () => {
    if (ready.value || cancelled || typeof requestAnimationFrame !== 'function') return
    cancel()
    let remaining = frames
    const step = () => {
      rafId = null
      if (cancelled) return
      remaining -= 1
      if (remaining <= 0) {
        cancelPostPaint = scheduleAfterPaint(() => {
          cancelPostPaint = null
          if (!cancelled) ready.value = true
        })
        return
      }
      rafId = requestAnimationFrame(step)
    }
    if (remaining <= 1) {
      cancelPostPaint = scheduleAfterPaint(() => {
        cancelPostPaint = null
        if (!cancelled) ready.value = true
      })
    } else {
      rafId = requestAnimationFrame(step)
    }
  }

  onMounted(schedule)
  onActivated(schedule)
  onDeactivated(cancel)
  onBeforeUnmount(() => {
    cancelled = true
    cancel()
  })

  return readonly(ready)
}

export interface DeferredTabOptions {
  /** Resolve synchronously under Vitest so existing unit tests stay deterministic. */
  immediateInTest?: boolean
  /** Keep visited tabs marked warm so revisiting cached `v-show` panels is 0ms. */
  trackWarm?: boolean
}

/**
 * Two-phase non-blocking inner tab switcher:
 *  - `sourceTab` updates immediately on Frame 0 so the clicked tab highlights
 *    and a lightweight loading shell paints with 0ms freeze.
 *  - `renderedTab` commits genuinely AFTER that paint completes
 *    (`scheduleAfterPaint`), mounting heavy subtrees (ProxyVirtualGrid,
 *    VpnRulesPanel, VpnSettingsPanel, 3D Globe, etc.) without stalling click
 *    feedback.
 */
export function useDeferredTab<T extends string>(
  sourceTab: Ref<T>,
  options: DeferredTabOptions = {},
) {
  const immediateInTest = options.immediateInTest ?? true
  const trackWarm = options.trackWarm ?? true
  const isTestEnv =
    typeof import.meta !== 'undefined' &&
    Boolean(
      (import.meta as unknown as { env?: { MODE?: string; VITEST?: boolean } }).env?.MODE ===
        'test' ||
        (import.meta as unknown as { env?: { VITEST?: boolean } }).env?.VITEST,
    )
  const syncMode = (immediateInTest && isTestEnv) || typeof requestAnimationFrame !== 'function'

  const renderedTab = ref(sourceTab.value) as Ref<T>
  const warmTabs = shallowRef<Set<T>>(new Set([sourceTab.value]))
  let cancelPending: (() => void) | null = null

  const markWarm = (key: T) => {
    if (!warmTabs.value.has(key)) {
      const nextSet = new Set(warmTabs.value)
      nextSet.add(key)
      warmTabs.value = nextSet
    }
  }

  const cancel = () => {
    if (cancelPending) {
      cancelPending()
      cancelPending = null
    }
  }

  watch(sourceTab, (next) => {
    cancel()
    if (syncMode || (trackWarm && warmTabs.value.has(next))) {
      renderedTab.value = next
      markWarm(next)
      return
    }
    cancelPending = scheduleAfterPaint(() => {
      cancelPending = null
      renderedTab.value = next
      markWarm(next)
    })
  })

  onActivated(() => {
    if (renderedTab.value !== sourceTab.value) {
      cancel()
      if (syncMode || (trackWarm && warmTabs.value.has(sourceTab.value))) {
        renderedTab.value = sourceTab.value
        markWarm(sourceTab.value)
        return
      }
      cancelPending = scheduleAfterPaint(() => {
        cancelPending = null
        renderedTab.value = sourceTab.value
        markWarm(sourceTab.value)
      })
    }
  })

  onDeactivated(cancel)
  onBeforeUnmount(cancel)

  const isSwitching = computed(() => renderedTab.value !== sourceTab.value)
  const isWarm = (key: T) => warmTabs.value.has(key)
  const resetWarm = (keep?: T) => {
    cancel()
    const base = keep ?? sourceTab.value
    renderedTab.value = sourceTab.value
    warmTabs.value = new Set([base])
  }

  return {
    renderedTab: readonly(renderedTab) as Readonly<Ref<T>>,
    isSwitching,
    isWarm,
    resetWarm,
  }
}

/**
 * Progressive-enhancement wrapper around the native View Transitions API
 * (`document.startViewTransition`). Respects `prefers-reduced-motion: reduce`
 * and degrades seamlessly on engines without View Transitions.
 */
export function runViewTransition(update: () => void | Promise<void>): Promise<void> {
  if (typeof document === 'undefined') {
    return Promise.resolve(update()).then(() => undefined)
  }
  const prefersReduced =
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches

  const docWithVT = document as Document & {
    startViewTransition?: (cb: () => void | Promise<void>) => { finished: Promise<void> }
  }

  if (prefersReduced || typeof docWithVT.startViewTransition !== 'function') {
    return Promise.resolve(update()).then(() => undefined)
  }

  try {
    const transition = docWithVT.startViewTransition(update)
    return transition.finished.catch(() => undefined)
  } catch {
    return Promise.resolve(update()).then(() => undefined)
  }
}
