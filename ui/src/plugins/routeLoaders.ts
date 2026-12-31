// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
type ModuleLoader = () => Promise<unknown>

/**
 * Memoizes a dynamic `import()` so prefetching a route chunk warms the exact
 * module loader used by `vue-router` without duplicate work. If a chunk load
 * rejects (e.g., transient network error), the entry is cleared so a retry works.
 */
function onceLoader(loader: ModuleLoader): ModuleLoader {
  let cached: Promise<unknown> | null = null
  return () => {
    if (!cached) {
      cached = loader().catch((err) => {
        cached = null
        throw err
      })
    }
    return cached
  }
}

const isDesktopBuild =
  (typeof __MH_BUILD_TARGET__ !== 'undefined' ? __MH_BUILD_TARGET__ : 'workspace-web') === 'desktop'
const superAdminBuild =
  typeof __MH_ENABLE_SUPERADMIN__ !== 'undefined'
    ? Boolean(__MH_ENABLE_SUPERADMIN__)
    : !isDesktopBuild &&
      (typeof __MH_BUILD_TARGET__ === 'undefined' || __MH_BUILD_TARGET__ === 'workspace-web')

// Shared named route loaders — single source of truth for router.ts AND hover prefetch.
export const routeLoaders = {
  // Desktop local-first routes
  desktopOverview: onceLoader(() => import('@/views/desktop/DesktopOverviewView.vue')),
  desktopDevices: onceLoader(() => import('@/views/desktop/DesktopDevicesView.vue')),
  desktopVpn: onceLoader(() => import('@/views/vpn/DesktopVpnView.vue')),
  desktopGameBoost: onceLoader(() => import('@/views/desktop/DesktopGameBoostView.vue')),
  desktopSafeBrowser: onceLoader(() => import('@/views/desktop/DesktopSafeBrowserView.vue')),
  desktopSharing: onceLoader(() => import('@/views/desktop/DesktopSharingView.vue')),
  desktopGpu: onceLoader(() => import('@/views/desktop/DesktopGpuView.vue')),
  desktopOnboarding: onceLoader(() => import('@/views/desktop/DesktopOnboardingView.vue')),
  desktopSettings: onceLoader(() => import('@/views/desktop/DesktopSettingsView.vue')),

  // Shared Desktop + Web modules
  quickDrop: onceLoader(() => import('@/views/quickdrop/QuickDropView.vue')),
  clipboard: onceLoader(() => import('@/views/quickdrop/ClipboardView.vue')),
  forwards: onceLoader(() => import('@/views/network/ForwardsView.vue')),
  alerts: onceLoader(() => import('@/views/monitoring/AlertsView.vue')),

  // Web routes
  webDashboard: onceLoader(() => import('@/views/dashboard/DashboardView.vue')),
  tenantDashboard: onceLoader(() => import('@/views/dashboard/TenantDashboard.vue')),
  personalDevices: onceLoader(() => import('@/views/account/PersonalDevicesView.vue')),
  devices: onceLoader(() => import('@/views/devices/DevicesView.vue')),
  managementDevices: onceLoader(() => import('@/views/devices/ManagementDevicesView.vue')),
  sharing: onceLoader(() => import('@/views/sharing/SharingInvitationsView.vue')),
  gpuServers: onceLoader(() => import('@/views/gpu/GpuServersView.vue')),
  terminalHub: onceLoader(() => import('@/views/terminal/TerminalHub.vue')),
  webVpn: onceLoader(() => import('@/views/vpn/VpnView.vue')),
  webGameBoost: onceLoader(() => import('@/views/vpn/WebGameBoostView.vue')),
  publicIngress: onceLoader(() => import('@/views/ingress/PublicIngressView.vue')),
  networkPanel: onceLoader(() => import('@/views/network/NetworkPanel.vue')),
  monitoringPanel: onceLoader(() => import('@/views/monitoring/MonitoringPanel.vue')),
  monitoringLive: onceLoader(() => import('@/views/monitoring/LiveMonitoringTab.vue')),
  monitoringHistory: onceLoader(() => import('@/views/monitoring/MonitoringHistoryTab.vue')),
  monitoringExec: onceLoader(() => import('@/components/admin/ExecAuditSection.vue')),

  // Dedicated Web Superadmin Console — available in ALL Web builds (workspace-web & personal-web)
  // whenever logged into a superadmin account; strictly excluded from desktop builds.
  superadmin: !isDesktopBuild
    ? onceLoader(() => import('@/views/admin/SuperadminView.vue'))
    : null,

  // Super-Admin routes — strictly guarded by compile-time `superAdminBuild` so
  // desktop bundles exclude them cleanly (`verifyDesktopBundle`).
  platformAccounts: superAdminBuild
    ? onceLoader(() => import('@/views/admin/PlatformAccountsView.vue'))
    : null,
  accountApproval: superAdminBuild
    ? onceLoader(() => import('@/views/account/AccountApprovalView.vue'))
    : null,
  observability: superAdminBuild
    ? onceLoader(() => import('@/views/observability/ObservabilityView.vue'))
    : null,
  organizationPanel: superAdminBuild
    ? onceLoader(() => import('@/views/admin/OrganizationPanel.vue'))
    : null,
} as const

export const loadVpnView = isDesktopBuild ? routeLoaders.desktopVpn : routeLoaders.webVpn
export const loadOverviewView = isDesktopBuild
  ? routeLoaders.desktopOverview
  : routeLoaders.webDashboard

/** Maps a target route path to the chunk loader(s) to warm ahead of navigation. */
export function resolveLoadersForPath(rawPath: string): ModuleLoader[] {
  const path = rawPath.split(/[?#]/, 1)[0] || '/'

  // Desktop local shortcuts
  if (path === '/overview') return [loadOverviewView]
  if (path === '/devices') return [routeLoaders.desktopDevices]
  if (path === '/vpn') return [loadVpnView]
  if (path === '/game-boost') return [routeLoaders.desktopGameBoost]
  if (path === '/safe-browser') return [routeLoaders.desktopSafeBrowser]
  if (path === '/sharing') return [routeLoaders.desktopSharing]
  if (path === '/gpu') return [routeLoaders.desktopGpu]
  if (path === '/onboarding' || path === '/welcome') return [routeLoaders.desktopOnboarding]
  if (path === '/settings') return [routeLoaders.desktopSettings]
  if (path === '/quickdrop') return [routeLoaders.quickDrop]
  if (path === '/clipboard') return [routeLoaders.clipboard]
  if (path === '/forwards') return [routeLoaders.forwards]
  if (path === '/alerts') return [routeLoaders.alerts]

  // Super-admin root shortcuts
  if (path === '/superadmin') return routeLoaders.superadmin ? [routeLoaders.superadmin] : []
  if (path === '/accounts') return routeLoaders.platformAccounts ? [routeLoaders.platformAccounts] : []
  if (path === '/observability') return routeLoaders.observability ? [routeLoaders.observability] : []

  // Web tenant routes (`/tenant/:tid/...`)
  const tenantMatch = /^\/tenant\/[^/]+(?:\/(.*))?$/.exec(path)
  if (tenantMatch) {
    const sub = (tenantMatch[1] || '').replace(/\/+$/, '')
    if (!sub) return [routeLoaders.tenantDashboard]
    if (sub === 'devices') return [routeLoaders.devices]
    if (sub === 'management-devices') return [routeLoaders.managementDevices]
    if (sub === 'superadmin') return routeLoaders.superadmin ? [routeLoaders.superadmin] : []
    if (sub === 'sharing') return [routeLoaders.sharing]
    if (sub === 'gpu') return [routeLoaders.gpuServers]
    if (sub === 'terminal') return [routeLoaders.terminalHub]
    if (sub === 'vpn') return [loadVpnView]
    if (sub === 'game-boost') return [routeLoaders.webGameBoost]
    if (sub === 'public-ingress') return [routeLoaders.publicIngress]
    if (sub === 'quickdrop') return [routeLoaders.quickDrop]
    if (sub === 'clipboard') return [routeLoaders.clipboard]
    if (sub === 'forwards') return [routeLoaders.forwards]
    if (sub.startsWith('network')) return [routeLoaders.networkPanel]
    if (sub === 'monitoring' || sub === 'monitoring/live') {
      return [routeLoaders.monitoringPanel, routeLoaders.monitoringLive]
    }
    if (sub === 'monitoring/history') {
      return [routeLoaders.monitoringPanel, routeLoaders.monitoringHistory]
    }
    if (sub === 'monitoring/exec') {
      return [routeLoaders.monitoringPanel, routeLoaders.monitoringExec]
    }
    if (sub === 'monitoring/alerts') {
      return [routeLoaders.monitoringPanel, routeLoaders.alerts]
    }
    if (sub.startsWith('admin')) {
      return routeLoaders.organizationPanel ? [routeLoaders.organizationPanel] : []
    }
  }

  if (path === '/my-devices' || path === '/device-shares') return [routeLoaders.personalDevices]
  if (path === '/') return [routeLoaders.webDashboard]
  return []
}

/** Immediately warms all JS/CSS chunks for `path` (silent on failure). */
export function prefetchRouteChunks(path: string): void {
  const loaders = resolveLoadersForPath(path)
  for (const load of loaders) {
    void load().catch(() => {})
  }
}

export interface IntentPrefetchOptions {
  /** Debounce for pointerenter hover intent (default 60ms). */
  hoverDelayMs?: number
  /** Optional data warmer invoked alongside chunk prefetch. */
  warmData?: (path: string) => void
}

/**
 * Manages sidebar/link hover & pointerdown intent prefetching cleanly without
 * firing storms when the pointer sweeps rapidly across nav items.
 */
export function createIntentPrefetcher(options: IntentPrefetchOptions = {}) {
  const hoverDelayMs = options.hoverDelayMs ?? 60
  let hoverTimer: ReturnType<typeof setTimeout> | null = null
  let pendingPath: string | null = null

  const cancel = () => {
    if (hoverTimer !== null) {
      clearTimeout(hoverTimer)
      hoverTimer = null
    }
    pendingPath = null
  }

  const triggerNow = (path: string) => {
    if (!path) return
    cancel()
    prefetchRouteChunks(path)
    try {
      options.warmData?.(path)
    } catch {
      // Data prefetch is best-effort only.
    }
  }

  const onHover = (path: string) => {
    if (!path) return
    if (pendingPath === path && hoverTimer !== null) return
    cancel()
    pendingPath = path
    hoverTimer = setTimeout(() => {
      hoverTimer = null
      pendingPath = null
      prefetchRouteChunks(path)
      try {
        options.warmData?.(path)
      } catch {
        // Best-effort only.
      }
    }, hoverDelayMs)
  }

  return {
    onHover,
    onIntent: triggerNow,
    cancel,
  }
}

/**
 * Low-priority idle chunk pre-warming for the highest-frequency sibling tabs
 * after initial first paint completes. Returns a cancel handle for unmount.
 */
export function scheduleIdleChunkWarmup(paths: readonly string[]): () => void {
  if (typeof window === 'undefined' || paths.length === 0) return () => {}
  // Respect metered/slow connections on web browsers.
  const conn = (navigator as unknown as { connection?: { saveData?: boolean; effectiveType?: string } })
    .connection
  if (conn?.saveData || conn?.effectiveType === '2g' || conn?.effectiveType === 'slow-2g') {
    return () => {}
  }

  let cancelled = false
  let idleId: number | null = null
  let timerId: ReturnType<typeof setTimeout> | null = null
  let idx = 0

  const step = async () => {
    if (cancelled || idx >= paths.length) return
    const nextPath = paths[idx++]
    const loaders = resolveLoadersForPath(nextPath)
    // Await each route's chunk imports serially so background warming never
    // overlaps multiple module parse/eval bursts with early user clicks.
    await Promise.allSettled(loaders.map((load) => load()))
    if (!cancelled && idx < paths.length) {
      queueNext(180)
    }
  }

  const queueNext = (delayMs: number) => {
    if (cancelled) return
    timerId = setTimeout(() => {
      timerId = null
      if (cancelled) return
      const ric = (window as unknown as {
        requestIdleCallback?: (cb: () => void, opts?: { timeout: number }) => number
      }).requestIdleCallback
      if (typeof ric === 'function') {
        idleId = ric(() => {
          idleId = null
          void step()
        }, { timeout: 2000 })
      } else {
        void step()
      }
    }, delayMs)
  }

  queueNext(900)

  return () => {
    cancelled = true
    if (timerId !== null) {
      clearTimeout(timerId)
      timerId = null
    }
    const cic = (window as unknown as { cancelIdleCallback?: (id: number) => void })
      .cancelIdleCallback
    if (idleId !== null && typeof cic === 'function') {
      cic(idleId)
      idleId = null
    }
  }
}
