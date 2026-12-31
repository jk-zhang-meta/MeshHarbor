// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Concurrent zero-freeze router context for MeshHarbor 9.0.0 Desktop UI.
 *
 * Pattern:
 * - `selectedRoute` updates synchronously on Frame 0 so sidebar highlight,
 *   active tab indicators, and header title respond in < 16 ms.
 * - `committedRoute` updates inside React 19 `startTransition` so heavy screens
 *   never freeze user clicks or swallow follow-up navigation clicks.
 */
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  useTransition,
  type ReactNode,
} from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  desktopApi,
  getAccountEpoch,
  isDesktopGameBoostSupported,
  isDesktopSafeBrowserSupported,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type DesktopDevicesPage,
} from '@/platform'
import {
  formatHashUrl,
  parseRouteInput,
  type DesktopRouteId,
  type ParsedRouteLocation,
} from './routes'

export interface RouterContextValue {
  /** Frame-0 selected route (drives immediate sidebar active pill & title). */
  selectedRoute: DesktopRouteId
  /** Transition-committed route rendered inside the workspace viewport. */
  committedRoute: DesktopRouteId
  /** Query parameters attached to the current route (e.g. `?tab=proxies`, `?focus=join`). */
  params: Record<string, string>
  /** True while React 19 concurrent transition is preparing the incoming screen. */
  isRoutePending: boolean
  /** Whether Game Boost is supported on this desktop OS (Windows only). */
  gameBoostSupported: boolean
  /** Whether Safe Isolated Browser is supported (macOS & Windows only). */
  safeBrowserSupported: boolean
  /** True ONLY when the shared own-devices page reports `superadmin_device === true`. */
  superadminDevice: boolean
  /** True once the current account epoch's own-devices capability check has settled. */
  superadminResolved: boolean
  /** Immediately clear global queries, downgrade cached superadmin flag, and leave `/superadmin`. */
  revokeSuperadminAccess: () => void
  /** Navigate immediately (Frame-0 highlight + concurrent screen transition). */
  navigate: (route: DesktopRouteId, params?: Record<string, string | undefined>) => void
  /** Navigate from a raw Rust tray / hash path string (e.g. `"/vpn?tab=proxies"`). */
  navigatePath: (rawPath: string) => void
  /** Update query parameters on the active route without re-transitioning the route. */
  setRouteParams: (patch: Record<string, string | undefined>) => void
}

const RouterContext = createContext<RouterContextValue | null>(null)

function isGlobalDevicesPageQueryKey(key: readonly unknown[]): boolean {
  return (
    key[0] === 'daemon' &&
    key[2] === 'devices' &&
    key[3] === 'page' &&
    key[6] === 'all'
  )
}

function readInitialLocation(
  gameBoostSupported: boolean,
  safeBrowserSupported: boolean,
): ParsedRouteLocation {
  if (typeof window === 'undefined') {
    return { route: 'overview', params: {} }
  }
  const hash = window.location.hash
  if (hash && hash.length > 1) {
    // Allow initial `#/superadmin` to wait for the shared own-devices check;
    // AppShell blocks mounting SuperadminPage until `superadminDevice === true`
    // and RouterProvider redirects immediately to `/devices` if unauthorized.
    return parseRouteInput(hash, gameBoostSupported, safeBrowserSupported, true)
  }
  return { route: 'overview', params: {} }
}

export function RouterProvider({ children }: { children: ReactNode }) {
  const gameBoostSupported = isDesktopGameBoostSupported()
  const safeBrowserSupported = isDesktopSafeBrowserSupported()
  const queryClient = useQueryClient()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()

  const initial = useMemo(
    () => readInitialLocation(gameBoostSupported, safeBrowserSupported),
    [gameBoostSupported, safeBrowserSupported],
  )

  const [selectedRoute, setSelectedRoute] = useState<DesktopRouteId>(initial.route)
  const [committedRoute, setCommittedRoute] = useState<DesktopRouteId>(initial.route)
  const [params, setParams] = useState<Record<string, string>>(initial.params)
  const [isRoutePending, startTransition] = useTransition()
  const prevEpochRef = useRef(epoch)

  // Shared own-devices query (epoch-fenced) — single authoritative source of
  // `superadmin_device` across Sidebar, AppShell, CommandPalette, and default views.
  const ownDevicesQuery = useQuery({
    queryKey: queryKeys.daemon.devicesPage(epoch, 1, 100, 'own'),
    queryFn: async ({ signal }) => {
      const res = await desktopApi.daemon.getDevicesPage(1, 100, 'own')
      if (signal.aborted) {
        throw new DOMException('Aborted', 'AbortError')
      }
      return res
    },
    refetchInterval: visible ? 15_000 : false,
    staleTime: 8_000,
  })

  const superadminDevice = ownDevicesQuery.data?.superadmin_device === true
  const superadminResolved =
    ownDevicesQuery.data !== undefined || ownDevicesQuery.isError

  const cancelAndClearGlobalQueries = useCallback(() => {
    void queryClient.cancelQueries({
      predicate: (query) => isGlobalDevicesPageQueryKey(query.queryKey),
    })
    queryClient.removeQueries({
      predicate: (query) => isGlobalDevicesPageQueryKey(query.queryKey),
    })
  }, [queryClient])

  const applyParsedLocation = useCallback(
    (parsed: ParsedRouteLocation, syncHash: boolean) => {
      setSelectedRoute(parsed.route)
      if (syncHash && typeof window !== 'undefined') {
        const nextHash = formatHashUrl(parsed.route, parsed.params)
        if (window.location.hash !== nextHash) {
          window.history.replaceState(null, '', nextHash)
        }
      }
      desktopApi.lifecycle.reportRoute(`/${parsed.route}`)
      startTransition(() => {
        setCommittedRoute(parsed.route)
        setParams(parsed.params)
      })
    },
    [],
  )

  const revokeSuperadminAccess = useCallback(() => {
    const activeEpoch = getAccountEpoch()
    cancelAndClearGlobalQueries()
    const ownKey = queryKeys.daemon.devicesPage(activeEpoch, 1, 100, 'own')
    queryClient.setQueryData<DesktopDevicesPage | undefined>(ownKey, (prev) => {
      if (!prev) {
        return {
          items: [],
          total: 0,
          page: 1,
          per_page: 100,
          total_pages: 1,
          superadmin_device: false,
        }
      }
      const ownOnly = prev.items.filter((d) => !d.is_cross_tenant && !d.is_guest)
      return {
        ...prev,
        items: ownOnly,
        total: ownOnly.length,
        superadmin_device: false,
      }
    })
    applyParsedLocation({ route: 'devices', params: {} }, true)
  }, [applyParsedLocation, cancelAndClearGlobalQueries, queryClient])

  const navigate = useCallback(
    (route: DesktopRouteId, nextParams?: Record<string, string | undefined>) => {
      let safeRoute: DesktopRouteId = route
      if (safeRoute === 'game-boost' && !gameBoostSupported) safeRoute = 'overview'
      if (safeRoute === 'safe-browser' && !safeBrowserSupported) safeRoute = 'overview'
      if (safeRoute === 'superadmin' && !superadminDevice) safeRoute = 'devices'
      const cleanParams: Record<string, string> = {}
      if (nextParams) {
        for (const [k, v] of Object.entries(nextParams)) {
          if (v !== undefined && v !== '') cleanParams[k] = v
        }
      }
      applyParsedLocation({ route: safeRoute, params: cleanParams }, true)
    },
    [applyParsedLocation, gameBoostSupported, safeBrowserSupported, superadminDevice],
  )

  const navigatePath = useCallback(
    (rawPath: string) => {
      const parsed = parseRouteInput(
        rawPath,
        gameBoostSupported,
        safeBrowserSupported,
        superadminDevice,
      )
      applyParsedLocation(parsed, true)
    },
    [applyParsedLocation, gameBoostSupported, safeBrowserSupported, superadminDevice],
  )

  const setRouteParams = useCallback(
    (patch: Record<string, string | undefined>) => {
      setParams((prev) => {
        const next: Record<string, string> = { ...prev }
        for (const [k, v] of Object.entries(patch)) {
          if (v === undefined || v === '') delete next[k]
          else next[k] = v
        }
        if (typeof window !== 'undefined') {
          const nextHash = formatHashUrl(selectedRoute, next)
          if (window.location.hash !== nextHash) {
            window.history.replaceState(null, '', nextHash)
          }
        }
        return next
      })
    },
    [selectedRoute],
  )

  // On account switch, immediately cancel/clear global queries and leave `/superadmin`.
  useEffect(() => {
    if (prevEpochRef.current === epoch) return
    prevEpochRef.current = epoch
    cancelAndClearGlobalQueries()
    if (selectedRoute === 'superadmin' || committedRoute === 'superadmin') {
      applyParsedLocation({ route: 'devices', params: {} }, true)
    }
  }, [applyParsedLocation, cancelAndClearGlobalQueries, committedRoute, epoch, selectedRoute])

  // Whenever superadmin capability settles as false (or downgrades), cancel global
  // queries and redirect away from `/superadmin` to `/devices`.
  useEffect(() => {
    if (!superadminResolved || superadminDevice) return
    cancelAndClearGlobalQueries()
    if (selectedRoute === 'superadmin' || committedRoute === 'superadmin') {
      applyParsedLocation({ route: 'devices', params: {} }, true)
    }
  }, [
    applyParsedLocation,
    cancelAndClearGlobalQueries,
    committedRoute,
    selectedRoute,
    superadminDevice,
    superadminResolved,
  ])

  // Listen to external hashchange (browser back/forward or Playwright direct hash jump).
  useEffect(() => {
    if (typeof window === 'undefined') return
    const onHashChange = () => {
      const parsed = parseRouteInput(
        window.location.hash,
        gameBoostSupported,
        safeBrowserSupported,
        superadminDevice,
      )
      applyParsedLocation(parsed, !superadminDevice && window.location.hash.includes('superadmin'))
    }
    window.addEventListener('hashchange', onHashChange)
    return () => window.removeEventListener('hashchange', onHashChange)
  }, [applyParsedLocation, gameBoostSupported, safeBrowserSupported, superadminDevice])

  // Report initial active route to Rust window coordinator.
  useEffect(() => {
    desktopApi.lifecycle.reportRoute(`/${initial.route}`)
  }, [initial.route])

  const value = useMemo<RouterContextValue>(
    () => ({
      selectedRoute,
      committedRoute,
      params,
      isRoutePending,
      gameBoostSupported,
      safeBrowserSupported,
      superadminDevice,
      superadminResolved,
      revokeSuperadminAccess,
      navigate,
      navigatePath,
      setRouteParams,
    }),
    [
      selectedRoute,
      committedRoute,
      params,
      isRoutePending,
      gameBoostSupported,
      safeBrowserSupported,
      superadminDevice,
      superadminResolved,
      revokeSuperadminAccess,
      navigate,
      navigatePath,
      setRouteParams,
    ],
  )

  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>
}

export function useDesktopRouter(): RouterContextValue {
  const ctx = useContext(RouterContext)
  if (!ctx) {
    throw new Error('useDesktopRouter must be used inside <RouterProvider>')
  }
  return ctx
}

export function useOptionalDesktopRouter(): RouterContextValue | null {
  return useContext(RouterContext)
}
