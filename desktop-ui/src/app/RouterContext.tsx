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
  useState,
  useTransition,
  type ReactNode,
} from 'react'
import { desktopApi, isDesktopGameBoostSupported, isDesktopSafeBrowserSupported } from '@/platform'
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
  /** Navigate immediately (Frame-0 highlight + concurrent screen transition). */
  navigate: (route: DesktopRouteId, params?: Record<string, string | undefined>) => void
  /** Navigate from a raw Rust tray / hash path string (e.g. `"/vpn?tab=proxies"`). */
  navigatePath: (rawPath: string) => void
  /** Update query parameters on the active route without re-transitioning the route. */
  setRouteParams: (patch: Record<string, string | undefined>) => void
}

const RouterContext = createContext<RouterContextValue | null>(null)

function readInitialLocation(
  gameBoostSupported: boolean,
  safeBrowserSupported: boolean,
): ParsedRouteLocation {
  if (typeof window === 'undefined') {
    return { route: 'overview', params: {} }
  }
  const hash = window.location.hash
  if (hash && hash.length > 1) {
    return parseRouteInput(hash, gameBoostSupported, safeBrowserSupported)
  }
  return { route: 'overview', params: {} }
}

export function RouterProvider({ children }: { children: ReactNode }) {
  const gameBoostSupported = isDesktopGameBoostSupported()
  const safeBrowserSupported = isDesktopSafeBrowserSupported()
  const initial = useMemo(
    () => readInitialLocation(gameBoostSupported, safeBrowserSupported),
    [gameBoostSupported, safeBrowserSupported],
  )

  const [selectedRoute, setSelectedRoute] = useState<DesktopRouteId>(initial.route)
  const [committedRoute, setCommittedRoute] = useState<DesktopRouteId>(initial.route)
  const [params, setParams] = useState<Record<string, string>>(initial.params)
  const [isRoutePending, startTransition] = useTransition()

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

  const navigate = useCallback(
    (route: DesktopRouteId, nextParams?: Record<string, string | undefined>) => {
      let safeRoute: DesktopRouteId = route
      if (safeRoute === 'game-boost' && !gameBoostSupported) safeRoute = 'overview'
      if (safeRoute === 'safe-browser' && !safeBrowserSupported) safeRoute = 'overview'
      const cleanParams: Record<string, string> = {}
      if (nextParams) {
        for (const [k, v] of Object.entries(nextParams)) {
          if (v !== undefined && v !== '') cleanParams[k] = v
        }
      }
      applyParsedLocation({ route: safeRoute, params: cleanParams }, true)
    },
    [applyParsedLocation, gameBoostSupported, safeBrowserSupported],
  )

  const navigatePath = useCallback(
    (rawPath: string) => {
      const parsed = parseRouteInput(rawPath, gameBoostSupported, safeBrowserSupported)
      applyParsedLocation(parsed, true)
    },
    [applyParsedLocation, gameBoostSupported, safeBrowserSupported],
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

  // Listen to external hashchange (browser back/forward or Playwright direct hash jump).
  useEffect(() => {
    if (typeof window === 'undefined') return
    const onHashChange = () => {
      const parsed = parseRouteInput(window.location.hash, gameBoostSupported, safeBrowserSupported)
      applyParsedLocation(parsed, false)
    }
    window.addEventListener('hashchange', onHashChange)
    return () => window.removeEventListener('hashchange', onHashChange)
  }, [applyParsedLocation, gameBoostSupported, safeBrowserSupported])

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
