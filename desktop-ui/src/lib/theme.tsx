// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Theme provider (`light` / `dark`) for MeshHarbor 9.0.0 Desktop UI.
 *
 * Resolution order:
 * 1. `window.__MH_INITIAL_APPEARANCE__` (injected by Rust `window_mgr.rs` pre-paint)
 * 2. `localStorage('meshharbor-theme')`
 * 3. `window.matchMedia('(prefers-color-scheme: dark)')`
 *
 * Applies `data-mh-theme` attribute & `colorScheme` on `document.documentElement`
 * and synchronizes changes to Rust via `desktopApi.daemon.setAppearance(mode)`.
 */
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react'
import { desktopApi } from '@/platform/ipc'

export type ThemeMode = 'light' | 'dark'

export interface ThemeContextValue {
  theme: ThemeMode
  isDark: boolean
  setTheme: (mode: ThemeMode) => void
  toggleTheme: () => void
}

const STORAGE_KEY = 'meshharbor-theme'

function parseThemeMode(raw: unknown): ThemeMode | null {
  if (typeof raw !== 'string') return null
  const clean = raw.trim().toLowerCase()
  if (clean === 'dark') return 'dark'
  if (clean === 'light') return 'light'
  return null
}

function resolveInitialTheme(): ThemeMode {
  if (typeof globalThis !== 'undefined') {
    const injected = parseThemeMode(
      (globalThis as unknown as { __MH_INITIAL_APPEARANCE__?: unknown }).__MH_INITIAL_APPEARANCE__,
    )
    if (injected) return injected
  }
  try {
    const saved = parseThemeMode(globalThis.localStorage?.getItem(STORAGE_KEY))
    if (saved) return saved
  } catch {
    /* ignore */
  }
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    if (window.matchMedia('(prefers-color-scheme: dark)').matches) {
      return 'dark'
    }
  }
  return 'light'
}

function applyThemeToDocument(mode: ThemeMode): void {
  if (typeof document === 'undefined') return
  const root = document.documentElement
  root.setAttribute('data-mh-theme', mode)
  root.style.colorScheme = mode
}

const ThemeContext = createContext<ThemeContextValue | null>(null)

export interface ThemeProviderProps {
  children: ReactNode
  initialTheme?: ThemeMode
}

export function ThemeProvider({ children, initialTheme }: ThemeProviderProps) {
  const [theme, setThemeState] = useState<ThemeMode>(() => {
    const initial = initialTheme ?? resolveInitialTheme()
    applyThemeToDocument(initial)
    return initial
  })

  useEffect(() => {
    applyThemeToDocument(theme)
  }, [theme])

  useEffect(() => {
    let active = true
    let unsub: (() => void) | null = null

    void desktopApi.lifecycle
      .subscribeEvent<string>('appearance', (payload) => {
        if (!active) return
        const next = parseThemeMode(payload)
        if (next) {
          setThemeState(next)
          try {
            globalThis.localStorage?.setItem(STORAGE_KEY, next)
          } catch {
            /* ignore */
          }
        }
      })
      .then((fn) => {
        if (!active) fn()
        else unsub = fn
      })
      .catch(() => {})

    return () => {
      active = false
      unsub?.()
    }
  }, [])

  const setTheme = useCallback((mode: ThemeMode) => {
    const next: ThemeMode = mode === 'dark' ? 'dark' : 'light'
    setThemeState(next)
    applyThemeToDocument(next)
    try {
      globalThis.localStorage?.setItem(STORAGE_KEY, next)
    } catch {
      /* ignore */
    }
    void desktopApi.daemon.setAppearance(next).catch(() => {})
  }, [])

  const toggleTheme = useCallback(() => {
    setThemeState((prev) => {
      const next: ThemeMode = prev === 'dark' ? 'light' : 'dark'
      applyThemeToDocument(next)
      try {
        globalThis.localStorage?.setItem(STORAGE_KEY, next)
      } catch {
        /* ignore */
      }
      void desktopApi.daemon.setAppearance(next).catch(() => {})
      return next
    })
  }, [])

  const value = useMemo<ThemeContextValue>(
    () => ({
      theme,
      isDark: theme === 'dark',
      setTheme,
      toggleTheme,
    }),
    [theme, setTheme, toggleTheme],
  )

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>
}

export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext)
  if (!ctx) {
    throw new Error('useTheme must be used inside <ThemeProvider>')
  }
  return ctx
}
