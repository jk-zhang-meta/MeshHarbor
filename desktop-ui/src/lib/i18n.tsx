// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Bilingual (`zh-CN` / `en`) React 19 i18n provider for MeshHarbor 9.0.0 Desktop UI.
 *
 * Syncs with `localStorage('meshharbor-locale')`, `document.documentElement.lang`,
 * and Rust Tauri `get_ui_language` / `set_ui_language` / `language` EventHub topic.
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
import { desktopApi, isTauriRuntime } from '@/platform/ipc'

export type LocaleCode = 'zh-CN' | 'en'

export interface I18nContextValue {
  locale: LocaleCode
  isZh: boolean
  tr: (zh: string, en: string) => string
  setLocale: (code: LocaleCode) => void
}

const STORAGE_KEY = 'meshharbor-locale'
const LEGACY_STORAGE_KEY = 'meshharbor.locale'

function normalizeLocale(raw: unknown): LocaleCode | null {
  if (typeof raw !== 'string') return null
  const clean = raw.trim().replace('_', '-').toLowerCase()
  if (clean === 'zh' || clean.startsWith('zh-')) return 'zh-CN'
  if (clean === 'en' || clean.startsWith('en-')) return 'en'
  return null
}

function resolveInitialLocale(): LocaleCode {
  if (typeof window !== 'undefined') {
    try {
      const qLang = new URLSearchParams(window.location.search).get('lang')
      const parsedQuery = normalizeLocale(qLang)
      if (parsedQuery) return parsedQuery
    } catch {
      /* ignore URL parse errors */
    }
  }
  try {
    const saved =
      globalThis.localStorage?.getItem(STORAGE_KEY) ??
      globalThis.localStorage?.getItem(LEGACY_STORAGE_KEY)
    const parsedSaved = normalizeLocale(saved)
    if (parsedSaved) return parsedSaved
  } catch {
    /* private mode or storage unavailable */
  }
  if (typeof navigator !== 'undefined') {
    const navLang = normalizeLocale(navigator.language)
    if (navLang === 'zh-CN') return 'zh-CN'
    if (navLang === 'en' && isTauriRuntime()) return 'en'
  }
  return 'zh-CN'
}

const I18nContext = createContext<I18nContextValue | null>(null)

export interface I18nProviderProps {
  children: ReactNode
  initialLocale?: LocaleCode
}

export function I18nProvider({ children, initialLocale }: I18nProviderProps) {
  const [locale, setLocaleState] = useState<LocaleCode>(
    () => initialLocale ?? resolveInitialLocale(),
  )

  useEffect(() => {
    if (typeof document !== 'undefined') {
      document.documentElement.lang = locale
    }
  }, [locale])

  // Sync authoritative companion language from Rust tray/daemon on mount & broadcasts.
  useEffect(() => {
    let active = true
    let unsub: (() => void) | null = null

    if (isTauriRuntime()) {
      void desktopApi.daemon
        .getUiLanguage()
        .then((view) => {
          if (!active) return
          const next = normalizeLocale(view?.language)
          if (next) setLocaleState(next)
        })
        .catch(() => {})
    }

    void desktopApi.lifecycle
      .subscribeEvent<string>('language', (payload) => {
        if (!active) return
        const next = normalizeLocale(payload)
        if (next) {
          setLocaleState(next)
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

  const setLocale = useCallback((code: LocaleCode) => {
    const next: LocaleCode = code === 'en' ? 'en' : 'zh-CN'
    setLocaleState(next)
    try {
      globalThis.localStorage?.setItem(STORAGE_KEY, next)
    } catch {
      /* ignore */
    }
    if (typeof document !== 'undefined') {
      document.documentElement.lang = next
    }
    void desktopApi.daemon.setUiLanguage(next).catch(() => {})
  }, [])

  const value = useMemo<I18nContextValue>(() => {
    const isZh = locale === 'zh-CN'
    return {
      locale,
      isZh,
      tr: (zh: string, en: string) => (isZh ? zh : en),
      setLocale,
    }
  }, [locale, setLocale])

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext)
  if (!ctx) {
    throw new Error('useI18n must be used inside <I18nProvider>')
  }
  return ctx
}
