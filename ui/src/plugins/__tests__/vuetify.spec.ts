// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { describe, it, expect, beforeEach, vi } from 'vitest'

// Mock localStorage before importing
const store: Record<string, string> = {}
const localStorageMock = {
  getItem: vi.fn((key: string) => store[key] ?? null),
  setItem: vi.fn((key: string, val: string) => { store[key] = val }),
  removeItem: vi.fn((key: string) => { delete store[key] }),
  clear: vi.fn(() => { Object.keys(store).forEach(k => delete store[k]) }),
}
Object.defineProperty(globalThis, 'localStorage', { value: localStorageMock })

// Mock i18n module to avoid import side effects
vi.mock('../i18n', () => ({ default: {} }))
vi.mock('vuetify/locale/adapters/vue-i18n', () => ({
  createVueI18nAdapter: () => ({}),
}))
vi.mock('vue-i18n', () => ({
  useI18n: () => ({}),
}))

describe('Vuetify theme configuration', () => {
  beforeEach(() => {
    localStorageMock.clear()
    vi.resetModules()
  })

  it('lightTheme follows the Apple HIG semantic palette on a neutral light ground', async () => {
    const { lightTheme } = await import('../vuetify')
    expect(lightTheme.dark).toBe(false)
    expect(lightTheme.colors!.primary).toBe('#007AFF')
    expect(lightTheme.colors!['on-primary']).toBe('#FFFFFF')
    expect(lightTheme.colors!.secondary).toBe('#6E6E73')
    expect(lightTheme.colors!['on-secondary']).toBe('#FFFFFF')
    expect(lightTheme.colors!.accent).toBe('#FF9500')
    expect(lightTheme.colors!.background).toBe('#F5F5F7')
    expect(lightTheme.colors!['on-background']).toBe('#1D1D1F')
    expect(lightTheme.colors!.surface).toBe('#FFFFFF')
    expect(lightTheme.colors!['on-surface']).toBe('#1D1D1F')
    expect(lightTheme.colors!['surface-variant']).toBe('#E5E5EA')
    expect(lightTheme.colors!['on-surface-variant']).toBe('#1D1D1F')
    expect(lightTheme.colors!.info).toBe('#007AFF')
    expect(lightTheme.colors!.warning).toBe('#B26800')
    expect(lightTheme.colors!.error).toBe('#D70015')
    expect(lightTheme.colors!.success).toBe('#248A3D')
  })

  it('darkTheme follows the Apple HIG neutral charcoal palette with high-contrast tokens', async () => {
    const { darkTheme } = await import('../vuetify')
    expect(darkTheme.dark).toBe(true)
    expect(darkTheme.colors!.primary).toBe('#0A84FF')
    expect(darkTheme.colors!['on-primary']).toBe('#FFFFFF')
    expect(darkTheme.colors!.secondary).toBe('#8E8E93')
    expect(darkTheme.colors!['on-secondary']).toBe('#141416')
    expect(darkTheme.colors!.accent).toBe('#FF9F0A')
    expect(darkTheme.colors!.background).toBe('#141416')
    expect(darkTheme.colors!['on-background']).toBe('#F5F5F7')
    expect(darkTheme.colors!.surface).toBe('#1C1C1E')
    expect(darkTheme.colors!['on-surface']).toBe('#F5F5F7')
    expect(darkTheme.colors!['surface-bright']).toBe('#2C2C2E')
    expect(darkTheme.colors!['surface-light']).toBe('#242426')
    expect(darkTheme.colors!['surface-variant']).toBe('#2C2C2E')
    expect(darkTheme.colors!['on-surface-variant']).toBe('#F5F5F7')
    expect(darkTheme.colors!.info).toBe('#0A84FF')
    expect(darkTheme.colors!.warning).toBe('#FF9F0A')
    expect(darkTheme.colors!.error).toBe('#FF453A')
    expect(darkTheme.colors!.success).toBe('#30D158')
  })

  it('getDefaultTheme follows a dark system setting when nothing is saved', async () => {
    const mm = vi.fn((q: string) => ({
      matches: q === '(prefers-color-scheme: dark)',
      addEventListener: () => {},
      removeEventListener: () => {},
    }))
    Object.defineProperty(globalThis, 'matchMedia', { value: mm, configurable: true })
    try {
      const { getDefaultTheme } = await import('../vuetify')
      expect(getDefaultTheme()).toBe('dark')
      store['meshharbor-theme'] = 'light'
      expect(getDefaultTheme()).toBe('light')
    } finally {
      delete (globalThis as { matchMedia?: unknown }).matchMedia
    }
  })

  it('getDefaultTheme returns light when no localStorage', async () => {
    const { getDefaultTheme } = await import('../vuetify')
    expect(getDefaultTheme()).toBe('light')
  })

  it('getDefaultTheme returns dark when stored', async () => {
    store['meshharbor-theme'] = 'dark'
    const { getDefaultTheme } = await import('../vuetify')
    expect(getDefaultTheme()).toBe('dark')
  })
})
