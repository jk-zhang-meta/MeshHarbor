// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import 'vuetify/styles'
import '@mdi/font/css/materialdesignicons.css'
import { createVuetify } from 'vuetify'
import type { ThemeDefinition } from 'vuetify'
import { createVueI18nAdapter } from 'vuetify/locale/adapters/vue-i18n'
import { useI18n } from 'vue-i18n'
import i18n from './i18n'

function isDesktopOverlayRuntime(): boolean {
  const buildTarget = typeof __MH_BUILD_TARGET__ !== 'undefined' ? __MH_BUILD_TARGET__ : ''
  if (buildTarget === 'desktop') return true
  if (typeof window === 'undefined') return false
  const w = window as unknown as { __TAURI__?: { core?: { invoke?: unknown } } }
  return typeof w.__TAURI__?.core?.invoke === 'function'
}

// Apple HIG macOS/iOS semantic Light & Dark theme (2026-12-27): crisp neutral
// grounds, system blue accent, explicit high-contrast `on-*` foreground tokens,
// and neutral charcoal surfaces in Dark Mode (never light/white `surface-variant`
// or `secondary` fills that cause white-on-white hover/selection washout).
export const lightTheme: ThemeDefinition = {
  dark: false,
  colors: {
    primary: '#007AFF',
    'on-primary': '#FFFFFF',
    secondary: '#6E6E73',
    'on-secondary': '#FFFFFF',
    accent: '#FF9500',
    'on-accent': '#FFFFFF',
    background: '#F5F5F7',
    'on-background': '#1D1D1F',
    surface: '#FFFFFF',
    'on-surface': '#1D1D1F',
    'surface-bright': '#FFFFFF',
    'surface-light': '#F2F2F7',
    'surface-variant': '#E5E5EA',
    'on-surface-variant': '#1D1D1F',
    success: '#248A3D',
    'on-success': '#FFFFFF',
    warning: '#B26800',
    'on-warning': '#FFFFFF',
    error: '#D70015',
    'on-error': '#FFFFFF',
    info: '#007AFF',
    'on-info': '#FFFFFF',
  },
  variables: {
    'border-color': '#1D1D1F',
    'border-opacity': 0.10,
    'high-emphasis-opacity': 0.92,
    'medium-emphasis-opacity': 0.62,
    'disabled-opacity': 0.38,
    'hover-opacity': 0.05,
    'focus-opacity': 0.12,
    'activated-opacity': 0.12,
  },
}

export const darkTheme: ThemeDefinition = {
  dark: true,
  colors: {
    primary: '#0A84FF',
    'on-primary': '#FFFFFF',
    secondary: '#8E8E93',
    'on-secondary': '#141416',
    accent: '#FF9F0A',
    'on-accent': '#141416',
    background: '#141416',
    'on-background': '#F5F5F7',
    surface: '#1C1C1E',
    'on-surface': '#F5F5F7',
    'surface-bright': '#2C2C2E',
    'surface-light': '#242426',
    'surface-variant': '#2C2C2E',
    'on-surface-variant': '#F5F5F7',
    success: '#30D158',
    'on-success': '#08210E',
    warning: '#FF9F0A',
    'on-warning': '#261800',
    error: '#FF453A',
    'on-error': '#FFFFFF',
    info: '#0A84FF',
    'on-info': '#FFFFFF',
  },
  variables: {
    'border-color': '#FFFFFF',
    'border-opacity': 0.12,
    'high-emphasis-opacity': 0.94,
    'medium-emphasis-opacity': 0.66,
    'disabled-opacity': 0.40,
    'hover-opacity': 0.08,
    'focus-opacity': 0.14,
    'activated-opacity': 0.16,
  },
}

/** The saved choice (native Tauri appearance hint -> localStorage), else system. */
export function getDefaultTheme(): string {
  const nativeInit = (globalThis as unknown as { __MH_INITIAL_APPEARANCE__?: unknown })
    .__MH_INITIAL_APPEARANCE__
  if (nativeInit === 'light' || nativeInit === 'dark') return nativeInit
  try {
    const saved = localStorage.getItem('meshharbor-theme')
    if (saved === 'light' || saved === 'dark') return saved
  } catch {
    /* storage can be absent (private mode): follow the system */
  }
  return globalThis.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
}

const desktopOverlayDefaults = isDesktopOverlayRuntime()
  ? {
      // Desktop WebView has no mobile browser Back button; disabling Vuetify's
      // `closeOnBack` prevents VOverlay's `useBackButton` from registering a
      // global `setTimeout(0)` router.beforeEach guard that stalls Frame-1
      // pointerdown route commits past the first VSync tick.
      VOverlay: { closeOnBack: false },
      VDialog: { closeOnBack: false },
      VMenu: { closeOnBack: false },
      VSnackbar: { rounded: 'lg', closeOnBack: false },
      VTooltip: { openDelay: 250, closeOnBack: false },
    }
  : {
      VSnackbar: { rounded: 'lg' },
      VTooltip: { openDelay: 250 },
    }

const vuetify = createVuetify({
  locale: {
    adapter: createVueI18nAdapter({ i18n, useI18n }),
  },
  theme: {
    defaultTheme: getDefaultTheme(),
    themes: {
      light: lightTheme,
      dark: darkTheme,
    },
  },
  // Flat by default: a card is a bordered sheet, a button carries no shadow, an
  // alert is a tint rather than a block of colour. An explicit prop still wins.
  defaults: {
    VBtn: { variant: 'flat', rounded: 'lg' },
    VCard: { flat: true, border: true, rounded: 'lg' },
    VAlert: { variant: 'tonal', rounded: 'lg' },
    VChip: { rounded: 'md' },
    VTextField: { variant: 'outlined', density: 'comfortable', rounded: 'lg', color: 'primary' },
    VTextarea: { variant: 'outlined', rounded: 'lg', color: 'primary' },
    VSelect: { variant: 'outlined', density: 'comfortable', rounded: 'lg', color: 'primary' },
    VAutocomplete: { variant: 'outlined', density: 'comfortable', rounded: 'lg', color: 'primary' },
    VCombobox: { variant: 'outlined', density: 'comfortable', rounded: 'lg', color: 'primary' },
    VAppBar: { flat: true },
    VToolbar: { flat: true },
    VTable: { hover: true },
    VDataTable: { hover: true },
    VDataTableServer: { hover: true },
    VSwitch: { color: 'primary', inset: true, density: 'compact' },
    VCheckbox: { color: 'primary' },
    VRadio: { color: 'primary' },
    VProgressLinear: { rounded: true },
    ...desktopOverlayDefaults,
  },
})

export default vuetify
