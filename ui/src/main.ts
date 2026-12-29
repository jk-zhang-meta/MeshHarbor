// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { createApp } from 'vue'
import i18n from '@/plugins/i18n'
import vuetify, { getDefaultTheme } from '@/plugins/vuetify'
// After Vuetify's own styles: the phone-width utilities (FR-116).
import '@/styles/responsive.css'
// The flat theme: bundled faces (Latin subset only; Chinese uses the system face),
// then the type, border and surface rules that the theme colours cannot express.
import '@fontsource/ibm-plex-sans/latin-400.css'
import '@fontsource/ibm-plex-sans/latin-500.css'
import '@fontsource/ibm-plex-sans/latin-600.css'
import '@fontsource/ibm-plex-mono/latin-400.css'
import '@fontsource/ibm-plex-mono/latin-500.css'
import '@xterm/xterm/css/xterm.css'
import '@/styles/theme.css'
import pinia from '@/plugins/pinia'
import router from '@/plugins/router'
import App from '@/App.vue'
import { clearLegacyTokens } from '@/api/session'
import { loadAnalytics } from '@/utils/analytics'
import { installStaleBuildRecovery } from '@/utils/staleBuild'
import { useCapabilitiesStore } from '@/stores/capabilities'
import { usePlatformStore } from '@/stores/platform'
import { currentBuildTarget } from '@/platform'
import { appPath } from '@/utils/deployment'

// Delete the tokens earlier versions kept in localStorage — an access token
// (7 days) and, worse, a refresh token (30 days) that re-mints access tokens.
// They are cookies now, but shipping that fix only stops NEW ones being
// written: a user who never signs out again would otherwise carry the old pair
// until they expire. Runs before anything can read them.
clearLegacyTokens()

// Sync the root theme ground before mounting so saved light/dark overrides
// match the native WebView / CSS pre-paint ground with zero white flash.
if (typeof document !== 'undefined') {
  const initialTheme = getDefaultTheme() === 'dark' ? 'dark' : 'light'
  const root = document.documentElement
  root.setAttribute('data-mh-theme', initialTheme)
  root.style.backgroundColor = initialTheme === 'dark' ? '#141416' : '#F5F5F7'
  root.style.colorScheme = initialTheme
}

// FR-102 (#2127) — the analytics tracker, on the hosted site only. It was a
// static tag in index.html, so every self-hosted install and every localhost
// run reported to purestat.ai as meshharbor.itachi.fans. A no-op on any other host, and
// under a WebDriver, so the e2e suite never loads it either.
loadAnalytics()

const app = createApp(App)

// Plugin order matters: i18n FIRST, vuetify SECOND
app.use(i18n)
app.use(vuetify)
app.use(pinia)
app.use(router)
// Offline-first platform axes boot (LocalDaemon, VpnEngine, CloudSession,
// ControlPlane, HarborFabric) + cold-start tray route/action dispatch.
void usePlatformStore().bootOfflineFirst({ router })
// FR-69 P9 — ask the server what it is composed of, once, before the first
// navigation resolves: the router's module guard awaits this same request,
// and the navigation hides the pillars the server does not mount. Never
// blocks the mount and never throws — an unanswered server fails OPEN.
void useCapabilitiesStore().load()
// A tab left open across a promote asks for chunks the new image no longer
// has: load the page the server serves now, once (utils/staleBuild.ts).
installStaleBuildRecovery(window, router)

// Static-assets-only PWA Service Worker on web targets (ZERO API/auth caching).
if (
  currentBuildTarget() !== 'desktop' &&
  typeof navigator !== 'undefined' &&
  'serviceWorker' in navigator &&
  import.meta.env.PROD
) {
  navigator.serviceWorker.register(appPath('/sw.js')).catch(() => {})
}

app.mount('#app')
