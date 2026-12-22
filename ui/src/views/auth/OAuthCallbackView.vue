<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container class="fill-height pa-2 pa-md-4 pa-xl-6 page-no-sideways" fluid>
    <v-row align="center" justify="center">
      <v-col cols="12" sm="6" class="text-center">
        <v-progress-circular v-if="!error" indeterminate color="primary" size="64" />
        <v-alert v-else type="error" class="mt-4">
          {{ error }}
          <template #append>
            <v-btn variant="text" to="/login">{{ t('mh.oauth.back') }}</v-btn>
          </template>
        </v-alert>
      </v-col>
    </v-row>
  </v-container>
</template>

<script lang="ts">
import { normalizeBasePath, stripDeploymentBase } from '@/utils/deploymentPath'

const SERVER_HANDLED_APP_PATH_RE = /^\/(?:api\/public-ingress\/account-handoff$|s\/)/
const SERVER_HANDLED_LEGACY_PREFIX_RE = /^\/meshharbor\/(?:api\/public-ingress\/account-handoff$|s\/)/

export function sanitizeRedirect(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed || !trimmed.startsWith('/')) return null
  if (trimmed.startsWith('//') || trimmed.includes('\\')) return null
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) return null
  const pathOnly = trimmed.split(/[?#]/, 1)[0]
  if (pathOnly.includes(':')) return null
  try {
    const resolved = new URL(trimmed, 'https://meshharbor.local')
    if (resolved.origin !== 'https://meshharbor.local') return null
    if (!resolved.pathname.startsWith('/') || resolved.pathname.startsWith('//')) return null
    if (resolved.pathname.includes(':') || resolved.pathname.includes('\\')) return null
    return resolved.pathname + resolved.search + resolved.hash
  } catch {
    return null
  }
}

export function resolveServerHandledRedirect(
  rawTarget: unknown,
  baseUrl = import.meta.env.BASE_URL || '/',
): string | null {
  const target = sanitizeRedirect(rawTarget)
  if (!target) return null
  const pathname = target.split(/[?#]/, 1)[0]
  try {
    const decoded = decodeURIComponent(pathname)
    if (
      decoded.includes('\\') ||
      /[\u0000-\u001f\u007f]/.test(decoded) ||
      decoded.split('/').some((segment) => segment === '.' || segment === '..')
    ) {
      return null
    }
  } catch {
    return null
  }
  const base = normalizeBasePath(baseUrl)
  if (base !== '/') {
    const stripped = stripDeploymentBase(pathname, base)
    if (stripped && SERVER_HANDLED_APP_PATH_RE.test(stripped)) {
      return target
    }
    if (SERVER_HANDLED_APP_PATH_RE.test(pathname)) {
      return `${base.slice(0, -1)}${target}`
    }
    return null
  }
  if (
    SERVER_HANDLED_APP_PATH_RE.test(pathname) ||
    SERVER_HANDLED_LEGACY_PREFIX_RE.test(pathname)
  ) {
    return target
  }
  return null
}
</script>

<script setup lang="ts">
import { appPath } from '@/utils/deployment'
import { ref, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useAuthStore } from '@/stores/auth'
import { useWsStore } from '@/stores/ws'
import { useI18n } from 'vue-i18n'

const { t } = useI18n()

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const ws = useWsStore()
const error = ref('')

onMounted(async () => {
  // Capture any validated redirect query parameter before stripping query/fragment.
  const searchParams = new URLSearchParams(window.location.search)
  const routeQueryRedirect = Array.isArray(route.query.redirect)
    ? route.query.redirect[0]
    : route.query.redirect
  const queryRedirect = sanitizeRedirect(searchParams.get('redirect') ?? routeQueryRedirect)

  // The token arrives in the URL FRAGMENT, which browsers never put on the
  // wire: it is not in the request line nginx logs, and not in `Referer`.
  // The server still appends `#token=` for older cached bundles; strip the
  // fragment immediately so it does not linger in history or get copy-pasted.
  window.history.replaceState({}, '', window.location.pathname)

  // Validate with a RAW fetch, outside the api client. Rationale: on a failed
  // sign-in `auth.fetchMe()` swallows the error (internal catch → logout) and
  // the api client's 401 handler navigates to /login — the user gets silently
  // bounced and this view's error alert never renders (e2e oauth.spec locks
  // the intended behaviour: show "Failed to complete OAuth login" here).
  // Same-origin, so the session cookie rides along by itself.
  const sessionOk = await fetch(appPath('/api/auth/me'))
    .then((r) => r.ok)
    .catch(() => false)
  if (!sessionOk) {
    error.value = t('mh.oauth.failed')
    auth.forgetLocalSession()
    return
  }

  try {
    // Through the STORE, never the bare hint: the store was created when this
    // page loaded, signed out after a logout, and only its own flag is what
    // the app bar's user menu and `fetchMe()` read.
    await auth.adoptCookieSession()
    ws.connect()
    // S2: honor a validated return target carried via the server's CSRF-bound
    // OAuth callback query, with a safe sessionStorage fallback.
    let storageRedirect: string | null = null
    try {
      storageRedirect = sanitizeRedirect(sessionStorage.getItem('pending_redirect'))
      sessionStorage.removeItem('pending_redirect')
    } catch {
      storageRedirect = null
    }
    const target = queryRedirect || storageRedirect
    if (target) {
      const serverTarget = resolveServerHandledRedirect(target)
      if (serverTarget) {
        window.location.assign(serverTarget)
      } else {
        router.push(target)
      }
    } else {
      router.push({ name: 'dashboard' })
    }
  } catch {
    error.value = t('mh.oauth.failed')
    auth.forgetLocalSession()
  }
})
</script>
