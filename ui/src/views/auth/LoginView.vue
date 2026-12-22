<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <auth-shell>
        <div class="mh-auth-form">
          <img :src="brandMark" alt="" width="32" height="32" class="mh-auth-form__mark" />
          <h2 class="mh-auth-form__title">{{ $t('auth.login') }}</h2>
          <div class="mh-auth-form__sub" data-testid="product-name">{{ PRODUCT_TITLE }}</div>

          <v-form ref="formRef" @submit.prevent="handleLogin">
            <!-- Email is the account identity; passwords are never normalized. -->
            <v-text-field
              v-model="email"
              :label="$t('auth.email')"
              prepend-inner-icon="mdi-email"
              type="email"
              inputmode="email"
              :rules="[rules.required, rules.email]"
              autofocus
              autocomplete="username"
              autocapitalize="none"
              autocorrect="off"
              spellcheck="false"
            />
            <v-text-field
              v-model="password"
              :label="$t('auth.password')"
              prepend-inner-icon="mdi-lock"
              :type="showPassword ? 'text' : 'password'"
              :append-inner-icon="showPassword ? 'mdi-eye-off' : 'mdi-eye'"
              :rules="[rules.required]"
              autocomplete="current-password"
              @click:append-inner="showPassword = !showPassword"
            />

            <v-alert v-if="auth.error" type="error" density="compact" class="mb-4">
              {{ auth.error }}
            </v-alert>

            <v-btn
              type="submit"
              color="primary"
              block
              size="large"
              :loading="auth.loading"
            >
              {{ $t('auth.login') }}
            </v-btn>
          </v-form>

          <div class="mh-auth-form__or">
            <span>{{ $t('auth.orLoginWith') }}</span>
          </div>
          <div class="d-flex flex-wrap justify-center ga-2 pb-2">
            <v-btn
              v-for="p in oauthProviders"
              :key="p.name"
              @click="oauthLogin(p.name)"
              :color="p.color"
              variant="outlined"
              :size="xs ? 'default' : 'small'"
            >
              <v-icon start>{{ p.icon }}</v-icon>
              {{ p.label }}
            </v-btn>
          </div>

          <div class="mh-auth-form__alt">
            {{ $t('auth.noAccount') }}
            <router-link to="/register">{{ $t('auth.register') }}</router-link>
          </div>
        </div>
  </auth-shell>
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
import { ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useDisplay } from 'vuetify'
import AuthShell from '@/components/auth/AuthShell.vue'
import { useAuthStore } from '@/stores/auth'
import { useWsStore } from '@/stores/ws'
import { useValidation } from '@/composables/useValidation'
import { useBrand } from '@/composables/useBrand'
import { appPath } from '@/utils/deployment'
import { PRODUCT_TITLE } from '@/utils/product'
import { markDeviceLoginOAuthRedirect } from '@/utils/deviceLoginPresence'

const auth = useAuthStore()
const { xs } = useDisplay()
const ws = useWsStore()
const router = useRouter()
const route = useRoute()
const { rules } = useValidation()
const { mark: brandMark } = useBrand()

const formRef = ref()
const email = ref('')
const password = ref('')
const showPassword = ref(false)

const oauthProviders = [
  { name: 'google', label: 'Google', icon: 'mdi-google', color: '#DB4437' },
]

function resolveRedirectTarget(): string | null {
  const q = Array.isArray(route.query.redirect) ? route.query.redirect[0] : route.query.redirect
  const fromQuery = sanitizeRedirect(q)
  if (fromQuery) return fromQuery
  try {
    return sanitizeRedirect(sessionStorage.getItem('pending_redirect'))
  } catch {
    return null
  }
}

function oauthLogin(provider: string) {
  const target = resolveRedirectTarget()
  if (target) {
    try {
      sessionStorage.setItem('pending_redirect', target)
    } catch {
      // Server CSRF-bound OAuth redirect carries the return target when storage is unavailable.
    }
  }
  markDeviceLoginOAuthRedirect()
  const base = appPath(`/api/oauth/${provider}`)
  window.location.href = target ? `${base}?redirect=${encodeURIComponent(target)}` : base
}

async function handleLogin() {
  const { valid } = await formRef.value.validate()
  if (!valid) return
  try {
    await auth.login(email.value, password.value)
    ws.connect()
    let storedInvite: string | null = null
    try {
      storedInvite = sessionStorage.getItem('pending_invite_code')
    } catch {
      storedInvite = null
    }
    const pendingInvite = (route.query.invite as string) || storedInvite
    const target = resolveRedirectTarget()
    if (pendingInvite) {
      try {
        sessionStorage.removeItem('pending_invite_code')
      } catch {
        // ignore storage errors
      }
      router.push({ name: 'invite', params: { code: pendingInvite } })
    } else if (target) {
      try {
        sessionStorage.removeItem('pending_redirect')
      } catch {
        // ignore storage errors
      }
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
    // error handled by store
  }
}
</script>
