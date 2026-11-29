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

<script setup lang="ts">
import { appPath } from '@/utils/deployment'
import { ref, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { useAuthStore } from '@/stores/auth'
import { useWsStore } from '@/stores/ws'
import { useI18n } from 'vue-i18n'

const { t } = useI18n()

const router = useRouter()
const auth = useAuthStore()
const ws = useWsStore()
const error = ref('')

onMounted(async () => {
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
    // S2: honor a protected deep-link stashed by the router guard
    // (parity with the password login path).
    const pendingRedirect = sessionStorage.getItem('pending_redirect')
    if (
      // Same-origin paths ONLY: `startsWith('/')` alone also admits the
      // protocol-relative `//evil.com` / `/\evil.com` open-redirect forms.
      pendingRedirect &&
      pendingRedirect.startsWith('/') &&
      !pendingRedirect.startsWith('//') &&
      !pendingRedirect.startsWith('/\\')
    ) {
      sessionStorage.removeItem('pending_redirect')
      router.push(pendingRedirect)
    } else {
      router.push({ name: 'dashboard' })
    }
  } catch {
    error.value = t('mh.oauth.failed')
    auth.forgetLocalSession()
  }
})
</script>
