<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container class="py-10" data-testid="auth-activate-view">
    <v-card max-width="520" class="mx-auto pa-6" variant="outlined">
      <div class="d-flex align-center ga-2 mb-3">
        <v-icon color="primary">mdi-email-check-outline</v-icon>
        <h1 class="text-h5 font-weight-semibold">{{ t('auth.activate.title') }}</h1>
      </div>

      <p class="text-body-2 text-medium-emphasis mb-4">
        {{ t('auth.activate.intro') }}
      </p>

      <v-alert
        v-if="status === 'activating'"
        type="info"
        variant="tonal"
        density="comfortable"
        class="mb-4"
        role="status"
      >
        <div class="d-flex align-center ga-3">
          <v-progress-circular indeterminate size="18" width="2" />
          <span>{{ t('auth.activate.activating') }}</span>
        </div>
      </v-alert>

      <v-alert
        v-else-if="status === 'success'"
        type="success"
        variant="tonal"
        density="comfortable"
        class="mb-4"
        role="status"
        data-testid="auth-activate-success"
      >
        {{ message || t('auth.activate.success') }}
      </v-alert>

      <v-alert
        v-else-if="status === 'error'"
        type="error"
        variant="tonal"
        density="comfortable"
        class="mb-4"
        role="alert"
        data-testid="auth-activate-error"
      >
        {{ error }}
      </v-alert>

      <div class="d-flex align-center flex-wrap ga-2 mt-4">
        <v-btn
          v-if="status === 'ready'"
          color="primary"
          variant="flat"
          :loading="busy"
          data-testid="auth-activate-submit"
          @click="submitActivation"
        >
          {{ t('auth.activate.button') }}
        </v-btn>
        <v-btn
          v-if="status === 'success'"
          color="primary"
          variant="flat"
          :to="{ name: 'login' }"
          data-testid="auth-activate-login-btn"
        >
          {{ t('auth.login') }}
        </v-btn>
        <v-btn
          v-else
          variant="text"
          :to="{ name: 'login' }"
        >
          {{ t('auth.login') }}
        </v-btn>
      </div>
    </v-card>
  </v-container>
</template>

<script setup lang="ts">
import { onUnmounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { api } from '@/api/client'

const route = useRoute()
const router = useRouter()
const { t } = useI18n()

type ActivateState = 'ready' | 'activating' | 'success' | 'error'
const status = ref<ActivateState>('ready')
const busy = ref(false)
const message = ref('')
const error = ref('')

let capturedUserId = ''
let capturedToken = ''
let generation = 0
let initialized = false

watch(
  () => [route.query.userId, route.query.user_id, route.query.token] as const,
  ([rawUid, rawUidSnake, rawTok]) => {
    const uid =
      (typeof rawUid === 'string' && rawUid.trim()) ||
      (typeof rawUidSnake === 'string' && rawUidSnake.trim()) ||
      ''
    const tok = typeof rawTok === 'string' ? rawTok.trim() : ''

    // Cleaning the URL query after capturing credentials must not reset in-memory state.
    if (initialized && !uid && !tok && (capturedUserId || status.value !== 'ready')) {
      return
    }
    initialized = true
    generation += 1
    capturedUserId = ''
    capturedToken = ''
    busy.value = false
    message.value = ''
    error.value = ''

    if (!uid || !tok || uid.length > 64 || tok.length > 256) {
      status.value = 'error'
      error.value = t('auth.activate.invalidLink')
      return
    }

    capturedUserId = uid
    capturedToken = tok
    status.value = 'ready'
    void router.replace({ name: 'activate', query: {} })
    void submitActivation()
  },
  { immediate: true },
)

onUnmounted(() => {
  generation += 1
  capturedUserId = ''
  capturedToken = ''
})

async function submitActivation() {
  if (busy.value || !capturedUserId || !capturedToken) return
  const mine = generation
  const userId = capturedUserId
  const token = capturedToken
  capturedToken = ''
  busy.value = true
  status.value = 'activating'
  error.value = ''
  try {
    const res = await api.post<{ message?: string }>('/auth/activate', {
      user_id: userId,
      token,
    })
    if (mine !== generation) return
    message.value = res?.message || t('auth.activate.success')
    status.value = 'success'
  } catch (e) {
    if (mine !== generation) return
    error.value =
      e instanceof Error && e.message
        ? e.message
        : t('auth.activate.failed')
    status.value = 'error'
  } finally {
    if (mine === generation) busy.value = false
  }
}
</script>
