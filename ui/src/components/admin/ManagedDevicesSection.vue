<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<template>
  <v-card tag="section" aria-labelledby="managed-devices-title" data-testid="managed-devices">
    <v-card-title class="d-flex align-center flex-wrap ga-2">
      <h2 id="managed-devices-title" class="text-h6 text-wrap">{{ t('mh.managedDevices.title') }}</h2>
      <v-spacer />
      <v-btn
        icon="mdi-refresh" variant="text" data-testid="managed-refresh"
        :aria-label="t('common.refresh')" :title="t('common.refresh')"
        :disabled="!!selection || signedOut" @click="refresh"
      />
    </v-card-title>
    <v-card-text>
      <p class="text-body-2 text-medium-emphasis mb-3">{{ t('mh.managedDevices.intro') }}</p>
      <v-alert v-if="notice" type="success" role="status" variant="tonal" class="mb-3">
        {{ t('mh.managedDevices.' + notice) }}
      </v-alert>
      <v-alert v-if="error" type="warning" role="alert" variant="tonal" class="mb-3">
        {{ t('mh.managedDevices.' + error) }}
      </v-alert>
      <v-alert v-if="loadFailed" type="error" role="alert" variant="tonal">
        {{ t('mh.managedDevices.loadFailed') }}
      </v-alert>
      <template v-else-if="data">
        <ul v-if="requests.length">
          <li v-for="row in requests" :key="row.request_id" class="managed-row">
            <div class="managed-info">
              <bdi class="font-weight-medium">{{ row.device_name }}</bdi> · <bdi>{{ row.device_os }}</bdi>
              <div class="text-body-2">{{ t('mh.managedDevices.requestId') }} <bdi class="managed-reference">{{ reference(row.request_id) }}</bdi></div>
              <div class="text-body-2 text-medium-emphasis">
                {{ t('mh.managedDevices.requestedAt', { time: localTime(row.created_at) }) }}
                · {{ t('mh.managedDevices.expiresAt', { time: localTime(row.expires_at) }) }}
              </div>
            </div>
            <div class="d-flex flex-wrap ga-2">
              <v-btn color="primary" variant="flat" data-testid="managed-approve"
                :aria-label="t('mh.managedDevices.approve') + ' ' + row.device_name + ' ' + reference(row.request_id)"
                @click="review({ action: 'approve', row })">
                {{ t('mh.managedDevices.approve') }}
              </v-btn>
              <v-btn color="error" variant="text" data-testid="managed-reject"
                :aria-label="t('mh.managedDevices.reject') + ' ' + row.device_name + ' ' + reference(row.request_id)"
                @click="review({ action: 'reject', row })">
                {{ t('mh.managedDevices.reject') }}
              </v-btn>
            </div>
          </li>
        </ul>
        <p v-else>{{ t('mh.managedDevices.empty') }}</p>

        <section v-if="data.cleanup.length" aria-labelledby="managed-cleanup-title" class="mt-6">
          <h3 id="managed-cleanup-title" class="text-subtitle-1 font-weight-medium">
            {{ t('mh.managedDevices.cleanup') }}
          </h3>
          <p class="text-body-2 text-medium-emphasis mb-2">{{ t('mh.managedDevices.cleanupHint') }}</p>
          <ul>
            <li v-for="row in data.cleanup" :key="row.invite_id + '/' + row.agent_id" class="managed-row">
              <div class="managed-info">
                <bdi class="font-weight-medium">{{ row.device_name }}</bdi>
                <div class="text-body-2">{{ t('mh.managedDevices.deviceId') }} <bdi class="managed-reference">{{ reference(row.agent_id) }}</bdi></div>
                <div class="text-body-2 text-medium-emphasis">
                  {{ t(row.online ? 'mh.managedDevices.online' : 'mh.managedDevices.offline') }}
                </div>
              </div>
              <v-btn variant="tonal" color="warning" :disabled="!row.online" data-testid="managed-retry"
                :aria-label="t('mh.managedDevices.retry') + ' ' + row.device_name + ' ' + reference(row.agent_id)"
                @click="review({ action: 'retry', row })">
                {{ t('mh.managedDevices.retry') }}
              </v-btn>
            </li>
          </ul>
        </section>
      </template>
      <v-progress-linear v-else-if="!signedOut" color="primary" indeterminate :aria-label="t('common.loading')" />
    </v-card-text>
  </v-card>

  <v-dialog
    :model-value="!!selection" :persistent="saving" max-width="480"
    aria-labelledby="managed-confirm-title" aria-describedby="managed-confirm-prompt"
    @update:model-value="open => { if (!open) cancel() }"
  >
    <v-card v-if="selection">
      <v-card-title id="managed-confirm-title" class="text-wrap">
        {{ t('mh.managedDevices.' + selection.action) }}
      </v-card-title>
      <v-card-text class="managed-info">
        <bdi class="font-weight-medium">{{ selection.row.device_name }}</bdi>
        <template v-if="selection.action !== 'retry'">
          · <bdi>{{ selection.row.device_os }}</bdi>
          <div>{{ t('mh.managedDevices.requestedAt', { time: localTime(selection.row.created_at) }) }}</div>
        </template>
        <div data-testid="managed-review-id" class="text-body-2 mt-1">
          {{ t(selection.action === 'retry' ? 'mh.managedDevices.deviceId' : 'mh.managedDevices.requestId') }}
          <bdi class="managed-reference">{{ reference(selection.action === 'retry' ? selection.row.agent_id : selection.row.request_id) }}</bdi>
        </div>
        <p id="managed-confirm-prompt" class="mt-3">
          {{ t('mh.managedDevices.' + (expired ? 'expired' : selection.action + 'Prompt')) }}
        </p>
      </v-card-text>
      <v-card-actions class="flex-wrap">
        <v-spacer />
        <v-btn :disabled="saving" data-testid="managed-cancel" @click="cancel">{{ t('common.cancel') }}</v-btn>
        <v-btn :color="selection.action === 'approve' ? 'primary' : 'error'" variant="flat"
          :loading="saving" :disabled="expired" data-testid="managed-confirm" @click="confirm">
          {{ t('mh.managedDevices.' + selection.action) }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '@/api/client'
import { currentPlatformView } from '@/api/platformView'
import { usePolling } from '@/composables/usePolling'
import { useVisibleClock } from '@/composables/useVisibleClock'
import { useAuthStore } from '@/stores/auth'

interface Enrollment {
  request_id: string
  device_name: string
  device_os: string
  created_at: string
  expires_at: string
}
interface Cleanup {
  agent_id: string
  invite_id: string
  device_name: string
  expected_revision: number
  online: boolean
}
interface Snapshot { requests: Enrollment[]; cleanup: Cleanup[] }
type Choice = { action: 'approve' | 'reject'; row: Enrollment } | { action: 'retry'; row: Cleanup }

const { t, locale } = useI18n()
const auth = useAuthStore()
const view = currentPlatformView()
const session = new AbortController()
const endpoint = '/platform/managed-devices'
const data = shallowRef<Snapshot>()
const selection = shallowRef<Choice>()
const signedOut = ref(false), saving = ref(false), loadFailed = ref(false)
const error = ref(''), notice = ref('')
const now = useVisibleClock(1000, () => !!data.value?.requests.length)
const requests = computed(() => data.value?.requests.filter(row => Date.parse(row.expires_at) > now.value) ?? [])
const expired = computed(() => !!selection.value && selection.value.action !== 'retry' &&
  Date.parse(selection.value.row.expires_at) <= now.value)
const localTime = (stamp: string) => new Date(stamp).toLocaleString(locale.value)
// Same non-secret reference as the desktop. Keep every digit because
// different devices can have the same label, time and suffix.
const reference = (id: string) => id.match(/.{6}/g)?.join('-')
const isId = (id: string) => typeof id === 'string' && /^[0-9a-f]{24}$/.test(id)
const current = () => !session.signal.aborted && view && view === currentPlatformView() &&
  auth.platformActive && auth.isPlatformAdmin && auth.user?.id === view.userId

const { start: refresh, stop } = usePolling(async signal => {
  if (!current() || selection.value) return
  try {
    const result = await api.get<Snapshot>(endpoint, { signal })
    if (!current() || signal?.aborted) return
    if (!Array.isArray(result.requests) || !Array.isArray(result.cleanup) ||
      !result.requests.every(row => isId(row.request_id) && typeof row.device_name === 'string' &&
        typeof row.device_os === 'string' && Date.parse(row.created_at) < Date.parse(row.expires_at)) ||
      !result.cleanup.every(row => isId(row.invite_id) && isId(row.agent_id) &&
        typeof row.device_name === 'string' && typeof row.online === 'boolean' &&
        Number.isSafeInteger(row.expected_revision) && row.expected_revision >= 0)) throw new Error()
    data.value = result
    loadFailed.value = false
  } catch {
    if (!current() || signal?.aborted) return
    data.value = undefined
    loadFailed.value = true
    stop()
  }
}, 15_000)

function review(choice: Choice) {
  if (!current() || selection.value || (choice.action === 'retry' && !choice.row.online)) return
  // Freeze the exact request or cleanup revision shown in the confirmation.
  stop()
  selection.value = choice
  notice.value = error.value = ''
}

function cancel() {
  if (saving.value || !selection.value) return
  selection.value = undefined
  refresh()
}

async function confirm() {
  const choice = selection.value
  if (!current() || !choice || saving.value) return
  if (choice.action !== 'retry' && Date.parse(choice.row.expires_at) <= Date.now()) {
    error.value = 'expired'
    return cancel()
  }
  saving.value = true
  try {
    const options = { signal: session.signal }
    if (choice.action === 'retry') {
      const { agent_id, invite_id, expected_revision } = choice.row
      const result = await api.post<{ requested: boolean }>('/platform/invite-cleanup-retry',
        { agent_id, invite_id, expected_revision }, options)
      if (!current()) return
      if (result.requested !== true) throw new Error()
      notice.value = 'retryRequested'
    } else {
      const approve = choice.action === 'approve'
      const result = await api.post<{ state: string }>(`${endpoint}/${choice.row.request_id}/decision`,
        { approve }, options)
      if (!current()) return
      if (result.state !== (approve ? 'approved' : 'rejected')) throw new Error()
      notice.value = result.state
    }
  } catch (reason) {
    if (!current()) return
    const status = (reason as { status?: number })?.status
    error.value = status === 404 || status === 409 || status === 410 ? 'stale' : 'actionFailed'
  } finally {
    if (current()) {
      data.value = undefined
      saving.value = false
      cancel()
    }
  }
}

function sessionEnded() {
  session.abort()
  stop()
  signedOut.value = true
  data.value = selection.value = undefined
  notice.value = ''
  loadFailed.value = false
  error.value = 'signedOut'
}

function storageChanged(event: StorageEvent) {
  if (event.key === null || event.key === 'meshharbor-signed-in') sessionEnded()
}

window.addEventListener('mh:session-ended', sessionEnded)
window.addEventListener('storage', storageChanged)
onBeforeUnmount(() => {
  session.abort()
  stop()
  window.removeEventListener('mh:session-ended', sessionEnded)
  window.removeEventListener('storage', storageChanged)
})
</script>

<style scoped>
.managed-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 0.75rem;
  padding-block: 0.75rem;
  border-top: thin solid rgba(var(--v-border-color), var(--v-border-opacity));
}
.managed-info {
  min-width: 0;
  overflow-wrap: anywhere;
}
.managed-reference { font-family: var(--v-font-family-monospace, monospace); }
.managed-row .managed-info { flex: 1 1 16rem; }
.managed-row .v-btn { min-height: 44px; }
</style>
