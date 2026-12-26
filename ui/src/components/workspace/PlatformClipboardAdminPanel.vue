<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<!--
  Super-Admin Global Clipboard Management Panel (`workspace-web` / PersonalWeb :57006 ONLY).
  Physically excluded from `desktop` builds via `vite.config.ts`.
  Wired to:
  - GET    /api/platform/clipboard/history (?user_id=<id>)
  - POST   /api/platform/clipboard/push    ({ target_user_id, target_device_id, kind, content_b64 })
  - DELETE /api/platform/clipboard/history/{user_id}
-->
<template>
  <v-card variant="outlined" class="pa-4 mt-4" data-testid="platform-clipboard-admin-panel">
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
      <div>
        <div class="d-flex align-center ga-2">
          <v-icon color="primary" size="20">mdi-shield-crown-outline</v-icon>
          <span class="text-subtitle-1 font-weight-semibold">{{ t('mh.platformClipboard.title') }}</span>
        </div>
        <p class="text-caption text-medium-emphasis mb-0">
          {{ t('mh.platformClipboard.subtitle') }}
        </p>
      </div>
      <div class="d-flex align-center ga-2">
        <v-btn
          v-if="accountScope.kind === 'account'"
          size="small"
          color="error"
          variant="tonal"
          prepend-icon="mdi-delete-sweep-outline"
          :loading="clearingUser"
          data-testid="platform-clipboard-clear-user-btn"
          @click="clearUserHistory(accountScope.userId)"
        >
          {{ t('mh.platformClipboard.clearUserBtn') }}
        </v-btn>
        <v-btn
          size="small"
          variant="outlined"
          prepend-icon="mdi-refresh"
          :loading="loading"
          data-testid="platform-clipboard-refresh-btn"
          @click="loadHistory"
        >
          {{ t('common.refresh') }}
        </v-btn>
      </div>
    </div>

    <SuperAdminScopeBar
      :account-scope="accountScope"
      :agent-id="filterAgentId"
      @update:account-scope="onScopeChanged"
      @update:agent-id="(v) => (filterAgentId = v)"
    />

    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable class="mb-3" @click:close="error = ''">
      {{ error }}
    </v-alert>
    <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable class="mb-3" @click:close="notice = ''">
      {{ notice }}
    </v-alert>

    <!-- Super-Admin Push to Any Managed Account / Device -->
    <div class="d-flex align-start ga-2 mb-4">
      <v-textarea
        v-model="pushText"
        rows="2"
        auto-grow
        density="compact"
        variant="outlined"
        hide-details
        :placeholder="t('mh.platformClipboard.pushPlaceholder')"
        data-testid="platform-clipboard-push-input"
      />
      <v-btn
        color="primary"
        variant="flat"
        size="small"
        prepend-icon="mdi-send"
        :loading="pushing"
        :disabled="!pushText.trim()"
        data-testid="platform-clipboard-push-btn"
        @click="pushToTarget"
      >
        {{ t('mh.platformClipboard.pushBtn') }}
      </v-btn>
    </div>

    <!-- Cross-Account / Cross-Device Clipboard History Table -->
    <v-table v-if="visibleItems.length > 0" density="compact" data-testid="platform-clipboard-table">
      <thead>
        <tr>
          <th>{{ t('mh.superAdminScope.colOwnerAccount') }}</th>
          <th>{{ t('mh.superAdminScope.colDevice') }}</th>
          <th>{{ t('mh.platformClipboard.colPreview') }}</th>
          <th>{{ t('mh.platformClipboard.colSize') }}</th>
          <th class="text-right">{{ t('common.actions') }}</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="item in visibleItems" :key="item.id" :data-testid="`platform-clip-row-${item.id}`">
          <td class="text-caption font-weight-medium">
            {{ item.owner_email || item.owner_name || item.user_id }}
          </td>
          <td class="text-caption">{{ item.source_device_name }}</td>
          <td class="text-body-2 text-truncate" style="max-width: 340px">{{ item.preview }}</td>
          <td class="text-caption mh-tabular">{{ item.size_bytes }} B</td>
          <td class="text-right">
            <v-btn
              size="x-small"
              color="error"
              variant="text"
              icon="mdi-delete-outline"
              :title="t('mh.platformClipboard.clearUserBtn')"
              :data-testid="`platform-clip-clear-${item.user_id}`"
              @click="clearUserHistory(item.user_id)"
            />
          </td>
        </tr>
      </tbody>
    </v-table>
    <div v-else class="text-caption text-medium-emphasis text-center py-5">
      {{ t('mh.platformClipboard.empty') }}
    </div>
  </v-card>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import SuperAdminScopeBar from '@/components/workspace/SuperAdminScopeBar.vue'
import {
  accountScopeFromRaw,
  accountScopeToApiUserId,
  isGuestDeviceRecord,
  matchesAccountScope,
  type AccountScope,
} from '@/components/workspace/superAdminScope'
import { platformClipboardApi, type PlatformClipboardItem } from '@/api/platformClipboard'
import { useAgentStore } from '@/stores/agents'

const { t } = useI18n()
const route = useRoute()
const agentStore = useAgentStore()

function readScopeFromRoute(): AccountScope {
  if (route.query.account_scope === 'guest_only') return { kind: 'guest_only' }
  return accountScopeFromRaw(route.query.user_id ?? route.query.user)
}

function readAgentIdFromRoute(): string | null {
  const q = route.query.agent_id ?? route.query.device_id
  return typeof q === 'string' && q.trim() ? q.trim() : null
}

function sameScope(a: AccountScope, b: AccountScope): boolean {
  if (a.kind !== b.kind) return false
  if (a.kind === 'account' && b.kind === 'account') return a.userId === b.userId
  return true
}

const accountScope = ref<AccountScope>(readScopeFromRoute())
const filterAgentId = ref<string | null>(readAgentIdFromRoute())
const items = ref<PlatformClipboardItem[]>([])
const pushText = ref('')
const loading = ref(false)
const pushing = ref(false)
const clearingUser = ref(false)
const error = ref('')
const notice = ref('')
let historySeq = 0

const guestDeviceIds = computed(() => {
  const ids = new Set<string>()
  for (const agent of agentStore.agents) {
    const raw = agent as unknown as {
      owner_user_id?: string | null
      user_id?: string | null
      guest_enrollment?: boolean | null
      is_guest?: boolean | null
      ephemeral?: boolean | null
      is_temporary?: boolean | null
    }
    if (isGuestDeviceRecord(raw)) {
      ids.add(agent.id)
    }
  }
  return ids
})

const scopedDeviceIds = computed(() => {
  const ids = new Set<string>()
  for (const agent of agentStore.agents) {
    const raw = agent as unknown as {
      owner_user_id?: string | null
      user_id?: string | null
      guest_enrollment?: boolean | null
      is_guest?: boolean | null
      ephemeral?: boolean | null
      is_temporary?: boolean | null
    }
    if (matchesAccountScope(raw, accountScope.value)) {
      ids.add(agent.id)
    }
  }
  return ids
})

// P1-12: Single authoritative guest classification (never guess from account-name prefixes!).
function isGuestClipboardItem(item: PlatformClipboardItem): boolean {
  const raw = item as PlatformClipboardItem & {
    is_guest?: boolean | null
    guest_enrollment?: boolean | null
    ephemeral?: boolean | null
    is_temporary?: boolean | null
  }
  if (guestDeviceIds.value.has(item.source_device_id)) return true
  return isGuestDeviceRecord({
    user_id: item.user_id,
    is_guest: raw.is_guest,
    guest_enrollment: raw.guest_enrollment,
    ephemeral: raw.ephemeral,
    is_temporary: raw.is_temporary,
  })
}

const visibleItems = computed(() =>
  items.value.filter((item) => {
    const scope = accountScope.value
    const isGuest = isGuestClipboardItem(item)
    if (scope.kind === 'guest_only') {
      if (!isGuest) return false
    } else if (scope.kind === 'account') {
      // Never leak guest items under a concrete account (including Super-Admin's personal account!).
      if (isGuest || !item.user_id || item.user_id !== scope.userId) return false
    }
    if (filterAgentId.value && item.source_device_id !== filterAgentId.value) return false
    return true
  }),
)

function encodeUtf8Base64(text: string): string {
  const bytes = new TextEncoder().encode(text)
  let binary = ''
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
  return btoa(binary)
}

async function loadHistory() {
  // N-P2-06: Monotonic request sequencing prevents out-of-order scope responses from clobbering newer ones.
  const seq = ++historySeq
  loading.value = true
  error.value = ''
  try {
    // Only pass `user_id` when scope is a concrete account — NEVER pass `'__guest__'`!
    const apiUserId = accountScopeToApiUserId(accountScope.value)
    const res = await platformClipboardApi.listHistory(apiUserId)
    if (seq !== historySeq) return
    items.value = res.items ?? []
  } catch (e) {
    if (seq !== historySeq) return
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (seq === historySeq) {
      loading.value = false
    }
  }
}

function onScopeChanged(nextScope: AccountScope) {
  accountScope.value = nextScope
  if (
    filterAgentId.value &&
    agentStore.agents.length > 0 &&
    !scopedDeviceIds.value.has(filterAgentId.value)
  ) {
    filterAgentId.value = null
  }
  void loadHistory()
}

// N-P2-06: Keep initialized scope & device refs synchronized with browser back/forward query changes.
watch(
  () => [
    route.query.account_scope,
    route.query.user_id,
    route.query.user,
    route.query.agent_id,
    route.query.device_id,
  ],
  () => {
    const nextScope = readScopeFromRoute()
    const nextAgent = readAgentIdFromRoute()
    const scopeChanged = !sameScope(accountScope.value, nextScope)
    if (scopeChanged) {
      accountScope.value = nextScope
    }
    if (filterAgentId.value !== nextAgent) {
      filterAgentId.value = nextAgent
    }
    if (scopeChanged) {
      void loadHistory()
    }
  },
)

async function pushToTarget() {
  if (!pushText.value.trim()) return
  // P1-12: Require a CONFIRMED guest device (not just any non-empty device ID!) before guest-targeted submission.
  if (accountScope.value.kind === 'guest_only') {
    if (!filterAgentId.value || !guestDeviceIds.value.has(filterAgentId.value)) {
      error.value = t('mh.platformClipboard.selectGuestDeviceHint')
      return
    }
  }
  if (
    accountScope.value.kind === 'account' &&
    filterAgentId.value &&
    agentStore.agents.length > 0 &&
    !scopedDeviceIds.value.has(filterAgentId.value)
  ) {
    error.value = t('mh.platformClipboard.selectGuestDeviceHint')
    return
  }
  pushing.value = true
  error.value = ''
  notice.value = ''
  try {
    await platformClipboardApi.push({
      target_user_id: accountScopeToApiUserId(accountScope.value),
      target_device_id: filterAgentId.value,
      kind: 'text',
      content_b64: encodeUtf8Base64(pushText.value),
    })
    pushText.value = ''
    notice.value = t('mh.platformClipboard.pushed')
    await loadHistory()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    pushing.value = false
  }
}

async function clearUserHistory(userId: string) {
  if (!userId || userId === '__guest__') return
  clearingUser.value = true
  error.value = ''
  notice.value = ''
  try {
    await platformClipboardApi.clearUserHistory(userId)
    items.value = items.value.filter((i) => i.user_id !== userId)
    notice.value = t('mh.platformClipboard.cleared')
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    clearingUser.value = false
  }
}

onMounted(() => {
  void loadHistory()
})

defineExpose({ accountScope, onScopeChanged, visibleItems, pushToTarget, loadHistory })
</script>
