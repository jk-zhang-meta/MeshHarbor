<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<!--
  Super-Admin 3-Axis Scope Bar (`workspace-web` / PersonalWeb :57006 ONLY).
  Physically excluded from `desktop` builds and never rendered for personal accounts.
  Provides linked Account (`All Accounts / <account>`) × Device (`All Devices / <device>`)
  filtering synchronized with `?user_id=...&agent_id=...`.
-->
<template>
  <v-card
    v-if="visible"
    variant="outlined"
    class="pa-3 mb-4 superadmin-scope-bar"
    data-testid="superadmin-scope-bar"
  >
    <div class="d-flex align-center flex-wrap ga-3">
      <v-chip size="small" color="primary" variant="tonal" prepend-icon="mdi-shield-crown-outline">
        {{ t('mh.superAdminScope.badge') }}
      </v-chip>

      <v-select
        :model-value="selectedAccountSelectValue"
        :items="accountItems"
        item-title="label"
        item-value="value"
        density="compact"
        variant="outlined"
        hide-details
        clearable
        prepend-inner-icon="mdi-account-outline"
        :label="t('mh.superAdminScope.accountLabel')"
        style="min-width: 220px; max-width: 300px"
        data-testid="superadmin-scope-account"
        @update:model-value="onSelectUser"
      />

      <v-select
        :model-value="selectedAgentId"
        :items="deviceItems"
        item-title="label"
        item-value="value"
        density="compact"
        variant="outlined"
        hide-details
        clearable
        prepend-inner-icon="mdi-laptop"
        :label="t('mh.superAdminScope.deviceLabel')"
        style="min-width: 220px; max-width: 300px"
        data-testid="superadmin-scope-device"
        @update:model-value="onSelectDevice"
      />

      <v-btn
        v-if="resolvedAccountScope.kind !== 'all' || selectedAgentId"
        size="x-small"
        variant="text"
        prepend-icon="mdi-filter-off-outline"
        data-testid="superadmin-scope-reset"
        @click="resetScope"
      >
        {{ t('mh.superAdminScope.clear') }}
      </v-btn>
    </div>
  </v-card>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { platformAccountsApi, type PlatformAccountItem } from '@/api/platformAccounts'
import { isSuperAdminBuildEnabled } from '@/platform'
import { useAgentStore } from '@/stores/agents'
import { useAuthStore } from '@/stores/auth'
import {
  GUEST_SCOPE_QUERY_VALUE,
  accountScopeFromRaw,
  accountScopeToSelectValue,
  matchesAccountScope,
  type AccountScope,
} from './superAdminScope'

const props = withDefaults(
  defineProps<{
    accountScope?: AccountScope
    userId?: string | null
    agentId?: string | null
    syncQuery?: boolean
  }>(),
  {
    accountScope: undefined,
    userId: undefined,
    agentId: null,
    syncQuery: true,
  },
)

const emit = defineEmits<{
  'update:accountScope': [value: AccountScope]
  'update:userId': [value: string | null]
  'update:agentId': [value: string | null]
}>()

const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const agentStore = useAgentStore()

const accounts = ref<PlatformAccountItem[]>([])

const visible = computed(() => isSuperAdminBuildEnabled() && auth.isSuperAdminWorkspace)

const resolvedAccountScope = computed<AccountScope>(() => {
  if (props.accountScope) return props.accountScope
  if (props.userId !== undefined) return accountScopeFromRaw(props.userId)
  if (route.query.account_scope === 'guest_only') return { kind: 'guest_only' }
  return accountScopeFromRaw(route.query.user_id ?? route.query.user)
})

const selectedAccountSelectValue = computed<string | null>(() =>
  accountScopeToSelectValue(resolvedAccountScope.value),
)

const selectedAgentId = computed<string | null>(() => {
  if (props.agentId !== undefined && props.agentId !== null) return props.agentId || null
  const q = route.query.agent_id ?? route.query.device_id
  return typeof q === 'string' && q.trim() ? q.trim() : null
})

const accountItems = computed(() => [
  { value: null, label: t('mh.superAdminScope.allAccountsAndGuests') },
  { value: GUEST_SCOPE_QUERY_VALUE, label: t('mh.superAdminScope.guestDevicesOnly') },
  ...accounts.value.map((a) => ({
    value: a.user_id,
    label: `${a.display_name || a.username} (${a.email})`,
  })),
])

const deviceItems = computed(() => {
  const scope = resolvedAccountScope.value
  const filtered = agentStore.agents.filter((a) => {
    const raw = a as unknown as {
      owner_user_id?: string | null
      user_id?: string | null
      guest_enrollment?: boolean | null
      is_guest?: boolean | null
      ephemeral?: boolean | null
      is_temporary?: boolean | null
    }
    // P1-12: Exact ownership matching for concrete accounts — NEVER leak ownerless
    // or guest devices into a concrete user's device dropdown!
    return matchesAccountScope(raw, scope)
  })
  return [
    { value: null, label: t('mh.superAdminScope.allDevices') },
    ...filtered.map((a) => ({
      value: a.id,
      label: a.display_name || a.name,
    })),
  ]
})

// P1-12: Invalidate an incompatible device selection whenever account scope or device roster changes.
watch(
  [resolvedAccountScope, deviceItems],
  ([scope, items]) => {
    const currentAgent = selectedAgentId.value
    if (!currentAgent || agentStore.agents.length === 0) return
    if (!items.some((item) => item.value === currentAgent)) {
      updateQuery(scope, null)
    }
  },
)

function updateQuery(nextScope: AccountScope, nextAgent: string | null) {
  emit('update:accountScope', nextScope)
  emit('update:userId', accountScopeToSelectValue(nextScope))
  emit('update:agentId', nextAgent)
  if (!props.syncQuery) return
  const query = { ...route.query }
  if (nextScope.kind === 'account') {
    query.user_id = nextScope.userId
    delete query.account_scope
  } else if (nextScope.kind === 'guest_only') {
    delete query.user_id
    delete query.user
    query.account_scope = 'guest_only'
  } else {
    delete query.user_id
    delete query.user
    delete query.account_scope
  }
  if (nextAgent) query.agent_id = nextAgent
  else {
    delete query.agent_id
    delete query.device_id
  }
  void router.replace({ query })
}

function onSelectUser(val: string | null) {
  updateQuery(accountScopeFromRaw(val), null)
}

function onSelectDevice(val: string | null) {
  updateQuery(resolvedAccountScope.value, val || null)
}

function resetScope() {
  updateQuery({ kind: 'all' }, null)
}

async function loadAccounts() {
  if (!visible.value) return
  try {
    const res = await platformAccountsApi.list()
    accounts.value = res.items ?? []
  } catch {
    accounts.value = []
  }
}

watch(visible, (ok) => {
  if (ok && accounts.value.length === 0) void loadAccounts()
})

onMounted(() => {
  void loadAccounts()
})
</script>
