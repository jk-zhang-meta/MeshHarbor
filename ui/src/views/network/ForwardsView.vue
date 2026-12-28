<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div :class="['forwards-view', { 'forwards-view--embedded': Boolean(embedded) }]">
    <v-container v-if="showScopeBar" fluid class="pb-0 px-3 px-md-5 forwards-scope-container">
      <component
        :is="SuperAdminScopeBar"
        :user-id="scopeUserId"
        :agent-id="scopeAgentId"
        @update:user-id="(v: string | null) => (scopeUserId = v)"
        @update:agent-id="(v: string | null) => (scopeAgentId = v)"
      />
    </v-container>
    <PortForwardPanel :devices="devices" :user-id="scopeUserId" :agent-id="scopeAgentId" />
  </div>
</template>

<script setup lang="ts">
import { computed, defineAsyncComponent, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import PortForwardPanel from '@/components/network/PortForwardPanel.vue'
import { useViewActive } from '@/composables/useKeepAliveState'
import { isSuperAdminBuildEnabled } from '@/platform'
import { isDesktopApp, useDesktopContext } from '@/composables/useDesktopContext'
import { useAgentStore } from '@/stores/agents'
import { useAuthStore } from '@/stores/auth'

defineOptions({ name: 'ForwardsView' })

const props = defineProps<{ embedded?: boolean }>()
const route = useRoute()
const auth = useAuthStore()
const agentStore = useAgentStore()
const desktopCtx = useDesktopContext()
const { isActive, onActivate, onDeactivate } = useViewActive()
let hasBeenDeactivated = false

const showScopeBar = computed(
  () => !props.embedded && isSuperAdminBuildEnabled() && auth.isSuperAdminWorkspace,
)
const SuperAdminScopeBar = isSuperAdminBuildEnabled()
  ? defineAsyncComponent(() => import('@/components/workspace/SuperAdminScopeBar.vue'))
  : null

function resolveScopeUser(q: Record<string, unknown>): string | null {
  if (q.account_scope === 'guest_only' || q.user_id === '__guest__') return '__guest__'
  return typeof q.user_id === 'string' && q.user_id.trim() ? q.user_id.trim() : null
}
function resolveScopeAgent(q: Record<string, unknown>): string | null {
  const raw = q.agent_id ?? q.device_id
  return typeof raw === 'string' && raw.trim() ? raw.trim() : null
}

const scopeUserId = ref<string | null>(resolveScopeUser(route.query as Record<string, unknown>))
const scopeAgentId = ref<string | null>(resolveScopeAgent(route.query as Record<string, unknown>))

function syncQueryFromRoute() {
  const q = route.query as Record<string, unknown>
  scopeUserId.value = resolveScopeUser(q)
  scopeAgentId.value = resolveScopeAgent(q)
}

watch(
  () => route.query,
  () => {
    if (!isActive.value) return
    syncQueryFromRoute()
  },
)

onActivate(() => {
  syncQueryFromRoute()
  if (hasBeenDeactivated && isDesktopApp() && desktopCtx.devices.value.length === 0) {
    void desktopCtx.refreshDesktopDevices()
  }
})

onDeactivate(() => {
  hasBeenDeactivated = true
})

const devices = computed(() => {
  if (isDesktopApp() && agentStore.agents.length === 0) {
    return desktopCtx.devices.value
      .filter((d) => !scopeAgentId.value || d.id === scopeAgentId.value)
      .map((d) => ({
        id: d.id,
        name: d.display_name || d.name,
      }))
  }
  return agentStore.agents
    .filter((a) => {
      if (scopeAgentId.value && a.id !== scopeAgentId.value) return false
      if (scopeUserId.value) {
        const raw = a as unknown as {
          owner_user_id?: string | null
          user_id?: string | null
          guest_enrollment?: boolean | null
          is_guest?: boolean | null
          ephemeral?: boolean | null
          is_temporary?: boolean | null
        }
        const owner = (raw.owner_user_id || raw.user_id || '').trim()
        const isGuest = Boolean(
          raw.guest_enrollment || raw.is_guest || raw.ephemeral || raw.is_temporary || !owner,
        )
        if (scopeUserId.value === '__guest__') {
          if (!isGuest) return false
        } else if (isGuest || !owner || owner !== scopeUserId.value) {
          return false
        }
      }
      return true
    })
    .map((a) => ({
      id: a.id,
      name: a.display_name || a.name,
    }))
})

onMounted(() => {
  if (isDesktopApp() && desktopCtx.devices.value.length === 0) {
    void desktopCtx.refreshDesktopDevices()
  }
})
</script>

<style scoped>
.forwards-scope-container,
.forwards-view :deep(.port-forward-panel) {
  max-width: 1280px;
  margin-inline: auto;
}

.forwards-view--embedded :deep(.port-forward-panel) {
  padding-inline: 0 !important;
  padding-top: 4px !important;
}

.forwards-view :deep(.port-forward-panel .v-card) {
  background: var(--mh-surface) !important;
  border: 1px solid var(--mh-hairline) !important;
  border-radius: var(--mh-radius-lg) !important;
  box-shadow: var(--mh-card-shadow) !important;
  transition:
    border-color 150ms ease-out,
    box-shadow 150ms ease-out;
}

.forwards-view :deep(.port-forward-panel .v-card:hover) {
  border-color: var(--mh-border-strong) !important;
  box-shadow: var(--mh-card-shadow-hover) !important;
}

.forwards-view :deep([data-testid^='forward-preset-']) {
  background: var(--mh-tile-bg) !important;
  border: 1px solid var(--mh-border-strong) !important;
  box-shadow: var(--mh-tile-shadow);
  color: rgba(var(--v-theme-on-surface), 0.86) !important;
  transition:
    background-color 130ms ease-out,
    border-color 130ms ease-out,
    color 130ms ease-out;
}

.forwards-view :deep([data-testid^='forward-preset-']:hover) {
  background: var(--mh-tile-hover) !important;
  border-color: var(--mh-border-hover) !important;
  color: var(--mh-primary-ink) !important;
}

.forwards-view :deep([data-testid='forwards-table'] table thead th) {
  background: var(--mh-surface-subtle);
  border-bottom: 1px solid var(--mh-hairline) !important;
}

.forwards-view :deep([data-testid='forwards-table'] table tbody tr) {
  transition: background-color 130ms ease-out;
}

.forwards-view :deep([data-testid='forwards-table'] table tbody tr:hover) {
  background: var(--mh-surface-hover);
}

.forwards-view :deep([data-testid='forwards-table'] table tbody tr:not(:last-child) td) {
  border-bottom: 1px solid var(--mh-hairline-subtle) !important;
}

@media (prefers-reduced-motion: reduce) {
  .forwards-view :deep(.port-forward-panel .v-card),
  .forwards-view :deep([data-testid^='forward-preset-']),
  .forwards-view :deep([data-testid='forwards-table'] table tbody tr) {
    transition: none;
  }
}
</style>
