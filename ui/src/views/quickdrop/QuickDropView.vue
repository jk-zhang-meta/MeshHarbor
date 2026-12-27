<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div>
    <v-container v-if="showScopeBar" fluid class="pb-0 px-3 px-md-5">
      <component
        :is="SuperAdminScopeBar"
        :user-id="scopeUserId"
        :agent-id="scopeAgentId"
        @update:user-id="(v: string | null) => (scopeUserId = v)"
        @update:agent-id="(v: string | null) => (scopeAgentId = v)"
      />
    </v-container>
    <QuickDropDrawer :targets="targets" :initial-target-id="scopeAgentId" />
  </div>
</template>

<script setup lang="ts">
import { computed, defineAsyncComponent, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import QuickDropDrawer from '@/components/quickdrop/QuickDropDrawer.vue'
import { useViewActive } from '@/composables/useKeepAliveState'
import { isSuperAdminBuildEnabled } from '@/platform'
import { isDesktopApp, useDesktopContext } from '@/composables/useDesktopContext'
import { useAgentStore } from '@/stores/agents'
import { useAuthStore } from '@/stores/auth'

defineOptions({ name: 'QuickDropView' })

const route = useRoute()
const auth = useAuthStore()
const agentStore = useAgentStore()
const desktopCtx = useDesktopContext()
const { isActive, onActivate, onDeactivate } = useViewActive()
let hasBeenDeactivated = false

const showScopeBar = computed(() => isSuperAdminBuildEnabled() && auth.isSuperAdminWorkspace)
const SuperAdminScopeBar = isSuperAdminBuildEnabled()
  ? defineAsyncComponent(() => import('@/components/workspace/SuperAdminScopeBar.vue'))
  : null

function resolveUserQuery(q: Record<string, unknown>): string | null {
  if (q.account_scope === 'guest_only' || q.user_id === '__guest__') return '__guest__'
  return typeof q.user_id === 'string' && q.user_id.trim() ? q.user_id.trim() : null
}
function resolveAgentQuery(q: Record<string, unknown>): string | null {
  const raw = q.agent_id ?? q.device_id
  return typeof raw === 'string' && raw.trim() ? raw.trim() : null
}

const scopeUserId = ref<string | null>(resolveUserQuery(route.query as Record<string, unknown>))
const scopeAgentId = ref<string | null>(resolveAgentQuery(route.query as Record<string, unknown>))

function syncQueryFromRoute() {
  const q = route.query as Record<string, unknown>
  scopeUserId.value = resolveUserQuery(q)
  scopeAgentId.value = resolveAgentQuery(q)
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

const targets = computed(() => {
  if (isDesktopApp() && agentStore.agents.length === 0) {
    return desktopCtx.devices.value
      .filter((d) => !scopeAgentId.value || d.id === scopeAgentId.value)
      .map((d) => ({
        id: d.id,
        name: d.display_name || d.name,
        online: Boolean(d.is_online || d.presence === 'online'),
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
      online: Boolean(a.is_online || a.presence === 'online'),
    }))
})

onMounted(() => {
  if (isDesktopApp() && desktopCtx.devices.value.length === 0) {
    void desktopCtx.refreshDesktopDevices()
  }
})
</script>
