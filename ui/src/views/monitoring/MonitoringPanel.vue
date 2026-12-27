<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-2 pa-md-4 pa-xl-6">
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
      <div>
        <h1 class="text-h5 text-md-h4">{{ t('mh.monitoring.title') }}</h1>
        <p class="text-body-2 text-medium-emphasis mt-1 mb-0">
          {{ t('mh.monitoring.subtitle') }}
        </p>
      </div>
    </div>

    <!-- Super-Admin 3-Axis Scope Bar (`workspace-web` ONLY) -->
    <component :is="SuperAdminScopeBar" v-if="showSuperAdminScopeBar" />

    <v-tabs
      :model-value="activeTab"
      color="primary"
      density="comfortable"
      class="mb-4"
    >
      <v-tab
        v-if="canSeeMonitoring"
        value="monitoring-live"
        :to="{ name: 'monitoring-live', params: { tenantId }, query: preservedScopeQuery }"
        prepend-icon="mdi-radar"
      >
        {{ t('mh.monitoring.tabs.live') }}
      </v-tab>
      <v-tab
        v-if="canSeeMonitoring"
        value="monitoring-history"
        :to="{ name: 'monitoring-history', params: { tenantId }, query: preservedScopeQuery }"
        prepend-icon="mdi-history"
      >
        {{ t('mh.monitoring.tabs.history') }}
      </v-tab>
      <v-tab
        v-if="canSeeExec"
        value="monitoring-exec"
        :to="{ name: 'monitoring-exec', params: { tenantId }, query: preservedScopeQuery }"
        prepend-icon="mdi-console-line"
      >
        {{ t('nav.execAudit') }}
      </v-tab>
      <v-tab
        value="monitoring-alerts"
        :to="{ name: 'monitoring-alerts', params: { tenantId }, query: preservedScopeQuery }"
        prepend-icon="mdi-bell-alert-outline"
        data-testid="monitoring-tab-alerts"
      >
        {{ t('mh.alerts.tab') }}
      </v-tab>
    </v-tabs>

    <router-view v-slot="{ Component }">
      <KeepAlive :include="MONITORING_KEEP_ALIVE_INCLUDE" :max="4">
        <component :is="Component" />
      </KeepAlive>
    </router-view>
  </v-container>
</template>

<script setup lang="ts">
import { computed, defineAsyncComponent } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { isSuperAdminBuildEnabled } from '@/platform'
import { useAuthStore } from '@/stores/auth'
import { useTenantStore } from '@/stores/tenant'
import { canViewExecAudit, canViewMonitoring } from '@/utils/permissions'
import { MONITORING_KEEP_ALIVE_INCLUDE } from '@/composables/useKeepAliveState'

defineOptions({ name: 'MonitoringPanel' })

const { t } = useI18n()
const route = useRoute()
const authStore = useAuthStore()
const tenantStore = useTenantStore()

const showSuperAdminScopeBar = computed(
  () => isSuperAdminBuildEnabled() && authStore.isSuperAdminWorkspace,
)
const SuperAdminScopeBar = isSuperAdminBuildEnabled()
  ? defineAsyncComponent(() => import('@/components/workspace/SuperAdminScopeBar.vue'))
  : null

const preservedScopeQuery = computed(() => {
  const out: Record<string, string> = {}
  for (const key of ['user_id', 'account_scope', 'agent_id'] as const) {
    const val = route.query[key]
    if (typeof val === 'string' && val.trim()) out[key] = val.trim()
  }
  return out
})

const tenantId = computed(() => String(route.params.tenantId || tenantStore.current?.id || ''))
const activeTab = computed(() => String(route.name || 'monitoring-live'))
const canSeeMonitoring = computed(
  () =>
    authStore.isSuperAdminWorkspace ||
    canViewMonitoring(tenantStore.myPermissions, tenantStore.isOwner),
)
const canSeeExec = computed(
  () =>
    authStore.isSuperAdminWorkspace ||
    canViewExecAudit(tenantStore.myPermissions, tenantStore.isOwner),
)
</script>
