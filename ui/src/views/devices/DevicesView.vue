<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-2 pa-md-4 pa-xl-6">
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
      <div>
        <h1 class="text-h5 text-md-h4">{{ t('mh.nav.devices') }}</h1>
        <p class="text-body-2 text-medium-emphasis mt-1 mb-0">
          {{ t('mh.devicesPage.subtitle') }}
        </p>
      </div>
    </div>

    <v-tabs
      v-if="managedView"
      :model-value="activeTab"
      color="primary"
      density="comfortable"
      show-arrows
      class="mb-4"
      data-testid="devices-tabs"
      @update:model-value="selectTab"
    >
      <v-tab value="fleet" prepend-icon="mdi-monitor-multiple" data-testid="devices-tab-fleet">
        {{ t('mh.devicesPage.tabs.fleet') }}
      </v-tab>
      <v-tab value="managed" prepend-icon="mdi-monitor-plus" data-testid="devices-tab-managed">
        {{ t('mh.managedDevices.title') }}
      </v-tab>
    </v-tabs>

    <ManagedDevicesSection
      v-if="activeTab === 'managed' && managedView"
      :key="`${managedView.userId}:${managedView.tenantId}:${managedView.trusted ? 'trusted' : managedView.expiresAt}`"
    />
    <agents-section v-else :tenant-id="tenantId" />
  </v-container>
</template>

<script setup lang="ts">
import { computed, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import AgentsSection from '@/components/admin/AgentsSection.vue'
import ManagedDevicesSection from '@/components/admin/ManagedDevicesSection.vue'
import { currentPlatformView } from '@/api/platformView'
import { useAuthStore } from '@/stores/auth'
import { hasActiveAccess } from '@/stores/platformAccess'
import { useTenantStore } from '@/stores/tenant'

const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const tenantStore = useTenantStore()

const tenantId = computed(() => String(route.params.tenantId || tenantStore.current?.id || ''))

const managedView = computed(() => {
  if (!auth.isSuperAdminWorkspace || !auth.isAuthenticated || auth.leavingPlatform ||
    !hasActiveAccess(auth.platformAccess)) return null
  const view = currentPlatformView()
  if (!view || view.userId !== auth.user?.id || view.tenantId !== tenantId.value ||
    view.tenantId !== auth.platformAccess?.tenant_id) return null
  return view.trusted ? view : null
})

const activeTab = computed(() => {
  if (route.query.tab === 'managed' && managedView.value) return 'managed'
  return 'fleet'
})

// Legacy deep links to `/tenant/:tid/devices?tab=shares|temporary` redirect
// cleanly into the dedicated unified Sharing & Invitations module.
watch(
  [() => route.query.tab, tenantId] as const,
  ([tab, tid]) => {
    if (!tid) return
    if (tab === 'shares' || tab === 'temporary') {
      const nextQuery = { ...route.query }
      nextQuery.tab = tab === 'temporary' ? 'invitations' : 'shares'
      void router.replace({ name: 'sharing', params: { tenantId: tid }, query: nextQuery })
    }
  },
  { immediate: true },
)

function selectTab(next: unknown) {
  const query = { ...route.query }
  if (next === 'managed' && managedView.value) query.tab = 'managed'
  else delete query.tab
  void router.replace({ query })
}
</script>
