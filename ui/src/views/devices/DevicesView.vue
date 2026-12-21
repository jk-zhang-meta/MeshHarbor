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
      v-if="showTemporaryTab || managedView"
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
      <v-tab v-if="managedView" value="managed" prepend-icon="mdi-monitor-plus" data-testid="devices-tab-managed">
        {{ t('mh.managedDevices.title') }}
      </v-tab>
      <v-tab v-if="showTemporaryTab" value="temporary" prepend-icon="mdi-account-plus-outline" data-testid="devices-tab-temporary">
        {{ t('mh.deviceInvitations.title') }}
        <v-chip
          v-if="activeTempCount > 0"
          size="x-small"
          variant="tonal"
          color="primary"
          class="ml-2"
          data-testid="devices-temp-count"
          :title="t('tempDevices.title')"
        >
          {{ activeTempCount }}
        </v-chip>
      </v-tab>
    </v-tabs>

    <ManagedDevicesSection
      v-if="activeTab === 'managed' && managedView"
      :key="`${managedView.userId}:${managedView.tenantId}:${managedView.trusted ? 'trusted' : managedView.expiresAt}`"
    />
    <DeviceInvitations v-else-if="activeTab === 'temporary'" @updated="onTemporaryUpdated" />
    <agents-section v-else :tenant-id="tenantId" />
  </v-container>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import AgentsSection from '@/components/admin/AgentsSection.vue'
import ManagedDevicesSection from '@/components/admin/ManagedDevicesSection.vue'
import DeviceInvitations from './DeviceInvitations.vue'
import { ApiError, api } from '@/api/client'
import { currentPlatformView } from '@/api/platformView'
import { useAuthStore } from '@/stores/auth'
import { hasActiveAccess } from '@/stores/platformAccess'
import { useTenantStore } from '@/stores/tenant'
import { canManageAgents } from '@/utils/permissions'

const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const tenantStore = useTenantStore()

const tenantId = computed(() => String(route.params.tenantId || tenantStore.current?.id || ''))
const canManageTemp = computed(() =>
  tenantStore.current?.id === tenantId.value &&
  tenantStore.myPermissionsTenantId === tenantId.value &&
  canManageAgents(tenantStore.myPermissions, tenantStore.isOwner),
)

const tempAvailable = ref<boolean | null>(null)
const activeTempCount = ref(0)

const showTemporaryTab = computed(() => canManageTemp.value && tempAvailable.value !== false)

const managedView = computed(() => {
  if (!auth.platformActive || !auth.isPlatformAdmin || !auth.isAuthenticated || auth.leavingPlatform ||
    !hasActiveAccess(auth.platformAccess)) return null
  const view = currentPlatformView()
  if (!view || view.userId !== auth.user?.id || view.tenantId !== tenantId.value ||
    view.tenantId !== auth.platformAccess?.tenant_id) return null
  if (view.trusted && auth.platformAccess?.trusted_workspace === true) return view
  return view.expiresAt === auth.platformAccess.expires_at ? view : null
})

const activeTab = computed(() => {
  if (route.query.tab === 'managed' && managedView.value) return 'managed'
  return route.query.tab === 'temporary' && showTemporaryTab.value ? 'temporary' : 'fleet'
})

function selectTab(next: unknown) {
  const query = { ...route.query }
  if (next === 'temporary') query.tab = 'temporary'
  else {
    if (next === 'managed' && managedView.value) query.tab = 'managed'
    else delete query.tab
    delete query.invite
    if (query.direction === 'return') delete query.direction
  }
  void router.replace({ query })
}

function onTemporaryUpdated(count: number) {
  tempAvailable.value = true
  activeTempCount.value = count
}

let probeSeq = 0
async function probeTemporaryCount(tid: string) {
  const seq = ++probeSeq
  if (!tid || !canManageTemp.value) {
    tempAvailable.value = null
    activeTempCount.value = 0
    return
  }
  try {
    const r = await api.get<{ items: Array<{ state: string }>; active_count?: number }>(
      `/tenant/${tid}/device-invite`,
    )
    if (seq !== probeSeq) return
    tempAvailable.value = true
    activeTempCount.value =
      typeof r.active_count === 'number'
        ? r.active_count
        : Array.isArray(r.items)
          ? r.items.filter((item) => item.state !== 'ended').length
          : 0
  } catch (e) {
    if (seq !== probeSeq) return
    const status = e instanceof ApiError ? e.status : 0
    const msg = e instanceof ApiError ? e.message.toLowerCase() : ''
    const disabled503 = status === 503 && (msg.includes('disabled') || msg.includes('not enabled'))
    if (status === 403 || status === 404 || disabled503) {
      tempAvailable.value = false
    }
    activeTempCount.value = 0
  }
}

watch(
  [tenantId, canManageTemp] as const,
  ([tid]) => {
    void probeTemporaryCount(tid)
  },
  { immediate: true },
)
</script>
