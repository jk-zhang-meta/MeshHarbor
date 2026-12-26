<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-2 pa-md-4 pa-xl-6" data-testid="sharing-invitations-view">
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
      <div>
        <h1 class="text-h5 text-md-h4">{{ t('mh.sharing.title') }}</h1>
        <p class="text-body-2 text-medium-emphasis mt-1 mb-0">
          {{ t('mh.sharing.subtitle') }}
        </p>
      </div>
    </div>

    <v-tabs
      :model-value="activeTab"
      color="primary"
      density="comfortable"
      show-arrows
      class="mb-4"
      data-testid="sharing-tabs"
      @update:model-value="selectTab"
    >
      <v-tab value="shares" prepend-icon="mdi-account-arrow-right-outline" data-testid="sharing-tab-shares">
        {{ t('mh.sharing.tabs.shares') }}
      </v-tab>
      <v-tab
        v-if="showInvitationsTab"
        value="invitations"
        prepend-icon="mdi-monitor-arrow-down-variant"
        data-testid="sharing-tab-invitations"
      >
        {{ t('mh.sharing.tabs.invitations') }}
        <v-chip
          v-if="activeTempCount > 0"
          size="x-small"
          variant="tonal"
          color="primary"
          class="ml-2"
          data-testid="sharing-temp-count"
          :title="t('tempDevices.title')"
        >
          {{ activeTempCount }}
        </v-chip>
      </v-tab>
    </v-tabs>

    <TemporaryDevicesSection
      v-if="activeTab === 'invitations' && showInvitationsTab && tenantId"
      :key="`${auth.user?.id}:${tenantId}`"
      :tenant-id="tenantId"
      @updated="onTemporaryUpdated"
    />
    <DeviceSharesView v-else embedded />
  </v-container>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import TemporaryDevicesSection from '@/components/admin/TemporaryDevicesSection.vue'
import DeviceSharesView from '@/views/account/DeviceSharesView.vue'
import { ApiError, api } from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { useCapabilitiesStore } from '@/stores/capabilities'
import { useTenantStore } from '@/stores/tenant'
import { canManageAgents } from '@/utils/permissions'

const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const tenantStore = useTenantStore()
const caps = useCapabilitiesStore()

const tenantId = computed(() => String(route.params.tenantId || tenantStore.current?.id || ''))
const canManageTemp = computed(
  () =>
    caps.has('fleet') &&
    Boolean(tenantId.value) &&
    tenantStore.current?.id === tenantId.value &&
    tenantStore.myPermissionsTenantId === tenantId.value &&
    (auth.isSuperAdminWorkspace || canManageAgents(tenantStore.myPermissions, tenantStore.isOwner)),
)

const tempAvailable = ref<boolean | null>(null)
const activeTempCount = ref(0)

const showInvitationsTab = computed(() => canManageTemp.value && tempAvailable.value !== false)

const activeTab = computed<'shares' | 'invitations'>(() => {
  const { tab, invite, direction, share_device } = route.query
  if (share_device || direction === 'sent' || direction === 'received' || invite === 'account') {
    return 'shares'
  }
  if (
    showInvitationsTab.value &&
    (tab === 'invitations' || tab === 'temporary' || invite === 'device')
  ) {
    return 'invitations'
  }
  return 'shares'
})

function selectTab(next: unknown) {
  const query = { ...route.query }
  if (next === 'invitations' && showInvitationsTab.value) {
    query.tab = 'invitations'
    delete query.invite
    delete query.direction
    delete query.share_device
  } else {
    delete query.tab
    delete query.invite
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
