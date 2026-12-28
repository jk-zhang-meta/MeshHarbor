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

    <!-- Super-Admin 3-Axis Scope Bar (`workspace-web` ONLY) -->
    <component
      :is="SuperAdminScopeBar"
      v-if="showSuperAdminScopeBar"
      :user-id="scopeUserId"
      :agent-id="scopeAgentId"
      @update:user-id="onScopeUserUpdate"
      @update:agent-id="onScopeAgentUpdate"
    />

    <v-tabs
      :model-value="tabSource"
      color="primary"
      density="comfortable"
      show-arrows
      class="sharing-tabs mb-4"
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

    <v-card v-if="isTabSwitching" variant="outlined" class="sharing-loading-card">
      <DesktopPageLoadingShell
        compact
        :loading-label="tabLoadingLabel"
        test-id="sharing-tab-loading"
      />
    </v-card>
    <TemporaryDevicesSection
      v-else-if="renderedTab === 'invitations' && showInvitationsTab && tenantId"
      :key="`${auth.user?.id}:${tenantId}:${showSuperAdminScopeBar ? `${scopeAccountMode}:${scopedConcreteUserId ?? ''}:${scopeAgentId ?? ''}` : 'std'}`"
      :tenant-id="tenantId"
      :super-admin="showSuperAdminScopeBar"
      :user-id="showSuperAdminScopeBar ? scopedConcreteUserId : null"
      :account-scope="showSuperAdminScopeBar ? scopeAccountMode : 'all'"
      :agent-id="showSuperAdminScopeBar ? scopeAgentId : null"
      @updated="onTemporaryUpdated"
    />
    <DeviceSharesView v-else embedded />
  </v-container>
</template>

<script setup lang="ts">
import { computed, defineAsyncComponent, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import TemporaryDevicesSection from '@/components/admin/TemporaryDevicesSection.vue'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'
import DeviceSharesView from '@/views/account/DeviceSharesView.vue'
import { ApiError, api } from '@/api/client'
import { useDeferredTab, useViewActive } from '@/composables/useKeepAliveState'
import { isSuperAdminBuildEnabled } from '@/platform'
import { useAuthStore } from '@/stores/auth'
import { useCapabilitiesStore } from '@/stores/capabilities'
import { useTenantStore } from '@/stores/tenant'
import { canManageAgents } from '@/utils/permissions'

defineOptions({ name: 'SharingInvitationsView' })

const { t, locale } = useI18n()
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const tenantStore = useTenantStore()
const caps = useCapabilitiesStore()
const { isActive, onActivate } = useViewActive()

const showSuperAdminScopeBar = computed(
  () => isSuperAdminBuildEnabled() && auth.isSuperAdminWorkspace,
)
const SuperAdminScopeBar = isSuperAdminBuildEnabled()
  ? defineAsyncComponent(() => import('@/components/workspace/SuperAdminScopeBar.vue'))
  : null

function resolveScopeUserFromQuery(q: Record<string, unknown>): string | null {
  if (q.account_scope === 'guest_only' || q.user_id === '__guest__') return '__guest__'
  const raw = q.user_id ?? q.user
  return typeof raw === 'string' && raw.trim() ? raw.trim() : null
}

function resolveScopeAgentFromQuery(q: Record<string, unknown>): string | null {
  const raw = q.agent_id ?? q.device_id
  return typeof raw === 'string' && raw.trim() ? raw.trim() : null
}

const scopeUserId = ref<string | null>(
  resolveScopeUserFromQuery(route.query as Record<string, unknown>),
)
const scopeAgentId = ref<string | null>(
  resolveScopeAgentFromQuery(route.query as Record<string, unknown>),
)

function syncScopeFromRoute() {
  scopeUserId.value = resolveScopeUserFromQuery(route.query as Record<string, unknown>)
  scopeAgentId.value = resolveScopeAgentFromQuery(route.query as Record<string, unknown>)
}

watch(
  () => [
    route.query.account_scope,
    route.query.user_id,
    route.query.user,
    route.query.agent_id,
    route.query.device_id,
  ],
  () => {
    if (!isActive.value) return
    syncScopeFromRoute()
  },
)

const scopeAccountMode = computed<'all' | 'guest_only' | 'account'>(() => {
  if (scopeUserId.value === '__guest__') return 'guest_only'
  if (scopeUserId.value && scopeUserId.value.trim()) return 'account'
  return 'all'
})

const scopedConcreteUserId = computed<string | null>(() =>
  scopeAccountMode.value === 'account' ? scopeUserId.value : null,
)

function onScopeUserUpdate(val: string | null) {
  scopeUserId.value = val && val.trim() ? val.trim() : null
}

function onScopeAgentUpdate(val: string | null) {
  scopeAgentId.value = val && val.trim() ? val.trim() : null
}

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

type SharingTab = 'shares' | 'invitations'

const activeTab = computed<SharingTab>(() => {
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

const tabSource = ref<SharingTab>(activeTab.value)
watch(
  activeTab,
  (next) => {
    tabSource.value = next
  },
  { flush: 'sync' },
)
const { renderedTab, isSwitching: isTabSwitching } = useDeferredTab(tabSource, {
  trackWarm: false,
})
const tabLoadingLabel = computed(() => {
  const label =
    tabSource.value === 'invitations'
      ? t('mh.sharing.tabs.invitations')
      : t('mh.sharing.tabs.shares')
  return String(locale.value).startsWith('zh') ? `正在加载${label}…` : `Loading ${label}…`
})

function selectTab(next: unknown) {
  const resolved: SharingTab =
    next === 'invitations' && showInvitationsTab.value ? 'invitations' : 'shares'
  tabSource.value = resolved
  const query = { ...route.query }
  if (resolved === 'invitations') {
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

interface ScopedInviteProbeItem {
  state: string
  inviter_user_id?: string | null
  owner_user_id?: string | null
  agent_id?: string | null
  staged_agent_id?: string | null
  converted?: boolean
  is_guest?: boolean
}

function matchesInviteScope(
  item: ScopedInviteProbeItem,
  accountScope: 'all' | 'guest_only' | 'account',
  userId: string | null,
  agentId: string | null,
): boolean {
  if (agentId) {
    const matchedAgent = item.agent_id === agentId || item.staged_agent_id === agentId
    if (!matchedAgent) return false
  }
  if (accountScope === 'account' && userId) {
    const owner = (item.owner_user_id || '').trim()
    const inviter = (item.inviter_user_id || '').trim()
    if (inviter !== userId && owner !== userId) return false
  } else if (accountScope === 'guest_only') {
    if (item.is_guest === false) return false
    if (item.is_guest !== true && item.converted === true) return false
  }
  return true
}

let probeSeq = 0
async function probeTemporaryCount(tid: string) {
  const seq = ++probeSeq
  const capturedSuperAdmin = showSuperAdminScopeBar.value
  const capturedScope = capturedSuperAdmin ? scopeAccountMode.value : 'all'
  const capturedUserId = capturedSuperAdmin ? scopedConcreteUserId.value : null
  const capturedAgentId = capturedSuperAdmin ? scopeAgentId.value : null
  const isNarrowScoped = capturedSuperAdmin && (capturedScope !== 'all' || Boolean(capturedAgentId))

  if (!tid || !canManageTemp.value) {
    tempAvailable.value = null
    activeTempCount.value = 0
    return
  }
  try {
    // R3-P1-11: Never unconditionally query `scope=all` when a specific account,
    // guest scope, or device is selected in Super-Admin mode!
    const qs = new URLSearchParams()
    if (capturedSuperAdmin) {
      if (isNarrowScoped) {
        if (capturedScope === 'guest_only') {
          qs.set('account_scope', 'guest_only')
        } else if (capturedScope === 'account' && capturedUserId) {
          qs.set('user_id', capturedUserId)
        }
        if (capturedAgentId) {
          qs.set('agent_id', capturedAgentId)
        }
      } else {
        qs.set('scope', 'all')
      }
    }
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    const r = await api.get<{ items: ScopedInviteProbeItem[]; active_count?: number }>(
      `/tenant/${tid}/device-invite${suffix}`,
    )
    if (seq !== probeSeq) return
    tempAvailable.value = true
    const rawItems = Array.isArray(r.items) ? r.items : []
    if (isNarrowScoped) {
      const filtered = rawItems.filter((item) =>
        matchesInviteScope(item, capturedScope, capturedUserId, capturedAgentId),
      )
      activeTempCount.value = filtered.filter((item) => item.state !== 'ended').length
    } else {
      activeTempCount.value =
        typeof r.active_count === 'number'
          ? r.active_count
          : rawItems.filter((item) => item.state !== 'ended').length
    }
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

let dirtyProbe = false

watch(
  [
    tenantId,
    canManageTemp,
    showSuperAdminScopeBar,
    scopeAccountMode,
    scopedConcreteUserId,
    scopeAgentId,
  ] as const,
  ([tid]) => {
    // R4-P1-10: Reset tab badge count immediately on scope change BEFORE awaiting probe!
    activeTempCount.value = 0
    if (!isActive.value) {
      dirtyProbe = true
      return
    }
    dirtyProbe = false
    void probeTemporaryCount(tid)
  },
  { immediate: true },
)

onActivate(() => {
  syncScopeFromRoute()
  if (dirtyProbe) {
    dirtyProbe = false
    void probeTemporaryCount(tenantId.value)
  }
})
</script>

<style scoped>
.sharing-tabs {
  border-bottom: 1px solid var(--mh-hairline);
}

.sharing-loading-card {
  border-radius: var(--mh-radius-lg, 14px);
  background: var(--mh-surface);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-card-shadow);
  overflow: hidden;
}
</style>
