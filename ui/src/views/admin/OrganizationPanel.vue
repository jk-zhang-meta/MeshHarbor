<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <PlatformAccountsView v-if="auth.isSuperAdminWorkspace && activeTab !== 'admin-grants'" />
  <v-container v-else fluid class="pa-2 pa-md-4 pa-xl-6">
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
      <div>
        <h1 class="text-h5 text-md-h4">{{ t('mh.org.title') }}</h1>
        <p class="text-body-2 text-medium-emphasis mt-1 mb-0">
          {{ t('mh.org.subtitle') }}
        </p>
      </div>
    </div>

    <v-tabs
      :model-value="tabSource"
      color="primary"
      density="comfortable"
      class="org-tabs mb-4"
      data-testid="organization-tabs"
    >
      <v-tab
        value="admin-members"
        :to="{ name: 'admin-members', params: { tenantId } }"
        prepend-icon="mdi-account-group-outline"
        data-testid="org-tab-members"
      >
        {{ t('mh.org.tabs.membersInvites') }}
      </v-tab>
      <v-tab
        value="admin-settings"
        :to="{ name: 'admin-settings', params: { tenantId } }"
        prepend-icon="mdi-tune-variant"
        data-testid="org-tab-policies"
      >
        {{ t('mh.org.tabs.policies') }}
      </v-tab>
      <v-tab
        v-if="(tenantStore.isOwner && tenantStore.myPermissionsTenantId === tenantId) || activeTab === 'admin-grants'"
        value="admin-grants"
        :to="{ name: 'admin-grants', params: { tenantId } }"
        prepend-icon="mdi-shield-key-outline"
        data-testid="org-tab-grants"
      >
        {{ t('mh.org.tabs.grants') }}
      </v-tab>
    </v-tabs>

    <v-card v-if="isTabSwitching" variant="outlined" class="org-loading-card">
      <DesktopPageLoadingShell
        compact
        :loading-label="tabLoadingLabel"
        test-id="org-tab-loading"
      />
    </v-card>

    <!-- Tab 1: Members & Invites -->
    <template v-else-if="renderedTab === 'admin-members'">
      <div v-if="canInvite" class="mb-4">
        <v-btn-toggle
          :model-value="membersSubSource"
          mandatory
          density="compact"
          variant="outlined"
          color="primary"
          divided
          class="mh-segmented"
          data-testid="org-members-subtabs"
          @update:model-value="setMembersSub"
        >
          <v-btn
            value="members"
            size="small"
            prepend-icon="mdi-account-group-outline"
            data-testid="org-sub-members"
          >
            {{ t('mh.org.sub.members') }}
          </v-btn>
          <v-btn
            value="invites"
            size="small"
            prepend-icon="mdi-account-plus-outline"
            data-testid="org-sub-invites"
          >
            {{ t('mh.org.sub.invites') }}
          </v-btn>
        </v-btn-toggle>
      </div>

      <v-card v-if="isMembersSubSwitching" variant="outlined" class="org-loading-card">
        <DesktopPageLoadingShell
          compact
          :loading-label="membersSubLoadingLabel"
          test-id="org-members-sub-loading"
        />
      </v-card>
      <MembersSection v-else-if="renderedMembersSub === 'members' || !canInvite" :tenant-id="tenantId" />
      <InviteManageView v-else :tenant-id="tenantId" embedded />
    </template>

    <!-- Tab 2: Policies -->
    <SettingsSection v-else-if="renderedTab === 'admin-settings'" :tenant-id="tenantId" />
    <div v-else-if="renderedTab === 'admin-grants' && tenantId" class="d-flex flex-column ga-5">
      <ManagementDevicesPanel :key="`mgmt-${tenantId}`" :tenant-id="tenantId" />
      <GrantsSection :key="tenantId" :tenant-id="tenantId" />
    </div>
  </v-container>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { useDeferredTab } from '@/composables/useKeepAliveState'
import { useTenantStore } from '@/stores/tenant'
import { useAuthStore } from '@/stores/auth'
import { canManageInvites } from '@/utils/permissions'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'
import PlatformAccountsView from '@/views/admin/PlatformAccountsView.vue'
import MembersSection from '@/components/admin/MembersSection.vue'
import InviteManageView from '@/views/invite/InviteManageView.vue'
import SettingsSection from '@/components/admin/SettingsSection.vue'
import GrantsSection from '@/components/admin/GrantsSection.vue'
import ManagementDevicesPanel from '@/components/devices/ManagementDevicesPanel.vue'

type OrgTab = 'admin-members' | 'admin-settings' | 'admin-grants'
type MembersSub = 'members' | 'invites'

defineOptions({ name: 'OrganizationPanel' })

const { t, locale } = useI18n()
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const tenantStore = useTenantStore()

const tenantId = computed(() => String(route.params.tenantId || tenantStore.current?.id || ''))
const activeTab = computed<OrgTab>(() =>
  route.name === 'admin-settings' || route.name === 'admin-grants'
    ? (route.name as OrgTab)
    : 'admin-members',
)
const tabSource = ref<OrgTab>(activeTab.value)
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
const formatLoadingLabel = (label: string) =>
  String(locale.value).startsWith('zh') ? `正在加载${label}…` : `Loading ${label}…`
const tabLoadingLabel = computed(() => {
  if (tabSource.value === 'admin-settings') return formatLoadingLabel(t('mh.org.tabs.policies'))
  if (tabSource.value === 'admin-grants') return formatLoadingLabel(t('mh.org.tabs.grants'))
  return formatLoadingLabel(t('mh.org.tabs.membersInvites'))
})

const canInvite = computed(() =>
  canManageInvites(tenantStore.myPermissions, tenantStore.isOwner),
)

const membersSub = computed<MembersSub>(() =>
  canInvite.value && route.query.sub === 'invites' ? 'invites' : 'members',
)
const membersSubSource = ref<MembersSub>(membersSub.value)
watch(
  membersSub,
  (next) => {
    membersSubSource.value = next
  },
  { flush: 'sync' },
)
const { renderedTab: renderedMembersSub, isSwitching: isMembersSubSwitching } = useDeferredTab(
  membersSubSource,
  { trackWarm: false },
)
const membersSubLoadingLabel = computed(() =>
  formatLoadingLabel(
    membersSubSource.value === 'invites' ? t('mh.org.sub.invites') : t('mh.org.sub.members'),
  ),
)

function setMembersSub(next: unknown) {
  const sub: MembersSub = canInvite.value && next === 'invites' ? 'invites' : 'members'
  membersSubSource.value = sub
  const query = { ...route.query }
  if (sub === 'members') delete query.sub
  else query.sub = sub
  void router.replace({ name: 'admin-members', params: { tenantId: tenantId.value }, query })
}
</script>

<style scoped>
.org-tabs {
  border-bottom: 1px solid var(--mh-hairline);
}

.org-loading-card {
  border-radius: var(--mh-radius-lg, 14px);
  background: var(--mh-surface);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-card-shadow);
  overflow: hidden;
}
</style>
