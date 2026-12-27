<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <PlatformAccountsView v-if="auth.isSuperAdminWorkspace" />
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
      :model-value="activeTab"
      color="primary"
      density="comfortable"
      class="mb-4"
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

    <!-- Tab 1: Members & Invites -->
    <template v-if="activeTab === 'admin-members'">
      <div v-if="canInvite" class="mb-4">
        <v-btn-toggle
          :model-value="membersSub"
          mandatory
          density="compact"
          variant="outlined"
          color="primary"
          divided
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

      <MembersSection v-if="membersSub === 'members' || !canInvite" :tenant-id="tenantId" />
      <InviteManageView v-else :tenant-id="tenantId" embedded />
    </template>

    <!-- Tab 2: Policies -->
    <SettingsSection v-else-if="activeTab === 'admin-settings'" :tenant-id="tenantId" />
    <GrantsSection v-else-if="activeTab === 'admin-grants' && tenantId" :key="tenantId" :tenant-id="tenantId" />
  </v-container>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { useTenantStore } from '@/stores/tenant'
import { useAuthStore } from '@/stores/auth'
import { canManageInvites } from '@/utils/permissions'
import PlatformAccountsView from '@/views/admin/PlatformAccountsView.vue'
import MembersSection from '@/components/admin/MembersSection.vue'
import InviteManageView from '@/views/invite/InviteManageView.vue'
import SettingsSection from '@/components/admin/SettingsSection.vue'
import GrantsSection from '@/components/admin/GrantsSection.vue'

type MembersSub = 'members' | 'invites'

defineOptions({ name: 'OrganizationPanel' })

const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const tenantStore = useTenantStore()

const tenantId = computed(() => String(route.params.tenantId || tenantStore.current?.id || ''))
const activeTab = computed(() =>
  route.name === 'admin-settings' || route.name === 'admin-grants' ? route.name : 'admin-members',
)
const canInvite = computed(() =>
  canManageInvites(tenantStore.myPermissions, tenantStore.isOwner),
)

const membersSub = computed<MembersSub>(() =>
  canInvite.value && route.query.sub === 'invites' ? 'invites' : 'members',
)

function setMembersSub(next: unknown) {
  const sub: MembersSub = canInvite.value && next === 'invites' ? 'invites' : 'members'
  const query = { ...route.query }
  if (sub === 'members') delete query.sub
  else query.sub = sub
  void router.replace({ name: 'admin-members', params: { tenantId: tenantId.value }, query })
}
</script>
