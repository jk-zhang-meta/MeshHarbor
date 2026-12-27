<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-2 pa-md-4 pa-xl-6">
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
      <div>
        <h1 class="text-h5 text-md-h4">{{ t('nav.network') }}</h1>
        <p class="text-body-2 text-medium-emphasis mt-1 mb-0">
          {{ t('mh.network.subtitle') }}
        </p>
      </div>
      <v-select
        v-if="showSuperAdminScopeBar && tenantChoices.length > 0"
        :model-value="tenantId"
        :items="tenantChoices"
        item-title="title"
        item-value="value"
        density="compact"
        variant="outlined"
        hide-details
        prepend-inner-icon="mdi-domain"
        :label="t('mh.superAdminScope.accountLabel')"
        style="min-width: 240px; max-width: 320px"
        data-testid="network-superadmin-tenant-select"
        @update:model-value="switchNetworkTenant"
      />
    </div>

    <!-- Super-Admin 3-Axis Scope Bar (`workspace-web` ONLY) -->
    <component :is="SuperAdminScopeBar" v-if="showSuperAdminScopeBar" />

    <v-tabs
      :model-value="activeTab"
      color="primary"
      density="comfortable"
      class="mb-4"
      data-testid="network-tabs"
    >
      <v-tab
        value="network-servers"
        :to="{ name: 'network-servers', params: { tenantId } }"
        prepend-icon="mdi-earth"
        data-testid="network-tab-servers"
      >
        {{ t('mh.network.tabs.topologyZones') }}
      </v-tab>
      <v-tab
        value="network-routing"
        :to="{ name: 'network-routing', params: { tenantId } }"
        prepend-icon="mdi-lan-connect"
        data-testid="network-tab-routing"
      >
        {{ t('mh.network.tabs.routingDns') }}
      </v-tab>
      <v-tab
        value="network-acl"
        :to="{ name: 'network-acl', params: { tenantId } }"
        prepend-icon="mdi-shield-key-outline"
        data-testid="network-tab-acl"
      >
        {{ t('mh.network.tabs.accessRules') }}
      </v-tab>
      <v-tab
        value="network-advanced"
        :to="{ name: 'network-advanced', params: { tenantId } }"
        prepend-icon="mdi-tune-variant"
        data-testid="network-tab-advanced"
      >
        {{ t('mh.network.tabs.advanced') }}
      </v-tab>
    </v-tabs>

    <!-- Tab 1: Topology & Zones -->
    <template v-if="activeTab === 'network-servers'">
      <div v-if="isAdmin" class="mb-4">
        <v-btn-toggle
          :model-value="topologySub"
          mandatory
          density="compact"
          variant="outlined"
          color="primary"
          divided
          data-testid="network-topology-subtabs"
          @update:model-value="setTopologySub"
        >
          <v-btn value="topology" size="small" prepend-icon="mdi-earth" data-testid="network-sub-topology">
            {{ t('mh.network.sub.topology') }}
          </v-btn>
          <v-btn value="zones" size="small" prepend-icon="mdi-earth-box" data-testid="network-sub-zones">
            {{ t('mh.network.sub.zones') }}
          </v-btn>
          <v-btn
            value="relays"
            size="small"
            prepend-icon="mdi-swap-horizontal-circle-outline"
            data-testid="network-sub-relays"
          >
            {{ t('mh.network.sub.peerRelays') }}
          </v-btn>
        </v-btn-toggle>
      </div>

      <ServerTopologySection
        v-if="topologySub === 'topology' || !isAdmin"
        :tenant-id="tenantId"
        @open-zones="setTopologySub('zones')"
      />
      <div v-else-if="topologySub === 'zones'" class="network-subtab-flush">
        <NetworkZonesSection :tenant-id="tenantId" />
      </div>
      <div v-else class="network-subtab-flush">
        <PeerRelaysSection :tenant-id="tenantId" />
      </div>
    </template>

    <!-- Tab 2: Routing & DNS -->
    <v-row v-else-if="activeTab === 'network-routing'">
      <v-col cols="12" lg="7">
        <OverlaySubnetRoutesSection :tenant-id="tenantId" />
      </v-col>
      <v-col cols="12" lg="5">
        <MagicDnsSection :tenant-id="tenantId" />
      </v-col>
    </v-row>

    <!-- Tab 3: Access Rules -->
    <AclSection v-else-if="activeTab === 'network-acl'" :tenant-id="tenantId" />

    <!-- Tab 4: Advanced -->
    <template v-else-if="activeTab === 'network-advanced'">
      <div class="mb-4">
        <v-btn-toggle
          :model-value="advancedSub"
          mandatory
          density="compact"
          variant="outlined"
          color="primary"
          divided
          data-testid="network-advanced-subtabs"
          @update:model-value="setAdvancedSub"
        >
          <v-btn
            value="forwards"
            size="small"
            prepend-icon="mdi-transit-connection-variant"
            data-testid="network-sub-forwards"
          >
            {{ t('mh.network.sub.forwards') }}
          </v-btn>
          <v-btn
            value="inventory"
            size="small"
            prepend-icon="mdi-format-list-bulleted-type"
            data-testid="network-sub-inventory"
          >
            {{ t('mh.network.sub.inventory') }}
          </v-btn>
        </v-btn-toggle>
      </div>

      <v-card>
        <v-card-text>
          <ManagedForwardSection v-if="advancedSub === 'forwards'" :tenant-id="tenantId" />
          <NetInventorySection v-else :tenant-id="tenantId" />
        </v-card-text>
      </v-card>
    </template>
  </v-container>
</template>

<script setup lang="ts">
import { computed, defineAsyncComponent, onActivated, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { isSuperAdminBuildEnabled } from '@/platform'
import { useAuthStore } from '@/stores/auth'
import { useTenantStore } from '@/stores/tenant'
import ServerTopologySection from '@/components/admin/ServerTopologySection.vue'
import NetworkZonesSection from '@/components/admin/NetworkZonesSection.vue'
import PeerRelaysSection from '@/components/admin/PeerRelaysSection.vue'
import OverlaySubnetRoutesSection from '@/components/admin/OverlaySubnetRoutesSection.vue'
import MagicDnsSection from '@/components/admin/MagicDnsSection.vue'
import AclSection from '@/components/admin/AclSection.vue'
import ManagedForwardSection from '@/components/admin/ManagedForwardSection.vue'
import NetInventorySection from '@/components/admin/NetInventorySection.vue'

type TopologySub = 'topology' | 'zones' | 'relays'
type AdvancedSub = 'forwards' | 'inventory'

defineOptions({ name: 'NetworkPanel' })

const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const authStore = useAuthStore()
const tenantStore = useTenantStore()

const tenantId = computed(() => String(route.params.tenantId || tenantStore.current?.id || ''))
const activeTab = computed(() => String(route.name || 'network-servers'))
// Platform-infra sub-tabs (`Network Zones`, `Peer Relays`) are strictly Super-Admin only.
const isAdmin = computed(() => authStore.isSuperAdminWorkspace)
const showSuperAdminScopeBar = computed(
  () => isSuperAdminBuildEnabled() && authStore.isSuperAdminWorkspace,
)
const SuperAdminScopeBar = isSuperAdminBuildEnabled()
  ? defineAsyncComponent(() => import('@/components/workspace/SuperAdminScopeBar.vue'))
  : null

const accountTenants = ref<Array<{ value: string; title: string }>>([])

const tenantChoices = computed(() => {
  const byId = new Map<string, string>()
  for (const tn of tenantStore.tenants) {
    byId.set(tn.id, tn.name || tn.id)
  }
  for (const item of accountTenants.value) {
    if (!byId.has(item.value)) byId.set(item.value, item.title)
  }
  return Array.from(byId.entries()).map(([value, title]) => ({ value, title }))
})

async function loadSuperAdminAccountTenants() {
  if (!isSuperAdminBuildEnabled() || !authStore.isSuperAdminWorkspace) return
  try {
    const mod = await import('@/api/platformAccounts')
    const res = await mod.platformAccountsApi.list()
    accountTenants.value = (res.items ?? [])
      .filter((a) => Boolean(a.personal_tenant_id))
      .map((a) => ({
        value: a.personal_tenant_id!,
        title: `${a.display_name || a.username} (${a.email})`,
      }))
  } catch {
    accountTenants.value = []
  }
}

function switchNetworkTenant(nextTenantId: string | null) {
  if (!nextTenantId || nextTenantId === tenantId.value) return
  void router.push({
    name: activeTab.value,
    params: { tenantId: nextTenantId },
    query: route.query,
  })
}

watch(showSuperAdminScopeBar, (ok) => {
  if (ok && accountTenants.value.length === 0) void loadSuperAdminAccountTenants()
})

onMounted(() => {
  if (showSuperAdminScopeBar.value) void loadSuperAdminAccountTenants()
})

onActivated(() => {
  if (showSuperAdminScopeBar.value && accountTenants.value.length === 0) {
    void loadSuperAdminAccountTenants()
  }
})

const topologySub = computed<TopologySub>(() => {
  if (!isAdmin.value) return 'topology'
  const q = route.query.sub
  if (q === 'zones' || q === 'relays') return q
  return 'topology'
})

const advancedSub = computed<AdvancedSub>(() =>
  route.query.sub === 'inventory' ? 'inventory' : 'forwards',
)

function setTopologySub(next: unknown) {
  const sub: TopologySub =
    isAdmin.value && (next === 'zones' || next === 'relays') ? next : 'topology'
  const query = { ...route.query }
  if (sub === 'topology') delete query.sub
  else query.sub = sub
  void router.replace({ name: 'network-servers', params: { tenantId: tenantId.value }, query })
}

function setAdvancedSub(next: unknown) {
  const sub: AdvancedSub = next === 'inventory' ? 'inventory' : 'forwards'
  const query = { ...route.query }
  if (sub === 'forwards') delete query.sub
  else query.sub = sub
  void router.replace({ name: 'network-advanced', params: { tenantId: tenantId.value }, query })
}
</script>

<style scoped>
.network-subtab-flush :deep(> .v-card.mt-4) {
  margin-top: 0 !important;
}
</style>
