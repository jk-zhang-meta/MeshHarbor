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
    </div>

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
import { computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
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

const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const authStore = useAuthStore()
const tenantStore = useTenantStore()

const tenantId = computed(() => String(route.params.tenantId || tenantStore.current?.id || ''))
const activeTab = computed(() => String(route.name || 'network-servers'))
// Platform-infra sub-tabs (`Network Zones`, `Peer Relays`) are strictly Super-Admin only.
const isAdmin = computed(() => authStore.isSuperAdminWorkspace)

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
