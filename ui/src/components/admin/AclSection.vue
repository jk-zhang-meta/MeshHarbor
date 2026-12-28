<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <!-- One ACL page, two enforcement planes (2026-08-04). They are separate
       backend systems on purpose — tunnel ACL gates flows an AGENT dials
       for you (host allowlists + session ceilings, default deny); overlay
       ACL is L3 peer visibility + routes, enforced on direct, TURN-relayed
       and DERP-relayed paths alike (netmap shaping + DERP gate). The tabs
       give operators the single place the old split IA lacked. -->
  <div class="acl-section">
    <v-tabs v-model="tab" class="acl-tabs mb-3" color="primary" density="comfortable">
      <v-tab value="overlay">{{ $t('mh.acl.title') }}</v-tab>
      <v-tab value="tunnel">{{ $t('mh.acl.tunnelTitle') }}</v-tab>
    </v-tabs>
    <v-card v-if="isTabSwitching" variant="outlined" class="acl-loading-card">
      <DesktopPageLoadingShell
        compact
        :title="tab === 'tunnel' ? $t('mh.acl.tunnelTitle') : $t('mh.acl.title')"
        test-id="acl-tab-loading"
      />
    </v-card>
    <OverlayAclSection v-else-if="renderedTab === 'overlay'" :tenant-id="tenantId" />
    <TunnelPoliciesSection v-else :tenant-id="tenantId" />
  </div>
</template>

<script setup lang="ts">
import { ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useDeferredTab } from '@/composables/useKeepAliveState'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'
import OverlayAclSection from './OverlayAclSection.vue'
import TunnelPoliciesSection from './TunnelPoliciesSection.vue'

type AclTab = 'overlay' | 'tunnel'

defineProps<{ tenantId: string }>()

const route = useRoute()
const router = useRouter()
// `?tab=tunnel|overlay` — deep-linkable (device rows + the old
// /network/overlay-acl redirect land on a specific tab).
const tab = ref<AclTab>((route.query.tab as string) === 'tunnel' ? 'tunnel' : 'overlay')
const { renderedTab, isSwitching: isTabSwitching } = useDeferredTab(tab, {
  trackWarm: false,
})
watch(tab, (t) => {
  router.replace({ query: { ...route.query, tab: t } })
})
</script>

<style scoped>
.acl-tabs {
  border-bottom: 1px solid var(--mh-hairline);
}

.acl-loading-card {
  border-radius: var(--mh-radius-lg, 14px);
  background: var(--mh-surface);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-card-shadow);
  overflow: hidden;
}
</style>
