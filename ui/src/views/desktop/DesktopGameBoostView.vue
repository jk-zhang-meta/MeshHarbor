<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5" data-testid="desktop-game-boost-view">
    <div class="d-flex align-center justify-space-between flex-wrap ga-3 mb-4">
      <div class="d-flex align-center ga-3 min-width-0">
        <span class="dgb-icon">
          <v-icon size="22" color="primary">mdi-gamepad-variant-outline</v-icon>
        </span>
        <div class="min-width-0">
          <div class="d-flex align-center flex-wrap ga-2">
            <h1 class="text-h5 font-weight-semibold mb-0">
              {{ t('mh.vpn.gameBoost.tab') }}
            </h1>
            <v-chip size="x-small" variant="tonal" color="primary">
              {{ isZh ? '本机' : 'This device' }}
            </v-chip>
          </div>
          <p class="text-caption text-medium-emphasis mt-1 mb-0">
            {{
              isZh
                ? '独立于日常 VPN 运行：单独选择游戏入口与区服出口，支持双路低延迟竞速、抗丢包恢复与局内锁 IP。'
                : 'Works independently of daily VPN: choose separate game entry and pinned server exit with dual-path racing and packet-loss recovery.'
            }}
          </p>
        </div>
      </div>
    </div>

    <VpnGameBoostTab
      device-scope-key="local"
      :is-remote="false"
      hide-header-title
      :proxy-nodes="proxyNodes"
      :load-game-boost="loadGameBoost"
      :save-game-boost="saveGameBoost"
      :probe-game-boost="probeGameBoost"
    />
  </v-container>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useViewActive } from '@/composables/useKeepAliveState'
import { getPlatformAdapter, type VpnGameBoostConfig, type VpnGameProbeRequest } from '@/platform'
import { usePlatformStore } from '@/stores/platform'
import VpnGameBoostTab from '@/components/vpn/VpnGameBoostTab.vue'

defineOptions({ name: 'DesktopGameBoostView' })

const { t, locale } = useI18n()
const isZh = computed(() => String(locale.value).startsWith('zh'))
const platformStore = usePlatformStore()
const { onActivate, onDeactivate } = useViewActive()

const proxyNodes = ref<string[]>(Object.keys(platformStore.localVpnSnapshot?.nodes ?? {}))
let hasBeenDeactivated = false

const loadGameBoost = () => getPlatformAdapter().localVpn.getGameBoost()
const saveGameBoost = (cfg: VpnGameBoostConfig) => getPlatformAdapter().localVpn.saveGameBoost(cfg)
const probeGameBoost = computed(() => {
  const adapter = getPlatformAdapter()
  return adapter.localVpn.probeGameBoost
    ? (req?: VpnGameProbeRequest) => adapter.localVpn.probeGameBoost!(req)
    : null
})

async function refreshProxyNodes() {
  try {
    const snap = await getPlatformAdapter().localVpn.getSnapshot()
    proxyNodes.value = Object.keys(snap.nodes ?? {})
  } catch {
    /* keep existing proxyNodes on transient error */
  }
}

onActivate(() => {
  if (!hasBeenDeactivated) return
  void refreshProxyNodes()
})

onDeactivate(() => {
  hasBeenDeactivated = true
})

onMounted(() => {
  void refreshProxyNodes()
})
</script>

<style scoped>
.dgb-icon {
  width: 40px;
  height: 40px;
  border-radius: 12px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: rgba(var(--v-theme-primary), 0.12);
  flex-shrink: 0;
}
</style>
