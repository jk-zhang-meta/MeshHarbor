<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5" data-testid="desktop-game-boost-view">
    <div class="d-flex align-center justify-space-between flex-wrap ga-3 mb-4">
      <div class="min-width-0">
        <div class="d-flex align-center flex-wrap ga-2">
          <span class="dgb-icon">
            <SfIcon name="game-boost" :size="17" />
          </span>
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
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { fetchSwr, setCachedResource } from '@/composables/useAsyncResource'
import { scheduleAfterPaint, useViewActive } from '@/composables/useKeepAliveState'
import { getPlatformAdapter, isTauriRuntime, type VpnGameBoostConfig, type VpnGameProbeRequest } from '@/platform'
import { usePlatformStore } from '@/stores/platform'
import SfIcon from '@/components/common/SfIcon.vue'
import VpnGameBoostTab from '@/components/vpn/VpnGameBoostTab.vue'

defineOptions({ name: 'DesktopGameBoostView' })

const { t, locale } = useI18n()
const isZh = computed(() => String(locale.value).startsWith('zh'))
const platformStore = usePlatformStore()
const { isActive, onActivate, onDeactivate } = useViewActive()

const proxyNodes = ref<string[]>(Object.keys(platformStore.localVpnSnapshot?.nodes ?? {}))
let hasBeenDeactivated = false
let cancelActivateRefresh: (() => void) | null = null

function cancelPendingActivateRefresh() {
  if (cancelActivateRefresh) {
    cancelActivateRefresh()
    cancelActivateRefresh = null
  }
}

const loadGameBoost = () =>
  isTauriRuntime()
    ? fetchSwr('desktop:game-boost:config', () => getPlatformAdapter().localVpn.getGameBoost(), {
        staleTimeMs: 10_000,
      })
    : getPlatformAdapter().localVpn.getGameBoost()

const saveGameBoost = async (cfg: VpnGameBoostConfig) => {
  const saved = await getPlatformAdapter().localVpn.saveGameBoost(cfg)
  if (isTauriRuntime()) {
    setCachedResource('desktop:game-boost:config', saved)
  }
  return saved
}

const probeGameBoost = computed(() => {
  const adapter = getPlatformAdapter()
  return adapter.localVpn.probeGameBoost
    ? (req?: VpnGameProbeRequest) => adapter.localVpn.probeGameBoost!(req)
    : null
})

async function refreshProxyNodes() {
  try {
    const snap = isTauriRuntime()
      ? await fetchSwr('desktop:vpn:snapshot', () => getPlatformAdapter().localVpn.getSnapshot(), {
          staleTimeMs: 4_000,
        })
      : await getPlatformAdapter().localVpn.getSnapshot()
    proxyNodes.value = Object.keys(snap.nodes ?? {})
  } catch {
    /* keep existing proxyNodes on transient error */
  }
}

onActivate(() => {
  if (!hasBeenDeactivated) return
  cancelPendingActivateRefresh()
  cancelActivateRefresh = scheduleAfterPaint(() => {
    cancelActivateRefresh = null
    if (isActive.value) void refreshProxyNodes()
  })
})

onDeactivate(() => {
  hasBeenDeactivated = true
  cancelPendingActivateRefresh()
})

onMounted(() => {
  void refreshProxyNodes()
})

onBeforeUnmount(() => {
  cancelPendingActivateRefresh()
})
</script>

<style scoped>
.dgb-icon {
  width: 28px;
  height: 28px;
  border-radius: 7px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: rgba(var(--v-theme-on-surface), 0.045);
  border: 1px solid var(--mh-hairline);
  color: rgba(var(--v-theme-on-surface), 0.78);
  flex-shrink: 0;
}
</style>
