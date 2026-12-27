<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5" data-testid="web-game-boost-view">
    <div class="d-flex align-center justify-space-between flex-wrap ga-3 mb-4">
      <div class="min-width-0">
        <div class="d-flex align-center flex-wrap ga-2">
          <span class="wgb-icon">
            <SfIcon name="game-boost" :size="17" />
          </span>
          <h1 class="text-h5 font-weight-semibold mb-0">
            {{ t('mh.vpn.gameBoost.tab') }}
          </h1>
          <v-chip
            v-if="selectedDevice"
            size="x-small"
            variant="tonal"
            :color="selectedDevice.is_online ? 'success' : 'default'"
          >
            {{ selectedDevice.display_name || selectedDevice.name }}
            <template v-if="devicePlatformBadge(selectedDevice)">
              · {{ devicePlatformBadge(selectedDevice) }}
            </template>
            · {{ selectedDevice.is_online ? (isZh ? '在线' : 'Online') : (isZh ? '离线' : 'Offline') }}
          </v-chip>
        </div>
        <p class="text-caption text-medium-emphasis mt-1 mb-0">
          {{
            isZh
              ? '独立于日常 VPN，查看并管理指定设备的游戏接入入口、锁定区服出口与抗丢包策略。'
              : 'Inspect and configure independent game entry, pinned exit, and packet-loss recovery per device.'
          }}
        </p>
      </div>

      <div class="d-flex align-center flex-wrap ga-2">
        <v-select
          v-model="selectedAgentId"
          :items="deviceOptions"
          item-title="title"
          item-value="value"
          density="compact"
          variant="outlined"
          hide-details
          :label="isZh ? '目标设备' : 'Target Device'"
          style="min-width: 240px; max-width: 320px"
          data-testid="web-game-boost-device-select"
        />
        <v-btn
          size="small"
          variant="outlined"
          prepend-icon="mdi-refresh"
          :loading="loadingDevices || loadingState"
          @click="reloadAll"
        >
          {{ t('common.refresh') }}
        </v-btn>
      </div>
    </div>

    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable class="mb-3" @click:close="error = ''">
      {{ error }}
    </v-alert>

    <v-card v-if="!selectedAgentId" variant="outlined" rounded="lg" class="pa-8 text-center">
      <div class="mb-2 d-flex justify-center text-medium-emphasis">
        <SfIcon name="game-boost" :size="32" />
      </div>
      <div class="text-body-2 font-weight-medium">
        {{ isZh ? '暂无可配置的设备' : 'No devices available to configure' }}
      </div>
      <div class="text-caption text-medium-emphasis mt-1">
        {{
          isZh
            ? '在 Windows / macOS / Linux / 路由器上安装 MeshHarbor 后，即可在此管理游戏加速。'
            : 'Install MeshHarbor on a desktop or router to manage Game Boost here.'
        }}
      </div>
    </v-card>

    <!-- Loading authoritative remote state (cold load only; keep tab mounted during same-device refresh) -->
    <v-card v-else-if="loadingState && !authoritativeConfig && showColdLoading" variant="outlined" rounded="lg" class="pa-8 text-center">
      <v-progress-circular indeterminate color="primary" size="28" class="mb-3" />
      <div class="text-body-2 text-medium-emphasis">
        {{ isZh ? '正在读取设备游戏加速配置…' : 'Loading authoritative Game Boost settings…' }}
      </div>
    </v-card>

    <div v-else-if="loadingState && !authoritativeConfig" style="min-height: 160px" />

    <!-- Fail-closed state: NEVER edit/overwrite if authoritative remote game_boost was not returned -->
    <v-card
      v-else-if="!authoritativeConfig"
      variant="outlined"
      rounded="lg"
      class="pa-6"
      data-testid="web-game-boost-unavailable"
    >
      <div class="d-flex align-start ga-3">
        <v-icon size="24" color="primary" class="mt-1">mdi-desktop-classic</v-icon>
        <div class="min-width-0">
          <div class="text-subtitle-1 font-weight-semibold mb-1">
            {{ isZh ? '请在桌面客户端中配置本设备游戏加速' : 'Configure Game Boost in the Desktop App' }}
          </div>
          <p class="text-body-2 text-medium-emphasis mb-3">
            {{
              isZh
                ? `当前网页端尚未收到「${selectedDevice?.display_name || selectedDevice?.name || ''}」上报的权威游戏加速配置。为避免误覆盖该设备已有设置，网页端不会写入默认配置；请在该设备的 MeshHarbor 桌面客户端打开左侧「游戏加速」进行配置与实时延迟检测。`
                : `Authoritative Game Boost state has not been reported to the web console for "${selectedDevice?.display_name || selectedDevice?.name || ''}". To prevent overwriting existing settings on the device, open Game Boost in the MeshHarbor Desktop app on that computer.`
            }}
          </p>
          <v-btn size="small" variant="outlined" prepend-icon="mdi-refresh" @click="loadAuthoritativeState">
            {{ isZh ? '重新读取状态' : 'Retry Loading State' }}
          </v-btn>
        </div>
      </div>
    </v-card>

    <VpnGameBoostTab
      v-else
      :key="`web-gb:${tenantId}:${selectedAgentId}`"
      :device-scope-key="`remote:${tenantId}:${selectedAgentId}`"
      :refresh-epoch="stateEpoch"
      :is-remote="true"
      hide-header-title
      :proxy-nodes="proxyNodes"
      :load-game-boost="provideLoadedGameBoost"
      :save-game-boost="saveRemoteGameBoost"
      :probe-game-boost="null"
    />
  </v-container>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { useAgentStore } from '@/stores/agents'
import { useViewActive } from '@/composables/useKeepAliveState'
import { useDelayedBusy } from '@/composables/useAsyncResource'
import {
  getPlatformAdapter,
  type LocalVpnSnapshot,
  type VpnGameBoostConfig,
} from '@/platform'
import SfIcon from '@/components/common/SfIcon.vue'
import VpnGameBoostTab from '@/components/vpn/VpnGameBoostTab.vue'

defineOptions({ name: 'WebGameBoostView' })

const route = useRoute()
const { t, locale } = useI18n()
const isZh = computed(() => String(locale.value).startsWith('zh'))
const agentStore = useAgentStore()
const { isActive, onActivate } = useViewActive()

const tenantId = computed(() => String(route.params.tenantId || ''))
const loadingDevices = ref(false)
const loadingState = ref(false)
const selectedAgentId = ref('')
const proxyNodes = ref<string[]>([])
const authoritativeConfig = ref<VpnGameBoostConfig | null>(null)
const showColdLoading = useDelayedBusy(() => loadingState.value && !authoritativeConfig.value)
const commandRevision = ref<number | null>(null)
const commandEpoch = ref<number>(0)
const stateEpoch = ref(0)
const error = ref('')

// Monotonic scope fence: incremented on every tenant or device switch so stale
// loads or 409 conflict retries NEVER target or overwrite a newly selected device.
let scopeGen = 0
let loadedScopeKey = ''
let dirtyTenant = false

function deviceGameBoostRank(agent: { os?: string | null; is_online?: boolean }): number {
  const os = String(agent.os ?? '').toLowerCase()
  const isWinOrRouter =
    os.includes('win') || os.includes('openwrt') || os.includes('router') || os.includes('asuswrt')
  const onlineRank = agent.is_online ? 0 : 1
  return (isWinOrRouter ? 0 : 2) + onlineRank
}

function devicePlatformBadge(agent: { os?: string | null }): string {
  const os = String(agent.os ?? '').toLowerCase()
  if (os.includes('win')) return 'Windows'
  if (os.includes('openwrt') || os.includes('router') || os.includes('asuswrt')) {
    return isZh.value ? '路由器' : 'Router'
  }
  if (os.includes('mac') || os.includes('darwin')) return 'macOS'
  if (os.includes('linux')) return 'Linux'
  return ''
}

const sortedAgents = computed(() =>
  [...agentStore.agents].sort((a, b) => deviceGameBoostRank(a) - deviceGameBoostRank(b)),
)

const deviceOptions = computed(() =>
  sortedAgents.value.map((a) => {
    const badge = devicePlatformBadge(a)
    const badgePart = badge ? ` [${badge}]` : ''
    const statusPart = a.is_online ? '' : isZh.value ? '（离线）' : ' (Offline)'
    return {
      value: a.id,
      title: `${a.display_name || a.name}${badgePart}${statusPart}`,
    }
  }),
)

const selectedDevice = computed(
  () => agentStore.agents.find((a) => a.id === selectedAgentId.value) ?? null,
)

function resetDeviceState() {
  scopeGen += 1
  loadedScopeKey = ''
  authoritativeConfig.value = null
  proxyNodes.value = []
  commandRevision.value = null
  commandEpoch.value = 0
  error.value = ''
}

async function loadAuthoritativeState() {
  const targetTenant = tenantId.value
  const targetAgent = selectedAgentId.value
  if (!targetTenant || !targetAgent) {
    resetDeviceState()
    return
  }
  const scopeKey = `${targetTenant}:${targetAgent}`
  const isSameDeviceRefresh = scopeKey === loadedScopeKey && authoritativeConfig.value !== null
  if (!isSameDeviceRefresh) {
    resetDeviceState()
  } else {
    scopeGen += 1
    error.value = ''
  }
  const originGen = scopeGen
  loadingState.value = true
  try {
    const snap: LocalVpnSnapshot = await getPlatformAdapter().localVpn.getRemoteSnapshot(
      targetTenant,
      targetAgent,
    )
    if (originGen !== scopeGen || targetTenant !== tenantId.value || targetAgent !== selectedAgentId.value) {
      return
    }
    proxyNodes.value = Object.keys(snap.nodes ?? {})
    const explicitRev = snap.device_vpn_revision ?? snap.command_revision
    commandRevision.value =
      typeof explicitRev === 'number' && Number.isFinite(explicitRev) && explicitRev >= 0
        ? explicitRev
        : null
    commandEpoch.value =
      typeof snap.revision_epoch === 'number' && Number.isFinite(snap.revision_epoch) && snap.revision_epoch >= 0
        ? snap.revision_epoch
        : 0
    authoritativeConfig.value =
      snap.game_boost && typeof snap.game_boost === 'object' ? snap.game_boost : null
    loadedScopeKey = authoritativeConfig.value ? scopeKey : ''
    // Always bump stateEpoch so VpnGameBoostTab syncs the latest authoritative config
    // & telemetry in-place without unmounting (prevents stale form + new revision writes).
    if (authoritativeConfig.value) {
      stateEpoch.value += 1
    }
  } catch (e) {
    if (originGen !== scopeGen) return
    if (!isSameDeviceRefresh) {
      authoritativeConfig.value = null
      loadedScopeKey = ''
    }
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (originGen === scopeGen) {
      loadingState.value = false
    }
  }
}

async function loadDevices() {
  const targetTenant = tenantId.value
  if (!targetTenant) return
  loadingDevices.value = true
  error.value = ''
  try {
    await agentStore.fetchAgents(targetTenant)
    if (targetTenant !== tenantId.value) return
    const queryId = typeof route.query.agent_id === 'string' ? route.query.agent_id : ''
    if (queryId && agentStore.agents.some((a) => a.id === queryId)) {
      selectedAgentId.value = queryId
    } else if (!selectedAgentId.value || !agentStore.agents.some((a) => a.id === selectedAgentId.value)) {
      const preferred = sortedAgents.value[0]
      selectedAgentId.value = preferred?.id ?? ''
    }
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loadingDevices.value = false
  }
}

async function reloadAll() {
  await loadDevices()
  await loadAuthoritativeState()
}

const provideLoadedGameBoost = async (): Promise<VpnGameBoostConfig> => {
  if (!authoritativeConfig.value) {
    throw new Error('Authoritative remote Game Boost state unavailable')
  }
  return authoritativeConfig.value
}

const saveRemoteGameBoost = async (cfg: VpnGameBoostConfig): Promise<VpnGameBoostConfig> => {
  const targetTenant = tenantId.value
  const targetAgent = selectedAgentId.value
  const originGen = scopeGen
  if (!targetTenant || !targetAgent || !authoritativeConfig.value) {
    throw new Error('No authoritative device state loaded')
  }
  const assertSameScope = () => {
    if (originGen !== scopeGen || targetTenant !== tenantId.value || targetAgent !== selectedAgentId.value) {
      throw new Error('Selected device changed while saving')
    }
  }

  const adapter = getPlatformAdapter()
  const payload: VpnGameBoostConfig = {
    ...cfg,
    standalone_without_vpn: true,
  }
  const send = (rev: number, epoch: number) => {
    assertSameScope()
    return adapter.localVpn.sendRemoteCommand(targetTenant, targetAgent, {
      command_id: crypto?.randomUUID?.() ?? `gb-${Date.now()}`,
      device_id: targetAgent,
      operation: 'set_game_boost',
      expected_revision: rev,
      revision_epoch: epoch,
      expires_at_ms: Date.now() + 60_000,
      payload: payload as unknown as Record<string, unknown>,
    })
  }

  const initialRev = commandRevision.value ?? 0
  const initialEpoch = commandEpoch.value ?? 0
  let res = await send(initialRev, initialEpoch)
  assertSameScope()

  // Only auto-retry once if initial revision was unadvertised (null -> 0) and scope is unchanged!
  if (res.conflict && commandRevision.value === null && typeof res.revision === 'number') {
    commandRevision.value = res.revision
    commandEpoch.value = res.revision_epoch ?? initialEpoch
    res = await send(res.revision, commandEpoch.value)
    assertSameScope()
  }

  if (!res.ok || res.conflict) {
    throw new Error(res.error || (isZh.value ? '下发游戏加速配置失败' : 'Failed to apply Game Boost settings'))
  }
  if (typeof res.revision === 'number') commandRevision.value = res.revision
  if (typeof res.revision_epoch === 'number') commandEpoch.value = res.revision_epoch

  const inlineGb = (res.snapshot as Record<string, unknown> | undefined)?.game_boost
  if (inlineGb && typeof inlineGb === 'object') {
    authoritativeConfig.value = inlineGb as VpnGameBoostConfig
    return authoritativeConfig.value
  }
  const refreshed = await adapter.localVpn.getRemoteSnapshot(targetTenant, targetAgent)
  assertSameScope()
  if (!refreshed.game_boost || typeof refreshed.game_boost !== 'object') {
    throw new Error(isZh.value ? '无法确认远端游戏加速保存结果' : 'Failed to verify remote Game Boost save')
  }
  authoritativeConfig.value = refreshed.game_boost
  return authoritativeConfig.value
}

watch(tenantId, () => {
  if (!isActive.value) {
    dirtyTenant = true
    return
  }
  dirtyTenant = false
  selectedAgentId.value = ''
  resetDeviceState()
  void loadDevices()
})

watch(selectedAgentId, () => {
  if (!isActive.value) return
  void loadAuthoritativeState()
})

onActivate(() => {
  if (dirtyTenant) {
    dirtyTenant = false
    selectedAgentId.value = ''
    resetDeviceState()
    void loadDevices()
  }
})

onMounted(() => {
  void loadDevices()
})
</script>

<style scoped>
.wgb-icon {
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
