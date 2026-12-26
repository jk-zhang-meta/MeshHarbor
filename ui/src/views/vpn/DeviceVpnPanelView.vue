<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div
    class="device-vpn-panel-view"
    :class="{ 'device-vpn-panel-view--embed': isEmbed }"
    data-testid="device-vpn-panel-view"
  >
    <!-- Normal Mode Top Bar (hidden in chromeless ?embed=1 standalone mode) -->
    <header v-if="!isEmbed" class="device-vpn-topbar" data-testid="device-vpn-topbar">
      <div class="d-flex align-center ga-2 min-width-0 flex-wrap">
        <v-btn
          size="small"
          variant="text"
          prepend-icon="mdi-arrow-left"
          data-testid="device-vpn-back-btn"
          @click="goBack"
        >
          {{ t('mh.vpn.devicePanel.back') }}
        </v-btn>
        <v-divider vertical class="my-1" />
        <div class="d-flex align-center ga-2 min-width-0">
          <span
            class="device-vpn-dot"
            :class="meta?.online ? 'device-vpn-dot--online' : 'device-vpn-dot--offline'"
          />
          <span class="font-weight-semibold text-body-1 text-truncate" data-testid="device-vpn-name">
            {{ meta?.agent_name || agentId }}
          </span>
          <v-chip v-if="meta?.os" size="x-small" variant="tonal" class="mh-mono">
            {{ meta.os }}
          </v-chip>
          <v-chip v-if="meta?.version" size="x-small" variant="outlined" class="mh-mono">
            {{ formatDisplayVersion(meta.version) }}
          </v-chip>
          <v-chip
            v-if="meta"
            size="x-small"
            variant="tonal"
            :color="meta.online ? 'success' : 'default'"
            data-testid="device-vpn-status-chip"
          >
            {{ meta.online ? t('mh.vpn.device.online') : t('mh.vpn.device.offline') }}
          </v-chip>
        </div>
      </div>

      <div class="d-flex align-center ga-2 flex-wrap">
        <!-- Super-Admin Optional Exit Scope Popover -->
        <v-menu
          v-if="authStore.isSuperAdminWorkspace && meta"
          v-model="scopeMenuOpen"
          :close-on-content-click="false"
        >
          <template #activator="{ props: menuProps }">
            <v-btn
              v-bind="menuProps"
              size="small"
              variant="tonal"
              prepend-icon="mdi-earth"
              data-testid="device-vpn-exit-scope-btn"
              @click="initScopeDraft"
            >
              {{
                (meta.allowed_exit_node_ids?.length ?? 0) > 0
                  ? t('mh.vpn.devicePanels.scopedCount', { count: meta.allowed_exit_node_ids.length })
                  : t('mh.vpn.devicePanels.allExits')
              }}
            </v-btn>
          </template>
          <v-card min-width="320" max-width="440" class="pa-4" data-testid="device-vpn-exit-scope-popover">
            <div class="text-subtitle-2 font-weight-semibold mb-1">
              {{ t('mh.vpn.device.exitScopeTitle') }}
            </div>
            <p class="text-caption text-medium-emphasis mb-3">
              {{ t('mh.vpn.device.exitScopeSub') }}
            </p>
            <v-alert
              v-if="scopeError"
              type="error"
              variant="tonal"
              density="compact"
              class="mb-3"
              data-testid="device-vpn-exit-scope-error"
            >
              {{ scopeError }}
            </v-alert>
            <div class="d-flex flex-wrap ga-1 mb-3">
              <v-chip
                v-for="ex in selectableExits"
                :key="ex.node_id"
                size="small"
                :color="scopeDraftIds.includes(ex.node_id) ? 'primary' : undefined"
                :variant="scopeDraftIds.includes(ex.node_id) ? 'flat' : 'outlined'"
                @click="toggleScopeExit(ex.node_id)"
              >
                {{ ex.display_name }}
              </v-chip>
            </div>
            <div v-if="!selectableExits.length" class="text-caption text-medium-emphasis mb-3">
              {{ t('mh.vpn.device.exitScopeNoExits') }}
            </div>
            <div class="d-flex align-center justify-space-between ga-2">
              <v-btn size="x-small" variant="text" :disabled="scopeSaving" @click="scopeDraftIds = []">
                {{ t('mh.vpn.device.exitScopeInheritAll') }}
              </v-btn>
              <div class="d-flex ga-1">
                <v-btn size="x-small" variant="text" :disabled="scopeSaving" @click="scopeMenuOpen = false">
                  {{ t('common.cancel') }}
                </v-btn>
                <v-btn
                  size="x-small"
                  color="primary"
                  variant="flat"
                  :loading="scopeSaving"
                  data-testid="device-vpn-exit-scope-save"
                  @click="saveScope"
                >
                  {{ t('mh.vpn.device.exitScopeApply') }}
                </v-btn>
              </div>
            </div>
          </v-card>
        </v-menu>

        <v-btn
          size="small"
          variant="outlined"
          prepend-icon="mdi-refresh"
          :loading="loading"
          data-testid="device-vpn-refresh-btn"
          @click="refreshPanel"
        >
          {{ t('common.refresh') }}
        </v-btn>
        <v-btn
          size="small"
          color="primary"
          variant="tonal"
          append-icon="mdi-open-in-new"
          :href="standaloneHref"
          target="_blank"
          rel="noopener noreferrer"
          data-testid="device-vpn-standalone-btn"
        >
          {{ t('mh.vpn.devicePanel.openStandalone') }}
        </v-btn>
      </div>
    </header>

    <!-- Main Body -->
    <div class="device-vpn-body">
      <div v-if="loading && !meta" class="device-vpn-state">
        <v-progress-circular indeterminate color="primary" size="36" />
        <p class="text-body-2 text-medium-emphasis mt-3 mb-0">{{ t('common.loading') }}</p>
      </div>

      <div v-else-if="loadError" class="device-vpn-state" data-testid="device-vpn-error-state">
        <v-card variant="outlined" max-width="480" class="pa-6 text-center">
          <v-icon icon="mdi-alert-circle-outline" size="44" color="error" class="mb-2" />
          <div class="text-subtitle-1 font-weight-semibold mb-1">
            {{ t('mh.vpn.devicePanel.loadErrorTitle') }}
          </div>
          <p class="text-body-2 text-medium-emphasis mb-4">{{ loadError }}</p>
          <v-btn color="primary" variant="tonal" prepend-icon="mdi-refresh" @click="refreshPanel">
            {{ t('common.refresh') }}
          </v-btn>
        </v-card>
      </div>

      <div v-else-if="meta && !meta.online" class="device-vpn-state" data-testid="device-vpn-offline-state">
        <v-card variant="outlined" max-width="480" class="pa-6 text-center">
          <v-icon icon="mdi-lan-disconnect" size="44" color="medium-emphasis" class="mb-2" />
          <div class="text-subtitle-1 font-weight-semibold mb-1">
            {{ t('mh.vpn.devicePanel.offlineTitle') }}
          </div>
          <p class="text-body-2 text-medium-emphasis mb-4">
            {{ t('mh.vpn.devicePanel.offlineBody', { name: meta.agent_name }) }}
          </p>
          <v-btn color="primary" variant="tonal" prepend-icon="mdi-refresh" :loading="loading" @click="refreshPanel">
            {{ t('common.refresh') }}
          </v-btn>
        </v-card>
      </div>

      <div
        v-else-if="meta && !meta.supports_local_panel"
        class="device-vpn-state"
        data-testid="device-vpn-upgrade-state"
      >
        <v-card variant="outlined" max-width="500" class="pa-6 text-center">
          <v-icon
            :icon="isPrimaryOrgRequired ? 'mdi-domain-off' : 'mdi-update'"
            size="44"
            color="warning"
            class="mb-2"
          />
          <div class="text-subtitle-1 font-weight-semibold mb-1">
            {{
              isPrimaryOrgRequired
                ? t('mh.vpn.devicePanel.primaryOrgTitle')
                : t('mh.vpn.devicePanel.upgradeTitle')
            }}
          </div>
          <p class="text-body-2 text-medium-emphasis mb-4">
            {{
              isPrimaryOrgRequired
                ? t('mh.vpn.devicePanel.primaryOrgBody', { name: meta.agent_name })
                : t('mh.vpn.devicePanel.upgradeBody', {
                    name: meta.agent_name,
                    version: formatDisplayVersion(meta.version) || 'unknown',
                  })
            }}
          </p>
          <v-alert v-if="updateNotice" type="success" variant="tonal" density="compact" class="mb-3 text-left">
            {{ updateNotice }}
          </v-alert>
          <v-alert v-if="updateError" type="error" variant="tonal" density="compact" class="mb-3 text-left">
            {{ updateError }}
          </v-alert>
          <div class="d-flex justify-center ga-2 flex-wrap">
            <v-btn
              v-if="authStore.isSuperAdminWorkspace && meta.can_update && !isPrimaryOrgRequired"
              color="primary"
              variant="flat"
              prepend-icon="mdi-download"
              :loading="updatingAgent"
              data-testid="device-vpn-trigger-update-btn"
              @click="triggerAgentUpdate"
            >
              {{ t('mh.vpn.devicePanel.updateNow') }}
            </v-btn>
            <v-btn variant="outlined" prepend-icon="mdi-refresh" :loading="loading" @click="refreshPanel">
              {{ t('common.refresh') }}
            </v-btn>
          </div>
        </v-card>
      </div>

      <!-- Desktop (Tauri v2): ZERO remote iframes inside WebView (Codex P0 #3)!
           Renders the exact same trusted bundled Vue 3 MetaCubeXD workspace over typed IPC. -->
      <div
        v-else-if="meta && isDesktopRuntime"
        class="pa-3 pa-md-4 overflow-y-auto flex-grow-1"
        data-testid="device-vpn-native-metacube"
      >
        <MetaCubeVpnWorkspace
          mode="remote"
          :tenant-id="meta.tenant_id || tenantId"
          :agent-id="meta.agent_id"
          :title="meta.agent_name"
        />
      </div>

      <!-- Browser Mode: Fused Local VPN Panel Iframe (Authenticated via Central MeshHarbor Session) -->
      <iframe
        v-else-if="meta && panelIframeSrc"
        :key="`${meta.agent_id}:${iframeReloadKey}`"
        :src="panelIframeSrc"
        :title="meta.agent_name"
        class="device-vpn-iframe"
        data-testid="device-vpn-iframe"
      />
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { api } from '@/api/client'
import { vpnApi, type VpnDevicePanelMetaResponse } from '@/api/vpn'
import { useAuthStore } from '@/stores/auth'
import { useVpnStore } from '@/stores/vpn'
import { formatDisplayVersion } from '@/utils/format'
import { parseEmbedFlag } from '@/views/network/globeEmbedParams'
import { getPlatformAdapter } from '@/platform'
import MetaCubeVpnWorkspace from '@/components/vpn/MetaCubeVpnWorkspace.vue'

const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const authStore = useAuthStore()
const vpnStore = useVpnStore()

const isDesktopRuntime = computed(() => getPlatformAdapter().runtime === 'desktop')

const tenantId = computed(() => String(route.params.tenantId || ''))
const agentId = computed(() => String(route.params.agentId || ''))
const isEmbed = computed(() => parseEmbedFlag(route.query.embed))

const meta = ref<VpnDevicePanelMetaResponse | null>(null)
const loading = ref(false)
const loadError = ref('')
const iframeReloadKey = ref(0)

const scopeMenuOpen = ref(false)
const scopeDraftIds = ref<string[]>([])
const scopeSaving = ref(false)
const scopeError = ref('')

const updatingAgent = ref(false)
const updateNotice = ref('')
const updateError = ref('')

const isPrimaryOrgRequired = computed(
  () => meta.value?.panel_block_reason === 'primary_org_required',
)

const selectableExits = computed(() => {
  if (Array.isArray(meta.value?.selectable_exits)) {
    return meta.value!.selectable_exits.map((ex) => ({
      node_id: ex.node_id,
      display_name: ex.display_name || ex.node_id,
    }))
  }
  const grantSet =
    meta.value?.grant_exit_node_ids && meta.value.grant_exit_node_ids.length > 0
      ? new Set(meta.value.grant_exit_node_ids)
      : null
  return vpnStore.exits
    .filter((ex) => !grantSet || grantSet.has(ex.node_id))
    .map((ex) => ({
      node_id: ex.node_id,
      display_name: ex.display_name || ex.name,
    }))
})

const panelIframeSrc = computed(() => {
  if (!meta.value || !meta.value.online || !meta.value.supports_local_panel) return ''
  return vpnApi.devicePanelUrl(meta.value.tenant_id || tenantId.value, meta.value.agent_id)
})

const standaloneHref = computed(() =>
  router.resolve({
    name: 'device-vpn',
    params: { tenantId: tenantId.value, agentId: agentId.value },
    query: { embed: '1' },
  }).href,
)

function goBack() {
  if (window.history.length > 1) {
    router.back()
  } else {
    void router.push({ name: 'devices', params: { tenantId: tenantId.value } })
  }
}

let loadSeq = 0
let mutationGen = 0

async function loadMeta() {
  const tid = tenantId.value
  const aid = agentId.value
  const reqSeq = ++loadSeq
  if (!tid || !aid) {
    meta.value = null
    loading.value = false
    return
  }
  loading.value = true
  loadError.value = ''
  try {
    const nextMeta = await vpnApi.getDevicePanelMeta(tid, aid)
    if (reqSeq !== loadSeq || tenantId.value !== tid || agentId.value !== aid) return
    meta.value = nextMeta
    if (authStore.isSuperAdminWorkspace && vpnStore.exits.length === 0) {
      void vpnStore.fetchTopology(tid).catch(() => {})
    }
  } catch (e) {
    if (reqSeq !== loadSeq || tenantId.value !== tid || agentId.value !== aid) return
    loadError.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (reqSeq === loadSeq) {
      loading.value = false
    }
  }
}

async function refreshPanel() {
  await loadMeta()
  iframeReloadKey.value += 1
}

function initScopeDraft() {
  scopeError.value = ''
  scopeDraftIds.value = [...(meta.value?.allowed_exit_node_ids ?? [])]
}

function toggleScopeExit(nodeId: string) {
  const idx = scopeDraftIds.value.indexOf(nodeId)
  if (idx >= 0) scopeDraftIds.value.splice(idx, 1)
  else scopeDraftIds.value.push(nodeId)
}

async function saveScope() {
  if (!meta.value || scopeSaving.value) return
  // N-P1-09: Capture immutable target, draft, and mutation generation BEFORE awaiting
  // so navigating to another device never mutates the new device's metadata or dialog!
  const targetTenantId = meta.value.tenant_id || tenantId.value
  const targetAgentId = meta.value.agent_id
  const submittedDraft = [...scopeDraftIds.value]
  const myGen = ++mutationGen
  scopeSaving.value = true
  scopeError.value = ''
  try {
    await vpnApi.putDeviceExitScope(targetTenantId, targetAgentId, submittedDraft)
    if (myGen !== mutationGen || agentId.value !== targetAgentId || meta.value?.agent_id !== targetAgentId) {
      return
    }
    meta.value = {
      ...meta.value,
      allowed_exit_node_ids: submittedDraft,
    }
    scopeMenuOpen.value = false
  } catch (e) {
    if (myGen !== mutationGen || agentId.value !== targetAgentId) return
    const msg = e instanceof Error ? e.message : String(e)
    scopeError.value = t('mh.vpn.devicePanel.scopeSaveFailed', { error: msg })
  } finally {
    if (myGen === mutationGen) {
      scopeSaving.value = false
    }
  }
}

async function triggerAgentUpdate() {
  if (!meta.value || updatingAgent.value) return
  const targetTenantId = meta.value.tenant_id || tenantId.value
  const targetAgentId = meta.value.agent_id
  const myGen = ++mutationGen
  updatingAgent.value = true
  updateNotice.value = ''
  updateError.value = ''
  try {
    const res = await api.post<{ delivered?: boolean; refused?: string | null }>(
      `/tenant/${encodeURIComponent(targetTenantId)}/agent/${encodeURIComponent(targetAgentId)}/update`,
      {},
    )
    if (myGen !== mutationGen || agentId.value !== targetAgentId) return
    if (res?.delivered === true) {
      updateNotice.value = t('mh.vpn.devicePanel.updateRequested')
    } else {
      updateError.value = res?.refused || t('mh.vpn.devicePanel.updateNotDelivered')
    }
  } catch (e) {
    if (myGen !== mutationGen || agentId.value !== targetAgentId) return
    updateError.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (myGen === mutationGen) {
      updatingAgent.value = false
    }
  }
}

watch(
  [tenantId, agentId],
  ([nextTid, nextAid], [prevTid, prevAid]) => {
    if (prevTid !== undefined && (nextTid !== prevTid || nextAid !== prevAid)) {
      mutationGen += 1
      meta.value = null
      loadError.value = ''
      scopeMenuOpen.value = false
      scopeSaving.value = false
      scopeError.value = ''
      updatingAgent.value = false
      updateNotice.value = ''
      updateError.value = ''
      iframeReloadKey.value += 1
    }
    void loadMeta()
  },
  { immediate: true },
)
</script>

<style scoped>
.device-vpn-panel-view {
  display: flex;
  flex-direction: column;
  height: 100%;
  min-height: calc(100dvh - 48px);
  width: 100%;
  overflow: hidden;
}

.device-vpn-panel-view--embed {
  min-height: 100dvh;
  height: 100dvh;
  width: 100vw;
}

.device-vpn-topbar {
  flex: 0 0 auto;
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px 12px;
  padding: 8px 16px;
  border-bottom: 1px solid rgba(var(--v-theme-on-surface), 0.12);
  background: rgb(var(--v-theme-surface));
}

.device-vpn-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
}

.device-vpn-dot--online {
  background: rgb(var(--v-theme-success));
}

.device-vpn-dot--offline {
  background: rgba(var(--v-theme-on-surface), 0.35);
}

.device-vpn-body {
  flex: 1 1 0;
  min-height: 0;
  position: relative;
  display: flex;
  flex-direction: column;
}

.device-vpn-state {
  flex: 1 1 0;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 24px;
}

.device-vpn-iframe {
  flex: 1 1 0;
  width: 100%;
  height: 100%;
  border: 0;
  display: block;
  background: transparent;
}
</style>
