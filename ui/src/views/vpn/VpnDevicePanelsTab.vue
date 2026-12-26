<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <section class="vpn-device-panels" data-testid="vpn-device-panels-tab">
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
      <div>
        <div class="d-flex align-center flex-wrap ga-2">
          <v-icon size="18" color="primary">mdi-router-wireless</v-icon>
          <h2 class="text-subtitle-1 font-weight-semibold mb-0">
            {{
              superAdmin
                ? t('mh.vpn.devicePanels.adminTitle')
                : t('mh.vpn.devicePanels.personalTitle')
            }}
          </h2>
          <v-chip size="x-small" variant="tonal" class="mh-tabular">
            {{ filteredDevices.length }}
          </v-chip>
        </div>
        <p class="text-caption text-medium-emphasis mt-1 mb-0">
          {{
            superAdmin
              ? t('mh.vpn.devicePanels.adminSubtitle')
              : t('mh.vpn.devicePanels.personalSubtitle')
          }}
        </p>
      </div>

      <div class="d-flex align-center ga-2 flex-wrap">
        <v-text-field
          v-if="devices.length > 3"
          v-model="search"
          density="compact"
          variant="outlined"
          hide-details
          clearable
          prepend-inner-icon="mdi-magnify"
          :placeholder="t('mh.vpn.devicePanels.searchPlaceholder')"
          style="min-width: 200px; max-width: 280px"
          data-testid="vpn-device-panels-search"
        />
        <v-btn
          size="small"
          variant="outlined"
          prepend-icon="mdi-refresh"
          :loading="loading"
          data-testid="vpn-device-panels-refresh"
          @click="loadDevices"
        >
          {{ t('common.refresh') }}
        </v-btn>
      </div>
    </div>

    <v-alert
      v-if="notice"
      type="success"
      variant="tonal"
      density="compact"
      closable
      class="mb-3"
      @click:close="notice = ''"
    >
      {{ notice }}
    </v-alert>

    <v-alert
      v-if="error"
      type="error"
      variant="tonal"
      density="compact"
      closable
      class="mb-3"
      data-testid="vpn-device-panels-error"
      @click:close="error = ''"
    >
      {{ error }}
    </v-alert>

    <v-progress-linear v-if="loading && !devices.length" indeterminate color="primary" class="mb-3" />

    <v-card v-if="!loading && !filteredDevices.length" variant="outlined" class="pa-6 text-center" data-testid="vpn-device-panels-empty">
      <v-icon icon="mdi-devices" size="40" color="medium-emphasis" class="mb-2" />
      <div class="text-subtitle-2 font-weight-medium mb-1">
        {{ t('mh.vpn.devicePanels.emptyTitle') }}
      </div>
      <p class="text-caption text-medium-emphasis mb-0">
        {{ t('mh.vpn.devicePanels.emptyBody') }}
      </p>
    </v-card>

    <!-- Super-Admin Table View (All accounts' VPN devices across tenants) -->
    <v-card v-else-if="superAdmin" variant="outlined">
      <v-table density="comfortable" data-testid="vpn-device-panels-table">
        <thead>
          <tr>
            <th>{{ t('mh.vpn.devicePanels.col.device') }}</th>
            <th>{{ t('mh.vpn.devicePanels.col.account') }}</th>
            <th>{{ t('mh.vpn.devicePanels.col.status') }}</th>
            <th>{{ t('mh.vpn.devicePanels.col.exitScope') }}</th>
            <th class="text-right">{{ t('mh.vpn.devicePanels.col.actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="dev in filteredDevices"
            :key="dev.agent_id"
            :data-testid="`vpn-device-row-${dev.agent_id}`"
          >
            <td>
              <div class="d-flex align-center ga-2 py-1">
                <v-icon size="18" :color="dev.online ? 'primary' : 'medium-emphasis'">
                  {{ deviceIcon(dev) }}
                </v-icon>
                <div class="min-width-0">
                  <div class="font-weight-medium text-body-2 text-truncate">
                    {{ dev.display_name || dev.name }}
                  </div>
                  <div class="text-caption text-medium-emphasis mh-mono">
                    {{ dev.os }} · {{ formatDisplayVersion(dev.version) || '—' }}
                  </div>
                </div>
              </div>
            </td>
            <td>
              <div class="text-body-2">{{ dev.owner_display_name || dev.owner_email || '—' }}</div>
              <div v-if="dev.owner_email && dev.owner_display_name" class="text-caption text-medium-emphasis">
                {{ dev.owner_email }}
              </div>
            </td>
            <td>
              <div class="d-flex align-center ga-1 flex-wrap">
                <v-chip size="x-small" variant="tonal" :color="dev.online ? 'success' : 'default'">
                  {{ dev.online ? t('mh.vpn.device.online') : t('mh.vpn.device.offline') }}
                </v-chip>
                <v-chip
                  size="x-small"
                  variant="tonal"
                  :color="dev.enabled && dev.gateway_mode !== 'off' ? 'primary' : 'default'"
                >
                  {{ modeLabel(dev) }}
                </v-chip>
                <v-chip
                  v-if="dev.online && !dev.supports_local_panel"
                  size="x-small"
                  variant="tonal"
                  color="warning"
                >
                  {{
                    dev.panel_block_reason === 'primary_org_required'
                      ? t('mh.vpn.devicePanels.primaryOrgBadge')
                      : t('mh.vpn.devicePanels.upgradeNeeded')
                  }}
                </v-chip>
              </div>
            </td>
            <td>
              <v-btn
                size="x-small"
                variant="tonal"
                :color="(dev.allowed_exit_node_ids?.length ?? 0) > 0 ? 'primary' : undefined"
                prepend-icon="mdi-earth"
                :data-testid="`vpn-device-scope-btn-${dev.agent_id}`"
                @click="openScopeDialog(dev)"
              >
                {{
                  (dev.allowed_exit_node_ids?.length ?? 0) > 0
                    ? t('mh.vpn.devicePanels.scopedCount', { count: dev.allowed_exit_node_ids!.length })
                    : t('mh.vpn.devicePanels.allExits')
                }}
              </v-btn>
            </td>
            <td class="text-right">
              <div class="d-flex align-center justify-end ga-1 flex-wrap">
                <v-btn
                  size="x-small"
                  color="primary"
                  variant="flat"
                  prepend-icon="mdi-shield-lock-outline"
                  :data-testid="`vpn-device-open-inline-${dev.agent_id}`"
                  :to="panelRoute(dev)"
                >
                  {{ t('mh.vpn.devicePanels.openPanel') }}
                </v-btn>
                <v-btn
                  size="x-small"
                  variant="outlined"
                  append-icon="mdi-open-in-new"
                  :data-testid="`vpn-device-open-tab-${dev.agent_id}`"
                  :href="standaloneHref(dev)"
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {{ t('mh.vpn.devicePanels.newTab') }}
                </v-btn>
              </div>
            </td>
          </tr>
        </tbody>
      </v-table>
    </v-card>

    <!-- Personal Account Responsive Card Grid (User's own VPN devices) -->
    <div v-else class="vpn-device-cards-grid" data-testid="vpn-device-panels-grid">
      <v-card
        v-for="dev in filteredDevices"
        :key="dev.agent_id"
        variant="outlined"
        class="pa-4 d-flex flex-column justify-space-between ga-3"
        :data-testid="`vpn-device-card-${dev.agent_id}`"
      >
        <div>
          <div class="d-flex align-center justify-space-between ga-2 mb-2">
            <div class="d-flex align-center ga-2 min-width-0">
              <v-icon size="20" :color="dev.online ? 'primary' : 'medium-emphasis'">
                {{ deviceIcon(dev) }}
              </v-icon>
              <span class="font-weight-semibold text-body-1 text-truncate">
                {{ dev.display_name || dev.name }}
              </span>
            </div>
            <v-chip size="x-small" variant="tonal" :color="dev.online ? 'success' : 'default'">
              {{ dev.online ? t('mh.vpn.device.online') : t('mh.vpn.device.offline') }}
            </v-chip>
          </div>

          <div class="d-flex align-center flex-wrap ga-1 text-caption text-medium-emphasis">
            <span class="mh-mono">{{ dev.os }}</span>
            <span>·</span>
            <span class="mh-mono">{{ formatDisplayVersion(dev.version) || '—' }}</span>
            <v-chip
              size="x-small"
              variant="tonal"
              class="ml-1"
              :color="dev.enabled && dev.gateway_mode !== 'off' ? 'primary' : 'default'"
            >
              {{ modeLabel(dev) }}
            </v-chip>
            <v-chip
              v-if="dev.online && !dev.supports_local_panel"
              size="x-small"
              variant="tonal"
              color="warning"
            >
              {{
                dev.panel_block_reason === 'primary_org_required'
                  ? t('mh.vpn.devicePanels.primaryOrgBadge')
                  : t('mh.vpn.devicePanels.upgradeNeeded')
              }}
            </v-chip>
          </div>
        </div>

        <div class="d-flex align-center ga-2 flex-wrap">
          <v-btn
            size="small"
            color="primary"
            variant="flat"
            prepend-icon="mdi-shield-lock-outline"
            class="flex-grow-1"
            :data-testid="`vpn-device-open-inline-${dev.agent_id}`"
            :to="panelRoute(dev)"
          >
            {{ t('mh.vpn.devicePanels.openPanel') }}
          </v-btn>
          <v-btn
            size="small"
            variant="outlined"
            append-icon="mdi-open-in-new"
            :data-testid="`vpn-device-open-tab-${dev.agent_id}`"
            :href="standaloneHref(dev)"
            target="_blank"
            rel="noopener noreferrer"
          >
            {{ t('mh.vpn.devicePanels.newTab') }}
          </v-btn>
        </div>
      </v-card>
    </div>

    <!-- Super-Admin Exit Scope Quick Editor Dialog -->
    <v-dialog v-model="scopeDialogOpen" max-width="520">
      <v-card v-if="scopeTarget" data-testid="vpn-device-scope-dialog">
        <v-card-title>{{ t('mh.vpn.device.exitScopeTitle') }}</v-card-title>
        <v-card-subtitle>{{ scopeTarget.display_name || scopeTarget.name }}</v-card-subtitle>
        <v-card-text class="pt-3">
          <p class="text-caption text-medium-emphasis mb-3">
            {{ t('mh.vpn.device.exitScopeSub') }}
          </p>
          <v-progress-linear v-if="scopeLoading" indeterminate color="primary" class="mb-3" />
          <div v-else class="d-flex flex-wrap ga-2">
            <v-chip
              v-for="ex in scopeExits"
              :key="ex.node_id"
              :color="scopeDraftIds.includes(ex.node_id) ? 'primary' : undefined"
              :variant="scopeDraftIds.includes(ex.node_id) ? 'flat' : 'outlined'"
              size="small"
              @click="toggleScopeExit(ex.node_id)"
            >
              {{ ex.display_name }}
            </v-chip>
          </div>
          <div v-if="!scopeLoading && !scopeExits.length" class="text-caption text-medium-emphasis">
            {{ t('mh.vpn.device.exitScopeNoExits') }}
          </div>
        </v-card-text>
        <v-card-actions>
          <v-btn variant="text" size="small" :disabled="scopeSaving" @click="scopeDraftIds = []">
            {{ t('mh.vpn.device.exitScopeInheritAll') }}
          </v-btn>
          <v-spacer />
          <v-btn variant="text" :disabled="scopeSaving" @click="scopeDialogOpen = false">
            {{ t('common.cancel') }}
          </v-btn>
          <v-btn
            color="primary"
            variant="flat"
            :loading="scopeSaving"
            data-testid="vpn-device-scope-save"
            @click="saveScope"
          >
            {{ t('mh.vpn.device.exitScopeApply') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { vpnApi, type VpnDeviceSummaryItem, type VpnSelectableExitSummary } from '@/api/vpn'
import { useVpnStore } from '@/stores/vpn'
import { formatDisplayVersion } from '@/utils/format'

const props = withDefaults(
  defineProps<{
    tenantId: string
    superAdmin?: boolean
  }>(),
  {
    superAdmin: false,
  },
)

const { t } = useI18n()
const router = useRouter()
const vpnStore = useVpnStore()

const devices = ref<VpnDeviceSummaryItem[]>([])
const loading = ref(false)
const error = ref('')
const notice = ref('')
const search = ref<string | null>('')

const scopeDialogOpen = ref(false)
const scopeTarget = ref<VpnDeviceSummaryItem | null>(null)
const scopeDraftIds = ref<string[]>([])
const scopeExits = ref<Array<{ node_id: string; display_name: string }>>([])
const scopeLoading = ref(false)
const scopeSaving = ref(false)

let loadSeq = 0
let scopeSeq = 0

const filteredDevices = computed(() => {
  const q = (search.value ?? '').trim().toLowerCase()
  if (!q) return devices.value
  return devices.value.filter((d) =>
    [d.display_name, d.name, d.os, d.owner_email, d.owner_display_name, d.agent_id]
      .filter(Boolean)
      .join(' ')
      .toLowerCase()
      .includes(q),
  )
})

function deviceIcon(dev: VpnDeviceSummaryItem): string {
  const modes = dev.gateway_modes ?? []
  if (modes.some((m) => m.toLowerCase() === 'router_mix')) return 'mdi-router-wireless'
  const os = (dev.os || '').toLowerCase()
  if (os.includes('mac') || os.includes('darwin')) return 'mdi-laptop'
  if (os.includes('win')) return 'mdi-desktop-tower-monitor'
  return 'mdi-server-network-outline'
}

function modeLabel(dev: VpnDeviceSummaryItem): string {
  if (!dev.enabled || dev.gateway_mode === 'off') return t('mh.vpn.device.statusOff')
  if (dev.gateway_mode === 'router_mix') return t('mh.vpn.device.modeRouterMix')
  if (dev.gateway_mode === 'tun') return t('mh.vpn.device.modeTun')
  return t('mh.vpn.device.modeProxy')
}

function panelRoute(dev: VpnDeviceSummaryItem) {
  return {
    name: 'device-vpn',
    params: { tenantId: dev.tenant_id || props.tenantId, agentId: dev.agent_id },
  }
}

function standaloneHref(dev: VpnDeviceSummaryItem): string {
  return router.resolve({
    name: 'device-vpn',
    params: { tenantId: dev.tenant_id || props.tenantId, agentId: dev.agent_id },
    query: { embed: '1' },
  }).href
}

async function loadDevices() {
  const tid = props.tenantId
  const seq = ++loadSeq
  if (!tid) {
    devices.value = []
    loading.value = false
    return
  }
  loading.value = true
  error.value = ''
  try {
    const res = await vpnApi.listDevices(tid)
    if (seq !== loadSeq || props.tenantId !== tid) return
    devices.value = Array.isArray(res.devices) ? res.devices : []
  } catch (e) {
    if (seq !== loadSeq || props.tenantId !== tid) return
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (seq === loadSeq && props.tenantId === tid) {
      loading.value = false
    }
  }
}

function mapSelectableExits(
  exits?: VpnSelectableExitSummary[] | null,
  grantExitIds?: string[] | null,
): Array<{ node_id: string; display_name: string }> {
  if (Array.isArray(exits)) {
    return exits.map((ex) => ({
      node_id: ex.node_id,
      display_name: ex.display_name || ex.node_id,
    }))
  }
  const grantSet = grantExitIds && grantExitIds.length > 0 ? new Set(grantExitIds) : null
  return vpnStore.exits
    .filter((ex) => !grantSet || grantSet.has(ex.node_id))
    .map((ex) => ({
      node_id: ex.node_id,
      display_name: ex.display_name || ex.name,
    }))
}

async function openScopeDialog(dev: VpnDeviceSummaryItem) {
  const seq = ++scopeSeq
  scopeTarget.value = dev
  scopeDraftIds.value = [...(dev.allowed_exit_node_ids ?? [])]
  scopeExits.value = mapSelectableExits(null, dev.grant_exit_node_ids)
  scopeDialogOpen.value = true
  scopeLoading.value = true
  try {
    const meta = await vpnApi.getDevicePanelMeta(dev.tenant_id || props.tenantId, dev.agent_id)
    if (seq !== scopeSeq || scopeTarget.value?.agent_id !== dev.agent_id) return
    scopeDraftIds.value = [...(meta.allowed_exit_node_ids ?? [])]
    scopeExits.value = mapSelectableExits(meta.selectable_exits, meta.grant_exit_node_ids)
  } catch {
    // Keep best-effort fallback exits if panel-meta fails transiently.
  } finally {
    if (seq === scopeSeq) scopeLoading.value = false
  }
}

function toggleScopeExit(nodeId: string) {
  const idx = scopeDraftIds.value.indexOf(nodeId)
  if (idx >= 0) scopeDraftIds.value.splice(idx, 1)
  else scopeDraftIds.value.push(nodeId)
}

async function saveScope() {
  if (!scopeTarget.value || scopeSaving.value) return
  scopeSaving.value = true
  error.value = ''
  notice.value = ''
  try {
    await vpnApi.putDeviceExitScope(
      scopeTarget.value.tenant_id || props.tenantId,
      scopeTarget.value.agent_id,
      scopeDraftIds.value,
    )
    scopeDialogOpen.value = false
    notice.value = t('mh.vpn.devicePanels.scopeSaved')
    await loadDevices()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    scopeSaving.value = false
  }
}

watch(
  () => props.tenantId,
  (tid) => {
    loadSeq += 1
    scopeSeq += 1
    devices.value = []
    error.value = ''
    notice.value = ''
    scopeDialogOpen.value = false
    scopeTarget.value = null
    if (tid) void loadDevices()
  },
)

onMounted(() => {
  void loadDevices()
})
</script>

<style scoped>
.vpn-device-cards-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
  gap: 12px;
}
</style>
