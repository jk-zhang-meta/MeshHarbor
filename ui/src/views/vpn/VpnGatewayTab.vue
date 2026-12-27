<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div>
    <v-alert
      v-if="!gateways.length"
      type="info"
      variant="tonal"
      class="mb-4"
    >
      {{ t('mh.vpn.gateway.none') }}
    </v-alert>

    <template v-else>
      <!-- Gateway selector + convergence status pill -->
      <v-card variant="outlined" class="mb-4">
        <v-card-text class="pa-4">
          <div class="d-flex align-center justify-space-between flex-wrap ga-3 mb-3">
            <div class="d-flex align-center flex-wrap ga-2">
              <v-chip-group
                v-model="selectedAgentId"
                mandatory
                color="primary"
              >
                <v-chip
                  v-for="gw in gateways"
                  :key="gw.agent_id"
                  :value="gw.agent_id"
                  variant="tonal"
                  filter
                >
                  <v-icon
                    start
                    size="10"
                    :color="gw.online ? 'success' : 'grey'"
                  >
                    mdi-circle
                  </v-icon>
                  {{ gw.name }}
                </v-chip>
              </v-chip-group>
            </div>

            <div v-if="activeGateway" class="d-flex align-center flex-wrap ga-2">
              <v-chip
                size="small"
                variant="tonal"
                :color="convergenceColor(activeGateway)"
                data-testid="vpn-gateway-state-chip"
              >
                {{ convergenceLabel(activeGateway) }}
              </v-chip>
              <span
                class="text-caption text-mono text-medium-emphasis mh-tabular"
                data-testid="vpn-gateway-rev-label"
              >
                applied {{ activeGateway.applied_rev }} / desired {{ activeGateway.desired_rev }}
              </span>
              <v-chip
                v-if="activeGateway.lkg_rev != null && activeGateway.lkg_rev > 0"
                size="x-small"
                variant="outlined"
                color="secondary"
                class="mh-mono mh-tabular"
                data-testid="vpn-gateway-lkg-chip"
              >
                LKG rev {{ activeGateway.lkg_rev }}
              </v-chip>
              <v-btn
                v-if="canRollbackLkg"
                size="small"
                variant="tonal"
                color="warning"
                prepend-icon="mdi-backup-restore"
                :loading="vpnStore.rollingBackGatewayId === selectedAgentId"
                :disabled="!activeGateway.online"
                data-testid="vpn-gateway-rollback-lkg-btn"
                @click="rollbackToLkg"
              >
                {{ trOr('mh.vpn.gateway.rollbackLkg', 'LKG Rollback', '回滚至上次正常配置') }}
              </v-btn>
              <v-btn
                size="small"
                variant="outlined"
                prepend-icon="mdi-refresh"
                :loading="vpnStore.loadingGatewayId === selectedAgentId"
                @click="refreshSelectedGateway"
              >
                {{ t('common.refresh') }}
              </v-btn>
              <v-btn
                size="small"
                color="primary"
                prepend-icon="mdi-content-save"
                :loading="vpnStore.savingGatewayId === selectedAgentId"
                :disabled="!activeDraft"
                @click="saveSelectedGateway"
              >
                {{ t('mh.vpn.gateway.savePush') }}
              </v-btn>
            </div>
          </div>

          <v-alert
            v-if="activeGateway?.apply_state === 'failed' && activeGateway.apply_error"
            type="error"
            variant="tonal"
            density="compact"
            class="mb-3"
          >
            {{ activeGateway.apply_error }}
          </v-alert>

          <v-alert
            v-if="saveNotice"
            type="success"
            variant="tonal"
            density="compact"
            closable
            class="mb-3"
            @click:close="saveNotice = null"
          >
            {{ saveNotice }}
          </v-alert>

          <v-row v-if="activeDraft" dense>
            <v-col cols="12" sm="6" md="3">
              <v-switch
                v-model="activeDraft.enabled"
                :label="t('mh.vpn.controls.enabled')"
                color="primary"
                density="compact"
                hide-details
                @update:model-value="markDraftDirty()"
              />
            </v-col>
            <v-col cols="12" sm="6" md="3">
              <v-select
                v-model="activeDraft.gateway_mode"
                :label="t('mh.vpn.gateway.modeLabel')"
                :items="gatewayModeItems"
                item-title="title"
                item-value="value"
                density="compact"
                variant="outlined"
                hide-details
                @update:model-value="markDraftDirty()"
              />
            </v-col>
            <v-col cols="12" sm="6" md="3">
              <v-select
                v-model="activeDraft.route_mode"
                :label="t('mh.vpn.controls.routeMode')"
                :items="routeModeItems"
                item-title="title"
                item-value="value"
                density="compact"
                variant="outlined"
                hide-details
                @update:model-value="markDraftDirty()"
              />
            </v-col>
            <v-col cols="12" sm="6" md="3">
              <v-select
                v-model="activeDraft.lan_fail_policy"
                :label="t('mh.vpn.gateway.lanFailPolicy')"
                :items="lanFailPolicyItems"
                item-title="title"
                item-value="value"
                density="compact"
                variant="outlined"
                hide-details
                @update:model-value="markDraftDirty()"
              />
            </v-col>

            <v-col cols="12" sm="6" md="3">
              <v-switch
                v-model="activeDraft.cn_bypass"
                :label="t('mh.vpn.controls.cnBypass')"
                color="primary"
                density="compact"
                hide-details
                @update:model-value="markDraftDirty()"
              />
            </v-col>
            <v-col cols="12" sm="6" md="3">
              <v-switch
                v-model="activeDraft.ipv6_redir"
                :label="t('mh.vpn.gateway.ipv6Redir')"
                color="primary"
                density="compact"
                hide-details
                @update:model-value="markDraftDirty()"
              />
            </v-col>
            <v-col cols="12" sm="6" md="3">
              <v-switch
                v-model="activeDraft.adblock_enabled"
                :label="t('mh.vpn.controls.adblock')"
                color="primary"
                density="compact"
                hide-details
                @update:model-value="markDraftDirty()"
              />
            </v-col>
            <v-col cols="12" sm="6" md="3">
              <v-switch
                v-model="activeDraft.allow_lan_proxy"
                :label="t('mh.vpn.gateway.allowLanProxy')"
                color="primary"
                density="compact"
                hide-details
                @update:model-value="markDraftDirty()"
              />
            </v-col>

            <v-col cols="12" sm="6" md="3">
              <v-text-field
                v-model.number="activeDraft.dns_port"
                type="number"
                min="1"
                max="65535"
                :label="t('mh.vpn.gateway.dnsPort')"
                density="compact"
                variant="outlined"
                hide-details
                @update:model-value="markDraftDirty()"
              />
            </v-col>
            <v-col v-if="vpnStore.isAdmin && entitlementMemberItems.length" cols="12" sm="6" md="5">
              <v-select
                v-model="activeDraft.entitlement_user_id"
                :label="t('mh.vpn.gateway.entitlementAccount')"
                :items="entitlementMemberItems"
                item-title="title"
                item-value="value"
                density="compact"
                variant="outlined"
                hide-details
                @update:model-value="markDraftDirty()"
              />
            </v-col>
            <v-col v-if="activeGateway?.live_caps?.firewall_backend" cols="12" sm="6" md="4" class="d-flex align-center">
              <v-chip size="small" variant="tonal" prepend-icon="mdi-wall">
                {{ t('mh.vpn.gateway.firewallBackend', { backend: activeGateway.live_caps.firewall_backend }) }}
              </v-chip>
            </v-col>
          </v-row>
        </v-card-text>
      </v-card>

      <!-- Active Data-Plane Paths & Live Probe Results -->
      <v-row dense class="mb-4">
        <v-col cols="12" md="6">
          <v-card variant="outlined" class="h-100">
            <v-card-text class="pa-4">
              <div class="d-flex align-center justify-space-between mb-2">
                <span class="text-subtitle-2 font-weight-semibold">
                  {{ t('mh.vpn.gateway.activePaths') }}
                </span>
                <v-chip size="x-small" variant="tonal">
                  {{ activeGateway?.active_paths?.length ?? 0 }}
                </v-chip>
              </div>
              <div v-if="activeGateway?.active_paths?.length" class="d-flex flex-column ga-2">
                <div
                  v-for="(p, idx) in activeGateway.active_paths"
                  :key="`${idx}:${p.group}:${p.target}`"
                  v-memo="[p.group, p.target, p.entry_node_id, p.transport, p.rtt_ms, p.healthy]"
                  class="d-flex align-center justify-space-between ga-2 pa-2 rounded border"
                >
                  <div class="text-truncate">
                    <div class="text-body-2 font-weight-medium text-truncate">
                      {{ p.group }} → {{ p.target }}
                    </div>
                    <div class="text-caption text-medium-emphasis text-mono">
                      {{ formatPathDetail(p.entry_node_id, p.transport, p.rtt_ms) }}
                    </div>
                  </div>
                  <v-chip size="x-small" :color="p.healthy ? 'success' : 'error'" variant="tonal">
                    {{ p.healthy ? t('mh.vpn.status.healthy') : t('mh.vpn.status.degraded') }}
                  </v-chip>
                </div>
              </div>
              <div v-else class="text-caption text-medium-emphasis">
                {{ t('mh.vpn.gateway.noActivePaths') }}
              </div>
            </v-card-text>
          </v-card>
        </v-col>

        <v-col cols="12" md="6">
          <v-card variant="outlined" class="h-100">
            <v-card-text class="pa-4">
              <div class="d-flex align-center justify-space-between mb-2">
                <span class="text-subtitle-2 font-weight-semibold">
                  {{ t('mh.vpn.gateway.probeResults') }}
                </span>
                <v-btn
                  size="x-small"
                  color="primary"
                  variant="tonal"
                  prepend-icon="mdi-speedometer"
                  :loading="vpnStore.probingGatewayId === selectedAgentId"
                  :disabled="!activeGateway?.online"
                  @click="runProbe"
                >
                  {{ t('mh.vpn.actions.probe') }}
                </v-btn>
              </div>
              <v-alert
                v-if="activeProbe?.error"
                type="warning"
                variant="tonal"
                density="compact"
                class="mb-2"
              >
                {{ activeProbe.error }}
              </v-alert>
              <div v-if="activeProbe?.results?.length" class="d-flex flex-column ga-1">
                <div
                  v-for="(item, idx) in activeProbe.results"
                  :key="`${idx}:${item.target_id}`"
                  v-memo="[item.target_id, item.entry_node_id, item.transport, item.ok, item.rtt_ms, item.error]"
                  class="d-flex align-center justify-space-between ga-2 pa-2 rounded border"
                >
                  <div class="text-truncate">
                    <span class="text-body-2 font-weight-medium">{{ resolveNodeName(item.target_id) }}</span>
                    <span v-if="item.entry_node_id" class="text-caption text-medium-emphasis ml-2">
                      {{ t('mh.vpn.path.viaEntry', { entry: resolveNodeName(item.entry_node_id) }) }}
                    </span>
                    <span v-if="item.transport" class="text-caption text-mono text-medium-emphasis ml-2">
                      {{ item.transport }}
                    </span>
                  </div>
                  <v-chip
                    size="x-small"
                    :color="item.ok ? 'success' : 'error'"
                    variant="tonal"
                    class="text-mono"
                  >
                    {{ item.ok && item.rtt_ms != null ? `${item.rtt_ms} ms` : item.error || t('mh.vpn.status.failed') }}
                  </v-chip>
                </div>
              </div>
              <div v-else class="text-caption text-medium-emphasis">
                {{ t('mh.vpn.gateway.noProbeYet') }}
              </div>
            </v-card-text>
          </v-card>
        </v-col>
      </v-row>

      <!-- Per-Gateway Template Policy Groups & Custom Rules -->
      <vpn-template-groups-card
        v-if="activeDraft"
        :topology="vpnStore.topology"
        :preset="activeDraft.template_preset"
        :template-payload="activeGatewayTemplate"
        :templates="vpnStore.templates"
        :group-selections="activeDraft.group_selections"
        :custom-rules="activeDraft.custom_rules"
        :show-rules-section="true"
        :show-probe="true"
        :probing="vpnStore.probingGatewayId === selectedAgentId"
        :probe-disabled="!activeGateway?.online"
        :loading-template="vpnStore.loadingTemplate"
        @update:preset="onGatewayPresetChange"
        @update:group-selections="onGatewayGroupSelectionsChange"
        @update:custom-rules="onGatewayCustomRulesChange"
        @probe="runProbe"
      />
    </template>
  </div>
</template>

<script setup lang="ts">
import { computed, onActivated, onDeactivated, onUnmounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  BUILTIN_NONE_TEMPLATE,
  NONE_TEMPLATE_PRESET,
  normalizeTemplatePreset,
  type PutVpnGatewayConfigRequest,
  type VpnGatewayMode,
  type VpnGatewayStatusResponse,
  type VpnLanFailPolicy,
  type VpnRouteMode,
  type VpnTemplatePayload,
} from '@/api/vpn'
import { useVpnStore } from '@/stores/vpn'
import VpnTemplateGroupsCard from '@/views/vpn/VpnTemplateGroupsCard.vue'

interface GatewayDraft {
  enabled: boolean
  gateway_mode: VpnGatewayMode
  route_mode: VpnRouteMode
  template_preset: string
  group_selections: Record<string, string>
  custom_rules: string[]
  lan_fail_policy: VpnLanFailPolicy
  cn_bypass: boolean
  ipv6_redir: boolean
  adblock_enabled: boolean
  dns_port: number
  allow_lan_proxy: boolean
  entitlement_user_id: string
  dirty: boolean
  editSeq: number
}

const props = defineProps<{
  tenantId: string
}>()

const { t, te, locale } = useI18n()
const vpnStore = useVpnStore()

function trOr(key: string, en: string, zh: string, params?: Record<string, unknown>): string {
  if (key && te(key)) return params ? t(key, params) : t(key)
  const raw = String(locale.value || '').toLowerCase().startsWith('zh') ? zh : en
  if (!params) return raw
  return raw.replace(/\{(\w+)\}/g, (_, k: string) => (params[k] != null ? String(params[k]) : ''))
}

const gateways = computed(() => vpnStore.manageableGateways)
const selectedAgentId = ref<string>('')
const draftsByAgentId = reactive<Record<string, GatewayDraft>>({})
const saveNotice = ref<string | null>(null)
let convergeTimer: ReturnType<typeof setTimeout> | null = null
let isUnmounted = false
let isDeactivated = false
let scopeGeneration = 0
let pollGeneration = 0

const activeGateway = computed(() =>
  selectedAgentId.value ? vpnStore.gatewaysById[selectedAgentId.value] ?? null : null,
)
const canRollbackLkg = computed(() => {
  const gw = activeGateway.value
  if (!gw) return false
  if (gw.can_rollback_lkg === true) return true
  if (gw.apply_state === 'failed') return true
  return typeof gw.lkg_rev === 'number' && gw.lkg_rev > 0 && gw.lkg_rev < gw.desired_rev
})
const activeProbe = computed(() =>
  selectedAgentId.value ? vpnStore.gatewayProbesById[selectedAgentId.value] ?? null : null,
)
const activeDraft = computed(() =>
  selectedAgentId.value ? draftsByAgentId[selectedAgentId.value] ?? null : null,
)
const activeGatewayTemplate = computed<VpnTemplatePayload>(() => {
  const norm = normalizeTemplatePreset(activeDraft.value?.template_preset)
  if (norm === NONE_TEMPLATE_PRESET) return BUILTIN_NONE_TEMPLATE
  return vpnStore.templatesById[norm] ?? BUILTIN_NONE_TEMPLATE
})

function isActiveScope(gen: number, tid: string, aid?: string): boolean {
  if (isUnmounted || gen !== scopeGeneration || props.tenantId !== tid) return false
  if (aid !== undefined && selectedAgentId.value !== aid) return false
  return true
}

function markDraftDirty(agentId = selectedAgentId.value) {
  const draft = agentId ? draftsByAgentId[agentId] : null
  if (!draft) return
  draft.dirty = true
  draft.editSeq += 1
}

function ensureGatewayTemplateLoaded(tid: string, preset: string | null | undefined, gen = scopeGeneration) {
  const norm = normalizeTemplatePreset(preset)
  if (!tid || norm === NONE_TEMPLATE_PRESET || !isActiveScope(gen, tid)) return
  void vpnStore.fetchTemplate(tid, norm).catch(() => {})
}

function onGatewayPresetChange(val: string) {
  if (!activeDraft.value) return
  const norm = normalizeTemplatePreset(val)
  activeDraft.value.template_preset = norm
  markDraftDirty()
  ensureGatewayTemplateLoaded(props.tenantId, norm)
}

function onGatewayGroupSelectionsChange(val: Record<string, string>) {
  if (!activeDraft.value) return
  activeDraft.value.group_selections = val
  markDraftDirty()
}

function onGatewayCustomRulesChange(val: string[]) {
  if (!activeDraft.value) return
  activeDraft.value.custom_rules = val
  markDraftDirty()
}

const gatewayModeItems = computed(() => [
  { value: 'off', title: t('mh.vpn.gateway.mode.off') },
  { value: 'router_mix', title: t('mh.vpn.gateway.mode.routerMix') },
  { value: 'proxy', title: t('mh.vpn.gateway.mode.proxy') },
  { value: 'tun', title: t('mh.vpn.gateway.mode.tun') },
])

const routeModeItems = computed(() => [
  { value: 'rule', title: t('mh.vpn.routeMode.rule') },
  { value: 'global', title: t('mh.vpn.routeMode.global') },
  { value: 'direct', title: t('mh.vpn.routeMode.direct') },
])

const lanFailPolicyItems = computed(() => [
  { value: 'availability_first', title: t('mh.vpn.gateway.failPolicy.availabilityFirst') },
  { value: 'strict_vpn', title: t('mh.vpn.gateway.failPolicy.strictVpn') },
])

const entitlementMemberItems = computed(() =>
  vpnStore.adminGrants.map((m) => ({
    value: m.user_id,
    title: m.display_name ? `${m.display_name} (${m.email || m.username})` : m.email || m.username || m.user_id,
  })),
)

function clearConvergeTimer() {
  pollGeneration += 1
  if (convergeTimer !== null) {
    clearTimeout(convergeTimer)
    convergeTimer = null
  }
}

function clearAllDrafts() {
  for (const key of Object.keys(draftsByAgentId)) {
    delete draftsByAgentId[key]
  }
}

function hydrateDraft(gw: VpnGatewayStatusResponse, force = false) {
  const existing = draftsByAgentId[gw.agent_id]
  if (existing && existing.dirty && !force) return
  draftsByAgentId[gw.agent_id] = {
    enabled: gw.enabled,
    gateway_mode: gw.gateway_mode,
    route_mode: gw.route_mode,
    template_preset: normalizeTemplatePreset(gw.template_preset),
    group_selections: { ...(gw.group_selections || {}) },
    custom_rules: [...(gw.custom_rules || [])],
    lan_fail_policy: gw.lan_fail_policy || 'availability_first',
    cn_bypass: gw.cn_bypass,
    ipv6_redir: gw.ipv6_redir,
    adblock_enabled: gw.adblock_enabled,
    dns_port: gw.dns_port || 5353,
    allow_lan_proxy: gw.allow_lan_proxy,
    entitlement_user_id: gw.entitlement_user_id || '',
    dirty: false,
    editSeq: existing?.editSeq ?? 0,
  }
}

function scheduleConvergeCheckIfPending(
  gw: VpnGatewayStatusResponse | null,
  pinnedTenantId = props.tenantId,
  pinnedScopeGen = scopeGeneration,
) {
  clearConvergeTimer()
  if (
    isUnmounted ||
    isDeactivated ||
    !gw ||
    gw.apply_state !== 'pending' ||
    document.hidden ||
    !isActiveScope(pinnedScopeGen, pinnedTenantId, gw.agent_id)
  ) {
    return
  }
  const targetId = gw.agent_id
  const myPollGen = pollGeneration
  convergeTimer = setTimeout(async () => {
    convergeTimer = null
    if (
      isUnmounted ||
      isDeactivated ||
      myPollGen !== pollGeneration ||
      document.hidden ||
      !isActiveScope(pinnedScopeGen, pinnedTenantId, targetId)
    ) {
      return
    }
    try {
      const fresh = await vpnStore.fetchGateway(pinnedTenantId, targetId)
      if (
        isUnmounted ||
        isDeactivated ||
        myPollGen !== pollGeneration ||
        document.hidden ||
        !isActiveScope(pinnedScopeGen, pinnedTenantId, targetId)
      ) {
        return
      }
      hydrateDraft(fresh, false)
      scheduleConvergeCheckIfPending(fresh, pinnedTenantId, pinnedScopeGen)
    } catch {
      /* stop polling on error; user can click Refresh */
    }
  }, 3000)
}

async function loadGateway(agentId: string, forceHydrate = false) {
  const tid = props.tenantId
  const gen = scopeGeneration
  if (!tid || !agentId || isUnmounted) return
  const gw = await vpnStore.fetchGateway(tid, agentId)
  if (!isActiveScope(gen, tid, agentId)) return
  hydrateDraft(gw, forceHydrate)
  const effectivePreset = draftsByAgentId[agentId]?.template_preset ?? gw.template_preset
  ensureGatewayTemplateLoaded(tid, effectivePreset, gen)
  scheduleConvergeCheckIfPending(gw, tid, gen)
}

async function refreshSelectedGateway() {
  if (!selectedAgentId.value) return
  await loadGateway(selectedAgentId.value, true)
}

async function saveSelectedGateway() {
  const tid = props.tenantId
  const agentId = selectedAgentId.value
  const draft = activeDraft.value
  const current = activeGateway.value
  const gen = scopeGeneration
  if (!agentId || !draft || !tid || isUnmounted) return
  const savedEditSeq = draft.editSeq
  saveNotice.value = null
  const payload: PutVpnGatewayConfigRequest = {
    expected_desired_rev: current?.desired_rev ?? null,
    enabled: draft.enabled,
    gateway_mode: draft.gateway_mode,
    route_mode: draft.route_mode,
    template_preset: normalizeTemplatePreset(draft.template_preset),
    group_selections: { ...draft.group_selections },
    custom_rules: [...draft.custom_rules],
    lan_fail_policy: draft.lan_fail_policy,
    cn_bypass: draft.cn_bypass,
    ipv6_redir: draft.ipv6_redir,
    adblock_enabled: draft.adblock_enabled,
    dns_port: Math.max(1, Math.min(65535, Number(draft.dns_port) || 5353)),
    allow_lan_proxy: draft.allow_lan_proxy,
    entitlement_user_id: draft.entitlement_user_id || null,
  }
  const saved = await vpnStore.saveGatewayConfig(tid, agentId, payload)
  if (!isActiveScope(gen, tid)) return
  const latestDraft = draftsByAgentId[agentId]
  if (!latestDraft || latestDraft.editSeq === savedEditSeq) {
    hydrateDraft(saved, true)
  }
  if (selectedAgentId.value === agentId) {
    saveNotice.value = t('mh.vpn.gateway.savedNotice', { rev: saved.desired_rev })
    scheduleConvergeCheckIfPending(saved, tid, gen)
  }
}

async function runProbe() {
  const tid = props.tenantId
  const aid = selectedAgentId.value
  if (!aid || !tid || isUnmounted) return
  await vpnStore.probeGateway(tid, aid, { timeout_ms: 5000 })
}

async function rollbackToLkg() {
  const tid = props.tenantId
  const aid = selectedAgentId.value
  const gen = scopeGeneration
  if (!aid || !tid || isUnmounted) return
  saveNotice.value = null
  const rolled = await vpnStore.rollbackGatewayLkg(tid, aid)
  if (!isActiveScope(gen, tid)) return
  hydrateDraft(rolled, true)
  if (selectedAgentId.value === aid) {
    saveNotice.value = trOr(
      'mh.vpn.gateway.rolledBackLkgNotice',
      'Rolled back to last-known-good revision (rev {rev}).',
      '已回滚至上次正常生效配置（rev {rev}）。',
      { rev: rolled.desired_rev },
    )
    scheduleConvergeCheckIfPending(rolled, tid, gen)
  }
}

function convergenceColor(gw: VpnGatewayStatusResponse): string {
  if (gw.apply_state === 'failed') return 'error'
  if (gw.apply_state === 'applied' && gw.applied_rev >= gw.desired_rev) return 'success'
  return 'warning'
}

function convergenceLabel(gw: VpnGatewayStatusResponse): string {
  if (gw.apply_state === 'failed') return t('mh.vpn.state.failed')
  if (gw.apply_state === 'applied' && gw.applied_rev >= gw.desired_rev) return t('mh.vpn.state.applied')
  return t('mh.vpn.state.pending')
}

const nodeNameByIdMap = computed(() => {
  const map = new Map<string, string>()
  for (const entry of vpnStore.entries) map.set(entry.node_id, entry.name)
  for (const exit of vpnStore.exits) map.set(exit.node_id, exit.name)
  return map
})

function resolveNodeName(nodeId: string): string {
  return nodeNameByIdMap.value.get(nodeId) ?? nodeId
}

function formatPathDetail(entryId: string | null | undefined, transport: string, rttMs: number | null | undefined): string {
  const parts: string[] = []
  if (entryId) {
    parts.push(t('mh.vpn.path.viaEntry', { entry: resolveNodeName(entryId) }))
  } else {
    parts.push(t('mh.vpn.path.direct'))
  }
  if (transport) parts.push(transport)
  if (rttMs != null) parts.push(`${rttMs} ms`)
  return parts.join(' · ')
}

watch(
  gateways,
  (list) => {
    if (!list.length) {
      selectedAgentId.value = ''
      clearConvergeTimer()
      return
    }
    if (!selectedAgentId.value || !list.some((g) => g.agent_id === selectedAgentId.value)) {
      selectedAgentId.value = list[0].agent_id
    }
  },
  { immediate: true },
)

watch(
  () => props.tenantId,
  () => {
    scopeGeneration += 1
    clearConvergeTimer()
    clearAllDrafts()
    saveNotice.value = null
  },
)

watch(
  [() => props.tenantId, selectedAgentId],
  ([tid, aid]) => {
    clearConvergeTimer()
    saveNotice.value = null
    if (tid && aid && gateways.value.some((g) => g.agent_id === aid)) {
      void loadGateway(aid, !draftsByAgentId[aid])
    }
  },
  { immediate: true },
)

onDeactivated(() => {
  isDeactivated = true
  clearConvergeTimer()
})

onActivated(() => {
  isDeactivated = false
  if (props.tenantId && selectedAgentId.value) {
    scheduleConvergeCheckIfPending(activeGateway.value, props.tenantId, scopeGeneration)
  }
})

onUnmounted(() => {
  isUnmounted = true
  isDeactivated = true
  scopeGeneration += 1
  clearConvergeTimer()
})
</script>
