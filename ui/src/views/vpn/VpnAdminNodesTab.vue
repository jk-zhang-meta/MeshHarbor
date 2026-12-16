<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div>
    <v-card variant="outlined">
      <v-card-text class="pa-4">
        <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
          <div>
            <div class="text-subtitle-1 font-weight-semibold">
              {{ t('mh.vpn.admin.nodesTitle') }}
            </div>
            <div class="text-caption text-medium-emphasis">
              {{ t('mh.vpn.admin.nodesSub') }}
            </div>
          </div>
          <v-btn
            size="small"
            variant="outlined"
            prepend-icon="mdi-refresh"
            :loading="vpnStore.loadingAdmin"
            @click="vpnStore.fetchAdminData(tenantId)"
          >
            {{ t('common.refresh') }}
          </v-btn>
        </div>

        <v-alert
          v-if="!vpnStore.adminNodes.length && !vpnStore.loadingAdmin"
          type="info"
          variant="tonal"
          density="compact"
        >
          {{ t('mh.vpn.admin.noNodes') }}
        </v-alert>

        <div class="d-flex flex-column ga-3">
          <v-card
            v-for="node in vpnStore.adminNodes"
            :key="node.node_id"
            variant="outlined"
            class="pa-3"
            :data-testid="`vpn-admin-node-card-${node.node_id}`"
          >
            <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
              <div class="d-flex align-center flex-wrap ga-2">
                <v-icon size="10" :color="node.online ? 'success' : 'grey'">mdi-circle</v-icon>
                <span class="font-weight-semibold">{{ node.name }}</span>
                <span class="text-caption text-mono text-medium-emphasis">{{ node.overlay_ip }}</span>
                <v-chip size="x-small" variant="tonal" :color="roleColor(draftFor(node).vpn_role)">
                  {{ roleLabel(draftFor(node).vpn_role) }}
                </v-chip>
                <v-chip
                  v-if="formatMultiplierBadge(draftFor(node).vpn_traffic_multiplier)"
                  size="x-small"
                  variant="tonal"
                  color="warning"
                  class="text-mono"
                >
                  {{ formatMultiplierBadge(draftFor(node).vpn_traffic_multiplier) }}
                </v-chip>
                <v-chip v-if="node.has_reality_key" size="x-small" variant="outlined" color="success">
                  REALITY key
                </v-chip>
                <v-chip v-if="node.has_ss2022_psk" size="x-small" variant="outlined" color="success">
                  SS2022 PSK
                </v-chip>
                <v-chip v-if="node.has_hysteria2_obfs" size="x-small" variant="outlined" color="success">
                  Hy2 obfs
                </v-chip>
                <v-chip
                  v-if="node.carrier_usage?.hard_exhausted"
                  size="x-small"
                  variant="tonal"
                  color="error"
                  :data-testid="`vpn-admin-node-header-status-${node.node_id}`"
                >
                  {{ t('mh.vpn.admin.capacity.statusHardExhausted', { pct: effectiveHardPct(node) }) }}
                </v-chip>
                <v-chip
                  v-else-if="node.carrier_usage?.soft_throttled"
                  size="x-small"
                  variant="tonal"
                  color="warning"
                  :data-testid="`vpn-admin-node-header-status-${node.node_id}`"
                >
                  {{ t('mh.vpn.admin.capacity.statusSoftThrottled', { pct: effectiveSoftPct(node) }) }}
                </v-chip>
              </div>
              <v-btn
                size="small"
                color="primary"
                variant="tonal"
                prepend-icon="mdi-content-save"
                :loading="vpnStore.savingAdminNodeId === node.node_id"
                :data-testid="`vpn-admin-node-save-${node.node_id}`"
                @click="saveNode(node)"
              >
                {{ t('common.save') }}
              </v-btn>
            </div>

            <v-row dense>
              <v-col cols="12" sm="6" md="3">
                <v-select
                  v-model="draftFor(node).vpn_role"
                  :label="t('mh.vpn.admin.role')"
                  :items="roleItems"
                  item-title="title"
                  item-value="value"
                  density="compact"
                  variant="outlined"
                  hide-details
                />
              </v-col>
              <v-col cols="12" sm="6" md="3">
                <v-combobox
                  v-model="draftFor(node).vpn_region"
                  :label="t('mh.vpn.admin.regionCode')"
                  :items="regionCodeItems"
                  density="compact"
                  variant="outlined"
                  hide-details
                  clearable
                  @update:model-value="(val) => onRegionSelected(node, val)"
                />
              </v-col>
              <v-col cols="12" sm="6" md="3">
                <v-text-field
                  v-model="draftFor(node).vpn_region_label"
                  :label="t('mh.vpn.admin.regionLabel')"
                  placeholder="🇯🇵 日本"
                  density="compact"
                  variant="outlined"
                  hide-details
                />
              </v-col>
              <v-col cols="12" sm="6" md="3">
                <v-text-field
                  v-model="draftFor(node).vpn_public_host"
                  :label="t('mh.vpn.admin.publicHost')"
                  placeholder="jp1.example.com"
                  density="compact"
                  variant="outlined"
                  hide-details
                />
              </v-col>
              <v-col cols="12" sm="6" md="2">
                <v-text-field
                  v-model.number="draftFor(node).vpn_flow_port"
                  type="number"
                  min="1"
                  max="65535"
                  :label="t('mh.vpn.admin.flowPort')"
                  placeholder="18443"
                  density="compact"
                  variant="outlined"
                  hide-details
                />
              </v-col>
              <v-col cols="12" sm="6" md="2">
                <v-text-field
                  v-model.number="draftFor(node).vpn_traffic_multiplier"
                  type="number"
                  min="0"
                  max="100"
                  step="0.1"
                  :label="t('mh.vpn.admin.trafficMultiplier')"
                  placeholder="1.0"
                  density="compact"
                  variant="outlined"
                  hide-details
                />
              </v-col>
              <v-col cols="12" sm="12" md="8" class="d-flex align-center flex-wrap ga-3">
                <span class="text-caption font-weight-medium text-medium-emphasis">
                  {{ t('mh.vpn.admin.protocols') }}:
                </span>
                <v-checkbox
                  v-for="proto in VPN_PROTOCOLS"
                  :key="proto.id"
                  :model-value="draftFor(node).enabled_protocols.includes(proto.id)"
                  :label="proto.label"
                  density="compact"
                  hide-details
                  color="primary"
                  @update:model-value="(checked) => toggleProtocol(node, proto.id, Boolean(checked))"
                />
              </v-col>
            </v-row>

            <!-- Collapsible Capacity & Carrier Traffic Quota Panel -->
            <div class="vpn-capacity-panel mt-3">
              <button
                type="button"
                class="vpn-capacity-toggle"
                :aria-expanded="isCapacityExpanded(node.node_id)"
                :data-testid="`vpn-admin-node-capacity-toggle-${node.node_id}`"
                @click="toggleCapacityPanel(node.node_id)"
              >
                <span class="d-flex align-center ga-2 min-width-0">
                  <v-icon size="16" class="text-medium-emphasis">
                    {{ isCapacityExpanded(node.node_id) ? 'mdi-chevron-down' : 'mdi-chevron-right' }}
                  </v-icon>
                  <v-icon size="15" color="primary">mdi-gauge</v-icon>
                  <span class="vpn-capacity-title text-truncate">
                    {{ t('mh.vpn.admin.capacity.sectionTitle') }}
                  </span>
                </span>

                <span class="vpn-capacity-summary mh-tabular">
                  <span class="vpn-capacity-pill mh-mono">
                    {{ t('mh.vpn.admin.capacity.priorityChip', { priority: displayPriority(node) }) }}
                  </span>
                  <span
                    v-if="draftFor(node).max_bandwidth_mbps"
                    class="vpn-capacity-pill mh-mono"
                  >
                    {{ draftFor(node).max_bandwidth_mbps }} Mbps
                  </span>
                  <span
                    class="vpn-capacity-quota-brief"
                    :class="usageBriefClass(node.carrier_usage)"
                  >
                    {{ formatCapacityHeaderSummary(node) }}
                  </span>
                </span>
              </button>

              <div
                v-if="isCapacityExpanded(node.node_id)"
                class="vpn-capacity-body"
                :data-testid="`vpn-admin-node-capacity-panel-${node.node_id}`"
              >
                <v-alert
                  v-if="validationErrors[node.node_id]"
                  type="error"
                  variant="tonal"
                  density="compact"
                  class="mb-3"
                  :data-testid="`vpn-admin-node-error-${node.node_id}`"
                >
                  {{ validationErrors[node.node_id] }}
                </v-alert>

                <!-- Live Carrier Usage Strip (present when carrier_usage is reported) -->
                <div
                  v-if="node.carrier_usage"
                  class="vpn-usage-strip mb-3"
                  :data-testid="`vpn-admin-node-usage-${node.node_id}`"
                >
                  <div class="vpn-usage-top">
                    <div class="d-flex align-center flex-wrap ga-2">
                      <v-chip
                        size="x-small"
                        variant="tonal"
                        :color="usageStatusColor(node.carrier_usage)"
                        :data-testid="`vpn-admin-node-usage-badge-${node.node_id}`"
                      >
                        {{ usageStatusLabel(node) }}
                      </v-chip>
                      <span class="text-body-2 font-weight-semibold mh-tabular">
                        {{ formatCarrierUsagePrimary(node.carrier_usage) }}
                      </span>
                      <span
                        v-if="typeof node.carrier_usage.days_remaining === 'number'"
                        class="text-caption text-medium-emphasis mh-tabular"
                      >
                        · {{ t('mh.vpn.admin.capacity.daysRemaining', { days: node.carrier_usage.days_remaining }) }}
                      </span>
                    </div>

                    <div class="d-flex align-center flex-wrap ga-2 text-caption text-medium-emphasis mh-mono mh-tabular">
                      <span>
                        {{
                          t('mh.vpn.admin.capacity.rawTxRx', {
                            tx: formatTrafficBytes(node.carrier_usage.used_tx_bytes),
                            rx: formatTrafficBytes(node.carrier_usage.used_rx_bytes),
                          })
                        }}
                      </span>
                      <span v-if="node.carrier_usage.calibrated_offset_bytes !== 0">
                        ·
                        {{
                          t('mh.vpn.admin.capacity.calibratedOffset', {
                            offset: formatSignedBytes(node.carrier_usage.calibrated_offset_bytes),
                          })
                        }}
                      </span>
                    </div>
                  </div>

                  <v-progress-linear
                    v-if="usageProgressPct(node.carrier_usage) !== null"
                    :model-value="usageProgressPct(node.carrier_usage)!"
                    :color="usageStatusColor(node.carrier_usage)"
                    height="6"
                    rounded
                    class="mt-2"
                  />

                  <div class="vpn-calibrate-row mt-3">
                    <v-text-field
                      v-model="calibrateInputGb[node.node_id]"
                      type="number"
                      min="0"
                      step="0.1"
                      density="compact"
                      variant="outlined"
                      hide-details
                      suffix="GB"
                      :label="t('mh.vpn.admin.capacity.calibrateLabel')"
                      :placeholder="t('mh.vpn.admin.capacity.calibratePlaceholder')"
                      class="vpn-calibrate-input mh-tabular"
                      :data-testid="`vpn-admin-node-calibrate-input-${node.node_id}`"
                      @update:model-value="calibrateErrors[node.node_id] = null"
                      @keyup.enter="applyCalibration(node)"
                    />
                    <v-btn
                      size="small"
                      color="primary"
                      variant="tonal"
                      :loading="vpnStore.calibratingAdminNodeId === node.node_id"
                      :disabled="!hasCalibrationInput(node.node_id)"
                      :data-testid="`vpn-admin-node-calibrate-apply-${node.node_id}`"
                      @click="applyCalibration(node)"
                    >
                      {{ t('mh.vpn.admin.capacity.calibrateApply') }}
                    </v-btn>
                    <v-btn
                      size="small"
                      variant="outlined"
                      color="warning"
                      prepend-icon="mdi-restart"
                      :loading="vpnStore.calibratingAdminNodeId === node.node_id"
                      :data-testid="`vpn-admin-node-calibrate-reset-${node.node_id}`"
                      @click="resetCalibration(node)"
                    >
                      {{ t('mh.vpn.admin.capacity.calibrateReset') }}
                    </v-btn>
                    <span
                      v-if="calibrateErrors[node.node_id]"
                      class="text-caption text-error"
                    >
                      {{ calibrateErrors[node.node_id] }}
                    </span>
                  </div>
                </div>

                <!-- Group 1: Scheduling Priority & Hardware Capacity -->
                <div class="vpn-capacity-subhead mb-2">
                  {{ t('mh.vpn.admin.capacity.schedulingGroup') }}
                </div>
                <v-row dense>
                  <v-col cols="6" sm="4" md="2">
                    <v-text-field
                      v-model="draftFor(node).priority"
                      type="number"
                      min="0"
                      max="100"
                      step="1"
                      :label="t('mh.vpn.admin.capacity.priority')"
                      density="compact"
                      variant="outlined"
                      hide-details
                      :data-testid="`vpn-admin-node-priority-${node.node_id}`"
                      @update:model-value="clearNodeError(node.node_id)"
                    />
                  </v-col>
                  <v-col cols="12" sm="8" md="4">
                    <v-select
                      v-model="draftFor(node).traffic_policy"
                      :label="t('mh.vpn.admin.capacity.trafficPolicy')"
                      :items="trafficPolicyItems"
                      item-title="title"
                      item-value="value"
                      density="compact"
                      variant="outlined"
                      hide-details
                      :data-testid="`vpn-admin-node-policy-${node.node_id}`"
                      @update:model-value="clearNodeError(node.node_id)"
                    />
                  </v-col>
                  <v-col cols="4" sm="4" md="2">
                    <v-text-field
                      v-model="draftFor(node).cpu_cores"
                      type="number"
                      min="1"
                      max="512"
                      step="1"
                      :label="t('mh.vpn.admin.capacity.cpuCores')"
                      :placeholder="t('mh.vpn.admin.capacity.autoPlaceholder')"
                      density="compact"
                      variant="outlined"
                      hide-details
                      :data-testid="`vpn-admin-node-cpu-${node.node_id}`"
                      @update:model-value="clearNodeError(node.node_id)"
                    />
                  </v-col>
                  <v-col cols="4" sm="4" md="2">
                    <v-text-field
                      v-model="draftFor(node).memory_mb"
                      type="number"
                      min="128"
                      max="4194304"
                      step="128"
                      :label="t('mh.vpn.admin.capacity.memoryMb')"
                      :placeholder="t('mh.vpn.admin.capacity.autoPlaceholder')"
                      density="compact"
                      variant="outlined"
                      hide-details
                      :data-testid="`vpn-admin-node-ram-${node.node_id}`"
                      @update:model-value="clearNodeError(node.node_id)"
                    />
                  </v-col>
                  <v-col cols="4" sm="4" md="2">
                    <v-text-field
                      v-model="draftFor(node).max_bandwidth_mbps"
                      type="number"
                      min="1"
                      max="100000"
                      step="10"
                      :label="t('mh.vpn.admin.capacity.maxBandwidthMbps')"
                      :placeholder="t('mh.vpn.admin.capacity.unlimitedPlaceholder')"
                      density="compact"
                      variant="outlined"
                      hide-details
                      :data-testid="`vpn-admin-node-bw-${node.node_id}`"
                      @update:model-value="clearNodeError(node.node_id)"
                    />
                  </v-col>
                </v-row>

                <!-- Group 2: Carrier Monthly Quota & Billing -->
                <div class="vpn-capacity-subhead mt-3 mb-2">
                  {{ t('mh.vpn.admin.capacity.quotaGroup') }}
                </div>
                <v-row dense>
                  <v-col cols="6" sm="4" md="2">
                    <v-text-field
                      v-model="draftFor(node).monthly_quota_gb"
                      type="number"
                      min="0"
                      step="1"
                      :label="t('mh.vpn.admin.capacity.monthlyQuotaGb')"
                      :placeholder="t('mh.vpn.admin.capacity.unlimitedPlaceholder')"
                      density="compact"
                      variant="outlined"
                      hide-details
                      :data-testid="`vpn-admin-node-quota-gb-${node.node_id}`"
                      @update:model-value="clearNodeError(node.node_id)"
                    />
                  </v-col>
                  <v-col cols="12" sm="8" md="4">
                    <v-select
                      v-model="draftFor(node).billing_mode"
                      :label="t('mh.vpn.admin.capacity.billingMode')"
                      :items="billingModeItems"
                      item-title="title"
                      item-value="value"
                      density="compact"
                      variant="outlined"
                      hide-details
                      :data-testid="`vpn-admin-node-billing-mode-${node.node_id}`"
                      @update:model-value="clearNodeError(node.node_id)"
                    />
                  </v-col>
                  <v-col cols="4" sm="4" md="2">
                    <v-text-field
                      v-model="draftFor(node).quota_reset_day"
                      type="number"
                      min="1"
                      max="28"
                      step="1"
                      :label="t('mh.vpn.admin.capacity.resetDay')"
                      density="compact"
                      variant="outlined"
                      hide-details
                      :data-testid="`vpn-admin-node-reset-day-${node.node_id}`"
                      @update:model-value="clearNodeError(node.node_id)"
                    />
                  </v-col>
                  <v-col cols="4" sm="4" md="2">
                    <v-text-field
                      v-model="draftFor(node).soft_limit_pct"
                      type="number"
                      min="1"
                      max="99"
                      step="1"
                      :label="t('mh.vpn.admin.capacity.softLimitPct')"
                      density="compact"
                      variant="outlined"
                      hide-details
                      :data-testid="`vpn-admin-node-soft-limit-${node.node_id}`"
                      @update:model-value="clearNodeError(node.node_id)"
                    />
                  </v-col>
                  <v-col cols="4" sm="4" md="2">
                    <v-text-field
                      v-model="draftFor(node).hard_limit_pct"
                      type="number"
                      min="2"
                      max="100"
                      step="1"
                      :label="t('mh.vpn.admin.capacity.hardLimitPct')"
                      density="compact"
                      variant="outlined"
                      hide-details
                      :data-testid="`vpn-admin-node-hard-limit-${node.node_id}`"
                      @update:model-value="clearNodeError(node.node_id)"
                    />
                  </v-col>
                </v-row>
              </div>
            </div>
          </v-card>
        </div>
      </v-card-text>
    </v-card>
  </div>
</template>

<script setup lang="ts">
import { computed, reactive, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  BYTES_PER_GB,
  DEFAULT_VPN_NODE_HARD_LIMIT_PCT,
  DEFAULT_VPN_NODE_PRIORITY,
  DEFAULT_VPN_NODE_SOFT_LIMIT_PCT,
  MIN_VPN_NODE_MONTHLY_QUOTA_BYTES,
  VPN_PROTOCOLS,
  VPN_REGION_PRESETS,
  formatMultiplierBadge,
  formatTrafficBytes,
  type CarrierBillingMode,
  type UpdateAdminVpnNodeRequest,
  type VpnAdminNodeView,
  type VpnCarrierUsageSummary,
  type VpnIngressEndpointSpec,
  type VpnNodeCapacity,
  type VpnNodeRole,
  type VpnTrafficPolicy,
} from '@/api/vpn'
import { useVpnStore } from '@/stores/vpn'

type NumericField = number | string | null

interface NodeDraft {
  vpn_role: VpnNodeRole
  vpn_region: string
  vpn_region_label: string
  vpn_public_host: string
  vpn_flow_port: number | null
  vpn_traffic_multiplier: number
  enabled_protocols: string[]
  vpn_endpoints: VpnIngressEndpointSpec[]
  priority: NumericField
  cpu_cores: NumericField
  memory_mb: NumericField
  max_bandwidth_mbps: NumericField
  billing_mode: CarrierBillingMode
  monthly_quota_gb: NumericField
  quota_reset_day: NumericField
  soft_limit_pct: NumericField
  hard_limit_pct: NumericField
  traffic_policy: VpnTrafficPolicy
}

const props = defineProps<{
  tenantId: string
}>()

const { t } = useI18n()
const vpnStore = useVpnStore()
const drafts = reactive<Record<string, NodeDraft>>({})
const expandedCapacity = reactive<Record<string, boolean>>({})
const validationErrors = reactive<Record<string, string | null>>({})
const calibrateInputGb = reactive<Record<string, string>>({})
const calibrateErrors = reactive<Record<string, string | null>>({})

const roleItems = computed(() => [
  { value: 'none', title: t('mh.vpn.role.none') },
  { value: 'exit', title: t('mh.vpn.role.exit') },
  { value: 'entry', title: t('mh.vpn.role.entry') },
  { value: 'both', title: t('mh.vpn.role.both') },
])

const trafficPolicyItems = computed<{ value: VpnTrafficPolicy; title: string }[]>(() => [
  { value: 'all', title: t('mh.vpn.admin.capacity.policy.all') },
  { value: 'interactive_only', title: t('mh.vpn.admin.capacity.policy.interactive_only') },
  { value: 'bulk_preferred', title: t('mh.vpn.admin.capacity.policy.bulk_preferred') },
])

const billingModeItems = computed<{ value: CarrierBillingMode; title: string }[]>(() => [
  { value: 'bidirectional_2x', title: t('mh.vpn.admin.capacity.billing.bidirectional_2x') },
  { value: 'egress_only', title: t('mh.vpn.admin.capacity.billing.egress_only') },
  { value: 'ingress_only', title: t('mh.vpn.admin.capacity.billing.ingress_only') },
  { value: 'max_direction', title: t('mh.vpn.admin.capacity.billing.max_direction') },
  { value: 'single_leg_egress', title: t('mh.vpn.admin.capacity.billing.single_leg_egress') },
  { value: 'single_leg_bidirectional', title: t('mh.vpn.admin.capacity.billing.single_leg_bidirectional') },
])

const regionCodeItems = VPN_REGION_PRESETS.map((r) => r.code)

function bytesToDisplayGb(bytes: number | null | undefined): number | null {
  if (bytes == null || !Number.isFinite(bytes) || bytes <= 0) return null
  return Math.round((bytes / BYTES_PER_GB) * 100) / 100
}

function makeDraft(node: VpnAdminNodeView): NodeDraft {
  const cc = node.carrier_config ?? null
  return {
    vpn_role: node.vpn_role || 'none',
    vpn_region: node.vpn_region || '',
    vpn_region_label: node.vpn_region_label || '',
    vpn_public_host: node.vpn_public_host || '',
    vpn_flow_port: node.vpn_flow_port ?? null,
    vpn_traffic_multiplier:
      typeof node.vpn_traffic_multiplier === 'number' && Number.isFinite(node.vpn_traffic_multiplier)
        ? node.vpn_traffic_multiplier
        : 1.0,
    enabled_protocols: [...(node.enabled_protocols || [])],
    vpn_endpoints: (node.vpn_endpoints || []).map((e) => ({ ...e })),
    priority:
      typeof cc?.priority === 'number' && Number.isFinite(cc.priority)
        ? cc.priority
        : DEFAULT_VPN_NODE_PRIORITY,
    cpu_cores: cc?.cpu_cores ?? null,
    memory_mb: cc?.memory_mb ?? null,
    max_bandwidth_mbps: cc?.max_bandwidth_mbps ?? null,
    billing_mode: cc?.billing_mode ?? 'bidirectional_2x',
    monthly_quota_gb: bytesToDisplayGb(cc?.monthly_quota_bytes),
    quota_reset_day:
      typeof cc?.quota_reset_day === 'number' && Number.isFinite(cc.quota_reset_day)
        ? cc.quota_reset_day
        : 1,
    soft_limit_pct:
      typeof cc?.soft_limit_pct === 'number' && Number.isFinite(cc.soft_limit_pct)
        ? cc.soft_limit_pct
        : DEFAULT_VPN_NODE_SOFT_LIMIT_PCT,
    hard_limit_pct:
      typeof cc?.hard_limit_pct === 'number' && Number.isFinite(cc.hard_limit_pct)
        ? cc.hard_limit_pct
        : DEFAULT_VPN_NODE_HARD_LIMIT_PCT,
    traffic_policy: cc?.traffic_policy ?? 'all',
  }
}

function draftFor(node: VpnAdminNodeView): NodeDraft {
  if (!drafts[node.node_id]) {
    drafts[node.node_id] = makeDraft(node)
  }
  return drafts[node.node_id]
}

watch(
  () => vpnStore.adminNodes,
  (nodes) => {
    for (const node of nodes) {
      drafts[node.node_id] = makeDraft(node)
    }
  },
  { immediate: true },
)

function isCapacityExpanded(nodeId: string): boolean {
  return expandedCapacity[nodeId] === true
}

function toggleCapacityPanel(nodeId: string) {
  expandedCapacity[nodeId] = !expandedCapacity[nodeId]
}

function clearNodeError(nodeId: string) {
  validationErrors[nodeId] = null
}

function roleColor(role: VpnNodeRole): string {
  switch (role) {
    case 'both':
      return 'primary'
    case 'exit':
      return 'success'
    case 'entry':
      return 'info'
    default:
      return 'default'
  }
}

function roleLabel(role: VpnNodeRole): string {
  return t(`mh.vpn.role.${role}`)
}

function effectiveSoftPct(node: VpnAdminNodeView): number {
  const raw = node.carrier_config?.soft_limit_pct
  return typeof raw === 'number' && Number.isFinite(raw) ? raw : DEFAULT_VPN_NODE_SOFT_LIMIT_PCT
}

function effectiveHardPct(node: VpnAdminNodeView): number {
  const raw = node.carrier_config?.hard_limit_pct
  return typeof raw === 'number' && Number.isFinite(raw) ? raw : DEFAULT_VPN_NODE_HARD_LIMIT_PCT
}

function displayPriority(node: VpnAdminNodeView): number {
  const raw = draftFor(node).priority
  if (raw === '' || raw === null || raw === undefined) return DEFAULT_VPN_NODE_PRIORITY
  const n = Number(raw)
  return Number.isFinite(n) ? Math.round(n) : DEFAULT_VPN_NODE_PRIORITY
}

function rawUsagePct(usage: VpnCarrierUsageSummary | null | undefined): number | null {
  if (!usage) return null
  if (typeof usage.used_pct === 'number' && Number.isFinite(usage.used_pct)) {
    return Math.max(0, usage.used_pct)
  }
  if (usage.monthly_quota_bytes && usage.monthly_quota_bytes > 0) {
    return Math.max(0, (usage.used_bytes_billed / usage.monthly_quota_bytes) * 100)
  }
  return null
}

function usageProgressPct(usage: VpnCarrierUsageSummary | null | undefined): number | null {
  const pct = rawUsagePct(usage)
  if (pct === null) return null
  return Math.min(100, Math.max(0, Math.round(pct * 10) / 10))
}

function formatPctNumber(pct: number): string {
  return pct.toFixed(1).replace(/\.0$/, '')
}

function usageStatusColor(usage: VpnCarrierUsageSummary | null | undefined): string {
  if (usage?.hard_exhausted) return 'error'
  if (usage?.soft_throttled) return 'warning'
  return 'success'
}

function usageStatusLabel(node: VpnAdminNodeView): string {
  if (node.carrier_usage?.hard_exhausted) {
    return t('mh.vpn.admin.capacity.statusHardExhausted', { pct: effectiveHardPct(node) })
  }
  if (node.carrier_usage?.soft_throttled) {
    return t('mh.vpn.admin.capacity.statusSoftThrottled', { pct: effectiveSoftPct(node) })
  }
  return t('mh.vpn.admin.capacity.statusNormal')
}

function usageBriefClass(usage: VpnCarrierUsageSummary | null | undefined): string {
  if (usage?.hard_exhausted) return 'text-error font-weight-semibold'
  if (usage?.soft_throttled) return 'text-warning font-weight-semibold'
  return 'text-medium-emphasis'
}

function formatCarrierUsagePrimary(usage: VpnCarrierUsageSummary): string {
  const used = formatTrafficBytes(usage.used_bytes_billed)
  const pct = rawUsagePct(usage)
  if (usage.monthly_quota_bytes && usage.monthly_quota_bytes > 0 && pct !== null) {
    return t('mh.vpn.admin.capacity.usageOf', {
      used,
      quota: formatTrafficBytes(usage.monthly_quota_bytes),
      pct: formatPctNumber(pct),
    })
  }
  return t('mh.vpn.admin.capacity.usageUnlimited', { used })
}

function formatCapacityHeaderSummary(node: VpnAdminNodeView): string {
  if (node.carrier_usage) {
    return formatCarrierUsagePrimary(node.carrier_usage)
  }
  const quotaBytes = node.carrier_config?.monthly_quota_bytes
  if (quotaBytes && quotaBytes > 0) {
    return formatTrafficBytes(quotaBytes)
  }
  return t('mh.vpn.admin.capacity.unlimitedPlaceholder')
}

function formatSignedBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes === 0) return '0 B'
  const sign = bytes > 0 ? '+' : '-'
  return `${sign}${formatTrafficBytes(Math.abs(bytes))}`
}

function isBlank(raw: NumericField | undefined): boolean {
  return raw === null || raw === undefined || String(raw).trim() === ''
}

function parseStrictInt(raw: NumericField | undefined): number | null {
  if (isBlank(raw)) return null
  const n = Number(String(raw).trim())
  if (!Number.isFinite(n) || !Number.isInteger(n)) return null
  return n
}

function validateAndBuildCarrierConfig(
  draft: NodeDraft,
): { ok: true; value: VpnNodeCapacity } | { ok: false; error: string } {
  const priority = parseStrictInt(draft.priority)
  if (priority === null || priority < 0 || priority > 100) {
    return { ok: false, error: t('mh.vpn.admin.capacity.validation.priorityRange') }
  }

  let cpuCores: number | null = null
  if (!isBlank(draft.cpu_cores)) {
    const parsed = parseStrictInt(draft.cpu_cores)
    if (parsed === null || parsed < 1 || parsed > 512) {
      return { ok: false, error: t('mh.vpn.admin.capacity.validation.cpuCoresRange') }
    }
    cpuCores = parsed
  }

  let memoryMb: number | null = null
  if (!isBlank(draft.memory_mb)) {
    const parsed = parseStrictInt(draft.memory_mb)
    if (parsed === null || parsed < 128 || parsed > 4_194_304) {
      return { ok: false, error: t('mh.vpn.admin.capacity.validation.memoryMbRange') }
    }
    memoryMb = parsed
  }

  let maxBandwidthMbps: number | null = null
  if (!isBlank(draft.max_bandwidth_mbps)) {
    const parsed = parseStrictInt(draft.max_bandwidth_mbps)
    if (parsed === null || parsed < 1 || parsed > 100_000) {
      return { ok: false, error: t('mh.vpn.admin.capacity.validation.maxBandwidthRange') }
    }
    maxBandwidthMbps = parsed
  }

  let monthlyQuotaBytes: number | null = null
  if (!isBlank(draft.monthly_quota_gb)) {
    const gb = Number(String(draft.monthly_quota_gb).trim())
    if (!Number.isFinite(gb) || gb < 0) {
      return { ok: false, error: t('mh.vpn.admin.capacity.validation.monthlyQuotaMin') }
    }
    if (gb > 0) {
      const bytes = Math.round(gb * BYTES_PER_GB)
      if (!Number.isSafeInteger(bytes) || bytes < MIN_VPN_NODE_MONTHLY_QUOTA_BYTES) {
        return { ok: false, error: t('mh.vpn.admin.capacity.validation.monthlyQuotaMin') }
      }
      monthlyQuotaBytes = bytes
    }
  }

  const resetDay = parseStrictInt(draft.quota_reset_day)
  if (resetDay === null || resetDay < 1 || resetDay > 28) {
    return { ok: false, error: t('mh.vpn.admin.capacity.validation.resetDayRange') }
  }

  const softPct = parseStrictInt(draft.soft_limit_pct)
  const hardPct = parseStrictInt(draft.hard_limit_pct)
  if (
    softPct === null ||
    hardPct === null ||
    softPct < 1 ||
    softPct > 99 ||
    hardPct <= softPct ||
    hardPct > 100
  ) {
    return { ok: false, error: t('mh.vpn.admin.capacity.validation.softHardRange') }
  }

  return {
    ok: true,
    value: {
      priority,
      cpu_cores: cpuCores,
      memory_mb: memoryMb,
      max_bandwidth_mbps: maxBandwidthMbps,
      billing_mode: draft.billing_mode,
      monthly_quota_bytes: monthlyQuotaBytes,
      quota_reset_day: resetDay,
      soft_limit_pct: softPct,
      hard_limit_pct: hardPct,
      traffic_policy: draft.traffic_policy,
    },
  }
}

function hasCalibrationInput(nodeId: string): boolean {
  return String(calibrateInputGb[nodeId] ?? '').trim().length > 0
}

async function applyCalibration(node: VpnAdminNodeView) {
  const raw = String(calibrateInputGb[node.node_id] ?? '').trim()
  const gb = Number(raw)
  if (!raw || !Number.isFinite(gb) || gb < 0) {
    calibrateErrors[node.node_id] = t('mh.vpn.admin.capacity.validation.calibrateNonNeg')
    return
  }
  const usedBytes = Math.round(gb * BYTES_PER_GB)
  if (!Number.isSafeInteger(usedBytes) || usedBytes < 0) {
    calibrateErrors[node.node_id] = t('mh.vpn.admin.capacity.validation.calibrateNonNeg')
    return
  }
  calibrateErrors[node.node_id] = null
  await vpnStore.calibrateNodeQuota(props.tenantId, node.node_id, {
    used_bytes_billed: usedBytes,
  })
  calibrateInputGb[node.node_id] = ''
}

async function resetCalibration(node: VpnAdminNodeView) {
  calibrateErrors[node.node_id] = null
  await vpnStore.calibrateNodeQuota(props.tenantId, node.node_id, {
    reset: true,
  })
  calibrateInputGb[node.node_id] = ''
}

function onRegionSelected(node: VpnAdminNodeView, raw: unknown) {
  const code = String(raw || '').trim().toUpperCase()
  const draft = draftFor(node)
  draft.vpn_region = code
  const preset = VPN_REGION_PRESETS.find((r) => r.code === code)
  if (preset && !draft.vpn_region_label.trim()) {
    draft.vpn_region_label = preset.label
  }
}

function toggleProtocol(node: VpnAdminNodeView, protoId: string, enabled: boolean) {
  const draft = draftFor(node)
  if (enabled) {
    if (!draft.enabled_protocols.includes(protoId)) {
      draft.enabled_protocols.push(protoId)
    }
    if (!draft.vpn_endpoints.some((e) => e.protocol === protoId)) {
      const def = VPN_PROTOCOLS.find((p) => p.id === protoId)
      draft.vpn_endpoints.push({
        protocol: protoId,
        port: def?.defaultPort ?? 443,
      })
    }
  } else {
    draft.enabled_protocols = draft.enabled_protocols.filter((p) => p !== protoId)
    draft.vpn_endpoints = draft.vpn_endpoints.filter((e) => e.protocol !== protoId)
  }
}

async function saveNode(node: VpnAdminNodeView) {
  const draft = draftFor(node)
  const capResult = validateAndBuildCarrierConfig(draft)
  if (!capResult.ok) {
    validationErrors[node.node_id] = capResult.error
    expandedCapacity[node.node_id] = true
    return
  }
  validationErrors[node.node_id] = null

  const flowPort =
    draft.vpn_flow_port && Number(draft.vpn_flow_port) > 0
      ? Math.min(65535, Math.floor(Number(draft.vpn_flow_port)))
      : null
  const rawMult = Number(draft.vpn_traffic_multiplier)
  const mult = Number.isFinite(rawMult) ? Math.max(0, Math.min(100, rawMult)) : 1.0
  const payload: UpdateAdminVpnNodeRequest = {
    vpn_role: draft.vpn_role,
    vpn_region: draft.vpn_region.trim() || null,
    vpn_region_label: draft.vpn_region_label.trim() || null,
    vpn_public_host: draft.vpn_public_host.trim() || null,
    vpn_flow_port: flowPort,
    vpn_traffic_multiplier: mult,
    enabled_protocols: [...draft.enabled_protocols],
    vpn_endpoints: draft.vpn_endpoints.map((ep) => ({
      protocol: ep.protocol,
      port: Math.max(1, Math.min(65535, Number(ep.port) || 443)),
      ...(ep.public_key ? { public_key: ep.public_key } : {}),
      ...(ep.short_id ? { short_id: ep.short_id } : {}),
      ...(ep.sni ? { sni: ep.sni } : {}),
      ...(ep.obfs ? { obfs: ep.obfs } : {}),
      ...(ep.cipher ? { cipher: ep.cipher } : {}),
    })),
    carrier_config: capResult.value,
  }
  await vpnStore.saveAdminNode(props.tenantId, node.node_id, payload)
}
</script>

<style scoped>
.vpn-capacity-panel {
  border-top: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.1));
  padding-top: 10px;
}

.vpn-capacity-toggle {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px 14px;
  padding: 6px 8px;
  margin: 0 -8px;
  width: calc(100% + 16px);
  border: none;
  border-radius: 8px;
  background: transparent;
  color: inherit;
  cursor: pointer;
  text-align: left;
  transition: background-color 120ms ease;
}

@media (prefers-reduced-motion: reduce) {
  .vpn-capacity-toggle {
    transition: none;
  }
}

.vpn-capacity-toggle:hover {
  background: rgba(var(--v-theme-on-surface), 0.03);
}

.vpn-capacity-toggle:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: 2px;
}

.vpn-capacity-title {
  font-size: 0.84rem;
  font-weight: 600;
  letter-spacing: -0.01em;
}

.vpn-capacity-summary {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  font-size: 0.75rem;
}

.vpn-capacity-pill {
  padding: 1px 7px;
  border-radius: 6px;
  background: rgba(var(--v-theme-on-surface), 0.06);
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  font-weight: 500;
}

.vpn-capacity-quota-brief {
  font-size: 0.76rem;
}

.vpn-capacity-body {
  padding-top: 12px;
}

.vpn-usage-strip {
  padding: 11px 13px;
  border-radius: 10px;
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.1));
  background: rgba(var(--v-theme-on-surface), 0.018);
}

.vpn-usage-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 6px 12px;
}

.vpn-calibrate-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.vpn-calibrate-input {
  max-width: 200px;
  min-width: 155px;
}

.vpn-capacity-subhead {
  font-size: 0.74rem;
  font-weight: 600;
  letter-spacing: 0.01em;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.min-width-0 {
  min-width: 0;
}
</style>
