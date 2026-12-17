<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div>
    <!-- Policy Editor -->
    <v-card variant="outlined" class="mb-4">
      <v-card-text class="pa-4">
        <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
          <div>
            <div class="text-subtitle-1 font-weight-semibold">
              {{ editingId ? t('mh.vpn.transit.editTitle') : t('mh.vpn.transit.createTitle') }}
            </div>
            <div class="text-caption text-medium-emphasis">
              {{ t('mh.vpn.transit.subtitle') }}
            </div>
          </div>
          <div class="d-flex ga-2">
            <v-btn
              v-if="editingId"
              size="small"
              variant="text"
              @click="resetForm"
            >
              {{ t('common.cancel') }}
            </v-btn>
            <v-btn
              size="small"
              color="primary"
              prepend-icon="mdi-content-save"
              :loading="vpnStore.savingTransit"
              :disabled="formValidationErrors.length > 0"
              @click="savePolicy"
            >
              {{ t('mh.vpn.transit.saveBtn') }}
            </v-btn>
          </div>
        </div>

        <!-- Scope & Mode -->
        <v-row dense>
          <v-col cols="12" sm="6" md="4">
            <v-select
              v-model="form.target_exit_node_id"
              :label="t('mh.vpn.transit.targetExit')"
              :items="exitOptions"
              item-title="title"
              item-value="value"
              density="compact"
              variant="outlined"
              hide-details
            />
          </v-col>
          <v-col cols="12" sm="6" md="4">
            <v-select
              v-model="form.target_user_id"
              :label="t('mh.vpn.transit.targetUser')"
              :items="userOptions"
              item-title="title"
              item-value="value"
              density="compact"
              variant="outlined"
              hide-details
            />
          </v-col>
          <v-col cols="12" sm="6" md="4">
            <v-select
              v-model="form.mode"
              :label="t('mh.vpn.transit.mode')"
              :items="modeOptions"
              item-title="title"
              item-value="value"
              density="compact"
              variant="outlined"
              hide-details
            />
          </v-col>
        </v-row>

        <!-- Primary & Backup Multi-Hop Transit Chains -->
        <div class="mt-4 pt-3 border-t">
          <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-2">
            <div>
              <div class="text-subtitle-2 font-weight-semibold">
                {{ t('mh.vpn.transit.chainsTitle') }}
              </div>
              <div class="text-caption text-medium-emphasis">
                {{ t('mh.vpn.transit.chainsHint') }}
              </div>
            </div>
            <v-btn
              size="small"
              variant="tonal"
              color="primary"
              prepend-icon="mdi-plus"
              :disabled="form.mode === 'direct_only'"
              data-testid="vpn-transit-add-chain-btn"
              @click="addChain"
            >
              {{ t('mh.vpn.transit.addChain') }}
            </v-btn>
          </div>

          <v-alert
            v-if="form.mode === 'direct_only'"
            type="info"
            variant="tonal"
            density="compact"
            class="mb-3"
          >
            {{ t('mh.vpn.transit.chainsDisabledDirect') }}
          </v-alert>

          <template v-else>
            <div
              v-if="!form.transit_chains.length"
              class="pa-3 rounded border border-dashed text-caption text-medium-emphasis mb-3"
            >
              {{ t('mh.vpn.transit.chainsEmpty') }}
            </div>

            <div v-else class="d-flex flex-column ga-3 mb-3">
              <div
                v-for="(chain, cIdx) in form.transit_chains"
                :key="chain._key"
                class="pa-3 rounded border transit-chain-card"
                :data-testid="`vpn-transit-chain-${cIdx}`"
              >
                <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-2">
                  <div class="d-flex align-center flex-wrap ga-2">
                    <v-chip
                      size="x-small"
                      :color="cIdx === 0 ? 'primary' : 'secondary'"
                      variant="tonal"
                    >
                      {{ chainPriorityBadge(cIdx) }}
                    </v-chip>
                    <v-chip
                      size="x-small"
                      :color="chainError(chain, cIdx) ? 'error' : 'default'"
                      variant="outlined"
                      class="text-mono"
                    >
                      {{ t('mh.vpn.transit.hopsLabel', { count: chain.hop_node_ids.length, max: VPN_MAX_TRANSIT_CHAIN_HOPS }) }}
                    </v-chip>
                    <v-chip
                      v-if="!chain.client_regions.length"
                      size="x-small"
                      variant="tonal"
                      class="text-mono"
                    >
                      {{ t('mh.vpn.transit.allRegions') }}
                    </v-chip>
                  </div>
                  <div class="d-flex align-center ga-1">
                    <v-btn
                      size="x-small"
                      variant="text"
                      icon="mdi-arrow-up"
                      :title="t('mh.vpn.transit.moveUp')"
                      :disabled="cIdx === 0"
                      @click="moveChain(cIdx, -1)"
                    />
                    <v-btn
                      size="x-small"
                      variant="text"
                      icon="mdi-arrow-down"
                      :title="t('mh.vpn.transit.moveDown')"
                      :disabled="cIdx === form.transit_chains.length - 1"
                      @click="moveChain(cIdx, 1)"
                    />
                    <v-btn
                      size="x-small"
                      color="error"
                      variant="text"
                      icon="mdi-delete-outline"
                      :title="t('mh.vpn.transit.removeChain')"
                      @click="removeChain(cIdx)"
                    />
                  </div>
                </div>

                <v-row dense class="mb-2">
                  <v-col cols="12" sm="6">
                    <v-text-field
                      v-model="chain.name"
                      :label="t('mh.vpn.transit.chainName')"
                      :placeholder="t('mh.vpn.transit.chainNamePlaceholder')"
                      density="compact"
                      variant="outlined"
                      hide-details
                    />
                  </v-col>
                  <v-col cols="12" sm="6">
                    <v-combobox
                      :model-value="chain.client_regions"
                      :label="t('mh.vpn.transit.clientRegions')"
                      :placeholder="t('mh.vpn.transit.clientRegionsPlaceholder')"
                      :items="clientRegionPresets"
                      multiple
                      chips
                      closable-chips
                      density="compact"
                      variant="outlined"
                      hide-details
                      @update:model-value="(val) => updateChainRegions(cIdx, val)"
                    />
                  </v-col>
                </v-row>

                <!-- Ordered Hop Sequence -->
                <div class="d-flex align-center flex-wrap ga-1 mb-2 transit-hop-flow">
                  <template v-for="(hopId, hIdx) in chain.hop_node_ids" :key="`${hopId}:${hIdx}`">
                    <v-chip
                      size="small"
                      :color="isInvalidHop(chain, hopId, hIdx) ? 'error' : 'primary'"
                      variant="tonal"
                      class="text-mono"
                      :title="nodeTooltip(hopId)"
                    >
                      <span class="mr-1">#{{ hIdx + 1 }}</span>
                      <span>{{ nodeName(hopId) }}</span>
                      <v-icon
                        v-if="hIdx > 0"
                        end
                        size="14"
                        class="cursor-pointer"
                        @click.stop="moveChainHop(cIdx, hIdx, -1)"
                      >
                        mdi-arrow-left
                      </v-icon>
                      <v-icon
                        v-if="hIdx < chain.hop_node_ids.length - 1"
                        end
                        size="14"
                        class="cursor-pointer"
                        @click.stop="moveChainHop(cIdx, hIdx, 1)"
                      >
                        mdi-arrow-right
                      </v-icon>
                      <v-icon
                        end
                        size="14"
                        class="cursor-pointer"
                        @click.stop="removeChainHop(cIdx, hIdx)"
                      >
                        mdi-close
                      </v-icon>
                    </v-chip>
                    <v-icon size="14" class="text-medium-emphasis">mdi-arrow-right</v-icon>
                  </template>
                  <v-chip
                    size="small"
                    variant="outlined"
                    prepend-icon="mdi-exit-to-app"
                    class="text-mono"
                    :title="form.target_exit_node_id ? nodeTooltip(form.target_exit_node_id) : undefined"
                  >
                    {{ targetExitDisplayLabel }}
                  </v-chip>
                </div>

                <!-- Add Hop Selector -->
                <v-select
                  :model-value="chain.pending_hop_id"
                  :items="availableHopOptionsFor(chain)"
                  item-title="title"
                  item-value="value"
                  :label="addHopPlaceholder(chain)"
                  :disabled="chain.hop_node_ids.length >= VPN_MAX_TRANSIT_CHAIN_HOPS || availableHopOptionsFor(chain).length === 0"
                  density="compact"
                  variant="outlined"
                  hide-details
                  @update:model-value="(val) => appendChainHop(cIdx, val)"
                />

                <div
                  v-if="chainError(chain, cIdx)"
                  class="text-caption text-error mt-1"
                >
                  {{ chainError(chain, cIdx) }}
                </div>
              </div>
            </div>

            <!-- Strict Fail-Closed / Auto Fallback Switch -->
            <div class="pa-3 rounded border mb-3 transit-fallback-box">
              <v-switch
                :model-value="form.fallback_to_auto"
                :label="t('mh.vpn.transit.fallbackToAuto')"
                :color="form.transit_chains.length > 0 && form.fallback_to_auto ? 'warning' : 'primary'"
                density="compact"
                hide-details
                data-testid="vpn-transit-fallback-switch"
                @update:model-value="onFallbackToggle"
              />
              <div
                class="text-caption mt-1"
                :class="form.transit_chains.length > 0 && form.fallback_to_auto ? 'text-warning' : 'text-medium-emphasis'"
              >
                {{ fallbackHintText }}
              </div>
            </div>
          </template>

          <v-alert
            v-if="formValidationErrors.length"
            type="warning"
            variant="tonal"
            density="compact"
            class="mb-3"
          >
            <div v-for="(err, idx) in formValidationErrors" :key="idx">
              {{ err }}
            </div>
          </v-alert>
        </div>

        <!-- Legacy Pinned Entries, Protocol Priority & UDP Guard -->
        <v-row dense class="pt-3 border-t">
          <v-col cols="12" md="6">
            <v-select
              v-model="form.pinned_entry_node_ids"
              :label="t('mh.vpn.transit.pinnedEntries')"
              :hint="t('mh.vpn.transit.legacyPinnedHint')"
              persistent-hint
              :items="entryOptions"
              item-title="title"
              item-value="value"
              multiple
              chips
              closable-chips
              density="compact"
              variant="outlined"
              :disabled="form.mode === 'direct_only'"
            />
          </v-col>

          <v-col cols="12" md="6">
            <v-select
              v-model="form.protocol_order"
              :label="t('mh.vpn.transit.protocolOrder')"
              :items="protocolOptions"
              item-title="title"
              item-value="value"
              multiple
              chips
              closable-chips
              density="compact"
              variant="outlined"
              hide-details
            />
          </v-col>

          <v-col cols="12" class="d-flex align-center justify-space-between flex-wrap ga-2 mt-1">
            <v-switch
              v-model="form.forbid_direct_udp"
              :label="t('mh.vpn.transit.forbidDirectUdp')"
              color="warning"
              density="compact"
              hide-details
            />
            <div v-if="form.pinned_entry_node_ids.length > 1" class="d-flex align-center flex-wrap ga-1">
              <span class="text-caption text-medium-emphasis mr-1">{{ t('mh.vpn.transit.entryOrderHint') }}</span>
              <v-chip
                v-for="(eid, idx) in form.pinned_entry_node_ids"
                :key="eid"
                size="x-small"
                variant="outlined"
                :title="nodeTooltip(eid)"
              >
                #{{ idx + 1 }} {{ nodeName(eid) }}
                <v-icon
                  v-if="idx > 0"
                  end
                  size="14"
                  @click.stop="moveEntry(idx, -1)"
                >
                  mdi-arrow-left
                </v-icon>
                <v-icon
                  v-if="idx < form.pinned_entry_node_ids.length - 1"
                  end
                  size="14"
                  @click.stop="moveEntry(idx, 1)"
                >
                  mdi-arrow-right
                </v-icon>
              </v-chip>
            </div>
          </v-col>
        </v-row>
      </v-card-text>
    </v-card>

    <!-- Existing Transit Policies Table -->
    <v-card variant="outlined">
      <v-card-text class="pa-4">
        <div class="d-flex align-center justify-space-between mb-3">
          <div class="text-subtitle-1 font-weight-semibold">
            {{ t('mh.vpn.transit.listTitle') }}
          </div>
          <v-chip size="x-small" variant="tonal">
            {{ vpnStore.transitPolicies.length }}
          </v-chip>
        </div>

        <v-alert
          v-if="!vpnStore.transitPolicies.length"
          type="info"
          variant="tonal"
          density="compact"
        >
          {{ t('mh.vpn.transit.empty') }}
        </v-alert>

        <div v-else class="d-flex flex-column ga-2">
          <div
            v-for="p in vpnStore.transitPolicies"
            :key="p.id"
            class="d-flex align-start justify-space-between flex-wrap ga-3 pa-3 rounded border"
          >
            <div class="flex-grow-1">
              <div class="d-flex align-center flex-wrap ga-2 mb-1">
                <v-chip size="x-small" :color="modeColor(p.mode)" variant="tonal">
                  {{ t(`mh.vpn.transit.modes.${p.mode}`) }}
                </v-chip>
                <span
                  class="font-weight-medium text-body-2"
                  :title="p.target_exit_node_id ? nodeTooltip(p.target_exit_node_id) : undefined"
                >
                  {{ p.target_exit_node_id ? nodeName(p.target_exit_node_id) : t('mh.vpn.transit.anyExit') }}
                </span>
                <span class="text-caption text-medium-emphasis">·</span>
                <span class="text-body-2">
                  {{ p.target_user_id ? userName(p.target_user_id) : t('mh.vpn.transit.allUsers') }}
                </span>
                <v-chip v-if="p.forbid_direct_udp" size="x-small" color="warning" variant="outlined">
                  {{ t('mh.vpn.transit.noDirectUdpChip') }}
                </v-chip>
                <v-chip
                  v-if="sortedPolicyChains(p).length"
                  size="x-small"
                  :color="p.fallback_to_auto === true ? 'warning' : 'info'"
                  variant="outlined"
                >
                  {{ p.fallback_to_auto === true ? t('mh.vpn.transit.autoFallbackChip') : t('mh.vpn.transit.strictFailClosedChip') }}
                </v-chip>
              </div>

              <!-- Saved Multi-Hop Chains -->
              <div v-if="sortedPolicyChains(p).length" class="d-flex flex-column ga-1 mt-2 mb-1">
                <div
                  v-for="(chain, cIdx) in sortedPolicyChains(p)"
                  :key="`${p.id}:chain:${cIdx}:${chain.name}`"
                  class="d-flex align-center flex-wrap ga-2 text-body-2"
                >
                  <v-chip
                    size="x-small"
                    :color="cIdx === 0 ? 'primary' : 'secondary'"
                    variant="tonal"
                  >
                    {{ chainPriorityBadge(cIdx) }}
                  </v-chip>
                  <span class="font-weight-medium">{{ chain.name }}</span>
                  <template v-if="chain.client_regions?.length">
                    <v-chip
                      v-for="reg in chain.client_regions"
                      :key="reg"
                      size="x-small"
                      variant="outlined"
                      class="text-mono"
                    >
                      {{ reg }}
                    </v-chip>
                  </template>
                  <v-chip
                    v-else
                    size="x-small"
                    variant="tonal"
                    class="text-mono"
                  >
                    {{ t('mh.vpn.transit.allRegions') }}
                  </v-chip>
                  <span class="text-caption text-medium-emphasis text-mono">
                    {{ formatSavedChainPath(chain, p) }}
                  </span>
                </div>
              </div>

              <!-- Legacy Pinned Entries & Protocol Priority -->
              <div
                v-if="p.pinned_entry_node_ids.length || p.protocol_order.length"
                class="text-caption text-medium-emphasis text-mono mt-1"
              >
                <span v-if="p.pinned_entry_node_ids.length">
                  {{ t('mh.vpn.transit.pinnedEntries') }}:
                  {{ p.pinned_entry_node_ids.map(nodeName).join(' > ') }}
                </span>
                <span v-if="p.protocol_order.length" :class="p.pinned_entry_node_ids.length ? 'ml-3' : ''">
                  {{ t('mh.vpn.transit.protocolOrder') }}: {{ p.protocol_order.join(' > ') }}
                </span>
              </div>
            </div>
            <div class="d-flex align-center ga-1">
              <v-btn size="x-small" variant="tonal" @click="editPolicy(p)">
                {{ t('common.edit') }}
              </v-btn>
              <v-btn
                size="x-small"
                color="error"
                variant="text"
                icon="mdi-delete-outline"
                :loading="vpnStore.savingTransit"
                @click="deletePolicy(p)"
              />
            </div>
          </div>
        </div>
      </v-card-text>
    </v-card>
  </div>
</template>

<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  VPN_CLIENT_REGION_PRESETS,
  VPN_MAX_TRANSIT_CHAIN_HOPS,
  VPN_PROTOCOLS,
  normalizeClientRegions,
  sortTransitChains,
  type UpsertTransitPolicyRequest,
  type VpnAdminNodeView,
  type VpnAdminTransitPolicyView,
  type VpnTransitChainWire,
  type VpnTransitMode,
} from '@/api/vpn'
import { useVpnStore } from '@/stores/vpn'

interface EditableTransitChain {
  _key: number
  name: string
  hop_node_ids: string[]
  client_regions: string[]
  pending_hop_id: string | null
}

const props = defineProps<{
  tenantId: string
}>()

const { t } = useI18n()
const vpnStore = useVpnStore()

let nextChainKey = 1
const editingId = ref<string | null>(null)
const fallbackTouched = ref(false)

const form = reactive<{
  target_exit_node_id: string
  target_user_id: string
  mode: VpnTransitMode
  pinned_entry_node_ids: string[]
  transit_chains: EditableTransitChain[]
  fallback_to_auto: boolean
  protocol_order: string[]
  forbid_direct_udp: boolean
}>({
  target_exit_node_id: '',
  target_user_id: '',
  mode: 'auto',
  pinned_entry_node_ids: [],
  transit_chains: [],
  fallback_to_auto: true,
  protocol_order: [],
  forbid_direct_udp: false,
})

const clientRegionPresets = [...VPN_CLIENT_REGION_PRESETS]

function adminNodeLabel(node: VpnAdminNodeView): string {
  const display = (node.display_name ?? '').trim()
  return display || node.name
}

function adminNodeOptionTitle(node: VpnAdminNodeView, primaryMeta: string): string {
  const label = adminNodeLabel(node)
  const meta = label !== node.name ? `${node.name} · ${primaryMeta}` : primaryMeta
  return `${label} (${meta})`
}

const exitOptions = computed(() => [
  { value: '', title: t('mh.vpn.transit.anyExit') },
  ...vpnStore.adminNodes
    .filter((n) => n.vpn_role === 'exit' || n.vpn_role === 'both')
    .map((n) => ({
      value: n.node_id,
      title: adminNodeOptionTitle(n, n.vpn_region_label || n.vpn_region || n.overlay_ip),
    })),
])

const entryOptions = computed(() =>
  vpnStore.adminNodes
    .filter((n) => n.vpn_role === 'entry' || n.vpn_role === 'both')
    .map((n) => ({
      value: n.node_id,
      title: adminNodeOptionTitle(n, n.overlay_ip),
    })),
)

const userOptions = computed(() => [
  { value: '', title: t('mh.vpn.transit.allUsers') },
  ...vpnStore.adminGrants.map((m) => ({
    value: m.user_id,
    title: m.display_name ? `${m.display_name} (${m.email || m.username})` : m.email || m.username,
  })),
])

const modeOptions = computed(() => [
  { value: 'auto', title: t('mh.vpn.transit.modes.auto') },
  { value: 'pin_chain', title: t('mh.vpn.transit.modes.pin_chain') },
  { value: 'direct_only', title: t('mh.vpn.transit.modes.direct_only') },
])

const protocolOptions = VPN_PROTOCOLS.map((p) => ({ value: p.id, title: p.label }))

const targetExitDisplayLabel = computed(() =>
  form.target_exit_node_id ? nodeName(form.target_exit_node_id) : t('mh.vpn.transit.exitAnyShort'),
)

const fallbackHintText = computed(() => {
  if (!form.transit_chains.length) return t('mh.vpn.transit.fallbackIdleHint')
  return form.fallback_to_auto
    ? t('mh.vpn.transit.fallbackOnHint')
    : t('mh.vpn.transit.fallbackOffHint')
})

function nodeName(nodeId: string): string {
  const n = vpnStore.adminNodes.find((x) => x.node_id === nodeId)
  return n ? adminNodeLabel(n) : nodeId
}

function nodeTooltip(nodeId: string): string | undefined {
  const n = vpnStore.adminNodes.find((x) => x.node_id === nodeId)
  if (!n) return undefined
  const label = adminNodeLabel(n)
  return label !== n.name ? `${label} (${n.name})` : n.name
}

function userName(userId: string): string {
  const m = vpnStore.adminGrants.find((x) => x.user_id === userId)
  if (!m) return userId
  return m.display_name || m.username || m.email || userId
}

function modeColor(mode: VpnTransitMode): string {
  if (mode === 'pin_chain') return 'primary'
  if (mode === 'direct_only') return 'warning'
  return 'success'
}

function chainPriorityBadge(idx: number): string {
  return idx === 0
    ? t('mh.vpn.transit.primaryBadge', { index: 1 })
    : t('mh.vpn.transit.backupBadge', { index: idx + 1 })
}

function availableHopOptionsFor(chain: EditableTransitChain) {
  const used = new Set(chain.hop_node_ids)
  return vpnStore.adminNodes
    .filter((n) => {
      if (n.vpn_role !== 'entry' && n.vpn_role !== 'both') return false
      if (form.target_exit_node_id && n.node_id === form.target_exit_node_id) return false
      if (used.has(n.node_id)) return false
      return true
    })
    .map((n) => ({
      value: n.node_id,
      title: adminNodeOptionTitle(n, n.vpn_region || n.overlay_ip),
    }))
}

function addHopPlaceholder(chain: EditableTransitChain): string {
  if (chain.hop_node_ids.length >= VPN_MAX_TRANSIT_CHAIN_HOPS) {
    return t('mh.vpn.transit.maxHopsReached')
  }
  if (!availableHopOptionsFor(chain).length) {
    return t('mh.vpn.transit.noAvailableHops')
  }
  return t('mh.vpn.transit.addHopPlaceholder', { index: chain.hop_node_ids.length + 1 })
}

function isInvalidHop(chain: EditableTransitChain, hopId: string, idx: number): boolean {
  if (form.target_exit_node_id && hopId === form.target_exit_node_id) return true
  return chain.hop_node_ids.indexOf(hopId) !== idx
}

function chainError(chain: EditableTransitChain, idx: number): string | null {
  const label = chain.name.trim() || t('mh.vpn.transit.defaultChainName', { index: idx + 1 })
  if (chain.hop_node_ids.length === 0) {
    return t('mh.vpn.transit.validation.emptyHops', { index: idx + 1, name: label })
  }
  if (chain.hop_node_ids.length > VPN_MAX_TRANSIT_CHAIN_HOPS) {
    return t('mh.vpn.transit.validation.tooManyHops', { index: idx + 1, name: label })
  }
  if (new Set(chain.hop_node_ids).size !== chain.hop_node_ids.length) {
    return t('mh.vpn.transit.validation.duplicateHop', { index: idx + 1, name: label })
  }
  if (form.target_exit_node_id && chain.hop_node_ids.includes(form.target_exit_node_id)) {
    return t('mh.vpn.transit.validation.exitAsHop', { index: idx + 1, name: label })
  }
  return null
}

const formValidationErrors = computed<string[]>(() => {
  if (form.mode === 'direct_only') return []
  const errs: string[] = []
  form.transit_chains.forEach((chain, idx) => {
    const err = chainError(chain, idx)
    if (err) errs.push(err)
  })
  return errs
})

function addChain() {
  const wasEmpty = form.transit_chains.length === 0
  form.transit_chains.push({
    _key: nextChainKey++,
    name: '',
    hop_node_ids: [],
    client_regions: [],
    pending_hop_id: null,
  })
  if (wasEmpty && !fallbackTouched.value) {
    form.fallback_to_auto = false
  }
}

function removeChain(idx: number) {
  if (idx < 0 || idx >= form.transit_chains.length) return
  form.transit_chains.splice(idx, 1)
  if (form.transit_chains.length === 0 && !fallbackTouched.value) {
    form.fallback_to_auto = true
  }
}

function moveChain(idx: number, delta: number) {
  const next = idx + delta
  if (next < 0 || next >= form.transit_chains.length) return
  const [item] = form.transit_chains.splice(idx, 1)
  form.transit_chains.splice(next, 0, item)
}

function appendChainHop(cIdx: number, hopId: string | null) {
  const chain = form.transit_chains[cIdx]
  if (!chain) return
  chain.pending_hop_id = null
  if (!hopId) return
  if (chain.hop_node_ids.length >= VPN_MAX_TRANSIT_CHAIN_HOPS) return
  if (form.target_exit_node_id && hopId === form.target_exit_node_id) return
  if (chain.hop_node_ids.includes(hopId)) return
  chain.hop_node_ids.push(hopId)
}

function moveChainHop(cIdx: number, hIdx: number, delta: number) {
  const chain = form.transit_chains[cIdx]
  if (!chain) return
  const next = hIdx + delta
  if (next < 0 || next >= chain.hop_node_ids.length) return
  const arr = [...chain.hop_node_ids]
  const [item] = arr.splice(hIdx, 1)
  arr.splice(next, 0, item)
  chain.hop_node_ids = arr
}

function removeChainHop(cIdx: number, hIdx: number) {
  const chain = form.transit_chains[cIdx]
  if (!chain || hIdx < 0 || hIdx >= chain.hop_node_ids.length) return
  chain.hop_node_ids.splice(hIdx, 1)
}

function updateChainRegions(cIdx: number, raw: unknown) {
  const chain = form.transit_chains[cIdx]
  if (!chain) return
  const list = Array.isArray(raw) ? raw.map((v) => String(v ?? '')) : []
  chain.client_regions = normalizeClientRegions(list)
}

function onFallbackToggle(val: boolean | null) {
  fallbackTouched.value = true
  form.fallback_to_auto = Boolean(val)
}

function sortedPolicyChains(p: VpnAdminTransitPolicyView): VpnTransitChainWire[] {
  return sortTransitChains(p.transit_chains)
}

function formatSavedChainPath(chain: VpnTransitChainWire, p: VpnAdminTransitPolicyView): string {
  const hops = chain.hop_node_ids.map(nodeName)
  const exitLabel = p.target_exit_node_id
    ? nodeName(p.target_exit_node_id)
    : t('mh.vpn.transit.exitSuffix')
  return [...hops, exitLabel].join(' → ')
}

function moveEntry(idx: number, delta: number) {
  const next = idx + delta
  if (next < 0 || next >= form.pinned_entry_node_ids.length) return
  const arr = [...form.pinned_entry_node_ids]
  const [item] = arr.splice(idx, 1)
  arr.splice(next, 0, item)
  form.pinned_entry_node_ids = arr
}

function editPolicy(p: VpnAdminTransitPolicyView) {
  editingId.value = p.id
  form.target_exit_node_id = p.target_exit_node_id || ''
  form.target_user_id = p.target_user_id || ''
  form.mode = p.mode
  form.pinned_entry_node_ids = [...p.pinned_entry_node_ids]
  const sorted = sortTransitChains(p.transit_chains)
  form.transit_chains = sorted.map((chain) => ({
    _key: nextChainKey++,
    name: chain.name || '',
    hop_node_ids: [...chain.hop_node_ids],
    client_regions: normalizeClientRegions(chain.client_regions),
    pending_hop_id: null,
  }))
  form.fallback_to_auto =
    typeof p.fallback_to_auto === 'boolean' ? p.fallback_to_auto : sorted.length === 0
  fallbackTouched.value = typeof p.fallback_to_auto === 'boolean'
  form.protocol_order = [...p.protocol_order]
  form.forbid_direct_udp = p.forbid_direct_udp
}

function resetForm() {
  editingId.value = null
  fallbackTouched.value = false
  form.target_exit_node_id = ''
  form.target_user_id = ''
  form.mode = 'auto'
  form.pinned_entry_node_ids = []
  form.transit_chains = []
  form.fallback_to_auto = true
  form.protocol_order = []
  form.forbid_direct_udp = false
}

async function savePolicy() {
  if (formValidationErrors.value.length > 0) return
  const serializedChains: VpnTransitChainWire[] =
    form.mode === 'direct_only'
      ? []
      : form.transit_chains.map((chain, idx) => {
          const regions = normalizeClientRegions(chain.client_regions)
          const item: VpnTransitChainWire = {
            name: chain.name.trim() || t('mh.vpn.transit.defaultChainName', { index: idx + 1 }),
            hop_node_ids: [...chain.hop_node_ids],
            priority: idx + 1,
          }
          if (regions.length > 0) {
            item.client_regions = regions
          }
          return item
        })

  const payload: UpsertTransitPolicyRequest = {
    id: editingId.value || null,
    target_exit_node_id: form.target_exit_node_id || null,
    target_user_id: form.target_user_id || null,
    mode: form.mode,
    pinned_entry_node_ids: form.mode === 'direct_only' ? [] : [...form.pinned_entry_node_ids],
    transit_chains: serializedChains,
    fallback_to_auto:
      form.mode === 'direct_only' ? true : form.fallback_to_auto,
    protocol_order: [...form.protocol_order],
    forbid_direct_udp: form.forbid_direct_udp,
    delete: false,
  }
  await vpnStore.upsertTransitPolicy(props.tenantId, payload)
  resetForm()
}

async function deletePolicy(p: VpnAdminTransitPolicyView) {
  await vpnStore.upsertTransitPolicy(props.tenantId, {
    id: p.id,
    target_exit_node_id: p.target_exit_node_id || null,
    target_user_id: p.target_user_id || null,
    mode: p.mode,
    pinned_entry_node_ids: [],
    protocol_order: [],
    forbid_direct_udp: false,
    delete: true,
  })
  if (editingId.value === p.id) resetForm()
}
</script>

<style scoped>
.transit-chain-card {
  background: rgba(var(--v-theme-surface-variant), 0.08);
}

.transit-fallback-box {
  background: rgba(var(--v-theme-surface-variant), 0.06);
}

.transit-hop-flow {
  min-height: 32px;
}

.border-dashed {
  border-style: dashed !important;
}
</style>
