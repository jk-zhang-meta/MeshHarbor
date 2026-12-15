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
          >
            <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
              <div class="d-flex align-center ga-2">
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
              </div>
              <v-btn
                size="small"
                color="primary"
                variant="tonal"
                prepend-icon="mdi-content-save"
                :loading="vpnStore.savingAdminNodeId === node.node_id"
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
  VPN_PROTOCOLS,
  VPN_REGION_PRESETS,
  formatMultiplierBadge,
  type UpdateAdminVpnNodeRequest,
  type VpnAdminNodeView,
  type VpnIngressEndpointSpec,
  type VpnNodeRole,
} from '@/api/vpn'
import { useVpnStore } from '@/stores/vpn'

interface NodeDraft {
  vpn_role: VpnNodeRole
  vpn_region: string
  vpn_region_label: string
  vpn_public_host: string
  vpn_flow_port: number | null
  vpn_traffic_multiplier: number
  enabled_protocols: string[]
  vpn_endpoints: VpnIngressEndpointSpec[]
}

const props = defineProps<{
  tenantId: string
}>()

const { t } = useI18n()
const vpnStore = useVpnStore()
const drafts = reactive<Record<string, NodeDraft>>({})

const roleItems = computed(() => [
  { value: 'none', title: t('mh.vpn.role.none') },
  { value: 'exit', title: t('mh.vpn.role.exit') },
  { value: 'entry', title: t('mh.vpn.role.entry') },
  { value: 'both', title: t('mh.vpn.role.both') },
])

const regionCodeItems = VPN_REGION_PRESETS.map((r) => r.code)

function makeDraft(node: VpnAdminNodeView): NodeDraft {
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
  }
  await vpnStore.saveAdminNode(props.tenantId, node.node_id, payload)
}
</script>
