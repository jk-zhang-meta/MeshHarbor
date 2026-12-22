<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-dialog v-model="open" max-width="680" scrollable :fullscreen="fullscreen">
    <v-card>
      <v-card-title class="d-flex align-center">
        <v-icon icon="mdi-swap-horizontal-circle-outline" color="primary" class="mr-2" />
        <span class="text-truncate" style="min-width: 0">
          {{ t('mh.peerRelay.dialogTitle', { name: deviceLabel(agent) }) }}
        </span>
      </v-card-title>

      <v-card-text>
        <v-alert
          type="info"
          variant="tonal"
          density="compact"
          class="mb-4"
          icon="mdi-lightning-bolt-outline"
          data-testid="peer-relay-auto-activate-info"
        >
          {{ t('mh.peerRelay.autoActivateInfo') }}
        </v-alert>

        <v-switch
          v-model="serve"
          color="primary"
          density="compact"
          hide-details
          :label="t('mh.peerRelay.serveSwitch')"
          data-testid="peer-relay-serve-switch"
        />

        <v-expand-transition>
          <div v-if="serve" class="mt-4">
            <div class="text-subtitle-2 mb-1">{{ t('mh.peerRelay.staticTitle') }}</div>
            <div class="text-caption text-medium-emphasis mb-2">
              {{ t('mh.peerRelay.staticHint') }}
            </div>
            <div v-if="staticEndpoints.length" class="d-flex flex-wrap ga-2 mb-2">
              <v-chip
                v-for="ep in staticEndpoints"
                :key="ep"
                closable
                size="small"
                variant="tonal"
                color="primary"
                class="text-mono"
                @click:close="removeStaticEndpoint(ep)"
              >
                {{ ep }}
              </v-chip>
            </div>
            <v-text-field
              v-model="staticInput"
              :label="t('mh.peerRelay.staticAdd')"
              :placeholder="t('mh.peerRelay.staticPlaceholder')"
              density="compact"
              variant="outlined"
              :error-messages="staticError ? [staticError] : []"
              append-inner-icon="mdi-plus"
              @click:append-inner="addStaticEndpoint"
              @keyup.enter="addStaticEndpoint"
            />

            <v-divider class="my-4" />

            <div class="text-subtitle-2 mb-1">{{ t('mh.peerRelay.backboneTitle') }}</div>
            <div class="text-caption text-medium-emphasis mb-3">
              {{ t('mh.peerRelay.backboneHint') }}
            </div>

            <div v-if="backboneEdges.length" class="d-flex flex-column ga-2 mb-3">
              <v-sheet
                v-for="edge in backboneEdges"
                :key="edge.relay_agent_id"
                border
                rounded
                class="d-flex align-center flex-wrap ga-2 px-3 py-2"
              >
                <span class="font-weight-medium text-body-2">{{ relayName(edge.relay_agent_id) }}</span>
                <span class="text-mono text-caption text-medium-emphasis">{{ edge.endpoint }}</span>
                <v-chip
                  v-if="edge.cross_border"
                  size="x-small"
                  color="warning"
                  variant="tonal"
                >
                  {{ t('mh.peerRelay.crossBorderTag') }}
                </v-chip>
                <v-spacer />
                <v-btn
                  icon="mdi-close"
                  size="x-small"
                  variant="text"
                  @click="removeBackboneEdge(edge.relay_agent_id)"
                />
              </v-sheet>
            </div>

            <div v-if="otherRelayOptions.length === 0" class="text-caption text-medium-emphasis">
              {{ t('mh.peerRelay.backboneNoOtherRelays') }}
            </div>
            <div v-else-if="backboneEdges.length < MAX_PEER_RELAY_BACKBONE_EDGES" class="d-flex flex-wrap align-center ga-2">
              <v-select
                v-model="edgeTargetId"
                :items="otherRelayOptions"
                :label="t('mh.peerRelay.backboneTarget')"
                density="compact"
                variant="outlined"
                hide-details
                data-testid="backbone-target-select"
                style="min-width: 190px; flex: 1 1 190px"
              />
              <v-text-field
                v-model="edgeEndpoint"
                :label="t('mh.peerRelay.backboneEndpoint')"
                placeholder="10.20.0.2:3478"
                density="compact"
                variant="outlined"
                hide-details
                data-testid="backbone-endpoint-input"
                style="min-width: 180px; flex: 1 1 180px"
                @keyup.enter="addBackboneEdge"
              />
              <v-checkbox
                v-model="edgeCrossBorder"
                :label="t('mh.peerRelay.backboneCrossBorder')"
                density="compact"
                hide-details
                data-testid="backbone-cross-border-checkbox"
              />
              <v-btn size="small" variant="tonal" color="primary" prepend-icon="mdi-plus" @click="addBackboneEdge">
                {{ t('mh.peerRelay.backboneAdd') }}
              </v-btn>
            </div>
            <div v-if="backboneError" class="text-caption text-error mt-1">
              {{ backboneError }}
            </div>

            <v-divider class="my-4" />

            <div class="text-subtitle-2 mb-1">
              {{
                label(
                  'mh.peerRelay.sameZoneAllowlistTitle',
                  'Same-zone relay allowlist (optional)',
                  '同区域中继白名单（可选）',
                )
              }}
            </div>
            <div class="text-caption text-medium-emphasis mb-2">
              {{
                label(
                  'mh.peerRelay.sameZoneAllowlistHint',
                  'By default, this relay may peer with all relays in the same zone. Restrict to allow same-zone peering only with selected relays (cross-zone peering is unaffected).',
                  '默认不限制，允许与同区域内所有中继互联。开启限制后，同区域仅允许与所选中继互联（跨区域中继互联不受影响）。',
                )
              }}
            </div>
            <v-switch
              v-model="restrictSameZone"
              color="primary"
              density="compact"
              hide-details
              :label="
                restrictSameZone
                  ? label(
                      'mh.peerRelay.sameZoneRestricted',
                      'Restricted to selected same-zone relays',
                      '仅允许以下同区域中继互联',
                    )
                  : label(
                      'mh.peerRelay.sameZoneUnrestricted',
                      'Unrestricted (default)',
                      '不限制（默认）',
                    )
              "
              data-testid="same-zone-allowlist-switch"
            />
            <div v-if="restrictSameZone" class="mt-2">
              <div
                v-if="sameZoneRelayOptions.length === 0"
                class="text-caption text-medium-emphasis"
              >
                {{
                  label(
                    'mh.peerRelay.sameZoneNoRelays',
                    'No other relays in the same zone.',
                    '当前区域暂无其他中继节点。',
                  )
                }}
              </div>
              <div v-else class="d-flex flex-column">
                <v-checkbox
                  v-for="opt in sameZoneRelayOptions"
                  :key="opt.value"
                  v-model="allowedSameZoneRelayIds"
                  :value="opt.value"
                  :label="opt.title"
                  density="compact"
                  hide-details
                  :data-testid="`same-zone-relay-option-${opt.value}`"
                />
              </div>
              <div
                v-if="allowedSameZoneRelayIds.length === 0"
                class="text-caption text-warning mt-1"
                data-testid="same-zone-deny-all-hint"
              >
                {{
                  label(
                    'mh.peerRelay.sameZoneDenyAll',
                    'No same-zone relays selected — all same-zone relay peering will be denied.',
                    '未勾选任何同区域中继：将拒绝所有同区域中继互联（跨区域不受影响）。',
                  )
                }}
              </div>
            </div>
          </div>
        </v-expand-transition>

        <v-alert v-if="error" type="error" variant="tonal" density="compact" class="mt-4">
          {{ error }}
        </v-alert>
      </v-card-text>

      <v-card-actions>
        <v-spacer />
        <v-btn variant="text" @click="close">{{ t('common.cancel') }}</v-btn>
        <v-btn
          color="primary"
          variant="flat"
          :loading="saving"
          data-testid="peer-relay-save"
          @click="save"
        >
          {{ t('common.save') }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useResponsiveDialog } from '@/composables/useResponsiveDialog'
import { useSnackbar } from '@/composables/useSnackbar'
import { deviceLabel } from '@/composables/useHideDeviceName'
import { useAgentStore, type Agent } from '@/stores/agents'
import { useNetworkZonesStore } from '@/stores/networkZones'
import { useTenantStore } from '@/stores/tenant'
import { canManageRelays } from '@/utils/permissions'
import {
  MAX_PEER_RELAY_BACKBONE_EDGES,
  usePeerRelaysStore,
  type PeerRelayBackboneEdge,
  type PeerRelayPolicy,
} from '@/stores/peerRelays'

const props = defineProps<{
  modelValue: boolean
  tenantId: string
  agent: Agent
}>()

const emit = defineEmits<{
  (e: 'update:modelValue', v: boolean): void
  (e: 'saved'): void
}>()

const { t, te, locale } = useI18n()
const isZh = computed(() => String(locale.value || '').toLowerCase().startsWith('zh'))
function label(key: string, en: string, zh: string): string {
  return te(key) ? t(key) : isZh.value ? zh : en
}
const { fullscreen } = useResponsiveDialog()
const { showSuccess } = useSnackbar()
const peerRelayStore = usePeerRelaysStore()
const agentStore = useAgentStore()
const zonesStore = useNetworkZonesStore()
const tenantStore = useTenantStore()
const isAdmin = computed(() =>
  canManageRelays(tenantStore.myPermissions, tenantStore.isOwner),
)

const open = computed({
  get: () => props.modelValue,
  set: (v) => emit('update:modelValue', v),
})

const serve = ref(false)
const staticEndpoints = ref<string[]>([])
const backboneEdges = ref<PeerRelayBackboneEdge[]>([])
const restrictSameZone = ref(false)
const allowedSameZoneRelayIds = ref<string[]>([])
const hadInitialAllowlist = ref(false)
const staticInput = ref('')
const staticError = ref('')
const edgeTargetId = ref('')
const edgeEndpoint = ref('')
const edgeCrossBorder = ref(false)
const backboneError = ref('')
const saving = ref(false)
const error = ref('')

function isValidSocketLiteral(raw: string): boolean {
  const s = raw.trim()
  const v4 = /^(\d{1,3}\.){3}\d{1,3}:(\d{1,5})$/.exec(s)
  if (v4) {
    const [host, portStr] = s.split(':')
    const port = Number(portStr)
    if (port < 1 || port > 65535) return false
    return host!.split('.').every((o) => Number(o) >= 0 && Number(o) <= 255)
  }
  const v6 = /^\[([0-9a-fA-F:]+)\]:(\d{1,5})$/.exec(s)
  if (v6) {
    const port = Number(v6[2])
    return port >= 1 && port <= 65535
  }
  return false
}

const otherRelayOptions = computed(() => {
  const used = new Set(backboneEdges.value.map((e) => e.relay_agent_id))
  return peerRelayStore.relays
    .filter((r) => r.id !== props.agent.id && !used.has(r.id))
    .map((r) => {
      const full = agentStore.agents.find((a) => a.id === r.id)
      return {
        title: full ? deviceLabel(full) : r.name,
        value: r.id,
      }
    })
})

const sameZoneRelayOptions = computed(() => {
  const ownZone = effectiveZoneIdFor(props.agent.id)
  const selected = new Set(allowedSameZoneRelayIds.value)
  const items: Array<{ title: string; value: string }> = []
  const seen = new Set<string>()
  for (const r of peerRelayStore.relays) {
    if (r.id === props.agent.id) continue
    const peerZone = effectiveZoneIdFor(r.id)
    const inSameZone = ownZone ? peerZone === ownZone : true
    if (!inSameZone && !selected.has(r.id)) continue
    seen.add(r.id)
    const full = agentStore.agents.find((a) => a.id === r.id)
    items.push({
      title: full ? deviceLabel(full) : r.name,
      value: r.id,
    })
  }
  for (const id of allowedSameZoneRelayIds.value) {
    if (id === props.agent.id || seen.has(id)) continue
    items.push({ title: relayName(id), value: id })
  }
  return items
})

function relayName(agentId: string): string {
  const full = agentStore.agents.find((a) => a.id === agentId)
  if (full) return deviceLabel(full)
  return peerRelayStore.relays.find((r) => r.id === agentId)?.name ?? agentId.slice(0, 8)
}

watch(
  [() => props.modelValue, () => props.agent.id],
  ([v]) => {
    if (!v) return
    error.value = ''
    staticError.value = ''
    backboneError.value = ''
    staticInput.value = ''
    edgeTargetId.value = ''
    edgeEndpoint.value = ''
    edgeCrossBorder.value = false

    const existing = peerRelayStore.relayForAgent(props.agent.id)
    const fallback = props.agent.peer_relay_policy as PeerRelayPolicy | undefined
    serve.value = existing ? true : fallback?.serve === true
    staticEndpoints.value = [...(existing?.static_endpoints ?? fallback?.static_endpoints ?? [])]
    backboneEdges.value = (
      existing?.approved_backbone_edges ??
      fallback?.approved_backbone_edges ??
      []
    ).map((e) => ({ ...e }))
    const initialAllowed = existing
      ? existing.allowed_same_zone_relay_ids
      : fallback?.allowed_same_zone_relay_ids
    hadInitialAllowlist.value = Array.isArray(initialAllowed)
    restrictSameZone.value = Array.isArray(initialAllowed)
    allowedSameZoneRelayIds.value = Array.isArray(initialAllowed)
      ? Array.from(new Set(initialAllowed.filter((id) => id !== props.agent.id)))
      : []
  },
  { immediate: true },
)

function addStaticEndpoint() {
  const val = staticInput.value.trim()
  if (!isValidSocketLiteral(val)) {
    staticError.value = t('mh.peerRelay.staticInvalid')
    return
  }
  if (!staticEndpoints.value.includes(val)) {
    staticEndpoints.value.push(val)
  }
  staticInput.value = ''
  staticError.value = ''
}

function removeStaticEndpoint(ep: string) {
  staticEndpoints.value = staticEndpoints.value.filter((x) => x !== ep)
}

function effectiveZoneIdFor(agentId: string): string | null {
  const relay = peerRelayStore.relayForAgent(agentId)
  const a = agentId === props.agent.id ? props.agent : agentStore.agents.find((x) => x.id === agentId)
  if (!a && !relay) return null

  // Mirror `resolve_device_zone` (`crates/remote_control/src/models.rs`) against
  // live `zonesStore.zones`: prefer the current `Agent` record whenever present
  // (never letting stale `relay.country_code` or a previous default's
  // `effective_zone_id` override a live reassignment or default-zone change),
  // and fall back to `relay` metadata for off-page (>100th) targets.
  if (zonesStore.loadedTenantId === props.tenantId) {
    if (zonesStore.zones.length === 0) return null
    const pinned = ((a ? a.pinned_zone_id : relay?.pinned_zone_id) || '').trim()
    if (pinned) {
      return zonesStore.zones.find((z) => z.id === pinned)?.id ?? null
    }
    const cc = ((a ? a.country_code : relay?.country_code) || '').trim().toUpperCase()
    if (cc) {
      const matched = zonesStore.zones.find((z) => z.auto_countries.includes(cc))
      if (matched) return matched.id
      return zonesStore.zones.find((z) => z.is_default)?.id ?? null
    }
    const defId = zonesStore.zones.find((z) => z.is_default)?.id ?? null
    const hint = a ? a.auto_zone_hint : relay?.auto_zone_hint
    if (
      hint &&
      hint.default_zone_id === defId &&
      (!hint.zone_id || zonesStore.zones.some((z) => z.id === hint.zone_id))
    ) {
      return hint.zone_id
    }
    return defId
  }

  const direct = (
    (a ? a.effective_zone_id || a.pinned_zone_id : '') ||
    relay?.effective_zone_id ||
    relay?.pinned_zone_id ||
    ''
  ).trim()
  return direct || null
}

watch(edgeTargetId, (targetId) => {
  if (!targetId) return
  const srcZone = effectiveZoneIdFor(props.agent.id)
  const dstZone = effectiveZoneIdFor(targetId)
  if (srcZone && dstZone) {
    edgeCrossBorder.value = srcZone !== dstZone
  }
})

function addBackboneEdge() {
  const ep = edgeEndpoint.value.trim()
  if (
    !edgeTargetId.value ||
    edgeTargetId.value === props.agent.id ||
    !isValidSocketLiteral(ep)
  ) {
    backboneError.value = t('mh.peerRelay.backboneInvalid')
    return
  }
  backboneEdges.value.push({
    relay_agent_id: edgeTargetId.value,
    endpoint: ep,
    ...(edgeCrossBorder.value ? { cross_border: true } : {}),
  })
  edgeTargetId.value = ''
  edgeEndpoint.value = ''
  edgeCrossBorder.value = false
  backboneError.value = ''
}

function removeBackboneEdge(relayAgentId: string) {
  backboneEdges.value = backboneEdges.value.filter((e) => e.relay_agent_id !== relayAgentId)
}

async function save() {
  if (!isAdmin.value) {
    error.value = t('mh.peerRelay.saveFailed')
    return
  }
  saving.value = true
  error.value = ''
  try {
    // Allow unadded text in staticInput or pending backbone edge inputs to be validated/included on Save
    if (serve.value && staticInput.value.trim()) {
      addStaticEndpoint()
      if (staticError.value) {
        saving.value = false
        return
      }
    }
    if (serve.value && (edgeTargetId.value || edgeEndpoint.value.trim())) {
      addBackboneEdge()
      if (backboneError.value) {
        saving.value = false
        return
      }
    }
    const nextAllowedSameZone = serve.value
      ? restrictSameZone.value
        ? Array.from(new Set(allowedSameZoneRelayIds.value.filter((id) => id !== props.agent.id)))
        : hadInitialAllowlist.value
          ? null
          : undefined
      : hadInitialAllowlist.value
        ? null
        : undefined
    const policy: PeerRelayPolicy = serve.value
      ? {
          serve: true,
          static_endpoints: staticEndpoints.value,
          approved_backbone_edges: backboneEdges.value,
          ...(nextAllowedSameZone !== undefined
            ? { allowed_same_zone_relay_ids: nextAllowedSameZone }
            : {}),
        }
      : {
          serve: false,
          static_endpoints: [],
          approved_backbone_edges: [],
          ...(nextAllowedSameZone !== undefined
            ? { allowed_same_zone_relay_ids: nextAllowedSameZone }
            : {}),
        }
    const saved = await peerRelayStore.setDevicePolicy(props.tenantId, props.agent.id, policy)
    const idx = agentStore.agents.findIndex((a) => a.id === props.agent.id)
    if (idx !== -1) {
      agentStore.agents[idx]!.peer_relay_policy = saved
    }
    const name = deviceLabel(props.agent)
    showSuccess(
      serve.value
        ? t('mh.peerRelay.savedEnabled', { name })
        : t('mh.peerRelay.savedDisabled', { name }),
    )
    emit('saved')
    open.value = false
  } catch (e) {
    error.value = e instanceof Error ? e.message : t('mh.peerRelay.saveFailed')
  } finally {
    saving.value = false
  }
}

function close() {
  open.value = false
}
</script>
