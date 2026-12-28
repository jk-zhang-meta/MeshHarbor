<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <section class="dm-globe-card" data-testid="desktop-mesh-globe-card">
    <div class="dm-globe-head">
      <div class="d-flex align-center flex-wrap ga-2 min-width-0">
        <span class="dm-globe-icon">
          <SfIcon name="network" :size="16" />
        </span>
        <div class="min-width-0">
          <div class="d-flex align-center flex-wrap ga-2">
            <h2 class="dm-globe-title">{{ titleText }}</h2>
            <span
              class="mh-presence dm-globe-pill mh-tabular"
              :class="onlineCount > 0 ? 'mh-presence--online dm-globe-pill--on' : 'mh-presence--offline'"
            >
              <span class="mh-presence__dot" />
              {{ summaryBadge }}
            </span>
            <v-chip
              v-if="mesh?.acl_mode && mesh.acl_mode !== 'open'"
              size="x-small"
              variant="tonal"
              color="primary"
            >
              ACL · {{ mesh.acl_mode }}
            </v-chip>
          </div>
          <p v-if="subtitleText" class="dm-globe-subtitle mb-0">{{ subtitleText }}</p>
        </div>
      </div>

      <div class="d-flex align-center flex-wrap ga-2 flex-shrink-0">
        <v-btn-toggle
          v-model="viewMode"
          mandatory
          density="compact"
          variant="outlined"
          divided
          class="mh-segmented"
          data-testid="desktop-globe-view-toggle"
        >
          <v-btn value="globe" size="x-small" prepend-icon="mdi-earth">
            {{ isZh ? '3D 地球' : '3D Globe' }}
          </v-btn>
          <v-btn value="ring" size="x-small" prepend-icon="mdi-chart-donut">
            {{ isZh ? '2D 拓扑' : '2D Ring' }}
          </v-btn>
        </v-btn-toggle>
        <v-btn
          size="x-small"
          variant="outlined"
          prepend-icon="mdi-refresh"
          :loading="loading"
          data-testid="desktop-globe-refresh-btn"
          @click="refreshAll"
        >
          {{ t('common.refresh') }}
        </v-btn>
        <v-btn
          size="x-small"
          variant="tonal"
          color="primary"
          prepend-icon="mdi-arrow-expand-all"
          data-testid="desktop-globe-expand-btn"
          @click="toggleExpand"
        >
          {{ isZh ? '全屏' : 'Expand' }}
        </v-btn>
      </div>
    </div>

    <!-- Carrier Filter & Visibility Strip -->
    <div class="dm-globe-toolbar">
      <div class="d-flex align-center flex-wrap ga-1">
        <v-chip
          v-for="c in carrierItems"
          :key="c.key"
          size="x-small"
          :variant="enabledCarriers.includes(c.key) ? 'tonal' : 'outlined'"
          :color="enabledCarriers.includes(c.key) ? 'primary' : undefined"
          class="dm-carrier-chip"
          @click="toggleCarrier(c.key)"
        >
          <span class="dm-carrier-dot mr-1" :style="{ background: c.color }" />
          <span>{{ c.label }}</span>
          <span class="ml-1 mh-tabular text-medium-emphasis">{{ edgeCounts[c.key] ?? 0 }}</span>
        </v-chip>
      </div>

      <div class="d-flex align-center ga-3">
        <v-switch
          v-model="showOffline"
          density="compact"
          hide-details
          color="primary"
          class="dm-globe-switch"
          :label="isZh ? `离线设备 (${offlineCount})` : `Offline (${offlineCount})`"
        />
        <v-switch
          v-model="showControlPlane"
          density="compact"
          hide-details
          color="primary"
          class="dm-globe-switch"
          :label="isZh ? '管理服务器' : 'Management server'"
        />
      </div>
    </div>

    <!-- 3D Globe / 2D Fallback Stage -->
    <div
      class="dm-globe-stage"
      :style="height > 0 ? { minHeight: `${height}px` } : undefined"
    >
      <div v-if="globeNodes.length === 0 && !loading" class="dm-globe-empty">
        <v-icon size="32" class="text-medium-emphasis mb-2">mdi-earth-off</v-icon>
        <div class="text-body-2 text-medium-emphasis">
          {{ isZh ? '暂无可展示的设备拓扑，登录或接入设备后将实时呈现全球连接。' : 'No mesh topology yet. Sign in or connect devices to view live global links.' }}
        </div>
      </div>

      <mesh-globe
        v-else
        ref="globeRef"
        :nodes="visibleGlobeNodes"
        :arcs="visibleGlobeArcs"
        :center="globeCenter"
        :enabled-carriers="enabledCarriers"
        :show-control-plane="showControlPlane"
        :show-detail-panel="true"
        :show-open-device-action="true"
        :force-fallback="renderedViewMode === 'ring'"
        :height="height"
        :fill-container="height <= 0"
        :sync-url="false"
        @node-click="onNodeClick"
        @open-device="onOpenDevice"
      >
        <template #fallback>
          <div class="dm-ring-fallback" data-testid="desktop-globe-ring-fallback">
            <svg :viewBox="`0 0 ${RING_SIZE} ${RING_SIZE}`" class="dm-ring-svg" role="img">
              <g :transform="`translate(${RING_SIZE / 2},${RING_SIZE / 2})`">
                <circle :r="RING_RADIUS" class="dm-ring-guide" />
                <g v-if="showControlPlane">
                  <line
                    v-for="pt in ringPoints"
                    :key="`spoke-${pt.id}`"
                    x1="0"
                    y1="0"
                    :x2="pt.x"
                    :y2="pt.y"
                    class="dm-ring-spoke"
                  />
                </g>
                <line
                  v-for="arc in ringArcs"
                  :key="arc.key"
                  :x1="arc.x1"
                  :y1="arc.y1"
                  :x2="arc.x2"
                  :y2="arc.y2"
                  :stroke="arc.color"
                  :stroke-dasharray="arc.dashed ? '4 3' : undefined"
                  stroke-width="2"
                  stroke-opacity="0.72"
                />
                <g v-if="showControlPlane">
                  <circle r="16" class="dm-ring-center" />
                  <text text-anchor="middle" dy="30" class="dm-ring-center-label">
                    {{ globeCenter?.name || 'MeshHarbor' }}
                  </text>
                </g>
                <g
                  v-for="pt in ringPoints"
                  :key="pt.id"
                  :transform="`translate(${pt.x},${pt.y})`"
                  class="dm-ring-node"
                  @click="onOpenDevice(pt.id)"
                >
                  <circle
                    :r="pt.isSelf ? 9 : 7"
                    :class="['dm-ring-dot', pt.online ? 'is-online' : 'is-offline', pt.isSelf ? 'is-self' : '']"
                  />
                  <text
                    :text-anchor="pt.x < -1 ? 'end' : 'start'"
                    :dx="pt.x < -1 ? -12 : 12"
                    dy="4"
                    class="dm-ring-label"
                  >
                    {{ pt.name }}
                  </text>
                </g>
              </g>
            </svg>
          </div>
        </template>
      </mesh-globe>

      <div
        v-if="switchingViewMode && (globeNodes.length > 0 || loading)"
        class="dm-globe-switching-overlay"
      >
        <DesktopPageLoadingShell
          compact
          :loading-label="
            viewMode === 'globe'
              ? (isZh ? '正在切换至 3D 地球…' : 'Loading 3D globe…')
              : (isZh ? '正在切换至 2D 拓扑…' : 'Loading 2D topology…')
          "
          test-id="desktop-globe-view-switching"
        />
      </div>
    </div>
  </section>
</template>

<script setup lang="ts">
import { computed, onActivated, onBeforeUnmount, onDeactivated, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useTheme } from 'vuetify'
import SfIcon from '@/components/common/SfIcon.vue'
import MeshGlobe from '@/components/globe/MeshGlobe.vue'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'
import type { GlobeArc, GlobeCenter, GlobeNode } from '@/components/globe/types'
import { getGlobeTokens } from '@/components/globe-v2/tokens'
import { scheduleAfterPaint, useDeferredTab } from '@/composables/useKeepAliveState'
import { edgeSides } from '@/utils/mesh'
import {
  useDesktopContext,
  type DesktopDeviceItem,
} from '@/composables/useDesktopContext'

const props = withDefaults(
  defineProps<{
    height?: number
    title?: string
    subtitle?: string
  }>(),
  {
    height: 0,
    title: '',
    subtitle: '',
  },
)

const emit = defineEmits<{
  (e: 'select-device', device: DesktopDeviceItem): void
}>()

const { t, locale } = useI18n()
const theme = useTheme()
const isZh = computed(() => String(locale.value).startsWith('zh'))
const isDark = computed(() => theme.global.current.value.dark)

const {
  devices,
  mesh,
  loadingDevices,
  loadingMesh,
  refreshDesktopDevices,
  refreshDesktopMesh,
} = useDesktopContext()

const globeRef = ref<{ toggleFullPage?: () => void } | null>(null)
const viewMode = ref<'globe' | 'ring'>('globe')
const {
  renderedTab: renderedViewMode,
  isSwitching: switchingViewMode,
  resetWarm: resetViewModeWarm,
} = useDeferredTab(viewMode, { trackWarm: false })
const showOffline = ref(true)
const showControlPlane = ref(true)
const enabledCarriers = ref<string[]>(['direct', 'tunnel', 'relay', 'derp', 'blocked'])

const loading = computed(() => loadingDevices.value || loadingMesh.value)

const titleText = computed(() => props.title || (isZh.value ? '全球网络拓扑地球' : 'Global Network Globe'))
const subtitleText = computed(
  () =>
    props.subtitle ||
    (isZh.value
      ? '实时展示设备地理分布、直连 / 中继 / 隧道链路与端到端延迟，点击任意节点查看详情'
      : 'Live device geography, direct / relay / tunnel paths, and peer latency — click any node to inspect'),
)

function carrierColor(carrier: string): string {
  const tok = getGlobeTokens(isDark.value ? 'dark' : 'light')
  switch (carrier) {
    case 'direct':
      return tok.direct
    case 'relay':
      return tok.relay
    case 'derp':
      return tok.derp
    case 'tunnel':
      return tok.tunnel
    case 'blocked':
      return tok.blocked
    default:
      return tok.direct
  }
}

const carrierItems = computed(() => [
  { key: 'direct', label: isZh.value ? '直连' : 'Direct', color: carrierColor('direct') },
  { key: 'tunnel', label: isZh.value ? '隧道' : 'Tunnel', color: carrierColor('tunnel') },
  { key: 'relay', label: isZh.value ? '中继' : 'Relay', color: carrierColor('relay') },
  { key: 'derp', label: 'DERP', color: carrierColor('derp') },
])

function toggleCarrier(key: string): void {
  const cur = enabledCarriers.value
  if (cur.includes(key)) {
    if (cur.length > 1) enabledCarriers.value = cur.filter((k) => k !== key)
  } else {
    enabledCarriers.value = [...cur, key]
  }
}

const deviceById = computed(() => new Map(devices.value.map((d) => [d.id, d])))
const deviceByOverlayNodeId = computed(() => {
  const map = new Map<string, DesktopDeviceItem>()
  for (const d of devices.value) {
    if (d.overlay_node_id) map.set(d.overlay_node_id, d)
  }
  return map
})

const globeNodes = computed<GlobeNode[]>(() => {
  const m = mesh.value
  const out: GlobeNode[] = []
  const seenAgentIds = new Set<string>()
  const meshAgentById = new Map((m?.agents ?? []).map((a) => [a.id, a]))

  if (m?.nodes?.length) {
    for (const n of m.nodes) {
      const ma = n.agent_id_hex ? meshAgentById.get(n.agent_id_hex) : undefined
      const fa =
        (n.agent_id_hex ? deviceById.value.get(n.agent_id_hex) : undefined) ??
        deviceByOverlayNodeId.value.get(n.id)
      if (fa) seenAgentIds.add(fa.id)
      const presence: GlobeNode['presence'] =
        fa?.presence === 'online' || fa?.is_online
          ? 'online'
          : fa?.presence === 'stale' || ma?.last_presence === 'stale'
            ? 'stale'
            : ma?.last_presence === 'online' || n.status === 'online'
              ? 'online'
              : 'offline'
      const isGateway = Boolean(fa?.is_relay || fa?.vpn_role === 'entry' || fa?.vpn_role === 'exit')
      out.push({
        id: n.id,
        agentId: fa?.id ?? n.agent_id_hex ?? null,
        name:
          fa?.display_name ||
          ma?.display_name ||
          fa?.name ||
          ma?.name ||
          n.label ||
          n.name ||
          n.overlay_ip ||
          n.id.slice(-6),
        online: presence === 'online',
        presence,
        role: isGateway ? 'gateway' : 'device',
        isGateway,
        isSelf: Boolean(fa?.is_self || (m.self_node_id && m.self_node_id === n.id)),
        countryCode: fa?.country_code ?? null,
        country: fa?.country ?? null,
        region: fa?.region ?? null,
        city: fa?.city ?? null,
        lat: fa?.lat ?? null,
        lon: fa?.lon ?? null,
        accuracyRadiusKm: fa?.accuracy_radius_km ?? null,
        geoLevel: fa?.geo_level ?? null,
        relayHome: fa?.relay_home ?? ma?.relay_home ?? n.relay_home ?? null,
        os: fa?.os ?? ma?.os ?? null,
        version: fa?.version ?? ma?.agent_version ?? null,
        lastSeenAt: fa?.last_seen_at ?? null,
        overlayIp: n.overlay_ip ?? fa?.overlay_ip ?? null,
        publicIp: fa?.public_ip ?? null,
        physicalPublicIp: fa?.physical_public_ip ?? null,
        zoneId: fa?.effective_zone_id ?? null,
        zoneName: fa?.effective_zone_name ?? null,
      })
    }
  }

  // Also include fleet devices that aren't in mesh.nodes (or when mesh hasn't loaded yet)
  for (const fa of devices.value) {
    if (seenAgentIds.has(fa.id)) continue
    const presence: GlobeNode['presence'] = fa.is_online
      ? 'online'
      : fa.presence === 'stale'
        ? 'stale'
        : 'offline'
    const isGateway = Boolean(fa.is_relay || fa.vpn_role === 'entry' || fa.vpn_role === 'exit')
    out.push({
      id: fa.overlay_node_id || fa.id,
      agentId: fa.id,
      name: fa.display_name || fa.name,
      online: presence === 'online',
      presence,
      role: isGateway ? 'gateway' : 'device',
      isGateway,
      isSelf: Boolean(fa.is_self),
      countryCode: fa.country_code ?? null,
      country: fa.country ?? null,
      region: fa.region ?? null,
      city: fa.city ?? null,
      lat: fa.lat ?? null,
      lon: fa.lon ?? null,
      accuracyRadiusKm: fa.accuracy_radius_km ?? null,
      geoLevel: fa.geo_level ?? null,
      relayHome: fa.relay_home ?? null,
      os: fa.os ?? null,
      version: fa.version ?? null,
      lastSeenAt: fa.last_seen_at ?? null,
      overlayIp: fa.overlay_ip ?? null,
      publicIp: fa.public_ip ?? null,
      physicalPublicIp: fa.physical_public_ip ?? null,
      zoneId: fa.effective_zone_id ?? null,
      zoneName: fa.effective_zone_name ?? null,
    })
  }

  return out
})

const globeArcs = computed<GlobeArc[]>(() =>
  (mesh.value?.edges ?? []).map((e) => {
    const sides = edgeSides(e.ends, e.from, e.to)
    const baseColor = carrierColor(e.carrier)
    return {
      key: `${e.from}-${e.to}-${e.carrier}`,
      from: e.from,
      to: e.to,
      carrier: e.carrier,
      color: baseColor,
      fromColor: sides.asymmetric && sides.from ? carrierColor(sides.from.carrier) : baseColor,
      toColor: sides.asymmetric && sides.to ? carrierColor(sides.to.carrier) : baseColor,
      asymmetric: sides.asymmetric,
      stalled: Boolean(e.stalled),
      blocked: e.carrier === 'blocked',
      dashed: Boolean(e.stalled || e.carrier === 'blocked'),
      rttMs: e.rtt_ms ?? null,
      reports: e.reports,
      ends: e.ends,
      kind: 'peer',
    }
  }),
)

const visibleGlobeNodes = computed(() =>
  showOffline.value ? globeNodes.value : globeNodes.value.filter((n) => n.online),
)

const visibleNodeIdSet = computed(() => new Set(visibleGlobeNodes.value.map((n) => n.id)))

const visibleGlobeArcs = computed(() =>
  globeArcs.value.filter(
    (a) =>
      enabledCarriers.value.includes(a.carrier) &&
      visibleNodeIdSet.value.has(a.from) &&
      visibleNodeIdSet.value.has(a.to),
  ),
)

const globeCenter = computed<GlobeCenter | null>(() => {
  const c = mesh.value?.center
  if (!c?.id) return null
  return {
    id: c.id,
    name: c.name || 'MeshHarbor',
    countryCode: 'HK',
  }
})

const edgeCounts = computed(() => {
  const counts: Record<string, number> = { direct: 0, tunnel: 0, relay: 0, derp: 0, blocked: 0 }
  for (const a of globeArcs.value) {
    counts[a.carrier] = (counts[a.carrier] ?? 0) + 1
  }
  return counts
})

const onlineCount = computed(() => globeNodes.value.filter((n) => n.online).length)
const offlineCount = computed(() => globeNodes.value.length - onlineCount.value)
const mappedCount = computed(
  () =>
    globeNodes.value.filter((n) => (n.lat != null && n.lon != null) || Boolean(n.countryCode || n.city))
      .length,
)

const summaryBadge = computed(() =>
  isZh.value
    ? `${onlineCount.value}/${globeNodes.value.length} 在线 · ${mappedCount.value} 已定位 · ${globeArcs.value.length} 链路`
    : `${onlineCount.value}/${globeNodes.value.length} online · ${mappedCount.value} mapped · ${globeArcs.value.length} links`,
)

// 2D Ring fallback geometry
const RING_SIZE = 380
const RING_RADIUS = 135
const ringPoints = computed(() => {
  const list = visibleGlobeNodes.value
  const total = Math.max(list.length, 1)
  return list.map((n, idx) => {
    const angle = (idx / total) * Math.PI * 2 - Math.PI / 2
    return {
      id: n.id,
      name: n.name,
      online: n.online,
      isSelf: Boolean(n.isSelf),
      x: Math.cos(angle) * RING_RADIUS,
      y: Math.sin(angle) * RING_RADIUS,
    }
  })
})
const ringArcs = computed(() => {
  const byId = new Map(ringPoints.value.map((p) => [p.id, p]))
  return visibleGlobeArcs.value
    .map((a) => {
      const p1 = byId.get(a.from)
      const p2 = byId.get(a.to)
      if (!p1 || !p2) return null
      return {
        key: a.key,
        x1: p1.x,
        y1: p1.y,
        x2: p2.x,
        y2: p2.y,
        color: a.color,
        dashed: Boolean(a.dashed),
      }
    })
    .filter((x): x is NonNullable<typeof x> => x !== null)
})

function findDeviceForGlobeId(nodeId: string): DesktopDeviceItem | null {
  const byOverlay = deviceByOverlayNodeId.value.get(nodeId)
  if (byOverlay) return byOverlay
  const byId = deviceById.value.get(nodeId)
  if (byId) return byId
  const gn = globeNodes.value.find((n) => n.id === nodeId || n.agentId === nodeId)
  if (gn?.agentId) return deviceById.value.get(gn.agentId) ?? null
  return null
}

function onNodeClick(nodeId: string): void {
  const dev = findDeviceForGlobeId(nodeId)
  if (dev) emit('select-device', dev)
}

function onOpenDevice(nodeId: string): void {
  const dev = findDeviceForGlobeId(nodeId)
  if (dev) emit('select-device', dev)
}

function toggleExpand(): void {
  globeRef.value?.toggleFullPage?.()
}

async function refreshAll(): Promise<void> {
  await Promise.all([refreshDesktopDevices(), refreshDesktopMesh()])
}

let cancelViewResume: (() => void) | null = null
let active = true

function cancelPendingViewResume(): void {
  if (cancelViewResume) {
    cancelViewResume()
    cancelViewResume = null
  }
}

onActivated(() => {
  active = true
  if (switchingViewMode.value) {
    cancelPendingViewResume()
    cancelViewResume = scheduleAfterPaint(() => {
      cancelViewResume = null
      if (active && switchingViewMode.value) resetViewModeWarm()
    })
  }
})

onDeactivated(() => {
  active = false
  cancelPendingViewResume()
})

onBeforeUnmount(() => {
  active = false
  cancelPendingViewResume()
})

onMounted(() => {
  active = true
  void refreshDesktopMesh()
})
</script>

<style scoped>
.dm-globe-card {
  display: flex;
  flex-direction: column;
  height: 100%;
  min-height: 0;
  border-radius: 16px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  overflow: hidden;
  box-shadow: var(--mh-card-shadow);
}
.dm-globe-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  padding: 14px 18px 10px;
}
.dm-globe-icon {
  width: 30px;
  height: 30px;
  border-radius: 8px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: var(--mh-tonal-primary-bg);
  border: 1px solid rgba(var(--v-theme-primary), 0.18);
  color: var(--mh-primary-ink);
  flex-shrink: 0;
}
.dm-globe-title {
  font-size: 0.96rem;
  font-weight: 600;
  letter-spacing: -0.012em;
  line-height: 1.25;
  margin: 0;
}
.dm-globe-subtitle {
  font-size: 0.76rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  margin-top: 2px;
}
.dm-globe-pill {
  font-size: 0.72rem;
  font-weight: 600;
  padding: 2px 9px;
  border-radius: 999px;
  background: var(--mh-tonal-neutral-bg);
  border: 1px solid var(--mh-hairline);
}
.dm-globe-pill--on {
  background: var(--mh-tonal-success-bg);
  color: var(--mh-success-ink);
  border-color: rgba(var(--v-theme-success), 0.22);
}
.dm-globe-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px 16px;
  padding: 8px 18px 10px;
  border-bottom: 1px solid var(--mh-hairline);
}
.dm-carrier-chip {
  cursor: pointer;
  font-weight: 500;
}
.dm-carrier-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  display: inline-block;
  flex-shrink: 0;
}
.dm-globe-switch {
  flex: 0 0 auto;
}
.dm-globe-switch :deep(.v-selection-control) {
  gap: 7px;
}
.dm-globe-switch :deep(.v-label) {
  font-size: 0.76rem;
  font-weight: 500;
  color: rgba(var(--v-theme-on-surface), 0.78);
  white-space: nowrap;
}
.dm-globe-stage {
  position: relative;
  flex: 1 1 auto;
  min-height: 360px;
  width: 100%;
  display: flex;
  flex-direction: column;
  background: var(--mh-canvas);
}
.dm-globe-switching-overlay {
  position: absolute;
  inset: 0;
  z-index: 4;
  display: flex;
  align-items: center;
  justify-content: center;
  background: var(--mh-canvas);
}
.dm-globe-stage :deep(.mh-globe-root) {
  flex: 1 1 auto;
  min-height: 0;
  width: 100%;
  height: 100%;
  display: flex;
  flex-direction: column;
}
.dm-globe-empty {
  flex: 1 1 auto;
  min-height: 260px;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  padding: 24px;
}
.dm-ring-fallback {
  flex: 1 1 auto;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
  min-height: 0;
}
.dm-ring-svg {
  width: 100%;
  max-width: min(100%, 540px);
  max-height: 100%;
  height: auto;
}
.dm-ring-guide {
  fill: none;
  stroke: rgba(148, 163, 184, 0.25);
  stroke-dasharray: 4 4;
}
.dm-ring-spoke {
  stroke: rgba(148, 163, 184, 0.18);
  stroke-width: 1;
}
.dm-ring-center {
  fill: rgba(var(--v-theme-primary), 0.18);
  stroke: rgb(var(--v-theme-primary));
  stroke-width: 2;
}
.dm-ring-center-label {
  font-size: 11px;
  fill: rgb(var(--v-theme-on-surface));
  font-weight: 600;
}
.dm-ring-node {
  cursor: pointer;
}
.dm-ring-dot.is-online {
  fill: #10b981;
}
.dm-ring-dot.is-offline {
  fill: #94a3b8;
}
.dm-ring-dot.is-self {
  stroke: #38bdf8;
  stroke-width: 2.5;
}
.dm-ring-label {
  font-size: 11px;
  fill: rgb(var(--v-theme-on-surface));
}
</style>
