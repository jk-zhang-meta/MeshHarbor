// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { defineStore } from 'pinia'
import { computed, ref, watch, type WatchStopHandle } from 'vue'
import {
  cardFaultReasons,
  cardHasFault,
  cardHasWarning,
  cardRuntimeKind,
  computeFleetSummary,
  createGpuChannel,
  deleteGpuChannel,
  fetchGpuAlertRules,
  fetchGpuFleet,
  fetchGpuHistory,
  fetchGpuHost,
  fetchGpuUsers,
  listGpuChannels,
  patchGpuChannel,
  saveGpuAlertRules,
  testGpuChannel,
  type CreateGpuChannelReq,
  type GpuAlertChannel,
  type GpuAlertRule,
  type GpuFleetResponse,
  type GpuHistoryPoint,
  type GpuHostView,
  type GpuRange,
  type GpuState,
  type GpuUserRow,
  type GpuWsSubscribedPayload,
  type GpuWsUpdatePayload,
  type PatchGpuChannelReq,
  type TestGpuChannelResp,
} from '@/api/gpu'
import { useWsStore } from './ws'

export const GPU_CADENCE_OPTIONS = [500, 1000, 2000] as const
export type GpuCadenceMs = (typeof GPU_CADENCE_OPTIONS)[number]

const DEFAULT_LIVE_POLL_MS: GpuCadenceMs = 1000
const WS_RECONCILE_MS = 15000
const STANDING_POLL_MS = 15000
const BACKOFF_MS = [10000, 30000, 60000]
const DELTA_TTL_MS = 4000
const MAX_RECENT_CHANGES = 12
const CADENCE_STORAGE_KEY = 'mh.gpu.cadenceMs'

function loadStoredCadence(): GpuCadenceMs {
  try {
    const raw = Number(globalThis.localStorage?.getItem(CADENCE_STORAGE_KEY))
    if ((GPU_CADENCE_OPTIONS as readonly number[]).includes(raw)) {
      return raw as GpuCadenceMs
    }
  } catch {
    /* storage unavailable */
  }
  return DEFAULT_LIVE_POLL_MS
}

export interface GpuCardDelta {
  utilDelta: number
  memDeltaMb: number
  stateChanged: boolean
  at: number
}

export interface GpuLiveChange {
  id: number
  at: number
  kind: 'host_online' | 'host_offline' | 'host_status' | 'card_state' | 'fault_detected' | 'fault_cleared'
  severity: 'info' | 'success' | 'warning' | 'error'
  host: string
  slot?: string
  from?: GpuState | string
  to?: GpuState | string
  detail?: string
}

interface PrevHostSnap {
  seq: number
  received_at_ms: number
  is_online: boolean
  status: string
  gpus: Map<
    string,
    {
      state: GpuState
      util_pct: number | null
      mem_used_mb: number | null
      fault_severity: string | null
    }
  >
}

export const useGpuStore = defineStore('gpu', () => {
  const fleet = ref<GpuFleetResponse | null>(null)
  const loading = ref(false)
  const error = ref<string | null>(null)
  const disabled = ref(false)
  const lastPollOkAt = ref<number>(0)
  const consecutiveFailures = ref<number>(0)
  const nextRetryAt = ref<number>(0)

  const selectedHost = ref<GpuHostView | null>(null)
  const hostHistory = ref<GpuHistoryPoint[]>([])
  const historyLoading = ref(false)
  const historyError = ref<string | null>(null)

  const users = ref<GpuUserRow[]>([])
  const usersRange = ref<GpuRange>('24h')
  const usersLoading = ref(false)

  const alertRule = ref<GpuAlertRule>({
    enabled: false,
    free_gpus_min: null,
    free_min_mem_gb: null,
    held_idle_alert: true,
    fault_alert: true,
    machine_alert: true,
    lang: null,
  })
  const channels = ref<GpuAlertChannel[]>([])
  const alertsLoading = ref(false)

  const liveActive = ref(false)
  const requestedIntervalMs = ref<GpuCadenceMs>(loadStoredCadence())
  const wsLive = ref(false)
  const wsIntervalMs = ref<number | null>(null)
  const cardDeltas = ref<Record<string, GpuCardDelta>>({})
  const recentChanges = ref<GpuLiveChange[]>([])

  let pollTimer: ReturnType<typeof setTimeout> | null = null
  let wsStatusStop: WatchStopHandle | null = null
  let activeTenantId: string | null = null
  /** Tracks which tenant currently owns the cached fleet/users/changes/settings
   *  data, independently of active polling, so navigating away from tenant A and
   *  then mounting tenant B always resets A's cached state before B loads. */
  let dataTenantId: string | null = null
  let visHandler: (() => void) | null = null
  let pollSeq = 0
  let hostDetailSeq = 0
  let historySeq = 0
  let usersSeq = 0
  let alertSettingsSeq = 0
  let changeIdSeq = 0
  let lastTrackAt = 0
  let prevHosts = new Map<string, PrevHostSnap>()
  let hostIndexById = new Map<string, number>()

  function rebuildHostIndex(list: GpuHostView[]) {
    hostIndexById = new Map()
    for (let i = 0; i < list.length; i += 1) {
      hostIndexById.set(list[i].agent_id, i)
    }
  }

  function applySummaryDelta(
    base: GpuFleetResponse['summary'],
    prevHost: GpuHostView | null,
    nextHost: GpuHostView,
  ): GpuFleetResponse['summary'] {
    const sub = prevHost ? computeFleetSummary([prevHost]) : null
    const add = computeFleetSummary([nextHost])
    const diff = (cur: number | undefined, oldVal: number | undefined, newVal: number | undefined) =>
      Math.max(0, (cur ?? 0) - (oldVal ?? 0) + (newVal ?? 0))
    return {
      hosts_total: diff(base.hosts_total, sub?.hosts_total, add.hosts_total),
      hosts_online: diff(base.hosts_online, sub?.hosts_online, add.hosts_online),
      gpus_total: diff(base.gpus_total, sub?.gpus_total, add.gpus_total),
      gpus_free: diff(base.gpus_free, sub?.gpus_free, add.gpus_free),
      gpus_busy: diff(base.gpus_busy, sub?.gpus_busy, add.gpus_busy),
      gpus_held_idle: diff(base.gpus_held_idle, sub?.gpus_held_idle, add.gpus_held_idle),
      gpus_fault: diff(base.gpus_fault, sub?.gpus_fault, add.gpus_fault),
      gpus_warning: diff(base.gpus_warning, sub?.gpus_warning, add.gpus_warning),
      gpus_unknown: diff(base.gpus_unknown, sub?.gpus_unknown, add.gpus_unknown),
      gpus_offline: diff(base.gpus_offline, sub?.gpus_offline, add.gpus_offline),
      fault_hosts: diff(base.fault_hosts, sub?.fault_hosts, add.fault_hosts),
      fault_cards: diff(base.fault_cards, sub?.fault_cards, add.fault_cards),
    }
  }

  const hosts = computed(() => fleet.value?.hosts ?? [])
  const liveIntervalMs = computed(() => {
    if (fleet.value?.live_interval_ms === 0 || wsIntervalMs.value === 0) return 0
    if (wsLive.value && wsIntervalMs.value != null) return wsIntervalMs.value
    return fleet.value?.live_interval_ms ?? requestedIntervalMs.value
  })
  const summary = computed(
    () =>
      fleet.value?.summary ?? {
        hosts_total: 0,
        hosts_online: 0,
        gpus_total: 0,
        gpus_free: 0,
        gpus_busy: 0,
        gpus_held_idle: 0,
        gpus_fault: 0,
        gpus_warning: 0,
        gpus_unknown: 0,
        gpus_offline: 0,
        fault_hosts: 0,
        fault_cards: 0,
      },
  )

  function resetTenantState() {
    pollSeq += 1
    hostDetailSeq += 1
    historySeq += 1
    usersSeq += 1
    alertSettingsSeq += 1
    fleet.value = null
    error.value = null
    disabled.value = false
    lastPollOkAt.value = 0
    consecutiveFailures.value = 0
    nextRetryAt.value = 0
    selectedHost.value = null
    hostHistory.value = []
    historyError.value = null
    users.value = []
    alertRule.value = {
      enabled: false,
      free_gpus_min: null,
      free_min_mem_gb: null,
      held_idle_alert: true,
      fault_alert: true,
      machine_alert: true,
      lang: null,
    }
    channels.value = []
    cardDeltas.value = {}
    recentChanges.value = []
    wsLive.value = false
    wsIntervalMs.value = null
    lastTrackAt = 0
    prevHosts = new Map()
    hostIndexById = new Map()
  }

  function isTabHidden(): boolean {
    return typeof document !== 'undefined' && document.visibilityState === 'hidden'
  }

  function sendWsSubscribe(tenantId: string) {
    if (disabled.value || fleet.value?.live_interval_ms === 0 || isTabHidden()) return
    const wsStore = useWsStore()
    if (wsStore.status !== 'connected') return
    wsStore.send('gpu:subscribe', {
      tenant_id: tenantId,
      interval_ms: requestedIntervalMs.value,
    })
  }

  function sendWsUnsubscribe() {
    wsLive.value = false
    wsIntervalMs.value = null
    const wsStore = useWsStore()
    if (wsStore.status === 'connected') {
      wsStore.send('gpu:unsubscribe', {})
    }
  }

  function setRequestedIntervalMs(ms: GpuCadenceMs) {
    if (!(GPU_CADENCE_OPTIONS as readonly number[]).includes(ms)) return
    requestedIntervalMs.value = ms
    try {
      globalThis.localStorage?.setItem(CADENCE_STORAGE_KEY, String(ms))
    } catch {
      /* ignore */
    }
    if (!liveActive.value || !activeTenantId || disabled.value) return
    const tid = activeTenantId
    const wsStore = useWsStore()
    if (wsStore.status === 'connected' && fleet.value?.live_interval_ms !== 0) {
      sendWsSubscribe(tid)
    } else {
      void refreshFleet(tid, true).then(() => scheduleNextPoll())
    }
  }

  function noteWsSubscribed(payload: GpuWsSubscribedPayload) {
    if (!liveActive.value || !activeTenantId || !payload || payload.tenant_id !== activeTenantId) {
      return
    }
    if (payload.interval_ms === 0) {
      wsLive.value = false
      wsIntervalMs.value = 0
    } else {
      wsLive.value = true
      wsIntervalMs.value = payload.interval_ms
    }
    scheduleNextPoll()
  }

  function applyWsHostUpdate(payload: GpuWsUpdatePayload) {
    if (
      !liveActive.value ||
      !activeTenantId ||
      isTabHidden() ||
      !payload ||
      payload.tenant_id !== activeTenantId ||
      !payload.host ||
      !fleet.value
    ) {
      return
    }
    const incoming = payload.host
    const serverMs = payload.server_time_ms > 0 ? payload.server_time_ms : Date.now()
    const currentHosts = fleet.value.hosts
    let existingIdx = hostIndexById.get(incoming.agent_id) ?? -1
    if (existingIdx < 0 || existingIdx >= currentHosts.length || currentHosts[existingIdx]?.agent_id !== incoming.agent_id) {
      existingIdx = currentHosts.findIndex((h) => h.agent_id === incoming.agent_id)
    }
    let prevHost: GpuHostView | null = null
    if (existingIdx !== -1) {
      const prev = currentHosts[existingIdx]
      const prevSeq = prev.seq ?? 0
      const nextSeq = incoming.seq ?? 0
      if (
        prevSeq > 0 &&
        nextSeq > 0 &&
        nextSeq < prevSeq &&
        (incoming.received_at_ms ?? 0) <= (prev.received_at_ms ?? 0)
      ) {
        return
      }
      prevHost = prev
    }

    // O(1) incremental host replacement (avoid cloning all H-1 untouched hosts
    // and O(H*G) full fleet rescan on every single-host WS telemetry frame).
    const nextHosts = currentHosts.slice()
    if (existingIdx !== -1) {
      nextHosts[existingIdx] = incoming
    } else {
      nextHosts.push(incoming)
      nextHosts.sort((a, b) => a.name.localeCompare(b.name))
      rebuildHostIndex(nextHosts)
    }
    // Keep sibling age_ms aligned with server_time_ms in place (zero object allocations).
    for (let i = 0; i < nextHosts.length; i += 1) {
      const h = nextHosts[i]
      if (h !== incoming && h.received_at_ms != null && h.received_at_ms > 0) {
        h.age_ms = Math.max(0, serverMs - h.received_at_ms)
      }
    }

    const nextFleet: GpuFleetResponse = {
      hosts: nextHosts,
      summary: applySummaryDelta(fleet.value.summary, prevHost, incoming),
      server_time_ms: serverMs,
      live_interval_ms: payload.live_interval_ms ?? fleet.value.live_interval_ms ?? requestedIntervalMs.value,
    }
    trackSingleHostUpdate(incoming)
    fleet.value = nextFleet
    wsLive.value = nextFleet.live_interval_ms !== 0
    if (payload.live_interval_ms != null) {
      wsIntervalMs.value = payload.live_interval_ms
    }
    error.value = null
    consecutiveFailures.value = 0
    nextRetryAt.value = 0
    lastPollOkAt.value = Date.now()

    if (selectedHost.value && selectedHost.value.agent_id === incoming.agent_id) {
      selectedHost.value = {
        ...incoming,
        inventory: incoming.inventory ?? selectedHost.value.inventory,
      }
    }
  }

  function pushChange(entry: Omit<GpuLiveChange, 'id' | 'at'>) {
    const next: GpuLiveChange = {
      ...entry,
      id: ++changeIdSeq,
      at: Date.now(),
    }
    recentChanges.value = [next, ...recentChanges.value].slice(0, MAX_RECENT_CHANGES)
  }

  function clearRecentChanges() {
    recentChanges.value = []
  }

  function trackHostInto(
    h: GpuHostView,
    now: number,
    emitTransitions: boolean,
    nextDeltas: Record<string, GpuCardDelta>,
  ): { snap: PrevHostSnap; deltaChanged: boolean } {
    const prev = prevHosts.get(h.agent_id)
    const hName = h.display_name?.trim() || h.name
    const nowOnline = h.is_online && h.freshness !== 'offline'
    let deltaChanged = false

    const curGpus = new Map<
      string,
      { state: GpuState; util_pct: number | null; mem_used_mb: number | null; fault_severity: string | null }
    >()
    for (const g of h.gpus) {
      const sev = g.fault_severity ?? (cardHasFault(g) ? 'critical' : cardHasWarning(g) ? 'warning' : null)
      curGpus.set(g.uuid, {
        state: g.state,
        util_pct: g.util_pct ?? null,
        mem_used_mb: g.mem_used_mb ?? null,
        fault_severity: sev,
      })
    }
    const snap: PrevHostSnap = {
      seq: h.seq ?? 0,
      received_at_ms: h.received_at_ms ?? 0,
      is_online: nowOnline,
      status: h.status,
      gpus: curGpus,
    }

    if (!prev || !emitTransitions) return { snap, deltaChanged }

    if (prev.is_online !== nowOnline) {
      pushChange({
        kind: nowOnline ? 'host_online' : 'host_offline',
        severity: nowOnline ? 'success' : 'warning',
        host: hName,
      })
    } else if (prev.status !== h.status) {
      pushChange({
        kind: 'host_status',
        severity: h.host_fault_severity === 'critical' ? 'error' : h.status === 'ok' ? 'success' : 'warning',
        host: hName,
        to: h.status,
        detail: h.status_detail ?? undefined,
      })
    }

    const advanced =
      (h.seq != null && h.seq > 0 && h.seq > prev.seq) ||
      (h.received_at_ms != null && h.received_at_ms > 0 && h.received_at_ms > prev.received_at_ms)
    if (!advanced) return { snap, deltaChanged }

    for (const g of h.gpus) {
      const pg = prev.gpus.get(g.uuid)
      if (!pg) continue
      const utilDelta = g.util_pct != null && pg.util_pct != null ? g.util_pct - pg.util_pct : 0
      const memDeltaMb = g.mem_used_mb != null && pg.mem_used_mb != null ? g.mem_used_mb - pg.mem_used_mb : 0
      const curSev = g.fault_severity ?? (cardHasFault(g) ? 'critical' : cardHasWarning(g) ? 'warning' : null)
      const stateChanged = pg.state !== g.state || pg.fault_severity !== curSev
      if (Math.abs(utilDelta) >= 2 || Math.abs(memDeltaMb) >= 128 || stateChanged) {
        nextDeltas[`${h.agent_id}:${g.uuid}`] = {
          utilDelta: Math.abs(utilDelta) >= 2 ? utilDelta : 0,
          memDeltaMb: Math.abs(memDeltaMb) >= 128 ? memDeltaMb : 0,
          stateChanged,
          at: now,
        }
        deltaChanged = true
      }
      const rt = cardRuntimeKind(h, g)
      const slot = rt === 'ascend' ? `NPU${g.vendor_index ?? g.idx}` : rt === 'tpu' ? `TPU${g.idx}` : `#${g.idx}`
      if (pg.fault_severity !== 'critical' && curSev === 'critical') {
        const reason = cardFaultReasons(g)[0]?.summary ?? 'Fault'
        pushChange({
          kind: 'fault_detected',
          severity: 'error',
          host: hName,
          slot,
          detail: reason,
        })
      } else if (pg.fault_severity === 'critical' && curSev !== 'critical') {
        pushChange({
          kind: 'fault_cleared',
          severity: 'success',
          host: hName,
          slot,
        })
      } else if (pg.state !== g.state) {
        pushChange({
          kind: 'card_state',
          severity: g.state === 'free' ? 'success' : g.state === 'held_idle' ? 'warning' : 'info',
          host: hName,
          slot,
          from: pg.state,
          to: g.state,
        })
      }
    }
    return { snap, deltaChanged }
  }

  function trackSingleHostUpdate(h: GpuHostView) {
    const now = Date.now()
    const emitTransitions = lastTrackAt > 0 && now - lastTrackAt <= 30_000
    lastTrackAt = now
    const nextDeltas: Record<string, GpuCardDelta> = {}
    let prunedAny = false
    for (const [k, d] of Object.entries(cardDeltas.value)) {
      if (now - d.at <= DELTA_TTL_MS) nextDeltas[k] = d
      else prunedAny = true
    }
    const { snap, deltaChanged } = trackHostInto(h, now, emitTransitions, nextDeltas)
    prevHosts.set(h.agent_id, snap)
    if (prunedAny || deltaChanged) {
      cardDeltas.value = nextDeltas
    }
  }

  function trackChanges(resp: GpuFleetResponse) {
    const now = Date.now()
    // Suppress false bursts of "recent changes" after a long tab-sleep or poll gap.
    const emitTransitions = lastTrackAt > 0 && now - lastTrackAt <= 30_000
    lastTrackAt = now
    const nextDeltas: Record<string, GpuCardDelta> = {}
    for (const [k, d] of Object.entries(cardDeltas.value)) {
      if (now - d.at <= DELTA_TTL_MS) nextDeltas[k] = d
    }

    const nextSnaps = new Map<string, PrevHostSnap>()
    for (const h of resp.hosts) {
      const { snap } = trackHostInto(h, now, emitTransitions, nextDeltas)
      nextSnaps.set(h.agent_id, snap)
    }

    prevHosts = nextSnaps
    cardDeltas.value = nextDeltas
  }

  function mergeNewerWsFrames(resp: GpuFleetResponse): GpuFleetResponse {
    const prevFleet = fleet.value
    if (!prevFleet || !prevFleet.hosts.length) return resp
    const prevById = new Map(prevFleet.hosts.map((h) => [h.agent_id, h]))
    let keptAny = false
    const serverMs = Math.max(resp.server_time_ms, prevFleet.server_time_ms)
    const mergedHosts = resp.hosts.map((h) => {
      const prev = prevById.get(h.agent_id)
      if (!prev) return h
      const prevSeq = prev.seq ?? 0
      const nextSeq = h.seq ?? 0
      const prevTs = prev.received_at_ms ?? 0
      const nextTs = h.received_at_ms ?? 0
      const incomingOlder =
        (prevSeq > 0 && nextSeq > 0 && nextSeq < prevSeq && nextTs <= prevTs) ||
        (prevSeq === nextSeq && prevTs > nextTs) ||
        (prevSeq > 0 && nextSeq === 0 && prevTs > nextTs)
      if (incomingOlder && prev.is_online === h.is_online) {
        keptAny = true
        return prevTs > 0
          ? { ...prev, age_ms: Math.max(0, serverMs - prevTs) }
          : prev
      }
      return h
    })
    if (!keptAny) return resp
    return {
      ...resp,
      hosts: mergedHosts,
      summary: computeFleetSummary(mergedHosts),
      server_time_ms: serverMs,
    }
  }

  async function refreshFleet(tenantId: string, live = true): Promise<void> {
    const seq = ++pollSeq
    if (!fleet.value) loading.value = true
    try {
      const rawResp = await fetchGpuFleet(tenantId, {
        live,
        intervalMs: live ? requestedIntervalMs.value : undefined,
      })
      if (seq !== pollSeq) return
      const resp = mergeNewerWsFrames(rawResp)
      trackChanges(resp)
      rebuildHostIndex(resp.hosts)
      fleet.value = resp
      if (resp.live_interval_ms === 0) {
        wsLive.value = false
        wsIntervalMs.value = 0
      }
      disabled.value = false
      error.value = null
      consecutiveFailures.value = 0
      nextRetryAt.value = 0
      lastPollOkAt.value = Date.now()
      // Keep open drawer cleanly synchronized without carrying stale removed fields.
      if (selectedHost.value) {
        const updated = resp.hosts.find((h) => h.agent_id === selectedHost.value!.agent_id)
        if (updated) {
          selectedHost.value = {
            ...updated,
            inventory: updated.inventory ?? selectedHost.value.inventory,
          }
        } else {
          selectedHost.value = null
        }
      }
    } catch (e) {
      if (seq !== pollSeq) return
      const status = (e as { status?: number }).status
      if (status === 404) {
        disabled.value = true
        error.value = null
      } else {
        consecutiveFailures.value += 1
        error.value = (e as Error).message
      }
    } finally {
      if (seq === pollSeq) loading.value = false
    }
  }

  function clearTimer() {
    if (pollTimer !== null) {
      clearTimeout(pollTimer)
      pollTimer = null
    }
  }

  function scheduleNextPoll() {
    clearTimer()
    if (!liveActive.value || !activeTenantId || disabled.value) return
    if (isTabHidden()) return
    const tid = activeTenantId
    const wsConnected = useWsStore().status === 'connected'
    const usingWsPush =
      wsLive.value &&
      wsConnected &&
      consecutiveFailures.value === 0 &&
      fleet.value?.live_interval_ms !== 0
    let delay: number
    if (consecutiveFailures.value > 0) {
      delay = BACKOFF_MS[Math.min(consecutiveFailures.value - 1, BACKOFF_MS.length - 1)]
      nextRetryAt.value = Date.now() + delay
    } else if (fleet.value?.live_interval_ms === 0) {
      delay = STANDING_POLL_MS
      nextRetryAt.value = 0
    } else if (usingWsPush) {
      // Real-time host frames arrive via `gpu:update` WS pushes; renew the
      // 45 s subscription TTL and reconcile full fleet membership every 15 s.
      delay = WS_RECONCILE_MS
      nextRetryAt.value = 0
    } else {
      delay = Math.max(500, fleet.value?.live_interval_ms ?? requestedIntervalMs.value)
      nextRetryAt.value = 0
    }
    pollTimer = setTimeout(async () => {
      if (!liveActive.value || activeTenantId !== tid) return
      if (isTabHidden()) return
      if (useWsStore().status === 'connected' && fleet.value?.live_interval_ms !== 0) {
        sendWsSubscribe(tid)
      }
      await refreshFleet(tid, fleet.value?.live_interval_ms !== 0)
      scheduleNextPoll()
    }, delay)
  }

  function startLivePolling(tenantId: string) {
    const switchingTenant = dataTenantId !== null && dataTenantId !== tenantId
    stopLivePolling()
    if (switchingTenant) resetTenantState()
    dataTenantId = tenantId
    activeTenantId = tenantId
    liveActive.value = true
    const wsStore = useWsStore()
    wsStatusStop = watch(
      () => wsStore.status,
      (nextStatus, prevStatus) => {
        if (!liveActive.value || !activeTenantId) return
        if (nextStatus === 'connected') {
          if (!isTabHidden()) {
            const live = fleet.value?.live_interval_ms !== 0
            if (live) sendWsSubscribe(activeTenantId)
            void refreshFleet(activeTenantId, live).then(() => scheduleNextPoll())
          }
        } else if (prevStatus === 'connected') {
          wsLive.value = false
          wsIntervalMs.value = null
          if (consecutiveFailures.value === 0 || pollTimer === null) {
            scheduleNextPoll()
          }
        }
      },
    )
    if (typeof document !== 'undefined') {
      visHandler = () => {
        if (document.visibilityState === 'visible' && liveActive.value && activeTenantId) {
          const live = fleet.value?.live_interval_ms !== 0
          if (live) sendWsSubscribe(activeTenantId)
          void refreshFleet(activeTenantId, live).then(() => scheduleNextPoll())
        } else {
          clearTimer()
          sendWsUnsubscribe()
        }
      }
      document.addEventListener('visibilitychange', visHandler)
    }
    const initialLive = fleet.value?.live_interval_ms !== 0 && !isTabHidden()
    if (initialLive) sendWsSubscribe(tenantId)
    void refreshFleet(tenantId, initialLive).then(() => scheduleNextPoll())
  }

  function stopLivePolling() {
    liveActive.value = false
    activeTenantId = null
    pollSeq += 1
    hostDetailSeq += 1
    clearTimer()
    sendWsUnsubscribe()
    if (wsStatusStop) {
      wsStatusStop()
      wsStatusStop = null
    }
    if (visHandler && typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', visHandler)
      visHandler = null
    }
  }

  async function openHostDetail(tenantId: string, agentId: string, range: GpuRange = '24h', uuid?: string) {
    const seq = ++hostDetailSeq
    try {
      const host = await fetchGpuHost(tenantId, agentId, true, requestedIntervalMs.value)
      if (seq !== hostDetailSeq) return
      selectedHost.value = host
    } catch {
      if (seq !== hostDetailSeq) return
      selectedHost.value = hosts.value.find((h) => h.agent_id === agentId) ?? null
    }
    if (seq !== hostDetailSeq) return
    await loadHostHistory(tenantId, agentId, range, uuid)
  }

  async function loadHostHistory(tenantId: string, agentId: string, range: GpuRange, uuid?: string) {
    const seq = ++historySeq
    historyLoading.value = true
    historyError.value = null
    try {
      const r = await fetchGpuHistory(tenantId, agentId, range, uuid)
      if (seq !== historySeq) return
      hostHistory.value = r.points ?? []
    } catch (e) {
      if (seq !== historySeq) return
      hostHistory.value = []
      historyError.value = (e as Error).message
    } finally {
      if (seq === historySeq) historyLoading.value = false
    }
  }

  async function loadUsers(tenantId: string, range: GpuRange = usersRange.value) {
    const seq = ++usersSeq
    usersRange.value = range
    usersLoading.value = true
    try {
      const r = await fetchGpuUsers(tenantId, range)
      if (seq !== usersSeq) return
      users.value = r.users ?? []
    } finally {
      if (seq === usersSeq) usersLoading.value = false
    }
  }

  async function loadAlertSettings(tenantId: string) {
    const seq = ++alertSettingsSeq
    alertsLoading.value = true
    try {
      const [rule, chs] = await Promise.all([
        fetchGpuAlertRules(tenantId),
        listGpuChannels(tenantId),
      ])
      if (seq !== alertSettingsSeq || dataTenantId !== tenantId) return
      alertRule.value = rule
      channels.value = chs
    } finally {
      if (seq === alertSettingsSeq) alertsLoading.value = false
    }
  }

  async function updateAlertRule(tenantId: string, rule: GpuAlertRule) {
    alertRule.value = await saveGpuAlertRules(tenantId, rule)
  }

  async function addChannel(tenantId: string, body: CreateGpuChannelReq) {
    const ch = await createGpuChannel(tenantId, body)
    channels.value = [ch, ...channels.value]
    return ch
  }

  async function updateChannel(tenantId: string, channelId: string, body: PatchGpuChannelReq) {
    const updated = await patchGpuChannel(tenantId, channelId, body)
    const idx = channels.value.findIndex((c) => c.id === channelId)
    if (idx !== -1) channels.value[idx] = updated
    return updated
  }

  async function removeChannel(tenantId: string, channelId: string) {
    await deleteGpuChannel(tenantId, channelId)
    channels.value = channels.value.filter((c) => c.id !== channelId)
  }

  async function sendTestChannel(tenantId: string, channelId: string): Promise<TestGpuChannelResp> {
    const res = await testGpuChannel(tenantId, channelId)
    channels.value = await listGpuChannels(tenantId)
    return res
  }

  return {
    fleet,
    hosts,
    summary,
    liveIntervalMs,
    loading,
    error,
    disabled,
    lastPollOkAt,
    consecutiveFailures,
    nextRetryAt,
    selectedHost,
    hostHistory,
    historyLoading,
    historyError,
    users,
    usersRange,
    usersLoading,
    alertRule,
    channels,
    alertsLoading,
    liveActive,
    requestedIntervalMs,
    wsLive,
    cardDeltas,
    recentChanges,
    clearRecentChanges,
    setRequestedIntervalMs,
    noteWsSubscribed,
    applyWsHostUpdate,
    refreshFleet,
    startLivePolling,
    stopLivePolling,
    openHostDetail,
    loadHostHistory,
    loadUsers,
    loadAlertSettings,
    updateAlertRule,
    addChannel,
    updateChannel,
    removeChannel,
    sendTestChannel,
  }
})
