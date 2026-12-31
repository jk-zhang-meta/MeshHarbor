// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Top-level Desktop Terminal Screen (`Terminal` / `终端与任务`) — Apple Sequoia HIG.
 *
 * Crisp 3-tab Apple Segmented Switcher:
 *  1. Sessions (会话中心) — Multi-tab & side-by-side split-pane `@xterm/xterm` workbench
 *  2. Exec Studio (批量执行与指令库) — Multi-host / @tag runner + Typed Snippets + Split Matrix
 *  3. Recordings & Search (录制回放与审计) — Two-Tier Search + Teleport-Style Replay Player
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Film, Plus, Terminal, TerminalSquare } from 'lucide-react'
import {
  desktopApi,
  isTauriRuntime,
  mergeExecSseEventsIntoJob,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type CreateExecJobInput,
  type DesktopDeviceItem,
  type ExecJobView,
  type ExecSnippet,
  type OpenSessionInput,
  type ReplaySessionBundle,
  type SessionPeekPreview,
  type SshSessionSummary,
  type TerminalBannerCode,
  type TwoTierSearchResponse,
  type WriterConflictDetail,
} from '@/platform'
import { isOwnNonGuestDevice } from '@/features/devices/DeviceInspectorDrawer'
import { readMockTerminalScenario } from '@/platform/mockTerminalData'
import { Badge, Button, PageHeader, SegmentedControl, useToast } from '@/design-system'
import { useI18n } from '@/lib/i18n'
import { useDesktopRouter } from '@/app/RouterContext'
import { terminalStreamManager } from './engine/terminalStreamManager'
import { SessionsWorkbench } from './SessionsWorkbench'
import { ExecStudioTab } from './ExecStudioTab'
import { RecordingsSearchTab } from './RecordingsSearchTab'
import {
  ExportRecordingDialog,
  KillConfirmDialog,
  NewSessionDialog,
  PeekPreviewDialog,
  SessionInspectorDrawer,
  SnippetParamFormDialog,
  SnippetsDrawer,
  WriterConflictDialog,
} from './TerminalModals'

type TerminalTabId = 'sessions' | 'exec' | 'recordings'

function classifyRemoteTargetError(
  err: unknown,
): { code: 'remote_target_unreachable' | 'remote_target_unsupported' | null; detail: string } {
  const detail = err instanceof Error ? err.message : String(err ?? '')
  const codeField =
    err && typeof err === 'object' && typeof (err as { code?: unknown }).code === 'string'
      ? String((err as { code?: unknown }).code)
      : ''
  const hay = `${codeField} ${detail}`.toLowerCase()
  if (hay.includes('remote_target_unreachable')) {
    return { code: 'remote_target_unreachable', detail }
  }
  if (hay.includes('remote_target_unsupported')) {
    return { code: 'remote_target_unsupported', detail }
  }
  return { code: null, detail }
}

interface HydratedExecJobEntry {
  job: ExecJobView
  listSeq: number
}

function isExecRunActive(status: string): boolean {
  const normalized = status.trim().toLowerCase()
  return (
    normalized === 'queued' ||
    normalized === 'pending' ||
    normalized === 'running' ||
    normalized === 'dispatching' ||
    normalized === 'dispatched' ||
    normalized === 'cancel_requested'
  )
}

function isExecJobActive(job: ExecJobView | undefined): boolean {
  if (!job) return false
  if (job.runs.length === 0) return !job.finished_at_ms
  return job.runs.some((r) => isExecRunActive(r.status))
}

function execJobAttemptSignature(job: ExecJobView | undefined): string {
  if (!job) return ''
  return job.runs
    .map((r) => `${r.agent_id}:${r.attempt_id.trim()}`)
    .sort()
    .join('|')
}

/**
 * Merge a primary (more authoritative) job view with a secondary (cached/prior)
 * view while strictly preserving execution-attempt boundaries: chunks from an
 * older `attempt_id` NEVER bleed into a newer `attempt_id` on the same `agent_id`.
 */
function mergeHydratedJob(primary: ExecJobView, secondary?: ExecJobView): ExecJobView {
  if (!secondary) return primary
  const primaryRuns = primary.runs.length > 0 ? primary.runs : secondary.runs
  const secByAttempt = new Map<string, ExecJobView['runs'][number]>()
  const secByAgentWithoutAttempt = new Map<string, ExecJobView['runs'][number]>()
  for (const r of secondary.runs) {
    const attId = r.attempt_id.trim()
    if (attId) {
      secByAttempt.set(attId, r)
    } else if (r.agent_id) {
      secByAgentWithoutAttempt.set(r.agent_id, r)
    }
  }
  const mergedRuns = primaryRuns.map((run) => {
    const attId = run.attempt_id.trim()
    const secMatch = attId
      ? secByAttempt.get(attId)
      : secByAgentWithoutAttempt.get(run.agent_id)
    if (!secMatch || secMatch.chunks.length === 0) {
      return run
    }
    const combined = [...run.chunks]
    for (const c of secMatch.chunks) {
      if (!combined.some((x) => x.stream === c.stream && x.stream_offset === c.stream_offset)) {
        combined.push(c)
      }
    }
    combined.sort((a, b) => a.stream_offset - b.stream_offset || a.ts_ms - b.ts_ms)
    return {
      ...run,
      chunks: combined,
    }
  })
  return {
    ...secondary,
    ...primary,
    runs: mergedRuns,
  }
}

export function TerminalPage() {
  const { tr } = useI18n()
  const toast = useToast()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()
  const queryClient = useQueryClient()
  const { params, setRouteParams } = useDesktopRouter()

  const initialTab: TerminalTabId =
    params.tab === 'exec'
      ? 'exec'
      : params.tab === 'recordings'
        ? 'recordings'
        : 'sessions'
  const [activeTab, setActiveTab] = useState<TerminalTabId>(initialTab)
  const [activeBanner, setActiveBanner] = useState<{
    code: TerminalBannerCode
    detail?: string
  } | null>(null)

  // Modal & Drawer state
  const [newSessionOpen, setNewSessionOpen] = useState(false)
  const [newSessionDefaultAgent, setNewSessionDefaultAgent] = useState<string | undefined>(
    undefined,
  )
  const [conflictSession, setConflictSession] = useState<SshSessionSummary | null>(null)
  const [conflictDetail, setConflictDetail] = useState<WriterConflictDetail | null>(null)
  const [killSession, setKillSession] = useState<SshSessionSummary | null>(null)
  const [inspectorSession, setInspectorSession] = useState<SshSessionSummary | null>(null)
  const [peekSession, setPeekSession] = useState<SshSessionSummary | null>(null)
  const [peekPreview, setPeekPreview] = useState<SessionPeekPreview | null>(null)
  const [exportSession, setExportSession] = useState<SshSessionSummary | null>(null)
  const [snippetsDrawerOpen, setSnippetsDrawerOpen] = useState(false)
  const [paramModalSnippet, setParamModalSnippet] = useState<ExecSnippet | null>(null)
  const [snippetDraft, setSnippetDraft] = useState<{
    snippet: ExecSnippet
    renderedCommand: string
    publicParams: Record<string, string>
    secretParams: Record<string, string>
  } | null>(null)

  // Recordings & Search state
  const [selectedReplay, setSelectedReplay] = useState<ReplaySessionBundle | null>(null)
  const [searchResult, setSearchResult] = useState<TwoTierSearchResponse | null>(null)
  const [searchLoading, setSearchLoading] = useState(false)
  const [hydratedJobsById, setHydratedJobsById] = useState<Record<string, HydratedExecJobEntry>>({})

  const epochRef = useRef(epoch)
  epochRef.current = epoch
  const execListSeqRef = useRef(0)
  const rawJobsRef = useRef<ExecJobView[]>([])
  const selectedExecJobIdRef = useRef<string | null>(null)
  const hydratedJobsByIdRef = useRef<Record<string, HydratedExecJobEntry>>({})
  hydratedJobsByIdRef.current = hydratedJobsById
  const hydratedJobFetchSeqRef = useRef<Record<string, number>>({})
  const deepLinkHandledRef = useRef<string>('')
  const autoOpenedSessionRef = useRef<number>(-1)

  // Clear per-account hydrated historical exec job cache immediately on epoch change!
  useEffect(() => {
    setHydratedJobsById({})
    hydratedJobsByIdRef.current = {}
    hydratedJobFetchSeqRef.current = {}
    selectedExecJobIdRef.current = null
    execListSeqRef.current = 0
    setNewSessionOpen(false)
    setNewSessionDefaultAgent(undefined)
  }, [epoch])

  const statusQuery = useQuery({
    queryKey: queryKeys.daemon.status(epoch),
    queryFn: () => desktopApi.daemon.getStatus(),
    staleTime: 10_000,
  })
  const tenantId = statusQuery.data?.tenant_id ?? undefined

  // Default Terminal screen strictly queries own non-guest devices ONLY.
  const devicesQuery = useQuery({
    queryKey: queryKeys.daemon.devicesPage(epoch, 1, 100, 'own'),
    queryFn: () => desktopApi.daemon.getDevicesPage(1, 100, 'own'),
    staleTime: 10_000,
  })

  const sessionsQuery = useQuery({
    queryKey: queryKeys.terminal.sessions(epoch),
    queryFn: () => desktopApi.terminal.listSessions(tenantId),
    refetchInterval: visible ? 10_000 : false,
  })

  const nativeAppsQuery = useQuery({
    queryKey: queryKeys.terminal.nativeApps(epoch),
    queryFn: () => desktopApi.terminal.listNativeApps(),
    staleTime: 60_000,
  })

  const execJobsQuery = useQuery({
    queryKey: queryKeys.terminal.execJobs(epoch),
    queryFn: async () => {
      const startEpoch = epochRef.current
      const list = await desktopApi.terminal.listExecJobs(tenantId)
      if (epochRef.current !== startEpoch) {
        return list
      }
      execListSeqRef.current += 1
      const listSeq = execListSeqRef.current

      if (list.length === 0 || !desktopApi.terminal.getExecJobOutput) {
        return list
      }

      const targetsToRefresh = new Set<string>()
      // Board C P1 #10: hydrate real SSE OutputChunk logs for the latest job in Tauri mode.
      if (isTauriRuntime()) {
        targetsToRefresh.add(list[0]!.job_id)
      }

      // Board C P2 #2: also refresh output during polling for the currently selected job
      // whenever it is non-terminal, just transitioned out of an active state (so final
      // output is never missed), or its active attempt IDs changed.
      const selectedId = selectedExecJobIdRef.current
      if (selectedId) {
        const selectedInList = list.find((j) => j.job_id === selectedId)
        if (selectedInList) {
          const prevSelected =
            hydratedJobsByIdRef.current[selectedId]?.job ??
            rawJobsRef.current.find((j) => j.job_id === selectedId)
          const activeNow = isExecJobActive(selectedInList)
          const activePreviously = isExecJobActive(prevSelected)
          const attemptChanged =
            Boolean(prevSelected) &&
            execJobAttemptSignature(selectedInList) !== execJobAttemptSignature(prevSelected)
          if (activeNow || activePreviously || attemptChanged) {
            targetsToRefresh.add(selectedId)
          }
        }
      }

      if (targetsToRefresh.size === 0) {
        return list
      }

      const refreshedById = new Map<string, ExecJobView>()
      await Promise.all(
        Array.from(targetsToRefresh).map(async (jobId) => {
          const listedJob = list.find((j) => j.job_id === jobId)
          if (!listedJob) return
          const prevJob =
            hydratedJobsByIdRef.current[jobId]?.job ??
            rawJobsRef.current.find((j) => j.job_id === jobId)
          try {
            let authoritativeBase = listedJob
            if (listedJob.runs.length === 0 && desktopApi.terminal.getExecJobDetail) {
              const detail = await desktopApi.terminal.getExecJobDetail(jobId, tenantId)
              if (epochRef.current !== startEpoch) return
              if (detail) {
                authoritativeBase = detail
              }
            }
            const sseEvents = await desktopApi.terminal.getExecJobOutput!(jobId, tenantId)
            if (epochRef.current !== startEpoch) return
            // Strictly isolate chunks by attempt_id when carrying over prior chunks and merging SSE events.
            const carried = mergeHydratedJob(authoritativeBase, prevJob)
            const merged =
              sseEvents.length > 0 ? mergeExecSseEventsIntoJob(carried, sseEvents) : carried
            refreshedById.set(jobId, merged)
          } catch {
            /* preserve job metadata when stream is unavailable */
          }
        }),
      )

      if (epochRef.current !== startEpoch || refreshedById.size === 0) {
        return list
      }

      if (selectedId && refreshedById.has(selectedId)) {
        const updatedSelected = refreshedById.get(selectedId)!
        setHydratedJobsById((prev) => {
          const existing = prev[selectedId]
          if (existing && existing.listSeq > listSeq) {
            return prev
          }
          return {
            ...prev,
            [selectedId]: {
              job: existing ? mergeHydratedJob(updatedSelected, existing.job) : updatedSelected,
              listSeq,
            },
          }
        })
      }

      return list.map((j) => refreshedById.get(j.job_id) ?? j)
    },
    refetchInterval: visible && activeTab === 'exec' ? 6_000 : false,
  })

  const snippetsQuery = useQuery({
    queryKey: queryKeys.terminal.snippets(epoch),
    queryFn: () => desktopApi.terminal.listSnippets(tenantId),
    staleTime: 15_000,
  })

  const sessions = sessionsQuery.data ?? []
  const devices = useMemo(
    () => (devicesQuery.data?.items ?? []).filter(isOwnNonGuestDevice),
    [devicesQuery.data?.items],
  )
  // Scoped explicit target passed via SuperadminPage deep-link (`?openDevice=` or `?target=`).
  // Never persisted into the default own-device list.
  const deepLinkDevice = useMemo<DesktopDeviceItem | null>(() => {
    const targetId = (params.openDevice || params.target || '').trim()
    if (!targetId) return null
    if (devices.some((d) => d.id === targetId)) return null
    return {
      id: targetId,
      name: params.targetName?.trim() || targetId,
      display_name: params.targetName?.trim() || null,
      os: params.targetOs?.trim() || undefined,
      tenant_id: params.targetTenant?.trim() || null,
      is_online: true,
      presence: 'online',
      status: 'online',
      is_cross_tenant: true,
    }
  }, [devices, params.openDevice, params.target, params.targetName, params.targetOs, params.targetTenant])
  const execDevices = useMemo(
    () =>
      deepLinkDevice && params.target === deepLinkDevice.id
        ? [deepLinkDevice, ...devices]
        : devices,
    [deepLinkDevice, devices, params.target],
  )
  const nativeApps = nativeAppsQuery.data ?? []
  const rawJobs = execJobsQuery.data ?? []
  rawJobsRef.current = rawJobs
  const currentListSeq = execListSeqRef.current
  const jobs = useMemo(
    () =>
      rawJobs.map((j) => {
        const entry = hydratedJobsById[j.job_id]
        if (!entry) return j
        return entry.listSeq >= currentListSeq
          ? mergeHydratedJob(entry.job, j)
          : mergeHydratedJob(j, entry.job)
      }),
    [rawJobs, hydratedJobsById, currentListSeq],
  )
  const snippets = snippetsQuery.data ?? []

  // Board C P1 #4 & Round 3 #2: actively retrieve authoritative job detail AND
  // stored output chunks whenever ANY historical or active job is selected or
  // rerun, strictly isolating output by `attempt_id`!
  const handleSelectExecJob = useCallback(
    async (jobId: string) => {
      if (!jobId) return
      selectedExecJobIdRef.current = jobId
      const startEpoch = epochRef.current
      const startTenant = tenantId
      const seq = (hydratedJobFetchSeqRef.current[jobId] ?? 0) + 1
      hydratedJobFetchSeqRef.current[jobId] = seq

      const [detailRes, outputRes] = await Promise.allSettled([
        desktopApi.terminal.getExecJobDetail
          ? desktopApi.terminal.getExecJobDetail(jobId, startTenant)
          : Promise.resolve(null),
        desktopApi.terminal.getExecJobOutput
          ? desktopApi.terminal.getExecJobOutput(jobId, startTenant)
          : Promise.resolve([]),
      ])
      if (
        epochRef.current !== startEpoch ||
        hydratedJobFetchSeqRef.current[jobId] !== seq
      ) {
        return
      }

      const fetchedDetail = detailRes.status === 'fulfilled' ? detailRes.value : null
      const fetchedEvents = outputRes.status === 'fulfilled' ? outputRes.value : []

      setHydratedJobsById((prev) => {
        const prevJob = prev[jobId]?.job
        const base =
          fetchedDetail ??
          prevJob ??
          rawJobsRef.current.find((j) => j.job_id === jobId)
        if (!base) return prev
        // Fetched detail is authoritative; only carry over prior chunks whose attempt_id matches!
        const priorMerged = prevJob && fetchedDetail ? mergeHydratedJob(fetchedDetail, prevJob) : base
        const nextJob =
          fetchedEvents.length > 0
            ? mergeExecSseEventsIntoJob(priorMerged, fetchedEvents)
            : priorMerged
        return {
          ...prev,
          [jobId]: { job: nextJob, listSeq: execListSeqRef.current },
        }
      })
    },
    [tenantId],
  )

  // Sync external URL `?tab=` changes cleanly.
  useEffect(() => {
    if (params.tab === 'exec' || params.tab === 'recordings' || params.tab === 'sessions') {
      setActiveTab(params.tab)
    }
  }, [params.tab])

  const handleOpenSession = useCallback(
    async (session: SshSessionSummary, opts?: { inSplit?: boolean }) => {
      if (session.connectivity_state === 'offline') {
        setActiveBanner({ code: 'offline_host' })
      } else if (session.recording_unavailable_reason === 'zero_local_blob_budget') {
        setActiveBanner({ code: 'zero_local_blob_budget' })
      }
      try {
        await terminalStreamManager.openOrFocusSession(session, { inSplit: opts?.inSplit })
      } catch (err) {
        const classified = classifyRemoteTargetError(err)
        if (classified.code) {
          setActiveBanner({ code: classified.code, detail: classified.detail })
        }
        toast.error(classified.detail || tr('无法打开终端流', 'Failed to open terminal stream'))
      }
    },
    [toast, tr],
  )

  // Auto-open the first live session once per accountEpoch so workbench opens immediately ready.
  useEffect(() => {
    if (sessions.length === 0) return
    if (autoOpenedSessionRef.current === epoch) return
    const snap = terminalStreamManager.getSnapshot()
    if (snap.openTabIds.length > 0) {
      autoOpenedSessionRef.current = epoch
      return
    }
    autoOpenedSessionRef.current = epoch
    const first = sessions.find((s) => s.process_state === 'running') ?? sessions[0]!
    void handleOpenSession(first).then(() => {
      if (readMockTerminalScenario() === 'webgl-loss') {
        terminalStreamManager.handleWebglContextLoss(first.session_id, 'webglcontextlost')
        setActiveBanner({ code: 'webgl_fallback' })
      }
    })
  }, [sessions, epoch, handleOpenSession])

  // Load initial replay & search hits when entering Recordings & Search tab.
  useEffect(() => {
    if (activeTab !== 'recordings' || sessions.length === 0) return
    if (!selectedReplay) {
      const target = sessions[0]!
      void desktopApi.terminal
        .getReplay(target.session_id, tenantId)
        .then((bundle) => setSelectedReplay(bundle))
        .catch(() => {})
    }
    if (!searchResult) {
      void desktopApi.terminal
        .searchSessions('nvidia-smi', tenantId)
        .then((res) => setSearchResult(res))
        .catch(() => {})
    }
  }, [activeTab, sessions, selectedReplay, searchResult, tenantId])

  // Handle cross-screen deep-links & deterministic Playwright scenario params.
  useEffect(() => {
    const sig = JSON.stringify(params)
    if (sig === deepLinkHandledRef.current || (sessions.length === 0 && devices.length === 0)) {
      return
    }
    deepLinkHandledRef.current = sig

    if (params.openDevice) {
      const existing = sessions.find((s) => s.agent_id === params.openDevice)
      if (existing) {
        void handleOpenSession(existing)
      } else {
        setNewSessionDefaultAgent(params.openDevice)
        setNewSessionOpen(true)
      }
    }
    if (params.split === '1' && sessions.length >= 2) {
      void handleOpenSession(sessions[0]!).then(() =>
        handleOpenSession(sessions[1]!, { inSplit: true }),
      )
    }
    if (params.banner) {
      const b = params.banner as TerminalBannerCode
      setActiveBanner({ code: b })
      if (b === 'webgl_fallback' && sessions[0]) {
        void handleOpenSession(sessions[0]).then(() => {
          terminalStreamManager.handleWebglContextLoss(sessions[0]!.session_id, 'webglcontextlost')
        })
      }
    }
    if (params.modal === 'new') setNewSessionOpen(true)
    if (params.modal === 'conflict' && sessions[0]) {
      setConflictSession(sessions[0])
      setConflictDetail({
        session_id: sessions[0].session_id,
        holder_device: sessions[0].writer_device ?? 'macbook-pro-m4',
        holder_principal: sessions[0].writer_principal ?? 'alex@meshharbor.dev',
        writer_gen: sessions[0].writer_gen,
        active_binding_connected: true,
        idle_secs: 14,
      })
    }
    if (params.modal === 'kill' && sessions[0]) setKillSession(sessions[0])
    if (params.modal === 'export' && sessions[0]) setExportSession(sessions[0])
    if (params.modal === 'params' && snippets[1]) setParamModalSnippet(snippets[1])
    if (params.drawer === 'inspector' && sessions[0]) setInspectorSession(sessions[0])
    if (params.drawer === 'snippets') setSnippetsDrawerOpen(true)
    if (params.peek === '1' && sessions[0]) {
      setPeekSession(sessions[0])
      void desktopApi.terminal
        .peekSession(sessions[0].session_id, tenantId)
        .then(setPeekPreview)
        .catch(() => {})
    }
    if (params.reconnecting === '1' && sessions[0]) {
      void handleOpenSession(sessions[0]).then(() => {
        terminalStreamManager.setReconnecting(sessions[0]!.session_id, true)
      })
    }
  }, [params, sessions, devices, snippets, tenantId, handleOpenSession])

  const liveCount = useMemo(
    () => sessions.filter((s) => s.process_state === 'running').length,
    [sessions],
  )

  const handleTabChange = (next: TerminalTabId) => {
    setActiveTab(next)
    setRouteParams({ tab: next })
  }

  const handleCreateSession = async (input: OpenSessionInput) => {
    const startEpoch = epochRef.current
    try {
      const targetTenantId =
        deepLinkDevice && input.agent_id === deepLinkDevice.id && deepLinkDevice.tenant_id
          ? deepLinkDevice.tenant_id
          : undefined
      const created = await desktopApi.terminal.openSession(
        targetTenantId ? { ...input, tenant_id: targetTenantId } : input,
      )
      if (epochRef.current !== startEpoch) return
      await queryClient.invalidateQueries({ queryKey: queryKeys.terminal.sessions(epoch) })
      await handleOpenSession(created)
      toast.success(
        tr(`已创建会话 ${created.name || created.short_id}`, `Opened ${created.name || created.short_id}`),
      )
    } catch (err) {
      if (epochRef.current !== startEpoch) return
      const classified = classifyRemoteTargetError(err)
      if (classified.code) {
        setActiveBanner({ code: classified.code, detail: classified.detail })
      }
      toast.error(
        classified.detail ||
          tr('无法在目标主机创建终端会话', 'Failed to open terminal session on target device'),
      )
      throw err
    }
  }

  const handleNativeHandoff = async (session: SshSessionSummary) => {
    try {
      const tx = await desktopApi.terminal.createNativeHandoff(
        session.session_id,
        session.writer_gen,
        {
          agentId: session.agent_id,
          hostIncarnation: session.host_incarnation,
          principalId: session.principal_id,
        },
      )
      const launch = await desktopApi.terminal.launchNativeHandoff(tx.handoff_id, 'auto')
      if (!launch.ok) {
        toast.error(
          launch.error ||
            tr('原生终端启动失败，已保留内置写入控制权', 'Native launch failed; embedded writer kept'),
        )
        return
      }
      const status = await desktopApi.terminal.queryNativeHandoffStatus(
        tx.handoff_id,
        session.principal_id,
      )
      if (status.state === 'committed') {
        terminalStreamManager.setRole(session.session_id, 'observer', status.new_writer_gen)
        toast.success(
          tr(
            `已以无凭据事务移交至 ${launch.launched_app} (writer_gen=${status.new_writer_gen ?? session.writer_gen + 1})`,
            `Handed off to ${launch.launched_app} (writer_gen=${status.new_writer_gen ?? session.writer_gen + 1})`,
          ),
        )
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : tr('原生终端移交失败', 'Native handoff failed'))
    }
  }

  const handleControlAction = async (
    session: SshSessionSummary,
    action: 'handoff' | 'steal' | 'watch',
  ) => {
    try {
      const outcome = await desktopApi.terminal.controlSession({
        session_id: session.session_id,
        agent_id: session.agent_id,
        host_incarnation: session.host_incarnation,
        action,
        expected_writer_gen: session.writer_gen,
      })
      if (outcome.status === 'quiescence_pending') {
        setActiveBanner({ code: 'QuiescencePending', detail: outcome.message })
        return
      }
      if (outcome.status === 'request_expired') {
        setActiveBanner({ code: 'RequestExpired', detail: outcome.message })
        return
      }
      terminalStreamManager.setRole(
        session.session_id,
        action === 'watch' ? 'observer' : 'writer',
        outcome.writer_gen,
      )
      await queryClient.invalidateQueries({ queryKey: queryKeys.terminal.sessions(epoch) })
      toast.success(
        action === 'watch'
          ? tr('已切换为只读观察者', 'Joined as read-only watcher')
          : tr(`已获取写入控制权 (gen ${outcome.writer_gen ?? session.writer_gen + 1})`, `Acquired writer seat (gen ${outcome.writer_gen ?? session.writer_gen + 1})`),
      )
    } catch (err) {
      const classified = classifyRemoteTargetError(err)
      if (classified.code) {
        setActiveBanner({ code: classified.code, detail: classified.detail })
      }
      toast.error(classified.detail || tr('控制操作失败', 'Control action failed'))
    }
  }

  const handleRunExecJob = async (input: CreateExecJobInput) => {
    const effectiveTenantId =
      deepLinkDevice?.tenant_id &&
      input.target_agent_ids.length === 1 &&
      input.target_agent_ids[0] === deepLinkDevice.id
        ? deepLinkDevice.tenant_id
        : tenantId
    let created = await desktopApi.terminal.createExecJob(input, effectiveTenantId)
    selectedExecJobIdRef.current = created.job_id
    if (isTauriRuntime() && desktopApi.terminal.getExecJobOutput) {
      try {
        const sseEvents = await desktopApi.terminal.getExecJobOutput(
          created.job_id,
          effectiveTenantId,
        )
        if (sseEvents.length > 0) {
          created = mergeExecSseEventsIntoJob(created, sseEvents)
        }
      } catch {
        /* ignore transient output fetch failure */
      }
    }
    await queryClient.invalidateQueries({ queryKey: queryKeys.terminal.execJobs(epoch) })
    const failedRun = created.runs.find((r) => r.exit_code !== null && r.exit_code !== 0)
    if (failedRun) {
      void desktopApi.terminal.notifyCompletion({
        dedup_key: `${created.job_id}:${failedRun.attempt_id}`,
        title: `Fleet Exec · ${created.title}`,
        body: `${failedRun.device_name} exited with code ${failedRun.exit_code}`,
        duration_ms: failedRun.duration_ms,
        exit_code: failedRun.exit_code,
        job_id: created.job_id,
      })
    }
    toast.success(tr(`已下发至 ${created.runs.length} 台主机`, `Dispatched to ${created.runs.length} hosts`))
    return created
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3.5" data-testid="terminal-page">
      <PageHeader
        title={tr('终端与任务', 'Terminal')}
        subtitle={tr(
          '持久化多端 SSH 会话控制面、类型化批量执行与受限录制回放',
          'Durable SSH session control plane, typed Fleet Exec studio, and restricted replay',
        )}
        badge={
          <Badge tone="success" size="xs" mono>
            {tr(`${liveCount} 活跃`, `${liveCount} Live`)}
          </Badge>
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <SegmentedControl
              value={activeTab}
              onChange={handleTabChange}
              size="md"
              testId="terminal-tab-switcher"
              ariaLabel={tr('终端工作区切换', 'Terminal section switcher')}
              options={[
                {
                  value: 'sessions',
                  label: tr('会话中心', 'Sessions'),
                  icon: <TerminalSquare className="h-3.5 w-3.5" />,
                  testId: 'terminal-seg-sessions',
                },
                {
                  value: 'exec',
                  label: tr('批量执行', 'Exec Studio'),
                  icon: <Terminal className="h-3.5 w-3.5" />,
                  testId: 'terminal-seg-exec',
                },
                {
                  value: 'recordings',
                  label: tr('录制与检索', 'Recordings & Search'),
                  icon: <Film className="h-3.5 w-3.5" />,
                  testId: 'terminal-seg-recordings',
                },
              ]}
            />

            {activeTab === 'sessions' && (
              <Button
                variant="primary"
                size="sm"
                icon={<Plus className="h-3.5 w-3.5" />}
                data-testid="btn-new-session"
                onClick={() => {
                  setNewSessionDefaultAgent(undefined)
                  setNewSessionOpen(true)
                }}
              >
                {tr('新建会话', 'New Session')}
              </Button>
            )}
          </div>
        }
      />

      {activeTab === 'sessions' && (
        <SessionsWorkbench
          sessions={sessions}
          nativeApps={nativeApps}
          activeBanner={activeBanner}
          onDismissBanner={() => setActiveBanner(null)}
          onOpenNewSession={() => setNewSessionOpen(true)}
          onOpenSession={handleOpenSession}
          onOpenNativeHandoff={handleNativeHandoff}
          onOpenWriterConflict={(sess) => {
            setConflictSession(sess)
            setConflictDetail({
              session_id: sess.session_id,
              holder_device: sess.writer_device ?? 'macbook-pro-m4',
              holder_principal: sess.writer_principal ?? 'alex@meshharbor.dev',
              writer_gen: sess.writer_gen,
              active_binding_connected: true,
              idle_secs: 18,
            })
          }}
          onToggleWatch={async (sess) => {
            const cur = terminalStreamManager.getSnapshot().panes[sess.session_id]
            const nextRole = cur?.role === 'writer' ? 'watch' : 'handoff'
            await handleControlAction(sess, nextRole)
          }}
          onSendSignal={async (sess, sig) => {
            await desktopApi.terminal.controlSession({
              session_id: sess.session_id,
              agent_id: sess.agent_id,
              host_incarnation: sess.host_incarnation,
              action: 'signal',
              signal: sig,
            })
            toast.info(tr(`已发送 SIG${sig} 至 ${sess.name || sess.short_id}`, `Sent SIG${sig} to ${sess.name || sess.short_id}`))
          }}
          onRequestKill={(sess) => setKillSession(sess)}
          onRequestPeek={async (sess) => {
            setPeekSession(sess)
            const preview = await desktopApi.terminal.peekSession(sess.session_id, tenantId)
            setPeekPreview(preview)
          }}
          onOpenInspector={(sess) => setInspectorSession(sess)}
        />
      )}

      {activeTab === 'exec' && (
        <ExecStudioTab
          devices={execDevices}
          jobs={jobs}
          snippets={snippets}
          preselectedTargetId={params.target}
          selectedSnippetDraft={snippetDraft}
          onClearSnippetDraft={() => setSnippetDraft(null)}
          onOpenSnippetsDrawer={() => setSnippetsDrawerOpen(true)}
          onOpenSnippetParamModal={(snip) => setParamModalSnippet(snip)}
          onRunJob={handleRunExecJob}
          onSelectJob={handleSelectExecJob}
          onRerunJob={async (jobId, includeUnknown) => {
            const rerunJob = await desktopApi.terminal.rerunExecJob(
              { job_id: jobId, include_unknown: includeUnknown },
              tenantId,
            )
            // Replace cached hydration immediately with the new rerun attempts so
            // previous attempt chunks are cleared and cannot contaminate the rerun!
            setHydratedJobsById((prev) => ({
              ...prev,
              [jobId]: { job: rerunJob, listSeq: execListSeqRef.current },
            }))
            await queryClient.invalidateQueries({ queryKey: queryKeys.terminal.execJobs(epoch) })
            void handleSelectExecJob(jobId)
            toast.success(
              includeUnknown
                ? tr('已重新调度失败与 Unknown 目标', 'Re-ran failed and unknown targets')
                : tr('已重新调度失败目标', 'Re-ran failed targets'),
            )
          }}
        />
      )}

      {activeTab === 'recordings' && (
        <RecordingsSearchTab
          sessions={sessions}
          selectedReplay={selectedReplay}
          searchResult={searchResult}
          searchLoading={searchLoading}
          onSelectRecording={async (sessionId) => {
            const bundle = await desktopApi.terminal.getReplay(sessionId, tenantId)
            setSelectedReplay(bundle)
          }}
          onRunSearch={async (q) => {
            setSearchLoading(true)
            try {
              const res = await desktopApi.terminal.searchSessions(q, tenantId)
              setSearchResult(res)
            } finally {
              setSearchLoading(false)
            }
          }}
          onTogglePin={async (sess) => {
            try {
              await desktopApi.terminal.pinSession(sess.session_id, !sess.pinned, tenantId)
              await queryClient.invalidateQueries({ queryKey: queryKeys.terminal.sessions(epoch) })
              const refreshed = await desktopApi.terminal.getReplay(sess.session_id, tenantId)
              setSelectedReplay(refreshed)
            } catch (err) {
              const msg = err instanceof Error ? err.message : ''
              if (msg.includes('PinQuotaExceeded')) {
                setActiveBanner({ code: 'PinQuotaExceeded', detail: msg })
              }
              toast.error(msg || tr('固定状态更新失败', 'Failed to update pin'))
            }
          }}
          onDeleteRecording={async (sess) => {
            await desktopApi.terminal.deleteSession(sess.session_id, tenantId)
            await queryClient.invalidateQueries({ queryKey: queryKeys.terminal.sessions(epoch) })
            if (selectedReplay?.session.session_id === sess.session_id) {
              setSelectedReplay(null)
            }
            toast.info(tr(`已删除录制 ${sess.name || sess.short_id}`, `Deleted ${sess.name || sess.short_id}`))
          }}
          onOpenExportModal={(sess) => setExportSession(sess)}
        />
      )}

      {/* Modals & Drawers */}
      <NewSessionDialog
        open={newSessionOpen}
        onOpenChange={(nextOpen) => {
          setNewSessionOpen(nextOpen)
          if (!nextOpen) {
            setNewSessionDefaultAgent(undefined)
          }
        }}
        devices={devices}
        extraTargetDevice={
          deepLinkDevice && newSessionDefaultAgent === deepLinkDevice.id
            ? deepLinkDevice
            : undefined
        }
        defaultAgentId={newSessionDefaultAgent}
        onSubmit={handleCreateSession}
      />

      <WriterConflictDialog
        open={Boolean(conflictSession)}
        onOpenChange={(open) => {
          if (!open) {
            setConflictSession(null)
            setConflictDetail(null)
          }
        }}
        conflict={conflictDetail}
        sessionLabel={conflictSession?.name || conflictSession?.short_id || ''}
        onHandoff={() => {
          if (conflictSession) void handleControlAction(conflictSession, 'handoff')
        }}
        onSteal={() => {
          if (conflictSession) void handleControlAction(conflictSession, 'steal')
        }}
        onWatch={() => {
          if (conflictSession) void handleControlAction(conflictSession, 'watch')
        }}
      />

      <KillConfirmDialog
        open={Boolean(killSession)}
        onOpenChange={(open) => {
          if (!open) setKillSession(null)
        }}
        session={killSession}
        onConfirmKill={async (force) => {
          if (!killSession) return
          await desktopApi.terminal.controlSession({
            session_id: killSession.session_id,
            agent_id: killSession.agent_id,
            host_incarnation: killSession.host_incarnation,
            action: 'kill',
            force,
          })
          terminalStreamManager.closeTab(killSession.session_id)
          await queryClient.invalidateQueries({ queryKey: queryKeys.terminal.sessions(epoch) })
          toast.info(tr(`已终止会话 ${killSession.name || killSession.short_id}`, `Terminated ${killSession.name || killSession.short_id}`))
        }}
      />

      <ExportRecordingDialog
        open={Boolean(exportSession)}
        onOpenChange={(open) => {
          if (!open) setExportSession(null)
        }}
        session={exportSession}
        onExport={(fmt) =>
          desktopApi.terminal.exportRecording(exportSession!.session_id, fmt, tenantId)
        }
      />

      <SessionInspectorDrawer
        open={Boolean(inspectorSession)}
        onOpenChange={(open) => {
          if (!open) setInspectorSession(null)
        }}
        session={inspectorSession}
        onTogglePin={async (pinned) => {
          if (!inspectorSession) return
          const updated = await desktopApi.terminal.pinSession(
            inspectorSession.session_id,
            pinned,
            tenantId,
          )
          setInspectorSession(updated)
          await queryClient.invalidateQueries({ queryKey: queryKeys.terminal.sessions(epoch) })
        }}
        onOpenExport={() => {
          if (inspectorSession) setExportSession(inspectorSession)
        }}
      />

      <SnippetsDrawer
        open={snippetsDrawerOpen}
        onOpenChange={setSnippetsDrawerOpen}
        snippets={snippets}
        onUseSnippet={(snip) => {
          setSnippetsDrawerOpen(false)
          if (snip.params.length > 0) {
            setParamModalSnippet(snip)
          } else {
            setSnippetDraft({
              snippet: snip,
              renderedCommand: snip.command_template,
              publicParams: {},
              secretParams: {},
            })
            setActiveTab('exec')
          }
        }}
        onSaveSnippet={async (snip) => {
          await desktopApi.terminal.saveSnippet(snip, tenantId)
          await queryClient.invalidateQueries({ queryKey: queryKeys.terminal.snippets(epoch) })
          toast.success(tr(`已保存指令「${snip.name}」`, `Saved snippet "${snip.name}"`))
        }}
        onDeleteSnippet={async (id) => {
          await desktopApi.terminal.deleteSnippet(id, tenantId)
          await queryClient.invalidateQueries({ queryKey: queryKeys.terminal.snippets(epoch) })
        }}
      />

      <SnippetParamFormDialog
        open={Boolean(paramModalSnippet)}
        onOpenChange={(open) => {
          if (!open) setParamModalSnippet(null)
        }}
        snippet={paramModalSnippet}
        onApply={(draft) => {
          setSnippetDraft(draft)
          setActiveTab('exec')
          toast.success(tr(`已载入参数化指令「${draft.snippet.name}」`, `Loaded "${draft.snippet.name}"`))
        }}
      />

      <PeekPreviewDialog
        open={Boolean(peekSession && peekPreview)}
        onOpenChange={(open) => {
          if (!open) {
            setPeekSession(null)
            setPeekPreview(null)
          }
        }}
        preview={peekPreview}
        session={peekSession}
        onAttach={() => {
          if (peekSession) void handleOpenSession(peekSession)
        }}
      />
    </div>
  )
}

export default TerminalPage
