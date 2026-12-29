<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-4" data-testid="web-terminal-hub">
    <div class="d-flex flex-wrap align-center justify-space-between ga-3 mb-4">
      <div>
        <div class="d-flex align-center ga-2">
          <h1 class="text-h5 font-weight-bold">{{ t('mh.terminal.title') }}</h1>
          <v-chip size="x-small" color="success" variant="tonal">
            {{ liveCount }} {{ t('mh.terminal.live') }}
          </v-chip>
        </div>
        <div class="text-body-2 text-medium-emphasis">
          {{ t('mh.terminal.subtitle') }}
        </div>
      </div>

      <v-btn-toggle
        v-model="activeTab"
        mandatory
        color="primary"
        variant="outlined"
        density="compact"
        data-testid="web-terminal-tabs"
      >
        <v-btn value="sessions" prepend-icon="mdi-console" data-testid="web-tab-sessions">
          {{ t('mh.terminal.tabSessions') }}
        </v-btn>
        <v-btn value="exec" prepend-icon="mdi-flash-outline" data-testid="web-tab-exec">
          {{ t('mh.terminal.tabExec') }}
        </v-btn>
        <v-btn value="recordings" prepend-icon="mdi-filmstrip" data-testid="web-tab-recordings">
          {{ t('mh.terminal.tabRecordings') }}
        </v-btn>
      </v-btn-toggle>
    </div>

    <v-alert
      v-if="bannerMessage && activeTab !== 'sessions'"
      :type="bannerTone"
      variant="tonal"
      closable
      density="compact"
      class="mb-3"
      data-testid="web-terminal-global-banner"
      @click:close="bannerMessage = null"
    >
      {{ bannerMessage }}
    </v-alert>

    <TerminalSessionsTab
      v-if="activeTab === 'sessions'"
      :tenant-id="tenantId"
      :sessions="sessions"
      :banner-message="bannerMessage"
      :banner-tone="bannerTone"
      @open-session="openSession"
      @control-session="handleControlSession"
      @kill-session="handleKillSession"
      @clear-banner="bannerMessage = null"
    />

    <TerminalExecStudio
      v-else-if="activeTab === 'exec'"
      :sessions="sessions"
      :jobs="jobs"
      :snippets="snippets"
      @run-job="handleRunJob"
      @rerun-job="handleRerunJob"
      @select-job="handleSelectJob"
    />

    <TerminalReplayStudio
      v-else
      :tenant-id="tenantId"
      :sessions="sessions"
      :search-result="searchResult"
      @search="handleSearch"
      @pin-session="handlePinSession"
      @export-session="handleExport"
    />
  </v-container>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import {
  applyExecSseEventToJob,
  controlDirectorySession,
  createFleetExecJob,
  decodeBase64ToBytes,
  deleteDirectorySession,
  exportDirectoryRecording,
  getFleetExecJob,
  isExecRunTerminal,
  listDirectorySessions,
  listFleetExecJobs,
  listFleetSnippets,
  pinDirectorySession,
  rerunFleetExecJob,
  searchDirectorySessions,
  streamFleetExecJobOutput,
  type WebExecJob,
  type WebExecSnippet,
  type WebSnippetMode,
  type WebTerminalSession,
  type WebTwoTierSearchResponse,
} from '@/api/terminal'
import { useAgentStore } from '@/stores/agents'
import { usePlatformStore } from '@/stores/platform'
import { webTerminalStreamManager } from '@/components/terminal/terminalStreamManager'
import TerminalSessionsTab from '@/components/terminal/TerminalSessionsTab.vue'
import TerminalExecStudio from '@/components/terminal/TerminalExecStudio.vue'
import TerminalReplayStudio from '@/components/terminal/TerminalReplayStudio.vue'

const route = useRoute()
const { t } = useI18n()
const platformStore = usePlatformStore()
const agentsStore = useAgentStore()

const tenantId = computed(() => String(route.params.tenantId || 'default'))
const activeTab = ref<'sessions' | 'exec' | 'recordings'>('sessions')
const sessions = ref<WebTerminalSession[]>([])
const jobs = ref<WebExecJob[]>([])
const snippets = ref<WebExecSnippet[]>([])
const searchResult = ref<WebTwoTierSearchResponse | null>(null)
const bannerMessage = ref<string | null>(null)
const bannerTone = ref<'info' | 'warning' | 'error'>('info')

let loadSeq = 0
let selectJobSeq = 0
let execStreamSeq = 0
let activeSseAbort: AbortController | null = null
let activeStreamJobId: string | null = null
let activeStreamCompleted = false
const latestStreamSeqByJob = new Map<string, number>()
// Tracks fully hydrated historical jobs mapped to their active attempt signature.
// Populated ONLY when the full historical SSE backlog completes cleanly without abort!
const hydratedJobIds = new Map<string, string>()

function jobAttemptSignature(job: WebExecJob): string {
  return job.runs
    .map((r) => `${r.agent_id}:${r.attempt_id.trim()}`)
    .sort()
    .join('|')
}

function clearJobPartialOutput(jobId: string) {
  const idx = jobs.value.findIndex((j) => j.job_id === jobId)
  if (idx < 0) return
  const target = jobs.value[idx]!
  if (!target.runs.some((r) => r.chunks.length > 0)) return
  const next = [...jobs.value]
  next[idx] = {
    ...target,
    runs: target.runs.map((r) => ({ ...r, chunks: [] })),
  }
  jobs.value = next
}

function resolvePeerAuthKey(agentId: string, fallbackKey?: string | null): string | null {
  if (fallbackKey && fallbackKey.trim()) return fallbackKey.trim()
  const agent = agentsStore.agents.find((a) => a.id === agentId)
  return agent?.peer_auth_key ?? null
}

function buildPeerAuthKeyMap(): Record<string, string | null> {
  const out: Record<string, string | null> = {}
  for (const a of agentsStore.agents) {
    if (a.peer_auth_key) out[a.id] = a.peer_auth_key
  }
  for (const s of sessions.value) {
    if (s.peer_auth_key && !out[s.agent_id]) out[s.agent_id] = s.peer_auth_key
  }
  return out
}

function mergeJobPreservingChunks(incoming: WebExecJob, prior?: WebExecJob): WebExecJob {
  if (!prior) return incoming
  const byAttempt = new Map<string, WebExecJob['runs'][number]['chunks']>()
  const byAgentWithoutAttempt = new Map<string, WebExecJob['runs'][number]['chunks']>()
  for (const r of prior.runs) {
    const attId = r.attempt_id.trim()
    if (attId) {
      byAttempt.set(attId, r.chunks)
    } else if (r.agent_id) {
      byAgentWithoutAttempt.set(r.agent_id, r.chunks)
    }
  }
  return {
    ...incoming,
    runs: incoming.runs.map((r) => {
      const attId = r.attempt_id.trim()
      // Strict attempt boundary: NEVER inherit chunks from an older attempt_id!
      const existing = attId
        ? (byAttempt.get(attId) ?? [])
        : (byAgentWithoutAttempt.get(r.agent_id) ?? [])
      if (existing.length === 0) return r
      const combined = [...existing]
      for (const c of r.chunks) {
        if (!combined.some((x) => x.stream === c.stream && x.stream_offset === c.stream_offset)) {
          combined.push(c)
        }
      }
      combined.sort((a, b) => a.stream_offset - b.stream_offset || a.ts_ms - b.ts_ms)
      return { ...r, chunks: combined }
    }),
  }
}

const liveCount = computed(() => sessions.value.filter((s) => s.process_state === 'running').length)

function currentFence() {
  return {
    epoch: platformStore.accountEpoch,
    streamEpoch: webTerminalStreamManager.reactiveState.accountEpoch,
    tenant: tenantId.value,
  }
}

function isFenceCurrent(fence: { epoch: number; streamEpoch: number; tenant: string }): boolean {
  return (
    platformStore.accountEpoch === fence.epoch &&
    webTerminalStreamManager.reactiveState.accountEpoch === fence.streamEpoch &&
    tenantId.value === fence.tenant
  )
}

function stopExecSseStream() {
  const abortedJobId = activeStreamJobId
  const wasCompleted = activeStreamCompleted
  if (activeSseAbort) {
    activeSseAbort.abort()
    activeSseAbort = null
  }
  activeStreamJobId = null
  activeStreamCompleted = false
  if (abortedJobId && !wasCompleted) {
    // Switching away mid-stream leaves only partial history; invalidate cache
    // and discard partial chunks so returning ALWAYS re-hydrates completely!
    hydratedJobIds.delete(abortedJobId)
    clearJobPartialOutput(abortedJobId)
  }
}

function subscribeExecJobStream(jobId: string, fence: { epoch: number; streamEpoch: number; tenant: string }) {
  stopExecSseStream()
  hydratedJobIds.delete(jobId)
  const ac = new AbortController()
  const streamGen = ++execStreamSeq
  latestStreamSeqByJob.set(jobId, streamGen)
  activeSseAbort = ac
  activeStreamJobId = jobId
  activeStreamCompleted = false
  let streamCompleted = false
  let sawJobFinished = false
  let reconcilingFinished = false

  const markHydratedIfComplete = (candidate: WebExecJob) => {
    if (ac.signal.aborted || !isFenceCurrent(fence) || latestStreamSeqByJob.get(jobId) !== streamGen) {
      return
    }
    const allTerminal =
      candidate.runs.length > 0 && candidate.runs.every((r) => isExecRunTerminal(r.status))
    if (allTerminal) {
      streamCompleted = true
      hydratedJobIds.set(jobId, jobAttemptSignature(candidate))
      if (activeSseAbort === ac) {
        activeStreamCompleted = true
      }
    }
  }

  void streamFleetExecJobOutput(
    fence.tenant,
    jobId,
    (ev) => {
      if (ac.signal.aborted || !isFenceCurrent(fence) || latestStreamSeqByJob.get(jobId) !== streamGen) {
        ac.abort()
        return
      }
      const idx = jobs.value.findIndex((j) => j.job_id === jobId)
      if (idx < 0) return
      const updated = applyExecSseEventToJob(jobs.value[idx]!, ev)
      const nextJobs = [...jobs.value]
      nextJobs[idx] = updated
      jobs.value = nextJobs

      // Do NOT mark hydrated on partial SSE events (`job_snapshot`, `output_chunk`, `run_status`).
      // Mark hydrated ONLY once the full backlog completes cleanly (`job_finished` / clean EOF)!
      if (ev.event.trim().toLowerCase() === 'job_finished') {
        sawJobFinished = true
        if (updated.runs.some((r) => !isExecRunTerminal(r.status))) {
          reconcilingFinished = true
          // Board C P1 #12: if job_finished arrives while any run is still non-terminal,
          // reconcile authoritative run statuses from GET /exec/jobs/{id} without losing output!
          void getFleetExecJob(fence.tenant, jobId)
            .then((fresh) => {
              if (
                ac.signal.aborted ||
                !isFenceCurrent(fence) ||
                latestStreamSeqByJob.get(jobId) !== streamGen
              ) {
                return
              }
              const curIdx = jobs.value.findIndex((j) => j.job_id === jobId)
              if (curIdx < 0) return
              const reconciled = mergeJobPreservingChunks(fresh, jobs.value[curIdx])
              const copy = [...jobs.value]
              copy[curIdx] = reconciled
              jobs.value = copy
              markHydratedIfComplete(reconciled)
            })
            .catch(() => {
              /* keep SSE state if reconciliation request fails; do not mark hydrated */
            })
        } else {
          markHydratedIfComplete(updated)
        }
      }
    },
    ac.signal,
  )
    .then(() => {
      // Clean EOF without abort or transport error.
      if (
        ac.signal.aborted ||
        !isFenceCurrent(fence) ||
        latestStreamSeqByJob.get(jobId) !== streamGen ||
        reconcilingFinished
      ) {
        return
      }
      const currentJob = jobs.value.find((j) => j.job_id === jobId)
      if (!currentJob) return
      if (
        sawJobFinished ||
        (currentJob.runs.length > 0 && currentJob.runs.every((r) => isExecRunTerminal(r.status)))
      ) {
        markHydratedIfComplete(currentJob)
      }
    })
    .catch(() => {
      // Aborted or failed mid-stream: ensure this job is NOT cached as hydrated.
      if (latestStreamSeqByJob.get(jobId) === streamGen && !streamCompleted) {
        hydratedJobIds.delete(jobId)
        if (ac.signal.aborted) {
          clearJobPartialOutput(jobId)
        }
      }
    })
    .finally(() => {
      if (activeSseAbort === ac) {
        activeSseAbort = null
        activeStreamJobId = null
        activeStreamCompleted = false
      }
    })
}

/**
 * Board C P1 #4 & P2 #3: whenever ANY historical or active job is selected
 * (including immediately after page reload or after an interrupted mid-stream
 * switch), actively fetch its authoritative detail AND replay stored output
 * chunks via SSE until full backlog completion!
 */
async function handleSelectJob(jobId: string) {
  if (!jobId) return
  if (activeStreamJobId === jobId) return
  const existing = jobs.value.find((j) => j.job_id === jobId)
  const allTerminal = Boolean(
    existing && existing.runs.length > 0 && existing.runs.every((r) => isExecRunTerminal(r.status)),
  )
  const currentSig = existing ? jobAttemptSignature(existing) : ''
  if (existing && allTerminal && hydratedJobIds.get(jobId) === currentSig) {
    selectJobSeq += 1
    stopExecSseStream()
    return
  }
  const seq = ++selectJobSeq
  const fence = currentFence()
  // Abort any in-flight stream for another job immediately before fetching the newly selected job.
  stopExecSseStream()
  try {
    const detail = await getFleetExecJob(fence.tenant, jobId)
    if (seq !== selectJobSeq || !isFenceCurrent(fence)) return
    const idx = jobs.value.findIndex((j) => j.job_id === jobId)
    if (idx >= 0) {
      const next = [...jobs.value]
      next[idx] = mergeJobPreservingChunks(detail, jobs.value[idx])
      jobs.value = next
    } else {
      jobs.value = [detail, ...jobs.value]
    }
  } catch {
    /* fall through to SSE replay which also carries JobSnapshot + OutputChunk backlog */
  }
  if (seq !== selectJobSeq || !isFenceCurrent(fence)) return
  subscribeExecJobStream(jobId, fence)
}

/**
 * Load authoritative directory sessions, Fleet Exec jobs, and snippets.
 * Strictly fenced by `(accountEpoch, tenantId, loadSeq)` (Board C P1 #2) and
 * NEVER fabricates synthetic demo sessions/runs on error (Board C P1 #14).
 */
async function loadAll() {
  const seq = ++loadSeq
  const fence = currentFence()
  bannerMessage.value = null
  const [sessRes, jobRes, snipRes] = await Promise.allSettled([
    listDirectorySessions(fence.tenant),
    listFleetExecJobs(fence.tenant),
    listFleetSnippets(fence.tenant),
  ])
  if (seq !== loadSeq || !isFenceCurrent(fence)) return

  const errors: string[] = []
  if (sessRes.status === 'fulfilled') {
    sessions.value = sessRes.value
  } else {
    sessions.value = []
    errors.push(
      sessRes.reason instanceof Error ? sessRes.reason.message : 'Failed to load sessions',
    )
  }
  if (jobRes.status === 'fulfilled') {
    jobs.value = jobRes.value
  } else {
    jobs.value = []
    errors.push(jobRes.reason instanceof Error ? jobRes.reason.message : 'Failed to load exec jobs')
  }
  if (snipRes.status === 'fulfilled') {
    snippets.value = snipRes.value
  } else {
    snippets.value = []
    errors.push(snipRes.reason instanceof Error ? snipRes.reason.message : 'Failed to load snippets')
  }

  if (errors.length > 0) {
    bannerTone.value = 'error'
    bannerMessage.value = errors[0]!
  }

  if (sessions.value[0]) {
    openSession(sessions.value[0])
  }
}

function openSession(sess: WebTerminalSession, inSplit = false) {
  if (sess.recording_unavailable_reason === 'zero_local_blob_budget') {
    bannerTone.value = 'warning'
    bannerMessage.value = 'zero_local_blob_budget: local recording spooling is disabled on this node.'
  }
  // Board C P1 #12: connect live bounded WSS transport with E2EE in production Web Hub!
  webTerminalStreamManager.openOrFocusSession(tenantId.value, sess, {
    inSplit,
    connectLiveWs: true,
    peerAuthKey: resolvePeerAuthKey(sess.agent_id, sess.peer_auth_key),
  })
}

async function handleControlSession(
  sess: WebTerminalSession,
  action: 'handoff' | 'steal' | 'watch',
) {
  // Board C P1 #24: perform real server-side control transition and update UI
  // role ONLY from the server's acknowledged response!
  const fence = currentFence()
  try {
    const res = await controlDirectorySession(fence.tenant, sess.session_id, {
      action,
      expected_writer_gen: sess.writer_gen,
      device_label: 'web-browser',
    })
    if (!isFenceCurrent(fence)) return
    if (!res.ok) {
      bannerTone.value = res.status === 'quiescence_pending' || res.status === 'writer_occupied' ? 'warning' : 'error'
      bannerMessage.value = res.message || `Control action '${action}' refused (${res.status}).`
      return
    }
    if (typeof res.writer_gen === 'number') {
      sess.writer_gen = res.writer_gen
    }
    webTerminalStreamManager.applyServerControlTransition(fence.tenant, sess, res)
    bannerTone.value = 'info'
    bannerMessage.value =
      res.message ||
      (action === 'watch'
        ? `Switched ${sess.name || sess.short_id} to read-only watch mode.`
        : `Acquired writer control on ${sess.name || sess.short_id} (gen ${res.writer_gen ?? sess.writer_gen}).`)
  } catch (err) {
    if (!isFenceCurrent(fence)) return
    bannerTone.value = 'error'
    bannerMessage.value = err instanceof Error ? err.message : `Failed to ${action} session`
  }
}

async function handleKillSession(sess: WebTerminalSession) {
  // Board C P1 #14: never silently swallow delete/kill failures!
  const fence = currentFence()
  try {
    await deleteDirectorySession(fence.tenant, sess.session_id)
    if (!isFenceCurrent(fence)) return
    webTerminalStreamManager.closeTab(sess.session_id)
    sessions.value = sessions.value.filter((s) => s.session_id !== sess.session_id)
  } catch (err) {
    if (!isFenceCurrent(fence)) return
    bannerTone.value = 'error'
    bannerMessage.value = err instanceof Error ? err.message : 'Failed to terminate session'
  }
}

async function handleRunJob(payload: {
  title?: string
  target_agent_ids: string[]
  command: string
  execution_mode: WebSnippetMode
  snippet_id?: string | null
  public_params?: Record<string, string>
  secret_params?: Record<string, string>
  timeout_secs?: number
}) {
  // Board C P1 #10 & #14: dispatch real Phase 4 payload, stream live SSE output,
  // and NEVER fabricate fake `succeeded` runs on failure!
  const fence = currentFence()
  try {
    const created = await createFleetExecJob(fence.tenant, payload)
    if (!isFenceCurrent(fence)) return
    jobs.value = [created, ...jobs.value]
    bannerMessage.value = null
    subscribeExecJobStream(created.job_id, fence)
  } catch (err) {
    if (!isFenceCurrent(fence)) return
    bannerTone.value = 'error'
    bannerMessage.value =
      err instanceof Error ? err.message : 'Failed to dispatch Fleet Exec job (outcome unknown)'
  }
}

async function handleRerunJob(jobId: string, includeUnknown: boolean) {
  const fence = currentFence()
  try {
    const updated = await rerunFleetExecJob(fence.tenant, jobId, includeUnknown)
    if (!isFenceCurrent(fence)) return
    hydratedJobIds.delete(jobId)
    jobs.value = jobs.value.map((j) => (j.job_id === jobId ? updated : j))
    subscribeExecJobStream(updated.job_id, fence)
  } catch (err) {
    if (!isFenceCurrent(fence)) return
    bannerTone.value = 'error'
    bannerMessage.value = err instanceof Error ? err.message : 'Failed to rerun job'
  }
}

async function handleSearch(query: string) {
  const fence = currentFence()
  try {
    const res = await searchDirectorySessions(fence.tenant, query, {
      includeRecordings: true,
      peerAuthKeysByAgent: buildPeerAuthKeyMap(),
    })
    if (!isFenceCurrent(fence)) return
    searchResult.value = res
    bannerMessage.value = null
  } catch (err) {
    if (!isFenceCurrent(fence)) return
    searchResult.value = null
    bannerTone.value = 'error'
    bannerMessage.value = err instanceof Error ? err.message : 'Search request failed'
  }
}

async function handlePinSession(sess: WebTerminalSession) {
  const fence = currentFence()
  try {
    const updated = await pinDirectorySession(fence.tenant, sess.session_id, !sess.pinned)
    if (!isFenceCurrent(fence)) return
    sess.pinned = updated.pinned
  } catch (err) {
    if (!isFenceCurrent(fence)) return
    bannerTone.value = 'error'
    bannerMessage.value = err instanceof Error ? err.message : 'Failed to update session pin state'
  }
}

async function handleExport(sess: WebTerminalSession, format: 'cast' | 'mhrec') {
  // Board C P2 #8: resolve returned E2EE export content and trigger a real browser file download!
  const fence = currentFence()
  try {
    const exported = await exportDirectoryRecording(fence.tenant, sess.session_id, format, {
      peerAuthKey: resolvePeerAuthKey(sess.agent_id, sess.peer_auth_key),
    })
    if (!isFenceCurrent(fence)) return
    let blob: Blob
    if (exported.content_b64) {
      const bytes = decodeBase64ToBytes(exported.content_b64)
      blob = new Blob([bytes.slice().buffer], {
        type: exported.mime_type || 'application/octet-stream',
      })
    } else if (exported.content_text) {
      blob = new Blob([exported.content_text], {
        type: exported.mime_type || 'application/x-asciicast+json',
      })
    } else {
      throw new Error('Recording export returned no downloadable content (host may be offline or recording unavailable).')
    }
    const url = URL.createObjectURL(blob)
    try {
      const a = document.createElement('a')
      a.href = url
      a.download = exported.filename || `meshharbor-${sess.short_id}.${format}`
      document.body.appendChild(a)
      a.click()
      document.body.removeChild(a)
    } finally {
      URL.revokeObjectURL(url)
    }
    bannerTone.value = 'info'
    bannerMessage.value = `Exported ${exported.filename} (${exported.byte_length} bytes).`
  } catch (err) {
    if (!isFenceCurrent(fence)) return
    bannerTone.value = 'error'
    bannerMessage.value = err instanceof Error ? err.message : 'Failed to export recording'
  }
}

watch([tenantId, () => platformStore.accountEpoch], () => {
  selectJobSeq += 1
  stopExecSseStream()
  hydratedJobIds.clear()
  latestStreamSeqByJob.clear()
  loadSeq += 1
  sessions.value = []
  jobs.value = []
  snippets.value = []
  searchResult.value = null
  webTerminalStreamManager.disposeForAccountEpoch(
    Math.max(
      webTerminalStreamManager.reactiveState.accountEpoch + 1,
      platformStore.accountEpoch,
    ),
  )
  void loadAll()
})

onMounted(() => {
  const tabParam = String(route.query.tab || '')
  if (tabParam === 'exec' || tabParam === 'recordings') activeTab.value = tabParam
  void loadAll()
})

onBeforeUnmount(() => {
  stopExecSseStream()
  loadSeq += 1
})
</script>
