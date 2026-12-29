// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Typed Web Dashboard API client & Phase 2–4 DTO adapters for MeshHarbor
 * Session Control Plane, Two-Tier Search, MHRec Recordings & Export,
 * Fleet Exec Jobs (including live SSE output streaming), and Typed Snippets
 * (Board C P1 #10, #11, #15, #24; P2 #8).
 */
import { api } from '@/api/client'
import { appPath } from '@/utils/deployment'

export type WebSessionProcessState = 'starting' | 'running' | 'exited' | 'lost' | 'unknown'
export type WebSessionConnectivityState = 'online' | 'offline'
export type WebSessionAttachmentState = 'detached' | 'attached' | 'handoff_pending' | 'quiescing'
export type WebSessionRecordingState =
  | 'active'
  | 'compacted'
  | 'complete'
  | 'interrupted'
  | 'disabled'
  | 'unavailable'

export type WebPersistenceVerdict = 'yes' | 'degraded' | 'no' | 'unknown'

export interface WebPersistenceCapabilities {
  survives_daemon_restart: WebPersistenceVerdict
  survives_package_upgrade: WebPersistenceVerdict
  survives_user_logout: WebPersistenceVerdict
  survives_host_crash: WebPersistenceVerdict
  survives_reboot: WebPersistenceVerdict
  detail?: string
}

export interface WebCommandBlock {
  block_id: string
  provenance: 'ShellReported' | 'TerminalMarkerDerived' | 'ProcessTransitionEstimate'
  confidence: 'high' | 'medium' | 'low'
  command_text: string | null
  cwd?: string | null
  exit_code: number | null
  started_at_ms: number
  ended_at_ms?: number | null
  duration_ms?: number | null
  replay_offset_ms?: number
}

export interface WebRecordingManifest {
  session_id: string
  recording_state: WebSessionRecordingState
  completeness: 'complete' | 'compacted' | 'interrupted' | 'unavailable'
  unavailable_reason?: string | null
  pinned: boolean
  total_bytes: number
  duration_ms: number
  cols: number
  rows: number
  compaction_gaps: Array<{
    raw_offset_start: number
    raw_offset_end: number
    reason: string
    dropped_bytes: number
  }>
  non_utf8_replacements?: number
}

export interface WebTerminalSession {
  session_id: string
  short_id: string
  agent_id: string
  host_incarnation: string
  device_name: string
  device_os?: string
  name: string | null
  tags: string[]
  remote_user: string
  principal_id: string
  cwd: string | null
  fg_process: string | null
  process_state: WebSessionProcessState
  connectivity_state: WebSessionConnectivityState
  attachment_state: WebSessionAttachmentState
  recording_state: WebSessionRecordingState
  recording_unavailable_reason?: string | null
  pinned: boolean
  writer_gen: number
  writer_device: string | null
  watcher_count: number
  carrier_kind: 'direct' | 'relay' | 'derp' | 'offline'
  carrier_rtt_ms: number | null
  created_at_ms: number
  duration_secs: number
  exit_code: number | null
  cols: number
  rows: number
  persistence_caps: WebPersistenceCapabilities
  latency: {
    local_sched_ms: number | null
    transport_rtt_ms: number | null
    pty_commit_ms: number | null
  }
  command_blocks: WebCommandBlock[]
  recording_manifest: WebRecordingManifest
  tail_lines: string[]
}

export interface WebTwoTierSearchHit {
  hit_id: string
  session_id: string
  device_name: string
  session_name: string | null
  tier: 'metadata' | 'recording'
  matched_at_ms: number
  replay_offset_ms: number
  line_excerpt: string
}

export interface WebTwoTierSearchResponse {
  query: string
  hits: WebTwoTierSearchHit[]
  coverage: {
    searched_nodes: number
    offline_nodes: number
    timed_out_nodes: number
    truncated: boolean
    elapsed_ms: number
  }
}

export interface WebRecordingExportResult {
  format: 'cast' | 'mhrec'
  filename: string
  mime_type: string
  content_text: string
  content_b64?: string | null
  byte_length: number
  non_utf8_replacements: number
  compaction_gaps: number
}

export type WebSnippetMode = 'Argv' | 'ShellTyped' | 'RawShellTemplate'

export interface WebSnippetParam {
  name: string
  label: string
  param_type: 'string' | 'integer' | 'enum' | 'secret'
  required: boolean
  default_value?: string
  description?: string
  enum_options?: string[]
}

export interface WebExecSnippet {
  id: string
  name: string
  description: string
  execution_mode: WebSnippetMode
  command_template: string
  tags: string[]
  params: WebSnippetParam[]
  timeout_secs: number
}

export type WebExecRunStatus =
  | 'queued'
  | 'running'
  | 'succeeded'
  | 'failed'
  | 'timed_out'
  | 'unreachable'
  | 'unknown'
  | 'cancel_requested'
  | 'cancelled_before_start'
  | 'secret_expired'

export interface WebExecOutputChunk {
  stream: 'stdout' | 'stderr'
  stream_offset: number
  ts_ms: number
  text: string
}

export interface WebExecRun {
  attempt_id: string
  agent_id: string
  device_name: string
  status: WebExecRunStatus
  exit_code: number | null
  containment_status: 'confirmed_clean' | 'best_effort_pgid' | 'unconfirmed'
  output_drain_status: 'complete' | 'incomplete_inherited_fd' | 'truncated'
  duration_ms: number
  error_detail?: string | null
  chunks: WebExecOutputChunk[]
}

export interface WebExecJob {
  job_id: string
  title: string
  command_preview: string
  execution_mode: WebSnippetMode
  snippet_name?: string | null
  has_secret_params: boolean
  redacted_param_names: string[]
  created_at_ms: number
  runs: WebExecRun[]
}

export interface WebReplayEvent {
  offset_ms: number
  raw_offset: number
  kind: 'output' | 'keyframe' | 'resize' | 'compaction_gap' | 'keyframe_omitted' | 'command_marker'
  data: string
  cols?: number
  rows?: number
  block_id?: string
  gap_dropped_bytes?: number
}

export interface WebReplayEventsBundle {
  session: WebTerminalSession
  recording_manifest: WebRecordingManifest
  cols: number
  rows: number
  duration_ms: number
  events: WebReplayEvent[]
  replaced_non_utf8_bytes: number
  compaction_gaps: number
  truncated: boolean
  source: string
  unavailable_reason?: string | null
}

export interface WebSessionControlResult {
  ok: boolean
  status: string
  role?: 'writer' | 'observer' | null
  writer_gen?: number | null
  binding_gen?: number | null
  binding_id?: string | null
  message?: string | null
  conflict?: {
    holder_device?: string | null
    holder_principal?: string | null
    writer_gen?: number | null
  } | null
}

export interface WebExecSseEvent {
  event: string
  attempt_id?: string
  agent_id?: string
  stream?: 'stdout' | 'stderr'
  stream_offset?: number
  data_b64?: string
  text?: string
  ts_ms?: number
  status?: string
  exit_code?: number | null
}

type UnknownRec = Record<string, unknown>

function asRec(val: unknown): UnknownRec {
  return val && typeof val === 'object' && !Array.isArray(val) ? (val as UnknownRec) : {}
}

function asStr(val: unknown, fallback = ''): string {
  return typeof val === 'string' ? val : fallback
}

function asOptStr(val: unknown): string | null {
  return typeof val === 'string' && val.trim().length > 0 ? val : null
}

function asNum(val: unknown, fallback = 0): number {
  if (typeof val === 'number' && Number.isFinite(val)) return val
  if (typeof val === 'string' && val.trim().length > 0) {
    const n = Number(val)
    if (Number.isFinite(n)) return n
  }
  return fallback
}

function asOptNum(val: unknown): number | null {
  return typeof val === 'number' && Number.isFinite(val) ? val : null
}

export function decodeBase64ToBytes(b64: string): Uint8Array {
  if (!b64) return new Uint8Array(0)
  const bin = atob(b64)
  const bytes = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i)
  }
  return bytes
}

export function decodeBase64Utf8(b64: string): string {
  try {
    return new TextDecoder('utf-8', { fatal: false }).decode(decodeBase64ToBytes(b64))
  } catch {
    return ''
  }
}

export function toServerExecutionMode(
  mode: WebSnippetMode | string | undefined,
): 'argv' | 'shell_typed' | 'raw_shell_template' {
  const norm = String(mode ?? '').trim().toLowerCase()
  if (norm === 'argv') return 'argv'
  if (norm === 'rawshelltemplate' || norm === 'raw_shell_template') return 'raw_shell_template'
  return 'shell_typed'
}

export function fromServerExecutionMode(raw: unknown): WebSnippetMode {
  const norm = String(raw ?? '').trim().toLowerCase()
  if (norm === 'argv') return 'Argv'
  if (norm === 'rawshelltemplate' || norm === 'raw_shell_template') return 'RawShellTemplate'
  return 'ShellTyped'
}

function splitArgvCommand(command: string): { program: string; args: string[] } {
  const tokens: string[] = []
  let cur = ''
  let quote: '"' | "'" | null = null
  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i]!
    if (quote) {
      if (ch === quote) quote = null
      else cur += ch
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (/\s/.test(ch)) {
      if (cur.length > 0) {
        tokens.push(cur)
        cur = ''
      }
      continue
    }
    cur += ch
  }
  if (cur.length > 0) tokens.push(cur)
  return { program: tokens[0] ?? '', args: tokens.slice(1) }
}

export function toServerCreateExecJobPayload(payload: {
  title?: string
  target_agent_ids: string[]
  command: string
  execution_mode: WebSnippetMode
  snippet_id?: string | null
  public_params?: Record<string, string>
  secret_params?: Record<string, string>
  timeout_secs?: number
}): Record<string, unknown> {
  const mode = toServerExecutionMode(payload.execution_mode)
  const out: Record<string, unknown> = {
    execution_mode: mode,
    agent_ids: payload.target_agent_ids,
    params: payload.public_params ?? {},
    secret_params: payload.secret_params ?? {},
    timeout_secs: payload.timeout_secs ?? 120,
  }
  if (payload.title?.trim()) out.title = payload.title.trim()
  if (payload.snippet_id) out.snippet_id = payload.snippet_id
  const cmd = payload.command.trim()
  if (mode === 'argv') {
    const parsed = splitArgvCommand(cmd)
    if (parsed.program) {
      out.program = parsed.program
      out.args = parsed.args
    }
    out.command = cmd
  } else {
    out.command = cmd
    out.script = cmd
  }
  return out
}

function parsePersistenceAxis(val: unknown): WebPersistenceVerdict {
  if (typeof val === 'string') {
    const l = val.trim().toLowerCase()
    if (l === 'yes' || l === 'verified') return 'yes'
    if (l === 'degraded') return 'degraded'
    if (l === 'no') return 'no'
    return 'unknown'
  }
  if (val && typeof val === 'object') {
    const r = val as UnknownRec
    if ('Verified' in r || 'verified' in r) return 'yes'
    if ('Degraded' in r || 'degraded' in r) return 'degraded'
    if ('No' in r || 'no' in r) return 'no'
  }
  return 'unknown'
}

function parsePersistenceCaps(raw: unknown): WebPersistenceCapabilities {
  let obj: UnknownRec = {}
  if (typeof raw === 'string' && raw.trim().startsWith('{')) {
    try {
      obj = asRec(JSON.parse(raw))
    } catch {
      obj = {}
    }
  } else if (raw && typeof raw === 'object') {
    obj = asRec(raw)
  }
  return {
    survives_daemon_restart: parsePersistenceAxis(obj.survives_daemon_restart),
    survives_package_upgrade: parsePersistenceAxis(obj.survives_package_upgrade),
    survives_user_logout: parsePersistenceAxis(obj.survives_user_logout),
    survives_host_crash: parsePersistenceAxis(obj.survives_host_crash),
    survives_reboot: parsePersistenceAxis(obj.survives_reboot),
    detail: asOptStr(obj.detail) ?? undefined,
  }
}

export function adaptRecordingManifest(
  raw: unknown,
  fallbackSessionId: string,
  fallbackState: WebSessionRecordingState = 'unavailable',
  fallbackPinned = false,
): WebRecordingManifest {
  const outer = asRec(raw)
  const inner = outer.manifest && typeof outer.manifest === 'object' ? asRec(outer.manifest) : outer
  const stateRaw = String(inner.recording_state ?? outer.recording_state ?? fallbackState).toLowerCase()
  const recording_state: WebSessionRecordingState =
    stateRaw === 'active' ||
    stateRaw === 'compacted' ||
    stateRaw === 'complete' ||
    stateRaw === 'interrupted' ||
    stateRaw === 'disabled'
      ? stateRaw
      : 'unavailable'
  const compRaw = String(inner.completeness ?? outer.completeness ?? '').toLowerCase()
  const completeness: WebRecordingManifest['completeness'] =
    compRaw === 'complete' || compRaw === 'compacted' || compRaw === 'interrupted'
      ? compRaw
      : 'unavailable'
  return {
    session_id: asStr(inner.session_id, asStr(outer.session_id, fallbackSessionId)),
    recording_state,
    completeness,
    unavailable_reason: asOptStr(inner.unavailable_reason) ?? asOptStr(outer.unavailable_reason),
    pinned: Boolean(inner.pinned ?? outer.pinned ?? fallbackPinned),
    total_bytes: asNum(inner.total_bytes ?? outer.total_bytes, 0),
    duration_ms: asNum(inner.duration_ms ?? outer.duration_ms, 0),
    cols: asNum(inner.cols ?? outer.cols, 120),
    rows: asNum(inner.rows ?? outer.rows, 32),
    compaction_gaps: Array.isArray(inner.compaction_gaps)
      ? (inner.compaction_gaps as WebRecordingManifest['compaction_gaps'])
      : [],
    non_utf8_replacements: asOptNum(inner.non_utf8_replacements) ?? undefined,
  }
}

export function adaptDirectorySessionRow(raw: unknown): WebTerminalSession {
  const outer = asRec(raw)
  const row = outer.session && typeof outer.session === 'object' ? asRec(outer.session) : outer
  const sessionId = asStr(row.session_id)
  const shortId = asStr(row.short_id, sessionId.slice(0, 8))
  const agentId = asStr(row.agent_id)
  const deviceName = asStr(row.device_name, asStr(row.host_name, agentId.slice(0, 12) || shortId))
  const createdMs = asNum(row.created_at_ms ?? row.created_at_unix_ms, Date.now())
  const durationSecs = asNum(
    row.duration_secs,
    Math.max(0, Math.floor((Date.now() - createdMs) / 1000)),
  )
  const recRaw = String(row.recording_state ?? 'unavailable').toLowerCase()
  const recordingState: WebSessionRecordingState =
    recRaw === 'active' ||
    recRaw === 'compacted' ||
    recRaw === 'complete' ||
    recRaw === 'interrupted' ||
    recRaw === 'disabled'
      ? recRaw
      : 'unavailable'
  const procRaw = String(row.process_state ?? 'unknown').toLowerCase()
  const processState: WebSessionProcessState =
    procRaw === 'starting' || procRaw === 'running' || procRaw === 'exited' || procRaw === 'lost'
      ? procRaw
      : 'unknown'
  const connState: WebSessionConnectivityState =
    String(row.connectivity_state ?? 'online').toLowerCase() === 'offline' ? 'offline' : 'online'
  const attachRaw = String(row.attachment_state ?? 'detached').toLowerCase()
  const attachmentState: WebSessionAttachmentState =
    attachRaw === 'attached' || attachRaw === 'handoff_pending' || attachRaw === 'quiescing'
      ? attachRaw
      : 'detached'
  const carrierRaw = String(row.carrier_kind ?? '').toLowerCase()
  const carrierKind: WebTerminalSession['carrier_kind'] =
    connState === 'offline'
      ? 'offline'
      : carrierRaw === 'direct' || carrierRaw === 'relay' || carrierRaw === 'derp'
        ? carrierRaw
        : 'direct'
  const latencyObj = asRec(row.latency)
  const pinned = Boolean(row.pinned)
  const rawCommands = Array.isArray(outer.commands)
    ? outer.commands
    : Array.isArray(row.command_blocks)
      ? row.command_blocks
      : []

  return {
    session_id: sessionId,
    short_id: shortId,
    agent_id: agentId,
    host_incarnation: asStr(row.host_incarnation, 'unknown'),
    device_name: deviceName,
    device_os: asOptStr(row.device_os) ?? undefined,
    name: asOptStr(row.name),
    tags: Array.isArray(row.tags) ? row.tags.map(String) : [],
    remote_user: asStr(row.remote_user, 'root'),
    principal_id: asStr(row.principal_id, 'unknown'),
    cwd: asOptStr(row.cwd),
    fg_process: asOptStr(row.fg_process),
    process_state: processState,
    connectivity_state: connState,
    attachment_state: attachmentState,
    recording_state: recordingState,
    recording_unavailable_reason: asOptStr(row.recording_unavailable_reason),
    pinned,
    writer_gen: asNum(row.writer_gen, 0),
    writer_device: asOptStr(row.writer_device),
    watcher_count: asNum(row.watcher_count, 0),
    carrier_kind: carrierKind,
    carrier_rtt_ms: asOptNum(row.carrier_rtt_ms),
    created_at_ms: createdMs,
    duration_secs: durationSecs,
    exit_code: asOptNum(row.exit_code),
    cols: asNum(row.cols, 120),
    rows: asNum(row.rows, 32),
    persistence_caps: parsePersistenceCaps(row.persistence_caps ?? row.persistence_caps_json),
    latency: {
      local_sched_ms: asOptNum(latencyObj.local_sched_ms),
      transport_rtt_ms: asOptNum(latencyObj.transport_rtt_ms ?? row.carrier_rtt_ms),
      pty_commit_ms: asOptNum(latencyObj.pty_commit_ms),
    },
    command_blocks: rawCommands.map((entry, idx) => {
      const c = asRec(entry)
      const prov = asStr(c.provenance, 'ProcessTransitionEstimate')
      const conf = asStr(c.confidence, 'low').toLowerCase()
      return {
        block_id: asStr(c.block_id, `blk-${idx + 1}`),
        provenance:
          prov === 'ShellReported' || prov === 'TerminalMarkerDerived'
            ? prov
            : 'ProcessTransitionEstimate',
        confidence: conf === 'high' || conf === 'medium' ? conf : 'low',
        command_text: asOptStr(c.command_text),
        cwd: asOptStr(c.cwd),
        exit_code: asOptNum(c.exit_code),
        started_at_ms: asNum(c.started_at_ms, 0),
        ended_at_ms: asOptNum(c.ended_at_ms),
        duration_ms: asOptNum(c.duration_ms),
        replay_offset_ms: asOptNum(c.replay_offset_ms) ?? asOptNum(c.offset_ms) ?? 0,
      }
    }),
    recording_manifest: adaptRecordingManifest(
      outer.recording_manifest ?? row.recording_manifest,
      sessionId,
      recordingState,
      pinned,
    ),
    tail_lines: Array.isArray(row.tail_lines) ? row.tail_lines.map(String) : [],
  }
}

export function adaptDirectorySessionList(raw: unknown): WebTerminalSession[] {
  if (Array.isArray(raw)) return raw.map(adaptDirectorySessionRow)
  const rec = asRec(raw)
  const list = Array.isArray(rec.sessions)
    ? rec.sessions
    : Array.isArray(rec.items)
      ? rec.items
      : []
  return list.map(adaptDirectorySessionRow)
}

function normalizeRunStatus(raw: unknown): WebExecRunStatus {
  const s = String(raw ?? '').trim().toLowerCase()
  switch (s) {
    case 'queued':
    case 'pending':
      return 'queued'
    case 'running':
    case 'dispatched':
      return 'running'
    case 'succeeded':
    case 'ok':
    case 'completed':
      return 'succeeded'
    case 'failed':
    case 'error':
      return 'failed'
    case 'timed_out':
    case 'timeout':
      return 'timed_out'
    case 'unreachable':
    case 'offline':
      return 'unreachable'
    case 'cancel_requested':
      return 'cancel_requested'
    case 'cancelled_before_start':
    case 'cancelled':
    case 'canceled':
      return 'cancelled_before_start'
    case 'secret_expired':
      return 'secret_expired'
    default:
      return 'unknown'
  }
}

export function adaptExecJobDetail(raw: unknown): WebExecJob {
  const outer = asRec(raw)
  const root = outer.detail && typeof outer.detail === 'object' ? asRec(outer.detail) : outer

  if (typeof root.job_id === 'string' && !root.job) {
    return {
      job_id: root.job_id,
      title: asStr(root.title, asStr(root.command_preview)),
      command_preview: asStr(root.command_preview),
      execution_mode: fromServerExecutionMode(root.execution_mode),
      snippet_name: asOptStr(root.snippet_name),
      has_secret_params: Boolean(root.has_secret_params),
      redacted_param_names: Array.isArray(root.redacted_param_names)
        ? root.redacted_param_names.map(String)
        : [],
      created_at_ms: asNum(root.created_at_ms, Date.now()),
      runs: Array.isArray(root.runs) ? (root.runs as WebExecRun[]) : [],
    }
  }

  const job = asRec(root.job)
  const rawRuns = Array.isArray(root.runs) ? root.runs.map(asRec) : []
  const rawAttempts = Array.isArray(root.attempts) ? root.attempts.map(asRec) : []
  const latestByRun = new Map<string, UnknownRec>()
  const latestByAgent = new Map<string, UnknownRec>()
  for (const att of rawAttempts) {
    const runId = asStr(att.run_id)
    const agentId = asStr(att.agent_id)
    const num = asNum(att.attempt_number, 1)
    if (runId && (!latestByRun.has(runId) || num >= asNum(latestByRun.get(runId)?.attempt_number, 0))) {
      latestByRun.set(runId, att)
    }
    if (agentId && (!latestByAgent.has(agentId) || num >= asNum(latestByAgent.get(agentId)?.attempt_number, 0))) {
      latestByAgent.set(agentId, att)
    }
  }

  const runs: WebExecRun[] = rawRuns.map((run) => {
    const runId = asStr(run.run_id)
    const agentId = asStr(run.agent_id)
    const att = latestByRun.get(runId) ?? latestByAgent.get(agentId) ?? {}
    const attemptId = asStr(att.attempt_id, asStr(run.latest_attempt_id, runId || agentId))
    const startedMs = asOptNum(att.started_at_ms) ?? asOptNum(run.started_at_ms)
    const endedMs = asOptNum(att.finished_at_ms) ?? asOptNum(att.ended_at_ms) ?? asOptNum(run.finished_at_ms)
    const durationMs =
      startedMs !== null && endedMs !== null && endedMs >= startedMs
        ? endedMs - startedMs
        : asNum(att.duration_ms, 0)
    const tailText = asOptStr(att.output_tail) ?? asOptStr(att.stderr_tail)
    const contRaw = String(att.containment_status ?? run.containment_status ?? '').toLowerCase()
    const drainRaw = String(att.output_drain_status ?? run.output_drain_status ?? '').toLowerCase()
    return {
      attempt_id: attemptId,
      agent_id: agentId,
      device_name: asStr(run.agent_name, asStr(run.device_name, agentId)),
      status: normalizeRunStatus(att.state ?? att.status ?? run.state ?? run.status),
      exit_code: asOptNum(att.exit_code) ?? asOptNum(run.exit_code),
      containment_status:
        contRaw === 'confirmed_clean' || contRaw === 'best_effort_pgid' ? contRaw : 'unconfirmed',
      output_drain_status:
        drainRaw === 'complete' || drainRaw === 'incomplete_inherited_fd' ? drainRaw : 'truncated',
      duration_ms: durationMs,
      error_detail: asOptStr(att.error_message) ?? asOptStr(run.error_message),
      chunks: tailText
        ? [{ stream: 'stdout', stream_offset: 0, ts_ms: endedMs ?? Date.now(), text: tailText }]
        : [],
    }
  })

  const redacted = Array.isArray(job.secret_param_names)
    ? job.secret_param_names.map(String)
    : Array.isArray(job.redacted_param_names)
      ? job.redacted_param_names.map(String)
      : []
  const cmdPreview =
    asOptStr(job.command_preview) ??
    asOptStr(job.command) ??
    asOptStr(job.script) ??
    (asOptStr(job.program)
      ? [asStr(job.program), ...(Array.isArray(job.args) ? job.args.map(String) : [])].join(' ')
      : '')

  return {
    job_id: asStr(job.job_id),
    title: asOptStr(job.title) ?? asOptStr(job.snippet_name) ?? cmdPreview.slice(0, 48),
    command_preview: cmdPreview,
    execution_mode: fromServerExecutionMode(job.execution_mode),
    snippet_name: asOptStr(job.snippet_name),
    has_secret_params: Boolean(job.has_secret_params) || redacted.length > 0,
    redacted_param_names: redacted,
    created_at_ms: asNum(job.created_at_ms, Date.now()),
    runs,
  }
}

export function adaptExecJobList(raw: unknown): WebExecJob[] {
  if (Array.isArray(raw)) return raw.map(adaptExecJobDetail)
  const rec = asRec(raw)
  const list = Array.isArray(rec.jobs) ? rec.jobs : Array.isArray(rec.items) ? rec.items : []
  return list.map(adaptExecJobDetail)
}

export function adaptSnippetRow(raw: unknown): WebExecSnippet {
  const rec = asRec(raw)
  const mode = fromServerExecutionMode(rec.execution_mode)
  const rawArgs = Array.isArray(rec.args) ? rec.args.map(String) : []
  const program = asOptStr(rec.program)
  const script = asOptStr(rec.script) ?? asOptStr(rec.command_template) ?? ''
  const cmdTemplate = script || (program ? [program, ...rawArgs].join(' ') : rawArgs.join(' '))
  const rawParams = Array.isArray(rec.params_schema)
    ? rec.params_schema
    : Array.isArray(rec.params)
      ? rec.params
      : []
  const params: WebSnippetParam[] = rawParams.map((entry) => {
    const p = asRec(entry)
    const pt = String(p.param_type ?? 'string').toLowerCase()
    const param_type: WebSnippetParam['param_type'] =
      pt === 'int' || pt === 'integer'
        ? 'integer'
        : pt === 'enum'
          ? 'enum'
          : pt === 'secret'
            ? 'secret'
            : 'string'
    const enumRaw = Array.isArray(p.enum_values)
      ? p.enum_values
      : Array.isArray(p.enum_options)
        ? p.enum_options
        : undefined
    return {
      name: asStr(p.name),
      label: asStr(p.label, asStr(p.name)),
      param_type,
      required: Boolean(p.required),
      default_value:
        p.default_value !== undefined && p.default_value !== null
          ? String(p.default_value)
          : p.default !== undefined && p.default !== null
            ? String(p.default)
            : undefined,
      description: asOptStr(p.description) ?? undefined,
      enum_options: enumRaw?.map(String),
    }
  })
  return {
    id: asStr(rec.snippet_id, asStr(rec.id)),
    name: asStr(rec.name),
    description: asStr(rec.description),
    execution_mode: mode,
    command_template: cmdTemplate,
    tags: Array.isArray(rec.tags) ? rec.tags.map(String) : [],
    params,
    timeout_secs: asNum(rec.timeout_secs, 120),
  }
}

export function adaptSnippetList(raw: unknown): WebExecSnippet[] {
  if (Array.isArray(raw)) return raw.map(adaptSnippetRow)
  const rec = asRec(raw)
  const list = Array.isArray(rec.snippets)
    ? rec.snippets
    : Array.isArray(rec.items)
      ? rec.items
      : []
  return list.map(adaptSnippetRow)
}

export function adaptTwoTierSearchResponse(
  raw: unknown,
  fallbackQuery: string,
): WebTwoTierSearchResponse {
  const rec = asRec(raw)
  const cov = asRec(rec.coverage)
  const rawHits = Array.isArray(rec.hits) ? rec.hits : []
  const hits: WebTwoTierSearchHit[] = rawHits.map((entry, idx) => {
    const h = asRec(entry)
    const tierRaw = String(h.tier ?? '').toLowerCase()
    const tier: 'metadata' | 'recording' =
      tierRaw === 'recording' || tierRaw === '2' || tierRaw === 'deep' ? 'recording' : 'metadata'
    return {
      hit_id: asStr(h.hit_id, `hit-${idx + 1}`),
      session_id: asStr(h.session_id),
      device_name: asStr(h.device_name, asStr(h.agent_id, 'unknown')),
      session_name: asOptStr(h.session_name),
      tier,
      matched_at_ms: asNum(h.matched_at_ms ?? h.ts_ms, 0),
      replay_offset_ms: asNum(h.replay_offset_ms ?? h.offset_ms, 0),
      line_excerpt: asStr(h.line_excerpt ?? h.snippet ?? h.command_text),
    }
  })
  return {
    query: asStr(rec.query, fallbackQuery),
    hits,
    coverage: {
      searched_nodes: Array.isArray(cov.searched) ? cov.searched.length : asNum(cov.searched_nodes, 0),
      offline_nodes: Array.isArray(cov.offline) ? cov.offline.length : asNum(cov.offline_nodes, 0),
      timed_out_nodes: Array.isArray(cov.timed_out) ? cov.timed_out.length : asNum(cov.timed_out_nodes, 0),
      truncated:
        typeof cov.truncated === 'boolean'
          ? cov.truncated
          : Boolean(cov.response_truncated) || (Array.isArray(cov.truncated) && cov.truncated.length > 0),
      elapsed_ms: asNum(cov.elapsed_ms, 0),
    },
  }
}

/**
 * Construct the same-origin bounded zero-disk WebSocket session stream URL
 * matching Phase 3 `crates/modules/network/src/ssh_directory/ws_bridge.rs`.
 */
export function buildSessionStreamWsUrl(
  tenantId: string,
  sessionId: string,
  mode: 'attach' | 'watch' | 'replay' = 'attach',
  initialCredits = 256 * 1024,
): string {
  const proto = typeof location !== 'undefined' && location.protocol === 'https:' ? 'wss:' : 'ws:'
  const host = typeof location !== 'undefined' ? location.host : 'localhost'
  const path = appPath(
    `/api/tenant/${encodeURIComponent(tenantId)}/ssh-directory/sessions/${encodeURIComponent(sessionId)}/stream`,
  )
  return `${proto}//${host}${path}?mode=${encodeURIComponent(mode)}&initial_credits=${initialCredits}`
}

export async function listDirectorySessions(tenantId: string): Promise<WebTerminalSession[]> {
  const res = await api.get<unknown>(
    `/tenant/${encodeURIComponent(tenantId)}/ssh-directory/sessions?include_exited=true`,
  )
  return adaptDirectorySessionList(res)
}

export async function inspectDirectorySession(
  tenantId: string,
  sessionId: string,
): Promise<WebTerminalSession> {
  const res = await api.get<unknown>(
    `/tenant/${encodeURIComponent(tenantId)}/ssh-directory/sessions/${encodeURIComponent(sessionId)}`,
  )
  return adaptDirectorySessionRow(res)
}

export async function controlDirectorySession(
  tenantId: string,
  sessionId: string,
  payload: {
    action: 'handoff' | 'steal' | 'watch' | 'attach' | 'detach' | 'kill'
    expected_writer_gen?: number
    device_label?: string
  },
): Promise<WebSessionControlResult> {
  return api.post<WebSessionControlResult>(
    `/tenant/${encodeURIComponent(tenantId)}/ssh-directory/sessions/${encodeURIComponent(sessionId)}/control`,
    payload,
  )
}

export async function pinDirectorySession(
  tenantId: string,
  sessionId: string,
  pinned: boolean,
): Promise<WebTerminalSession> {
  const res = await api.patch<unknown>(
    `/tenant/${encodeURIComponent(tenantId)}/ssh-directory/sessions/${encodeURIComponent(sessionId)}/pin`,
    { pinned },
  )
  return adaptDirectorySessionRow(res)
}

export async function deleteDirectorySession(
  tenantId: string,
  sessionId: string,
): Promise<void> {
  await api.delete(
    `/tenant/${encodeURIComponent(tenantId)}/ssh-directory/sessions/${encodeURIComponent(sessionId)}`,
  )
}

export async function searchDirectorySessions(
  tenantId: string,
  query: string,
): Promise<WebTwoTierSearchResponse> {
  const res = await api.post<unknown>(
    `/tenant/${encodeURIComponent(tenantId)}/ssh-directory/search`,
    { query },
  )
  return adaptTwoTierSearchResponse(res, query)
}

export async function getDirectoryRecordingEvents(
  tenantId: string,
  sessionId: string,
  opts?: { maxEvents?: number; maxBytes?: number },
): Promise<WebReplayEventsBundle> {
  const qs = new URLSearchParams()
  if (opts?.maxEvents) qs.set('max_events', String(opts.maxEvents))
  if (opts?.maxBytes) qs.set('max_bytes', String(opts.maxBytes))
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  const raw = await api.get<unknown>(
    `/tenant/${encodeURIComponent(tenantId)}/ssh-directory/sessions/${encodeURIComponent(sessionId)}/recording/events${suffix}`,
  )
  const rec = asRec(raw)
  const session = adaptDirectorySessionRow({
    session: rec.session,
    commands: rec.commands,
    recording_manifest: rec.recording_manifest,
  })
  const manifest = adaptRecordingManifest(
    rec.recording_manifest ?? session.recording_manifest,
    session.session_id || sessionId,
    session.recording_state,
    session.pinned,
  )
  const rawEvents = Array.isArray(rec.events) ? rec.events : []
  const events: WebReplayEvent[] = rawEvents.map((item) => {
    const ev = asRec(item)
    const kindRaw = asStr(ev.kind, 'output')
    const kind: WebReplayEvent['kind'] =
      kindRaw === 'keyframe' ||
      kindRaw === 'resize' ||
      kindRaw === 'compaction_gap' ||
      kindRaw === 'keyframe_omitted' ||
      kindRaw === 'command_marker'
        ? kindRaw
        : 'output'
    return {
      offset_ms: asNum(ev.offset_ms, 0),
      raw_offset: asNum(ev.raw_offset, 0),
      kind,
      data: asStr(ev.data),
      cols: asOptNum(ev.cols) ?? undefined,
      rows: asOptNum(ev.rows) ?? undefined,
      block_id: asOptStr(ev.block_id) ?? undefined,
      gap_dropped_bytes: asOptNum(ev.gap_dropped_bytes) ?? undefined,
    }
  })
  return {
    session,
    recording_manifest: manifest,
    cols: asNum(rec.cols, manifest.cols || 120),
    rows: asNum(rec.rows, manifest.rows || 32),
    duration_ms: asNum(rec.duration_ms, manifest.duration_ms || 0),
    events,
    replaced_non_utf8_bytes: asNum(rec.replaced_non_utf8_bytes, 0),
    compaction_gaps: asNum(rec.compaction_gaps, manifest.compaction_gaps.length),
    truncated: Boolean(rec.truncated),
    source: asStr(rec.source, 'agent_live'),
    unavailable_reason: asOptStr(rec.unavailable_reason) ?? manifest.unavailable_reason,
  }
}

export async function exportDirectoryRecording(
  tenantId: string,
  sessionId: string,
  format: 'cast' | 'mhrec',
): Promise<WebRecordingExportResult> {
  const raw = await api.get<unknown>(
    `/tenant/${encodeURIComponent(tenantId)}/ssh-directory/sessions/${encodeURIComponent(sessionId)}/recording/export?format=${format}`,
  )
  const rec = asRec(raw)
  const contentText = asStr(rec.content_text)
  const contentB64 = asOptStr(rec.content_b64)
  return {
    format: rec.format === 'mhrec' ? 'mhrec' : format,
    filename: asStr(rec.filename, `meshharbor-${sessionId.slice(0, 8)}.${format}`),
    mime_type: asStr(
      rec.mime_type,
      format === 'cast' ? 'application/x-asciicast+json' : 'application/octet-stream',
    ),
    content_text: contentText,
    content_b64: contentB64,
    byte_length: asNum(rec.byte_length, new TextEncoder().encode(contentText).byteLength),
    non_utf8_replacements: asNum(rec.non_utf8_replacements, 0),
    compaction_gaps: asNum(rec.compaction_gaps, 0),
  }
}

export async function listFleetExecJobs(tenantId: string): Promise<WebExecJob[]> {
  const res = await api.get<unknown>(
    `/tenant/${encodeURIComponent(tenantId)}/exec/jobs?limit=50`,
  )
  return adaptExecJobList(res)
}

export async function createFleetExecJob(
  tenantId: string,
  payload: {
    title?: string
    target_agent_ids: string[]
    command: string
    execution_mode: WebSnippetMode
    snippet_id?: string | null
    public_params?: Record<string, string>
    secret_params?: Record<string, string>
    timeout_secs?: number
  },
): Promise<WebExecJob> {
  const wirePayload = toServerCreateExecJobPayload(payload)
  const res = await api.post<unknown>(
    `/tenant/${encodeURIComponent(tenantId)}/exec/jobs`,
    wirePayload,
  )
  return adaptExecJobDetail(res)
}

export async function rerunFleetExecJob(
  tenantId: string,
  jobId: string,
  includeUnknown: boolean,
  secretParams?: Record<string, string>,
): Promise<WebExecJob> {
  const res = await api.post<unknown>(
    `/tenant/${encodeURIComponent(tenantId)}/exec/jobs/${encodeURIComponent(jobId)}/rerun`,
    {
      include_unknown: includeUnknown,
      ...(secretParams && Object.keys(secretParams).length > 0 ? { secret_params: secretParams } : {}),
    },
  )
  return adaptExecJobDetail(res)
}

/**
 * Consume real Phase 4 Fleet Exec SSE output stream (`/exec/jobs/{id}/stream`)
 * emitting monotonic `output_chunk` (`data_b64` / `text`), `run_status`, and
 * `job_finished` events (Board C P1 #10).
 */
export async function streamFleetExecJobOutput(
  tenantId: string,
  jobId: string,
  onEvent: (ev: WebExecSseEvent) => void,
  signal?: AbortSignal,
): Promise<void> {
  const url = appPath(
    `/api/tenant/${encodeURIComponent(tenantId)}/exec/jobs/${encodeURIComponent(jobId)}/stream`,
  )
  const resp = await fetch(url, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'text/event-stream' },
    signal,
  })
  if (!resp.ok || !resp.body) {
    throw new Error(`Exec stream failed (HTTP ${resp.status})`)
  }
  const reader = resp.body.getReader()
  const decoder = new TextDecoder('utf-8', { fatal: false })
  let buffer = ''
  let currentEvent = ''
  const dataLines: string[] = []

  const flushBlock = () => {
    if (dataLines.length === 0) {
      currentEvent = ''
      return
    }
    const rawJson = dataLines.join('\n').trim()
    const eventName = currentEvent || 'message'
    dataLines.length = 0
    currentEvent = ''
    if (!rawJson) return
    try {
      const parsed = JSON.parse(rawJson) as Record<string, unknown>
      onEvent({
        event: asStr(parsed.event, eventName),
        attempt_id: asOptStr(parsed.attempt_id) ?? undefined,
        agent_id: asOptStr(parsed.agent_id) ?? undefined,
        stream: parsed.stream === 'stderr' ? 'stderr' : parsed.stream === 'stdout' ? 'stdout' : undefined,
        stream_offset: asOptNum(parsed.stream_offset) ?? undefined,
        data_b64: asOptStr(parsed.data_b64) ?? undefined,
        text: asOptStr(parsed.text) ?? undefined,
        ts_ms: asOptNum(parsed.ts_ms) ?? undefined,
        status: asOptStr(parsed.status ?? parsed.state) ?? undefined,
        exit_code: asOptNum(parsed.exit_code),
      })
    } catch {
      /* ignore non-JSON keepalive comments */
    }
  }

  try {
    while (true) {
      const { value, done } = await reader.read()
      if (done) break
      buffer += decoder.decode(value, { stream: true })
      const lines = buffer.split(/\r?\n/)
      buffer = lines.pop() ?? ''
      for (const line of lines) {
        if (line.startsWith('event:')) {
          currentEvent = line.slice(6).trim()
        } else if (line.startsWith('data:')) {
          dataLines.push(line.slice(5).trimStart())
        } else if (line === '') {
          flushBlock()
        }
      }
    }
    flushBlock()
  } finally {
    try {
      reader.releaseLock()
    } catch {
      /* ignore */
    }
  }
}

export async function listFleetSnippets(tenantId: string): Promise<WebExecSnippet[]> {
  const res = await api.get<unknown>(
    `/tenant/${encodeURIComponent(tenantId)}/exec/snippets`,
  )
  return adaptSnippetList(res)
}

export async function createFleetSnippet(
  tenantId: string,
  payload: Omit<WebExecSnippet, 'id'>,
): Promise<WebExecSnippet> {
  const mode = toServerExecutionMode(payload.execution_mode)
  const wire = {
    name: payload.name,
    description: payload.description,
    execution_mode: mode,
    script: mode === 'argv' ? null : payload.command_template,
    program: mode === 'argv' ? splitArgvCommand(payload.command_template).program : null,
    args: mode === 'argv' ? splitArgvCommand(payload.command_template).args : [],
    tags: payload.tags,
    timeout_secs: payload.timeout_secs,
    params_schema: payload.params.map((p) => ({
      name: p.name,
      label: p.label,
      param_type: p.param_type === 'integer' ? 'int' : p.param_type,
      required: p.required,
      default: p.default_value ?? null,
      description: p.description ?? '',
      enum_values: p.enum_options ?? [],
    })),
  }
  const res = await api.post<unknown>(
    `/tenant/${encodeURIComponent(tenantId)}/exec/snippets`,
    wire,
  )
  return adaptSnippetRow(res)
}

export async function deleteFleetSnippet(tenantId: string, snippetId: string): Promise<void> {
  await api.delete(
    `/tenant/${encodeURIComponent(tenantId)}/exec/snippets/${encodeURIComponent(snippetId)}`,
  )
}
