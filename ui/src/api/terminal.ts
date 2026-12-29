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
import {
  decryptOneShotRecordingJson,
  generateEphemeralE2eeKeypair,
  type OneShotEncryptedEnvelope,
} from '@/components/terminal/sessionE2ee'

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
  peer_auth_key?: string | null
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
  started_at_ms?: number | null
  ended_at_ms?: number | null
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
  finished_at_ms?: number | null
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
  job_id?: string
  run_id?: string
  attempt_id?: string
  agent_id?: string
  stream?: 'stdout' | 'stderr'
  stream_offset?: number
  data_b64?: string
  text?: string
  ts_ms?: number
  status?: string
  exit_code?: number | null
  containment_status?: string
  output_drain_status?: string
  snapshot?: WebExecJob
  counts?: Record<string, number>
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

export function parseTimestampMs(val: unknown): number | null {
  if (typeof val === 'number' && Number.isFinite(val)) return val
  if (typeof val === 'string') {
    const trimmed = val.trim()
    if (!trimmed) return null
    if (/^-?\d+(\.\d+)?$/.test(trimmed)) {
      const n = Number(trimmed)
      return Number.isFinite(n) ? n : null
    }
    const parsed = Date.parse(trimmed)
    return Number.isFinite(parsed) ? parsed : null
  }
  return null
}

function extractOneShotEnvelope(
  rec: UnknownRec,
): (OneShotEncryptedEnvelope & { request_id: string; e2ee_context: string | null }) | null {
  const candidates: UnknownRec[] = [rec]
  if (rec.encrypted && typeof rec.encrypted === 'object') {
    candidates.push(asRec(rec.encrypted))
  }
  if (rec.envelope && typeof rec.envelope === 'object') {
    candidates.push(asRec(rec.envelope))
  }
  for (const c of candidates) {
    const agentPub = asOptStr(c.agent_pub_b64)
    const agentNonce = asOptStr(c.agent_nonce_b64)
    const ciphertext = asOptStr(c.ciphertext_b64)
    if (agentPub && agentNonce && ciphertext) {
      return {
        request_id: asOptStr(c.request_id) ?? asOptStr(rec.request_id) ?? '',
        e2ee_context: asOptStr(c.e2ee_context) ?? asOptStr(rec.e2ee_context),
        agent_pub_b64: agentPub,
        agent_nonce_b64: agentNonce,
        peer_auth_sig_b64: asOptStr(c.peer_auth_sig_b64),
        ciphertext_b64: ciphertext,
      }
    }
  }
  return null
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
    peer_auth_key: asOptStr(row.peer_auth_key),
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

export function normalizeExecRunStatus(raw: unknown): WebExecRunStatus {
  const s = String(raw ?? '').trim().toLowerCase()
  switch (s) {
    case 'queued':
    case 'pending':
      return 'queued'
    case 'running':
    case 'dispatched':
    case 'dispatching':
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
    case 'killed':
    case 'skipped':
      return 'cancelled_before_start'
    case 'secret_expired':
      return 'secret_expired'
    default:
      return 'unknown'
  }
}

function deriveStatusFromAttemptOutcome(
  processOutcome: unknown,
  exitCode: number | null,
): WebExecRunStatus | null {
  const norm = String(processOutcome ?? '').trim().toLowerCase()
  if (!norm) return null
  if (norm === 'pending') return 'running'
  if (norm === 'exited') return exitCode === 0 ? 'succeeded' : 'failed'
  if (norm === 'timed_out') return 'timed_out'
  if (norm === 'killed' || norm === 'cancelled_before_start') return 'cancelled_before_start'
  if (norm === 'secret_expired') return 'secret_expired'
  if (norm === 'unknown') return 'unknown'
  return null
}

function deriveCommandPreviewFromJob(job: UnknownRec): string {
  const direct =
    asOptStr(job.command_display) ??
    asOptStr(job.command_preview) ??
    asOptStr(job.command) ??
    asOptStr(job.script)
  if (direct) return direct
  const prog = asOptStr(job.program)
  if (prog) {
    return [prog, ...(Array.isArray(job.args) ? job.args.map(String) : [])].join(' ')
  }
  const spec = asRec(job.frozen_spec_json)
  const specDirect =
    asOptStr(spec.command_display) ?? asOptStr(spec.script) ?? asOptStr(spec.command)
  if (specDirect) return specDirect
  const specProg = asOptStr(spec.program)
  if (specProg) {
    return [specProg, ...(Array.isArray(spec.args) ? spec.args.map(String) : [])].join(' ')
  }
  return ''
}

export function adaptExecJobDetail(
  raw: unknown,
  existingChunksByAttempt?: Map<string, WebExecOutputChunk[]>,
): WebExecJob {
  const outer = asRec(raw)
  const root = outer.detail && typeof outer.detail === 'object' ? asRec(outer.detail) : outer

  if (typeof root.job_id === 'string' && !root.job) {
    const cmdPreview = deriveCommandPreviewFromJob(root)
    return {
      job_id: root.job_id,
      title: asOptStr(root.title) ?? asOptStr(root.snippet_name) ?? cmdPreview.slice(0, 64),
      command_preview: cmdPreview,
      execution_mode: fromServerExecutionMode(root.execution_mode),
      snippet_name: asOptStr(root.snippet_name),
      has_secret_params: Boolean(root.has_secret_params),
      redacted_param_names: Array.isArray(root.redacted_param_names)
        ? root.redacted_param_names.map(String)
        : [],
      created_at_ms:
        parseTimestampMs(root.created_at_ms ?? root.created_at ?? root.issued_at_unix_ms) ??
        Date.now(),
      finished_at_ms: parseTimestampMs(root.finished_at_ms ?? root.finished_at),
      runs: Array.isArray(root.runs) ? (root.runs as WebExecRun[]) : [],
    }
  }

  const job = asRec(root.job)
  const rawRuns = Array.isArray(root.runs) ? root.runs.map(asRec) : []
  const rawAttempts = Array.isArray(root.attempts) ? root.attempts.map(asRec) : []
  const attemptById = new Map<string, UnknownRec>()
  const latestByRun = new Map<string, UnknownRec>()
  const latestByAgent = new Map<string, UnknownRec>()
  for (const att of rawAttempts) {
    const attId = asStr(att.attempt_id)
    const runId = asStr(att.run_id)
    const agentId = asStr(att.agent_id)
    const num = asNum(att.attempt_no ?? att.attempt_number, 1)
    if (attId) attemptById.set(attId, att)
    if (
      runId &&
      (!latestByRun.has(runId) ||
        num >= asNum(latestByRun.get(runId)?.attempt_no ?? latestByRun.get(runId)?.attempt_number, 0))
    ) {
      latestByRun.set(runId, att)
    }
    if (
      agentId &&
      (!latestByAgent.has(agentId) ||
        num >=
          asNum(
            latestByAgent.get(agentId)?.attempt_no ?? latestByAgent.get(agentId)?.attempt_number,
            0,
          ))
    ) {
      latestByAgent.set(agentId, att)
    }
  }

  const jobFinishedMs = parseTimestampMs(job.finished_at_ms ?? job.finished_at)

  const runs: WebExecRun[] = rawRuns.map((run) => {
    const runId = asStr(run.run_id)
    const agentId = asStr(run.agent_id)
    const activeAttemptId = asOptStr(run.active_attempt_id) ?? asOptStr(run.latest_attempt_id)
    const att = activeAttemptId
      ? (attemptById.get(activeAttemptId) ?? {})
      : (latestByRun.get(runId) ?? latestByAgent.get(agentId) ?? {})
    const attemptId = activeAttemptId ?? asStr(att.attempt_id, runId || agentId)
    const startedMs = parseTimestampMs(
      att.started_at_ms ?? att.started_at ?? run.started_at_ms ?? run.started_at,
    )
    const endedMs = parseTimestampMs(
      att.finished_at_ms ??
        att.ended_at_ms ??
        att.finished_at ??
        run.finished_at_ms ??
        run.finished_at,
    )
    const computedDuration =
      startedMs !== null && endedMs !== null && endedMs >= startedMs
        ? endedMs - startedMs
        : asNum(att.duration_ms ?? run.duration_ms, 0)
    const durationMs =
      Number.isFinite(computedDuration) && computedDuration >= 0 ? computedDuration : 0
    const exitCode = asOptNum(att.exit_code) ?? asOptNum(run.exit_code)
    const explicitStatus = att.state ?? att.status ?? run.status ?? run.state
    const status =
      explicitStatus !== undefined && explicitStatus !== null && String(explicitStatus).trim() !== ''
        ? normalizeExecRunStatus(explicitStatus)
        : (deriveStatusFromAttemptOutcome(att.process_outcome, exitCode) ?? 'unknown')
    const tailText = asOptStr(att.output_tail) ?? asOptStr(att.stderr_tail)
    const contRaw = String(att.containment_status ?? run.containment_status ?? '').toLowerCase()
    const drainRaw = String(att.output_drain_status ?? run.output_drain_status ?? '').toLowerCase()
    const existingChunks = existingChunksByAttempt?.get(attemptId) ?? []
    const chunks: WebExecOutputChunk[] =
      existingChunks.length > 0
        ? existingChunks
        : tailText
          ? [
              {
                stream: 'stdout',
                stream_offset: 0,
                ts_ms: endedMs ?? startedMs ?? jobFinishedMs ?? Date.now(),
                text: tailText,
              },
            ]
          : []
    return {
      attempt_id: attemptId,
      agent_id: agentId,
      device_name: asStr(run.agent_name, asStr(run.device_name, agentId)),
      status,
      exit_code: exitCode,
      containment_status:
        contRaw === 'confirmed_clean' || contRaw === 'best_effort_pgid' ? contRaw : 'unconfirmed',
      output_drain_status:
        drainRaw === 'complete' || drainRaw === 'incomplete_inherited_fd' ? drainRaw : 'truncated',
      started_at_ms: startedMs,
      ended_at_ms: endedMs,
      duration_ms: durationMs,
      error_detail: asOptStr(att.error_message) ?? asOptStr(run.error_message),
      chunks,
    }
  })

  const redacted = Array.isArray(job.secret_param_names)
    ? job.secret_param_names.map(String)
    : Array.isArray(job.redacted_param_names)
      ? job.redacted_param_names.map(String)
      : []
  const cmdPreview = deriveCommandPreviewFromJob(job)
  const createdAtMs =
    parseTimestampMs(job.created_at_ms ?? job.created_at ?? job.issued_at_unix_ms) ?? Date.now()

  return {
    job_id: asStr(job.job_id),
    title: asOptStr(job.title) ?? asOptStr(job.snippet_name) ?? cmdPreview.slice(0, 64),
    command_preview: cmdPreview,
    execution_mode: fromServerExecutionMode(job.execution_mode),
    snippet_name: asOptStr(job.snippet_name),
    has_secret_params:
      Boolean(job.has_secret_params) ||
      redacted.length > 0 ||
      rawAttempts.some((a) => Boolean(a.requires_secrets)),
    redacted_param_names: redacted,
    created_at_ms: createdAtMs,
    finished_at_ms: jobFinishedMs,
    runs,
  }
}

export function adaptExecJobList(raw: unknown): WebExecJob[] {
  if (Array.isArray(raw)) return raw.map((item) => adaptExecJobDetail(item))
  const rec = asRec(raw)
  const list = Array.isArray(rec.jobs) ? rec.jobs : Array.isArray(rec.items) ? rec.items : []
  return list.map((item) => adaptExecJobDetail(item))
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
  extraDecryptedHits: UnknownRec[] = [],
): WebTwoTierSearchResponse {
  const rec = asRec(raw)
  const cov = asRec(rec.coverage)
  const rawCombined: Array<{ entry: UnknownRec; defaultTier: 'metadata' | 'recording' }> = []
  if (Array.isArray(rec.hits)) {
    for (const h of rec.hits) rawCombined.push({ entry: asRec(h), defaultTier: 'metadata' })
  }
  if (Array.isArray(rec.tier_one_hits)) {
    for (const h of rec.tier_one_hits) {
      rawCombined.push({ entry: asRec(h), defaultTier: 'metadata' })
    }
  }
  if (Array.isArray(rec.tier_two_hits)) {
    for (const h of rec.tier_two_hits) {
      const hr = asRec(h)
      if (!asOptStr(hr.ciphertext_b64)) {
        rawCombined.push({ entry: hr, defaultTier: 'recording' })
      }
    }
  }
  for (const h of extraDecryptedHits) {
    rawCombined.push({ entry: h, defaultTier: 'recording' })
  }
  const hits: WebTwoTierSearchHit[] = rawCombined.map(({ entry: h, defaultTier }, idx) => {
    const tierRaw = String(h.tier ?? '').toLowerCase()
    const tier: 'metadata' | 'recording' =
      tierRaw === 'recording' || tierRaw === '2' || tierRaw === 'deep'
        ? 'recording'
        : tierRaw === 'metadata' || tierRaw === '1'
          ? 'metadata'
          : defaultTier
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
      elapsed_ms: asNum(cov.elapsed_ms ?? rec.elapsed_ms, 0),
    },
  }
}

export interface ResumeStreamLeaseParams {
  bindingId: string
  writerGen: number
  bindingGen: number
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
  resumeLease?: ResumeStreamLeaseParams | null,
): string {
  const proto = typeof location !== 'undefined' && location.protocol === 'https:' ? 'wss:' : 'ws:'
  const host = typeof location !== 'undefined' ? location.host : 'localhost'
  const path = appPath(
    `/api/tenant/${encodeURIComponent(tenantId)}/ssh-directory/sessions/${encodeURIComponent(sessionId)}/stream`,
  )
  const qs = new URLSearchParams({
    mode,
    initial_credits: String(initialCredits),
  })
  if (
    mode === 'attach' &&
    resumeLease &&
    resumeLease.bindingId.trim().length > 0 &&
    Number.isFinite(resumeLease.writerGen) &&
    resumeLease.writerGen > 0 &&
    Number.isFinite(resumeLease.bindingGen) &&
    resumeLease.bindingGen > 0
  ) {
    qs.set('resume_binding_id', resumeLease.bindingId.trim())
    qs.set('resume_writer_gen', String(Math.trunc(resumeLease.writerGen)))
    qs.set('resume_binding_gen', String(Math.trunc(resumeLease.bindingGen)))
  }
  return `${proto}//${host}${path}?${qs.toString()}`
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
  opts?: {
    includeRecordings?: boolean
    peerAuthKeysByAgent?: Record<string, string | null | undefined>
  },
): Promise<WebTwoTierSearchResponse> {
  const clientKeypair = await generateEphemeralE2eeKeypair()
  const res = await api.post<unknown>(
    `/tenant/${encodeURIComponent(tenantId)}/ssh-directory/search`,
    {
      query,
      include_recordings: opts?.includeRecordings ?? true,
      client_pub_b64: clientKeypair.pubKeyB64,
      client_nonce_b64: clientKeypair.nonceB64,
    },
  )
  const rec = asRec(res)
  const decryptedHits: UnknownRec[] = []

  // Top-level opaque E2EE search response envelope
  const topEnv = extractOneShotEnvelope(rec)
  if (topEnv) {
    const agentId = asOptStr(rec.agent_id)
    const peerAuthKey =
      asOptStr(rec.peer_auth_key) ?? (agentId ? opts?.peerAuthKeysByAgent?.[agentId] : undefined)
    const topContext =
      asOptStr(rec.e2ee_context) ?? asOptStr(topEnv.e2ee_context) ?? `${topEnv.request_id}:search`
    const decrypted = await decryptOneShotRecordingJson<{ hits?: unknown[] }>({
      clientKeypair,
      envelope: topEnv,
      context: topContext,
      peerAuthKey,
    })
    if (Array.isArray(decrypted?.hits)) {
      for (const hit of decrypted.hits) {
        const hr = asRec(hit)
        decryptedHits.push({
          ...hr,
          tier: 'recording',
          ...(agentId && !hr.agent_id ? { agent_id: agentId } : {}),
        })
      }
    }
  }

  // Per-node opaque E2EE search envelopes (`encrypted_agent_hits` from Control Plane Tier-2 fanout)
  const encryptedNodeLists: unknown[] = [
    ...(Array.isArray(rec.encrypted_agent_hits) ? rec.encrypted_agent_hits : []),
    ...(Array.isArray(rec.encrypted_tier_two_results) ? rec.encrypted_tier_two_results : []),
    ...(Array.isArray(rec.encrypted_results) ? rec.encrypted_results : []),
    ...(Array.isArray(rec.encrypted_nodes) ? rec.encrypted_nodes : []),
    ...(Array.isArray(rec.tier_two_encrypted) ? rec.tier_two_encrypted : []),
    ...(Array.isArray(rec.envelopes) ? rec.envelopes : []),
    ...(Array.isArray(rec.tier_two_hits)
      ? rec.tier_two_hits.filter((item) => Boolean(asOptStr(asRec(item).ciphertext_b64)))
      : []),
  ]
  for (const rawNode of encryptedNodeLists) {
    const nodeRec = asRec(rawNode)
    const nodeEnv = extractOneShotEnvelope(nodeRec)
    if (!nodeEnv) continue
    const reqId =
      asOptStr(nodeEnv.request_id) ?? asOptStr(nodeRec.request_id) ?? asOptStr(rec.request_id) ?? ''
    const agentId = asOptStr(nodeRec.agent_id)
    const deviceName = asOptStr(nodeRec.device_name)
    const peerAuthKey =
      asOptStr(nodeRec.peer_auth_key) ??
      (agentId ? opts?.peerAuthKeysByAgent?.[agentId] : undefined)
    const context =
      asOptStr(nodeRec.e2ee_context) ?? asOptStr(nodeEnv.e2ee_context) ?? `${reqId}:search`
    const decrypted = await decryptOneShotRecordingJson<{ hits?: unknown[] }>({
      clientKeypair,
      envelope: nodeEnv,
      context,
      peerAuthKey,
    })
    if (Array.isArray(decrypted?.hits)) {
      for (const hit of decrypted.hits) {
        const hr = asRec(hit)
        decryptedHits.push({
          ...hr,
          tier: 'recording',
          ...(agentId && !hr.agent_id ? { agent_id: agentId } : {}),
          ...(deviceName && !hr.device_name ? { device_name: deviceName } : {}),
        })
      }
    }
  }

  return adaptTwoTierSearchResponse(rec, query, decryptedHits)
}

export async function getDirectoryRecordingEvents(
  tenantId: string,
  sessionId: string,
  opts?: { maxEvents?: number; maxBytes?: number; peerAuthKey?: string | null },
): Promise<WebReplayEventsBundle> {
  const clientKeypair = await generateEphemeralE2eeKeypair()
  const qs = new URLSearchParams()
  if (opts?.maxEvents) qs.set('max_events', String(opts.maxEvents))
  if (opts?.maxBytes) qs.set('max_bytes', String(opts.maxBytes))
  qs.set('client_pub_b64', clientKeypair.pubKeyB64)
  qs.set('client_nonce_b64', clientKeypair.nonceB64)
  const raw = await api.get<unknown>(
    `/tenant/${encodeURIComponent(tenantId)}/ssh-directory/sessions/${encodeURIComponent(sessionId)}/recording/events?${qs.toString()}`,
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

  let payloadRec: UnknownRec = rec
  const env = extractOneShotEnvelope(rec)
  if (env) {
    const peerAuthKey =
      opts?.peerAuthKey ?? asOptStr(rec.peer_auth_key) ?? session.peer_auth_key ?? null
    const decrypted = await decryptOneShotRecordingJson<UnknownRec>({
      clientKeypair,
      envelope: env,
      context: `${env.request_id}:${sessionId}:events`,
      peerAuthKey,
    })
    payloadRec = { ...rec, ...asRec(decrypted) }
  }

  const rawEvents = Array.isArray(payloadRec.events) ? payloadRec.events : []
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
    cols: asNum(payloadRec.cols, manifest.cols || 120),
    rows: asNum(payloadRec.rows, manifest.rows || 32),
    duration_ms: asNum(payloadRec.duration_ms, manifest.duration_ms || 0),
    events,
    replaced_non_utf8_bytes: asNum(payloadRec.replaced_non_utf8_bytes, 0),
    compaction_gaps: asNum(payloadRec.compaction_gaps, manifest.compaction_gaps.length),
    truncated: Boolean(payloadRec.truncated),
    source: asStr(payloadRec.source, env ? 'agent_mhrec_e2ee' : 'agent_live'),
    unavailable_reason:
      asOptStr(payloadRec.unavailable_reason) ??
      (rec.ok === false ? asOptStr(rec.error) : null) ??
      manifest.unavailable_reason,
  }
}

export async function exportDirectoryRecording(
  tenantId: string,
  sessionId: string,
  format: 'cast' | 'mhrec',
  opts?: { peerAuthKey?: string | null },
): Promise<WebRecordingExportResult> {
  const clientKeypair = await generateEphemeralE2eeKeypair()
  const qs = new URLSearchParams({
    format,
    client_pub_b64: clientKeypair.pubKeyB64,
    client_nonce_b64: clientKeypair.nonceB64,
  })
  const raw = await api.get<unknown>(
    `/tenant/${encodeURIComponent(tenantId)}/ssh-directory/sessions/${encodeURIComponent(sessionId)}/recording/export?${qs.toString()}`,
  )
  const rec = asRec(raw)
  let payloadRec: UnknownRec = rec
  const env = extractOneShotEnvelope(rec)
  if (env) {
    const peerAuthKey = opts?.peerAuthKey ?? asOptStr(rec.peer_auth_key) ?? null
    const decrypted = await decryptOneShotRecordingJson<UnknownRec>({
      clientKeypair,
      envelope: env,
      context: `${env.request_id}:${sessionId}:${format}`,
      peerAuthKey,
    })
    payloadRec = { ...rec, ...asRec(decrypted) }
  } else if (rec.ok === false && asOptStr(rec.error)) {
    throw new Error(asOptStr(rec.error)!)
  }
  const contentText = asStr(payloadRec.content_text)
  const contentB64 = asOptStr(payloadRec.content_b64)
  const computedBytes = contentB64
    ? decodeBase64ToBytes(contentB64).byteLength
    : new TextEncoder().encode(contentText).byteLength
  return {
    format: payloadRec.format === 'mhrec' ? 'mhrec' : format,
    filename: asStr(payloadRec.filename, `meshharbor-${sessionId.slice(0, 8)}.${format}`),
    mime_type: asStr(
      payloadRec.mime_type,
      format === 'cast' ? 'application/x-asciicast+json' : 'application/octet-stream',
    ),
    content_text: contentText,
    content_b64: contentB64,
    byte_length: asNum(payloadRec.byte_length, computedBytes),
    non_utf8_replacements: asNum(
      payloadRec.non_utf8_replacements ?? payloadRec.replaced_non_utf8_bytes,
      0,
    ),
    compaction_gaps: asNum(payloadRec.compaction_gaps, 0),
  }
}

export async function listFleetExecJobs(tenantId: string): Promise<WebExecJob[]> {
  const res = await api.get<unknown>(
    `/tenant/${encodeURIComponent(tenantId)}/exec/jobs?limit=50`,
  )
  return adaptExecJobList(res)
}

export async function getFleetExecJob(tenantId: string, jobId: string): Promise<WebExecJob> {
  const res = await api.get<unknown>(
    `/tenant/${encodeURIComponent(tenantId)}/exec/jobs/${encodeURIComponent(jobId)}`,
  )
  return adaptExecJobDetail(res)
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

function parseCountsMap(raw: unknown): Record<string, number> | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined
  const out: Record<string, number> = {}
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof v === 'number' && Number.isFinite(v)) out[k] = v
  }
  return Object.keys(out).length > 0 ? out : undefined
}

const TERMINAL_WEB_EXEC_RUN_STATUSES = new Set<WebExecRunStatus>([
  'succeeded',
  'failed',
  'timed_out',
  'unreachable',
  'unknown',
  'cancelled_before_start',
  'secret_expired',
])

export function isExecRunTerminal(status: WebExecRunStatus): boolean {
  return TERMINAL_WEB_EXEC_RUN_STATUSES.has(status)
}

/**
 * Apply one parsed Phase 4 Fleet Exec SSE event (`job_snapshot`/`snapshot`,
 * `output_chunk`, `run_status`, `job_finished`) onto a `WebExecJob` cleanly so
 * fast/pre-completed jobs immediately transition out of `queued` with full
 * stored output (Board C P1 #4 & #12).
 */
export function applyExecSseEventToJob(job: WebExecJob, ev: WebExecSseEvent): WebExecJob {
  const evName = String(ev.event ?? '').trim().toLowerCase()

  if ((evName === 'job_snapshot' || evName === 'snapshot') && ev.snapshot) {
    const snap = ev.snapshot
    const existingByAttempt = new Map<string, WebExecOutputChunk[]>()
    const existingByAgentWithoutAttempt = new Map<string, WebExecOutputChunk[]>()
    for (const r of job.runs) {
      if (r.chunks.length === 0) continue
      const attId = r.attempt_id.trim()
      if (attId) {
        existingByAttempt.set(attId, [...r.chunks])
      } else if (r.agent_id) {
        existingByAgentWithoutAttempt.set(r.agent_id, [...r.chunks])
      }
    }
    const mergedRuns: WebExecRun[] = snap.runs.map((sr) => {
      const srAttId = sr.attempt_id.trim()
      // Strict attempt boundary: NEVER inherit chunks across different attempt_ids!
      const priorChunks = srAttId
        ? (existingByAttempt.get(srAttId) ?? [])
        : (existingByAgentWithoutAttempt.get(sr.agent_id) ?? [])
      const combined = [...priorChunks]
      for (const c of sr.chunks) {
        if (!combined.some((x) => x.stream === c.stream && x.stream_offset === c.stream_offset)) {
          combined.push(c)
        }
      }
      combined.sort((a, b) => a.stream_offset - b.stream_offset || a.ts_ms - b.ts_ms)
      return {
        ...sr,
        chunks: combined,
      }
    })
    return {
      ...job,
      title: snap.title || job.title,
      command_preview: snap.command_preview || job.command_preview,
      execution_mode: snap.execution_mode,
      snippet_name: snap.snippet_name ?? job.snippet_name,
      has_secret_params: snap.has_secret_params || job.has_secret_params,
      redacted_param_names:
        snap.redacted_param_names.length > 0 ? snap.redacted_param_names : job.redacted_param_names,
      created_at_ms: snap.created_at_ms || job.created_at_ms,
      finished_at_ms: snap.finished_at_ms ?? job.finished_at_ms,
      runs: mergedRuns.length > 0 ? mergedRuns : job.runs,
    }
  }

  if (evName === 'output_chunk' || evName === 'chunk') {
    const attId = ev.attempt_id?.trim()
    const agentId = ev.agent_id?.trim()
    // Strict attempt boundary: NEVER fall back to `agent_id` when an explicit
    // `attempt_id` is present on the event!
    const targetIdx = attId
      ? job.runs.findIndex((r) => r.attempt_id.trim() === attId)
      : agentId
        ? job.runs.findIndex((r) => r.agent_id === agentId)
        : -1
    if (targetIdx < 0) return job
    const targetRun = job.runs[targetIdx]!
    const stream: 'stdout' | 'stderr' = ev.stream === 'stderr' ? 'stderr' : 'stdout'
    const offset = typeof ev.stream_offset === 'number' ? ev.stream_offset : targetRun.chunks.length
    if (targetRun.chunks.some((c) => c.stream === stream && c.stream_offset === offset)) {
      return job
    }
    const text = ev.data_b64 ? decodeBase64Utf8(ev.data_b64) : (ev.text ?? '')
    if (!text) return job
    const nextChunks = [
      ...targetRun.chunks,
      { stream, stream_offset: offset, ts_ms: ev.ts_ms ?? Date.now(), text },
    ].sort((a, b) => a.stream_offset - b.stream_offset || a.ts_ms - b.ts_ms)
    const nextRuns = [...job.runs]
    nextRuns[targetIdx] = { ...targetRun, chunks: nextChunks }
    return { ...job, runs: nextRuns }
  }

  if (evName === 'run_status') {
    const attId = ev.attempt_id?.trim()
    const agentId = ev.agent_id?.trim()
    // Strict attempt boundary: NEVER apply an older attempt's status onto a newer attempt!
    const runIdx = attId
      ? job.runs.findIndex((r) => r.attempt_id.trim() === attId)
      : agentId
        ? job.runs.findIndex((r) => r.agent_id === agentId)
        : -1
    if (runIdx < 0) return job
    const targetRun = job.runs[runIdx]!
    const contRaw = String(ev.containment_status ?? '').toLowerCase()
    const drainRaw = String(ev.output_drain_status ?? '').toLowerCase()
    const nextRuns = [...job.runs]
    nextRuns[runIdx] = {
      ...targetRun,
      status: ev.status ? normalizeExecRunStatus(ev.status) : targetRun.status,
      exit_code: ev.exit_code !== undefined ? ev.exit_code : targetRun.exit_code,
      containment_status:
        contRaw === 'confirmed_clean' || contRaw === 'best_effort_pgid' || contRaw === 'unconfirmed'
          ? contRaw
          : targetRun.containment_status,
      output_drain_status:
        drainRaw === 'complete' ||
        drainRaw === 'incomplete_inherited_fd' ||
        drainRaw === 'truncated'
          ? drainRaw
          : targetRun.output_drain_status,
    }
    return { ...job, runs: nextRuns }
  }

  if (evName === 'job_finished') {
    const counts = ev.counts
    let inferredTerminal: WebExecRunStatus | null = null
    if (counts) {
      const terminalCandidates: Array<[string, WebExecRunStatus]> = [
        ['succeeded', 'succeeded'],
        ['failed', 'failed'],
        ['timed_out', 'timed_out'],
        ['cancelled', 'cancelled_before_start'],
        ['skipped', 'cancelled_before_start'],
        ['unreachable', 'unreachable'],
        ['unknown', 'unknown'],
        ['secret_expired', 'secret_expired'],
      ]
      const nonZero = terminalCandidates.filter(([k]) => (counts[k] ?? 0) > 0)
      if (nonZero.length === 1) {
        inferredTerminal = nonZero[0]![1]
      }
    }
    const nextRuns = job.runs.map((r) => {
      if (isExecRunTerminal(r.status)) return r
      if (inferredTerminal) return { ...r, status: inferredTerminal }
      return r
    })
    return {
      ...job,
      finished_at_ms: job.finished_at_ms ?? Date.now(),
      runs: nextRuns,
    }
  }

  return job
}

/**
 * Consume real Phase 4 Fleet Exec SSE output stream (`/exec/jobs/{id}/stream`)
 * emitting `job_snapshot`/`snapshot`, monotonic `output_chunk` (`data_b64` / `text`),
 * `run_status`, and `job_finished` events (Board C P1 #10 & #12).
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
      const evName = asStr(parsed.event, eventName)
      const normName = evName.trim().toLowerCase()
      const isSnapshot =
        normName === 'job_snapshot' ||
        normName === 'snapshot' ||
        (Boolean(parsed.job) && Array.isArray(parsed.runs))
      const snapshot = isSnapshot ? adaptExecJobDetail(parsed) : undefined
      onEvent({
        event: isSnapshot ? 'job_snapshot' : evName,
        job_id: asOptStr(parsed.job_id) ?? snapshot?.job_id ?? undefined,
        run_id: asOptStr(parsed.run_id) ?? undefined,
        attempt_id: asOptStr(parsed.attempt_id) ?? undefined,
        agent_id: asOptStr(parsed.agent_id) ?? undefined,
        stream: parsed.stream === 'stderr' ? 'stderr' : parsed.stream === 'stdout' ? 'stdout' : undefined,
        stream_offset: asOptNum(parsed.stream_offset) ?? undefined,
        data_b64: asOptStr(parsed.data_b64) ?? undefined,
        text: asOptStr(parsed.text) ?? undefined,
        ts_ms: asOptNum(parsed.ts_ms) ?? undefined,
        status: asOptStr(parsed.status ?? parsed.state) ?? undefined,
        exit_code: asOptNum(parsed.exit_code),
        containment_status: asOptStr(parsed.containment_status) ?? undefined,
        output_drain_status: asOptStr(parsed.output_drain_status) ?? undefined,
        snapshot,
        counts: parseCountsMap(parsed.counts),
      })
    } catch {
      /* ignore non-JSON keepalive comments */
    }
  }

  const onAbort = () => {
    void reader.cancel().catch(() => {})
  }
  if (signal) {
    if (signal.aborted) {
      onAbort()
      throw new DOMException('The operation was aborted.', 'AbortError')
    }
    signal.addEventListener('abort', onAbort, { once: true })
  }

  try {
    while (true) {
      if (signal?.aborted) {
        throw new DOMException('The operation was aborted.', 'AbortError')
      }
      const { value, done } = await reader.read()
      if (signal?.aborted) {
        throw new DOMException('The operation was aborted.', 'AbortError')
      }
      if (done) break
      buffer += decoder.decode(value, { stream: true })
      const lines = buffer.split(/\r?\n/)
      buffer = lines.pop() ?? ''
      for (const line of lines) {
        if (signal?.aborted) {
          throw new DOMException('The operation was aborted.', 'AbortError')
        }
        if (line.startsWith('event:')) {
          currentEvent = line.slice(6).trim()
        } else if (line.startsWith('data:')) {
          dataLines.push(line.slice(5).trimStart())
        } else if (line === '') {
          flushBlock()
        }
      }
    }
    if (signal?.aborted) {
      throw new DOMException('The operation was aborted.', 'AbortError')
    }
    flushBlock()
  } finally {
    signal?.removeEventListener('abort', onAbort)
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
    script: mode === 'argv' ? '' : (payload.command_template ?? ''),
    program: mode === 'argv' ? splitArgvCommand(payload.command_template).program : '',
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
