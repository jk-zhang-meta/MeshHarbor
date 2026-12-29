// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Explicit DTO adapters aligning Desktop UI models with the exact serialized
 * Phase 2/3 SSH Session Directory and Phase 4 Fleet Exec / Snippets server
 * contracts (Board C P1 #10, #11, #15).
 */
import type {
  CommandBlockConfidence,
  CommandBlockProvenance,
  CreateExecJobInput,
  ExecContainmentStatus,
  ExecDrainStatus,
  ExecJobSseOutputEvent,
  ExecJobTargetRun,
  ExecJobView,
  ExecOutputChunk,
  ExecRunStatus,
  ExecSnippet,
  PersistenceAxisVerdict,
  PersistenceCapabilities,
  RecordingExportResult,
  RecordingManifest,
  ReplayChunkEvent,
  ReplaySessionBundle,
  SessionAttachmentState,
  SessionCommandBlock,
  SessionConnectivityState,
  SessionProcessState,
  SessionRecordingState,
  SnippetExecutionMode,
  SnippetParamSpec,
  SnippetParamType,
  SshSessionSummary,
  TwoTierSearchCoverage,
  TwoTierSearchHit,
  TwoTierSearchResponse,
} from './types'

type UnknownRecord = Record<string, unknown>

function asRecord(value: unknown): UnknownRecord {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as UnknownRecord)
    : {}
}

function asString(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback
}

function asOptionalString(value: unknown): string | null {
  return typeof value === 'string' && value.trim().length > 0 ? value : null
}

function asNumber(value: unknown, fallback = 0): number {
  if (typeof value === 'number' && Number.isFinite(value)) return value
  if (typeof value === 'string' && value.trim().length > 0) {
    const parsed = Number(value)
    if (Number.isFinite(parsed)) return parsed
  }
  return fallback
}

function asOptionalNumber(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return value
  return null
}

/**
 * Parse ISO-8601 timestamps (Rust `DateTime<Utc>`) OR numeric epoch milliseconds
 * without ever producing `NaN`.
 */
export function parseTimestampMs(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return value
  if (typeof value === 'string') {
    const trimmed = value.trim()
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

function decodeBase64Utf8(b64: string): string {
  try {
    const binary = atob(b64)
    const bytes = new Uint8Array(binary.length)
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i)
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes)
  } catch {
    return ''
  }
}

export function toServerExecutionMode(
  mode: SnippetExecutionMode | string | undefined,
): 'argv' | 'shell_typed' | 'raw_shell_template' {
  const norm = String(mode ?? '').trim().toLowerCase()
  if (norm === 'argv') return 'argv'
  if (norm === 'rawshelltemplate' || norm === 'raw_shell_template') {
    return 'raw_shell_template'
  }
  return 'shell_typed'
}

export function fromServerExecutionMode(raw: unknown): SnippetExecutionMode {
  const norm = String(raw ?? '').trim().toLowerCase()
  if (norm === 'argv') return 'Argv'
  if (norm === 'rawshelltemplate' || norm === 'raw_shell_template') {
    return 'RawShellTemplate'
  }
  return 'ShellTyped'
}

function toServerParamType(t: SnippetParamType | string): 'string' | 'int' | 'bool' | 'enum' | 'secret' {
  const norm = String(t ?? '').trim().toLowerCase()
  if (norm === 'integer' || norm === 'int') return 'int'
  if (norm === 'bool' || norm === 'boolean') return 'bool'
  if (norm === 'enum') return 'enum'
  if (norm === 'secret') return 'secret'
  return 'string'
}

function fromServerParamType(raw: unknown): SnippetParamType {
  const norm = String(raw ?? '').trim().toLowerCase()
  if (norm === 'int' || norm === 'integer') return 'integer'
  if (norm === 'enum') return 'enum'
  if (norm === 'secret') return 'secret'
  return 'string'
}

function splitArgvCommand(command: string): { program: string; args: string[] } {
  const tokens: string[] = []
  let current = ''
  let quote: '"' | "'" | null = null
  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i]!
    if (quote) {
      if (ch === quote) {
        quote = null
      } else {
        current += ch
      }
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current)
        current = ''
      }
      continue
    }
    current += ch
  }
  if (current.length > 0) tokens.push(current)
  return {
    program: tokens[0] ?? '',
    args: tokens.slice(1),
  }
}

/**
 * Translate Desktop UI `CreateExecJobInput` into the exact serialized Phase 4
 * `POST /api/tenant/{tid}/exec/jobs` request payload.
 */
export function toServerCreateExecJobPayload(
  input: CreateExecJobInput,
): Record<string, unknown> {
  const mode = toServerExecutionMode(input.execution_mode)
  const payload: Record<string, unknown> = {
    execution_mode: mode,
    agent_ids: input.target_agent_ids,
    params: input.public_params ?? {},
    secret_params: input.secret_params ?? {},
    timeout_secs: input.timeout_secs ?? 120,
  }
  if (input.title?.trim()) {
    payload.title = input.title.trim()
  }
  if (input.snippet_id) {
    payload.snippet_id = input.snippet_id
  }
  if (typeof input.concurrency === 'number' && Number.isFinite(input.concurrency)) {
    payload.max_concurrency = Math.max(1, Math.trunc(input.concurrency))
  }
  const cmd = input.command.trim()
  if (mode === 'argv') {
    const parsed = splitArgvCommand(cmd)
    if (parsed.program) {
      payload.program = parsed.program
      payload.args = parsed.args
    }
    payload.command = cmd
  } else {
    payload.command = cmd
    payload.script = cmd
  }
  return payload
}

/**
 * Translate Desktop UI snippet editor state into the exact serialized Phase 4
 * `POST`/`PUT /api/tenant/{tid}/exec/snippets` (`UpsertSnippetInput`) payload.
 */
export function toServerUpsertSnippetPayload(
  snippet: Omit<ExecSnippet, 'id' | 'updated_at_ms'> & { id?: string },
): Record<string, unknown> {
  const mode = toServerExecutionMode(snippet.execution_mode)
  const paramsSchema = (snippet.params ?? []).map((p) => ({
    name: p.name,
    label: p.label,
    param_type: toServerParamType(p.param_type),
    required: Boolean(p.required),
    default: p.default_value ?? null,
    description: p.description ?? '',
    enum_values: p.enum_options ?? [],
    env_name: p.env_name ?? null,
  }))
  const parsedArgv =
    mode === 'argv'
      ? snippet.argv && snippet.argv.length > 0
        ? { program: snippet.argv[0] ?? '', args: snippet.argv.slice(1) }
        : splitArgvCommand(snippet.command_template)
      : null
  return {
    name: snippet.name,
    description: snippet.description ?? '',
    execution_mode: mode,
    program: mode === 'argv' ? (parsedArgv?.program ?? '') : '',
    args: mode === 'argv' ? (parsedArgv?.args ?? []) : [],
    script: mode === 'argv' ? '' : (snippet.command_template ?? ''),
    params_schema: paramsSchema,
    tags: snippet.tags ?? [],
    timeout_secs: snippet.timeout_secs ?? 120,
  }
}

export function adaptSnippetRow(raw: unknown): ExecSnippet {
  const rec = asRecord(raw)
  const mode = fromServerExecutionMode(rec.execution_mode)
  const rawArgs = Array.isArray(rec.args) ? rec.args.map((a) => String(a)) : []
  const program = asOptionalString(rec.program)
  const script = asOptionalString(rec.script) ?? asOptionalString(rec.command_template) ?? ''
  const argv = program ? [program, ...rawArgs] : rawArgs.length > 0 ? rawArgs : undefined
  const commandTemplate =
    script || (argv && argv.length > 0 ? argv.join(' ') : '')

  const rawParams = Array.isArray(rec.params_schema)
    ? rec.params_schema
    : Array.isArray(rec.params)
      ? rec.params
      : []
  const params: SnippetParamSpec[] = rawParams.map((entry) => {
    const p = asRecord(entry)
    const enumRaw = Array.isArray(p.enum_values)
      ? p.enum_values
      : Array.isArray(p.enum_options)
        ? p.enum_options
        : undefined
    return {
      name: asString(p.name),
      label: asString(p.label, asString(p.name)),
      param_type: fromServerParamType(p.param_type),
      required: Boolean(p.required),
      default_value:
        p.default_value !== undefined && p.default_value !== null
          ? String(p.default_value)
          : p.default !== undefined && p.default !== null
            ? String(p.default)
            : undefined,
      description: asOptionalString(p.description) ?? undefined,
      enum_options: enumRaw?.map((v) => String(v)),
      env_name: asOptionalString(p.env_name) ?? undefined,
    }
  })

  return {
    id: asString(rec.snippet_id, asString(rec.id)),
    name: asString(rec.name),
    description: asString(rec.description),
    execution_mode: mode,
    command_template: commandTemplate,
    argv,
    tags: Array.isArray(rec.tags) ? rec.tags.map((t) => String(t)) : [],
    params,
    timeout_secs: asNumber(rec.timeout_secs, 120),
    updated_at_ms: asNumber(rec.updated_at_ms, Date.now()),
  }
}

export function adaptSnippetList(raw: unknown): ExecSnippet[] {
  if (Array.isArray(raw)) {
    return raw.map(adaptSnippetRow)
  }
  const rec = asRecord(raw)
  const list = Array.isArray(rec.snippets)
    ? rec.snippets
    : Array.isArray(rec.items)
      ? rec.items
      : []
  return list.map(adaptSnippetRow)
}

function normalizeExecRunStatus(raw: unknown): ExecRunStatus {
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
): ExecRunStatus | null {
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

function deriveCommandPreviewFromJob(job: UnknownRecord): string {
  const direct =
    asOptionalString(job.command_display) ??
    asOptionalString(job.command_preview) ??
    asOptionalString(job.command) ??
    asOptionalString(job.script)
  if (direct) return direct
  const prog = asOptionalString(job.program)
  if (prog) {
    return [prog, ...(Array.isArray(job.args) ? job.args.map(String) : [])].join(' ')
  }
  const spec = asRecord(job.frozen_spec_json)
  const specDirect =
    asOptionalString(spec.command_display) ??
    asOptionalString(spec.script) ??
    asOptionalString(spec.command)
  if (specDirect) return specDirect
  const specProg = asOptionalString(spec.program)
  if (specProg) {
    return [specProg, ...(Array.isArray(spec.args) ? spec.args.map(String) : [])].join(' ')
  }
  return ''
}

function normalizeContainment(raw: unknown): ExecContainmentStatus {
  const s = String(raw ?? '').trim().toLowerCase()
  if (s === 'confirmed_clean') return 'confirmed_clean'
  if (s === 'best_effort_pgid') return 'best_effort_pgid'
  return 'unconfirmed'
}

function normalizeDrain(raw: unknown): ExecDrainStatus {
  const s = String(raw ?? '').trim().toLowerCase()
  if (s === 'complete') return 'complete'
  if (s === 'incomplete_inherited_fd') return 'incomplete_inherited_fd'
  return 'truncated'
}

export function adaptExecJobDetail(
  raw: unknown,
  existingChunksByAttempt?: Map<string, ExecOutputChunk[]>,
): ExecJobView {
  const outer = asRecord(raw)
  // Unwrap `{ detail: ExecJobDetail }` (from cancel / rerun endpoints).
  const root = outer.detail && typeof outer.detail === 'object' ? asRecord(outer.detail) : outer

  // Already-shaped UI mock `ExecJobView` (has `job_id` at top level and no nested `job`).
  if (typeof root.job_id === 'string' && !root.job) {
    const runs = Array.isArray(root.runs)
      ? root.runs.map((r) => {
          const rr = asRecord(r)
          const attemptId = asString(rr.attempt_id, asString(rr.active_attempt_id, asString(rr.agent_id)))
          const existing = existingChunksByAttempt?.get(attemptId)
          const rawChunks = Array.isArray(rr.chunks)
            ? (rr.chunks as ExecOutputChunk[])
            : existing ?? []
          const startedMs = parseTimestampMs(rr.started_at_ms ?? rr.started_at)
          const endedMs = parseTimestampMs(rr.ended_at_ms ?? rr.finished_at_ms ?? rr.finished_at)
          const computedDur =
            startedMs !== null && endedMs !== null && endedMs >= startedMs
              ? endedMs - startedMs
              : asNumber(rr.duration_ms, 0)
          return {
            attempt_id: attemptId,
            agent_id: asString(rr.agent_id),
            device_name: asString(rr.device_name, asString(rr.agent_name, asString(rr.agent_id))),
            device_os: asOptionalString(rr.device_os) ?? undefined,
            status: normalizeExecRunStatus(rr.status),
            exit_code: asOptionalNumber(rr.exit_code),
            containment_status: normalizeContainment(rr.containment_status),
            output_drain_status: normalizeDrain(rr.output_drain_status),
            started_at_ms: startedMs,
            ended_at_ms: endedMs,
            duration_ms: Number.isFinite(computedDur) && computedDur >= 0 ? computedDur : 0,
            error_detail: asOptionalString(rr.error_detail),
            chunks: rawChunks,
          }
        })
      : []
    const cmdPreview = deriveCommandPreviewFromJob(root)
    return {
      job_id: root.job_id,
      title: asOptionalString(root.title) ?? asOptionalString(root.snippet_name) ?? cmdPreview.slice(0, 64),
      command_preview: cmdPreview,
      execution_mode: fromServerExecutionMode(root.execution_mode),
      snippet_id: asOptionalString(root.snippet_id),
      snippet_name: asOptionalString(root.snippet_name),
      has_secret_params: Boolean(root.has_secret_params),
      public_params: asRecord(root.public_params ?? root.public_params_json) as Record<string, string>,
      redacted_param_names: Array.isArray(root.redacted_param_names)
        ? root.redacted_param_names.map((v) => String(v))
        : [],
      created_at_ms:
        parseTimestampMs(root.created_at_ms ?? root.created_at ?? root.issued_at_unix_ms) ??
        Date.now(),
      finished_at_ms: parseTimestampMs(root.finished_at_ms ?? root.finished_at),
      created_by: asString(root.created_by, asString(root.created_by_user_id, 'unknown')),
      timeout_secs: asNumber(root.timeout_secs, 120),
      runs,
    }
  }

  // Real Phase 4 `ExecJobDetail { job, counts, runs, attempts }`
  const job = asRecord(root.job)
  const rawRuns = Array.isArray(root.runs) ? root.runs.map(asRecord) : []
  const rawAttempts = Array.isArray(root.attempts) ? root.attempts.map(asRecord) : []

  const attemptById = new Map<string, UnknownRecord>()
  const latestAttemptByRun = new Map<string, UnknownRecord>()
  const latestAttemptByAgent = new Map<string, UnknownRecord>()
  for (const att of rawAttempts) {
    const attId = asString(att.attempt_id)
    const runId = asString(att.run_id)
    const agentId = asString(att.agent_id)
    const attNum = asNumber(att.attempt_no ?? att.attempt_number, 1)
    if (attId) attemptById.set(attId, att)
    if (runId) {
      const prev = latestAttemptByRun.get(runId)
      if (!prev || attNum >= asNumber(prev.attempt_no ?? prev.attempt_number, 0)) {
        latestAttemptByRun.set(runId, att)
      }
    }
    if (agentId) {
      const prev = latestAttemptByAgent.get(agentId)
      if (!prev || attNum >= asNumber(prev.attempt_no ?? prev.attempt_number, 0)) {
        latestAttemptByAgent.set(agentId, att)
      }
    }
  }

  const jobFinishedMs = parseTimestampMs(job.finished_at_ms ?? job.finished_at)

  const runs: ExecJobTargetRun[] = rawRuns.map((run) => {
    const runId = asString(run.run_id)
    const agentId = asString(run.agent_id)
    const activeAttemptId = asOptionalString(run.active_attempt_id) ?? asOptionalString(run.latest_attempt_id)
    const att = activeAttemptId
      ? (attemptById.get(activeAttemptId) ?? {})
      : (latestAttemptByRun.get(runId) ?? latestAttemptByAgent.get(agentId) ?? {})
    const attemptId = activeAttemptId ?? asString(att.attempt_id, runId || agentId)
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
    const computedDur =
      startedMs !== null && endedMs !== null && endedMs >= startedMs
        ? endedMs - startedMs
        : asNumber(att.duration_ms ?? run.duration_ms, 0)
    const durationMs = Number.isFinite(computedDur) && computedDur >= 0 ? computedDur : 0
    const exitCode = asOptionalNumber(att.exit_code) ?? asOptionalNumber(run.exit_code)
    const explicitStatus = att.state ?? att.status ?? run.status ?? run.state
    const status =
      explicitStatus !== undefined && explicitStatus !== null && String(explicitStatus).trim() !== ''
        ? normalizeExecRunStatus(explicitStatus)
        : (deriveStatusFromAttemptOutcome(att.process_outcome, exitCode) ?? 'unknown')
    const chunks = existingChunksByAttempt?.get(attemptId) ?? []
    const tailText = asOptionalString(att.output_tail) ?? asOptionalString(att.stderr_tail)
    const hydratedChunks =
      chunks.length > 0
        ? chunks
        : tailText
          ? [
              {
                stream: 'stdout' as const,
                stream_offset: 0,
                ts_ms: endedMs ?? startedMs ?? jobFinishedMs ?? Date.now(),
                text: tailText,
              },
            ]
          : []

    return {
      attempt_id: attemptId,
      agent_id: agentId,
      device_name: asString(run.agent_name, asString(run.device_name, agentId)),
      device_os: asOptionalString(run.device_os) ?? undefined,
      status,
      exit_code: exitCode,
      containment_status: normalizeContainment(att.containment_status ?? run.containment_status),
      output_drain_status: normalizeDrain(att.output_drain_status ?? run.output_drain_status),
      started_at_ms: startedMs,
      ended_at_ms: endedMs,
      duration_ms: durationMs,
      error_detail:
        asOptionalString(att.error_message) ??
        asOptionalString(att.error_detail) ??
        asOptionalString(run.error_message),
      chunks: hydratedChunks,
    }
  })

  const publicParamsObj = asRecord(job.public_params_json ?? job.public_params ?? job.params)
  const publicParams: Record<string, string> = {}
  for (const [k, v] of Object.entries(publicParamsObj)) {
    if (v !== undefined && v !== null) publicParams[k] = String(v)
  }
  const redactedNames = Array.isArray(job.secret_param_names)
    ? job.secret_param_names.map((v) => String(v))
    : Array.isArray(job.redacted_param_names)
      ? job.redacted_param_names.map((v) => String(v))
      : []

  const commandPreview = deriveCommandPreviewFromJob(job)
  const createdAtMs =
    parseTimestampMs(job.created_at_ms ?? job.created_at ?? job.issued_at_unix_ms) ?? Date.now()

  return {
    job_id: asString(job.job_id),
    title:
      asOptionalString(job.title) ??
      asOptionalString(job.snippet_name) ??
      commandPreview.slice(0, 64),
    command_preview: commandPreview,
    execution_mode: fromServerExecutionMode(job.execution_mode),
    snippet_id: asOptionalString(job.snippet_id),
    snippet_name: asOptionalString(job.snippet_name),
    has_secret_params:
      Boolean(job.has_secret_params) ||
      redactedNames.length > 0 ||
      rawAttempts.some((a) => Boolean(a.requires_secrets)),
    public_params: publicParams,
    redacted_param_names: redactedNames,
    created_at_ms: createdAtMs,
    finished_at_ms: jobFinishedMs,
    created_by: asString(
      job.created_by_principal,
      asString(job.created_by, asString(job.created_by_user_id, 'unknown')),
    ),
    timeout_secs: asNumber(job.timeout_secs, 120),
    runs,
  }
}

export function adaptExecJobList(
  raw: unknown,
  existingChunksByAttempt?: Map<string, ExecOutputChunk[]>,
): ExecJobView[] {
  if (Array.isArray(raw)) {
    return raw.map((item) => adaptExecJobDetail(item, existingChunksByAttempt))
  }
  const rec = asRecord(raw)
  const list = Array.isArray(rec.jobs)
    ? rec.jobs
    : Array.isArray(rec.items)
      ? rec.items
      : []
  return list.map((item) => adaptExecJobDetail(item, existingChunksByAttempt))
}

/**
 * Merge real SSE `job_snapshot`/`snapshot`, `output_chunk`, `run_status`, and
 * `job_finished` events into an `ExecJobView` without duplicating offsets.
 */
export function mergeExecSseEventsIntoJob(
  job: ExecJobView,
  events: ExecJobSseOutputEvent[],
): ExecJobView {
  if (!events || events.length === 0) return job
  let current: ExecJobView = {
    ...job,
    runs: job.runs.map((r) => ({ ...r, chunks: [...r.chunks] })),
  }

  for (const ev of events) {
    const evName = String(ev.event ?? '').trim().toLowerCase()
    if ((evName === 'job_snapshot' || evName === 'snapshot') && (ev.job || Array.isArray(ev.runs))) {
      const existingByAttempt = new Map<string, ExecOutputChunk[]>()
      for (const r of current.runs) {
        const key = r.attempt_id.trim()
        if (key && r.chunks.length > 0) {
          existingByAttempt.set(key, [...r.chunks])
        }
      }
      const adapted = adaptExecJobDetail(ev, existingByAttempt)
      current = {
        ...current,
        ...adapted,
        runs: adapted.runs.length > 0 ? adapted.runs : current.runs,
      }
      continue
    }

    if (evName === 'output_chunk' || evName === 'chunk') {
      const attId = ev.attempt_id?.trim()
      const agentId = ev.agent_id?.trim()
      // Strict attempt boundary: NEVER fall back to `agent_id` when an explicit
      // `attempt_id` is present on the event!
      const targetIdx = attId
        ? current.runs.findIndex((r) => r.attempt_id.trim() === attId)
        : agentId
          ? current.runs.findIndex((r) => r.agent_id === agentId)
          : -1
      if (targetIdx < 0) continue
      const targetRun = current.runs[targetIdx]!
      const stream: 'stdout' | 'stderr' = ev.stream === 'stderr' ? 'stderr' : 'stdout'
      const offset = typeof ev.stream_offset === 'number' ? ev.stream_offset : targetRun.chunks.length
      if (targetRun.chunks.some((c) => c.stream === stream && c.stream_offset === offset)) {
        continue
      }
      const text =
        typeof ev.data_b64 === 'string' && ev.data_b64.length > 0
          ? decodeBase64Utf8(ev.data_b64)
          : typeof ev.text === 'string'
            ? ev.text
            : ''
      if (!text) continue
      targetRun.chunks.push({
        stream,
        stream_offset: offset,
        ts_ms: typeof ev.ts_ms === 'number' ? ev.ts_ms : Date.now(),
        text,
      })
      continue
    }

    if (evName === 'run_status') {
      const attId = ev.attempt_id?.trim()
      const agentId = ev.agent_id?.trim()
      // Strict attempt boundary: NEVER apply an older attempt's status onto a newer attempt!
      const runIdx = attId
        ? current.runs.findIndex((r) => r.attempt_id.trim() === attId)
        : agentId
          ? current.runs.findIndex((r) => r.agent_id === agentId)
          : -1
      if (runIdx < 0) continue
      const run = current.runs[runIdx]!
      if (ev.status) run.status = normalizeExecRunStatus(ev.status)
      if (ev.exit_code !== undefined) run.exit_code = ev.exit_code
      if (ev.containment_status) run.containment_status = normalizeContainment(ev.containment_status)
      if (ev.output_drain_status) run.output_drain_status = normalizeDrain(ev.output_drain_status)
      continue
    }

    if (evName === 'job_finished') {
      current.finished_at_ms = current.finished_at_ms ?? Date.now()
      if (ev.counts) {
        const terminalPairs: Array<[string, ExecRunStatus]> = [
          ['succeeded', 'succeeded'],
          ['failed', 'failed'],
          ['timed_out', 'timed_out'],
          ['cancelled', 'cancelled_before_start'],
          ['skipped', 'cancelled_before_start'],
          ['unreachable', 'unreachable'],
          ['unknown', 'unknown'],
          ['secret_expired', 'secret_expired'],
        ]
        const nonZero = terminalPairs.filter(([k]) => (ev.counts?.[k] ?? 0) > 0)
        if (nonZero.length === 1) {
          const onlyStatus = nonZero[0]![1]
          for (const run of current.runs) {
            if (run.status === 'queued' || run.status === 'running') {
              run.status = onlyStatus
            }
          }
        }
      }
    }
  }

  return {
    ...current,
    runs: current.runs.map((run) => ({
      ...run,
      chunks: [...run.chunks].sort((a, b) => a.stream_offset - b.stream_offset || a.ts_ms - b.ts_ms),
    })),
  }
}

function parsePersistenceAxis(val: unknown): PersistenceAxisVerdict {
  if (typeof val === 'string') {
    const lower = val.trim().toLowerCase()
    if (lower === 'yes' || lower === 'verified') return 'yes'
    if (lower === 'degraded') return 'degraded'
    if (lower === 'no') return 'no'
    return 'unknown'
  }
  if (val && typeof val === 'object') {
    const rec = val as UnknownRecord
    if ('Verified' in rec || 'verified' in rec) return 'yes'
    if ('Degraded' in rec || 'degraded' in rec) return 'degraded'
    if ('No' in rec || 'no' in rec) return 'no'
  }
  return 'unknown'
}

function parsePersistenceCaps(raw: unknown): PersistenceCapabilities {
  let obj: UnknownRecord = {}
  if (typeof raw === 'string' && raw.trim().startsWith('{')) {
    try {
      obj = asRecord(JSON.parse(raw))
    } catch {
      obj = {}
    }
  } else if (raw && typeof raw === 'object') {
    obj = asRecord(raw)
  }
  return {
    survives_daemon_restart: parsePersistenceAxis(obj.survives_daemon_restart),
    survives_package_upgrade: parsePersistenceAxis(obj.survives_package_upgrade),
    survives_user_logout: parsePersistenceAxis(obj.survives_user_logout),
    survives_host_crash: parsePersistenceAxis(obj.survives_host_crash),
    survives_reboot: parsePersistenceAxis(obj.survives_reboot),
    detail: asOptionalString(obj.detail) ?? undefined,
  }
}

function normalizeProcessState(raw: unknown): SessionProcessState {
  const s = String(raw ?? '').trim().toLowerCase()
  if (s === 'starting' || s === 'running' || s === 'exited' || s === 'lost') return s
  return 'unknown'
}

function normalizeConnectivityState(raw: unknown): SessionConnectivityState {
  return String(raw ?? '').trim().toLowerCase() === 'offline' ? 'offline' : 'online'
}

function normalizeAttachmentState(raw: unknown): SessionAttachmentState {
  const s = String(raw ?? '').trim().toLowerCase()
  if (s === 'attached' || s === 'handoff_pending' || s === 'quiescing') return s
  return 'detached'
}

function normalizeRecordingState(raw: unknown): SessionRecordingState {
  const s = String(raw ?? '').trim().toLowerCase()
  if (
    s === 'active' ||
    s === 'compacted' ||
    s === 'complete' ||
    s === 'interrupted' ||
    s === 'disabled'
  ) {
    return s
  }
  return 'unavailable'
}

function adaptCommandBlock(raw: unknown, idx: number): SessionCommandBlock {
  const rec = asRecord(raw)
  const provRaw = asString(rec.provenance, 'ProcessTransitionEstimate')
  const provenance: CommandBlockProvenance =
    provRaw === 'ShellReported' || provRaw === 'TerminalMarkerDerived'
      ? provRaw
      : 'ProcessTransitionEstimate'
  const confRaw = asString(rec.confidence, 'low').toLowerCase()
  const confidence: CommandBlockConfidence =
    confRaw === 'high' || confRaw === 'medium' ? confRaw : 'low'
  return {
    block_id: asString(rec.block_id, `blk-${idx + 1}`),
    provenance,
    confidence,
    command_text: asOptionalString(rec.command_text),
    cwd: asOptionalString(rec.cwd),
    exit_code: asOptionalNumber(rec.exit_code),
    started_at_ms: asNumber(rec.started_at_ms, 0),
    ended_at_ms: asOptionalNumber(rec.ended_at_ms),
    duration_ms: asOptionalNumber(rec.duration_ms),
    replay_offset_ms: asOptionalNumber(rec.replay_offset_ms) ?? asOptionalNumber(rec.offset_ms) ?? 0,
  }
}

export function adaptRecordingManifest(
  raw: unknown,
  fallbackSessionId: string,
  fallbackState: SessionRecordingState = 'unavailable',
  fallbackPinned = false,
): RecordingManifest {
  const outer = asRecord(raw)
  const inner = outer.manifest && typeof outer.manifest === 'object' ? asRecord(outer.manifest) : outer
  const state = normalizeRecordingState(inner.recording_state ?? outer.recording_state ?? fallbackState)
  const compRaw = String(inner.completeness ?? outer.completeness ?? '').trim().toLowerCase()
  const completeness: RecordingManifest['completeness'] =
    compRaw === 'complete' || compRaw === 'compacted' || compRaw === 'interrupted'
      ? compRaw
      : 'unavailable'
  return {
    session_id: asString(inner.session_id, asString(outer.session_id, fallbackSessionId)),
    recording_state: state,
    completeness,
    unavailable_reason:
      asOptionalString(inner.unavailable_reason) ?? asOptionalString(outer.unavailable_reason),
    pinned: Boolean(inner.pinned ?? outer.pinned ?? fallbackPinned),
    total_bytes: asNumber(inner.total_bytes ?? outer.total_bytes, 0),
    duration_ms: asNumber(inner.duration_ms ?? outer.duration_ms, 0),
    cols: asNumber(inner.cols ?? outer.cols, 120),
    rows: asNumber(inner.rows ?? outer.rows, 34),
    retained_ranges: Array.isArray(inner.retained_ranges)
      ? (inner.retained_ranges as RecordingManifest['retained_ranges'])
      : [],
    compaction_gaps: Array.isArray(inner.compaction_gaps)
      ? (inner.compaction_gaps as RecordingManifest['compaction_gaps'])
      : [],
    tail_excerpt: asOptionalString(inner.tail_excerpt) ?? undefined,
    non_utf8_replacements: asOptionalNumber(inner.non_utf8_replacements) ?? undefined,
  }
}

/**
 * Safely adapt real Phase 2 `SshSessionRow` or `SshSessionDetail` responses
 * into `SshSessionSummary` without assuming optional fields exist (Board C P1 #11).
 */
export function adaptDirectorySessionRow(raw: unknown): SshSessionSummary {
  const outer = asRecord(raw)
  const row = outer.session && typeof outer.session === 'object' ? asRecord(outer.session) : outer
  const sessionId = asString(row.session_id)
  const shortId = asString(row.short_id, sessionId.slice(0, 8))
  const agentId = asString(row.agent_id)
  const deviceName = asString(row.device_name, asString(row.host_name, agentId.slice(0, 12) || shortId))
  const createdMs = asNumber(row.created_at_ms ?? row.created_at_unix_ms, Date.now())
  const lastActivityMs = asNumber(row.last_activity_ms ?? row.last_activity_at_unix_ms, createdMs)
  const durationSecs = asNumber(
    row.duration_secs,
    Math.max(0, Math.floor((Date.now() - createdMs) / 1000)),
  )
  const recState = normalizeRecordingState(row.recording_state)
  const pinned = Boolean(row.pinned)
  const rawCommands = Array.isArray(outer.commands)
    ? outer.commands
    : Array.isArray(row.command_blocks)
      ? row.command_blocks
      : []
  const latencyObj = asRecord(row.latency)
  const carrierRaw = String(row.carrier_kind ?? '').trim().toLowerCase()
  const connectivity = normalizeConnectivityState(row.connectivity_state)
  const carrierKind: SshSessionSummary['carrier_kind'] =
    connectivity === 'offline'
      ? 'offline'
      : carrierRaw === 'direct' || carrierRaw === 'relay' || carrierRaw === 'derp'
        ? carrierRaw
        : 'direct'

  return {
    session_id: sessionId,
    short_id: shortId,
    agent_id: agentId,
    host_incarnation: asString(row.host_incarnation, 'unknown'),
    device_name: deviceName,
    device_os: asOptionalString(row.device_os) ?? undefined,
    name: asOptionalString(row.name),
    tags: Array.isArray(row.tags) ? row.tags.map((t) => String(t)) : [],
    remote_user: asString(row.remote_user, 'root'),
    principal_id: asString(row.principal_id, 'unknown'),
    cwd: asOptionalString(row.cwd),
    fg_process: asOptionalString(row.fg_process),
    process_state: normalizeProcessState(row.process_state),
    connectivity_state: connectivity,
    attachment_state: normalizeAttachmentState(row.attachment_state),
    recording_state: recState,
    recording_unavailable_reason: asOptionalString(row.recording_unavailable_reason),
    pinned,
    writer_gen: asNumber(row.writer_gen, 0),
    writer_device: asOptionalString(row.writer_device),
    writer_principal: asOptionalString(row.writer_principal),
    watcher_count: asNumber(row.watcher_count, 0),
    carrier_kind: carrierKind,
    carrier_rtt_ms: asOptionalNumber(row.carrier_rtt_ms),
    created_at_ms: createdMs,
    last_activity_ms: lastActivityMs,
    duration_secs: durationSecs,
    exit_code: asOptionalNumber(row.exit_code),
    cols: asNumber(row.cols, 120),
    rows: asNumber(row.rows, 34),
    metadata_revision: asNumber(row.metadata_revision, 1),
    persistence_caps: parsePersistenceCaps(row.persistence_caps ?? row.persistence_caps_json),
    latency: {
      local_sched_ms: asOptionalNumber(latencyObj.local_sched_ms),
      transport_rtt_ms: asOptionalNumber(latencyObj.transport_rtt_ms ?? row.carrier_rtt_ms),
      pty_commit_ms: asOptionalNumber(latencyObj.pty_commit_ms),
    },
    process_tree: Array.isArray(row.process_tree)
      ? (row.process_tree as SshSessionSummary['process_tree'])
      : [],
    command_blocks: rawCommands.map(adaptCommandBlock),
    recording_manifest: adaptRecordingManifest(
      outer.recording_manifest ?? row.recording_manifest,
      sessionId,
      recState,
      pinned,
    ),
    tail_lines: Array.isArray(row.tail_lines)
      ? row.tail_lines.map((l) => String(l))
      : [],
  }
}

export function adaptDirectorySessionList(raw: unknown): SshSessionSummary[] {
  if (Array.isArray(raw)) {
    return raw.map(adaptDirectorySessionRow)
  }
  const rec = asRecord(raw)
  const list = Array.isArray(rec.sessions)
    ? rec.sessions
    : Array.isArray(rec.items)
      ? rec.items
      : []
  return list.map(adaptDirectorySessionRow)
}

/**
 * Adapt real `GET .../recording/events` response into a `ReplaySessionBundle`
 * with real timed frames (Board C P1 #15).
 */
export function adaptReplayBundle(
  rawEventsResp: unknown,
  fallbackInspect?: unknown,
  fallbackManifest?: unknown,
): ReplaySessionBundle {
  const rec = asRecord(rawEventsResp)
  const session = adaptDirectorySessionRow(
    rec.session ? { session: rec.session, commands: rec.commands, recording_manifest: rec.recording_manifest } : fallbackInspect ?? rec,
  )
  const manifest = adaptRecordingManifest(
    rec.recording_manifest ?? fallbackManifest ?? session.recording_manifest,
    session.session_id,
    session.recording_state,
    session.pinned,
  )
  if (typeof rec.duration_ms === 'number' && rec.duration_ms > manifest.duration_ms) {
    manifest.duration_ms = rec.duration_ms
  }
  if (typeof rec.cols === 'number' && rec.cols > 0) manifest.cols = rec.cols
  if (typeof rec.rows === 'number' && rec.rows > 0) manifest.rows = rec.rows

  const rawEvents = Array.isArray(rec.events) ? rec.events : []
  const events: ReplayChunkEvent[] = rawEvents.map((item) => {
    const ev = asRecord(item)
    const kindRaw = asString(ev.kind, 'output')
    const kind: ReplayChunkEvent['kind'] =
      kindRaw === 'keyframe' ||
      kindRaw === 'resize' ||
      kindRaw === 'compaction_gap' ||
      kindRaw === 'keyframe_omitted' ||
      kindRaw === 'command_marker'
        ? kindRaw
        : 'output'
    return {
      offset_ms: asNumber(ev.offset_ms, 0),
      raw_offset: asNumber(ev.raw_offset, 0),
      kind,
      data: asString(ev.data),
      cols: asOptionalNumber(ev.cols) ?? undefined,
      rows: asOptionalNumber(ev.rows) ?? undefined,
      block_id: asOptionalString(ev.block_id) ?? undefined,
      gap_dropped_bytes: asOptionalNumber(ev.gap_dropped_bytes) ?? undefined,
    }
  })

  return {
    session,
    manifest,
    events,
    replaced_non_utf8_bytes: asOptionalNumber(rec.replaced_non_utf8_bytes) ?? undefined,
    truncated: Boolean(rec.truncated),
    source: asOptionalString(rec.source) ?? undefined,
    unavailable_reason: asOptionalString(rec.unavailable_reason) ?? manifest.unavailable_reason,
  }
}

export function adaptExportRecordingResult(
  raw: unknown,
  sessionId: string,
  format: 'cast' | 'mhrec',
): RecordingExportResult {
  const rec = asRecord(raw)
  const contentText =
    typeof rec.content_text === 'string' && rec.content_text.length > 0
      ? rec.content_text
      : typeof rec.content_b64 === 'string' && rec.content_b64.length > 0
        ? decodeBase64Utf8(rec.content_b64)
        : ''
  return {
    format: rec.format === 'mhrec' ? 'mhrec' : format,
    filename: asString(rec.filename, `meshharbor-${sessionId.slice(0, 8)}.${format}`),
    mime_type: asString(
      rec.mime_type,
      format === 'cast' ? 'application/x-asciicast+json' : 'application/octet-stream',
    ),
    content_text: contentText,
    byte_length: asNumber(rec.byte_length, new TextEncoder().encode(contentText).byteLength),
    non_utf8_replacements: asNumber(rec.non_utf8_replacements, 0),
    compaction_gaps: asNumber(rec.compaction_gaps, 0),
  }
}

export function adaptTwoTierSearchResponse(raw: unknown, fallbackQuery: string): TwoTierSearchResponse {
  const rec = asRecord(raw)
  const cov = asRecord(rec.coverage)
  const rawCombined: Array<{ entry: UnknownRecord; defaultTier: 'metadata' | 'recording' }> = []
  if (Array.isArray(rec.hits)) {
    for (const h of rec.hits) rawCombined.push({ entry: asRecord(h), defaultTier: 'metadata' })
  }
  if (Array.isArray(rec.tier_one_hits)) {
    for (const h of rec.tier_one_hits) {
      rawCombined.push({ entry: asRecord(h), defaultTier: 'metadata' })
    }
  }
  if (Array.isArray(rec.tier_two_hits)) {
    for (const h of rec.tier_two_hits) {
      const hr = asRecord(h)
      if (!asOptionalString(hr.ciphertext_b64)) {
        rawCombined.push({ entry: hr, defaultTier: 'recording' })
      }
    }
  }
  const hits: TwoTierSearchHit[] = rawCombined.map(({ entry: h, defaultTier }, idx) => {
    const tierRaw = String(h.tier ?? '').toLowerCase()
    const tier: 'metadata' | 'recording' =
      tierRaw === 'recording' || tierRaw === '2' || tierRaw === 'deep'
        ? 'recording'
        : tierRaw === 'metadata' || tierRaw === '1'
          ? 'metadata'
          : defaultTier
    return {
      hit_id: asString(h.hit_id, `hit-${idx + 1}`),
      session_id: asString(h.session_id),
      device_name: asString(h.device_name, asString(h.agent_id, 'unknown')),
      session_name: asOptionalString(h.session_name),
      tier,
      matched_at_ms: asNumber(h.matched_at_ms ?? h.ts_ms, 0),
      replay_offset_ms: asNumber(h.replay_offset_ms ?? h.offset_ms, 0),
      line_excerpt: asString(h.line_excerpt ?? h.snippet ?? h.command_text),
      highlight_term: asString(h.highlight_term, asString(rec.query, fallbackQuery)),
      command_text: asOptionalString(h.command_text),
      exit_code: asOptionalNumber(h.exit_code),
    }
  })

  const searchedCount = Array.isArray(cov.searched)
    ? cov.searched.length
    : asNumber(cov.searched_nodes, 0)
  const offlineCount = Array.isArray(cov.offline)
    ? cov.offline.length
    : asNumber(cov.offline_nodes, 0)
  const timedOutCount = Array.isArray(cov.timed_out)
    ? cov.timed_out.length
    : asNumber(cov.timed_out_nodes, 0)
  const truncated =
    typeof cov.truncated === 'boolean'
      ? cov.truncated
      : Boolean(cov.response_truncated) ||
        (Array.isArray(cov.truncated) && cov.truncated.length > 0)

  const coverage: TwoTierSearchCoverage = {
    searched_nodes: searchedCount,
    offline_nodes: offlineCount,
    timed_out_nodes: timedOutCount,
    truncated,
    elapsed_ms: asNumber(cov.elapsed_ms, 0),
  }

  return {
    query: asString(rec.query, fallbackQuery),
    hits,
    coverage,
  }
}
