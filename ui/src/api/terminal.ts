// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Typed Web Dashboard API client for MeshHarbor Session Control Plane,
 * Two-Tier Search, MHRec Recordings & Export, Fleet Exec Jobs, and Typed Snippets.
 *
 * Routes match Phase 2–4 Control Plane endpoints:
 *  - `/tenant/{tid}/ssh-directory/*`
 *  - `/tenant/{tid}/exec/*`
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
  content_text: string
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
  chunks: Array<{
    stream: 'stdout' | 'stderr'
    stream_offset: number
    ts_ms: number
    text: string
  }>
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
  data: string
  block_id?: string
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
  const res = await api.get<{ sessions?: WebTerminalSession[]; items?: WebTerminalSession[] }>(
    `/tenant/${encodeURIComponent(tenantId)}/ssh-directory/sessions?include_exited=true`,
  )
  return res?.sessions ?? res?.items ?? []
}

export async function pinDirectorySession(
  tenantId: string,
  sessionId: string,
  pinned: boolean,
): Promise<WebTerminalSession> {
  return api.patch<WebTerminalSession>(
    `/tenant/${encodeURIComponent(tenantId)}/ssh-directory/sessions/${encodeURIComponent(sessionId)}/pin`,
    { pinned },
  )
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
  return api.post<WebTwoTierSearchResponse>(
    `/tenant/${encodeURIComponent(tenantId)}/ssh-directory/search`,
    { query },
  )
}

export async function exportDirectoryRecording(
  tenantId: string,
  sessionId: string,
  format: 'cast' | 'mhrec',
): Promise<WebRecordingExportResult> {
  return api.get<WebRecordingExportResult>(
    `/tenant/${encodeURIComponent(tenantId)}/ssh-directory/sessions/${encodeURIComponent(sessionId)}/recording/export?format=${format}`,
  )
}

export async function listFleetExecJobs(tenantId: string): Promise<WebExecJob[]> {
  const res = await api.get<{ jobs?: WebExecJob[]; items?: WebExecJob[] }>(
    `/tenant/${encodeURIComponent(tenantId)}/exec/jobs?limit=50`,
  )
  return res?.jobs ?? res?.items ?? []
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
  return api.post<WebExecJob>(`/tenant/${encodeURIComponent(tenantId)}/exec/jobs`, payload)
}

export async function rerunFleetExecJob(
  tenantId: string,
  jobId: string,
  includeUnknown: boolean,
): Promise<WebExecJob> {
  return api.post<WebExecJob>(
    `/tenant/${encodeURIComponent(tenantId)}/exec/jobs/${encodeURIComponent(jobId)}/rerun`,
    { include_unknown: includeUnknown },
  )
}

export async function listFleetSnippets(tenantId: string): Promise<WebExecSnippet[]> {
  const res = await api.get<{ snippets?: WebExecSnippet[]; items?: WebExecSnippet[] }>(
    `/tenant/${encodeURIComponent(tenantId)}/exec/snippets`,
  )
  return res?.snippets ?? res?.items ?? []
}

export async function createFleetSnippet(
  tenantId: string,
  payload: Omit<WebExecSnippet, 'id'>,
): Promise<WebExecSnippet> {
  return api.post<WebExecSnippet>(`/tenant/${encodeURIComponent(tenantId)}/exec/snippets`, payload)
}

export async function deleteFleetSnippet(tenantId: string, snippetId: string): Promise<void> {
  await api.delete(
    `/tenant/${encodeURIComponent(tenantId)}/exec/snippets/${encodeURIComponent(snippetId)}`,
  )
}
