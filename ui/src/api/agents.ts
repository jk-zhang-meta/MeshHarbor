// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { api } from '@/api/client'

export type DurableSshSessionState =
  | 'active'
  | 'detached'
  | 'orphaned'
  | 'exited'
  | 'terminated'
  | 'unreachable'
  | string

export interface WebSshSessionWarning {
  code: string
  severity: 'info' | 'warn' | 'critical' | string
  message: string
  session_id?: string | null
}

export interface WebSshSession {
  session_id: string
  short_id: string
  name?: string | null
  tags: string[]
  state: DurableSshSessionState
  is_live: boolean
  is_terminal: boolean
  run_as_user: string
  principal: string
  cwd?: string | null
  fg_process?: string | null
  fg_cmdline?: string | null
  shell_or_cmd?: string | null
  title?: string | null
  persistence: string
  carrier?: string | null
  created_ms: number
  age_secs: number
  last_attached_ms: number
  last_detached_ms?: number | null
  last_output_ms: number
  ttl: string
  expires_at_ms?: number | null
  attached_clients: number
  watcher_clients: number
  exit_code?: number | null
  exit_signal?: string | null
}

export interface WebSshSessionsResponse {
  agent_id: string
  agent_name: string
  sessions: WebSshSession[]
  warnings: WebSshSessionWarning[]
}

export interface WebSshSessionActionResponse {
  ok: boolean
  action: 'detach' | 'kill' | 'delete' | string
  session_id: string
  killed_verified?: boolean | null
  session?: WebSshSession | null
}

export function listAgentSshSessions(
  tenantId: string,
  agentId: string,
  includeExited = true,
): Promise<WebSshSessionsResponse> {
  const q = includeExited ? 'true' : 'false'
  return api.get<WebSshSessionsResponse>(
    `/tenant/${encodeURIComponent(tenantId)}/agents/${encodeURIComponent(agentId)}/ssh-sessions?include_exited=${q}`,
  )
}

export function detachAgentSshSession(
  tenantId: string,
  agentId: string,
  sessionId: string,
): Promise<WebSshSessionActionResponse> {
  return api.post<WebSshSessionActionResponse>(
    `/tenant/${encodeURIComponent(tenantId)}/agents/${encodeURIComponent(agentId)}/ssh-sessions/${encodeURIComponent(sessionId)}/detach`,
    {},
  )
}

export function killAgentSshSession(
  tenantId: string,
  agentId: string,
  sessionId: string,
  force = false,
): Promise<WebSshSessionActionResponse> {
  return api.post<WebSshSessionActionResponse>(
    `/tenant/${encodeURIComponent(tenantId)}/agents/${encodeURIComponent(agentId)}/ssh-sessions/${encodeURIComponent(sessionId)}/kill`,
    { force },
  )
}

export function deleteAgentSshSession(
  tenantId: string,
  agentId: string,
  sessionId: string,
): Promise<WebSshSessionActionResponse> {
  return api.delete<WebSshSessionActionResponse>(
    `/tenant/${encodeURIComponent(tenantId)}/agents/${encodeURIComponent(agentId)}/ssh-sessions/${encodeURIComponent(sessionId)}`,
  )
}
