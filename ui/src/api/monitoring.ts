// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { api } from '@/api/client'
import i18n from '@/plugins/i18n'

export interface MonitoringCapabilities {
  can_see_remote: boolean
  can_see_ssh: boolean
  can_disconnect_remote: boolean
  can_disconnect_ssh: boolean
  can_watch_takeover: boolean
}

export type AttributionKind =
  | 'account'
  | 'member_invite'
  | 'device_invite'
  | 'device_share'
  | 'external'
  | 'key_list'

export interface PartyAttribution {
  device_id?: string
  device_name?: string
  device_os?: string
  account_user_id?: string
  account_name?: string
  account_username?: string
  attribution_kind: AttributionKind
  invite_or_share_label?: string
  inviter_or_owner_name?: string
  invite_or_share_id?: string
}

export interface LiveSessionStatsView {
  bytes_sent: number
  bytes_recv: number
  avg_rtt_ms: number
  peak_fps: number
  input_events: number
}

export interface LiveMonitoringItem {
  kind: 'remote' | 'ssh'
  id: string
  agent_id: string
  phase: string
  started_at: string
  started_at_ms: number
  duration_secs: number
  initiator: PartyAttribution
  target: PartyAttribution
  source: string
  account_mode?: string
  ran_as?: string
  shared_session_id?: string
  resume_allowed?: boolean
  admin_watching?: boolean
  admin_watcher_count?: number
  admin_taken_over?: boolean
  stats?: LiveSessionStatsView
  activity_count?: number
  can_disconnect: boolean
  can_watch_takeover: boolean
}

export interface LiveMonitoringResponse {
  server_time_ms: number
  counts: {
    total: number
    remote: number
    ssh: number
  }
  capabilities: MonitoringCapabilities
  items: LiveMonitoringItem[]
}

export interface HistoryMonitoringItem {
  kind: 'remote' | 'ssh'
  id: string
  agent_id: string
  status: 'live' | 'completed' | 'denied'
  started_at: string
  started_at_ms: number
  ended_at?: string
  duration_secs?: number
  initiator: PartyAttribution
  target: PartyAttribution
  source: string
  carrier?: string
  account_mode?: string
  ran_as?: string
  end_reason?: string
  denied_reason?: string
  grant_id?: string
  stats?: LiveSessionStatsView
  activity_count?: number
}

export interface HistoryMonitoringResponse {
  items: HistoryMonitoringItem[]
  total: number
  page: number
  per_page: number
  total_pages: number
  summary: {
    total_remote: number
    total_ssh: number
    denied_ssh: number
  }
  capabilities: MonitoringCapabilities
}

export interface SshGrantActivityItem {
  id: string
  kind: string
  detail?: string
  exit_code?: number
  allowed: boolean
  caller: string
  at: string
}

export interface SshGrantActivitiesResponse {
  grant_id: string
  items: SshGrantActivityItem[]
}

export interface LiveMonitoringParams {
  kind?: 'all' | 'remote' | 'ssh'
  q?: string
  scope?: 'all' | 'tenant'
  user_id?: string
  agent_id?: string
}

export interface HistoryMonitoringParams {
  kind?: 'all' | 'remote' | 'ssh'
  q?: string
  scope?: 'all' | 'tenant'
  user_id?: string
  agent_id?: string
  date_from?: string
  date_to?: string
  min_duration_secs?: number
  max_duration_secs?: number
  status?: 'all' | 'completed' | 'live' | 'denied'
  page?: number
  per_page?: number
}

export interface DisconnectPayload {
  kind: 'remote' | 'ssh'
  id: string
  agent_id?: string
  shared_session_id?: string
  reason?: string
}

export async function fetchLiveMonitoring(
  tenantId: string,
  params: LiveMonitoringParams = {},
): Promise<LiveMonitoringResponse> {
  const sp = new URLSearchParams()
  if (params.kind && params.kind !== 'all') sp.set('kind', params.kind)
  if (params.q?.trim()) sp.set('q', params.q.trim())
  if (params.scope) sp.set('scope', params.scope)
  if (params.user_id?.trim()) sp.set('user_id', params.user_id.trim())
  if (params.agent_id?.trim()) sp.set('agent_id', params.agent_id.trim())
  const qs = sp.toString()
  return api.get<LiveMonitoringResponse>(
    `/tenant/${tenantId}/monitoring/live${qs ? `?${qs}` : ''}`,
  )
}

export async function fetchMonitoringHistory(
  tenantId: string,
  params: HistoryMonitoringParams = {},
): Promise<HistoryMonitoringResponse> {
  const sp = new URLSearchParams()
  if (params.kind && params.kind !== 'all') sp.set('kind', params.kind)
  if (params.q?.trim()) sp.set('q', params.q.trim())
  if (params.scope) sp.set('scope', params.scope)
  if (params.user_id?.trim()) sp.set('user_id', params.user_id.trim())
  if (params.agent_id?.trim()) sp.set('agent_id', params.agent_id.trim())
  if (params.date_from) sp.set('date_from', params.date_from)
  if (params.date_to) sp.set('date_to', params.date_to)
  if (params.min_duration_secs !== undefined && Number.isFinite(params.min_duration_secs)) {
    sp.set('min_duration_secs', String(Math.max(0, Math.floor(params.min_duration_secs))))
  }
  if (params.max_duration_secs !== undefined && Number.isFinite(params.max_duration_secs)) {
    sp.set('max_duration_secs', String(Math.max(0, Math.floor(params.max_duration_secs))))
  }
  if (params.status && params.status !== 'all') sp.set('status', params.status)
  if (params.page) sp.set('page', String(params.page))
  if (params.per_page) sp.set('per_page', String(params.per_page))
  const qs = sp.toString()
  return api.get<HistoryMonitoringResponse>(
    `/tenant/${tenantId}/monitoring/history${qs ? `?${qs}` : ''}`,
  )
}

export async function fetchSshGrantActivities(
  tenantId: string,
  grantId: string,
): Promise<SshGrantActivitiesResponse> {
  return api.get<SshGrantActivitiesResponse>(
    `/tenant/${tenantId}/monitoring/ssh-grant/${encodeURIComponent(grantId)}/activities`,
  )
}

export async function disconnectLiveSession(
  tenantId: string,
  payload: DisconnectPayload,
): Promise<{ disconnected: boolean; kind: string; id: string; delivered_local: boolean }> {
  return api.post(`/tenant/${tenantId}/monitoring/disconnect`, payload)
}

export async function setMonitorTakeover(
  tenantId: string,
  sessionId: string,
  active: boolean,
): Promise<{ ok: boolean; session_id: string; agent_id: string; active: boolean }> {
  return api.post(`/tenant/${tenantId}/monitoring/takeover`, {
    session_id: sessionId,
    active,
  })
}

function trIfKnown(key: string, named?: Record<string, unknown>): string | null {
  if (!i18n.global.te(key) && !i18n.global.te(key, 'en')) return null
  return named ? i18n.global.t(key, named) : i18n.global.t(key)
}

/** Map verbatim server `SshDenyReason::message()` prose back to its stable snake_case code
 *  so monitoring history can render localized denial reasons regardless of whether the
 *  backend sends a code or the English message string. */
const SSH_DENY_MESSAGE_TO_CODE: Readonly<Record<string, string>> = {
  'meshharbor SSH is disabled for this organization (an admin must enable it)': 'org_disabled',
  'you do not have the SSH_DEVICE permission in this organization': 'no_permission',
  'this device does not accept SSH sessions (its policy is off)': 'device_disabled',
  "this device's policy does not list you as an allowed caller": 'caller_not_allowed',
  'the device you are calling from is not permitted to originate SSH sessions': 'origin_not_allowed',
  'This device is finishing a previous invitation change. The device must confirm cleanup before SSH can start.': 'invite_cleanup_pending',
  'Start SSH from an authorized management device or its paired browser.': 'management_source_denied',
  'Access changed while SSH was starting. Retry with the current policy.': 'ssh_policy_recheck',
  'this device\'s agent does not support meshharbor SSH (needs a build with the ssh-server feature)': 'unsupported',
  'the device is offline': 'offline',
  'the device has no overlay address — it is not on the mesh right now': 'no_overlay_address',
  'too many SSH requests for this device; try again shortly': 'rate_limited',
  'the session public key is missing or not a usable ed25519 key': 'bad_public_key',
  'meshharbor SSH is switched off on the device itself (its own ssh_enabled setting) — only someone with access to that device can turn it on': 'agent_disabled',
  "the grant had already expired when the device received it — the device's clock is probably ahead of the server's by a minute or more": 'grant_expired_on_arrival',
  'the device refused the session grant — its own log (`mh logs --grep ssh:` on that device) says why': 'grant_refused',
  'the device did not confirm the grant within 10 s — its connection to the server may be slow or stale; try again, or check it with `mh exec`': 'grant_unconfirmed',
  "the device's SYSTEM service claimed a grant that was not pending for it (unknown, already claimed, withdrawn, expired or another device's)": 'claim_refused',
  "the agent session's SSH ticket does not hold for this request (ended, for another device or target, or the target's account changed)": 'ticket_refused',
  'no SSH policy on this device admits agent sessions': 'session_not_allowed',
  "this device's agent cannot hold an agent session to one command (needs a build that advertises ssh-one-command)": 'target_too_old',
  'this device asks for a two-factor code': 'two_factor_required',
  'the two-factor code is wrong, expired or already used': 'two_factor_invalid',
  'too many wrong two-factor codes on this device; try later': 'two_factor_locked',
}

export function formatMonitoringReason(reason: string | undefined | null): string {
  if (!reason) return ''
  const trimmed = reason.trim()
  const code = SSH_DENY_MESSAGE_TO_CODE[trimmed] ?? trimmed.toLowerCase()
  return (
    trIfKnown(`mh.monitoring.reason.${code}`) ??
    trIfKnown(`mh.audit.sshDeny.${code}`) ??
    trIfKnown(`mh.audit.deny.${code}`) ??
    trimmed
  )
}

export function formatMonitoringCarrier(carrier: string | undefined | null): string {
  if (!carrier) return ''
  const trimmed = carrier.trim()
  const code = trimmed.toLowerCase()
  return trIfKnown(`mh.monitoring.carrier.${code}`) ?? trimmed
}

export function formatMonitoringAccountMode(mode: string | undefined | null): string {
  if (!mode) return ''
  const trimmed = mode.trim()
  if (trimmed.startsWith('named:')) {
    const label = trIfKnown('mh.sshAs.named') ?? 'named account'
    return `${label}: ${trimmed.slice('named:'.length)}`
  }
  switch (trimmed.toLowerCase()) {
    case 'daemon':
      return trIfKnown('mh.sshAs.agentAccount') ?? trimmed
    case 'console_user':
      return trIfKnown('mh.sshAs.signedIn') ?? trimmed
    case 'named':
      return trIfKnown('mh.sshAs.named') ?? trimmed
    case 'system':
      return trIfKnown('mh.monitoring.account.system') ?? trimmed
    case 'worker':
      return trIfKnown('mh.monitoring.account.worker') ?? trimmed
    default:
      return trIfKnown(`mh.monitoring.account.${trimmed.toLowerCase()}`) ?? trimmed
  }
}

export function formatMonitoringRanAs(ranAs: string | undefined | null): string {
  if (!ranAs) return ''
  const trimmed = ranAs.trim()
  switch (trimmed.toLowerCase()) {
    case 'system':
      return trIfKnown('mh.audit.ranAs.system') ?? 'SYSTEM'
    case 'console_user':
      return trIfKnown('mh.audit.ranAs.console_user') ?? trimmed
    case 'worker':
      return trIfKnown('mh.monitoring.account.worker') ?? trimmed
    case 'daemon':
      return trIfKnown('mh.sshAs.agentAccount') ?? trimmed
    default:
      return trimmed
  }
}

export function formatSshActivityKind(kind: string | undefined | null): string {
  if (!kind) return ''
  const trimmed = kind.trim()
  const code = trimmed.toLowerCase()
  return trIfKnown(`mh.audit.kind.${code}`) ?? trIfKnown(`mh.monitoring.activityKind.${code}`) ?? trimmed
}

export function formatMonitoringDuration(secs: number | undefined | null): string {
  if (secs === undefined || secs === null || !Number.isFinite(secs)) return '—'
  const s = Math.max(0, Math.floor(secs))
  const d = Math.floor(s / 86400)
  const h = Math.floor((s % 86400) / 3600)
  const m = Math.floor((s % 3600) / 60)
  const rem = s % 60
  if (d > 0) return trIfKnown('mh.monitoring.dur.days', { d, h, m }) ?? `${d}d ${h}h ${m}m`
  if (h > 0) return trIfKnown('mh.monitoring.dur.hours', { h, m, s: rem }) ?? `${h}h ${m}m ${rem}s`
  if (m > 0) return trIfKnown('mh.monitoring.dur.minutes', { m, s: rem }) ?? `${m}m ${rem}s`
  return trIfKnown('mh.monitoring.dur.seconds', { s: rem }) ?? `${rem}s`
}

export function formatMonitoringBytes(bytes: number | undefined | null): string {
  if (!bytes || !Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let val = bytes
  let idx = 0
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  return `${val >= 100 || idx === 0 ? Math.round(val) : val.toFixed(1)} ${units[idx]}`
}
