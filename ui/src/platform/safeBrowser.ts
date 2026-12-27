// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * MeshHarbor 8.6.0 — Desktop-Only Safe Isolated Browser Tauri IPC adapter.
 *
 * Strictly gated on real Tauri Desktop runtime (`isTauriRuntime()`) AND native
 * Windows/macOS capabilities (`capabilities.supported === true`). Never calls
 * daemon HTTP directly from WebView JS; all daemon session control, process
 * supervision, and profile storage live in Rust.
 */
import { isTauriRuntime } from './index'

export type SafeBrowserEngine = 'auto' | 'chrome' | 'brave' | 'edge' | 'chromium' | 'custom'

export type SafeBrowserColorTag =
  | 'slate'
  | 'blue'
  | 'teal'
  | 'indigo'
  | 'amber'
  | 'rose'
  | 'violet'

export interface SafeBrowserDetectedBrowser {
  engine: string
  label: string
  path: string
  is_default: boolean
}

export interface SafeBrowserCapabilities {
  supported: boolean
  os: string
  reason?: string | null
  browsers: SafeBrowserDetectedBrowser[]
  default_browser?: string | null
  profiles_dir?: string | null
}

export interface SafeBrowserExitInfo {
  id: string
  name: string
  region_code: string
  region_label: string
  online: boolean
  rtt_ms?: number | null
  suggested_timezone: string
  suggested_locale: string
  supports_ipv6: boolean
  protocols: string[]
}

export interface SafeBrowserProfile {
  id: string
  name: string
  exit_node_id: string
  entry_node_id?: string | null
  browser_engine: SafeBrowserEngine
  custom_browser_path?: string | null
  timezone: string
  locale: string
  startup_url: string
  color_tag: SafeBrowserColorTag | string
  created_at_ms: number
  last_used_at_ms?: number | null
}

export interface SaveSafeBrowserProfileInput {
  id?: string | null
  name: string
  exit_node_id: string
  entry_node_id?: string | null
  browser_engine: SafeBrowserEngine
  custom_browser_path?: string | null
  timezone: string
  locale: string
  startup_url: string
  color_tag: SafeBrowserColorTag | string
}

export interface SafeBrowserRuntimeStatus {
  profile_id: string
  state: 'running' | 'stopped' | 'blocked' | string
  session_id?: string | null
  proxy_addr?: string | null
  exit_node_id?: string | null
  exit_name?: string | null
  exit_region?: string | null
  transport_protocol?: string | null
  browser_engine?: string | null
  pid?: number | null
  started_at_ms?: number | null
  lease_expires_at_ms?: number | null
  underlay_bound: boolean
  active_streams: number
  total_requests: number
  bytes_tx: number
  bytes_rx: number
  verified_exit_ip?: string | null
  verified_exit_country?: string | null
  verified_exit_city?: string | null
  last_error?: string | null
}

export interface SafeBrowserProbeExitResult {
  ok: boolean
  session_id: string
  exit_node_id: string
  exit_ip: string
  country?: string | null
  city?: string | null
  org?: string | null
  latency_ms: number
  matches_expected_ip?: boolean | null
  probed_at_ms: number
}

interface TauriCoreGlobal {
  __TAURI__?: {
    core?: {
      invoke?: <T = unknown>(cmd: string, args?: Record<string, unknown>) => Promise<T>
    }
  }
}

const UNSUPPORTED_WEB_CAPABILITIES: SafeBrowserCapabilities = {
  supported: false,
  os: 'web',
  reason: 'Safe Browser is supported on Windows and macOS Desktop only',
  browsers: [],
  default_browser: null,
  profiles_dir: null,
}

async function invokeSafeBrowser<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!isTauriRuntime()) {
    throw new Error('Safe Browser is supported on Windows and macOS Desktop only')
  }
  const invoke = (globalThis as unknown as TauriCoreGlobal).__TAURI__?.core?.invoke
  if (!invoke) {
    throw new Error('Tauri runtime IPC bridge is unavailable')
  }
  return invoke<T>(cmd, args)
}

let cachedCapabilities: SafeBrowserCapabilities | null = null
let reloadLockedAfterAccountReset = false
let resetListenersBound = false

function ensureSafeBrowserResetListeners(): void {
  if (resetListenersBound || typeof window === 'undefined') return
  resetListenersBound = true
  const onReset = () => {
    reloadLockedAfterAccountReset = true
  }
  window.addEventListener('mh:account-cleared', onReset)
  window.addEventListener('mh:session-ended', onReset)
}

ensureSafeBrowserResetListeners()

export function isSafeBrowserReloadLockedAfterReset(): boolean {
  ensureSafeBrowserResetListeners()
  return reloadLockedAfterAccountReset
}

export function markSafeBrowserAccountReset(): void {
  reloadLockedAfterAccountReset = true
}

export function unlockSafeBrowserAfterManualRefresh(): void {
  reloadLockedAfterAccountReset = false
}

export function resetSafeBrowserCapabilitiesCache(): void {
  cachedCapabilities = null
  reloadLockedAfterAccountReset = false
}

/** Synchronous cache reader for Frame-1 zero-Promise route fast-paths once probed. */
export function getCachedSafeBrowserCapabilities(): SafeBrowserCapabilities | null {
  if (!isTauriRuntime()) return UNSUPPORTED_WEB_CAPABILITIES
  return cachedCapabilities
}

export async function getSafeBrowserCapabilities(
  force = false,
): Promise<SafeBrowserCapabilities> {
  if (!isTauriRuntime()) {
    return UNSUPPORTED_WEB_CAPABILITIES
  }
  if (!force && cachedCapabilities) {
    return cachedCapabilities
  }
  try {
    const caps = await invokeSafeBrowser<SafeBrowserCapabilities>('cmd_safe_browser_capabilities')
    cachedCapabilities = caps
    return caps
  } catch {
    return UNSUPPORTED_WEB_CAPABILITIES
  }
}

export async function listSafeBrowserExits(): Promise<SafeBrowserExitInfo[]> {
  const res = await invokeSafeBrowser<{ ok?: boolean; exits?: SafeBrowserExitInfo[] }>(
    'cmd_safe_browser_exits',
  )
  return Array.isArray(res?.exits) ? res.exits : []
}

export async function listSafeBrowserProfiles(): Promise<SafeBrowserProfile[]> {
  const res = await invokeSafeBrowser<SafeBrowserProfile[]>('cmd_safe_browser_profiles')
  return Array.isArray(res) ? res : []
}

export async function saveSafeBrowserProfile(
  profile: SaveSafeBrowserProfileInput,
): Promise<SafeBrowserProfile> {
  return invokeSafeBrowser<SafeBrowserProfile>('cmd_safe_browser_save_profile', { profile })
}

export async function deleteSafeBrowserProfile(
  profileId: string,
): Promise<{ ok: boolean; removed: boolean }> {
  return invokeSafeBrowser<{ ok: boolean; removed: boolean }>('cmd_safe_browser_delete_profile', {
    profileId,
  })
}

export async function startSafeBrowserProfile(
  profileId: string,
): Promise<SafeBrowserRuntimeStatus> {
  return invokeSafeBrowser<SafeBrowserRuntimeStatus>('cmd_safe_browser_start', { profileId })
}

export async function stopSafeBrowserProfile(
  profileId: string,
): Promise<SafeBrowserRuntimeStatus> {
  return invokeSafeBrowser<SafeBrowserRuntimeStatus>('cmd_safe_browser_stop', { profileId })
}

export async function getSafeBrowserStatus(
  profileId?: string,
): Promise<SafeBrowserRuntimeStatus[]> {
  const res = await invokeSafeBrowser<SafeBrowserRuntimeStatus[]>('cmd_safe_browser_status', {
    profileId: profileId ?? null,
  })
  return Array.isArray(res) ? res : []
}

export async function probeSafeBrowserExit(
  profileId: string,
): Promise<SafeBrowserProbeExitResult> {
  return invokeSafeBrowser<SafeBrowserProbeExitResult>('cmd_safe_browser_probe_exit', {
    profileId,
  })
}
