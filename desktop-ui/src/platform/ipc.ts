// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Strictly typed Tauri v2 Desktop IPC bridge for MeshHarbor 9.0.0.
 *
 * Security & architecture invariants:
 * - Strictly domain-typed Tauri commands matching `agents/meshharbor-desktop/src/`.
 * - ZERO generic HTTP passthrough and ZERO JWTs in WebView JS.
 * - Automatic transparent fallback to `mockDesktopApi` when `!isTauriRuntime()`.
 * - Account-epoch fence (`useAccountEpoch` / `getAccountEpoch` / `bumpAccountEpoch`)
 *   wired to `mh:account-cleared`, `mh:session-ended`, and Tauri `auth-changed`
 *   events, atomically purging `queryClient` and in-memory device/capability caches.
 */
import { useSyncExternalStore } from 'react'
import { computeGpuFleetSummary, normalizeDesktopInvitations } from '@/lib/format'
import { mockDesktopApi, readMockOsOverride } from './mockAdapter'
import { queryClient } from './queryClient'
import {
  decryptOneShotRecordingJson,
  extractOneShotEnvelope,
  generateEphemeralE2eeKeypair,
} from './sessionE2ee'
import {
  adaptDirectorySessionList,
  adaptDirectorySessionRow,
  adaptExecJobDetail,
  adaptExecJobList,
  adaptExportRecordingResult,
  adaptReplayBundle,
  adaptSnippetList,
  adaptSnippetRow,
  adaptTwoTierSearchResponse,
  toServerCreateExecJobPayload,
  toServerUpsertSnippetPayload,
} from './terminalAdapters'
import type {
  AlertEvent,
  AlertRule,
  CreateExecJobInput,
  ExecJobSseOutputEvent,
  ExecJobView,
  ExecSnippet,
  HandoffTransactionView,
  LaunchNativeHandoffResult,
  NativeTerminalApp,
  NativeTerminalAppOption,
  OpenSessionInput,
  RecordingExportResult,
  ReplaySessionBundle,
  RerunExecJobInput,
  SessionControlOutcome,
  SessionControlRequestInput,
  SessionDirectoryUsage,
  SessionPeekPreview,
  SshSessionSummary,
  TerminalNotifyCompletionInput,
  TerminalNotifyCompletionResult,
  TerminalStreamFrameEvent,
  TerminalStreamOpenInput,
  TerminalStreamOpenResult,
  TerminalWireAuthContext,
  TwoTierSearchResponse,
  ClipboardApplyOptions,
  ClipboardApplyResponse,
  ClipboardConfig,
  ClipboardHistoryResponse,
  ClipboardPickedFile,
  ClipboardPushRequest,
  ControlPlaneAxis,
  DesktopAccountState,
  DesktopAutostartState,
  DesktopConfigEntry,
  DesktopCreateShareInput,
  DesktopDeviceItem,
  DesktopDevicesPage,
  DesktopDevicesScope,
  DesktopDeviceView,
  DesktopFilesDirChange,
  DesktopFilesDirView,
  DesktopJoinOutcome,
  DesktopLeaveInviteResponse,
  DesktopLoginStarted,
  DesktopMeshView,
  DesktopOwnedDeviceRow,
  DesktopPendingConsent,
  DesktopPermissionState,
  DesktopPingResult,
  DesktopPmTilesRangeReply,
  DesktopRestartReport,
  DesktopShareRow,
  DesktopSignOutOutcome,
  DesktopStatusReport,
  DesktopUiLanguageView,
  DesktopUpdateInfo,
  DetectedLocalGame,
  DevicePowerAction,
  EventHubResyncSnapshot,
  EventHubTopic,
  GameLibraryScanResponse,
  GpuFleetResponse,
  GpuRange,
  GpuUserRow,
  GpuUsersResponse,
  HarborFabricAxis,
  LifecycleLeaseKind,
  LocalVpnApplyPatch,
  LocalVpnConnectionRow,
  LocalVpnEvalRuleRequest,
  LocalVpnEvalRuleResponse,
  LocalVpnIpInfo,
  LocalVpnLogRow,
  LocalVpnMaintenanceAction,
  LocalVpnProfileDoc,
  LocalVpnProxyGroup,
  LocalVpnProxyNode,
  LocalVpnRuleProvider,
  LocalVpnSiteTestResult,
  LocalVpnSnapshot,
  LocalVpnSubscriptionItem,
  LocalVpnTemplateItem,
  LocalVpnUpsertSubscriptionInput,
  NativeViewerLaunchInput,
  NativeViewerLaunchResponse,
  NormalizedDesktopInvitation,
  PickedGameExecutable,
  PortForwardCreateRequest,
  PortForwardItem,
  PowerCommandResponse,
  QuickDropAccountSettings,
  QuickDropConfig,
  QuickDropControlResponse,
  QuickDropResolveRecipientResponse,
  QuickDropSendRequest,
  QuickDropSendResponse,
  QuickDropStatusResponse,
  RawDesktopInvitationsPayload,
  SafeBrowserCapabilities,
  SafeBrowserExitInfo,
  SafeBrowserProbeExitResult,
  SafeBrowserProfile,
  SafeBrowserRuntimeStatus,
  SaveSafeBrowserProfileInput,
  UnsubscribeFn,
  VpnAppRule,
  VpnAppRulesResponse,
  VpnGameBoostConfig,
  VpnGameProbeRequest,
  VpnGameProbeResponse,
  WindowIntentDelivery,
  WolSendResponse,
} from './types'

// ── Runtime & Platform OS Detection ────────────────────────────────────────

interface TauriGlobal {
  core: {
    invoke: <T = unknown>(cmd: string, args?: Record<string, unknown>) => Promise<T>
  }
  event?: {
    listen: <T = unknown>(
      event: string,
      handler: (event: { payload: T }) => void,
    ) => Promise<() => void>
  }
}

export type RuntimeOsKind = 'windows' | 'macos' | 'linux' | 'unknown'

export function isTauriRuntime(): boolean {
  if (typeof window === 'undefined') return false
  const w = window as unknown as { __TAURI__?: { core?: { invoke?: unknown } } }
  return typeof w.__TAURI__?.core?.invoke === 'function'
}

/**
 * Detect host desktop OS from navigator hints (or `?mockOs=` override when
 * running outside Tauri). Checks macOS / Darwin BEFORE Windows because the
 * substring `win` occurs inside `darwin`.
 */
export function detectRuntimeOs(): RuntimeOsKind {
  if (!isTauriRuntime()) {
    const override = readMockOsOverride()
    if (override) return override
  }
  if (typeof navigator === 'undefined') return 'unknown'
  const nav = navigator as Navigator & { userAgentData?: { platform?: string } }
  const raw = [nav.userAgentData?.platform, nav.platform, nav.userAgent]
    .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
    .join(' ')
    .toLowerCase()
  if (!raw) return 'unknown'
  if (/macintosh|mac os x|\bmacos\b|\bmacintel\b|\bmacarm\b|\bdarwin\b/.test(raw)) return 'macos'
  if (/\bwin(?:32|64|dows)?\b|windows nt/.test(raw)) return 'windows'
  if (/\blinux\b|\bx11\b/.test(raw)) return 'linux'
  return 'unknown'
}

export function isWindowsDesktop(): boolean {
  return detectRuntimeOs() === 'windows'
}

export function isMacDesktop(): boolean {
  return detectRuntimeOs() === 'macos'
}

/**
 * Local Game Boost is strictly Windows-only on Desktop (hidden on macOS and Linux).
 */
export function isDesktopGameBoostSupported(): boolean {
  return isWindowsDesktop()
}

/**
 * Safe Isolated Browser is strictly Windows & macOS Desktop only (hidden on Linux).
 */
export function isDesktopSafeBrowserSupported(): boolean {
  return isWindowsDesktop() || isMacDesktop()
}

function getTauri(): TauriGlobal {
  const g = (globalThis as unknown as { __TAURI__?: TauriGlobal }).__TAURI__
  if (!g?.core?.invoke) {
    throw new Error('Tauri runtime IPC bridge is unavailable')
  }
  return g
}

function getInstanceId(): number | undefined {
  const raw = (globalThis as unknown as { __MH_MAIN_INSTANCE_ID__?: unknown })
    .__MH_MAIN_INSTANCE_ID__
  return typeof raw === 'number' && Number.isFinite(raw) ? raw : undefined
}

async function invokeTauri<T = unknown>(
  cmd: string,
  args: Record<string, unknown> = {},
): Promise<T> {
  return getTauri().core.invoke<T>(cmd, args)
}

// ── Account Epoch Fence ────────────────────────────────────────────────────

let accountEpoch = 1
let lastObservedAuthEpoch: number | null = null
let lastObservedSignedIn: boolean | null = null
let wireAuthContext: TerminalWireAuthContext = {
  desktop_auth_epoch: 1,
  daemon_account_epoch: 1,
  daemon_principal_id: null,
}
let activeDocGen = 1
const epochListeners = new Set<() => void>()
let epochListenersBound = false
let tauriAuthListenerBound = false

let cachedDevicesForFallback: DesktopDeviceItem[] = []
let cachedSafeBrowserCapabilities: SafeBrowserCapabilities | null = null
let cachedActiveTenantId: string | null = null

interface NativeViewerSessionRecord {
  agentName: string | null
  highestGen: number
  closedGen: number
  lastEventKey: string | null
}

const activeNativeViewerSessions = new Map<string, NativeViewerSessionRecord>()

const NATIVE_VIEWER_FALLBACK_PATTERNS: readonly RegExp[] = [
  /native viewer binary not found/i,
  /resolved native viewer path is a directory/i,
  /cannot (?:locate current executable|determine desktop executable directory|resolve viewer path)/i,
  /failed to spawn native viewer/i,
  /command\s+cmd_launch_native_viewer\s+not found/i,
  /\b(?:enoent|eacces)\b.*meshharbor-viewer/i,
]

export function isNativeViewerUnavailableError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err ?? '')
  if (!msg.trim()) return false
  return NATIVE_VIEWER_FALLBACK_PATTERNS.some((re) => re.test(msg))
}

function getOrCreateViewerSessionRecord(sessionKey: string): NativeViewerSessionRecord {
  let rec = activeNativeViewerSessions.get(sessionKey)
  if (!rec) {
    rec = { agentName: null, highestGen: 0, closedGen: 0, lastEventKey: null }
    activeNativeViewerSessions.set(sessionKey, rec)
    if (activeNativeViewerSessions.size > 64) {
      const oldest = activeNativeViewerSessions.keys().next().value
      if (oldest) activeNativeViewerSessions.delete(oldest)
    }
  }
  return rec
}

export function rememberNativeViewerSession(
  sessionKey: string,
  launchGen: number,
  agentName: string,
): void {
  const key = sessionKey.trim()
  const name = agentName.trim()
  if (!key) return
  const rec = getOrCreateViewerSessionRecord(key)
  if (launchGen > rec.highestGen) {
    rec.highestGen = launchGen
    rec.lastEventKey = null
  }
  // Never resurrect a session whose launch_gen already received a terminal `closed` event.
  if (name && launchGen >= rec.highestGen && launchGen > rec.closedGen) {
    rec.agentName = name
  }
}

export function getNativeViewerSessionName(sessionKey: string | undefined): string | null {
  if (!sessionKey) return null
  return activeNativeViewerSessions.get(sessionKey.trim())?.agentName ?? null
}

/**
 * Unified generation-aware RC-state registry shared by `launchRemoteControlSession` and
 * `useDesktopBridge` (P2-01): rejects delayed events from superseded or already-closed
 * generations and deduplicates repeated transitions.
 */
export function evaluateNativeViewerRcEvent(
  sessionKey: string,
  launchGen: number,
  eventKey: string,
  isClosed: boolean,
): { accept: boolean; agentName: string | null } {
  const key = sessionKey.trim()
  if (!key) {
    return { accept: true, agentName: null }
  }
  const rec = getOrCreateViewerSessionRecord(key)
  if (launchGen > 0) {
    if (launchGen < rec.highestGen || launchGen <= rec.closedGen) {
      return { accept: false, agentName: null }
    }
    if (launchGen > rec.highestGen) {
      rec.highestGen = launchGen
      rec.lastEventKey = null
    }
  }
  const agentName = rec.agentName
  if (isClosed) {
    if (launchGen > rec.closedGen) {
      rec.closedGen = launchGen
    }
    if (launchGen === 0 || launchGen >= rec.highestGen) {
      rec.agentName = null
    }
    rec.lastEventKey = null
    return { accept: true, agentName }
  }
  if (rec.lastEventKey === eventKey) {
    return { accept: false, agentName }
  }
  rec.lastEventKey = eventKey
  return { accept: true, agentName }
}

export function clearNativeViewerSession(sessionKey: string | undefined, launchGen?: number): void {
  if (!sessionKey) return
  const key = sessionKey.trim()
  const rec = activeNativeViewerSessions.get(key)
  if (!rec) return
  if (typeof launchGen === 'number' && launchGen > 0) {
    if (launchGen > rec.closedGen) rec.closedGen = launchGen
    if (launchGen >= rec.highestGen) {
      rec.agentName = null
      rec.lastEventKey = null
    }
    return
  }
  rec.agentName = null
  rec.lastEventKey = null
}

function recordObservedTenantId(raw: unknown): void {
  if (typeof raw === 'string') {
    const trimmed = raw.trim()
    if (trimmed.length > 0) {
      cachedActiveTenantId = trimmed
    }
  }
}

async function resolveTenantIdForTerminal(
  agentId: string | undefined,
  explicitTenantId: unknown,
  startUiEpoch: number,
): Promise<string | null> {
  if (typeof explicitTenantId === 'string' && explicitTenantId.trim().length > 0) {
    return explicitTenantId.trim()
  }
  if (typeof agentId === 'string' && agentId.trim().length > 0) {
    const needle = agentId.trim().toLowerCase()
    const matched = cachedDevicesForFallback.find((d) => d.id.trim().toLowerCase() === needle)
    if (matched?.tenant_id && matched.tenant_id.trim().length > 0) {
      return matched.tenant_id.trim()
    }
  }
  if (cachedActiveTenantId) {
    return cachedActiveTenantId
  }
  if (!isTauriRuntime()) {
    return null
  }
  try {
    const acc = await invokeTauri<DesktopAccountState>('cmd_account_state')
    if (getAccountEpoch() !== startUiEpoch) return null
    const tid =
      (typeof acc?.account?.tenant_id === 'string' && acc.account.tenant_id.trim()) ||
      (typeof acc?.status?.tenant_id === 'string' && acc.status.tenant_id.trim()) ||
      ''
    if (tid) {
      cachedActiveTenantId = tid
      return tid
    }
  } catch {
    /* fall through to cmd_status */
  }
  try {
    const st = await invokeTauri<DesktopStatusReport>('cmd_status')
    if (getAccountEpoch() !== startUiEpoch) return null
    const tid = typeof st?.tenant_id === 'string' ? st.tenant_id.trim() : ''
    if (tid) {
      cachedActiveTenantId = tid
      return tid
    }
  } catch {
    /* unavailable */
  }
  return null
}

export function resetSafeBrowserCapabilitiesCache(): void {
  cachedSafeBrowserCapabilities = null
}

function notifyEpochListeners(): void {
  for (const listener of epochListeners) {
    try {
      listener()
    } catch {
      /* isolate subscriber errors */
    }
  }
}

export function getAccountEpoch(): number {
  return accountEpoch
}

/**
 * Authoritative native wire auth epoch (Board C P1 #6):
 * kept distinct from the local WebView cache invalidation counter (`accountEpoch`)
 * so WebView reloads after prior native auth transitions stay synchronized with
 * `meshharbor-desktop::current_auth_epoch()`.
 */
export function getWireAuthEpoch(): number {
  return isTauriRuntime() ? wireAuthContext.desktop_auth_epoch : accountEpoch
}

export function getWireAuthContextSnapshot(): TerminalWireAuthContext {
  if (!isTauriRuntime()) {
    return {
      desktop_auth_epoch: accountEpoch,
      daemon_account_epoch: accountEpoch,
      daemon_principal_id: null,
    }
  }
  return { ...wireAuthContext }
}

export async function syncWireAuthContext(): Promise<TerminalWireAuthContext> {
  if (!isTauriRuntime()) {
    return getWireAuthContextSnapshot()
  }
  try {
    const raw = await invokeTauri<Partial<TerminalWireAuthContext>>(
      'cmd_terminal_wire_auth_context',
    )
    const desktopEpoch =
      typeof raw?.desktop_auth_epoch === 'number' &&
      Number.isFinite(raw.desktop_auth_epoch) &&
      raw.desktop_auth_epoch > 0
        ? Math.trunc(raw.desktop_auth_epoch)
        : wireAuthContext.desktop_auth_epoch
    const daemonEpoch =
      typeof raw?.daemon_account_epoch === 'number' &&
      Number.isFinite(raw.daemon_account_epoch) &&
      raw.daemon_account_epoch > 0
        ? Math.trunc(raw.daemon_account_epoch)
        : desktopEpoch
    const principal =
      typeof raw?.daemon_principal_id === 'string' && raw.daemon_principal_id.trim().length > 0
        ? raw.daemon_principal_id.trim()
        : null
    wireAuthContext = {
      desktop_auth_epoch: desktopEpoch,
      daemon_account_epoch: daemonEpoch,
      daemon_principal_id: principal,
    }
    recordObservedAuthEpoch(desktopEpoch)
  } catch {
    /* keep last known synchronized wire auth context */
  }
  return { ...wireAuthContext }
}

/**
 * Atomically advance the account epoch fence, purge TanStack Query caches, and
 * drop per-account in-memory fallback caches.
 */
export function bumpAccountEpoch(nextAuthEpoch?: number | null): number {
  accountEpoch += 1
  if (typeof nextAuthEpoch === 'number' && Number.isFinite(nextAuthEpoch) && nextAuthEpoch > 0) {
    const clean = Math.trunc(nextAuthEpoch)
    lastObservedAuthEpoch =
      lastObservedAuthEpoch === null ? clean : Math.max(lastObservedAuthEpoch, clean)
    wireAuthContext = {
      ...wireAuthContext,
      desktop_auth_epoch: Math.max(wireAuthContext.desktop_auth_epoch, clean),
    }
  } else if (!isTauriRuntime()) {
    wireAuthContext = {
      ...wireAuthContext,
      desktop_auth_epoch: accountEpoch,
      daemon_account_epoch: accountEpoch,
    }
  }
  cachedDevicesForFallback = []
  cachedSafeBrowserCapabilities = null
  cachedActiveTenantId = null
  activeNativeViewerSessions.clear()
  queryClient.clear()
  notifyEpochListeners()
  return accountEpoch
}

function recordObservedAuthEpoch(epochRaw: unknown): boolean {
  if (typeof epochRaw !== 'number' || !Number.isFinite(epochRaw) || epochRaw <= 0) return false
  const next = Math.trunc(epochRaw)
  wireAuthContext = {
    ...wireAuthContext,
    desktop_auth_epoch: Math.max(wireAuthContext.desktop_auth_epoch, next),
  }
  if (lastObservedAuthEpoch !== null && next > lastObservedAuthEpoch) {
    bumpAccountEpoch(next)
    return true
  }
  lastObservedAuthEpoch =
    lastObservedAuthEpoch === null ? next : Math.max(lastObservedAuthEpoch, next)
  return false
}

/**
 * Deduplicate auth-changed broadcasts so same-account progress updates (e.g.
 * login_start / awaiting_browser) do NOT spuriously advance `accountEpoch`,
 * while genuine epoch increments or signed-in -> signed-out transitions DO.
 */
export function reconcileAuthChangedPayload(payload: Record<string, unknown> | null | undefined): boolean {
  if (!payload || typeof payload !== 'object') return false
  const nextEpoch = payload.auth_epoch
  const extractTenant = (): unknown =>
    (payload.account as Record<string, unknown> | undefined)?.tenant_id ??
    (payload.status as Record<string, unknown> | undefined)?.tenant_id ??
    payload.tenant_id
  if (typeof nextEpoch === 'number' && Number.isFinite(nextEpoch) && nextEpoch > 0) {
    const bumped = recordObservedAuthEpoch(nextEpoch)
    if (typeof payload.signed_in === 'boolean') {
      lastObservedSignedIn = payload.signed_in
    }
    if (payload.signed_in !== false) {
      recordObservedTenantId(extractTenant())
    }
    return bumped
  }
  const signedIn =
    typeof payload.signed_in === 'boolean'
      ? payload.signed_in
      : payload.mode === 'signedIn'
        ? true
        : payload.mode === 'idle'
          ? false
          : null
  if (signedIn === false && lastObservedSignedIn === true) {
    lastObservedSignedIn = false
    bumpAccountEpoch()
    return true
  }
  if (signedIn !== null) {
    lastObservedSignedIn = signedIn
  }
  if (signedIn !== false) {
    recordObservedTenantId(extractTenant())
  }
  return false
}

function ensureAccountEpochListeners(): void {
  if (typeof window === 'undefined') return
  if (!epochListenersBound) {
    epochListenersBound = true
    const onCleared = (ev: Event) => {
      const detail = (ev as CustomEvent<{ epoch?: unknown }> | null)?.detail
      const next =
        typeof detail?.epoch === 'number' && Number.isFinite(detail.epoch) && detail.epoch > 0
          ? Math.trunc(detail.epoch)
          : null
      bumpAccountEpoch(next)
    }
    window.addEventListener('mh:account-cleared', onCleared)
    window.addEventListener('mh:session-ended', onCleared)
  }
  if (!tauriAuthListenerBound && isTauriRuntime()) {
    const listen = (globalThis as unknown as { __TAURI__?: TauriGlobal }).__TAURI__?.event?.listen
    if (listen) {
      tauriAuthListenerBound = true
      void listen<Record<string, unknown>>('meshharbor:auth-changed', (ev) => {
        reconcileAuthChangedPayload(ev.payload)
      }).catch(() => {
        tauriAuthListenerBound = false
      })
    }
  }
}

function subscribeAccountEpoch(listener: () => void): () => void {
  ensureAccountEpochListeners()
  epochListeners.add(listener)
  return () => {
    epochListeners.delete(listener)
  }
}

/**
 * Subscribe to the monotonic account epoch fence; triggers clean re-querying
 * whenever the signed-in account changes or signs out.
 */
export function useAccountEpoch(): number {
  return useSyncExternalStore(subscribeAccountEpoch, getAccountEpoch, getAccountEpoch)
}

// ── Domain Interface ───────────────────────────────────────────────────────

export interface DesktopApi {
  readonly daemon: {
    getStatus(): Promise<DesktopStatusReport>
    getAccountState(): Promise<DesktopAccountState>
    getDeviceView(): Promise<DesktopDeviceView>
    getDevices(
      page?: number,
      perPage?: number,
      scope?: DesktopDevicesScope,
    ): Promise<DesktopDeviceItem[]>
    getDevicesPage(
      page?: number,
      perPage?: number,
      scope?: DesktopDevicesScope,
    ): Promise<DesktopDevicesPage>
    getMesh(): Promise<DesktopMeshView>
    ping(target: string, timeoutMs?: number): Promise<DesktopPingResult>
    launchNativeViewer(input: NativeViewerLaunchInput): Promise<NativeViewerLaunchResponse>
    stopNativeViewer(sessionKey: string, launchGen?: number): Promise<void>
    openRemote(agentId: string, org?: string, tenantId?: string): Promise<unknown>
    openSharedRemote(shareId: string): Promise<unknown>
    openWebConsole(): Promise<void>
    openGpuWeb(): Promise<void>
    openVpnWeb(tab?: string): Promise<void>
    getUpdateStatus(): Promise<DesktopUpdateInfo>
    checkUpdate(): Promise<DesktopUpdateInfo>
    applyUpdate(): Promise<DesktopUpdateInfo>
    restartDaemon(reason?: string): Promise<DesktopRestartReport>
    getPendingConsents(): Promise<DesktopPendingConsent[]>
    decideConsent(session: string, approve: boolean): Promise<string>
    getDefaultServer(): Promise<string | null>
    getDefaultDeviceName(): Promise<string>
    loginStart(server: string, deviceName: string): Promise<DesktopLoginStarted>
    loginWait(deviceName: string, opId?: number): Promise<DesktopStatusReport>
    loginCancel(opId?: number): Promise<void>
    signOut(opts?: {
      expectedEpoch?: number
      expectedDeviceId?: string
      expectedServerUrl?: string
      expectedGeneration?: string
    }): Promise<DesktopSignOutOutcome>
    joinInvite(
      code: string,
      deviceName: string,
      server?: string,
      features?: string,
    ): Promise<DesktopJoinOutcome>
    leaveInvite(inviteId: string): Promise<DesktopLeaveInviteResponse>
    getInvitations(): Promise<NormalizedDesktopInvitation[]>
    firstRunDone(): Promise<void>
    getAutostart(): Promise<DesktopAutostartState>
    setAutostart(enabled: boolean): Promise<DesktopAutostartState>
    getFilesDir(): Promise<DesktopFilesDirView>
    pickFilesDir(): Promise<DesktopFilesDirChange>
    openFilesDir(): Promise<void>
    openConfigDir(): Promise<void>
    openLogDir(): Promise<void>
    getPermissions(): Promise<DesktopPermissionState>
    requestPermission(which: 'screen' | 'input' | string): Promise<void>
    getConfigEntries(): Promise<DesktopConfigEntry[]>
    setAppearance(mode: 'light' | 'dark' | 'system' | string): Promise<string>
    getUiLanguage(): Promise<DesktopUiLanguageView>
    setUiLanguage(lang: 'zh-CN' | 'en'): Promise<DesktopUiLanguageView>
    updateDeviceTags(tenantId: string, agentId: string, tags: string[]): Promise<{ tags: string[] }>
    sendWol(
      tenantId: string,
      agentId: string,
      opts?: { mac?: string; port?: 7 | 9 },
    ): Promise<WolSendResponse>
    sendPower(
      tenantId: string,
      agentId: string,
      action: DevicePowerAction,
      delaySecs?: number,
    ): Promise<PowerCommandResponse>
    pmtilesRange(
      offset: number,
      length: number,
      etag?: string,
    ): Promise<DesktopPmTilesRangeReply>
  }

  readonly vpn: {
    getSnapshot(): Promise<LocalVpnSnapshot>
    apply(patch: LocalVpnApplyPatch): Promise<LocalVpnSnapshot>
    setMode(mode: 'rule' | 'global' | 'direct'): Promise<void>
    selectMember(group: string, member: string): Promise<void>
    probeGroup(group: string): Promise<Record<string, number | null>>
    siteTest(url: string, proxyPort?: number): Promise<LocalVpnSiteTestResult>
    getIpInfo(proxyPort?: number): Promise<LocalVpnIpInfo>
    evalRule(req: LocalVpnEvalRuleRequest): Promise<LocalVpnEvalRuleResponse>
    listTemplates(): Promise<LocalVpnTemplateItem[]>
    refreshRuleProvider(name?: string): Promise<LocalVpnSnapshot>
    getConnections(): Promise<LocalVpnConnectionRow[]>
    closeConnections(id?: string): Promise<void>
    getLogs(level?: string): Promise<LocalVpnLogRow[]>
    clearLogs(): Promise<void>
    listSubscriptions(): Promise<{
      active_subscription_id: string
      items: LocalVpnSubscriptionItem[]
    }>
    syncSubscription(profileId?: string): Promise<void>
    selectSubscription(profileId: string): Promise<void>
    upsertSubscription(input: LocalVpnUpsertSubscriptionInput): Promise<void>
    removeSubscription(profileId: string): Promise<void>
    getProfileDoc(profileId: string): Promise<LocalVpnProfileDoc>
    saveProfileDoc(profileId: string, overrideYaml: string): Promise<void>
    maintenance(action: LocalVpnMaintenanceAction): Promise<string>
    getAppRules(): Promise<VpnAppRulesResponse>
    saveAppRules(rules: VpnAppRule[]): Promise<VpnAppRulesResponse>
  }

  readonly gameBoost: {
    getConfig(): Promise<VpnGameBoostConfig>
    saveConfig(config: VpnGameBoostConfig): Promise<VpnGameBoostConfig>
    probe(req?: VpnGameProbeRequest): Promise<VpnGameProbeResponse>
    scanLocalGames(): Promise<GameLibraryScanResponse>
    pickGameExecutable(): Promise<PickedGameExecutable>
  }

  readonly safeBrowser: {
    getCapabilities(force?: boolean): Promise<SafeBrowserCapabilities>
    listExits(): Promise<SafeBrowserExitInfo[]>
    listProfiles(): Promise<SafeBrowserProfile[]>
    saveProfile(input: SaveSafeBrowserProfileInput): Promise<SafeBrowserProfile>
    deleteProfile(id: string): Promise<{ ok: boolean; removed: boolean }>
    start(id: string): Promise<SafeBrowserRuntimeStatus>
    stop(id: string): Promise<SafeBrowserRuntimeStatus>
    getStatus(id?: string): Promise<SafeBrowserRuntimeStatus[]>
    probeExit(id: string): Promise<SafeBrowserProbeExitResult>
  }

  readonly forwards: {
    list(): Promise<PortForwardItem[]>
    create(req: PortForwardCreateRequest): Promise<PortForwardItem>
    remove(id: string): Promise<{ ok: boolean }>
    openUrl(url: string): Promise<void>
  }

  readonly quickDrop: {
    getConfig(): Promise<QuickDropConfig>
    saveConfig(
      patch: Partial<
        Pick<
          QuickDropConfig,
          'download_dir' | 'auto_accept_own_devices' | 'accept_cross_account_from'
        >
      >,
    ): Promise<QuickDropConfig>
    resolveRecipient(account: string): Promise<QuickDropResolveRecipientResponse>
    getAccountSettings(): Promise<QuickDropAccountSettings>
    saveAccountSettings(settings: QuickDropAccountSettings): Promise<QuickDropAccountSettings>
    send(req: QuickDropSendRequest): Promise<QuickDropSendResponse>
    getStatus(id: string): Promise<QuickDropStatusResponse | null>
    respond(
      id: string,
      accept: boolean,
      targetDeviceId?: string,
      kind?: 'text' | 'file',
    ): Promise<QuickDropControlResponse>
    cancel(
      id: string,
      targetDeviceId?: string,
      kind?: 'text' | 'file',
    ): Promise<QuickDropControlResponse>
    pickLocalFile(): Promise<{ path: string; name: string; size?: number } | null>
    pickDownloadDir(): Promise<string | null>
  }

  readonly clipboard: {
    getConfig(): Promise<ClipboardConfig>
    saveConfig(config: ClipboardConfig): Promise<ClipboardConfig>
    getHistory(): Promise<ClipboardHistoryResponse>
    pickFiles(): Promise<ClipboardPickedFile[]>
    push(req: ClipboardPushRequest): Promise<{ ok: boolean; sha256?: string; error?: string }>
    apply(itemId: string, opts?: ClipboardApplyOptions): Promise<ClipboardApplyResponse>
  }

  readonly gpu: {
    getFleet(opts?: {
      live?: boolean
      waitMs?: number
      hosts?: string[]
      intervalMs?: number
    }): Promise<GpuFleetResponse>
    getUsers(range: GpuRange): Promise<GpuUsersResponse>
  }

  readonly sharing: {
    listReceived(): Promise<DesktopShareRow[]>
    listSent(): Promise<DesktopShareRow[]>
    listOwnedDevices(): Promise<DesktopOwnedDeviceRow[]>
    createShare(input: DesktopCreateShareInput): Promise<DesktopShareRow>
    revokeShare(shareId: string, expectedRevision: number): Promise<{ ok: boolean }>
  }

  readonly alerts: {
    listRules(tenantId: string): Promise<AlertRule[]>
    createRule(tenantId: string, rule: Omit<AlertRule, 'id'>): Promise<AlertRule>
    updateRule(tenantId: string, id: string, patch: Partial<AlertRule>): Promise<AlertRule>
    deleteRule(tenantId: string, id: string): Promise<void>
    listEvents(tenantId: string): Promise<AlertEvent[]>
  }

  readonly terminal: {
    listSessions(tenantId?: string): Promise<SshSessionSummary[]>
    inspectSession(sessionId: string, tenantId?: string): Promise<SshSessionSummary>
    peekSession(sessionId: string, tenantId?: string): Promise<SessionPeekPreview>
    openSession(input: OpenSessionInput & { tenant_id?: string }): Promise<SshSessionSummary>
    controlSession(
      input: SessionControlRequestInput & { tenant_id?: string },
    ): Promise<SessionControlOutcome>
    renameSession(sessionId: string, name: string, tenantId?: string): Promise<SshSessionSummary>
    tagSession(sessionId: string, tags: string[], tenantId?: string): Promise<SshSessionSummary>
    pinSession(sessionId: string, pinned: boolean, tenantId?: string): Promise<SshSessionSummary>
    deleteSession(sessionId: string, tenantId?: string): Promise<{ ok: boolean }>
    getUsage(tenantId?: string): Promise<SessionDirectoryUsage>
    getReplay(sessionId: string, tenantId?: string): Promise<ReplaySessionBundle>
    exportRecording(
      sessionId: string,
      format: 'cast' | 'mhrec',
      tenantId?: string,
    ): Promise<RecordingExportResult>
    searchSessions(query: string, tenantId?: string): Promise<TwoTierSearchResponse>
    listNativeApps(): Promise<NativeTerminalAppOption[]>
    createNativeHandoff(
      sessionId: string,
      expectedWriterGen: number,
      meta?: { agentId: string; hostIncarnation: string; principalId?: string },
    ): Promise<HandoffTransactionView>
    launchNativeHandoff(
      handoffId: string,
      preferredApp?: NativeTerminalApp,
    ): Promise<LaunchNativeHandoffResult>
    queryNativeHandoffStatus(
      handoffId: string,
      principalId?: string,
    ): Promise<HandoffTransactionView>
    listExecJobs(tenantId?: string): Promise<ExecJobView[]>
    getExecJobDetail(jobId: string, tenantId?: string): Promise<ExecJobView>
    createExecJob(input: CreateExecJobInput, tenantId?: string): Promise<ExecJobView>
    cancelExecJob(jobId: string, tenantId?: string): Promise<ExecJobView>
    rerunExecJob(input: RerunExecJobInput, tenantId?: string): Promise<ExecJobView>
    getExecJobOutput(jobId: string, tenantId?: string): Promise<ExecJobSseOutputEvent[]>
    listSnippets(tenantId?: string): Promise<ExecSnippet[]>
    saveSnippet(
      snippet: Omit<ExecSnippet, 'id' | 'updated_at_ms'> & { id?: string },
      tenantId?: string,
    ): Promise<ExecSnippet>
    deleteSnippet(snippetId: string, tenantId?: string): Promise<{ ok: boolean }>
    notifyCompletion(input: TerminalNotifyCompletionInput): Promise<TerminalNotifyCompletionResult>
    getWireAuthContext?(): Promise<TerminalWireAuthContext>
    openStream?(
      input: TerminalStreamOpenInput & { tenant_id?: string },
    ): Promise<TerminalStreamOpenResult>
    sendStreamInput?(
      accountEpoch: number,
      streamId: string,
      outputGeneration: number,
      dataB64: string,
    ): Promise<void>
    ackStreamBytes?(
      accountEpoch: number,
      streamId: string,
      outputGeneration: number,
      creditBytes: number,
    ): Promise<void>
    ackSnapshotBarrier?(
      accountEpoch: number,
      streamId: string,
      outputGeneration: number,
      barrierSeq: number,
    ): Promise<void>
    sendStreamControl?(
      accountEpoch: number,
      streamId: string,
      outputGeneration: number,
      control: Record<string, unknown>,
    ): Promise<void>
    closeStream?(accountEpoch: number, streamId: string): Promise<void>
    disposeStreamEpoch?(reason?: string): Promise<number>
    subscribeStreamFrames?(
      handler: (event: TerminalStreamFrameEvent) => void,
    ): Promise<UnsubscribeFn>
  }

  readonly lifecycle: {
    allocateDocGen(): Promise<number>
    reportReady(docGen: number): Promise<WindowIntentDelivery | null>
    reportRoute(route: string): void
    setLease(kind: LifecycleLeaseKind, active: boolean, docGen?: number): void
    subscribeEvent<T = unknown>(
      topic: EventHubTopic,
      handler: (payload: T) => void,
    ): Promise<UnsubscribeFn>
    resyncEventHub(): Promise<EventHubResyncSnapshot>
  }
}

// ── Wire Normalization Helpers (matching Rust & Route-B invariants) ────────

const TOPIC_TO_TAURI_EVENT: Record<EventHubTopic, string> = {
  'daemon-events': 'meshharbor:daemon-events',
  'window-intent': 'meshharbor:window-intent',
  'auth-changed': 'meshharbor:auth-changed',
  'rc-state': 'meshharbor:rc-state',
  'quickdrop-progress': 'meshharbor:quickdrop-progress',
  'clipboard-sync': 'meshharbor:clipboard-sync',
  appearance: 'meshharbor:appearance',
  language: 'meshharbor:language',
}

const MAX_INLINE_QUICKDROP_BYTES = 4 * 1024 * 1024
const MAX_QUICKDROP_BYTES = 512 * 1024 * 1024
const TERMINAL_QUICKDROP_STATUSES = new Set(['completed', 'failed', 'rejected', 'cancelled'])
const CONTROL_SUCCESS_STATUSES = new Set([
  'accepted',
  'sending',
  'completed',
  'rejected',
  'cancelled',
])

const UNSUPPORTED_SAFE_BROWSER_CAPABILITIES: SafeBrowserCapabilities = {
  supported: false,
  os: 'web',
  reason: 'Safe Browser is supported on Windows and macOS Desktop only',
  browsers: [],
  default_browser: null,
  profiles_dir: null,
}

function classifyHarborFabric(view: DesktopDeviceView | null): {
  state: HarborFabricAxis
  directPeers: number
  relayPeers: number
  overlayIp: string | null
} {
  const status = view?.available ? view.status : null
  const overlayIp =
    typeof status?.overlay_ip === 'string' && status.overlay_ip.trim()
      ? status.overlay_ip.trim()
      : null
  const peers = Array.isArray(view?.peers) ? view.peers : []
  let directPeers = 0
  let relayPeers = 0
  let stalledPeers = 0

  for (const p of peers) {
    if (!p?.online) continue
    if (p.stalled) {
      stalledPeers += 1
      continue
    }
    const conn = String(p.connection ?? '').toLowerCase()
    if (conn === 'direct' || conn === 'lan') directPeers += 1
    else if (conn === 'relay') relayPeers += 1
  }

  if (!status || !status.connected || !overlayIp) {
    return { state: 'inactive', directPeers, relayPeers, overlayIp }
  }
  const hasDerpBackpressure =
    Array.isArray(status.derp_inbound_drops) && Number(status.derp_inbound_drops[1] ?? 0) > 0
  const warmRelayState = String(status.warm_relay?.state ?? '').toLowerCase()
  if (
    status.join_refusal ||
    warmRelayState === 'lost' ||
    hasDerpBackpressure ||
    (stalledPeers > 0 && directPeers === 0 && relayPeers === 0)
  ) {
    return { state: 'degraded', directPeers, relayPeers, overlayIp }
  }
  const hasDirectRx =
    Array.isArray(status.direct_socks) &&
    status.direct_socks.some((s) => Number(s?.rx_pkts ?? 0) > 0)
  if (directPeers > 0 || hasDirectRx) {
    return { state: 'direct', directPeers, relayPeers, overlayIp }
  }
  if (relayPeers > 0 || warmRelayState === 'live') {
    return { state: 'relay', directPeers, relayPeers, overlayIp }
  }
  return { state: 'inactive', directPeers, relayPeers, overlayIp }
}

function normalizeOptionalString(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  return trimmed.length > 0 ? trimmed : null
}

function normalizeDevices(raw: unknown): DesktopDeviceItem[] {
  if (!raw || typeof raw !== 'object') return []
  const rec = raw as Record<string, unknown>
  const list = Array.isArray(rec.items)
    ? rec.items
    : Array.isArray(rec.devices)
      ? rec.devices
      : Array.isArray(raw)
        ? raw
        : []
  const out: DesktopDeviceItem[] = []
  for (const entry of list) {
    if (!entry || typeof entry !== 'object') continue
    const d = entry as Record<string, unknown>
    const id = String(d.id ?? d.agent_id ?? '').trim()
    if (!id) continue
    const name = String(d.display_name || d.name || id)
    const presence = String(d.presence ?? d.status ?? '').toLowerCase()
    const isSelf = Boolean(d.is_self)
    const isGuest = Boolean(d.is_guest)
    const isCrossTenant = Boolean(d.is_cross_tenant)
    const isExternalOverlay = isCrossTenant || (isGuest && !isSelf)
    const rawTier = typeof d.device_tier === 'string' ? d.device_tier.trim().toLowerCase() : ''
    const deviceTier =
      rawTier === 'management' || rawTier === 'standard' || rawTier === 'invited'
        ? rawTier
        : undefined
    const rawGeoLevel = typeof d.geo_level === 'string' ? d.geo_level : null
    const geoLevel =
      rawGeoLevel === 'coords' ||
      rawGeoLevel === 'city' ||
      rawGeoLevel === 'region' ||
      rawGeoLevel === 'country' ||
      rawGeoLevel === 'unknown'
        ? rawGeoLevel
        : null
    out.push({
      id,
      name: String(d.name ?? name),
      display_name: typeof d.display_name === 'string' ? d.display_name : null,
      os: typeof d.os === 'string' ? d.os : undefined,
      version:
        typeof d.version === 'string'
          ? d.version
          : typeof d.agent_version === 'string'
            ? d.agent_version
            : undefined,
      agent_version: typeof d.agent_version === 'string' ? d.agent_version : undefined,
      status: typeof d.status === 'string' ? d.status : presence || undefined,
      presence: presence || undefined,
      is_online: typeof d.is_online === 'boolean' ? d.is_online : presence === 'online',
      reachable: isExternalOverlay
        ? false
        : typeof d.reachable === 'boolean'
          ? d.reachable
          : undefined,
      is_self: isSelf,
      is_relay: Boolean(d.is_relay),
      is_outdated: Boolean(d.is_outdated),
      vpn_role: typeof d.vpn_role === 'string' ? d.vpn_role : null,
      last_seen_at: typeof d.last_seen_at === 'string' ? d.last_seen_at : null,
      overlay_ip: isExternalOverlay ? null : normalizeOptionalString(d.overlay_ip),
      overlay_node_id: isExternalOverlay ? null : normalizeOptionalString(d.overlay_node_id),
      magic_dns_name: isExternalOverlay ? null : normalizeOptionalString(d.magic_dns_name),
      public_ip: typeof d.public_ip === 'string' ? d.public_ip : null,
      physical_public_ip: typeof d.physical_public_ip === 'string' ? d.physical_public_ip : null,
      country_code: typeof d.country_code === 'string' ? d.country_code : null,
      country: typeof d.country === 'string' ? d.country : null,
      region: typeof d.region === 'string' ? d.region : null,
      city: typeof d.city === 'string' ? d.city : null,
      lat: typeof d.lat === 'number' && Number.isFinite(d.lat) ? d.lat : null,
      lon: typeof d.lon === 'number' && Number.isFinite(d.lon) ? d.lon : null,
      accuracy_radius_km:
        typeof d.accuracy_radius_km === 'number' && Number.isFinite(d.accuracy_radius_km)
          ? d.accuracy_radius_km
          : null,
      geo_level: geoLevel,
      effective_zone_id: typeof d.effective_zone_id === 'string' ? d.effective_zone_id : null,
      effective_zone_name: typeof d.effective_zone_name === 'string' ? d.effective_zone_name : null,
      relay_home: typeof d.relay_home === 'string' ? d.relay_home : null,
      tags: Array.isArray(d.tags) ? d.tags.map(String) : [],
      has_gpu: Boolean(d.has_gpu || d.gpu_server),
      gpu_server: Boolean(d.gpu_server),
      gpu_count: typeof d.gpu_count === 'number' ? d.gpu_count : undefined,
      role: typeof d.role === 'string' ? d.role : undefined,
      is_management_device:
        typeof d.is_management_device === 'boolean' ? d.is_management_device : undefined,
      device_tier: deviceTier,
      is_guest: isGuest,
      is_cross_tenant: isCrossTenant,
      tenant_id: normalizeOptionalString(d.tenant_id),
      tenant_name: normalizeOptionalString(d.tenant_name),
      owner_username: normalizeOptionalString(d.owner_username),
      owner_display_name: normalizeOptionalString(d.owner_display_name),
    })
  }
  return out
}

function normalizeDevicesPage(
  raw: unknown,
  fallbackPage: number,
  fallbackPerPage: number,
): DesktopDevicesPage {
  const items = normalizeDevices(raw)
  const rec = raw && typeof raw === 'object' && !Array.isArray(raw)
    ? (raw as Record<string, unknown>)
    : null
  const pageNum =
    typeof rec?.page === 'number' && Number.isFinite(rec.page) && rec.page > 0
      ? Math.trunc(rec.page)
      : fallbackPage
  const perPageNum =
    typeof rec?.per_page === 'number' && Number.isFinite(rec.per_page) && rec.per_page > 0
      ? Math.trunc(rec.per_page)
      : fallbackPerPage
  const total =
    typeof rec?.total === 'number' && Number.isFinite(rec.total) && rec.total >= 0
      ? Math.trunc(rec.total)
      : items.length
  const totalPages =
    typeof rec?.total_pages === 'number' && Number.isFinite(rec.total_pages) && rec.total_pages > 0
      ? Math.trunc(rec.total_pages)
      : Math.max(1, Math.ceil(total / Math.max(1, perPageNum)))
  return {
    org: typeof rec?.org === 'string' ? rec.org : undefined,
    items,
    total,
    page: pageNum,
    per_page: perPageNum,
    total_pages: totalPages,
    overlay: typeof rec?.overlay === 'string' ? rec.overlay : undefined,
    acl_mode: typeof rec?.acl_mode === 'string' ? rec.acl_mode : undefined,
    self_node_id: normalizeOptionalString(rec?.self_node_id),
    org_name: normalizeOptionalString(rec?.org_name),
    superadmin_device:
      typeof rec?.superadmin_device === 'boolean' ? rec.superadmin_device : undefined,
  }
}

function normalizeGroupType(rawType: unknown): LocalVpnProxyGroup['type'] {
  const s = String(rawType ?? '').trim().toLowerCase()
  if (s === 'select' || s === 'selector') return 'Selector'
  if (s === 'url-test' || s === 'urltest') return 'URLTest'
  if (s === 'fallback') return 'Fallback'
  if (s === 'load-balance' || s === 'loadbalance') return 'LoadBalance'
  return String(rawType ?? 'Selector')
}

function parseMixedPort(raw: Record<string, unknown>): number | undefined {
  if (typeof raw.mixed_port === 'number' && Number.isFinite(raw.mixed_port) && raw.mixed_port > 0) {
    return Math.trunc(raw.mixed_port)
  }
  if (typeof raw.listen_addr === 'string' && raw.listen_addr.includes(':')) {
    const portStr = raw.listen_addr.slice(raw.listen_addr.lastIndexOf(':') + 1).trim()
    const parsed = Number.parseInt(portStr, 10)
    if (Number.isFinite(parsed) && parsed > 0 && parsed <= 65535) return parsed
  }
  return undefined
}

function parseGroupsAndNodes(raw: Record<string, unknown>): {
  groups: LocalVpnProxyGroup[]
  nodes: Record<string, LocalVpnProxyNode>
} {
  const nodes: Record<string, LocalVpnProxyNode> = {}
  if (raw.nodes && typeof raw.nodes === 'object' && !Array.isArray(raw.nodes)) {
    for (const [k, v] of Object.entries(raw.nodes as Record<string, unknown>)) {
      if (v && typeof v === 'object') {
        const rec = v as Record<string, unknown>
        nodes[k] = {
          name: String(rec.name ?? k),
          type: typeof rec.type === 'string' ? rec.type : undefined,
          protocol:
            typeof rec.protocol === 'string'
              ? rec.protocol
              : typeof rec.type === 'string'
                ? rec.type
                : undefined,
          alive: typeof rec.alive === 'boolean' ? rec.alive : true,
          delay_ms:
            typeof rec.delay_ms === 'number'
              ? rec.delay_ms
              : typeof rec.rtt_ms === 'number'
                ? rec.rtt_ms
                : null,
          region: typeof rec.region === 'string' ? rec.region : null,
          exit_ip: typeof rec.exit_ip === 'string' ? rec.exit_ip : null,
          multiplier: typeof rec.multiplier === 'string' ? rec.multiplier : null,
        }
      }
    }
  }

  const rawGroups = raw.groups
  const groupList: unknown[] = Array.isArray(rawGroups)
    ? rawGroups
    : rawGroups &&
        typeof rawGroups === 'object' &&
        Array.isArray((rawGroups as Record<string, unknown>).groups)
      ? ((rawGroups as Record<string, unknown>).groups as unknown[])
      : []

  if (
    rawGroups &&
    typeof rawGroups === 'object' &&
    !Array.isArray(rawGroups) &&
    Array.isArray((rawGroups as Record<string, unknown>).outbounds)
  ) {
    for (const item of (rawGroups as Record<string, unknown>).outbounds as unknown[]) {
      if (!item || typeof item !== 'object') continue
      const o = item as Record<string, unknown>
      const name = String(o.name ?? '').trim()
      if (!name) continue
      const delay =
        typeof o.delay_ms === 'number'
          ? o.delay_ms
          : typeof o.rtt_ms === 'number'
            ? o.rtt_ms
            : null
      const hasErr = typeof o.error === 'string' && o.error.trim().length > 0
      nodes[name] = {
        ...nodes[name],
        name,
        type: typeof o.type === 'string' ? o.type : nodes[name]?.type,
        protocol:
          typeof o.protocol === 'string'
            ? o.protocol
            : typeof o.type === 'string'
              ? o.type
              : nodes[name]?.protocol,
        delay_ms: delay !== null ? delay : (nodes[name]?.delay_ms ?? null),
        alive: typeof o.alive === 'boolean' ? o.alive : !hasErr,
        region: typeof o.region === 'string' ? o.region : (nodes[name]?.region ?? null),
        multiplier: typeof o.multiplier === 'string' ? o.multiplier : (nodes[name]?.multiplier ?? null),
      }
    }
  }

  const groups: LocalVpnProxyGroup[] = []
  for (const item of groupList) {
    if (!item || typeof item !== 'object') continue
    const g = item as Record<string, unknown>
    const name = String(g.name ?? '').trim()
    if (!name) continue
    const type = normalizeGroupType(g.type)
    const now = String(g.now ?? g.selected ?? '').trim()
    const all: string[] = []
    if (Array.isArray(g.all)) {
      for (const m of g.all) {
        const mn = typeof m === 'string' ? m : String((m as Record<string, unknown>)?.name ?? '')
        if (mn) all.push(mn)
      }
    } else if (Array.isArray(g.members)) {
      for (const m of g.members) {
        if (typeof m === 'string') {
          if (m) all.push(m)
          continue
        }
        if (!m || typeof m !== 'object') continue
        const mr = m as Record<string, unknown>
        const mn = String(mr.name ?? '').trim()
        if (!mn) continue
        all.push(mn)
        const delay =
          typeof mr.delay_ms === 'number'
            ? mr.delay_ms
            : typeof mr.rtt_ms === 'number'
              ? mr.rtt_ms
              : null
        const hasErr = typeof mr.error === 'string' && mr.error.trim().length > 0
        const prev = nodes[mn]
        nodes[mn] = {
          name: mn,
          type: prev?.type ?? (typeof mr.type === 'string' ? mr.type : undefined),
          protocol: prev?.protocol ?? (typeof mr.protocol === 'string' ? mr.protocol : undefined),
          delay_ms: delay !== null ? delay : (prev?.delay_ms ?? null),
          alive: typeof mr.alive === 'boolean' ? mr.alive : hasErr ? false : (prev?.alive ?? true),
          region: prev?.region ?? null,
          exit_ip: prev?.exit_ip ?? null,
          multiplier: prev?.multiplier ?? null,
        }
      }
    }
    groups.push({
      name,
      type,
      now,
      all,
      editable: typeof g.editable === 'boolean' ? g.editable : type === 'Selector',
      exit_ip: typeof g.exit_ip === 'string' ? g.exit_ip : null,
      exit_region: typeof g.exit_region === 'string' ? g.exit_region : null,
    })
  }

  return { groups, nodes }
}

function normalizeVpnSnapshot(raw: Record<string, unknown>): LocalVpnSnapshot {
  const gatewayMode =
    raw.gateway_mode === 'off' ||
    raw.gateway_mode === 'proxy' ||
    raw.gateway_mode === 'tun' ||
    raw.gateway_mode === 'router_mix'
      ? raw.gateway_mode
      : raw.running || raw.enabled
        ? 'proxy'
        : 'off'
  const running =
    typeof raw.running === 'boolean'
      ? raw.running
      : typeof raw.enabled === 'boolean'
        ? raw.enabled && gatewayMode !== 'off'
        : false
  const routeMode =
    raw.route_mode === 'global' || raw.route_mode === 'direct' || raw.route_mode === 'rule'
      ? raw.route_mode
      : 'rule'
  // Never infer OS system proxy solely from `gateway_mode === 'proxy'`.
  const systemProxy =
    typeof raw.system_proxy_enabled === 'boolean'
      ? running && raw.system_proxy_enabled
      : typeof raw.system_proxy === 'boolean'
        ? running && raw.system_proxy
        : false
  const tunEnabled =
    typeof raw.tun_enabled === 'boolean'
      ? running && raw.tun_enabled
      : running && gatewayMode === 'tun'

  // Explicit-only DeviceVPNService revision (never fall back to applied_rev).
  const explicitDeviceRevRaw = raw.device_vpn_revision ?? raw.command_revision
  const explicitDeviceRev =
    typeof explicitDeviceRevRaw === 'number' &&
    Number.isFinite(explicitDeviceRevRaw) &&
    explicitDeviceRevRaw >= 0
      ? explicitDeviceRevRaw
      : null
  const explicitEpoch =
    explicitDeviceRev !== null &&
    typeof raw.revision_epoch === 'number' &&
    Number.isFinite(raw.revision_epoch) &&
    raw.revision_epoch >= 0
      ? raw.revision_epoch
      : 0

  const { groups, nodes } = parseGroupsAndNodes(raw)

  return {
    running,
    gateway_mode: gatewayMode,
    route_mode: routeMode,
    system_proxy: systemProxy,
    tun_enabled: tunEnabled,
    core_engine: String(raw.core_engine ?? 'mihomo'),
    core_version: String(raw.core_version ?? ''),
    core_installed: Boolean(raw.core_installed ?? true),
    mixed_port: parseMixedPort(raw),
    listen_addr: typeof raw.listen_addr === 'string' ? raw.listen_addr : null,
    allow_lan: typeof raw.allow_lan === 'boolean' ? raw.allow_lan : false,
    template_preset: typeof raw.template_preset === 'string' ? raw.template_preset : 'xboard',
    template_sha256: typeof raw.template_sha256 === 'string' ? raw.template_sha256 : null,
    cn_bypass: typeof raw.cn_bypass === 'boolean' ? raw.cn_bypass : true,
    adblock_enabled: typeof raw.adblock_enabled === 'boolean' ? raw.adblock_enabled : false,
    ipv6_policy: typeof raw.ipv6_policy === 'string' ? raw.ipv6_policy : 'prefer_ipv4',
    custom_rules: Array.isArray(raw.custom_rules) ? raw.custom_rules.map(String) : [],
    active_rules: Array.isArray(raw.active_rules) ? raw.active_rules.map(String) : [],
    rule_providers: Array.isArray(raw.rule_providers)
      ? (raw.rule_providers as LocalVpnRuleProvider[])
      : [],
    active_flows_tcp: Number(raw.active_flows_tcp ?? 0),
    active_flows_udp: Number(raw.active_flows_udp ?? 0),
    client_region: typeof raw.client_region === 'string' ? raw.client_region : null,
    tls_fallback_enabled: Boolean(raw.tls_fallback_enabled),
    active_profile_name:
      typeof raw.active_profile_name === 'string' ? raw.active_profile_name : null,
    subscription_node_count: Number(raw.subscription_node_count ?? 0),
    subscription_userinfo:
      raw.subscription_userinfo && typeof raw.subscription_userinfo === 'object'
        ? (raw.subscription_userinfo as LocalVpnSnapshot['subscription_userinfo'])
        : null,
    system_proxy_guard: Boolean(raw.system_proxy_guard),
    system_proxy_guard_interval_secs: Number(raw.system_proxy_guard_interval_secs ?? 30),
    system_proxy_bypass: Array.isArray(raw.system_proxy_bypass)
      ? raw.system_proxy_bypass.map(String)
      : [],
    tun_stack: typeof raw.tun_stack === 'string' && raw.tun_stack ? raw.tun_stack : 'mixed',
    tun_strict_route: typeof raw.tun_strict_route === 'boolean' ? raw.tun_strict_route : true,
    tun_mtu: Number(raw.tun_mtu ?? 1500) || 1500,
    dns_enhanced_mode:
      typeof raw.dns_enhanced_mode === 'string' && raw.dns_enhanced_mode
        ? raw.dns_enhanced_mode
        : 'fake-ip',
    dns_nameservers: Array.isArray(raw.dns_nameservers) ? raw.dns_nameservers.map(String) : [],
    dns_fallback: Array.isArray(raw.dns_fallback) ? raw.dns_fallback.map(String) : [],
    dns_fake_ip_filter: Array.isArray(raw.dns_fake_ip_filter)
      ? raw.dns_fake_ip_filter.map(String)
      : [],
    unified_delay: typeof raw.unified_delay === 'boolean' ? raw.unified_delay : true,
    tcp_concurrent: typeof raw.tcp_concurrent === 'boolean' ? raw.tcp_concurrent : true,
    log_level: typeof raw.log_level === 'string' && raw.log_level ? raw.log_level : 'warning',
    keep_core_running: Boolean(raw.keep_core_running),
    apply_state: typeof raw.apply_state === 'string' ? raw.apply_state : null,
    apply_error: typeof raw.apply_error === 'string' ? raw.apply_error : null,
    up_bps: Number(raw.up_bps ?? raw.tx_bps ?? 0),
    down_bps: Number(raw.down_bps ?? raw.rx_bps ?? 0),
    upload_total: Number(raw.upload_total ?? raw.bytes_tx ?? 0),
    download_total: Number(raw.download_total ?? raw.bytes_rx ?? 0),
    exit_ip: (raw.exit_ip as string | null) ?? null,
    exit_region: (raw.exit_region as string | null) ?? null,
    revision: explicitDeviceRev ?? 0,
    revision_epoch: explicitEpoch,
    device_vpn_revision: explicitDeviceRev,
    groups,
    nodes,
    subscriptions: Array.isArray(raw.subscriptions)
      ? (raw.subscriptions as LocalVpnSubscriptionItem[])
      : [],
    active_subscription_id: String(raw.active_subscription_id ?? 'auto'),
    app_rules: Array.isArray(raw.app_rules) ? (raw.app_rules as VpnAppRule[]) : undefined,
    game_boost: (raw.game_boost as VpnGameBoostConfig | null | undefined) ?? undefined,
    error: (raw.error as string | null) ?? (raw.last_error as string | null) ?? null,
  }
}

function isQuickDropControlSuccess(raw: Record<string, unknown> | null | undefined): boolean {
  if (!raw || typeof raw !== 'object') return false
  if (raw.ok === false) return false
  if (raw.ok === true) return true
  const tid = typeof raw.transfer_id === 'string' ? raw.transfer_id.trim() : ''
  const st = typeof raw.status === 'string' ? raw.status.trim().toLowerCase() : ''
  return Boolean(tid && CONTROL_SUCCESS_STATUSES.has(st))
}

function normalizeQuickDropSendResponse(
  raw: Record<string, unknown> | null | undefined,
  fallbackBytesTotal: number,
): QuickDropSendResponse {
  const bytesTotal = Number(raw?.bytes_total ?? fallbackBytesTotal ?? 0)
  const transferId = typeof raw?.transfer_id === 'string' ? raw.transfer_id.trim() : ''

  if (raw?.ok === false) {
    return {
      transfer_id: transferId,
      status: 'failed',
      bytes_total: bytesTotal,
      ok: false,
      error:
        typeof raw.error === 'string' && raw.error.trim()
          ? raw.error.trim()
          : 'Quick Drop request was rejected',
    }
  }

  const rawStatus = typeof raw?.status === 'string' ? raw.status.trim().toLowerCase() : ''
  const normalizedRawStatus = rawStatus === 'canceled' ? 'cancelled' : rawStatus
  const status: QuickDropSendResponse['status'] =
    normalizedRawStatus === 'queued' ||
    normalizedRawStatus === 'sending' ||
    normalizedRawStatus === 'awaiting_accept' ||
    normalizedRawStatus === 'completed' ||
    normalizedRawStatus === 'failed' ||
    normalizedRawStatus === 'rejected' ||
    normalizedRawStatus === 'cancelled'
      ? normalizedRawStatus
      : raw?.requires_receiver_consent === true
        ? 'awaiting_accept'
        : raw?.target_online === true
          ? 'sending'
          : 'queued'

  if (!TERMINAL_QUICKDROP_STATUSES.has(status) && !transferId) {
    return {
      transfer_id: '',
      status: 'failed',
      bytes_total: bytesTotal,
      ok: false,
      error:
        typeof raw?.error === 'string' && raw.error.trim()
          ? raw.error.trim()
          : 'Malformed Quick Drop response: missing transfer_id',
    }
  }

  return {
    transfer_id: transferId,
    status,
    bytes_total: bytesTotal,
    bytes_sent: typeof raw?.bytes_sent === 'number' ? raw.bytes_sent : undefined,
    ok: typeof raw?.ok === 'boolean' ? raw.ok : status !== 'failed' && status !== 'rejected',
    requires_receiver_consent:
      typeof raw?.requires_receiver_consent === 'boolean'
        ? raw.requires_receiver_consent
        : undefined,
    cross_account: typeof raw?.cross_account === 'boolean' ? raw.cross_account : undefined,
    superadmin_auto_accept:
      typeof raw?.superadmin_auto_accept === 'boolean' ? raw.superadmin_auto_accept : undefined,
    target_online: typeof raw?.target_online === 'boolean' ? raw.target_online : undefined,
    error: typeof raw?.error === 'string' ? raw.error : null,
  }
}

function encodeBytesBase64(bytes: Uint8Array): string {
  let binary = ''
  const chunkSize = 0x8000
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, Math.min(i + chunkSize, bytes.length))
    binary += String.fromCharCode(...chunk)
  }
  return btoa(binary)
}

async function computeSha256Hex(bytes: Uint8Array): Promise<string | undefined> {
  if (typeof crypto === 'undefined' || !crypto.subtle?.digest) return undefined
  const digest = await crypto.subtle.digest('SHA-256', bytes.slice().buffer)
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

// ── Tauri Desktop API Implementation ───────────────────────────────────────

let activeHubGen = 0

function createTauriDesktopApi(): DesktopApi {
  ensureAccountEpochListeners()

  return {
    daemon: {
      async getStatus(): Promise<DesktopStatusReport> {
        const startEpoch = getAccountEpoch()
        const [statusRes, viewRes] = await Promise.allSettled([
          invokeTauri<DesktopStatusReport>('cmd_status'),
          invokeTauri<DesktopDeviceView>('cmd_device_view'),
        ])
        if (statusRes.status === 'rejected') {
          throw statusRes.reason
        }
        const st = statusRes.value
        if (getAccountEpoch() === startEpoch) {
          recordObservedTenantId(st.tenant_id)
        }
        const view = viewRes.status === 'fulfilled' ? viewRes.value : null
        const hasLiveStatus = Boolean(view?.available && view.status)
        const controlConnected = hasLiveStatus
          ? Boolean(view!.status!.connected)
          : Boolean(st.control_connected ?? st.connected ?? false)
        const controlPlaneState: ControlPlaneAxis = controlConnected ? 'connected' : 'offline'
        const fabricInfo = classifyHarborFabric(view)
        return {
          ...st,
          running: Boolean(st.service_running || view?.available),
          connected: controlConnected,
          control_connected: controlConnected,
          control_plane_state: controlPlaneState,
          harbor_fabric_state: st.harbor_fabric_state ?? fabricInfo.state,
          overlay_ip: fabricInfo.overlayIp ?? st.overlay_ip ?? null,
          direct_peers: fabricInfo.directPeers,
          relay_peers: fabricInfo.relayPeers,
        }
      },
      async getAccountState(): Promise<DesktopAccountState> {
        const startEpoch = getAccountEpoch()
        const res = await invokeTauri<DesktopAccountState>('cmd_account_state')
        recordObservedAuthEpoch(res.auth_epoch)
        if (getAccountEpoch() === startEpoch && res.signed_in !== false) {
          recordObservedTenantId(res.account?.tenant_id ?? res.status?.tenant_id)
        }
        return res
      },
      async getDeviceView(): Promise<DesktopDeviceView> {
        return invokeTauri<DesktopDeviceView>('cmd_device_view')
      },
      async getDevicesPage(
        page = 1,
        perPage = 100,
        scope?: DesktopDevicesScope,
      ): Promise<DesktopDevicesPage> {
        const startEpoch = getAccountEpoch()
        let result: DesktopDevicesPage | null = null
        let cmdDevicesSucceeded = false
        let cmdDevicesError: unknown = null
        try {
          const args: Record<string, unknown> = { page, perPage }
          if (scope) {
            args.scope = scope
          }
          const res = await invokeTauri<unknown>('cmd_devices', args)
          if (getAccountEpoch() !== startEpoch) {
            return { items: [], total: 0, page, per_page: perPage, total_pages: 1 }
          }
          result = normalizeDevicesPage(res, page, perPage)
          cmdDevicesSucceeded = true
        } catch (err) {
          cmdDevicesError = err
          if (getAccountEpoch() !== startEpoch) {
            return { items: [], total: 0, page, per_page: perPage, total_pages: 1 }
          }
        }
        if (scope === 'all' && !cmdDevicesSucceeded) {
          throw cmdDevicesError instanceof Error
            ? cmdDevicesError
            : new Error(String(cmdDevicesError ?? 'Failed to load superadmin devices'))
        }
        const allowFallback =
          scope !== 'all' &&
          (!cmdDevicesSucceeded ||
            (page === 1 && result !== null && result.items.length === 0 && result.overlay !== 'ok'))
        if (allowFallback && (!result || result.items.length === 0)) {
          try {
            const owned = await invokeTauri<unknown>('cmd_owned_account_devices')
            if (getAccountEpoch() !== startEpoch) {
              return { items: [], total: 0, page, per_page: perPage, total_pages: 1 }
            }
            const ownedItems = normalizeDevices(owned)
            if (ownedItems.length > 0) {
              result = {
                ...(result ?? { page, per_page: perPage, total_pages: 1 }),
                items: ownedItems,
                total: ownedItems.length,
              }
            }
          } catch {
            if (getAccountEpoch() !== startEpoch) {
              return { items: [], total: 0, page, per_page: perPage, total_pages: 1 }
            }
          }
        }
        if (allowFallback && (!result || result.items.length === 0)) {
          // Preserve cached `os`, geo coordinates, display_name, tags, and GPU metadata
          // when falling back to local `deviceView.peers` during transient cloud outages!
          // Exclude cross-tenant and guest rows so local overlay peers never match external devices.
          try {
            const view = await invokeTauri<DesktopDeviceView>('cmd_device_view')
            if (getAccountEpoch() !== startEpoch) {
              return { items: [], total: 0, page, per_page: perPage, total_pages: 1 }
            }
            if (view?.peers?.length) {
              const ownCached = cachedDevicesForFallback.filter(
                (d) => !d.is_cross_tenant && !d.is_guest,
              )
              const prevById = new Map(ownCached.map((d) => [d.id, d]))
              const prevByNode = new Map(
                ownCached
                  .filter((d) => Boolean(d.overlay_node_id))
                  .map((d) => [d.overlay_node_id!, d]),
              )
              const prevByIp = new Map(
                ownCached
                  .filter((d) => Boolean(d.overlay_ip))
                  .map((d) => [d.overlay_ip!, d]),
              )
              const peerItems = view.peers
                .filter((p) => p.node_id || p.name)
                .map((p, idx) => {
                  const cached =
                    (p.agent_id ? prevById.get(p.agent_id) : undefined) ??
                    (p.node_id ? (prevByNode.get(p.node_id) ?? prevById.get(p.node_id)) : undefined) ??
                    (p.overlay_ip ? prevByIp.get(p.overlay_ip) : undefined)
                  const online = Boolean(p.online)
                  if (cached) {
                    return {
                      ...cached,
                      is_online: online,
                      presence: online ? 'online' : 'offline',
                      overlay_ip: p.overlay_ip ?? cached.overlay_ip ?? null,
                      overlay_node_id: p.node_id ?? cached.overlay_node_id ?? null,
                    }
                  }
                  return {
                    id: p.agent_id || p.node_id || `peer-${idx}`,
                    name: p.name || p.overlay_ip || `Peer ${idx + 1}`,
                    is_online: online,
                    presence: online ? 'online' : 'offline',
                    overlay_ip: p.overlay_ip ?? null,
                    overlay_node_id: p.node_id ?? null,
                  }
                })
              result = {
                ...(result ?? { page, per_page: perPage, total_pages: 1 }),
                items: peerItems,
                total: peerItems.length,
              }
            }
          } catch {
            if (getAccountEpoch() !== startEpoch) {
              return { items: [], total: 0, page, per_page: perPage, total_pages: 1 }
            }
          }
        }
        const finalPage: DesktopDevicesPage = result ?? {
          items: [],
          total: 0,
          page,
          per_page: perPage,
          total_pages: 1,
        }
        if (getAccountEpoch() === startEpoch && finalPage.items.length > 0) {
          const ownForCache = finalPage.items.filter((d) => !d.is_cross_tenant && !d.is_guest)
          if (ownForCache.length > 0) {
            cachedDevicesForFallback = ownForCache
          }
        }
        return finalPage
      },
      async getDevices(
        page = 1,
        perPage = 100,
        scope?: DesktopDevicesScope,
      ): Promise<DesktopDeviceItem[]> {
        const res = await this.getDevicesPage(page, perPage, scope)
        return res.items
      },
      async getMesh(): Promise<DesktopMeshView> {
        return invokeTauri<DesktopMeshView>('cmd_mesh', { org: null })
      },
      async ping(target: string, timeoutMs?: number): Promise<DesktopPingResult> {
        return invokeTauri<DesktopPingResult>('cmd_ping', {
          target,
          timeoutMs: timeoutMs ?? null,
          preferV6: null,
        })
      },
      async launchNativeViewer(
        input: NativeViewerLaunchInput,
      ): Promise<NativeViewerLaunchResponse> {
        const normalizedTenantId = normalizeOptionalString(input.tenantId)
        const normalizedOrg = normalizeOptionalString(input.org)
        const normalizedShareGrantId = normalizeOptionalString(input.shareGrantId)
        const req: Record<string, unknown> = {
          agentId: input.agentId,
          agentName: input.agentName,
          org: normalizedOrg,
          tenantId: normalizedTenantId,
          audioEnabled: input.audioEnabled ?? true,
        }
        if (normalizedShareGrantId) {
          req.shareGrantId = normalizedShareGrantId
        }
        if (typeof input.permissions === 'string' && input.permissions.trim()) {
          req.permissions = input.permissions.trim()
        }
        if (typeof input.escapeHotkey === 'string' && input.escapeHotkey.trim()) {
          req.escapeHotkey = input.escapeHotkey.trim()
        }
        return invokeTauri<NativeViewerLaunchResponse>('cmd_launch_native_viewer', { req })
      },
      async stopNativeViewer(sessionKey: string, launchGen?: number): Promise<void> {
        await invokeTauri('cmd_stop_native_viewer', {
          sessionKey,
          launchGen: typeof launchGen === 'number' && Number.isFinite(launchGen) ? Math.trunc(launchGen) : null,
        })
      },
      async openRemote(agentId: string, org?: string, tenantId?: string) {
        const normalizedTenantId = normalizeOptionalString(tenantId)
        return invokeTauri('cmd_open_remote', {
          agentId,
          org: org ?? null,
          tenantId: normalizedTenantId,
        })
      },
      async openSharedRemote(shareId: string) {
        return invokeTauri('cmd_open_shared_remote', { shareId })
      },
      async openWebConsole() {
        await invokeTauri('cmd_open_meshharbor')
      },
      async openGpuWeb() {
        await invokeTauri('cmd_open_gpu_web')
      },
      async openVpnWeb(tab?: string) {
        await invokeTauri('cmd_open_vpn_web', { tab: tab ?? null })
      },
      async getUpdateStatus(): Promise<DesktopUpdateInfo> {
        return invokeTauri<DesktopUpdateInfo>('cmd_update_status')
      },
      async checkUpdate(): Promise<DesktopUpdateInfo> {
        return invokeTauri<DesktopUpdateInfo>('cmd_check_update')
      },
      async applyUpdate(): Promise<DesktopUpdateInfo> {
        return invokeTauri<DesktopUpdateInfo>('cmd_apply_update')
      },
      async restartDaemon(reason = 'desktop-settings'): Promise<DesktopRestartReport> {
        return invokeTauri<DesktopRestartReport>('cmd_restart_daemon', { reason })
      },
      async getPendingConsents(): Promise<DesktopPendingConsent[]> {
        const res = await invokeTauri<DesktopPendingConsent[]>('cmd_get_pending_consents')
        return Array.isArray(res) ? res : []
      },
      async decideConsent(session: string, approve: boolean): Promise<string> {
        return invokeTauri<string>(approve ? 'cmd_consent_approve' : 'cmd_consent_deny', {
          session,
        })
      },
      async getDefaultServer(): Promise<string | null> {
        return invokeTauri<string | null>('cmd_default_server_get')
      },
      async getDefaultDeviceName(): Promise<string> {
        return invokeTauri<string>('cmd_default_device_name')
      },
      async loginStart(server: string, deviceName: string): Promise<DesktopLoginStarted> {
        return invokeTauri<DesktopLoginStarted>('cmd_login_start', { server, deviceName })
      },
      async loginWait(deviceName: string, opId?: number): Promise<DesktopStatusReport> {
        const res = await invokeTauri<DesktopStatusReport>('cmd_login_wait', {
          deviceName,
          opId: opId ?? null,
        })
        bumpAccountEpoch()
        return res
      },
      async loginCancel(opId?: number): Promise<void> {
        await invokeTauri('cmd_login_cancel', { opId: opId ?? null })
      },
      async signOut(opts): Promise<DesktopSignOutOutcome> {
        const res = await invokeTauri<DesktopSignOutOutcome>('cmd_sign_out', {
          expectedEpoch: opts?.expectedEpoch ?? null,
          expectedDeviceId: opts?.expectedDeviceId ?? null,
          expectedServerUrl: opts?.expectedServerUrl ?? null,
          expectedGeneration: opts?.expectedGeneration ?? null,
        })
        if (res?.signed_out) {
          bumpAccountEpoch(res.snapshot?.auth_epoch ?? null)
        }
        return res
      },
      async joinInvite(
        code: string,
        deviceName: string,
        server?: string,
        features = 'desktop_view,files',
      ): Promise<DesktopJoinOutcome> {
        // Rust `cmd_join` requires `features: String` alongside `code`, `deviceName`, `server`.
        const res = await invokeTauri<DesktopJoinOutcome>('cmd_join', {
          code,
          deviceName,
          features,
          server: server ?? null,
        })
        bumpAccountEpoch()
        return res
      },
      async leaveInvite(inviteId: string): Promise<DesktopLeaveInviteResponse> {
        const res = await invokeTauri<DesktopLeaveInviteResponse>('cmd_leave', {
          inviteId: inviteId.trim() || null,
        })
        bumpAccountEpoch(res.snapshot?.auth_epoch ?? null)
        return res
      },
      async getInvitations(): Promise<NormalizedDesktopInvitation[]> {
        const raw = await invokeTauri<RawDesktopInvitationsPayload | null>('cmd_invitations')
        return normalizeDesktopInvitations(raw)
      },
      async firstRunDone(): Promise<void> {
        await invokeTauri('cmd_first_run_done')
      },
      async getAutostart(): Promise<DesktopAutostartState> {
        return invokeTauri<DesktopAutostartState>('cmd_autostart_get')
      },
      async setAutostart(enabled: boolean): Promise<DesktopAutostartState> {
        return invokeTauri<DesktopAutostartState>('cmd_autostart_set', { enabled })
      },
      async getFilesDir(): Promise<DesktopFilesDirView> {
        return invokeTauri<DesktopFilesDirView>('cmd_files_dir_view')
      },
      async pickFilesDir(): Promise<DesktopFilesDirChange> {
        return invokeTauri<DesktopFilesDirChange>('cmd_pick_files_dir')
      },
      async openFilesDir(): Promise<void> {
        await invokeTauri('cmd_open_files_dir')
      },
      async openConfigDir(): Promise<void> {
        await invokeTauri('cmd_open_config_dir')
      },
      async openLogDir(): Promise<void> {
        await invokeTauri('cmd_open_log_dir')
      },
      async getPermissions(): Promise<DesktopPermissionState> {
        return invokeTauri<DesktopPermissionState>('cmd_permissions')
      },
      async requestPermission(which: string): Promise<void> {
        await invokeTauri('cmd_request_permission', { which })
      },
      async getConfigEntries(): Promise<DesktopConfigEntry[]> {
        const res = await invokeTauri<DesktopConfigEntry[]>('cmd_config_entries')
        return Array.isArray(res) ? res : []
      },
      async setAppearance(mode: string): Promise<string> {
        return invokeTauri<string>('cmd_ui_appearance_set', { mode })
      },
      async getUiLanguage(): Promise<DesktopUiLanguageView> {
        return invokeTauri<DesktopUiLanguageView>('get_ui_language')
      },
      async setUiLanguage(lang: 'zh-CN' | 'en'): Promise<DesktopUiLanguageView> {
        return invokeTauri<DesktopUiLanguageView>('set_ui_language', { language: lang })
      },
      async updateDeviceTags(tenantId: string, agentId: string, tags: string[]) {
        return invokeTauri<{ tags: string[] }>('cmd_device_tags_set', { tenantId, agentId, tags })
      },
      async sendWol(tenantId: string, agentId: string, opts) {
        return invokeTauri<WolSendResponse>('cmd_agent_wol', {
          tenantId,
          agentId,
          mac: opts?.mac ?? null,
          port: opts?.port ?? null,
        })
      },
      async sendPower(
        tenantId: string,
        agentId: string,
        action: DevicePowerAction,
        _delaySecs?: number,
      ) {
        // Rust `cmd_agent_power` requires `confirm: bool` (`true`) rather than `delay_secs`.
        return invokeTauri<PowerCommandResponse>('cmd_agent_power', {
          tenantId,
          agentId,
          action,
          confirm: true,
        })
      },
      async pmtilesRange(offset: number, length: number, etag?: string) {
        return invokeTauri<DesktopPmTilesRangeReply>('cmd_pmtiles_range', {
          offset,
          length,
          etag: etag ?? null,
        })
      },
    },

    vpn: {
      async getSnapshot() {
        const raw = await invokeTauri<Record<string, unknown>>('cmd_vpn_status')
        return normalizeVpnSnapshot(raw)
      },
      async apply(patch) {
        const raw = await invokeTauri<Record<string, unknown>>('cmd_vpn_apply', { req: patch })
        return normalizeVpnSnapshot(raw)
      },
      async setMode(mode) {
        const res = await invokeTauri<{ ok?: boolean; error?: string } | null>(
          'cmd_vpn_set_mode',
          { mode },
        )
        if (res && res.ok === false) {
          throw new Error(res.error || 'Failed to switch routing mode')
        }
      },
      async selectMember(group, member) {
        const res = await invokeTauri<{ ok?: boolean; error?: string } | null>(
          'cmd_vpn_select_member',
          { group, member },
        )
        if (res && res.ok === false) {
          throw new Error(res.error || 'Failed to select proxy member')
        }
      },
      async probeGroup(group) {
        const res = await invokeTauri<
          | { delays?: Record<string, number | null>; ok?: boolean; error?: string }
          | Record<string, number | null>
          | Array<{ name: string; delay_ms: number | null }>
        >('cmd_vpn_probe_group', { group })
        if (Array.isArray(res)) {
          const map: Record<string, number | null> = {}
          for (const item of res) map[item.name] = item.delay_ms
          return map
        }
        if (res && typeof res === 'object') {
          if ('ok' in res && res.ok === false) {
            throw new Error(
              typeof res.error === 'string' && res.error ? res.error : 'Failed to probe proxy group',
            )
          }
          if (
            'delays' in res &&
            res.delays &&
            typeof res.delays === 'object' &&
            !Array.isArray(res.delays)
          ) {
            return res.delays as Record<string, number | null>
          }
          return res as Record<string, number | null>
        }
        return {}
      },
      async siteTest(url, proxyPort) {
        const res = await invokeTauri<LocalVpnSiteTestResult>('cmd_vpn_site_test', {
          url,
          proxyPort: proxyPort ?? null,
        })
        return res ?? { ok: false, url, error: 'Empty response' }
      },
      async getIpInfo(proxyPort) {
        return invokeTauri<LocalVpnIpInfo>('cmd_vpn_ip_info', {
          proxyPort: proxyPort ?? null,
        })
      },
      async evalRule(req) {
        return invokeTauri<LocalVpnEvalRuleResponse>('cmd_vpn_eval_rule', { req })
      },
      async listTemplates() {
        const raw = await invokeTauri<unknown>('cmd_vpn_templates')
        const list = Array.isArray(raw)
          ? raw
          : raw &&
              typeof raw === 'object' &&
              Array.isArray((raw as Record<string, unknown>).templates)
            ? ((raw as Record<string, unknown>).templates as unknown[])
            : []
        return list
          .filter((x): x is Record<string, unknown> => Boolean(x && typeof x === 'object'))
          .map((x) => ({
            id: String(x.id ?? ''),
            name: String(x.name ?? x.id ?? ''),
            description: typeof x.description === 'string' ? x.description : undefined,
            group_count: typeof x.group_count === 'number' ? x.group_count : undefined,
            rule_count: typeof x.rule_count === 'number' ? x.rule_count : undefined,
            sha256: typeof x.sha256 === 'string' ? x.sha256 : undefined,
          }))
          .filter((x) => x.id.length > 0)
      },
      async refreshRuleProvider(name) {
        const raw = await invokeTauri<Record<string, unknown>>('cmd_vpn_refresh_rule_provider', {
          name: name ?? null,
        })
        return normalizeVpnSnapshot(raw)
      },
      async getConnections() {
        const res = await invokeTauri<{ connections?: LocalVpnConnectionRow[] }>(
          'cmd_vpn_connections_fast',
        )
        return res?.connections ?? []
      },
      async closeConnections(id) {
        await invokeTauri('cmd_vpn_close_connections', id ? { connectionId: id } : {})
      },
      async getLogs(level) {
        const res = await invokeTauri<{
          entries?: Array<Record<string, unknown>>
          items?: Array<Record<string, unknown>>
          logs?: Array<Record<string, unknown>>
        }>('cmd_vpn_logs', level && level !== 'all' ? { level } : {})
        const rawList = res?.entries ?? res?.items ?? res?.logs ?? []
        return rawList.map((e, idx) => ({
          id: Number(e.id ?? e.seq ?? idx),
          ts_ms: Number(e.ts_ms ?? 0),
          level: String(e.level ?? 'info').toLowerCase(),
          message: String(e.message ?? e.payload ?? ''),
        }))
      },
      async clearLogs() {
        await invokeTauri('cmd_vpn_logs_clear')
      },
      async listSubscriptions() {
        const res = await invokeTauri<{
          active_subscription_id?: string
          auto_profile?: Record<string, unknown> | null
          custom_subscriptions?: Array<Record<string, unknown>>
        }>('cmd_vpn_subscriptions_list')
        const items: LocalVpnSubscriptionItem[] = []
        if (res.auto_profile) {
          items.push({
            id: 'auto',
            name: String(res.auto_profile.label || res.auto_profile.name || 'Account Subscription'),
            enabled: true,
            is_official: true,
            node_count: Number(res.auto_profile.node_count ?? 0),
            updated_at_ms: (res.auto_profile.synced_at_ms as number | null) ?? null,
            userinfo:
              (res.auto_profile.userinfo as LocalVpnSubscriptionItem['userinfo']) ?? null,
          })
        }
        for (const sub of res.custom_subscriptions ?? []) {
          items.push({
            id: String(sub.id ?? ''),
            name: String(sub.name ?? ''),
            url: typeof sub.url === 'string' ? sub.url : undefined,
            enabled: sub.enabled !== false,
            is_official: false,
            node_count: Number(sub.node_count ?? 0),
            updated_at_ms: (sub.updated_at_ms as number | null) ?? null,
          })
        }
        return {
          active_subscription_id: res.active_subscription_id ?? 'auto',
          items,
        }
      },
      async syncSubscription(profileId) {
        await invokeTauri('cmd_vpn_subscription_sync', profileId ? { profileId } : {})
      },
      async selectSubscription(profileId) {
        await invokeTauri('cmd_vpn_subscription_select', { profileId })
      },
      async upsertSubscription(input) {
        await invokeTauri('cmd_vpn_subscription_upsert', {
          id: input.id ?? null,
          name: input.name,
          url: input.url ?? null,
          overrideYaml: input.override_yaml ?? null,
        })
      },
      async removeSubscription(profileId) {
        await invokeTauri('cmd_vpn_subscription_remove', { profileId })
      },
      async getProfileDoc(profileId) {
        const res = await invokeTauri<{ raw_yaml?: string; override_yaml?: string }>(
          'cmd_vpn_profile_doc_get',
          { profileId },
        )
        return {
          raw_yaml: res?.raw_yaml ?? '',
          override_yaml: res?.override_yaml ?? '',
        }
      },
      async saveProfileDoc(profileId, overrideYaml) {
        const res = await invokeTauri<
          { ok?: boolean; rolled_back?: boolean; error?: string | null; detail?: string | null } | null
        >('cmd_vpn_profile_doc_save', { profileId, overrideYaml })
        if (res && typeof res === 'object' && (res.ok === false || res.rolled_back === true)) {
          const reason =
            res.error ||
            res.detail ||
            (res.rolled_back ? 'Configuration validation failed and was rolled back' : 'Failed to save override YAML')
          throw new Error(reason)
        }
      },
      async maintenance(action) {
        const cmdMap: Record<LocalVpnMaintenanceAction, string> = {
          flush_fake_ip: 'cmd_vpn_flush_fakeip',
          update_geodata: 'cmd_vpn_update_geodata',
          restart_core: 'cmd_vpn_restart_core',
          sync_core: 'cmd_vpn_sync_core',
        }
        const res = await invokeTauri<
          { ok?: boolean; status?: string; detail?: string; message?: string; error?: string } | string
        >(cmdMap[action])
        if (typeof res === 'string') return res
        if (res && typeof res === 'object') {
          if (res.ok === false || res.status === 'error' || res.status === 'failed') {
            throw new Error(res.error || res.detail || res.message || `Maintenance action "${action}" failed`)
          }
          return res.message || res.detail || res.status || 'ok'
        }
        return 'ok'
      },
      async getAppRules() {
        return invokeTauri<VpnAppRulesResponse>('cmd_vpn_app_rules_get')
      },
      async saveAppRules(rules) {
        return invokeTauri<VpnAppRulesResponse>('cmd_vpn_app_rules_set', { rules })
      },
    },

    gameBoost: {
      async getConfig() {
        const entryEpoch = getAccountEpoch()
        const res = await invokeTauri<VpnGameBoostConfig>('cmd_vpn_game_boost_get')
        if (getAccountEpoch() !== entryEpoch) throw new Error('Account session changed')
        return res
      },
      async saveConfig(config) {
        const entryEpoch = getAccountEpoch()
        const res = await invokeTauri<VpnGameBoostConfig>('cmd_vpn_game_boost_set', { config })
        if (getAccountEpoch() !== entryEpoch) throw new Error('Account session changed')
        return res
      },
      async probe(req) {
        const entryEpoch = getAccountEpoch()
        const res = await invokeTauri<VpnGameProbeResponse>('cmd_vpn_game_boost_probe', {
          req: req ?? {},
        })
        if (getAccountEpoch() !== entryEpoch) throw new Error('Account session changed')
        return res
      },
      async scanLocalGames() {
        const entryEpoch = getAccountEpoch()
        const res = await invokeTauri<GameLibraryScanResponse>('cmd_game_library_scan')
        if (getAccountEpoch() !== entryEpoch) throw new Error('Account session changed')
        const games: DetectedLocalGame[] = Array.isArray(res?.games) ? res.games : []
        const presetCovers: Record<string, string> =
          res?.preset_covers && typeof res.preset_covers === 'object' ? res.preset_covers : {}
        return {
          supported: Boolean(res?.supported),
          os: res?.os === 'macos' || res?.os === 'linux' ? res.os : 'windows',
          games,
          preset_covers: presetCovers,
        }
      },
      async pickGameExecutable() {
        const entryEpoch = getAccountEpoch()
        const res = await invokeTauri<PickedGameExecutable>('cmd_game_pick_executable')
        if (getAccountEpoch() !== entryEpoch) throw new Error('Account session changed')
        return {
          cancelled: res?.cancelled !== false && !res?.process_name,
          process_name: res?.process_name ?? null,
          display_name: res?.display_name ?? null,
        }
      },
    },

    safeBrowser: {
      async getCapabilities(force = false) {
        if (!force && cachedSafeBrowserCapabilities) {
          return cachedSafeBrowserCapabilities
        }
        try {
          const caps = await invokeTauri<SafeBrowserCapabilities>('cmd_safe_browser_capabilities')
          cachedSafeBrowserCapabilities = caps
          return caps
        } catch {
          return UNSUPPORTED_SAFE_BROWSER_CAPABILITIES
        }
      },
      async listExits() {
        const res = await invokeTauri<{ ok?: boolean; exits?: SafeBrowserExitInfo[] }>(
          'cmd_safe_browser_exits',
        )
        return Array.isArray(res?.exits) ? res.exits : []
      },
      async listProfiles() {
        const res = await invokeTauri<SafeBrowserProfile[]>('cmd_safe_browser_profiles')
        return Array.isArray(res) ? res : []
      },
      async saveProfile(profile) {
        return invokeTauri<SafeBrowserProfile>('cmd_safe_browser_save_profile', { profile })
      },
      async deleteProfile(id) {
        return invokeTauri<{ ok: boolean; removed: boolean }>('cmd_safe_browser_delete_profile', {
          profileId: id,
        })
      },
      async start(id) {
        return invokeTauri<SafeBrowserRuntimeStatus>('cmd_safe_browser_start', { profileId: id })
      },
      async stop(id) {
        return invokeTauri<SafeBrowserRuntimeStatus>('cmd_safe_browser_stop', { profileId: id })
      },
      async getStatus(id) {
        const res = await invokeTauri<SafeBrowserRuntimeStatus[]>('cmd_safe_browser_status', {
          profileId: id ?? null,
        })
        return Array.isArray(res) ? res : []
      },
      async probeExit(id) {
        return invokeTauri<SafeBrowserProbeExitResult>('cmd_safe_browser_probe_exit', {
          profileId: id,
        })
      },
    },

    forwards: {
      async list() {
        const res = await invokeTauri<{ forwards?: PortForwardItem[] }>('cmd_forwards_list')
        return res?.forwards ?? []
      },
      async create(req) {
        return invokeTauri<PortForwardItem>('cmd_forwards_create', { req })
      },
      async remove(id) {
        return invokeTauri<{ ok: boolean }>('cmd_forwards_delete', { id })
      },
      async openUrl(url) {
        await invokeTauri('cmd_forwards_open_url', { url })
      },
    },

    quickDrop: {
      async getConfig() {
        return invokeTauri<QuickDropConfig>('cmd_quick_drop_config_get')
      },
      async saveConfig(patch) {
        return invokeTauri<QuickDropConfig>('cmd_quick_drop_config_set', { patch })
      },
      async resolveRecipient(account) {
        const clean = account.trim()
        if (!clean) throw new Error('Recipient account cannot be empty')
        const res = await invokeTauri<QuickDropResolveRecipientResponse>(
          'cmd_quick_drop_resolve_recipient',
          { recipientAccount: clean },
        )
        return {
          recipient_user_id: String(res?.recipient_user_id ?? ''),
          recipient_label: String(res?.recipient_label ?? clean),
          devices: Array.isArray(res?.devices) ? res.devices : [],
        }
      },
      async getAccountSettings() {
        const res = await invokeTauri<QuickDropAccountSettings>('cmd_quick_drop_settings_get')
        const raw = res?.accept_cross_account_from
        const normalized =
          raw === 'none' || raw === 'shared_contacts' || raw === 'anyone_with_confirm'
            ? raw
            : 'anyone_with_confirm'
        return { accept_cross_account_from: normalized }
      },
      async saveAccountSettings(settings) {
        const res = await invokeTauri<QuickDropAccountSettings>('cmd_quick_drop_settings_set', {
          acceptCrossAccountFrom: settings.accept_cross_account_from,
        })
        return {
          accept_cross_account_from:
            res?.accept_cross_account_from ?? settings.accept_cross_account_from,
        }
      },
      async send(req) {
        const entryEpoch = getAccountEpoch()
        const originAuthEpoch = lastObservedAuthEpoch
        const assertEpochActive = () => {
          if (getAccountEpoch() !== entryEpoch) {
            throw new Error('Account session changed')
          }
          if (
            originAuthEpoch !== null &&
            lastObservedAuthEpoch !== null &&
            lastObservedAuthEpoch !== originAuthEpoch
          ) {
            throw new Error('Account session changed')
          }
        }
        assertEpochActive()

        const payload: Record<string, unknown> = {
          target_device_id: req.target_device_id,
          kind: req.kind,
        }
        if (originAuthEpoch !== null) {
          payload.expected_auth_epoch = originAuthEpoch
        }
        if (req.kind === 'text') {
          const text = req.text ?? ''
          if (!text.length) throw new Error('Quick Drop text payload cannot be empty')
          const bytes = new TextEncoder().encode(text)
          payload.text = text
          payload.text_preview = text.slice(0, 160)
          payload.bytes_total = bytes.byteLength
          payload.size_bytes = bytes.byteLength
          payload.sha256 = await computeSha256Hex(bytes)
          assertEpochActive()
          payload.inline_content_b64 = encodeBytesBase64(bytes)
        } else if (req.file_path && req.file_path.trim()) {
          payload.file_path = req.file_path
          payload.file_name = req.file_name
          payload.bytes_total = req.bytes_total
        } else if (req.file) {
          if (req.file.size > MAX_QUICKDROP_BYTES) {
            throw new Error('Quick Drop file exceeds 512 MiB limit')
          }
          if (req.file.size > MAX_INLINE_QUICKDROP_BYTES) {
            throw new Error(
              'Use the native file picker for files larger than 4 MiB on desktop so the daemon can stream from disk',
            )
          }
          const bytes = new Uint8Array(await req.file.arrayBuffer())
          assertEpochActive()
          const b64 = encodeBytesBase64(bytes)
          payload.file_name = req.file_name || req.file.name
          payload.bytes_total = bytes.byteLength
          payload.size_bytes = bytes.byteLength
          payload.sha256 = await computeSha256Hex(bytes)
          assertEpochActive()
          payload.file_bytes_b64 = b64
        } else if (req.inline_content_b64) {
          payload.file_name = req.file_name
          payload.bytes_total = req.bytes_total
          payload.size_bytes = req.bytes_total
          payload.sha256 = req.sha256
          payload.file_bytes_b64 = req.inline_content_b64
        } else {
          throw new Error('Select a local file via the native file picker before sending')
        }
        assertEpochActive()
        const raw = await invokeTauri<Record<string, unknown>>('cmd_quick_drop_send', {
          req: payload,
        })
        assertEpochActive()
        return normalizeQuickDropSendResponse(raw, Number(payload.bytes_total ?? 0))
      },
      async getStatus(id) {
        const clean = id.trim()
        if (!clean) return null
        try {
          const raw = await invokeTauri<Record<string, unknown>>('cmd_quick_drop_status', {
            transferId: clean,
          })
          const rawStatus = typeof raw?.status === 'string' ? raw.status.trim().toLowerCase() : ''
          const status = rawStatus === 'canceled' ? 'cancelled' : rawStatus
          if (!status) return null
          return {
            transfer_id: clean,
            status: status as QuickDropSendResponse['status'],
            bytes_sent: typeof raw?.bytes_sent === 'number' ? raw.bytes_sent : undefined,
            bytes_total: typeof raw?.bytes_total === 'number' ? raw.bytes_total : undefined,
            error: typeof raw?.error === 'string' ? raw.error : null,
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err)
          if (/not found|unavailable|404|405|403|401|forbidden/i.test(msg)) {
            return { transfer_id: clean, status: 'failed', error: msg }
          }
          return null
        }
      },
      async respond(id, accept, targetDeviceId, kind) {
        const raw = await invokeTauri<Record<string, unknown>>('cmd_quick_drop_respond', {
          transferId: id,
          accept,
          ...(targetDeviceId ? { targetDeviceId } : {}),
          ...(kind ? { kind } : {}),
        })
        return {
          ok: isQuickDropControlSuccess(raw),
          transfer_id: typeof raw?.transfer_id === 'string' ? raw.transfer_id : id,
          status: typeof raw?.status === 'string' ? raw.status : undefined,
          error: typeof raw?.error === 'string' ? raw.error : undefined,
        }
      },
      async cancel(id, targetDeviceId, kind) {
        const raw = await invokeTauri<Record<string, unknown>>('cmd_quick_drop_cancel', {
          transferId: id,
          ...(targetDeviceId ? { targetDeviceId } : {}),
          ...(kind ? { kind } : {}),
        })
        return {
          ok: isQuickDropControlSuccess(raw),
          transfer_id: typeof raw?.transfer_id === 'string' ? raw.transfer_id : id,
          status: typeof raw?.status === 'string' ? raw.status : undefined,
          error: typeof raw?.error === 'string' ? raw.error : undefined,
        }
      },
      async pickLocalFile() {
        return invokeTauri<{ path: string; name: string; size?: number } | null>(
          'cmd_quick_drop_pick_file',
        )
      },
      async pickDownloadDir() {
        // Rust `cmd_pick_files_dir` returns `FilesDirChange` (`{ cancelled, value, entry }`).
        const res = await invokeTauri<DesktopFilesDirChange | string | null>('cmd_pick_files_dir')
        if (!res) return null
        if (typeof res === 'string') return res
        if (res.cancelled) return null
        return res.value ?? res.entry?.value ?? null
      },
    },

    clipboard: {
      async getConfig() {
        return invokeTauri<ClipboardConfig>('cmd_clipboard_config_get')
      },
      async saveConfig(config) {
        return invokeTauri<ClipboardConfig>('cmd_clipboard_config_set', { config })
      },
      async getHistory() {
        return invokeTauri<ClipboardHistoryResponse>('cmd_clipboard_history')
      },
      async pickFiles() {
        const res = await invokeTauri<ClipboardPickedFile[]>('cmd_clipboard_pick_files')
        return Array.isArray(res) ? res : []
      },
      async push(req) {
        const res = await invokeTauri<{
          ok?: boolean
          sha256?: string
          item?: { sha256?: string }
          error?: string
        }>('cmd_clipboard_push', { req })
        const ok = res?.ok === false ? false : res?.ok === true || Boolean(res?.item) || Boolean(res?.sha256)
        return {
          ok,
          sha256: res?.sha256 ?? res?.item?.sha256,
          error: res?.error,
        }
      },
      async apply(itemId, opts) {
        const res = await invokeTauri<ClipboardApplyResponse>('cmd_clipboard_apply', {
          itemId,
          saveToDownloads: opts?.saveToDownloads ?? false,
        })
        return {
          ok: res?.ok === true,
          item: res?.item,
          local_paths: res?.local_paths,
          saved_paths: res?.saved_paths,
          error: res?.error,
        }
      },
    },

    gpu: {
      async getFleet(opts) {
        const res = await invokeTauri<Partial<GpuFleetResponse>>('cmd_gpu_fleet', {
          org: null,
          live: opts?.live ?? true,
          waitMs: opts?.waitMs ?? null,
          hosts: opts?.hosts ?? null,
          intervalMs: opts?.intervalMs ?? null,
        })
        const hosts = Array.isArray(res?.hosts) ? res.hosts : []
        return {
          hosts,
          summary: res?.summary ?? computeGpuFleetSummary(hosts),
          server_time_ms: res?.server_time_ms ?? Date.now(),
          live_interval_ms: res?.live_interval_ms,
        }
      },
      async getUsers(range) {
        const res = await invokeTauri<{ range?: GpuRange; users?: GpuUserRow[] }>('cmd_gpu_users', {
          org: null,
          range,
        })
        return {
          range: res?.range ?? range,
          users: Array.isArray(res?.users) ? res.users : [],
        }
      },
    },

    sharing: {
      async listReceived() {
        const res = await invokeTauri<{ items?: DesktopShareRow[] }>('cmd_received_device_shares')
        return Array.isArray(res?.items) ? res.items : []
      },
      async listSent() {
        const res = await invokeTauri<{ items?: DesktopShareRow[] }>('cmd_sent_device_shares')
        return Array.isArray(res?.items) ? res.items : []
      },
      async listOwnedDevices() {
        const res = await invokeTauri<{ items?: DesktopOwnedDeviceRow[] }>(
          'cmd_owned_account_devices',
        )
        return Array.isArray(res?.items) ? res.items : []
      },
      async createShare(input) {
        return invokeTauri<DesktopShareRow>('cmd_create_device_share', {
          deviceId: input.device_id,
          recipient: input.recipient.trim(),
          desktopView: input.desktop_view,
          desktopControl: input.desktop_control,
          files: Boolean(input.files),
          expiresInSecs: input.permanent ? null : (input.expires_in_secs ?? 86400),
          permanent: Boolean(input.permanent),
        })
      },
      async revokeShare(shareId, expectedRevision) {
        const res = await invokeTauri<{ ok?: boolean }>('cmd_revoke_device_share', {
          shareId,
          expectedRevision,
        })
        return { ok: res?.ok !== false }
      },
    },

    alerts: {
      async listRules(tenantId) {
        const res = await invokeTauri<{ rules?: AlertRule[]; items?: AlertRule[] }>(
          'cmd_alerts_rules_list',
          { tenantId },
        )
        return res?.rules ?? res?.items ?? []
      },
      async createRule(tenantId, rule) {
        return invokeTauri<AlertRule>('cmd_alerts_rules_create', { tenantId, rule })
      },
      async updateRule(tenantId, id, patch) {
        return invokeTauri<AlertRule>('cmd_alerts_rules_patch', { tenantId, id, patch })
      },
      async deleteRule(tenantId, id) {
        await invokeTauri('cmd_alerts_rules_delete', { tenantId, id })
      },
      async listEvents(tenantId) {
        const res = await invokeTauri<{ events?: AlertEvent[]; items?: AlertEvent[] }>(
          'cmd_alerts_events_list',
          { tenantId },
        )
        return res?.events ?? res?.items ?? []
      },
    },

    terminal: {
      async listSessions(tenantId = '') {
        recordObservedTenantId(tenantId)
        const res = await invokeTauri<unknown>('cmd_ssh_sessions_list', {
          tenantId,
          agentId: null,
          state: null,
          tag: null,
          includeExited: true,
        })
        return adaptDirectorySessionList(res)
      },
      async inspectSession(sessionId, tenantId = '') {
        recordObservedTenantId(tenantId)
        const res = await invokeTauri<unknown>('cmd_ssh_session_inspect', { tenantId, sessionId })
        return adaptDirectorySessionRow(res)
      },
      async peekSession(sessionId, tenantId = '') {
        recordObservedTenantId(tenantId)
        const raw = await invokeTauri<unknown>('cmd_ssh_session_inspect', {
          tenantId,
          sessionId,
        })
        const detail = adaptDirectorySessionRow(raw)
        return {
          session_id: detail.session_id,
          cwd: detail.cwd,
          fg_process: detail.fg_process,
          cols: detail.cols,
          rows: detail.rows,
          captured_at_ms: Date.now(),
          lines: detail.tail_lines ?? [],
        }
      },
      async openSession(input) {
        // Board C P1 #2 & #3 + Board A N4: ALWAYS attach current `desktop_auth_epoch`
        // and `tenant_id` (for signed-in-account remote SSH grant authorization), fence
        // async responses against epoch changes, and surface real remote target errors!
        const startUiEpoch = getAccountEpoch()
        const ctx = await syncWireAuthContext()
        if (getAccountEpoch() !== startUiEpoch) {
          throw new Error('AccountEpochMismatch during session open')
        }
        const resolvedTenantId = await resolveTenantIdForTerminal(
          input.agent_id,
          input.tenant_id,
          startUiEpoch,
        )
        if (getAccountEpoch() !== startUiEpoch) {
          throw new Error('AccountEpochMismatch during session open')
        }
        const fencedPayload: Record<string, unknown> = {
          ...input,
          desktop_auth_epoch: ctx.desktop_auth_epoch,
          account_epoch: ctx.daemon_account_epoch,
          ...(ctx.daemon_principal_id ? { principal_id: ctx.daemon_principal_id } : {}),
          ...(resolvedTenantId ? { tenant_id: resolvedTenantId } : {}),
        }
        const res = await invokeTauri<unknown>('cmd_ssh_session_open', {
          payload: fencedPayload,
        })
        if (
          getAccountEpoch() !== startUiEpoch ||
          getWireAuthEpoch() !== ctx.desktop_auth_epoch
        ) {
          throw new Error('AccountEpochMismatch: discarded stale session open response')
        }
        if (res && typeof res === 'object') {
          const rec = res as Record<string, unknown>
          const code = typeof rec.code === 'string' ? rec.code.trim() : ''
          const errText =
            typeof rec.error === 'string'
              ? rec.error.trim()
              : typeof rec.message === 'string'
                ? rec.message.trim()
                : ''
          if (
            code === 'remote_target_unreachable' ||
            code === 'remote_target_unsupported' ||
            rec.ok === false
          ) {
            const err = new Error(
              code && errText && !errText.includes(code)
                ? `${code}: ${errText}`
                : errText || code || 'Failed to open remote terminal session',
            ) as Error & { code?: string }
            if (code) err.code = code
            throw err
          }
        }
        return adaptDirectorySessionRow(res)
      },
      async controlSession(input) {
        const startUiEpoch = getAccountEpoch()
        const ctx = await syncWireAuthContext()
        if (getAccountEpoch() !== startUiEpoch) {
          throw new Error('AccountEpochMismatch during session control')
        }
        const resolvedTenantId = await resolveTenantIdForTerminal(
          input.agent_id,
          input.tenant_id,
          startUiEpoch,
        )
        if (getAccountEpoch() !== startUiEpoch) {
          throw new Error('AccountEpochMismatch during session control')
        }
        const fencedPayload: Record<string, unknown> = {
          ...input,
          desktop_auth_epoch: ctx.desktop_auth_epoch,
          account_epoch: ctx.daemon_account_epoch,
          ...(ctx.daemon_principal_id ? { principal_id: ctx.daemon_principal_id } : {}),
          ...(resolvedTenantId ? { tenant_id: resolvedTenantId } : {}),
        }
        const res = await invokeTauri<SessionControlOutcome>('cmd_ssh_session_control', {
          payload: fencedPayload,
        })
        if (
          getAccountEpoch() !== startUiEpoch ||
          getWireAuthEpoch() !== ctx.desktop_auth_epoch
        ) {
          throw new Error('AccountEpochMismatch: discarded stale session control response')
        }
        if (res && typeof res === 'object') {
          const rec = res as unknown as Record<string, unknown>
          const code = typeof rec.code === 'string' ? rec.code.trim() : ''
          if (code === 'remote_target_unreachable' || code === 'remote_target_unsupported') {
            const errText =
              typeof rec.error === 'string'
                ? rec.error.trim()
                : typeof rec.message === 'string'
                  ? rec.message.trim()
                  : ''
            const err = new Error(
              errText && !errText.includes(code) ? `${code}: ${errText}` : errText || code,
            ) as Error & { code?: string }
            err.code = code
            throw err
          }
        }
        return res
      },
      async renameSession(sessionId, name, tenantId = '') {
        const res = await invokeTauri<unknown>('cmd_ssh_session_rename', {
          tenantId,
          sessionId,
          payload: { name },
        })
        return adaptDirectorySessionRow(res)
      },
      async tagSession(sessionId, tags, tenantId = '') {
        const res = await invokeTauri<unknown>('cmd_ssh_session_tag', {
          tenantId,
          sessionId,
          payload: { tags },
        })
        return adaptDirectorySessionRow(res)
      },
      async pinSession(sessionId, pinned, tenantId = '') {
        const res = await invokeTauri<unknown>('cmd_ssh_session_pin', {
          tenantId,
          sessionId,
          payload: { pinned },
        })
        return adaptDirectorySessionRow(res)
      },
      async deleteSession(sessionId, tenantId = '') {
        await invokeTauri('cmd_ssh_session_delete', { tenantId, sessionId })
        return { ok: true }
      },
      async getUsage(tenantId = '') {
        return invokeTauri<SessionDirectoryUsage>('cmd_ssh_directory_usage', { tenantId })
      },
      async getReplay(sessionId, tenantId = '') {
        // Retrieve real timed recording events via zero-disk E2EE Control Plane proxy
        // (`GET .../recording/events?client_pub_b64=...&client_nonce_b64=...`) or local daemon.
        try {
          const clientKeypair = await generateEphemeralE2eeKeypair()
          const rawResp = await invokeTauri<unknown>('cmd_ssh_recording_events', {
            tenantId,
            sessionId,
            clientPubB64: clientKeypair.pubKeyB64,
            clientNonceB64: clientKeypair.nonceB64,
          })
          let merged: unknown = rawResp
          const env = extractOneShotEnvelope(rawResp)
          if (env) {
            const rec = rawResp as Record<string, unknown>
            const reqId = env.request_id ?? ''
            const peerAuthKey = typeof rec.peer_auth_key === 'string' ? rec.peer_auth_key : null
            const decrypted = await decryptOneShotRecordingJson<Record<string, unknown>>({
              clientKeypair,
              envelope: env,
              context: `${reqId}:${sessionId}:events`,
              peerAuthKey,
            })
            merged = { ...rec, ...decrypted }
          }
          return adaptReplayBundle(merged)
        } catch {
          const [inspectRaw, manifestRaw] = await Promise.all([
            invokeTauri<unknown>('cmd_ssh_session_inspect', { tenantId, sessionId }),
            invokeTauri<unknown>('cmd_ssh_recording_manifest', { tenantId, sessionId }).catch(
              () => null,
            ),
          ])
          return adaptReplayBundle({}, inspectRaw, manifestRaw)
        }
      },
      async exportRecording(sessionId, format, tenantId = '') {
        const clientKeypair = await generateEphemeralE2eeKeypair()
        const rawResp = await invokeTauri<unknown>('cmd_ssh_recording_export', {
          tenantId,
          sessionId,
          format,
          clientPubB64: clientKeypair.pubKeyB64,
          clientNonceB64: clientKeypair.nonceB64,
        })
        let merged: unknown = rawResp
        const env = extractOneShotEnvelope(rawResp)
        if (env) {
          const rec = rawResp as Record<string, unknown>
          const reqId = env.request_id ?? ''
          const peerAuthKey = typeof rec.peer_auth_key === 'string' ? rec.peer_auth_key : null
          const decrypted = await decryptOneShotRecordingJson<Record<string, unknown>>({
            clientKeypair,
            envelope: env,
            context: `${reqId}:${sessionId}:${format}`,
            peerAuthKey,
          })
          merged = { ...rec, ...decrypted }
        }
        return adaptExportRecordingResult(merged, sessionId, format)
      },
      async searchSessions(query, tenantId = '') {
        const clientKeypair = await generateEphemeralE2eeKeypair()
        const rawResp = await invokeTauri<unknown>('cmd_ssh_sessions_search', {
          tenantId,
          payload: {
            query,
            include_recordings: true,
            client_pub_b64: clientKeypair.pubKeyB64,
            client_nonce_b64: clientKeypair.nonceB64,
          },
        })
        const rec =
          rawResp && typeof rawResp === 'object' ? (rawResp as Record<string, unknown>) : {}
        const decryptedHits: unknown[] = []
        if (Array.isArray(rec.encrypted_agent_hits)) {
          for (const item of rec.encrypted_agent_hits) {
            const env = extractOneShotEnvelope(item)
            if (!env) continue
            const itemRec = item as Record<string, unknown>
            const reqId =
              (typeof env.request_id === 'string' && env.request_id.trim()) ||
              (typeof itemRec.request_id === 'string' && itemRec.request_id.trim()) ||
              (typeof rec.request_id === 'string' && rec.request_id.trim()) ||
              ''
            const context =
              (typeof itemRec.e2ee_context === 'string' && itemRec.e2ee_context.trim()) ||
              (typeof env.e2ee_context === 'string' && env.e2ee_context.trim()) ||
              `${reqId}:search`
            const agentId =
              typeof itemRec.agent_id === 'string' && itemRec.agent_id.trim()
                ? itemRec.agent_id.trim()
                : undefined
            const deviceName =
              typeof itemRec.device_name === 'string' && itemRec.device_name.trim()
                ? itemRec.device_name.trim()
                : undefined
            const peerAuthKey =
              typeof itemRec.peer_auth_key === 'string' ? itemRec.peer_auth_key : null
            try {
              const dec = await decryptOneShotRecordingJson<{ hits?: unknown[] }>({
                clientKeypair,
                envelope: env,
                context,
                peerAuthKey,
              })
              if (Array.isArray(dec.hits)) {
                for (const hit of dec.hits) {
                  const hr =
                    hit && typeof hit === 'object' && !Array.isArray(hit)
                      ? (hit as Record<string, unknown>)
                      : {}
                  decryptedHits.push({
                    ...hr,
                    tier: 'recording',
                    ...(agentId && !hr.agent_id ? { agent_id: agentId } : {}),
                    ...(deviceName && !hr.device_name ? { device_name: deviceName } : {}),
                  })
                }
              }
            } catch {
              // Skip unverifiable agent hit envelope without dropping Tier-1 metadata hits
            }
          }
        }
        const combined =
          decryptedHits.length > 0
            ? {
                ...rec,
                hits: [...(Array.isArray(rec.hits) ? rec.hits : []), ...decryptedHits],
              }
            : rawResp
        return adaptTwoTierSearchResponse(combined, query)
      },
      async listNativeApps() {
        return invokeTauri<NativeTerminalAppOption[]>('cmd_terminal_native_apps')
      },
      async createNativeHandoff(sessionId, expectedWriterGen, meta) {
        const startUiEpoch = getAccountEpoch()
        const ctx = await syncWireAuthContext()
        if (getAccountEpoch() !== startUiEpoch) {
          throw new Error('AccountEpochMismatch during native handoff create')
        }
        const res = await invokeTauri<{ transaction?: HandoffTransactionView }>(
          'cmd_terminal_handoff_create',
          {
            input: {
              desktop_auth_epoch: ctx.desktop_auth_epoch,
              account_epoch: ctx.desktop_auth_epoch,
              daemon_account_epoch: ctx.daemon_account_epoch,
              principal_id: meta?.principalId ?? ctx.daemon_principal_id ?? null,
              agent_id: meta?.agentId ?? '',
              session_id: sessionId,
              host_incarnation: meta?.hostIncarnation ?? '',
              expected_writer_gen: expectedWriterGen,
            },
          },
        )
        if (
          getAccountEpoch() !== startUiEpoch ||
          getWireAuthEpoch() !== ctx.desktop_auth_epoch
        ) {
          throw new Error('AccountEpochMismatch: discarded stale handoff create response')
        }
        if (res?.transaction) return res.transaction
        return res as unknown as HandoffTransactionView
      },
      async launchNativeHandoff(handoffId, preferredApp = 'auto') {
        const startUiEpoch = getAccountEpoch()
        const ctx = await syncWireAuthContext()
        if (getAccountEpoch() !== startUiEpoch) {
          throw new Error('AccountEpochMismatch during native handoff launch')
        }
        const res = await invokeTauri<LaunchNativeHandoffResult>('cmd_terminal_handoff_launch', {
          input: {
            desktop_auth_epoch: ctx.desktop_auth_epoch,
            account_epoch: ctx.desktop_auth_epoch,
            handoff_id: handoffId,
            preferred_app: preferredApp,
          },
        })
        if (
          getAccountEpoch() !== startUiEpoch ||
          getWireAuthEpoch() !== ctx.desktop_auth_epoch
        ) {
          throw new Error('AccountEpochMismatch: discarded stale handoff launch response')
        }
        return res
      },
      async queryNativeHandoffStatus(handoffId, principalId) {
        const startUiEpoch = getAccountEpoch()
        const ctx = await syncWireAuthContext()
        if (getAccountEpoch() !== startUiEpoch) {
          throw new Error('AccountEpochMismatch during native handoff status query')
        }
        const res = await invokeTauri<{ transaction?: HandoffTransactionView }>(
          'cmd_terminal_handoff_status',
          {
            desktopAuthEpoch: ctx.desktop_auth_epoch,
            desktop_auth_epoch: ctx.desktop_auth_epoch,
            accountEpoch: ctx.desktop_auth_epoch,
            handoffId,
            principalId: principalId ?? ctx.daemon_principal_id ?? null,
          },
        )
        if (
          getAccountEpoch() !== startUiEpoch ||
          getWireAuthEpoch() !== ctx.desktop_auth_epoch
        ) {
          throw new Error('AccountEpochMismatch: discarded stale handoff status response')
        }
        if (res?.transaction) return res.transaction
        return res as unknown as HandoffTransactionView
      },
      async listExecJobs(tenantId = '') {
        const startUiEpoch = getAccountEpoch()
        const res = await invokeTauri<unknown>('cmd_exec_jobs_list', { tenantId, limit: 50 })
        if (getAccountEpoch() !== startUiEpoch) {
          throw new Error('AccountEpochMismatch: discarded stale exec job list')
        }
        return adaptExecJobList(res)
      },
      async getExecJobDetail(jobId, tenantId = '') {
        const startUiEpoch = getAccountEpoch()
        const res = await invokeTauri<unknown>('cmd_exec_job_get', { tenantId, jobId })
        if (getAccountEpoch() !== startUiEpoch) {
          throw new Error('AccountEpochMismatch: discarded stale exec job detail')
        }
        return adaptExecJobDetail(res)
      },
      async createExecJob(input, tenantId = '') {
        const payload = toServerCreateExecJobPayload(input)
        const res = await invokeTauri<unknown>('cmd_exec_job_create', { tenantId, payload })
        return adaptExecJobDetail(res)
      },
      async cancelExecJob(jobId, tenantId = '') {
        const res = await invokeTauri<unknown>('cmd_exec_job_cancel', {
          tenantId,
          jobId,
          payload: {},
        })
        return adaptExecJobDetail(res)
      },
      async rerunExecJob(input, tenantId = '') {
        const res = await invokeTauri<unknown>('cmd_exec_job_rerun', {
          tenantId,
          jobId: input.job_id,
          payload: {
            include_unknown: input.include_unknown,
            secret_params: input.secret_params,
          },
        })
        return adaptExecJobDetail(res)
      },
      async getExecJobOutput(jobId, tenantId = '') {
        const res = await invokeTauri<{ events?: ExecJobSseOutputEvent[] }>('cmd_exec_job_output', {
          tenantId,
          jobId,
          maxEvents: 500,
        })
        return Array.isArray(res?.events) ? res.events : []
      },
      async listSnippets(tenantId = '') {
        const res = await invokeTauri<unknown>('cmd_exec_snippets_list', { tenantId })
        return adaptSnippetList(res)
      },
      async saveSnippet(snippet, tenantId = '') {
        const payload = toServerUpsertSnippetPayload(snippet)
        if (snippet.id) {
          const res = await invokeTauri<unknown>('cmd_exec_snippet_update', {
            tenantId,
            snippetId: snippet.id,
            payload,
          })
          return adaptSnippetRow(res)
        }
        const res = await invokeTauri<unknown>('cmd_exec_snippet_create', {
          tenantId,
          payload,
        })
        return adaptSnippetRow(res)
      },
      async deleteSnippet(snippetId, tenantId = '') {
        await invokeTauri('cmd_exec_snippet_delete', { tenantId, snippetId })
        return { ok: true }
      },
      async notifyCompletion(input) {
        return invokeTauri<TerminalNotifyCompletionResult>('cmd_terminal_notify_completion', {
          input,
        })
      },
      async getWireAuthContext() {
        return syncWireAuthContext()
      },
      async openStream(input) {
        const startUiEpoch = getAccountEpoch()
        const ctx = await syncWireAuthContext()
        if (getAccountEpoch() !== startUiEpoch) {
          throw new Error('AccountEpochMismatch before terminal stream open')
        }
        const resolvedTenantId = await resolveTenantIdForTerminal(
          input.agent_id,
          input.tenant_id,
          startUiEpoch,
        )
        if (getAccountEpoch() !== startUiEpoch) {
          throw new Error('AccountEpochMismatch before terminal stream open')
        }
        const desktopEpoch = input.desktop_auth_epoch ?? ctx.desktop_auth_epoch
        const fencedInput: TerminalStreamOpenInput & { tenant_id?: string } = {
          ...input,
          account_epoch: desktopEpoch,
          desktop_auth_epoch: desktopEpoch,
          daemon_account_epoch: input.daemon_account_epoch ?? ctx.daemon_account_epoch,
          ...(resolvedTenantId ? { tenant_id: resolvedTenantId } : {}),
        }
        const res = await invokeTauri<TerminalStreamOpenResult>('cmd_terminal_stream_open', {
          input: fencedInput,
        })
        if (
          getAccountEpoch() !== startUiEpoch ||
          getWireAuthEpoch() !== desktopEpoch
        ) {
          void invokeTauri('cmd_terminal_stream_close', {
            accountEpoch: desktopEpoch,
            desktop_auth_epoch: desktopEpoch,
            streamId: res.stream_id,
          }).catch(() => {})
          throw new Error('AccountEpochMismatch: discarded stale terminal stream open')
        }
        return res
      },
      async sendStreamInput(accountEpoch, streamId, outputGeneration, dataB64) {
        if (accountEpoch !== getWireAuthEpoch()) {
          throw new Error('AccountEpochMismatch during stream input')
        }
        await invokeTauri('cmd_terminal_stream_send_input', {
          accountEpoch,
          desktop_auth_epoch: accountEpoch,
          streamId,
          outputGeneration,
          dataB64,
        })
      },
      async ackStreamBytes(accountEpoch, streamId, outputGeneration, creditBytes) {
        if (accountEpoch !== getWireAuthEpoch()) {
          throw new Error('AccountEpochMismatch during stream byte ack')
        }
        await invokeTauri('cmd_terminal_stream_ack_bytes', {
          accountEpoch,
          desktop_auth_epoch: accountEpoch,
          streamId,
          outputGeneration,
          creditBytes,
        })
      },
      async ackSnapshotBarrier(accountEpoch, streamId, outputGeneration, barrierSeq) {
        if (accountEpoch !== getWireAuthEpoch()) {
          throw new Error('AccountEpochMismatch during snapshot barrier ack')
        }
        await invokeTauri('cmd_terminal_stream_ack_barrier', {
          accountEpoch,
          desktop_auth_epoch: accountEpoch,
          streamId,
          outputGeneration,
          barrierSeq,
        })
      },
      async sendStreamControl(accountEpoch, streamId, outputGeneration, control) {
        if (accountEpoch !== getWireAuthEpoch()) {
          throw new Error('AccountEpochMismatch during stream control')
        }
        await invokeTauri('cmd_terminal_stream_control', {
          accountEpoch,
          desktop_auth_epoch: accountEpoch,
          streamId,
          outputGeneration,
          control,
        })
      },
      async closeStream(accountEpoch, streamId) {
        await invokeTauri('cmd_terminal_stream_close', {
          accountEpoch,
          desktop_auth_epoch: accountEpoch,
          streamId,
        })
      },
      async disposeStreamEpoch(reason) {
        return invokeTauri<number>('cmd_terminal_stream_dispose_epoch', {
          reason: reason ?? null,
        })
      },
      async subscribeStreamFrames(handler) {
        const tauri = getTauri()
        if (!tauri.event?.listen) return () => {}
        return tauri.event.listen<TerminalStreamFrameEvent>(
          'meshharbor:terminal-stream-frame',
          (ev) => handler(ev.payload),
        )
      },
    },

    lifecycle: {
      async allocateDocGen() {
        try {
          const gen = await invokeTauri<number>('cmd_allocate_doc_gen', {
            instanceId: getInstanceId() ?? null,
          })
          if (typeof gen === 'number' && Number.isFinite(gen) && gen > 0) {
            activeDocGen = Math.trunc(gen)
            return activeDocGen
          }
        } catch {
          /* fallback for older hosts */
        }
        try {
          const key = `mh.docGen.${getInstanceId() ?? 0}`
          const next = (Number(sessionStorage.getItem(key) || '0') || 0) + 1
          sessionStorage.setItem(key, String(next))
          activeDocGen = next
          return next
        } catch {
          activeDocGen = 1
          return 1
        }
      },
      async reportReady(docGen) {
        if (typeof docGen === 'number' && Number.isFinite(docGen) && docGen > 0) {
          activeDocGen = Math.trunc(docGen)
        }
        return invokeTauri<WindowIntentDelivery>('cmd_window_ready', {
          instanceId: getInstanceId() ?? null,
          docGen: activeDocGen,
        })
      },
      reportRoute(route) {
        void invokeTauri('cmd_report_main_route', { route }).catch(() => {})
      },
      setLease(kind, active, docGen = activeDocGen) {
        void invokeTauri('cmd_set_lifecycle_lease', {
          kind,
          active,
          instanceId: getInstanceId() ?? null,
          docGen,
        }).catch(() => {})
      },
      async subscribeEvent<T = unknown>(topic: EventHubTopic, handler: (payload: T) => void) {
        const tauri = getTauri()
        if (!tauri.event?.listen) return () => {}
        const myInstanceId = getInstanceId()
        const eventName = TOPIC_TO_TAURI_EVENT[topic]
        return tauri.event.listen<T & { hub_gen?: number; instance_id?: number }>(
          eventName,
          (ev) => {
            const payload = ev.payload
            if (payload && typeof payload === 'object') {
              const p = payload as Record<string, unknown>
              if (
                typeof p.instance_id === 'number' &&
                myInstanceId !== undefined &&
                p.instance_id !== myInstanceId
              ) {
                return
              }
              if (typeof p.hub_gen === 'number' && p.hub_gen < activeHubGen) {
                return
              }
              if (topic === 'auth-changed') {
                recordObservedAuthEpoch(p.auth_epoch)
              }
            }
            handler(payload)
          },
        )
      },
      async resyncEventHub() {
        const snap = await invokeTauri<EventHubResyncSnapshot>('cmd_event_hub_subscribe', {
          instanceId: getInstanceId() ?? null,
        })
        if (typeof snap.generation === 'number' && snap.generation > activeHubGen) {
          activeHubGen = snap.generation
        }
        return snap
      },
    },
  }
}

// ── Dynamic Runtime-Aware Singleton ────────────────────────────────────────

let cachedTauriApi: DesktopApi | null = null

function resolveBackend(): DesktopApi {
  if (isTauriRuntime()) {
    if (!cachedTauriApi) {
      cachedTauriApi = createTauriDesktopApi()
    }
    return cachedTauriApi
  }
  ensureAccountEpochListeners()
  return mockDesktopApi
}

function createDomainProxy<K extends keyof DesktopApi>(domain: K): DesktopApi[K] {
  return new Proxy({} as DesktopApi[K], {
    get(_target, prop) {
      const targetDomain = resolveBackend()[domain]
      const value = Reflect.get(targetDomain as object, prop, targetDomain)
      return typeof value === 'function' ? value.bind(targetDomain) : value
    },
  })
}

/**
 * Primary desktop IPC client. Automatically routes to Tauri v2 IPC when
 * running inside `meshharbor-desktop`, and seamlessly falls back to the
 * realistic stateful `mockDesktopApi` in browser preview & test environments.
 */
export const desktopApi: DesktopApi = {
  daemon: createDomainProxy('daemon'),
  vpn: createDomainProxy('vpn'),
  gameBoost: createDomainProxy('gameBoost'),
  safeBrowser: createDomainProxy('safeBrowser'),
  forwards: createDomainProxy('forwards'),
  quickDrop: createDomainProxy('quickDrop'),
  clipboard: createDomainProxy('clipboard'),
  gpu: createDomainProxy('gpu'),
  sharing: createDomainProxy('sharing'),
  alerts: createDomainProxy('alerts'),
  terminal: createDomainProxy('terminal'),
  lifecycle: createDomainProxy('lifecycle'),
}

export interface RemoteControlLaunchOutcome {
  surface: 'native' | 'browser'
  stale?: boolean
  sessionKey?: string
  launchGen?: number
}

/**
 * Primary Remote Control launcher: attempts the crash-isolated native viewer
 * first via `cmd_launch_native_viewer` and ONLY falls back to browser remote
 * (`cmd_open_remote`) when the native viewer binary is missing or fails to spawn.
 * Auth, permission, validation, and account-switch errors NEVER silently fall back.
 */
export async function launchRemoteControlSession(
  input: NativeViewerLaunchInput,
): Promise<RemoteControlLaunchOutcome> {
  const startEpoch = getAccountEpoch()
  try {
    const res = await desktopApi.daemon.launchNativeViewer({
      ...input,
      audioEnabled: input.audioEnabled ?? true,
    })
    if (getAccountEpoch() !== startEpoch) {
      if (res?.session_key) {
        void desktopApi.daemon
          .stopNativeViewer(res.session_key, res.launch_gen)
          .catch(() => {})
      }
      return { surface: 'native', stale: true }
    }
    if (res?.session_key) {
      rememberNativeViewerSession(res.session_key, res.launch_gen, input.agentName)
    }
    return {
      surface: 'native',
      sessionKey: res?.session_key,
      launchGen: res?.launch_gen,
    }
  } catch (err) {
    if (getAccountEpoch() !== startEpoch) {
      return { surface: 'native', stale: true }
    }
    if (!isNativeViewerUnavailableError(err)) {
      throw err
    }
    await desktopApi.daemon.openRemote(
      input.agentId,
      input.org ?? undefined,
      input.tenantId ?? undefined,
    )
    return {
      surface: 'browser',
      stale: getAccountEpoch() !== startEpoch,
    }
  }
}
