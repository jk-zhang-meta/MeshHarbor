// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import {
  api,
  EXPECTED_PRINCIPAL_HEADER,
  getClientAuthEpoch,
  setClientPrincipalResolver,
} from '@/api/client'
import { vpnApi } from '@/api/vpn'
import { appPath } from '@/utils/deployment'
import { useAuthStore } from '@/stores/auth'
import { isSuperAdminBuildEnabled } from './index'
import type {
  AlertEvent,
  AlertRule,
  BuildTarget,
  ClipboardConfig,
  ClipboardHistoryResponse,
  ClipboardPushRequest,
  DevicePowerAction,
  DeviceVpnCommandEnvelope,
  DeviceVpnCommandResponse,
  EventHubTopic,
  GameLibraryScanResponse,
  LanClientRule,
  LocalVpnConnectionRow,
  LocalVpnLogRow,
  LocalVpnSnapshot,
  NativeViewerLaunchRequest,
  OpsSnippet,
  PickedGameExecutable,
  PlatformAdapter,
  PortForwardCreateRequest,
  PortForwardItem,
  PowerCommandResponse,
  QuickDropAccountSettings,
  QuickDropConfig,
  QuickDropResolveRecipientResponse,
  QuickDropSendRequest,
  QuickDropSendResponse,
  RouterLanPolicyResponse,
  ShellCrashMigrationPreview,
  UnsubscribeFn,
  VpnAppRule,
  VpnAppRulesResponse,
  VpnGameBoostConfig,
  VpnGameProbeRequest,
  VpnGameProbeResponse,
  WolSendResponse,
} from './contracts'
import {
  DEFAULT_CLIPBOARD_EXCLUDED_APPS,
  DEFAULT_CLIPBOARD_MAX_BYTES,
  DEFAULT_GAME_BOOST_PRESETS,
} from './contracts'

const BROWSER_CLIPBOARD_CFG_KEY = 'meshharbor.universalClipboard.config'
const BROWSER_QUICKDROP_CFG_KEY = 'meshharbor.quickDrop.config'
const BROWSER_APP_RULES_KEY = 'meshharbor.vpn.appRules'
const BROWSER_GAME_BOOST_KEY = 'meshharbor.vpn.gameBoost'
const MAX_QUICKDROP_BYTES = 512 * 1024 * 1024
const MAX_INLINE_RELAY_BYTES = 4 * 1024 * 1024
const CHUNKED_RELAY_BYTES = 2 * 1024 * 1024
const MAX_STATUS_POLL_ATTEMPTS = 60
const MAX_CONSECUTIVE_POLL_ERRORS = 5
const TERMINAL_QUICKDROP_STATUSES = new Set(['completed', 'failed', 'rejected', 'cancelled'])
const CONTROL_SUCCESS_STATUSES = new Set(['accepted', 'sending', 'completed', 'rejected', 'cancelled'])

// Board C P1 #1: track browser-side account-clear epochs AND a per-account
// AbortController globally so ALL in-flight clipboard blob uploads and push
// requests abort immediately on account switch, logout, or reset — including
// mid-401-refresh retries!
let browserAccountEpoch = 0
let clipboardAccountAbortController =
  typeof AbortController !== 'undefined' ? new AbortController() : null

function rotateClipboardAbortController(reason = 'Account changed'): void {
  if (clipboardAccountAbortController) {
    try {
      clipboardAccountAbortController.abort(new DOMException(reason, 'AbortError'))
    } catch {
      clipboardAccountAbortController.abort()
    }
  }
  clipboardAccountAbortController =
    typeof AbortController !== 'undefined' ? new AbortController() : null
}

if (typeof window !== 'undefined') {
  const bumpBrowserEpoch = (ev: Event) => {
    const detailEpoch = (ev as CustomEvent<{ epoch?: unknown }> | null)?.detail?.epoch
    if (typeof detailEpoch === 'number' && Number.isFinite(detailEpoch) && detailEpoch > browserAccountEpoch) {
      browserAccountEpoch = Math.trunc(detailEpoch)
    } else {
      browserAccountEpoch += 1
    }
    rotateClipboardAbortController('Account changed')
  }
  window.addEventListener('mh:account-cleared', bumpBrowserEpoch)
  window.addEventListener('mh:session-ended', bumpBrowserEpoch)
}

function currentBrowserPrincipalId(): string | null {
  try {
    const auth = useAuthStore()
    return auth.user?.id ? String(auth.user.id) : null
  } catch {
    return null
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

function isActiveSuperAdminWorkspace(): boolean {
  if (!isSuperAdminBuildEnabled()) return false
  try {
    return useAuthStore().isSuperAdminWorkspace
  } catch {
    return false
  }
}

function normalizeQuickDropSendResponse(
  rawResp: Record<string, unknown> | null | undefined,
  fallbackTotalBytes: number,
): QuickDropSendResponse {
  const bytesTotal = Number(rawResp?.bytes_total ?? fallbackTotalBytes ?? 0)
  const transferId = typeof rawResp?.transfer_id === 'string' ? rawResp.transfer_id.trim() : ''

  // N-P1-06: explicit negative acknowledgement ALWAYS fails before status normalization!
  if (rawResp?.ok === false) {
    return {
      transfer_id: transferId,
      status: 'failed',
      bytes_total: bytesTotal,
      ok: false,
      error:
        typeof rawResp.error === 'string' && rawResp.error.trim()
          ? rawResp.error.trim()
          : 'Quick Drop request was rejected',
    }
  }

  const rawStatus = typeof rawResp?.status === 'string' ? rawResp.status.trim().toLowerCase() : ''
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
      : rawResp?.requires_receiver_consent === true
        ? 'awaiting_accept'
        : rawResp?.target_online === true
          ? 'sending'
          : 'queued'

  if (!TERMINAL_QUICKDROP_STATUSES.has(status) && !transferId) {
    return {
      transfer_id: '',
      status: 'failed',
      bytes_total: bytesTotal,
      ok: false,
      error:
        typeof rawResp?.error === 'string' && rawResp.error.trim()
          ? rawResp.error.trim()
          : 'Malformed Quick Drop response: missing transfer_id',
    }
  }

  return {
    transfer_id: transferId,
    status,
    bytes_total: bytesTotal,
    bytes_sent: typeof rawResp?.bytes_sent === 'number' ? rawResp.bytes_sent : undefined,
    ok: typeof rawResp?.ok === 'boolean' ? rawResp.ok : status !== 'failed' && status !== 'rejected',
    requires_receiver_consent:
      typeof rawResp?.requires_receiver_consent === 'boolean'
        ? rawResp.requires_receiver_consent
        : undefined,
    cross_account:
      typeof rawResp?.cross_account === 'boolean' ? rawResp.cross_account : undefined,
    superadmin_auto_accept:
      typeof rawResp?.superadmin_auto_accept === 'boolean'
        ? rawResp.superadmin_auto_accept
        : undefined,
    target_online:
      typeof rawResp?.target_online === 'boolean' ? rawResp.target_online : undefined,
    error: typeof rawResp?.error === 'string' ? rawResp.error : null,
  }
}

async function probeServerControlPlaneReachability(): Promise<boolean> {
  if (typeof navigator !== 'undefined' && navigator.onLine === false) {
    return false
  }
  if (typeof fetch !== 'function') {
    return false
  }
  try {
    const controller = typeof AbortController !== 'undefined' ? new AbortController() : null
    const timer = controller ? setTimeout(() => controller.abort(), 3500) : null
    try {
      const resp = await fetch(appPath('/health'), {
        method: 'GET',
        cache: 'no-store',
        credentials: 'same-origin',
        ...(controller ? { signal: controller.signal } : {}),
      })
      return resp.ok
    } finally {
      if (timer) clearTimeout(timer)
    }
  } catch {
    return false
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

function decodeBase64Bytes(b64: string): Uint8Array {
  const binary = atob(b64.trim())
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i)
  }
  return bytes
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
])

/**
 * Pure incremental FIPS 180-4 SHA-256 hasher so browser > 4 MiB Quick Drop files can
 * compute their full 64-hex digest across bounded 2 MiB `file.slice(...)` chunks without
 * ever materializing the whole file in RAM (`R3-P1-01`).
 */
export class StreamingSha256 {
  private readonly h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ])
  private readonly w = new Uint32Array(64)
  private readonly buf = new Uint8Array(64)
  private bufLen = 0
  private totalBytes = 0

  update(chunk: Uint8Array): void {
    let offset = 0
    this.totalBytes += chunk.length
    if (this.bufLen > 0) {
      const need = 64 - this.bufLen
      if (chunk.length < need) {
        this.buf.set(chunk, this.bufLen)
        this.bufLen += chunk.length
        return
      }
      this.buf.set(chunk.subarray(0, need), this.bufLen)
      this.compress(this.buf, 0)
      offset = need
      this.bufLen = 0
    }
    while (offset + 64 <= chunk.length) {
      this.compress(chunk, offset)
      offset += 64
    }
    if (offset < chunk.length) {
      this.buf.set(chunk.subarray(offset), 0)
      this.bufLen = chunk.length - offset
    }
  }

  private compress(data: Uint8Array, offset: number): void {
    const w = this.w
    for (let i = 0; i < 16; i++) {
      const p = offset + i * 4
      w[i] = ((data[p] << 24) | (data[p + 1] << 16) | (data[p + 2] << 8) | data[p + 3]) >>> 0
    }
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3)
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10)
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0
    }
    let a = this.h[0], b = this.h[1], c = this.h[2], d = this.h[3]
    let e = this.h[4], f = this.h[5], g = this.h[6], h = this.h[7]
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))
      const ch = (e & f) ^ (~e & g)
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))
      const maj = (a & b) ^ (a & c) ^ (b & c)
      const temp2 = (S0 + maj) >>> 0
      h = g; g = f; f = e; e = (d + temp1) >>> 0
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0
    }
    this.h[0] = (this.h[0] + a) >>> 0
    this.h[1] = (this.h[1] + b) >>> 0
    this.h[2] = (this.h[2] + c) >>> 0
    this.h[3] = (this.h[3] + d) >>> 0
    this.h[4] = (this.h[4] + e) >>> 0
    this.h[5] = (this.h[5] + f) >>> 0
    this.h[6] = (this.h[6] + g) >>> 0
    this.h[7] = (this.h[7] + h) >>> 0
  }

  digestHex(): string {
    const bitHi = Math.floor(this.totalBytes / 0x20000000) >>> 0
    const bitLo = (this.totalBytes << 3) >>> 0
    this.buf[this.bufLen++] = 0x80
    if (this.bufLen > 56) {
      this.buf.fill(0, this.bufLen, 64)
      this.compress(this.buf, 0)
      this.bufLen = 0
    }
    this.buf.fill(0, this.bufLen, 56)
    this.buf[56] = (bitHi >>> 24) & 0xff
    this.buf[57] = (bitHi >>> 16) & 0xff
    this.buf[58] = (bitHi >>> 8) & 0xff
    this.buf[59] = bitHi & 0xff
    this.buf[60] = (bitLo >>> 24) & 0xff
    this.buf[61] = (bitLo >>> 16) & 0xff
    this.buf[62] = (bitLo >>> 8) & 0xff
    this.buf[63] = bitLo & 0xff
    this.compress(this.buf, 0)
    let hex = ''
    for (let i = 0; i < 8; i++) {
      hex += this.h[i].toString(16).padStart(8, '0')
    }
    return hex
  }
}

async function computeSha256Hex(bytes: Uint8Array): Promise<string> {
  if (typeof crypto !== 'undefined' && crypto.subtle?.digest) {
    const digest = await crypto.subtle.digest('SHA-256', bytes.slice().buffer)
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
  }
  const hasher = new StreamingSha256()
  hasher.update(bytes)
  return hasher.digestHex()
}

async function computeStreamingFileSha256(
  file: File,
  totalBytes: number,
  shouldContinue?: () => boolean,
): Promise<string> {
  const hasher = new StreamingSha256()
  for (let offset = 0; offset < totalBytes; offset += CHUNKED_RELAY_BYTES) {
    if (shouldContinue && !shouldContinue()) {
      throw new Error('Account session changed')
    }
    const end = Math.min(offset + CHUNKED_RELAY_BYTES, totalBytes)
    const sliceBytes = new Uint8Array(await file.slice(offset, end).arrayBuffer())
    if (shouldContinue && !shouldContinue()) {
      throw new Error('Account session changed')
    }
    if (sliceBytes.byteLength > 0) {
      hasher.update(sliceBytes)
    }
  }
  return hasher.digestHex()
}

function safeJsonRead<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key)
    if (!raw) return fallback
    return JSON.parse(raw) as T
  } catch {
    return fallback
  }
}

function safeJsonWrite(key: string, value: unknown): void {
  try {
    localStorage.setItem(key, JSON.stringify(value))
  } catch {
    /* ignore quota/private storage errors */
  }
}

function strictJsonWrite(key: string, value: unknown): void {
  localStorage.setItem(key, JSON.stringify(value))
}

function emptyVpnSnapshot(): LocalVpnSnapshot {
  return {
    running: false,
    gateway_mode: 'off',
    route_mode: 'rule',
    system_proxy: false,
    tun_enabled: false,
    core_engine: 'mihomo',
    core_version: '',
    core_installed: false,
    up_bps: 0,
    down_bps: 0,
    upload_total: 0,
    download_total: 0,
    exit_ip: null,
    exit_region: null,
    revision: 0,
    revision_epoch: 0,
    device_vpn_revision: null,
    groups: [],
    nodes: {},
    subscriptions: [],
    active_subscription_id: 'auto',
  }
}

function normalizeGameBoostExitFields(
  raw: VpnGameBoostConfig,
): { hasExplicitExit: boolean; exit_node_id: string | null; target_proxy: string | null } {
  const record = raw as unknown as Record<string, unknown>
  const hasExplicitExit =
    Object.prototype.hasOwnProperty.call(record, 'exit_node_id') &&
    record.exit_node_id !== undefined
  // P1-10: Explicit `exit_node_id: null` or `""` clears BOTH `exit_node_id` and stale `target_proxy`.
  if (
    hasExplicitExit &&
    (record.exit_node_id === null || String(record.exit_node_id).trim() === '')
  ) {
    return { hasExplicitExit: true, exit_node_id: null, target_proxy: null }
  }
  const exit_node_id =
    typeof raw.exit_node_id === 'string' && raw.exit_node_id.trim()
      ? raw.exit_node_id.trim()
      : null
  const target_proxy =
    typeof raw.target_proxy === 'string' && raw.target_proxy.trim()
      ? raw.target_proxy.trim()
      : null
  return { hasExplicitExit, exit_node_id, target_proxy }
}

type BrowserAccountResetHandler = (epoch: number | null) => void
const browserAccountResetHandlers = new Set<WeakRef<BrowserAccountResetHandler>>()
let browserResetListenersInstalled = false

function registerBrowserAccountReset(handler: BrowserAccountResetHandler): void {
  if (typeof window === 'undefined') return
  if (!browserResetListenersInstalled) {
    browserResetListenersInstalled = true
    const dispatchReset = (ev: Event) => {
      const detail = (ev as CustomEvent<{ epoch?: unknown }> | null)?.detail
      const nextEpoch =
        typeof detail?.epoch === 'number' && Number.isFinite(detail.epoch) ? detail.epoch : null
      for (const ref of browserAccountResetHandlers) {
        const fn = ref.deref()
        if (!fn) {
          browserAccountResetHandlers.delete(ref)
          continue
        }
        try {
          fn(nextEpoch)
        } catch {
          /* isolate reset handler errors */
        }
      }
    }
    window.addEventListener('mh:account-cleared', dispatchReset)
    window.addEventListener('mh:session-ended', dispatchReset)
  }
  if (typeof WeakRef === 'function') {
    browserAccountResetHandlers.add(new WeakRef(handler))
  }
}

export function createBrowserAdapter(buildTarget: BuildTarget = 'personal-web'): PlatformAdapter {
  setClientPrincipalResolver(currentBrowserPrincipalId)
  const listeners = new Map<EventHubTopic, Set<(payload: unknown) => void>>()
  const activeStatusPollers = new Map<string, ReturnType<typeof setTimeout>>()
  const transferMeta = new Map<string, { target_device_id: string; kind: 'text' | 'file' }>()
  const pendingChunkedUploads = new Map<
    string,
    {
      file: File
      target_device_id: string
      total_bytes: number
      total_chunks: number
      streaming: boolean
      accountGen: number
      accountEpoch: number | null
    }
  >()
  const cancelledTransfers = new Set<string>()
  let accountGeneration = 0
  let currentAccountEpoch: number | null = null

  function emitTopic(topic: EventHubTopic, payload: unknown): void {
    const bucket = listeners.get(topic)
    if (!bucket) return
    for (const fn of bucket) {
      try {
        fn(payload)
      } catch {
        /* isolate subscriber errors */
      }
    }
  }

  function stopStatusPoller(transferId: string): void {
    const timer = activeStatusPollers.get(transferId)
    if (timer) {
      clearTimeout(timer)
      activeStatusPollers.delete(transferId)
    }
  }

  const onAccountReset: BrowserAccountResetHandler = (nextEpoch) => {
    accountGeneration += 1
    if (nextEpoch !== null) {
      currentAccountEpoch = nextEpoch
    }
    for (const timer of activeStatusPollers.values()) {
      clearTimeout(timer)
    }
    activeStatusPollers.clear()
    pendingChunkedUploads.clear()
    transferMeta.clear()
    cancelledTransfers.clear()
    // Wipe browser-persisted Game Accelerator state across account clear / session end (`P1-14`).
    try {
      localStorage.removeItem(BROWSER_GAME_BOOST_KEY)
    } catch {
      /* ignore private/restricted storage errors */
    }
  }
  registerBrowserAccountReset(onAccountReset)

  function isAccountGenerationActive(reqGen: number): boolean {
    void onAccountReset
    return reqGen === accountGeneration
  }

  function assertAccountGenerationActive(reqGen: number): void {
    if (!isAccountGenerationActive(reqGen)) {
      throw new Error('Account session changed')
    }
  }

  function emitQuickDropProgress(
    startGen: number,
    startEpoch: number | null,
    payload: Record<string, unknown>,
  ): void {
    // R4-P1-07: Never emit progress events for a transfer started before an account reset!
    if (startGen !== accountGeneration) return
    emitTopic('quickdrop-progress', {
      ...payload,
      ...(startEpoch !== null ? { account_epoch: startEpoch } : {}),
    })
  }

  function emitTerminalFailure(
    transferId: string,
    errorMessage: string,
    startGen: number,
    startEpoch: number | null,
  ): void {
    stopStatusPoller(transferId)
    pendingChunkedUploads.delete(transferId)
    emitQuickDropProgress(startGen, startEpoch, {
      transfer_id: transferId,
      status: 'failed',
      error: errorMessage,
    })
  }

  async function streamFileChunks(
    transferId: string,
    file: File,
    targetDeviceId: string,
    totalBytes: number,
    totalChunks: number,
    startGen: number,
    startEpoch: number | null,
  ): Promise<QuickDropSendResponse> {
    let lastNorm: QuickDropSendResponse = {
      transfer_id: transferId,
      status: 'sending',
      bytes_total: totalBytes,
      bytes_sent: 0,
      ok: true,
    }
    try {
      for (let chunkIndex = 0; chunkIndex < totalChunks; chunkIndex++) {
        if (startGen !== accountGeneration) {
          pendingChunkedUploads.delete(transferId)
          return {
            transfer_id: transferId,
            status: 'cancelled',
            bytes_total: totalBytes,
            bytes_sent: lastNorm.bytes_sent,
            ok: false,
            error: 'Account session changed',
          }
        }
        if (cancelledTransfers.has(transferId)) {
          pendingChunkedUploads.delete(transferId)
          return {
            transfer_id: transferId,
            status: 'cancelled',
            bytes_total: totalBytes,
            bytes_sent: lastNorm.bytes_sent,
            ok: false,
            error: 'Transfer cancelled',
          }
        }
        const offset = chunkIndex * CHUNKED_RELAY_BYTES
        const end = Math.min(offset + CHUNKED_RELAY_BYTES, totalBytes)
        const chunkBytes = new Uint8Array(await file.slice(offset, end).arrayBuffer())
        if (startGen !== accountGeneration) {
          pendingChunkedUploads.delete(transferId)
          return {
            transfer_id: transferId,
            status: 'cancelled',
            bytes_total: totalBytes,
            bytes_sent: lastNorm.bytes_sent,
            ok: false,
            error: 'Account session changed',
          }
        }
        const chunkSha256 = await computeSha256Hex(chunkBytes)
        // R5-P1-01: Re-validate accountGeneration immediately before chunk HTTP POST!
        if (!isAccountGenerationActive(startGen)) {
          pendingChunkedUploads.delete(transferId)
          return {
            transfer_id: transferId,
            status: 'cancelled',
            bytes_total: totalBytes,
            bytes_sent: lastNorm.bytes_sent,
            ok: false,
            error: 'Account session changed',
          }
        }
        if (cancelledTransfers.has(transferId)) {
          pendingChunkedUploads.delete(transferId)
          return {
            transfer_id: transferId,
            status: 'cancelled',
            bytes_total: totalBytes,
            bytes_sent: lastNorm.bytes_sent,
            ok: false,
            error: 'Transfer cancelled',
          }
        }
        const chunkRaw = await api.post<Record<string, unknown>>('/account/quick-drop/relay', {
          action: 'chunk',
          transfer_id: transferId,
          target_device_id: targetDeviceId,
          kind: 'file',
          chunk_index: chunkIndex,
          total_chunks: totalChunks,
          offset,
          chunk_bytes: chunkBytes.byteLength,
          bytes_total: totalBytes,
          chunk_sha256: chunkSha256,
          chunk_b64: encodeBytesBase64(chunkBytes),
        })
        if (startGen !== accountGeneration) {
          pendingChunkedUploads.delete(transferId)
          return {
            transfer_id: transferId,
            status: 'cancelled',
            bytes_total: totalBytes,
            bytes_sent: lastNorm.bytes_sent,
            ok: false,
            error: 'Account session changed',
          }
        }
        lastNorm = normalizeQuickDropSendResponse(chunkRaw, totalBytes)
        emitQuickDropProgress(startGen, startEpoch, {
          transfer_id: transferId,
          status: lastNorm.status,
          bytes_sent: lastNorm.bytes_sent ?? offset + chunkBytes.byteLength,
          bytes_total: lastNorm.bytes_total || totalBytes,
          error: lastNorm.error ?? null,
        })
        if (lastNorm.ok === false || TERMINAL_QUICKDROP_STATUSES.has(lastNorm.status)) {
          pendingChunkedUploads.delete(transferId)
          return lastNorm
        }
      }
      pendingChunkedUploads.delete(transferId)
      return lastNorm
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      emitTerminalFailure(transferId, msg, startGen, startEpoch)
      return {
        transfer_id: transferId,
        status: 'failed',
        bytes_total: totalBytes,
        bytes_sent: lastNorm.bytes_sent,
        ok: false,
        error: msg,
      }
    }
  }

  function scheduleStatusPoll(
    transferId: string,
    startGen: number,
    startEpoch: number | null,
    attempt = 0,
    consecutiveErrors = 0,
  ): void {
    const id = transferId.trim()
    if (!id || startGen !== accountGeneration) return
    if (attempt >= MAX_STATUS_POLL_ATTEMPTS) {
      // R3-P1-02: ALWAYS publish a terminal failure event on poll timeout so
      // waiters and eviction leases can NEVER hang indefinitely!
      emitTerminalFailure(id, 'Quick Drop transfer confirmation timed out', startGen, startEpoch)
      return
    }
    stopStatusPoller(id)
    const delayMs = attempt < 5 ? 1000 : 2500
    const timer = setTimeout(async () => {
      activeStatusPollers.delete(id)
      if (startGen !== accountGeneration || cancelledTransfers.has(id)) {
        pendingChunkedUploads.delete(id)
        return
      }
      try {
        const res = await api.get<Record<string, unknown>>(
          `/account/quick-drop/relay/${encodeURIComponent(id)}`,
        )
        // R4-P1-07: Re-check account generation AFTER awaiting status before emitting!
        if (startGen !== accountGeneration || cancelledTransfers.has(id)) {
          pendingChunkedUploads.delete(id)
          return
        }
        const rawStatus = typeof res?.status === 'string' ? res.status.trim().toLowerCase() : ''
        const status = rawStatus === 'canceled' ? 'cancelled' : rawStatus
        if (!status) {
          scheduleStatusPoll(id, startGen, startEpoch, attempt + 1, 0)
          return
        }
        const errText = typeof res?.error === 'string' ? res.error : null
        emitQuickDropProgress(startGen, startEpoch, {
          transfer_id: id,
          status,
          bytes_sent: typeof res?.bytes_sent === 'number' ? res.bytes_sent : undefined,
          bytes_total: typeof res?.bytes_total === 'number' ? res.bytes_total : undefined,
          error: errText,
        })
        if (TERMINAL_QUICKDROP_STATUSES.has(status)) {
          pendingChunkedUploads.delete(id)
          return
        }
        // If a chunked upload was waiting for receiver acceptance and transitioned to `sending`,
        // begin sequential 2 MiB chunk streaming now!
        const pending = pendingChunkedUploads.get(id)
        if (pending && status === 'sending' && !pending.streaming) {
          pending.streaming = true
          const chunkOutcome = await streamFileChunks(
            id,
            pending.file,
            pending.target_device_id,
            pending.total_bytes,
            pending.total_chunks,
            pending.accountGen,
            pending.accountEpoch,
          )
          if (
            startGen === accountGeneration &&
            !TERMINAL_QUICKDROP_STATUSES.has(chunkOutcome.status)
          ) {
            scheduleStatusPoll(id, startGen, startEpoch, attempt + 1, 0)
          }
          return
        }
        scheduleStatusPoll(id, startGen, startEpoch, attempt + 1, 0)
      } catch (err) {
        if (startGen !== accountGeneration || cancelledTransfers.has(id)) {
          pendingChunkedUploads.delete(id)
          return
        }
        const statusCode = (err as { status?: number } | null)?.status
        // R3-P1-02: Unrecoverable HTTP 401/403/404/405 or exhausted transient errors MUST
        // publish a terminal `failed` event and release the Quick Drop lease!
        if (
          statusCode === 401 ||
          statusCode === 403 ||
          statusCode === 404 ||
          statusCode === 405
        ) {
          const msg =
            err instanceof Error && err.message
              ? err.message
              : `Quick Drop status unavailable (HTTP ${statusCode})`
          emitTerminalFailure(id, msg, startGen, startEpoch)
          return
        }
        const nextErrs = consecutiveErrors + 1
        if (nextErrs >= MAX_CONSECUTIVE_POLL_ERRORS) {
          const msg =
            err instanceof Error && err.message
              ? err.message
              : 'Quick Drop status polling failed'
          emitTerminalFailure(id, msg, startGen, startEpoch)
          return
        }
        scheduleStatusPoll(id, startGen, startEpoch, attempt + 1, nextErrs)
      }
    }, delayMs)
    activeStatusPollers.set(id, timer)
  }

  return {
    runtime: 'browser',
    buildTarget,

    localDaemon: {
      async getStatus() {
        // N-P2-07: derive Browser control-plane connectivity from actual server reachability,
        // never from `navigator.onLine` alone.
        const reachable = await probeServerControlPlaneReachability()
        return {
          running: false,
          enrolled: false,
          personal_enrolled: false,
          is_guest: false,
          connected: reachable,
          control_connected: reachable,
          control_plane_state: reachable ? 'connected' : 'offline',
          harbor_fabric_state: 'inactive',
        }
      },
      async getAccountState() {
        return { mode: 'browser' }
      },
      async signOut() {
        await api.post('/auth/logout', {})
      },
    },

    localVpn: {
      async getSnapshot() {
        return emptyVpnSnapshot()
      },
      async apply() {
        return emptyVpnSnapshot()
      },
      async setMode() {
        /* local daemon only */
      },
      async selectMember() {
        /* local daemon only */
      },
      async probeGroup() {
        return {}
      },
      async getConnections(): Promise<LocalVpnConnectionRow[]> {
        return []
      },
      async closeConnections() {
        /* local daemon only */
      },
      async getLogs(): Promise<LocalVpnLogRow[]> {
        return []
      },
      async clearLogs() {
        /* local daemon only */
      },
      async listSubscriptions() {
        return { active_subscription_id: 'auto', items: [] }
      },
      async syncSubscription() {
        /* local daemon only */
      },
      async selectSubscription() {
        /* local daemon only */
      },
      async upsertSubscription() {
        /* local daemon only */
      },
      async removeSubscription() {
        /* local daemon only */
      },
      async getProfileDoc() {
        return { raw_yaml: '', override_yaml: '' }
      },
      async saveProfileDoc() {
        /* local daemon only */
      },
      async maintenance() {
        return 'ok'
      },
      async getAppRules(): Promise<VpnAppRulesResponse> {
        return { rules: safeJsonRead<VpnAppRule[]>(BROWSER_APP_RULES_KEY, []) }
      },
      async saveAppRules(rules: VpnAppRule[]): Promise<VpnAppRulesResponse> {
        safeJsonWrite(BROWSER_APP_RULES_KEY, rules)
        return { rules }
      },
      async getGameBoost(): Promise<VpnGameBoostConfig> {
        const stored = safeJsonRead<VpnGameBoostConfig>(BROWSER_GAME_BOOST_KEY, {
          enabled: false,
          standalone_without_vpn: true,
          active_preset_id: 'cs2',
          region: 'auto',
          target_proxy: null,
          entry_mode: 'auto',
          primary_entry_id: null,
          backup_entry_id: null,
          dual_path_enabled: true,
          exit_region: 'auto',
          exit_node_id: null,
          pin_during_match: true,
          fec_policy: 'adaptive',
          rs_k: 4,
          rs_r: 2,
          xor_k: 4,
          stagger_ms: 4,
          udp_passthrough: true,
          bypass_fake_ip: true,
          fec_mode: { mode: 'off' },
          custom_processes: [],
          custom_cidrs: [],
          presets: [...DEFAULT_GAME_BOOST_PRESETS],
          engine_mode: 'unavailable',
          available_entries: [],
          available_exits: [],
          telemetry: null,
        })
        const fm = stored.fec_mode
        const hasLiveTelemetry = stored.telemetry != null
        const exitFields = normalizeGameBoostExitFields(stored)
        const normalized: VpnGameBoostConfig = {
          ...stored,
          exit_node_id: exitFields.exit_node_id,
          target_proxy: exitFields.target_proxy,
          rs_k:
            stored.rs_k ?? (fm?.mode === 'rs_parity' && typeof fm.k === 'number' ? fm.k : undefined) ?? 4,
          rs_r:
            stored.rs_r ?? (fm?.mode === 'rs_parity' && typeof fm.r === 'number' ? fm.r : undefined) ?? 2,
          xor_k:
            stored.xor_k ??
            (fm?.mode === 'xor_parity' && typeof fm.group_size === 'number'
              ? fm.group_size
              : undefined) ??
            4,
          stagger_ms:
            stored.stagger_ms ??
            (fm?.mode === 'staggered_burst' && typeof fm.stagger_ms === 'number'
              ? fm.stagger_ms
              : undefined) ??
            4,
          // P1-11: Browser local fallback without live daemon telemetry MUST report 'unavailable', never 'stopped'.
          engine_mode: hasLiveTelemetry
            ? (stored.telemetry?.engine_mode ?? stored.engine_mode ?? 'unavailable')
            : 'unavailable',
          telemetry: stored.telemetry ?? null,
        }
        if (!exitFields.hasExplicitExit && exitFields.target_proxy !== null) {
          delete normalized.exit_node_id
        }
        return normalized
      },
      async saveGameBoost(config: VpnGameBoostConfig): Promise<VpnGameBoostConfig> {
        const entryGen = accountGeneration
        const fm = config.fec_mode
        const hasLiveTelemetry = config.telemetry != null
        const exitFields = normalizeGameBoostExitFields(config)
        const normalized: VpnGameBoostConfig = {
          ...config,
          standalone_without_vpn: config.standalone_without_vpn ?? true,
          entry_mode: config.entry_mode ?? 'auto',
          dual_path_enabled: config.dual_path_enabled ?? true,
          exit_region: config.exit_region ?? config.region ?? 'auto',
          region: config.exit_region ?? config.region ?? 'auto',
          exit_node_id: exitFields.exit_node_id,
          target_proxy: exitFields.target_proxy,
          pin_during_match: config.pin_during_match ?? true,
          fec_policy: config.fec_policy ?? 'adaptive',
          rs_k:
            config.rs_k ?? (fm?.mode === 'rs_parity' && typeof fm.k === 'number' ? fm.k : undefined) ?? 4,
          rs_r:
            config.rs_r ?? (fm?.mode === 'rs_parity' && typeof fm.r === 'number' ? fm.r : undefined) ?? 2,
          xor_k:
            config.xor_k ??
            (fm?.mode === 'xor_parity' && typeof fm.group_size === 'number'
              ? fm.group_size
              : undefined) ??
            4,
          stagger_ms:
            config.stagger_ms ??
            (fm?.mode === 'staggered_burst' && typeof fm.stagger_ms === 'number'
              ? fm.stagger_ms
              : undefined) ??
            4,
          engine_mode: hasLiveTelemetry
            ? (config.telemetry?.engine_mode ?? config.engine_mode ?? 'unavailable')
            : 'unavailable',
          telemetry: config.telemetry ?? null,
        }
        if (!exitFields.hasExplicitExit && exitFields.target_proxy !== null) {
          delete normalized.exit_node_id
        }
        assertAccountGenerationActive(entryGen)
        safeJsonWrite(BROWSER_GAME_BOOST_KEY, normalized)
        return normalized
      },
      async probeGameBoost(req?: VpnGameProbeRequest): Promise<VpnGameProbeResponse> {
        const entryGen = accountGeneration
        const res = await api.post<VpnGameProbeResponse>('/local/vpn/game-boost/probe', req ?? {})
        assertAccountGenerationActive(entryGen)
        return res
      },
      async scanLocalGames(): Promise<GameLibraryScanResponse> {
        return { supported: false, os: 'linux', games: [] }
      },
      async pickGameExecutable(): Promise<PickedGameExecutable> {
        return { cancelled: true, process_name: null, display_name: null }
      },
      async getRouterLanPolicy(): Promise<RouterLanPolicyResponse> {
        return api.get<RouterLanPolicyResponse>('/local/router/lan-policy')
      },
      async saveRouterLanPolicy(rules: LanClientRule[]): Promise<RouterLanPolicyResponse> {
        return api.put<RouterLanPolicyResponse>('/local/router/lan-policy', { rules })
      },
      async previewShellCrash(req?: {
        others_yaml?: string
        rules_yaml?: string
      }): Promise<ShellCrashMigrationPreview> {
        return api.post<ShellCrashMigrationPreview>('/local/router/shellcrash-preview', req ?? {})
      },
      async getRemoteSnapshot(tenantId: string, agentId: string): Promise<LocalVpnSnapshot> {
        const gw = await vpnApi.getGateway(tenantId, agentId)
        const groups = Object.entries(gw.group_selections || {}).map(([name, now]) => ({
          name,
          type: 'Selector',
          now: String(now),
          all: [String(now)],
          editable: true,
        }))
        const snap = emptyVpnSnapshot()
        snap.running = Boolean(gw.enabled && gw.gateway_mode !== 'off')
        snap.gateway_mode = gw.gateway_mode
        snap.route_mode = gw.route_mode === 'global' || gw.route_mode === 'direct' ? gw.route_mode : 'rule'
        const rawGw = gw as unknown as { system_proxy_enabled?: boolean; system_proxy?: boolean }
        snap.system_proxy =
          typeof rawGw.system_proxy_enabled === 'boolean'
            ? snap.running && rawGw.system_proxy_enabled
            : typeof rawGw.system_proxy === 'boolean'
              ? snap.running && rawGw.system_proxy
              : false
        snap.tun_enabled = snap.running && gw.gateway_mode === 'tun'
        snap.core_engine = gw.core_engine || 'mihomo'
        snap.core_version = gw.core_version || ''
        snap.core_installed = Boolean(gw.core_installed)
        snap.up_bps = gw.tx_bps ?? 0
        snap.down_bps = gw.rx_bps ?? 0
        snap.upload_total = gw.bytes_tx ?? 0
        snap.download_total = gw.bytes_rx ?? 0
        // R3-P1-09: NEVER copy Mihomo gateway `applied_rev` into `DeviceVPNService`
        // command revision! Read explicit `device_vpn_revision` / `command_revision`
        // and `revision_epoch` (defaulting to 0 when unadvertised).
        const explicitDeviceRev = gw.device_vpn_revision ?? gw.command_revision
        const hasDeviceRev =
          typeof explicitDeviceRev === 'number' && Number.isFinite(explicitDeviceRev) && explicitDeviceRev >= 0
        snap.device_vpn_revision = hasDeviceRev ? explicitDeviceRev : null
        snap.revision = hasDeviceRev ? explicitDeviceRev : 0
        snap.revision_epoch =
          typeof gw.revision_epoch === 'number' && Number.isFinite(gw.revision_epoch) && gw.revision_epoch >= 0
            ? gw.revision_epoch
            : 0
        const rawGwExtra = gw as unknown as {
          app_rules?: VpnAppRule[]
          game_boost?: VpnGameBoostConfig | null
        }
        snap.groups = groups
        if (Array.isArray(rawGwExtra.app_rules)) {
          snap.app_rules = rawGwExtra.app_rules
        }
        if (rawGwExtra.game_boost && typeof rawGwExtra.game_boost === 'object') {
          snap.game_boost = rawGwExtra.game_boost
        }
        return snap
      },
      async sendRemoteCommand(
        tenantId: string,
        agentId: string,
        envelope: DeviceVpnCommandEnvelope,
      ): Promise<DeviceVpnCommandResponse> {
        // Super-Admin Sovereignty §1/§8: route Super-Admin VPN commands through the
        // cross-pod platform endpoint; personal/tenant callers use the tenant-scoped route.
        if (isActiveSuperAdminWorkspace()) {
          return api.post<DeviceVpnCommandResponse>(
            `/platform/agents/${encodeURIComponent(agentId)}/vpn/command`,
            envelope,
          )
        }
        return api.post<DeviceVpnCommandResponse>(
          `/tenant/${encodeURIComponent(tenantId)}/vpn/gateway/${encodeURIComponent(agentId)}/command`,
          envelope,
        )
      },
    },

    transfers: {
      async getQuickDropConfig(): Promise<QuickDropConfig> {
        return safeJsonRead<QuickDropConfig>(BROWSER_QUICKDROP_CFG_KEY, {
          download_dir: '~/Downloads/MeshHarbor-Drops/',
          auto_accept_own_devices: true,
          accept_cross_account_from: 'anyone_with_confirm',
          max_file_bytes: 536_870_912,
          pending_requests: [],
        })
      },
      async saveQuickDropConfig(patch): Promise<QuickDropConfig> {
        const cur = await this.getQuickDropConfig()
        const next: QuickDropConfig = { ...cur, ...patch }
        safeJsonWrite(BROWSER_QUICKDROP_CFG_KEY, next)
        return next
      },
      async resolveQuickDropRecipient(
        recipientAccount: string,
      ): Promise<QuickDropResolveRecipientResponse> {
        const reqGen = accountGeneration
        const clean = recipientAccount.trim()
        if (!clean) {
          throw new Error('Recipient account cannot be empty')
        }
        const res = await api.post<QuickDropResolveRecipientResponse>(
          '/account/quick-drop/resolve-recipient',
          { recipient_account: clean },
        )
        assertAccountGenerationActive(reqGen)
        return {
          recipient_user_id: String(res?.recipient_user_id ?? ''),
          recipient_label: String(res?.recipient_label ?? clean),
          devices: Array.isArray(res?.devices) ? res.devices : [],
        }
      },
      async getQuickDropAccountSettings(): Promise<QuickDropAccountSettings> {
        const res = await api.get<QuickDropAccountSettings>('/account/quick-drop/settings')
        const raw = res?.accept_cross_account_from
        const normalized =
          raw === 'none' || raw === 'shared_contacts' || raw === 'anyone_with_confirm'
            ? raw
            : 'anyone_with_confirm'
        return { accept_cross_account_from: normalized }
      },
      async saveQuickDropAccountSettings(
        settings: QuickDropAccountSettings,
      ): Promise<QuickDropAccountSettings> {
        const reqGen = accountGeneration
        const res = await api.put<QuickDropAccountSettings>('/account/quick-drop/settings', {
          accept_cross_account_from: settings.accept_cross_account_from,
        })
        assertAccountGenerationActive(reqGen)
        return {
          accept_cross_account_from:
            res?.accept_cross_account_from ?? settings.accept_cross_account_from,
        }
      },
      async sendQuickDrop(req: QuickDropSendRequest): Promise<QuickDropSendResponse> {
        const reqGen = accountGeneration
        const startEpoch = currentAccountEpoch
        let rawResp: Record<string, unknown>
        let totalBytes = req.bytes_total ?? 0

        if (req.kind === 'text') {
          const text = req.text ?? ''
          if (!text.length) {
            throw new Error('Quick Drop text payload cannot be empty')
          }
          const bytes = new TextEncoder().encode(text)
          totalBytes = bytes.byteLength
          const sha256 = await computeSha256Hex(bytes)
          // R5-P1-01: Re-validate accountGeneration after async hashing and right before POST!
          assertAccountGenerationActive(reqGen)
          rawResp = await api.post<Record<string, unknown>>('/account/quick-drop/relay', {
            action: 'offer',
            target_device_id: req.target_device_id,
            kind: 'text',
            text_preview: text.slice(0, 160),
            bytes_total: totalBytes,
            sha256,
            inline_content_b64: encodeBytesBase64(bytes),
          })
        } else {
          const file = req.file
          if (file) {
            if (file.size > MAX_QUICKDROP_BYTES) {
              throw new Error('Quick Drop file exceeds 512 MiB limit')
            }
            const fileName = req.file_name || file.name
            totalBytes = file.size

            // R3-P1-01: For files > 4 MiB, stream sequential 2 MiB JSON chunks to
            // `POST /account/quick-drop/relay` (`offer` -> `chunk` 0..N-1) so RAM holds
            // ONLY one 2 MiB slice (~2.67 MiB Base64 JSON, safely under Axum's 8 MiB cap)
            // and NEVER calls `file.arrayBuffer()` on the full file or sends FormData!
            if (file.size > MAX_INLINE_RELAY_BYTES) {
              const totalChunks = Math.ceil(totalBytes / CHUNKED_RELAY_BYTES)
              const overallSha256 =
                req.sha256 && req.sha256.trim().length === 64
                  ? req.sha256.trim()
                  : await computeStreamingFileSha256(file, totalBytes, () =>
                      isAccountGenerationActive(reqGen),
                    )
              // R5-P1-01: Abort cleanly before sending offer if account changed during hashing!
              assertAccountGenerationActive(reqGen)
              const offerRaw = await api.post<Record<string, unknown>>('/account/quick-drop/relay', {
                action: 'offer',
                target_device_id: req.target_device_id,
                kind: 'file',
                file_name: fileName,
                bytes_total: totalBytes,
                chunked: true,
                chunk_size: CHUNKED_RELAY_BYTES,
                total_chunks: totalChunks,
                sha256: overallSha256,
              })
              const offerNorm = normalizeQuickDropSendResponse(offerRaw, totalBytes)
              assertAccountGenerationActive(reqGen)
              if (offerNorm.transfer_id) {
                transferMeta.set(offerNorm.transfer_id, {
                  target_device_id: req.target_device_id,
                  kind: 'file',
                })
              }
              if (
                offerNorm.ok === false ||
                TERMINAL_QUICKDROP_STATUSES.has(offerNorm.status) ||
                !offerNorm.transfer_id
              ) {
                if (offerNorm.transfer_id) {
                  emitQuickDropProgress(reqGen, startEpoch, {
                    transfer_id: offerNorm.transfer_id,
                    status: offerNorm.status,
                    bytes_total: offerNorm.bytes_total,
                    bytes_sent: offerNorm.bytes_sent,
                    error: offerNorm.error ?? null,
                  })
                }
                return offerNorm
              }

              if (offerNorm.status === 'sending') {
                const finalNorm = await streamFileChunks(
                  offerNorm.transfer_id,
                  file,
                  req.target_device_id,
                  totalBytes,
                  totalChunks,
                  reqGen,
                  startEpoch,
                )
                if (
                  isAccountGenerationActive(reqGen) &&
                  !TERMINAL_QUICKDROP_STATUSES.has(finalNorm.status)
                ) {
                  scheduleStatusPoll(offerNorm.transfer_id, reqGen, startEpoch)
                }
                return finalNorm
              }

              // Receiver consent required or target queued: hold bounded File handle and
              // begin sequential 2 MiB chunk streaming as soon as polling sees `sending`!
              pendingChunkedUploads.set(offerNorm.transfer_id, {
                file,
                target_device_id: req.target_device_id,
                total_bytes: totalBytes,
                total_chunks: totalChunks,
                streaming: false,
                accountGen: reqGen,
                accountEpoch: startEpoch,
              })
              scheduleStatusPoll(offerNorm.transfer_id, reqGen, startEpoch)
              return offerNorm
            }

            const bytes = new Uint8Array(await file.arrayBuffer())
            // R5-P1-01: Re-validate accountGeneration right after file reading AND hashing
            // and immediately before dispatching the inline HTTP POST!
            assertAccountGenerationActive(reqGen)
            totalBytes = bytes.byteLength
            const sha256 = await computeSha256Hex(bytes)
            assertAccountGenerationActive(reqGen)
            rawResp = await api.post<Record<string, unknown>>('/account/quick-drop/relay', {
              action: 'offer',
              target_device_id: req.target_device_id,
              kind: 'file',
              file_name: fileName,
              bytes_total: totalBytes,
              sha256,
              inline_content_b64: encodeBytesBase64(bytes),
            })
          } else if (req.inline_content_b64) {
            if (totalBytes > MAX_QUICKDROP_BYTES) {
              throw new Error('Quick Drop file exceeds 512 MiB limit')
            }
            assertAccountGenerationActive(reqGen)
            rawResp = await api.post<Record<string, unknown>>('/account/quick-drop/relay', {
              action: 'offer',
              target_device_id: req.target_device_id,
              kind: 'file',
              file_name: req.file_name,
              bytes_total: totalBytes,
              sha256: req.sha256,
              inline_content_b64: req.inline_content_b64,
            })
          } else {
            throw new Error('Browser Quick Drop requires a real File object with content bytes')
          }
        }

        const normalized = normalizeQuickDropSendResponse(rawResp, totalBytes)
        assertAccountGenerationActive(reqGen)
        if (normalized.transfer_id) {
          transferMeta.set(normalized.transfer_id, {
            target_device_id: req.target_device_id,
            kind: req.kind,
          })
          if (TERMINAL_QUICKDROP_STATUSES.has(normalized.status)) {
            emitQuickDropProgress(reqGen, startEpoch, {
              transfer_id: normalized.transfer_id,
              status: normalized.status,
              bytes_total: normalized.bytes_total,
              bytes_sent: normalized.bytes_sent,
              error: normalized.error ?? null,
            })
          } else {
            // R3-P1-02 + R4-P1-07: poll authoritative `GET /account/quick-drop/relay/{id}`
            // fenced by `(reqGen, startEpoch)` until terminal.
            scheduleStatusPoll(normalized.transfer_id, reqGen, startEpoch)
          }
        }
        return normalized
      },
      async getQuickDropStatus(transferId: string) {
        const id = transferId.trim()
        if (!id) return null
        try {
          const res = await api.get<Record<string, unknown>>(
            `/account/quick-drop/relay/${encodeURIComponent(id)}`,
          )
          const rawStatus = typeof res?.status === 'string' ? res.status.trim().toLowerCase() : ''
          const status = rawStatus === 'canceled' ? 'cancelled' : rawStatus
          if (!status) return null
          return {
            transfer_id: id,
            status: status as QuickDropSendResponse['status'],
            bytes_sent: typeof res?.bytes_sent === 'number' ? res.bytes_sent : undefined,
            bytes_total: typeof res?.bytes_total === 'number' ? res.bytes_total : undefined,
            error: typeof res?.error === 'string' ? res.error : null,
          }
        } catch (err) {
          const statusCode = (err as { status?: number } | null)?.status
          if (
            statusCode === 401 ||
            statusCode === 403 ||
            statusCode === 404 ||
            statusCode === 405
          ) {
            return {
              transfer_id: id,
              status: 'failed',
              error:
                err instanceof Error && err.message
                  ? err.message
                  : `Quick Drop status unavailable (HTTP ${statusCode})`,
            }
          }
          return null
        }
      },
      async respondQuickDrop(
        transferId: string,
        accept: boolean,
        targetDeviceId?: string,
        kind?: 'text' | 'file',
      ) {
        const meta = transferMeta.get(transferId)
        const resolvedTarget = targetDeviceId?.trim() || meta?.target_device_id || ''
        const resolvedKind = kind || meta?.kind || 'file'
        const raw = await api.post<Record<string, unknown>>('/account/quick-drop/relay', {
          action: accept ? 'accept' : 'reject',
          transfer_id: transferId,
          target_device_id: resolvedTarget,
          kind: resolvedKind,
          accept,
        })
        const ok = isQuickDropControlSuccess(raw)
        return {
          ok,
          transfer_id: typeof raw?.transfer_id === 'string' ? raw.transfer_id : transferId,
          status: typeof raw?.status === 'string' ? raw.status : undefined,
          error: typeof raw?.error === 'string' ? raw.error : undefined,
        }
      },
      async cancelQuickDrop(
        transferId: string,
        targetDeviceId?: string,
        kind?: 'text' | 'file',
      ) {
        const startGen = accountGeneration
        const startEpoch = currentAccountEpoch
        const meta = transferMeta.get(transferId)
        const resolvedTarget = targetDeviceId?.trim() || meta?.target_device_id || ''
        const resolvedKind = kind || meta?.kind || 'file'
        const raw = await api.post<Record<string, unknown>>('/account/quick-drop/relay', {
          action: 'cancel',
          transfer_id: transferId,
          target_device_id: resolvedTarget,
          kind: resolvedKind,
        })
        const ok = isQuickDropControlSuccess(raw)
        if (ok && startGen === accountGeneration) {
          cancelledTransfers.add(transferId)
          pendingChunkedUploads.delete(transferId)
          stopStatusPoller(transferId)
          emitQuickDropProgress(startGen, startEpoch, {
            transfer_id: transferId,
            status: 'cancelled',
          })
        }
        return {
          ok,
          transfer_id: typeof raw?.transfer_id === 'string' ? raw.transfer_id : transferId,
          status: typeof raw?.status === 'string' ? raw.status : undefined,
          error: typeof raw?.error === 'string' ? raw.error : undefined,
        }
      },
      async pickLocalFile() {
        return null
      },
      async pickDownloadDir() {
        return null
      },
    },

    clipboard: {
      async getConfig(): Promise<ClipboardConfig> {
        return safeJsonRead<ClipboardConfig>(BROWSER_CLIPBOARD_CFG_KEY, {
          enabled: true,
          max_bytes: DEFAULT_CLIPBOARD_MAX_BYTES,
          auto_fetch_max_bytes: 20 * 1024 * 1024,
          ignore_concealed: false,
          excluded_apps: [...DEFAULT_CLIPBOARD_EXCLUDED_APPS],
        })
      },
      async saveConfig(config: ClipboardConfig): Promise<ClipboardConfig> {
        const sanitized: ClipboardConfig = {
          enabled: Boolean(config.enabled),
          max_bytes: Math.min(Math.max(1024, config.max_bytes || DEFAULT_CLIPBOARD_MAX_BYTES), DEFAULT_CLIPBOARD_MAX_BYTES),
          auto_fetch_max_bytes: Math.min(
            Math.max(0, config.auto_fetch_max_bytes ?? 20 * 1024 * 1024),
            512 * 1024 * 1024,
          ),
          ignore_concealed: Boolean(config.ignore_concealed),
          excluded_apps: Array.isArray(config.excluded_apps)
            ? config.excluded_apps.map((s) => s.trim()).filter(Boolean)
            : [],
        }
        // P2-11b: propagate localStorage write failures so ClipboardSyncPanel rolls back.
        strictJsonWrite(BROWSER_CLIPBOARD_CFG_KEY, sanitized)
        return sanitized
      },
      async getHistory(): Promise<ClipboardHistoryResponse> {
        const accountSignal = clipboardAccountAbortController?.signal
        const principalId = currentBrowserPrincipalId()
        const res = await api.get<ClipboardHistoryResponse>('/account/clipboard/history', {
          signal: accountSignal,
          expectedPrincipalId: principalId,
          expectedAccountEpoch: getClientAuthEpoch(),
        })
        return { items: (res?.items ?? []).slice(0, 20) }
      },
      async push(req: ClipboardPushRequest): Promise<{ ok: boolean; sha256?: string; error?: string }> {
        // Board C P1 #1: enforce account epoch, principal identity, and per-account
        // AbortController fence across relay blob uploads, clipboard push submission,
        // and any 401 refresh-retry path!
        const startBrowserEpoch = browserAccountEpoch
        const startClientEpoch = getClientAuthEpoch()
        const startPrincipalId = req.expected_principal_id ?? currentBrowserPrincipalId()
        const accountSignal = clipboardAccountAbortController?.signal
        const isAccountStillValid = (): boolean => {
          if (accountSignal?.aborted) return false
          if (browserAccountEpoch !== startBrowserEpoch) return false
          if (getClientAuthEpoch() !== startClientEpoch) return false
          if (
            typeof req.expected_account_epoch === 'number' &&
            browserAccountEpoch > 0 &&
            req.expected_account_epoch < browserAccountEpoch
          ) {
            return false
          }
          if (startPrincipalId) {
            const nowPrincipal = currentBrowserPrincipalId()
            if (nowPrincipal && nowPrincipal !== startPrincipalId) return false
          }
          return true
        }

        if (!isAccountStillValid()) {
          return { ok: false, error: 'Account changed before clipboard push; upload aborted.' }
        }

        const principalHeaders: Record<string, string> = startPrincipalId
          ? { [EXPECTED_PRINCIPAL_HEADER]: startPrincipalId }
          : {}
        const fencedPostOptions = {
          signal: accountSignal,
          headers: principalHeaders,
          expectedPrincipalId: startPrincipalId,
          expectedAccountEpoch: startClientEpoch,
        }

        try {
          // When pushing inline files from Web UI, upload relay fallback blobs first so desktop &
          // browser peers can download them cleanly even without a P2P listener in the browser.
          if (req.kind === 'files' && Array.isArray(req.files) && Array.isArray(req.inline_files_b64)) {
            const itemId =
              typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
                ? crypto.randomUUID()
                : `web-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`
            for (let i = 0; i < req.files.length; i += 1) {
              if (!isAccountStillValid()) {
                return { ok: false, error: 'Account changed during clipboard file upload; aborted.' }
              }
              const b64 = req.inline_files_b64[i]
              if (!b64) continue
              const bytes = decodeBase64Bytes(b64)
              const putResp = await fetch(
                `/api/account/clipboard/blobs/${encodeURIComponent(itemId)}/${i}?chunk_index=0&total_chunks=1`,
                {
                  method: 'PUT',
                  credentials: 'include',
                  headers: {
                    'Content-Type': 'application/octet-stream',
                    ...principalHeaders,
                  },
                  body: bytes.slice().buffer,
                  ...(accountSignal ? { signal: accountSignal } : {}),
                },
              )
              if (!isAccountStillValid()) {
                return { ok: false, error: 'Account changed during clipboard file upload; aborted.' }
              }
              if (!putResp.ok) {
                return { ok: false, error: `Failed to upload clipboard file blob (HTTP ${putResp.status})` }
              }
            }
            if (!isAccountStillValid()) {
              return { ok: false, error: 'Account changed before committing clipboard push; aborted.' }
            }
            const res = await api.post<{
              ok?: boolean
              sha256?: string
              item?: { sha256?: string }
              error?: string
            }>(
              '/account/clipboard/push',
              {
                id: itemId,
                kind: 'files',
                files: req.files,
                transfer_source: { relay_blob_id: itemId },
                transport: 'relay',
              },
              fencedPostOptions,
            )
            if (!isAccountStillValid()) {
              return { ok: false, error: 'Account changed during clipboard push; aborted.' }
            }
            const ok = res?.ok === false ? false : res?.ok === true || Boolean(res?.item)
            return { ok, sha256: res?.sha256 ?? res?.item?.sha256, error: res?.error }
          }
          if (!isAccountStillValid()) {
            return { ok: false, error: 'Account changed before clipboard push; aborted.' }
          }
          const res = await api.post<{
            ok?: boolean
            sha256?: string
            item?: { sha256?: string }
            error?: string
          }>('/account/clipboard/push', req, fencedPostOptions)
          if (!isAccountStillValid()) {
            return { ok: false, error: 'Account changed during clipboard push; aborted.' }
          }
          // P2-11c: explicit `ok === false` always takes precedence over truthy `item`.
          const ok = res?.ok === false ? false : res?.ok === true || Boolean(res?.item)
          return {
            ok,
            sha256: res?.sha256 ?? res?.item?.sha256,
            error: res?.error,
          }
        } catch (err) {
          if (!isAccountStillValid() || (err instanceof Error && err.name === 'AbortError')) {
            return { ok: false, error: 'Account changed during clipboard push; aborted.' }
          }
          throw err
        }
      },
      async apply(itemId: string): Promise<{ ok: boolean; error?: string }> {
        const accountSignal = clipboardAccountAbortController?.signal
        const hist = await this.getHistory()
        const hit = hist.items.find((i) => i.id === itemId)
        if (!hit) {
          return { ok: false, error: 'Clipboard item not found' }
        }
        if (hit.kind === 'files') {
          const files = hit.files ?? []
          const blobId = hit.transfer_source?.relay_blob_id || hit.id
          if (files.length === 0) {
            return { ok: false, error: 'No files attached to clipboard item' }
          }
          for (let i = 0; i < files.length; i += 1) {
            const f = files[i]!
            const resp = await fetch(`/api/account/clipboard/blobs/${encodeURIComponent(blobId)}/${i}`, {
              credentials: 'include',
              ...(accountSignal ? { signal: accountSignal } : {}),
            })
            if (!resp.ok) {
              return { ok: false, error: `File download unavailable in browser (HTTP ${resp.status})` }
            }
            const blob = await resp.blob()
            const url = URL.createObjectURL(blob)
            const a = document.createElement('a')
            a.href = url
            a.download = f.name || `clipboard-file-${i}`
            document.body.appendChild(a)
            a.click()
            a.remove()
            window.setTimeout(() => URL.revokeObjectURL(url), 1000)
          }
          return { ok: true }
        }
        if (typeof navigator === 'undefined' || !navigator.clipboard) {
          return { ok: false, error: 'Browser clipboard API is unavailable' }
        }
        if (hit.kind === 'image_png') {
          if (
            typeof navigator.clipboard.write !== 'function' ||
            typeof ClipboardItem === 'undefined'
          ) {
            return {
              ok: false,
              error: 'Image clipboard write is unsupported in this browser environment',
            }
          }
          if (!hit.content_b64) {
            return { ok: false, error: 'Complete image clipboard payload is unavailable' }
          }
          const mime = hit.image_mime || 'image/png'
          const bytes = decodeBase64Bytes(hit.content_b64)
          const blob = new Blob([bytes.slice().buffer], { type: mime })
          await navigator.clipboard.write([new ClipboardItem({ [mime]: blob })])
          return { ok: true }
        }
        if (hit.kind !== 'text') {
          return { ok: false, error: `Unsupported clipboard item kind: ${String(hit.kind)}` }
        }
        if (!hit.content_b64) {
          return { ok: false, error: 'Complete clipboard text payload is unavailable' }
        }
        if (typeof navigator.clipboard.writeText !== 'function') {
          return { ok: false, error: 'Browser clipboard writeText API is unavailable' }
        }
        const fullText = new TextDecoder().decode(decodeBase64Bytes(hit.content_b64))
        await navigator.clipboard.writeText(fullText)
        return { ok: true }
      },
    },

    forwards: {
      async list(): Promise<PortForwardItem[]> {
        const res = await api.get<{ forwards?: PortForwardItem[]; items?: PortForwardItem[] }>(
          '/account/port-forwards',
        )
        return res?.forwards ?? res?.items ?? []
      },
      async create(req: PortForwardCreateRequest): Promise<PortForwardItem> {
        return api.post<PortForwardItem>('/account/port-forwards', req)
      },
      async remove(id: string): Promise<{ ok: boolean }> {
        await api.delete(`/account/port-forwards/${encodeURIComponent(id)}`)
        return { ok: true }
      },
      async openUrl(url: string): Promise<void> {
        if (typeof window !== 'undefined' && /^https?:\/\/127\.0\.0\.1:\d+/.test(url)) {
          window.open(url, '_blank', 'noopener,noreferrer')
        }
      },
    },

    remoteDesktop: {
      async launchNativeViewer(req: NativeViewerLaunchRequest) {
        return { session_key: `${req.tenant_id}:${req.agent_id}`, mode: 'browser' as const }
      },
      async stopNativeViewer() {
        /* browser tab owns its WebRTC session */
      },
    },

    ops: {
      async updateDeviceTags(tenantId: string, agentId: string, tags: string[]) {
        return api.put<{ tags: string[] }>(
          `/tenant/${encodeURIComponent(tenantId)}/agents/${encodeURIComponent(agentId)}/tags`,
          { tags },
        )
      },
      async batchUpgradeAgents(tenantId: string, agentIds: string[]) {
        return api.post<{ requested: number; delivered: number; refused: number }>(
          `/tenant/${encodeURIComponent(tenantId)}/agents/batch/upgrade`,
          { agent_ids: agentIds },
        )
      },
      async sendWol(
        tenantId: string,
        agentId: string,
        opts?: { mac?: string; port?: 7 | 9 },
      ): Promise<WolSendResponse> {
        return api.post<WolSendResponse>(
          `/tenant/${encodeURIComponent(tenantId)}/agents/${encodeURIComponent(agentId)}/wol`,
          {
            ...(opts?.mac ? { mac: opts.mac } : {}),
            ...(opts?.port ? { port: opts.port } : {}),
          },
        )
      },
      async sendPower(
        tenantId: string,
        agentId: string,
        action: DevicePowerAction,
        confirm: true,
      ): Promise<PowerCommandResponse> {
        return api.post<PowerCommandResponse>(
          `/tenant/${encodeURIComponent(tenantId)}/agents/${encodeURIComponent(agentId)}/power`,
          { action, confirm },
        )
      },
      async listSnippets(): Promise<OpsSnippet[]> {
        const res = await api.get<{ items?: OpsSnippet[]; snippets?: OpsSnippet[] }>('/account/snippets')
        return res?.items ?? res?.snippets ?? []
      },
      async saveSnippet(snippet) {
        return api.post<OpsSnippet>('/account/snippets', snippet)
      },
      async deleteSnippet(id: string) {
        await api.delete(`/account/snippets/${encodeURIComponent(id)}`)
      },
      async listAlertRules(tenantId: string): Promise<AlertRule[]> {
        const res = await api.get<{ rules?: AlertRule[]; items?: AlertRule[] }>(
          `/tenant/${encodeURIComponent(tenantId)}/alerts/rules`,
        )
        return res?.rules ?? res?.items ?? []
      },
      async createAlertRule(tenantId: string, rule: Omit<AlertRule, 'id'>): Promise<AlertRule> {
        return api.post<AlertRule>(`/tenant/${encodeURIComponent(tenantId)}/alerts/rules`, rule)
      },
      async updateAlertRule(tenantId: string, id: string, patch: Partial<AlertRule>): Promise<AlertRule> {
        return api.patch<AlertRule>(
          `/tenant/${encodeURIComponent(tenantId)}/alerts/rules/${encodeURIComponent(id)}`,
          patch,
        )
      },
      async deleteAlertRule(tenantId: string, id: string): Promise<void> {
        await api.delete(`/tenant/${encodeURIComponent(tenantId)}/alerts/rules/${encodeURIComponent(id)}`)
      },
      async listAlertEvents(tenantId: string): Promise<AlertEvent[]> {
        const res = await api.get<{ events?: AlertEvent[]; items?: AlertEvent[] }>(
          `/tenant/${encodeURIComponent(tenantId)}/alerts/events`,
        )
        return res?.events ?? res?.items ?? []
      },
    },

    events: {
      async subscribe<T = unknown>(topic: EventHubTopic, handler: (payload: T) => void): Promise<UnsubscribeFn> {
        let bucket = listeners.get(topic)
        if (!bucket) {
          bucket = new Set()
          listeners.set(topic, bucket)
        }
        const wrapped = handler as (payload: unknown) => void
        bucket.add(wrapped)
        return () => {
          bucket?.delete(wrapped)
        }
      },
      async resyncSnapshot() {
        const reachable = await probeServerControlPlaneReachability()
        return { generation: 1, connected: reachable }
      },
    },

    notifications: {
      notify(title: string, body: string) {
        if (typeof Notification !== 'undefined' && Notification.permission === 'granted') {
          try {
            new Notification(title, { body })
          } catch {
            /* ignore */
          }
        }
      },
    },

    lifecycle: {
      async reportReady() {
        return null
      },
      reportRoute() {
        /* browser history handles routing */
      },
      setLease() {
        /* browser has no WebView eviction */
      },
    },
  }
}
