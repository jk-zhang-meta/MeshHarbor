// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Route-independent Web TerminalStreamManager over Phase 3 bounded WSS bridge
 * (`/api/tenant/{tid}/ssh-directory/sessions/{sid}/stream`).
 *
 * Implements the exact `"MHSS"` 44-byte binary frame wire protocol:
 * - Global `mh:account-cleared` / `mh:session-ended` singleton disposal even
 *   when `TerminalHub.vue` is unmounted (Board C P1 #2).
 * - Separate local account fence (`accountEpoch`) vs server-negotiated wire
 *   identity (`wireAccountEpoch`, `wireStreamId`, `wireReady`) learned from
 *   the server's `Ready` frame, queuing input until `Ready` (Board C P1 #13).
 * - Crisp `connecting` / `ready` / `failed` / `disconnected` connection state
 *   (Board C P1 #12).
 * - Per-pane `TextDecoder` + stateful `IncrementalReplaySanitizer` (Board C P2 #4, #5).
 * - Proper base64 -> `Uint8Array` snapshot decoding (Board C P2 #6).
 * - Authorized remote PTY `Resize` control frames with monotonic `resize_seq`
 *   from Web writer panes (Board C P2 #9).
 * - Byte-fenced `xterm.write(chunk, cb)` credit replenishment & async `SnapshotBarrier`.
 */
import { reactive } from 'vue'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import { SearchAddon } from '@xterm/addon-search'
import { WebLinksAddon } from '@xterm/addon-web-links'
import { WebglAddon } from '@xterm/addon-webgl'
import {
  buildSessionStreamWsUrl,
  decodeBase64ToBytes,
  type ResumeStreamLeaseParams,
  type WebSessionControlResult,
  type WebTerminalSession,
} from '@/api/terminal'
import { IncrementalReplaySanitizer, sanitizeReplayOutput } from './replaySanitizer'
import {
  establishSessionE2eeChannel,
  generateEphemeralE2eeKeypair,
  isValidUuid,
  type CipherHandshakePayload,
  type EphemeralE2eeKeypair,
  type SessionStreamE2eeChannel,
} from './sessionE2ee'

export const MHSS_MAGIC = new Uint8Array([0x4d, 0x48, 0x53, 0x53]) // "MHSS"
export const MHSS_HEADER_LEN = 44

export const enum StreamFrameKind {
  Hello = 1,
  Ready = 2,
  Input = 3,
  InputAck = 4,
  Control = 5,
  Output = 6,
  CreditReplenish = 7,
  SnapshotBarrier = 8,
  SnapshotBarrierAck = 9,
  Error = 10,
  Close = 11,
  CipherHandshake = 12,
  CipherPayload = 13,
}

export interface GrantedWriterLease {
  writerGen: number
  bindingGen: number
  bindingId: string
  confirmedInputOffset: number
}

export interface DecodedMhssFrame {
  kind: StreamFrameKind
  flags: number
  accountEpoch: bigint
  streamIdBytes: Uint8Array
  outputGeneration: bigint
  payload: Uint8Array
}

export function uuidToBytes(uuid: string): Uint8Array {
  const hex = uuid.replace(/-/g, '')
  const out = new Uint8Array(16)
  for (let i = 0; i < 16; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2) || '00', 16) || 0
  }
  return out
}

export function bytesToUuid(bytes: Uint8Array): string {
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`
}

export function encodeMhssFrame(
  kind: StreamFrameKind,
  accountEpoch: number,
  streamIdUuid: string,
  outputGeneration: number,
  payload: Uint8Array,
): Uint8Array {
  const out = new Uint8Array(MHSS_HEADER_LEN + payload.byteLength)
  const view = new DataView(out.buffer)
  out.set(MHSS_MAGIC, 0)
  out[4] = kind
  out[5] = 0
  view.setUint16(6, 0, false)
  view.setBigUint64(8, BigInt(accountEpoch), false)
  out.set(uuidToBytes(streamIdUuid), 16)
  view.setBigUint64(32, BigInt(outputGeneration), false)
  view.setUint32(40, payload.byteLength, false)
  out.set(payload, MHSS_HEADER_LEN)
  return out
}

export function decodeMhssFrame(raw: Uint8Array): DecodedMhssFrame | null {
  if (raw.byteLength < MHSS_HEADER_LEN) return null
  if (
    raw[0] !== MHSS_MAGIC[0] ||
    raw[1] !== MHSS_MAGIC[1] ||
    raw[2] !== MHSS_MAGIC[2] ||
    raw[3] !== MHSS_MAGIC[3]
  ) {
    return null
  }
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength)
  const payloadLen = view.getUint32(40, false)
  if (raw.byteLength < MHSS_HEADER_LEN + payloadLen) return null
  return {
    kind: raw[4] as StreamFrameKind,
    flags: raw[5] ?? 0,
    accountEpoch: view.getBigUint64(8, false),
    streamIdBytes: raw.slice(16, 32),
    outputGeneration: view.getBigUint64(32, false),
    payload: raw.slice(MHSS_HEADER_LEN, MHSS_HEADER_LEN + payloadLen),
  }
}

export type WebStreamConnectionState = 'connecting' | 'ready' | 'failed' | 'disconnected'

export interface WebPaneState {
  sessionId: string
  deviceName: string
  title: string
  role: 'writer' | 'observer'
  accountEpoch: number
  wireAccountEpoch: number | null
  streamId: string
  wireReady: boolean
  e2eeReady: boolean
  peerAuthVerified: boolean
  grantedLease: GrantedWriterLease | null
  outputGeneration: number
  writerGen: number
  bindingGen: number
  bindingId: string
  cols: number
  rows: number
  resizeSeq: number
  connected: boolean
  connectionState: WebStreamConnectionState
  lastError: string | null
  reconnecting: boolean
  visible: boolean
  rendererMode: 'webgl' | 'dom'
  webglFallbackReason: string | null
  barrierPending: boolean
  ackedBytes: number
  droppedStaleFrames: number
}

interface InternalWebPane {
  state: WebPaneState
  tenantId: string
  session: WebTerminalSession
  connectLiveWs: boolean
  peerAuthKey: string | null
  streamMode: 'attach' | 'watch' | 'replay'
  awaitingLeaseGrant: boolean
  e2eeKeypair: EphemeralE2eeKeypair | null
  e2eeChannel: SessionStreamE2eeChannel | null
  inboundChain: Promise<void>
  outboundChain: Promise<void>
  pendingResize: boolean
  term: Terminal
  fitAddon: FitAddon
  searchAddon: SearchAddon
  webLinksAddon: WebLinksAddon
  webglAddon: WebglAddon | null
  webglLossDispose: (() => void) | null
  ws: WebSocket | null
  hostEl: HTMLDivElement
  mountedParent: HTMLElement | null
  postBarrierQueue: Array<{ outputGeneration: number; startOffset: number; bytes: Uint8Array }>
  pendingInputQueue: Uint8Array[]
  decoder: TextDecoder
  sanitizer: IncrementalReplaySanitizer
  disposed: boolean
}

const MAX_WEBGL_CONTEXTS = 2
const MAX_PENDING_INPUT_CHUNKS = 256

export class WebTerminalStreamManager {
  public readonly reactiveState = reactive({
    accountEpoch: 1,
    openTabIds: [] as string[],
    activeTabId: null as string | null,
    splitTabId: null as string | null,
    panes: {} as Record<string, WebPaneState>,
    activeWebglContexts: 0,
  })

  private internal = new Map<string, InternalWebPane>()
  private encoder = new TextEncoder()
  private globalCleanup: (() => void) | null = null

  constructor(opts?: { bindGlobalEvents?: boolean }) {
    if (opts?.bindGlobalEvents !== false) {
      this.bindGlobalAccountListeners()
    }
  }

  /**
   * Bind singleton disposal globally to `mh:account-cleared` and
   * `mh:session-ended` so panes & live WSS sockets are immediately wiped
   * on sign-out / account switch even when `TerminalHub.vue` is unmounted
   * (Board C P1 #2).
   */
  public bindGlobalAccountListeners(): void {
    if (typeof window === 'undefined' || this.globalCleanup) return
    const onAccountCleared = (ev: Event) => {
      const detail = (ev as CustomEvent<{ epoch?: unknown }> | null)?.detail
      const next =
        typeof detail?.epoch === 'number' &&
        Number.isFinite(detail.epoch) &&
        detail.epoch > this.reactiveState.accountEpoch
          ? Math.trunc(detail.epoch)
          : this.reactiveState.accountEpoch + 1
      this.disposeForAccountEpoch(next)
    }
    window.addEventListener('mh:account-cleared', onAccountCleared)
    window.addEventListener('mh:session-ended', onAccountCleared)
    this.globalCleanup = () => {
      window.removeEventListener('mh:account-cleared', onAccountCleared)
      window.removeEventListener('mh:session-ended', onAccountCleared)
    }
  }

  public disposeGlobalListeners(): void {
    this.globalCleanup?.()
    this.globalCleanup = null
  }

  public disposeForAccountEpoch(nextEpoch: number): number {
    const count = this.internal.size
    this.reactiveState.accountEpoch = nextEpoch
    for (const pane of this.internal.values()) {
      this.teardownPane(pane)
    }
    this.internal.clear()
    this.reactiveState.openTabIds = []
    this.reactiveState.activeTabId = null
    this.reactiveState.splitTabId = null
    this.reactiveState.panes = {}
    this.reactiveState.activeWebglContexts = 0
    return count
  }

  public openOrFocusSession(
    tenantId: string,
    session: WebTerminalSession,
    opts?: {
      role?: 'writer' | 'observer'
      inSplit?: boolean
      connectLiveWs?: boolean
      peerAuthKey?: string | null
    },
  ): WebPaneState {
    const existing = this.internal.get(session.session_id)
    if (
      existing &&
      !existing.disposed &&
      existing.state.accountEpoch === this.reactiveState.accountEpoch &&
      existing.tenantId === tenantId
    ) {
      existing.session = session
      if (opts?.peerAuthKey !== undefined) {
        existing.peerAuthKey = opts.peerAuthKey
      } else if (session.peer_auth_key) {
        existing.peerAuthKey = session.peer_auth_key
      }
      if (opts?.role && opts.role !== existing.state.role) {
        existing.state.role = opts.role
        existing.term.options.cursorBlink = opts.role === 'writer'
      }
      if (
        opts?.inSplit &&
        this.reactiveState.activeTabId &&
        this.reactiveState.activeTabId !== session.session_id
      ) {
        this.reactiveState.splitTabId = session.session_id
      } else {
        this.reactiveState.activeTabId = session.session_id
      }
      if (!this.reactiveState.openTabIds.includes(session.session_id)) {
        this.reactiveState.openTabIds.push(session.session_id)
      }
      return existing.state
    }

    const epoch = this.reactiveState.accountEpoch
    const connectLive = Boolean(opts?.connectLiveWs)
    // Board C P1 #13: in live WSS mode, NEVER invent a client stream_id UUID —
    // wait for the server's authoritative `Ready` frame to supply `(wireAccountEpoch, streamId)`!
    const initialStreamId = connectLive
      ? ''
      : typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : `00000000-0000-4000-8000-${String(Date.now()).slice(-12).padStart(12, '0')}`
    const role: 'writer' | 'observer' =
      opts?.role ?? (session.connectivity_state === 'offline' ? 'observer' : 'writer')
    const cols = Math.max(40, Math.min(512, session.cols || 120))
    const rows = Math.max(12, Math.min(256, session.rows || 32))

    const hostEl = document.createElement('div')
    hostEl.className = 'mh-web-xterm-host'
    hostEl.style.width = '100%'
    hostEl.style.height = '100%'

    const term = new Terminal({
      cols,
      rows,
      fontFamily: "'IBM Plex Mono', 'SF Mono', Menlo, Consolas, monospace",
      fontSize: 13,
      lineHeight: 1.32,
      cursorBlink: role === 'writer',
      scrollback: 5000,
      theme: {
        background: '#111216',
        foreground: '#e5e7eb',
        cursor: '#64b5ff',
        selectionBackground: 'rgba(10, 132, 255, 0.34)',
      },
    })

    const fitAddon = new FitAddon()
    const searchAddon = new SearchAddon()
    const webLinksAddon = new WebLinksAddon()
    term.loadAddon(fitAddon)
    term.loadAddon(searchAddon)
    term.loadAddon(webLinksAddon)

    const paneState = reactive<WebPaneState>({
      sessionId: session.session_id,
      deviceName: session.device_name || session.short_id,
      title: session.name || `${session.device_name || 'host'} · ${session.short_id}`,
      role,
      accountEpoch: epoch,
      wireAccountEpoch: connectLive ? null : epoch,
      streamId: initialStreamId,
      wireReady: !connectLive,
      e2eeReady: !connectLive,
      peerAuthVerified: false,
      grantedLease: null,
      outputGeneration: 1,
      writerGen: session.writer_gen ?? 0,
      bindingGen: 0,
      bindingId: '',
      cols,
      rows,
      resizeSeq: 0,
      connected: !connectLive && session.connectivity_state === 'online',
      connectionState: connectLive
        ? session.connectivity_state === 'offline'
          ? 'disconnected'
          : 'connecting'
        : session.connectivity_state === 'online'
          ? 'ready'
          : 'disconnected',
      lastError: null,
      reconnecting: false,
      visible: false,
      rendererMode: 'dom',
      webglFallbackReason: null,
      barrierPending: false,
      ackedBytes: 0,
      droppedStaleFrames: 0,
    })

    const entry: InternalWebPane = {
      state: paneState,
      tenantId,
      session,
      connectLiveWs: connectLive,
      peerAuthKey: opts?.peerAuthKey ?? session.peer_auth_key ?? null,
      streamMode: role === 'writer' ? 'attach' : 'watch',
      awaitingLeaseGrant: false,
      e2eeKeypair: null,
      e2eeChannel: null,
      inboundChain: Promise.resolve(),
      outboundChain: Promise.resolve(),
      pendingResize: false,
      term,
      fitAddon,
      searchAddon,
      webLinksAddon,
      webglAddon: null,
      webglLossDispose: null,
      ws: null,
      hostEl,
      mountedParent: null,
      postBarrierQueue: [],
      pendingInputQueue: [],
      // Board C P2 #5: independent per-pane TextDecoder + IncrementalReplaySanitizer!
      decoder: new TextDecoder('utf-8', { fatal: false }),
      sanitizer: new IncrementalReplaySanitizer(),
      disposed: false,
    }

    term.onData((data) => {
      if (entry.disposed || entry.state.role !== 'writer') return
      this.sendBinaryInput(entry, this.encoder.encode(data))
    })

    term.onBinary((raw) => {
      if (entry.disposed || entry.state.role !== 'writer') return
      const bytes = new Uint8Array(raw.length)
      for (let i = 0; i < raw.length; i += 1) bytes[i] = raw.charCodeAt(i) & 0xff
      this.sendBinaryInput(entry, bytes)
    })

    this.internal.set(session.session_id, entry)
    this.reactiveState.panes[session.session_id] = paneState
    if (!this.reactiveState.openTabIds.includes(session.session_id)) {
      this.reactiveState.openTabIds.push(session.session_id)
    }
    if (
      opts?.inSplit &&
      this.reactiveState.activeTabId &&
      this.reactiveState.activeTabId !== session.session_id
    ) {
      this.reactiveState.splitTabId = session.session_id
    } else {
      this.reactiveState.activeTabId = session.session_id
    }

    // Board C P1 #11: guard optional `tail_lines` safely on real `SshSessionRow` payloads!
    const tailLines = Array.isArray(session.tail_lines) ? session.tail_lines : []
    if (!connectLive && tailLines.length > 0) {
      const banner = [
        `\x1b[1;36m● MeshHarbor Web Session\x1b[0m \x1b[90m${paneState.deviceName} (${session.short_id})\x1b[0m`,
        ...tailLines,
        `\r\n\x1b[1;32m${session.remote_user || 'root'}@${paneState.deviceName}\x1b[0m:\x1b[1;34m${session.cwd ?? '~'}\x1b[0m$ `,
      ].join('\r\n')
      this.ingestOutputChunk(
        session.session_id,
        epoch,
        initialStreamId,
        1,
        0,
        this.encoder.encode(banner),
      )
    }

    if (connectLive && tenantId) {
      if (session.connectivity_state === 'offline') {
        entry.state.connectionState = 'disconnected'
        entry.state.lastError = 'Target host is offline'
      } else {
        this.connectWebSocket(entry, tenantId, session)
      }
    }

    return paneState
  }

  /**
   * Apply a server-acknowledged control transition (`handoff`, `steal`, `watch`, `attach`)
   * to a live pane and ALWAYS rebind/reconnect the active socket whenever the active
   * socket does not already hold the exact authoritative `(writer_gen, binding_gen, binding_id)`
   * lease — NEVER skipping rebinding merely because the displayed role badge was already
   * `'writer'` (Board C P1 #7 / #24).
   */
  public applyServerControlTransition(
    tenantId: string,
    session: WebTerminalSession,
    result: WebSessionControlResult,
  ): void {
    const entry = this.internal.get(session.session_id)
    if (!entry || entry.disposed) return
    const nextRole: 'writer' | 'observer' =
      result.role === 'observer' || result.status === 'watching' ? 'observer' : 'writer'
    const nextStreamMode: 'attach' | 'watch' = nextRole === 'writer' ? 'attach' : 'watch'
    const targetWriterGen = typeof result.writer_gen === 'number' ? result.writer_gen : null
    const targetBindingGen = typeof result.binding_gen === 'number' ? result.binding_gen : null
    const targetBindingId =
      typeof result.binding_id === 'string' && isValidUuid(result.binding_id.trim())
        ? result.binding_id.trim()
        : null

    const prevLease = entry.state.grantedLease
    const prevMode = entry.streamMode

    entry.state.role = nextRole
    entry.streamMode = nextStreamMode
    entry.term.options.cursorBlink = nextRole === 'writer'
    if (targetWriterGen !== null) {
      entry.state.writerGen = targetWriterGen
    }
    if (targetBindingGen !== null) {
      entry.state.bindingGen = targetBindingGen
    }
    if (targetBindingId !== null) {
      entry.state.bindingId = targetBindingId
    }

    if (nextRole === 'observer') {
      entry.awaitingLeaseGrant = false
      entry.pendingInputQueue = []
      entry.state.grantedLease = null
      entry.state.bindingGen = 0
      entry.state.bindingId = ''
      if ((entry.ws || entry.connectLiveWs) && (prevMode !== 'watch' || prevLease !== null)) {
        this.reconnectWebSocket(entry, tenantId, session)
      }
      return
    }

    const activeSocketHoldsExactLease = Boolean(
      entry.ws &&
        entry.ws.readyState === WebSocket.OPEN &&
        entry.state.wireReady &&
        entry.state.e2eeReady &&
        prevMode === 'attach' &&
        prevLease !== null &&
        isValidUuid(prevLease.bindingId) &&
        (targetWriterGen === null || prevLease.writerGen === targetWriterGen) &&
        (targetBindingGen === null || prevLease.bindingGen === targetBindingGen) &&
        (targetBindingId === null || prevLease.bindingId === targetBindingId),
    )

    if (activeSocketHoldsExactLease) {
      return
    }

    if (entry.ws || entry.connectLiveWs) {
      // Pass HTTP-granted lease via `resume_binding_id`/`resume_writer_gen`/`resume_binding_gen`
      // so the agent binds the replacement transport authoritatively via reconnect and emits
      // `SessionStreamControl::LeaseGrant`; keep keyboard input fenced until LeaseGrant arrives!
      const resumeLease: ResumeStreamLeaseParams | null =
        targetBindingId !== null &&
        targetWriterGen !== null &&
        targetWriterGen > 0 &&
        targetBindingGen !== null &&
        targetBindingGen > 0
          ? {
              bindingId: targetBindingId,
              writerGen: targetWriterGen,
              bindingGen: targetBindingGen,
            }
          : null
      entry.state.grantedLease = null
      this.reconnectWebSocket(entry, tenantId, session, {
        resumeLease,
        requireLeaseGrant: true,
      })
      return
    }

    // Non-live / offline test mode: install authoritative lease directly when a valid UUID was returned.
    if (targetBindingId !== null) {
      entry.awaitingLeaseGrant = false
      entry.state.grantedLease = {
        writerGen: targetWriterGen ?? entry.state.writerGen,
        bindingGen: targetBindingGen ?? Math.max(1, entry.state.bindingGen),
        bindingId: targetBindingId,
        confirmedInputOffset: 0,
      }
    }
  }

  public reconnectPane(tenantId: string, session: WebTerminalSession): void {
    const entry = this.internal.get(session.session_id)
    if (!entry || entry.disposed) return
    this.reconnectWebSocket(entry, tenantId, session)
  }

  private reconnectWebSocket(
    entry: InternalWebPane,
    tenantId: string,
    session: WebTerminalSession,
    opts?: {
      resumeLease?: ResumeStreamLeaseParams | null
      requireLeaseGrant?: boolean
    },
  ): void {
    try {
      entry.ws?.close()
    } catch {
      /* ignore */
    }
    entry.ws = null
    entry.e2eeKeypair = null
    entry.e2eeChannel = null
    entry.pendingInputQueue = []
    entry.inboundChain = Promise.resolve()
    entry.outboundChain = Promise.resolve()
    entry.state.wireReady = false
    entry.state.e2eeReady = false
    entry.state.peerAuthVerified = false
    entry.state.grantedLease = null
    entry.state.wireAccountEpoch = null
    entry.state.streamId = ''
    entry.state.connected = false
    entry.state.connectionState = 'connecting'
    entry.state.lastError = null
    entry.decoder = new TextDecoder('utf-8', { fatal: false })
    entry.sanitizer.reset()
    this.connectWebSocket(entry, tenantId, session, opts)
  }

  private connectWebSocket(
    entry: InternalWebPane,
    tenantId: string,
    session: WebTerminalSession,
    opts?: {
      resumeLease?: ResumeStreamLeaseParams | null
      requireLeaseGrant?: boolean
    },
  ): void {
    if (typeof WebSocket === 'undefined') {
      entry.state.connectionState = 'failed'
      entry.state.lastError = 'WebSocket is not available in this browser environment'
      return
    }
    const localEpochAtConnect = this.reactiveState.accountEpoch
    const mode: 'attach' | 'watch' = entry.state.role === 'writer' ? 'attach' : 'watch'
    entry.streamMode = mode
    entry.awaitingLeaseGrant = mode === 'attach' && Boolean(opts?.requireLeaseGrant)
    entry.state.connectionState = 'connecting'
    entry.state.lastError = null
    entry.state.wireReady = false
    entry.state.e2eeReady = false
    entry.state.peerAuthVerified = false
    entry.state.grantedLease = null
    entry.e2eeKeypair = null
    entry.e2eeChannel = null

    try {
      const wsUrl = buildSessionStreamWsUrl(
        tenantId,
        session.session_id,
        mode,
        256 * 1024,
        mode === 'attach' ? (opts?.resumeLease ?? null) : null,
      )
      const ws = new WebSocket(wsUrl)
      ws.binaryType = 'arraybuffer'
      entry.ws = ws

      ws.onmessage = (ev) => {
        if (
          entry.disposed ||
          entry.ws !== ws ||
          localEpochAtConnect !== this.reactiveState.accountEpoch ||
          !(ev.data instanceof ArrayBuffer)
        ) {
          return
        }
        const rawBytes = new Uint8Array(ev.data)
        // Serialize inbound async WebCrypto handshake & AEAD decryption strictly in arrival order!
        entry.inboundChain = entry.inboundChain.then(async () => {
          if (
            entry.disposed ||
            entry.ws !== ws ||
            localEpochAtConnect !== this.reactiveState.accountEpoch
          ) {
            return
          }
          await this.handleOuterWsBinaryFrame(entry, ws, rawBytes)
        })
      }

      ws.onerror = () => {
        if (entry.disposed || entry.ws !== ws) return
        entry.state.connected = false
        entry.state.connectionState = 'failed'
        entry.state.lastError = entry.state.lastError || 'WebSocket transport error'
      }

      ws.onclose = (ev) => {
        if (entry.disposed || entry.ws !== ws) return
        entry.state.connected = false
        entry.state.wireReady = false
        entry.state.e2eeReady = false
        entry.state.grantedLease = null
        if (entry.state.connectionState !== 'failed') {
          entry.state.connectionState = ev.wasClean ? 'disconnected' : 'failed'
          if (!ev.wasClean && !entry.state.lastError) {
            entry.state.lastError = ev.reason || `Stream closed (code ${ev.code})`
          }
        }
      }
    } catch (err) {
      entry.state.connected = false
      entry.state.connectionState = 'failed'
      entry.state.lastError = err instanceof Error ? err.message : 'Failed to open WebSocket stream'
    }
  }

  private async handleOuterWsBinaryFrame(
    entry: InternalWebPane,
    ws: WebSocket,
    rawBytes: Uint8Array,
  ): Promise<void> {
    const decoded = decodeMhssFrame(rawBytes)
    if (!decoded) return
    const frameEpoch = Number(decoded.accountEpoch)
    const frameStreamId = bytesToUuid(decoded.streamIdBytes)
    const frameGen = Number(decoded.outputGeneration)

    // 1. Outer Ready: learn authoritative (wireAccountEpoch, streamId) and immediately
    //    initiate browser ephemeral P-256 ECDH CipherHandshake!
    if (decoded.kind === StreamFrameKind.Ready) {
      entry.state.wireAccountEpoch = frameEpoch
      entry.state.streamId = frameStreamId
      entry.state.outputGeneration = Math.max(1, frameGen)
      entry.state.wireReady = true
      entry.state.e2eeReady = false
      entry.state.connectionState = 'connecting'
      entry.state.lastError = null
      try {
        const keypair = await generateEphemeralE2eeKeypair()
        if (entry.disposed || entry.ws !== ws) return
        entry.e2eeKeypair = keypair
        const clientHello: CipherHandshakePayload = {
          role: 'client',
          pub_key_b64: keypair.pubKeyB64,
          nonce_b64: keypair.nonceB64,
        }
        const helloFrame = encodeMhssFrame(
          StreamFrameKind.CipherHandshake,
          frameEpoch,
          frameStreamId,
          0,
          this.encoder.encode(JSON.stringify(clientHello)),
        )
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(helloFrame)
        }
      } catch (err) {
        this.failClosedStream(
          entry,
          ws,
          err instanceof Error ? err.message : 'Failed to initialize browser WebCrypto E2EE handshake',
        )
      }
      return
    }

    // 2. Outer transport Error / Close
    if (decoded.kind === StreamFrameKind.Error) {
      const msg = new TextDecoder('utf-8', { fatal: false }).decode(decoded.payload).trim()
      entry.state.connectionState = 'failed'
      entry.state.connected = false
      entry.state.lastError = msg || 'Session stream error'
      return
    }

    if (decoded.kind === StreamFrameKind.Close) {
      const msg = new TextDecoder('utf-8', { fatal: false }).decode(decoded.payload).trim()
      entry.state.connected = false
      entry.state.wireReady = false
      entry.state.e2eeReady = false
      entry.state.grantedLease = null
      entry.state.connectionState = 'disconnected'
      if (msg) entry.state.lastError = msg
      return
    }

    if (!entry.state.wireReady || frameStreamId !== entry.state.streamId) {
      entry.state.droppedStaleFrames += 1
      return
    }

    // 3. Outer CipherHandshake from Agent -> establish bidirectional AES-256-GCM keys!
    if (decoded.kind === StreamFrameKind.CipherHandshake) {
      if (!entry.e2eeKeypair || entry.e2eeChannel) {
        this.failClosedStream(entry, ws, 'Unexpected or duplicate CipherHandshake frame')
        return
      }
      try {
        const parsed = JSON.parse(
          new TextDecoder('utf-8', { fatal: false }).decode(decoded.payload),
        ) as CipherHandshakePayload
        const channel = await establishSessionE2eeChannel({
          clientKeypair: entry.e2eeKeypair,
          agentHandshake: parsed,
          streamId: entry.state.streamId,
          sessionId: entry.state.sessionId,
          mode: entry.streamMode,
          peerAuthKey: entry.peerAuthKey,
        })
        if (entry.disposed || entry.ws !== ws) return
        entry.e2eeChannel = channel
        entry.state.e2eeReady = true
        entry.state.peerAuthVerified = channel.peerAuthVerified
        entry.state.connected = true
        entry.state.reconnecting = false
        entry.state.connectionState = 'ready'
        entry.state.lastError = null
        this.flushPendingInput(entry)
        if (entry.pendingResize || entry.state.grantedLease) {
          this.sendWriterResizeFrame(entry)
        }
      } catch (err) {
        this.failClosedStream(
          entry,
          ws,
          err instanceof Error ? err.message : 'E2EE CipherHandshake verification failed',
        )
      }
      return
    }

    // 4. Outer CipherPayload -> decrypt with key_s2c (enforcing dir=2 & strict monotonic seq)
    //    and dispatch inner SessionStreamFrame!
    if (decoded.kind === StreamFrameKind.CipherPayload) {
      if (!entry.e2eeChannel || !entry.state.e2eeReady) {
        this.failClosedStream(entry, ws, 'Received CipherPayload before E2EE handshake completed')
        return
      }
      try {
        const { plaintext } = await entry.e2eeChannel.decryptAgentPayload(decoded.payload)
        if (entry.disposed || entry.ws !== ws) return
        const inner = decodeMhssFrame(plaintext)
        if (!inner) {
          this.failClosedStream(entry, ws, 'Malformed inner MHSS frame inside CipherPayload')
          return
        }
        this.dispatchDecryptedInnerFrame(entry, ws, inner)
      } catch (err) {
        this.failClosedStream(
          entry,
          ws,
          err instanceof Error ? err.message : 'E2EE CipherPayload authentication failed',
        )
      }
      return
    }

    // Never accept unencrypted Output / SnapshotBarrier / Control frames over WSS!
    entry.state.droppedStaleFrames += 1
  }

  private dispatchDecryptedInnerFrame(
    entry: InternalWebPane,
    ws: WebSocket,
    inner: DecodedMhssFrame,
  ): void {
    const innerEpoch = Number(inner.accountEpoch)
    const innerStreamId = bytesToUuid(inner.streamIdBytes)
    const innerGen = Number(inner.outputGeneration)

    if (inner.kind === StreamFrameKind.Output && inner.payload.byteLength >= 8) {
      const dv = new DataView(inner.payload.buffer, inner.payload.byteOffset, inner.payload.byteLength)
      const startOffset = Number(dv.getBigUint64(0, false))
      this.ingestOutputChunk(
        entry.state.sessionId,
        innerEpoch,
        innerStreamId,
        innerGen,
        startOffset,
        inner.payload.subarray(8),
      )
      return
    }

    if (inner.kind === StreamFrameKind.SnapshotBarrier) {
      try {
        const parsed = JSON.parse(
          new TextDecoder('utf-8', { fatal: false }).decode(inner.payload),
        ) as {
          barrier_seq: number
          at_offset: number
          cols: number
          rows: number
          state_b64: string
          parser_carry_b64?: string
        }
        this.installSnapshotBarrier(
          entry.state.sessionId,
          innerEpoch,
          innerStreamId,
          innerGen,
          parsed,
        )
      } catch {
        /* ignore malformed barrier */
      }
      return
    }

    if (inner.kind === StreamFrameKind.InputAck && inner.payload.byteLength === 16) {
      const dv = new DataView(inner.payload.buffer, inner.payload.byteOffset, inner.payload.byteLength)
      const writtenOffset = Number(dv.getBigUint64(0, false))
      const ptyCommitMs = dv.getUint32(8, false) / 100
      const localSchedMs = dv.getUint32(12, false) / 100
      if (entry.state.grantedLease) {
        entry.state.grantedLease.confirmedInputOffset = Math.max(
          entry.state.grantedLease.confirmedInputOffset,
          writtenOffset,
        )
      }
      if (entry.session.latency) {
        entry.session.latency.pty_commit_ms = ptyCommitMs
        entry.session.latency.local_sched_ms = localSchedMs
      }
      return
    }

    if (inner.kind === StreamFrameKind.Control) {
      try {
        const ctrl = JSON.parse(
          new TextDecoder('utf-8', { fatal: false }).decode(inner.payload),
        ) as Record<string, unknown>
        if (ctrl.op === 'lease_grant') {
          const writerGen = typeof ctrl.writer_gen === 'number' ? ctrl.writer_gen : null
          const bindingGen = typeof ctrl.binding_gen === 'number' ? ctrl.binding_gen : null
          const bindingId = typeof ctrl.binding_id === 'string' ? ctrl.binding_id.trim() : ''
          const confirmedOffset =
            typeof ctrl.confirmed_input_offset === 'number' ? ctrl.confirmed_input_offset : 0
          if (writerGen !== null && bindingGen !== null && isValidUuid(bindingId)) {
            const lease: GrantedWriterLease = {
              writerGen,
              bindingGen,
              bindingId,
              confirmedInputOffset: confirmedOffset,
            }
            entry.awaitingLeaseGrant = false
            entry.state.grantedLease = lease
            entry.state.writerGen = lease.writerGen
            entry.state.bindingGen = lease.bindingGen
            entry.state.bindingId = lease.bindingId
            entry.state.role = 'writer'
            entry.term.options.cursorBlink = true
            this.flushPendingInput(entry)
            if (entry.pendingResize) {
              this.sendWriterResizeFrame(entry)
            }
          }
        } else if (ctrl.op === 'latency_telemetry' && entry.session.latency) {
          if (typeof ctrl.local_sched_ms === 'number') {
            entry.session.latency.local_sched_ms = ctrl.local_sched_ms
          }
          if (typeof ctrl.transport_rtt_ms === 'number') {
            entry.session.latency.transport_rtt_ms = ctrl.transport_rtt_ms
          }
          if (typeof ctrl.pty_commit_ms === 'number') {
            entry.session.latency.pty_commit_ms = ctrl.pty_commit_ms
          }
        }
      } catch {
        /* ignore malformed control payload */
      }
      return
    }

    if (inner.kind === StreamFrameKind.Error) {
      const msg = new TextDecoder('utf-8', { fatal: false }).decode(inner.payload).trim()
      entry.state.connectionState = 'failed'
      entry.state.connected = false
      entry.state.lastError = msg || 'Session stream error'
      return
    }

    if (inner.kind === StreamFrameKind.Close) {
      const msg = new TextDecoder('utf-8', { fatal: false }).decode(inner.payload).trim()
      entry.state.connected = false
      entry.state.wireReady = false
      entry.state.e2eeReady = false
      entry.state.grantedLease = null
      entry.state.connectionState = 'disconnected'
      if (msg) entry.state.lastError = msg
      try {
        ws.close()
      } catch {
        /* ignore */
      }
    }
  }

  private failClosedStream(entry: InternalWebPane, ws: WebSocket, reason: string): void {
    entry.state.connected = false
    entry.state.wireReady = false
    entry.state.e2eeReady = false
    entry.state.grantedLease = null
    entry.e2eeChannel = null
    entry.e2eeKeypair = null
    entry.state.connectionState = 'failed'
    entry.state.lastError = reason
    try {
      ws.close()
    } catch {
      /* ignore */
    }
  }

  /**
   * Encrypt an inner `SessionStreamFrame` (`Input` / `Control`)
   * with `key_c2s` and transmit strictly inside outer `CipherPayload(dir=1, seq, ct)`.
   * Serialized on `entry.outboundChain` so `seq` order is strictly monotonic.
   */
  private sendEncryptedInnerFrame(
    entry: InternalWebPane,
    innerKind: StreamFrameKind,
    wireAccountEpoch: number,
    streamId: string,
    outputGeneration: number,
    innerPayload: Uint8Array,
  ): void {
    const ws = entry.ws
    const channel = entry.e2eeChannel
    if (
      entry.disposed ||
      !ws ||
      ws.readyState !== WebSocket.OPEN ||
      !entry.state.wireReady ||
      !entry.state.e2eeReady ||
      !channel ||
      !streamId
    ) {
      return
    }
    const innerWire = encodeMhssFrame(
      innerKind,
      wireAccountEpoch,
      streamId,
      outputGeneration,
      innerPayload,
    )
    entry.outboundChain = entry.outboundChain.then(async () => {
      if (
        entry.disposed ||
        entry.ws !== ws ||
        entry.e2eeChannel !== channel ||
        ws.readyState !== WebSocket.OPEN
      ) {
        return
      }
      try {
        const { payload: cipherBody } = await channel.encryptClientFrame(innerWire)
        if (entry.disposed || entry.ws !== ws || ws.readyState !== WebSocket.OPEN) {
          return
        }
        const outerWire = encodeMhssFrame(
          StreamFrameKind.CipherPayload,
          wireAccountEpoch,
          streamId,
          0,
          cipherBody,
        )
        ws.send(outerWire)
      } catch (err) {
        this.failClosedStream(
          entry,
          ws,
          err instanceof Error ? err.message : 'E2EE outbound encryption failed',
        )
      }
    })
  }

  private flushPendingInput(entry: InternalWebPane): void {
    if (
      entry.disposed ||
      !entry.state.wireReady ||
      !entry.state.e2eeReady ||
      !entry.e2eeChannel ||
      (entry.awaitingLeaseGrant && entry.state.grantedLease === null) ||
      entry.state.wireAccountEpoch === null ||
      !entry.state.streamId ||
      !entry.ws ||
      entry.ws.readyState !== WebSocket.OPEN
    ) {
      return
    }
    const queued = entry.pendingInputQueue.splice(0)
    for (const chunk of queued) {
      this.sendEncryptedInnerFrame(
        entry,
        StreamFrameKind.Input,
        entry.state.wireAccountEpoch,
        entry.state.streamId,
        entry.state.outputGeneration,
        chunk,
      )
    }
  }

  private sendBinaryInput(entry: InternalWebPane, bytes: Uint8Array): void {
    if (bytes.byteLength === 0) return
    const leaseReadyForInput = !entry.awaitingLeaseGrant || entry.state.grantedLease !== null
    if (
      entry.ws &&
      entry.ws.readyState === WebSocket.OPEN &&
      entry.state.wireReady &&
      entry.state.e2eeReady &&
      entry.e2eeChannel &&
      leaseReadyForInput &&
      entry.state.wireAccountEpoch !== null &&
      entry.state.streamId
    ) {
      this.sendEncryptedInnerFrame(
        entry,
        StreamFrameKind.Input,
        entry.state.wireAccountEpoch,
        entry.state.streamId,
        entry.state.outputGeneration,
        bytes,
      )
      return
    }
    // NEVER send plaintext Input over WSS, and keep keyboard input fenced on a takeover
    // replacement socket until E2EE handshake AND authoritative LeaseGrant complete!
    if (
      (entry.ws || entry.connectLiveWs) &&
      (!entry.state.wireReady || !entry.state.e2eeReady || !leaseReadyForInput) &&
      entry.pendingInputQueue.length < MAX_PENDING_INPUT_CHUNKS
    ) {
      entry.pendingInputQueue.push(bytes)
    }
  }

  public sendCreditAck(
    entry: InternalWebPane,
    wireAccountEpoch: number,
    streamId: string,
    outputGeneration: number,
    creditBytes: number,
  ): void {
    if (entry.ws && entry.ws.readyState === WebSocket.OPEN && entry.state.wireReady && streamId) {
      const payload = new Uint8Array(4)
      new DataView(payload.buffer).setUint32(0, creditBytes, false)
      entry.ws.send(
        encodeMhssFrame(
          StreamFrameKind.CreditReplenish,
          wireAccountEpoch,
          streamId,
          outputGeneration,
          payload,
        ),
      )
    }
  }

  /**
   * Send `SnapshotBarrierAck` (`kind = 9`, 8-byte big-endian `u64` barrier_seq —
   * zero terminal content) as an outer non-plaintext flow-control frame so Watch
   * and Replay connections clear snapshot barriers cleanly through the relay's
   * read-only `CipherPayload` block (Board C #6 / Board B #6).
   */
  public sendSnapshotBarrierAck(
    entry: InternalWebPane,
    wireAccountEpoch: number,
    streamId: string,
    outputGeneration: number,
    barrierSeq: number,
  ): void {
    if (entry.ws && entry.ws.readyState === WebSocket.OPEN && entry.state.wireReady && streamId) {
      const ackPayload = new Uint8Array(8)
      new DataView(ackPayload.buffer).setBigUint64(0, BigInt(barrierSeq), false)
      entry.ws.send(
        encodeMhssFrame(
          StreamFrameKind.SnapshotBarrierAck,
          wireAccountEpoch,
          streamId,
          outputGeneration,
          ackPayload,
        ),
      )
    }
  }

  private sendWriterResizeFrame(entry: InternalWebPane): void {
    // Board C P2 #2 / #9: NEVER fabricate a `web-...` binding ID!
    // Emit Resize ONLY inside E2EE CipherPayload using the authoritative
    // agent/server-granted UUID `binding_id` from `grantedLease`!
    if (entry.disposed || entry.state.role !== 'writer') {
      return
    }
    const lease = entry.state.grantedLease
    if (
      !entry.ws ||
      entry.ws.readyState !== WebSocket.OPEN ||
      !entry.state.wireReady ||
      !entry.state.e2eeReady ||
      !entry.e2eeChannel ||
      entry.state.wireAccountEpoch === null ||
      !entry.state.streamId ||
      !lease ||
      !isValidUuid(lease.bindingId)
    ) {
      entry.pendingResize = true
      return
    }
    entry.pendingResize = false
    const payload = this.encoder.encode(
      JSON.stringify({
        op: 'resize',
        writer_gen: lease.writerGen,
        binding_gen: lease.bindingGen,
        binding_id: lease.bindingId,
        resize_seq: entry.state.resizeSeq,
        cols: entry.state.cols,
        rows: entry.state.rows,
      }),
    )
    this.sendEncryptedInnerFrame(
      entry,
      StreamFrameKind.Control,
      entry.state.wireAccountEpoch,
      entry.state.streamId,
      entry.state.outputGeneration,
      payload,
    )
  }

  private isWireFrameValid(
    entry: InternalWebPane,
    wireEpoch: number,
    streamId: string,
    outputGeneration: number,
  ): boolean {
    if (entry.disposed) return false
    if (entry.state.accountEpoch !== this.reactiveState.accountEpoch) return false
    const expectedEpoch = entry.state.wireAccountEpoch ?? entry.state.accountEpoch
    if (wireEpoch !== expectedEpoch) return false
    if (!entry.state.streamId || streamId !== entry.state.streamId) return false
    if (outputGeneration < entry.state.outputGeneration) return false
    return true
  }

  public ingestOutputChunk(
    sessionId: string,
    wireAccountEpoch: number,
    streamId: string,
    outputGeneration: number,
    startOffset: number,
    bytes: Uint8Array,
  ): boolean {
    const entry = this.internal.get(sessionId)
    if (!entry || entry.disposed) return false
    if (!this.isWireFrameValid(entry, wireAccountEpoch, streamId, outputGeneration)) {
      entry.state.droppedStaleFrames += 1
      return false
    }

    if (entry.state.barrierPending) {
      entry.postBarrierQueue.push({ outputGeneration, startOffset, bytes })
      return true
    }

    this.writeChunkWithCreditAck(entry, wireAccountEpoch, streamId, outputGeneration, bytes)
    return true
  }

  private writeChunkWithCreditAck(
    entry: InternalWebPane,
    wireAccountEpoch: number,
    streamId: string,
    outputGeneration: number,
    bytes: Uint8Array,
  ): void {
    const byteLen = bytes.byteLength
    if (byteLen === 0) return
    let payload: Uint8Array | string = bytes
    if (entry.state.role !== 'writer') {
      // Board C P2 #4 & #5: per-pane UTF-8 decoder + stateful incremental sanitizer!
      const text = entry.decoder.decode(bytes, { stream: true })
      payload = entry.sanitizer.push(text).sanitized
    }
    entry.term.write(payload, () => {
      if (!this.isWireFrameValid(entry, wireAccountEpoch, streamId, outputGeneration)) {
        return
      }
      entry.state.ackedBytes += byteLen
      this.sendCreditAck(entry, wireAccountEpoch, streamId, outputGeneration, byteLen)
    })
  }

  public installSnapshotBarrier(
    sessionId: string,
    wireAccountEpoch: number,
    streamId: string,
    outputGeneration: number,
    barrier: {
      barrier_seq: number
      at_offset: number
      cols: number
      rows: number
      state_b64: string
      parser_carry_b64?: string
    },
  ): boolean {
    const entry = this.internal.get(sessionId)
    if (!entry || entry.disposed) return false
    if (!this.isWireFrameValid(entry, wireAccountEpoch, streamId, outputGeneration)) {
      entry.state.droppedStaleFrames += 1
      return false
    }
    // Reset per-pane decoder & sanitizer on generation/barrier reset (Board C P2 #5).
    entry.decoder = new TextDecoder('utf-8', { fatal: false })
    entry.sanitizer.reset()

    entry.state.outputGeneration = outputGeneration
    entry.state.barrierPending = true
    entry.postBarrierQueue = entry.postBarrierQueue.filter(
      (i) => i.outputGeneration >= outputGeneration && i.startOffset >= barrier.at_offset,
    )
    if (barrier.cols > 0 && barrier.rows > 0 && barrier.cols <= 512 && barrier.rows <= 256) {
      entry.term.resize(barrier.cols, barrier.rows)
      entry.state.cols = barrier.cols
      entry.state.rows = barrier.rows
    }

    // Board C P2 #6: decode base64 snapshots into Uint8Array bytes (NEVER UTF-16 `atob()` binary string!).
    const stateBytes = decodeBase64ToBytes(barrier.state_b64 || '')
    const carryBytes = decodeBase64ToBytes(barrier.parser_carry_b64 || '')
    let payload: Uint8Array | string
    if (entry.state.role === 'writer') {
      const resetPrefix = new Uint8Array([0x1b, 0x63]) // ESC c
      const combined = new Uint8Array(resetPrefix.length + stateBytes.length + carryBytes.length)
      combined.set(resetPrefix, 0)
      combined.set(stateBytes, resetPrefix.length)
      combined.set(carryBytes, resetPrefix.length + stateBytes.length)
      payload = combined
    } else {
      const snapDecoder = new TextDecoder('utf-8', { fatal: false })
      const decodedText =
        snapDecoder.decode(stateBytes, { stream: true }) +
        snapDecoder.decode(carryBytes, { stream: false })
      payload = sanitizeReplayOutput(`\x1bc${decodedText}`).sanitized
    }

    entry.term.write(payload, () => {
      if (!this.isWireFrameValid(entry, wireAccountEpoch, streamId, outputGeneration)) {
        return
      }
      entry.state.barrierPending = false
      if (entry.ws && entry.ws.readyState === WebSocket.OPEN && entry.state.wireReady && entry.state.e2eeReady) {
        this.sendSnapshotBarrierAck(
          entry,
          wireAccountEpoch,
          streamId,
          outputGeneration,
          barrier.barrier_seq,
        )
      }
      const queued = entry.postBarrierQueue.splice(0)
      for (const item of queued) {
        if (item.outputGeneration >= outputGeneration && item.startOffset >= barrier.at_offset) {
          this.writeChunkWithCreditAck(
            entry,
            wireAccountEpoch,
            streamId,
            item.outputGeneration,
            item.bytes,
          )
        }
      }
    })
    return true
  }

  public attachViewport(sessionId: string, container: HTMLElement): () => void {
    const entry = this.internal.get(sessionId)
    if (!entry || entry.disposed) return () => {}
    if (entry.hostEl.parentElement !== container) {
      container.replaceChildren(entry.hostEl)
      entry.mountedParent = container
    }
    if (!entry.term.element) {
      try {
        entry.term.open(entry.hostEl)
      } catch {
        /* jsdom fallback */
      }
    }
    entry.state.visible = true
    this.reconcileWebgl(entry)
    this.fitIfWriter(sessionId, container)
    return () => {
      if (entry.disposed) return
      entry.state.visible = false
      this.disposeWebgl(entry)
      if (entry.hostEl.parentElement === container) {
        container.removeChild(entry.hostEl)
        entry.mountedParent = null
      }
    }
  }

  private disposeWebgl(entry: InternalWebPane): void {
    if (entry.webglLossDispose) {
      entry.webglLossDispose()
      entry.webglLossDispose = null
    }
    if (entry.webglAddon) {
      try {
        entry.webglAddon.dispose()
      } catch {
        /* ignore */
      }
      entry.webglAddon = null
    }
    if (entry.state.rendererMode === 'webgl') entry.state.rendererMode = 'dom'
    this.updateWebglCounter()
  }

  private updateWebglCounter(): void {
    let n = 0
    for (const p of this.internal.values()) if (p.webglAddon) n += 1
    this.reactiveState.activeWebglContexts = n
  }

  private reconcileWebgl(entry: InternalWebPane): void {
    if (!entry.state.visible || entry.state.webglFallbackReason) {
      this.disposeWebgl(entry)
      return
    }
    if (entry.webglAddon) return
    for (const other of this.internal.values()) {
      if (other !== entry && !other.state.visible && other.webglAddon) {
        this.disposeWebgl(other)
      }
    }
    if (this.reactiveState.activeWebglContexts >= MAX_WEBGL_CONTEXTS) return
    try {
      const addon = new WebglAddon()
      const disp = addon.onContextLoss(() => {
        this.handleWebglContextLoss(entry.state.sessionId)
      })
      entry.term.loadAddon(addon)
      entry.webglAddon = addon
      entry.webglLossDispose = () => disp.dispose()
      entry.state.rendererMode = 'webgl'
      this.updateWebglCounter()
    } catch {
      entry.state.rendererMode = 'dom'
    }
  }

  public handleWebglContextLoss(sessionId: string): void {
    const entry = this.internal.get(sessionId)
    if (!entry || entry.disposed) return
    this.disposeWebgl(entry)
    entry.state.rendererMode = 'dom'
    entry.state.webglFallbackReason = 'webglcontextlost'
  }

  public fitIfWriter(sessionId: string, container?: HTMLElement | null): boolean {
    const entry = this.internal.get(sessionId)
    if (!entry || entry.disposed || !entry.state.visible) return false
    const el = container ?? entry.mountedParent
    if (!el || el.clientWidth <= 0 || el.clientHeight <= 0) return false
    try {
      const dims = entry.fitAddon.proposeDimensions()
      if (!dims || dims.cols <= 0 || dims.rows <= 0) return false
      if (entry.state.role !== 'writer') return false
      const cols = Math.max(20, Math.min(512, dims.cols))
      const rows = Math.max(6, Math.min(256, dims.rows))
      if (cols === entry.state.cols && rows === entry.state.rows) return false
      entry.term.resize(cols, rows)
      entry.state.cols = cols
      entry.state.rows = rows
      entry.state.resizeSeq += 1
      this.sendWriterResizeFrame(entry)
      return true
    } catch {
      return false
    }
  }

  public searchInPane(sessionId: string, term: string, direction: 'next' | 'prev' = 'next'): boolean {
    const entry = this.internal.get(sessionId)
    if (!entry || entry.disposed || !term.trim()) return false
    try {
      return direction === 'next' ? entry.searchAddon.findNext(term) : entry.searchAddon.findPrevious(term)
    } catch {
      return false
    }
  }

  public setActiveTab(sessionId: string): void {
    this.reactiveState.activeTabId = sessionId
    if (this.reactiveState.splitTabId === sessionId) this.reactiveState.splitTabId = null
  }

  public setSplitTab(sessionId: string | null): void {
    if (sessionId && sessionId === this.reactiveState.activeTabId) return
    this.reactiveState.splitTabId = sessionId
  }

  public closeTab(sessionId: string): void {
    const entry = this.internal.get(sessionId)
    if (entry) {
      this.teardownPane(entry)
      this.internal.delete(sessionId)
    }
    delete this.reactiveState.panes[sessionId]
    this.reactiveState.openTabIds = this.reactiveState.openTabIds.filter((id) => id !== sessionId)
    if (this.reactiveState.splitTabId === sessionId) this.reactiveState.splitTabId = null
    if (this.reactiveState.activeTabId === sessionId) {
      this.reactiveState.activeTabId = this.reactiveState.openTabIds[0] ?? null
    }
  }

  private teardownPane(entry: InternalWebPane): void {
    if (entry.disposed) return
    entry.disposed = true
    entry.pendingInputQueue = []
    entry.postBarrierQueue = []
    entry.e2eeKeypair = null
    entry.e2eeChannel = null
    entry.state.grantedLease = null
    entry.sanitizer.reset()
    this.disposeWebgl(entry)
    try {
      entry.ws?.close()
    } catch {
      /* ignore */
    }
    entry.ws = null
    if (entry.hostEl.parentElement) entry.hostEl.parentElement.removeChild(entry.hostEl)
    try {
      entry.term.dispose()
    } catch {
      /* ignore */
    }
  }
}

export const webTerminalStreamManager = new WebTerminalStreamManager()
