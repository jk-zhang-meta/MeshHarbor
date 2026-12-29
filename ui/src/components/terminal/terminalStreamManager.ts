// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Route-independent Web TerminalStreamManager over Phase 3 bounded WSS bridge
 * (`/api/tenant/{tid}/ssh-directory/sessions/{sid}/stream`).
 *
 * Implements the exact `"MHSS"` 44-byte binary frame wire protocol:
 * - `(accountEpoch, streamId, outputGeneration)` fencing with immediate
 *   disposal on tenant/account switch or logout.
 * - Byte-fenced `xterm.write(chunk, cb)` credit replenishment.
 * - Explicit async `SnapshotBarrier` write barrier.
 * - Separate UTF-8 `onData` (IME + bracketed paste) vs raw byte `onBinary`.
 * - Visible-pane WebGL context pooling (`<= 2` active contexts) + `webglcontextlost`
 *   automatic DOM renderer fallback.
 * - Writer-only safe Resize (`cols > 0 && rows > 0`).
 */
import { reactive } from 'vue'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import { SearchAddon } from '@xterm/addon-search'
import { WebLinksAddon } from '@xterm/addon-web-links'
import { WebglAddon } from '@xterm/addon-webgl'
import { buildSessionStreamWsUrl, type WebTerminalSession } from '@/api/terminal'
import { sanitizeReplayOutput } from './replaySanitizer'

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

export interface WebPaneState {
  sessionId: string
  deviceName: string
  title: string
  role: 'writer' | 'observer'
  accountEpoch: number
  streamId: string
  outputGeneration: number
  cols: number
  rows: number
  resizeSeq: number
  connected: boolean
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
  disposed: boolean
}

const MAX_WEBGL_CONTEXTS = 2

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
  private decoder = new TextDecoder('utf-8', { fatal: false })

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
    opts?: { role?: 'writer' | 'observer'; inSplit?: boolean; connectLiveWs?: boolean },
  ): WebPaneState {
    const existing = this.internal.get(session.session_id)
    if (existing && !existing.disposed && existing.state.accountEpoch === this.reactiveState.accountEpoch) {
      if (opts?.role) existing.state.role = opts.role
      if (opts?.inSplit && this.reactiveState.activeTabId && this.reactiveState.activeTabId !== session.session_id) {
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
    const streamId =
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : `00000000-0000-4000-8000-${String(Date.now()).slice(-12).padStart(12, '0')}`
    const role: 'writer' | 'observer' =
      opts?.role ?? (session.connectivity_state === 'offline' ? 'observer' : 'writer')

    const hostEl = document.createElement('div')
    hostEl.className = 'mh-web-xterm-host'
    hostEl.style.width = '100%'
    hostEl.style.height = '100%'

    const term = new Terminal({
      cols: Math.max(40, Math.min(512, session.cols || 120)),
      rows: Math.max(12, Math.min(256, session.rows || 32)),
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
      deviceName: session.device_name,
      title: session.name || `${session.device_name} · ${session.short_id}`,
      role,
      accountEpoch: epoch,
      streamId,
      outputGeneration: 1,
      cols: session.cols || 120,
      rows: session.rows || 32,
      resizeSeq: 0,
      connected: session.connectivity_state === 'online',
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
    if (opts?.inSplit && this.reactiveState.activeTabId && this.reactiveState.activeTabId !== session.session_id) {
      this.reactiveState.splitTabId = session.session_id
    } else {
      this.reactiveState.activeTabId = session.session_id
    }

    // Seed initial tail preview immediately so user sees live context without blank flash.
    const banner = [
      `\x1b[1;36m● MeshHarbor Web Session\x1b[0m \x1b[90m${session.device_name} (${session.short_id}) · WSS Bounded Bridge\x1b[0m`,
      ...session.tail_lines,
      `\r\n\x1b[1;32m${session.remote_user}@${session.device_name}\x1b[0m:\x1b[1;34m${session.cwd ?? '~'}\x1b[0m$ `,
    ].join('\r\n')
    this.ingestOutputChunk(
      session.session_id,
      epoch,
      streamId,
      1,
      0,
      this.encoder.encode(banner),
    )

    if (opts?.connectLiveWs && typeof WebSocket !== 'undefined' && tenantId) {
      this.connectWebSocket(entry, tenantId, session)
    }

    return paneState
  }

  private connectWebSocket(entry: InternalWebPane, tenantId: string, session: WebTerminalSession): void {
    try {
      const wsUrl = buildSessionStreamWsUrl(
        tenantId,
        session.session_id,
        entry.state.role === 'writer' ? 'attach' : 'watch',
      )
      const ws = new WebSocket(wsUrl)
      ws.binaryType = 'arraybuffer'
      entry.ws = ws

      ws.onmessage = (ev) => {
        if (entry.disposed || !(ev.data instanceof ArrayBuffer)) return
        const decoded = decodeMhssFrame(new Uint8Array(ev.data))
        if (!decoded) return
        const frameEpoch = Number(decoded.accountEpoch)
        const frameStreamId = bytesToUuid(decoded.streamIdBytes)
        const frameGen = Number(decoded.outputGeneration)
        if (decoded.kind === StreamFrameKind.Output && decoded.payload.byteLength >= 8) {
          const dv = new DataView(
            decoded.payload.buffer,
            decoded.payload.byteOffset,
            decoded.payload.byteLength,
          )
          const startOffset = Number(dv.getBigUint64(0, false))
          this.ingestOutputChunk(
            entry.state.sessionId,
            frameEpoch,
            frameStreamId,
            frameGen,
            startOffset,
            decoded.payload.subarray(8),
          )
        } else if (decoded.kind === StreamFrameKind.SnapshotBarrier) {
          try {
            const parsed = JSON.parse(this.decoder.decode(decoded.payload)) as {
              barrier_seq: number
              at_offset: number
              cols: number
              rows: number
              state_b64: string
              parser_carry_b64?: string
            }
            this.installSnapshotBarrier(
              entry.state.sessionId,
              frameEpoch,
              frameStreamId,
              frameGen,
              parsed,
            )
          } catch {
            /* ignore malformed barrier */
          }
        }
      }
    } catch {
      /* gracefully remain in preview/disconnected state when WSS unavailable */
    }
  }

  private sendBinaryInput(entry: InternalWebPane, bytes: Uint8Array): void {
    if (entry.ws && entry.ws.readyState === WebSocket.OPEN) {
      const frame = encodeMhssFrame(
        StreamFrameKind.Input,
        entry.state.accountEpoch,
        entry.state.streamId,
        entry.state.outputGeneration,
        bytes,
      )
      entry.ws.send(frame)
    }
  }

  public sendCreditAck(
    entry: InternalWebPane,
    accountEpoch: number,
    streamId: string,
    outputGeneration: number,
    creditBytes: number,
  ): void {
    if (entry.ws && entry.ws.readyState === WebSocket.OPEN) {
      const payload = new Uint8Array(4)
      new DataView(payload.buffer).setUint32(0, creditBytes, false)
      entry.ws.send(
        encodeMhssFrame(
          StreamFrameKind.CreditReplenish,
          accountEpoch,
          streamId,
          outputGeneration,
          payload,
        ),
      )
    }
  }

  public ingestOutputChunk(
    sessionId: string,
    accountEpoch: number,
    streamId: string,
    outputGeneration: number,
    startOffset: number,
    bytes: Uint8Array,
  ): boolean {
    const entry = this.internal.get(sessionId)
    if (!entry || entry.disposed) return false
    if (
      accountEpoch !== this.reactiveState.accountEpoch ||
      accountEpoch !== entry.state.accountEpoch ||
      streamId !== entry.state.streamId ||
      outputGeneration < entry.state.outputGeneration
    ) {
      entry.state.droppedStaleFrames += 1
      return false
    }

    if (entry.state.barrierPending) {
      entry.postBarrierQueue.push({ outputGeneration, startOffset, bytes })
      return true
    }

    this.writeChunkWithCreditAck(entry, accountEpoch, streamId, outputGeneration, bytes)
    return true
  }

  private writeChunkWithCreditAck(
    entry: InternalWebPane,
    accountEpoch: number,
    streamId: string,
    outputGeneration: number,
    bytes: Uint8Array,
  ): void {
    const byteLen = bytes.byteLength
    if (byteLen === 0) return
    let payload: Uint8Array | string = bytes
    if (entry.state.role !== 'writer') {
      payload = sanitizeReplayOutput(this.decoder.decode(bytes, { stream: true })).sanitized
    }
    entry.term.write(payload, () => {
      if (
        entry.disposed ||
        accountEpoch !== this.reactiveState.accountEpoch ||
        streamId !== entry.state.streamId ||
        outputGeneration < entry.state.outputGeneration
      ) {
        return
      }
      entry.state.ackedBytes += byteLen
      this.sendCreditAck(entry, accountEpoch, streamId, outputGeneration, byteLen)
    })
  }

  public installSnapshotBarrier(
    sessionId: string,
    accountEpoch: number,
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
    if (
      accountEpoch !== this.reactiveState.accountEpoch ||
      streamId !== entry.state.streamId ||
      outputGeneration < entry.state.outputGeneration
    ) {
      entry.state.droppedStaleFrames += 1
      return false
    }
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
    const decoded = atob(barrier.state_b64 || '') + atob(barrier.parser_carry_b64 || '')
    const payload = entry.state.role === 'writer' ? `\x1bc${decoded}` : sanitizeReplayOutput(`\x1bc${decoded}`).sanitized
    entry.term.write(payload, () => {
      if (
        entry.disposed ||
        accountEpoch !== this.reactiveState.accountEpoch ||
        streamId !== entry.state.streamId
      ) {
        return
      }
      entry.state.barrierPending = false
      if (entry.ws && entry.ws.readyState === WebSocket.OPEN) {
        const ackPayload = new Uint8Array(8)
        new DataView(ackPayload.buffer).setBigUint64(0, BigInt(barrier.barrier_seq), false)
        entry.ws.send(
          encodeMhssFrame(
            StreamFrameKind.SnapshotBarrierAck,
            accountEpoch,
            streamId,
            outputGeneration,
            ackPayload,
          ),
        )
      }
      const queued = entry.postBarrierQueue.splice(0)
      for (const item of queued) {
        if (item.outputGeneration >= outputGeneration && item.startOffset >= barrier.at_offset) {
          this.writeChunkWithCreditAck(entry, accountEpoch, streamId, item.outputGeneration, item.bytes)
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
