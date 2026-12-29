// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Route-independent `TerminalStreamManager` living OUTSIDE `AppShell.tsx:191`.
 *
 * Architectural guarantees:
 * 1. Route Persistence: navigating `Terminal -> Devices -> VPN -> Terminal`
 *    preserves every open tab, split pane, live stream, `@xterm/xterm` instance,
 *    and scrollback buffer with ZERO reconnect!
 * 2. Strict `(accountEpoch, streamId, outputGeneration)` Fencing: any account
 *    switch or logout immediately disposes ALL streams, xterm instances, WebGL
 *    contexts, and tabs, and drops stale async frames & write callbacks!
 * 3. Byte-Fenced `xterm.write` Callback Flow Control: byte credits replenish
 *    ONLY inside `term.write(chunk, () => ackBytes(accountEpoch, streamId, outputGen, chunk.byteLength))`.
 * 4. Explicit Async Write Barrier on `SnapshotFrame`: pauses live application,
 *    advances `minOutputGeneration = G`, drops `< G`, applies deterministic
 *    snapshot restoration, acknowledges barrier ONLY in write callback, and
 *    flushes live chunks starting at `>= at_offset`.
 * 5. IME + Bracketed Paste + Separate `onBinary` vs UTF-8 `onData`.
 * 6. Visible-Pane WebGL Context Pooling + `webglcontextlost` Automatic DOM Fallback:
 *    attaches `@xterm/addon-webgl` ONLY to visible panes (max 2), disposes promptly
 *    on tab hide / route leave, and falls back seamlessly to DOM renderer on loss.
 * 7. Safe Resize: ONLY active Writer emits `Resize(resize_seq, cols, rows)` after
 *    layout/font settle (never `0x0`); Watchers never mutate PTY geometry!
 */
import { Terminal, type ITheme } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import { SearchAddon } from '@xterm/addon-search'
import { WebLinksAddon } from '@xterm/addon-web-links'
import { WebglAddon } from '@xterm/addon-webgl'
import {
  desktopApi,
  getAccountEpoch,
  getWireAuthEpoch,
  isTauriRuntime,
  syncWireAuthContext,
  type SnapshotBarrierData,
  type SshSessionSummary,
  type TerminalStreamFrameEvent,
  type TerminalStreamRole,
} from '@/platform'
import { readMockTerminalScenario } from '@/platform/mockTerminalData'
import { IncrementalReplaySanitizer, sanitizeReplayOutput } from './replaySanitizer'

export type TerminalRendererMode = 'webgl' | 'dom'

export interface ManagedPaneSnapshot {
  sessionId: string
  agentId: string
  hostIncarnation: string
  deviceName: string
  title: string
  role: TerminalStreamRole
  accountEpoch: number
  streamId: string
  outputGeneration: number
  writerGen: number
  bindingGen: number
  bindingId: string
  resizeSeq: number
  cols: number
  rows: number
  connected: boolean
  reconnecting: boolean
  visible: boolean
  rendererMode: TerminalRendererMode
  webglFallbackReason: string | null
  barrierPending: boolean
  ackedBytes: number
  inflightBytes: number
  droppedStaleFrames: number
  droppedStaleCallbacks: number
  lastLatencyMs: number | null
  lastError: string | null
  imeComposing: boolean
}

export interface TerminalWorkspaceState {
  accountEpoch: number
  openTabIds: string[]
  activeTabId: string | null
  splitTabId: string | null
  panes: Record<string, ManagedPaneSnapshot>
  activeWebglContexts: number
}

export interface StreamTransportBridge {
  openStream(input: {
    accountEpoch: number
    agentId: string
    sessionId: string
    hostIncarnation: string
    role: TerminalStreamRole
    initialCreditBytes: number
  }): Promise<{ streamId: string; outputGeneration: number }>
  sendInput(
    accountEpoch: number,
    streamId: string,
    outputGeneration: number,
    bytes: Uint8Array,
  ): Promise<void>
  ackBytes(
    accountEpoch: number,
    streamId: string,
    outputGeneration: number,
    creditBytes: number,
  ): Promise<void>
  ackSnapshotBarrier(
    accountEpoch: number,
    streamId: string,
    outputGeneration: number,
    barrierSeq: number,
  ): Promise<void>
  sendResize(
    accountEpoch: number,
    streamId: string,
    outputGeneration: number,
    payload: {
      writer_gen: number
      binding_gen: number
      binding_id: string
      resize_seq: number
      cols: number
      rows: number
    },
  ): Promise<void>
  closeStream(accountEpoch: number, streamId: string): Promise<void>
  disposeEpoch(reason: string): Promise<void>
}

interface PendingLiveChunk {
  outputGeneration: number
  startOffset: number
  bytes: Uint8Array
}

interface ManagedPaneInternal {
  snapshot: ManagedPaneSnapshot
  wireAuthEpoch: number
  term: Terminal
  fitAddon: FitAddon
  searchAddon: SearchAddon
  webLinksAddon: WebLinksAddon
  webglAddon: WebglAddon | null
  webglContextLossCleanup: (() => void) | null
  hostElement: HTMLDivElement
  mountedParent: HTMLElement | null
  postBarrierQueue: PendingLiveChunk[]
  decoder: TextDecoder
  sanitizer: IncrementalReplaySanitizer
  disposed: boolean
  inputBuffer: string
}

const MAX_VISIBLE_WEBGL_CONTEXTS = 2
const DEFAULT_CREDIT_WINDOW = 256 * 1024
const MAX_EARLY_BUFFERED_FRAMES_PER_STREAM = 256

export const SEQUOIA_DARK_XTERM_THEME: ITheme = {
  background: '#111216',
  foreground: '#e5e7eb',
  cursor: '#64b5ff',
  cursorAccent: '#111216',
  selectionBackground: 'rgba(10, 132, 255, 0.34)',
  black: '#1c1c21',
  red: '#ff6961',
  green: '#34d660',
  yellow: '#ffd60a',
  blue: '#64b5ff',
  magenta: '#bf5af2',
  cyan: '#64d2ff',
  white: '#e5e7eb',
  brightBlack: '#636366',
  brightRed: '#ff8a80',
  brightGreen: '#5ee37d',
  brightYellow: '#ffe55c',
  brightBlue: '#8cc9ff',
  brightMagenta: '#da8fff',
  brightCyan: '#8ce0ff',
  brightWhite: '#ffffff',
}

export const SEQUOIA_LIGHT_XTERM_THEME: ITheme = {
  background: '#16181d',
  foreground: '#f2f4f8',
  cursor: '#4ea4ff',
  cursorAccent: '#16181d',
  selectionBackground: 'rgba(0, 122, 255, 0.36)',
  black: '#1d1d22',
  red: '#ff6961',
  green: '#32d74b',
  yellow: '#ffd60a',
  blue: '#5ac8fa',
  magenta: '#bf5af2',
  cyan: '#64d2ff',
  white: '#f2f4f8',
  brightBlack: '#8e8e93',
  brightRed: '#ff8a80',
  brightGreen: '#5ce673',
  brightYellow: '#ffe55c',
  brightBlue: '#84d2ff',
  brightMagenta: '#da8fff',
  brightCyan: '#8ce0ff',
  brightWhite: '#ffffff',
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = ''
  const chunk = 0x8000
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk))
  }
  return btoa(binary)
}

function base64ToBytes(b64: string): Uint8Array {
  if (!b64) return new Uint8Array(0)
  const binary = atob(b64)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i)
  }
  return out
}

function createDefaultTransport(): StreamTransportBridge {
  return {
    async openStream(input) {
      if (isTauriRuntime() && desktopApi.terminal.openStream) {
        const res = await desktopApi.terminal.openStream({
          account_epoch: input.accountEpoch,
          desktop_auth_epoch: input.accountEpoch,
          agent_id: input.agentId,
          session_id: input.sessionId,
          host_incarnation: input.hostIncarnation,
          role: input.role,
          initial_credit_bytes: input.initialCreditBytes,
        })
        return { streamId: res.stream_id, outputGeneration: res.output_generation }
      }
      return {
        streamId: `mock-stream-${input.sessionId.slice(0, 8)}-${Date.now().toString(36)}`,
        outputGeneration: 1,
      }
    },
    async sendInput(accountEpoch, streamId, outputGeneration, bytes) {
      if (isTauriRuntime() && desktopApi.terminal.sendStreamInput) {
        await desktopApi.terminal.sendStreamInput(
          accountEpoch,
          streamId,
          outputGeneration,
          bytesToBase64(bytes),
        )
      }
    },
    async ackBytes(accountEpoch, streamId, outputGeneration, creditBytes) {
      if (isTauriRuntime() && desktopApi.terminal.ackStreamBytes) {
        await desktopApi.terminal.ackStreamBytes(
          accountEpoch,
          streamId,
          outputGeneration,
          creditBytes,
        )
      }
    },
    async ackSnapshotBarrier(accountEpoch, streamId, outputGeneration, barrierSeq) {
      if (isTauriRuntime() && desktopApi.terminal.ackSnapshotBarrier) {
        await desktopApi.terminal.ackSnapshotBarrier(
          accountEpoch,
          streamId,
          outputGeneration,
          barrierSeq,
        )
      }
    },
    async sendResize(accountEpoch, streamId, outputGeneration, payload) {
      if (isTauriRuntime() && desktopApi.terminal.sendStreamControl) {
        await desktopApi.terminal.sendStreamControl(accountEpoch, streamId, outputGeneration, {
          op: 'resize',
          ...payload,
        })
      }
    },
    async closeStream(accountEpoch, streamId) {
      if (isTauriRuntime() && desktopApi.terminal.closeStream) {
        await desktopApi.terminal.closeStream(accountEpoch, streamId)
      }
    },
    async disposeEpoch(reason) {
      if (isTauriRuntime() && desktopApi.terminal.disposeStreamEpoch) {
        await desktopApi.terminal.disposeStreamEpoch(reason)
      }
    },
  }
}

export class TerminalStreamManager {
  private accountEpoch: number
  private panes = new Map<string, ManagedPaneInternal>()
  private pendingOpens = new Map<string, Promise<ManagedPaneSnapshot>>()
  private earlyFrames = new Map<string, TerminalStreamFrameEvent[]>()
  private openTabIds: string[] = []
  private activeTabId: string | null = null
  private splitTabId: string | null = null
  private listeners = new Set<() => void>()
  private transport: StreamTransportBridge
  private tauriUnsub: (() => void) | null = null
  private tauriSubscribed = false
  private tauriSubscribePromise: Promise<void> | null = null
  private cachedSnapshot: TerminalWorkspaceState | null = null
  private encoder = new TextEncoder()
  private themeMode: 'light' | 'dark' = 'dark'

  constructor(transport?: StreamTransportBridge, initialEpoch?: number) {
    this.transport = transport ?? createDefaultTransport()
    this.accountEpoch = initialEpoch ?? getAccountEpoch()
  }

  public setTransport(transport: StreamTransportBridge): void {
    this.transport = transport
  }

  public setThemeMode(mode: 'light' | 'dark'): void {
    if (this.themeMode === mode) return
    this.themeMode = mode
    const theme = mode === 'dark' ? SEQUOIA_DARK_XTERM_THEME : SEQUOIA_LIGHT_XTERM_THEME
    for (const pane of this.panes.values()) {
      if (!pane.disposed) {
        pane.term.options.theme = theme
      }
    }
  }

  public subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener)
    return () => {
      this.listeners.delete(listener)
    }
  }

  public getSnapshot = (): TerminalWorkspaceState => {
    if (this.cachedSnapshot) return this.cachedSnapshot
    const panesObj: Record<string, ManagedPaneSnapshot> = {}
    let webglCount = 0
    for (const [id, internal] of this.panes.entries()) {
      panesObj[id] = { ...internal.snapshot }
      if (internal.webglAddon) webglCount += 1
    }
    this.cachedSnapshot = {
      accountEpoch: this.accountEpoch,
      openTabIds: [...this.openTabIds],
      activeTabId: this.activeTabId,
      splitTabId: this.splitTabId,
      panes: panesObj,
      activeWebglContexts: webglCount,
    }
    return this.cachedSnapshot
  }

  private emitChange(): void {
    this.cachedSnapshot = null
    for (const listener of this.listeners) {
      try {
        listener()
      } catch {
        /* isolate subscriber errors */
      }
    }
  }

  private async ensureTauriFrameListener(): Promise<void> {
    if (this.tauriSubscribed || !isTauriRuntime() || !desktopApi.terminal.subscribeStreamFrames) {
      return
    }
    if (this.tauriSubscribePromise) {
      return this.tauriSubscribePromise
    }
    // Board C P2 #2: await listener subscription BEFORE opening any stream so
    // early Ready / SnapshotBarrier / Close events are NEVER missed!
    this.tauriSubscribePromise = desktopApi.terminal
      .subscribeStreamFrames((ev) => {
        this.handleInboundFrameEvent(ev)
      })
      .then((unsub) => {
        this.tauriUnsub = unsub
        this.tauriSubscribed = true
      })
      .catch(() => {
        this.tauriSubscribed = false
        this.tauriSubscribePromise = null
      })
    return this.tauriSubscribePromise
  }

  /**
   * Immediately dispose ALL active streams, xterm instances, WebGL contexts,
   * tabs, and split panes when `accountEpoch` changes or user signs out.
   */
  public disposeForAccountEpoch(nextEpoch: number, reason = 'account_epoch_changed'): number {
    if (nextEpoch === this.accountEpoch && this.panes.size === 0 && this.pendingOpens.size === 0) {
      return 0
    }
    const disposedCount = this.panes.size
    this.accountEpoch = nextEpoch
    this.pendingOpens.clear()
    this.earlyFrames.clear()
    for (const pane of this.panes.values()) {
      this.teardownPane(pane, true)
    }
    this.panes.clear()
    this.openTabIds = []
    this.activeTabId = null
    this.splitTabId = null
    void this.transport.disposeEpoch(reason).catch(() => {})
    this.emitChange()
    return disposedCount
  }

  public isFenceValid(
    pane: ManagedPaneInternal,
    accountEpoch: number,
    streamId: string,
    outputGeneration: number,
  ): boolean {
    if (pane.disposed) return false
    const matchesLocal = accountEpoch === this.accountEpoch && accountEpoch === pane.snapshot.accountEpoch
    const matchesWire = accountEpoch === pane.wireAuthEpoch
    if (!matchesLocal && !matchesWire) {
      return false
    }
    if (pane.snapshot.accountEpoch !== this.accountEpoch) {
      return false
    }
    if (streamId !== pane.snapshot.streamId) return false
    if (outputGeneration < pane.snapshot.outputGeneration) return false
    return true
  }

  /**
   * Open or focus a session tab without reconnecting if already live in the
   * current `accountEpoch`. Deduplicates concurrent pending opens by
   * `(accountEpoch, sessionId)` (Board C P2 #1) and auto-reconnects if an
   * existing pane was closed (Board C P2 #3).
   */
  public async openOrFocusSession(
    session: SshSessionSummary,
    opts?: { role?: TerminalStreamRole; inSplit?: boolean; forceReconnect?: boolean },
  ): Promise<ManagedPaneSnapshot> {
    await this.ensureTauriFrameListener()
    const role: TerminalStreamRole = opts?.role ?? (session.connectivity_state === 'offline' ? 'observer' : 'writer')
    const existing = this.panes.get(session.session_id)
    if (
      existing &&
      !existing.disposed &&
      existing.snapshot.accountEpoch === this.accountEpoch &&
      !opts?.forceReconnect &&
      (existing.snapshot.connected || existing.snapshot.reconnecting)
    ) {
      existing.snapshot.role = role
      if (opts?.inSplit && this.activeTabId && this.activeTabId !== session.session_id) {
        this.splitTabId = session.session_id
      } else {
        this.activeTabId = session.session_id
      }
      if (!this.openTabIds.includes(session.session_id)) {
        this.openTabIds.push(session.session_id)
      }
      this.emitChange()
      return { ...existing.snapshot }
    }

    if (opts?.forceReconnect && existing) {
      this.teardownPane(existing, true)
      this.panes.delete(session.session_id)
    }

    const epochAtOpen = this.accountEpoch
    const pendingKey = `${epochAtOpen}:${session.session_id}`
    const inflight = this.pendingOpens.get(pendingKey)
    if (inflight && !opts?.forceReconnect) {
      const snap = await inflight
      if (opts?.inSplit && this.activeTabId && this.activeTabId !== session.session_id) {
        this.splitTabId = session.session_id
      } else if (this.panes.has(session.session_id)) {
        this.activeTabId = session.session_id
      }
      this.emitChange()
      return snap
    }

    const openTask = this.openSessionInternal(session, epochAtOpen, role, opts?.inSplit)
    this.pendingOpens.set(pendingKey, openTask)
    try {
      return await openTask
    } finally {
      if (this.pendingOpens.get(pendingKey) === openTask) {
        this.pendingOpens.delete(pendingKey)
      }
    }
  }

  /**
   * Perform a genuine epoch-fenced reconnect on a disconnected or reconnecting
   * pane (Board C P2 #3): closes any dead stream, opens a fresh stream under
   * the synchronized wire auth epoch, and preserves tab placement.
   */
  public async reconnectSession(
    session: SshSessionSummary,
    opts?: { role?: TerminalStreamRole; inSplit?: boolean },
  ): Promise<ManagedPaneSnapshot> {
    const existing = this.panes.get(session.session_id)
    const mountedParent = existing?.mountedParent ?? null
    const wasSplit = this.splitTabId === session.session_id
    const role = opts?.role ?? existing?.snapshot.role ?? 'writer'
    if (existing) {
      this.teardownPane(existing, true)
      this.panes.delete(session.session_id)
    }
    const snap = await this.openOrFocusSession(session, {
      role,
      inSplit: opts?.inSplit ?? wasSplit,
      forceReconnect: true,
    })
    if (mountedParent) {
      this.attachViewport(session.session_id, mountedParent)
    }
    return snap
  }

  private async openSessionInternal(
    session: SshSessionSummary,
    epochAtOpen: number,
    role: TerminalStreamRole,
    inSplit?: boolean,
  ): Promise<ManagedPaneSnapshot> {
    // Board C P1 #6: synchronize authoritative wire auth epoch from meshharbor-desktop
    // before opening stream so WebView reloads after native auth never mismatch!
    const wireCtx = isTauriRuntime() ? await syncWireAuthContext() : null
    const wireEpoch = wireCtx ? wireCtx.desktop_auth_epoch : isTauriRuntime() ? getWireAuthEpoch() : epochAtOpen

    if (epochAtOpen !== this.accountEpoch) {
      throw new Error('AccountEpochMismatch before terminal stream open')
    }

    const opened = await this.transport.openStream({
      accountEpoch: wireEpoch,
      agentId: session.agent_id,
      sessionId: session.session_id,
      hostIncarnation: session.host_incarnation,
      role,
      initialCreditBytes: DEFAULT_CREDIT_WINDOW,
    })

    // Strict fencing check: if accountEpoch advanced while opening, drop immediately!
    if (epochAtOpen !== this.accountEpoch) {
      this.earlyFrames.delete(opened.streamId)
      void this.transport.closeStream(wireEpoch, opened.streamId).catch(() => {})
      throw new Error('AccountEpochMismatch during terminal stream open')
    }

    // Deduplication safety: if another pane already registered cleanly for this session in the
    // same epoch, dispose the redundant stream immediately (Board C P2 #1).
    const racingExisting = this.panes.get(session.session_id)
    if (
      racingExisting &&
      !racingExisting.disposed &&
      racingExisting.snapshot.accountEpoch === this.accountEpoch &&
      racingExisting.snapshot.connected
    ) {
      this.earlyFrames.delete(opened.streamId)
      void this.transport.closeStream(wireEpoch, opened.streamId).catch(() => {})
      return { ...racingExisting.snapshot }
    }
    if (racingExisting) {
      this.teardownPane(racingExisting, true)
      this.panes.delete(session.session_id)
    }

    const hostElement = document.createElement('div')
    hostElement.className = 'mh-xterm-host h-full w-full'
    hostElement.setAttribute('data-session-id', session.session_id)

    const term = new Terminal({
      cols: Math.max(40, Math.min(512, session.cols || 120)),
      rows: Math.max(12, Math.min(256, session.rows || 34)),
      fontFamily: "var(--mh-font-mono), 'SF Mono', Menlo, Consolas, monospace",
      fontSize: 13,
      lineHeight: 1.32,
      cursorBlink: role === 'writer',
      scrollback: 5000,
      convertEol: false,
      allowProposedApi: true,
      theme: this.themeMode === 'dark' ? SEQUOIA_DARK_XTERM_THEME : SEQUOIA_LIGHT_XTERM_THEME,
    })

    const fitAddon = new FitAddon()
    const searchAddon = new SearchAddon()
    const webLinksAddon = new WebLinksAddon((_ev, uri) => {
      try {
        const parsed = new URL(uri)
        if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
          window.open(uri, '_blank', 'noopener,noreferrer')
        }
      } catch {
        /* ignore malformed link */
      }
    })
    term.loadAddon(fitAddon)
    term.loadAddon(searchAddon)
    term.loadAddon(webLinksAddon)

    const snapshot: ManagedPaneSnapshot = {
      sessionId: session.session_id,
      agentId: session.agent_id,
      hostIncarnation: session.host_incarnation,
      deviceName: session.device_name,
      title: session.name || `${session.device_name} · ${session.short_id}`,
      role,
      accountEpoch: epochAtOpen,
      streamId: opened.streamId,
      outputGeneration: opened.outputGeneration,
      writerGen: session.writer_gen,
      bindingGen: Math.max(1, session.writer_gen * 2),
      bindingId: `bind-${session.short_id}-${session.writer_gen}`,
      resizeSeq: 0,
      cols: session.cols || 120,
      rows: session.rows || 34,
      connected: session.connectivity_state === 'online',
      reconnecting: false,
      visible: false,
      rendererMode: 'dom',
      webglFallbackReason: null,
      barrierPending: false,
      ackedBytes: 0,
      inflightBytes: 0,
      droppedStaleFrames: 0,
      droppedStaleCallbacks: 0,
      lastLatencyMs: session.latency?.transport_rtt_ms ?? null,
      lastError: null,
      imeComposing: false,
    }

    const internal: ManagedPaneInternal = {
      snapshot,
      wireAuthEpoch: wireEpoch,
      term,
      fitAddon,
      searchAddon,
      webLinksAddon,
      webglAddon: null,
      webglContextLossCleanup: null,
      hostElement,
      mountedParent: null,
      postBarrierQueue: [],
      // Board C P2 #5: independent UTF-8 TextDecoder + IncrementalReplaySanitizer per pane!
      decoder: new TextDecoder('utf-8', { fatal: false }),
      sanitizer: new IncrementalReplaySanitizer(),
      disposed: false,
      inputBuffer: '',
    }

    // Separate UTF-8 onData (IME + bracketed paste preserved) vs raw byte onBinary!
    term.onData((data) => {
      if (internal.disposed || internal.snapshot.role !== 'writer') return
      const bytes = this.encoder.encode(data)
      this.handleLocalUserInput(internal, bytes, data)
    })

    term.onBinary((rawBinary) => {
      if (internal.disposed || internal.snapshot.role !== 'writer') return
      const bytes = new Uint8Array(rawBinary.length)
      for (let i = 0; i < rawBinary.length; i += 1) {
        bytes[i] = rawBinary.charCodeAt(i) & 0xff
      }
      this.handleLocalUserInput(internal, bytes)
    })

    this.panes.set(session.session_id, internal)
    if (!this.openTabIds.includes(session.session_id)) {
      this.openTabIds.push(session.session_id)
    }
    if (inSplit && this.activeTabId && this.activeTabId !== session.session_id) {
      this.splitTabId = session.session_id
    } else {
      this.activeTabId = session.session_id
    }

    // Board C P2 #2: drain any early inbound frames buffered while `openStream` resolved!
    const early = this.earlyFrames.get(opened.streamId)
    if (early && early.length > 0) {
      this.earlyFrames.delete(opened.streamId)
      for (const ev of early) {
        this.handleInboundFrameEvent(ev)
      }
    }

    // Seed initial live banner in mock/preview mode so xterm renders rich ANSI + CJK immediately.
    if (!isTauriRuntime()) {
      const bannerLines = [
        `\x1b[1;36m● MeshHarbor Durable Session\x1b[0m  \x1b[90m${session.device_name} (${session.short_id}) · ${
          session.carrier_kind === 'direct'
            ? `Direct ${session.carrier_rtt_ms ?? 14}ms`
            : session.carrier_kind
        }\x1b[0m`,
        ...(session.tail_lines ?? []).map((line) => line),
        `\r\n\x1b[1;32m${session.remote_user}@${session.device_name}\x1b[0m:\x1b[1;34m${session.cwd ?? '~'}\x1b[0m$ `,
      ].join('\r\n')
      this.ingestOutputFrame(
        session.session_id,
        epochAtOpen,
        opened.streamId,
        opened.outputGeneration,
        0,
        this.encoder.encode(bannerLines),
      )
      if (readMockTerminalScenario() === 'webgl-loss') {
        internal.snapshot.rendererMode = 'dom'
        internal.snapshot.webglFallbackReason = 'webglcontextlost'
      }
    }

    this.emitChange()
    return { ...internal.snapshot }
  }

  private handleLocalUserInput(
    pane: ManagedPaneInternal,
    bytes: Uint8Array,
    utf8Text?: string,
  ): void {
    const { accountEpoch, streamId, outputGeneration } = pane.snapshot
    if (!this.isFenceValid(pane, accountEpoch, streamId, outputGeneration)) return
    void this.transport.sendInput(pane.wireAuthEpoch, streamId, outputGeneration, bytes).catch(() => {})

    // In mock browser mode, provide crisp local interactive echo so Playwright / humans can type commands!
    if (!isTauriRuntime() && utf8Text !== undefined) {
      if (utf8Text === '\r' || utf8Text === '\n') {
        const cmd = pane.inputBuffer.trim()
        pane.inputBuffer = ''
        const reply =
          cmd === ''
            ? `\r\n\x1b[1;32m${pane.snapshot.deviceName}\x1b[0m$ `
            : cmd === 'clear'
              ? '\x1b[2J\x1b[H'
              : `\r\n\x1b[90m[mock-pty]\x1b[0m executed: ${cmd}\r\n\x1b[1;32m${pane.snapshot.deviceName}\x1b[0m$ `
        this.ingestOutputFrame(
          pane.snapshot.sessionId,
          accountEpoch,
          streamId,
          outputGeneration,
          pane.snapshot.ackedBytes,
          this.encoder.encode(reply),
        )
      } else if (utf8Text === '\x7f') {
        if (pane.inputBuffer.length > 0) {
          pane.inputBuffer = pane.inputBuffer.slice(0, -1)
          pane.term.write('\b \b')
        }
      } else {
        pane.inputBuffer += utf8Text
        pane.term.write(utf8Text)
      }
    }
  }

  /**
   * Process an inbound fenced output chunk with strict byte-credit replenishment
   * ONLY inside `xterm.write(chunk, cb)`!
   */
  public ingestOutputFrame(
    sessionId: string,
    accountEpoch: number,
    streamId: string,
    outputGeneration: number,
    startOffset: number,
    bytes: Uint8Array,
  ): boolean {
    const pane = this.panes.get(sessionId)
    if (!pane || pane.disposed) return false

    if (!this.isFenceValid(pane, accountEpoch, streamId, outputGeneration)) {
      pane.snapshot.droppedStaleFrames += 1
      this.emitChange()
      return false
    }

    if (pane.snapshot.barrierPending) {
      pane.postBarrierQueue.push({ outputGeneration, startOffset, bytes })
      return true
    }

    this.writeChunkWithCreditAck(pane, accountEpoch, streamId, outputGeneration, bytes)
    return true
  }

  private writeChunkWithCreditAck(
    pane: ManagedPaneInternal,
    accountEpoch: number,
    streamId: string,
    outputGeneration: number,
    bytes: Uint8Array,
  ): void {
    const byteLen = bytes.byteLength
    if (byteLen === 0) return

    // Observers/Replays pass through the per-pane stateful restricted sanitizer
    // (Board C P2 #4 & #5) so split escapes/UTF-8 never leak across panes or chunks!
    let payload: Uint8Array | string = bytes
    if (pane.snapshot.role !== 'writer') {
      const text = pane.decoder.decode(bytes, { stream: true })
      payload = pane.sanitizer.push(text).sanitized
    }

    pane.snapshot.inflightBytes += byteLen
    pane.term.write(payload, () => {
      if (!this.isFenceValid(pane, accountEpoch, streamId, outputGeneration)) {
        pane.snapshot.droppedStaleCallbacks += 1
        return
      }
      pane.snapshot.inflightBytes = Math.max(0, pane.snapshot.inflightBytes - byteLen)
      pane.snapshot.ackedBytes += byteLen
      void this.transport
        .ackBytes(pane.wireAuthEpoch, streamId, outputGeneration, byteLen)
        .catch(() => {})
      this.emitChange()
    })
  }

  /**
   * Install a `SnapshotBarrier` under an explicit async write barrier:
   * - Advances `outputGeneration = G` and drops stale live frames `< G`.
   * - Holds incoming live frames until `term.write(restore, cb)` finishes.
   * - Emits `ackSnapshotBarrier` ONLY inside `cb` (after fence verification)
   *   and flushes post-barrier live chunks strictly starting at `>= at_offset`.
   */
  public installSnapshotBarrier(
    sessionId: string,
    accountEpoch: number,
    streamId: string,
    outputGeneration: number,
    barrier: SnapshotBarrierData,
  ): boolean {
    const pane = this.panes.get(sessionId)
    if (!pane || pane.disposed) return false
    if (!this.isFenceValid(pane, accountEpoch, streamId, outputGeneration)) {
      pane.snapshot.droppedStaleFrames += 1
      return false
    }

    // Reset per-pane UTF-8 decoder & incremental sanitizer on generation / snapshot barrier (Board C P2 #5).
    pane.decoder = new TextDecoder('utf-8', { fatal: false })
    pane.sanitizer.reset()

    pane.snapshot.outputGeneration = outputGeneration
    pane.snapshot.barrierPending = true
    pane.postBarrierQueue = pane.postBarrierQueue.filter(
      (item) => item.outputGeneration >= outputGeneration && item.startOffset >= barrier.at_offset,
    )

    if (barrier.cols > 0 && barrier.rows > 0 && barrier.cols <= 512 && barrier.rows <= 256) {
      pane.term.resize(barrier.cols, barrier.rows)
      pane.snapshot.cols = barrier.cols
      pane.snapshot.rows = barrier.rows
    }

    const stateBytes = base64ToBytes(barrier.state_b64)
    const carryBytes = base64ToBytes(barrier.parser_carry_b64)
    const snapshotDecoder = new TextDecoder('utf-8', { fatal: false })
    const stateText = snapshotDecoder.decode(stateBytes, { stream: true })
    const carryText = snapshotDecoder.decode(carryBytes, { stream: false })
    const restoredRaw = `\x1bc${stateText}${carryText}`
    const restoredPayload =
      pane.snapshot.role === 'writer' ? restoredRaw : sanitizeReplayOutput(restoredRaw).sanitized

    this.emitChange()

    pane.term.write(restoredPayload, () => {
      if (!this.isFenceValid(pane, accountEpoch, streamId, outputGeneration)) {
        pane.snapshot.droppedStaleCallbacks += 1
        return
      }
      pane.snapshot.barrierPending = false
      void this.transport
        .ackSnapshotBarrier(pane.wireAuthEpoch, streamId, outputGeneration, barrier.barrier_seq)
        .catch(() => {})

      const queued = pane.postBarrierQueue.splice(0)
      for (const item of queued) {
        if (item.outputGeneration < outputGeneration) continue
        if (item.startOffset < barrier.at_offset) continue
        this.writeChunkWithCreditAck(
          pane,
          accountEpoch,
          streamId,
          item.outputGeneration,
          item.bytes,
        )
      }
      this.emitChange()
    })

    return true
  }

  public handleInboundFrameEvent(ev: TerminalStreamFrameEvent): void {
    const target = Array.from(this.panes.values()).find(
      (p) => p.snapshot.streamId === ev.stream_id,
    )
    if (!target) {
      // Board C P2 #2: buffer early frames arriving while openStream() resolves
      // if there is an active pending open in the current epoch!
      if (this.pendingOpens.size > 0 && ev.stream_id) {
        const list = this.earlyFrames.get(ev.stream_id) ?? []
        if (list.length < MAX_EARLY_BUFFERED_FRAMES_PER_STREAM) {
          list.push(ev)
          this.earlyFrames.set(ev.stream_id, list)
        }
      }
      return
    }
    const sid = target.snapshot.sessionId

    if (
      ev.account_epoch !== target.wireAuthEpoch &&
      ev.account_epoch !== this.accountEpoch
    ) {
      target.snapshot.droppedStaleFrames += 1
      return
    }

    switch (ev.kind) {
      case 'ready':
        target.snapshot.connected = true
        target.snapshot.reconnecting = false
        this.emitChange()
        break
      case 'output':
        if (ev.data_b64 !== undefined) {
          this.ingestOutputFrame(
            sid,
            ev.account_epoch,
            ev.stream_id,
            ev.output_generation,
            ev.start_offset ?? 0,
            base64ToBytes(ev.data_b64),
          )
        }
        break
      case 'snapshot_barrier':
        if (ev.barrier) {
          this.installSnapshotBarrier(
            sid,
            ev.account_epoch,
            ev.stream_id,
            ev.output_generation,
            ev.barrier,
          )
        }
        break
      case 'input_ack':
        if (typeof ev.pty_commit_ms === 'number') {
          target.snapshot.lastLatencyMs = ev.pty_commit_ms
          this.emitChange()
        }
        break
      case 'control':
        if (ev.control?.op === 'lease_grant') {
          if (typeof ev.control.writer_gen === 'number') {
            target.snapshot.writerGen = ev.control.writer_gen
          }
          if (typeof ev.control.binding_gen === 'number') {
            target.snapshot.bindingGen = ev.control.binding_gen
          }
          if (typeof ev.control.binding_id === 'string' && ev.control.binding_id.trim()) {
            target.snapshot.bindingId = ev.control.binding_id.trim()
          }
          target.snapshot.role = 'writer'
          target.term.options.cursorBlink = true
          this.emitChange()
        }
        break
      case 'error':
        target.snapshot.lastError = ev.error ?? 'Stream error'
        this.emitChange()
        break
      case 'close':
        target.snapshot.connected = false
        target.snapshot.reconnecting = ev.close_reason !== 'client_closed'
        this.emitChange()
        break
      default:
        break
    }
  }

  /**
   * Mount a persistent xterm host DOM container into a visible viewport without
   * destroying or reconnecting the underlying stream or scrollback!
   */
  public attachViewport(sessionId: string, container: HTMLElement): () => void {
    const pane = this.panes.get(sessionId)
    if (!pane || pane.disposed) return () => {}

    if (pane.hostElement.parentElement !== container) {
      container.replaceChildren(pane.hostElement)
      pane.mountedParent = container
    }

    if (!pane.term.element) {
      try {
        pane.term.open(pane.hostElement)
        const textarea = pane.term.textarea
        if (textarea) {
          textarea.addEventListener('compositionstart', () => {
            pane.snapshot.imeComposing = true
            this.emitChange()
          })
          textarea.addEventListener('compositionend', () => {
            pane.snapshot.imeComposing = false
            this.emitChange()
          })
        }
      } catch {
        /* jsdom canvas fallback handled gracefully */
      }
    }

    pane.snapshot.visible = true
    this.reconcileWebglPool(pane)
    this.fitAndEmitWriterResize(sessionId, container)
    this.emitChange()

    return () => {
      if (pane.disposed) return
      pane.snapshot.visible = false
      // Promptly dispose WebGL context on pane hide / tab switch / route navigate!
      this.disposePaneWebgl(pane)
      if (pane.hostElement.parentElement === container) {
        container.removeChild(pane.hostElement)
        pane.mountedParent = null
      }
      this.emitChange()
    }
  }

  private countActiveWebgl(): number {
    let count = 0
    for (const p of this.panes.values()) {
      if (p.webglAddon) count += 1
    }
    return count
  }

  private disposePaneWebgl(pane: ManagedPaneInternal): void {
    if (pane.webglContextLossCleanup) {
      pane.webglContextLossCleanup()
      pane.webglContextLossCleanup = null
    }
    if (pane.webglAddon) {
      try {
        pane.webglAddon.dispose()
      } catch {
        /* ignore */
      }
      pane.webglAddon = null
    }
    if (pane.snapshot.rendererMode === 'webgl') {
      pane.snapshot.rendererMode = 'dom'
    }
  }

  private reconcileWebglPool(pane: ManagedPaneInternal): void {
    if (!pane.snapshot.visible || pane.disposed) {
      this.disposePaneWebgl(pane)
      return
    }
    if (pane.snapshot.webglFallbackReason) {
      this.disposePaneWebgl(pane)
      pane.snapshot.rendererMode = 'dom'
      return
    }
    if (pane.webglAddon) {
      pane.snapshot.rendererMode = 'webgl'
      return
    }

    // Evict any hidden pane's WebGL context first to strictly honor pool ceiling.
    for (const other of this.panes.values()) {
      if (other !== pane && !other.snapshot.visible && other.webglAddon) {
        this.disposePaneWebgl(other)
      }
    }
    if (this.countActiveWebgl() >= MAX_VISIBLE_WEBGL_CONTEXTS) {
      pane.snapshot.rendererMode = 'dom'
      return
    }

    try {
      const addon = new WebglAddon()
      const lossDisp = addon.onContextLoss(() => {
        this.handleWebglContextLoss(pane.snapshot.sessionId, 'webglcontextlost')
      })
      pane.term.loadAddon(addon)
      pane.webglAddon = addon
      pane.webglContextLossCleanup = () => {
        try {
          lossDisp.dispose()
        } catch {
          /* ignore */
        }
      }
      pane.snapshot.rendererMode = 'webgl'
    } catch {
      // Headless / WebGL-unavailable environment seamlessly falls back to DOM renderer.
      pane.webglAddon = null
      pane.snapshot.rendererMode = 'dom'
    }
  }

  public handleWebglContextLoss(sessionId: string, reason = 'webglcontextlost'): void {
    const pane = this.panes.get(sessionId)
    if (!pane || pane.disposed) return
    this.disposePaneWebgl(pane)
    pane.snapshot.rendererMode = 'dom'
    pane.snapshot.webglFallbackReason = reason
    this.emitChange()
  }

  public retryWebgl(sessionId: string): void {
    const pane = this.panes.get(sessionId)
    if (!pane || pane.disposed) return
    pane.snapshot.webglFallbackReason = null
    this.reconcileWebglPool(pane)
    this.emitChange()
  }

  /**
   * Safe Resize:
   * - Never resizes on `0x0` layout!
   * - Waits for layout/container non-zero geometry.
   * - ONLY active Writer emits `Resize(resize_seq, cols, rows)` over the stream.
   * - Watchers/Observers fit/letterbox read-only without mutating PTY geometry!
   */
  public fitAndEmitWriterResize(sessionId: string, container?: HTMLElement | null): boolean {
    const pane = this.panes.get(sessionId)
    if (!pane || pane.disposed || !pane.snapshot.visible) return false
    const el = container ?? pane.mountedParent
    if (!el || el.clientWidth <= 0 || el.clientHeight <= 0) {
      return false
    }

    try {
      const dims = pane.fitAddon.proposeDimensions()
      if (!dims || dims.cols <= 0 || dims.rows <= 0) return false
      const safeCols = Math.max(20, Math.min(512, dims.cols))
      const safeRows = Math.max(6, Math.min(256, dims.rows))
      if (safeCols === pane.snapshot.cols && safeRows === pane.snapshot.rows) {
        return false
      }
      if (pane.snapshot.role === 'writer') {
        pane.term.resize(safeCols, safeRows)
        pane.snapshot.cols = safeCols
        pane.snapshot.rows = safeRows
        pane.snapshot.resizeSeq += 1
        void this.transport
          .sendResize(
            pane.wireAuthEpoch,
            pane.snapshot.streamId,
            pane.snapshot.outputGeneration,
            {
              writer_gen: pane.snapshot.writerGen,
              binding_gen: pane.snapshot.bindingGen,
              binding_id: pane.snapshot.bindingId,
              resize_seq: pane.snapshot.resizeSeq,
              cols: safeCols,
              rows: safeRows,
            },
          )
          .catch(() => {})
        this.emitChange()
        return true
      }
      // Watcher/Observer: never mutates remote PTY size!
      return false
    } catch {
      return false
    }
  }

  public searchInPane(sessionId: string, term: string, direction: 'next' | 'prev' = 'next'): boolean {
    const pane = this.panes.get(sessionId)
    if (!pane || pane.disposed || !term.trim()) return false
    try {
      return direction === 'next'
        ? pane.searchAddon.findNext(term)
        : pane.searchAddon.findPrevious(term)
    } catch {
      return false
    }
  }

  public setActiveTab(sessionId: string): void {
    if (!this.openTabIds.includes(sessionId)) return
    this.activeTabId = sessionId
    if (this.splitTabId === sessionId) {
      this.splitTabId = null
    }
    this.emitChange()
  }

  public setSplitTab(sessionId: string | null): void {
    if (sessionId && sessionId === this.activeTabId) return
    this.splitTabId = sessionId
    if (sessionId && !this.openTabIds.includes(sessionId)) {
      this.openTabIds.push(sessionId)
    }
    this.emitChange()
  }

  public setRole(sessionId: string, role: TerminalStreamRole, writerGen?: number): void {
    const pane = this.panes.get(sessionId)
    if (!pane || pane.disposed) return
    pane.snapshot.role = role
    if (typeof writerGen === 'number') pane.snapshot.writerGen = writerGen
    pane.term.options.cursorBlink = role === 'writer'
    this.emitChange()
  }

  public setReconnecting(sessionId: string, reconnecting: boolean): void {
    const pane = this.panes.get(sessionId)
    if (!pane || pane.disposed) return
    pane.snapshot.reconnecting = reconnecting
    pane.snapshot.connected = !reconnecting
    this.emitChange()
  }

  public closeTab(sessionId: string): void {
    const pane = this.panes.get(sessionId)
    if (pane) {
      this.teardownPane(pane, true)
      this.panes.delete(sessionId)
    }
    this.openTabIds = this.openTabIds.filter((id) => id !== sessionId)
    if (this.splitTabId === sessionId) {
      this.splitTabId = null
    }
    if (this.activeTabId === sessionId) {
      this.activeTabId = this.openTabIds[0] ?? null
    }
    this.emitChange()
  }

  public getPaneScrollbackText(sessionId: string): string {
    const pane = this.panes.get(sessionId)
    if (!pane || pane.disposed) return ''
    const buf = pane.term.buffer.active
    const lines: string[] = []
    for (let i = 0; i < buf.length; i += 1) {
      const line = buf.getLine(i)
      if (line) lines.push(line.translateToString(true))
    }
    return lines.join('\n').trim()
  }

  private teardownPane(pane: ManagedPaneInternal, notifyTransport: boolean): void {
    if (pane.disposed) return
    pane.disposed = true
    pane.postBarrierQueue = []
    pane.sanitizer.reset()
    this.earlyFrames.delete(pane.snapshot.streamId)
    this.disposePaneWebgl(pane)
    if (pane.hostElement.parentElement) {
      pane.hostElement.parentElement.removeChild(pane.hostElement)
    }
    try {
      pane.term.dispose()
    } catch {
      /* ignore */
    }
    if (notifyTransport) {
      void this.transport
        .closeStream(pane.wireAuthEpoch, pane.snapshot.streamId)
        .catch(() => {})
    }
  }

  public destroy(): void {
    if (this.tauriUnsub) {
      try {
        this.tauriUnsub()
      } catch {
        /* ignore */
      }
      this.tauriUnsub = null
      this.tauriSubscribed = false
      this.tauriSubscribePromise = null
    }
    this.disposeForAccountEpoch(this.accountEpoch + 1, 'manager_destroyed')
  }
}

/**
 * Global route-independent singleton living outside `AppShell.tsx:191`.
 */
export const terminalStreamManager = new TerminalStreamManager()
