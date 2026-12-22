// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/// <reference lib="webworker" />

/**
 * Phase Y.2 — VP9 4:4:4 decoder worker for the DataChannel-bypass
 * video transport. See `docs/encoders.md`.
 *
 * Receives length-prefixed encoded VP9 frames from the main thread
 * (which forwards them off `RTCDataChannel.onmessage`), reassembles
 * them, feeds `VideoDecoder({codec:'vp09.01.10.08'})` (profile 1,
 * 8-bit 4:4:4), and paints the resulting `VideoFrame`s to an
 * `OffscreenCanvas`. No `RTCRtpScriptTransform` involvement — this
 * worker is independent of the broken-in-Chrome 131 RTP transform
 * path.
 *
 * Wire format (matches `agents/meshharbord/src/encode/libvpx.rs`):
 *
 *   struct Frame {
 *     u32  size_le;          // payload length, little-endian
 *     u8   flags;            // bit 0: keyframe
 *     u64  timestamp_us;     // monotonic capture timestamp
 *     [u8] payload;          // raw VP9 frame
 *   }
 *
 * Header is 13 bytes. SCTP is reliable+ordered so a single frame
 * may arrive across multiple `onmessage` chunks; the assembler in
 * this worker concatenates by tracking how many bytes of the
 * declared payload size remain.
 */

import {
  HopStats,
  QueueDrift,
  ctxOptionsFor,
  epochNowMs,
  epochNowUs,
  frameAgeMs,
  normalizeCtxMode,
  normalizeIntKnob,
  round1,
  stripTelemetryTrailer,
  DEFAULT_MAX_DECODE_QUEUE,
  FLAG_KEYFRAME,
  FLAG_LOSSLESS_TILES,
  FLAG_TELEMETRY_TRAILER,
  type CtxMode,
} from './rc-hop-stats'
import {
  FsrRenderer,
  computeRenderTarget,
  normalizeSharpenMode,
  normalizeSharpness,
  DEFAULT_RCAS_SHARPNESS,
  type RenderPass,
  type SharpenMode,
} from './rc-fsr-render'
import {
  createChunkFraming,
  stripChunkPrefix,
} from './rc-chunk-framing'
import {
  compositeLosslessTiles2d,
  createLosslessTileOverlay,
  decodeLosslessTileBatch,
  parseLosslessTileBatch,
  type DecodedLosslessTile,
} from './rc-lossless-tiles'
import { createFramePacer, resolveWorkerRaf } from './rc-frame-pacer'
import { createBenchSampler } from './rc-bench-sampler'
import { createDecodeRecovery } from './rc-decode-recovery'
import {
  PAINT_GAP_CLOSED,
  PAINT_GAP_MARK,
  PAINT_GAP_MARKED,
  createPaintGapMark,
} from './rc-paint-gap'

type InitCanvasMessage = {
  type: 'init-canvas'
  canvas: OffscreenCanvas
  /** Surface generation: 0 = synthetic 2x2 bootstrap canvas (not visible);
   *  >= 1 = transferred visible `<canvas>` element. */
  surfaceGen?: number
  /** FR-16 L4 — bench mode: sample the probe marker while a probe is armed.
   *  Set only when the knob is on AND the agent advertised `bench`; sticks
   *  across the idempotent visible-canvas re-init, like `ctxMode`. */
  bench?: boolean
  /** FR-131 P2 (upstream FR-135 R1) — replace a decoder that fails after its
   *  first frame, in place (`rc-decode-recovery.ts`). Resolved per session by
   *  the composable (`sessionDecodeRecover`, off under
   *  `meshharbor-rc-decode-recover=0`). Absent/false reports the failure as
   *  before, and it sticks across the idempotent visible-canvas re-init. */
  decodeRecover?: boolean
  /** FR-131 P2 — this session's video channel is unordered (`videoDcOptions`),
   *  so a chunk gap is routine and keeps the deltas moving. Sticks the same way. */
  unorderedVideo?: boolean
  /** FR-17 — true when the controller negotiated per-chunk framing for
   *  this session (the agent advertised `chunk-framing` in
   *  `AgentCaps.video`). Absent/false keeps the pre-FR-17 bare byte
   *  stream, which is what every agent below 0.4.14 still sends. */
  chunkFraming?: boolean
  /** Wave 2 — negotiated `dc-fec`, `lossless-tiles`, `frame-telemetry` caps. */
  dcFec?: boolean
  losslessTiles?: boolean
  frameTelemetry?: boolean
  /** Wave 2 — active peer generation for handover rejection. */
  peerGen?: number
  /** Wave 2 — bounded pacer depth (1..2, default 2). */
  pacerMaxQueue?: number
  /** Optional codec override. Production uses VP9 profile 1
   *  (vp09.01.10.08, 4:4:4 8-bit) — the default below — but the
   *  e2e harness lacks a 4:4:4 *encoder* in current Chromium
   *  WebCodecs, so it overrides with VP9 profile 0 (vp09.00.10.08,
   *  4:2:0) just to exercise the wire+DC+decoder mechanics. */
  codec?: string
  /** 2026-07-24 decode-stall A/B — optional `VideoDecoder.hardwareAcceleration`
   *  override from the composable (localStorage `meshharbor-rc-decode-pref`).
   *  Unset → `'no-preference'`, today's behaviour. */
  decodePref?: 'prefer-software' | 'prefer-hardware' | 'no-preference'
  /** P1 — 2D-context A/B mode (localStorage `meshharbor-rc-ctx-mode`).
   *  Remembered across the idempotent visible-canvas re-init (which omits
   *  it), so the swapped-in canvas keeps the same context options. */
  ctxMode?: string
  /** P1 — restore the legacy per-decoded-frame `frame-decoded` postMessage
   *  (localStorage `meshharbor-rc-per-frame-msg`). Default OFF: it was ~60
   *  structured-clone messages + 60 Vue reactive increments per second of
   *  pure main-thread overhead; the 1 s `stats` message carries
   *  `framesDecodedTotal` instead. */
  perFrameMsg?: boolean
  /** P6 — backlog-drop threshold override (localStorage
   *  `meshharbor-rc-max-queue`). Sticks across the idempotent visible-canvas
   *  re-init (which omits it), like `ctxMode`. */
  maxQueue?: number
  /** P7 — FSR sharpening mode (localStorage `meshharbor-rc-sharpen`).
   *  Sticks across the idempotent visible-canvas re-init, like `ctxMode`. */
  sharpen?: string
  /** P7 — RCAS sharpness stops (localStorage `meshharbor-rc-fsr-sharpness`). */
  sharpness?: number
}
type ChunkMessage = {
  type: 'chunk'
  bytes: ArrayBuffer
  /** P1 — main-thread epoch timestamp (timeOrigin + now) stamped at the DC
   *  `onmessage` → measures the main→worker forwarding hop. */
  sentAt?: number
  /** Wave 2 — peer generation stamp for stale-handover chunk rejection. */
  peerGen?: number
}
type ResetDecoderMessage = {
  type: 'reset-decoder'
  codec?: string
  peerGen?: number
  chunkFraming?: boolean
  dcFec?: boolean
  losslessTiles?: boolean
  frameTelemetry?: boolean
}
/** P7 — the canvas element's CSS box + devicePixelRatio (composable
 *  ResizeObserver). Drives the FSR sizing policy; until the first report
 *  the worker stays on the 1:1 blit path. */
type ViewportMessage = { type: 'viewport'; cssW: number; cssH: number; dpr: number }
/** P7 — live sharpen-mode/sharpness change from the settings UI. */
type RenderModeMessage = { type: 'render-mode'; sharpen?: string; sharpness?: number }
/** FR-1 P7 — agent-clock offset from the main thread's rc:clock probe. */
type ClockOffsetMessage = { type: 'clock-offset'; offsetUs: number | null }
/** FR-16 L4 — the main thread just sent bench probe `seq`. */
type BenchArmMessage = { type: 'bench-arm'; seq: number }
/** FR-130 — mark a held session's cut to measure the paint gap. */
type PaintGapMarkMessage = { type: typeof PAINT_GAP_MARK }
type CloseMessage = { type: 'close' }
type IncomingMessage =
  | InitCanvasMessage
  | ChunkMessage
  | ResetDecoderMessage
  | ViewportMessage
  | RenderModeMessage
  | ClockOffsetMessage
  | BenchArmMessage
  | PaintGapMarkMessage
  | CloseMessage

const HEADER_BYTES = 13
/** Default codec — VP9 profile 1 (4:4:4 8-bit). Browsers' WebCodecs
 *  decoders use libvpx and accept this without quibble. Tests can
 *  override via the `codec` field on `init-canvas`. */
const DEFAULT_VP9_CODEC = 'vp09.01.10.08'
let activeCodec: string = DEFAULT_VP9_CODEC

const workerScope = self as unknown as {
  onmessage: ((ev: MessageEvent<IncomingMessage>) => void) | null
  postMessage: (msg: unknown) => void
}

/** FR-16 L4 — reads the bench probe off painted frames, only while armed. */
const bench = createBenchSampler({ post: (m) => workerScope.postMessage(m), now: epochNowMs })

/** FR-131 P2 (upstream FR-135 R1) — whether a failed decoder is replaced in place. */
const decodeRecovery = createDecodeRecovery()
/** FR-130 — this worker's half of `rc.resume`'s `gap_ms`. */
const paintGap = createPaintGapMark()

let canvas: OffscreenCanvas | null = null
let ctx: OffscreenCanvasRenderingContext2D | null = null
let surfaceGen = 0
let visibleFramesDecoded = 0
let lastPostedVisibleGen = -1
let decoder: VideoDecoder | null = null
let configured = false
let framesDecoded = 0
let framesReceived = 0
// rc.103 — leading-delta gate, mirrored from rc-hevc-worker. The
// VideoDecoder rejects a delta as its FIRST input ("A key frame is
// required after configure() or flush()"). The libvpx pump that feeds
// this worker is synchronous (the first emitted packet is already the
// IDR) so the gate normally passes immediately — but the FFmpeg vp9_qsv
// path is async (pipeline depth) and can drain a buffered delta ahead of
// the DC-open IDR, exactly like the HEVC failure on WINHOST-G. Drop
// leading deltas until the first keyframe so neither feeder can wedge the
// decode path into a permanent <video> fallback.
let sawKeyframe = false
let framesSkippedAwaitingKey = 0

// rc.130 — decode-backlog shed (see the HEVC worker for the rationale). Drop
// deltas + ask the agent for a resync IDR when the decoder's input queue
// grows, so a sustained decode deficit can't make latency grow without bound.
// rc.188 — raised 2→4: the agent now caps send-fps to this viewer's reported
// sustainable rate (`rc:decodestat`), so in steady state the queue sits at ~0.
// The higher ceiling only matters transiently — it lets an onset burst (the
// first ~1 s of a window-drag, before the agent's cap engages) ride through
// WITHOUT the destructive drop+IDR-storm that used to freeze the screen. The
// composable's `struggling` rule trips at a lower queue depth, so the cap
// reacts before we ever reach this drop threshold.
// P6 — init-canvas-configurable (localStorage `meshharbor-rc-max-queue`) for the
// flow-control field-tuning round; default unchanged.
let maxDecodeQueue = DEFAULT_MAX_DECODE_QUEUE
let framesDroppedBacklog = 0
let lastKeyframeReqMs = 0

/** Debounced keyframe-resync request after a backlog drop. */
function requestKeyframeResync(): void {
  const now = typeof performance !== 'undefined' ? performance.now() : Date.now()
  if (now - lastKeyframeReqMs < 250) return
  lastKeyframeReqMs = now
  workerScope.postMessage({ type: 'request-keyframe' })
}

// 2026-07-24 decode-stall telemetry — field: DEVBOX viewing WINHOST-A hits 3-5 s
// mid-session stalls where bytes keep ARRIVING (Mbps > 0) but the decoder
// produces NO output, then a catch-up burst (queued frames flushing) — on
// both HEVC and VP9, with the agent proven healthy. That shape points at the
// decoder/GPU-process layer, not transport and not the resync gate. Track the
// output-callback cadence: if chunks keep landing while output has been
// silent > STALL_GAP_MS with work queued, report a one-shot `decode-stall`
// (and `decode-stall-recovered` with the true gap once output resumes) so the
// console pins the layer during field repros.
const STALL_GAP_MS = 1500
let decodePref: 'prefer-software' | 'prefer-hardware' | 'no-preference' = 'no-preference'
let lastOutputMs = 0
let stallSince = 0 // 0 = no active stall; else the lastOutputMs the stall started from

function noteChunkForStallCheck(): void {
  if (!configured || framesDecoded === 0 || stallSince !== 0 || lastOutputMs === 0) return
  const now = performance.now()
  // 2026-07-24 round 3 — fire even with an EMPTY queue: during a gate wedge
  // the deltas are dropped before decode() so the queue sits at 0, and the
  // original queue>0 requirement made the detector silent for exactly the
  // freeze it was built to catch (field: round-1 freezes with zero console
  // output). `gated` says whether the keyframe gate was armed at the time.
  if (now - lastOutputMs > STALL_GAP_MS) {
    stallSince = lastOutputMs
    workerScope.postMessage({
      type: 'decode-stall',
      gapMs: Math.round(now - lastOutputMs),
      queue: decoder?.decodeQueueSize ?? 0,
      gated: !sawKeyframe,
    })
  }
}

function noteOutputForStallCheck(): void {
  const now = performance.now()
  // P1 — max inter-output gap per stats window (sub-stall stutter that the
  // 1500 ms stall detector never sees).
  if (lastOutputMs > 0) {
    const gap = now - lastOutputMs
    if (gap > outGapMaxMs) outGapMaxMs = gap
  }
  if (stallSince !== 0) {
    workerScope.postMessage({
      type: 'decode-stall-recovered',
      gapMs: Math.round(now - stallSince),
    })
    stallSince = 0
  }
  lastOutputMs = now
}

/** Rolling-window stats for the HUD. Computed in the worker so the
 *  main thread doesn't need to touch the DC traffic. Bitrate is
 *  delivered-bytes/sec at the SCTP-receive boundary (post-network,
 *  pre-decode). Latest VideoFrame dims are captured in the decoder's
 *  output callback. */
let statsBytesInWindow = 0
let statsBytesTotal = 0
let statsFramesInWindow = 0
let statsLastWidth = 0
let statsLastHeight = 0
// rc.187 — last frame dims we reported to the composable. Re-posted whenever
// the decoded size changes (the agent's viewer-adaptive resolution downscales
// mid-session), so the cursor mapping's `mediaIntrinsic` never goes stale.
let lastPostedW = 0
let lastPostedH = 0
let statsLastEmitMs: number = (typeof performance !== 'undefined' ? performance.now() : Date.now())
const STATS_EMIT_INTERVAL_MS = 1000

// P1 — per-hop instrumentation (see rc-hop-stats.ts). Folded into the 1 s
// stats message; zero extra message cadence.
let ctxMode: CtxMode = 'opaque-desync'
let perFrameMsg = false
const paintStats = new HopStats()
const fwdStats = new HopStats()
const decodeStats = new HopStats()
// FR-1 P7 — end-to-end age. The offset arrives from the main thread's
// rc:clock probe; until the first echo it stays null and the stats
// message reports `age: null` (HUD shows nothing rather than garbage).
const ageStats = new HopStats()
// FR-59 P3 — how much the transit queue grew this window. Needs NO clock
// probe (it is a difference of intervals), so unlike `ageStats` it keeps
// reporting on exactly the links where the probe is biased or absent.
const queueDrift = new QueueDrift()
let clockOffsetUs: number | null = null
let outGapMaxMs = 0
// Decode-submission timestamps keyed by chunk timestamp, matched in the
// output callback → submit→output latency. Entries are deleted on match;
// cleared wholesale if drops/gating ever let it grow past 240.
const pendingDecodeAt = new Map<number, number>()
// FR-70 M0 — the age SPLIT (mirrors rc-hevc-worker): the age at ARRIVAL of
// the frame's last chunk (agent clock via the probe) and the local
// arrival→paint time. The agent subtracts the rest.
const arrivalStats = new HopStats()
const viewerStats = new HopStats()
const hostEncodeStats = new HopStats()
const pendingArrivalUs = new Map<number, number>()
const pendingVideoSeq = new Map<number, number>()
let lastHostEncodeUs: number | null = null
let lastInputSeq: number | null = null
let losslessTilesApplied = 0
let fallbackVideoSeq = 0
let lastPaintedVideoSeq: number | null = null
let lastRenderedW = 0
let lastRenderedH = 0
let activePeerGen = 0

// P7 + Wave 2 — Direct WebGL2 Swapchain + FSR1 + Lossless Tile Overlay.
const MAX_FSR_REBUILDS = 3
let sharpenMode: SharpenMode = 'auto'
let sharpness = DEFAULT_RCAS_SHARPNESS
let viewport: { cssW: number; cssH: number; dpr: number } | null = null
let fsr: FsrRenderer | null = null
let fsrUnavailable = false
let fsrRebuilds = 0
let webglBound = false
let webglContextLost = false
let webglUnrecoverable = false
let listenersCanvas: OffscreenCanvas | null = null
let detachCanvasListeners: (() => void) | null = null
let lastRenderPass: RenderPass = 'blit'

/** Wave 2 — lossless tile overlay state & invalidation tracker. */
const tileOverlay = createLosslessTileOverlay()

interface PacedVideoEntry {
  frame: VideoFrame
  close(): void
  width: number
  height: number
  wireTsUs: number
  arrivedUs: number | undefined
  videoSeq: number | undefined
}

let framePacer = createFramePacer<PacedVideoEntry>({
  ...resolveWorkerRaf(),
  onPaint: (entry) => handlePacedPaint(entry),
})

function markWebglUnrecoverable(reason: string): void {
  webglUnrecoverable = true
  fsrUnavailable = true
  fsr?.dispose()
  fsr = null
  workerScope.postMessage({
    type: 'render-fallback',
    reason,
    unrecoverable: true,
    surfaceGen,
  })
}

function reportFsrFallback(reason: string): void {
  if (webglBound) {
    // Per HTML spec a WebGL-bound OffscreenCanvas cannot switch to a 2D context.
    markWebglUnrecoverable(reason)
    return
  }
  fsrUnavailable = true
  fsr?.dispose()
  fsr = null
  if (canvas && !ctx) {
    ctx = canvas.getContext('2d', ctxOptionsFor(ctxMode))
  }
  workerScope.postMessage({ type: 'render-fallback', reason })
}

function createFsrForCanvas(targetCanvas: OffscreenCanvas): FsrRenderer | null {
  return FsrRenderer.create(targetCanvas, { desynchronized: ctxMode === 'opaque-desync' })
}

function attachCanvasContextListeners(targetCanvas: OffscreenCanvas): void {
  if (listenersCanvas === targetCanvas) return
  detachCanvasListeners?.()
  detachCanvasListeners = null
  listenersCanvas = null
  if (typeof targetCanvas.addEventListener !== 'function') return
  const onLost = (ev: Event) => {
    if (canvas !== targetCanvas) return
    if (typeof ev.preventDefault === 'function') ev.preventDefault()
    webglContextLost = true
    webglUnrecoverable = false
    fsr?.dispose()
    fsr = null
    workerScope.postMessage({ type: 'webgl-context-lost', surfaceGen })
  }
  const onRestored = () => {
    if (canvas !== targetCanvas) return
    webglContextLost = false
    const rebuilt = createFsrForCanvas(targetCanvas)
    if (rebuilt) {
      fsr = rebuilt
      fsrUnavailable = false
      fsrRebuilds = 0
      webglBound = true
      webglUnrecoverable = false
      workerScope.postMessage({ type: 'webgl-context-restored', surfaceGen })
    } else {
      markWebglUnrecoverable('webgl-restore-failed')
    }
  }
  targetCanvas.addEventListener('webglcontextlost', onLost)
  targetCanvas.addEventListener('webglcontextrestored', onRestored)
  listenersCanvas = targetCanvas
  detachCanvasListeners = () => {
    targetCanvas.removeEventListener?.('webglcontextlost', onLost)
    targetCanvas.removeEventListener?.('webglcontextrestored', onRestored)
    if (listenersCanvas === targetCanvas) listenersCanvas = null
  }
}

function ensureFsrRenderer(): boolean {
  if (!canvas || webglContextLost || webglUnrecoverable) return false
  if (fsr && !fsrUnavailable) return true
  if (fsrUnavailable || ctx) return false
  fsr = createFsrForCanvas(canvas)
  if (fsr) {
    webglBound = true
    fsrRebuilds = 0
    attachCanvasContextListeners(canvas)
    return true
  }
  if (webglBound) {
    markWebglUnrecoverable('gl-context-lost')
  } else {
    reportFsrFallback('webgl2-unavailable')
  }
  return false
}

function maybeEmitStats(): void {
  const now = (typeof performance !== 'undefined' ? performance.now() : Date.now())
  const elapsed = now - statsLastEmitMs
  if (elapsed < STATS_EMIT_INTERVAL_MS) return
  const elapsedSec = elapsed / 1000
  const bitrateBps = Math.round((statsBytesInWindow * 8) / elapsedSec)
  const fps = Math.round(statsFramesInWindow / elapsedSec)
  workerScope.postMessage({
    type: 'stats',
    bitrateBps,
    fps,
    width: statsLastWidth,
    height: statsLastHeight,
    framesDecodedTotal: framesDecoded,
    visibleFramesDecoded,
    surfaceGen,
    surfaceVisible: surfaceGen > 0,
    bytesReceivedTotal: statsBytesTotal,
    decodeQueueSize: decoder?.decodeQueueSize ?? 0,
    framesDroppedBacklog,
    chunkGaps: framingState.gaps,
    chunkStragglers: framingState.stragglers,
    fecRecovered: framingState.fecRecovered,
    pacerDropped: framePacer.dropped,
    losslessTilesApplied,
    paint: paintStats.snapshotAndReset(),
    // FR-1 P7 — end-to-end frame age; null until the clock probe lands.
    age: clockOffsetUs !== null ? ageStats.snapshotAndReset() : null,
    // FR-70 M0 — the split (see the hevc worker).
    arrival: clockOffsetUs !== null ? arrivalStats.snapshotAndReset() : null,
    viewer: viewerStats.snapshotAndReset(),
    hostEncode: hostEncodeStats.snapshotAndReset(),
    hostEncodeUs: lastHostEncodeUs,
    lastInputSeq,
    // FR-59 P3 — window queue growth in ms (null = fewer than two frames
    // arrived, which is no-signal rather than a stable queue).
    queueMs: queueDrift.snapshotAndReset(),
    fwd: fwdStats.snapshotAndReset(),
    decode: decodeStats.snapshotAndReset(),
    outGapMaxMs: round1(outGapMaxMs),
    ctxMode,
    swapchain: fsr && !fsrUnavailable ? 'webgl2-direct' : '2d',
    // P7 — the active render path + actual backing size, for the stats
    // pill ("· FSR") and the diag HUD (`fsr@2048x1280`).
    render: lastRenderPass === 'easu-rcas' ? 'fsr' : lastRenderPass === 'rcas' ? 'rcas' : '2d',
    renderW: canvas?.width ?? 0,
    renderH: canvas?.height ?? 0,
  })
  outGapMaxMs = 0
  statsBytesInWindow = 0
  statsFramesInWindow = 0
  statsLastEmitMs = now
}

/** Frame assembler state — rolling buffer plus the size we're trying
 *  to fill on the current frame. Fragments concatenate until
 *  `pendingPayloadSize` is satisfied; then we emit the chunk. */
const assembler = {
  // Pending header bytes (until we have all 13)
  headerBuf: new Uint8Array(HEADER_BYTES),
  headerHave: 0,
  // Once header is parsed, we know the payload size and start
  // accumulating into payloadBuf.
  payloadBuf: null as Uint8Array | null,
  payloadHave: 0,
  pendingPayloadSize: 0,
  pendingFlags: 0,
  pendingTimestampUs: 0n,
  pendingFrameSeq: null as number | null,
}

/** FR-17 — reset the byte assembler after a chunk gap. Its header/size
 *  state describes a frame that can no longer be completed, so leaving it
 *  in place would make the next good chunk 0 look like payload. */
function resetAssembler(): void {
  assembler.headerHave = 0
  assembler.payloadBuf = null
  assembler.payloadHave = 0
  assembler.pendingFrameSeq = null
}

/** FR-17 — per-session, set by `init-canvas`. Default false so an agent
 *  that never advertised `chunk-framing` (or a viewer that didn't ask)
 *  keeps the pre-FR-17 bare byte stream exactly. */
let chunkFraming = false
let dcFec = false
let losslessTiles = false
let frameTelemetry = false
const framingState = createChunkFraming()

function resetForHandoverOrTier2(msg: ResetDecoderMessage): void {
  if (typeof msg.peerGen === 'number') activePeerGen = msg.peerGen
  if (typeof msg.chunkFraming === 'boolean') chunkFraming = msg.chunkFraming
  if (typeof msg.dcFec === 'boolean') dcFec = msg.dcFec
  if (typeof msg.losslessTiles === 'boolean') losslessTiles = msg.losslessTiles
  if (typeof msg.frameTelemetry === 'boolean') frameTelemetry = msg.frameTelemetry
  if (typeof msg.codec === 'string' && msg.codec.length > 0) activeCodec = msg.codec
  framePacer.clear()
  tileOverlay.reset()
  resetAssembler()
  framingState.partials.clear()
  framingState.lastSeq = null
  framingState.resyncing = false
  lastPaintedVideoSeq = null
  pendingVideoSeq.clear()
  rebuildDecoder()
}

workerScope.onmessage = (e) => {
  const msg = e.data
  if (!msg) return
  if (msg.type === 'init-canvas') {
    if (typeof msg.chunkFraming === 'boolean') chunkFraming = msg.chunkFraming
    if (typeof msg.dcFec === 'boolean') dcFec = msg.dcFec
    if (typeof msg.losslessTiles === 'boolean') losslessTiles = msg.losslessTiles
    if (typeof msg.frameTelemetry === 'boolean') frameTelemetry = msg.frameTelemetry
    if (typeof msg.peerGen === 'number') activePeerGen = msg.peerGen
    surfaceGen = typeof msg.surfaceGen === 'number' ? msg.surfaceGen : 1
    // P1 — ctx mode sticks across the idempotent visible-canvas re-init
    // (the watcher's second init-canvas omits it).
    if (msg.ctxMode !== undefined) ctxMode = normalizeCtxMode(msg.ctxMode)
    if (typeof msg.perFrameMsg === 'boolean') perFrameMsg = msg.perFrameMsg
    if (msg.maxQueue !== undefined) {
      maxDecodeQueue = normalizeIntKnob(msg.maxQueue, DEFAULT_MAX_DECODE_QUEUE, 1, 60)
    }
    if (typeof msg.pacerMaxQueue === 'number') {
      framePacer.clear()
      framePacer = createFramePacer<PacedVideoEntry>({
        ...resolveWorkerRaf(),
        maxQueue: msg.pacerMaxQueue,
        onPaint: (entry) => handlePacedPaint(entry),
      })
    }
    // P7 — FSR knobs stick across the idempotent visible re-init like ctxMode.
    if (msg.sharpen !== undefined) sharpenMode = normalizeSharpenMode(msg.sharpen)
    if (msg.sharpness !== undefined) sharpness = normalizeSharpness(msg.sharpness)
    if (typeof msg.bench === 'boolean') bench.setEnabled(msg.bench)
    // FR-131 P2 — sticky across the visible-canvas re-init, which omits it.
    if (typeof msg.decodeRecover === 'boolean') decodeRecovery.setEnabled(msg.decodeRecover)
    if (typeof msg.unorderedVideo === 'boolean') decodeRecovery.setUnorderedChannel(msg.unorderedVideo)
    if (canvas !== msg.canvas) {
      detachCanvasListeners?.()
      detachCanvasListeners = null
      fsr?.dispose()
      fsr = null
      ctx = null
      fsrUnavailable = false
      fsrRebuilds = 0
      webglBound = false
      webglContextLost = false
      webglUnrecoverable = false
      lastRenderPass = 'blit'
      lastPaintedVideoSeq = null
      lastRenderedW = 0
      lastRenderedH = 0
      tileOverlay.reset()
      canvas = msg.canvas
      // Wave 2 — bind WebGL2 directly to the transferred OffscreenCanvas
      // (zero-blit swapchain); fall back cleanly to 2D if unavailable.
      fsr = createFsrForCanvas(canvas)
      if (fsr) {
        webglBound = true
        attachCanvasContextListeners(canvas)
      } else {
        fsrUnavailable = true
        ctx = canvas.getContext('2d', ctxOptionsFor(ctxMode))
        if (!ctx) {
          attachCanvasContextListeners(canvas)
        }
        if (surfaceGen > 0 && sharpenMode !== 'off') {
          workerScope.postMessage({ type: 'render-fallback', reason: 'webgl2-unavailable' })
        }
      }
    } else if (!fsr && !ctx && canvas) {
      if (!webglBound) {
        ctx = canvas.getContext('2d', ctxOptionsFor(ctxMode))
      } else if (!webglContextLost && !webglUnrecoverable) {
        ensureFsrRenderer()
      }
    }
    if (typeof msg.codec === 'string' && msg.codec.length > 0) {
      activeCodec = msg.codec
    }
    if (
      msg.decodePref === 'prefer-software'
      || msg.decodePref === 'prefer-hardware'
      || msg.decodePref === 'no-preference'
    ) {
      decodePref = msg.decodePref
    }
    initDecoder()
  } else if (msg.type === 'reset-decoder') {
    resetForHandoverOrTier2(msg)
  } else if (msg.type === 'viewport') {
    // P7 — cache the element box; the sizing policy runs per paint.
    viewport = { cssW: msg.cssW, cssH: msg.cssH, dpr: msg.dpr }
  } else if (msg.type === 'clock-offset') {
    clockOffsetUs = typeof msg.offsetUs === 'number' ? msg.offsetUs : null
  } else if (msg.type === 'bench-arm') {
    bench.arm(msg.seq)
  } else if (msg.type === 'render-mode') {
    if (msg.sharpen !== undefined) sharpenMode = normalizeSharpenMode(msg.sharpen)
    if (msg.sharpness !== undefined) sharpness = normalizeSharpness(msg.sharpness)
  } else if (msg.type === 'chunk') {
    if (typeof msg.peerGen === 'number' && msg.peerGen !== activePeerGen) {
      return
    }
    framesReceived++
    if (typeof msg.sentAt === 'number') fwdStats.add(epochNowMs() - msg.sentAt)
    const u8 = new Uint8Array(msg.bytes)
    statsBytesInWindow += u8.byteLength
    statsBytesTotal += u8.byteLength
    noteChunkForStallCheck()
    // FR-17 — when the session negotiated framing, every message carries
    // an 8-byte prefix (with optional Wave 2 parity FEC) and a gap in it
    // means the frame under assembly can never complete.
    if (chunkFraming) {
      const { payload, gap, frameSeq } = stripChunkPrefix(framingState, u8, dcFec)
      if (gap) {
        resetAssembler()
        const payloadIsKeyframe =
          payload !== null
          && payload.byteLength >= HEADER_BYTES
          && (payload[4]! & FLAG_KEYFRAME) !== 0
        // FR-131 P2 — deltas behind the gap reference the lost frame, so gate
        // until an IDR arrives; skip redundant IDR request when this assembled
        // frame is itself a keyframe that restores the reference chain.
        if (!payloadIsKeyframe) {
          if (decodeRecovery.gapClosesGate()) sawKeyframe = false
          requestKeyframeResync()
        }
        workerScope.postMessage({
          type: 'frame-rejected',
          reason: 'chunk-gap',
          gaps: framingState.gaps,
        })
      }
      if (payload) consumeBytes(payload, frameSeq ?? null)
    } else {
      consumeBytes(u8, null)
    }
    maybeEmitStats()
  } else if (msg.type === PAINT_GAP_MARK) {
    workerScope.postMessage({ type: PAINT_GAP_MARKED, sinceMs: paintGap.mark(performance.now()) })
  } else if (msg.type === 'close') {
    teardown()
  }
}

/** FR-131 P2 (upstream FR-135 R1) — an error closes a VideoDecoder, so start a
 *  new one and wait for a key frame as after configure() (the leading-delta
 *  gate drops the deltas meanwhile and keeps asking for one). */
function rebuildDecoder(): void {
  try {
    decoder?.close()
  } catch {
    /* already closed by its error */
  }
  decoder = null
  configured = false
  sawKeyframe = false
  framesSkippedAwaitingKey = 0
  // The failed decoder's submissions will never come out.
  framePacer.clear()
  pendingDecodeAt.clear()
  pendingArrivalUs.clear()
  pendingVideoSeq.clear()
  initDecoder()
  // Ask for the key frame at once, past `requestKeyframeResync`'s debounce:
  // rebuilds are few (a budget of DECODE_RECOVER_MAX_ATTEMPTS), and early in a
  // worker's life the debounce swallows a request.
  lastKeyframeReqMs = performance.now()
  workerScope.postMessage({ type: 'request-keyframe' })
}

/** FR-131 P2 — the decoder failed: its error callback (`decoder-error`) or
 *  `decode()` throwing (`decode-error`). `rc-decode-recovery.ts` decides whether
 *  this session replaces the decoder in place. If not, the composable hears the
 *  error as before and takes the path down. */
function onDecoderFailure(type: 'decoder-error' | 'decode-error', err: unknown): void {
  const error = extractErrorMessage(err)
  if (decodeRecovery.onFailure(framesDecoded, performance.now())) {
    workerScope.postMessage({ type: 'decode-recovering', error, attempt: decodeRecovery.attempts })
    rebuildDecoder()
    return
  }
  workerScope.postMessage({ type, error })
}

function initDecoder() {
  if (decoder) return
  decoder = new VideoDecoder({
    output: (frame) => {
      framesDecoded++
      noteOutputForStallCheck()
      // P1 — submit→output latency (queue + decoder time).
      const submittedAt = pendingDecodeAt.get(frame.timestamp)
      if (submittedAt !== undefined) {
        decodeStats.add(performance.now() - submittedAt)
        pendingDecodeAt.delete(frame.timestamp)
      }
      // Snapshot dims BEFORE pacer/paintFrame — paint calls frame.close() in a
      // finally block, after which displayWidth/displayHeight return 0.
      const w = frame.displayWidth
      const h = frame.displayHeight
      statsLastWidth = w
      statsLastHeight = h
      // FR-1 P7 — capture the wire timestamp BEFORE pacer/paint closes the
      // frame (a closed VideoFrame reports 0).
      const wireTsUs = frame.timestamp
      const nowEpochUs = epochNowUs()
      // FR-70 M0 — the same age at ARRIVAL, and the local arrival→paint time.
      const arrivedUs = pendingArrivalUs.get(wireTsUs)
      if (arrivedUs !== undefined) {
        pendingArrivalUs.delete(wireTsUs)
        if (clockOffsetUs !== null) {
          arrivalStats.add(frameAgeMs(wireTsUs, clockOffsetUs, arrivedUs))
        }
      }
      // FR-59 P3 — compute transit drift from complete-frame INGRESS (`arrivedUs`),
      // not post-paint `nowEpochUs`, so local decoder/GPU delay is never
      // misreported to the host congestion controller as network queuing.
      queueDrift.add(wireTsUs, arrivedUs ?? nowEpochUs)
      const videoSeq = pendingVideoSeq.get(wireTsUs)
      if (videoSeq !== undefined) pendingVideoSeq.delete(wireTsUs)

      // FR-131 P2 — decoder output ends an outage, if one is open.
      const recovered = decodeRecovery.onOutput(performance.now())
      if (recovered) {
        workerScope.postMessage({ type: 'decode-recovered', ms: Math.round(recovered.ms), attempts: recovered.attempts })
      }

      framePacer.enqueue({
        frame,
        close: () => frame.close(),
        width: w,
        height: h,
        wireTsUs,
        arrivedUs,
        videoSeq,
      })
    },
    error: (err) => {
      onDecoderFailure('decoder-error', err)
    },
  })
  // Configure now; the default `vp09.01.10.08` is unconditionally
  // supported by WebCodecs in Chromium-based browsers (libvpx ships
  // in-tree). If a future Chrome deprecates profile 1 we'll see the
  // rejection in the error callback. Tests may override via
  // `init-canvas.codec`.
  try {
    decoder.configure({
      codec: activeCodec,
      optimizeForLatency: true,
      // Hardware-decode preference. Profile-1 (4:4:4) HW decode is
      // rare — Intel Tiger Lake+, some AMD; NVDEC and Intel UHD 630
      // don't expose it. `'prefer-hardware'` was tried (added in
      // aac736b) on the theory Chromium would silently fall back to
      // SW decode on GPUs without 4:4:4 support — but on Chrome 148
      // it does NOT: `configure()` accepts the hint, then the first
      // real frame hard-rejects with "Unsupported configuration",
      // the decoder closes, and the canvas goes black (field repro
      // 2026-05-21, RTX 5090 + UHD 630). `'no-preference'` lets
      // Chromium pick HW decode where it genuinely exists and SW
      // otherwise — the actual silent-fallback behaviour we want.
      // 2026-07-24 — `decodePref` (localStorage A/B) can override to
      // prefer-software/-hardware for the decode-stall field diagnosis;
      // defaults to 'no-preference' (unchanged behaviour).
      hardwareAcceleration: decodePref,
    } as VideoDecoderConfig)
    configured = true
    workerScope.postMessage({
      type: 'decoder-configured',
      codec: activeCodec,
      pref: decodePref,
    })
  } catch (err) {
    workerScope.postMessage({
      type: 'decoder-configure-error',
      codec: activeCodec,
      error: extractErrorMessage(err),
    })
  }
}

function handlePacedPaint(entry: PacedVideoEntry): void {
  const { frame, width: w, height: h, wireTsUs, arrivedUs, videoSeq } = entry
  const tiles = videoSeq !== undefined ? tileOverlay.consumeTilesForFrame(videoSeq) : null
  const benchClone = bench.take(frame)
  const paintT0 = performance.now()
  const drew = paintFrame(frame, w, h, tiles)
  const paintDone = performance.now()
  paintStats.add(paintDone - paintT0)
  if (drew) {
    statsFramesInWindow++
    if (videoSeq !== undefined) lastPaintedVideoSeq = videoSeq
    lastRenderedW = w
    lastRenderedH = h
    if (tiles && tiles.length > 0) losslessTilesApplied += tiles.length
  }
  const isVisibleSurface = drew && surfaceGen > 0
  if (isVisibleSurface) visibleFramesDecoded++
  const gapClosed = isVisibleSurface ? paintGap.painted(paintDone) : null
  if (gapClosed) workerScope.postMessage({ type: PAINT_GAP_CLOSED, gapMs: gapClosed.gapMs })
  if (benchClone) bench.settle(benchClone, epochNowMs())

  const paintedEpochUs = epochNowUs()
  if (clockOffsetUs !== null) {
    ageStats.add(frameAgeMs(wireTsUs, clockOffsetUs, paintedEpochUs))
  }
  if (arrivedUs !== undefined) {
    viewerStats.add((paintedEpochUs - arrivedUs) / 1000)
  }

  // rc.187 — report dims on frame 1, on every size change, AND on the first
  // paint to a newly attached visible surface generation.
  if (
    w !== lastPostedW
    || h !== lastPostedH
    || (isVisibleSurface && surfaceGen !== lastPostedVisibleGen)
  ) {
    lastPostedW = w
    lastPostedH = h
    if (isVisibleSurface) lastPostedVisibleGen = surfaceGen
    workerScope.postMessage({
      type: 'first-frame',
      width: w,
      height: h,
      surfaceGen,
      surfaceVisible: isVisibleSurface,
    })
  }
  if (perFrameMsg && framesDecoded > 1) {
    workerScope.postMessage({
      type: 'frame-decoded',
      count: framesDecoded,
      surfaceGen,
      surfaceVisible: isVisibleSurface,
    })
  }
  maybeEmitStats()
}

function consumeBytes(bytes: Uint8Array, frameSeq: number | null): void {
  let cursor = 0
  while (cursor < bytes.length) {
    if (assembler.payloadBuf === null) {
      // Still collecting the 13-byte header.
      const need = HEADER_BYTES - assembler.headerHave
      const take = Math.min(need, bytes.length - cursor)
      assembler.headerBuf.set(
        bytes.subarray(cursor, cursor + take),
        assembler.headerHave,
      )
      assembler.headerHave += take
      cursor += take
      if (assembler.headerHave === HEADER_BYTES) {
        // Header complete — parse it.
        const view = new DataView(
          assembler.headerBuf.buffer,
          assembler.headerBuf.byteOffset,
          HEADER_BYTES,
        )
        const size = view.getUint32(0, true /* little-endian */)
        const flags = view.getUint8(4)
        const ts_lo = view.getUint32(5, true)
        const ts_hi = view.getUint32(9, true)
        const ts_us = (BigInt(ts_hi) << 32n) | BigInt(ts_lo)
        if (size === 0 || size > 16 * 1024 * 1024) {
          // Out-of-spec; drop and resync. 16 MB cap is generous —
          // a 4K I444 keyframe at very high bitrate is ~6 MB.
          workerScope.postMessage({
            type: 'frame-rejected',
            reason: 'implausible-size',
            size,
          })
          assembler.headerHave = 0
          continue
        }
        assembler.payloadBuf = new Uint8Array(size)
        assembler.payloadHave = 0
        assembler.pendingPayloadSize = size
        assembler.pendingFlags = flags
        assembler.pendingTimestampUs = ts_us
        assembler.pendingFrameSeq = frameSeq
      }
    } else {
      // Filling payload.
      const need = assembler.pendingPayloadSize - assembler.payloadHave
      const take = Math.min(need, bytes.length - cursor)
      assembler.payloadBuf.set(
        bytes.subarray(cursor, cursor + take),
        assembler.payloadHave,
      )
      assembler.payloadHave += take
      cursor += take
      if (assembler.payloadHave === assembler.pendingPayloadSize) {
        emitFrame()
        // Reset for the next frame.
        assembler.headerHave = 0
        assembler.payloadBuf = null
        assembler.payloadHave = 0
        assembler.pendingFrameSeq = null
      }
    }
  }
}

function handleLosslessTilesFrame(payload: Uint8Array): void {
  let batch
  try {
    batch = parseLosslessTileBatch(payload)
  } catch (err) {
    workerScope.postMessage({
      type: 'frame-rejected',
      reason: 'invalid-lossless-tiles',
      error: extractErrorMessage(err),
    })
    return
  }
  if (!tileOverlay.isValidForBaseSeq(batch.baseFrameSeq)) {
    return
  }
  const gen = activePeerGen
  void decodeLosslessTileBatch(batch)
    .then((decodedTiles) => {
      if (gen !== activePeerGen) return
      if (!tileOverlay.isValidForBaseSeq(batch.baseFrameSeq)) return
      if (!tileOverlay.commitDecodedBatch(batch.baseFrameSeq, decodedTiles)) return
      if (lastPaintedVideoSeq === batch.baseFrameSeq) {
        const readyTiles = tileOverlay.consumeTilesForFrame(batch.baseFrameSeq)
        if (readyTiles && readyTiles.length > 0 && compositeLosslessTiles(readyTiles)) {
          losslessTilesApplied += readyTiles.length
        }
      }
    })
    .catch((err) => {
      workerScope.postMessage({
        type: 'frame-rejected',
        reason: 'lossless-tile-decode-error',
        error: extractErrorMessage(err),
      })
    })
}

function emitFrame(): void {
  const rawPayload = assembler.payloadBuf
  if (!rawPayload) return
  const flags = assembler.pendingFlags
  let payload = rawPayload

  if (frameTelemetry && (flags & FLAG_TELEMETRY_TRAILER) !== 0) {
    const stripped = stripTelemetryTrailer(flags, rawPayload)
    if (!stripped.valid) {
      workerScope.postMessage({
        type: 'frame-rejected',
        reason: 'invalid-telemetry-trailer',
      })
      return
    }
    payload = stripped.videoPayload
    if (stripped.telemetry) {
      hostEncodeStats.add(stripped.telemetry.hostEncodeUs / 1000)
      lastHostEncodeUs = stripped.telemetry.hostEncodeUs
      lastInputSeq = stripped.telemetry.lastInputSeq
    }
  }

  if (losslessTiles && (flags & FLAG_LOSSLESS_TILES) !== 0) {
    handleLosslessTilesFrame(payload)
    return
  }

  if (!decoder || !configured) return
  const seq = assembler.pendingFrameSeq ?? ++fallbackVideoSeq
  tileOverlay.onVideoFrameArrived(seq)

  const isKey = (flags & FLAG_KEYFRAME) !== 0
  // rc.103 — gate on the first keyframe (see `sawKeyframe` note above).
  if (!shouldDecodeFrame(sawKeyframe, isKey)) {
    framesSkippedAwaitingKey++
    // 2026-07-24 freeze fix — keep re-requesting the resync IDR while gated
    // (mirrors the HEVC worker; see its comment for the full field story).
    // The backlog branch fires the request once then re-arms the gate; a lost
    // request or a far-away GOP boundary left the decoder wedged on a stale
    // frame. Debounced + agent-clamped to ~4 req/s.
    requestKeyframeResync()
    if (framesSkippedAwaitingKey === 1 || framesSkippedAwaitingKey % 60 === 0) {
      workerScope.postMessage({
        type: 'awaiting-keyframe',
        dropped: framesSkippedAwaitingKey,
      })
    }
    return
  }
  if (isKey && !sawKeyframe) {
    sawKeyframe = true
    workerScope.postMessage({
      type: 'keyframe-acquired',
      droppedBefore: framesSkippedAwaitingKey,
    })
  }
  // rc.130 — backlog shed. Drop this delta + re-arm the keyframe gate (so we
  // keep dropping deltas, which would otherwise decode-error against the
  // missing reference) until the resync IDR lands.
  if (!isKey && decoder.decodeQueueSize > maxDecodeQueue) {
    framesDroppedBacklog++
    sawKeyframe = false
    requestKeyframeResync()
    if (framesDroppedBacklog === 1 || framesDroppedBacklog % 60 === 0) {
      workerScope.postMessage({
        type: 'backlog-drop',
        dropped: framesDroppedBacklog,
        queue: decoder.decodeQueueSize,
      })
    }
    return
  }
  // EncodedVideoChunk.timestamp is a microsecond integer per spec.
  // We pass the agent-side capture timestamp through unmodified —
  // VideoDecoder uses it for ordering / frame.timestamp passthrough.
  const ts = Number(assembler.pendingTimestampUs)
  try {
    const chunk = new EncodedVideoChunk({
      type: isKey ? 'key' : 'delta',
      timestamp: ts,
      data: payload,
    })
    // P1 — record the submission time for the submit→output hop. Bounded:
    // matched entries delete themselves; a decoder that never outputs
    // (gate/drop churn) can't grow the map past 240.
    if (pendingDecodeAt.size > 240) pendingDecodeAt.clear()
    pendingDecodeAt.set(ts, performance.now())
    // FR-70 M0 — and the frame's arrival (its last chunk is in hand here).
    if (pendingArrivalUs.size > 240) pendingArrivalUs.clear()
    pendingArrivalUs.set(ts, epochNowUs())
    if (pendingVideoSeq.size > 240) pendingVideoSeq.clear()
    pendingVideoSeq.set(ts, seq)
    decoder.decode(chunk)
  } catch (err) {
    onDecoderFailure('decode-error', err)
  }
}

function compositeLosslessTiles(tiles: readonly DecodedLosslessTile[]): boolean {
  if (!canvas || webglContextLost || webglUnrecoverable || lastRenderedW <= 0 || lastRenderedH <= 0) {
    return false
  }
  ensureFsrRenderer()
  if (fsr && !fsrUnavailable) {
    const target = computeRenderTarget(
      lastRenderedW,
      lastRenderedH,
      viewport?.cssW ?? 0,
      viewport?.cssH ?? 0,
      viewport?.dpr ?? 1,
      sharpenMode,
    )
    if (fsr.applyTiles(tiles, target.w, target.h, target.pass, sharpness)) {
      lastRenderPass = target.pass
      return true
    }
    if (fsr.lost) {
      webglContextLost = true
      fsr.dispose()
      fsr = null
      return false
    }
    fsr.dispose()
    fsr = null
    fsrRebuilds++
    if (fsrRebuilds > MAX_FSR_REBUILDS) {
      reportFsrFallback('gl-context-lost')
    } else {
      fsr = createFsrForCanvas(canvas)
    }
    return false
  }
  if (ctx) {
    compositeLosslessTiles2d(ctx, lastRenderedW, lastRenderedH, tiles)
    return true
  }
  return false
}

function paintFrame(
  frame: VideoFrame,
  w: number,
  h: number,
  tiles: readonly DecodedLosslessTile[] | null = null,
): boolean {
  if (!canvas || webglContextLost || webglUnrecoverable) {
    frame.close()
    return false
  }
  try {
    // Rebuild FsrRenderer BEFORE checking `!fsr && !ctx` so a restored WebGL
    // context never stalls in a permanent no-op render guard.
    ensureFsrRenderer()
    if (!fsr && !ctx) {
      return false
    }
    // P7 + Wave 2 — Direct WebGL2 Swapchain + FSR1 + lossless tile overlay.
    const target = computeRenderTarget(
      w,
      h,
      viewport?.cssW ?? 0,
      viewport?.cssH ?? 0,
      viewport?.dpr ?? 1,
      fsrUnavailable ? 'off' : sharpenMode,
    )
    if (fsr && !fsrUnavailable) {
      const rendered = fsr.render(
        frame,
        w,
        h,
        target.w,
        target.h,
        target.pass,
        sharpness,
        tiles ?? undefined,
      )
      if (rendered) {
        lastRenderPass = target.pass
        return true
      }
      if (fsr.lost) {
        webglContextLost = true
        fsr.dispose()
        fsr = null
        return false
      }
      fsr.dispose()
      fsr = null
      fsrRebuilds++
      if (fsrRebuilds > MAX_FSR_REBUILDS) {
        reportFsrFallback('gl-context-lost')
      } else {
        fsr = createFsrForCanvas(canvas)
        if (fsr) {
          const retried = fsr.render(
            frame,
            w,
            h,
            target.w,
            target.h,
            target.pass,
            sharpness,
            tiles ?? undefined,
          )
          if (retried) {
            lastRenderPass = target.pass
            return true
          }
        }
      }
    }
    if (ctx) {
      if (canvas.width !== w) canvas.width = w
      if (canvas.height !== h) canvas.height = h
      ctx.drawImage(frame, 0, 0, w, h)
      if (tiles && tiles.length > 0) {
        compositeLosslessTiles2d(ctx, w, h, tiles)
      }
      lastRenderPass = 'blit'
      return true
    }
    return false
  } catch {
    /* canvas lost mid-teardown */
    return false
  } finally {
    frame.close()
  }
}

function teardown(): void {
  framePacer.clear()
  tileOverlay.reset()
  try {
    decoder?.close()
  } catch {
    /* idempotent */
  }
  decoder = null
  configured = false
  canvas = null
  ctx = null
  framesDecoded = 0
  framesReceived = 0
  surfaceGen = 0
  visibleFramesDecoded = 0
  lastPostedVisibleGen = -1
  lastPostedW = 0
  lastPostedH = 0
  lastRenderedW = 0
  lastRenderedH = 0
  lastPaintedVideoSeq = null
  fallbackVideoSeq = 0
  losslessTilesApplied = 0
  lastHostEncodeUs = null
  lastInputSeq = null
  // rc.103 — re-arm the leading-delta gate for the next decoder.
  sawKeyframe = false
  framesSkippedAwaitingKey = 0
  framesDroppedBacklog = 0
  // P1 — drop the hop-instrumentation state with the session.
  pendingDecodeAt.clear()
  pendingArrivalUs.clear()
  pendingVideoSeq.clear()
  paintStats.snapshotAndReset()
  fwdStats.snapshotAndReset()
  decodeStats.snapshotAndReset()
  ageStats.snapshotAndReset()
  arrivalStats.snapshotAndReset()
  viewerStats.snapshotAndReset()
  hostEncodeStats.snapshotAndReset()
  queueDrift.snapshotAndReset()
  queueDrift.reset()
  clockOffsetUs = null
  outGapMaxMs = 0
  // P7 — release the GL renderer; a fresh session re-creates lazily.
  detachCanvasListeners?.()
  detachCanvasListeners = null
  listenersCanvas = null
  fsr?.dispose()
  fsr = null
  fsrUnavailable = false
  fsrRebuilds = 0
  webglBound = false
  webglContextLost = false
  webglUnrecoverable = false
  lastRenderPass = 'blit'
  viewport = null
  assembler.headerHave = 0
  assembler.payloadBuf = null
  assembler.payloadHave = 0
  assembler.pendingFrameSeq = null
  paintGap.reset()
}

function extractErrorMessage(err: unknown): string {
  if (err instanceof Error) return err.message
  try {
    return String(err)
  } catch {
    return 'unknown'
  }
}

/** Exported for vitest — pure function that parses the 13-byte
 *  frame header. Lets the wire format stay regression-tested
 *  without standing up a full WebCodecs harness. */
export function parseFrameHeader(buf: Uint8Array): {
  payloadSize: number
  flags: number
  timestampUs: bigint
} | null {
  if (buf.length < HEADER_BYTES) return null
  const view = new DataView(buf.buffer, buf.byteOffset, HEADER_BYTES)
  const size = view.getUint32(0, true)
  const flags = view.getUint8(4)
  const ts_lo = view.getUint32(5, true)
  const ts_hi = view.getUint32(9, true)
  const ts_us = (BigInt(ts_hi) << 32n) | BigInt(ts_lo)
  return { payloadSize: size, flags, timestampUs: ts_us }
}

export function isKeyframe(flags: number): boolean {
  return (flags & FLAG_KEYFRAME) !== 0
}

/** rc.103 — leading-delta gate decision, pure for vitest. A delta is only
 *  decodable once a keyframe has been seen; a keyframe is always decodable.
 *  Mirrors rc-hevc-worker so the wire-level invariant is shared. */
export function shouldDecodeFrame(hasSeenKeyframe: boolean, isKey: boolean): boolean {
  return hasSeenKeyframe || isKey
}
