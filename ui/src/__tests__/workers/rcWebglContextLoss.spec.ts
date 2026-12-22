// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * P1-12 regression specs: WebGL2 context loss & restoration on both
 * `rc-hevc-worker.ts` and `rc-vp9-444-worker.ts`.
 *
 * Reproduces the permanent rendering freeze where:
 *  1) `webglcontextlost` fired without `e.preventDefault()`, and
 *  2) `FsrRenderer` became `null` while `ctx` remained `null`, causing
 *     `paintFrame()`'s early `if (!fsr && !ctx) return` guard to drop every
 *     frame forever even after `webglcontextrestored`.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { CHUNK_HEADER_BYTES } from '@/workers/rc-chunk-framing'
import { FLAG_KEYFRAME } from '@/workers/rc-hop-stats'

function makeFramedVideoPacket(seq: number, flags: number, payload: Uint8Array, tsUs: bigint): ArrayBuffer {
  const frameLen = 13 + payload.byteLength
  const pkt = new Uint8Array(CHUNK_HEADER_BYTES + frameLen)
  const cv = new DataView(pkt.buffer, 0, CHUNK_HEADER_BYTES)
  cv.setUint32(0, seq, true)
  cv.setUint16(4, 0, true)
  cv.setUint16(6, 1, true)
  const fv = new DataView(pkt.buffer, CHUNK_HEADER_BYTES, 13)
  fv.setUint32(0, payload.byteLength, true)
  fv.setUint8(4, flags)
  fv.setUint32(5, Number(tsUs & 0xffffffffn), true)
  fv.setUint32(9, Number((tsUs >> 32n) & 0xffffffffn), true)
  pkt.set(payload, CHUNK_HEADER_BYTES + 13)
  return pkt.buffer
}

function makeFakeWebglCanvas() {
  let contextLost = false
  let texSeq = 1
  const drawCalls: Array<{ op: string; timestamp?: unknown }> = []
  const listeners = new Map<string, Set<(ev: Event) => void>>()

  const gl = {
    VERTEX_SHADER: 0x8b31,
    FRAGMENT_SHADER: 0x8b30,
    COMPILE_STATUS: 0x8b81,
    LINK_STATUS: 0x8b82,
    TEXTURE_2D: 0x0de1,
    TEXTURE0: 0x84c0,
    TEXTURE_MIN_FILTER: 0x2801,
    TEXTURE_MAG_FILTER: 0x2800,
    TEXTURE_WRAP_S: 0x2802,
    TEXTURE_WRAP_T: 0x2803,
    NEAREST: 0x2600,
    CLAMP_TO_EDGE: 0x812f,
    FRAMEBUFFER: 0x8d40,
    COLOR_ATTACHMENT0: 0x8ce0,
    RGBA8: 0x8058,
    RGBA: 0x1908,
    UNSIGNED_BYTE: 0x1401,
    UNPACK_ALIGNMENT: 0x0cf5,
    TRIANGLES: 0x0004,
    isContextLost: () => contextLost,
    createShader: vi.fn((type: number) => ({ type })),
    shaderSource: vi.fn(),
    compileShader: vi.fn(),
    getShaderParameter: vi.fn(() => true),
    getShaderInfoLog: vi.fn(() => ''),
    deleteShader: vi.fn(),
    createProgram: vi.fn(() => ({ id: 'prog' })),
    attachShader: vi.fn(),
    linkProgram: vi.fn(),
    getProgramParameter: vi.fn(() => true),
    getProgramInfoLog: vi.fn(() => ''),
    deleteProgram: vi.fn(),
    getUniformLocation: vi.fn((_, name: string) => ({ name })),
    createTexture: vi.fn(() => ({ id: texSeq++ })),
    bindTexture: vi.fn(),
    texParameteri: vi.fn(),
    deleteTexture: vi.fn(),
    createFramebuffer: vi.fn(() => ({ id: 'fbo' })),
    bindFramebuffer: vi.fn(),
    framebufferTexture2D: vi.fn(),
    deleteFramebuffer: vi.fn(),
    activeTexture: vi.fn(),
    pixelStorei: vi.fn(),
    texImage2D: vi.fn((...args: unknown[]) => {
      if (args[5] && typeof args[5] === 'object' && 'timestamp' in args[5]) {
        drawCalls.push({ op: 'texImage2D', timestamp: (args[5] as { timestamp: unknown }).timestamp })
      }
    }),
    texSubImage2D: vi.fn(),
    viewport: vi.fn(),
    useProgram: vi.fn(),
    uniform1i: vi.fn(),
    uniform1f: vi.fn(),
    uniform2i: vi.fn(),
    uniform2f: vi.fn(),
    uniform4f: vi.fn(),
    drawArrays: vi.fn(() => drawCalls.push({ op: 'drawArrays' })),
  }

  const getContext = vi.fn((type: string) => (type === 'webgl2' ? gl : null))
  const canvas = {
    width: 0,
    height: 0,
    getContext,
    addEventListener: vi.fn((t: string, h: (ev: Event) => void) => {
      let set = listeners.get(t)
      if (!set) {
        set = new Set()
        listeners.set(t, set)
      }
      set.add(h)
    }),
    removeEventListener: vi.fn((t: string, h: (ev: Event) => void) => {
      listeners.get(t)?.delete(h)
    }),
    dispatchEvent(t: string, ev: Partial<Event> = {}) {
      for (const h of [...(listeners.get(t) ?? [])]) {
        h(ev as Event)
      }
    },
  }

  return {
    canvas,
    gl,
    getContext,
    drawCalls,
    setLost(lost: boolean) {
      contextLost = lost
    },
  }
}

describe('P1-12 — WebGL2 context loss & restoration without permanent render freeze', () => {
  class FakeDecoder {
    decodeQueueSize = 0
    constructor(readonly init: { output: (f: unknown) => void; error: (e: unknown) => void }) {}
    configure(): void {}
    decode(chunk: { timestamp: number }): void {
      const f = {
        timestamp: chunk.timestamp,
        displayWidth: 1280,
        displayHeight: 720,
        codedWidth: 1280,
        codedHeight: 720,
        visibleRect: { x: 0, y: 0, width: 1280, height: 720 },
        colorSpace: { toJSON: () => ({}) },
        clone() {
          return f
        },
        close: vi.fn(),
      }
      this.init.output(f)
    }
    close(): void {}
  }

  class FakeChunk {
    timestamp: number
    constructor(init: { timestamp: number }) {
      this.timestamp = init.timestamp
    }
  }

  type Scope = { postMessage: (msg: unknown) => void; onmessage: ((ev: { data: unknown }) => void) | null }
  const scope = self as unknown as Scope
  let originalPost: Scope['postMessage']
  let posted: Record<string, unknown>[] = []
  let rafCallbacks: Array<FrameRequestCallback> = []
  let clock = 10_000

  beforeEach(() => {
    vi.resetModules()
    rafCallbacks = []
    posted = []
    clock = 10_000
    vi.stubGlobal('VideoDecoder', FakeDecoder)
    vi.stubGlobal('EncodedVideoChunk', FakeChunk)
    vi.stubGlobal(
      'requestAnimationFrame',
      vi.fn((cb: FrameRequestCallback) => {
        rafCallbacks.push(cb)
        return rafCallbacks.length
      }),
    )
    vi.stubGlobal('cancelAnimationFrame', vi.fn())
    vi.spyOn(performance, 'now').mockImplementation(() => clock)
    originalPost = scope.postMessage
    scope.postMessage = (msg) => {
      posted.push(msg as Record<string, unknown>)
    }
  })

  afterEach(() => {
    scope.onmessage?.({ data: { type: 'close' } })
    scope.onmessage = null
    scope.postMessage = originalPost
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
  })

  for (const workerPath of ['@/workers/rc-hevc-worker', '@/workers/rc-vp9-444-worker'] as const) {
    it(`${workerPath}: recovers from webglcontextlost -> webglcontextrestored and renders all 5 post-restoration VideoFrames`, async () => {
      await import(workerPath)
      const rig = makeFakeWebglCanvas()

      scope.onmessage?.({
        data: {
          type: 'init-canvas',
          canvas: rig.canvas,
          surfaceGen: 1,
          chunkFraming: true,
          sharpen: 'on',
          pacerMaxQueue: 2,
        },
      })
      scope.onmessage?.({ data: { type: 'viewport', cssW: 1280, cssH: 720, dpr: 1 } })

      // Render pre-loss frame 1.
      scope.onmessage?.({
        data: { type: 'chunk', bytes: makeFramedVideoPacket(1, FLAG_KEYFRAME, new Uint8Array([1]), 1000n) },
      })
      rafCallbacks.shift()!(16)
      expect(rig.drawCalls.filter((c) => c.op === 'drawArrays')).toHaveLength(1)

      // Simulate GPU webglcontextlost.
      rig.setLost(true)
      const preventDefault = vi.fn()
      rig.canvas.dispatchEvent('webglcontextlost', { preventDefault })
      expect(preventDefault).toHaveBeenCalledTimes(1)
      expect(posted.some((m) => m.type === 'webgl-context-lost')).toBe(true)

      // Frame arriving while lost must NOT touch getContext('2d') or brick recovery.
      scope.onmessage?.({
        data: { type: 'chunk', bytes: makeFramedVideoPacket(2, 0, new Uint8Array([2]), 2000n) },
      })
      if (rafCallbacks.length > 0) rafCallbacks.shift()!(32)
      expect(rig.getContext).not.toHaveBeenCalledWith('2d', expect.anything())
      expect(posted.some((m) => m.type === 'render-fallback')).toBe(false)

      // Simulate GPU webglcontextrestored.
      rig.setLost(false)
      rig.canvas.dispatchEvent('webglcontextrestored')
      expect(posted.some((m) => m.type === 'webgl-context-restored')).toBe(true)

      const drawsBeforeRestoreFrames = rig.drawCalls.filter((c) => c.op === 'drawArrays').length
      const uploadsBeforeRestoreFrames = rig.drawCalls.filter((c) => c.op === 'texImage2D').length

      // Feed 5 post-restoration decoded VideoFrames and verify ALL 5 render cleanly!
      for (let i = 1; i <= 5; i++) {
        const seq = 2 + i
        const ts = BigInt(seq * 1000)
        clock += 16
        scope.onmessage?.({
          data: { type: 'chunk', bytes: makeFramedVideoPacket(seq, 0, new Uint8Array([seq]), ts) },
        })
        expect(rafCallbacks.length).toBeGreaterThan(0)
        rafCallbacks.shift()!(clock)
      }

      expect(rig.drawCalls.filter((c) => c.op === 'drawArrays')).toHaveLength(drawsBeforeRestoreFrames + 5)
      expect(rig.drawCalls.filter((c) => c.op === 'texImage2D')).toHaveLength(uploadsBeforeRestoreFrames + 5)
      expect(rig.getContext).not.toHaveBeenCalledWith('2d', expect.anything())

      // Trigger stats emission and confirm visibleFramesDecoded reflects pre-loss (1) + 5 restored = 6.
      clock += 1100
      scope.onmessage?.({
        data: { type: 'chunk', bytes: makeFramedVideoPacket(8, 0, new Uint8Array([8]), 8000n) },
      })
      const stats = posted.filter((m) => m.type === 'stats').at(-1)!
      expect(stats.visibleFramesDecoded).toBe(6)
      expect(stats.swapchain).toBe('webgl2-direct')
    })

    it(`${workerPath}: never switches a WebGL-bound OffscreenCanvas to 2D if restoration fails permanently`, async () => {
      await import(workerPath)
      const rig = makeFakeWebglCanvas()

      scope.onmessage?.({
        data: {
          type: 'init-canvas',
          canvas: rig.canvas,
          surfaceGen: 1,
          chunkFraming: true,
          sharpen: 'on',
        },
      })

      rig.setLost(true)
      rig.canvas.dispatchEvent('webglcontextlost', { preventDefault: vi.fn() })
      // Context restoration fired while WebGL2 context remains permanently lost.
      rig.canvas.dispatchEvent('webglcontextrestored')

      expect(rig.getContext).not.toHaveBeenCalledWith('2d', expect.anything())
      const fallback = posted.find((m) => m.type === 'render-fallback')
      expect(fallback).toMatchObject({
        type: 'render-fallback',
        reason: 'webgl-restore-failed',
        unrecoverable: true,
      })

      // Subsequent decoded frames fail closed without touching 2D context.
      scope.onmessage?.({
        data: { type: 'chunk', bytes: makeFramedVideoPacket(1, FLAG_KEYFRAME, new Uint8Array([1]), 1000n) },
      })
      if (rafCallbacks.length > 0) rafCallbacks.shift()!(16)
      expect(rig.getContext).not.toHaveBeenCalledWith('2d', expect.anything())

      // Frames decoded while context is lost (`drew === false`) MUST NOT inflate stats.fps.
      clock += 1100
      scope.onmessage?.({
        data: { type: 'chunk', bytes: makeFramedVideoPacket(2, 0, new Uint8Array([2]), 2000n) },
      })
      if (rafCallbacks.length > 0) rafCallbacks.shift()!(clock)
      const stats = posted.filter((m) => m.type === 'stats').at(-1)!
      expect(stats.fps).toBe(0)
    })

    it(`${workerPath}: forwards desynchronized option to WebGL2 context based on ctxMode`, async () => {
      await import(workerPath)
      const rig = makeFakeWebglCanvas()

      scope.onmessage?.({
        data: {
          type: 'init-canvas',
          canvas: rig.canvas,
          surfaceGen: 1,
          ctxMode: 'opaque-desync',
          chunkFraming: true,
        },
      })

      expect(rig.getContext).toHaveBeenCalledWith(
        'webgl2',
        expect.objectContaining({ desynchronized: true }),
      )
    })
  }
})
