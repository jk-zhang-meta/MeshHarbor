// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Wave 2 unit & black-box worker specs for:
 *  - Bounded VSync frame pacer (`rc-frame-pacer.ts`)
 *  - Worker VSync pacing + `.close()` stale-frame leak prevention
 *  - Zero-blit Direct WebGL2 Swapchain + FSR1 + lossless `texSubImage2D` overlay
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createFramePacer, DEFAULT_PACER_MAX_QUEUE } from '@/workers/rc-frame-pacer'
import { FsrRenderer } from '@/workers/rc-fsr-render'
import { FLAG_KEYFRAME, FLAG_LOSSLESS_TILES } from '@/workers/rc-hop-stats'
import { CHUNK_HEADER_BYTES } from '@/workers/rc-chunk-framing'
import { TILE_CODEC_RAW } from '@/workers/rc-lossless-tiles'

function makeFramedVideoPacket(seq: number, flags: number, payload: Uint8Array, tsUs = 1000n): ArrayBuffer {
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

function makeFakeGl() {
  const calls: Array<{ op: string; args: unknown[] }> = []
  let texSeq = 1
  const gl = {
    VERTEX_SHADER: 0x8b31,
    FRAGMENT_SHADER: 0x8b30,
    COMPILE_STATUS: 0x8b81,
    LINK_STATUS: 0x8b82,
    TEXTURE_2D: 0x0de1,
    TEXTURE0: 0x84c0,
    TEXTURE1: 0x84c1,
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
    isContextLost: () => false,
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
    texImage2D: vi.fn((...args: unknown[]) => calls.push({ op: 'texImage2D', args })),
    texSubImage2D: vi.fn((...args: unknown[]) => calls.push({ op: 'texSubImage2D', args })),
    viewport: vi.fn(),
    useProgram: vi.fn(),
    uniform1i: vi.fn(),
    uniform1f: vi.fn(),
    uniform2i: vi.fn(),
    uniform2f: vi.fn(),
    uniform4f: vi.fn(),
    uniform4ui: vi.fn(),
    drawArrays: vi.fn((...args: unknown[]) => calls.push({ op: 'drawArrays', args })),
  }
  return { gl, calls }
}

describe('Wave 2 — bounded VSync frame pacer', () => {
  it('defaults to depth 1 (latest-frame-wins), immediately closing superseded VideoFrames and counting only painted frames', () => {
    expect(DEFAULT_PACER_MAX_QUEUE).toBe(1)
    const rafQueue: Array<{ id: number; cb: FrameRequestCallback }> = []
    let nextId = 1
    const paintedIds: number[] = []
    const closedIds: number[] = []
    const droppedIds: number[] = []

    const pacer = createFramePacer<{ id: number; close(): void }>({
      requestFrame: (cb) => {
        const id = nextId++
        rafQueue.push({ id, cb })
        return id
      },
      cancelFrame: (id) => {
        const idx = rafQueue.findIndex((x) => x.id === id)
        if (idx >= 0) rafQueue.splice(idx, 1)
      },
      onDrop: (item) => droppedIds.push(item.id),
      onPaint: (item) => {
        paintedIds.push(item.id)
        item.close()
      },
    })

    const mk = (id: number) => ({
      id,
      close: () => closedIds.push(id),
    })

    pacer.enqueue(mk(1))
    pacer.enqueue(mk(2)) // supersedes & closes 1 immediately
    pacer.enqueue(mk(3)) // supersedes & closes 2 immediately

    expect(pacer.pending).toBe(1)
    expect(pacer.dropped).toBe(2)
    expect(pacer.painted).toBe(0)
    expect(droppedIds).toEqual([1, 2])
    expect(closedIds).toEqual([1, 2])
    expect(rafQueue).toHaveLength(1)

    // Single VSync tick paints latest frame 3 and leaves queue empty (zero +1 VSync FIFO lag).
    rafQueue.shift()!.cb(16)
    expect(paintedIds).toEqual([3])
    expect(closedIds).toEqual([1, 2, 3])
    expect(pacer.pending).toBe(0)
    expect(pacer.painted).toBe(1)
    expect(rafQueue).toHaveLength(0)
  })

  it('enforces maxQueue <= 2, calls .close() on stale evicted frames, and releases on VSync', () => {
    const rafQueue: Array<{ id: number; cb: FrameRequestCallback }> = []
    let nextId = 1
    const paintedIds: number[] = []
    const closedIds: number[] = []

    const pacer = createFramePacer<{ id: number; close(): void }>({
      maxQueue: 2,
      requestFrame: (cb) => {
        const id = nextId++
        rafQueue.push({ id, cb })
        return id
      },
      cancelFrame: (id) => {
        const idx = rafQueue.findIndex((x) => x.id === id)
        if (idx >= 0) rafQueue.splice(idx, 1)
      },
      onPaint: (item) => {
        paintedIds.push(item.id)
        item.close()
      },
    })

    const mk = (id: number) => ({
      id,
      close: () => closedIds.push(id),
    })

    pacer.enqueue(mk(1))
    pacer.enqueue(mk(2))
    pacer.enqueue(mk(3)) // evicts 1 via .close()
    pacer.enqueue(mk(4)) // evicts 2 via .close()

    expect(pacer.pending).toBe(2)
    expect(pacer.dropped).toBe(2)
    expect(closedIds).toEqual([1, 2])
    expect(paintedIds).toEqual([])
    expect(rafQueue).toHaveLength(1)

    // VSync tick #1 paints frame 3 and schedules next tick for frame 4.
    rafQueue.shift()!.cb(16)
    expect(paintedIds).toEqual([3])
    expect(closedIds).toEqual([1, 2, 3])
    expect(pacer.pending).toBe(1)
    expect(rafQueue).toHaveLength(1)

    // VSync tick #2 paints frame 4.
    rafQueue.shift()!.cb(32)
    expect(paintedIds).toEqual([3, 4])
    expect(closedIds).toEqual([1, 2, 3, 4])
    expect(pacer.pending).toBe(0)
    expect(rafQueue).toHaveLength(0)
  })

  it('closes queued frames and cancels scheduled rAF on clear()', () => {
    const rafQueue: Array<{ id: number; cb: FrameRequestCallback }> = []
    const canceled: number[] = []
    const closed: number[] = []
    let nextId = 10

    const pacer = createFramePacer<{ id: number; close(): void }>({
      maxQueue: 2,
      requestFrame: (cb) => {
        const id = nextId++
        rafQueue.push({ id, cb })
        return id
      },
      cancelFrame: (id) => canceled.push(id),
      onPaint: (item) => item.close(),
    })

    pacer.enqueue({ id: 101, close: () => closed.push(101) })
    pacer.enqueue({ id: 102, close: () => closed.push(102) })
    expect(pacer.pending).toBe(2)

    pacer.clear()
    expect(pacer.pending).toBe(0)
    expect(canceled).toEqual([10])
    expect(closed).toEqual([101, 102])
  })

  describe('worker VSync pacer + Direct WebGL2 swapchain (HEVC & VP9-444)', () => {
    let fakeFrames: Array<{ close: ReturnType<typeof vi.fn>; timestamp: number }> = []

    class FakeDecoder {
      static instances: FakeDecoder[] = []
      decodeQueueSize = 0
      constructor(readonly init: { output: (f: unknown) => void; error: (e: unknown) => void }) {
        FakeDecoder.instances.push(this)
      }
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
        fakeFrames.push(f)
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
      FakeDecoder.instances = []
      fakeFrames = []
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

    for (const workerPath of ['@/workers/rc-hevc-worker', '@/workers/rc-vp9-444-worker']) {
      it(`${workerPath}: binds WebGL2 swapchain directly to transferred canvas with zero 2D blit & VSync-paces frames`, async () => {
        await import(workerPath)
        const { gl, calls } = makeFakeGl()
        const getContext = vi.fn((type: string) => (type === 'webgl2' ? gl : null))
        const canvas = { width: 0, height: 0, getContext }

        scope.onmessage?.({
          data: {
            type: 'init-canvas',
            canvas,
            surfaceGen: 1,
            chunkFraming: true,
            losslessTiles: true,
            sharpen: 'on',
            pacerMaxQueue: 2,
          },
        })
        scope.onmessage?.({
          data: { type: 'viewport', cssW: 1920, cssH: 1080, dpr: 1 },
        })

        // Never touches 2D context on direct WebGL2 swapchain!
        expect(getContext).toHaveBeenCalledWith('webgl2', expect.any(Object))
        expect(getContext).not.toHaveBeenCalledWith('2d', expect.anything())

        // Burst 3 decoded frames before VSync ticks: queue bound (2) evicts frame 0 cleanly via .close().
        scope.onmessage?.({
          data: { type: 'chunk', bytes: makeFramedVideoPacket(1, FLAG_KEYFRAME, new Uint8Array([1]), 1000n) },
        })
        scope.onmessage?.({
          data: { type: 'chunk', bytes: makeFramedVideoPacket(2, 0, new Uint8Array([2]), 2000n) },
        })
        scope.onmessage?.({
          data: { type: 'chunk', bytes: makeFramedVideoPacket(3, 0, new Uint8Array([3]), 3000n) },
        })

        // Frame 0 closed by pacer eviction; frames 1 & 2 wait for VSync (no first-frame yet!).
        expect(fakeFrames[0]!.close).toHaveBeenCalledTimes(1)
        expect(fakeFrames[1]!.close).not.toHaveBeenCalled()
        expect(fakeFrames[2]!.close).not.toHaveBeenCalled()
        expect(posted.filter((m) => m.type === 'first-frame')).toHaveLength(0)

        // Trigger VSync tick #1 -> paints seq 2 via direct WebGL2 swapchain (texImage2D -> drawArrays) + closes frame 1.
        expect(rafCallbacks).toHaveLength(1)
        rafCallbacks.shift()!(16)
        expect(fakeFrames[1]!.close).toHaveBeenCalledTimes(1)
        expect(calls.some((c) => c.op === 'texImage2D')).toBe(true)
        expect(calls.some((c) => c.op === 'drawArrays')).toBe(true)
        expect(posted.filter((m) => m.type === 'first-frame')).toHaveLength(1)

        // Release VSync tick #2 -> paints seq 3 (latest arrived frame) cleanly.
        rafCallbacks.shift()!(32)
        expect(fakeFrames[2]!.close).toHaveBeenCalledTimes(1)

        // Apply a raw lossless tile targeting current painted seq 3 onto the direct WebGL2 swapchain and assert texSubImage2D!
        const tileRgba = new Uint8Array(4 * 4 * 4).fill(0xaa)
        const tileBatch = new Uint8Array(6 + 13 + tileRgba.byteLength)
        new DataView(tileBatch.buffer, 0, 6).setUint32(0, 3, true)
        new DataView(tileBatch.buffer, 0, 6).setUint16(4, 1, true)
        const tv = new DataView(tileBatch.buffer, 6, 13)
        tv.setUint16(0, 0, true)
        tv.setUint16(2, 0, true)
        tv.setUint16(4, 4, true)
        tv.setUint16(6, 4, true)
        tv.setUint8(8, TILE_CODEC_RAW)
        tv.setUint32(9, tileRgba.byteLength, true)
        tileBatch.set(tileRgba, 19)

        scope.onmessage?.({
          data: { type: 'chunk', bytes: makeFramedVideoPacket(4, FLAG_LOSSLESS_TILES, tileBatch, 4000n) },
        })
        await new Promise((r) => setTimeout(r, 0))
        expect(calls.some((c) => c.op === 'texSubImage2D')).toBe(true)

        // Advance clock > 1s and send another frame to trigger stats window.
        clock += 1100
        scope.onmessage?.({
          data: { type: 'chunk', bytes: makeFramedVideoPacket(5, 0, new Uint8Array([5]), 5000n) },
        })
        if (rafCallbacks.length > 0) rafCallbacks.shift()!(48)
        const stats = posted.filter((m) => m.type === 'stats').at(-1)!
        expect(stats.swapchain).toBe('webgl2-direct')
        expect(stats.pacerDropped).toBe(1)
      })
    }

    it('FsrRenderer.create(canvas, { desynchronized }) sets powerPreference + desynchronized and falls back cleanly when gl missing', () => {
      const { gl } = makeFakeGl()
      const getContext = vi.fn(() => gl)
      const goodCanvas = { width: 0, height: 0, getContext } as unknown as OffscreenCanvas
      const r = FsrRenderer.create(goodCanvas, { desynchronized: true })
      expect(r).not.toBeNull()
      expect(r!.directSwapchain).toBe(true)
      expect(getContext).toHaveBeenCalledWith(
        'webgl2',
        expect.objectContaining({
          alpha: false,
          powerPreference: 'high-performance',
          desynchronized: true,
        }),
      )
      r!.dispose()

      const badCanvas = { width: 0, height: 0, getContext: () => null } as unknown as OffscreenCanvas
      expect(FsrRenderer.create(badCanvas)).toBeNull()
    })

    it('rc-hevc-worker: counts HUD stats.fps on painted frames only and preserves firstFrameMeta before frame.close() on spurious crop', async () => {
      // Stub VideoFrame re-wrap to mirror Chrome NVDEC spurious crop behavior
      // where closing the original frame zeroes its codedWidth/displayWidth.
      class FakeRewrapVideoFrame {
        readonly timestamp: number
        readonly codedWidth: number
        readonly codedHeight: number
        readonly displayWidth: number
        readonly displayHeight: number
        readonly visibleRect: { x: number; y: number; width: number; height: number }
        closed = false
        constructor(src: { timestamp: number; codedWidth: number; codedHeight: number }, init: { visibleRect: { x: number; y: number; width: number; height: number } }) {
          this.timestamp = src.timestamp
          this.codedWidth = src.codedWidth
          this.codedHeight = src.codedHeight
          this.displayWidth = init.visibleRect.width
          this.displayHeight = init.visibleRect.height
          this.visibleRect = init.visibleRect
        }
        close() {
          this.closed = true
        }
      }
      vi.stubGlobal('VideoFrame', FakeRewrapVideoFrame)

      class SpuriousCropDecoder {
        decodeQueueSize = 0
        constructor(readonly init: { output: (f: unknown) => void; error: (e: unknown) => void }) {}
        configure(): void {}
        decode(chunk: { timestamp: number }): void {
          let closed = false
          const f = {
            timestamp: chunk.timestamp,
            get codedWidth() { return closed ? 0 : 2560 },
            get codedHeight() { return closed ? 0 : 1600 },
            get displayWidth() { return closed ? 0 : 1280 },
            get displayHeight() { return closed ? 0 : 720 },
            visibleRect: { x: 0, y: 0, width: 1280, height: 720 },
            colorSpace: { toJSON: () => ({}) },
            close: vi.fn(() => { closed = true }),
          }
          this.init.output(f)
        }
        close(): void {}
      }
      vi.stubGlobal('VideoDecoder', SpuriousCropDecoder)

      await import('@/workers/rc-hevc-worker')
      const { gl } = makeFakeGl()
      const getContext = vi.fn((type: string) => (type === 'webgl2' ? gl : null))
      const canvas = { width: 0, height: 0, getContext }

      scope.onmessage?.({
        data: {
          type: 'init-canvas',
          canvas,
          surfaceGen: 1,
          chunkFraming: true,
          ctxMode: 'opaque-desync',
        },
      })
      expect(getContext).toHaveBeenCalledWith(
        'webgl2',
        expect.objectContaining({ desynchronized: true, powerPreference: 'high-performance' }),
      )

      // Burst 4 frames before a single VSync tick (default depth=1 drops 3, paints 1).
      scope.onmessage?.({ data: { type: 'chunk', bytes: makeFramedVideoPacket(1, FLAG_KEYFRAME, new Uint8Array([1]), 1000n) } })
      scope.onmessage?.({ data: { type: 'chunk', bytes: makeFramedVideoPacket(2, 0, new Uint8Array([2]), 2000n) } })
      scope.onmessage?.({ data: { type: 'chunk', bytes: makeFramedVideoPacket(3, 0, new Uint8Array([3]), 3000n) } })
      scope.onmessage?.({ data: { type: 'chunk', bytes: makeFramedVideoPacket(4, 0, new Uint8Array([4]), 4000n) } })

      // Advance 1 s and fire ONE VSync tick -> paints only frame 4!
      clock += 1000
      expect(rafCallbacks).toHaveLength(1)
      rafCallbacks.shift()!(16)

      const firstFrame = posted.find((m) => m.type === 'first-frame') as Record<string, unknown>
      expect(firstFrame).toMatchObject({
        width: 2560,
        height: 1600,
        coded: { w: 2560, h: 1600 },
        display: { w: 1280, h: 720 },
        crop: 'spurious',
        rewrapped: true,
      })

      const stats = posted.filter((m) => m.type === 'stats').at(-1)!
      // Only 1 frame was actually painted during the 1 s window (not 4 decoded!).
      expect(stats.fps).toBe(1)
      expect(stats.pacerDropped).toBe(3)
    })
  })
})
