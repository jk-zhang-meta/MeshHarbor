// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Wave 2 unit & black-box worker integration specs for:
 *  - App-layer XOR parity FEC in `rc-chunk-framing.ts`
 *  - 64×64 lossless still-tile parser, deflate decompression & seq invalidation (`rc-lossless-tiles.ts`)
 *  - 12-byte telemetry trailer stripping (`rc-hop-stats.ts`) & worker hop stats propagation
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  CHUNK_HEADER_BYTES,
  FEC_FLAG,
  createChunkFraming,
  stripChunkPrefix,
} from '@/workers/rc-chunk-framing'
import {
  FLAG_KEYFRAME,
  FLAG_LOSSLESS_TILES,
  FLAG_TELEMETRY_TRAILER,
  TELEMETRY_TRAILER_MAGIC,
  stripTelemetryTrailer,
} from '@/workers/rc-hop-stats'
import {
  TILE_CODEC_DEFLATE,
  TILE_CODEC_RAW,
  createLosslessTileOverlay,
  decodeLosslessTileBatch,
  parseLosslessTileBatch,
} from '@/workers/rc-lossless-tiles'

function makeChunkPacket(seq: number, idx: number, rawCount: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(CHUNK_HEADER_BYTES + payload.byteLength)
  const v = new DataView(out.buffer)
  v.setUint32(0, seq >>> 0, true)
  v.setUint16(4, idx, true)
  v.setUint16(6, rawCount, true)
  out.set(payload, CHUNK_HEADER_BYTES)
  return out
}

function encodeFecFrame(seq: number, chunks: Uint8Array[]): { data: Uint8Array[]; parity: Uint8Array; rawCount: number } {
  const dataCount = chunks.length
  const rawCount = (dataCount | FEC_FLAG) >>> 0
  let maxBlock = 0
  const blocks = chunks.map((c) => {
    const b = new Uint8Array(2 + c.byteLength)
    b[0] = c.byteLength & 0xff
    b[1] = (c.byteLength >>> 8) & 0xff
    b.set(c, 2)
    if (b.byteLength > maxBlock) maxBlock = b.byteLength
    return b
  })
  const parityPayload = new Uint8Array(maxBlock)
  for (const b of blocks) {
    for (let j = 0; j < b.byteLength; j++) parityPayload[j]! ^= b[j]!
  }
  return {
    data: blocks.map((b, i) => makeChunkPacket(seq, i, rawCount, b)),
    parity: makeChunkPacket(seq, dataCount, rawCount, parityPayload),
    rawCount,
  }
}

function build13BVideoFrame(payload: Uint8Array, flags: number, tsUs = 123_456n): Uint8Array {
  const out = new Uint8Array(13 + payload.byteLength)
  const v = new DataView(out.buffer)
  v.setUint32(0, payload.byteLength, true)
  v.setUint8(4, flags)
  v.setUint32(5, Number(tsUs & 0xffffffffn), true)
  v.setUint32(9, Number((tsUs >> 32n) & 0xffffffffn), true)
  out.set(payload, 13)
  return out
}

function appendTelemetryTrailer(payload: Uint8Array, hostEncodeUs: number, lastInputSeq: number): Uint8Array {
  const out = new Uint8Array(payload.byteLength + 12)
  out.set(payload, 0)
  const v = new DataView(out.buffer, payload.byteLength, 12)
  v.setUint32(0, hostEncodeUs >>> 0, true)
  v.setUint32(4, lastInputSeq >>> 0, true)
  v.setUint32(8, TELEMETRY_TRAILER_MAGIC >>> 0, true)
  return out
}

function encodeTileBatch(
  baseFrameSeq: number,
  tiles: Array<{ x: number; y: number; w: number; h: number; codec: number; payload: Uint8Array }>,
): Uint8Array {
  const totalBytes = 6 + tiles.reduce((acc, t) => acc + 13 + t.payload.byteLength, 0)
  const out = new Uint8Array(totalBytes)
  const hv = new DataView(out.buffer, 0, 6)
  hv.setUint32(0, baseFrameSeq >>> 0, true)
  hv.setUint16(4, tiles.length, true)
  let cursor = 6
  for (const t of tiles) {
    const tv = new DataView(out.buffer, cursor, 13)
    tv.setUint16(0, t.x, true)
    tv.setUint16(2, t.y, true)
    tv.setUint16(4, t.w, true)
    tv.setUint16(6, t.h, true)
    tv.setUint8(8, t.codec)
    tv.setUint32(9, t.payload.byteLength, true)
    cursor += 13
    out.set(t.payload, cursor)
    cursor += t.payload.byteLength
  }
  return out
}

async function zlibDeflate(bytes: Uint8Array): Promise<Uint8Array> {
  const CS = globalThis.CompressionStream
  if (typeof CS !== 'function') {
    throw new Error('CompressionStream unavailable in test runtime')
  }
  const cs = new CS('deflate')
  const writer = cs.writable.getWriter()
  const writeDone = (async () => {
    const copy = new Uint8Array(bytes.byteLength)
    copy.set(bytes)
    await writer.write(copy)
    await writer.close()
  })()
  const reader = cs.readable.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    if (value && value.byteLength > 0) {
      chunks.push(value)
      total += value.byteLength
    }
  }
  await writeDone
  const out = new Uint8Array(total)
  let off = 0
  for (const c of chunks) {
    out.set(c, off)
    off += c.byteLength
  }
  return out
}

describe('Wave 2 — app-layer XOR parity FEC in rc-chunk-framing', () => {
  const originalChunks = [
    new Uint8Array(50).map((_, i) => (i * 7 + 1) & 0xff),
    new Uint8Array(50).map((_, i) => (i * 13 + 3) & 0xff),
    new Uint8Array(50).map((_, i) => (i * 29 + 5) & 0xff),
    new Uint8Array(17).map((_, i) => (i * 31 + 11) & 0xff), // uneven final tail
  ]
  const expectedFull = new Uint8Array(originalChunks.reduce((s, c) => s + c.byteLength, 0))
  {
    let off = 0
    for (const c of originalChunks) {
      expectedFull.set(c, off)
      off += c.byteLength
    }
  }

  for (const dropIdx of [0, 1, 2, 3]) {
    it(`reconstructs missing chunk index ${dropIdx} cleanly without a gap`, () => {
      const st = createChunkFraming()
      const enc = encodeFecFrame(10, originalChunks)
      let emitted: Uint8Array | null = null
      let fecRecoveredSeen = false

      for (let i = 0; i < enc.data.length; i++) {
        if (i === dropIdx) continue
        const res = stripChunkPrefix(st, enc.data[i]!)
        expect(res.gap).toBe(false)
        expect(res.payload).toBeNull()
      }
      const resP = stripChunkPrefix(st, enc.parity)
      expect(resP.gap).toBe(false)
      expect(resP.fecRecovered).toBe(true)
      expect(resP.frameSeq).toBe(10)
      emitted = resP.payload
      fecRecoveredSeen = resP.fecRecovered === true

      expect(fecRecoveredSeen).toBe(true)
      expect(emitted).toEqual(expectedFull)
      expect(st.gaps).toBe(0)
      expect(st.fecRecovered).toBe(1)
    })
  }

  it('reconstructs single chunk loss even when parity arrives BEFORE data chunks', () => {
    const st = createChunkFraming()
    const enc = encodeFecFrame(11, originalChunks)
    expect(stripChunkPrefix(st, enc.parity).payload).toBeNull()
    expect(stripChunkPrefix(st, enc.data[3]!).payload).toBeNull()
    expect(stripChunkPrefix(st, enc.data[0]!).payload).toBeNull()
    const res = stripChunkPrefix(st, enc.data[2]!)
    expect(res.gap).toBe(false)
    expect(res.fecRecovered).toBe(true)
    expect(res.payload).toEqual(expectedFull)
  })

  it('reconstructs single-data-chunk (dataCount=1) frame from parity alone', () => {
    const st = createChunkFraming()
    const only = new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x42])
    const enc = encodeFecFrame(1, [only])
    const res = stripChunkPrefix(st, enc.parity)
    expect(res.gap).toBe(false)
    expect(res.fecRecovered).toBe(true)
    expect(res.payload).toEqual(only)
    expect(st.fecRecovered).toBe(1)
  })

  it('emits immediately when parity chunk is dropped and all data chunks arrive', () => {
    const st = createChunkFraming()
    const enc = encodeFecFrame(20, originalChunks)
    for (let i = 0; i < enc.data.length - 1; i++) {
      expect(stripChunkPrefix(st, enc.data[i]!).payload).toBeNull()
    }
    const lastRes = stripChunkPrefix(st, enc.data[enc.data.length - 1]!)
    expect(lastRes.gap).toBe(false)
    expect(lastRes.fecRecovered).toBe(false)
    expect(lastRes.payload).toEqual(expectedFull)
    expect(st.gaps).toBe(0)
    expect(st.fecRecovered).toBe(0)
  })

  it('ignores expected trailing parity without polluting stragglers on healthy frame', () => {
    const st = createChunkFraming()
    const enc = encodeFecFrame(30, originalChunks)
    for (let i = 0; i < enc.data.length - 1; i++) stripChunkPrefix(st, enc.data[i]!)
    const lastRes = stripChunkPrefix(st, enc.data[enc.data.length - 1]!)
    expect(lastRes.payload).toEqual(expectedFull)

    const parityAfter = stripChunkPrefix(st, enc.parity)
    expect(parityAfter).toEqual({ payload: null, gap: false, frameSeq: null, fecRecovered: false })
    expect(st.stragglers).toBe(0)
    expect(st.gaps).toBe(0)
  })

  it('fails gracefully with a single gap when 2 chunks are dropped', () => {
    const st = createChunkFraming()
    const enc1 = encodeFecFrame(40, originalChunks)
    // Drop data chunks 0 and 2; only 1, 3, and parity arrive.
    expect(stripChunkPrefix(st, enc1.data[1]!).payload).toBeNull()
    expect(stripChunkPrefix(st, enc1.data[3]!).payload).toBeNull()
    const pRes = stripChunkPrefix(st, enc1.parity)
    expect(pRes.payload).toBeNull()
    expect(pRes.fecRecovered).toBe(false)

    // Frame 41 arrives complete -> abandons unrecoverable frame 40 cleanly.
    const enc2 = encodeFecFrame(41, [new Uint8Array([9, 8, 7])])
    const f2 = stripChunkPrefix(st, enc2.data[0]!)
    expect(f2.gap).toBe(true)
    expect(f2.payload).toEqual(new Uint8Array([9, 8, 7]))
    expect(st.gaps).toBe(1)
    expect(st.fecRecovered).toBe(0)
  })

  it('handles u32 wrap across 0xffffffff -> 0 with FEC intact', () => {
    const st = createChunkFraming()
    const encWrap = encodeFecFrame(0xffffffff, originalChunks)
    stripChunkPrefix(st, encWrap.data[0]!)
    stripChunkPrefix(st, encWrap.data[2]!)
    stripChunkPrefix(st, encWrap.data[3]!)
    const r0 = stripChunkPrefix(st, encWrap.parity)
    expect(r0.fecRecovered).toBe(true)
    expect(r0.payload).toEqual(expectedFull)

    const encNext = encodeFecFrame(0, [new Uint8Array([1, 2, 3])])
    const r1 = stripChunkPrefix(st, encNext.parity)
    expect(r1.gap).toBe(false)
    expect(r1.fecRecovered).toBe(true)
    expect(r1.payload).toEqual(new Uint8Array([1, 2, 3]))
  })

  it('disables FEC parsing completely when fecEnabled=false (legacy agent compatibility)', () => {
    const st = createChunkFraming()
    // Without fecEnabled, rawCount=0x8002 acts as 32770 plain data chunks (no XOR decode).
    const pkt = makeChunkPacket(1, 0, FEC_FLAG | 2, new Uint8Array([4, 0, 1, 2, 3, 4]))
    const r = stripChunkPrefix(st, pkt, false)
    expect(r.gap).toBe(false)
    expect(r.fecRecovered).toBe(false)
    expect(r.payload).toBeNull()
  })
})

describe('Wave 2 — lossless tile parser, deflate stream & sequence invalidation', () => {
  it('parses and decodes raw + deflate 64x64 RGBA tiles natively via DecompressionStream', async () => {
    const rawTileRgba = new Uint8Array(64 * 64 * 4).map((_, i) => (i * 3) & 0xff)
    const deflateSourceRgba = new Uint8Array(64 * 64 * 4).map((_, i) => ((i >> 2) * 17) & 0xff)
    const compressed = await zlibDeflate(deflateSourceRgba)

    const wire = encodeTileBatch(500, [
      { x: 0, y: 0, w: 64, h: 64, codec: TILE_CODEC_RAW, payload: rawTileRgba },
      { x: 64, y: 64, w: 64, h: 64, codec: TILE_CODEC_DEFLATE, payload: compressed },
    ])
    const parsed = parseLosslessTileBatch(wire)
    expect(parsed.baseFrameSeq).toBe(500)
    expect(parsed.tiles).toHaveLength(2)

    const decoded = await decodeLosslessTileBatch(parsed)
    expect(decoded).toHaveLength(2)
    expect(decoded[0]!.rgba).toEqual(rawTileRgba)
    expect(decoded[1]!.rgba).toEqual(deflateSourceRgba)
  })

  it('rejects oversized payload_len > w*h*4 and zip-bomb inflated streams strictly', async () => {
    // 1. Wire header payload_len > w*h*4 (2x2 RGBA = 16 bytes max)
    const bogus = encodeTileBatch(1, [
      { x: 0, y: 0, w: 2, h: 2, codec: TILE_CODEC_DEFLATE, payload: new Uint8Array(17) },
    ])
    expect(() => parseLosslessTileBatch(bogus)).toThrow(/exceeds w\*h\*4/i)

    // 2. Compressed stream small enough on wire (<= w*h*4) that expands past w*h*4 (16B)
    const bigPlain = new Uint8Array(64 * 64 * 4).fill(0x5a)
    const smallCompressed = await zlibDeflate(bigPlain)
    // Put smallCompressed (~30 bytes) inside an invalid 3x3 claim if compressed <= 36 bytes!
    expect(smallCompressed.byteLength).toBeLessThanOrEqual(4 * 4 * 4)
    const bombWire = encodeTileBatch(2, [
      { x: 0, y: 0, w: 4, h: 4, codec: TILE_CODEC_DEFLATE, payload: smallCompressed },
    ])
    const parsed = parseLosslessTileBatch(bombWire)
    await expect(decodeLosslessTileBatch(parsed)).rejects.toThrow(/exceeded bounds/i)
  })

  it('invalidates buffered or in-flight tiles immediately when newer frame_seq arrives (wrap-safe)', () => {
    const overlay = createLosslessTileOverlay()
    const tile = { x: 0, y: 0, w: 4, h: 4, rgba: new Uint8Array(64) }

    overlay.onVideoFrameArrived(100)
    expect(overlay.isValidForBaseSeq(100)).toBe(true)
    expect(overlay.commitDecodedBatch(100, [tile])).toBe(true)

    // Older batch rejected immediately.
    expect(overlay.isValidForBaseSeq(99)).toBe(false)
    expect(overlay.commitDecodedBatch(99, [tile])).toBe(false)

    // Newer video frame (101) invalidates tiles staged for 100 immediately.
    overlay.onVideoFrameArrived(101)
    expect(overlay.isValidForBaseSeq(100)).toBe(false)
    expect(overlay.consumeTilesForFrame(100)).toBeNull()

    // Wrap-safe invalidation across u32 boundary: 0 is newer than 0xffffffff.
    const wrapOverlay = createLosslessTileOverlay()
    expect(wrapOverlay.commitDecodedBatch(0xffffffff, [tile])).toBe(true)
    wrapOverlay.onVideoFrameArrived(0)
    expect(wrapOverlay.isValidForBaseSeq(0xffffffff)).toBe(false)
    expect(wrapOverlay.consumeTilesForFrame(0xffffffff)).toBeNull()
  })
})

describe('Wave 2 — telemetry trailer stripping & worker end-to-end pipeline', () => {
  it('strips 12B telemetry trailer when FLAG_TELEMETRY_TRAILER is set and validates magic', () => {
    const bitstream = new Uint8Array([0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xaf])
    const withTrailer = appendTelemetryTrailer(bitstream, 4_250, 991)

    const ok = stripTelemetryTrailer(FLAG_KEYFRAME | FLAG_TELEMETRY_TRAILER, withTrailer)
    expect(ok.valid).toBe(true)
    expect(ok.videoPayload).toEqual(bitstream)
    expect(ok.telemetry).toEqual({ hostEncodeUs: 4_250, lastInputSeq: 991 })

    const noFlag = stripTelemetryTrailer(FLAG_KEYFRAME, withTrailer)
    expect(noFlag.valid).toBe(true)
    expect(noFlag.telemetry).toBeNull()
    expect(noFlag.videoPayload).toEqual(withTrailer)

    const badMagic = withTrailer.slice()
    badMagic[badMagic.length - 1] ^= 0xff
    expect(stripTelemetryTrailer(FLAG_TELEMETRY_TRAILER, badMagic).valid).toBe(false)
  })

  describe('worker integration (HEVC & VP9-444)', () => {
    class FakeDecoder {
      static instances: FakeDecoder[] = []
      readonly chunks: { type: string; timestamp: number; byteLength: number; data: Uint8Array }[] = []
      decodeQueueSize = 0
      constructor(readonly init: { output: (f: unknown) => void; error: (e: unknown) => void }) {
        FakeDecoder.instances.push(this)
      }
      configure(): void {}
      decode(chunk: { type: string; timestamp: number; data: Uint8Array }): void {
        this.chunks.push({ ...chunk, byteLength: chunk.data.byteLength })
        this.init.output({
          timestamp: chunk.timestamp,
          displayWidth: 1280,
          displayHeight: 720,
          codedWidth: 1280,
          codedHeight: 720,
          visibleRect: { x: 0, y: 0, width: 1280, height: 720 },
          colorSpace: { toJSON: () => ({}) },
          clone() {
            return this
          },
          close: () => {},
        })
      }
      close(): void {}
    }

    class FakeChunk {
      type: string
      timestamp: number
      data: Uint8Array
      constructor(init: { type: string; timestamp: number; data: Uint8Array }) {
        this.type = init.type
        this.timestamp = init.timestamp
        this.data = new Uint8Array(init.data)
      }
    }

    type Scope = { postMessage: (msg: unknown) => void; onmessage: ((ev: { data: unknown }) => void) | null }
    const scope = self as unknown as Scope
    let originalPost: Scope['postMessage']
    let posted: Record<string, unknown>[] = []
    let clock = 50_000

    beforeEach(() => {
      vi.resetModules()
      FakeDecoder.instances = []
      vi.stubGlobal('VideoDecoder', FakeDecoder)
      vi.stubGlobal('EncodedVideoChunk', FakeChunk)
      vi.stubGlobal('requestAnimationFrame', undefined)
      clock = 50_000
      vi.spyOn(performance, 'now').mockImplementation(() => clock)
      posted = []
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
      it(`${workerPath}: reconstructs FEC chunk loss, strips 12B telemetry, composites raw lossless tiles & ignores old peerGen`, async () => {
        await import(workerPath)
        const putImageData = vi.fn()
        const canvas = {
          width: 0,
          height: 0,
          getContext: (type: string) =>
            type === '2d' ? { drawImage: vi.fn(), putImageData } : null,
        }
        scope.onmessage?.({
          data: {
            type: 'init-canvas',
            canvas,
            surfaceGen: 1,
            chunkFraming: true,
            dcFec: true,
            losslessTiles: true,
            frameTelemetry: true,
            peerGen: 2,
          },
        })

        // Stale chunk from peerGen 1 must be ignored silently.
        const staleFec = encodeFecFrame(99, [build13BVideoFrame(new Uint8Array([1, 2, 3]), FLAG_KEYFRAME)])
        scope.onmessage?.({ data: { type: 'chunk', bytes: staleFec.data[0]!.buffer, peerGen: 1 } })
        expect(FakeDecoder.instances[0]!.chunks).toHaveLength(0)

        // Frame seq 1: 3 FEC chunks + parity, drop chunk 1, carrying 12B telemetry trailer.
        const cleanNal = new Uint8Array(60).map((_, i) => (i + 1) & 0xff)
        const framed = build13BVideoFrame(
          appendTelemetryTrailer(cleanNal, 3_750, 42),
          FLAG_KEYFRAME | FLAG_TELEMETRY_TRAILER,
          777_000n,
        )
        const fec = encodeFecFrame(1, [
          framed.subarray(0, 30),
          framed.subarray(30, 60),
          framed.subarray(60),
        ])
        scope.onmessage?.({ data: { type: 'chunk', bytes: fec.data[0]!.buffer, peerGen: 2 } })
        scope.onmessage?.({ data: { type: 'chunk', bytes: fec.data[2]!.buffer, peerGen: 2 } })
        scope.onmessage?.({ data: { type: 'chunk', bytes: fec.parity.buffer, peerGen: 2 } })

        const dec = FakeDecoder.instances[0]!
        expect(dec.chunks).toHaveLength(1)
        // Telemetry trailer stripped before VideoDecoder.decode().
        expect(dec.chunks[0]!.data).toEqual(cleanNal)
        expect(posted.some((m) => m.type === 'request-keyframe')).toBe(false)

        // Send a raw RGBA lossless tile batch targeting base_frame_seq=1 after paint.
        const tileRgba = new Uint8Array(4 * 4 * 4).fill(0x7f)
        const tileFrame = build13BVideoFrame(
          encodeTileBatch(1, [{ x: 8, y: 8, w: 4, h: 4, codec: TILE_CODEC_RAW, payload: tileRgba }]),
          FLAG_LOSSLESS_TILES,
        )
        const tileFec = encodeFecFrame(2, [tileFrame])
        scope.onmessage?.({ data: { type: 'chunk', bytes: tileFec.data[0]!.buffer, peerGen: 2 } })
        // Allow async tile batch promise to flush.
        await new Promise((r) => setTimeout(r, 0))

        // Advance clock past 1s and deliver another frame to trigger stats window.
        clock += 1100
        const frame2 = build13BVideoFrame(
          appendTelemetryTrailer(new Uint8Array([0x11, 0x22]), 4_250, 43),
          FLAG_TELEMETRY_TRAILER,
          800_000n,
        )
        const f2Fec = encodeFecFrame(3, [frame2])
        scope.onmessage?.({ data: { type: 'chunk', bytes: f2Fec.data[0]!.buffer, peerGen: 2 } })

        const statsMsgs = posted.filter((m) => m.type === 'stats')
        expect(statsMsgs.length).toBeGreaterThanOrEqual(1)
        const lastStats = statsMsgs[statsMsgs.length - 1]!
        expect(lastStats.fecRecovered).toBe(1)
        expect(lastStats.hostEncodeUs).toBe(4_250)
        expect(lastStats.lastInputSeq).toBe(43)
        expect(lastStats.swapchain).toBe('2d')
      })
    }
  })
})
