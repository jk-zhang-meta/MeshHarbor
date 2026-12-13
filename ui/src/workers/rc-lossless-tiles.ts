// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Wave 2 — 64×64 lossless still-tile refinement decoder & invalidation state.
 *
 * Wire format when `FLAG_LOSSLESS_TILES` (`0x02`) is set in the 13-byte
 * `video-bytes` frame header flags byte:
 *
 *   [base_frame_seq: u32 LE, tile_count: u16 LE]
 *   followed by `tile_count` tiles:
 *   [x: u16 LE, y: u16 LE, w: u16 LE, h: u16 LE,
 *    codec: u8 (0 = raw RGBA, 1 = zlib/deflate RGBA),
 *    payload_len: u32 LE, bytes...]
 *
 * Decompresses `codec === 1` natively via Web Streams
 * `DecompressionStream('deflate')` with strict `payload_len <= w * h * 4` and
 * decompressed-output bounds checks, and invalidates stale tiles immediately
 * whenever a newer video frame (`seq > base_frame_seq`, wrap-safe) arrives.
 */

export const FLAG_LOSSLESS_TILES = 0x02
export const TILE_CODEC_RAW = 0
export const TILE_CODEC_DEFLATE = 1

export const TILE_BATCH_HEADER_BYTES = 6
export const TILE_ENTRY_HEADER_BYTES = 13
export const MAX_TILE_COUNT = 4096
export const MAX_TILE_DIM = 4096

export interface RawLosslessTile {
  x: number
  y: number
  w: number
  h: number
  codec: number
  payload: Uint8Array
}

export interface ParsedLosslessTileBatch {
  baseFrameSeq: number
  tiles: RawLosslessTile[]
}

export interface DecodedLosslessTile {
  x: number
  y: number
  w: number
  h: number
  rgba: Uint8Array
}

/** Wrap-safe `a > b` over u32 sequence numbers (mirrors `rc-chunk-framing.ts`). */
export function isSeqNewer(a: number, b: number): boolean {
  const diff = (a - b) >>> 0
  return diff > 0 && diff < 0x80000000
}

/**
 * Parse a `FLAG_LOSSLESS_TILES` payload into validated tile descriptors.
 * Enforces strict bounds (`payload_len <= w * h * 4`, exact slice bounds,
 * and `tile_count` matching the buffer length).
 */
export function parseLosslessTileBatch(payload: Uint8Array): ParsedLosslessTileBatch {
  if (payload.byteLength < TILE_BATCH_HEADER_BYTES) {
    throw new Error('lossless tile batch shorter than 6-byte header')
  }
  const hdr = new DataView(payload.buffer, payload.byteOffset, TILE_BATCH_HEADER_BYTES)
  const baseFrameSeq = hdr.getUint32(0, true)
  const tileCount = hdr.getUint16(4, true)
  if (tileCount > MAX_TILE_COUNT) {
    throw new Error(`lossless tile_count ${tileCount} exceeds max ${MAX_TILE_COUNT}`)
  }

  const tiles: RawLosslessTile[] = []
  let cursor = TILE_BATCH_HEADER_BYTES
  for (let i = 0; i < tileCount; i++) {
    if (cursor + TILE_ENTRY_HEADER_BYTES > payload.byteLength) {
      throw new Error(`truncated lossless tile header at index ${i}`)
    }
    const tv = new DataView(payload.buffer, payload.byteOffset + cursor, TILE_ENTRY_HEADER_BYTES)
    const x = tv.getUint16(0, true)
    const y = tv.getUint16(2, true)
    const w = tv.getUint16(4, true)
    const h = tv.getUint16(6, true)
    const codec = tv.getUint8(8)
    const payloadLen = tv.getUint32(9, true)
    cursor += TILE_ENTRY_HEADER_BYTES

    if (w === 0 || h === 0 || w > MAX_TILE_DIM || h > MAX_TILE_DIM) {
      throw new Error(`invalid lossless tile dimensions ${w}x${h}`)
    }
    if (codec !== TILE_CODEC_RAW && codec !== TILE_CODEC_DEFLATE) {
      throw new Error(`unsupported lossless tile codec ${codec}`)
    }
    const expectedBytes = w * h * 4
    if (payloadLen > expectedBytes) {
      throw new Error(`lossless tile payload ${payloadLen} exceeds w*h*4 (${expectedBytes})`)
    }
    if (codec === TILE_CODEC_RAW && payloadLen !== expectedBytes) {
      throw new Error(`raw RGBA tile length ${payloadLen} !== ${expectedBytes}`)
    }
    if (cursor + payloadLen > payload.byteLength) {
      throw new Error(`truncated lossless tile payload at index ${i}`)
    }

    const tilePayload = payload.subarray(cursor, cursor + payloadLen)
    cursor += payloadLen
    tiles.push({ x, y, w, h, codec, payload: tilePayload })
  }

  if (cursor !== payload.byteLength) {
    throw new Error(`unexpected trailing bytes in lossless tile batch (${payload.byteLength - cursor})`)
  }
  return { baseFrameSeq, tiles }
}

/**
 * Decompress a `codec === 1` zlib/deflate RGBA tile using native Web Streams
 * `DecompressionStream('deflate')`, enforcing `compressed.byteLength <= expectedBytes`
 * and streaming overflow abort if decompressed data exceeds `w * h * 4`.
 */
export async function decompressDeflateTile(
  compressed: Uint8Array,
  expectedBytes: number,
): Promise<Uint8Array> {
  if (compressed.byteLength > expectedBytes) {
    throw new Error(`deflate tile payload ${compressed.byteLength} exceeds w*h*4 (${expectedBytes})`)
  }
  if (typeof DecompressionStream !== 'function') {
    throw new Error('DecompressionStream is unavailable in this worker environment')
  }

  const ds = new DecompressionStream('deflate')
  const writer = ds.writable.getWriter()
  let writeError: unknown = null
  const writeDone = (async () => {
    try {
      const copy = new Uint8Array(compressed.byteLength)
      copy.set(compressed)
      await writer.write(copy)
      await writer.close()
    } catch (err) {
      writeError = err
    }
  })()

  const reader = ds.readable.getReader()
  const out = new Uint8Array(expectedBytes)
  let offset = 0
  let aborted = false
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      if (!value || value.byteLength === 0) continue
      if (offset + value.byteLength > expectedBytes) {
        aborted = true
        await reader.cancel('decompressed tile exceeds w * h * 4')
        throw new Error(`decompressed tile exceeded bounds (${expectedBytes})`)
      }
      out.set(value, offset)
      offset += value.byteLength
    }
  } finally {
    await writeDone
  }
  if (!aborted && writeError) {
    throw writeError
  }
  if (offset !== expectedBytes) {
    throw new Error(`decompressed tile length ${offset} !== expected ${expectedBytes}`)
  }
  return out
}

/** Decode all tiles in a parsed batch into RGBA buffers ready for GPU upload. */
export async function decodeLosslessTileBatch(
  batch: ParsedLosslessTileBatch,
): Promise<DecodedLosslessTile[]> {
  const out: DecodedLosslessTile[] = []
  for (const tile of batch.tiles) {
    const expectedBytes = tile.w * tile.h * 4
    if (tile.codec === TILE_CODEC_RAW) {
      if (tile.payload.byteLength !== expectedBytes) {
        throw new Error(`raw RGBA tile length ${tile.payload.byteLength} !== ${expectedBytes}`)
      }
      const rgba = new Uint8Array(expectedBytes)
      rgba.set(tile.payload)
      out.push({ x: tile.x, y: tile.y, w: tile.w, h: tile.h, rgba })
    } else if (tile.codec === TILE_CODEC_DEFLATE) {
      const rgba = await decompressDeflateTile(tile.payload, expectedBytes)
      out.push({ x: tile.x, y: tile.y, w: tile.w, h: tile.h, rgba })
    } else {
      throw new Error(`unsupported lossless tile codec ${tile.codec}`)
    }
  }
  return out
}

export interface LosslessTileOverlay {
  /** Record that a video frame with `seq` arrived; immediately invalidates any
   *  buffered/pending tiles whose `baseFrameSeq < seq`. */
  onVideoFrameArrived(seq: number): void
  /** Returns true only if no newer video frame (`seq > baseFrameSeq`) has arrived. */
  isValidForBaseSeq(baseFrameSeq: number): boolean
  /** Store decoded tiles for `baseFrameSeq` if still valid; returns false if stale. */
  commitDecodedBatch(baseFrameSeq: number, tiles: DecodedLosslessTile[]): boolean
  /** Retrieve and clear queued decoded tiles matching `frameSeq` right before paint. */
  consumeTilesForFrame(frameSeq: number): DecodedLosslessTile[] | null
  /** Latest video frame seq observed by this overlay. */
  readonly latestVideoSeq: number | null
  /** Reset all cached tiles and sequence state (teardown / decoder reset). */
  reset(): void
}

/** Tracks pending lossless tile batches and invalidates stale batches whenever
 *  a newer video frame (`seq > base_frame_seq`) arrives. */
export function createLosslessTileOverlay(): LosslessTileOverlay {
  let latestSeq: number | null = null
  const pendingBySeq = new Map<number, DecodedLosslessTile[]>()

  function isValid(baseFrameSeq: number): boolean {
    if (latestSeq === null) return true
    return !isSeqNewer(latestSeq, baseFrameSeq)
  }

  return {
    onVideoFrameArrived(seq: number): void {
      if (latestSeq === null || isSeqNewer(seq, latestSeq)) {
        latestSeq = seq
      }
      for (const baseSeq of [...pendingBySeq.keys()]) {
        if (latestSeq !== null && isSeqNewer(latestSeq, baseSeq)) {
          pendingBySeq.delete(baseSeq)
        }
      }
    },
    isValidForBaseSeq(baseFrameSeq: number): boolean {
      return isValid(baseFrameSeq)
    },
    commitDecodedBatch(baseFrameSeq: number, tiles: DecodedLosslessTile[]): boolean {
      if (!isValid(baseFrameSeq)) return false
      const existing = pendingBySeq.get(baseFrameSeq)
      if (existing) {
        existing.push(...tiles)
      } else {
        // Keep bounded to avoid unbounded growth if base frame hasn't painted yet
        if (pendingBySeq.size >= 4) pendingBySeq.clear()
        pendingBySeq.set(baseFrameSeq, [...tiles])
      }
      return true
    },
    consumeTilesForFrame(frameSeq: number): DecodedLosslessTile[] | null {
      const tiles = pendingBySeq.get(frameSeq) ?? null
      if (tiles) pendingBySeq.delete(frameSeq)
      if (!tiles || !isValid(frameSeq)) return null
      return tiles
    },
    get latestVideoSeq() {
      return latestSeq
    },
    reset(): void {
      latestSeq = null
      pendingBySeq.clear()
    },
  }
}

/** Composite decoded lossless RGBA tiles onto a 2D OffscreenCanvas fallback
 *  context (`putImageData`), guarding bounds and test mocks cleanly. */
export function compositeLosslessTiles2d(
  targetCtx: OffscreenCanvasRenderingContext2D,
  w: number,
  h: number,
  tiles: readonly DecodedLosslessTile[],
): void {
  if (typeof ImageData === 'undefined' || typeof targetCtx.putImageData !== 'function') return
  for (const tile of tiles) {
    if (
      tile.w <= 0
      || tile.h <= 0
      || tile.x + tile.w > w
      || tile.y + tile.h > h
      || tile.rgba.byteLength !== tile.w * tile.h * 4
    ) {
      continue
    }
    const clamped = new Uint8ClampedArray(tile.rgba.byteLength)
    clamped.set(tile.rgba)
    targetCtx.putImageData(new ImageData(clamped, tile.w, tile.h), tile.x, tile.y)
  }
}
