// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Browser-side resilience primitives for Remote Control file transfers (>2 GiB
 * streaming downloads via OPFS fallback, IndexedDB chunk/stripe checkpointing
 * across WebRTC X14 reconnects, and adaptive credit-driven X14 upload pacing).
 */

export const ADAPTIVE_PACE_MIN_BPS = 1 * 1024 * 1024 // 1 MiB/s floor under congestion
export const ADAPTIVE_PACE_INITIAL_BPS = 8 * 1024 * 1024 // 8 MiB/s initial (replaces 2 MiB/s cap)
export const ADAPTIVE_PACE_MAX_BPS = 64 * 1024 * 1024 // 64 MiB/s ceiling on fast links
export const ADAPTIVE_BURST_MIN_BYTES = 64 * 1024
export const ADAPTIVE_BURST_MAX_BYTES = 512 * 1024
export const DEFAULT_CHECKPOINT_TTL_MS = 7 * 24 * 60 * 60 * 1000 // 7 days

export interface SaveWritableLike {
  write: (data: ArrayBuffer | Uint8Array) => Promise<void>
  close: () => Promise<void>
  abort: (reason?: unknown) => Promise<void>
  seek?: (position: number) => Promise<void>
  truncate?: (size: number) => Promise<void>
}

export interface RcTransferCheckpoint {
  transferId: string
  direction: 'upload' | 'download'
  agentId: string
  path: string
  name: string
  totalSize: number
  sha256?: string
  etag?: string
  bytesCompleted: number
  stripeOffsets: Record<number, number>
  updatedAtMs: number
}

/**
 * Adaptive token-bucket stripe pacer driven by receiver credit replenishments
 * (`window_halvings`) and WebRTC SCTP `bufferedAmount`, removing the hardcoded
 * 2 MiB/s upload cap while backing off gracefully under receiver/link load.
 */
export class AdaptiveStripePacer {
  private rateBps: number
  private burstBytes: number
  private tokens: number
  private lastRefillMs: number
  private lastWindowHalvings = 0

  constructor(nowMs: number, initialRateBps = ADAPTIVE_PACE_INITIAL_BPS) {
    this.rateBps = clamp(initialRateBps, ADAPTIVE_PACE_MIN_BPS, ADAPTIVE_PACE_MAX_BPS)
    this.burstBytes = this.computeBurst(this.rateBps)
    this.tokens = this.burstBytes
    this.lastRefillMs = nowMs
  }

  private computeBurst(rate: number): number {
    // ~25 ms worth of burst clamped to [64 KiB, 512 KiB].
    return clamp(Math.round(rate * 0.025), ADAPTIVE_BURST_MIN_BYTES, ADAPTIVE_BURST_MAX_BYTES)
  }

  get currentRateBps(): number {
    return this.rateBps
  }

  get currentBurstBytes(): number {
    return this.burstBytes
  }

  /**
   * Adjust rate on each `files:upload.credit` replenishment:
   * - Receiver window halving OR high SCTP buffer -> multiplicative decrease (x0.65).
   * - Clean credit replenish with low buffer -> additive increase (+4 MiB/s up to 64 MiB/s).
   */
  onCreditReplenish(windowHalvings: number, bufferedAmount: number, highWaterMark: number): void {
    const halved = windowHalvings > this.lastWindowHalvings
    this.lastWindowHalvings = Math.max(this.lastWindowHalvings, windowHalvings)
    if (halved || bufferedAmount > highWaterMark) {
      this.rateBps = Math.max(ADAPTIVE_PACE_MIN_BPS, Math.floor(this.rateBps * 0.65))
    } else {
      this.rateBps = Math.min(ADAPTIVE_PACE_MAX_BPS, this.rateBps + 4 * 1024 * 1024)
    }
    this.burstBytes = this.computeBurst(this.rateBps)
    this.tokens = Math.min(this.tokens, this.burstBytes)
  }

  /**
   * Attempt to consume `stepBytes` at `nowMs`. Returns `0` if ready to send
   * immediately, or positive wait milliseconds needed before tokens replenish.
   */
  tryConsume(stepBytes: number, nowMs: number): number {
    const elapsedMs = Math.max(0, nowMs - this.lastRefillMs)
    this.lastRefillMs = nowMs
    this.tokens = Math.min(
      this.burstBytes,
      this.tokens + (elapsedMs * this.rateBps) / 1000,
    )
    if (this.tokens < stepBytes) {
      return Math.max(1, Math.ceil(((stepBytes - this.tokens) * 1000) / this.rateBps))
    }
    this.tokens -= stepBytes
    return 0
  }
}

function clamp(v: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, v))
}

/**
 * Validate 64-bit safe-integer slice bounds for >2 GiB File/Blob streaming
 * without loading entire files into browser memory.
 */
export function computeSafeChunkSlice(
  totalSize: number,
  offset: number,
  maxChunkBytes: number,
): { start: number; end: number; length: number } {
  if (!Number.isSafeInteger(totalSize) || totalSize < 0) {
    throw new RangeError(`invalid transfer totalSize: ${totalSize}`)
  }
  if (!Number.isSafeInteger(offset) || offset < 0 || offset > totalSize) {
    throw new RangeError(`invalid chunk offset ${offset} for totalSize ${totalSize}`)
  }
  const len = Math.max(0, Math.min(maxChunkBytes, totalSize - offset))
  return { start: offset, end: offset + len, length: len }
}

/**
 * Attempt to open a disk-backed Origin Private File System (OPFS) streaming sink
 * so >2 GiB downloads work safely with O(1) RAM on Firefox/Safari/browsers
 * without `window.showSaveFilePicker`. Returns `null` if OPFS is unavailable.
 */
export async function tryOpenOpfsStreamingSink(
  transferId: string,
  suggestedName: string,
): Promise<SaveWritableLike | null> {
  try {
    const nav = globalThis.navigator as
      | (Navigator & {
          storage?: {
            getDirectory?: () => Promise<{
              getDirectoryHandle: (
                name: string,
                opts?: { create?: boolean },
              ) => Promise<{
                getFileHandle: (
                  name: string,
                  opts?: { create?: boolean },
                ) => Promise<{
                  createWritable: () => Promise<SaveWritableLike>
                  getFile: () => Promise<File>
                }>
                removeEntry: (name: string) => Promise<void>
              }>
            }>
          }
        })
      | undefined
    if (typeof nav?.storage?.getDirectory !== 'function') {
      return null
    }
    const root = await nav.storage.getDirectory()
    const stageDir = await root.getDirectoryHandle('meshharbor-rc-downloads', { create: true })
    const safeFileName = `${transferId.replace(/[^A-Za-z0-9_.-]/g, '_')}.part`
    const fileHandle = await stageDir.getFileHandle(safeFileName, { create: true })
    const inner = await fileHandle.createWritable()
    let closedOrAborted = false

    const cleanupOpfs = () => {
      void stageDir.removeEntry(safeFileName).catch(() => {})
    }

    return {
      async write(data: ArrayBuffer | Uint8Array): Promise<void> {
        const chunk: FileSystemWriteChunkType =
          data instanceof Uint8Array
            ? data.buffer instanceof ArrayBuffer
              ? (data as Uint8Array<ArrayBuffer>)
              : new Uint8Array(data)
            : data
        await inner.write(chunk)
      },
      async seek(position: number): Promise<void> {
        if (typeof inner.seek === 'function') {
          await inner.seek(position)
        }
      },
      async truncate(size: number): Promise<void> {
        if (typeof inner.truncate === 'function') {
          await inner.truncate(size)
        }
      },
      async close(): Promise<void> {
        if (closedOrAborted) return
        closedOrAborted = true
        await inner.close()
        // Trigger browser download from disk-backed OPFS File handle without
        // buffering chunks in JS heap, then clean OPFS staging entry.
        const file = await fileHandle.getFile()
        if (typeof document !== 'undefined' && typeof URL?.createObjectURL === 'function') {
          const url = URL.createObjectURL(file)
          try {
            const a = document.createElement('a')
            a.href = url
            a.download = suggestedName || 'download.bin'
            a.style.display = 'none'
            document.body.appendChild(a)
            a.click()
            document.body.removeChild(a)
          } finally {
            setTimeout(() => {
              URL.revokeObjectURL(url)
              cleanupOpfs()
            }, 5_000)
          }
        } else {
          cleanupOpfs()
        }
      },
      async abort(reason?: unknown): Promise<void> {
        if (closedOrAborted) return
        closedOrAborted = true
        try {
          await inner.abort(reason)
        } finally {
          cleanupOpfs()
        }
      },
    }
  } catch {
    return null
  }
}

export interface RcTransferCheckpointStore {
  save(ckpt: RcTransferCheckpoint): Promise<void>
  load(transferId: string): Promise<RcTransferCheckpoint | null>
  list(agentId?: string): Promise<RcTransferCheckpoint[]>
  remove(transferId: string): Promise<void>
  pruneExpired(nowMs?: number, ttlMs?: number): Promise<number>
}

const IDB_NAME = 'meshharbor-rc-transfer-checkpoints-v1'
const IDB_STORE = 'checkpoints'

/**
 * Create a durable IndexedDB transfer checkpoint store with automatic safe
 * in-memory fallback (for private browsing / SSR / unit tests).
 */
export function createTransferCheckpointStore(): RcTransferCheckpointStore {
  const memory = new Map<string, RcTransferCheckpoint>()

  const openDb = (): Promise<IDBDatabase | null> => {
    if (typeof globalThis.indexedDB === 'undefined') {
      return Promise.resolve(null)
    }
    return new Promise((resolve) => {
      try {
        const req = globalThis.indexedDB.open(IDB_NAME, 1)
        req.onupgradeneeded = () => {
          const db = req.result
          if (!db.objectStoreNames.contains(IDB_STORE)) {
            db.createObjectStore(IDB_STORE, { keyPath: 'transferId' })
          }
        }
        req.onsuccess = () => resolve(req.result)
        req.onerror = () => resolve(null)
      } catch {
        resolve(null)
      }
    })
  }

  return {
    async save(ckpt: RcTransferCheckpoint): Promise<void> {
      const copy: RcTransferCheckpoint = {
        ...ckpt,
        stripeOffsets: { ...ckpt.stripeOffsets },
      }
      memory.set(copy.transferId, copy)
      const db = await openDb()
      if (!db) return
      await new Promise<void>((resolve) => {
        try {
          const tx = db.transaction(IDB_STORE, 'readwrite')
          tx.objectStore(IDB_STORE).put(copy)
          tx.oncomplete = () => {
            db.close()
            resolve()
          }
          tx.onerror = () => {
            db.close()
            resolve()
          }
        } catch {
          db.close()
          resolve()
        }
      })
    },

    async load(transferId: string): Promise<RcTransferCheckpoint | null> {
      const mem = memory.get(transferId)
      if (mem) return { ...mem, stripeOffsets: { ...mem.stripeOffsets } }
      const db = await openDb()
      if (!db) return null
      return new Promise((resolve) => {
        try {
          const tx = db.transaction(IDB_STORE, 'readonly')
          const req = tx.objectStore(IDB_STORE).get(transferId)
          req.onsuccess = () => {
            const val = (req.result as RcTransferCheckpoint | undefined) ?? null
            if (val) memory.set(val.transferId, val)
            db.close()
            resolve(val)
          }
          req.onerror = () => {
            db.close()
            resolve(null)
          }
        } catch {
          db.close()
          resolve(null)
        }
      })
    },

    async list(agentId?: string): Promise<RcTransferCheckpoint[]> {
      const db = await openDb()
      if (db) {
        const fromIdb = await new Promise<RcTransferCheckpoint[]>((resolve) => {
          try {
            const tx = db.transaction(IDB_STORE, 'readonly')
            const req = tx.objectStore(IDB_STORE).getAll()
            req.onsuccess = () => {
              db.close()
              resolve((req.result as RcTransferCheckpoint[]) ?? [])
            }
            req.onerror = () => {
              db.close()
              resolve([])
            }
          } catch {
            db.close()
            resolve([])
          }
        })
        for (const item of fromIdb) {
          memory.set(item.transferId, item)
        }
      }
      const all = Array.from(memory.values())
      return agentId ? all.filter((c) => c.agentId === agentId) : all
    },

    async remove(transferId: string): Promise<void> {
      memory.delete(transferId)
      const db = await openDb()
      if (!db) return
      await new Promise<void>((resolve) => {
        try {
          const tx = db.transaction(IDB_STORE, 'readwrite')
          tx.objectStore(IDB_STORE).delete(transferId)
          tx.oncomplete = () => {
            db.close()
            resolve()
          }
          tx.onerror = () => {
            db.close()
            resolve()
          }
        } catch {
          db.close()
          resolve()
        }
      })
    },

    async pruneExpired(
      nowMs = Date.now(),
      ttlMs = DEFAULT_CHECKPOINT_TTL_MS,
    ): Promise<number> {
      const all = await this.list()
      let pruned = 0
      for (const ckpt of all) {
        if (nowMs - ckpt.updatedAtMs >= ttlMs) {
          await this.remove(ckpt.transferId)
          pruned += 1
        }
      }
      return pruned
    },
  }
}
