// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Moonlight-style bounded VSync frame pacer for WebCodecs worker pipelines.
 *
 * Defaults to depth 1 (latest-frame-wins): when a newer decoded `VideoFrame`
 * arrives while an older decoded `VideoFrame` is still waiting for VSync, the
 * stale decoded frame is immediately evicted & `.close()`d so there is zero
 * standing +1 VSync FIFO lag (never dropping encoded chunks/references).
 * Paints aligned to `requestAnimationFrame` inside the worker, falling back to
 * synchronous immediate paint when `requestAnimationFrame` is unavailable.
 */

export const DEFAULT_PACER_MAX_QUEUE = 1

export interface ClosableFrame {
  close(): void
}

export interface FramePacerOptions<T extends ClosableFrame> {
  /** Maximum decoded frames held waiting for VSync (clamped to 1..2, default 1). */
  maxQueue?: number
  /** Paint callback invoked on VSync tick (or synchronously if rAF unavailable).
   *  Responsible for closing `item` after painting. */
  onPaint: (item: T) => void
  /** Optional observer invoked after a stale frame is evicted & `.close()`d. */
  onDrop?: (item: T) => void
  /** Optional rAF scheduler override (defaults to `globalThis.requestAnimationFrame`). */
  requestFrame?: ((cb: FrameRequestCallback) => number) | null
  /** Optional rAF canceller override (defaults to `globalThis.cancelAnimationFrame`). */
  cancelFrame?: ((id: number) => void) | null
}

export interface FramePacer<T extends ClosableFrame> {
  /** Enqueue a newly decoded frame; drops oldest via `.close()` if queue exceeds `maxQueue`. */
  enqueue(item: T): void
  /** Cancel any scheduled rAF tick and `.close()` all queued frames cleanly. */
  clear(): void
  /** Number of frames currently queued awaiting VSync. */
  readonly pending: number
  /** Total stale frames dropped via `.close()` due to queue bound. */
  readonly dropped: number
  /** Total frames handed to `onPaint`. */
  readonly painted: number
}

function safeClose(frame: ClosableFrame): void {
  try {
    frame.close()
  } catch {
    /* already closed */
  }
}

/** Resolve rAF hooks safely: always active inside real Web Workers
 *  (`typeof document === 'undefined'`), and active in jsdom unit tests only
 *  when `requestAnimationFrame` is explicitly mocked so un-mocked jsdom
 *  worker tests never leak 16 ms window timers past `afterEach`. */
export function resolveWorkerRaf(): {
  requestFrame: ((cb: FrameRequestCallback) => number) | null
  cancelFrame: ((id: number) => void) | null
} {
  const raf = (globalThis as { requestAnimationFrame?: unknown }).requestAnimationFrame
  const caf = (globalThis as { cancelAnimationFrame?: unknown }).cancelAnimationFrame
  const inWorker = typeof document === 'undefined'
  const mockedInJsdom = typeof raf === 'function' && 'mock' in (raf as object)
  if (typeof raf === 'function' && (inWorker || mockedInJsdom)) {
    return {
      requestFrame: raf as (cb: FrameRequestCallback) => number,
      cancelFrame: typeof caf === 'function' ? (caf as (id: number) => void) : null,
    }
  }
  return { requestFrame: null, cancelFrame: null }
}

export function createFramePacer<T extends ClosableFrame>(
  opts: FramePacerOptions<T>,
): FramePacer<T> {
  const maxQueue =
    typeof opts.maxQueue === 'number' && Number.isFinite(opts.maxQueue)
      ? Math.min(2, Math.max(1, Math.trunc(opts.maxQueue)))
      : DEFAULT_PACER_MAX_QUEUE

  const requestFrame =
    opts.requestFrame !== undefined
      ? opts.requestFrame
      : typeof globalThis.requestAnimationFrame === 'function'
        ? globalThis.requestAnimationFrame.bind(globalThis)
        : null
  const cancelFrame =
    opts.cancelFrame !== undefined
      ? opts.cancelFrame
      : typeof globalThis.cancelAnimationFrame === 'function'
        ? globalThis.cancelAnimationFrame.bind(globalThis)
        : null

  const queue: T[] = []
  let rafId: number | null = null
  let dropped = 0
  let painted = 0

  function schedule(): void {
    if (rafId !== null || !requestFrame || queue.length === 0) return
    rafId = requestFrame(() => {
      rafId = null
      const next = queue.shift()
      if (!next) return
      if (queue.length > 0) schedule()
      painted++
      opts.onPaint(next)
    })
  }

  return {
    enqueue(item: T): void {
      if (!requestFrame) {
        painted++
        opts.onPaint(item)
        return
      }
      while (queue.length >= maxQueue) {
        const stale = queue.shift()!
        safeClose(stale)
        dropped++
        opts.onDrop?.(stale)
      }
      queue.push(item)
      schedule()
    },
    clear(): void {
      if (rafId !== null && cancelFrame) {
        try {
          cancelFrame(rafId)
        } catch {
          /* ignore */
        }
      }
      rafId = null
      while (queue.length > 0) {
        const stale = queue.shift()!
        safeClose(stale)
      }
    },
    get pending() {
      return queue.length
    },
    get dropped() {
      return dropped
    },
    get painted() {
      return painted
    },
  }
}
