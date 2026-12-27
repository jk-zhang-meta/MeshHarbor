// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { onActivated, onDeactivated, onMounted, onUnmounted } from 'vue'

export interface UsePollingOptions {
  /** Run `fn` immediately when started (default `true`). Pass `false` when the
   *  caller already triggers its initial load via an immediate `watch(...)`. */
  immediate?: boolean
  /** Safety deadline (ms) for a single in-flight tick (default `30_000`). If `fn`
   *  stays pending past this budget (e.g. stalled response or body read), the
   *  tick's `AbortSignal` is aborted, its generation is invalidated, and polling
   *  recovers instead of wedging permanently. Pass `0` to disable. */
  timeoutMs?: number
}

const DEFAULT_POLL_TIMEOUT_MS = 30_000

function monotonicNow(): number {
  return typeof performance !== 'undefined' && typeof performance.now === 'function'
    ? performance.now()
    : Date.now()
}

/**
 * Visibility-aware polling helper using a recursive `setTimeout` state machine
 * `(enabled, disposed, inFlight, dirty, runGen)`:
 * - Prevents overlapping in-flight ticks (next timer arms only after `fn` settles).
 * - Bounds each in-flight tick with a cancellable safety deadline (`timeoutMs`,
 *   default 30s) and per-run generation counter so a wedged fetch or `stop()` /
 *   unmount can never leave `inFlight = true` permanently.
 * - Uses monotonic time (`performance.now()`, treating negative elapsed as stale)
 *   so wall-clock / NTP rollbacks can never delay polling by hours.
 * - Disarms timers while `document.hidden === true` and fires immediately on
 *   return to `visible` when stale (`elapsed >= ms`) or dirty.
 * - Defers `ws:reconnected` resyncs while hidden (`dirty = true`) and flushes
 *   once on return to `visible`.
 * - Detaches `ws:reconnected` and `visibilitychange` listeners on `stop()` and
 *   unmount so manual stops never leak listeners.
 */
export function usePolling(
  fn: (signal?: AbortSignal) => void | Promise<void>,
  ms: number,
  options: UsePollingOptions = {},
) {
  const immediate = options.immediate ?? true
  const timeoutMs = options.timeoutMs ?? DEFAULT_POLL_TIMEOUT_MS
  let timer: ReturnType<typeof setTimeout> | null = null
  let deadlineTimer: ReturnType<typeof setTimeout> | null = null
  let activeController: AbortController | null = null
  let enabled = false
  let disposed = false
  let deactivated = false
  let resumeOnActivate = false
  let inFlight = false
  let dirty = false
  let runGen = 0
  let lastRunAt = -Infinity
  let listenersAttached = false

  const isHidden = () => deactivated || (typeof document !== 'undefined' && document.hidden)

  const clearTimer = () => {
    if (timer !== null) {
      clearTimeout(timer)
      timer = null
    }
  }

  const clearDeadline = () => {
    if (deadlineTimer !== null) {
      clearTimeout(deadlineTimer)
      deadlineTimer = null
    }
  }

  const abortInFlight = () => {
    if (activeController) {
      const ctrl = activeController
      activeController = null
      ctrl.abort()
    }
  }

  const scheduleNext = (delayMs = ms) => {
    clearTimer()
    if (!enabled || disposed || isHidden()) return
    timer = setTimeout(() => {
      timer = null
      if (!enabled || disposed || isHidden()) return
      void run()
    }, Math.max(0, delayMs))
  }

  const run = async () => {
    if (!enabled || disposed) return
    if (isHidden()) {
      dirty = true
      clearTimer()
      return
    }
    if (inFlight) {
      dirty = true
      return
    }
    clearTimer()
    clearDeadline()
    const myGen = ++runGen
    const controller = typeof AbortController !== 'undefined' ? new AbortController() : null
    activeController = controller
    inFlight = true
    dirty = false
    lastRunAt = monotonicNow()
    if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
      deadlineTimer = setTimeout(() => {
        deadlineTimer = null
        if (myGen !== runGen) return
        // Invalidate the wedged generation BEFORE aborting so a synchronous
        // abort rejection cannot double-run cleanup.
        runGen += 1
        inFlight = false
        if (activeController === controller) activeController = null
        controller?.abort()
        if (!enabled || disposed) {
          dirty = false
        } else if (isHidden()) {
          dirty = true
          clearTimer()
        } else if (dirty) {
          dirty = false
          void run()
        } else {
          scheduleNext(ms)
        }
      }, timeoutMs)
    }
    try {
      await fn(controller?.signal)
    } catch {
      // Callers own error reporting; a failed or aborted poll tick must not wedge future polls.
    } finally {
      if (myGen !== runGen) return
      clearDeadline()
      if (activeController === controller) activeController = null
      inFlight = false
      if (!enabled || disposed) {
        dirty = false
      } else if (isHidden()) {
        clearTimer()
      } else if (dirty) {
        dirty = false
        void run()
      } else {
        scheduleNext(ms)
      }
    }
  }

  const onReconnect = () => {
    if (!enabled || disposed) return
    if (isHidden()) {
      dirty = true
      clearTimer()
      return
    }
    void run()
  }

  const onVisibilityChange = () => {
    if (!enabled || disposed) return
    if (isHidden()) {
      clearTimer()
      return
    }
    const elapsed = monotonicNow() - lastRunAt
    if (dirty || elapsed < 0 || elapsed >= ms) {
      void run()
    } else {
      scheduleNext(ms - elapsed)
    }
  }

  const attachListeners = () => {
    if (listenersAttached) return
    listenersAttached = true
    if (typeof window !== 'undefined') {
      window.addEventListener('ws:reconnected', onReconnect)
    }
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', onVisibilityChange)
    }
  }

  const detachListeners = () => {
    if (!listenersAttached) return
    listenersAttached = false
    if (typeof window !== 'undefined') {
      window.removeEventListener('ws:reconnected', onReconnect)
    }
    if (typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', onVisibilityChange)
    }
  }

  const stop = () => {
    enabled = false
    dirty = false
    inFlight = false
    runGen += 1
    clearTimer()
    clearDeadline()
    abortInFlight()
    detachListeners()
  }

  const start = () => {
    if (disposed) return
    if (deactivated) {
      resumeOnActivate = true
      dirty = true
      return
    }
    stop()
    enabled = true
    attachListeners()
    if (immediate) {
      if (isHidden()) {
        dirty = true
      } else {
        void run()
      }
    } else {
      lastRunAt = monotonicNow()
      if (!isHidden()) {
        scheduleNext(ms)
      }
    }
  }

  onMounted(() => {
    deactivated = false
    start()
  })
  onDeactivated(() => {
    deactivated = true
    resumeOnActivate = enabled
    if (enabled) {
      stop()
    }
  })
  onActivated(() => {
    deactivated = false
    if (!resumeOnActivate || disposed) return
    resumeOnActivate = false
    enabled = true
    attachListeners()
    const elapsed = monotonicNow() - lastRunAt
    if (typeof document !== 'undefined' && document.hidden) {
      dirty = true
    } else if (dirty || elapsed < 0 || elapsed >= ms) {
      void run()
    } else {
      scheduleNext(ms - elapsed)
    }
  })
  onUnmounted(() => {
    disposed = true
    deactivated = true
    resumeOnActivate = false
    stop()
  })

  return { start, stop }
}
