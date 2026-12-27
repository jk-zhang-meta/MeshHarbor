// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import {
  onActivated,
  onBeforeUnmount,
  onDeactivated,
  onMounted,
  ref,
  toValue,
  watch,
  type MaybeRefOrGetter,
  type Ref,
} from 'vue'

/**
 * Visibility- and condition-gated wall-clock ref (`Date.now()`).
 *
 * Clears its interval whenever `document.hidden` is true or `enabled` evaluates
 * to false, and refreshes immediately to `Date.now()` when returning to visible
 * or transitioning back to enabled.
 *
 * Cosmetic display clocks ONLY — never use for protocol heartbeats, watchdogs,
 * or remote-control enforcement timers.
 */
export function useVisibleClock(
  ms: number,
  enabled?: MaybeRefOrGetter<boolean>,
): Ref<number> {
  const now = ref(Date.now())
  let timer: ReturnType<typeof setInterval> | null = null
  let mounted = false
  let disposed = false
  let deactivated = false

  const isEnabled = () => (enabled === undefined ? true : Boolean(toValue(enabled)))
  const isHidden = () => deactivated || (typeof document !== 'undefined' && document.hidden)

  const stopTimer = () => {
    if (timer !== null) {
      clearInterval(timer)
      timer = null
    }
  }

  const sync = (refreshIfActive: boolean) => {
    if (!mounted || disposed) return
    if (isHidden() || !isEnabled()) {
      stopTimer()
      return
    }
    if (refreshIfActive) {
      now.value = Date.now()
    }
    if (timer === null) {
      timer = setInterval(() => {
        if (disposed || isHidden() || !isEnabled()) {
          stopTimer()
          return
        }
        now.value = Date.now()
      }, ms)
    }
  }

  const onVisibilityChange = () => {
    sync(true)
  }

  if (enabled !== undefined) {
    watch(
      () => Boolean(toValue(enabled)),
      (next, prev) => {
        if (next && !prev) {
          now.value = Date.now()
        }
        sync(false)
      },
    )
  }

  onMounted(() => {
    mounted = true
    deactivated = false
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', onVisibilityChange)
    }
    sync(true)
  })

  onDeactivated(() => {
    deactivated = true
    stopTimer()
    if (typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', onVisibilityChange)
    }
  })

  onActivated(() => {
    deactivated = false
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', onVisibilityChange)
    }
    sync(true)
  })

  onBeforeUnmount(() => {
    disposed = true
    mounted = false
    deactivated = true
    stopTimer()
    if (typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', onVisibilityChange)
    }
  })

  return now
}
