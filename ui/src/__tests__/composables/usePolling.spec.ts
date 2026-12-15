// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent } from 'vue'
import { mount, flushPromises } from '@vue/test-utils'
import { usePolling, type UsePollingOptions } from '@/composables/usePolling'

function mountPoller(
  fn: () => void | Promise<void>,
  ms: number,
  options?: UsePollingOptions,
) {
  let handle!: ReturnType<typeof usePolling>
  const Comp = defineComponent({
    setup() {
      handle = usePolling(fn, ms, options)
      return () => null
    },
  })
  const wrapper = mount(Comp)
  return { wrapper, handle }
}

describe('usePolling', () => {
  let hiddenValue = false
  let hiddenSpy: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-06-01T00:00:00Z'))
    hiddenValue = false
    hiddenSpy = vi.spyOn(document, 'hidden', 'get').mockImplementation(() => hiddenValue)
  })

  afterEach(() => {
    hiddenSpy.mockRestore()
    vi.useRealTimers()
  })

  it('uses recursive setTimeout so slow in-flight ticks never overlap', async () => {
    let resolveFirst!: () => void
    let calls = 0
    const fn = vi.fn(() => {
      calls++
      if (calls === 1) {
        return new Promise<void>((r) => {
          resolveFirst = r
        })
      }
      return Promise.resolve()
    })

    const { wrapper } = mountPoller(fn, 5000)
    expect(fn).toHaveBeenCalledTimes(1)

    // Even after 20s, a second tick must not fire while the first is still in flight.
    await vi.advanceTimersByTimeAsync(20_000)
    expect(fn).toHaveBeenCalledTimes(1)

    resolveFirst()
    await flushPromises()
    expect(fn).toHaveBeenCalledTimes(1)

    // Next timer arms only AFTER the in-flight promise settles.
    await vi.advanceTimersByTimeAsync(4999)
    expect(fn).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(1)
    expect(fn).toHaveBeenCalledTimes(2)

    wrapper.unmount()
  })

  it('disarms timers when hidden and immediately refetches on visible if stale (>= ms)', async () => {
    const fn = vi.fn().mockResolvedValue(undefined)
    const { wrapper } = mountPoller(fn, 10_000)
    await flushPromises()
    expect(fn).toHaveBeenCalledTimes(1)

    // Hide the tab: timers must be disarmed completely.
    hiddenValue = true
    document.dispatchEvent(new Event('visibilitychange'))
    await vi.advanceTimersByTimeAsync(60_000)
    expect(fn).toHaveBeenCalledTimes(1)

    // Return to visible after 60s (>= 10s): fires immediately.
    hiddenValue = false
    document.dispatchEvent(new Event('visibilitychange'))
    await flushPromises()
    expect(fn).toHaveBeenCalledTimes(2)

    wrapper.unmount()
  })

  it('does not double-fetch on brief hide (< ms) and schedules remaining delay instead', async () => {
    const fn = vi.fn().mockResolvedValue(undefined)
    const { wrapper } = mountPoller(fn, 10_000)
    await flushPromises()
    expect(fn).toHaveBeenCalledTimes(1)

    await vi.advanceTimersByTimeAsync(2000)
    hiddenValue = true
    document.dispatchEvent(new Event('visibilitychange'))

    await vi.advanceTimersByTimeAsync(3000)
    hiddenValue = false
    document.dispatchEvent(new Event('visibilitychange'))
    await flushPromises()
    // Only 5s elapsed (< 10s) and not dirty -> no immediate refetch.
    expect(fn).toHaveBeenCalledTimes(1)

    await vi.advanceTimersByTimeAsync(4999)
    expect(fn).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(1)
    expect(fn).toHaveBeenCalledTimes(2)

    wrapper.unmount()
  })

  it('defers ws:reconnected while hidden and flushes once when returning to visible', async () => {
    const fn = vi.fn().mockResolvedValue(undefined)
    const { wrapper } = mountPoller(fn, 60_000)
    await flushPromises()
    expect(fn).toHaveBeenCalledTimes(1)

    hiddenValue = true
    document.dispatchEvent(new Event('visibilitychange'))

    // Multiple reconnect events while hidden must NOT fire HTTP calls.
    window.dispatchEvent(new CustomEvent('ws:reconnected'))
    window.dispatchEvent(new CustomEvent('ws:reconnected'))
    window.dispatchEvent(new CustomEvent('ws:reconnected'))
    await flushPromises()
    expect(fn).toHaveBeenCalledTimes(1)

    // Returning to visible even after 1s flushes the deferred dirty resync ONCE.
    await vi.advanceTimersByTimeAsync(1000)
    hiddenValue = false
    document.dispatchEvent(new Event('visibilitychange'))
    await flushPromises()
    expect(fn).toHaveBeenCalledTimes(2)

    wrapper.unmount()
  })

  it('detaches ws:reconnected and visibilitychange listeners on stop() (no listener leak)', async () => {
    const fn = vi.fn().mockResolvedValue(undefined)
    const { wrapper, handle } = mountPoller(fn, 10_000)
    await flushPromises()
    expect(fn).toHaveBeenCalledTimes(1)

    handle.stop()

    window.dispatchEvent(new CustomEvent('ws:reconnected'))
    hiddenValue = true
    document.dispatchEvent(new Event('visibilitychange'))
    await vi.advanceTimersByTimeAsync(30_000)
    hiddenValue = false
    document.dispatchEvent(new Event('visibilitychange'))
    await flushPromises()

    expect(fn).toHaveBeenCalledTimes(1)

    wrapper.unmount()
  })

  it('disposes cleanly on unmount and ignores subsequent events or start() calls', async () => {
    const fn = vi.fn().mockResolvedValue(undefined)
    const { wrapper, handle } = mountPoller(fn, 5000)
    await flushPromises()
    expect(fn).toHaveBeenCalledTimes(1)

    wrapper.unmount()
    handle.start()
    window.dispatchEvent(new CustomEvent('ws:reconnected'))
    await vi.advanceTimersByTimeAsync(20_000)
    await flushPromises()

    expect(fn).toHaveBeenCalledTimes(1)
  })

  it('supports { immediate: false } to avoid mount double-fetches when a watcher loads initially', async () => {
    const fn = vi.fn().mockResolvedValue(undefined)
    const { wrapper } = mountPoller(fn, 30_000, { immediate: false })
    await flushPromises()
    expect(fn).toHaveBeenCalledTimes(0)

    await vi.advanceTimersByTimeAsync(29_999)
    expect(fn).toHaveBeenCalledTimes(0)
    await vi.advanceTimersByTimeAsync(1)
    expect(fn).toHaveBeenCalledTimes(1)

    wrapper.unmount()
  })

  it('coalesces ws:reconnected arriving while in-flight into a single follow-up run', async () => {
    let resolveFirst!: () => void
    let calls = 0
    const fn = vi.fn(() => {
      calls++
      if (calls === 1) {
        return new Promise<void>((r) => {
          resolveFirst = r
        })
      }
      return Promise.resolve()
    })

    const { wrapper } = mountPoller(fn, 30_000)
    expect(fn).toHaveBeenCalledTimes(1)

    window.dispatchEvent(new CustomEvent('ws:reconnected'))
    window.dispatchEvent(new CustomEvent('ws:reconnected'))
    expect(fn).toHaveBeenCalledTimes(1)

    resolveFirst()
    await flushPromises()
    expect(fn).toHaveBeenCalledTimes(2)

    wrapper.unmount()
  })

  it('recovers from an indefinitely pending poll via safety deadline and aborts its signal (P1-27)', async () => {
    const signals: Array<AbortSignal | undefined> = []
    let resolveWedged!: () => void
    let calls = 0
    const fn = vi.fn((signal?: AbortSignal) => {
      signals.push(signal)
      calls++
      if (calls === 1) {
        return new Promise<void>((r) => {
          resolveWedged = r
        })
      }
      return Promise.resolve()
    })

    const { wrapper } = mountPoller(fn, 5_000, { timeoutMs: 30_000 })
    expect(fn).toHaveBeenCalledTimes(1)
    expect(signals[0]?.aborted).toBe(false)

    // Still single-flight before deadline.
    await vi.advanceTimersByTimeAsync(29_999)
    expect(fn).toHaveBeenCalledTimes(1)
    expect(signals[0]?.aborted).toBe(false)

    // Safety deadline fires at 30s: aborts signal, clears inFlight, and arms next tick.
    await vi.advanceTimersByTimeAsync(1)
    expect(signals[0]?.aborted).toBe(true)

    // Next scheduled tick fires after 5s — polling is no longer wedged.
    await vi.advanceTimersByTimeAsync(5_000)
    await flushPromises()
    expect(fn).toHaveBeenCalledTimes(2)

    // Late resolution of the abandoned first promise must be completely ignored.
    resolveWedged()
    await flushPromises()
    await vi.advanceTimersByTimeAsync(4_999)
    expect(fn).toHaveBeenCalledTimes(2)
    await vi.advanceTimersByTimeAsync(1)
    expect(fn).toHaveBeenCalledTimes(3)

    wrapper.unmount()
  })

  it('invalidates a wedged in-flight poll on stop() so start() resumes immediately (P1-27)', async () => {
    let calls = 0
    let firstSignal: AbortSignal | undefined
    const fn = vi.fn((signal?: AbortSignal) => {
      calls++
      if (calls === 1) {
        firstSignal = signal
        return new Promise<void>(() => {})
      }
      return Promise.resolve()
    })

    const { wrapper, handle } = mountPoller(fn, 10_000, { timeoutMs: 30_000 })
    expect(fn).toHaveBeenCalledTimes(1)

    handle.stop()
    expect(firstSignal?.aborted).toBe(true)

    handle.start()
    await flushPromises()
    expect(fn).toHaveBeenCalledTimes(2)

    await vi.advanceTimersByTimeAsync(10_000)
    await flushPromises()
    expect(fn).toHaveBeenCalledTimes(3)

    wrapper.unmount()
  })

  it('uses a monotonic clock so wall-clock rollback never delays polling by hours (P2-8)', async () => {
    const fn = vi.fn().mockResolvedValue(undefined)
    const { wrapper } = mountPoller(fn, 5_000)
    await flushPromises()
    expect(fn).toHaveBeenCalledTimes(1)

    // Hide the tab, simulate NTP rolling wall clock backward by 1 hour, then resume after 5s.
    hiddenValue = true
    document.dispatchEvent(new Event('visibilitychange'))
    vi.setSystemTime(new Date('2026-05-31T23:00:00Z'))
    await vi.advanceTimersByTimeAsync(5_000)

    hiddenValue = false
    document.dispatchEvent(new Event('visibilitychange'))
    await flushPromises()
    expect(fn).toHaveBeenCalledTimes(2)

    wrapper.unmount()
  })
})
