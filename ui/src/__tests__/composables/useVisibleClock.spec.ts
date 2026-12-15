// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, ref, type Ref } from 'vue'
import { mount } from '@vue/test-utils'
import { useVisibleClock } from '@/composables/useVisibleClock'

describe('useVisibleClock', () => {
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

  it('ticks while visible, stops timers while hidden, and refreshes immediately on visible', async () => {
    let clock!: Ref<number>
    const Comp = defineComponent({
      setup() {
        clock = useVisibleClock(1000)
        return () => null
      },
    })
    const wrapper = mount(Comp)
    const t0 = clock.value

    await vi.advanceTimersByTimeAsync(2000)
    expect(clock.value).toBe(t0 + 2000)

    // Hide tab -> timer clears, clock freezes.
    hiddenValue = true
    document.dispatchEvent(new Event('visibilitychange'))
    await vi.advanceTimersByTimeAsync(10_000)
    expect(clock.value).toBe(t0 + 2000)

    // Return to visible -> immediate refresh to Date.now() and interval resumes.
    hiddenValue = false
    document.dispatchEvent(new Event('visibilitychange'))
    expect(clock.value).toBe(t0 + 12_000)

    await vi.advanceTimersByTimeAsync(1000)
    expect(clock.value).toBe(t0 + 13_000)

    wrapper.unmount()
    await vi.advanceTimersByTimeAsync(5000)
    expect(clock.value).toBe(t0 + 13_000)
  })

  it('clears its timer when enabledRef is false and resumes with immediate refresh when enabled', async () => {
    const enabled = ref(false)
    let clock!: Ref<number>
    const Comp = defineComponent({
      setup() {
        clock = useVisibleClock(1000, enabled)
        return () => null
      },
    })
    const wrapper = mount(Comp)
    const t0 = clock.value

    // Starts disabled -> zero ticks.
    await vi.advanceTimersByTimeAsync(5000)
    expect(clock.value).toBe(t0)

    // Enable -> immediately refreshes and ticks every 1s.
    enabled.value = true
    await wrapper.vm.$nextTick()
    expect(clock.value).toBe(t0 + 5000)

    await vi.advanceTimersByTimeAsync(2000)
    expect(clock.value).toBe(t0 + 7000)

    // Disable -> stops timer.
    enabled.value = false
    await wrapper.vm.$nextTick()
    await vi.advanceTimersByTimeAsync(5000)
    expect(clock.value).toBe(t0 + 7000)

    wrapper.unmount()
  })
})
