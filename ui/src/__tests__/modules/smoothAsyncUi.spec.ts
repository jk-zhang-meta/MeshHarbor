// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h, KeepAlive, nextTick, ref } from 'vue'
import { flushPromises, mount } from '@vue/test-utils'
import {
  clearAllSwrCaches,
  fetchSwr,
  getCachedResource,
  setCachedResource,
  useAsyncResource,
  useDelayedBusy,
} from '@/composables/useAsyncResource'
import {
  KEEP_ALIVE_INCLUDE,
  KEEP_ALIVE_MAX,
  KEEP_ALIVE_MAX_DESKTOP,
  resetKeepAliveViews,
  resolveKeepAliveMax,
  scheduleAfterPaint,
  useDeferredMount,
  useKeepAliveEpoch,
  useViewActive,
} from '@/composables/useKeepAliveState'
import { usePolling } from '@/composables/usePolling'
import { useVisibleClock } from '@/composables/useVisibleClock'
import { createIntentPrefetcher, resolveLoadersForPath } from '@/plugins/routeLoaders'
import router from '@/plugins/router'

describe('Smooth Async UI Core Primitives (8.4.0)', () => {
  beforeEach(() => {
    clearAllSwrCaches()
    vi.useRealTimers()
  })

  afterEach(() => {
    vi.useRealTimers()
    clearAllSwrCaches()
  })

  it('deduplicates concurrent in-flight SWR fetches and fences stale epochs on account reset', async () => {
    let calls = 0
    let resolveFirst!: (val: { count: number }) => void
    const fetcher = vi.fn(
      (signal?: AbortSignal) =>
        new Promise<{ count: number }>((resolve, reject) => {
          calls += 1
          signal?.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })))
          resolveFirst = resolve
        }),
    )

    const p1 = fetchSwr('devices:list', fetcher, { staleTimeMs: 10_000 })
    const p2 = fetchSwr('devices:list', fetcher, { staleTimeMs: 10_000 })
    expect(calls).toBe(1)

    resolveFirst({ count: 7 })
    const [r1, r2] = await Promise.all([p1, p2])
    expect(r1).toEqual({ count: 7 })
    expect(r2).toEqual({ count: 7 })
    expect(getCachedResource<{ count: number }>('devices:list')).toEqual({ count: 7 })

    // Fresh cache hit within staleTimeMs does NOT re-invoke fetcher.
    const r3 = await fetchSwr('devices:list', fetcher, { staleTimeMs: 10_000 })
    expect(r3).toEqual({ count: 7 })
    expect(calls).toBe(1)

    // In-flight request started before account clear is aborted & never pollutes the new epoch.
    let resolveStale!: (val: { secret: string }) => void
    const stalePromise = fetchSwr(
      'account:secret',
      () =>
        new Promise<{ secret: string }>((resolve) => {
          resolveStale = resolve
        }),
      { force: true },
    )
    window.dispatchEvent(new CustomEvent('mh:account-cleared'))
    resolveStale({ secret: 'old-account' })
    await stalePromise
    expect(getCachedResource('account:secret')).toBeUndefined()
    expect(getCachedResource('devices:list')).toBeUndefined()
  })

  it('useAsyncResource paints synchronously from cache and supports deterministic optimistic rollback', async () => {
    setCachedResource('vpn:snap', { running: false, mode: 'rule' })
    let remoteCalls = 0

    const Host = defineComponent({
      setup() {
        const res = useAsyncResource(
          () => 'vpn:snap',
          async () => {
            remoteCalls += 1
            return { running: true, mode: 'global' }
          },
          { staleTimeMs: 30_000 },
        )
        return { res }
      },
      render() {
        return h('div', JSON.stringify(this.res.data.value))
      },
    })

    const w = mount(Host)
    // Immediate frame-0 paint from warm cache without triggering a cold fetch.
    expect(w.text()).toContain('"running":false')
    expect(remoteCalls).toBe(0)

    // Optimistic mutation updates immediately and rolls back deterministically on failure.
    const rejectCommit = vi.fn().mockRejectedValue(new Error('daemon busy'))
    const pending = w.vm.res.mutateOptimistic(
      (cur) => ({ running: true, mode: cur?.mode ?? 'rule' }),
      rejectCommit,
    )
    expect(w.vm.res.data.value).toEqual({ running: true, mode: 'rule' })
    await expect(pending).rejects.toThrow('daemon busy')
    expect(w.vm.res.data.value).toEqual({ running: false, mode: 'rule' })
    expect(w.vm.res.error.value).toBe('daemon busy')
    w.unmount()
  })

  it('useDelayedBusy suppresses 0ms loading flashes under 150ms and shows above 150ms', async () => {
    vi.useFakeTimers()
    const busy = ref(false)
    const Host = defineComponent({
      setup() {
        const show = useDelayedBusy(busy, 150)
        return { show }
      },
      render() {
        return h('div', String(this.show))
      },
    })

    const w = mount(Host)
    // Fast operation (80ms) -> never flashes true.
    busy.value = true
    await nextTick()
    vi.advanceTimersByTime(80)
    expect(w.vm.show).toBe(false)
    busy.value = false
    await nextTick()
    vi.advanceTimersByTime(200)
    expect(w.vm.show).toBe(false)

    // Slow operation (200ms) -> becomes true at 150ms, clears immediately when done.
    busy.value = true
    await nextTick()
    vi.advanceTimersByTime(149)
    expect(w.vm.show).toBe(false)
    vi.advanceTimersByTime(1)
    expect(w.vm.show).toBe(true)
    busy.value = false
    await nextTick()
    expect(w.vm.show).toBe(false)
    w.unmount()
  })

  it('usePolling and useVisibleClock pause cleanly on KeepAlive deactivation and resume on activation', async () => {
    vi.useFakeTimers()
    const ticks = vi.fn()
    let clockValue = 0

    const ChildA = defineComponent({
      name: 'ChildA',
      setup() {
        usePolling(ticks, 1000, { immediate: true })
        const now = useVisibleClock(1000)
        const { isActive } = useViewActive()
        return { now, isActive }
      },
      render() {
        clockValue = this.now
        return h('div', `A:${this.isActive}:${this.now}`)
      },
    })

    const ChildB = defineComponent({
      name: 'ChildB',
      render: () => h('div', 'B'),
    })

    const activeTab = ref<'A' | 'B'>('A')
    const Shell = defineComponent({
      setup() {
        return () =>
          h(KeepAlive, { include: ['ChildA'] }, () =>
            activeTab.value === 'A' ? h(ChildA) : h(ChildB),
          )
      },
    })

    const w = mount(Shell)
    await flushPromises()
    expect(ticks).toHaveBeenCalledTimes(1)

    vi.advanceTimersByTime(1000)
    await flushPromises()
    expect(ticks).toHaveBeenCalledTimes(2)

    // Switch away -> ChildA is deactivated, zero polling ticks while hidden!
    activeTab.value = 'B'
    await nextTick()
    const savedClock = clockValue
    vi.advanceTimersByTime(10_000)
    await flushPromises()
    expect(ticks).toHaveBeenCalledTimes(2)
    expect(clockValue).toBe(savedClock)

    // Switch back -> ChildA reactivates, immediately catches up stale poll!
    activeTab.value = 'A'
    await nextTick()
    await flushPromises()
    expect(ticks).toHaveBeenCalledTimes(3)
    w.unmount()
  })

  it('KEEP_ALIVE_INCLUDE strictly excludes every meta.remountOn and ephemeral auth/embed view', () => {
    expect(KEEP_ALIVE_MAX).toBeGreaterThanOrEqual(4)
    expect(KEEP_ALIVE_MAX).toBeLessThanOrEqual(8)
    expect(KEEP_ALIVE_MAX_DESKTOP).toBe(11)
    expect(resolveKeepAliveMax(true)).toBe(KEEP_ALIVE_MAX_DESKTOP)
    expect(resolveKeepAliveMax(false)).toBe(KEEP_ALIVE_MAX)

    const forbidden = [
      'RemoteControl',
      'SharedRemoteView',
      'MonitorWatchView',
      'DeviceVpnPanelView',
      'NetworkGlobeView',
      'ProfileView',
      'ProfileEditView',
      'DeviceLoginView',
      'DesktopOnboardingView',
      'LoginView',
      'RegisterView',
      'ConsentView',
      'InviteLandingView',
    ]
    for (const name of forbidden) {
      expect(KEEP_ALIVE_INCLUDE).not.toContain(name)
    }

    // Verify resetKeepAliveViews atomically advances epoch and clears SWR cache.
    const epoch = useKeepAliveEpoch()
    const before = epoch.value
    setCachedResource('test:key', 123)
    resetKeepAliveViews()
    expect(epoch.value).toBe(before + 1)
    expect(getCachedResource('test:key')).toBeUndefined()

    // Verify router still exposes remountOn on all critical routes.
    const remountRoutes: string[] = []
    const walk = (rs: readonly { name?: unknown; meta?: { remountOn?: string }; children?: readonly unknown[] }[]) => {
      for (const r of rs) {
        if (r.meta?.remountOn && typeof r.name === 'string') remountRoutes.push(r.name)
        if (Array.isArray(r.children)) walk(r.children as typeof rs)
      }
    }
    walk(router.options.routes as never)
    expect(remountRoutes).toEqual(
      expect.arrayContaining(['agent-remote', 'shared-remote', 'device-vpn', 'profile', 'monitoring-watch']),
    )
  })

  it('useDeferredMount and scheduleAfterPaint genuinely defer heavy work until AFTER the first rAF paint opportunity and support cancellation', async () => {
    const callbacks: FrameRequestCallback[] = []
    const origRaf = globalThis.requestAnimationFrame
    const origCancel = globalThis.cancelAnimationFrame
    globalThis.requestAnimationFrame = vi.fn((cb: FrameRequestCallback) => {
      callbacks.push(cb)
      return callbacks.length
    })
    globalThis.cancelAnimationFrame = vi.fn()

    try {
      const Host = defineComponent({
        setup() {
          const ready = useDeferredMount({ frames: 1, immediateInTest: false })
          return { ready }
        },
        render() {
          return h('div', String(this.ready))
        },
      })

      const w = mount(Host)
      expect(w.vm.ready).toBe(false)
      expect(callbacks.length).toBe(1)

      // Inside the first rAF (BEFORE paint completes), ready MUST still be false!
      callbacks[0](16)
      await nextTick()
      expect(w.vm.ready).toBe(false)

      // Once the post-paint macrotask fires, ready flips to true.
      await new Promise((r) => setTimeout(r, 0))
      await nextTick()
      expect(w.vm.ready).toBe(true)
      w.unmount()

      // Verify scheduleAfterPaint cancels cleanly even after rAF fires before macrotask runs.
      const spy = vi.fn()
      const cancel = scheduleAfterPaint(spy)
      callbacks[callbacks.length - 1](32)
      cancel()
      await new Promise((r) => setTimeout(r, 0))
      expect(spy).not.toHaveBeenCalled()
    } finally {
      globalThis.requestAnimationFrame = origRaf
      globalThis.cancelAnimationFrame = origCancel
    }
  })

  it('createIntentPrefetcher debounces hover, cancels on rapid sweep, and fires immediately on pointerdown', () => {
    vi.useFakeTimers()
    const warmed: string[] = []
    const prefetcher = createIntentPrefetcher({
      hoverDelayMs: 60,
      warmData: (p) => warmed.push(p),
    })

    // Rapid sweep across item (< 60ms) -> cancelled, zero prefetch storm.
    prefetcher.onHover('/devices')
    vi.advanceTimersByTime(30)
    prefetcher.cancel()
    vi.advanceTimersByTime(100)
    expect(warmed).toEqual([])

    // Steady hover (>= 60ms) -> warms once.
    prefetcher.onHover('/vpn')
    vi.advanceTimersByTime(60)
    expect(warmed).toEqual(['/vpn'])

    // Pointerdown -> immediate without waiting 60ms.
    prefetcher.onIntent('/gpu')
    expect(warmed).toEqual(['/vpn', '/gpu'])

    // Verify route path -> chunk loader resolution for both Desktop and Web.
    expect(resolveLoadersForPath('/overview').length).toBe(1)
    expect(resolveLoadersForPath('/devices').length).toBe(1)
    expect(resolveLoadersForPath('/vpn').length).toBe(1)
    expect(resolveLoadersForPath('/tenant/t1/devices').length).toBe(1)
    expect(resolveLoadersForPath('/tenant/t1/monitoring/live').length).toBe(2)
  })
})
