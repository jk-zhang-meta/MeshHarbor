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
import { createMemoryHistory, createRouter, RouterView } from 'vue-router'
import { createIntentPrefetcher, resolveLoadersForPath } from '@/plugins/routeLoaders'
import { defineDesktopPage, setDesktopPageDeferInTests } from '@/plugins/defineDesktopPage'
import DesktopNavItem from '@/components/layout/DesktopNavItem.vue'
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

describe('Desktop Instant Switch & Loading Shell (8.6.0)', () => {
  afterEach(() => {
    setDesktopPageDeferInTests(null)
    vi.useRealTimers()
  })

  it('commits destination route and renders loading shell immediately while chunk import is pending, then mounts body after paint', async () => {
    const origRaf = globalThis.requestAnimationFrame
    const origCancel = globalThis.cancelAnimationFrame
    const rafQueue: FrameRequestCallback[] = []
    globalThis.requestAnimationFrame = ((cb: FrameRequestCallback) => {
      rafQueue.push(cb)
      return rafQueue.length
    }) as typeof requestAnimationFrame
    globalThis.cancelAnimationFrame = vi.fn()

    setDesktopPageDeferInTests(true)
    try {
      let bodySetups = 0
      let resolveBody!: (mod: { default: ReturnType<typeof defineComponent> }) => void
      const BodyB = defineComponent({
        name: 'BodyBInner',
        setup() {
          bodySetups += 1
          return () => h('div', { 'data-testid': 'body-b-ready' }, 'Page B Ready')
        },
      })
      const loadB = vi.fn(
        () =>
          new Promise<{ default: typeof BodyB }>((resolve) => {
            resolveBody = resolve
          }),
      )

      const PageA = defineDesktopPage({
        name: 'DesktopOverviewView',
        load: () => Promise.resolve({ default: defineComponent({ render: () => h('div', { 'data-testid': 'body-a' }, 'A') }) }),
      })
      const PageB = defineDesktopPage({
        name: 'DesktopVpnView',
        load: loadB,
      })

      const memRouter = createRouter({
        history: createMemoryHistory(),
        routes: [
          { path: '/overview', component: PageA },
          { path: '/vpn', component: PageB },
        ],
      })
      await memRouter.push('/overview')
      await memRouter.isReady()

      const Host = defineComponent({
        render() {
          return h(RouterView, null, {
            default: ({ Component }: { Component?: unknown }) =>
              h(KeepAlive, { include: KEEP_ALIVE_INCLUDE, max: KEEP_ALIVE_MAX_DESKTOP }, [
                Component ? h(Component as ReturnType<typeof defineComponent>) : null,
              ]),
          })
        },
      })

      const w = mount(Host, { global: { plugins: [memRouter] } })

      // Switch to /vpn: route commits SYNCHRONOUSLY without waiting for loadB!
      await memRouter.push('/vpn')
      await nextTick()
      expect(memRouter.currentRoute.value.path).toBe('/vpn')
      expect(w.find('[data-testid="desktop-page-loading-shell"]').exists()).toBe(true)
      // Neither the chunk loader nor BodyB setup has run before the post-paint boundary.
      expect(loadB).not.toHaveBeenCalled()
      expect(bodySetups).toBe(0)

      // Fire rAF + post-paint macrotask -> now loadB is invoked, shell STILL visible until chunk resolves.
      const pendingCbs = rafQueue.splice(0, rafQueue.length)
      for (const cb of pendingCbs) cb(16)
      await new Promise((r) => setTimeout(r, 0))
      await nextTick()
      expect(loadB).toHaveBeenCalledTimes(1)
      expect(w.find('[data-testid="desktop-page-loading-shell"]').exists()).toBe(true)
      expect(bodySetups).toBe(0)

      // Chunk resolves -> BodyB mounts and replaces the loading shell.
      resolveBody({ default: BodyB })
      await flushPromises()
      await nextTick()
      expect(bodySetups).toBe(1)
      expect(w.find('[data-testid="body-b-ready"]').exists()).toBe(true)
      expect(w.find('[data-testid="desktop-page-loading-shell"]').exists()).toBe(false)

      // Warm revisit: switch away to /overview and back to /vpn -> ZERO loading shell flash, same instance!
      await memRouter.push('/overview')
      await nextTick()
      await memRouter.push('/vpn')
      await nextTick()
      expect(bodySetups).toBe(1)
      expect(w.find('[data-testid="body-b-ready"]').exists()).toBe(true)
      expect(w.find('[data-testid="desktop-page-loading-shell"]').exists()).toBe(false)
      w.unmount()
    } finally {
      globalThis.requestAnimationFrame = origRaf
      globalThis.cancelAnimationFrame = origCancel
    }
  })

  it('fences rapid A -> B -> C switches, recovers via Retry on load error, and respects epoch eviction', async () => {
    const origRaf = globalThis.requestAnimationFrame
    const origCancel = globalThis.cancelAnimationFrame
    const rafQueue: FrameRequestCallback[] = []
    globalThis.requestAnimationFrame = ((cb: FrameRequestCallback) => {
      rafQueue.push(cb)
      return rafQueue.length
    }) as typeof requestAnimationFrame
    globalThis.cancelAnimationFrame = vi.fn()

    setDesktopPageDeferInTests(true)
    try {
      let bSetups = 0
      let resolveB!: (mod: { default: ReturnType<typeof defineComponent> }) => void
      const loadB = vi.fn(
        () =>
          new Promise<{ default: ReturnType<typeof defineComponent> }>((resolve) => {
            resolveB = resolve
          }),
      )
      let failOnce = true
      const loadC = vi.fn(async () => {
        if (failOnce) {
          failOnce = false
          throw new Error('chunk network error')
        }
        return {
          default: defineComponent({ render: () => h('div', { 'data-testid': 'body-c-ok' }, 'C OK') }),
        }
      })

      const PageA = defineDesktopPage({
        name: 'DesktopOverviewView',
        load: () => Promise.resolve({ default: defineComponent({ render: () => h('div', 'A') }) }),
      })
      const PageB = defineDesktopPage({
        name: 'DesktopGpuView',
        load: loadB,
      })
      const PageC = defineDesktopPage({
        name: 'DesktopSharingView',
        load: loadC,
      })

      const memRouter = createRouter({
        history: createMemoryHistory(),
        routes: [
          { path: '/overview', component: PageA },
          { path: '/gpu', component: PageB },
          { path: '/sharing', component: PageC },
        ],
      })
      await memRouter.push('/overview')
      await memRouter.isReady()

      const Host = defineComponent({
        setup() {
          const epoch = useKeepAliveEpoch()
          return () =>
            h(RouterView, null, {
              default: ({ Component }: { Component?: unknown }) =>
                h(
                  KeepAlive,
                  { key: epoch.value, include: KEEP_ALIVE_INCLUDE, max: KEEP_ALIVE_MAX_DESKTOP },
                  [Component ? h(Component as ReturnType<typeof defineComponent>) : null],
                ),
            })
        },
      })

      const w = mount(Host, { global: { plugins: [memRouter] } })

      // Visit B -> fire post-paint -> start loadB -> immediately navigate away to C before B resolves!
      await memRouter.push('/gpu')
      await nextTick()
      for (const cb of rafQueue.splice(0, rafQueue.length)) cb(16)
      await new Promise((r) => setTimeout(r, 0))
      expect(loadB).toHaveBeenCalledTimes(1)

      await memRouter.push('/sharing')
      await nextTick()

      // Now stale B finishes while inactive: must NOT mount BodyB!
      resolveB({
        default: defineComponent({
          setup() {
            bSetups += 1
            return () => h('div', { 'data-testid': 'body-b-late' }, 'B')
          },
        }),
      })
      await flushPromises()
      expect(bSetups).toBe(0)

      // Fire post-paint for C -> first attempt fails -> shows Retry button -> click Retry succeeds!
      for (const cb of rafQueue.splice(0, rafQueue.length)) cb(32)
      await new Promise((r) => setTimeout(r, 0))
      await flushPromises()
      await nextTick()
      expect(w.find('[data-testid="desktop-page-load-retry"]').exists()).toBe(true)

      await w.find('[data-testid="desktop-page-load-retry"]').trigger('click')
      for (const cb of rafQueue.splice(0, rafQueue.length)) cb(48)
      await new Promise((r) => setTimeout(r, 0))
      await flushPromises()
      await nextTick()
      expect(w.find('[data-testid="body-c-ok"]').exists()).toBe(true)

      // Epoch eviction destroys cached C cleanly.
      resetKeepAliveViews()
      await nextTick()
      expect(w.find('[data-testid="desktop-page-loading-shell"]').exists()).toBe(true)
      w.unmount()
    } finally {
      globalThis.requestAnimationFrame = origRaf
      globalThis.cancelAnimationFrame = origCancel
    }
  })

  it('DesktopNavItem navigates once on primary mouse pointerdown, consumes matching click, and preserves touch/keyboard/synthetic click', async () => {
    const memRouter = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/overview', component: { render: () => h('div', 'Overview') } },
        { path: '/vpn', component: { render: () => h('div', 'VPN') } },
        { path: '/gpu', component: { render: () => h('div', 'GPU') } },
      ],
    })
    await memRouter.push('/overview')
    await memRouter.isReady()
    const pushSpy = vi.spyOn(memRouter, 'push')

    const Host = defineComponent({
      render() {
        return h('div', [
          h(DesktopNavItem, { to: '/vpn', title: 'VPN', testId: 'nav-vpn' }),
          h(DesktopNavItem, { to: '/gpu', title: 'GPU', testId: 'nav-gpu' }),
        ])
      },
    })

    const w = mount(Host, {
      global: {
        plugins: [memRouter],
        stubs: {
          VListItem: {
            props: ['href', 'active', 'title'],
            template: '<a :href="href" :data-active="String(Boolean(active))" v-bind="$attrs">{{ title }}</a>',
          },
        },
      },
    })

    const vpnItem = w.find('[data-testid="nav-vpn"]')
    const gpuItem = w.find('[data-testid="nav-gpu"]')

    const firePointerDown = (
      el: Element,
      opts: { isPrimary: boolean; pointerType: string; button: number; pointerId: number; ctrlKey?: boolean },
    ) => {
      const ev = new MouseEvent('pointerdown', {
        bubbles: true,
        cancelable: true,
        button: opts.button,
        ctrlKey: opts.ctrlKey ?? false,
      })
      Object.defineProperties(ev, {
        isPrimary: { value: opts.isPrimary },
        pointerType: { value: opts.pointerType },
        pointerId: { value: opts.pointerId },
      })
      el.dispatchEvent(ev)
    }

    const fireClick = (el: Element, detail: number) => {
      const ev = new MouseEvent('click', { bubbles: true, cancelable: true, detail })
      el.dispatchEvent(ev)
    }

    // 1. Primary unmodified mouse pointerdown -> navigates immediately.
    firePointerDown(vpnItem.element, { isPrimary: true, pointerType: 'mouse', button: 0, pointerId: 1 })
    await flushPromises()
    expect(memRouter.currentRoute.value.path).toBe('/vpn')
    expect(pushSpy).toHaveBeenCalledTimes(1)

    // 2. Follow-up mouse click (detail: 1) is consumed -> NO duplicate navigation!
    fireClick(vpnItem.element, 1)
    await flushPromises()
    expect(pushSpy).toHaveBeenCalledTimes(1)

    // 3. Touch pointerdown does NOT navigate early; click navigates normally.
    firePointerDown(gpuItem.element, { isPrimary: true, pointerType: 'touch', button: 0, pointerId: 2 })
    await flushPromises()
    expect(memRouter.currentRoute.value.path).toBe('/vpn')
    expect(pushSpy).toHaveBeenCalledTimes(1)

    fireClick(gpuItem.element, 1)
    await flushPromises()
    expect(memRouter.currentRoute.value.path).toBe('/gpu')
    expect(pushSpy).toHaveBeenCalledTimes(2)

    // 4. Keyboard activation (click with detail: 0) works even after a prior mouse gesture.
    fireClick(vpnItem.element, 0)
    await flushPromises()
    expect(memRouter.currentRoute.value.path).toBe('/vpn')
    expect(pushSpy).toHaveBeenCalledTimes(3)

    // 5. Modified press (ctrlKey) or secondary button (button: 2) does NOT navigate on pointerdown.
    firePointerDown(gpuItem.element, { isPrimary: true, pointerType: 'mouse', button: 2, pointerId: 3 })
    firePointerDown(gpuItem.element, { isPrimary: true, pointerType: 'mouse', button: 0, ctrlKey: true, pointerId: 4 })
    await flushPromises()
    expect(memRouter.currentRoute.value.path).toBe('/vpn')
    expect(pushSpy).toHaveBeenCalledTimes(3)

    w.unmount()
  })

  it('registers synchronous named desktop route wrappers aligned with KEEP_ALIVE_INCLUDE', () => {
    const layout = router.options.routes.find((r) => r.path === '/' && Array.isArray(r.children))
    const byName = new Map((layout?.children ?? []).map((r) => [String(r.name), r]))
    const expectedCached: Array<[string, string]> = [
      ['desktop-devices', 'DesktopDevicesView'],
      ['desktop-game-boost', 'DesktopGameBoostView'],
      ['desktop-sharing', 'DesktopSharingView'],
      ['desktop-gpu', 'DesktopGpuView'],
      ['desktop-settings', 'DesktopSettingsView'],
    ]
    for (const [routeName, compName] of expectedCached) {
      const comp = byName.get(routeName)?.component as { name?: string } | undefined
      expect(typeof comp).toBe('object')
      expect(comp?.name).toBe(compName)
      expect(KEEP_ALIVE_INCLUDE).toContain(compName)
    }
    const onboarding = byName.get('desktop-onboarding')?.component as { name?: string } | undefined
    expect(typeof onboarding).toBe('object')
    expect(onboarding?.name).toBe('DesktopOnboardingView')
    expect(KEEP_ALIVE_INCLUDE).not.toContain('DesktopOnboardingView')
  })
})
