// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { defineComponent, h, nextTick, ref } from 'vue'
import { mount } from '@vue/test-utils'
import { describe, expect, it, vi } from 'vitest'
import { useDeferredTab } from '../useKeepAliveState'

describe('useDeferredTab', () => {
  it('resolves synchronously by default under Vitest so existing tab assertions stay deterministic', async () => {
    const tab = ref<'overview' | 'proxies'>('overview')
    let api!: ReturnType<typeof useDeferredTab<'overview' | 'proxies'>>

    const Host = defineComponent({
      setup() {
        api = useDeferredTab(tab)
        return () => h('div', api.renderedTab.value)
      },
    })

    const wrapper = mount(Host)
    expect(api.renderedTab.value).toBe('overview')
    expect(api.isSwitching.value).toBe(false)
    expect(api.isWarm('overview')).toBe(true)

    tab.value = 'proxies'
    await nextTick()
    expect(api.renderedTab.value).toBe('proxies')
    expect(api.isSwitching.value).toBe(false)
    expect(api.isWarm('proxies')).toBe(true)

    api.resetWarm('overview')
    expect(api.isWarm('overview')).toBe(true)
    expect(api.isWarm('proxies')).toBe(false)
    wrapper.unmount()
  })

  it('defers first switch to post-paint in browser mode and keeps warm tabs 0ms on revisit', async () => {
    const rafQueue: Array<FrameRequestCallback> = []
    const origRaf = globalThis.requestAnimationFrame
    const origCancel = globalThis.cancelAnimationFrame
    globalThis.requestAnimationFrame = vi.fn((cb: FrameRequestCallback) => {
      rafQueue.push(cb)
      return rafQueue.length
    })
    globalThis.cancelAnimationFrame = vi.fn()

    try {
      const tab = ref<'overview' | 'proxies' | 'rules'>('overview')
      let api!: ReturnType<typeof useDeferredTab<'overview' | 'proxies' | 'rules'>>

      const Host = defineComponent({
        setup() {
          api = useDeferredTab(tab, { immediateInTest: false, trackWarm: true })
          return () => h('div', api.renderedTab.value)
        },
      })

      const wrapper = mount(Host)
      expect(api.renderedTab.value).toBe('overview')
      expect(api.isSwitching.value).toBe(false)

      // Frame 0: clicking `proxies` highlights tab immediately and sets `isSwitching = true`
      tab.value = 'proxies'
      await nextTick()
      expect(api.renderedTab.value).toBe('overview')
      expect(api.isSwitching.value).toBe(true)
      expect(rafQueue.length).toBe(1)

      // Frame 1 rAF fires -> schedules post-paint task -> commits renderedTab
      const cb = rafQueue.shift()!
      cb(16)
      await new Promise((r) => setTimeout(r, 10))
      expect(api.renderedTab.value).toBe('proxies')
      expect(api.isSwitching.value).toBe(false)
      expect(api.isWarm('proxies')).toBe(true)

      // Revisiting already-warm `overview` switches in 0ms with zero spinner
      tab.value = 'overview'
      await nextTick()
      expect(api.renderedTab.value).toBe('overview')
      expect(api.isSwitching.value).toBe(false)

      // Resetting warm cache (account/device change) evicts `proxies`
      api.resetWarm('overview')
      expect(api.isWarm('proxies')).toBe(false)
      tab.value = 'proxies'
      await nextTick()
      expect(api.isSwitching.value).toBe(true)

      wrapper.unmount()
    } finally {
      globalThis.requestAnimationFrame = origRaf
      globalThis.cancelAnimationFrame = origCancel
    }
  })
})
