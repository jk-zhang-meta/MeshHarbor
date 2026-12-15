// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import i18n from '@/plugins/i18n'
import { formatDisplayVersion } from '@/utils/format'
import type { GlobeArc, GlobeNode } from '@/components/globe/types'

const mapSetDataSpies = new Map<string, ReturnType<typeof vi.fn>>()
const mapListeners = new Map<string, Array<(ev?: unknown) => void>>()

vi.mock('maplibre-gl/dist/maplibre-gl-worker.mjs?url', () => ({ default: '' }))
vi.mock('maplibre-gl/dist/maplibre-gl.css', () => ({}))

vi.mock('maplibre-gl', () => {
  class MockMap {
    touchZoomRotate = { disableRotation: vi.fn() }
    cooperativeGestures = { isEnabled: () => false, enable: vi.fn(), disable: vi.fn() }
    private sources = new Map<string, { setData: ReturnType<typeof vi.fn> }>()
    private canvas = document.createElement('canvas')
    constructor() {
      this.canvas.width = 960
      this.canvas.height = 600
      for (const id of [
        'mh-markers',
        'mh-accuracy-circles',
        'mh-links',
        'mh-link-badges',
        'mh-hover-link',
        'mh-hover-link-badges',
        'mh-backbone-mgmt-paths',
        'mh-backbone-links',
        'mh-backbone-arrows',
        'mh-backbone-devices',
      ]) {
        const spy = vi.fn()
        this.sources.set(id, { setData: spy })
        mapSetDataSpies.set(id, spy)
      }
      queueMicrotask(() => {
        for (const cb of mapListeners.get('load') ?? []) cb()
      })
    }
    on(event: string, cb: (ev?: unknown) => void) {
      const list = mapListeners.get(event) ?? []
      list.push(cb)
      mapListeners.set(event, list)
    }
    off() {}
    once(event: string, cb: (ev?: unknown) => void) {
      this.on(event, cb)
    }
    getCanvas() {
      return this.canvas
    }
    getContainer() {
      return document.createElement('div')
    }
    getSource(id: string) {
      return this.sources.get(id)
    }
    getLayer() {
      return undefined
    }
    addImage() {}
    hasImage() {
      return true
    }
    setLayoutProperty() {}
    setPaintProperty() {}
    setStyle() {}
    setProjection() {}
    setPixelRatio() {}
    setPadding() {}
    setMaxZoom() {}
    getZoom() {
      return 2
    }
    getMinZoom() {
      return 0.5
    }
    getMaxZoom() {
      return 12
    }
    getPitch() {
      return 0
    }
    getBearing() {
      return 0
    }
    getCenter() {
      return { lng: 0, lat: 20 }
    }
    project() {
      return { x: 200, y: 200 }
    }
    easeTo() {}
    jumpTo() {}
    fitBounds() {}
    resize() {}
    queryRenderedFeatures() {
      return []
    }
    remove() {}
  }

  class MockMarker {
    setLngLat() {
      return this
    }
    addTo() {
      return this
    }
    remove() {}
  }

  return {
    Map: MockMap,
    Marker: MockMarker,
    addProtocol: vi.fn(),
    setWorkerUrl: vi.fn(),
  }
})

vi.mock('pmtiles', () => ({
  Protocol: class {
    tile = vi.fn()
  },
}))

vi.mock('@/components/globe-v2/locationResolver', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/components/globe-v2/locationResolver')>()
  return {
    ...actual,
    loadGazetteerIfPresent: vi.fn().mockResolvedValue(null),
  }
})

vi.mock('@/components/globe-v2/icons', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/components/globe-v2/icons')>()
  return {
    ...actual,
    ensureStaticIcons: vi.fn().mockResolvedValue(undefined),
    ensureBackboneStaticIcons: vi.fn().mockResolvedValue(undefined),
  }
})

import MeshGlobeMap from '@/components/globe-v2/MeshGlobeMap.vue'

function sampleNodes(): GlobeNode[] {
  return [
    {
      id: 'n-tokyo',
      name: 'tokyo-box',
      online: true,
      presence: 'online',
      lat: 35.6762,
      lon: 139.6503,
      countryCode: 'JP',
      city: 'Tokyo',
    },
    {
      id: 'n-london',
      name: 'london-box',
      online: true,
      presence: 'online',
      lat: 51.5072,
      lon: -0.1276,
      countryCode: 'GB',
      city: 'London',
    },
  ]
}

function makeArc(overrides: Partial<GlobeArc> = {}): GlobeArc {
  return {
    key: 'n-tokyo-n-london-direct',
    from: 'n-tokyo',
    to: 'n-london',
    carrier: 'direct',
    color: '#22c55e',
    fromColor: '#22c55e',
    toColor: '#22c55e',
    asymmetric: false,
    stalled: false,
    blocked: false,
    dashed: false,
    rttMs: 82,
    reports: 2,
    kind: 'peer',
    ...overrides,
  }
}

describe('MeshGlobeMap selected link reactivity (P1-32) & monotonic coalescing (P2-8)', () => {
  let wrapper: VueWrapper | null = null
  let hiddenValue = false
  let hiddenSpy: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-06-01T12:00:00Z'))
    mapSetDataSpies.clear()
    mapListeners.clear()
    hiddenValue = false
    hiddenSpy = vi.spyOn(document, 'hidden', 'get').mockImplementation(() => hiddenValue)
    vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  })

  afterEach(() => {
    wrapper?.unmount()
    wrapper = null
    hiddenSpy.mockRestore()
    vi.useRealTimers()
    vi.unstubAllGlobals()
  })

  it('derives selected link detail reactively across hidden updates and auto-closes when removed (P1-32)', async () => {
    wrapper = mount(MeshGlobeMap, {
      props: {
        nodes: sampleNodes(),
        arcs: [makeArc({ rttMs: 82, stalled: false })],
        themeMode: 'dark',
        lang: 'en',
        syncUrl: false,
      },
      global: { plugins: [i18n] },
    })
    await flushPromises()

    const exposed = wrapper.vm as unknown as {
      selectFirstLink: () => string | null
      getDebugState: () => { panelOpen: boolean }
    }
    const key = exposed.selectFirstLink()
    expect(key).toBeTruthy()
    await flushPromises()

    const detail = () => wrapper!.find('[data-testid="globe-v2-link-detail"]')
    expect(detail().exists()).toBe(true)
    expect(detail().text()).toContain('82 ms')
    expect(detail().text()).not.toContain('192 ms')

    // Hide the tab and update the same pair to stalled at 192 ms.
    hiddenValue = true
    document.dispatchEvent(new Event('visibilitychange'))
    await wrapper.setProps({
      arcs: [makeArc({ rttMs: 192, stalled: true, dashed: true })],
    })
    await flushPromises()

    // Return to visible -> detail panel MUST show 192 ms and stalled (never stale 82 ms).
    hiddenValue = false
    document.dispatchEvent(new Event('visibilitychange'))
    await flushPromises()
    expect(detail().exists()).toBe(true)
    expect(detail().text()).toContain('192 ms')
    expect(detail().text()).not.toContain('82 ms')
    expect(detail().text().toLowerCase()).toContain('stalled')

    // Remove the link completely -> detail panel MUST auto-close!
    await wrapper.setProps({ arcs: [] })
    await flushPromises()
    expect(detail().exists()).toBe(false)
    expect(exposed.getDebugState().panelOpen).toBe(false)
  })

  it('coalesces map source syncs using monotonic time even after a 1-hour wall-clock rollback (P2-8)', async () => {
    wrapper = mount(MeshGlobeMap, {
      props: {
        nodes: sampleNodes(),
        arcs: [makeArc({ rttMs: 50 })],
        themeMode: 'dark',
        lang: 'en',
        syncUrl: false,
      },
      global: { plugins: [i18n] },
    })
    await flushPromises()

    const linksSpy = mapSetDataSpies.get('mh-links')!
    const baseline = linksSpy.mock.calls.length

    // Advance past the initial load sync window so the next update syncs immediately.
    await vi.advanceTimersByTimeAsync(250)
    await wrapper.setProps({ arcs: [makeArc({ rttMs: 60 })] })
    await flushPromises()
    const afterFirst = linksSpy.mock.calls.length
    expect(afterFirst).toBeGreaterThan(baseline)

    // Roll wall clock backward by 1 hour, then push another update inside the 250ms coalesce window.
    vi.setSystemTime(new Date('2026-06-01T11:00:00Z'))
    await wrapper.setProps({ arcs: [makeArc({ rttMs: 75 })] })
    await flushPromises()
    expect(linksSpy.mock.calls.length).toBe(afterFirst)

    // Must flush within 250ms (NOT 3,600,250ms)!
    await vi.advanceTimersByTimeAsync(250)
    await flushPromises()
    expect(linksSpy.mock.calls.length).toBeGreaterThan(afterFirst)
  })
})

describe('formatDisplayVersion generation formatting (P1-33)', () => {
  it('normalizes feed prefixes and collapses trailing .0.0 / .0 for generation releases while preserving 0.x.y', () => {
    expect(formatDisplayVersion('7.0.0')).toBe('7')
    expect(formatDisplayVersion('v7.0.0')).toBe('7')
    expect(formatDisplayVersion('agent-v7.0.0')).toBe('7')
    expect(formatDisplayVersion('agent-v7.1.0')).toBe('7.1')
    expect(formatDisplayVersion('7.1.2')).toBe('7.1.2')
    expect(formatDisplayVersion('0.7.2')).toBe('0.7.2')
    expect(formatDisplayVersion('agent-v0.4.139')).toBe('0.4.139')
    expect(formatDisplayVersion('')).toBe('')
    expect(formatDisplayVersion(null)).toBe('')
  })
})
