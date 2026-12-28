// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, describe, expect, it, vi } from 'vitest'

const { removedMaps, protocolInstances } = vi.hoisted(() => ({
  removedMaps: [] as number[],
  protocolInstances: [] as Array<{ tiles: Map<string, unknown> }>,
}))

let nextMapId = 1

vi.mock('maplibre-gl', () => {
  class FakeMap {
    readonly id = nextMapId++
    private listeners = new Map<string, Array<(...args: unknown[]) => void>>()
    constructor() {
      // Simulate async style/map load completion on next microtask.
      queueMicrotask(() => {
        for (const fn of this.listeners.get('load') ?? []) fn()
      })
    }
    on(ev: string, fn: (...args: unknown[]) => void) {
      const list = this.listeners.get(ev) ?? []
      list.push(fn)
      this.listeners.set(ev, list)
    }
    stop() {}
    resize() {}
    setProjection() {}
    setSky() {}
    getLayer() {
      return undefined
    }
    setPaintProperty() {}
    setLayoutProperty() {}
    getSource() {
      return undefined
    }
    getCanvas() {
      return { style: { cursor: '' } }
    }
    remove() {
      removedMaps.push(this.id)
    }
  }
  return {
    default: {
      Map: FakeMap,
      addProtocol: vi.fn(),
    },
  }
})

vi.mock('maplibre-gl/dist/maplibre-gl.css', () => ({}))

vi.mock('pmtiles', () => {
  class EtagMismatch extends Error {}
  class PMTiles {
    source: { getKey: () => string }
    constructor(source: { getKey: () => string }) {
      this.source = source
    }
  }
  class Protocol {
    tiles = new Map<string, PMTiles>()
    constructor() {
      protocolInstances.push(this)
    }
    add(p: PMTiles) {
      this.tiles.set(p.source.getKey(), p)
    }
    tile = vi.fn()
  }
  return { EtagMismatch, PMTiles, Protocol }
})

import {
  getGlobePoolDebugCounts,
  GlobeController,
  type PmTilesFetcher,
} from '@/map/globeController'

async function flushInit(): Promise<void> {
  // Drain dynamic import microtasks + initial requestAnimationFrame + load microtask.
  for (let i = 0; i < 6; i += 1) {
    await new Promise((r) => setTimeout(r, 15))
  }
}

function makeContainer(width: number, height: number): HTMLDivElement {
  const el = document.createElement('div')
  Object.defineProperty(el, 'clientWidth', { value: width, configurable: true })
  Object.defineProperty(el, 'clientHeight', { value: height, configurable: true })
  document.body.appendChild(el)
  return el
}

describe('GlobeController custom PMTiles registration & 2-slot pool lifetime bounds (Codex R6 #4)', () => {
  afterEach(() => {
    window.dispatchEvent(new Event('beforeunload'))
  })

  it('registers custom sources, shares ownership across pooled reuse, and releases on eviction/replacement', async () => {
    const c1 = makeContainer(770, 460)
    const c2 = makeContainer(1160, 550)

    const fetcherA: PmTilesFetcher = async () => ({ data: new ArrayBuffer(0) })
    const ctrlA1 = new GlobeController({
      container: c1,
      theme: 'light',
      lang: 'en',
      pmtilesFetcher: fetcherA,
    })
    await flushInit()

    // Registration MUST actually exist after async init!
    expect(getGlobePoolDebugCounts().registeredCustomKeys).toBe(1)
    expect(getGlobePoolDebugCounts().activeCustomRefs).toBe(1)
    expect(protocolInstances[0]?.tiles.size).toBe(1)

    // Pool ctrlA1 (Overview 770x460), then open a second size bucket (Devices Map 1160x550)
    // sharing fetcherA -> 1 shared custom key, 2 live/pooled owners!
    ctrlA1.destroy()
    expect(getGlobePoolDebugCounts().pooledCount).toBe(1)
    expect(getGlobePoolDebugCounts().registeredCustomKeys).toBe(1)

    const ctrlA2 = new GlobeController({
      container: c2,
      theme: 'light',
      lang: 'en',
      pmtilesFetcher: fetcherA,
    })
    await flushInit()
    ctrlA2.destroy()
    expect(getGlobePoolDebugCounts().pooledCount).toBe(2)
    expect(getGlobePoolDebugCounts().registeredCustomKeys).toBe(1)

    // Reusing Overview slot transfers ownership without duplicating registrations.
    const ctrlA1Reused = new GlobeController({
      container: c1,
      theme: 'light',
      lang: 'en',
      pmtilesFetcher: fetcherA,
    })
    expect(getGlobePoolDebugCounts().pooledCount).toBe(1)
    expect(getGlobePoolDebugCounts().registeredCustomKeys).toBe(1)
    ctrlA1Reused.destroy()
    expect(getGlobePoolDebugCounts().pooledCount).toBe(2)

    // Repeatedly replacing with distinct custom fetchers MUST evict prior pooled
    // maps AND release their custom PMTiles protocol registrations!
    for (let i = 0; i < 6; i += 1) {
      const nextFetcher: PmTilesFetcher = async () => ({ data: new ArrayBuffer(0) })
      const ctrl = new GlobeController({
        container: c1,
        theme: 'light',
        lang: 'en',
        pmtilesFetcher: nextFetcher,
      })
      await flushInit()
      expect(getGlobePoolDebugCounts().registeredCustomKeys).toBe(1)
      expect(protocolInstances[0]?.tiles.size).toBe(1)
      ctrl.destroy()
      expect(getGlobePoolDebugCounts().pooledCount).toBeLessThanOrEqual(2)
      expect(getGlobePoolDebugCounts().registeredCustomKeys).toBe(1)
    }

    // Switching to offline (no custom fetcher) MUST evict & release the final custom key!
    const offlineCtrl = new GlobeController({
      container: c1,
      theme: 'light',
      lang: 'en',
    })
    await flushInit()
    expect(getGlobePoolDebugCounts().registeredCustomKeys).toBe(0)
    expect(getGlobePoolDebugCounts().activeCustomRefs).toBe(0)
    expect(protocolInstances[0]?.tiles.size).toBe(0)
    expect(removedMaps.length).toBeGreaterThanOrEqual(7)
    offlineCtrl.destroy()

    c1.remove()
    c2.remove()
  })
})
