// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { performance } from 'node:perf_hooks'
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { mount } from '@vue/test-utils'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { createI18n } from 'vue-i18n'
import en from '@/locales/en.json'
import ProxyVirtualGrid from '@/components/vpn/ProxyVirtualGrid.vue'
import VpnAppRulesTab from '@/components/vpn/VpnAppRulesTab.vue'
import VpnGameBoostTab from '@/components/vpn/VpnGameBoostTab.vue'
import ConnectionsVirtualTable from '@/components/vpn/ConnectionsVirtualTable.vue'
import LogsRingViewer from '@/components/vpn/LogsRingViewer.vue'
import {
  setPlatformAdapterForTest,
  type LocalVpnProxyGroup,
  type LocalVpnProxyNode,
  type PlatformAdapter,
} from '@/platform'

beforeAll(() => {
  const g = globalThis as unknown as Record<string, unknown>
  if (!('ResizeObserver' in g)) {
    g.ResizeObserver = class {
      observe() {}
      unobserve() {}
      disconnect() {}
    }
  }
})

const vuetify = createVuetify({ components, directives })
const i18n = createI18n({ legacy: false, locale: 'en', messages: { en } })

function build1000NodeFixture(): {
  groups: LocalVpnProxyGroup[]
  nodes: Record<string, LocalVpnProxyNode>
} {
  const groups: LocalVpnProxyGroup[] = []
  const nodes: Record<string, LocalVpnProxyNode> = {}
  const regions = ['HK', 'SG', 'JP', 'US', 'UK', 'DE', 'TW', 'KR', 'NL', 'AU']
  for (let g = 0; g < 20; g++) {
    const all: string[] = []
    for (let n = 0; n < 50; n++) {
      const region = regions[(g + n) % regions.length]
      const name = `${region}-G${String(g + 1).padStart(2, '0')}-N${String(n + 1).padStart(2, '0')}`
      all.push(name)
      nodes[name] = {
        name,
        type: n % 2 === 0 ? 'Vless' : 'Hysteria2',
        delay_ms: n % 17 === 0 ? null : 18 + ((g * 13 + n * 7) % 340),
      }
    }
    groups.push({
      name: `Group-${String(g + 1).padStart(2, '0')}`,
      type: g === 0 ? 'Selector' : 'URLTest',
      now: all[0],
      all,
      editable: true,
    })
  }
  return { groups, nodes }
}

describe('MetaCubeXD Virtualized VPN UI & 1,000-Node Expand-All Benchmark', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
  })

  afterEach(() => {
    setPlatformAdapterForTest(null)
  })

  it('meets Expand-All P95 <= 50ms on 1,000 nodes with strictly bounded O(visible) DOM tiles', async () => {
    const { groups, nodes } = build1000NodeFixture()
    expect(Object.keys(nodes)).toHaveLength(1000)

    const wrapper = mount(ProxyVirtualGrid, {
      props: { groups, nodes, viewportHeight: 540 },
      global: { plugins: [vuetify, i18n] },
    })

    // Warm-up expand/collapse cycle (ProxyVirtualGrid has a single toggle button)
    await wrapper.find('[data-testid="pvg-expand-all-btn"]').trigger('click')
    await wrapper.find('[data-testid="pvg-expand-all-btn"]').trigger('click')

    const samplesMs: number[] = []
    for (let i = 0; i < 20; i++) {
      const t0 = performance.now()
      await wrapper.find('[data-testid="pvg-expand-all-btn"]').trigger('click')
      const dt = performance.now() - t0
      samplesMs.push(dt)
      await wrapper.find('[data-testid="pvg-expand-all-btn"]').trigger('click')
    }

    // Re-expand to verify bounded virtualized DOM node count
    await wrapper.find('[data-testid="pvg-expand-all-btn"]').trigger('click')
    const renderedTiles = wrapper.findAll('.pvg-tile').length
    const totalNodesBadge = wrapper.find('[data-testid="pvg-total-nodes"]').text()

    samplesMs.sort((a, b) => a - b)
    const p50 = samplesMs[Math.floor(samplesMs.length * 0.5)]
    const p95 = samplesMs[Math.floor(samplesMs.length * 0.95)]
    console.info(
      `[BENCH ProxyVirtualGrid 1000 nodes] Expand-All p50=${p50.toFixed(2)}ms p95=${p95.toFixed(2)}ms renderedTiles=${renderedTiles}/1000`,
    )

    expect(totalNodesBadge).toContain('1000')
    // Must stay strictly virtualized: << 1000 DOM tiles for 1,000 logical nodes
    expect(renderedTiles).toBeGreaterThan(0)
    expect(renderedTiles).toBeLessThan(120)
    expect(p95).toBeLessThanOrEqual(50)
  })

  it('emits selectNode when clicking a proxy tile and supports latency sorting', async () => {
    const { groups, nodes } = build1000NodeFixture()
    const wrapper = mount(ProxyVirtualGrid, {
      props: { groups: groups.slice(0, 1), nodes },
      global: { plugins: [vuetify, i18n] },
    })
    await wrapper.find('[data-testid="pvg-sort-latency"]').trigger('click')
    const firstTile = wrapper.find('.pvg-tile')
    expect(firstTile.exists()).toBe(true)
    await firstTile.trigger('click')
    expect(wrapper.emitted('selectNode')).toBeTruthy()
  })

  it('builds deterministic PROCESS-NAME app split-tunneling rules and displays real exit IP', async () => {
    const saveAppRules = vi.fn(async (rules) => ({ rules }))
    setPlatformAdapterForTest({
      localVpn: {
        getAppRules: vi.fn(async () => ({
          rules: [
            {
              id: 'r1',
              process_name: 'WeChat.exe',
              display_name: 'WeChat',
              action: 'DIRECT',
              enabled: true,
            },
          ],
        })),
        saveAppRules,
      },
    } as unknown as PlatformAdapter)

    const wrapper = mount(VpnAppRulesTab, {
      props: {
        groupNames: ['Proxy', 'Media'],
        exitIp: '203.0.113.77',
        exitRegion: 'Tokyo, JP',
      },
      global: { plugins: [vuetify, i18n] },
    })

    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="app-rules-preview"]').text()).toContain(
        'PROCESS-NAME,WeChat.exe,DIRECT',
      )
    })
    expect(wrapper.find('[data-testid="vpn-real-exit-card"]').text()).toContain('203.0.113.77')
    expect(wrapper.find('[data-testid="vpn-real-exit-card"]').text()).toContain('Tokyo, JP')

    await wrapper.find('[data-testid="app-rule-process-input"] input').setValue('steam.exe')
    await wrapper.find('[data-testid="app-rule-add-btn"]').trigger('click')
    await wrapper.find('[data-testid="app-rules-save-btn"]').trigger('click')
    expect(saveAppRules).toHaveBeenCalledTimes(1)
    expect(wrapper.find('[data-testid="app-rules-preview"]').text()).toContain(
      'PROCESS-NAME,steam.exe,',
    )
  })

  it('virtualizes large Connections tables and bounds Logs ring viewer cleanly', () => {
    const conns = Array.from({ length: 400 }, (_, i) => ({
      id: `conn-${i}`,
      host: `host-${i}.example.com`,
      network: 'tcp',
      rule: 'MATCH',
      chains: ['Proxy'],
      upload: 1024 * i,
      download: 4096 * i,
    }))
    const cw = mount(ConnectionsVirtualTable, {
      props: { connections: conns, viewportHeight: 380 },
      global: { plugins: [vuetify, i18n] },
    })
    expect(cw.findAll('.cvt-row').length).toBeLessThan(40)

    const logs = Array.from({ length: 650 }, (_, i) => ({
      id: i + 1,
      ts_ms: 1735200000000 + i,
      level: (i % 3 === 0 ? 'error' : 'info') as 'error' | 'info',
      message: `entry-${i}`,
    }))
    const lw = mount(LogsRingViewer, {
      props: { logs },
      global: { plugins: [vuetify, i18n] },
    })
    // Bounded to MAX_DISPLAY_LOGS (500)
    expect(lw.findAll('.lrv-line').length).toBeLessThanOrEqual(500)
  })

  it('VpnGameBoostTab renders presets, UDP/Fake-IP switches, RTT/Jitter/Loss/NAT telemetry, and persists via saveGameBoost', async () => {
    const saveGameBoost = vi.fn(async (cfg) => cfg)
    setPlatformAdapterForTest({
      localVpn: {
        getGameBoost: vi.fn(async () => ({
          enabled: true,
          active_preset_id: 'cs2',
          region: 'jp',
          target_proxy: 'JP-01',
          udp_passthrough: true,
          bypass_fake_ip: true,
          custom_processes: ['cs2.exe'],
          custom_cidrs: [],
          presets: [
            { id: 'cs2', name: 'Counter-Strike 2', processes: ['cs2.exe'], bypass_domains: ['steampowered.com'] },
            { id: 'valorant', name: 'Valorant', processes: ['VALORANT-Win64-Shipping.exe'], bypass_domains: ['riotgames.com'] },
          ],
          telemetry: {
            rtt_ms: 34.5,
            jitter_ms: 1.8,
            loss_pct: 0.0,
            nat_type: 'full_cone',
            direct_rtt_ms: 118.0,
          },
        })),
        saveGameBoost,
      },
    } as unknown as PlatformAdapter)

    const gw = mount(VpnGameBoostTab, {
      props: { proxyNodes: ['HK-01', 'JP-01', 'SG-01'] },
      global: { plugins: [vuetify, i18n] },
    })

    await vi.waitFor(() => {
      expect(gw.find('[data-testid="game-boost-rtt"]').text()).toContain('34.5 ms')
    })
    expect(gw.find('[data-testid="game-boost-jitter"]').text()).toContain('1.8 ms')
    expect(gw.find('[data-testid="game-boost-loss"]').text()).toContain('0.0%')
    expect(gw.find('[data-testid="game-boost-direct-rtt"]').text()).toContain('118.0 ms')
    expect(gw.find('[data-testid="game-boost-rtt-delta"]').text()).toContain('84 ms')

    await gw.find('[data-testid="game-boost-preset-valorant"]').trigger('click')
    await gw.find('[data-testid="game-boost-save-btn"]').trigger('click')
    expect(saveGameBoost).toHaveBeenCalledWith(
      expect.objectContaining({
        active_preset_id: 'valorant',
        udp_passthrough: true,
        bypass_fake_ip: true,
      }),
    )
  })
})
