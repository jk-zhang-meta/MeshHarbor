// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { createMemoryHistory, createRouter } from 'vue-router'
import { nextTick } from 'vue'

vi.mock('@/api/client', () => ({
  api: {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
  },
}))

import { api } from '@/api/client'
import {
  GROUP_NODE_SELECT,
  type VpnGatewayStatusResponse,
  type VpnTemplatePayload,
  type VpnTopologyPayload,
} from '@/api/vpn'
import { useVpnStore } from '@/stores/vpn'
import VpnTemplateGroupsCard from '@/views/vpn/VpnTemplateGroupsCard.vue'
import VpnView from '@/views/vpn/VpnView.vue'

const mockApi = vi.mocked(api)
const TENANT_ID = '65f000000000000000000099'

function buildLargeProxyFixture(targetGroups = 20, exitCount = 30) {
  const regionDefs = [
    { region: 'JP', label: '🇯🇵 日本' },
    { region: 'US', label: '🇺🇸 美国' },
    { region: 'SG', label: '🇸🇬 新加坡' },
    { region: 'HK', label: '🇭🇰 香港' },
  ]
  const exits: VpnTopologyPayload['exits'] = Array.from({ length: exitCount }, (_, idx) => {
    const reg = regionDefs[idx % regionDefs.length]
    return {
      node_id: `exit-${idx}`,
      agent_id: `agent-${idx}`,
      name: `edge-${reg.region.toLowerCase()}-${String(idx + 1).padStart(2, '0')}`,
      overlay_ip: `100.64.1.${idx + 1}`,
      role: 'exit' as const,
      region: reg.region,
      region_label: reg.label,
      online: idx !== exitCount - 1, // last exit offline for realism
      endpoints: [
        {
          protocol: idx % 3 === 0 ? 'vless_reality' : idx % 3 === 1 ? 'ss2022' : 'hysteria2',
          port: 443,
        },
      ],
      traffic_multiplier: idx === 0 ? 2.0 : 1.0,
    }
  })

  const regions: VpnTopologyPayload['regions'] = regionDefs.map((r) => {
    const members = exits.filter((e) => e.region === r.region)
    return {
      region: r.region,
      label: r.label,
      exit_node_ids: members.map((e) => e.node_id),
      online_count: members.filter((e) => e.online).length,
    }
  })

  // Built-in groups emitted by buildVisibleTemplateGroups = 4 meta + 4 regions = 8.
  // Add (targetGroups - 8) service groups so total visible groups === targetGroups (20),
  // and each select group has 30 exits + regions + meta + DIRECT (>= 600 total tiles!).
  const serviceGroupCount = Math.max(0, targetGroups - (4 + regionDefs.length))
  const serviceGroups = Array.from({ length: serviceGroupCount }, (_, idx) => ({
    name: `PolicyGroup-${String(idx + 1).padStart(2, '0')}`,
    category: idx % 2 === 0 ? 'ai' : 'dev_prod',
    default_target: GROUP_NODE_SELECT,
    preferred_candidates: [GROUP_NODE_SELECT, '🇯🇵 日本', '🇺🇸 美国'],
    offer_direct: true,
    offer_reject: false,
    manual_only: false,
  }))

  const templatePayload: VpnTemplatePayload = {
    id: 'xboard',
    name: 'Scale Perf Template',
    description: '20 policy groups x 30 exits benchmark',
    sha256: 'cafe1234beef5678',
    updated_at: '2026-12-25T00:00:00Z',
    groups: serviceGroups,
    rules: [`MATCH,${GROUP_NODE_SELECT}`],
  }

  const latenciesByName: Record<string, number | null> = {}
  for (let i = 0; i < exits.length; i++) {
    const ms = i === 1 ? 310 : i === 2 ? 460 : i === 3 ? null : 24 + i * 6
    latenciesByName[`📍 ${exits[i].name}`] = ms
    latenciesByName[exits[i].name] = ms
  }

  const groupSelections: Record<string, string> = {
    [GROUP_NODE_SELECT]: `📍 ${exits[0].name}`,
    'PolicyGroup-01': `📍 ${exits[4].name}`,
    'PolicyGroup-02': `📍 ${exits[5].name}`,
  }

  return {
    topology: { exits, regions },
    exits,
    regions,
    templatePayload,
    latenciesByName,
    groupSelections,
  }
}

describe('VPN UI extreme performance & zero-jank rendering contracts', () => {
  const vuetify = createVuetify({ components, directives })
  let wrappers: VueWrapper[] = []

  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    vi.stubGlobal(
      'ResizeObserver',
      class {
        observe() {}
        unobserve() {}
        disconnect() {}
      },
    )
    wrappers = []
  })

  afterEach(() => {
    for (const w of wrappers) w.unmount()
    wrappers = []
    vi.useRealTimers()
    vi.unstubAllGlobals()
  })

  it('enforces CSS containment, v-memo, zero v-expand-transition, and zero v-tooltip in VpnTemplateGroupsCard & VpnProxyGroupCard sources', () => {
    const parentSrc = readFileSync(
      resolve(__dirname, '../views/vpn/VpnTemplateGroupsCard.vue'),
      'utf8',
    )
    const groupSrc = readFileSync(
      resolve(__dirname, '../views/vpn/VpnProxyGroupCard.vue'),
      'utf8',
    )
    expect(groupSrc).toContain('content-visibility: auto')
    expect(groupSrc).toContain('contain-intrinsic-size: auto 180px')
    expect(groupSrc).toContain('contain: layout style paint')
    expect(groupSrc).toContain('v-memo=')
    for (const src of [parentSrc, groupSrc]) {
      expect(src).not.toMatch(/<v-expand-transition/i)
      expect(src).not.toMatch(/<v-tooltip/i)
      expect(src).not.toMatch(/<v-progress-circular/i)
      expect(src).not.toMatch(/:ref="\s*\(el\)\s*=>/i)
    }
  })

  it('mounts 20 policy groups x 30 proxy nodes (= 600+ tiles), expands all in < 250ms with zero Vuetify tile bloat, and patches O(1) DOM on selection/RTT updates', async () => {
    const fixture = buildLargeProxyFixture(20, 30)

    const w = mount(VpnTemplateGroupsCard, {
      props: {
        topology: fixture.topology,
        preset: 'xboard',
        templatePayload: fixture.templatePayload,
        groupSelections: { ...fixture.groupSelections },
        latenciesByName: { ...fixture.latenciesByName },
        testingNodes: {},
        showProbe: true,
      },
      global: { plugins: [vuetify] },
    })
    wrappers.push(w)
    await nextTick()

    // Initially only 1 group expanded; 20 group cards rendered
    expect(w.findAll('.clash-group-card')).toHaveLength(20)
    expect(w.findAll('[data-testid="vpn-proxy-group-grid"]')).toHaveLength(1)

    // Click Expand All and time synchronous render + DOM mount across all 20 groups (600+ proxy tiles)
    const expandStart = performance.now()
    await w.find('[data-testid="vpn-proxies-expand-all-btn"]').trigger('click')
    await nextTick()
    const expandElapsedMs = performance.now() - expandStart

    const expandedGrids = w.findAll('[data-testid="vpn-proxy-group-grid"]')
    const allTiles = w.findAll('[data-testid="vpn-proxy-node-card"]')
    expect(expandedGrids).toHaveLength(20)
    expect(allTiles.length).toBeGreaterThanOrEqual(600)
    expect(expandElapsedMs).toBeLessThan(250)

    // Verify accurate selected states and latency badges across expanded groups
    const findGroup = (groupName: string) => {
      const hit = w
        .findAll('.clash-group-card')
        .find((el) => el.attributes('data-group-name') === groupName)
      expect(hit, `expected group card ${groupName}`).toBeDefined()
      return hit!
    }
    const mainGroup = findGroup(GROUP_NODE_SELECT)
    const selectedMainTile = mainGroup.find('.clash-node-card--selected')
    expect(selectedMainTile.attributes('data-node-name')).toBe(`📍 ${fixture.exits[0].name}`)
    expect(selectedMainTile.find('[data-testid="vpn-node-rtt-btn"]').text()).toContain('24 ms')
    expect(selectedMainTile.find('[data-testid="vpn-node-rtt-btn"]').classes()).toContain('clash-rtt--good')

    const midTile = mainGroup
      .findAll('[data-testid="vpn-proxy-node-card"]')
      .find((el) => el.attributes('data-node-name') === `📍 ${fixture.exits[1].name}`)!
    expect(midTile.find('[data-testid="vpn-node-rtt-btn"]').text()).toContain('310 ms')
    expect(midTile.find('[data-testid="vpn-node-rtt-btn"]').classes()).toContain('clash-rtt--mid')

    const warnTile = mainGroup
      .findAll('[data-testid="vpn-proxy-node-card"]')
      .find((el) => el.attributes('data-node-name') === `📍 ${fixture.exits[2].name}`)!
    expect(warnTile.find('[data-testid="vpn-node-rtt-btn"]').text()).toContain('460 ms')
    expect(warnTile.find('[data-testid="vpn-node-rtt-btn"]').classes()).toContain('clash-rtt--warn')

    const timeoutTile = mainGroup
      .findAll('[data-testid="vpn-proxy-node-card"]')
      .find((el) => el.attributes('data-node-name') === `📍 ${fixture.exits[3].name}`)!
    expect(timeoutTile.find('[data-testid="vpn-node-rtt-btn"]').classes()).toContain('clash-rtt--bad')

    // Zero heavy Vuetify component portals/cards/buttons/chips/icons inside any group card or proxy tile
    expect(w.findAll('.v-tooltip')).toHaveLength(0)
    expect(w.findAll('.clash-group-card .v-card')).toHaveLength(0)
    expect(w.findAll('.clash-group-card .v-chip')).toHaveLength(0)
    expect(w.findAll('.clash-group-card .v-btn')).toHaveLength(0)
    expect(w.findAll('.clash-group-card .v-icon')).toHaveLength(0)
    expect(w.findAll('.clash-group-card .v-progress-circular')).toHaveLength(0)

    // Every editable tile uses lightweight native <button> controls + native title attributes
    expect(selectedMainTile.find('button.clash-node-select-hit').exists()).toBe(true)
    expect(selectedMainTile.find('button.clash-node-select-hit').attributes('title')).toContain(
      fixture.exits[0].name,
    )

    // Snapshot untouched DOM element references before single-node selection update
    const untouchedGroupEl = w.find('[data-testid="vpn-proxy-group-PolicyGroup-02"]').element
    const untouchedTileEl = w
      .find('[data-testid="vpn-proxy-group-PolicyGroup-02"]')
      .findAll('[data-testid="vpn-proxy-node-card"]')[0].element

    // Single-node selection update -> O(1) minimal DOM mutations (other 19 groups untouched!)
    const selMutations: MutationRecord[] = []
    const moSel = new MutationObserver((records) => selMutations.push(...records))
    moSel.observe(w.element, {
      attributes: true,
      childList: true,
      subtree: true,
      characterData: true,
    })

    const tSelStart = performance.now()
    await w.setProps({
      groupSelections: {
        ...fixture.groupSelections,
        'PolicyGroup-01': `📍 ${fixture.exits[6].name}`,
      },
    })
    await nextTick()
    const tSelMs = performance.now() - tSelStart
    moSel.disconnect()

    // Confirm exact DOM identity preserved and only PolicyGroup-01's DOM mutated (< 25 atomic mutations across 600+ tiles!)
    expect(w.find('[data-testid="vpn-proxy-group-PolicyGroup-02"]').element).toBe(untouchedGroupEl)
    expect(
      w.find('[data-testid="vpn-proxy-group-PolicyGroup-02"]').findAll('[data-testid="vpn-proxy-node-card"]')[0].element,
    ).toBe(untouchedTileEl)
    expect(selMutations.length).toBeGreaterThan(0)
    expect(selMutations.length).toBeLessThan(25)
    expect(tSelMs).toBeLessThan(50)

    const policy1 = w.find('[data-testid="vpn-proxy-group-PolicyGroup-01"]')
    expect(policy1.find('.clash-node-card--selected').attributes('data-node-name')).toBe(
      `📍 ${fixture.exits[6].name}`,
    )

    // Single-node RTT update -> patches ONLY cards/dots representing that 1 exit (not all 600+ tiles!)
    const targetExitName = fixture.exits[8].name
    const targetOpt = `📍 ${targetExitName}`
    const rttMutations: MutationRecord[] = []
    const moRtt = new MutationObserver((records) => rttMutations.push(...records))
    moRtt.observe(w.element, {
      attributes: true,
      childList: true,
      subtree: true,
      characterData: true,
    })

    const tRttStart = performance.now()
    await w.setProps({
      latenciesByName: {
        ...fixture.latenciesByName,
        [targetOpt]: 18,
        [targetExitName]: 18,
      },
    })
    await nextTick()
    const tRttMs = performance.now() - tRttStart
    moRtt.disconnect()

    // Every mutated node must belong to the updated exit (or its parent group if selected);
    // untouched exits in all 20 groups produce ZERO DOM mutations!
    const mutatedCards = new Set<string>()
    for (const rec of rttMutations) {
      const el = rec.target instanceof Element ? rec.target : rec.target.parentElement
      const card = el?.closest('[data-testid="vpn-proxy-node-card"]') as HTMLElement | null
      if (card?.dataset.nodeName) {
        mutatedCards.add(card.dataset.nodeName)
      }
    }
    expect([...mutatedCards]).toEqual([targetOpt])
    expect(tRttMs).toBeLessThan(50)

    // Mass testing spinner update across all 30 exits (500+ spinners simultaneously) uses pure CSS (0 VProgressCircular)
    const allTesting: Record<string, boolean> = {}
    for (const e of fixture.exits) {
      allTesting[`📍 ${e.name}`] = true
      allTesting[e.name] = true
    }
    const tSpinStart = performance.now()
    await w.setProps({ testingNodes: allTesting })
    await nextTick()
    const tSpinMs = performance.now() - tSpinStart

    expect(w.findAll('.clash-group-card .v-progress-circular')).toHaveLength(0)
    expect(w.findAll('[data-testid="vpn-node-rtt-spinner"]').length).toBeGreaterThanOrEqual(450)
    expect(tSpinMs).toBeLessThan(150)

    // Collapse All in one single reactive tick collapses all 20 groups cleanly
    await w.find('[data-testid="vpn-proxies-expand-all-btn"]').trigger('click')
    await nextTick()
    expect(w.findAll('[data-testid="vpn-proxy-group-grid"]')).toHaveLength(0)
  })

  it('prevents reactive re-render storms in useVpnStore on unchanged gateway polls & profile saves, caps live connections rows cleanly, and pauses converged polling on Proxies tab', async () => {
    const store = useVpnStore()
    const fixture = buildLargeProxyFixture(12, 8)

    const makeConnections = (count: number) =>
      Array.from({ length: count }, (_, idx) => ({
        id: `conn-${idx}`,
        host: `svc-${idx}.example.com`,
        dst_port: 443,
        network: idx % 2 === 0 ? 'tcp' : 'udp',
        rule: 'DOMAIN-SUFFIX',
        rule_payload: 'example.com',
        chains: [GROUP_NODE_SELECT, fixture.exits[0].name],
        upload: 1024,
        download: 4096,
        process: 'curl',
      }))

    const baseTopology: VpnTopologyPayload = {
      tenant_id: TENANT_ID,
      user_id: 'u-perf',
      is_admin: false,
      allow_direct_exit: true,
      exits: fixture.exits,
      entries: [],
      regions: fixture.regions,
      transit_policies: [],
      user_vpn_token: 'tok-perf',
      credential_rev: 1,
      expires_at_ms: Date.now() + 86_400_000,
      profile: {
        route_mode: 'rule',
        template_preset: 'xboard',
        group_selections: {},
        custom_rules: [],
        adblock_enabled: false,
        cn_bypass: true,
        ipv6_policy: 'prefer_ipv4',
        revision: 1,
      },
      manageable_gateways: [
        {
          agent_id: 'gw-mac-1',
          name: 'MacBook-Pro',
          online: true,
          enabled: true,
          gateway_mode: 'proxy',
          desired_rev: 2,
          applied_rev: 2,
          apply_state: 'applied',
          gateway_modes: ['off', 'proxy', 'tun'],
        },
      ],
      live_connections: makeConnections(250),
    }

    const baseGateway = (): VpnGatewayStatusResponse => ({
      tenant_id: TENANT_ID,
      agent_id: 'gw-mac-1',
      agent_name: 'MacBook-Pro',
      online: true,
      desired_rev: 2,
      applied_rev: 2,
      apply_state: 'applied',
      enabled: true,
      gateway_mode: 'proxy',
      route_mode: 'rule',
      template_preset: 'xboard',
      group_selections: {},
      custom_rules: [],
      lan_fail_policy: 'availability_first',
      cn_bypass: true,
      ipv6_redir: false,
      adblock_enabled: false,
      dns_port: 5353,
      allow_lan_proxy: false,
      entitlement_user_id: 'u-perf',
      active_paths: [
        {
          group: GROUP_NODE_SELECT,
          target: fixture.exits[0].name,
          exit_node_id: fixture.exits[0].node_id,
          transport: 'vless_reality',
          rtt_ms: 28,
          healthy: true,
        },
      ],
      live_connections: [],
      live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy', 'tun'] },
    })

    // 1. Store referential stability across unchanged gateway poll & profile save
    mockApi.get.mockResolvedValueOnce(structuredClone(baseTopology))
    await store.fetchTopology(TENANT_ID)
    const topoRefBefore = store.topology
    const exitsRefBefore = store.exits
    const regionsRefBefore = store.regions

    mockApi.get.mockResolvedValueOnce(baseGateway())
    await store.fetchGateway(TENANT_ID, 'gw-mac-1')
    const gatewaysMapAfterFirst = store.gatewaysById
    // Summary matched existing manageable_gateways entry -> topology reference MUST stay identical!
    expect(store.topology).toBe(topoRefBefore)
    expect(store.exits).toBe(exitsRefBefore)
    expect(store.regions).toBe(regionsRefBefore)

    // Repeat identical gateway poll -> gatewaysById reference MUST stay identical (zero reactive storm!)
    mockApi.get.mockResolvedValueOnce(baseGateway())
    await store.fetchGateway(TENANT_ID, 'gw-mac-1')
    expect(store.gatewaysById).toBe(gatewaysMapAfterFirst)
    expect(store.topology).toBe(topoRefBefore)

    // Saving profile updates topology.profile, but exits/regions computed refs stay identical!
    mockApi.put.mockResolvedValueOnce({
      ...baseTopology.profile!,
      revision: 2,
    })
    await store.saveProfile(TENANT_ID, {
      route_mode: 'rule',
      template_preset: 'xboard',
      group_selections: { [GROUP_NODE_SELECT]: `📍 ${fixture.exits[0].name}` },
      custom_rules: [],
      adblock_enabled: false,
      cn_bypass: true,
      ipv6_policy: 'prefer_ipv4',
      expected_revision: 1,
    })
    expect(store.exits).toBe(exitsRefBefore)
    expect(store.regions).toBe(regionsRefBefore)

    // 2. VpnView Live Connections row capping (250 connections -> 100 initial rows + Load More + accurate count)
    //    AND paused converged polling while viewing Proxies tab
    let gatewayPollCalls = 0
    mockApi.get.mockImplementation(async (path: string) => {
      if (path.endsWith('/vpn/topology')) return structuredClone(baseTopology)
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return fixture.templatePayload
      if (path.endsWith('/vpn/matrix')) return { lines: [], exits: [], cells: [] }
      if (path.endsWith('/vpn/gateway/gw-mac-1')) {
        gatewayPollCalls += 1
        return baseGateway()
      }
      return {}
    })

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/tenant/:tenantId/vpn', name: 'vpn', component: VpnView }],
    })
    await router.push(`/tenant/${TENANT_ID}/vpn`)
    await router.isReady()

    const view = mount(VpnView, {
      global: { plugins: [router, vuetify] },
    })
    wrappers.push(view)
    await flushPromises()

    const vm = view.vm as unknown as {
      activeTab: 'home' | 'proxies' | 'connections' | 'rules' | 'settings' | 'admin'
      onSelectTargetDevice: (id: string) => void
    }

    // Switch to Connections tab: 250 connections capped at 100 DOM rows with Load More button
    vm.activeTab = 'connections'
    await flushPromises()
    expect(view.findAll('[data-testid="vpn-live-connection-row"]')).toHaveLength(100)
    expect(view.find('[data-testid="vpn-live-connections-pagination"]').text()).toContain('100 / 250')

    await view.find('[data-testid="vpn-live-connections-load-more"]').trigger('click')
    await nextTick()
    expect(view.findAll('[data-testid="vpn-live-connection-row"]')).toHaveLength(200)

    // Switch to converged remote device on Proxies tab -> polling MUST pause while on Proxies!
    vi.useFakeTimers()
    gatewayPollCalls = 0
    vm.activeTab = 'proxies'
    vm.onSelectTargetDevice('gw-mac-1')
    await vi.advanceTimersByTimeAsync(0)
    expect(gatewayPollCalls).toBe(1) // initial hydration GET only

    // Advance 15s while staying on Proxies tab with converged device -> 0 extra polls!
    await vi.advanceTimersByTimeAsync(15_000)
    expect(gatewayPollCalls).toBe(1)

    // Switch to Connections tab -> polling resumes cleanly!
    vm.activeTab = 'connections'
    await vi.advanceTimersByTimeAsync(5_000)
    expect(gatewayPollCalls).toBe(2)
  })
})
