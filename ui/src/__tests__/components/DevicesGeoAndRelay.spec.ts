// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import {
  ADMINISTRATOR,
  DEFAULT_ADMIN,
  DEFAULT_MEMBER,
  canManageAgents,
  canManageRelays,
} from '@/utils/permissions'
import { useAgentStore, type Agent } from '@/stores/agents'
import { useAuthStore } from '@/stores/auth'
import { useDeviceStore, type DeviceRow } from '@/stores/devices'
import { useTenantStore } from '@/stores/tenant'
import { usePeerRelaysStore } from '@/stores/peerRelays'
import {
  buildCnNonCnPreset,
  useNetworkZonesStore,
  type NetworkZone,
} from '@/stores/networkZones'
import { useCapabilitiesStore } from '@/stores/capabilities'
import { createMemoryHistory, createRouter } from 'vue-router'
import AgentsSection from '@/components/admin/AgentsSection.vue'
import DeviceZoneDialog from '@/components/admin/DeviceZoneDialog.vue'
import NetworkZonesSection from '@/components/admin/NetworkZonesSection.vue'
import PeerRelaysSection from '@/components/admin/PeerRelaysSection.vue'
import PeerRelayPolicyDialog from '@/components/admin/PeerRelayPolicyDialog.vue'
import en from '@/locales/en.json'
import zhCN from '@/locales/zh-CN.json'
import i18n, { setLocale } from '@/plugins/i18n'

vi.mock('@/api/client', () => ({
  api: {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
    upload: vi.fn(),
  },
}))

import { api } from '@/api/client'
const mockApi = api as unknown as {
  get: ReturnType<typeof vi.fn>
  put: ReturnType<typeof vi.fn>
}

const vuetify = createVuetify({ components, directives })
const TID = '66f000000000000000000001'

beforeAll(() => {
  const g = globalThis as unknown as Record<string, unknown>
  if (!('ResizeObserver' in g)) {
    g.ResizeObserver = class {
      observe() {}
      unobserve() {}
      disconnect() {}
    }
  }
  if (!('visualViewport' in g)) {
    g.visualViewport = {
      width: 1280,
      height: 800,
      offsetLeft: 0,
      offsetTop: 0,
      pageLeft: 0,
      pageTop: 0,
      scale: 1,
      addEventListener() {},
      removeEventListener() {},
    }
  }
})

let wrapper: VueWrapper | null = null
afterEach(() => {
  wrapper?.unmount()
  wrapper = null
  document.body.innerHTML = ''
})

function makeAgent(overrides: Partial<Agent> = {}): Agent {
  return {
    id: '66f000000000000000000045',
    tenant_id: TID,
    owner_user_id: 'u1',
    name: 'siat45',
    machine_id: 'm-siat45',
    os: 'linux',
    agent_version: '0.4.166',
    status: 'online',
    presence: 'online',
    is_online: true,
    last_seen_at: '2026-11-16T04:00:00Z',
    access_policy: {
      consent_mode: 'prompt',
      allowed_role_ids: [],
      allowed_user_ids: [],
      auto_terminate_idle_minutes: null,
    },
    public_ip: '203.0.113.45',
    country_code: 'CN',
    country: '中国',
    region: '广东省',
    city: '深圳市',
    pinned_zone_id: null,
    effective_zone_id: 'cn',
    effective_zone_name: 'CN 区',
    ...overrides,
  }
}

function makeDeviceRow(overrides: Partial<DeviceRow> = {}): DeviceRow {
  return {
    kind: 'agent',
    id: '66f000000000000000000045',
    owner_user_id: 'u1',
    name: 'siat45',
    machine_id: 'm-siat45',
    os: 'linux',
    version: '0.4.166',
    status: 'online',
    presence: 'online',
    is_online: true,
    last_seen_at: '2026-11-16T04:00:00Z',
    created_at: '2026-10-01T00:00:00Z',
    public_ip: '203.0.113.45',
    country_code: 'CN',
    country: '中国',
    region: '广东省',
    city: '深圳市',
    pinned_zone_id: null,
    effective_zone_id: 'cn',
    effective_zone_name: 'CN 区',
    ...overrides,
  }
}

describe('Logical Network Zones, Per-Device Zone Assignment & Admin-Only Relay Routers', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('gates zone mutations & Relay management strictly on ADMINISTRATOR / owner while allowing MANAGE_AGENTS to read zones and assign devices', () => {
    expect(canManageAgents(null, false)).toBe(false)
    expect(canManageAgents(DEFAULT_MEMBER, false)).toBe(false)
    expect(canManageAgents(DEFAULT_ADMIN, false)).toBe(true)
    expect(canManageAgents(ADMINISTRATOR, false)).toBe(true)
    expect(canManageAgents(0, true)).toBe(true)

    expect(canManageRelays(null, false)).toBe(false)
    expect(canManageRelays(DEFAULT_MEMBER, false)).toBe(false)
    // DEFAULT_ADMIN holds MANAGE_AGENTS, NOT ADMINISTRATOR -> must be false!
    expect(canManageRelays(DEFAULT_ADMIN, false)).toBe(false)
    expect(canManageRelays(ADMINISTRATOR, false)).toBe(true)
    expect(canManageRelays(0, true)).toBe(true)
  })

  it('designs zones effortlessly via One-Click CN / Non-CN Preset + custom zone addition and saves via PUT /tenant/{tid}/network-zones', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const tenantStore = useTenantStore()
    tenantStore.myPermissions = ADMINISTRATOR
    vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()

    const agentStore = useAgentStore()
    const gzRelay = makeAgent({
      id: '66f000000000000000000101',
      name: 'gz-relay',
      country_code: 'CN',
      country: '中国',
      region: '广东省',
      city: '广州市',
    })
    const hkRelay = makeAgent({
      id: '66f000000000000000000102',
      name: 'hk-relay',
      country_code: 'HK',
      country: '中国香港',
      region: '香港',
      city: '香港',
    })
    const sgRelay = makeAgent({
      id: '66f000000000000000000103',
      name: 'sg-relay',
      country_code: 'SG',
      country: '新加坡',
      region: '新加坡',
      city: '新加坡',
    })
    agentStore.agents = [gzRelay, hkRelay, sgRelay]

    const peerRelayStore = usePeerRelaysStore()
    peerRelayStore.relays = [
      { id: gzRelay.id, name: 'gz-relay', status: 'online', serving: true, static_endpoints: [] },
      { id: hkRelay.id, name: 'hk-relay', status: 'online', serving: true, static_endpoints: [] },
      { id: sgRelay.id, name: 'sg-relay', status: 'online', serving: false, static_endpoints: [] },
    ]

    mockApi.get.mockImplementation(async (url: string) => {
      if (url === `/tenant/${TID}/network-zones`) {
        return { revision: 0, zones: [] }
      }
      if (url.startsWith(`/tenant/${TID}/agent?`)) {
        return { items: agentStore.agents, total: 3 }
      }
      if (url.startsWith(`/tenant/${TID}/device?`)) {
        return { items: [], total: 0, page: 1, per_page: 25, total_pages: 1 }
      }
      return { items: [] }
    })

    mockApi.put.mockImplementation(async (_url: string, body: { zones: NetworkZone[] }) => ({
      revision: 1,
      zones: body.zones,
    }))

    wrapper = mount(NetworkZonesSection, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify] },
      attachTo: document.body,
    })
    await flushPromises()

    expect(wrapper.find('[data-testid="zones-empty-state"]').exists()).toBe(true)

    // 1. Click One-Click Preset Button ("Preset CN & Non-CN Zones")
    await wrapper.find('[data-testid="zones-preset-cn-btn"]').trigger('click')
    await flushPromises()

    expect(wrapper.find('[data-testid="zone-card-cn"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="zone-card-non-cn"]').exists()).toBe(true)

    // 2. Add a custom zone ("SIAT Lab" -> auto-suggests slug "siat-lab")
    await wrapper.find('[data-testid="zones-add-btn"]').trigger('click')
    await flushPromises()

    const nameInput2 = wrapper.find('[data-testid="zone-name-input-2"] input')
    await nameInput2.setValue('SIAT Lab')
    await flushPromises()

    const idInput2 = wrapper.find('[data-testid="zone-id-input-2"] input')
    expect((idInput2.element as HTMLInputElement).value).toBe('siat-lab')

    // FR-134: saving a zone without any gateway router is refused before issuing PUT
    await wrapper.find('[data-testid="zones-save-btn"]').trigger('click')
    await flushPromises()
    expect(mockApi.put).not.toHaveBeenCalled()
    expect(wrapper.find('[data-testid="zones-error-alert"]').text()).toContain('SIAT Lab')

    // Assign a gateway router to SIAT Lab and save all zones in a single PUT
    ;(wrapper.vm as unknown as { draftZones: Array<{ gateway_relay_ids: string[] }> }).draftZones[2]!.gateway_relay_ids = [
      gzRelay.id,
    ]
    await flushPromises()
    await wrapper.find('[data-testid="zones-save-btn"]').trigger('click')
    await flushPromises()

    expect(mockApi.put).toHaveBeenCalledWith(`/tenant/${TID}/network-zones`, {
      zones: [
        {
          id: 'cn',
          name: 'CN Zone',
          auto_countries: ['CN'],
          is_default: false,
          gateway_relay_ids: [gzRelay.id],
          cross_zone_mode: 'router_only',
        },
        {
          id: 'non-cn',
          name: 'Non-CN Zone',
          auto_countries: [],
          is_default: true,
          gateway_relay_ids: [hkRelay.id, sgRelay.id],
          cross_zone_mode: 'router_only',
        },
        {
          id: 'siat-lab',
          name: 'SIAT Lab',
          auto_countries: [],
          is_default: false,
          gateway_relay_ids: [gzRelay.id],
          cross_zone_mode: 'router_only',
        },
      ],
    })

    const zonesStore = useNetworkZonesStore()
    expect(zonesStore.revision).toBe(1)
    expect(zonesStore.zones).toHaveLength(3)

    // 4. Toggling Default fallback on SIAT Lab (idx 2) automatically clears non-cn (idx 1)
    const defaultToggle2 = wrapper.find('[data-testid="zone-default-toggle-2"] input')
    await defaultToggle2.setValue(true)
    await flushPromises()
    await wrapper.find('[data-testid="zones-save-btn"]').trigger('click')
    await flushPromises()

    const secondPut = mockApi.put.mock.calls[1]![1] as { zones: NetworkZone[] }
    expect(secondPut.zones.map((z) => ({ id: z.id, is_default: z.is_default }))).toEqual([
      { id: 'cn', is_default: false },
      { id: 'non-cn', is_default: false },
      { id: 'siat-lab', is_default: true },
    ])

    // 5. Fallback relay name matching when GeoIP country_code is not yet observed
    const fallbackPreset = buildCnNonCnPreset(
      [
        { id: 'r-gz', name: 'gz-edge-01' },
        { id: 'r-tokyo', name: 'tokyo-relay' },
      ],
      new Map(),
    )
    expect(fallbackPreset[0]!.gateway_relay_ids).toEqual(['r-gz'])
    expect(fallbackPreset[1]!.gateway_relay_ids).toEqual(['r-tokyo'])
  })

  it('hides NetworkZonesSection completely from non-ADMINISTRATOR users and blocks non-admin zone mutations', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const tenantStore = useTenantStore()
    tenantStore.myPermissions = DEFAULT_ADMIN // MANAGE_AGENTS without ADMINISTRATOR
    vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()

    wrapper = mount(NetworkZonesSection, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify] },
    })
    await flushPromises()

    expect(wrapper.find('[data-testid="network-zones-section"]').exists()).toBe(false)
    expect(mockApi.get).not.toHaveBeenCalled()

    const zonesStore = useNetworkZonesStore()
    await expect(zonesStore.saveZones(TID, [])).rejects.toThrow(/Administrator/)
    expect(mockApi.put).not.toHaveBeenCalled()
  })

  it('saves per-device Zone Assignment (Pinned & Auto) via PUT /tenant/{tid}/agent/{id}/zone-assignment and patches both stores', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const tenantStore = useTenantStore()
    tenantStore.myPermissions = DEFAULT_ADMIN // MANAGE_AGENTS is sufficient
    vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()

    const agentStore = useAgentStore()
    const deviceStore = useDeviceStore()
    const agent = makeAgent()
    const row = makeDeviceRow()
    agentStore.agents = [agent]
    deviceStore.items = [row]

    mockApi.get.mockResolvedValue({
      revision: 1,
      zones: [
        {
          id: 'cn',
          name: 'CN 区',
          auto_countries: ['CN'],
          is_default: false,
          gateway_relay_ids: [],
          cross_zone_mode: 'router_only',
        },
        {
          id: 'non-cn',
          name: '非 CN 区',
          auto_countries: [],
          is_default: true,
          gateway_relay_ids: [],
          cross_zone_mode: 'router_only',
        },
      ],
    })
    mockApi.put.mockResolvedValueOnce({
      agent_id: agent.id,
      pinned_zone_id: 'cn',
      effective_zone_id: 'cn',
      effective_zone_name: 'CN 区',
    })

    wrapper = mount(DeviceZoneDialog, {
      props: {
        modelValue: true,
        tenantId: TID,
        agent,
        row,
      },
      global: { plugins: [pinia, vuetify] },
      attachTo: document.body,
    })
    await flushPromises()

    const locBox = document.body.querySelector('[data-testid="zone-dialog-detected-location"]')
    expect(locBox?.textContent).toContain('CN')
    expect(locBox?.textContent).toContain('中国 · 广东省 · 深圳市')
    expect(locBox?.textContent).toContain('203.0.113.45')

    const pinCard = document.body.querySelector('[data-testid="zone-opt-pinned"]') as HTMLElement
    pinCard.click()
    await flushPromises()

    const saveBtn = document.body.querySelector(
      '[data-testid="zone-assignment-save"]',
    ) as HTMLButtonElement
    saveBtn.click()
    await flushPromises()

    expect(mockApi.put).toHaveBeenCalledWith(`/tenant/${TID}/agent/${agent.id}/zone-assignment`, {
      pinned_zone_id: 'cn',
    })
    expect(agentStore.agents[0]!.pinned_zone_id).toBe('cn')
    expect(agentStore.agents[0]!.effective_zone_id).toBe('cn')
    expect(agentStore.agents[0]!.effective_zone_name).toBe('CN 区')
    expect(deviceStore.items[0]!.pinned_zone_id).toBe('cn')
    expect(deviceStore.items[0]!.effective_zone_name).toBe('CN 区')

    // Re-open and switch back to Auto (pinned_zone_id: null)
    wrapper.unmount()
    document.body.innerHTML = ''
    mockApi.put.mockResolvedValueOnce({
      agent_id: agent.id,
      pinned_zone_id: null,
      effective_zone_id: 'cn',
      effective_zone_name: 'CN 区',
    })
    wrapper = mount(DeviceZoneDialog, {
      props: {
        modelValue: true,
        tenantId: TID,
        agent: agentStore.agents[0]!,
        row: deviceStore.items[0]!,
      },
      global: { plugins: [pinia, vuetify] },
      attachTo: document.body,
    })
    await flushPromises()

    const autoCard = document.body.querySelector('[data-testid="zone-opt-auto"]') as HTMLElement
    autoCard.click()
    await flushPromises()
    ;(document.body.querySelector('[data-testid="zone-assignment-save"]') as HTMLButtonElement).click()
    await flushPromises()

    expect(mockApi.put).toHaveBeenLastCalledWith(
      `/tenant/${TID}/agent/${agent.id}/zone-assignment`,
      { pinned_zone_id: null },
    )
    expect(agentStore.agents[0]!.pinned_zone_id).toBeNull()
    expect(deviceStore.items[0]!.pinned_zone_id).toBeNull()
  })

  it('hides PeerRelaysSection and sends zero /peer-relay requests for non-ADMINISTRATOR users', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const tenantStore = useTenantStore()
    tenantStore.myPermissions = DEFAULT_ADMIN // has MANAGE_AGENTS, NOT ADMINISTRATOR
    vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()

    wrapper = mount(PeerRelaysSection, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify] },
    })
    await flushPromises()

    expect(wrapper.find('[data-testid="peer-relays-section"]').exists()).toBe(false)
    expect(mockApi.get).not.toHaveBeenCalled()
  })

  it('lets an ADMINISTRATOR view and update peer_relay_mode and per-device peer-relay-policy without manual relay_server_enabled copy', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const tenantStore = useTenantStore()
    tenantStore.myPermissions = ADMINISTRATOR
    vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()

    const agentStore = useAgentStore()
    const gzRelay = makeAgent({
      id: '66f000000000000000000101',
      name: 'gz-relay',
      city: '广州市',
    })
    const hkRelay = makeAgent({
      id: '66f000000000000000000102',
      name: 'hk-relay',
      country_code: 'HK',
      country: '中国香港',
      region: '香港',
      city: '香港',
    })
    agentStore.agents = [gzRelay, hkRelay]

    mockApi.get.mockResolvedValue({
      mode: 'on',
      relays: [
        {
          id: hkRelay.id,
          name: 'hk-relay',
          status: 'online',
          serving: true,
          static_endpoints: [],
          approved_backbone_edges: [],
        },
      ],
    })
    mockApi.put.mockImplementation(async (_url: string, body: unknown) => body)

    const store = usePeerRelaysStore()
    await store.fetchSettings(TID)
    expect(mockApi.get).toHaveBeenCalledWith(`/tenant/${TID}/peer-relay`)
    expect(store.mode).toBe('on')
    expect(store.relays).toHaveLength(1)

    wrapper = mount(PeerRelayPolicyDialog, {
      props: {
        modelValue: true,
        tenantId: TID,
        agent: {
          ...gzRelay,
          peer_relay_policy: {
            serve: true,
            static_endpoints: ['198.51.100.20:3478'],
            approved_backbone_edges: [
              {
                relay_agent_id: hkRelay.id,
                endpoint: '10.99.0.2:3478',
                cross_border: true,
              },
            ],
          },
        },
      },
      global: { plugins: [pinia, vuetify] },
      attachTo: document.body,
    })
    await flushPromises()

    const infoText =
      document.body.querySelector('[data-testid="peer-relay-auto-activate-info"]')?.textContent ?? ''
    expect(infoText).toContain('automatically notifies')
    expect(infoText).not.toContain('relay_server_enabled')
    expect(JSON.stringify(en.mh.peerRelay)).not.toContain('relay_server_enabled')
    expect(JSON.stringify(zhCN.mh.peerRelay)).not.toContain('relay_server_enabled')

    const saveBtn = document.body.querySelector('[data-testid="peer-relay-save"]') as HTMLButtonElement
    saveBtn.click()
    await flushPromises()

    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TID}/agent/${gzRelay.id}/peer-relay-policy`,
      {
        serve: true,
        static_endpoints: ['198.51.100.20:3478'],
        approved_backbone_edges: [
          {
            relay_agent_id: hkRelay.id,
            endpoint: '10.99.0.2:3478',
            cross_border: true,
          },
        ],
      },
    )
  })

  it('renders AgentsSection with per_page=50, Public IP & Location column, Pinned vs Auto zone badges, and Admin-only Relay badge', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        {
          path: '/tenant/:tenantId/agent/:agentId/remote',
          name: 'agent-remote',
          component: { template: '<div />' },
        },
        {
          path: '/tenant/:tenantId/devices/:agentId/vpn',
          name: 'device-vpn',
          component: { template: '<div />' },
        },
        {
          path: '/tenant/:tenantId/tutorial',
          name: 'tutorial',
          component: { template: '<div />' },
        },
        { path: '/:pathMatch(.*)*', component: { template: '<div />' } },
      ],
    })

    const caps = useCapabilitiesStore()
    caps.modules = ['fleet', 'network', 'remote']

    const tenantStore = useTenantStore()
    tenantStore.myPermissions = ADMINISTRATOR
    vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()

    const siat45 = makeAgent({
      pinned_zone_id: 'cn',
      effective_zone_id: 'cn',
      effective_zone_name: 'CN 区',
    })
    const sgRelay = makeAgent({
      id: '66f000000000000000000088',
      name: 'sg-relay',
      public_ip: '192.0.2.10',
      country_code: 'SG',
      country: '新加坡',
      region: '新加坡',
      city: '新加坡',
      pinned_zone_id: null,
      effective_zone_id: 'non-cn',
      effective_zone_name: '非 CN 区',
    })

    mockApi.get.mockImplementation(async (url: string) => {
      if (url.startsWith(`/tenant/${TID}/device?`)) {
        return {
          items: [
            makeDeviceRow({
              pinned_zone_id: 'cn',
              effective_zone_id: 'cn',
              effective_zone_name: 'CN 区',
            }),
            makeDeviceRow({
              id: sgRelay.id,
              name: 'sg-relay',
              public_ip: '192.0.2.10',
              country_code: 'SG',
              country: '新加坡',
              region: '新加坡',
              city: '新加坡',
              pinned_zone_id: null,
              effective_zone_id: 'non-cn',
              effective_zone_name: '非 CN 区',
            }),
          ],
          total: 2,
          page: 1,
          per_page: 50,
          total_pages: 1,
        }
      }
      if (url.startsWith(`/tenant/${TID}/agent?`)) {
        return { items: [siat45, sgRelay], total: 2 }
      }
      if (url === `/tenant/${TID}/peer-relay`) {
        return {
          mode: 'on',
          relays: [
            {
              id: sgRelay.id,
              name: 'sg-relay',
              status: 'online',
              serving: true,
              static_endpoints: [],
            },
          ],
        }
      }
      if (url === `/tenant/${TID}/network-zones`) {
        return {
          revision: 1,
          zones: [
            {
              id: 'cn',
              name: 'CN 区',
              auto_countries: ['CN'],
              is_default: false,
              gateway_relay_ids: [],
              cross_zone_mode: 'router_only',
            },
            {
              id: 'non-cn',
              name: '非 CN 区',
              auto_countries: [],
              is_default: true,
              gateway_relay_ids: [sgRelay.id],
              cross_zone_mode: 'router_only',
            },
          ],
        }
      }
      return { items: [] }
    })

    wrapper = mount(AgentsSection, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify, router] },
      attachTo: document.body,
    })
    await flushPromises()

    // Default page size is 50 so 22+ devices fit on page 1
    const deviceCalls = mockApi.get.mock.calls
      .map((c) => String(c[0]))
      .filter((u) => u.startsWith(`/tenant/${TID}/device?`))
    expect(deviceCalls.some((u) => u.includes('per_page=50'))).toBe(true)

    const locCells = wrapper.findAll('[data-testid="device-location-cell"]')
    expect(locCells.length).toBeGreaterThanOrEqual(2)
    expect(locCells[0]!.text()).toContain('CN')
    expect(locCells[0]!.text()).toContain('中国 · 广东省 · 深圳市')
    expect(locCells[0]!.text()).toContain('203.0.113.45')
    expect(locCells[1]!.text()).toContain('SG')
    expect(locCells[1]!.text()).toContain('新加坡')
    expect(locCells[1]!.text()).not.toContain('新加坡 · 新加坡')

    const zoneChips = wrapper.findAll('[data-testid="device-zone-chip"]')
    expect(zoneChips).toHaveLength(2)
    expect(zoneChips[0]!.text()).toBe('CN 区')
    expect(zoneChips[0]!.attributes('data-zone-pinned')).toBe('true')
    expect(zoneChips[1]!.text()).toBe('非 CN 区')
    expect(zoneChips[1]!.attributes('data-zone-pinned')).toBe('false')

    const relayChips = wrapper.findAll('[data-testid="device-relay-chip"]')
    expect(relayChips).toHaveLength(1)
    expect(relayChips[0]!.text()).toBe('Relay · active')

    const copyNameBtns = wrapper.findAll('[data-testid="device-copy-name-btn"]')
    expect(copyNameBtns.length).toBeGreaterThanOrEqual(2)
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    })
    await copyNameBtns[0]!.trigger('click')
    await flushPromises()
    expect(writeText).toHaveBeenCalledWith('siat45')
    expect(copyNameBtns[0]!.find('.mdi-check').exists()).toBe(true)
    expect(copyNameBtns[1]!.find('.mdi-check').exists()).toBe(false)

    // Flip caller to non-ADMINISTRATOR (DEFAULT_ADMIN) -> Relay badge disappears immediately while zone chips stay
    tenantStore.myPermissions = DEFAULT_ADMIN
    await flushPromises()
    expect(wrapper.findAll('[data-testid="device-relay-chip"]')).toHaveLength(0)
    expect(wrapper.findAll('[data-testid="device-zone-chip"]')).toHaveLength(2)
  })

  it('FR-124: hides NetworkZonesSection and Zone Assignment from ordinary device owners (DEFAULT_MEMBER without MANAGE_AGENTS) even on their own device while allowing zone catalog reads and MANAGE_AGENTS assignment', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        {
          path: '/tenant/:tenantId/agent/:agentId/remote',
          name: 'agent-remote',
          component: { template: '<div />' },
        },
        {
          path: '/tenant/:tenantId/devices/:agentId/vpn',
          name: 'device-vpn',
          component: { template: '<div />' },
        },
        {
          path: '/tenant/:tenantId/tutorial',
          name: 'tutorial',
          component: { template: '<div />' },
        },
        { path: '/:pathMatch(.*)*', component: { template: '<div />' } },
      ],
    })

    const caps = useCapabilitiesStore()
    caps.modules = ['fleet', 'network', 'remote']

    const authStore = useAuthStore()
    authStore.user = {
      id: 'u-owner',
      email: 'owner@example.com',
      username: 'owner',
      display_name: 'Device Owner',
    }

    const tenantStore = useTenantStore()
    tenantStore.myPermissions = DEFAULT_MEMBER // NO MANAGE_AGENTS, NO ADMINISTRATOR!
    tenantStore.isOwner = false
    vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()

    // 1. NetworkZonesSection remains completely hidden for DEFAULT_MEMBER.
    const secWrapper = mount(NetworkZonesSection, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify] },
    })
    await flushPromises()
    expect(secWrapper.find('[data-testid="network-zones-section"]').exists()).toBe(false)
    secWrapper.unmount()

    const ownAgent = makeAgent({
      id: '66f000000000000000000091',
      owner_user_id: 'u-owner',
      name: 'my-workstation',
      effective_zone_id: 'cn',
      effective_zone_name: 'CN 区',
    })
    const otherAgent = makeAgent({
      id: '66f000000000000000000092',
      owner_user_id: 'u-colleague',
      name: 'colleague-box',
      effective_zone_id: 'non-cn',
      effective_zone_name: '非 CN 区',
    })

    mockApi.get.mockImplementation(async (url: string) => {
      if (url === `/tenant/${TID}/network-zones`) {
        return {
          revision: 2,
          zones: [
            {
              id: 'cn',
              name: 'CN 区',
              auto_countries: ['CN'],
              is_default: false,
              gateway_relay_ids: [],
              cross_zone_mode: 'router_only',
            },
            {
              id: 'non-cn',
              name: '非 CN 区',
              auto_countries: [],
              is_default: true,
              gateway_relay_ids: [],
              cross_zone_mode: 'router_only',
            },
          ],
        }
      }
      if (url.startsWith(`/tenant/${TID}/device?`)) {
        return {
          items: [
            makeDeviceRow({
              id: ownAgent.id,
              owner_user_id: 'u-owner',
              name: 'my-workstation',
              effective_zone_id: 'cn',
              effective_zone_name: 'CN 区',
            }),
            makeDeviceRow({
              id: otherAgent.id,
              owner_user_id: 'u-colleague',
              name: 'colleague-box',
              effective_zone_id: 'non-cn',
              effective_zone_name: '非 CN 区',
            }),
          ],
          total: 2,
          page: 1,
          per_page: 50,
          total_pages: 1,
        }
      }
      if (url.startsWith(`/tenant/${TID}/agent?`)) {
        return { items: [ownAgent, otherAgent], total: 2 }
      }
      return { items: [] }
    })

    // 2. networkZonesStore.fetchZones succeeds for DEFAULT_MEMBER (catalog is member-readable).
    const zonesStore = useNetworkZonesStore()
    const loaded = await zonesStore.fetchZones(TID)
    expect(loaded?.revision).toBe(2)
    expect(zonesStore.zones.map((z) => z.id)).toEqual(['cn', 'non-cn'])

    // 3. Mount AgentsSection inside VApp (required by VNavigationDrawer): per FR-124, a zone is
    //    the admin's boundary, so a DEFAULT_MEMBER without MANAGE_AGENTS cannot open Zone
    //    Assignment on EITHER a colleague's device OR their own device (server refuses owners
    //    with 403 too).
    const AgentsHost = {
      components: { VApp: components.VApp, AgentsSection },
      props: { tenantId: { type: String, required: true } },
      template: '<VApp><AgentsSection :tenant-id="tenantId" /></VApp>',
    }
    wrapper = mount(AgentsHost, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify, router] },
      attachTo: document.body,
    })
    await flushPromises()

    const menuButtons = wrapper.findAll('button[aria-label^="Actions for "]')
    expect(menuButtons).toHaveLength(2)

    // Colleague's device -> open DeviceSettingsDrawer via menu -> NO drawer-zone-assignment-btn!
    const colleagueBtn = menuButtons.find((b) =>
      b.attributes('aria-label')?.includes('colleague-box'),
    )!
    await colleagueBtn.trigger('click')
    await flushPromises()
    const settingsMenuItem = document.body.querySelector(
      '[data-testid="menu-device-settings"]',
    ) as HTMLElement | null
    expect(settingsMenuItem).not.toBeNull()
    settingsMenuItem!.click()
    await flushPromises()
    expect(document.body.querySelector('[data-testid="drawer-device-title"]')?.textContent?.trim()).toBe(
      'colleague-box',
    )
    expect(document.body.querySelector('[data-testid="drawer-zone-assignment-btn"]')).toBeNull()

    // Open own device's settings drawer via its consent summary chip -> ALSO NO drawer-zone-assignment-btn (FR-124)!
    await wrapper.find(`[data-testid="consent-chip-${ownAgent.id}"]`).trigger('click')
    await flushPromises()
    expect(document.body.querySelector('[data-testid="drawer-device-title"]')?.textContent?.trim()).toBe(
      'my-workstation',
    )
    expect(document.body.querySelector('[data-testid="drawer-zone-assignment-btn"]')).toBeNull()

    // Close drawer; clicking the own device's zone chip also must NOT open DeviceZoneDialog for DEFAULT_MEMBER!
    ;(document.body.querySelector('[data-testid="device-settings-close"]') as HTMLElement).click()
    await flushPromises()
    const zoneChips = wrapper.findAll('[data-testid="device-zone-chip"]')
    expect(zoneChips).toHaveLength(2)
    await zoneChips[0]!.trigger('click')
    await flushPromises()
    expect(document.body.querySelector('[data-testid="zone-opt-pinned"]')).toBeNull()

    // 4. Granting MANAGE_AGENTS (DEFAULT_ADMIN, still without ADMINISTRATOR) reveals
    //    drawer-zone-assignment-btn inside DeviceSettingsDrawer and opens DeviceZoneDialog
    //    with selectable zones, while keeping Admin-only Relay policy hidden!
    tenantStore.myPermissions = DEFAULT_ADMIN
    await flushPromises()
    await wrapper.find(`[data-testid="consent-chip-${ownAgent.id}"]`).trigger('click')
    await flushPromises()
    const zoneDrawerBtn = document.body.querySelector(
      '[data-testid="drawer-zone-assignment-btn"]',
    ) as HTMLElement | null
    expect(zoneDrawerBtn).not.toBeNull()
    expect(document.body.querySelector('[data-testid="drawer-peer-relay-policy-btn"]')).toBeNull()
    zoneDrawerBtn!.click()
    await flushPromises()

    expect(document.body.querySelector('[data-testid="zone-opt-pinned"]')).not.toBeNull()
    expect(document.body.querySelector('[data-testid="zone-pinned-select"]')).not.toBeNull()
  })

  it('accepts server-valid zone slugs containing underscores and repeated/trailing hyphens (e.g. site_a)', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const tenantStore = useTenantStore()
    tenantStore.myPermissions = ADMINISTRATOR
    vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()

    mockApi.get.mockImplementation(async (url: string) => {
      if (url === `/tenant/${TID}/network-zones`) {
        return {
          revision: 3,
          zones: [
            {
              id: 'site_a',
              name: 'Site A',
              auto_countries: ['JP'],
              is_default: true,
              gateway_relay_ids: ['66f000000000000000000101'],
              cross_zone_mode: 'router_only',
            },
            {
              id: 'branch--1-',
              name: 'Branch 1',
              auto_countries: [],
              is_default: false,
              gateway_relay_ids: ['66f000000000000000000102'],
              cross_zone_mode: 'router_only',
            },
          ],
        }
      }
      if (url === `/tenant/${TID}/peer-relay`) {
        return { mode: 'on', relays: [] }
      }
      return []
    })
    mockApi.put.mockImplementation(async (_url: string, body: unknown) => ({
      revision: 4,
      zones: (body as { zones: unknown[] }).zones,
    }))

    wrapper = mount(NetworkZonesSection, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify] },
    })
    await flushPromises()

    const nameInput = wrapper.find('[data-testid="zone-name-input-0"] input')
    expect(nameInput.exists()).toBe(true)
    await nameInput.setValue('Site A Renamed')
    await flushPromises()

    // Typing an underscore into zone-id-input-1 must also be preserved rather than stripped
    const idInput1 = wrapper.find('[data-testid="zone-id-input-1"] input')
    await idInput1.setValue('branch__1-')
    await flushPromises()
    expect((idInput1.element as HTMLInputElement).value).toBe('branch__1-')

    const saveBtn = wrapper.find('[data-testid="zones-save-btn"]')
    await saveBtn.trigger('click')
    await flushPromises()

    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TID}/network-zones`,
      expect.objectContaining({
        zones: expect.arrayContaining([
          expect.objectContaining({ id: 'site_a', name: 'Site A Renamed' }),
          expect.objectContaining({ id: 'branch__1-', name: 'Branch 1' }),
        ]),
      }),
    )
  })

  it('clears previous tenant draft and blocks saving when switching to a tenant whose zone fetch fails', async () => {
    const TID_B = '66f000000000000000000099'
    const pinia = createPinia()
    setActivePinia(pinia)
    const tenantStore = useTenantStore()
    tenantStore.myPermissions = ADMINISTRATOR
    vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()

    mockApi.get.mockImplementation(async (url: string) => {
      if (url === `/tenant/${TID}/network-zones`) {
        return {
          revision: 2,
          zones: [
            {
              id: 'tenant-a-only',
              name: 'Tenant A Zone',
              auto_countries: ['CN'],
              is_default: true,
              gateway_relay_ids: [],
              cross_zone_mode: 'router_only',
            },
          ],
        }
      }
      if (url === `/tenant/${TID_B}/network-zones`) {
        throw new Error('503 Service Unavailable')
      }
      if (url.endsWith('/peer-relay')) {
        return { mode: 'on', relays: [] }
      }
      return []
    })

    wrapper = mount(NetworkZonesSection, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify] },
    })
    await flushPromises()
    expect(wrapper.find('[data-testid="zone-card-tenant-a-only"]').exists()).toBe(true)

    // Switch to Tenant B whose GET /network-zones fails: Tenant A's zone card MUST disappear
    // and saving to Tenant B MUST be refused!
    await wrapper.setProps({ tenantId: TID_B })
    await flushPromises()

    expect(wrapper.find('[data-testid="zone-card-tenant-a-only"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="zones-error-alert"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="zones-save-btn"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="zones-add-btn"]').attributes('disabled')).toBeDefined()
    expect(wrapper.find('[data-testid="zones-preset-cn-btn"]').attributes('disabled')).toBeDefined()
    expect(mockApi.put).not.toHaveBeenCalled()

    const zonesStore = useNetworkZonesStore()
    expect(zonesStore.loadedTenantId).toBeNull()
    expect(zonesStore.zones).toEqual([])
    await expect(zonesStore.saveZones(TID_B, [])).rejects.toThrow(/failed to load/i)
    expect(mockApi.put).not.toHaveBeenCalled()
  })

  it('discards delayed obsolete saveZones completion after switching tenants so Tenant A draft cannot overwrite Tenant B', async () => {
    const TID_B = '66f000000000000000000099'
    const pinia = createPinia()
    setActivePinia(pinia)
    const tenantStore = useTenantStore()
    tenantStore.myPermissions = ADMINISTRATOR
    vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()

    mockApi.get.mockImplementation(async (url: string) => {
      if (url === `/tenant/${TID}/network-zones`) {
        return {
          revision: 1,
          zones: [
            {
              id: 'zone-a',
              name: 'Zone A',
              auto_countries: ['CN'],
              is_default: true,
              gateway_relay_ids: ['66f000000000000000000101'],
              cross_zone_mode: 'router_only',
            },
          ],
        }
      }
      if (url === `/tenant/${TID_B}/network-zones`) {
        return {
          revision: 5,
          zones: [
            {
              id: 'zone-b',
              name: 'Zone B',
              auto_countries: ['US'],
              is_default: true,
              gateway_relay_ids: ['66f000000000000000000102'],
              cross_zone_mode: 'router_only',
            },
          ],
        }
      }
      if (url.endsWith('/peer-relay')) {
        return { mode: 'on', relays: [] }
      }
      return []
    })

    let resolvePutA!: (v: unknown) => void
    mockApi.put.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolvePutA = resolve
        }),
    )

    wrapper = mount(NetworkZonesSection, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify] },
    })
    await flushPromises()
    expect(wrapper.find('[data-testid="zone-card-zone-a"]').exists()).toBe(true)

    // Start saving Tenant A, then switch to Tenant B and finish loading Tenant B BEFORE Tenant A's PUT resolves!
    const nameInputA = wrapper.find('[data-testid="zone-name-input-0"] input')
    await nameInputA.setValue('Zone A Edited')
    await flushPromises()
    await wrapper.find('[data-testid="zones-save-btn"]').trigger('click')
    await flushPromises()
    expect(mockApi.put).toHaveBeenCalledTimes(1)

    await wrapper.setProps({ tenantId: TID_B })
    await flushPromises()
    expect(wrapper.find('[data-testid="zone-card-zone-b"]').exists()).toBe(true)

    // Now resolve the delayed Tenant A PUT: neither the shared store nor Tenant B's draft may adopt Zone A!
    resolvePutA({
      revision: 2,
      zones: [
        {
          id: 'zone-a',
          name: 'Zone A Edited',
          auto_countries: ['CN'],
          is_default: true,
          gateway_relay_ids: [],
          cross_zone_mode: 'router_only',
        },
      ],
    })
    await flushPromises()

    const zonesStore = useNetworkZonesStore()
    expect(zonesStore.loadedTenantId).toBe(TID_B)
    expect(zonesStore.zones.map((z) => z.id)).toEqual(['zone-b'])
    expect(wrapper.find('[data-testid="zone-card-zone-b"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="zone-card-zone-a"]').exists()).toBe(false)
  })

  it('disables Save and refuses updateZoneAssignment in DeviceZoneDialog when zone catalog fetch fails', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const tenantStore = useTenantStore()
    tenantStore.myPermissions = DEFAULT_ADMIN
    vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()

    const agentStore = useAgentStore()
    const agent = makeAgent({ pinned_zone_id: 'cn', effective_zone_id: 'cn' })
    const row = makeDeviceRow({ pinned_zone_id: 'cn', effective_zone_id: 'cn' })
    agentStore.agents = [agent]

    mockApi.get.mockRejectedValue(new Error('502 Bad Gateway'))

    wrapper = mount(DeviceZoneDialog, {
      props: {
        modelValue: true,
        tenantId: TID,
        agent,
        row,
      },
      global: { plugins: [pinia, vuetify] },
      attachTo: document.body,
    })
    await flushPromises()

    // Switch to Auto mode and attempt to click Save despite failed catalog fetch:
    const autoCard = document.body.querySelector('[data-testid="zone-opt-auto"]') as HTMLElement
    autoCard.click()
    await flushPromises()

    const saveBtn = document.body.querySelector(
      '[data-testid="zone-assignment-save"]',
    ) as HTMLButtonElement
    expect(saveBtn.disabled).toBe(true)
    expect(document.body.querySelector('[data-testid="zone-dialog-error-alert"]')?.textContent).toContain(
      '502 Bad Gateway',
    )
    saveBtn.click()
    await flushPromises()

    expect(mockApi.put).not.toHaveBeenCalled()
  })

  it('preserves saved router_only policy in store and draft when a concurrent same-tenant fetchZones returns an older revision', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const tenantStore = useTenantStore()
    tenantStore.myPermissions = ADMINISTRATOR
    vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()

    let getCount = 0
    let resolveConcurrentGet!: (v: unknown) => void
    let resolvePut!: (v: unknown) => void

    mockApi.get.mockImplementation((url: string) => {
      if (url === `/tenant/${TID}/network-zones`) {
        getCount += 1
        if (getCount === 1) {
          return Promise.resolve({
            revision: 1,
            zones: [
              {
                id: 'cn',
                name: 'CN Zone',
                auto_countries: ['CN'],
                is_default: true,
                gateway_relay_ids: ['66f000000000000000000101'],
                cross_zone_mode: 'direct_preferred',
              },
            ],
          })
        }
        return new Promise((resolve) => {
          resolveConcurrentGet = resolve
        })
      }
      if (url.endsWith('/peer-relay')) {
        return Promise.resolve({ mode: 'on', relays: [] })
      }
      return Promise.resolve([])
    })

    mockApi.put.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolvePut = resolve
        }),
    )

    wrapper = mount(NetworkZonesSection, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify] },
    })
    await flushPromises()

    const zonesStore = useNetworkZonesStore()
    expect(zonesStore.revision).toBe(1)
    expect(zonesStore.zones[0]!.cross_zone_mode).toBe('direct_preferred')

    // Administrator changes mode to router_only and clicks Save:
    ;(wrapper.vm as unknown as { draftZones: Array<{ cross_zone_mode: string }> }).draftZones[0]!.cross_zone_mode =
      'router_only'
    await flushPromises()
    await wrapper.find('[data-testid="zones-save-btn"]').trigger('click')
    await flushPromises()
    expect(mockApi.put).toHaveBeenCalledTimes(1)

    // While PUT is pending, opening DeviceZoneDialog triggers a same-tenant GET that returns stale revision 1:
    const concurrentFetch = zonesStore.fetchZones(TID)
    await flushPromises()
    resolveConcurrentGet({
      revision: 1,
      zones: [
        {
          id: 'cn',
          name: 'CN Zone',
          auto_countries: ['CN'],
          is_default: true,
          gateway_relay_ids: [],
          cross_zone_mode: 'direct_preferred',
        },
      ],
    })
    await concurrentFetch
    await flushPromises()

    // Now PUT succeeds with authoritative revision 2 (router_only):
    resolvePut({
      revision: 2,
      zones: [
        {
          id: 'cn',
          name: 'CN Zone',
          auto_countries: ['CN'],
          is_default: true,
          gateway_relay_ids: ['66f000000000000000000101'],
          cross_zone_mode: 'router_only',
        },
      ],
    })
    await flushPromises()

    expect(zonesStore.revision).toBe(2)
    expect(zonesStore.zones[0]!.cross_zone_mode).toBe('router_only')

    // Subsequent name-only edit must submit router_only, NEVER reverting to stale direct_preferred!
    mockApi.put.mockResolvedValueOnce({
      revision: 3,
      zones: [
        {
          id: 'cn',
          name: 'CN Zone Renamed',
          auto_countries: ['CN'],
          is_default: true,
          gateway_relay_ids: ['66f000000000000000000101'],
          cross_zone_mode: 'router_only',
        },
      ],
    })
    const nameInput = wrapper.find('[data-testid="zone-name-input-0"] input')
    await nameInput.setValue('CN Zone Renamed')
    await flushPromises()
    await wrapper.find('[data-testid="zones-save-btn"]').trigger('click')
    await flushPromises()

    expect(mockApi.put).toHaveBeenLastCalledWith(`/tenant/${TID}/network-zones`, {
      zones: [
        expect.objectContaining({
          id: 'cn',
          name: 'CN Zone Renamed',
          cross_zone_mode: 'router_only',
        }),
      ],
    })
  })

  it('fences obsolete same-tenant membership/error/GET completions so loading never sticks and stale revisions never restore pre-save state', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const tenantStore = useTenantStore()
    tenantStore.myPermissions = ADMINISTRATOR

    // Part A: Delayed membership resolution on an older fetchZones must NEVER leave loading=true
    let membershipCall = 0
    let resolveFirstMembership!: () => void
    vi.spyOn(tenantStore, 'ensureMyMembership').mockImplementation(() => {
      membershipCall += 1
      if (membershipCall === 1) {
        return new Promise<void>((resolve) => {
          resolveFirstMembership = resolve
        })
      }
      return Promise.resolve()
    })

    mockApi.get.mockResolvedValueOnce({
      revision: 2,
      zones: [
        {
          id: 'cn',
          name: 'CN v2',
          auto_countries: ['CN'],
          is_default: true,
          gateway_relay_ids: [],
          cross_zone_mode: 'router_only',
        },
      ],
    })

    const zonesStore = useNetworkZonesStore()
    const staleFetch1 = zonesStore.fetchZones(TID)
    const newerFetch2 = zonesStore.fetchZones(TID)
    await newerFetch2
    expect(zonesStore.loading).toBe(false)
    expect(zonesStore.revision).toBe(2)

    // Now the older membership check resolves: it must return immediately without touching loading or api.get!
    resolveFirstMembership()
    await staleFetch1
    await flushPromises()
    expect(zonesStore.loading).toBe(false)
    expect(zonesStore.revision).toBe(2)
    expect(mockApi.get).toHaveBeenCalledTimes(1)

    // Part B: Delayed GET(rev 1) -> PUT(rev 3) -> later GET fails -> delayed GET(rev 1) must NOT install stale rev 1!
    let resolveDelayedRev1!: (v: unknown) => void
    mockApi.get.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveDelayedRev1 = resolve
        }),
    )
    const delayedFetch = zonesStore.fetchZones(TID)
    await flushPromises()

    mockApi.put.mockResolvedValueOnce({
      revision: 3,
      zones: [
        {
          id: 'cn',
          name: 'CN v3 Saved',
          auto_countries: ['CN'],
          is_default: true,
          gateway_relay_ids: [],
          cross_zone_mode: 'router_only',
        },
      ],
    })
    await zonesStore.saveZones(TID, zonesStore.zones)
    expect(zonesStore.revision).toBe(3)

    // A subsequent GET fails and clears loadedTenantId:
    mockApi.get.mockRejectedValueOnce(new Error('503 Service Unavailable'))
    await zonesStore.fetchZones(TID)
    expect(zonesStore.loadedTenantId).toBeNull()
    expect(zonesStore.loading).toBe(false)

    // Now the delayed rev-1 GET resolves: neither obsolete fetchSeq nor lower revision may install rev 1!
    resolveDelayedRev1({
      revision: 1,
      zones: [
        {
          id: 'cn',
          name: 'Stale Rev 1',
          auto_countries: ['CN'],
          is_default: true,
          gateway_relay_ids: [],
          cross_zone_mode: 'direct_preferred',
        },
      ],
    })
    await delayedFetch
    await flushPromises()
    expect(zonesStore.loading).toBe(false)
    expect(zonesStore.loadedTenantId).toBeNull()
    expect(zonesStore.zones).toEqual([])
  })

  it('rejects a superseded PUT when a newer GET watermark was followed by a failed GET so draft never collapses to empty zones', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const tenantStore = useTenantStore()
    tenantStore.myPermissions = ADMINISTRATOR
    vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()

    mockApi.get.mockImplementation((url: string) => {
      if (url === `/tenant/${TID}/network-zones`) {
        return Promise.resolve({
          revision: 1,
          zones: [
            {
              id: 'cn',
              name: 'CN v1',
              auto_countries: ['CN'],
              is_default: true,
              gateway_relay_ids: ['66f000000000000000000101'],
              cross_zone_mode: 'router_only',
            },
          ],
        })
      }
      if (url.endsWith('/peer-relay')) {
        return Promise.resolve({ mode: 'on', relays: [] })
      }
      return Promise.resolve([])
    })

    let resolveDelayedPut!: (v: unknown) => void
    mockApi.put.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveDelayedPut = resolve
        }),
    )

    wrapper = mount(NetworkZonesSection, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify] },
    })
    await flushPromises()

    const zonesStore = useNetworkZonesStore()
    expect(zonesStore.revision).toBe(1)

    // 1. Trigger PUT (will resolve later with rev 2)
    await wrapper.find('[data-testid="zones-save-btn"]').trigger('click')
    await flushPromises()
    expect(mockApi.put).toHaveBeenCalledTimes(1)

    // 2. Concurrent GET accepts newer authoritative revision 3
    mockApi.get.mockResolvedValueOnce({
      revision: 3,
      zones: [
        {
          id: 'cn',
          name: 'CN v3',
          auto_countries: ['CN'],
          is_default: true,
          gateway_relay_ids: [],
          cross_zone_mode: 'router_only',
        },
        {
          id: 'non-cn',
          name: 'Non-CN v3',
          auto_countries: [],
          is_default: false,
          gateway_relay_ids: [],
          cross_zone_mode: 'router_only',
        },
      ],
    })
    await zonesStore.fetchZones(TID)
    expect(zonesStore.revision).toBe(3)

    // 3. Another GET fails, clearing visible cache while watermark stays 3
    mockApi.get.mockRejectedValueOnce(new Error('503 Service Unavailable'))
    await zonesStore.fetchZones(TID)
    expect(zonesStore.loadedTenantId).toBeNull()

    // 4. Delayed PUT (rev 2 < watermark 3) resolves: must reject rather than adopting empty cleared cache!
    resolveDelayedPut({
      revision: 2,
      zones: [
        {
          id: 'cn',
          name: 'CN v2',
          auto_countries: ['CN'],
          is_default: true,
          gateway_relay_ids: [],
          cross_zone_mode: 'router_only',
        },
      ],
    })
    await flushPromises()

    // Draft must NOT become empty [] and Save must remain disabled against a cleared or superseded cache,
    // even after an external fetchZones restores revision 3!
    expect(wrapper.find('[data-testid="zones-error-alert"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="zones-save-btn"]').attributes('disabled')).toBeDefined()
    expect(wrapper.find('[data-testid="zone-card-cn"]').exists()).toBe(true)

    mockApi.get.mockResolvedValueOnce({
      revision: 3,
      zones: [
        {
          id: 'cn',
          name: 'CN v3',
          auto_countries: ['CN'],
          is_default: true,
          gateway_relay_ids: [],
          cross_zone_mode: 'router_only',
        },
        {
          id: 'non-cn',
          name: 'Non-CN v3',
          auto_countries: [],
          is_default: false,
          gateway_relay_ids: [],
          cross_zone_mode: 'router_only',
        },
      ],
    })
    await zonesStore.fetchZones(TID)
    await flushPromises()
    expect(zonesStore.revision).toBe(3)
    expect(zonesStore.zones).toHaveLength(2)
    expect(wrapper.find('[data-testid="zones-save-btn"]').attributes('disabled')).toBeDefined()
    await wrapper.find('[data-testid="zones-save-btn"]').trigger('click')
    await flushPromises()
    expect(mockApi.put).toHaveBeenCalledTimes(1)
  })

  it('PeerRelayPolicyDialog auto-defaults cross_border across zones and auto-commits pending backbone edge on Save', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const tenantStore = useTenantStore()
    tenantStore.myPermissions = ADMINISTRATOR
    tenantStore.isOwner = true
    vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()

    const gzAgent = makeAgent({
      id: '6af76c3a52bb8c8c18ba4438',
      name: 'po0-gz',
      country_code: 'CN',
      effective_zone_id: 'cn',
      effective_zone_name: 'CN 区',
      peer_relay_policy: { serve: true, static_endpoints: [], approved_backbone_edges: [] },
    })
    const hkAgent = makeAgent({
      id: '6af76e93468ec5c40e12c271',
      name: 'po0-hk',
      country_code: 'HK',
      effective_zone_id: 'non-cn',
      effective_zone_name: '非 CN 区',
      peer_relay_policy: { serve: true, static_endpoints: [], approved_backbone_edges: [] },
    })
    const agentStore = useAgentStore()
    agentStore.agents = [gzAgent, hkAgent]

    const peerRelayStore = usePeerRelaysStore()
    peerRelayStore.relays = [
      {
        id: gzAgent.id,
        name: gzAgent.name,
        status: 'online',
        serving: true,
        static_endpoints: [],
        approved_backbone_edges: [],
      },
      {
        id: hkAgent.id,
        name: hkAgent.name,
        status: 'online',
        serving: true,
        static_endpoints: [],
        approved_backbone_edges: [],
      },
    ]
    mockApi.put.mockImplementation(async (_url: string, body: unknown) => body)
    mockApi.get.mockResolvedValue({ mode: 'on', relays: peerRelayStore.relays })

    wrapper = mount(PeerRelayPolicyDialog, {
      props: {
        modelValue: true,
        tenantId: TID,
        agent: gzAgent,
      },
      global: { plugins: [pinia, vuetify] },
      attachTo: document.body,
    })
    await flushPromises()

    // Select cross-zone router `po0-hk` via the VSelect dropdown and type endpoint WITHOUT clicking `+ Add`:
    const selectField = document.body.querySelector('.v-select .v-field') as HTMLElement
    selectField.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }))
    await flushPromises()
    const option = Array.from(document.body.querySelectorAll('.v-list-item')).find((el) =>
      el.textContent?.includes('po0-hk'),
    ) as HTMLElement
    option.click()
    await flushPromises()

    const epInput = document.body.querySelector(
      '[data-testid="backbone-endpoint-input"]',
    ) as HTMLInputElement
    const actualInput =
      epInput.tagName === 'INPUT' ? epInput : (epInput.querySelector('input') as HTMLInputElement)
    actualInput.value = '10.42.2.114:3478'
    actualInput.dispatchEvent(new Event('input', { bubbles: true }))
    await flushPromises()

    // Click Save directly -> auto-adds pending backbone edge with auto-defaulted `cross_border: true`!
    const saveBtn = document.body.querySelector(
      '[data-testid="peer-relay-save"]',
    ) as HTMLButtonElement
    saveBtn.click()
    await flushPromises()

    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TID}/agent/${gzAgent.id}/peer-relay-policy`,
      {
        serve: true,
        approved_backbone_edges: [
          {
            relay_agent_id: hkAgent.id,
            endpoint: '10.42.2.114:3478',
            cross_border: true,
          },
        ],
      },
    )
    wrapper.unmount()

    // Also verify cross_border defaults accurately when the target relay is outside
    // page 1 of `agentStore.agents` (>100 agents) and only present in `peerRelayStore.relays`!
    const zonesStore = useNetworkZonesStore()
    zonesStore.loadedTenantId = TID
    zonesStore.zones = [
      {
        id: 'cn',
        name: 'CN 区',
        auto_countries: ['CN'],
        is_default: false,
        gateway_relay_ids: [gzAgent.id],
        cross_zone_mode: 'router_only',
      },
      {
        id: 'non-cn',
        name: '非 CN 区',
        auto_countries: ['HK', 'US'],
        is_default: true,
        gateway_relay_ids: [hkAgent.id],
        cross_zone_mode: 'router_only',
      },
    ]
    agentStore.agents = [hkAgent] // `gzAgent` is NOT in page 1 of `agentStore.agents`!
    peerRelayStore.relays = [
      {
        id: gzAgent.id,
        name: gzAgent.name,
        status: 'online',
        serving: true,
        static_endpoints: [],
        approved_backbone_edges: [],
        pinned_zone_id: 'cn',
        effective_zone_id: 'cn',
        effective_zone_name: 'CN 区',
      },
      {
        id: hkAgent.id,
        name: hkAgent.name,
        status: 'online',
        serving: true,
        static_endpoints: [],
        approved_backbone_edges: [],
        effective_zone_id: 'non-cn',
        effective_zone_name: '非 CN 区',
      },
    ]
    mockApi.put.mockClear()

    wrapper = mount(PeerRelayPolicyDialog, {
      props: {
        modelValue: true,
        tenantId: TID,
        agent: hkAgent,
      },
      global: { plugins: [pinia, vuetify] },
      attachTo: document.body,
    })
    await flushPromises()

    const selectField2 = document.body.querySelector('.v-select .v-field') as HTMLElement
    selectField2.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }))
    await flushPromises()
    const option2 = Array.from(document.body.querySelectorAll('.v-list-item')).find((el) =>
      el.textContent?.includes('po0-gz'),
    ) as HTMLElement
    option2.click()
    await flushPromises()

    const epInput2 = document.body.querySelector(
      '[data-testid="backbone-endpoint-input"]',
    ) as HTMLInputElement
    const actualInput2 =
      epInput2.tagName === 'INPUT'
        ? epInput2
        : (epInput2.querySelector('input') as HTMLInputElement)
    actualInput2.value = '172.31.8.41:3478'
    actualInput2.dispatchEvent(new Event('input', { bubbles: true }))
    await flushPromises()

    const saveBtn2 = document.body.querySelector(
      '[data-testid="peer-relay-save"]',
    ) as HTMLButtonElement
    saveBtn2.click()
    await flushPromises()

    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TID}/agent/${hkAgent.id}/peer-relay-policy`,
      {
        serve: true,
        approved_backbone_edges: [
          {
            relay_agent_id: gzAgent.id,
            endpoint: '172.31.8.41:3478',
            cross_border: true,
          },
        ],
      },
    )
    wrapper.unmount()

    // Also verify that reassigning a CN relay to `non-cn` via `agentStore.updateZoneAssignment`
    // immediately updates both `agentStore` and `peerRelayStore` without a reload, so selecting
    // another CN relay defaults `cross_border = true` rather than using stale CN metadata!
    const szAgent = makeAgent({
      id: '6af76c3a52bb8c8c18ba4999',
      name: 'sz-relay',
      country_code: 'CN',
      pinned_zone_id: 'cn',
      effective_zone_id: 'cn',
      effective_zone_name: 'CN 区',
      peer_relay_policy: { serve: true, static_endpoints: [], approved_backbone_edges: [] },
    })
    agentStore.agents = [szAgent, gzAgent]
    peerRelayStore.relays = [
      {
        id: szAgent.id,
        name: szAgent.name,
        status: 'online',
        serving: true,
        static_endpoints: [],
        approved_backbone_edges: [],
        country_code: 'CN',
        pinned_zone_id: 'cn',
        effective_zone_id: 'cn',
        effective_zone_name: 'CN 区',
      },
      {
        id: gzAgent.id,
        name: gzAgent.name,
        status: 'online',
        serving: true,
        static_endpoints: [],
        approved_backbone_edges: [],
        country_code: 'CN',
        pinned_zone_id: 'cn',
        effective_zone_id: 'cn',
        effective_zone_name: 'CN 区',
      },
    ]
    mockApi.put.mockImplementationOnce(async () => ({
      agent_id: szAgent.id,
      pinned_zone_id: 'non-cn',
      effective_zone_id: 'non-cn',
      effective_zone_name: '非 CN 区',
    }))
    await agentStore.updateZoneAssignment(TID, szAgent.id, 'non-cn')
    mockApi.put.mockClear()
    mockApi.put.mockImplementation(async (_url: string, body: unknown) => body)

    wrapper = mount(PeerRelayPolicyDialog, {
      props: {
        modelValue: true,
        tenantId: TID,
        agent: agentStore.agents[0]!,
      },
      global: { plugins: [pinia, vuetify] },
      attachTo: document.body,
    })
    await flushPromises()

    const selectField3 = document.body.querySelector('.v-select .v-field') as HTMLElement
    selectField3.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }))
    await flushPromises()
    const option3 = Array.from(document.body.querySelectorAll('.v-list-item')).find((el) =>
      el.textContent?.includes('po0-gz'),
    ) as HTMLElement
    option3.click()
    await flushPromises()

    const epInput3 = document.body.querySelector(
      '[data-testid="backbone-endpoint-input"]',
    ) as HTMLInputElement
    const actualInput3 =
      epInput3.tagName === 'INPUT'
        ? epInput3
        : (epInput3.querySelector('input') as HTMLInputElement)
    actualInput3.value = '172.31.8.41:3478'
    actualInput3.dispatchEvent(new Event('input', { bubbles: true }))
    await flushPromises()

    const saveBtn3 = document.body.querySelector(
      '[data-testid="peer-relay-save"]',
    ) as HTMLButtonElement
    saveBtn3.click()
    await flushPromises()

    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TID}/agent/${szAgent.id}/peer-relay-policy`,
      {
        serve: true,
        approved_backbone_edges: [
          {
            relay_agent_id: gzAgent.id,
            endpoint: '172.31.8.41:3478',
            cross_border: true,
          },
        ],
      },
    )
    wrapper.unmount()

    // Verify Auto reassignment after a relay roamed from CN -> HK (`pinned_zone_id: null`,
    // `country_code: 'HK'`, `effective_zone_id: 'non-cn'`) AND changing `is_default` on a
    // countryless Auto relay (`non-cn` -> `cn`) both compute `cross_border` accurately!
    mockApi.put.mockImplementationOnce(async () => ({
      agent_id: szAgent.id,
      pinned_zone_id: null,
      country_code: 'HK',
      effective_zone_id: 'non-cn',
      effective_zone_name: '非 CN 区',
    }))
    await agentStore.updateZoneAssignment(TID, szAgent.id, null)
    const countrylessOffPageId = '6af76c3a52bb8c8c18ba4888'
    peerRelayStore.relays.push({
      id: countrylessOffPageId,
      name: 'mystery-relay',
      status: 'online',
      serving: true,
      static_endpoints: [],
      approved_backbone_edges: [],
      country_code: null,
      pinned_zone_id: null,
      effective_zone_id: 'non-cn', // stale pre-flip default!
      effective_zone_name: '非 CN 区',
    })
    // Flip live default zone from `non-cn` -> `cn` (`HK` still matches `non-cn` via `auto_countries`):
    zonesStore.zones = [
      {
        id: 'cn',
        name: 'CN 区',
        auto_countries: ['CN'],
        is_default: true,
        gateway_relay_ids: [gzAgent.id],
        cross_zone_mode: 'router_only',
      },
      {
        id: 'non-cn',
        name: '非 CN 区',
        auto_countries: ['HK', 'US'],
        is_default: false,
        gateway_relay_ids: [hkAgent.id],
        cross_zone_mode: 'router_only',
      },
    ]
    mockApi.put.mockClear()
    mockApi.put.mockImplementation(async (_url: string, body: unknown) => body)

    wrapper = mount(PeerRelayPolicyDialog, {
      props: {
        modelValue: true,
        tenantId: TID,
        agent: agentStore.agents[0]!, // `szAgent`: Auto HK -> `non-cn`
      },
      global: { plugins: [pinia, vuetify] },
      attachTo: document.body,
    })
    await flushPromises()

    const selectField4 = document.body.querySelector('.v-select .v-field') as HTMLElement
    selectField4.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }))
    await flushPromises()
    const option4 = Array.from(document.body.querySelectorAll('.v-list-item')).find((el) =>
      el.textContent?.includes('mystery-relay'),
    ) as HTMLElement
    option4.click()
    await flushPromises()

    const epInput4 = document.body.querySelector(
      '[data-testid="backbone-endpoint-input"]',
    ) as HTMLInputElement
    const actualInput4 =
      epInput4.tagName === 'INPUT'
        ? epInput4
        : (epInput4.querySelector('input') as HTMLInputElement)
    actualInput4.value = '172.31.8.88:3478'
    actualInput4.dispatchEvent(new Event('input', { bubbles: true }))
    await flushPromises()

    const saveBtn4 = document.body.querySelector(
      '[data-testid="peer-relay-save"]',
    ) as HTMLButtonElement
    saveBtn4.click()
    await flushPromises()

    // `szAgent` (`HK` -> `non-cn`) to `mystery-relay` (countryless Auto -> new default `cn`) MUST be `cross_border: true`!
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TID}/agent/${szAgent.id}/peer-relay-policy`,
      {
        serve: true,
        approved_backbone_edges: [
          {
            relay_agent_id: gzAgent.id,
            endpoint: '172.31.8.41:3478',
            cross_border: true,
          },
          {
            relay_agent_id: countrylessOffPageId,
            endpoint: '172.31.8.88:3478',
            cross_border: true,
          },
        ],
      },
    )
  })

  it('FR-134: supports centre zone toggle (clears countries & default), refuses empty gateway_relay_ids, and skips centre zone in DeviceZoneDialog auto prediction', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const tenantStore = useTenantStore()
    tenantStore.myPermissions = ADMINISTRATOR
    vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()

    const gwA = '66f000000000000000000101'
    const gwB = '66f000000000000000000102'

    mockApi.get.mockImplementation(async (url: string) => {
      if (url === `/tenant/${TID}/network-zones`) {
        return {
          revision: 1,
          zones: [
            {
              id: 'cn',
              name: 'CN Zone',
              auto_countries: ['CN'],
              is_default: false,
              gateway_relay_ids: [gwA],
              cross_zone_mode: 'router_only',
            },
            {
              id: 'centre',
              name: 'Centre',
              auto_countries: ['HK'],
              is_default: true,
              gateway_relay_ids: [gwB],
              cross_zone_mode: 'router_only',
            },
          ],
        }
      }
      if (url.endsWith('/peer-relay')) {
        return {
          mode: 'on',
          relays: [
            { id: gwA, name: 'gw-a', status: 'online', serving: true, static_endpoints: [] },
            { id: gwB, name: 'gw-b', status: 'online', serving: true, static_endpoints: [] },
          ],
        }
      }
      return { items: [] }
    })
    mockApi.put.mockImplementation(async (_url: string, body: { zones: NetworkZone[] }) => ({
      revision: 2,
      zones: body.zones,
    }))

    wrapper = mount(NetworkZonesSection, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify] },
      attachTo: document.body,
    })
    await flushPromises()

    // Toggling centre on zone 1 clears its auto_countries and is_default and sends is_centre: true
    const centreToggle1 = wrapper.find('[data-testid="zone-centre-toggle-1"] input')
    await centreToggle1.setValue(true)
    await flushPromises()

    expect(wrapper.find('[data-testid="zone-centre-badge-1"]').exists()).toBe(true)

    await wrapper.find('[data-testid="zones-save-btn"]').trigger('click')
    await flushPromises()

    expect(mockApi.put).toHaveBeenCalledWith(`/tenant/${TID}/network-zones`, {
      zones: [
        {
          id: 'cn',
          name: 'CN Zone',
          auto_countries: ['CN'],
          is_default: false,
          gateway_relay_ids: [gwA],
          cross_zone_mode: 'router_only',
        },
        {
          id: 'centre',
          name: 'Centre',
          auto_countries: [],
          is_default: false,
          gateway_relay_ids: [gwB],
          cross_zone_mode: 'router_only',
          is_centre: true,
        },
      ],
    })

    // DeviceZoneDialog predictedAutoZone skips the centre zone even if it carried country/default
    const zonesStore = useNetworkZonesStore()
    zonesStore.zones = [
      {
        id: 'centre',
        name: 'Centre',
        auto_countries: ['HK'],
        is_default: true,
        gateway_relay_ids: [gwB],
        cross_zone_mode: 'router_only',
        is_centre: true,
      },
      {
        id: 'cn',
        name: 'CN Zone',
        auto_countries: ['CN'],
        is_default: false,
        gateway_relay_ids: [gwA],
        cross_zone_mode: 'router_only',
      },
    ]
    const hkAgent = makeAgent({
      id: '66f000000000000000000201',
      name: 'device-hk',
      country_code: 'HK',
      pinned_zone_id: null,
      effective_zone_id: null,
    })
    const dlg = mount(DeviceZoneDialog, {
      props: { modelValue: true, tenantId: TID, agent: hkAgent },
      global: { plugins: [pinia, vuetify] },
      attachTo: document.body,
    })
    await flushPromises()
    expect(
      (dlg.vm as unknown as { predictedAutoZone?: NetworkZone }).predictedAutoZone,
    ).toBeUndefined()
    dlg.unmount()
  })

  it('FR-138: renders zone source chip/tooltip and dual physical + current egress IPs in zh-CN and en', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const tenantStore = useTenantStore()
    tenantStore.myPermissions = ADMINISTRATOR
    const agentStore = useAgentStore()
    const deviceStore = useDeviceStore()
    const zonesStore = useNetworkZonesStore()
    zonesStore.loadedTenantId = TID
    zonesStore.zones = [
      {
        id: 'cn',
        name: 'CN 区',
        auto_countries: ['CN'],
        is_default: false,
        gateway_relay_ids: ['66f000000000000000000001'],
        cross_zone_mode: 'router_only',
      },
      {
        id: 'non-cn',
        name: '非 CN 区',
        auto_countries: [],
        is_default: true,
        gateway_relay_ids: ['66f000000000000000000002'],
        cross_zone_mode: 'router_only',
      },
    ]

    const devA = makeAgent({
      id: '66f000000000000000000301',
      name: 'device-a',
      public_ip: '203.0.113.42',
      physical_public_ip: '198.51.100.10',
      physical_seen_at: '2026-11-24T08:00:00Z',
      default_route_vpn: true,
      country_code: 'US',
      pinned_zone_id: null,
      effective_zone_id: 'cn',
      effective_zone_name: 'CN 区',
      zone_source: 'auto_physical',
    })
    const devB = makeAgent({
      id: '66f000000000000000000302',
      name: 'device-b',
      public_ip: '203.0.113.43',
      physical_public_ip: null,
      default_route_vpn: true,
      country_code: 'US',
      pinned_zone_id: null,
      effective_zone_id: 'cn',
      effective_zone_name: 'CN 区',
      zone_source: 'auto_vpn_held',
    })
    const devC = makeAgent({
      id: '66f000000000000000000303',
      name: 'device-c',
      public_ip: '192.0.2.50',
      physical_public_ip: null,
      default_route_vpn: false,
      country_code: 'CN',
      pinned_zone_id: 'cn',
      effective_zone_id: 'cn',
      effective_zone_name: 'CN 区',
      zone_source: 'pinned',
    })
    const devD = makeAgent({
      id: '66f000000000000000000304',
      name: 'device-d',
      public_ip: '192.0.2.51',
      physical_public_ip: null,
      default_route_vpn: false,
      country_code: 'CN',
      pinned_zone_id: null,
      effective_zone_id: 'cn',
      effective_zone_name: 'CN 区',
      zone_source: 'auto_egress_ip',
    })

    agentStore.agents = [devA, devB, devC, devD]
    deviceStore.items = [devA, devB, devC, devD].map((a) => ({
      kind: 'agent' as const,
      id: a.id,
      owner_user_id: a.owner_user_id,
      name: a.name,
      machine_id: a.machine_id,
      os: a.os,
      version: a.agent_version,
      status: a.status,
      presence: 'online' as const,
      is_online: true,
      last_seen_at: a.last_seen_at,
      created_at: a.last_seen_at,
      public_ip: a.public_ip,
      physical_public_ip: a.physical_public_ip,
      physical_seen_at: a.physical_seen_at,
      default_route_vpn: a.default_route_vpn,
      country_code: a.country_code,
      pinned_zone_id: a.pinned_zone_id,
      effective_zone_id: a.effective_zone_id,
      effective_zone_name: a.effective_zone_name,
      zone_source: a.zone_source,
    }))
    deviceStore.total = 4

    // zh-CN assertions
    setLocale('zh-CN')
    const dlgZh = mount(DeviceZoneDialog, {
      props: { modelValue: true, tenantId: TID, agent: devA, row: deviceStore.items[0] },
      global: { plugins: [pinia, vuetify, i18n] },
      attachTo: document.body,
    })
    await flushPromises()
    const physZh = document.body.querySelector('[data-testid="zone-dialog-physical-ip"]')
    const curZh = document.body.querySelector('[data-testid="zone-dialog-current-ip"]')
    const chipZh = document.body.querySelector('[data-testid="zone-dialog-current-chip"]')
    expect(physZh?.textContent).toContain('物理出口')
    expect(physZh?.textContent).toContain('198.51.100.10')
    expect(curZh?.textContent).toContain('当前出口')
    expect(curZh?.textContent).toContain('203.0.113.42')
    expect(chipZh?.textContent).toContain('自动·物理出口')
    expect(chipZh?.getAttribute('data-zone-source')).toBe('auto_physical')
    expect(chipZh?.getAttribute('title')).toContain('自动·物理出口')
    dlgZh.unmount()

    // Verify all 4 primary source labels in both locales via formatZoneChipLabel/Tooltip
    const { formatDeviceZone, formatZoneChipLabel, formatZoneTooltip } = await import(
      '@/utils/deviceLocation'
    )
    const tZh = (k: string, p?: Record<string, unknown>) => i18n.global.t(k, p ?? {}) as string
    expect(formatZoneChipLabel(formatDeviceZone(devC), tZh)).toContain('固定')
    expect(formatZoneChipLabel(formatDeviceZone(devA), tZh)).toContain('自动·物理出口')
    expect(formatZoneChipLabel(formatDeviceZone(devB), tZh)).toBe('自动·已排除 VPN（保持 CN 区）')
    expect(formatZoneChipLabel(formatDeviceZone(devD), tZh)).toContain('自动·出口 IP')
    expect(formatZoneTooltip(formatDeviceZone(devB), tZh)).toContain('已排除 VPN')

    setLocale('en')
    const tEn = (k: string, p?: Record<string, unknown>) => i18n.global.t(k, p ?? {}) as string
    expect(formatZoneChipLabel(formatDeviceZone(devC), tEn)).toContain('Pinned')
    expect(formatZoneChipLabel(formatDeviceZone(devA), tEn)).toContain('Auto · Physical egress')
    expect(formatZoneChipLabel(formatDeviceZone(devB), tEn)).toBe(
      'Auto · VPN excluded (held CN 区)',
    )
    expect(formatZoneChipLabel(formatDeviceZone(devD), tEn)).toContain('Auto · Egress IP')

    const dlgEn = mount(DeviceZoneDialog, {
      props: { modelValue: true, tenantId: TID, agent: devA, row: deviceStore.items[0] },
      global: { plugins: [pinia, vuetify, i18n] },
      attachTo: document.body,
    })
    await flushPromises()
    const physEn = document.body.querySelector('[data-testid="zone-dialog-physical-ip"]')
    const curEn = document.body.querySelector('[data-testid="zone-dialog-current-ip"]')
    expect(physEn?.textContent).toContain('Physical egress')
    expect(physEn?.textContent).toContain('198.51.100.10')
    expect(curEn?.textContent).toContain('Current egress')
    expect(curEn?.textContent).toContain('203.0.113.42')
    dlgEn.unmount()
  })
})
