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
  BYTES_PER_GB,
  classifyVerifiedIpFreshness,
  formatMultiplierPpm,
  validateCustomSubscriptionUrl,
  type VpnAdminMatrixPayload,
  type VpnGatewayStatusResponse,
  type VpnPermissionGroup,
  type VpnSubscriptionRecord,
  type VpnTopologyPayload,
  type VpnUserMatrixResponse,
} from '@/api/vpn'
import { useVpnStore } from '@/stores/vpn'
import { useAuthStore } from '@/stores/auth'
import VpnSubscriptionsCard from '@/views/vpn/VpnSubscriptionsCard.vue'
import VpnAdminMatrixTab from '@/views/vpn/VpnAdminMatrixTab.vue'
import VpnAdminGrantsTab from '@/views/vpn/VpnAdminGrantsTab.vue'
import VpnGatewayTab from '@/views/vpn/VpnGatewayTab.vue'
import VpnView from '@/views/vpn/VpnView.vue'

const mockApi = vi.mocked(api)
const TENANT_ID = '65f000000000000000000001'
const FIXED_NOW_MS = 1_798_000_000_000

function mkMatrixPayload(): VpnAdminMatrixPayload {
  return {
    revision: 3,
    fabric_status: {
      business_id: 'meshharbor-vpn',
      configured: true,
      applied_revision: 3,
      edges_count: 21,
      converged_paths: 21,
      last_error: null,
      updated_at_ms: FIXED_NOW_MS,
    },
    lines: [
      {
        id: 'line-hk-bgp',
        name: 'HK-BGP-01',
        node_id: 'node-entry-hk',
        public_host: 'hk-in.example.net',
        region: 'HK',
        default_multiplier_ppm: 1_000_000,
        enabled: true,
        online: true,
      },
      {
        id: 'line-jp-iepl',
        name: 'JP-IEPL-02',
        node_id: 'node-entry-jp',
        public_host: 'jp-in.example.net',
        region: 'JP',
        default_multiplier_ppm: 2_000_000,
        enabled: true,
        online: true,
      },
    ],
    exits: [
      {
        id: 'exit-tyo',
        name: 'Tokyo-01',
        node_id: 'node-exit-tyo',
        region: 'JP',
        city: 'Tokyo',
        verified_outbound_ip: '203.0.113.10',
        verified_ip_at_ms: FIXED_NOW_MS - 60_000, // 1 min ago -> fresh
        online: true,
        enabled: true,
      },
      {
        id: 'exit-sjc',
        name: 'SanJose-01',
        node_id: 'node-exit-sjc',
        region: 'US',
        city: 'San Jose',
        verified_outbound_ip: '198.51.100.42',
        verified_ip_at_ms: FIXED_NOW_MS - 60 * 60 * 1000, // 1 hr ago -> stale
        online: true,
        enabled: true,
      },
    ],
    cells: [
      {
        id: 'cell-hk-tyo',
        line_id: 'line-hk-bgp',
        exit_id: 'exit-tyo',
        traffic_class: 'interactive',
        multiplier_ppm: 1_000_000,
        protocols: ['ss2022', 'vless-reality'],
        public_port: 44301,
        enabled: true,
      },
      {
        id: 'cell-jp-sjc',
        line_id: 'line-jp-iepl',
        exit_id: 'exit-sjc',
        traffic_class: 'bulk',
        multiplier_ppm: 500_000,
        protocols: ['ss2022'],
        public_port: 44302,
        enabled: false,
      },
    ],
  }
}

function mkSubscriptionRecord(over: Partial<VpnSubscriptionRecord> = {}): VpnSubscriptionRecord {
  const urls = {
    auto: 'https://sub.example.net/api/vpn/sub/tok-alice',
    clash: 'https://sub.example.net/api/vpn/sub/tok-alice?format=clash',
    shadowrocket: 'https://sub.example.net/api/vpn/sub/tok-alice?format=shadowrocket',
    v2ray: 'https://sub.example.net/api/vpn/sub/tok-alice?format=v2ray',
    singbox: 'https://sub.example.net/api/vpn/sub/tok-alice?format=singbox',
    native: 'https://sub.example.net/api/vpn/sub/tok-alice?format=native',
  }
  return {
    user_id: 'u-alice',
    username: 'alice',
    display_name: 'Alice Chen',
    email: 'alice@example.com',
    group_ids: ['grp-pro'],
    suspended: false,
    expires_at_ms: FIXED_NOW_MS + 30 * 24 * 60 * 60 * 1000,
    traffic_quota_bytes: 200 * BYTES_PER_GB,
    traffic_used_bytes: 50 * BYTES_PER_GB,
    traffic_reset_day: 15,
    speed_limit_mbps: 500,
    device_limit: 5,
    active_devices: 2,
    sub_token_rev: 4,
    urls,
    sub_urls: urls,
    ...over,
  }
}

function mkUserMatrix(over: Partial<VpnUserMatrixResponse> = {}): VpnUserMatrixResponse {
  const base = mkMatrixPayload()
  const urls = {
    auto: 'https://sub.example.net/api/vpn/sub/tok-alice',
    clash: 'https://sub.example.net/api/vpn/sub/tok-alice?format=clash',
    shadowrocket: 'https://sub.example.net/api/vpn/sub/tok-alice?format=shadowrocket',
    v2ray: 'https://sub.example.net/api/vpn/sub/tok-alice?format=v2ray',
    singbox: 'https://sub.example.net/api/vpn/sub/tok-alice?format=singbox',
    native: 'https://sub.example.net/api/vpn/sub/tok-alice?format=native',
  }
  return {
    tenant_id: TENANT_ID,
    user_id: 'u-alice',
    lines: base.lines,
    exits: base.exits,
    cells: base.cells.filter((c) => c.enabled),
    subscription: {
      id: 'sub-alice',
      label: 'Alice Chen',
      revision: 4,
      group_ids: ['grp-pro'],
      extra_cell_ids: [],
      has_legacy_xboard_token: false,
      urls,
    },
    limits: {
      status: 'active',
      allowed: true,
      denial_reason: null,
      suspended: false,
      expires_at_ms: FIXED_NOW_MS + 30 * 24 * 60 * 60 * 1000,
      traffic_quota_bytes: 200 * BYTES_PER_GB,
      traffic_used_bytes: 50 * BYTES_PER_GB,
      traffic_remaining_bytes: 150 * BYTES_PER_GB,
      traffic_reset_day: 15,
      next_reset_at_ms: FIXED_NOW_MS + 15 * 24 * 60 * 60 * 1000,
      speed_limit_mbps: 500,
      device_limit: 5,
      active_devices: 2,
      max_concurrent_flows: 256,
    },
    profiles: {
      active_subscription_id: 'auto',
      auto_subscription_url: urls.auto,
      custom_subscriptions: [
        {
          id: 'sub-ext-1',
          name: 'External Backup',
          url: 'https://airport.example.org/clash?token=abc',
          updated_at_ms: FIXED_NOW_MS - 300_000,
          enabled: true,
        },
      ],
      revision: 2,
    },
    revision: 3,
    synced_at_ms: FIXED_NOW_MS,
    ...over,
  }
}

function mkTopology(over: Partial<VpnTopologyPayload> = {}): VpnTopologyPayload {
  return {
    tenant_id: TENANT_ID,
    user_id: 'u-alice',
    is_admin: true,
    allow_direct_exit: false,
    exits: [
      {
        node_id: 'node-exit-tyo',
        agent_id: 'a-tyo',
        name: 'Tokyo-01',
        overlay_ip: '100.64.0.10',
        role: 'exit',
        region: 'JP',
        region_label: '🇯🇵 日本',
        online: true,
        endpoints: [],
      },
    ],
    entries: [
      {
        node_id: 'node-entry-hk',
        agent_id: 'a-hk',
        name: 'HK-BGP-01',
        overlay_ip: '100.64.0.20',
        role: 'entry',
        online: true,
        endpoints: [{ protocol: 'ss2022', port: 44301 }],
      },
    ],
    regions: [
      {
        region: 'JP',
        label: '🇯🇵 日本',
        exit_node_ids: ['node-exit-tyo'],
        online_count: 1,
      },
    ],
    transit_policies: [],
    user_vpn_token: 'tok-alice',
    credential_rev: 4,
    expires_at_ms: FIXED_NOW_MS + 30 * 24 * 60 * 60 * 1000,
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
        agent_id: 'gw-router-1',
        name: 'Office-Router',
        online: true,
        enabled: true,
        gateway_mode: 'router_mix',
        desired_rev: 9,
        applied_rev: 8,
        apply_state: 'failed',
        firewall_backend: 'nftables',
        gateway_modes: ['off', 'router_mix', 'proxy'],
      },
    ],
    ...over,
  }
}

function mkGatewayStatus(over: Partial<VpnGatewayStatusResponse> = {}): VpnGatewayStatusResponse {
  return {
    tenant_id: TENANT_ID,
    agent_id: 'gw-router-1',
    agent_name: 'Office-Router',
    online: true,
    desired_rev: 9,
    applied_rev: 8,
    lkg_rev: 8,
    can_rollback_lkg: true,
    apply_state: 'failed',
    apply_error: 'nftables reload validation failed',
    enabled: true,
    gateway_mode: 'router_mix',
    route_mode: 'rule',
    template_preset: 'xboard',
    group_selections: {},
    custom_rules: [],
    lan_fail_policy: 'availability_first',
    cn_bypass: true,
    ipv6_redir: false,
    adblock_enabled: false,
    dns_port: 5353,
    allow_lan_proxy: true,
    entitlement_user_id: 'u-alice',
    active_paths: [],
    ...over,
  }
}

describe('VPN Matrix & Subscriptions pure contracts & static hygiene', () => {
  it('enforces zero raw <input type="checkbox"> in new matrix, subscription, and gateway Vue components', () => {
    const vueFiles = [
      '../views/vpn/VpnSubscriptionsCard.vue',
      '../views/vpn/VpnAdminMatrixTab.vue',
      '../views/vpn/VpnGatewayTab.vue',
    ]
    for (const rel of vueFiles) {
      const src = readFileSync(resolve(__dirname, rel), 'utf8')
      expect(src).not.toMatch(/type\s*=\s*["']checkbox["']/i)
      expect(src).not.toMatch(/https?:\/\/fonts\.|cdn\.jsdelivr|unpkg\.com/i)
    }
    const matrixSrc = readFileSync(resolve(__dirname, '../views/vpn/VpnAdminMatrixTab.vue'), 'utf8')
    expect(matrixSrc).toContain('role="switch"')
    expect(matrixSrc).not.toMatch(/intermediate[-_\s]?hop|transit_chains|hop_node_ids/i)
  })

  it('formats ppm multipliers, validates custom subscription URLs, and classifies verified IP freshness deterministically', () => {
    expect(formatMultiplierPpm(500_000)).toBe('0.5x')
    expect(formatMultiplierPpm(1_000_000)).toBe('1x')
    expect(formatMultiplierPpm(2_000_000)).toBe('2x')
    expect(formatMultiplierPpm(1_500_000)).toBe('1.5x')
    expect(formatMultiplierPpm(null)).toBe('1x')

    expect(validateCustomSubscriptionUrl('https://sub.example.com/clash?token=xyz')).toBe(
      'https://sub.example.com/clash?token=xyz',
    )
    expect(validateCustomSubscriptionUrl('http://127.0.0.1:8080/sub')).toBe('http://127.0.0.1:8080/sub')
    expect(validateCustomSubscriptionUrl('ftp://example.com/sub')).toBeNull()
    expect(validateCustomSubscriptionUrl('https://example.com/bad space')).toBeNull()
    expect(validateCustomSubscriptionUrl('')).toBeNull()

    expect(classifyVerifiedIpFreshness('203.0.113.10', FIXED_NOW_MS - 60_000, FIXED_NOW_MS)).toBe('fresh')
    expect(classifyVerifiedIpFreshness('203.0.113.10', FIXED_NOW_MS - 30 * 60_000, FIXED_NOW_MS)).toBe('stale')
    expect(classifyVerifiedIpFreshness('', FIXED_NOW_MS, FIXED_NOW_MS)).toBe('unverified')
    expect(classifyVerifiedIpFreshness(null, null, FIXED_NOW_MS)).toBe('unverified')
  })
})

describe('useVpnStore matrix, permission groups, subscriptions & LKG rollback actions', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('fetches user matrix, handles 404 gracefully on older servers, and persists Clash Verge custom subscriptions', async () => {
    const store = useVpnStore()

    // Older server 404 resilience with silentUnsupported
    mockApi.get.mockRejectedValueOnce({ status: 404, message: 'Not Found' })
    const missing = await store.fetchUserMatrix(TENANT_ID, { silentUnsupported: true })
    expect(missing).toBeNull()
    expect(store.matrixApiSupported).toBe(false)
    expect(store.error).toBeNull()

    // Authoritative matrix response using response.profiles, response.limits, response.subscription.urls
    mockApi.get.mockResolvedValueOnce(mkUserMatrix())
    const loaded = await store.fetchUserMatrix(TENANT_ID)
    expect(mockApi.get).toHaveBeenLastCalledWith(`/tenant/${TENANT_ID}/vpn/matrix`)
    expect(loaded?.cells).toHaveLength(1)
    expect(store.matrixApiSupported).toBe(true)
    expect(store.userAssignedCells).toHaveLength(1)
    expect(store.userSubscription?.urls?.clash).toContain('format=clash')
    expect(store.userSubscription?.sub_urls.clash).toContain('format=clash')
    expect(store.userLimits?.traffic_quota_bytes).toBe(200 * BYTES_PER_GB)
    expect(store.activeSubscriptionProfileId).toBe('auto')
    expect(store.subscriptionProfilesRevision).toBe(2)
    expect(store.customSubscriptions).toHaveLength(1)

    // Switch active profile to external subscription using exact backend DTO fields
    mockApi.put.mockResolvedValueOnce({
      active_subscription_id: 'sub-ext-1',
      custom_subscriptions: store.customSubscriptions,
      revision: 3,
    })
    await store.saveCustomSubscriptions(TENANT_ID, {
      active_subscription_id: 'sub-ext-1',
      custom_subscriptions: store.customSubscriptions,
      expected_revision: 2,
    })
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_ID}/vpn/profiles/subscriptions`,
      expect.objectContaining({
        active_subscription_id: 'sub-ext-1',
        custom_subscriptions: expect.any(Array),
        expected_revision: 2,
      }),
    )
    expect(store.activeSubscriptionProfileId).toBe('sub-ext-1')
    expect(store.subscriptionProfilesRevision).toBe(3)
    expect(store.userMatrix?.profiles?.active_subscription_id).toBe('sub-ext-1')
  })

  it('performs full admin matrix, permission group, subscription, token rotation, usage summary, and LKG rollback flows', async () => {
    const store = useVpnStore()
    const matrix = mkMatrixPayload()
    const grp: VpnPermissionGroup = {
      id: 'grp-pro',
      name: 'Pro Tier',
      ordered_cell_ids: ['cell-hk-tyo'],
      default_traffic_quota_bytes: 200 * BYTES_PER_GB,
      default_speed_limit_mbps: 500,
      default_device_limit: 5,
    }
    const sub = mkSubscriptionRecord()

    mockApi.get
      .mockResolvedValueOnce(matrix)
      .mockResolvedValueOnce({ groups: [grp] })
      .mockResolvedValueOnce({ subscriptions: [sub] })
      .mockResolvedValueOnce({
        rows: [
          {
            user_id: 'u-alice',
            display_name: 'Alice Chen',
            line_id: 'line-hk-bgp',
            line_name: 'HK-BGP-01',
            raw_bytes: 10 * BYTES_PER_GB,
            billed_bytes: 10 * BYTES_PER_GB,
            multiplier_ppm: 1_000_000,
          },
        ],
      })

    await store.fetchAdminMatrix(TENANT_ID)
    await store.fetchAdminGroups(TENANT_ID)
    await store.fetchAdminSubscriptions(TENANT_ID)
    await store.fetchAdminUsageSummary(TENANT_ID)

    expect(store.adminMatrix.lines).toHaveLength(2)
    expect(store.adminGroups).toHaveLength(1)
    expect(store.adminSubscriptions).toHaveLength(1)
    expect(store.adminUsageSummary).toHaveLength(1)

    // Save matrix
    mockApi.put.mockResolvedValueOnce({ ...matrix, revision: 4 })
    const savedMatrix = await store.saveAdminMatrix(TENANT_ID, matrix)
    expect(savedMatrix.revision).toBe(4)

    // Save & delete group
    const grp2: VpnPermissionGroup = {
      id: 'grp-vip',
      name: 'VIP Tier',
      ordered_cell_ids: ['cell-hk-tyo'],
    }
    mockApi.put.mockResolvedValueOnce(grp2)
    await store.saveAdminGroup(TENANT_ID, grp2)
    expect(store.adminGroups.some((g) => g.id === 'grp-vip')).toBe(true)

    mockApi.delete.mockResolvedValueOnce({ ok: true })
    await store.deleteAdminGroup(TENANT_ID, 'grp-vip')
    expect(store.adminGroups.some((g) => g.id === 'grp-vip')).toBe(false)

    // Save subscription & rotate token
    mockApi.put.mockResolvedValueOnce({ ...sub, suspended: true })
    await store.saveAdminSubscription(TENANT_ID, 'u-alice', {
      group_ids: ['grp-pro'],
      suspended: true,
    })
    expect(store.adminSubscriptions[0].suspended).toBe(true)

    mockApi.post.mockResolvedValueOnce({
      ...sub,
      sub_token_rev: 5,
      urls: { ...sub.urls, clash: 'https://sub.example.net/api/vpn/sub/tok-alice-new?format=clash' },
      sub_urls: { ...sub.sub_urls, clash: 'https://sub.example.net/api/vpn/sub/tok-alice-new?format=clash' },
    })
    const rotated = await store.rotateSubscriptionToken(TENANT_ID, 'u-alice')
    expect(rotated.sub_token_rev).toBe(5)
    expect(store.adminSubscriptions[0].sub_urls.clash).toContain('tok-alice-new')

    // Gateway LKG rollback
    mockApi.post.mockResolvedValueOnce(
      mkGatewayStatus({ desired_rev: 10, applied_rev: 10, lkg_rev: 8, apply_state: 'applied', can_rollback_lkg: false }),
    )
    const rolled = await store.rollbackGatewayLkg(TENANT_ID, 'gw-router-1')
    expect(mockApi.post).toHaveBeenLastCalledWith(`/tenant/${TENANT_ID}/vpn/gateway/gw-router-1/rollback-lkg`, {})
    expect(rolled.apply_state).toBe('applied')
  })
})

describe('Mounted UI components: VpnSubscriptionsCard, VpnAdminMatrixTab, VpnGatewayTab & VpnView', () => {
  const vuetify = createVuetify({ components, directives })
  let wrappers: VueWrapper[] = []
  let writeTextMock: ReturnType<typeof vi.fn>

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
    writeTextMock = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextMock },
      configurable: true,
    })
  })

  afterEach(() => {
    for (const w of wrappers) w.unmount()
    wrappers = []
    vi.unstubAllGlobals()
  })

  function vuetifyPlugin() {
    return vuetify
  }

  it('renders VpnSubscriptionsCard with multi-format copy URLs, real Sync Now, and authoritative Clash Verge custom profile switching', async () => {
    const store = useVpnStore()
    const userMatrix = mkUserMatrix()
    store.userMatrix = userMatrix
    store.userMatrixLoaded = true
    store.activeSubscriptionProfileId = userMatrix.profiles?.active_subscription_id ?? 'auto'
    store.customSubscriptions = [...(userMatrix.profiles?.custom_subscriptions ?? [])]
    store.subscriptionProfilesRevision = userMatrix.profiles?.revision ?? 0

    const w = mount(VpnSubscriptionsCard, {
      props: { tenantId: TENANT_ID },
      global: { plugins: [vuetifyPlugin()] },
    })
    wrappers.push(w)
    await flushPromises()

    // Zero raw checkbox inputs in rendered DOM
    expect(w.findAll('input[type="checkbox"]')).toHaveLength(0)
    expect(w.find('[data-testid="vpn-sub-status-badge"]').text()).toContain('Active')
    expect(w.find('[data-testid="vpn-sub-cell-count"]').text()).toContain('1')
    expect(w.find('[data-testid="vpn-sub-quota-text"]').text()).toContain('50.0 GB / 200.0 GB')
    expect(w.find('[data-testid="vpn-sub-reconcile-status"]').text()).toContain('rev 2')

    // Copy Clash & sing-box subscription URLs from subscription.urls
    await w.find('[data-testid="vpn-sub-copy-clash"]').trigger('click')
    expect(writeTextMock).toHaveBeenCalledWith('https://sub.example.net/api/vpn/sub/tok-alice?format=clash')

    await w.find('[data-testid="vpn-sub-copy-singbox"]').trigger('click')
    expect(writeTextMock).toHaveBeenCalledWith('https://sub.example.net/api/vpn/sub/tok-alice?format=singbox')

    // Switch active profile to custom external subscription using authoritative backend DTO keys
    mockApi.put.mockResolvedValueOnce({
      active_subscription_id: 'sub-ext-1',
      custom_subscriptions: store.customSubscriptions,
      revision: 3,
    })
    await w.find('[data-testid="vpn-sub-activate-sub-ext-1"]').trigger('click')
    await flushPromises()
    expect(mockApi.put).toHaveBeenLastCalledWith(
      `/tenant/${TENANT_ID}/vpn/profiles/subscriptions`,
      expect.objectContaining({
        active_subscription_id: 'sub-ext-1',
        custom_subscriptions: expect.any(Array),
        expected_revision: 2,
      }),
    )
    expect(store.activeSubscriptionProfileId).toBe('sub-ext-1')
    expect(store.subscriptionProfilesRevision).toBe(3)

    // Refresh external profile runs real server sync (GET /vpn/matrix + topology) — NO fake PUT timestamp mutation!
    const putCountBeforeRefresh = mockApi.put.mock.calls.length
    mockApi.get.mockImplementation(async (path: string) => {
      if (path.endsWith('/vpn/matrix')) {
        return mkUserMatrix({
          profiles: {
            active_subscription_id: 'sub-ext-1',
            custom_subscriptions: store.customSubscriptions,
            revision: 3,
          },
        })
      }
      if (path.endsWith('/vpn/topology')) return mkTopology()
      return {}
    })
    await w.find('[data-testid="vpn-sub-refresh-sub-ext-1"]').trigger('click')
    await flushPromises()
    expect(mockApi.put.mock.calls.length).toBe(putCountBeforeRefresh)
    expect(mockApi.get).toHaveBeenCalledWith(`/tenant/${TENANT_ID}/vpn/matrix`)

    // Import new custom external subscription (first reject invalid URL, then accept valid HTTPS)
    await w.find('[data-testid="vpn-sub-add-toggle"]').trigger('click')
    await w.find('[data-testid="vpn-sub-add-url"] input').setValue('ftp://invalid-scheme')
    await w.find('[data-testid="vpn-sub-add-submit"]').trigger('click')
    expect(w.find('[data-testid="vpn-sub-error-alert"]').exists()).toBe(true)

    mockApi.put.mockImplementationOnce(async (_url, body) => ({
      ...(body as Record<string, unknown>),
      revision: 4,
    }))
    await w.find('[data-testid="vpn-sub-add-name"] input').setValue('My Clash Sub')
    await w.find('[data-testid="vpn-sub-add-url"] input').setValue('https://my-sub.example.com/profile.yaml')
    await w.find('[data-testid="vpn-sub-add-submit"]').trigger('click')
    await flushPromises()
    expect(store.customSubscriptions).toHaveLength(2)
    expect(store.customSubscriptions[1].name).toBe('My Clash Sub')

    // Removing the currently active custom profile reverts active_subscription_id cleanly to 'auto'
    mockApi.put.mockImplementationOnce(async (_url, body) => ({
      ...(body as Record<string, unknown>),
      revision: 5,
    }))
    await w.find('[data-testid="vpn-sub-remove-sub-ext-1"]').trigger('click')
    await flushPromises()
    expect(store.activeSubscriptionProfileId).toBe('auto')
  })

  it('renders VpnAdminMatrixTab 2D grid, verified IP freshness, cell inspector switches, groups, and subscriptions', async () => {
    const matrix = mkMatrixPayload()
    const sub = mkSubscriptionRecord()
    mockApi.get.mockImplementation(async (path: string) => {
      if (path.endsWith('/vpn/admin/matrix')) return matrix
      if (path.endsWith('/vpn/admin/groups')) {
        return {
          groups: [
            {
              id: 'grp-pro',
              name: 'Pro Tier',
              ordered_cell_ids: ['cell-hk-tyo'],
              default_traffic_quota_bytes: 200 * BYTES_PER_GB,
              default_speed_limit_mbps: 500,
              default_device_limit: 5,
            },
          ],
        }
      }
      if (path.endsWith('/vpn/admin/subscriptions')) return { subscriptions: [sub] }
      if (path.endsWith('/vpn/admin/usage-summary')) {
        return {
          rows: [
            {
              user_id: 'u-alice',
              display_name: 'Alice Chen',
              line_id: 'line-hk-bgp',
              line_name: 'HK-BGP-01',
              raw_bytes: 12 * BYTES_PER_GB,
              billed_bytes: 24 * BYTES_PER_GB,
              multiplier_ppm: 2_000_000,
            },
          ],
        }
      }
      return {}
    })

    const w = mount(VpnAdminMatrixTab, {
      props: { tenantId: TENANT_ID, nowMs: FIXED_NOW_MS },
      global: { plugins: [vuetifyPlugin()] },
    })
    wrappers.push(w)
    await flushPromises()

    // Zero raw checkbox inputs
    expect(w.findAll('input[type="checkbox"]')).toHaveLength(0)

    // HarborFabric convergence status displayed cleanly
    expect(w.find('[data-testid="vpn-matrix-fabric-status"]').text()).toContain('HarborFabric')
    expect(w.find('[data-testid="vpn-matrix-fabric-status"]').text()).toContain('21/21')

    // Verified outbound IP freshness badges on column headers
    expect(w.find('[data-testid="vpn-matrix-col-ip-exit-tyo"]').classes()).toContain('vpn-ip-fresh-badge--fresh')
    expect(w.find('[data-testid="vpn-matrix-col-ip-exit-sjc"]').classes()).toContain('vpn-ip-fresh-badge--stale')

    // Toggle disabled cell (JP-IEPL × SanJose) on via styled role="switch", change multiplier to 2x, enable vless-reality, save
    const cellSwitch = w.find('[data-testid="vpn-matrix-cell-toggle-line-jp-iepl-exit-sjc"]')
    expect(cellSwitch.attributes('role')).toBe('switch')
    expect(cellSwitch.attributes('aria-checked')).toBe('false')
    await cellSwitch.trigger('click')
    expect(cellSwitch.attributes('aria-checked')).toBe('true')

    // Inspector opens automatically for toggled cell; set multiplier to 2x & enable VLESS-Reality
    expect(w.find('[data-testid="vpn-matrix-cell-inspector"]').exists()).toBe(true)
    await w.find('[data-testid="vpn-matrix-mult-2x"]').trigger('click')
    await w.find('[data-testid="vpn-matrix-proto-vless-reality"]').trigger('click')

    // Enabling a brand-new cell (HK-BGP × SanJose) defaults to ['ss2022', 'vless-reality'] (NOT vless_reality_vision!)
    await w.find('[data-testid="vpn-matrix-cell-toggle-line-hk-bgp-exit-sjc"]').trigger('click')

    mockApi.put.mockImplementationOnce(async (_url, body) => ({ ...(body as VpnAdminMatrixPayload), revision: 4 }))
    await w.find('[data-testid="vpn-matrix-save-btn"]').trigger('click')
    await flushPromises()
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_ID}/vpn/admin/matrix`,
      expect.objectContaining({
        cells: expect.arrayContaining([
          expect.objectContaining({
            line_id: 'line-jp-iepl',
            exit_id: 'exit-sjc',
            enabled: true,
            multiplier_ppm: 2_000_000,
            protocols: expect.arrayContaining(['ss2022', 'vless-reality']),
          }),
          expect.objectContaining({
            line_id: 'line-hk-bgp',
            exit_id: 'exit-sjc',
            enabled: true,
            protocols: ['ss2022', 'vless-reality'],
          }),
        ]),
      }),
    )

    // Switch to Permission Groups sub-section and verify explicit cell checklist uses role="switch"
    await w.find('[data-testid="vpn-matrix-sub-groups"]').trigger('click')
    await flushPromises()
    expect(w.findAll('input[type="checkbox"]')).toHaveLength(0)
    await w.find('[data-testid="vpn-group-row-grp-pro"]').trigger('click')
    expect(w.find('[data-testid="vpn-group-cell-switch-cell-hk-tyo"]').attributes('role')).toBe('switch')

    // Switch to Subscriptions & Usage sub-section and verify usage table, direct-exit, max-flows, traffic reset & token rotation
    await w.find('[data-testid="vpn-matrix-sub-subscriptions"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="vpn-matrix-usage-table"]').text()).toContain('Alice Chen')
    expect(w.find('[data-testid="vpn-matrix-usage-table"]').text()).toContain('24.0 GB')

    const directSwitch = w.find('[data-testid="vpn-admin-sub-direct-u-alice"]')
    expect(directSwitch.exists()).toBe(true)
    await directSwitch.trigger('click')
    mockApi.put.mockResolvedValueOnce({ ...sub, allow_direct_exit: true, configured_max_concurrent_flows: 0 })
    await w.find('[data-testid="vpn-admin-sub-save-u-alice"]').trigger('click')
    await flushPromises()
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_ID}/vpn/admin/subscriptions/u-alice`,
      expect.objectContaining({ allow_direct_exit: true }),
    )
    // Saving again after server returned `configured_max_concurrent_flows: 0` (explicit unlimited)
    // must preserve `max_concurrent_flows: 0` rather than clearing it to null.
    mockApi.put.mockResolvedValueOnce({ ...sub, allow_direct_exit: true, configured_max_concurrent_flows: 0 })
    await w.find('[data-testid="vpn-admin-sub-save-u-alice"]').trigger('click')
    await flushPromises()
    expect(mockApi.put).toHaveBeenLastCalledWith(
      `/tenant/${TENANT_ID}/vpn/admin/subscriptions/u-alice`,
      expect.objectContaining({ allow_direct_exit: true, max_concurrent_flows: 0 }),
    )

    mockApi.post.mockResolvedValueOnce({
      user_id: 'u-alice',
      username: 'alice',
      display_name: 'Alice Chen',
      email: 'alice@example.com',
      is_admin: false,
      allowed_exit_node_ids: [],
      allowed_entry_node_ids: [],
      allow_direct_exit: true,
      credential_rev: 3,
      traffic_used_bytes: 0,
    })
    mockApi.get.mockImplementation(async (path: string) => {
      if (path.endsWith('/vpn/admin/subscriptions')) return { subscriptions: [{ ...sub, traffic_used_bytes: 0 }] }
      if (path.endsWith('/vpn/topology')) return mkTopology()
      return {}
    })
    await w.find('[data-testid="vpn-admin-sub-reset-traffic-u-alice"]').trigger('click')
    await flushPromises()
    expect(mockApi.post).toHaveBeenCalledWith(
      `/tenant/${TENANT_ID}/vpn/admin/grants/u-alice/reset-traffic`,
      {},
    )

    mockApi.post.mockResolvedValueOnce({ ...sub, sub_token_rev: 5 })
    await w.find('[data-testid="vpn-admin-sub-rotate-u-alice"]').trigger('click')
    await flushPromises()
    expect(mockApi.post).toHaveBeenCalledWith(
      `/tenant/${TENANT_ID}/vpn/admin/subscriptions/u-alice/rotate`,
      {},
    )
  })

  it('shows desired_rev / applied_rev / LKG rollback button in VpnGatewayTab and invokes rollback endpoint', async () => {
    const store = useVpnStore()
    store.topology = mkTopology()
    mockApi.get.mockImplementation(async (path: string) => {
      if (path.includes('/vpn/templates/')) {
        return { id: 'xboard', name: 'XBoard', description: '', sha256: 'abc', groups: [], rules: [] }
      }
      return mkGatewayStatus()
    })

    const w = mount(VpnGatewayTab, {
      props: { tenantId: TENANT_ID },
      global: { plugins: [vuetifyPlugin()] },
    })
    wrappers.push(w)
    await flushPromises()

    expect(w.find('[data-testid="vpn-gateway-rev-label"]').text()).toContain('applied 8 / desired 9')
    expect(w.find('[data-testid="vpn-gateway-lkg-chip"]').text()).toContain('LKG rev 8')
    const rbBtn = w.find('[data-testid="vpn-gateway-rollback-lkg-btn"]')
    expect(rbBtn.exists()).toBe(true)

    mockApi.post.mockResolvedValueOnce(
      mkGatewayStatus({ desired_rev: 10, applied_rev: 10, apply_state: 'applied', can_rollback_lkg: false }),
    )
    await rbBtn.trigger('click')
    await flushPromises()
    expect(mockApi.post).toHaveBeenCalledWith(`/tenant/${TENANT_ID}/vpn/gateway/gw-router-1/rollback-lkg`, {})
  })

  it('mounts VpnSubscriptionsCard in VpnView Home and Matrix & Subscriptions sub-tab in Admin', async () => {
    mockApi.get.mockImplementation(async (path: string) => {
      if (path.endsWith('/vpn/topology')) return mkTopology()
      if (path.endsWith('/vpn/matrix')) return mkUserMatrix()
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) {
        return { id: 'xboard', name: 'XBoard', description: '', sha256: 'abc', groups: [], rules: [] }
      }
      if (path.endsWith('/vpn/admin/nodes')) return { nodes: [] }
      if (path.endsWith('/vpn/admin/grants')) return { members: [] }
      if (path.endsWith('/vpn/admin/transit-policies')) return { policies: [] }
      if (path.endsWith('/vpn/admin/matrix')) return mkMatrixPayload()
      if (path.endsWith('/vpn/admin/groups')) return { groups: [] }
      if (path.endsWith('/vpn/admin/subscriptions')) return { subscriptions: [] }
      if (path.endsWith('/vpn/admin/usage-summary')) return { rows: [] }
      return {}
    })

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/tenant/:tenantId/vpn', name: 'vpn', component: VpnView },
        { path: '/tenant/:tenantId/devices/:agentId/vpn', name: 'device-vpn', component: { template: '<div />' } },
      ],
    })
    await router.push(`/tenant/${TENANT_ID}/vpn`)
    await router.isReady()

    const w = mount(VpnView, {
      global: { plugins: [router, vuetifyPlugin()] },
    })
    wrappers.push(w)
    await flushPromises()

    // Personal mode: renders VpnSubscriptionsCard with ZERO Admin tab
    expect(w.find('[data-testid="vpn-subscriptions-card"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-tab-admin"]').exists()).toBe(false)

    // PersonalWeb Super-Admin mode: renders directly as 4-tab Global VPN Console with Matrix tab
    const auth = useAuthStore()
    auth.user = { id: 'u-admin', email: 'a@b', username: 'admin', is_platform_admin: true } as never
    auth.platformActive = true
    auth.platformAccess = {
      eligible: true,
      tenant_id: TENANT_ID,
      paired: true,
      active: true,
      expires_at: Math.floor(Date.now() / 1000) + 86_400,
      trusted_workspace: true,
    }
    await flushPromises()
    expect(w.find('[data-testid="vpn-superadmin-console"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-admin-matrix-tab"]').exists()).toBe(true)
  })

  it('integrates permission group switches, subscription link copies, and token rotation inside VpnAdminGrantsTab drawer', async () => {
    const store = useVpnStore()
    store.adminNodes = []
    store.adminGrants = [
      {
        user_id: 'u-alice',
        username: 'alice',
        display_name: 'Alice Chen',
        email: 'alice@example.com',
        is_admin: false,
        allowed_exit_node_ids: [],
        allowed_entry_node_ids: [],
        allow_direct_exit: false,
        credential_rev: 2,
      },
    ]
    store.adminGroups = [
      {
        id: 'grp-pro',
        name: 'Pro Tier',
        ordered_cell_ids: ['cell-hk-tyo'],
      },
    ]
    store.adminSubscriptions = [mkSubscriptionRecord({ group_ids: [] })]

    const w = mount(VpnAdminGrantsTab, {
      props: { tenantId: TENANT_ID },
      global: {
        plugins: [vuetifyPlugin()],
        stubs: {
          VNavigationDrawer: {
            props: ['modelValue'],
            template: '<div v-if="modelValue" data-testid="vpn-admin-grant-drawer"><slot /></div>',
          },
        },
      },
    })
    wrappers.push(w)
    await flushPromises()

    await w.find('[data-testid="vpn-admin-grant-manage-u-alice"]').trigger('click')
    await flushPromises()

    expect(w.find('[data-testid="vpn-admin-grant-subscription-section"]').exists()).toBe(true)
    const grpSwitch = w.find('[data-testid="vpn-admin-grant-group-grp-pro"]')
    expect(grpSwitch.attributes('role')).toBe('switch')
    expect(grpSwitch.attributes('aria-checked')).toBe('false')
    await grpSwitch.trigger('click')
    expect(grpSwitch.attributes('aria-checked')).toBe('true')

    await w.find('[data-testid="vpn-admin-grant-sub-copy-clash"]').trigger('click')
    expect(writeTextMock).toHaveBeenCalledWith('https://sub.example.net/api/vpn/sub/tok-alice?format=clash')

    mockApi.post.mockResolvedValueOnce(mkSubscriptionRecord({ sub_token_rev: 5 }))
    await w.find('[data-testid="vpn-admin-grant-rotate-token-btn"]').trigger('click')
    await flushPromises()
    expect(mockApi.post).toHaveBeenCalledWith(
      `/tenant/${TENANT_ID}/vpn/admin/subscriptions/u-alice/rotate`,
      {},
    )

    mockApi.put
      .mockResolvedValueOnce({ ...store.adminGrants[0], credential_rev: 3 })
      .mockResolvedValueOnce(mkSubscriptionRecord({ group_ids: ['grp-pro'] }))
    mockApi.get.mockResolvedValueOnce(mkTopology())
    await w.find('[data-testid="vpn-admin-grant-save-btn"]').trigger('click')
    await flushPromises()
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_ID}/vpn/admin/subscriptions/u-alice`,
      expect.objectContaining({ group_ids: ['grp-pro'] }),
    )
  })
})
