// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'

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
  GROUP_ADBLOCK,
  GROUP_DOMESTIC,
  GROUP_FINAL,
  GROUP_NODE_SELECT,
  buildVisibleTemplateGroups,
  formatMultiplierBadge,
  formatTrafficBytes,
  type VpnGatewayStatusResponse,
  type VpnTopologyPayload,
} from '@/api/vpn'
import { useVpnStore } from '@/stores/vpn'

const mockApi = vi.mocked(api)
const TENANT_ID = '65f000000000000000000001'

function mkTopology(over: Partial<VpnTopologyPayload> = {}): VpnTopologyPayload {
  return {
    tenant_id: TENANT_ID,
    user_id: 'u1',
    is_admin: false,
    allow_direct_exit: false,
    exits: [
      {
        node_id: 'exit-jp',
        agent_id: 'a-jp',
        name: 'jp-tokyo-01',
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
        node_id: 'entry-gz',
        agent_id: 'a-gz',
        name: 'po0-gz',
        overlay_ip: '100.64.0.20',
        role: 'entry',
        online: true,
        endpoints: [{ protocol: 'vless_reality', port: 443 }],
      },
    ],
    regions: [
      {
        region: 'JP',
        label: '🇯🇵 日本',
        exit_node_ids: ['exit-jp'],
        online_count: 1,
      },
    ],
    transit_policies: [],
    user_vpn_token: 'tok',
    credential_rev: 3,
    expires_at_ms: 1_900_000_000_000,
    profile: {
      route_mode: 'rule',
      template_preset: 'essential',
      group_selections: { 'Anthropic · Claude': '🇯🇵 日本' },
      custom_rules: ['DOMAIN-SUFFIX,internal.test,DIRECT'],
      adblock_enabled: true,
      cn_bypass: true,
      ipv6_policy: 'prefer_ipv4',
      revision: 2,
    },
    manageable_gateways: [
      {
        agent_id: 'gw-home',
        name: 'home-router',
        online: true,
        enabled: true,
        gateway_mode: 'router_mix',
        desired_rev: 4,
        applied_rev: 4,
        apply_state: 'applied',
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
    agent_id: 'gw-home',
    agent_name: 'home-router',
    online: true,
    desired_rev: 4,
    enabled: true,
    gateway_mode: 'router_mix',
    route_mode: 'rule',
    template_preset: 'full',
    group_selections: { [GROUP_NODE_SELECT]: '🇯🇵 日本' },
    custom_rules: [],
    lan_fail_policy: 'availability_first',
    cn_bypass: true,
    ipv6_redir: false,
    adblock_enabled: true,
    dns_port: 5353,
    allow_lan_proxy: true,
    entitlement_user_id: 'u1',
    applied_rev: 4,
    apply_state: 'applied',
    active_paths: [
      {
        group: GROUP_NODE_SELECT,
        target: 'jp-tokyo-01',
        exit_node_id: 'exit-jp',
        entry_node_id: 'entry-gz',
        transport: 'vless_reality',
        rtt_ms: 42,
        healthy: true,
      },
    ],
    ...over,
  }
}

describe('buildVisibleTemplateGroups', () => {
  it('only exposes visible exits and regions while hiding ungranted nodes', () => {
    const topo = mkTopology()
    const fullGroups = buildVisibleTemplateGroups(topo, 'full', {
      'Anthropic · Claude': '🇯🇵 日本',
      'OpenAI · ChatGPT': '📍 secret-us-exit', // not visible -> must fall back
    })
    expect(fullGroups.length).toBeGreaterThanOrEqual(40)

    const claude = fullGroups.find((g) => g.name === 'Anthropic · Claude')
    expect(claude?.selected).toBe('🇯🇵 日本')
    expect(claude?.options).toContain('📍 jp-tokyo-01')
    expect(claude?.options).not.toContain('📍 secret-us-exit')

    const openai = fullGroups.find((g) => g.name === 'OpenAI · ChatGPT')
    expect(openai?.selected).toBe(GROUP_NODE_SELECT)
    expect(openai?.options).not.toContain('📍 secret-us-exit')

    const minimalGroups = buildVisibleTemplateGroups(topo, 'minimal', {})
    const minimalNames = minimalGroups.map((g) => g.name)
    expect(minimalNames).toContain(GROUP_NODE_SELECT)
    expect(minimalNames).toContain(GROUP_DOMESTIC)
    expect(minimalNames).toContain(GROUP_ADBLOCK)
    expect(minimalNames).toContain(GROUP_FINAL)
    expect(minimalNames).not.toContain('xAI · Grok')
  })
})

describe('useVpnStore', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('fetches topology, hydrates profile, and saves profile updates', async () => {
    const topo = mkTopology()
    mockApi.get.mockResolvedValueOnce(topo)
    const store = useVpnStore()

    await store.fetchTopology(TENANT_ID)
    expect(mockApi.get).toHaveBeenCalledWith(`/tenant/${TENANT_ID}/vpn/topology`)
    expect(store.exits).toHaveLength(1)
    expect(store.isAdmin).toBe(false)
    expect(store.profile?.template_preset).toBe('essential')

    const updatedProfile = {
      route_mode: 'global' as const,
      template_preset: 'full',
      group_selections: { [GROUP_NODE_SELECT]: '🇯🇵 日本' },
      custom_rules: ['DOMAIN,example.com,DIRECT'],
      adblock_enabled: false,
      cn_bypass: true,
      ipv6_policy: 'dual_stack',
      revision: 3,
    }
    mockApi.put.mockResolvedValueOnce(updatedProfile)

    await store.saveProfile(TENANT_ID, {
      route_mode: 'global',
      template_preset: 'full',
      group_selections: { [GROUP_NODE_SELECT]: '🇯🇵 日本' },
      custom_rules: ['DOMAIN,example.com,DIRECT'],
      adblock_enabled: false,
      cn_bypass: true,
      ipv6_policy: 'dual_stack',
    })
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_ID}/vpn/profile`,
      expect.objectContaining({ route_mode: 'global', template_preset: 'full' }),
    )
    expect(store.profile?.revision).toBe(3)
    expect(store.topology?.profile?.revision).toBe(3)
  })

  it('manages admin nodes, dual-dimension grants, and transit policies', async () => {
    const store = useVpnStore()
    mockApi.get
      .mockResolvedValueOnce(mkTopology({ is_admin: true }))
      .mockResolvedValueOnce({
        nodes: [
          {
            node_id: 'exit-jp',
            name: 'jp-tokyo-01',
            overlay_ip: '100.64.0.10',
            online: true,
            is_exit_node: true,
            vpn_role: 'exit',
            vpn_region: 'JP',
            vpn_region_label: '🇯🇵 日本',
            vpn_endpoints: [{ protocol: 'vless_reality', port: 443 }],
            enabled_protocols: ['vless_reality'],
            has_reality_key: true,
            has_ss2022_psk: false,
            has_hysteria2_obfs: false,
          },
        ],
      })
      .mockResolvedValueOnce({
        members: [
          {
            user_id: 'u-bob',
            username: 'bob',
            email: 'bob@example.com',
            is_admin: false,
            allowed_exit_node_ids: ['exit-jp'],
            allowed_entry_node_ids: ['entry-gz'],
            allow_direct_exit: false,
            credential_rev: 1,
          },
        ],
      })
      .mockResolvedValueOnce({ policies: [] })

    await store.fetchTopology(TENANT_ID)
    expect(store.isAdmin).toBe(true)

    await store.fetchAdminData(TENANT_ID)
    expect(store.adminNodes).toHaveLength(1)
    expect(store.adminGrants).toHaveLength(1)

    // Update dual-dimension grant
    mockApi.put.mockResolvedValueOnce({
      user_id: 'u-bob',
      username: 'bob',
      email: 'bob@example.com',
      is_admin: false,
      allowed_exit_node_ids: ['exit-jp'],
      allowed_entry_node_ids: ['entry-gz'],
      allow_direct_exit: true,
      credential_rev: 2,
    })
    mockApi.get.mockResolvedValueOnce(mkTopology({ is_admin: true }))
    const grantRes = await store.saveAdminGrant(TENANT_ID, 'u-bob', {
      allowed_exit_node_ids: ['exit-jp'],
      allowed_entry_node_ids: ['entry-gz'],
      allow_direct_exit: true,
    })
    expect(grantRes.credential_rev).toBe(2)
    expect(store.adminGrants[0].allow_direct_exit).toBe(true)

    // Upsert transit policy (PinChain)
    mockApi.put.mockResolvedValueOnce({
      policies: [
        {
          id: 'pol-1',
          target_exit_node_id: 'exit-jp',
          target_user_id: null,
          mode: 'pin_chain',
          pinned_entry_node_ids: ['entry-gz'],
          protocol_order: ['vless_reality', 'hysteria2'],
          forbid_direct_udp: true,
          revision: 1,
          updated_at: '2026-12-14T11:00:00Z',
        },
      ],
    })
    mockApi.get.mockResolvedValueOnce(mkTopology({ is_admin: true }))
    await store.upsertTransitPolicy(TENANT_ID, {
      target_exit_node_id: 'exit-jp',
      mode: 'pin_chain',
      pinned_entry_node_ids: ['entry-gz'],
      protocol_order: ['vless_reality', 'hysteria2'],
      forbid_direct_udp: true,
    })
    expect(store.transitPolicies).toHaveLength(1)
    expect(store.transitPolicies[0].mode).toBe('pin_chain')
  })

  it('controls remote router gateways and isolates per-gateway state & probes', async () => {
    const store = useVpnStore()
    mockApi.get.mockResolvedValueOnce(mkTopology())
    await store.fetchTopology(TENANT_ID)

    mockApi.get.mockResolvedValueOnce(mkGatewayStatus({ agent_id: 'gw-home', desired_rev: 4, applied_rev: 4, apply_state: 'applied' }))
    await store.fetchGateway(TENANT_ID, 'gw-home')
    expect(store.gatewaysById['gw-home'].apply_state).toBe('applied')

    mockApi.put.mockResolvedValueOnce(mkGatewayStatus({ agent_id: 'gw-home', desired_rev: 5, applied_rev: 4, apply_state: 'pending' }))
    await store.saveGatewayConfig(TENANT_ID, 'gw-home', {
      expected_desired_rev: 4,
      enabled: true,
      gateway_mode: 'router_mix',
      route_mode: 'rule',
      template_preset: 'full',
      group_selections: { [GROUP_NODE_SELECT]: '🇯🇵 日本' },
      custom_rules: [],
      lan_fail_policy: 'availability_first',
      cn_bypass: true,
      ipv6_redir: false,
      adblock_enabled: true,
      dns_port: 5353,
      allow_lan_proxy: true,
      entitlement_user_id: 'u1',
    })
    expect(store.gatewaysById['gw-home'].apply_state).toBe('pending')
    expect(store.manageableGateways[0].desired_rev).toBe(5)

    mockApi.post.mockResolvedValueOnce({
      request_id: 'req-1',
      results: [
        {
          target_id: 'exit-jp',
          entry_node_id: 'entry-gz',
          transport: 'vless_reality',
          rtt_ms: 38,
          ok: true,
        },
      ],
    })
    const probe = await store.probeGateway(TENANT_ID, 'gw-home', { timeout_ms: 5000 })
    expect(probe.results[0].rtt_ms).toBe(38)
    expect(store.gatewayProbesById['gw-home'].results).toHaveLength(1)
  })

  it('supports Xboard quotas, traffic multiplier formatting, and admin traffic reset', async () => {
    expect(formatTrafficBytes(18.4 * BYTES_PER_GB)).toBe('18.4 GB')
    expect(formatMultiplierBadge(1.0)).toBeNull()
    expect(formatMultiplierBadge(3.0)).toBe('3.0x')
    expect(formatMultiplierBadge(0.5)).toBe('0.5x')

    const store = useVpnStore()
    mockApi.get.mockResolvedValueOnce(
      mkTopology({
        is_admin: true,
        usage: {
          speed_limit_mbps: 200,
          traffic_quota_bytes: 100 * BYTES_PER_GB,
          traffic_used_bytes: 18 * BYTES_PER_GB,
          traffic_reset_day: 1,
          next_reset_at_ms: 1_900_000_000_000,
          device_limit: 3,
          active_devices: 2,
          suspended: false,
          quota_exceeded: false,
        },
      }),
    )
    await store.fetchTopology(TENANT_ID)
    expect(store.topology?.usage?.speed_limit_mbps).toBe(200)

    mockApi.put.mockResolvedValueOnce({
      user_id: 'u-bob',
      username: 'bob',
      email: 'bob@example.com',
      is_admin: false,
      allowed_exit_node_ids: ['exit-jp'],
      allowed_entry_node_ids: ['entry-gz'],
      allow_direct_exit: false,
      credential_rev: 4,
      speed_limit_mbps: 200,
      traffic_quota_bytes: 100 * BYTES_PER_GB,
      traffic_used_bytes: 100 * BYTES_PER_GB,
      traffic_reset_day: 1,
      device_limit: 3,
      active_devices: 2,
      max_concurrent_flows: 128,
      suspended: false,
      quota_exceeded: true,
    })
    mockApi.get.mockResolvedValueOnce(mkTopology({ is_admin: true }))
    await store.saveAdminGrant(TENANT_ID, 'u-bob', {
      allowed_exit_node_ids: ['exit-jp'],
      allowed_entry_node_ids: ['entry-gz'],
      allow_direct_exit: false,
      speed_limit_mbps: 200,
      traffic_quota_bytes: 100 * BYTES_PER_GB,
      traffic_reset_day: 1,
      device_limit: 3,
      max_concurrent_flows: 128,
      suspended: false,
    })
    expect(store.adminGrants.find((m) => m.user_id === 'u-bob')?.quota_exceeded).toBe(true)

    mockApi.post.mockResolvedValueOnce({
      user_id: 'u-bob',
      username: 'bob',
      email: 'bob@example.com',
      is_admin: false,
      allowed_exit_node_ids: ['exit-jp'],
      allowed_entry_node_ids: ['entry-gz'],
      allow_direct_exit: false,
      credential_rev: 5,
      traffic_used_bytes: 0,
      quota_exceeded: false,
    })
    mockApi.get.mockResolvedValueOnce(mkTopology({ is_admin: true }))
    const resetRes = await store.resetAdminGrantTraffic(TENANT_ID, 'u-bob')
    expect(mockApi.post).toHaveBeenCalledWith(
      `/tenant/${TENANT_ID}/vpn/admin/grants/u-bob/reset-traffic`,
      {},
    )
    expect(resetRes.traffic_used_bytes).toBe(0)
    expect(resetRes.quota_exceeded).toBe(false)
  })
})
