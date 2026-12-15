// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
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
  BUILTIN_NONE_TEMPLATE,
  BYTES_PER_GB,
  GROUP_AUTO_SELECT,
  GROUP_DOMESTIC,
  GROUP_FINAL,
  GROUP_NODE_SELECT,
  GROUP_SHARED_AUTH,
  buildVisibleTemplateGroups,
  evaluateVpnRuleMatch,
  formatMultiplierBadge,
  formatTrafficBytes,
  normalizeTemplatePreset,
  validateVpnCustomRuleLine,
  type VpnGatewayStatusResponse,
  type VpnTemplatePayload,
  type VpnTopologyPayload,
} from '@/api/vpn'
import { useVpnStore } from '@/stores/vpn'
import VpnView from '@/views/vpn/VpnView.vue'
import VpnGatewayTab from '@/views/vpn/VpnGatewayTab.vue'
import { formatDisplayVersion } from '@/utils/format'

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

function mkServerXboardTemplate(): VpnTemplatePayload {
  return {
    id: 'xboard',
    name: 'XBoard 完整分组',
    description: 'Server-hosted XBoard template fixture',
    sha256: 'deadbeef1234',
    updated_at: '2026-12-15T00:00:00Z',
    groups: [
      {
        name: 'Anthropic · Claude',
        category: 'ai',
        default_target: '🇺🇸 美国',
        preferred_candidates: ['🇺🇸 美国', '🇯🇵 日本', GROUP_NODE_SELECT, GROUP_AUTO_SELECT, 'DIRECT'],
        offer_direct: true,
        offer_reject: false,
        manual_only: false,
      },
      {
        name: 'OpenAI · ChatGPT',
        category: 'ai',
        default_target: '🇺🇸 美国',
        preferred_candidates: ['🇺🇸 美国', '🇯🇵 日本', GROUP_NODE_SELECT, GROUP_AUTO_SELECT, 'DIRECT'],
        offer_direct: true,
        offer_reject: false,
        manual_only: false,
      },
      {
        name: GROUP_SHARED_AUTH,
        category: 'dev',
        default_target: GROUP_NODE_SELECT,
        preferred_candidates: [GROUP_NODE_SELECT, 'DIRECT'],
        offer_direct: true,
        offer_reject: false,
        manual_only: true,
      },
      {
        name: GROUP_DOMESTIC,
        category: 'base',
        default_target: 'DIRECT',
        preferred_candidates: ['DIRECT', GROUP_NODE_SELECT],
        offer_direct: true,
        offer_reject: false,
        manual_only: false,
      },
      {
        name: GROUP_FINAL,
        category: 'base',
        default_target: GROUP_NODE_SELECT,
        preferred_candidates: [GROUP_NODE_SELECT, 'DIRECT'],
        offer_direct: true,
        offer_reject: false,
        manual_only: false,
      },
    ],
    rules: [
      'DOMAIN,dl1.steam.clngaa.com,🧭 国内优先',
      'DOMAIN,challenges.cloudflare.com,🔐 共享认证',
      'DOMAIN-SUFFIX,claude.ai,Anthropic · Claude',
      'DOMAIN-GLOB,s3.*.amazonaws.com,🚀 节点选择',
      'GEOIP,PRIVATE,DIRECT,no-resolve',
      'MATCH,🐟 漏网之鱼',
    ],
  }
}

describe('buildVisibleTemplateGroups & rule tester', () => {
  it('normalizes legacy template preset aliases cleanly', () => {
    expect(normalizeTemplatePreset('full')).toBe('xboard')
    expect(normalizeTemplatePreset('essential')).toBe('xboard')
    expect(normalizeTemplatePreset('xboard')).toBe('xboard')
    expect(normalizeTemplatePreset('')).toBe('xboard')
    expect(normalizeTemplatePreset('minimal')).toBe('none')
    expect(normalizeTemplatePreset('none')).toBe('none')
    expect(normalizeTemplatePreset('custom-team')).toBe('custom-team')
  })

  it('compiles server-hosted template dynamically, enforces manual_only, and hides ungranted exits', () => {
    const topo = mkTopology()
    const xboardTpl = mkServerXboardTemplate()
    const dynamicGroups = buildVisibleTemplateGroups(topo, xboardTpl, {
      'Anthropic · Claude': '🇯🇵 日本',
      'OpenAI · ChatGPT': '📍 secret-us-exit', // not visible -> must fall back to preferred visible JP!
    })

    const claude = dynamicGroups.find((g) => g.name === 'Anthropic · Claude')
    expect(claude?.selected).toBe('🇯🇵 日本')
    expect(claude?.options).toContain('📍 jp-tokyo-01')
    expect(claude?.options).not.toContain('📍 secret-us-exit')

    const openai = dynamicGroups.find((g) => g.name === 'OpenAI · ChatGPT')
    // Preferred candidates are [US, JP, 🚀 节点选择]; US has no exits so JP becomes first available default!
    expect(openai?.selected).toBe('🇯🇵 日本')
    expect(openai?.options).not.toContain('📍 secret-us-exit')

    const sharedAuth = dynamicGroups.find((g) => g.name === GROUP_SHARED_AUTH)
    expect(sharedAuth?.manualOnly).toBe(true)
    expect(sharedAuth?.options).toEqual([GROUP_NODE_SELECT, 'DIRECT'])
    expect(sharedAuth?.options).not.toContain(GROUP_AUTO_SELECT)

    const noneGroups = buildVisibleTemplateGroups(topo, BUILTIN_NONE_TEMPLATE, {})
    const noneNames = noneGroups.map((g) => g.name)
    expect(noneNames).toContain(GROUP_NODE_SELECT)
    expect(noneNames).toContain('🇯🇵 日本')
    expect(noneNames).toContain(GROUP_DOMESTIC)
    expect(noneNames).toContain(GROUP_FINAL)
    expect(noneNames).not.toContain('OpenAI · ChatGPT')
    expect(noneNames).not.toContain(GROUP_SHARED_AUTH)
  })

  it('matches Rust proxy group semantics: preferred fallback over default_target, UrlTest regions, strict manual_only', () => {
    const topo = mkTopology({
      exits: [
        {
          node_id: 'exit-jp-1',
          agent_id: 'a-jp-1',
          name: 'jp-tokyo-01',
          overlay_ip: '100.64.0.10',
          role: 'exit',
          region: 'JP',
          region_label: '🇯🇵 日本',
          online: true,
          endpoints: [],
        },
        {
          node_id: 'exit-jp-2',
          agent_id: 'a-jp-2',
          name: 'jp-osaka-02',
          overlay_ip: '100.64.0.11',
          role: 'exit',
          region: 'JP',
          region_label: '🇯🇵 日本',
          online: true,
          endpoints: [],
        },
      ],
      regions: [
        {
          region: 'JP',
          label: '🇯🇵 日本',
          exit_node_ids: ['exit-jp-1', 'exit-jp-2'],
          online_count: 2,
        },
      ],
    })
    const tpl: VpnTemplatePayload = {
      id: 'xboard',
      name: 'XBoard',
      description: 'Test',
      sha256: 'abc',
      updated_at: null,
      groups: [
        {
          name: 'OpenAI · ChatGPT',
          category: 'ai',
          // `default_target` IS in `options`, yet first visible preferred candidate (`🇯🇵 日本`) MUST win!
          default_target: GROUP_NODE_SELECT,
          preferred_candidates: ['🇺🇸 美国', '🇯🇵 日本', GROUP_NODE_SELECT],
          offer_direct: true,
          offer_reject: false,
          manual_only: false,
        },
        {
          name: 'Locked Manual Group',
          category: 'dev_prod',
          default_target: '🇯🇵 日本',
          preferred_candidates: ['🇯🇵 日本'],
          offer_direct: true,
          offer_reject: true,
          manual_only: true,
        },
      ],
      rules: [`MATCH,${GROUP_FINAL}`],
    }

    const groups = buildVisibleTemplateGroups(topo, tpl, {
      'OpenAI · ChatGPT': '📍 removed-exit',
    })

    // Multi-exit region must be UrlTest (not editable select)
    const jpRegion = groups.find((g) => g.name === '🇯🇵 日本')
    expect(jpRegion?.kind).toBe('url_test')
    expect(jpRegion?.editable).toBe(false)
    expect(jpRegion?.options).toEqual(['📍 jp-tokyo-01', '📍 jp-osaka-02'])

    // Unavailable saved selection falls back to first visible preferred candidate over default_target
    const openai = groups.find((g) => g.name === 'OpenAI · ChatGPT')
    expect(openai?.selected).toBe('🇯🇵 日本')

    // manual_only group does NOT unconditionally append main selector / DIRECT / REJECT
    const locked = groups.find((g) => g.name === 'Locked Manual Group')
    expect(locked?.manualOnly).toBe(true)
    expect(locked?.options).toEqual(['🇯🇵 日本'])
    expect(locked?.options).not.toContain(GROUP_NODE_SELECT)
    expect(locked?.options).not.toContain('DIRECT')
    expect(locked?.options).not.toContain('REJECT')
  })

  it('ships all 10 Rust built-in rules in BUILTIN_NONE_TEMPLATE', () => {
    expect(BUILTIN_NONE_TEMPLATE.rules).toEqual([
      'GEOSITE,private,DIRECT',
      'GEOIP,PRIVATE,DIRECT,no-resolve',
      'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve',
      'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
      'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
      'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve',
      'IP-CIDR,100.64.0.0/10,DIRECT,no-resolve',
      `GEOSITE,cn,${GROUP_DOMESTIC}`,
      `GEOIP,CN,${GROUP_DOMESTIC},no-resolve`,
      `MATCH,${GROUP_FINAL}`,
    ])
  })

  it('evaluates Surge-grade client-side rule tests with custom precedence', () => {
    const xboardTpl = mkServerXboardTemplate()
    const customRules = ['DOMAIN,override.claude.ai,DIRECT']

    expect(evaluateVpnRuleMatch('override.claude.ai', customRules, xboardTpl.rules)?.target).toBe('DIRECT')
    expect(evaluateVpnRuleMatch('https://api.claude.ai/v1/messages', customRules, xboardTpl.rules)?.target).toBe(
      'Anthropic · Claude',
    )
    expect(evaluateVpnRuleMatch('dl1.steam.clngaa.com', customRules, xboardTpl.rules)?.target).toBe(
      '🧭 国内优先',
    )
    expect(evaluateVpnRuleMatch('challenges.cloudflare.com', customRules, xboardTpl.rules)?.target).toBe(
      GROUP_SHARED_AUTH,
    )
    expect(evaluateVpnRuleMatch('s3.us-east-1.amazonaws.com', customRules, xboardTpl.rules)?.target).toBe(
      GROUP_NODE_SELECT,
    )
    expect(evaluateVpnRuleMatch('192.168.1.5', customRules, xboardTpl.rules)?.target).toBe('DIRECT')
    expect(evaluateVpnRuleMatch('unknown.example.org', customRules, xboardTpl.rules)?.target).toBe(GROUP_FINAL)
  })

  it('covers all 8+ Rust parity edge cases in evaluateVpnRuleMatch and validates custom rules', () => {
    // 1. IP-CIDR6 (compressed, full 8-group, bracketed URL, non-match, invalid empty `/`)
    const v6Rules = [
      'IP-CIDR6,2001:db8::/32,🇺🇸 美国,no-resolve',
      'IP-CIDR6,2606:4700::/,REJECT,no-resolve',
      `MATCH,${GROUP_FINAL}`,
    ]
    expect(evaluateVpnRuleMatch('2001:db8:abcd::42', v6Rules, [])?.target).toBe('🇺🇸 美国')
    expect(evaluateVpnRuleMatch('https://[2001:0db8:0000:0000:0000:0000:0000:0001]:443/x', v6Rules, [])?.target).toBe(
      '🇺🇸 美国',
    )
    // Invalid empty prefix `/` must NOT match arbitrary public IPv6!
    expect(evaluateVpnRuleMatch('2606:4700:4700::1111', v6Rules, [])?.target).toBe(GROUP_FINAL)

    // 2. Strict IP-CIDR validation (reject empty `/`, out-of-range `/33`)
    const strictV4Rules = [
      'IP-CIDR,10.0.0.0/,REJECT,no-resolve',
      'IP-CIDR,8.8.8.0/33,REJECT,no-resolve',
      'IP-CIDR,8.8.8.0/24,🇺🇸 美国,no-resolve',
      `MATCH,${GROUP_FINAL}`,
    ]
    expect(evaluateVpnRuleMatch('8.8.8.8', strictV4Rules, [])?.target).toBe('🇺🇸 美国')
    expect(evaluateVpnRuleMatch('1.1.1.1', strictV4Rules, [])?.target).toBe(GROUP_FINAL)

    // 3. Trailing-dot normalization on DOMAIN and DOMAIN-SUFFIX (both query and rule payload)
    const dotRules = [
      'DOMAIN,exact.example.com.,DIRECT',
      'DOMAIN-SUFFIX,.claude.ai.,Anthropic · Claude',
      `MATCH,${GROUP_FINAL}`,
    ]
    expect(evaluateVpnRuleMatch('exact.example.com.', dotRules, [])?.target).toBe('DIRECT')
    expect(evaluateVpnRuleMatch('exact.example.com', dotRules, [])?.target).toBe('DIRECT')
    expect(evaluateVpnRuleMatch('api.claude.ai.', dotRules, [])?.target).toBe('Anthropic · Claude')
    expect(evaluateVpnRuleMatch('claude.ai.', dotRules, [])?.target).toBe('Anthropic · Claude')

    // 4. DOMAIN-GLOB (`+.`, `?` single non-dot char, `*`)
    const globRules = [
      'DOMAIN-GLOB,+.svc.example.org,🇯🇵 日本',
      'DOMAIN-GLOB,node-?.mesh.test,🇭🇰 香港',
      `MATCH,${GROUP_FINAL}`,
    ]
    expect(evaluateVpnRuleMatch('svc.example.org', globRules, [])?.target).toBe('🇯🇵 日本')
    expect(evaluateVpnRuleMatch('a.b.svc.example.org', globRules, [])?.target).toBe('🇯🇵 日本')
    expect(evaluateVpnRuleMatch('notsvc.example.org', globRules, [])?.target).toBe(GROUP_FINAL)
    expect(evaluateVpnRuleMatch('node-7.mesh.test', globRules, [])?.target).toBe('🇭🇰 香港')
    expect(evaluateVpnRuleMatch('node-a.b.mesh.test', globRules, [])?.target).toBe(GROUP_FINAL)

    // 5. DOMAIN-REGEX (safe ClashMeta subset & fail-closed on unsupported regex)
    const regexRules = [
      'DOMAIN-REGEX,(^|\\.)s3\\.[0-9a-z]{4}\\.amazonaws\\.com$,🇺🇸 美国',
      'DOMAIN-REGEX,(a+)+$,REJECT',
      `MATCH,${GROUP_FINAL}`,
    ]
    expect(evaluateVpnRuleMatch('bucket.s3.us01.amazonaws.com', regexRules, [])?.target).toBe('🇺🇸 美国')
    expect(evaluateVpnRuleMatch('bucket.s3.us012.amazonaws.com', regexRules, [])?.target).toBe(GROUP_FINAL)
    expect(evaluateVpnRuleMatch('aaaaaaaaaaaaaaaaaaaa', regexRules, [])?.target).toBe(GROUP_FINAL)

    // 6. Private / loopback IP mandatory DIRECT precedence (IPv4 + IPv6, even in Global mode & before REJECT)
    const rejectAll = ['IP-CIDR,127.0.0.0/8,REJECT', 'IP-CIDR6,::1/128,REJECT', `MATCH,${GROUP_FINAL}`]
    expect(evaluateVpnRuleMatch('127.0.0.1', rejectAll, [], { routeMode: 'global' })).toMatchObject({
      status: 'matched',
      reason: 'private_ip',
      target: 'DIRECT',
    })
    expect(evaluateVpnRuleMatch('100.64.0.10', rejectAll, [], { routeMode: 'global' })?.target).toBe('DIRECT')
    expect(evaluateVpnRuleMatch('::1', rejectAll, [], { routeMode: 'global' })?.target).toBe('DIRECT')
    expect(evaluateVpnRuleMatch('fe80::1', rejectAll, [], { routeMode: 'global' })?.target).toBe('DIRECT')
    expect(evaluateVpnRuleMatch('fd00::1', rejectAll, [], { routeMode: 'global' })?.target).toBe('DIRECT')
    // Fake-IP 198.18.0.0/15 is explicitly NOT private (matches Rust `geoip_cn::is_private_ip`)
    expect(evaluateVpnRuleMatch('198.18.0.10', [], [`MATCH,${GROUP_FINAL}`])?.target).toBe(GROUP_FINAL)

    // 7. Route mode (`global` / `direct` / `rule`)
    expect(
      evaluateVpnRuleMatch('example.com', ['DOMAIN,example.com,DIRECT'], [], { routeMode: 'global' }),
    ).toMatchObject({ status: 'matched', reason: 'route_mode_global', target: GROUP_NODE_SELECT })
    expect(
      evaluateVpnRuleMatch('example.com', ['DOMAIN,example.com,🇺🇸 美国'], [], { routeMode: 'direct' }),
    ).toMatchObject({ status: 'matched', reason: 'route_mode_direct', target: 'DIRECT' })

    // 8. Global AdBlock
    expect(
      evaluateVpnRuleMatch('ads.doubleclick.net', [], [`MATCH,${GROUP_FINAL}`], {
        routeMode: 'direct',
        adblockEnabled: true,
      }),
    ).toMatchObject({ status: 'matched', reason: 'adblock', target: 'REJECT' })
    expect(
      evaluateVpnRuleMatch('ads.doubleclick.net', [], [`MATCH,${GROUP_FINAL}`], {
        routeMode: 'rule',
        adblockEnabled: false,
      })?.target,
    ).toBe(GROUP_FINAL)

    // 9. Explicit unsupported / server-side GEOSITE & GEOIP indicator (never silently claim MATCH!)
    const cnDomainRes = evaluateVpnRuleMatch('www.baidu.com', [], BUILTIN_NONE_TEMPLATE.rules)
    expect(cnDomainRes).toMatchObject({
      status: 'unsupported',
      unsupported: true,
      matched: false,
      reason: 'server_side_geosite',
      target: '',
      fallbackTarget: GROUP_FINAL,
    })
    expect(cnDomainRes?.rule?.type).toBe('GEOSITE')
    expect(cnDomainRes?.rule?.payload).toBe('cn')

    const cnIpRes = evaluateVpnRuleMatch('223.5.5.5', [], BUILTIN_NONE_TEMPLATE.rules)
    expect(cnIpRes).toMatchObject({
      status: 'unsupported',
      unsupported: true,
      matched: false,
      reason: 'server_side_geoip',
      target: '',
      fallbackTarget: GROUP_FINAL,
    })
    expect(cnIpRes?.rule?.type).toBe('GEOIP')
    expect(cnIpRes?.rule?.payload).toBe('CN')

    // Local GEOSITE,private matches deterministically
    expect(evaluateVpnRuleMatch('localhost', [], BUILTIN_NONE_TEMPLATE.rules)).toMatchObject({
      status: 'matched',
      target: 'DIRECT',
    })

    // Bounded query length handles giant paste cleanly without hanging
    expect(evaluateVpnRuleMatch('a'.repeat(50_000), [], [`MATCH,${GROUP_FINAL}`])).toBeNull()

    // Custom rule validation rejects malformed inputs before they can vanish
    expect(validateVpnCustomRuleLine('DOMAIN-SUFFIX,example.com,DIRECT').ok).toBe(true)
    expect(validateVpnCustomRuleLine('IP-CIDR6,2001:db8::/32,🇺🇸 美国,no-resolve').ok).toBe(true)
    expect(validateVpnCustomRuleLine('not-a-valid-rule')).toMatchObject({ ok: false, code: 'format' })
    expect(validateVpnCustomRuleLine('IP-CIDR,10.0.0.0/,DIRECT')).toMatchObject({ ok: false, code: 'invalidCidr' })
    expect(validateVpnCustomRuleLine('IP-CIDR6,bad-ip/64,DIRECT')).toMatchObject({ ok: false, code: 'invalidCidr6' })
    expect(validateVpnCustomRuleLine('DOMAIN-REGEX,(a+)+$,DIRECT')).toMatchObject({ ok: false, code: 'invalidRegex' })
    expect(validateVpnCustomRuleLine('UNKNOWN-TYPE,foo,DIRECT')).toMatchObject({ ok: false, code: 'unsupportedType' })
    expect(validateVpnCustomRuleLine(`DOMAIN,${'a'.repeat(300)}.com,DIRECT`)).toMatchObject({
      ok: false,
      code: 'tooLong',
    })
  })

  it('formats generation-style restart versions as v7 instead of raw 7.0.0', () => {
    expect(formatDisplayVersion('7.0.0')).toBe('7')
    expect(formatDisplayVersion('7.1.0')).toBe('7.1')
    expect(formatDisplayVersion('0.7.2')).toBe('0.7.2')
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

  it('fetches, caches, and updates server-hosted routing templates', async () => {
    const store = useVpnStore()
    const xboardTpl = mkServerXboardTemplate()

    mockApi.get.mockResolvedValueOnce({
      templates: [
        {
          id: 'xboard',
          name: 'XBoard 完整分组',
          description: 'Full groups',
          group_count: xboardTpl.groups.length,
          rule_count: xboardTpl.rules.length,
          sha256: xboardTpl.sha256,
          updated_at: xboardTpl.updated_at,
          is_default: true,
        },
      ],
    })
    const list = await store.fetchTemplates(TENANT_ID)
    expect(list).toHaveLength(1)
    expect(mockApi.get).toHaveBeenCalledWith(`/tenant/${TENANT_ID}/vpn/templates`)

    mockApi.get.mockResolvedValueOnce(xboardTpl)
    const fetched = await store.fetchTemplate(TENANT_ID, 'full')
    expect(fetched.id).toBe('xboard')
    expect(mockApi.get).toHaveBeenCalledWith(`/tenant/${TENANT_ID}/vpn/templates/xboard`)

    // Second call uses cache without hitting API again
    const cached = await store.fetchTemplate(TENANT_ID, 'xboard')
    expect(cached.sha256).toBe(xboardTpl.sha256)
    expect(mockApi.get).toHaveBeenCalledTimes(2)

    // Admin upload updates template using exact Rust wire schema `{ name, description, raw_yaml }`
    mockApi.put.mockResolvedValueOnce({ ...xboardTpl, sha256: 'cafebabe5678' })
    mockApi.get.mockResolvedValueOnce({ templates: [] })
    const saved = await store.saveAdminTemplate(TENANT_ID, 'xboard', {
      name: 'XBoard Custom',
      description: 'Updated via UI',
      raw_yaml: 'rules:\n  - MATCH,🚀 节点选择\n',
    })
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_ID}/vpn/admin/templates/xboard`,
      {
        name: 'XBoard Custom',
        description: 'Updated via UI',
        raw_yaml: 'rules:\n  - MATCH,🚀 节点选择\n',
      },
    )
    const sentWire = mockApi.put.mock.calls.at(-1)?.[1] as Record<string, unknown>
    expect(Object.keys(sentWire).sort()).toEqual(['description', 'name', 'raw_yaml'])
    expect(sentWire).not.toHaveProperty('yaml')
    expect(sentWire).not.toHaveProperty('is_default')
    expect(saved.sha256).toBe('cafebabe5678')
    expect(store.templatesById['xboard'].sha256).toBe('cafebabe5678')
  })

  it('deduplicates concurrent template downloads, guards stale cache writes, and prevents cross-tenant reactivation', async () => {
    const store = useVpnStore()
    const TENANT_B = '65f000000000000000000002'
    const tplV1 = { ...mkServerXboardTemplate(), sha256: 'sha-v1' }
    const tplV2 = { ...mkServerXboardTemplate(), sha256: 'sha-v2' }

    // 1. Concurrent non-force calls deduplicate to a single HTTP GET
    let resolveFirst!: (v: VpnTemplatePayload) => void
    mockApi.get.mockImplementationOnce(
      () => new Promise<VpnTemplatePayload>((r) => { resolveFirst = r }),
    )
    const p1 = store.fetchTemplate(TENANT_ID, 'xboard')
    const p2 = store.fetchTemplate(TENANT_ID, 'full')
    expect(mockApi.get).toHaveBeenCalledTimes(1)
    resolveFirst(tplV1)
    const [r1, r2] = await Promise.all([p1, p2])
    expect(r1.sha256).toBe('sha-v1')
    expect(r2.sha256).toBe('sha-v1')

    // 2. Out-of-order responses: older request resolving after newer forced request MUST NOT overwrite cache
    let resolveOlder!: (v: VpnTemplatePayload) => void
    let resolveNewer!: (v: VpnTemplatePayload) => void
    mockApi.get
      .mockImplementationOnce(() => new Promise<VpnTemplatePayload>((r) => { resolveOlder = r }))
      .mockImplementationOnce(() => new Promise<VpnTemplatePayload>((r) => { resolveNewer = r }))
    const olderP = store.fetchTemplate(TENANT_ID, 'xboard', { force: true })
    const newerP = store.fetchTemplate(TENANT_ID, 'xboard', { force: true })
    resolveNewer(tplV2)
    await newerP
    expect(store.templatesById['xboard'].sha256).toBe('sha-v2')
    resolveOlder(tplV1)
    await olderP
    expect(store.templatesById['xboard'].sha256).toBe('sha-v2')

    // 3. Switching to Tenant B must never be undone by stale Tenant A async template fetches
    mockApi.get.mockResolvedValueOnce(mkTopology({ tenant_id: TENANT_B, profile: null }))
    await store.fetchTopology(TENANT_B)
    expect(store.activeTenantId).toBe(TENANT_B)
    expect(store.profile).toBeNull()

    mockApi.get.mockResolvedValueOnce(tplV1)
    await store.fetchTemplate(TENANT_ID, 'xboard', { force: true })
    expect(store.activeTenantId).toBe(TENANT_B)
    expect(store.templatesById['xboard']).toBeUndefined()
  })
})

describe('VpnView & VpnGatewayTab concurrency, tenant isolation, and lifecycle guards', () => {
  const TENANT_A = '65f00000000000000000000a'
  const TENANT_B = '65f00000000000000000000b'
  const vuetify = createVuetify({ components, directives })
  let wrapper: VueWrapper | undefined

  beforeEach(() => {
    vi.clearAllMocks()
    vi.stubGlobal(
      'ResizeObserver',
      class {
        observe() {}
        unobserve() {}
        disconnect() {}
      },
    )
  })

  afterEach(() => {
    wrapper?.unmount()
    wrapper = undefined
    vi.useRealTimers()
    vi.unstubAllGlobals()
  })

  async function mountVpnView(initialTenantId: string) {
    const pinia = createPinia()
    setActivePinia(pinia)
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/tenant/:tenantId/vpn', name: 'vpn', component: { template: '<div />' } }],
    })
    await router.push(`/tenant/${initialTenantId}/vpn`)
    await router.isReady()
    wrapper = mount(VpnView, {
      global: {
        plugins: [pinia, vuetify, router],
        stubs: {
          VpnGatewayTab: true,
          VpnAdminNodesTab: true,
          VpnAdminTransitTab: true,
          VpnAdminGrantsTab: true,
        },
      },
    })
    await flushPromises()
    return { wrapper, router }
  }

  it('resets cleanly to Rust defaults (adblock_enabled=false) when switching to a tenant with no saved profile', async () => {
    const xboardTpl = mkServerXboardTemplate()
    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          profile: {
            route_mode: 'global',
            template_preset: 'xboard',
            group_selections: { 'Anthropic · Claude': '🇯🇵 日本' },
            custom_rules: ['DOMAIN,only-tenant-a.example,DIRECT'],
            adblock_enabled: true,
            cn_bypass: false,
            ipv6_policy: 'dual_stack',
            revision: 7,
          },
        })
      }
      if (path === `/tenant/${TENANT_B}/vpn/topology`) {
        return mkTopology({ tenant_id: TENANT_B, profile: null })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })

    const { wrapper: w, router } = await mountVpnView(TENANT_A)
    const vm = w.vm as unknown as {
      profileDraft: {
        route_mode: string
        adblock_enabled: boolean
        cn_bypass: boolean
        custom_rules: string[]
        group_selections: Record<string, string>
      }
    }
    expect(vm.profileDraft.route_mode).toBe('global')
    expect(vm.profileDraft.adblock_enabled).toBe(true)
    expect(vm.profileDraft.custom_rules).toEqual(['DOMAIN,only-tenant-a.example,DIRECT'])

    // Switch to Tenant B (profile: null) -> MUST reset cleanly, never retain Tenant A's draft!
    await router.push(`/tenant/${TENANT_B}/vpn`)
    await flushPromises()

    expect(vm.profileDraft.route_mode).toBe('rule')
    expect(vm.profileDraft.adblock_enabled).toBe(false)
    expect(vm.profileDraft.cn_bypass).toBe(true)
    expect(vm.profileDraft.custom_rules).toEqual([])
    expect(vm.profileDraft.group_selections).toEqual({})
  })

  it('aborts 409 conflict retry on tenant switch so Tenant A never overwrites Tenant B', async () => {
    const xboardTpl = mkServerXboardTemplate()
    let resolveTopoRetry!: (v: VpnTopologyPayload) => void
    let tenantATopoCalls = 0
    mockApi.get.mockImplementation((path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        tenantATopoCalls += 1
        if (tenantATopoCalls === 1) {
          return Promise.resolve(mkTopology({ tenant_id: TENANT_A }))
        }
        return new Promise<VpnTopologyPayload>((r) => {
          resolveTopoRetry = r
        })
      }
      if (path === `/tenant/${TENANT_B}/vpn/topology`) {
        return Promise.resolve(mkTopology({ tenant_id: TENANT_B, profile: null }))
      }
      if (path.endsWith('/vpn/templates')) return Promise.resolve({ templates: [] })
      if (path.includes('/vpn/templates/')) return Promise.resolve(xboardTpl)
      return Promise.resolve({})
    })

    // First PUT returns 409 Conflict
    mockApi.put.mockRejectedValueOnce(Object.assign(new Error('conflict'), { status: 409 }))

    const { wrapper: w, router } = await mountVpnView(TENANT_A)
    const vm = w.vm as unknown as { onRouteModeChange: (m: 'global') => void }
    vm.onRouteModeChange('global')
    await flushPromises()

    expect(mockApi.put).toHaveBeenCalledTimes(1)
    expect(mockApi.put).toHaveBeenLastCalledWith(`/tenant/${TENANT_A}/vpn/profile`, expect.anything())

    // Switch tenant while 409 retry topology fetch is still in-flight!
    await router.push(`/tenant/${TENANT_B}/vpn`)
    await flushPromises()

    // Now resolve the old Tenant A topology fetch
    resolveTopoRetry(mkTopology({ tenant_id: TENANT_A }))
    await flushPromises()

    // Must NEVER issue a second PUT (neither to Tenant B nor to Tenant A)!
    expect(mockApi.put).toHaveBeenCalledTimes(1)
  })

  it('coalesces overlapping autosaves on 409 retry and flushes only the latest intended draft', async () => {
    const xboardTpl = mkServerXboardTemplate()
    let rejectFirstPut!: (err: unknown) => void
    let topoCalls = 0
    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        topoCalls += 1
        return mkTopology({
          tenant_id: TENANT_A,
          profile: {
            route_mode: 'rule',
            template_preset: 'xboard',
            group_selections: { 'Anthropic · Claude': '🇯🇵 日本' },
            custom_rules: [],
            adblock_enabled: false,
            cn_bypass: topoCalls === 1 ? true : false, // another device toggled cn_bypass at rev 3
            ipv6_policy: 'prefer_ipv4',
            revision: topoCalls === 1 ? 2 : 3,
          },
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })

    mockApi.put
      .mockImplementationOnce(
        () =>
          new Promise((_, reject) => {
            rejectFirstPut = reject
          }),
      )
      .mockImplementationOnce(async (_url, body) => ({
        ...(body as Record<string, unknown>),
        revision: 4,
      }))

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const vm = w.vm as unknown as {
      onRouteModeChange: (m: 'rule' | 'global' | 'direct') => void
      onGroupSelectionsChange: (s: Record<string, string>) => void
    }

    // Edit 1 starts in-flight PUT #1
    vm.onRouteModeChange('global')
    await flushPromises()
    expect(mockApi.put).toHaveBeenCalledTimes(1)

    // Edit 2 arrives while PUT #1 is still in-flight!
    vm.onRouteModeChange('direct')
    vm.onGroupSelectionsChange({ 'Anthropic · Claude': 'DIRECT' })
    await flushPromises()
    // Must stay serialized (still only 1 PUT in-flight!)
    expect(mockApi.put).toHaveBeenCalledTimes(1)

    // PUT #1 fails with 409 -> must abandon Edit-1-only draft and flush merged Edit 2 at rev 3!
    rejectFirstPut(Object.assign(new Error('conflict'), { status: 409 }))
    await flushPromises()

    expect(mockApi.put).toHaveBeenCalledTimes(2)
    expect(mockApi.put).toHaveBeenNthCalledWith(
      2,
      `/tenant/${TENANT_A}/vpn/profile`,
      expect.objectContaining({
        route_mode: 'direct',
        group_selections: { 'Anthropic · Claude': 'DIRECT' },
        cn_bypass: false, // preserved remote rev-3 change!
        expected_revision: 3,
      }),
    )
  })

  it('hydrates gateway template on load, preserves dirty edits across reselect/poll, and stops timers after unmount', async () => {
    vi.useFakeTimers()
    const pinia = createPinia()
    setActivePinia(pinia)
    const store = useVpnStore()
    const xboardTpl = mkServerXboardTemplate()

    mockApi.get.mockResolvedValueOnce(
      mkTopology({
        tenant_id: TENANT_A,
        manageable_gateways: [
          {
            agent_id: 'gw-1',
            name: 'router-1',
            online: true,
            enabled: true,
            gateway_mode: 'router_mix',
            desired_rev: 5,
            applied_rev: 4,
            apply_state: 'pending',
          },
          {
            agent_id: 'gw-2',
            name: 'router-2',
            online: true,
            enabled: false,
            gateway_mode: 'off',
            desired_rev: 1,
            applied_rev: 1,
            apply_state: 'applied',
          },
        ],
      }),
    )
    await store.fetchTopology(TENANT_A)
    mockApi.get.mockReset()

    let resolvePendingPoll!: (v: VpnGatewayStatusResponse) => void
    let gw1FetchCount = 0
    mockApi.get.mockImplementation((path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/gateway/gw-1`) {
        gw1FetchCount += 1
        if (gw1FetchCount === 3) {
          // 3rd fetch (triggered by converge poll timer) stays pending until after unmount
          return new Promise<VpnGatewayStatusResponse>((r) => {
            resolvePendingPoll = r
          })
        }
        return Promise.resolve(
          mkGatewayStatus({
            tenant_id: TENANT_A,
            agent_id: 'gw-1',
            template_preset: 'xboard',
            desired_rev: 5,
            applied_rev: 4,
            apply_state: 'pending',
            dns_port: 5353,
          }),
        )
      }
      if (path === `/tenant/${TENANT_A}/vpn/gateway/gw-2`) {
        return Promise.resolve(
          mkGatewayStatus({
            tenant_id: TENANT_A,
            agent_id: 'gw-2',
            template_preset: 'none',
            desired_rev: 1,
            applied_rev: 1,
            apply_state: 'applied',
          }),
        )
      }
      if (path === `/tenant/${TENANT_A}/vpn/templates/xboard`) {
        return Promise.resolve(xboardTpl)
      }
      return Promise.resolve({})
    })

    wrapper = mount(VpnGatewayTab, {
      props: { tenantId: TENANT_A },
      global: { plugins: [pinia, vuetify] },
    })
    await flushPromises()

    // 1. Selected gateway's `xboard` template MUST be fetched on initial hydration!
    expect(mockApi.get).toHaveBeenCalledWith(`/tenant/${TENANT_A}/vpn/templates/xboard`)
    expect(store.templatesById['xboard']?.sha256).toBe(xboardTpl.sha256)

    // 2. Edit gateway draft -> dirty flag protects edits across switching to gw-2 and back to gw-1
    const vm = wrapper.vm as unknown as {
      selectedAgentId: string
      activeDraft: { dns_port: number; dirty: boolean } | null
      markDraftDirty: () => void
    }
    expect(vm.activeDraft?.dns_port).toBe(5353)
    vm.activeDraft!.dns_port = 5354
    vm.markDraftDirty()
    expect(vm.activeDraft?.dirty).toBe(true)

    vm.selectedAgentId = 'gw-2'
    await flushPromises()
    vm.selectedAgentId = 'gw-1'
    await flushPromises()
    expect(vm.activeDraft?.dns_port).toBe(5354)
    expect(vm.activeDraft?.dirty).toBe(true)

    // 3. Advance timer to trigger 3rd fetchGateway (pending), then UNMOUNT BEFORE it resolves!
    await vi.advanceTimersByTimeAsync(3000)
    expect(gw1FetchCount).toBe(3)
    wrapper.unmount()
    wrapper = undefined

    // Resolving the in-flight poll after unmount MUST NOT schedule any new timer!
    resolvePendingPoll(
      mkGatewayStatus({
        tenant_id: TENANT_A,
        agent_id: 'gw-1',
        desired_rev: 5,
        applied_rev: 4,
        apply_state: 'pending',
      }),
    )
    await flushPromises()
    await vi.advanceTimersByTimeAsync(10_000)
    expect(gw1FetchCount).toBe(3)
  })
})
