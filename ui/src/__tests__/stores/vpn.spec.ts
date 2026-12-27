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
  DELAY_TESTING_SENTINEL,
  GROUP_ADBLOCK,
  GROUP_AUTO_SELECT,
  GROUP_DOMESTIC,
  GROUP_FAILOVER,
  GROUP_FINAL,
  GROUP_LOAD_BALANCE,
  GROUP_NODE_SELECT,
  GROUP_SHARED_AUTH,
  buildVisibleTemplateGroups,
  calibrateVpnNodeQuota,
  classifyProxyDelay,
  compareXboardNodeNames,
  evaluateVpnRuleMatch,
  extractVpnRuleProviders,
  formatMultiplierBadge,
  formatTrafficBytes,
  isPresetProxyName,
  normalizeTemplatePreset,
  proxyDelayTier,
  sortXboardSelectMembers,
  validateVpnCustomRuleLine,
  type VpnGatewayProbeAnswer,
  type VpnGatewayStatusResponse,
  type VpnNodeCapacity,
  type VpnTemplatePayload,
  type VpnTopologyPayload,
} from '@/api/vpn'
import { useVpnStore } from '@/stores/vpn'
import { useAuthStore } from '@/stores/auth'
import VpnView from '@/views/vpn/VpnView.vue'
import VpnGatewayTab from '@/views/vpn/VpnGatewayTab.vue'
import VpnAdminGrantsTab from '@/views/vpn/VpnAdminGrantsTab.vue'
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
    expect(sharedAuth?.options).toEqual(['📍 jp-tokyo-01', 'DIRECT'])
    expect(sharedAuth?.options).not.toContain(GROUP_NODE_SELECT)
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

    // manual_only group offers concrete fixed exits + optional DIRECT/REJECT and NEVER auto-switching groups
    const locked = groups.find((g) => g.name === 'Locked Manual Group')
    expect(locked?.manualOnly).toBe(true)
    expect(locked?.options).toEqual(['📍 jp-osaka-02', '📍 jp-tokyo-01', 'REJECT', 'DIRECT'])
    expect(locked?.options).not.toContain(GROUP_NODE_SELECT)
    expect(locked?.options).not.toContain(GROUP_AUTO_SELECT)
    expect(locked?.options).not.toContain('🇯🇵 日本')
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

  async function mountVpnView(
    initialTenantId: string,
    opts: { stubAdminNodes?: boolean; superAdmin?: boolean } = {},
  ) {
    const pinia = createPinia()
    setActivePinia(pinia)
    if (opts.superAdmin) {
      const auth = useAuthStore()
      auth.user = {
        id: 'u-admin',
        email: 'admin@example.test',
        username: 'admin',
        display_name: 'Admin',
        is_platform_admin: true,
      } as never
      auth.platformActive = true
      auth.platformAccess = {
        eligible: true,
        tenant_id: initialTenantId,
        paired: true,
        active: true,
        expires_at: Math.floor(Date.now() / 1000) + 86_400,
        trusted_workspace: true,
      }
    }
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/tenant/:tenantId/vpn', name: 'vpn', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/devices/:agentId/vpn', name: 'device-vpn', component: { template: '<div />' } },
      ],
    })
    await router.push(`/tenant/${initialTenantId}/vpn`)
    await router.isReady()
    wrapper = mount(VpnView, {
      global: {
        plugins: [pinia, vuetify, router],
        stubs: {
          VpnGatewayTab: true,
          VpnDevicePanelsTab: true,
          ...(opts.stubAdminNodes === false ? {} : { VpnAdminNodesTab: true }),
          VpnAdminTransitTab: true,
          VpnAdminMatrixTab: true,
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

  it('shows exact 5 tabs for non-admins, removes Routing Template from Home/Settings, and hides Router Gateways when empty', async () => {
    const xboardTpl = mkServerXboardTemplate()
    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          is_admin: false,
          client_region_code: 'CN',
          manageable_gateways: [],
          entries: [
            {
              node_id: 'entry-gz',
              agent_id: 'a-gz',
              name: 'po0-gz',
              overlay_ip: '100.64.0.20',
              role: 'entry',
              region: 'CN',
              online: true,
              endpoints: [{ protocol: 'vless_reality', port: 443 }],
            },
          ],
          active_path: {
            exit_id: 'exit-jp',
            entry_id: 'entry-gz',
            entry_name: 'po0-gz',
            protocol: 'vless_reality',
            rtt_ms: 32,
            mode: 'relay',
            traffic_class: 'interactive',
          },
          usage: {
            speed_limit_mbps: 200,
            traffic_quota_bytes: 100 * BYTES_PER_GB,
            traffic_used_bytes: 15 * BYTES_PER_GB,
            traffic_reset_day: 1,
            next_reset_at_ms: 1_900_000_000_000,
            device_limit: 5,
            active_devices: 2,
            suspended: false,
            quota_exceeded: false,
          },
        })
      }
      if (path.endsWith('/vpn/templates')) {
        return {
          templates: [
            {
              id: 'xboard',
              name: 'XBoard 完整分组',
              description: 'Server-hosted template',
              group_count: 5,
              rule_count: 6,
              sha256: xboardTpl.sha256,
              is_default: true,
              is_builtin: false,
            },
          ],
        }
      }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const vm = w.vm as unknown as {
      activeTab: 'home' | 'proxies' | 'connections' | 'rules' | 'settings' | 'admin'
    }

    // 1. Exact 5 tabs visible for non-admins; NO Admin tab!
    expect(w.find('[data-testid="vpn-tab-home"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-tab-proxies"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-tab-connections"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-tab-rules"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-tab-settings"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-tab-admin"]').exists()).toBe(false)

    // 2. Home Clean Top-Left Current Proxy Card: crisp header + inline selectors + Core Engine row, ZERO raw exit/zone/entry clutter!
    const homeModeCard = w.find('[data-testid="vpn-home-mode-card"]')
    expect(homeModeCard.exists()).toBe(true)
    expect(homeModeCard.find('[data-testid="vpn-home-core-engine-row"]').exists()).toBe(true)
    expect(homeModeCard.find('[data-testid="vpn-active-path-card"]').exists()).toBe(false)
    expect(homeModeCard.text()).not.toContain('po0-gz')
    expect(homeModeCard.text()).not.toContain('MHVF')
    expect(w.find('[data-testid="vpn-client-zone-badge"]').text()).toContain('CN Zone')
    expect(w.find('[data-testid="vpn-quota-bar"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-throughput-sparkline"] svg').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-home-kpi-grid"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-active-path-rtt"]').text()).toContain('32 ms')
    expect(w.find('[data-testid="vpn-home-smart-route-card"]').exists()).toBe(false)
    expect(w.find('[data-testid="vpn-entry-pool"]').exists()).toBe(false)
    expect(w.find('[data-testid="vpn-home-site-test-card"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-home-exit-geo-summary"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-home-network-card"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-home-template-link"]').text()).toContain('Smart Groups')
    expect(w.find('[data-testid="vpn-home-open-proxies-btn"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-home-test-all-btn"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-template-switcher"]').exists()).toBe(false)
    expect(w.text()).not.toContain('po0-gz')

    // 2b. Connections hides Multi-Entry Load Balancing and entry node names from ordinary users
    vm.activeTab = 'connections'
    await flushPromises()
    expect(w.find('[data-testid="vpn-connections-entry-loads"]').exists()).toBe(false)
    expect(w.find('[data-testid="vpn-active-path-card"]').text()).toContain('jp-tokyo-01')
    expect(w.text()).not.toContain('po0-gz')

    // 3. Settings is 100% pure client preferences + diagnostics defaults: NO templates, NO admin, NO gateways when empty
    vm.activeTab = 'settings'
    await flushPromises()
    expect(w.find('[data-testid="vpn-settings-preferences-card"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-settings-diagnostics-card"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-setting-unified-delay"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-setting-tcp-concurrent"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-setting-dns-fakeip"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-settings-gateways-card"]').exists()).toBe(false)
    expect(w.find('[data-testid="vpn-template-switcher"]').exists()).toBe(false)
    expect(w.find('[data-testid="vpn-admin-panel"]').exists()).toBe(false)
    expect(w.find('[data-testid="vpn-admin-template-editor"]').exists()).toBe(false)
  })

  it('shows 6th Admin tab with 4 sub-tabs for VPN admins and auto-resets tab when admin flips false', async () => {
    const xboardTpl = mkServerXboardTemplate()
    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          is_admin: true,
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      if (path.endsWith('/vpn/admin/nodes')) return { nodes: [] }
      if (path.endsWith('/vpn/admin/grants')) return { members: [] }
      if (path.endsWith('/vpn/admin/transit-policies')) return { policies: [] }
      return {}
    })

    const { wrapper: w } = await mountVpnView(TENANT_A, { superAdmin: true })
    const auth = useAuthStore()
    const vm = w.vm as unknown as {
      superAdminTab: 'matrix' | 'subscriptions' | 'policies' | 'devices'
      saPoliciesSub: 'groups' | 'templates' | 'transit'
    }

    // PersonalWeb Super-Admin renders directly as the 4-tab Global VPN Super-Admin Console (ZERO personal tabs)
    expect(w.find('[data-testid="vpn-superadmin-console"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-sa-tab-matrix"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-sa-tab-subscriptions"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-sa-tab-policies"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-sa-tab-devices"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-tab-home"]').exists()).toBe(false)

    vm.superAdminTab = 'policies'
    vm.saPoliciesSub = 'templates'
    await flushPromises()
    expect(w.find('[data-testid="vpn-admin-templates-panel"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-admin-template-editor"]').exists()).toBe(true)

    // Leaving trusted_workspace switches cleanly to Personal mode with ZERO Admin tab
    auth.platformActive = false
    await flushPromises()
    expect(w.find('[data-testid="vpn-superadmin-console"]').exists()).toBe(false)
    expect(w.find('[data-testid="vpn-personal-console"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-tab-admin"]').exists()).toBe(false)
  })

  it('switches Proxies toolbar cleanly between Single (none) and Smart Groups (xboard), displays sha + sync, and renders Connections traffic classes & entry loads', async () => {
    const xboardTpl = mkServerXboardTemplate()
    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          is_admin: false,
          client_region_code: 'CN',
          entries: [
            {
              node_id: 'entry-gz',
              agent_id: 'a-gz',
              name: 'po0-gz',
              overlay_ip: '100.64.0.20',
              role: 'entry',
              region: 'CN',
              online: true,
              endpoints: [{ protocol: 'vless_reality', port: 443 }],
            },
          ],
          entry_loads: [
            {
              entry_node_id: 'entry-gz',
              name: 'po0-gz',
              region: 'CN',
              online: true,
              active_flows: 14,
              rtt_ms: 28,
              load_ratio: 0.42,
            },
          ],
          active_paths: [
            {
              group: GROUP_NODE_SELECT,
              target: 'jp-tokyo-01',
              exit_node_id: 'exit-jp',
              entry_node_id: 'entry-gz',
              entry_name: 'po0-gz',
              transport: 'vless_reality',
              rtt_ms: 35,
              healthy: true,
              traffic_class: 'interactive',
            },
            {
              group: 'Media',
              target: 'jp-tokyo-01',
              exit_node_id: 'exit-jp',
              entry_node_id: 'entry-gz',
              entry_name: 'po0-gz',
              transport: 'hysteria2',
              rtt_ms: 48,
              healthy: true,
              traffic_class: 'bulk',
            },
          ],
        })
      }
      if (path.endsWith('/vpn/templates')) {
        return {
          templates: [
            {
              id: 'xboard',
              name: 'XBoard 完整分组',
              description: 'Hosted template',
              group_count: 5,
              rule_count: 6,
              sha256: xboardTpl.sha256,
              is_default: true,
              is_builtin: false,
            },
          ],
        }
      }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })
    mockApi.put.mockImplementation(async (_url, body) => ({
      ...(body as Record<string, unknown>),
      revision: 3,
    }))

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const vm = w.vm as unknown as {
      activeTab: 'home' | 'proxies' | 'connections' | 'rules' | 'settings' | 'admin'
      profileDraft: { template_preset: string }
    }

    // 1. Proxies tab: friendly labels ("Single" & "Smart Groups"), NO raw "XBoard" or "No Groups", plus #sha & Sync
    vm.activeTab = 'proxies'
    await flushPromises()
    const switcher = w.find('[data-testid="vpn-template-switcher"]')
    expect(switcher.exists()).toBe(true)
    expect(w.find('[data-testid="vpn-template-btn-none"]').text()).toBe('Single')
    expect(w.find('[data-testid="vpn-template-btn-xboard"]').text()).toBe('Smart Groups')
    expect(switcher.text()).not.toContain('XBoard')
    expect(switcher.text()).not.toContain('No Groups')
    expect(w.find('[data-testid="vpn-proxies-template-sha"]').text()).toBe('#deadbeef')
    expect(w.find('[data-testid="vpn-proxies-sync-template-btn"]').exists()).toBe(true)

    // Clicking Single (`none`) updates profileDraft & saves template_preset = 'none'
    await w.find('[data-testid="vpn-template-btn-none"]').trigger('click')
    await flushPromises()
    expect(vm.profileDraft.template_preset).toBe('none')
    expect(mockApi.put).toHaveBeenLastCalledWith(
      `/tenant/${TENANT_A}/vpn/profile`,
      expect.objectContaining({ template_preset: 'none' }),
    )

    // Clicking Smart Groups (`xboard`) switches back cleanly
    await w.find('[data-testid="vpn-template-btn-xboard"]').trigger('click')
    await flushPromises()
    expect(vm.profileDraft.template_preset).toBe('xboard')

    // Clicking Sync Template refreshes template from server
    const getCallsBefore = mockApi.get.mock.calls.length
    await w.find('[data-testid="vpn-proxies-sync-template-btn"]').trigger('click')
    await flushPromises()
    expect(mockApi.get.mock.calls.length).toBeGreaterThan(getCallsBefore)

    // 2. Connections tab: non-admins see traffic_class badges on Active Paths, NEVER Multi-Entry Load Balancing
    vm.activeTab = 'connections'
    await flushPromises()
    expect(w.find('[data-testid="vpn-connections-entry-loads"]').exists()).toBe(false)
    expect(w.text()).not.toContain('po0-gz')
    const classBadges = w.findAll('[data-testid="vpn-path-traffic-class"]').map((n) => n.text())
    expect(classBadges).toContain('Interactive')
    expect(classBadges).toContain('Bulk')
  })

  it('parses canonical Rust LocalVpnEntryLoad without treating total_flows as active load and renders realtime_udp badge', async () => {
    const xboardTpl = mkServerXboardTemplate()
    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          is_admin: false,
          client_region_code: 'CN',
          entries: [
            {
              node_id: 'entry-idle',
              agent_id: 'a-idle',
              name: 'po-idle-cn',
              overlay_ip: '100.64.0.21',
              role: 'entry',
              region: 'CN',
              online: true,
              endpoints: [{ protocol: 'vless_reality', port: 443 }],
            },
            {
              node_id: 'entry-active',
              agent_id: 'a-active',
              name: 'po-active-cn',
              overlay_ip: '100.64.0.22',
              role: 'entry',
              region: 'CN',
              online: true,
              endpoints: [{ protocol: 'hysteria2', port: 8443 }],
            },
          ],
          entry_loads: [
            {
              entry_id: 'entry-idle',
              entry_name: 'po-idle-cn',
              zone: 'CN',
              protocol: 'vless_reality',
              active_interactive: 0,
              active_bulk: 0,
              active_udp: 0,
              total_flows: 99,
              rtt_ms: 22,
              healthy: true,
              bytes_tx: 4096,
              bytes_rx: 8192,
            },
            {
              entry_id: 'entry-active',
              entry_name: 'po-active-cn',
              zone: 'CN',
              protocol: 'hysteria2',
              active_interactive: 3,
              active_bulk: 1,
              active_udp: 2,
              total_flows: 42,
              rtt_ms: 18,
              healthy: true,
            },
            {
              entry_id: 'entry-cumulative-only',
              entry_name: 'po-cum-only',
              zone: 'JP',
              total_flows: 99,
              healthy: true,
            },
          ],
          active_paths: [
            {
              group: GROUP_NODE_SELECT,
              target: 'jp-tokyo-01',
              exit_node_id: 'exit-jp',
              entry_node_id: 'entry-active',
              entry_name: 'po-active-cn',
              transport: 'hysteria2',
              rtt_ms: 29,
              healthy: true,
              traffic_class: 'realtime_udp',
              active_flows: 2,
            },
          ],
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const store = useVpnStore()
    const vm = w.vm as unknown as {
      activeTab: 'home' | 'proxies' | 'connections' | 'rules' | 'settings' | 'admin'
    }

    const idleEntry = store.entryLoads.find((e) => e.node_id === 'entry-idle')
    const activeEntry = store.entryLoads.find((e) => e.node_id === 'entry-active')
    const cumOnlyEntry = store.entryLoads.find((e) => e.node_id === 'entry-cumulative-only')

    // Idle entry with total_flows: 99 MUST yield 0 active load (NEVER 99!)
    expect(idleEntry).toBeDefined()
    expect(idleEntry?.name).toBe('po-idle-cn')
    expect(idleEntry?.region).toBe('CN')
    expect(idleEntry?.activeFlows).toBe(0)
    expect(idleEntry?.loadPercent).toBe(0)
    expect(idleEntry?.totalFlows).toBe(99)
    expect(idleEntry?.bytesTx).toBe(4096)
    expect(idleEntry?.bytesRx).toBe(8192)

    // Active entry computes sum of per-class active counts (3 + 1 + 2 = 6), 100% of active load
    expect(activeEntry?.activeFlows).toBe(6)
    expect(activeEntry?.interactiveFlows).toBe(3)
    expect(activeEntry?.bulkFlows).toBe(1)
    expect(activeEntry?.udpFlows).toBe(2)
    expect(activeEntry?.loadPercent).toBe(100)
    expect(activeEntry?.totalFlows).toBe(42)

    // Cumulative-only record without active counts MUST NOT turn total_flows into activeFlows
    expect(cumOnlyEntry?.activeFlows).toBeNull()
    expect(cumOnlyEntry?.totalFlows).toBe(99)

    // Connections tab: ordinary user sees UDP badge for `realtime_udp` and NO Multi-Entry Load Balancing
    vm.activeTab = 'connections'
    await flushPromises()
    expect(w.find('[data-testid="vpn-connections-entry-loads"]').exists()).toBe(false)
    expect(w.text()).not.toContain('po-idle-cn')
    expect(w.text()).not.toContain('po-active-cn')

    const classBadge = w.find('[data-testid="vpn-path-traffic-class"]')
    expect(classBadge.exists()).toBe(true)
    expect(classBadge.text()).toBe('UDP')
    expect(classBadge.text()).not.toContain('realtime_udp')

    // Strict 8.0 role separation: in personal mode (`!isSuperAdminWorkspace`),
    // even when `topology.is_admin === true`, Connections MUST NOT reveal admin-only
    // Multi-Entry Load Balancing or internal entry nodes!
    store.topology = { ...store.topology!, is_admin: true }
    await flushPromises()
    expect(w.find('[data-testid="vpn-connections-entry-loads"]').exists()).toBe(false)
    expect(w.text()).not.toContain('po-idle-cn')
    expect(w.text()).not.toContain('po-active-cn')
  })

  it('clears adminTemplateDraft.raw_yaml on selectTemplateForEdit, tenant switch, and admin revocation, and purges cached admin state', async () => {
    const xboardTpl = mkServerXboardTemplate()
    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({ tenant_id: TENANT_A, is_admin: true })
      }
      if (path === `/tenant/${TENANT_B}/vpn/topology`) {
        return mkTopology({ tenant_id: TENANT_B, is_admin: true })
      }
      if (path.endsWith('/vpn/templates')) {
        return {
          templates: [
            {
              id: 'xboard',
              name: 'Smart Groups',
              description: 'Default template',
              group_count: 5,
              rule_count: 6,
              sha256: xboardTpl.sha256,
              is_default: true,
            },
            {
              id: 'corp-strict',
              name: 'Corp Strict',
              description: 'Corporate template',
              group_count: 3,
              rule_count: 10,
              sha256: 'feedface1234',
              is_default: false,
            },
          ],
        }
      }
      if (path.includes('/vpn/templates/')) return xboardTpl
      if (path.endsWith('/vpn/admin/nodes')) {
        return {
          nodes: [
            {
              node_id: 'exit-jp',
              name: 'jp-tokyo-01',
              overlay_ip: '100.64.0.10',
              online: true,
              is_exit_node: true,
              vpn_role: 'exit',
              vpn_endpoints: [],
              enabled_protocols: [],
              has_reality_key: false,
              has_ss2022_psk: false,
              has_hysteria2_obfs: false,
            },
          ],
        }
      }
      if (path.endsWith('/vpn/admin/grants')) return { members: [] }
      if (path.endsWith('/vpn/admin/transit-policies')) return { policies: [] }
      return {}
    })

    const { wrapper: w, router } = await mountVpnView(TENANT_A, { superAdmin: true })
    const auth = useAuthStore()
    const store = useVpnStore()
    const vm = w.vm as unknown as {
      superAdminTab: 'matrix' | 'subscriptions' | 'policies' | 'devices'
      saPoliciesSub: 'groups' | 'templates' | 'transit'
      adminTemplateDraft: { id: string; name: string; description: string; raw_yaml: string }
    }

    expect(store.adminNodes).toHaveLength(1)
    vm.superAdminTab = 'policies'
    vm.saPoliciesSub = 'templates'
    await flushPromises()

    // Draft YAML for Template A (`xboard`)
    vm.adminTemplateDraft.id = 'xboard'
    vm.adminTemplateDraft.raw_yaml = 'rules:\n  - DOMAIN,a.example,DIRECT\n'
    await flushPromises()
    expect(w.find('[data-testid="vpn-admin-template-upload-btn"]').attributes('disabled')).toBeUndefined()

    // Click Edit on Template B (`corp-strict`) -> raw_yaml MUST be cleared & Upload button disabled!
    await w.find('[data-testid="vpn-admin-template-edit-corp-strict"]').trigger('click')
    await flushPromises()
    expect(vm.adminTemplateDraft.id).toBe('corp-strict')
    expect(vm.adminTemplateDraft.raw_yaml).toBe('')
    expect(w.find('[data-testid="vpn-admin-template-upload-btn"]').attributes('disabled')).toBeDefined()

    // Put YAML in draft, then switch tenant -> draft MUST reset cleanly!
    vm.adminTemplateDraft.raw_yaml = 'rules:\n  - DOMAIN,tenant-a-only.example,DIRECT\n'
    await router.push(`/tenant/${TENANT_B}/vpn`)
    await flushPromises()
    expect(vm.adminTemplateDraft.id).toBe('xboard')
    expect(vm.adminTemplateDraft.raw_yaml).toBe('')

    // Put YAML in draft, then revoke super-admin workspace -> draft resets AND cached admin arrays clear!
    vm.adminTemplateDraft.raw_yaml = 'rules:\n  - MATCH,DIRECT\n'
    expect(store.adminNodes).toHaveLength(1)
    auth.platformActive = false
    await flushPromises()
    expect(vm.adminTemplateDraft.raw_yaml).toBe('')
    expect(store.adminNodes).toEqual([])

    // Async role flip during loadAll() awaiting templates -> must skip fetchAdminData & keep admin state clear!
    let resolveTemplates!: (v: unknown) => void
    const adminNodeCallsBefore = mockApi.get.mock.calls.filter(([p]) =>
      String(p).endsWith('/vpn/admin/nodes'),
    ).length
    mockApi.get.mockImplementation((path: string) => {
      if (path === `/tenant/${TENANT_B}/vpn/topology`) {
        return Promise.resolve(mkTopology({ tenant_id: TENANT_B, is_admin: true }))
      }
      if (path.endsWith('/vpn/templates')) {
        return new Promise((r) => {
          resolveTemplates = r
        })
      }
      if (path.includes('/vpn/templates/')) return Promise.resolve(xboardTpl)
      return Promise.resolve({})
    })
    const refreshP = (w.vm as unknown as { refreshAll: () => Promise<void> }).refreshAll()
    await flushPromises()
    // Revoke admin while fetchTemplates is still in-flight
    store.topology = { ...store.topology!, is_admin: false }
    resolveTemplates({ templates: [] })
    await refreshP
    await flushPromises()
    const adminNodeCallsAfter = mockApi.get.mock.calls.filter(([p]) =>
      String(p).endsWith('/vpn/admin/nodes'),
    ).length
    expect(adminNodeCallsAfter).toBe(adminNodeCallsBefore)
    expect(store.adminNodes).toEqual([])
  })

  it('keeps throughputSamples strictly in bytes/sec, matches homeEntryPool counter to displayed rows, and gates Test All on online gateway', async () => {
    const xboardTpl = mkServerXboardTemplate()
    let resolveProbe!: (v: unknown) => void
    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          client_region_code: 'CN',
          manageable_gateways: [], // No manageable gateways -> Test All MUST be disabled
          entries: [
            {
              node_id: 'entry-cn-off',
              agent_id: 'a-cn',
              name: 'po-cn-offline',
              overlay_ip: '100.64.0.21',
              role: 'entry',
              region: 'CN',
              online: false,
              endpoints: [],
            },
            {
              node_id: 'entry-jp-on',
              agent_id: 'a-jp',
              name: 'po-jp-online',
              overlay_ip: '100.64.0.22',
              role: 'entry',
              region: 'JP',
              online: true,
              endpoints: [],
            },
          ],
          usage: {
            speed_limit_mbps: null,
            traffic_quota_bytes: 100 * BYTES_PER_GB,
            traffic_used_bytes: 25 * BYTES_PER_GB,
            traffic_reset_day: 1,
            next_reset_at_ms: 1_900_000_000_000,
            device_limit: null,
            active_devices: 1,
            suspended: false,
            quota_exceeded: false,
          },
          active_paths: [
            {
              group: GROUP_NODE_SELECT,
              target: 'jp-tokyo-01',
              transport: 'vless_reality',
              rtt_ms: 35,
              healthy: true,
            },
          ],
        })
      }
      if (path === `/tenant/${TENANT_B}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_B,
          tx_bps: 1024,
          rx_bps: 2048,
          manageable_gateways: [
            {
              agent_id: 'gw-b',
              name: 'router-b',
              online: true,
              enabled: true,
              gateway_mode: 'router_mix',
              desired_rev: 1,
              applied_rev: 1,
              apply_state: 'applied',
            },
          ],
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })

    const { wrapper: w, router } = await mountVpnView(TENANT_A)
    const store = useVpnStore()
    const vm = w.vm as unknown as {
      throughputSamples: number[]
      probingAll: boolean
      testAllProxies: () => Promise<void>
    }

    // 1. P2-7: No live bps -> throughputSamples MUST stay empty (NEVER polluted with 25 GB or activePaths.length!)
    expect(vm.throughputSamples).toEqual([])

    // Inject live bytes/sec updates -> strictly records tx_bps + rx_bps
    store.topology = { ...store.topology!, tx_bps: 500, rx_bps: 1500 }
    await flushPromises()
    store.topology = { ...store.topology!, tx_bps: 1000, rx_bps: 3000 }
    await flushPromises()
    expect(vm.throughputSamples).toEqual([2000, 4000])

    // 2. Non-admin Home MUST NOT render entry pool or entry node names
    expect(w.find('[data-testid="vpn-home-smart-route-card"]').exists()).toBe(false)
    expect(w.find('[data-testid="vpn-entry-pool"]').exists()).toBe(false)
    expect(w.text()).not.toContain('po-cn-offline')
    expect(w.text()).not.toContain('po-jp-online')

    // 3. P2-9: Test All is disabled when no online manageable gateway exists
    expect(w.find('[data-testid="vpn-home-test-all-btn"]').attributes('disabled')).toBeDefined()
    const getCallsBefore = mockApi.get.mock.calls.length
    await vm.testAllProxies()
    expect(mockApi.get.mock.calls.length).toBe(getCallsBefore)
    expect(mockApi.post).not.toHaveBeenCalled()

    // Switch to Tenant B (has live bps + online gateway) -> throughputSamples resets and starts fresh at 3072!
    await router.push(`/tenant/${TENANT_B}/vpn`)
    await flushPromises()
    expect(vm.throughputSamples).toEqual([3072])
    expect(w.find('[data-testid="vpn-home-test-all-btn"]').attributes('disabled')).toBeUndefined()

    // Start an in-flight probe on Tenant B, then switch back to Tenant A -> probingAll resets immediately!
    mockApi.post.mockImplementationOnce(() => new Promise((r) => { resolveProbe = r }))
    const probeP = vm.testAllProxies()
    expect(vm.probingAll).toBe(true)
    await router.push(`/tenant/${TENANT_A}/vpn`)
    await flushPromises()
    expect(vm.probingAll).toBe(false)
    resolveProbe({ request_id: 'r1', results: [] })
    await probeP
    expect(vm.probingAll).toBe(false)
  })

  it('renders Mihomo core badge, TLS Fallback indicator, and searchable Clash Verge live connections table', async () => {
    const xboardTpl = mkServerXboardTemplate()
    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          core_engine: 'mihomo',
          core_version: '1.19.32',
          core_installed: true,
          tls_fallback_enabled: true,
          live_connections: [
            {
              id: 'conn-1',
              host: 'api.anthropic.com',
              dst_ip: '160.79.104.10',
              dst_port: 443,
              network: 'tcp',
              rule: 'DOMAIN-SUFFIX',
              rule_payload: 'anthropic.com',
              chains: ['Anthropic · Claude', '🇯🇵 日本', 'jp-tokyo-01'],
              upload: 12_288,
              download: 1_048_576,
              start: '2026-12-16T01:00:00Z',
              process: 'claude',
            },
            {
              id: 'conn-2',
              host: '',
              dst_ip: '8.8.8.8',
              dst_port: 53,
              network: 'udp',
              rule: 'MATCH',
              rule_payload: '',
              chains: ['🐟 漏网之鱼', '🚀 节点选择', 'jp-tokyo-01'],
              upload: 512,
              download: 1024,
              start: '2026-12-16T01:01:00Z',
              process: 'systemd-resolved',
            },
          ],
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })
    mockApi.put.mockImplementation(async (_url, body) => ({
      ...(body as Record<string, unknown>),
      revision: 3,
    }))

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const store = useVpnStore()
    const vm = w.vm as unknown as {
      activeTab: 'home' | 'proxies' | 'connections' | 'rules' | 'settings' | 'admin'
      connectionSearch: string
      onTemplatePresetChange: (preset: string) => Promise<void>
    }

    // 1. Home Card shows clean user-facing proxy service status (no internal Mihomo/build tag noise) + TLS Fallback badge
    expect(store.coreInfo.version).toBe('1.19.32')
    expect(store.coreInfo.isCustomTlsFallback).toBe(true)
    expect(w.find('[data-testid="vpn-home-core-badge"]').text()).not.toContain('Mihomo')
    expect(w.find('[data-testid="vpn-home-core-badge"]').text()).toContain('Proxy service ready')
    expect(w.find('[data-testid="vpn-home-tls-fallback-badge"]').text()).toContain('TLS Fallback (🐟 漏网之鱼)')

    // Switching to Single (`none`) hides the Smart Groups TLS Fallback badge
    await vm.onTemplatePresetChange('none')
    await flushPromises()
    expect(w.find('[data-testid="vpn-home-tls-fallback-badge"]').exists()).toBe(false)

    // 2. Connections tab renders searchable Clash Verge live connections table
    expect(store.liveConnections).toHaveLength(2)
    vm.activeTab = 'connections'
    await flushPromises()
    const liveCard = w.find('[data-testid="vpn-live-connections-card"]')
    expect(liveCard.exists()).toBe(true)
    expect(w.findAll('[data-testid="vpn-live-connection-row"]')).toHaveLength(2)
    expect(liveCard.text()).toContain('api.anthropic.com:443')
    expect(liveCard.text()).toContain('DOMAIN-SUFFIX(anthropic.com)')
    expect(liveCard.text()).toContain('Anthropic · Claude → 🇯🇵 日本 → jp-tokyo-01')
    expect(liveCard.text()).toContain('claude')
    expect(liveCard.text()).toContain('8.8.8.8:53')
    expect(liveCard.text()).toContain('🐟 漏网之鱼')

    // Search filters live connections cleanly
    vm.connectionSearch = 'anthropic'
    await flushPromises()
    expect(w.findAll('[data-testid="vpn-live-connection-row"]')).toHaveLength(1)
    expect(liveCard.text()).toContain('api.anthropic.com:443')
    expect(liveCard.text()).not.toContain('8.8.8.8:53')

    // Gateway-sourced telemetry fallback (when topology omits core_version/live_connections/entry_loads)
    store.topology = mkTopology({ tenant_id: TENANT_A })
    mockApi.get.mockResolvedValueOnce(
      mkGatewayStatus({
        tenant_id: TENANT_A,
        agent_id: 'gw-home',
        core_engine: 'mihomo',
        core_version: '1.19.32',
        tls_fallback_enabled: true,
        tx_bps: 4096,
        rx_bps: 8192,
        entry_loads: [
          {
            entry_id: 'entry-gz',
            entry_name: 'po0-gz',
            zone: 'CN',
            active_interactive: 0,
            active_bulk: 0,
            active_udp: 0,
            total_flows: 99,
            rtt_ms: 21,
            healthy: true,
          },
        ],
        live_connections: [
          {
            id: 'gw-conn-1',
            host: 'github.com',
            dst_ip: '140.82.121.4',
            dst_port: 443,
            network: 'tcp',
            rule: 'DOMAIN-SUFFIX',
            rule_payload: 'github.com',
            chains: ['Dev', 'jp-tokyo-01'],
            upload: 2048,
            download: 65536,
            start: '2026-12-16T01:02:00Z',
            process: 'git',
          },
        ],
      }),
    )
    await store.fetchGateway(TENANT_A, 'gw-home')
    await flushPromises()
    expect(store.coreInfo.version).toBe('1.19.32')
    expect(store.entryLoads.find((e) => e.node_id === 'entry-gz')?.activeFlows).toBe(0)
    expect(store.liveConnections).toHaveLength(1)
    expect(store.liveConnections[0].hostPort).toBe('github.com:443')
    expect(store.liveConnections[0].sourceLabel).toBe('home-router')
  })

  it('serializes carrier_config in updateAdminNode, calls calibrate-quota, and parses schedule_hint.hard_exhausted', async () => {
    const store = useVpnStore()
    const capacity: VpnNodeCapacity = {
      priority: 75,
      cpu_cores: 4,
      memory_mb: 8192,
      max_bandwidth_mbps: 1000,
      billing_mode: 'egress_only',
      monthly_quota_bytes: 500 * BYTES_PER_GB,
      quota_reset_day: 15,
      soft_limit_pct: 80,
      hard_limit_pct: 95,
      traffic_policy: 'interactive_only',
    }
    const exhaustedTopo = mkTopology({
      is_admin: true,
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
          schedule_hint: {
            priority: 75,
            traffic_policy: 'interactive_only',
            quota_used_pct: 96,
            soft_limit_pct: 80,
            hard_limit_pct: 95,
            soft_throttled: true,
            hard_exhausted: true,
          },
        },
      ],
    })

    mockApi.get.mockResolvedValueOnce(exhaustedTopo)
    await store.fetchTopology(TENANT_ID)
    expect(store.exits[0].schedule_hint?.hard_exhausted).toBe(true)
    expect(store.exits[0].schedule_hint?.soft_throttled).toBe(true)
    expect(store.exits[0].schedule_hint?.quota_used_pct).toBe(96)

    const savedAdminNode = {
      node_id: 'exit-jp',
      agent_id: 'a-jp',
      name: 'jp-tokyo-01',
      overlay_ip: '100.64.0.10',
      online: true,
      is_exit_node: true,
      vpn_role: 'exit' as const,
      vpn_region: 'JP',
      vpn_region_label: '🇯🇵 日本',
      vpn_endpoints: [],
      enabled_protocols: ['vless_reality'],
      has_reality_key: true,
      has_ss2022_psk: false,
      has_hysteria2_obfs: false,
      carrier_config: capacity,
      carrier_usage: {
        period_start_ms: 1_765_000_000_000,
        used_tx_bytes: 100 * BYTES_PER_GB,
        used_rx_bytes: 200 * BYTES_PER_GB,
        used_bytes_billed: 480 * BYTES_PER_GB,
        calibrated_offset_bytes: 180 * BYTES_PER_GB,
        monthly_quota_bytes: 500 * BYTES_PER_GB,
        used_pct: 96,
        soft_throttled: true,
        hard_exhausted: true,
        days_remaining: 5,
      },
    }

    mockApi.put.mockResolvedValueOnce(savedAdminNode)
    mockApi.get.mockResolvedValueOnce(exhaustedTopo)
    await store.saveAdminNode(TENANT_ID, 'exit-jp', {
      vpn_role: 'exit',
      vpn_region: 'JP',
      carrier_config: capacity,
    })
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_ID}/vpn/admin/nodes/exit-jp`,
      expect.objectContaining({
        vpn_role: 'exit',
        carrier_config: capacity,
      }),
    )
    expect(store.adminNodes[0].carrier_config).toEqual(capacity)
    expect(store.adminNodes[0].carrier_usage?.hard_exhausted).toBe(true)

    // Calibrate quota via direct API helper
    const calibratedNode = {
      ...savedAdminNode,
      carrier_usage: {
        ...savedAdminNode.carrier_usage,
        used_bytes_billed: 120 * BYTES_PER_GB,
        calibrated_offset_bytes: -180 * BYTES_PER_GB,
        used_pct: 24,
        soft_throttled: false,
        hard_exhausted: false,
      },
    }
    mockApi.post.mockResolvedValueOnce(calibratedNode)
    const directRes = await calibrateVpnNodeQuota(TENANT_ID, 'exit-jp', {
      used_bytes_billed: 120 * BYTES_PER_GB,
    })
    expect(mockApi.post).toHaveBeenCalledWith(
      `/tenant/${TENANT_ID}/vpn/admin/nodes/exit-jp/calibrate-quota`,
      { used_bytes_billed: 120 * BYTES_PER_GB },
    )
    expect(directRes.carrier_usage?.used_bytes_billed).toBe(120 * BYTES_PER_GB)

    // Calibrate quota via store action refreshes both admin nodes and topology
    const resetNode = {
      ...savedAdminNode,
      carrier_usage: {
        ...savedAdminNode.carrier_usage,
        used_tx_bytes: 0,
        used_rx_bytes: 0,
        used_bytes_billed: 0,
        calibrated_offset_bytes: 0,
        used_pct: 0,
        soft_throttled: false,
        hard_exhausted: false,
      },
    }
    mockApi.post.mockResolvedValueOnce(resetNode)
    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_ID}/vpn/admin/nodes`) return { nodes: [resetNode] }
      if (path === `/tenant/${TENANT_ID}/vpn/topology`) return mkTopology({ is_admin: true })
      return {}
    })
    await store.calibrateNodeQuota(TENANT_ID, 'exit-jp', { reset: true })
    expect(mockApi.post).toHaveBeenCalledWith(
      `/tenant/${TENANT_ID}/vpn/admin/nodes/exit-jp/calibrate-quota`,
      { reset: true },
    )
    expect(mockApi.get).toHaveBeenCalledWith(`/tenant/${TENANT_ID}/vpn/admin/nodes`)
    expect(mockApi.get).toHaveBeenCalledWith(`/tenant/${TENANT_ID}/vpn/topology`)
    expect(store.adminNodes[0].carrier_usage?.used_bytes_billed).toBe(0)
    expect(store.adminNodes[0].carrier_usage?.hard_exhausted).toBe(false)
    expect(store.exits[0].schedule_hint).toBeUndefined()
  })

  it('renders Quota full chip in Proxies and admin-only Capacity & Carrier Quota panel with validation and calibration', async () => {
    const xboardTpl = mkServerXboardTemplate()
    const adminNode = {
      node_id: 'exit-jp',
      agent_id: 'a-jp',
      name: 'jp-tokyo-01',
      overlay_ip: '100.64.0.10',
      online: true,
      is_exit_node: true,
      vpn_role: 'exit' as const,
      vpn_region: 'JP',
      vpn_region_label: '🇯🇵 日本',
      vpn_public_host: 'jp1.example.com',
      vpn_flow_port: 18443,
      vpn_endpoints: [{ protocol: 'vless_reality', port: 443 }],
      enabled_protocols: ['vless_reality'],
      has_reality_key: true,
      has_ss2022_psk: false,
      has_hysteria2_obfs: false,
      vpn_traffic_multiplier: 1.0,
      carrier_config: {
        priority: 60,
        cpu_cores: 2,
        memory_mb: 4096,
        max_bandwidth_mbps: 500,
        billing_mode: 'bidirectional_2x' as const,
        monthly_quota_bytes: 1000 * BYTES_PER_GB,
        quota_reset_day: 5,
        soft_limit_pct: 80,
        hard_limit_pct: 95,
        traffic_policy: 'all' as const,
      },
      carrier_usage: {
        period_start_ms: 1_765_000_000_000,
        used_tx_bytes: 200 * BYTES_PER_GB,
        used_rx_bytes: 220 * BYTES_PER_GB,
        used_bytes_billed: 840 * BYTES_PER_GB,
        calibrated_offset_bytes: 0,
        monthly_quota_bytes: 1000 * BYTES_PER_GB,
        used_pct: 84,
        soft_throttled: true,
        hard_exhausted: false,
        days_remaining: 9,
      },
    }

    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          is_admin: true,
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
              schedule_hint: {
                hard_exhausted: true,
                soft_throttled: true,
                quota_used_pct: 98,
              },
            },
            {
              node_id: 'exit-sg',
              agent_id: 'a-sg',
              name: 'sg-01',
              overlay_ip: '100.64.0.11',
              role: 'exit',
              region: 'SG',
              region_label: '🇸🇬 新加坡',
              online: true,
              endpoints: [],
              schedule_hint: {
                hard_exhausted: false,
                soft_throttled: false,
                quota_used_pct: 20,
              },
            },
          ],
          regions: [
            { region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['exit-jp'], online_count: 1 },
            { region: 'SG', label: '🇸🇬 新加坡', exit_node_ids: ['exit-sg'], online_count: 1 },
          ],
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      if (path.endsWith('/vpn/admin/nodes')) return { nodes: [adminNode] }
      if (path.endsWith('/vpn/admin/grants')) return { members: [] }
      if (path.endsWith('/vpn/admin/transit-policies')) return { policies: [] }
      return {}
    })

    const { wrapper: w } = await mountVpnView(TENANT_A, { stubAdminNodes: false })
    const auth = useAuthStore()
    const vm = w.vm as unknown as {
      activeTab: 'home' | 'proxies' | 'connections' | 'rules' | 'settings'
      superAdminTab: 'matrix' | 'subscriptions' | 'policies' | 'devices'
      saMatrixSub: 'matrix' | 'nodes'
    }

    // 1. Proxies shows subtle "Quota full" indicator ONLY for hard_exhausted exit (never healthy sg-01)
    vm.activeTab = 'proxies'
    await flushPromises()
    const mainProxyGroup = w
      .findAll('[data-testid]')
      .find((el) => el.attributes('data-testid') === `vpn-proxy-group-${GROUP_NODE_SELECT}`)
    expect(mainProxyGroup).toBeDefined()
    const mainQuotaChips = mainProxyGroup!.findAll('[data-testid="vpn-exit-quota-full"]')
    expect(mainQuotaChips).toHaveLength(1)
    expect(mainQuotaChips[0].text()).toBe('Quota full')
    const allQuotaCards = w
      .findAll('[data-testid="vpn-proxy-node-card"]')
      .filter((c) => c.find('[data-testid="vpn-exit-quota-full"]').exists())
    expect(allQuotaCards.length).toBeGreaterThan(0)
    expect(allQuotaCards.every((c) => c.attributes('data-node-name') === '📍 jp-tokyo-01')).toBe(true)
    expect(w.find('[data-testid="vpn-admin-node-capacity-toggle-exit-jp"]').exists()).toBe(false)

    // 2. Super-Admin -> Matrix & Nodes -> Nodes & Protocols uses compact Master-Detail Card Grid + Slide-Over Detail Drawer
    auth.user = { id: 'u-admin', email: 'a@b', username: 'admin', is_platform_admin: true } as never
    auth.platformActive = true
    auth.platformAccess = {
      eligible: true,
      tenant_id: TENANT_A,
      paired: true,
      active: true,
      expires_at: Math.floor(Date.now() / 1000) + 86_400,
      trusted_workspace: true,
    }
    vm.superAdminTab = 'matrix'
    vm.saMatrixSub = 'nodes'
    await flushPromises()

    const nodeCard = w.find('[data-testid="vpn-admin-node-card-exit-jp"]')
    expect(nodeCard.exists()).toBe(true)
    expect(nodeCard.findAll('input').length).toBe(0)
    expect(w.find('[data-testid="vpn-admin-node-drawer"]').exists()).toBe(false)

    // Clicking the compact server card opens the slide-over Detail Drawer
    await nodeCard.trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="vpn-admin-node-drawer"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-admin-node-capacity-panel-exit-jp"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-admin-node-usage-badge-exit-jp"]').text()).toContain('Soft Throttled')

    // 3. Invalid soft >= hard blocks PUT and surfaces inline validation error
    const softInput = w.find('[data-testid="vpn-admin-node-soft-limit-exit-jp"] input')
    await softInput.setValue('96')
    await w.find('[data-testid="vpn-admin-node-save-exit-jp"]').trigger('click')
    await flushPromises()
    expect(mockApi.put).not.toHaveBeenCalled()
    expect(w.find('[data-testid="vpn-admin-node-error-exit-jp"]').exists()).toBe(true)

    // 4. Fixing soft limit and updating monthly quota GB serializes bytes accurately on save
    await softInput.setValue('80')
    const quotaInput = w.find('[data-testid="vpn-admin-node-quota-gb-exit-jp"] input')
    await quotaInput.setValue('200')
    mockApi.put.mockResolvedValueOnce({
      ...adminNode,
      carrier_config: { ...adminNode.carrier_config, monthly_quota_bytes: 200 * BYTES_PER_GB },
    })
    await w.find('[data-testid="vpn-admin-node-save-exit-jp"]').trigger('click')
    await flushPromises()
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/admin/nodes/exit-jp`,
      expect.objectContaining({
        carrier_config: expect.objectContaining({
          priority: 60,
          cpu_cores: 2,
          memory_mb: 4096,
          max_bandwidth_mbps: 500,
          billing_mode: 'bidirectional_2x',
          monthly_quota_bytes: 200 * BYTES_PER_GB,
          quota_reset_day: 5,
          soft_limit_pct: 80,
          hard_limit_pct: 95,
          traffic_policy: 'all',
        }),
      }),
    )

    // 5. Inline Calibrate Used GB Apply + Reset invoke calibrate-quota endpoint
    mockApi.post.mockResolvedValueOnce({
      ...adminNode,
      carrier_usage: { ...adminNode.carrier_usage, used_bytes_billed: Math.round(12.5 * BYTES_PER_GB) },
    })
    const calInput = w.find('[data-testid="vpn-admin-node-calibrate-input-exit-jp"] input')
    await calInput.setValue('12.5')
    await flushPromises()
    await w.find('[data-testid="vpn-admin-node-calibrate-apply-exit-jp"]').trigger('click')
    await flushPromises()
    expect(mockApi.post).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/admin/nodes/exit-jp/calibrate-quota`,
      { used_bytes_billed: Math.round(12.5 * BYTES_PER_GB) },
    )

    mockApi.post.mockResolvedValueOnce({
      ...adminNode,
      carrier_usage: { ...adminNode.carrier_usage, used_bytes_billed: 0, soft_throttled: false },
    })
    await w.find('[data-testid="vpn-admin-node-calibrate-reset-exit-jp"]').trigger('click')
    await flushPromises()
    expect(mockApi.post).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/admin/nodes/exit-jp/calibrate-quota`,
      { reset: true },
    )
  })

  it('supports Home inline quick group/node switcher, 5-tile website quick check, and strict non-admin entry privacy vs admin multi-zone entry partitioning', async () => {
    const xboardTpl = mkServerXboardTemplate()
    const fetchSpy = vi.fn().mockResolvedValue({ ok: true })
    vi.stubGlobal('fetch', fetchSpy)

    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          is_admin: false,
          client_region_code: 'US',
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
              endpoints: [{ protocol: 'vless_reality', port: 443 }],
              traffic_multiplier: 1.5,
            },
            {
              node_id: 'exit-sg',
              agent_id: 'a-sg',
              name: 'sg-01',
              overlay_ip: '100.64.0.11',
              role: 'exit',
              region: 'SG',
              region_label: '🇸🇬 新加坡',
              online: true,
              endpoints: [{ protocol: 'hysteria2', port: 8443 }],
            },
          ],
          entries: [
            {
              node_id: 'entry-us-1',
              agent_id: 'a-us',
              name: 'relay-us-west',
              overlay_ip: '100.64.0.21',
              role: 'entry',
              region: 'US',
              online: true,
              traffic_multiplier: 2.0,
              endpoints: [{ protocol: 'vless_reality', port: 443 }],
            },
            {
              node_id: 'entry-eu-1',
              agent_id: 'a-eu',
              name: 'relay-eu-fra',
              overlay_ip: '100.64.0.22',
              role: 'entry',
              region: 'EU',
              online: true,
              endpoints: [{ protocol: 'hysteria2', port: 8443 }],
            },
            {
              node_id: 'entry-jp-1',
              agent_id: 'a-jp-e',
              name: 'relay-jp-edge',
              overlay_ip: '100.64.0.23',
              role: 'entry',
              region: 'JP',
              online: false,
              endpoints: [],
            },
            {
              node_id: 'entry-unassigned',
              agent_id: 'a-misc',
              name: 'relay-misc-01',
              overlay_ip: '100.64.0.24',
              role: 'entry',
              region: '',
              online: true,
              endpoints: [],
            },
          ],
          regions: [
            { region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['exit-jp'], online_count: 1 },
            { region: 'SG', label: '🇸🇬 新加坡', exit_node_ids: ['exit-sg'], online_count: 1 },
          ],
          entry_loads: [
            { entry_id: 'entry-us-1', entry_name: 'relay-us-west', zone: 'US', active_interactive: 4, rtt_ms: 19, healthy: true },
            { entry_id: 'entry-eu-1', entry_name: 'relay-eu-fra', zone: 'EU', active_interactive: 2, rtt_ms: 45, healthy: true },
            { entry_id: 'entry-jp-1', entry_name: 'relay-jp-edge', zone: 'JP', online: false, healthy: false },
            { entry_id: 'entry-unassigned', entry_name: 'relay-misc-01', zone: '', active_interactive: 1, rtt_ms: 60, healthy: true },
          ],
          active_paths: [
            {
              group: GROUP_NODE_SELECT,
              target: 'jp-tokyo-01',
              exit_node_id: 'exit-jp',
              entry_node_id: 'entry-us-1',
              entry_name: 'relay-us-west',
              transport: 'vless_reality',
              rtt_ms: 34,
              healthy: true,
            },
          ],
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      if (path.endsWith('/vpn/admin/nodes')) return { nodes: [] }
      if (path.endsWith('/vpn/admin/grants')) return { members: [] }
      if (path.endsWith('/vpn/admin/transit-policies')) return { policies: [] }
      return {}
    })
    mockApi.put.mockImplementation(async (_url, body) => ({
      ...(body as Record<string, unknown>),
      revision: 3,
    }))

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const store = useVpnStore()
    const vm = w.vm as unknown as {
      activeTab: 'home' | 'proxies' | 'connections' | 'rules' | 'settings' | 'admin'
      quickSelectedGroupName: string
      onQuickNodeSelect: (member: string) => void
      profileDraft: { group_selections: Record<string, string> }
    }

    // 1. Home inline Quick Group + Node selectors exist and immediately persist group_selections
    expect(w.find('[data-testid="vpn-home-quick-group-select"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-home-quick-node-select"]').exists()).toBe(true)
    expect(vm.quickSelectedGroupName).toBe(GROUP_NODE_SELECT)

    vm.onQuickNodeSelect('🇸🇬 新加坡')
    await flushPromises()
    expect(vm.profileDraft.group_selections[GROUP_NODE_SELECT]).toBe('🇸🇬 新加坡')
    expect(w.find('[data-testid="vpn-home-active-selection"]').text()).toBe('🇸🇬 新加坡')
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/profile`,
      expect.objectContaining({
        group_selections: expect.objectContaining({
          [GROUP_NODE_SELECT]: '🇸🇬 新加坡',
        }),
      }),
    )

    // Switch quick group to `Anthropic · Claude` and pick `📍 sg-01`
    vm.quickSelectedGroupName = 'Anthropic · Claude'
    await flushPromises()
    vm.onQuickNodeSelect('📍 sg-01')
    await flushPromises()
    expect(vm.profileDraft.group_selections['Anthropic · Claude']).toBe('📍 sg-01')

    // 2. 5-tile Website Quick Check triggers fetch cleanly and shows ms latency + honest browser note
    for (const id of ['apple', 'github', 'google', 'youtube', 'claude']) {
      expect(w.find(`[data-testid="vpn-home-site-tile-${id}"]`).exists()).toBe(true)
    }
    expect(w.find('[data-testid="vpn-home-site-browser-note"]').exists()).toBe(true)
    await w.find('[data-testid="vpn-home-site-tile-claude"]').trigger('click')
    await flushPromises()
    expect(fetchSpy).toHaveBeenCalledWith(
      'https://claude.ai/favicon.ico',
      expect.objectContaining({ mode: 'no-cors', cache: 'no-store' }),
    )
    expect(w.find('[data-testid="vpn-home-site-tile-claude"]').text()).toContain('ms')

    // 3. Ordinary users NEVER see entry node names anywhere on Home (even when entry has multiplier!)
    expect(w.find('[data-testid="vpn-home-smart-route-card"]').exists()).toBe(false)
    expect(w.text()).not.toContain('relay-us-west')
    expect(w.text()).not.toContain('relay-eu-fra')
    expect(w.text()).not.toContain('relay-jp-edge')
    expect(w.text()).not.toContain('relay-misc-01')
    // Exit multiplier IS still visible to ordinary users
    expect(w.find('[data-testid="vpn-quota-bar"]').text()).toContain('jp-tokyo-01 · 1.5x')

    // 4. Ordinary users NEVER see Multi-Entry Load Balancing or entry names on Connections
    vm.activeTab = 'connections'
    await flushPromises()
    expect(w.find('[data-testid="vpn-connections-entry-loads"]').exists()).toBe(false)
    expect(w.text()).not.toContain('relay-us-west')
    expect(w.text()).not.toContain('relay-eu-fra')

    // 5. Strict 8.0 role separation: personal mode NEVER exposes Multi-Entry Load Balancing
    // or internal entry node names even when `topology.is_admin === true`.
    store.topology = { ...store.topology!, is_admin: true }
    await flushPromises()
    expect(w.find('[data-testid="vpn-connections-entry-loads"]').exists()).toBe(false)
    expect(w.text()).not.toContain('relay-us-west')
    expect(w.text()).not.toContain('relay-eu-fra')
  })

  it('supports Clash Verge Rev v2.6.0 Proxies ergonomics: 3-way sort (name/latency/default), column layout switcher, basic/detail density, hide-unavailable filter, and per-group locate', async () => {
    const xboardTpl = mkServerXboardTemplate()
    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          is_admin: false,
          exits: [
            {
              node_id: 'exit-us',
              agent_id: 'a-us',
              name: 'us-west-01',
              overlay_ip: '100.64.0.10',
              role: 'exit',
              region: 'US',
              region_label: '🇺🇸 美国',
              online: true,
              endpoints: [{ protocol: 'vless_reality', port: 443 }],
              traffic_multiplier: 2.0,
            },
            {
              node_id: 'exit-jp-fast',
              agent_id: 'a-jp',
              name: 'jp-alpha-01',
              overlay_ip: '100.64.0.11',
              role: 'exit',
              region: 'JP',
              region_label: '🇯🇵 日本',
              online: true,
              endpoints: [{ protocol: 'hysteria2', port: 8443 }],
            },
            {
              node_id: 'exit-sg-off',
              agent_id: 'a-sg',
              name: 'sg-offline-02',
              overlay_ip: '100.64.0.12',
              role: 'exit',
              region: 'SG',
              region_label: '🇸🇬 新加坡',
              online: false,
              endpoints: [],
            },
            {
              node_id: 'exit-hk-full',
              agent_id: 'a-hk',
              name: 'hk-full-03',
              overlay_ip: '100.64.0.13',
              role: 'exit',
              region: 'HK',
              region_label: '🇭🇰 香港',
              online: true,
              endpoints: [],
              schedule_hint: { hard_exhausted: true, quota_used_pct: 99 },
            },
            {
              node_id: 'exit-de-timeout',
              agent_id: 'a-de',
              name: 'de-timeout-04',
              overlay_ip: '100.64.0.14',
              role: 'exit',
              region: 'DE',
              region_label: '🇩🇪 德国',
              online: true,
              endpoints: [],
            },
          ],
          regions: [
            { region: 'US', label: '🇺🇸 美国', exit_node_ids: ['exit-us'], online_count: 1 },
            { region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['exit-jp-fast'], online_count: 1 },
            { region: 'SG', label: '🇸🇬 新加坡', exit_node_ids: ['exit-sg-off'], online_count: 0 },
            { region: 'HK', label: '🇭🇰 香港', exit_node_ids: ['exit-hk-full'], online_count: 1 },
            { region: 'DE', label: '🇩🇪 德国', exit_node_ids: ['exit-de-timeout'], online_count: 1 },
          ],
          profile: {
            route_mode: 'rule',
            template_preset: 'xboard',
            group_selections: {
              [GROUP_NODE_SELECT]: '📍 jp-alpha-01',
              'Anthropic · Claude': '📍 us-west-01',
            },
            custom_rules: [],
            adblock_enabled: false,
            cn_bypass: true,
            ipv6_policy: 'prefer_ipv4',
            revision: 2,
          },
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const store = useVpnStore()
    // Populate gateway probe results: jp-alpha-01 = 28ms, us-west-01 = 160ms, de-timeout-04 = failed/timeout
    store.gatewayProbesById['gw-home'] = {
      request_id: 'probe-cvr',
      results: [
        { target_id: 'exit-us', ok: true, rtt_ms: 160 },
        { target_id: 'exit-jp-fast', ok: true, rtt_ms: 28 },
        { target_id: 'exit-de-timeout', ok: false, rtt_ms: null, error: 'timeout' },
      ],
    }

    const vm = w.vm as unknown as {
      activeTab: 'home' | 'proxies' | 'connections' | 'rules' | 'settings' | 'admin'
    }
    vm.activeTab = 'proxies'
    await flushPromises()

    const findByTestId = (id: string) => {
      const hit = w.findAll('[data-testid]').find((el) => el.attributes('data-testid') === id)
      expect(hit, `expected element with data-testid="${id}"`).toBeDefined()
      return hit!
    }
    const mainGroup = () => findByTestId(`vpn-proxy-group-${GROUP_NODE_SELECT}`)
    const nodeNamesInMain = () =>
      mainGroup()
        .findAll('[data-testid="vpn-proxy-node-card"]')
        .map((n) => n.attributes('data-node-name'))

    // 1. 3-way Sort: `latency` places fastest (28ms) before slower (160ms), `name` sorts alphabetically stripping `📍 `
    await w.find('[data-testid="vpn-proxies-sort-latency"]').trigger('click')
    await flushPromises()
    const byLatency = nodeNamesInMain()
    expect(byLatency.indexOf('📍 jp-alpha-01')).toBe(0)
    expect(byLatency.indexOf('📍 us-west-01')).toBe(1)

    await w.find('[data-testid="vpn-proxies-sort-name"]').trigger('click')
    await flushPromises()
    const byName = nodeNamesInMain()
    const deIdx = byName.indexOf('📍 de-timeout-04')
    const hkIdx = byName.indexOf('📍 hk-full-03')
    const jpIdx = byName.indexOf('📍 jp-alpha-01')
    const sgIdx = byName.indexOf('📍 sg-offline-02')
    const usIdx = byName.indexOf('📍 us-west-01')
    expect(deIdx).toBeGreaterThanOrEqual(0)
    expect(deIdx).toBeLessThan(hkIdx)
    expect(hkIdx).toBeLessThan(jpIdx)
    expect(jpIdx).toBeLessThan(sgIdx)
    expect(sgIdx).toBeLessThan(usIdx)

    // 2. Column Layout Switcher (`auto` | `2` | `3` | `4`) updates grid class & data-columns
    expect(mainGroup().find('[data-testid="vpn-proxy-group-grid"]').attributes('data-columns')).toBe('auto')
    await w.find('[data-testid="vpn-proxies-cols-3"]').trigger('click')
    await flushPromises()
    const grid3 = mainGroup().find('[data-testid="vpn-proxy-group-grid"]')
    expect(grid3.attributes('data-columns')).toBe('3')
    expect(grid3.classes()).toContain('clash-node-grid--cols-3')
    await w.find('[data-testid="vpn-proxies-cols-4"]').trigger('click')
    await flushPromises()
    expect(mainGroup().find('[data-testid="vpn-proxy-group-grid"]').classes()).toContain('clash-node-grid--cols-4')

    // 3. Compact `Basic / Detail` density toggle hides/shows protocol/region/multiplier sub-meta
    expect(mainGroup().findAll('[data-testid="vpn-node-submeta"]').length).toBeGreaterThan(0)
    expect(mainGroup().find('[data-testid="vpn-node-multiplier"]').text()).toBe('2.0x')
    await w.find('[data-testid="vpn-proxies-density-basic"]').trigger('click')
    await flushPromises()
    expect(mainGroup().findAll('[data-testid="vpn-node-submeta"]')).toHaveLength(0)
    await w.find('[data-testid="vpn-proxies-density-detail"]').trigger('click')
    await flushPromises()
    expect(mainGroup().findAll('[data-testid="vpn-node-submeta"]').length).toBeGreaterThan(0)

    // 4. Hide Unavailable toggle removes offline (`sg-offline-02`), quota-full (`hk-full-03`), AND timed-out (`de-timeout-04`), keeping healthy exits & DIRECT
    await w.find('[data-testid="vpn-proxies-hide-unavailable-btn"]').trigger('click')
    await flushPromises()
    const visibleFiltered = nodeNamesInMain()
    expect(visibleFiltered).toContain('📍 jp-alpha-01')
    expect(visibleFiltered).toContain('📍 us-west-01')
    expect(visibleFiltered).toContain('DIRECT')
    expect(visibleFiltered).not.toContain('📍 sg-offline-02')
    expect(visibleFiltered).not.toContain('📍 hk-full-03')
    expect(visibleFiltered).not.toContain('📍 de-timeout-04')

    // 5. Per-Group Locate Active Node expands collapsed `Anthropic · Claude` group and scrolls/highlights selected node
    const scrollIntoViewMock = vi.fn()
    HTMLElement.prototype.scrollIntoView = scrollIntoViewMock
    const claudeGroup = () => w.find('[data-testid="vpn-proxy-group-Anthropic · Claude"]')
    expect(claudeGroup().find('[data-testid="vpn-proxy-group-grid"]').exists()).toBe(false)
    await w.find('[data-testid="vpn-group-locate-Anthropic · Claude"]').trigger('click')
    await flushPromises()
    expect(claudeGroup().find('[data-testid="vpn-proxy-group-grid"]').exists()).toBe(true)
    const locatedCard = claudeGroup().find('.clash-node-card--located')
    expect(locatedCard.exists()).toBe(true)
    expect(locatedCard.attributes('data-node-name')).toBe('📍 us-west-01')
    expect(scrollIntoViewMock).toHaveBeenCalledTimes(1)

    // 6. Per-group probe streams per-node `proxy:<member>` requests for non-preset members of that group only;
    // toolbar Test All streams unique non-preset members across all active groups (never probing presets like DIRECT).
    mockApi.post.mockReset()
    mockApi.post.mockResolvedValue({ request_id: 'probe-1', results: [] })
    await w.find('[data-testid="vpn-group-probe-Anthropic · Claude"]').trigger('click')
    await flushPromises()
    const groupProbeBodies = mockApi.post.mock.calls
      .filter(([url]) => url === `/tenant/${TENANT_A}/vpn/gateway/gw-home/probe`)
      .map(([, body]) => body as { group_or_exits?: string[]; timeout_ms?: number })
    const groupProbedTargets = groupProbeBodies.flatMap((b) => b.group_or_exits ?? [])
    expect(groupProbedTargets).toContain('proxy:📍 us-west-01')
    expect(groupProbedTargets).toContain('proxy:📍 jp-alpha-01')
    expect(groupProbedTargets).not.toContain('proxy:DIRECT')
    expect(groupProbeBodies.every((b) => b.timeout_ms === 5000)).toBe(true)

    mockApi.post.mockClear()
    await w.find('[data-testid="vpn-proxies-test-all-btn"]').trigger('click')
    await flushPromises()
    const allProbeBodies = mockApi.post.mock.calls
      .filter(([url]) => url === `/tenant/${TENANT_A}/vpn/gateway/gw-home/probe`)
      .map(([, body]) => body as { group_or_exits?: string[]; timeout_ms?: number })
    const allProbedTargets = allProbeBodies.flatMap((b) => b.group_or_exits ?? [])
    expect(allProbedTargets).toContain('proxy:📍 us-west-01')
    expect(allProbedTargets).toContain('proxy:📍 jp-alpha-01')
    expect(allProbedTargets).not.toContain('proxy:DIRECT')
    // Unique deduplication across overlapping policy groups
    expect(new Set(allProbedTargets).size).toBe(allProbedTargets.length)

    // 7. Locate Active Node relaxes conflicting `hideUnavailable` AND search filters so hidden active node renders & highlights
    const vmWithDraft = w.vm as unknown as {
      profileDraft: { group_selections: Record<string, string> }
    }
    vmWithDraft.profileDraft.group_selections[GROUP_NODE_SELECT] = '📍 hk-full-03'
    await flushPromises()
    // `hideUnavailable` is still active from step 4 -> `hk-full-03` is currently filtered out!
    expect(nodeNamesInMain()).not.toContain('📍 hk-full-03')
    const searchInput = w.find('[data-testid="vpn-proxies-search-input"] input')
    await searchInput.setValue('us-west')
    await flushPromises()
    scrollIntoViewMock.mockClear()
    await findByTestId(`vpn-group-locate-${GROUP_NODE_SELECT}`).trigger('click')
    await flushPromises()
    expect(nodeNamesInMain()).toContain('📍 hk-full-03')
    const locatedHiddenCard = mainGroup().find('.clash-node-card--located')
    expect(locatedHiddenCard.exists()).toBe(true)
    expect(locatedHiddenCard.attributes('data-node-name')).toBe('📍 hk-full-03')
    expect(scrollIntoViewMock).toHaveBeenCalledTimes(1)
  })

  it('sanitizes internal relay chains (po0-gz → tencent-sh) in Live Connections display/tooltips/search for non-admins and avoids unrelated Home exit fallback', async () => {
    const xboardTpl = mkServerXboardTemplate()
    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          is_admin: false,
          active_path: null,
          active_paths: [],
          profile: {
            route_mode: 'rule',
            template_preset: 'xboard',
            group_selections: {}, // defaults to `♻️ 自动选择` (unresolved to a specific exit)
            custom_rules: [],
            adblock_enabled: false,
            cn_bypass: true,
            ipv6_policy: 'prefer_ipv4',
            revision: 2,
          },
          live_connections: [
            {
              id: 'conn-mixed-relay',
              host: 'api.anthropic.com',
              dst_port: 443,
              network: 'tcp',
              rule: 'DOMAIN-SUFFIX',
              rule_payload: 'anthropic.com',
              chains: ['Anthropic · Claude', 'po0-gz → tencent-sh', 'jp-tokyo-01'],
              upload: 2048,
              download: 16384,
              process: 'claude',
            },
            {
              id: 'conn-internal-only',
              host: 'telemetry.example.net',
              dst_port: 443,
              network: 'tcp',
              rule: 'MATCH',
              rule_payload: '',
              chains: ['po0-gz', 'tencent-sh'],
              upload: 1024,
              download: 4096,
              process: 'curl',
            },
          ],
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const store = useVpnStore()
    // Seed a latency on `jp-tokyo-01` to verify unresolved Home summary NEVER borrows an unrelated exit's latency!
    store.gatewayProbesById['gw-home'] = {
      request_id: 'p-home',
      results: [{ target_id: 'exit-jp', ok: true, rtt_ms: 41 }],
    }
    await flushPromises()

    // 1. Home Exit Geo Summary: unresolved `♻️ 自动选择` with no active path MUST NOT fall back to `jp-tokyo-01` or `41 ms`
    const geoSummary = w.find('[data-testid="vpn-home-exit-geo-summary"]')
    expect(geoSummary.text()).toContain('♻️ 自动选择 · Pending')
    expect(geoSummary.text()).not.toContain('jp-tokyo-01')
    expect(geoSummary.text()).not.toContain('41 ms')

    // 2. Connections tab (non-admin): `po0-gz` and `tencent-sh` MUST NOT appear in text, tooltips, OR search results!
    const vm = w.vm as unknown as {
      activeTab: 'home' | 'proxies' | 'connections' | 'rules' | 'settings' | 'admin'
      connectionSearch: string
    }
    vm.activeTab = 'connections'
    await flushPromises()

    const liveCard = w.find('[data-testid="vpn-live-connections-card"]')
    expect(liveCard.exists()).toBe(true)
    expect(liveCard.text()).not.toContain('po0-gz')
    expect(liveCard.text()).not.toContain('tencent-sh')

    const chains = w.findAll('[data-testid="vpn-live-connection-chain"]')
    expect(chains).toHaveLength(2)
    expect(chains[0].text()).toBe('Anthropic · Claude → jp-tokyo-01')
    expect(chains[0].attributes('title')).toBe('Anthropic · Claude → jp-tokyo-01')
    expect(chains[1].text()).toBe('—')
    expect(chains[1].attributes('title')).toBe('—')

    // Searching internal relay names as non-admin MUST match 0 rows (no search-oracle leak!)
    vm.connectionSearch = 'po0-gz'
    await flushPromises()
    expect(w.findAll('[data-testid="vpn-live-connection-row"]')).toHaveLength(0)

    vm.connectionSearch = 'tencent-sh'
    await flushPromises()
    expect(w.findAll('[data-testid="vpn-live-connection-row"]')).toHaveLength(0)

    // Searching user-facing group / exit still works for non-admins
    vm.connectionSearch = 'jp-tokyo-01'
    await flushPromises()
    expect(w.findAll('[data-testid="vpn-live-connection-row"]')).toHaveLength(1)

    // 3. Strict 8.0 role separation: even when `topology.is_admin === true`, personal mode
    // MUST continue sanitizing internal relay chains (`po0-gz → tencent-sh`) and prevent search-oracle leaks!
    store.topology = { ...store.topology!, is_admin: true }
    vm.connectionSearch = 'tencent-sh'
    await flushPromises()
    expect(w.findAll('[data-testid="vpn-live-connection-row"]')).toHaveLength(0)
    vm.connectionSearch = ''
    await flushPromises()
    expect(w.text()).not.toContain('po0-gz')
    expect(w.text()).not.toContain('tencent-sh')
  })

  it('merges concurrent probeGateway calls by target_id without clobbering sibling node results', async () => {
    setActivePinia(createPinia())
    const store = useVpnStore()
    mockApi.get.mockResolvedValueOnce(mkTopology())
    await store.fetchTopology(TENANT_ID)

    let resolveJp!: (v: VpnGatewayProbeAnswer) => void
    let resolveUs!: (v: VpnGatewayProbeAnswer) => void
    let resolveJpRetry!: (v: VpnGatewayProbeAnswer) => void

    mockApi.post
      .mockImplementationOnce(() => new Promise<VpnGatewayProbeAnswer>((r) => { resolveJp = r }))
      .mockImplementationOnce(() => new Promise<VpnGatewayProbeAnswer>((r) => { resolveUs = r }))
      .mockImplementationOnce(() => new Promise<VpnGatewayProbeAnswer>((r) => { resolveJpRetry = r }))

    const pJp = store.probeGateway(TENANT_ID, 'gw-home', {
      group_or_exits: ['proxy:📍 jp-tokyo-01'],
      timeout_ms: 5000,
    })
    const pUs = store.probeGateway(TENANT_ID, 'gw-home', {
      group_or_exits: ['proxy:📍 us-west-01'],
      timeout_ms: 5000,
    })

    expect(store.probingGatewayId).toBe('gw-home')

    // Second call finishes first
    resolveUs({
      request_id: 'req-us',
      results: [{ target_id: '📍 us-west-01', ok: true, rtt_ms: 280 }],
    })
    await pUs
    // Still in flight for jp-tokyo-01
    expect(store.probingGatewayId).toBe('gw-home')
    expect(store.gatewayProbesById['gw-home'].results).toEqual([
      { target_id: '📍 us-west-01', ok: true, rtt_ms: 280 },
    ])

    // First call finishes second — MUST preserve us-west-01!
    resolveJp({
      request_id: 'req-jp',
      results: [{ target_id: '📍 jp-tokyo-01', ok: true, rtt_ms: 48 }],
    })
    await pJp
    expect(store.probingGatewayId).toBeNull()
    expect(store.gatewayProbesById['gw-home'].results).toHaveLength(2)
    expect(store.gatewayProbesById['gw-home'].results).toEqual(
      expect.arrayContaining([
        { target_id: '📍 us-west-01', ok: true, rtt_ms: 280 },
        { target_id: '📍 jp-tokyo-01', ok: true, rtt_ms: 48 },
      ]),
    )

    // Re-probing jp-tokyo-01 updates its entry in-place without duplicating or dropping us-west-01
    const pJp2 = store.probeGateway(TENANT_ID, 'gw-home', {
      group_or_exits: ['proxy:📍 jp-tokyo-01'],
      timeout_ms: 5000,
    })
    resolveJpRetry({
      request_id: 'req-jp-2',
      results: [{ target_id: '📍 jp-tokyo-01', ok: true, rtt_ms: 36 }],
    })
    await pJp2
    expect(store.gatewayProbesById['gw-home'].results).toHaveLength(2)
    expect(
      store.gatewayProbesById['gw-home'].results.find((r) => r.target_id === '📍 jp-tokyo-01')?.rtt_ms,
    ).toBe(36)
    expect(
      store.gatewayProbesById['gw-home'].results.find((r) => r.target_id === '📍 us-west-01')?.rtt_ms,
    ).toBe(280)
  })

  it('enforces exact Clash Verge Rev color thresholds (<250 good, 250..399 mid, >=400 warn, timeout bad) and preset exclusions', async () => {
    // 1. Unit checks on exact thresholds & sentinels
    expect(classifyProxyDelay(undefined)).toBe('untested')
    expect(classifyProxyDelay(-1)).toBe('untested')
    expect(classifyProxyDelay(DELAY_TESTING_SENTINEL)).toBe('testing')
    expect(classifyProxyDelay(null)).toBe('timeout')
    expect(classifyProxyDelay(0)).toBe('timeout')
    expect(classifyProxyDelay(1e6)).toBe('error')
    expect(classifyProxyDelay(120)).toBe('measured')
    expect(classifyProxyDelay(1250)).toBe('measured')

    expect(proxyDelayTier(1)).toBe('good')
    expect(proxyDelayTier(249)).toBe('good')
    expect(proxyDelayTier(250)).toBe('mid')
    expect(proxyDelayTier(399)).toBe('mid')
    expect(proxyDelayTier(400)).toBe('warn')
    expect(proxyDelayTier(1250)).toBe('warn') // NEVER 'bad' for a reachable node!
    expect(proxyDelayTier(null)).toBe('bad')
    expect(proxyDelayTier(0)).toBe('bad')
    expect(proxyDelayTier(1e6)).toBe('bad')
    expect(proxyDelayTier(undefined)).toBe('none')
    expect(proxyDelayTier(DELAY_TESTING_SENTINEL)).toBe('none')

    for (const preset of ['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE']) {
      expect(isPresetProxyName(preset)).toBe(true)
      expect(isPresetProxyName(preset.toLowerCase())).toBe(true)
    }
    expect(isPresetProxyName('📍 jp-tokyo-01')).toBe(false)
    expect(isPresetProxyName('🇯🇵 日本')).toBe(false)

    // 2. DOM rendering checks across all 4 tiers + preset hiding
    const tplWithReject: VpnTemplatePayload = {
      ...BUILTIN_NONE_TEMPLATE,
      id: 'xboard',
      groups: [
        {
          name: 'PresetCheck',
          category: 'base',
          default_target: 'DIRECT',
          preferred_candidates: ['DIRECT', 'REJECT'],
          offer_direct: true,
          offer_reject: true,
          manual_only: false,
        },
      ],
    }

    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          exits: [
            { node_id: 'ex-good', name: 'n-good', overlay_ip: '100.64.0.10', role: 'exit', region: 'JP', region_label: '🇯🇵 日本', online: true, endpoints: [] },
            { node_id: 'ex-mid', name: 'n-mid', overlay_ip: '100.64.0.11', role: 'exit', region: 'US', region_label: '🇺🇸 美国', online: true, endpoints: [] },
            { node_id: 'ex-warn', name: 'n-warn', overlay_ip: '100.64.0.12', role: 'exit', region: 'DE', region_label: '🇩🇪 德国', online: true, endpoints: [] },
            { node_id: 'ex-bad', name: 'n-bad', overlay_ip: '100.64.0.13', role: 'exit', region: 'SG', region_label: '🇸🇬 新加坡', online: true, endpoints: [] },
          ],
          regions: [
            { region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['ex-good'], online_count: 1 },
            { region: 'US', label: '🇺🇸 美国', exit_node_ids: ['ex-mid'], online_count: 1 },
            { region: 'DE', label: '🇩🇪 德国', exit_node_ids: ['ex-warn'], online_count: 1 },
            { region: 'SG', label: '🇸🇬 新加坡', exit_node_ids: ['ex-bad'], online_count: 1 },
          ],
          active_paths: [
            { group: GROUP_NODE_SELECT, target: 'n-mid', exit_node_id: 'ex-mid', transport: 'vless_reality', rtt_ms: 310, healthy: true },
          ],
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
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return tplWithReject
      return {}
    })

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const store = useVpnStore()
    store.gatewayProbesById['gw-home'] = {
      request_id: 'tier-check',
      results: [
        { target_id: 'ex-good', ok: true, rtt_ms: 249 },
        { target_id: 'ex-mid', ok: true, rtt_ms: 250 },
        { target_id: 'ex-warn', ok: true, rtt_ms: 480 },
        { target_id: 'ex-bad', ok: false, rtt_ms: null, error: 'timeout' },
      ],
    }
    await flushPromises()

    // Home active path RTT (310ms) uses blue `vpn-rtt--mid`
    expect(w.find('[data-testid="vpn-active-path-rtt"]').classes()).toContain('vpn-rtt--mid')

    const vm = w.vm as unknown as {
      activeTab: 'home' | 'proxies' | 'connections' | 'rules' | 'settings' | 'admin'
    }
    vm.activeTab = 'proxies'
    await flushPromises()

    const cardByName = (name: string) => {
      const hit = w
        .findAll('[data-testid="vpn-proxy-node-card"]')
        .find((el) => el.attributes('data-node-name') === name)
      expect(hit, `expected node card ${name}`).toBeDefined()
      return hit!
    }

    const goodBtn = cardByName('📍 n-good').find('[data-testid="vpn-node-rtt-btn"]')
    expect(goodBtn.classes()).toContain('clash-rtt--good')
    expect(goodBtn.text()).toContain('249 ms')

    const midBtn = cardByName('📍 n-mid').find('[data-testid="vpn-node-rtt-btn"]')
    expect(midBtn.classes()).toContain('clash-rtt--mid')
    expect(midBtn.text()).toContain('250 ms')

    const warnBtn = cardByName('📍 n-warn').find('[data-testid="vpn-node-rtt-btn"]')
    expect(warnBtn.classes()).toContain('clash-rtt--warn')
    expect(warnBtn.classes()).not.toContain('clash-rtt--bad')
    expect(warnBtn.text()).toContain('480 ms')

    const badBtn = cardByName('📍 n-bad').find('[data-testid="vpn-node-rtt-btn"]')
    expect(badBtn.classes()).toContain('clash-rtt--bad')
    expect(badBtn.text()).toContain('Timeout')

    // Preset cards (DIRECT, REJECT) MUST NOT show any latency pill
    expect(cardByName('DIRECT').find('[data-testid="vpn-node-rtt-btn"]').exists()).toBe(false)
    const presetGroup = w.find('[data-testid="vpn-proxy-group-PresetCheck"]')
    await presetGroup.find('.clash-group-header').trigger('click')
    await flushPromises()
    const rejectCard = presetGroup
      .findAll('[data-testid="vpn-proxy-node-card"]')
      .find((el) => el.attributes('data-node-name') === 'REJECT')
    expect(rejectCard?.exists()).toBe(true)
    expect(rejectCard?.find('[data-testid="vpn-node-rtt-btn"]').exists()).toBe(false)
  })

  it('streams per-node async probes progressively with spinners, frozen latency sorting until batch settles, silent retry, and non-blocking single-node click probe + instant group switching', async () => {
    const simpleTpl: VpnTemplatePayload = {
      id: 'xboard',
      name: 'Streaming Test',
      description: 'Streaming test fixture',
      sha256: 'stream123',
      updated_at: null,
      groups: [],
      rules: [`MATCH,${GROUP_FINAL}`],
    }

    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          exits: [
            { node_id: 'ex-a', name: 'alpha-slow', overlay_ip: '100.64.0.10', role: 'exit', region: 'US', region_label: '🇺🇸 美国', online: true, endpoints: [] },
            { node_id: 'ex-b', name: 'beta-fast', overlay_ip: '100.64.0.11', role: 'exit', region: 'JP', region_label: '🇯🇵 日本', online: true, endpoints: [] },
            { node_id: 'ex-c', name: 'gamma-retry', overlay_ip: '100.64.0.12', role: 'exit', region: 'SG', region_label: '🇸🇬 新加坡', online: true, endpoints: [] },
          ],
          regions: [
            { region: 'US', label: '🇺🇸 美国', exit_node_ids: ['ex-a'], online_count: 1 },
            { region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['ex-b'], online_count: 1 },
            { region: 'SG', label: '🇸🇬 新加坡', exit_node_ids: ['ex-c'], online_count: 1 },
          ],
          active_paths: [],
          profile: {
            route_mode: 'rule',
            template_preset: 'none',
            group_selections: { [GROUP_NODE_SELECT]: '📍 alpha-slow' },
            custom_rules: [],
            adblock_enabled: false,
            cn_bypass: true,
            ipv6_policy: 'prefer_ipv4',
            revision: 4,
          },
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return simpleTpl
      return {}
    })
    mockApi.put.mockImplementation(async (_url, body) => ({
      ...(body as Record<string, unknown>),
      revision: 5,
    }))

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const vm = w.vm as unknown as {
      activeTab: 'home' | 'proxies' | 'connections' | 'rules' | 'settings' | 'admin'
      probingAll: boolean
      sortingFrozen: boolean
      testingNodeMap: Record<string, boolean>
      liveNodeLatencies: Record<string, number | null>
    }
    vm.activeTab = 'proxies'
    await flushPromises()

    const findByTestId = (id: string) => {
      const hit = w.findAll('[data-testid]').find((el) => el.attributes('data-testid') === id)
      expect(hit, `expected data-testid="${id}"`).toBeDefined()
      return hit!
    }
    const mainGroup = () => findByTestId(`vpn-proxy-group-${GROUP_NODE_SELECT}`)
    const cardInMain = (name: string) => {
      const hit = mainGroup()
        .findAll('[data-testid="vpn-proxy-node-card"]')
        .find((el) => el.attributes('data-node-name') === name)
      expect(hit, `expected card ${name}`).toBeDefined()
      return hit!
    }
    const orderedNamesInMain = () =>
      mainGroup()
        .findAll('[data-testid="vpn-proxy-node-card"]')
        .map((el) => el.attributes('data-node-name')!)

    // Switch to Latency sort before probing so we can assert sorting freezes while streaming!
    await w.find('[data-testid="vpn-proxies-sort-latency"]').trigger('click')
    await flushPromises()
    const initialOrder = orderedNamesInMain()
    expect(initialOrder.indexOf('📍 alpha-slow')).toBeLessThan(initialOrder.indexOf('📍 beta-fast'))

    // Untested card renders hover "Check" label
    expect(cardInMain('📍 beta-fast').find('.clash-rtt-check-label').text()).toBe('Check')

    // Defer every per-node probe so we control exact settlement order
    const deferredByTarget = new Map<string, Array<(ans: VpnGatewayProbeAnswer) => void>>()
    const callCountByTarget = new Map<string, number>()
    mockApi.post.mockImplementation(async (_url, rawBody) => {
      const body = rawBody as { group_or_exits?: string[] }
      const target = body.group_or_exits?.[0] ?? ''
      callCountByTarget.set(target, (callCountByTarget.get(target) ?? 0) + 1)
      return new Promise<VpnGatewayProbeAnswer>((resolve) => {
        const list = deferredByTarget.get(target) ?? []
        list.push(resolve)
        deferredByTarget.set(target, list)
      })
    })
    const resolveTarget = (target: string, answer: VpnGatewayProbeAnswer) => {
      const queue = deferredByTarget.get(target)
      expect(queue && queue.length > 0, `expected pending probe for ${target}`).toBe(true)
      queue!.shift()!(answer)
    }

    // 1. Trigger per-group batch probe on main selector
    await findByTestId(`vpn-group-probe-${GROUP_NODE_SELECT}`).trigger('click')
    await flushPromises()

    // Immediately: ALL non-preset cards show spinners, DIRECT does NOT, sorting is FROZEN,
    // and bounded worker pool caps concurrent in-flight probes at 6!
    expect(vm.probingAll).toBe(true)
    expect(vm.sortingFrozen).toBe(true)
    expect(deferredByTarget.size).toBe(6)
    expect(cardInMain('📍 alpha-slow').find('[data-testid="vpn-node-rtt-spinner"]').exists()).toBe(true)
    expect(cardInMain('📍 beta-fast').find('[data-testid="vpn-node-rtt-spinner"]').exists()).toBe(true)
    expect(cardInMain('📍 gamma-retry').find('[data-testid="vpn-node-rtt-spinner"]').exists()).toBe(true)
    expect(cardInMain('DIRECT').find('[data-testid="vpn-node-rtt-spinner"]').exists()).toBe(false)
    expect(callCountByTarget.has('proxy:DIRECT')).toBe(false)

    // Settle the initial meta/region group probes so the 3 exit cards enter active pool slots
    for (const [target, queue] of [...deferredByTarget.entries()]) {
      if (
        target !== 'proxy:📍 alpha-slow' &&
        target !== 'proxy:📍 beta-fast' &&
        target !== 'proxy:📍 gamma-retry'
      ) {
        while (queue.length > 0) {
          queue.shift()!({
            request_id: 'r-meta',
            results: [{ target_id: target.replace(/^proxy:/, ''), ok: true, rtt_ms: 310 }],
          })
        }
      }
    }
    await flushPromises()

    // 2. Resolve ONLY beta-fast (38ms) while alpha-slow & gamma-retry are STILL pending
    resolveTarget('proxy:📍 beta-fast', {
      request_id: 'r-beta',
      results: [{ target_id: '📍 beta-fast', ok: true, rtt_ms: 38 }],
    })
    await flushPromises()

    // beta-fast updates IMMEDIATELY with green 38ms while alpha-slow keeps spinning!
    expect(cardInMain('📍 beta-fast').find('[data-testid="vpn-node-rtt-spinner"]').exists()).toBe(false)
    expect(cardInMain('📍 beta-fast').find('[data-testid="vpn-node-rtt-btn"]').text()).toContain('38 ms')
    expect(cardInMain('📍 beta-fast').find('[data-testid="vpn-node-rtt-btn"]').classes()).toContain('clash-rtt--good')
    expect(cardInMain('📍 alpha-slow').find('[data-testid="vpn-node-rtt-spinner"]').exists()).toBe(true)

    // Cards MUST NOT jump while batch is still in progress!
    expect(orderedNamesInMain()).toEqual(initialOrder)

    // 3. gamma-retry hits transient timeout on attempt 1 -> stays spinning (never flashes Timeout) and silently retries ONCE!
    resolveTarget('proxy:📍 gamma-retry', {
      request_id: 'r-gamma-1',
      results: [{ target_id: '📍 gamma-retry', ok: false, rtt_ms: null, error: 'timeout' }],
    })
    await flushPromises()
    // Still spinning during silent retry, and second call fired!
    expect(cardInMain('📍 gamma-retry').find('[data-testid="vpn-node-rtt-spinner"]').exists()).toBe(true)
    expect(callCountByTarget.get('proxy:📍 gamma-retry')).toBe(2)

    // Resolve retry attempt with 295ms (blue `clash-rtt--mid`) and alpha-slow with 460ms (amber `clash-rtt--warn`)
    resolveTarget('proxy:📍 gamma-retry', {
      request_id: 'r-gamma-2',
      results: [{ target_id: '📍 gamma-retry', ok: true, rtt_ms: 295 }],
    })
    resolveTarget('proxy:📍 alpha-slow', {
      request_id: 'r-alpha',
      results: [{ target_id: '📍 alpha-slow', ok: true, rtt_ms: 460 }],
    })
    await flushPromises()
    // Drain any remaining queued non-exit targets
    for (const [target, queue] of [...deferredByTarget.entries()]) {
      while (queue.length > 0) {
        queue.shift()!({
          request_id: 'r-tail',
          results: [{ target_id: target.replace(/^proxy:/, ''), ok: true, rtt_ms: 320 }],
        })
      }
    }
    await flushPromises()

    // Batch settled -> sorting unfreezes cleanly and places beta-fast (38ms) < gamma-retry (295ms) < alpha-slow (460ms)
    expect(vm.probingAll).toBe(false)
    expect(vm.sortingFrozen).toBe(false)
    const settledOrder = orderedNamesInMain()
    expect(settledOrder.indexOf('📍 beta-fast')).toBeLessThan(settledOrder.indexOf('📍 gamma-retry'))
    expect(settledOrder.indexOf('📍 gamma-retry')).toBeLessThan(settledOrder.indexOf('📍 alpha-slow'))
    expect(cardInMain('📍 alpha-slow').find('[data-testid="vpn-node-rtt-btn"]').classes()).toContain('clash-rtt--warn')

    // 4. Single-node click probe: clicking ONLY alpha-slow's latency pill sends ONLY `proxy:📍 alpha-slow`,
    // spins ONLY alpha-slow (does NOT lock beta-fast or set probingAll), and does NOT switch selection!
    mockApi.post.mockClear()
    mockApi.put.mockClear()
    let resolveSingle!: (ans: VpnGatewayProbeAnswer) => void
    mockApi.post.mockImplementationOnce(() => new Promise<VpnGatewayProbeAnswer>((r) => { resolveSingle = r }))

    await cardInMain('📍 alpha-slow').find('[data-testid="vpn-node-rtt-btn"]').trigger('click')
    await flushPromises()

    expect(mockApi.post).toHaveBeenCalledTimes(1)
    expect(mockApi.post).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/gateway/gw-home/probe`,
      { group_or_exits: ['proxy:📍 alpha-slow'], timeout_ms: 5000 },
    )
    expect(mockApi.put).not.toHaveBeenCalled()
    expect(vm.probingAll).toBe(false)
    expect(vm.sortingFrozen).toBe(false)
    expect(cardInMain('📍 alpha-slow').find('[data-testid="vpn-node-rtt-spinner"]').exists()).toBe(true)
    expect(cardInMain('📍 beta-fast').find('[data-testid="vpn-node-rtt-spinner"]').exists()).toBe(false)

    // Single-node probe gracefully ingests multi-item replies from older gateways too
    resolveSingle({
      request_id: 'r-single',
      results: [
        { target_id: '📍 alpha-slow', ok: true, rtt_ms: 112 },
        { target_id: '📍 beta-fast', ok: true, rtt_ms: 64 },
      ],
    })
    await flushPromises()
    expect(cardInMain('📍 alpha-slow').find('[data-testid="vpn-node-rtt-btn"]').text()).toContain('112 ms')
    expect(cardInMain('📍 alpha-slow').find('[data-testid="vpn-node-rtt-btn"]').classes()).toContain('clash-rtt--good')
    expect(cardInMain('📍 beta-fast').find('[data-testid="vpn-node-rtt-btn"]').text()).toContain('64 ms')

    // 5. Immediate group switching on Proxies tab: clicking card body immediately persists PUT /vpn/profile with ZERO Save & Apply button
    expect(w.find('[data-testid="vpn-settings-save-btn"]').exists()).toBe(false)
    await cardInMain('📍 beta-fast').trigger('click')
    await flushPromises()
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/profile`,
      expect.objectContaining({
        group_selections: expect.objectContaining({
          [GROUP_NODE_SELECT]: '📍 beta-fast',
        }),
      }),
    )
  })

  it('orders groups in exact XBoard/router order and sorts select members via $choiceRank + compareXboardNodeNames', () => {
    // 1. compareXboardNodeNames: English A-Z -> Chinese Pinyin A-Z -> numbers/symbols -> DIRECT last
    expect(
      ['DIRECT', '🇸🇬 新加坡', '🇯🇵 日本', '🇺🇸 美国', '🇩🇪 德国', '🇦🇺 澳大利亚', 'Tokyo(po0-gz)', 'Frankfurt(po0-gz)'].sort(
        compareXboardNodeNames,
      ),
    ).toEqual([
      'Frankfurt(po0-gz)',
      'Tokyo(po0-gz)',
      '🇦🇺 澳大利亚',
      '🇩🇪 德国',
      '🇺🇸 美国',
      '🇯🇵 日本',
      '🇸🇬 新加坡',
      'DIRECT',
    ])

    // 2. $choiceRank inside select groups: individual nodes -> 📍 city/exit -> country groups -> other/meta -> REJECT -> DIRECT
    const countrySet = new Set(['🇯🇵 日本', '🇺🇸 美国', '🇦🇺 澳大利亚'])
    const groupSet = new Set([GROUP_NODE_SELECT, GROUP_AUTO_SELECT, 'OpenAI · ChatGPT', ...countrySet])
    const sortedChoices = sortXboardSelectMembers(
      [
        'DIRECT',
        GROUP_AUTO_SELECT,
        '🇯🇵 日本',
        '📍 Tokyo',
        'Tokyo(po0-gz)',
        '🇦🇺 澳大利亚',
        GROUP_NODE_SELECT,
        '📍 Frankfurt',
        'Frankfurt(po0-gz)',
        'REJECT',
        '🇺🇸 美国',
      ],
      { countryGroupNames: countrySet, allGroupNames: groupSet },
    )
    expect(sortedChoices).toEqual([
      'Frankfurt(po0-gz)',
      'Tokyo(po0-gz)',
      '📍 Frankfurt',
      '📍 Tokyo',
      '🇦🇺 澳大利亚',
      '🇺🇸 美国',
      '🇯🇵 日本',
      GROUP_NODE_SELECT,
      GROUP_AUTO_SELECT,
      'REJECT',
      'DIRECT',
    ])

    // 3. Exact XBoard group order: Meta -> Country -> 📍 City/Exit -> Business -> Catch-all/Fixed (国内优先 -> 漏网之鱼 -> 广告拦截)
    const topo = mkTopology({
      exits: [
        { node_id: 'ex-us', name: 'Houston', overlay_ip: '100.64.0.10', role: 'exit', region: 'US', region_label: '🇺🇸 美国', online: true, endpoints: [] },
        { node_id: 'ex-jp', name: 'Tokyo', overlay_ip: '100.64.0.11', role: 'exit', region: 'JP', region_label: '🇯🇵 日本', online: true, endpoints: [] },
      ],
      regions: [
        { region: 'US', label: '🇺🇸 美国', exit_node_ids: ['ex-us'], online_count: 1 },
        { region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['ex-jp'], online_count: 1 },
      ],
    })
    const scrambledTemplate: VpnTemplatePayload = {
      id: 'xboard',
      name: 'Scrambled',
      description: 'Tests canonical XBoard ordering',
      sha256: 'order123',
      groups: [
        { name: GROUP_ADBLOCK, category: 'base', default_target: 'REJECT', offer_direct: true, offer_reject: true },
        { name: GROUP_FINAL, category: 'base', default_target: GROUP_NODE_SELECT, offer_direct: true },
        { name: 'OpenAI · ChatGPT', category: 'ai', default_target: '🇺🇸 美国', preferred_candidates: ['🇺🇸 美国', '🇯🇵 日本'], offer_direct: true },
        { name: '📍 Tokyo [219.62.10.238]', category: 'region', default_target: '📍 Tokyo', preferred_candidates: ['📍 Tokyo'] },
        { name: GROUP_DOMESTIC, category: 'base', default_target: 'DIRECT', preferred_candidates: ['DIRECT'], offer_direct: true },
        { name: 'Anthropic · Claude', category: 'ai', default_target: '🇯🇵 日本', preferred_candidates: ['🇯🇵 日本'], offer_direct: true },
      ],
      rules: [`MATCH,${GROUP_FINAL}`],
    }

    const groups = buildVisibleTemplateGroups(topo, scrambledTemplate, {})
    expect(groups.map((g) => g.name)).toEqual([
      GROUP_NODE_SELECT,
      GROUP_AUTO_SELECT,
      GROUP_FAILOVER,
      GROUP_LOAD_BALANCE,
      '🇯🇵 日本',
      '🇺🇸 美国',
      '📍 Tokyo [219.62.10.238]',
      'OpenAI · ChatGPT',
      'Anthropic · Claude',
      GROUP_DOMESTIC,
      GROUP_FINAL,
      GROUP_ADBLOCK,
    ])

    // Main select group keeps ♻️ 自动选择 default while sorting options by $choiceRank!
    const main = groups[0]
    expect(main.selected).toBe(GROUP_AUTO_SELECT)
    expect(main.options).toEqual([
      '📍 Houston',
      '📍 Tokyo',
      '🇺🇸 美国',
      '🇯🇵 日本',
      GROUP_AUTO_SELECT,
      GROUP_FAILOVER,
      GROUP_LOAD_BALANCE,
      'DIRECT',
    ])
    // OpenAI keeps first preferred candidate `🇺🇸 美国` as default while sorting options cleanly
    const openai = groups.find((g) => g.name === 'OpenAI · ChatGPT')!
    expect(openai.selected).toBe('🇺🇸 美国')
    expect(openai.options[openai.options.length - 1]).toBe('DIRECT')
    expect(openai.options.indexOf('📍 Houston')).toBeLessThan(openai.options.indexOf('🇺🇸 美国'))
    expect(openai.options.indexOf('🇺🇸 美国')).toBeLessThan(openai.options.indexOf(GROUP_NODE_SELECT))
  })

  it('renders Yacd-meta collapsed latency dot preview strips in Proxies and allows instant dot selection', async () => {
    const xboardTpl = mkServerXboardTemplate()
    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          exits: [
            { node_id: 'ex-jp', name: 'jp-fast', overlay_ip: '100.64.0.10', role: 'exit', region: 'JP', region_label: '🇯🇵 日本', online: true, endpoints: [] },
            { node_id: 'ex-us', name: 'us-slow', overlay_ip: '100.64.0.11', role: 'exit', region: 'US', region_label: '🇺🇸 美国', online: true, endpoints: [] },
            { node_id: 'ex-de', name: 'de-dead', overlay_ip: '100.64.0.12', role: 'exit', region: 'DE', region_label: '🇩🇪 德国', online: true, endpoints: [] },
          ],
          regions: [
            { region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['ex-jp'], online_count: 1 },
            { region: 'US', label: '🇺🇸 美国', exit_node_ids: ['ex-us'], online_count: 1 },
            { region: 'DE', label: '🇩🇪 德国', exit_node_ids: ['ex-de'], online_count: 1 },
          ],
          profile: {
            route_mode: 'rule',
            template_preset: 'xboard',
            group_selections: { 'Anthropic · Claude': '📍 jp-fast' },
            custom_rules: [],
            adblock_enabled: false,
            cn_bypass: true,
            ipv6_policy: 'prefer_ipv4',
            revision: 2,
          },
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })
    mockApi.put.mockImplementation(async (_url, body) => ({
      ...(body as Record<string, unknown>),
      revision: 3,
    }))

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const store = useVpnStore()
    store.gatewayProbesById['gw-home'] = {
      request_id: 'dots-1',
      results: [
        { target_id: 'ex-jp', ok: true, rtt_ms: 42 },
        { target_id: 'ex-us', ok: true, rtt_ms: 480 },
        { target_id: 'ex-de', ok: false, rtt_ms: null, error: 'timeout' },
      ],
    }

    const vm = w.vm as unknown as { activeTab: string }
    // Proxies tab panel is lazy-mounted on first visit (never mounted while staying on Home).
    expect(w.find('[data-testid="vpn-proxies-tab-panel"]').exists()).toBe(false)

    vm.activeTab = 'proxies'
    await flushPromises()
    expect(w.find('[data-testid="vpn-proxies-tab-panel"]').exists()).toBe(true)

    // Collapsed Anthropic · Claude group renders Yacd-meta latency dot strip
    const claudeGroup = w.find('[data-testid="vpn-proxy-group-Anthropic · Claude"]')
    expect(claudeGroup.find('[data-testid="vpn-proxy-group-grid"]').exists()).toBe(false)
    const dotStrip = claudeGroup.find('[data-testid="vpn-group-dot-strip"]')
    expect(dotStrip.exists()).toBe(true)

    const dotByName = (name: string) => {
      const hit = dotStrip.findAll('[data-testid="vpn-group-dot"]').find((d) => d.attributes('data-node-name') === name)
      expect(hit, `expected dot for ${name}`).toBeDefined()
      return hit!
    }
    expect(dotByName('📍 jp-fast').classes()).toContain('yacd-dot--good')
    expect(dotByName('📍 jp-fast').classes()).toContain('yacd-dot--selected')
    expect(dotByName('📍 us-slow').classes()).toContain('yacd-dot--warn')
    expect(dotByName('📍 de-dead').classes()).toContain('yacd-dot--bad')
    expect(dotByName('DIRECT').classes()).toContain('yacd-dot--preset')

    // Clicking a dot inside a collapsed editable group selects it immediately without expanding
    await dotByName('📍 us-slow').trigger('click')
    await flushPromises()
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/profile`,
      expect.objectContaining({
        group_selections: expect.objectContaining({
          'Anthropic · Claude': '📍 us-slow',
        }),
      }),
    )

    // Expanding keeps Row 2 dot strip ALWAYS visible alongside the dense node grid
    await claudeGroup.find('.clash-group-header').trigger('click')
    await flushPromises()
    expect(claudeGroup.find('[data-testid="vpn-group-dot-strip"]').exists()).toBe(true)
    expect(claudeGroup.find('[data-testid="vpn-proxy-group-grid"]').exists()).toBe(true)
  })

  it('renders 2-column independent masonry Proxies layout with 2-row headers, nested selection chains, always-visible dot strips, compact protocol labels, and 2-col/1-col toggle', async () => {
    const xboardTpl = mkServerXboardTemplate()
    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          exits: [
            {
              node_id: 'ex-jp',
              name: 'Tokyo(Home)',
              overlay_ip: '100.64.0.10',
              role: 'exit',
              region: 'JP',
              region_label: '🇯🇵 日本',
              online: true,
              endpoints: [{ protocol: 'vless_reality', port: 443 }],
            },
            {
              node_id: 'ex-us',
              name: 'Houston(po0-gz)',
              overlay_ip: '100.64.0.11',
              role: 'exit',
              region: 'US',
              region_label: '🇺🇸 美国',
              online: true,
              endpoints: [{ protocol: 'ss2022', port: 8388 }],
            },
            {
              node_id: 'ex-sg',
              name: 'Singapore(po0-gz)',
              overlay_ip: '100.64.0.12',
              role: 'exit',
              region: 'SG',
              region_label: '🇸🇬 新加坡',
              online: true,
              endpoints: [{ protocol: 'hysteria2', port: 8443 }],
            },
          ],
          regions: [
            { region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['ex-jp'], online_count: 1 },
            { region: 'US', label: '🇺🇸 美国', exit_node_ids: ['ex-us'], online_count: 1 },
            { region: 'SG', label: '🇸🇬 新加坡', exit_node_ids: ['ex-sg'], online_count: 1 },
          ],
          profile: {
            route_mode: 'rule',
            template_preset: 'xboard',
            group_selections: {
              [GROUP_NODE_SELECT]: GROUP_AUTO_SELECT,
              'Anthropic · Claude': '🇯🇵 日本',
            },
            custom_rules: [],
            adblock_enabled: false,
            cn_bypass: true,
            ipv6_policy: 'prefer_ipv4',
            revision: 2,
          },
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })
    mockApi.put.mockImplementation(async (_url, body) => ({
      ...(body as Record<string, unknown>),
      revision: 3,
    }))

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const store = useVpnStore()
    store.gatewayProbesById['gw-home'] = {
      request_id: 'masonry-1',
      results: [
        { target_id: 'ex-jp', ok: true, rtt_ms: 74 },
        { target_id: 'ex-us', ok: true, rtt_ms: 190 },
        { target_id: 'ex-sg', ok: true, rtt_ms: 86 },
      ],
    }

    const vm = w.vm as unknown as { activeTab: string }
    // Proxies tab panel is lazy-mounted on first visit (never mounted while staying on Home).
    expect(w.find('[data-testid="vpn-proxies-tab-panel"]').exists()).toBe(false)

    vm.activeTab = 'proxies'
    await flushPromises()
    expect(w.find('[data-testid="vpn-proxies-tab-panel"]').exists()).toBe(true)

    // 1. Default 2-column independent masonry container with even/odd group distribution across 2 columns
    const masonry = w.find('[data-testid="vpn-proxy-group-masonry"]')
    expect(masonry.exists()).toBe(true)
    expect(masonry.attributes('data-group-columns')).toBe('2')
    const cols = masonry.findAll('[data-testid="vpn-proxy-group-col"]')
    expect(cols).toHaveLength(2)

    const col0Groups = cols[0]
      .findAll('[data-testid^="vpn-proxy-group-"]')
      .map((el) => el.attributes('data-testid')!.replace(/^vpn-proxy-group-/, ''))
      .filter((id) => id !== 'masonry' && id !== 'col' && id !== 'grid')
    const col1Groups = cols[1]
      .findAll('[data-testid^="vpn-proxy-group-"]')
      .map((el) => el.attributes('data-testid')!.replace(/^vpn-proxy-group-/, ''))
      .filter((id) => id !== 'masonry' && id !== 'col' && id !== 'grid')
    // idx 0 (🚀 节点选择), idx 2 (🔄 故障转移), idx 4 (🇯🇵 日本) -> left col;
    // idx 1 (♻️ 自动选择), idx 3 (⚖️ 负载均衡), idx 5 (🇸🇬 新加坡) -> right col
    expect(col0Groups[0]).toBe(GROUP_NODE_SELECT)
    expect(col0Groups[1]).toBe(GROUP_FAILOVER)
    expect(col1Groups[0]).toBe(GROUP_AUTO_SELECT)
    expect(col1Groups[1]).toBe(GROUP_LOAD_BALANCE)

    // 2. Only the primary selector group (🚀 节点选择) is expanded by default; all other groups start collapsed with dot strips
    const findByTestId = (id: string) => {
      const hit = w.findAll('[data-testid]').find((el) => el.attributes('data-testid') === id)
      expect(hit, `expected element with data-testid="${id}"`).toBeDefined()
      return hit!
    }
    const mainGroup = findByTestId(`vpn-proxy-group-${GROUP_NODE_SELECT}`)
    const autoGroup = findByTestId(`vpn-proxy-group-${GROUP_AUTO_SELECT}`)
    const jpGroup = findByTestId('vpn-proxy-group-🇯🇵 日本')
    const claudeGroup = findByTestId('vpn-proxy-group-Anthropic · Claude')
    expect(mainGroup.find('[data-testid="vpn-proxy-group-grid"]').exists()).toBe(true)
    expect(autoGroup.find('[data-testid="vpn-proxy-group-grid"]').exists()).toBe(false)
    expect(jpGroup.find('[data-testid="vpn-proxy-group-grid"]').exists()).toBe(false)
    expect(claudeGroup.find('[data-testid="vpn-proxy-group-grid"]').exists()).toBe(false)

    // 3. Exact 2-Row Header: Row 1 shows Clash kind badge (`Selector` / `URLTest`), live selected leaf latency (`74 ms`), and up/down chevron;
    // Row 2 ALWAYS shows active selection chain (`♻️ 自动选择 › Tokyo(Home)`) + always-visible dot strip in BOTH expanded and collapsed cards!
    expect(mainGroup.find('[data-testid="vpn-group-kind-badge"]').text()).toBe('Selector')
    expect(autoGroup.find('[data-testid="vpn-group-kind-badge"]').text()).toBe('URLTest')
    expect(mainGroup.find('[data-testid="vpn-group-header-latency"]').text()).toContain('74 ms')
    expect(mainGroup.find('[data-testid="vpn-group-header-latency"]').classes()).toContain('clash-rtt--good')
    expect(mainGroup.find('[data-testid="vpn-group-chevron"]').classes()).toContain('mdi-chevron-up')
    expect(claudeGroup.find('[data-testid="vpn-group-chevron"]').classes()).toContain('mdi-chevron-down')

    expect(mainGroup.find('[data-testid="vpn-group-active-chain"]').text()).toBe(`${GROUP_AUTO_SELECT} › Tokyo(Home)`)
    expect(mainGroup.find('[data-testid="vpn-group-dot-strip"]').exists()).toBe(true)
    expect(claudeGroup.find('[data-testid="vpn-group-active-chain"]').text()).toBe('🇯🇵 日本 › Tokyo(Home)')
    expect(claudeGroup.find('[data-testid="vpn-group-dot-strip"]').exists()).toBe(true)
    expect(
      mainGroup
        .findAll('[data-testid="vpn-group-dot"]')
        .find((d) => d.attributes('data-node-name') === GROUP_AUTO_SELECT)
        ?.classes(),
    ).toContain('yacd-dot--selected')

    // 4. Compact node cards display crisp Clash protocol/type labels (`VLESS`, `SS`, `HY2`, `URLTest`, `Fallback`, `LoadBalance`, `Direct`)
    const cardLabelInMain = (nodeName: string) => {
      const card = mainGroup
        .findAll('[data-testid="vpn-proxy-node-card"]')
        .find((el) => el.attributes('data-node-name') === nodeName)
      expect(card, `expected card ${nodeName}`).toBeDefined()
      return card!.find('[data-testid="vpn-node-kind-label"]').text()
    }
    expect(cardLabelInMain('📍 Tokyo(Home)')).toBe('VLESS')
    expect(cardLabelInMain('📍 Houston(po0-gz)')).toBe('SS')
    expect(cardLabelInMain('📍 Singapore(po0-gz)')).toBe('HY2')
    expect(cardLabelInMain('🇯🇵 日本')).toBe('URLTest')
    expect(cardLabelInMain(GROUP_AUTO_SELECT)).toBe('URLTest')
    expect(cardLabelInMain(GROUP_FAILOVER)).toBe('Fallback')
    expect(cardLabelInMain(GROUP_LOAD_BALANCE)).toBe('LoadBalance')
    expect(cardLabelInMain('DIRECT')).toBe('Direct')

    // 5. 2-col / 1-col toggle switches cleanly to 1-column stack and back to 2-column masonry
    await w.find('[data-testid="vpn-proxies-group-layout-1"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="vpn-proxy-group-masonry"]').attributes('data-group-columns')).toBe('1')
    expect(w.findAll('[data-testid="vpn-proxy-group-col"]')).toHaveLength(1)

    await w.find('[data-testid="vpn-proxies-group-layout-2"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="vpn-proxy-group-masonry"]').attributes('data-group-columns')).toBe('2')
    expect(w.findAll('[data-testid="vpn-proxy-group-col"]')).toHaveLength(2)

    // 6. Switching away from Proxies and back keeps VpnTemplateGroupsCard mounted via v-show (reusing exact DOM nodes)
    const mainCardElBeforeSwitch = findByTestId(`vpn-proxy-group-${GROUP_NODE_SELECT}`).element
    vm.activeTab = 'home'
    await flushPromises()
    const proxiesPanelHidden = w.find('[data-testid="vpn-proxies-tab-panel"]')
    expect(proxiesPanelHidden.exists()).toBe(true)
    expect((proxiesPanelHidden.element as HTMLElement).style.display).toBe('none')

    vm.activeTab = 'proxies'
    await flushPromises()
    expect((w.find('[data-testid="vpn-proxies-tab-panel"]').element as HTMLElement).style.display).not.toBe('none')
    expect(findByTestId(`vpn-proxy-group-${GROUP_NODE_SELECT}`).element).toBe(mainCardElBeforeSwitch)
  })

  it('renders ShellCrash Yacd-meta Rules + Rule Providers two-tab layout with search, add/delete, per-provider update, and empty fallback', async () => {
    const xboardTplWithProviders: VpnTemplatePayload = {
      ...mkServerXboardTemplate(),
      updated_at: '2026-12-16T08:00:00Z',
      rule_providers: {
        'rs-openai': {
          type: 'http',
          behavior: 'domain',
          format: 'yaml',
          url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat/geo/geosite/openai.yaml',
        },
        cncidr: {
          type: 'http',
          behavior: 'ipcidr',
          format: 'yaml',
        },
      },
    }

    // Pure helper unit check
    const mergedProviders = extractVpnRuleProviders({
      template: xboardTplWithProviders.rule_providers,
      live: {
        'rs-openai': {
          behavior: 'domain',
          vehicle_type: 'HTTP',
          rule_count: 142,
          updated_at: '2026-12-16T08:30:00Z',
        },
      },
    })
    expect(mergedProviders.find((p) => p.name === 'rs-openai')).toMatchObject({
      behavior: 'domain',
      vehicle_type: 'HTTP',
      rule_count: 142,
      source: 'live',
    })

    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          rule_providers: {
            'rs-openai': {
              behavior: 'domain',
              vehicle_type: 'HTTP',
              rule_count: 142,
              updated_at: '2026-12-16T08:30:00Z',
            },
          },
          profile: {
            route_mode: 'rule',
            template_preset: 'xboard',
            group_selections: {},
            custom_rules: ['DOMAIN-SUFFIX,custom.internal,DIRECT'],
            adblock_enabled: false,
            cn_bypass: true,
            ipv6_policy: 'prefer_ipv4',
            revision: 2,
          },
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTplWithProviders
      return {}
    })
    mockApi.put.mockImplementation(async (url, body) => {
      if (String(url).includes('/rule-providers/')) {
        return { rule_count: 188, updated_at: '2026-12-16T09:00:00Z' }
      }
      return { ...(body as Record<string, unknown>), revision: 3 }
    })

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const vm = w.vm as unknown as {
      activeTab: string
      rulesSubTab: 'rules' | 'providers'
      profileDraft: { template_preset: string; custom_rules: string[] }
    }
    vm.activeTab = 'rules'
    await flushPromises()

    // 1. Rules sub-tab: dense table with `#`, color-coded Type badge, Payload, Policy, and custom delete
    expect(w.find('[data-testid="vpn-rules-subtab-rules"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-rules-subtab-providers"]').exists()).toBe(true)
    const initialRows = w.findAll('[data-testid="vpn-rule-row"]')
    expect(initialRows.length).toBeGreaterThan(1)
    expect(initialRows[0].find('.vpn-rule-type--domain').exists()).toBe(true)
    expect(initialRows[0].text()).toContain('custom.internal')
    expect(initialRows[0].find('[data-testid="vpn-custom-rule-delete-btn"]').exists()).toBe(true)

    // Search filters rules cleanly
    const searchInput = w.find('[data-testid="vpn-rules-search-input"] input')
    await searchInput.setValue('anthropic')
    await flushPromises()
    expect(w.findAll('[data-testid="vpn-rule-row"]')).toHaveLength(1)
    await searchInput.setValue('')
    await flushPromises()

    // Toggle inline + Add Rule composer and add a rule
    expect(w.find('[data-testid="vpn-rules-add-form"]').exists()).toBe(false)
    await w.find('[data-testid="vpn-rules-add-toggle-btn"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="vpn-rules-add-form"]').exists()).toBe(true)
    await w.find('[data-testid="vpn-custom-rule-input"] input').setValue('DOMAIN,api.added.dev,DIRECT')
    await w.find('[data-testid="vpn-custom-rule-submit-btn"]').trigger('click')
    await flushPromises()
    expect(vm.profileDraft.custom_rules).toContain('DOMAIN,api.added.dev,DIRECT')

    // Delete custom rule works
    await w.find('[data-testid="vpn-custom-rule-delete-btn"]').trigger('click')
    await flushPromises()
    expect(vm.profileDraft.custom_rules).not.toContain('DOMAIN,api.added.dev,DIRECT')

    // 2. Rule Providers sub-tab: shows merged providers (`rs-openai` with 142 rules + `cncidr`), supports Update & Update All
    await w.find('[data-testid="vpn-rules-subtab-providers"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="vpn-rule-providers-panel"]').exists()).toBe(true)
    const cards = w.findAll('[data-testid="vpn-rule-provider-card"]')
    expect(cards.map((c) => c.attributes('data-provider-name'))).toEqual(['cncidr', 'rs-openai'])
    expect(cards[1].text()).toContain('142 rules')
    expect(cards[1].text()).toContain('domain')
    expect(cards[1].text()).toContain('HTTP')

    mockApi.put.mockClear()
    await w.find('[data-testid="vpn-rule-provider-update-rs-openai"]').trigger('click')
    await flushPromises()
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/gateway/gw-home/rule-providers/rs-openai`,
      {},
    )
    expect(w.find('[data-provider-name="rs-openai"]').text()).toContain('188 rules')

    mockApi.put.mockClear()
    await w.find('[data-testid="vpn-rule-providers-update-all-btn"]').trigger('click')
    await flushPromises()
    expect(mockApi.put).toHaveBeenCalledTimes(2)

    // 3. Empty/stopped state gracefully shown when no providers exist (Single mode + no live providers)
    const store = useVpnStore()
    store.topology = { ...store.topology!, rule_providers: null }
    vm.profileDraft.template_preset = 'none'
    // Clear local updated overrides via tenant-level empty check
    ;(w.vm as unknown as { liveRuleProviders: Record<string, unknown> }).liveRuleProviders = {}
    await flushPromises()
    expect(w.find('[data-testid="vpn-rule-providers-empty"]').exists()).toBe(true)
  })

  it('renders Admin Nodes compact Master-Detail Card/List view with search, role filters, and slide-over Detail Drawer', async () => {
    const xboardTpl = mkServerXboardTemplate()
    const nodesFixture = [
      {
        node_id: 'n-exit-jp',
        name: 'jp-raw-hostname',
        display_name: 'Tokyo Premium',
        overlay_ip: '100.64.0.10',
        online: true,
        is_exit_node: true,
        vpn_role: 'exit' as const,
        vpn_region: 'JP',
        vpn_region_label: '🇯🇵 日本',
        vpn_public_host: 'jp.example.com',
        vpn_flow_port: 18443,
        vpn_endpoints: [{ protocol: 'vless_reality', port: 443 }],
        enabled_protocols: ['vless_reality'],
        has_reality_key: true,
        has_ss2022_psk: false,
        has_hysteria2_obfs: false,
        vpn_traffic_multiplier: 1.5,
        carrier_config: {
          priority: 80,
          cpu_cores: 4,
          memory_mb: 8192,
          max_bandwidth_mbps: 1000,
          billing_mode: 'bidirectional_2x' as const,
          monthly_quota_bytes: 2048 * BYTES_PER_GB,
          quota_reset_day: 1,
          soft_limit_pct: 80,
          hard_limit_pct: 95,
          traffic_policy: 'all' as const,
        },
        carrier_usage: {
          period_start_ms: 1_765_000_000_000,
          used_tx_bytes: 6 * BYTES_PER_GB,
          used_rx_bytes: 6 * BYTES_PER_GB,
          used_bytes_billed: 12 * BYTES_PER_GB,
          calibrated_offset_bytes: 0,
          monthly_quota_bytes: 2048 * BYTES_PER_GB,
          used_pct: 0.6,
          soft_throttled: false,
          hard_exhausted: false,
        },
      },
      {
        node_id: 'n-entry-cn',
        name: 'po0-gz',
        overlay_ip: '100.64.0.20',
        online: true,
        is_exit_node: false,
        vpn_role: 'entry' as const,
        vpn_region: 'CN',
        vpn_region_label: 'CN',
        vpn_endpoints: [],
        enabled_protocols: ['hysteria2'],
        has_reality_key: false,
        has_ss2022_psk: false,
        has_hysteria2_obfs: true,
      },
      {
        node_id: 'n-off',
        name: 'idle-box',
        overlay_ip: '100.64.0.30',
        online: false,
        is_exit_node: false,
        vpn_role: 'none' as const,
        vpn_endpoints: [],
        enabled_protocols: [],
        has_reality_key: false,
        has_ss2022_psk: false,
        has_hysteria2_obfs: false,
      },
    ]

    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({ tenant_id: TENANT_A, is_admin: true })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      if (path.endsWith('/vpn/admin/nodes')) return { nodes: nodesFixture }
      if (path.endsWith('/vpn/admin/grants')) return { members: [] }
      if (path.endsWith('/vpn/admin/transit-policies')) return { policies: [] }
      return {}
    })

    const { wrapper: w } = await mountVpnView(TENANT_A, { stubAdminNodes: false, superAdmin: true })
    const vm = w.vm as unknown as { superAdminTab: string; saMatrixSub: string }
    vm.superAdminTab = 'matrix'
    vm.saMatrixSub = 'nodes'
    await flushPromises()

    // 1. Default Card Grid view renders all 3 compact master cards with ZERO inline inputs!
    const grid = w.find('[data-testid="vpn-admin-nodes-grid"]')
    expect(grid.exists()).toBe(true)
    expect(grid.findAll('input').length).toBe(0)
    const jpCard = w.find('[data-testid="vpn-admin-node-card-n-exit-jp"]')
    expect(jpCard.text()).toContain('Tokyo Premium')
    expect(jpCard.text()).toContain('P80')
    expect(jpCard.text()).toContain('12.0 GB / 2.0 TB')
    expect(w.find('[data-testid="vpn-admin-node-card-n-entry-cn"]').text()).toContain('Unlimited')

    // 2. Role filter chips filter cleanly
    await w.find('[data-testid="vpn-admin-nodes-filter-entry"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="vpn-admin-node-card-n-entry-cn"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-admin-node-card-n-exit-jp"]').exists()).toBe(false)
    await w.find('[data-testid="vpn-admin-nodes-filter-all"]').trigger('click')
    await flushPromises()

    // 3. Search filter matches by display_name / hostname / IP
    const searchInput = w.find('[data-testid="vpn-admin-nodes-search"] input')
    await searchInput.setValue('100.64.0.30')
    await flushPromises()
    expect(w.find('[data-testid="vpn-admin-node-card-n-off"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-admin-node-card-n-exit-jp"]').exists()).toBe(false)
    await searchInput.setValue('')
    await flushPromises()

    // 4. Card / List view toggle switches cleanly to dense List rows
    await w.find('[data-testid="vpn-admin-nodes-view-list"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="vpn-admin-nodes-list"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-admin-nodes-grid"]').exists()).toBe(false)
    expect(w.find('[data-testid="vpn-admin-nodes-list"]').findAll('input').length).toBe(0)

    // 5. Clicking a server row opens the Slide-Over Detail Drawer; Reset reverts draft; Close dismisses drawer
    await w.find('[data-testid="vpn-admin-node-card-n-exit-jp"]').trigger('click')
    await flushPromises()
    const drawer = w.find('[data-testid="vpn-admin-node-drawer"]')
    expect(drawer.exists()).toBe(true)
    expect(drawer.text()).toContain('Tokyo Premium')
    expect(drawer.text()).toContain('jp-raw-hostname')

    const prioInput = w.find('[data-testid="vpn-admin-node-priority-n-exit-jp"] input')
    await prioInput.setValue('99')
    expect((prioInput.element as HTMLInputElement).value).toBe('99')
    await w.find('[data-testid="vpn-admin-node-reset-n-exit-jp"]').trigger('click')
    await flushPromises()
    expect((prioInput.element as HTMLInputElement).value).toBe('80')

    await w.find('[data-testid="vpn-admin-node-drawer-close"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="vpn-admin-node-drawer"]').exists()).toBe(false)
  })

  it('supports unified Web UI remote VPN control for headless devices (switcher, Start/Stop, Proxies/Rules/Settings auto-push, strict per-device probe, 5s convergence poll, and v-show reuse)', async () => {
    const xboardTpl = mkServerXboardTemplate()
    const writeTextMock = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextMock },
      configurable: true,
    })

    let headlessDesiredRev = 0
    let headlessAppliedRev = 0
    let headlessApplyState: 'pending' | 'applied' | 'failed' = 'pending'
    let headlessFetchCount = 0
    let headlessEnabled = false
    let headlessMode: 'off' | 'proxy' | 'tun' | 'router_mix' = 'off'

    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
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
              endpoints: [{ protocol: 'vless_reality', port: 443 }],
            },
            {
              node_id: 'exit-sg',
              agent_id: 'a-sg',
              name: 'sg-edge-02',
              overlay_ip: '100.64.0.11',
              role: 'exit',
              region: 'SG',
              region_label: '🇸🇬 新加坡',
              online: true,
              endpoints: [{ protocol: 'hysteria2', port: 8443 }],
            },
          ],
          regions: [
            { region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['exit-jp'], online_count: 1 },
            { region: 'SG', label: '🇸🇬 新加坡', exit_node_ids: ['exit-sg'], online_count: 1 },
          ],
          manageable_gateways: [
            {
              agent_id: 'gw-router',
              name: 'openwrt-router',
              online: true,
              enabled: true,
              gateway_mode: 'router_mix',
              desired_rev: 4,
              applied_rev: 4,
              apply_state: 'applied',
              firewall_backend: 'nftables',
              gateway_modes: ['off', 'proxy', 'tun', 'router_mix'],
            },
            {
              agent_id: 'headless-srv',
              name: 'ubuntu-gpu-headless',
              online: true,
              enabled: false,
              gateway_mode: 'off',
              desired_rev: 0,
              applied_rev: 0,
              apply_state: 'pending',
              firewall_backend: null,
              gateway_modes: ['off', 'proxy', 'tun'],
            },
            {
              agent_id: 'wsl-offline',
              name: 'win-wsl-box',
              online: false,
              enabled: false,
              gateway_mode: 'off',
              desired_rev: 0,
              applied_rev: 0,
              apply_state: 'pending',
              firewall_backend: null,
              gateway_modes: ['off', 'proxy', 'tun'],
            },
          ],
        })
      }
      if (path === `/tenant/${TENANT_B}/vpn/topology`) {
        return mkTopology({ tenant_id: TENANT_B, manageable_gateways: [], profile: null })
      }
      if (path === `/tenant/${TENANT_A}/vpn/gateway/headless-srv`) {
        headlessFetchCount += 1
        // Simulate agent converging on subsequent 5s poll after a push
        if (headlessDesiredRev > 0 && headlessFetchCount >= 2) {
          headlessAppliedRev = headlessDesiredRev
          headlessApplyState = 'applied'
        }
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'headless-srv',
          agent_name: 'ubuntu-gpu-headless',
          online: true,
          enabled: headlessEnabled,
          gateway_mode: headlessMode,
          route_mode: 'rule',
          template_preset: 'xboard',
          group_selections: { [GROUP_NODE_SELECT]: '📍 jp-tokyo-01' },
          custom_rules: ['DOMAIN-SUFFIX,corp.local,DIRECT'],
          desired_rev: headlessDesiredRev,
          applied_rev: headlessAppliedRev,
          apply_state: headlessApplyState,
          allow_lan_proxy: false,
          dns_port: 5353,
          live_caps: {
            protocol_version: 1,
            client: true,
            gateway: false,
            gateway_modes: ['off', 'proxy', 'tun'],
          },
          active_paths: [
            {
              group: GROUP_NODE_SELECT,
              target: 'jp-tokyo-01',
              exit_node_id: 'exit-jp',
              entry_node_id: 'entry-gz',
              entry_name: 'po0-gz',
              transport: 'vless_reality',
              rtt_ms: 68,
              healthy: true,
            },
          ],
        })
      }
      if (path === `/tenant/${TENANT_A}/vpn/gateway/gw-router`) {
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'gw-router',
          agent_name: 'openwrt-router',
          online: true,
          enabled: true,
          gateway_mode: 'router_mix',
          live_caps: {
            protocol_version: 1,
            client: true,
            gateway: true,
            firewall_backend: 'nftables',
            gateway_modes: ['off', 'proxy', 'tun', 'router_mix'],
          },
        })
      }
      if (path === `/tenant/${TENANT_A}/vpn/gateway/wsl-offline`) {
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'wsl-offline',
          agent_name: 'win-wsl-box',
          online: false,
          enabled: false,
          gateway_mode: 'off',
          desired_rev: 0,
          applied_rev: 0,
          apply_state: 'pending',
          active_paths: [],
          live_caps: {
            protocol_version: 1,
            client: true,
            gateway: false,
            gateway_modes: ['off', 'proxy', 'tun'],
          },
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })

    mockApi.put.mockImplementation(async (url: string, body: unknown) => {
      const req = body as Record<string, unknown>
      if (url === `/tenant/${TENANT_A}/vpn/gateway/headless-srv/config`) {
        headlessDesiredRev += 1
        headlessApplyState = 'pending'
        headlessEnabled = Boolean(req.enabled)
        headlessMode = req.gateway_mode as 'off' | 'proxy' | 'tun' | 'router_mix'
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'headless-srv',
          agent_name: 'ubuntu-gpu-headless',
          online: true,
          enabled: headlessEnabled,
          gateway_mode: headlessMode,
          route_mode: req.route_mode as 'rule' | 'global' | 'direct',
          template_preset: String(req.template_preset || 'xboard'),
          group_selections: (req.group_selections as Record<string, string>) ?? {},
          custom_rules: (req.custom_rules as string[]) ?? [],
          lan_fail_policy: (req.lan_fail_policy as 'availability_first' | 'strict_vpn') ?? 'availability_first',
          cn_bypass: Boolean(req.cn_bypass),
          ipv6_redir: Boolean(req.ipv6_redir),
          adblock_enabled: Boolean(req.adblock_enabled),
          dns_port: Number(req.dns_port) || 5353,
          allow_lan_proxy: Boolean(req.allow_lan_proxy),
          desired_rev: headlessDesiredRev,
          applied_rev: headlessAppliedRev,
          apply_state: headlessApplyState,
          live_caps: {
            protocol_version: 1,
            client: true,
            gateway: false,
            gateway_modes: ['off', 'proxy', 'tun'],
          },
        })
      }
      return { ...req, revision: 3 }
    })

    const { wrapper: w, router } = await mountVpnView(TENANT_A)
    const store = useVpnStore()
    // Seed a different RTT on gw-router to verify zero cross-device latency bleed!
    store.gatewayProbesById['gw-router'] = {
      request_id: 'router-probe',
      results: [{ target_id: '📍 sg-edge-02', ok: true, rtt_ms: 19 }],
    }

    const vm = w.vm as unknown as {
      activeTab: 'home' | 'proxies' | 'connections' | 'rules' | 'settings' | 'admin'
      selectedDeviceId: string
      targetDeviceItems: Array<{ value: string; title: string; statusTag: string }>
      onSelectTargetDevice: (id: string) => void
      onSelectedDeviceSettingChange: (patch: Record<string, unknown>) => void
    }

    // 1. Top Target Device Switcher is visible and lists Account Default + router + headless client devices
    expect(w.find('[data-testid="vpn-device-switcher"]').exists()).toBe(true)
    expect(vm.targetDeviceItems.map((i) => i.value)).toEqual([
      '',
      'gw-router',
      'headless-srv',
      'wsl-offline',
    ])
    expect(vm.targetDeviceItems[1].statusTag).toBe('ON · ROUTER')
    expect(vm.targetDeviceItems[2].statusTag).toBe('OFF')

    // Select headless Linux client device -> URL query syncs + immediate fetchGateway + dedicated Home panel
    vm.onSelectTargetDevice('headless-srv')
    await flushPromises()
    expect(router.currentRoute.value.query.device).toBe('headless-srv')
    expect(mockApi.get).toHaveBeenCalledWith(`/tenant/${TENANT_A}/vpn/gateway/headless-srv`)
    expect(w.find('[data-testid="vpn-device-home-panel"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-device-home-name"]').text()).toBe('ubuntu-gpu-headless')
    // Headless client hides Router Mix toggle!
    expect(w.find('[data-testid="vpn-device-mode-proxy"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-device-mode-tun"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-device-mode-router-mix"]').exists()).toBe(false)
    // Active Paths card renders resolved Exit + Entry + transport + RTT
    const pathRow = w.find('[data-testid="vpn-device-active-path-row"]')
    expect(pathRow.exists()).toBe(true)
    expect(pathRow.text()).toContain('jp-tokyo-01')
    expect(pathRow.text()).toContain('po0-gz')
    expect(pathRow.text()).toContain('68 ms')

    // 1-click Copy Proxy Env copies exact headless shell exports
    await w.find('[data-testid="vpn-device-copy-proxy-env-btn"]').trigger('click')
    await flushPromises()
    expect(writeTextMock).toHaveBeenCalledWith(
      'export http_proxy=http://127.0.0.1:7890 https_proxy=http://127.0.0.1:7890 all_proxy=socks5h://127.0.0.1:7890',
    )

    // 2. One-click Start VPN from OFF -> defaults gateway_mode to 'proxy', pushes PUT /vpn/gateway/headless-srv/config,
    //    and 5s visibility-aware poll converges Syncing -> Applied!
    vi.useFakeTimers()
    mockApi.put.mockClear()
    await w.find('[data-testid="vpn-device-power-btn"]').trigger('click')
    await vi.advanceTimersByTimeAsync(0)
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/gateway/headless-srv/config`,
      expect.objectContaining({
        enabled: true,
        gateway_mode: 'proxy',
      }),
    )
    expect(w.find('[data-testid="vpn-device-convergence-pill"]').text()).toContain('Syncing rev 0/1')

    await vi.advanceTimersByTimeAsync(5000)
    expect(w.find('[data-testid="vpn-device-convergence-pill"]').text()).toContain('Applied')

    // Stop VPN toggles enabled=false cleanly
    mockApi.put.mockClear()
    await w.find('[data-testid="vpn-device-power-btn"]').trigger('click')
    await vi.advanceTimersByTimeAsync(0)
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/gateway/headless-srv/config`,
      expect.objectContaining({
        enabled: false,
      }),
    )
    vi.useRealTimers()

    // 3. Proxies tab in Device mode: node selection auto-pushes to PUT /vpn/gateway/headless-srv/config,
    //    probe strictly targets POST /vpn/gateway/headless-srv/probe (NEVER gw-router!), AND v-show DOM reuse passes!
    vm.activeTab = 'proxies'
    await flushPromises()
    expect(w.find('[data-testid="vpn-device-proxies-banner"]').text()).toContain('ubuntu-gpu-headless')

    const findByTestId = (id: string) => {
      const hit = w.findAll('[data-testid]').find((el) => el.attributes('data-testid') === id)
      expect(hit, `expected element with data-testid="${id}"`).toBeDefined()
      return hit!
    }
    const mainGroup = () => findByTestId(`vpn-proxy-group-${GROUP_NODE_SELECT}`)
    const sgCard = () =>
      mainGroup()
        .findAll('[data-testid="vpn-proxy-node-card"]')
        .find((el) => el.attributes('data-node-name') === '📍 sg-edge-02')!

    // Must NOT leak gw-router's 19ms RTT into headless-srv!
    expect(sgCard().find('[data-testid="vpn-node-rtt-btn"]').text()).not.toContain('19 ms')

    // Click node card -> pushes PUT /vpn/gateway/headless-srv/config (NOT /vpn/profile!)
    mockApi.put.mockClear()
    await sgCard().trigger('click')
    await flushPromises()
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/gateway/headless-srv/config`,
      expect.objectContaining({
        group_selections: expect.objectContaining({
          [GROUP_NODE_SELECT]: '📍 sg-edge-02',
        }),
      }),
    )
    expect(mockApi.put).not.toHaveBeenCalledWith(`/tenant/${TENANT_A}/vpn/profile`, expect.anything())

    // Single-node probe -> strictly invokes POST /vpn/gateway/headless-srv/probe and renders headless RTT (94 ms)!
    mockApi.post.mockClear()
    mockApi.post.mockResolvedValueOnce({
      request_id: 'probe-headless-1',
      results: [{ target_id: '📍 sg-edge-02', ok: true, rtt_ms: 94 }],
    })
    await sgCard().find('[data-testid="vpn-node-rtt-btn"]').trigger('click')
    await flushPromises()
    expect(mockApi.post).toHaveBeenCalledTimes(1)
    expect(mockApi.post).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/gateway/headless-srv/probe`,
      { group_or_exits: ['proxy:📍 sg-edge-02'], timeout_ms: 5000 },
    )
    expect(sgCard().find('[data-testid="vpn-node-rtt-btn"]').text()).toContain('94 ms')

    // v-show DOM reuse check across tab switch while in Device mode
    const mainCardElBefore = mainGroup().element
    vm.activeTab = 'rules'
    await flushPromises()
    expect((w.find('[data-testid="vpn-proxies-tab-panel"]').element as HTMLElement).style.display).toBe('none')

    // 4. Rules tab in Device mode: reads device custom_rules & auto-pushes add/remove to headless-srv
    expect(w.find('[data-testid="vpn-device-rules-banner"]').text()).toContain('ubuntu-gpu-headless')
    expect(w.find('[data-testid="vpn-rules-table"]').text()).toContain('corp.local')
    mockApi.put.mockClear()
    await w.find('[data-testid="vpn-rules-add-toggle-btn"]').trigger('click')
    await flushPromises()
    await w.find('[data-testid="vpn-custom-rule-input"] input').setValue('DOMAIN,headless.internal,DIRECT')
    await w.find('[data-testid="vpn-custom-rule-submit-btn"]').trigger('click')
    await flushPromises()
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/gateway/headless-srv/config`,
      expect.objectContaining({
        custom_rules: expect.arrayContaining(['DOMAIN,headless.internal,DIRECT', 'DOMAIN-SUFFIX,corp.local,DIRECT']),
      }),
    )

    // 5. Settings tab in Device mode: clear banner naming device, hides redundant VpnGatewayTab & hides lan_fail_policy for headless client, pushes setting changes
    vm.activeTab = 'settings'
    await flushPromises()
    expect(w.find('[data-testid="vpn-device-settings-banner"]').text()).toContain('ubuntu-gpu-headless')
    expect(w.find('[data-testid="vpn-settings-gateways-card"]').exists()).toBe(false)
    expect(w.find('[data-testid="vpn-device-setting-lan-fail-policy-row"]').exists()).toBe(false)
    mockApi.put.mockClear()
    vm.onSelectedDeviceSettingChange({ allow_lan_proxy: true })
    await flushPromises()
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/gateway/headless-srv/config`,
      expect.objectContaining({
        allow_lan_proxy: true,
      }),
    )

    // Switching back to Proxies preserves exact v-show DOM element!
    vm.activeTab = 'proxies'
    await flushPromises()
    expect(mainGroup().element).toBe(mainCardElBefore)

    // 6. Router device DOES show Router Mix in Home and lan_fail_policy in Settings
    vm.onSelectTargetDevice('gw-router')
    vm.activeTab = 'home'
    await flushPromises()
    expect(w.find('[data-testid="vpn-device-mode-router-mix"]').exists()).toBe(true)
    vm.activeTab = 'settings'
    await flushPromises()
    expect(w.find('[data-testid="vpn-device-setting-lan-fail-policy-row"]').exists()).toBe(true)

    // 7. Offline device disables Test All and NEVER falls back to probing gw-router!
    vm.onSelectTargetDevice('wsl-offline')
    vm.activeTab = 'home'
    await flushPromises()
    expect(w.find('[data-testid="vpn-device-offline-alert"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-device-home-test-all-btn"]').attributes('disabled')).toBeDefined()
    mockApi.post.mockClear()
    await w.find('[data-testid="vpn-device-home-test-all-btn"]').trigger('click')
    await flushPromises()
    expect(mockApi.post).not.toHaveBeenCalled()

    // 8. Tenant switch cleanly resets selectedDeviceId back to '' (Account Default)
    await router.push(`/tenant/${TENANT_B}/vpn`)
    await flushPromises()
    expect(vm.selectedDeviceId).toBe('')
  })

  it('blocks device saves and disables controls before full GET hydration completes or after GET failure (#1)', async () => {
    const xboardTpl = mkServerXboardTemplate()
    let resolveGatewayGet!: (gw: VpnGatewayStatusResponse) => void
    let rejectGatewayGet!: (err: Error) => void
    let gwCallCount = 0

    mockApi.get.mockImplementation((path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return Promise.resolve(
          mkTopology({
            tenant_id: TENANT_A,
            manageable_gateways: [
              {
                agent_id: 'headless-srv',
                name: 'ubuntu-gpu-headless',
                online: true,
                enabled: true,
                gateway_mode: 'proxy',
                desired_rev: 5,
                applied_rev: 5,
                apply_state: 'applied',
                firewall_backend: null,
                gateway_modes: ['off', 'proxy', 'tun'],
              },
            ],
          }),
        )
      }
      if (path === `/tenant/${TENANT_A}/vpn/gateway/headless-srv`) {
        gwCallCount += 1
        if (gwCallCount === 1) {
          return new Promise<VpnGatewayStatusResponse>((resolve, reject) => {
            resolveGatewayGet = resolve
            rejectGatewayGet = reject
          })
        }
        return Promise.resolve(
          mkGatewayStatus({
            tenant_id: TENANT_A,
            agent_id: 'headless-srv',
            agent_name: 'ubuntu-gpu-headless',
            online: true,
            enabled: true,
            gateway_mode: 'proxy',
            route_mode: 'global',
            desired_rev: 5,
            applied_rev: 5,
            apply_state: 'applied',
            custom_rules: ['DOMAIN,existing.internal,DIRECT'],
            dns_port: 5359,
            live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy', 'tun'] },
          }),
        )
      }
      if (path.endsWith('/vpn/templates')) return Promise.resolve({ templates: [] })
      if (path.includes('/vpn/templates/')) return Promise.resolve(xboardTpl)
      return Promise.resolve({})
    })

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const vm = w.vm as unknown as {
      activeTab: 'home' | 'proxies' | 'connections' | 'rules' | 'settings' | 'admin'
      onSelectTargetDevice: (id: string) => void
      saveDeviceConfig: (id: string, patch?: Record<string, unknown>) => Promise<void>
      onToggleSelectedDevicePower: () => void
      onSelectedDeviceSettingChange: (patch: Record<string, unknown>) => void
      onRouteModeChange: (mode: 'rule' | 'global' | 'direct') => void
      onGroupSelectionsChange: (sel: Record<string, string>) => void
    }

    // Select device while GET /vpn/gateway/headless-srv is still pending
    vm.onSelectTargetDevice('headless-srv')
    await flushPromises()

    // Home: power button disabled, loading hint visible, NO summary-derived PUT allowed!
    expect(w.find('[data-testid="vpn-device-hydrating-state"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-device-power-btn"]').attributes('disabled')).toBeDefined()

    // Programmatic mutation attempts & direct saveDeviceConfig MUST abort before hydration!
    mockApi.put.mockClear()
    vm.onToggleSelectedDevicePower()
    vm.onSelectedDeviceSettingChange({ allow_lan_proxy: true })
    vm.onRouteModeChange('direct')
    vm.onGroupSelectionsChange({ [GROUP_NODE_SELECT]: 'DIRECT' })
    await vm.saveDeviceConfig('headless-srv', { allow_lan_proxy: true })
    await flushPromises()
    expect(mockApi.put).not.toHaveBeenCalled()

    // Proxies, Rules, Settings also disable mutations before hydration
    vm.activeTab = 'proxies'
    await flushPromises()
    expect(w.find('[data-testid="vpn-device-proxies-guard"]').attributes('aria-disabled')).toBe('true')
    vm.activeTab = 'rules'
    await flushPromises()
    expect(w.find('[data-testid="vpn-rules-add-toggle-btn"]').attributes('disabled')).toBeDefined()
    vm.activeTab = 'settings'
    await flushPromises()
    expect(w.find('[data-testid="vpn-device-settings-save-btn"]').attributes('disabled')).toBeDefined()

    // Now fail initial GET -> Retry button appears, controls stay disabled, PUT still blocked!
    vm.activeTab = 'home'
    await flushPromises()
    rejectGatewayGet(new Error('503 gateway unavailable'))
    await flushPromises()
    expect(w.find('[data-testid="vpn-device-load-error"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-device-retry-load-btn"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-device-power-btn"]').attributes('disabled')).toBeDefined()
    await vm.saveDeviceConfig('headless-srv', { enabled: false })
    expect(mockApi.put).not.toHaveBeenCalled()

    // Click Retry -> GET #2 succeeds -> controls unlock and authoritative draft is hydrated!
    await w.find('[data-testid="vpn-device-retry-load-btn"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="vpn-device-load-error"]').exists()).toBe(false)
    expect(w.find('[data-testid="vpn-device-power-btn"]').attributes('disabled')).toBeUndefined()
    void resolveGatewayGet
  })

  it('delta-merges ONLY locally modified fields on 409 conflict and surfaces clear conflict banner on double 409 (#2)', async () => {
    const xboardTpl = mkServerXboardTemplate()
    let getCount = 0

    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          manageable_gateways: [
            {
              agent_id: 'headless-srv',
              name: 'ubuntu-gpu-headless',
              online: true,
              enabled: true,
              gateway_mode: 'proxy',
              desired_rev: 1,
              applied_rev: 1,
              apply_state: 'applied',
              gateway_modes: ['off', 'proxy', 'tun'],
            },
          ],
        })
      }
      if (path === `/tenant/${TENANT_A}/vpn/gateway/headless-srv`) {
        getCount += 1
        if (getCount === 1) {
          return mkGatewayStatus({
            tenant_id: TENANT_A,
            agent_id: 'headless-srv',
            agent_name: 'ubuntu-gpu-headless',
            online: true,
            enabled: true,
            gateway_mode: 'proxy',
            route_mode: 'rule',
            allow_lan_proxy: false,
            cn_bypass: true,
            adblock_enabled: false,
            dns_port: 5353,
            group_selections: {
              [GROUP_NODE_SELECT]: '📍 jp-tokyo-01',
              'Anthropic · Claude': '📍 jp-tokyo-01',
            },
            custom_rules: ['DOMAIN,a.local,DIRECT'],
            desired_rev: 1,
            applied_rev: 1,
            apply_state: 'applied',
            live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy', 'tun'] },
          })
        }
        // Concurrent operator changed route_mode -> 'global', cn_bypass -> false, dns_port -> 5355,
        // and Anthropic · Claude -> 'DIRECT' at rev 2!
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'headless-srv',
          agent_name: 'ubuntu-gpu-headless',
          online: true,
          enabled: true,
          gateway_mode: 'proxy',
          route_mode: 'global',
          allow_lan_proxy: false,
          cn_bypass: false,
          adblock_enabled: false,
          dns_port: 5355,
          group_selections: {
            [GROUP_NODE_SELECT]: '📍 jp-tokyo-01',
            'Anthropic · Claude': 'DIRECT',
          },
          custom_rules: ['DOMAIN,a.local,DIRECT', 'DOMAIN,remote.local,DIRECT'],
          desired_rev: 2,
          applied_rev: 2,
          apply_state: 'applied',
          live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy', 'tun'] },
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })

    // First PUT conflicts (409), retry PUT succeeds (rev 3)
    mockApi.put
      .mockRejectedValueOnce(Object.assign(new Error('revision conflict'), { status: 409 }))
      .mockImplementationOnce(async (_url: string, body: unknown) => {
        const req = body as Record<string, unknown>
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'headless-srv',
          agent_name: 'ubuntu-gpu-headless',
          online: true,
          enabled: Boolean(req.enabled),
          gateway_mode: req.gateway_mode as 'proxy',
          route_mode: req.route_mode as 'global',
          allow_lan_proxy: Boolean(req.allow_lan_proxy),
          cn_bypass: Boolean(req.cn_bypass),
          adblock_enabled: Boolean(req.adblock_enabled),
          dns_port: Number(req.dns_port),
          group_selections: req.group_selections as Record<string, string>,
          custom_rules: req.custom_rules as string[],
          desired_rev: 3,
          applied_rev: 2,
          apply_state: 'pending',
          live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy', 'tun'] },
        })
      })

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const vm = w.vm as unknown as {
      onSelectTargetDevice: (id: string) => void
      onSelectedDeviceSettingChange: (patch: Record<string, unknown>) => void
      selectedDeviceDraft: {
        allow_lan_proxy: boolean
        route_mode: string
        cn_bypass: boolean
        dns_port: number
        group_selections: Record<string, string>
      } | null
    }

    vm.onSelectTargetDevice('headless-srv')
    await flushPromises()
    expect(getCount).toBe(1)

    // Local user changes ONLY allow_lan_proxy -> true
    mockApi.put.mockClear()
    vm.onSelectedDeviceSettingChange({ allow_lan_proxy: true })
    await flushPromises()

    expect(mockApi.put).toHaveBeenCalledTimes(2)
    expect(mockApi.put).toHaveBeenNthCalledWith(
      2,
      `/tenant/${TENANT_A}/vpn/gateway/headless-srv/config`,
      expect.objectContaining({
        expected_desired_rev: 2,
        allow_lan_proxy: true, // local delta applied!
        route_mode: 'global', // concurrent operator change preserved!
        cn_bypass: false, // concurrent operator change preserved!
        dns_port: 5355, // concurrent operator change preserved!
        group_selections: {
          [GROUP_NODE_SELECT]: '📍 jp-tokyo-01',
          'Anthropic · Claude': 'DIRECT',
        },
      }),
    )

    // Double 409 conflict -> stops after 1 retry, surfaces clear conflict banner, and restores authoritative server draft!
    mockApi.put.mockClear()
    mockApi.put
      .mockRejectedValueOnce(Object.assign(new Error('conflict 1'), { status: 409 }))
      .mockRejectedValueOnce(Object.assign(new Error('conflict 2'), { status: 409 }))

    vm.onSelectedDeviceSettingChange({ adblock_enabled: true })
    await flushPromises()

    expect(mockApi.put).toHaveBeenCalledTimes(2)
    expect(w.find('[data-testid="vpn-device-apply-error"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-device-apply-error"]').text().toLowerCase()).toContain('concurrently')
    // Restored to authoritative server draft fetched on 409 (allow_lan_proxy: false, adblock_enabled: false)
    expect(vm.selectedDeviceDraft?.allow_lan_proxy).toBe(false)
  })

  it('clears queued device saves on PUT failure and restores authoritative draft so future polls still hydrate (#4)', async () => {
    const xboardTpl = mkServerXboardTemplate()
    let rejectFirstPut!: (err: Error) => void
    let serverCnBypass = true

    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          manageable_gateways: [
            {
              agent_id: 'headless-srv',
              name: 'ubuntu-gpu-headless',
              online: true,
              enabled: true,
              gateway_mode: 'proxy',
              desired_rev: 2,
              applied_rev: 2,
              apply_state: 'applied',
              gateway_modes: ['off', 'proxy', 'tun'],
            },
          ],
        })
      }
      if (path === `/tenant/${TENANT_A}/vpn/gateway/headless-srv`) {
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'headless-srv',
          agent_name: 'ubuntu-gpu-headless',
          online: true,
          enabled: true,
          gateway_mode: 'proxy',
          allow_lan_proxy: false,
          cn_bypass: serverCnBypass,
          desired_rev: 2,
          applied_rev: 2,
          apply_state: 'applied',
          live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy', 'tun'] },
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })

    mockApi.put.mockImplementationOnce(
      () =>
        new Promise((_, reject) => {
          rejectFirstPut = reject
        }),
    )

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const vm = w.vm as unknown as {
      onSelectTargetDevice: (id: string) => void
      onSelectedDeviceSettingChange: (patch: Record<string, unknown>) => void
      selectedDeviceDraft: { allow_lan_proxy: boolean; cn_bypass: boolean } | null
    }

    vi.useFakeTimers()
    vm.onSelectTargetDevice('headless-srv')
    await vi.advanceTimersByTimeAsync(0)

    // Queue Edit #1 (in-flight) and Edit #2 (queued while #1 is in-flight)
    vm.onSelectedDeviceSettingChange({ allow_lan_proxy: true })
    await vi.advanceTimersByTimeAsync(0)
    vm.onSelectedDeviceSettingChange({ cn_bypass: false })
    await vi.advanceTimersByTimeAsync(0)
    expect(mockApi.put).toHaveBeenCalledTimes(1)

    // Edit #1 fails terminally with HTTP 500 -> MUST clear queued Edit #2, surface error, and restore authoritative draft!
    rejectFirstPut(Object.assign(new Error('500 internal error'), { status: 500 }))
    await vi.advanceTimersByTimeAsync(0)

    expect(mockApi.put).toHaveBeenCalledTimes(1)
    expect(w.find('[data-testid="vpn-device-apply-error"]').text()).toContain('500 internal error')
    expect(vm.selectedDeviceDraft?.allow_lan_proxy).toBe(false)
    expect(vm.selectedDeviceDraft?.cn_bypass).toBe(true)

    // Subsequent background 5s poll MUST still hydrate cleanly (NOT permanently locked out by stranded queue!)
    serverCnBypass = false
    await vi.advanceTimersByTimeAsync(5000)
    expect(vm.selectedDeviceDraft?.cn_bypass).toBe(false)
    vi.useRealTimers()
  })

  it('normalizes router_mix -> off when stopping a device that lost router_mix capability, hides ipv6_redir toggle while preserving payload value, and displays reported/default proxy port (#3, #8, #16)', async () => {
    const xboardTpl = mkServerXboardTemplate()
    const writeTextMock = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextMock },
      configurable: true,
    })

    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          manageable_gateways: [
            {
              agent_id: 'downgraded-box',
              name: 'downgraded-router',
              online: true,
              enabled: true,
              gateway_mode: 'router_mix',
              desired_rev: 3,
              applied_rev: 3,
              apply_state: 'applied',
              gateway_modes: ['off', 'proxy', 'tun'],
            },
          ],
        })
      }
      if (path === `/tenant/${TENANT_A}/vpn/gateway/downgraded-box`) {
        return {
          ...mkGatewayStatus({
            tenant_id: TENANT_A,
            agent_id: 'downgraded-box',
            agent_name: 'downgraded-router',
            online: true,
            enabled: true,
            gateway_mode: 'router_mix',
            ipv6_redir: true,
            desired_rev: 3,
            applied_rev: 3,
            apply_state: 'applied',
            live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy', 'tun'] },
          }),
          listen_addr: '127.0.0.1:8890',
        }
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })

    mockApi.put.mockImplementation(async (_url: string, body: unknown) => {
      const req = body as Record<string, unknown>
      return mkGatewayStatus({
        tenant_id: TENANT_A,
        agent_id: 'downgraded-box',
        agent_name: 'downgraded-router',
        online: true,
        enabled: Boolean(req.enabled),
        gateway_mode: req.gateway_mode as 'off',
        ipv6_redir: Boolean(req.ipv6_redir),
        desired_rev: 4,
        applied_rev: 4,
        apply_state: 'applied',
        live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy', 'tun'] },
      })
    })

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const vm = w.vm as unknown as {
      activeTab: 'home' | 'settings'
      onSelectTargetDevice: (id: string) => void
    }

    vm.onSelectTargetDevice('downgraded-box')
    await flushPromises()

    // #16: Reported listen_addr port (8890) is rendered and copied (and fallback hint is hidden!)
    expect(w.find('[data-testid="vpn-device-proxy-env-cmd"]').text()).toContain('127.0.0.1:8890')
    expect(w.find('[data-testid="vpn-device-proxy-env-default-hint"]').exists()).toBe(false)
    await w.find('[data-testid="vpn-device-copy-proxy-env-btn"]').trigger('click')
    await flushPromises()
    expect(writeTextMock).toHaveBeenCalledWith(
      'export http_proxy=http://127.0.0.1:8890 https_proxy=http://127.0.0.1:8890 all_proxy=socks5h://127.0.0.1:8890',
    )

    // #8: Settings hides unapplied ipv6_redir toggle!
    vm.activeTab = 'settings'
    await flushPromises()
    expect(w.find('[data-testid="vpn-device-setting-ipv6-redir"]').exists()).toBe(false)

    // #3 + #8: Stopping VPN normalizes stale router_mix -> 'off' AND preserves ipv6_redir: true unchanged!
    vm.activeTab = 'home'
    await flushPromises()
    mockApi.put.mockClear()
    await w.find('[data-testid="vpn-device-power-btn"]').trigger('click')
    await flushPromises()
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/gateway/downgraded-box/config`,
      expect.objectContaining({
        enabled: false,
        gateway_mode: 'off',
        ipv6_redir: true,
      }),
    )
  })

  it('shows Router Mix for legacy routers with gateway:true and empty gateway_modes (#12)', async () => {
    const xboardTpl = mkServerXboardTemplate()
    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          manageable_gateways: [
            {
              agent_id: 'legacy-router',
              name: 'openwrt-legacy',
              online: true,
              enabled: true,
              gateway_mode: 'router_mix',
              desired_rev: 2,
              applied_rev: 2,
              apply_state: 'applied',
              gateway_modes: [],
            },
          ],
        })
      }
      if (path === `/tenant/${TENANT_A}/vpn/gateway/legacy-router`) {
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'legacy-router',
          agent_name: 'openwrt-legacy',
          online: true,
          enabled: true,
          gateway_mode: 'router_mix',
          desired_rev: 2,
          applied_rev: 2,
          apply_state: 'applied',
          live_caps: {
            protocol_version: 1,
            client: true,
            gateway: true,
            gateway_modes: [],
          },
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const vm = w.vm as unknown as {
      activeTab: 'home' | 'settings'
      onSelectTargetDevice: (id: string) => void
    }

    vm.onSelectTargetDevice('legacy-router')
    await flushPromises()
    expect(w.find('[data-testid="vpn-device-mode-router-mix"]').exists()).toBe(true)

    vm.activeTab = 'settings'
    await flushPromises()
    expect(w.find('[data-testid="vpn-device-setting-lan-fail-policy-row"]').exists()).toBe(true)
  })

  it('does not perpetually poll never-configured devices (desired_rev === 0) and backs off cleanly on transient poll failure (#9, #13)', async () => {
    const xboardTpl = mkServerXboardTemplate()
    let idleGetCalls = 0
    let activeGetCalls = 0

    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          manageable_gateways: [
            {
              agent_id: 'never-configured',
              name: 'idle-headless',
              online: false,
              enabled: false,
              gateway_mode: 'off',
              desired_rev: 0,
              applied_rev: 0,
              apply_state: 'pending',
              gateway_modes: ['off', 'proxy', 'tun'],
            },
            {
              agent_id: 'syncing-dev',
              name: 'syncing-headless',
              online: true,
              enabled: true,
              gateway_mode: 'proxy',
              desired_rev: 2,
              applied_rev: 1,
              apply_state: 'pending',
              gateway_modes: ['off', 'proxy', 'tun'],
            },
          ],
        })
      }
      if (path === `/tenant/${TENANT_A}/vpn/gateway/never-configured`) {
        idleGetCalls += 1
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'never-configured',
          agent_name: 'idle-headless',
          online: false,
          enabled: false,
          gateway_mode: 'off',
          desired_rev: 0,
          applied_rev: 0,
          apply_state: 'pending',
          live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy', 'tun'] },
        })
      }
      if (path === `/tenant/${TENANT_A}/vpn/gateway/syncing-dev`) {
        activeGetCalls += 1
        // Call 1: initial load (pending). Calls 2 & 3: transient failures. Call 4: converges!
        if (activeGetCalls === 2 || activeGetCalls === 3) {
          throw new Error('transient 502')
        }
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'syncing-dev',
          agent_name: 'syncing-headless',
          online: true,
          enabled: true,
          gateway_mode: 'proxy',
          desired_rev: 2,
          applied_rev: activeGetCalls >= 4 ? 2 : 1,
          apply_state: activeGetCalls >= 4 ? 'applied' : 'pending',
          live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy', 'tun'] },
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const vm = w.vm as unknown as { onSelectTargetDevice: (id: string) => void }

    vi.useFakeTimers()
    // #13: Never-configured device (desired_rev === 0) MUST NOT poll after initial load!
    vm.onSelectTargetDevice('never-configured')
    await vi.advanceTimersByTimeAsync(0)
    expect(idleGetCalls).toBe(1)
    await vi.advanceTimersByTimeAsync(30_000)
    expect(idleGetCalls).toBe(1)

    // #9: Active syncing device retries with bounded backoff (5s -> err -> 10s -> err -> 20s -> ok -> resets to 5s!)
    vm.onSelectTargetDevice('syncing-dev')
    await vi.advanceTimersByTimeAsync(0)
    expect(activeGetCalls).toBe(1)

    // First poll at 5s fails (call #2) -> reschedules at 10s
    await vi.advanceTimersByTimeAsync(5000)
    expect(activeGetCalls).toBe(2)
    await vi.advanceTimersByTimeAsync(5000) // only 5s elapsed since err; must NOT have fired yet!
    expect(activeGetCalls).toBe(2)

    // At +10s total since err #1 -> fires call #3 (fails again) -> reschedules at 20s
    await vi.advanceTimersByTimeAsync(5000)
    expect(activeGetCalls).toBe(3)
    await vi.advanceTimersByTimeAsync(15_000)
    expect(activeGetCalls).toBe(3)

    // At +20s total since err #2 -> fires call #4 (succeeds & converges!) -> resets backoff back to 5s!
    await vi.advanceTimersByTimeAsync(5000)
    expect(activeGetCalls).toBe(4)
    expect(w.find('[data-testid="vpn-device-convergence-pill"]').text()).toContain('Applied')

    // Next normal poll fires at 5s (since enabled && online)
    await vi.advanceTimersByTimeAsync(5000)
    expect(activeGetCalls).toBe(5)
    vi.useRealTimers()
  })

  it('protects unfinished dirty DNS port input from background polling overwrite until committed (#14)', async () => {
    const xboardTpl = mkServerXboardTemplate()
    let serverDnsPort = 5353

    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          manageable_gateways: [
            {
              agent_id: 'headless-srv',
              name: 'ubuntu-gpu-headless',
              online: true,
              enabled: true,
              gateway_mode: 'proxy',
              desired_rev: 2,
              applied_rev: 2,
              apply_state: 'applied',
              gateway_modes: ['off', 'proxy', 'tun'],
            },
          ],
        })
      }
      if (path === `/tenant/${TENANT_A}/vpn/gateway/headless-srv`) {
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'headless-srv',
          agent_name: 'ubuntu-gpu-headless',
          online: true,
          enabled: true,
          gateway_mode: 'proxy',
          dns_port: serverDnsPort,
          desired_rev: 2,
          applied_rev: 2,
          apply_state: 'applied',
          live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy', 'tun'] },
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })

    mockApi.put.mockImplementation(async (_url: string, body: unknown) => {
      const req = body as Record<string, unknown>
      serverDnsPort = Number(req.dns_port) || 5353
      return mkGatewayStatus({
        tenant_id: TENANT_A,
        agent_id: 'headless-srv',
        agent_name: 'ubuntu-gpu-headless',
        online: true,
        enabled: true,
        gateway_mode: 'proxy',
        dns_port: serverDnsPort,
        desired_rev: 3,
        applied_rev: 3,
        apply_state: 'applied',
        live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy', 'tun'] },
      })
    })

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const vm = w.vm as unknown as {
      activeTab: 'home' | 'settings'
      onSelectTargetDevice: (id: string) => void
      onSelectedDeviceDnsPortInput: (raw: string | number) => void
      onSelectedDeviceDnsPortCommit: () => void
      selectedDeviceDraft: { dns_port: number } | null
    }

    vi.useFakeTimers()
    vm.onSelectTargetDevice('headless-srv')
    vm.activeTab = 'settings'
    await vi.advanceTimersByTimeAsync(0)
    expect(vm.selectedDeviceDraft?.dns_port).toBe(5353)

    // User starts typing a new DNS port (unfinished, not yet blurred/committed)
    vm.onSelectedDeviceDnsPortInput('5399')
    await vi.advanceTimersByTimeAsync(0)
    expect(vm.selectedDeviceDraft?.dns_port).toBe(5399)

    // Background 5s poll arrives returning server dns_port=5353 -> MUST NOT overwrite 5399!
    await vi.advanceTimersByTimeAsync(5000)
    expect(vm.selectedDeviceDraft?.dns_port).toBe(5399)

    // User commits (blur / Enter) -> pushes dns_port: 5399 and clears dirty flag!
    mockApi.put.mockClear()
    vm.onSelectedDeviceDnsPortCommit()
    await vi.advanceTimersByTimeAsync(0)
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/gateway/headless-srv/config`,
      expect.objectContaining({ dns_port: 5399 }),
    )

    // After commit, subsequent background poll updates dns_port cleanly again
    serverDnsPort = 5400
    await vi.advanceTimersByTimeAsync(5000)
    expect(vm.selectedDeviceDraft?.dns_port).toBe(5400)
    vi.useRealTimers()
  })

  it('saves per-device allowed_exit_node_ids via non-disruptive PUT /exit-scope (even at desired_rev === 0) without calling PUT /config', async () => {
    const xboardTpl = mkServerXboardTemplate()
    let serverAllowedExits: string[] = []

    const multiExitTopology = () =>
      mkTopology({
        tenant_id: TENANT_A,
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
          {
            node_id: 'exit-us',
            agent_id: 'a-us',
            name: 'us-lax-01',
            overlay_ip: '100.64.0.11',
            role: 'exit',
            region: 'US',
            region_label: '🇺🇸 美国',
            online: true,
            endpoints: [],
          },
        ],
        regions: [
          { region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['exit-jp'], online_count: 1 },
          { region: 'US', label: '🇺🇸 美国', exit_node_ids: ['exit-us'], online_count: 1 },
        ],
        manageable_gateways: [
          {
            agent_id: 'headless-fresh',
            name: 'ubuntu-gpu-fresh',
            online: true,
            enabled: false,
            gateway_mode: 'off',
            desired_rev: 0,
            applied_rev: 0,
            apply_state: 'pending',
            gateway_modes: ['off', 'proxy', 'tun'],
            allowed_exit_node_ids: [...serverAllowedExits],
          },
        ],
      })

    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) return multiExitTopology()
      if (path === `/tenant/${TENANT_A}/vpn/gateway/headless-fresh`) {
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'headless-fresh',
          agent_name: 'ubuntu-gpu-fresh',
          online: true,
          enabled: false,
          gateway_mode: 'off',
          desired_rev: 0,
          applied_rev: 0,
          apply_state: 'pending',
          allowed_exit_node_ids: [...serverAllowedExits],
          live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy', 'tun'] },
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })

    mockApi.put.mockImplementation(async (url: string, body: unknown) => {
      if (url === `/tenant/${TENANT_A}/vpn/gateway/headless-fresh/exit-scope`) {
        const req = body as { allowed_exit_node_ids: string[] }
        serverAllowedExits = [...req.allowed_exit_node_ids]
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'headless-fresh',
          agent_name: 'ubuntu-gpu-fresh',
          online: true,
          enabled: false,
          gateway_mode: 'off',
          desired_rev: 0,
          applied_rev: 0,
          apply_state: 'pending',
          allowed_exit_node_ids: [...serverAllowedExits],
          live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy', 'tun'] },
        })
      }
      throw new Error(`Unexpected PUT ${url}`)
    })

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const vpnStore = useVpnStore()
    const vm = w.vm as unknown as {
      activeTab: 'home' | 'proxies' | 'settings'
      onSelectTargetDevice: (id: string) => void
    }

    vm.onSelectTargetDevice('headless-fresh')
    await flushPromises()

    // Home card renders and initially inherits all exits
    expect(w.find('[data-testid="vpn-device-exit-scope-card"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-device-exit-scope-pill"]').text()).toContain('All Exits')

    // Select only exit-jp and apply -> sends PUT /exit-scope ONLY (NEVER PUT /config!)
    await w.find('[data-testid="vpn-device-exit-scope-chip-exit-jp"]').trigger('click')
    await flushPromises()
    await w.find('[data-testid="vpn-device-exit-scope-apply-btn"]').trigger('click')
    await flushPromises()

    expect(mockApi.put).toHaveBeenCalledTimes(1)
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/gateway/headless-fresh/exit-scope`,
      { allowed_exit_node_ids: ['exit-jp'] },
    )
    expect(vpnStore.gatewaysById['headless-fresh']?.allowed_exit_node_ids).toEqual(['exit-jp'])
    expect(vpnStore.manageableGateways[0]?.allowed_exit_node_ids).toEqual(['exit-jp'])
    expect(w.find('[data-testid="vpn-device-exit-scope-pill"]').text()).toContain('1 Exits')

    // Settings tab also exposes Allowed Exit Nodes and 1-click Inherit All resets via PUT /exit-scope
    vm.activeTab = 'settings'
    await flushPromises()
    expect(w.find('[data-testid="vpn-device-settings-exit-scope-card"]').exists()).toBe(true)

    mockApi.put.mockClear()
    await w.find('[data-testid="vpn-device-settings-exit-scope-inherit-btn"]').trigger('click')
    await flushPromises()

    expect(mockApi.put).toHaveBeenCalledTimes(1)
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/gateway/headless-fresh/exit-scope`,
      { allowed_exit_node_ids: [] },
    )
    expect(vpnStore.gatewaysById['headless-fresh']?.allowed_exit_node_ids).toEqual([])
    expect(vpnStore.manageableGateways[0]?.allowed_exit_node_ids).toEqual([])
  })

  it('auto-adapts Proxies tab exits and prunes empty country regions to the selected device allowed_exit_node_ids', async () => {
    const xboardTpl = mkServerXboardTemplate()
    let scopedExits = ['exit-jp']

    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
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
            {
              node_id: 'exit-us',
              agent_id: 'a-us',
              name: 'us-lax-01',
              overlay_ip: '100.64.0.11',
              role: 'exit',
              region: 'US',
              region_label: '🇺🇸 美国',
              online: true,
              endpoints: [],
            },
          ],
          regions: [
            { region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['exit-jp'], online_count: 1 },
            { region: 'US', label: '🇺🇸 美国', exit_node_ids: ['exit-us'], online_count: 1 },
          ],
          manageable_gateways: [
            {
              agent_id: 'scoped-dev',
              name: 'edge-jp-only',
              online: true,
              enabled: true,
              gateway_mode: 'proxy',
              desired_rev: 3,
              applied_rev: 3,
              apply_state: 'applied',
              gateway_modes: ['off', 'proxy', 'tun'],
              allowed_exit_node_ids: [...scopedExits],
            },
          ],
        })
      }
      if (path === `/tenant/${TENANT_A}/vpn/gateway/scoped-dev`) {
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'scoped-dev',
          agent_name: 'edge-jp-only',
          online: true,
          enabled: true,
          gateway_mode: 'proxy',
          desired_rev: 3,
          applied_rev: 3,
          apply_state: 'applied',
          allowed_exit_node_ids: [...scopedExits],
          live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy', 'tun'] },
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })

    mockApi.put.mockImplementation(async (url: string, body: unknown) => {
      if (url === `/tenant/${TENANT_A}/vpn/gateway/scoped-dev/exit-scope`) {
        const req = body as { allowed_exit_node_ids: string[] }
        scopedExits = [...req.allowed_exit_node_ids]
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'scoped-dev',
          agent_name: 'edge-jp-only',
          online: true,
          enabled: true,
          gateway_mode: 'proxy',
          desired_rev: 3,
          applied_rev: 3,
          apply_state: 'applied',
          allowed_exit_node_ids: [...scopedExits],
          live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy', 'tun'] },
        })
      }
      throw new Error(`Unexpected PUT ${url}`)
    })

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const vm = w.vm as unknown as {
      activeTab: 'home' | 'proxies' | 'settings'
      onSelectTargetDevice: (id: string) => void
    }

    const hasTestId = (id: string) =>
      w.findAll('[data-testid]').some((el) => el.attributes('data-testid') === id)
    const findTestId = (id: string) => {
      const hit = w.findAll('[data-testid]').find((el) => el.attributes('data-testid') === id)
      expect(hit, `expected element with data-testid="${id}"`).toBeDefined()
      return hit!
    }

    // Account Default mode shows BOTH JP and US region groups & exits
    vm.activeTab = 'proxies'
    await flushPromises()
    expect(hasTestId('vpn-proxy-group-🇯🇵 日本')).toBe(true)
    expect(hasTestId('vpn-proxy-group-🇺🇸 美国')).toBe(true)
    const mainGroupAll = findTestId(`vpn-proxy-group-${GROUP_NODE_SELECT}`).text()
    expect(mainGroupAll).toContain('jp-tokyo-01')
    expect(mainGroupAll).toContain('us-lax-01')

    // Select scoped-dev (allowed_exit_node_ids: ['exit-jp']) -> US group pruned & us-lax-01 hidden!
    vm.onSelectTargetDevice('scoped-dev')
    await flushPromises()
    expect(w.find('[data-testid="vpn-device-proxies-scope-pill"]').exists()).toBe(true)
    expect(hasTestId('vpn-proxy-group-🇯🇵 日本')).toBe(true)
    expect(hasTestId('vpn-proxy-group-🇺🇸 美国')).toBe(false)
    const mainGroupScoped = findTestId(`vpn-proxy-group-${GROUP_NODE_SELECT}`).text()
    expect(mainGroupScoped).toContain('jp-tokyo-01')
    expect(mainGroupScoped).not.toContain('us-lax-01')

    // Restoring Inherit All immediately restores US group & us-lax-01 in Proxies preview!
    vm.activeTab = 'home'
    await flushPromises()
    await w.find('[data-testid="vpn-device-exit-scope-inherit-btn"]').trigger('click')
    await flushPromises()

    vm.activeTab = 'proxies'
    await flushPromises()
    expect(w.find('[data-testid="vpn-device-proxies-scope-pill"]').exists()).toBe(false)
    expect(hasTestId('vpn-proxy-group-🇯🇵 日本')).toBe(true)
    expect(hasTestId('vpn-proxy-group-🇺🇸 美国')).toBe(true)
    const mainGroupRestored = findTestId(`vpn-proxy-group-${GROUP_NODE_SELECT}`).text()
    expect(mainGroupRestored).toContain('us-lax-01')
  })

  it('preserves unsaved exit-scope draft across unrelated gateway config saves and failures (P2 #10)', async () => {
    const xboardTpl = mkServerXboardTemplate()
    let serverCnBypass = true

    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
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
            {
              node_id: 'exit-us',
              agent_id: 'a-us',
              name: 'us-lax-01',
              overlay_ip: '100.64.0.11',
              role: 'exit',
              region: 'US',
              region_label: '🇺🇸 美国',
              online: true,
              endpoints: [],
            },
          ],
          manageable_gateways: [
            {
              agent_id: 'dev-p210',
              name: 'studio-node',
              online: true,
              enabled: true,
              gateway_mode: 'proxy',
              desired_rev: 2,
              applied_rev: 2,
              apply_state: 'applied',
              gateway_modes: ['off', 'proxy', 'tun'],
              allowed_exit_node_ids: ['exit-jp'],
            },
          ],
        })
      }
      if (path === `/tenant/${TENANT_A}/vpn/gateway/dev-p210`) {
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'dev-p210',
          agent_name: 'studio-node',
          online: true,
          enabled: true,
          gateway_mode: 'proxy',
          cn_bypass: serverCnBypass,
          desired_rev: 2,
          applied_rev: 2,
          apply_state: 'applied',
          allowed_exit_node_ids: ['exit-jp'],
          live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy', 'tun'] },
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })

    let failConfigPut = false
    mockApi.put.mockImplementation(async (url: string, body: unknown) => {
      if (url === `/tenant/${TENANT_A}/vpn/gateway/dev-p210/config`) {
        if (failConfigPut) {
          throw new Error('transient gateway config error')
        }
        const req = body as { cn_bypass: boolean }
        serverCnBypass = req.cn_bypass
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'dev-p210',
          agent_name: 'studio-node',
          online: true,
          enabled: true,
          gateway_mode: 'proxy',
          cn_bypass: serverCnBypass,
          desired_rev: 3,
          applied_rev: 3,
          apply_state: 'applied',
          allowed_exit_node_ids: ['exit-jp'],
          live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy', 'tun'] },
        })
      }
      throw new Error(`Unexpected PUT ${url}`)
    })

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const vm = w.vm as unknown as {
      onSelectTargetDevice: (id: string) => void
      onSelectedDeviceSettingChange: (patch: { cn_bypass?: boolean }) => void
    }
    vm.onSelectTargetDevice('dev-p210')
    await flushPromises()

    // User toggles exit-us (unsaved draft now has ['exit-jp', 'exit-us'], dirty = true)
    await w.find('[data-testid="vpn-device-exit-scope-chip-exit-us"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="vpn-device-exit-scope-pill"]').text()).toContain('2 Exits')
    expect(w.find('[data-testid="vpn-device-exit-scope-unsaved-pill"]').exists()).toBe(true)

    // Save an unrelated gateway setting (cn_bypass) -> calls hydrateDeviceDraft(saved, true)
    vm.onSelectedDeviceSettingChange({ cn_bypass: false })
    await flushPromises()
    // Unsaved exit-scope edits MUST NOT be clobbered!
    expect(w.find('[data-testid="vpn-device-exit-scope-pill"]').text()).toContain('2 Exits')
    expect(w.find('[data-testid="vpn-device-exit-scope-unsaved-pill"]').exists()).toBe(true)

    // Failing an unrelated gateway setting -> calls hydrateDeviceDraft(authoritativeGw, true)
    failConfigPut = true
    vm.onSelectedDeviceSettingChange({ cn_bypass: true })
    await flushPromises()
    expect(w.find('[data-testid="vpn-device-exit-scope-pill"]').text()).toContain('2 Exits')
    expect(w.find('[data-testid="vpn-device-exit-scope-unsaved-pill"]').exists()).toBe(true)
  })

  it('keeps server restriction intact in editor when Inherit All PUT fails (P2 #11)', async () => {
    const xboardTpl = mkServerXboardTemplate()

    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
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
          manageable_gateways: [
            {
              agent_id: 'dev-p211',
              name: 'edge-restricted',
              online: true,
              enabled: true,
              gateway_mode: 'proxy',
              desired_rev: 2,
              applied_rev: 2,
              apply_state: 'applied',
              gateway_modes: ['off', 'proxy'],
              allowed_exit_node_ids: ['exit-jp'],
            },
          ],
        })
      }
      if (path === `/tenant/${TENANT_A}/vpn/gateway/dev-p211`) {
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'dev-p211',
          agent_name: 'edge-restricted',
          online: true,
          enabled: true,
          gateway_mode: 'proxy',
          desired_rev: 2,
          applied_rev: 2,
          apply_state: 'applied',
          allowed_exit_node_ids: ['exit-jp'],
          live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy'] },
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      return {}
    })

    mockApi.put.mockRejectedValueOnce(new Error('500 server failure'))

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const vm = w.vm as unknown as { onSelectTargetDevice: (id: string) => void }
    vm.onSelectTargetDevice('dev-p211')
    await flushPromises()

    expect(w.find('[data-testid="vpn-device-exit-scope-pill"]').text()).toContain('1 Exits')
    await w.find('[data-testid="vpn-device-exit-scope-inherit-btn"]').trigger('click')
    await flushPromises()

    // Error must surface AND editor must STILL reflect server's ['exit-jp'] restriction (NOT All Exits)!
    expect(w.find('[data-testid="vpn-device-exit-scope-error"]').text()).toContain('500 server failure')
    expect(w.find('[data-testid="vpn-device-exit-scope-pill"]').text()).toContain('1 Exits')
    expect(
      w.find('[data-testid="vpn-device-exit-scope-chip-exit-jp"]').attributes('aria-pressed'),
    ).toBe('true')
  })

  it('discards stale fetchGateway responses after saveDeviceExitScope / saveGatewayConfig via gatewayMutationGen (P2 #12)', async () => {
    const store = useVpnStore()
    mockApi.get.mockResolvedValueOnce(
      mkTopology({
        manageable_gateways: [
          {
            agent_id: 'gw-race',
            name: 'race-box',
            online: true,
            enabled: true,
            gateway_mode: 'proxy',
            desired_rev: 4,
            applied_rev: 4,
            apply_state: 'applied',
            allowed_exit_node_ids: ['exit-jp'],
          },
        ],
      }),
    )
    await store.fetchTopology(TENANT_ID)

    // Start an in-flight GET that will resolve LATE with stale allowed_exit_node_ids: ['exit-jp']
    let resolveStaleGet!: (val: VpnGatewayStatusResponse) => void
    mockApi.get.mockImplementationOnce(
      () =>
        new Promise<VpnGatewayStatusResponse>((resolve) => {
          resolveStaleGet = resolve
        }),
    )
    const staleGetPromise = store.fetchGateway(TENANT_ID, 'gw-race')

    // Meanwhile, saveDeviceExitScope completes with allowed_exit_node_ids: [] (Inherit All)
    mockApi.put.mockResolvedValueOnce(
      mkGatewayStatus({
        agent_id: 'gw-race',
        agent_name: 'race-box',
        desired_rev: 5,
        applied_rev: 5,
        apply_state: 'applied',
        allowed_exit_node_ids: [],
      }),
    )
    await store.saveDeviceExitScope(TENANT_ID, 'gw-race', [])
    expect(store.gatewaysById['gw-race']?.allowed_exit_node_ids).toEqual([])
    expect(store.manageableGateways[0]?.allowed_exit_node_ids).toEqual([])
    expect(store.gatewayMutationGen['gw-race']).toBeGreaterThan(0)

    // Now the stale GET resolves with old ['exit-jp'] -> MUST be discarded!
    resolveStaleGet(
      mkGatewayStatus({
        agent_id: 'gw-race',
        agent_name: 'race-box',
        desired_rev: 4,
        applied_rev: 4,
        apply_state: 'applied',
        allowed_exit_node_ids: ['exit-jp'],
      }),
    )
    await staleGetPromise

    expect(store.gatewaysById['gw-race']?.allowed_exit_node_ids).toEqual([])
    expect(store.gatewaysById['gw-race']?.desired_rev).toBe(5)
    expect(store.manageableGateways[0]?.allowed_exit_node_ids).toEqual([])
    expect(store.manageableGateways[0]?.desired_rev).toBe(5)

    // reset() clears gatewayMutationGen cleanly
    store.reset()
    expect(store.gatewayMutationGen).toEqual({})
  })

  it('restricts selectable chips to grant_exit_node_ids (P2 #13) and renders removable chips for unavailable stale IDs (P2 #14)', async () => {
    const xboardTpl = mkServerXboardTemplate()
    const STALE_ID = '65f00000000000000000dead'
    let serverAllowed = [STALE_ID]

    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          is_admin: true,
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
            {
              node_id: 'exit-us',
              agent_id: 'a-us',
              name: 'us-lax-01',
              overlay_ip: '100.64.0.11',
              role: 'exit',
              region: 'US',
              region_label: '🇺🇸 美国',
              online: true,
              endpoints: [],
            },
          ],
          regions: [
            { region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['exit-jp'], online_count: 1 },
            { region: 'US', label: '🇺🇸 美国', exit_node_ids: ['exit-us'], online_count: 1 },
          ],
          manageable_gateways: [
            {
              agent_id: 'dev-grant-stale',
              name: 'delegated-gpu',
              online: true,
              enabled: true,
              gateway_mode: 'proxy',
              desired_rev: 3,
              applied_rev: 3,
              apply_state: 'applied',
              gateway_modes: ['off', 'proxy'],
              grant_exit_node_ids: ['exit-jp'],
              allowed_exit_node_ids: [...serverAllowed],
            },
          ],
        })
      }
      if (path === `/tenant/${TENANT_A}/vpn/gateway/dev-grant-stale`) {
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'dev-grant-stale',
          agent_name: 'delegated-gpu',
          online: true,
          enabled: true,
          gateway_mode: 'proxy',
          desired_rev: 3,
          applied_rev: 3,
          apply_state: 'applied',
          grant_exit_node_ids: ['exit-jp'],
          allowed_exit_node_ids: [...serverAllowed],
          live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy'] },
        })
      }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) return xboardTpl
      if (path.includes('/vpn/admin/')) return { nodes: [], members: [], policies: [] }
      return {}
    })

    mockApi.put.mockImplementation(async (url: string, body: unknown) => {
      if (url === `/tenant/${TENANT_A}/vpn/gateway/dev-grant-stale/exit-scope`) {
        const req = body as { allowed_exit_node_ids: string[] }
        serverAllowed = [...req.allowed_exit_node_ids]
        return mkGatewayStatus({
          tenant_id: TENANT_A,
          agent_id: 'dev-grant-stale',
          agent_name: 'delegated-gpu',
          online: true,
          enabled: true,
          gateway_mode: 'proxy',
          desired_rev: 4,
          applied_rev: 4,
          apply_state: 'applied',
          grant_exit_node_ids: ['exit-jp'],
          allowed_exit_node_ids: [...serverAllowed],
          live_caps: { client: true, gateway: false, gateway_modes: ['off', 'proxy'] },
        })
      }
      throw new Error(`Unexpected PUT ${url}`)
    })

    const { wrapper: w } = await mountVpnView(TENANT_A)
    const vm = w.vm as unknown as {
      activeTab: 'home' | 'settings'
      onSelectTargetDevice: (id: string) => void
    }
    vm.onSelectTargetDevice('dev-grant-stale')
    await flushPromises()

    // P2 #13: Only grant_exit_node_ids ('exit-jp') is selectable; 'exit-us' MUST NOT appear!
    expect(w.find('[data-testid="vpn-device-exit-scope-chip-exit-jp"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-device-exit-scope-chip-exit-us"]').exists()).toBe(false)

    // P2 #14: Stale ID renders as a removable Unavailable (<short-id>) chip in Home AND Settings!
    const staleChip = w.find(`[data-testid="vpn-device-exit-scope-stale-chip-${STALE_ID}"]`)
    expect(staleChip.exists()).toBe(true)
    expect(staleChip.text()).toContain('Unavailable (65f00000…)')

    vm.activeTab = 'settings'
    await flushPromises()
    expect(w.find('[data-testid="vpn-device-settings-exit-chip-exit-jp"]').exists()).toBe(true)
    expect(w.find('[data-testid="vpn-device-settings-exit-chip-exit-us"]').exists()).toBe(false)
    expect(w.find(`[data-testid="vpn-device-settings-exit-stale-chip-${STALE_ID}"]`).exists()).toBe(
      true,
    )

    // Click stale chip to uncheck it, select exit-jp, and atomically Apply Scope -> ['exit-jp'] without Inherit All!
    vm.activeTab = 'home'
    await flushPromises()
    await w.find(`[data-testid="vpn-device-exit-scope-stale-chip-${STALE_ID}"]`).trigger('click')
    await flushPromises()
    expect(w.find(`[data-testid="vpn-device-exit-scope-stale-chip-${STALE_ID}"]`).exists()).toBe(
      false,
    )
    await w.find('[data-testid="vpn-device-exit-scope-chip-exit-jp"]').trigger('click')
    await flushPromises()

    mockApi.put.mockClear()
    await w.find('[data-testid="vpn-device-exit-scope-apply-btn"]').trigger('click')
    await flushPromises()

    expect(mockApi.put).toHaveBeenCalledTimes(1)
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TENANT_A}/vpn/gateway/dev-grant-stale/exit-scope`,
      { allowed_exit_node_ids: ['exit-jp'] },
    )
    expect(useVpnStore().gatewaysById['dev-grant-stale']?.grant_exit_node_ids).toEqual(['exit-jp'])
    expect(useVpnStore().manageableGateways[0]?.grant_exit_node_ids).toEqual(['exit-jp'])
  })

  it('P2 #4: entryLoads resolves activePath RTT by ID first, then canonical name, then unambiguous display name', async () => {
    const store = useVpnStore()
    store.topology = mkTopology({
      entries: [
        {
          node_id: 'entry-a',
          agent_id: 'a-1',
          name: 'relay-alpha',
          display_name: 'po0-gz',
          overlay_ip: '100.64.0.21',
          role: 'entry',
          online: true,
          endpoints: [{ protocol: 'vless_reality', port: 443 }],
        },
        {
          node_id: 'entry-b',
          agent_id: 'a-2',
          name: 'po0-gz',
          display_name: 'Guangzhou Edge',
          overlay_ip: '100.64.0.22',
          role: 'entry',
          online: true,
          endpoints: [{ protocol: 'vless_reality', port: 443 }],
        },
        {
          node_id: 'entry-dup-1',
          agent_id: 'a-3',
          name: 'relay-dup-1',
          display_name: 'Shared Edge',
          overlay_ip: '100.64.0.23',
          role: 'entry',
          online: true,
          endpoints: [{ protocol: 'vless_reality', port: 443 }],
        },
        {
          node_id: 'entry-dup-2',
          agent_id: 'a-4',
          name: 'relay-dup-2',
          display_name: 'Shared Edge',
          overlay_ip: '100.64.0.24',
          role: 'entry',
          online: true,
          endpoints: [{ protocol: 'vless_reality', port: 443 }],
        },
        {
          node_id: 'entry-unique',
          agent_id: 'a-5',
          name: 'relay-uniq-raw',
          display_name: 'Unique Display Edge',
          overlay_ip: '100.64.0.25',
          role: 'entry',
          online: true,
          endpoints: [{ protocol: 'vless_reality', port: 443 }],
        },
      ],
    })
    store.gatewaysById = {
      'gw-1': {
        agent_id: 'gw-1',
        agent_name: 'gw-1',
        os: 'linux',
        online: true,
        enabled: true,
        mode: 'proxy',
        desired_rev: 1,
        applied_rev: 1,
        apply_state: 'applied',
        active_paths: [
          // Collides with entry-a's display_name AND entry-b's canonical name -> MUST match entry-b!
          { group: 'Proxy', target: 'jp-tokyo-01', entry_name: 'po0-gz', transport: 'vless_reality', rtt_ms: 23, healthy: true },
          // Ambiguous display name shared by entry-dup-1 & entry-dup-2 -> MUST NOT attribute!
          { group: 'Proxy', target: 'jp-tokyo-01', entry_name: 'Shared Edge', transport: 'vless_reality', rtt_ms: 17, healthy: true },
          // Unambiguous display name -> matches entry-unique!
          { group: 'Proxy', target: 'jp-tokyo-01', entry_name: 'Unique Display Edge', transport: 'vless_reality', rtt_ms: 31, healthy: true },
        ],
      } as unknown as VpnGatewayStatusResponse,
    }

    const loads = store.entryLoads
    expect(loads.find((e) => e.node_id === 'entry-a')?.rttMs).toBeNull()
    expect(loads.find((e) => e.node_id === 'entry-b')?.rttMs).toBe(23)
    expect(loads.find((e) => e.node_id === 'entry-dup-1')?.rttMs).toBeNull()
    expect(loads.find((e) => e.node_id === 'entry-dup-2')?.rttMs).toBeNull()
    expect(loads.find((e) => e.node_id === 'entry-unique')?.rttMs).toBe(31)
  })

  it('P2 #5: VpnView renders friendly display_name in multiplier badges and effective transit chains while preserving canonical names for probes', async () => {
    const topo = mkTopology({
      is_admin: true,
      exits: [
        {
          node_id: 'exit-hk',
          agent_id: 'a-hk',
          name: 'hk-raw-01',
          display_name: 'DataWave(HK)',
          overlay_ip: '100.64.0.10',
          role: 'exit',
          region: 'HK',
          region_label: '🇭🇰 香港',
          online: true,
          traffic_multiplier: 2.0,
          endpoints: [],
        },
      ],
      entries: [
        {
          node_id: 'entry-sz',
          agent_id: 'a-sz',
          name: 'sz-entry-raw',
          display_name: 'Shenzhen Relay',
          overlay_ip: '100.64.0.20',
          role: 'entry',
          region: 'CN',
          online: true,
          traffic_multiplier: 0.5,
          endpoints: [{ protocol: 'vless_reality', port: 443 }],
        },
      ],
      transit_policies: [
        {
          id: 'pol-1',
          target_exit_node_id: 'exit-hk',
          target_user_id: null,
          mode: 'pin_chain',
          pinned_entry_node_ids: ['entry-sz'],
          transit_chains: [
            {
              name: 'South CN Chain',
              priority: 1,
              client_regions: ['CN'],
              hop_node_ids: ['entry-sz'],
            },
          ],
          fallback_to_auto: true,
          protocol_order: ['vless_reality'],
          forbid_direct_udp: false,
          revision: 1,
        },
      ],
      usage: {
        traffic_quota_bytes: 100 * BYTES_PER_GB,
        traffic_used_bytes: 10 * BYTES_PER_GB,
        traffic_reset_day: 1,
        next_reset_at_ms: 1_762_600_000_000,
        active_devices: 1,
        device_limit: 5,
        suspended: false,
        quota_exceeded: false,
      },
    })

    mockApi.get.mockImplementation(async (url: string) => {
      if (url.includes('/vpn/topology')) return topo
      if (url.includes('/vpn/templates/')) return BUILTIN_NONE_TEMPLATE
      if (url.includes('/vpn/templates')) return { templates: [] }
      if (url.includes('/vpn/gateways')) return { items: [] }
      if (url.includes('/vpn/admin/nodes')) return { nodes: [] }
      if (url.includes('/vpn/admin/grants')) return { members: [] }
      if (url.includes('/vpn/admin/transit-policies')) return { policies: topo.transit_policies ?? [] }
      if (url.includes('/vpn/rules')) {
        return {
          mode: 'rule',
          template: 'none',
          rules: [],
          custom_rules: [],
          revision: 1,
          updated_at: '2026-12-16T00:00:00Z',
        }
      }
      return {}
    })

    const { wrapper: w } = await mountVpnView(TENANT_A)
    await flushPromises()

    const multiplierTexts = w.findAll('.vpn-multiplier-tag').map((el) => el.text().trim())
    expect(multiplierTexts).toContain('DataWave(HK) · 2.0x')
    // Strict 8.0 role separation: personal mode hides internal entry multipliers even when topology.is_admin=true.
    expect(multiplierTexts).not.toContain('Shenzhen Relay · 0.5x')
    expect(multiplierTexts.some((txt) => txt.includes('hk-raw-01'))).toBe(false)
    expect(multiplierTexts.some((txt) => txt.includes('sz-entry-raw'))).toBe(false)

    const vm = w.vm as unknown as {
      effectiveTransitChains: Array<{ pathText: string }>
      resolveNodeName: (id: string) => string
    }
    expect(vm.effectiveTransitChains).toHaveLength(1)
    expect(vm.effectiveTransitChains[0]!.pathText).toBe('Shenzhen Relay → DataWave(HK)')
    // Canonical name resolver stays untouched for probe matching & routing identifiers!
    expect(vm.resolveNodeName('exit-hk')).toBe('hk-raw-01')
    expect(vm.resolveNodeName('entry-sz')).toBe('sz-entry-raw')
  })

  it('P1 #3, P1 #4, P1 #5, P2 #6: VpnAdminGrantsTab preserves raw quota/expiry/zero-flows, guards in-flight concurrent edits, and does not suppress admin Reset Traffic keyboard activation', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const vuetify = createVuetify({ components, directives })
    const store = useVpnStore()

    const exact32MiB = 32 * 1024 * 1024
    const exactExpiryMs = Date.parse('2026-12-20T10:00:00Z')

    store.adminNodes = [
      {
        node_id: 'exit-1',
        agent_id: 'a-1',
        name: 'hk-01',
        display_name: 'Hong Kong 01',
        overlay_ip: '100.64.0.10',
        vpn_role: 'exit',
        vpn_region: 'HK',
        online: true,
        protocols: [],
      } as never,
    ]
    store.adminGrants = [
      {
        user_id: 'u-admin',
        username: 'admin',
        display_name: 'Org Admin',
        email: 'admin@example.com',
        is_admin: true,
        allowed_exit_node_ids: [],
        allowed_entry_node_ids: [],
        allow_direct_exit: true,
        credential_rev: 1,
        traffic_used_bytes: 1024,
        active_devices: 1,
      },
      {
        user_id: 'u-member',
        username: 'alice',
        display_name: 'Alice',
        email: 'alice@example.com',
        is_admin: false,
        allowed_exit_node_ids: [],
        allowed_entry_node_ids: [],
        allow_direct_exit: false,
        credential_rev: 2,
        traffic_quota_bytes: exact32MiB,
        traffic_used_bytes: 0,
        traffic_reset_day: 10,
        device_limit: 2,
        max_concurrent_flows: 0, // explicit unlimited!
        expires_at_ms: exactExpiryMs,
        suspended: false,
        active_devices: 1,
      },
    ]

    const Host = {
      components: { VApp: components.VApp, VpnAdminGrantsTab },
      template: `<VApp><VpnAdminGrantsTab tenant-id="${TENANT_A}" /></VApp>`,
    }
    const hostWrapper = mount(Host, {
      global: { plugins: [pinia, vuetify] },
      attachTo: document.body,
    })

    try {
      await flushPromises()
      const tab = hostWrapper.findComponent(VpnAdminGrantsTab)

      // P2 #6: Pressing Enter or Space on the nested Reset Traffic button in an admin row
      // MUST NOT be prevented by the parent row's keyboard handler!
      const resetBtn = hostWrapper.find('[data-testid="vpn-admin-grant-reset-u-admin"]')
      expect(resetBtn.exists()).toBe(true)
      const enterEv = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true })
      resetBtn.element.dispatchEvent(enterEv)
      expect(enterEv.defaultPrevented).toBe(false)
      const spaceEv = new KeyboardEvent('keydown', { key: ' ', bubbles: true, cancelable: true })
      resetBtn.element.dispatchEvent(spaceEv)
      expect(spaceEv.defaultPrevented).toBe(false)

      // Keyboard activation directly on a non-admin row still opens the drawer.
      const memberRow = hostWrapper.find('[data-testid="vpn-admin-grant-row-u-member"]')
      const rowEnter = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true })
      memberRow.element.dispatchEvent(rowEnter)
      await flushPromises()
      expect(rowEnter.defaultPrevented).toBe(true)

      // P1 #3 & P1 #4: Toggle an unrelated exit node and save -> exact raw 32 MiB, exact 10:00 UTC expiry, and 0 (unlimited) flows preserved!
      const putPayloads: unknown[] = []
      mockApi.put.mockImplementation(async (_url: string, body: unknown) => {
        putPayloads.push(body)
        return {
          ...store.adminGrants[1]!,
          ...(body as Record<string, unknown>),
          credential_rev: 3,
        }
      })
      mockApi.get.mockResolvedValue(mkTopology({ tenant_id: TENANT_A, is_admin: true }))

      const tabVm = tab.vm as unknown as {
        toggleExit: (m: unknown, id: string) => void
        saveGrant: (m: unknown) => Promise<void>
        onFlowsEdited: (uid: string) => void
        markDirty: (uid: string) => void
        activeDraft: {
          max_concurrent_flows: number | null | string
          device_limit: number | null
        } | null
        drawerOpen: boolean
        isDirty: (uid: string) => boolean
      }
      tabVm.toggleExit(store.adminGrants[1]!, 'exit-1')
      await tabVm.saveGrant(store.adminGrants[1]!)
      await flushPromises()

      expect(putPayloads).toHaveLength(1)
      expect(putPayloads[0]).toMatchObject({
        allowed_exit_node_ids: ['exit-1'],
        traffic_quota_bytes: exact32MiB,
        expires_at_ms: exactExpiryMs,
        max_concurrent_flows: 0,
      })
      expect(tabVm.drawerOpen).toBe(false)
      expect(tabVm.isDirty('u-member')).toBe(false)

      // P1 #4: Re-open, explicitly set max_concurrent_flows = '' (blank -> null default 256), then 0 (-> 0 unlimited)!
      await hostWrapper.find('[data-testid="vpn-admin-grant-manage-u-member"]').trigger('click')
      await flushPromises()
      expect(tabVm.drawerOpen).toBe(true)
      tabVm.activeDraft!.max_concurrent_flows = ''
      tabVm.onFlowsEdited('u-member')
      await tabVm.saveGrant(store.adminGrants[1]!)
      await flushPromises()
      expect(putPayloads[1]).toMatchObject({ max_concurrent_flows: null })

      await hostWrapper.find('[data-testid="vpn-admin-grant-manage-u-member"]').trigger('click')
      await flushPromises()
      tabVm.activeDraft!.max_concurrent_flows = 0
      tabVm.onFlowsEdited('u-member')
      await tabVm.saveGrant(store.adminGrants[1]!)
      await flushPromises()
      expect(putPayloads[2]).toMatchObject({ max_concurrent_flows: 0 })

      // P1 #5: In-flight concurrent edit (save device_limit=4, edit to 6 before save resolves)
      // MUST NOT revert draft to 4, MUST keep dirty flag, and MUST keep drawer open!
      await hostWrapper.find('[data-testid="vpn-admin-grant-manage-u-member"]').trigger('click')
      await flushPromises()
      let resolveDeferredSave!: (v: unknown) => void
      mockApi.put.mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveDeferredSave = resolve
          }),
      )

      tabVm.activeDraft!.device_limit = 4
      tabVm.markDirty('u-member')
      const pendingSave = tabVm.saveGrant(store.adminGrants[1]!)

      // While save is still pending, user edits device_limit to 6!
      tabVm.activeDraft!.device_limit = 6
      tabVm.markDirty('u-member')

      resolveDeferredSave({
        ...store.adminGrants[1]!,
        device_limit: 4,
        credential_rev: 6,
      })
      await pendingSave
      await flushPromises()

      expect(tabVm.drawerOpen).toBe(true)
      expect(tabVm.isDirty('u-member')).toBe(true)
      expect(tabVm.activeDraft!.device_limit).toBe(6)
    } finally {
      hostWrapper.unmount()
      document.body.innerHTML = ''
    }
  })

  it('honors can_manage_admin=false without 403 storms and sequences overlapping fetchGateway GETs', async () => {
    const store = useVpnStore()
    let adminApiHits = 0
    mockApi.get.mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/topology`) {
        return mkTopology({
          tenant_id: TENANT_A,
          is_admin: true,
          can_manage_admin: false,
        })
      }
      if (path.includes('/vpn/admin/')) {
        adminApiHits += 1
        throw Object.assign(
          new Error('This action needs a management grant from an approved device or paired browser'),
          { status: 403 },
        )
      }
      throw new Error(`unexpected GET ${path}`)
    })

    await store.fetchTopology(TENANT_A)
    expect(store.isAdmin).toBe(true)
    expect(store.canManageAdmin).toBe(false)
    await store.fetchAdminData(TENANT_A)
    await store.fetchAdminMatrix(TENANT_A)
    await store.fetchAdminGroups(TENANT_A)
    expect(adminApiHits).toBe(0)
    expect(store.error).toBeNull()

    // Out-of-order fetchGateway GETs must NEVER revert a newer rev-3 failure back to stale rev-2!
    let resolveSlowRev2!: (v: unknown) => void
    let resolveFastRev3!: (v: unknown) => void
    let getCount = 0
    mockApi.get.mockImplementation((path: string) => {
      if (path === `/tenant/${TENANT_A}/vpn/gateway/gw-1`) {
        getCount += 1
        return new Promise((resolve) => {
          if (getCount === 1) resolveSlowRev2 = resolve
          else resolveFastRev3 = resolve
        })
      }
      return Promise.reject(new Error(`unexpected ${path}`))
    })
    const pSlow = store.fetchGateway(TENANT_A, 'gw-1')
    const pFast = store.fetchGateway(TENANT_A, 'gw-1')
    resolveFastRev3(
      mkGatewayStatus({
        tenant_id: TENANT_A,
        agent_id: 'gw-1',
        desired_rev: 3,
        applied_rev: 2,
        apply_state: 'failed',
      }),
    )
    await pFast
    expect(store.gatewaysById['gw-1']?.apply_state).toBe('failed')
    expect(store.gatewaysById['gw-1']?.desired_rev).toBe(3)

    resolveSlowRev2(
      mkGatewayStatus({
        tenant_id: TENANT_A,
        agent_id: 'gw-1',
        desired_rev: 2,
        applied_rev: 2,
        apply_state: 'applied',
      }),
    )
    await pSlow
    expect(store.gatewaysById['gw-1']?.apply_state).toBe('failed')
    expect(store.gatewaysById['gw-1']?.desired_rev).toBe(3)
  })
})
