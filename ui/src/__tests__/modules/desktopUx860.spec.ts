// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { flushPromises, mount } from '@vue/test-utils'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { createI18n } from 'vue-i18n'
import en from '@/locales/en.json'
import zhCN from '@/locales/zh-CN.json'
import { meshLatencyTier, vpnLatencyTier } from '@/utils/latencyTone'
import {
  CURATED_GAME_PRESETS,
  mergeGameBoostPresets,
  resolveBackendGameBoostSelection,
} from '@/data/gamePresets'
import {
  detectRuntimeOs,
  isDesktopGameBoostSupported,
  setPlatformAdapterForTest,
  type DetectedLocalGame,
  type LocalVpnSnapshot,
  type PlatformAdapter,
  type VpnGameBoostConfig,
} from '@/platform'
import { createTauriAdapter } from '@/platform/tauri'
import { createMemoryHistory, createRouter } from 'vue-router'
import VpnGameBoostTab from '@/components/vpn/VpnGameBoostTab.vue'
import VpnSettingsPanel from '@/components/vpn/VpnSettingsPanel.vue'
import VpnRulesPanel from '@/components/vpn/VpnRulesPanel.vue'
import DesktopOnboardingView from '@/views/desktop/DesktopOnboardingView.vue'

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
const i18nZh = createI18n({ legacy: false, locale: 'zh-CN', messages: { 'zh-CN': zhCN, en } })

const mountedWrappers: Array<{ unmount: () => void }> = []
function trackMount<T extends { unmount: () => void }>(w: T): T {
  mountedWrappers.push(w)
  return w
}

function stubNavigator(platform: string, userAgent: string) {
  Object.defineProperty(globalThis, 'navigator', {
    value: { platform, userAgent },
    configurable: true,
    writable: true,
  })
}

const originalNavigator = globalThis.navigator

describe('MeshHarbor 8.6.0 UX Contracts: Zero-False-Red Latency, Windows-Only Desktop Game Boost & Scheme A Discovery', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    localStorage.clear()
  })

  afterEach(() => {
    while (mountedWrappers.length > 0) {
      mountedWrappers.pop()?.unmount()
    }
    setPlatformAdapterForTest(null)
    delete (globalThis as Record<string, unknown>).__TAURI__
    Object.defineProperty(globalThis, 'navigator', {
      value: originalNavigator,
      configurable: true,
      writable: true,
    })
    vi.restoreAllMocks()
  })

  it('enforces Apple HIG zero-false-red latency tiers: high reachable RTT is NEVER error/red', () => {
    // Mesh peer latency scale: <80ms green, 80-179ms calm blue, >=180ms warm amber
    expect(meshLatencyTier(18)).toBe('good')
    expect(meshLatencyTier(79.9)).toBe('good')
    expect(meshLatencyTier(80)).toBe('mid')
    expect(meshLatencyTier(150)).toBe('mid')
    expect(meshLatencyTier(180)).toBe('warn')
    expect(meshLatencyTier(220)).toBe('warn')
    expect(meshLatencyTier(480)).toBe('warn')
    expect(meshLatencyTier(1200)).toBe('warn')

    // Red strictly for failures/timeouts; muted gray for untested
    expect(meshLatencyTier(null, { failed: true })).toBe('error')
    expect(meshLatencyTier(0)).toBe('error')
    expect(meshLatencyTier(-1)).toBe('error')
    expect(meshLatencyTier(null)).toBe('muted')
    expect(meshLatencyTier(undefined)).toBe('muted')
    expect(meshLatencyTier(null, { stalled: true })).toBe('warn')

    // VPN proxy latency scale: <150ms green, 150-349ms calm blue, >=350ms warm amber
    expect(vpnLatencyTier(45)).toBe('good')
    expect(vpnLatencyTier(149)).toBe('good')
    expect(vpnLatencyTier(150)).toBe('mid')
    expect(vpnLatencyTier(349)).toBe('mid')
    expect(vpnLatencyTier(350)).toBe('warn')
    expect(vpnLatencyTier(480)).toBe('warn')
    expect(vpnLatencyTier(1500)).toBe('warn')
    expect(vpnLatencyTier(null)).toBe('error')
    expect(vpnLatencyTier(0)).toBe('error')
    expect(vpnLatencyTier(undefined)).toBe('muted')
  })

  it('gates Desktop Game Boost strictly to Windows on Tauri Desktop while keeping Browser Web open on all OSes', () => {
    // Browser Web (no __TAURI__): visible on macOS, Linux, and Windows alike
    stubNavigator('MacIntel', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15')
    expect(detectRuntimeOs()).toBe('macos')
    expect(isDesktopGameBoostSupported()).toBe(true)

    stubNavigator('Linux x86_64', 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36')
    expect(detectRuntimeOs()).toBe('linux')
    expect(isDesktopGameBoostSupported()).toBe(true)

    // Tauri Desktop runtime: macOS and Linux MUST return false; Windows MUST return true
    ;(globalThis as Record<string, unknown>).__TAURI__ = { core: { invoke: vi.fn() } }

    stubNavigator('MacIntel', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 15_0) AppleWebKit/605.1.15')
    expect(detectRuntimeOs()).toBe('macos')
    expect(isDesktopGameBoostSupported()).toBe(false)

    stubNavigator('Linux x86_64', 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36')
    expect(detectRuntimeOs()).toBe('linux')
    expect(isDesktopGameBoostSupported()).toBe(false)

    stubNavigator('Win32', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36')
    expect(detectRuntimeOs()).toBe('windows')
    expect(isDesktopGameBoostSupported()).toBe(true)
  })

  it('ships exact 22 curated games + custom preset catalog and merges backend overrides cleanly', () => {
    expect(CURATED_GAME_PRESETS.length).toBe(23)
    const ids = CURATED_GAME_PRESETS.map((p) => p.id)
    expect(ids).toEqual([
      'cs2',
      'valorant',
      'apex',
      'pubg',
      'delta_force',
      'cod',
      'overwatch',
      'tarkov',
      'r6s',
      'lol',
      'dota2',
      'naraka',
      'marvel_rivals',
      'mhwilds',
      'helldivers2',
      'poe2',
      'gta_online',
      'minecraft',
      'steam',
      'epic',
      'battlenet',
      'discord',
      'custom',
    ])
    const merged = mergeGameBoostPresets([
      { id: 'cs2', name: 'CS2', processes: ['custom-cs2.exe'], bypass_domains: ['steam.local'] },
    ])
    expect(merged.find((p) => p.id === 'cs2')?.processes).toEqual(['custom-cs2.exe'])
    expect(merged.find((p) => p.id === 'cs2')?.nameZh).toBe('CS2')
  })

  it('wires Scheme A local game scan & .exe picker, blocks external cover URLs, and plots real-sample SVG sparkline', async () => {
    const validPngDataUrl =
      'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='
    const detectedGames: DetectedLocalGame[] = [
      {
        id: 'steam-730',
        preset_id: 'cs2',
        name: 'Counter-Strike 2',
        source: 'steam',
        steam_app_id: '730',
        processes: ['cs2.exe'],
        cover_data_url: validPngDataUrl,
      },
      {
        id: 'custom-ext',
        preset_id: null,
        name: 'External URL Test Game',
        source: 'registry',
        processes: ['mygame.exe'],
        cover_data_url: 'https://evil.example.com/cover.png',
      },
    ]

    const baseCfg: VpnGameBoostConfig = {
      enabled: true,
      standalone_without_vpn: true,
      active_preset_id: 'valorant',
      region: 'jp',
      exit_region: 'jp',
      entry_mode: 'auto',
      dual_path_enabled: true,
      exit_node_id: 'jp-01',
      target_proxy: 'jp-01',
      pin_during_match: true,
      fec_policy: 'adaptive',
      udp_passthrough: true,
      bypass_fake_ip: true,
      custom_processes: [],
      custom_cidrs: [],
      presets: [],
      engine_mode: 'pure_rust_native',
      telemetry: {
        engine_mode: 'pure_rust_native',
        rtt_ms: 42.0,
        direct_rtt_ms: 85.0,
        jitter_ms: 2.1,
        loss_pct: 0.0,
        raw_loss_pct: 1.5,
        effective_loss_pct: 0.0,
        nat_type: 'full_cone',
      },
    }

    const scanLocalGames = vi.fn(async () => ({
      supported: true,
      os: 'windows' as const,
      games: detectedGames,
    }))
    const pickGameExecutable = vi.fn(async () => ({
      cancelled: false,
      process_name: 'EldenRing.exe',
      display_name: 'Elden Ring',
    }))
    const probeGameBoost = vi.fn(async () => ({
      ok: true,
      telemetry: {
        ...baseCfg.telemetry!,
        rtt_ms: 36.0,
        direct_rtt_ms: 84.0,
      },
    }))

    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getGameBoost: vi.fn(async () => baseCfg),
        saveGameBoost: vi.fn(async (c) => c),
        probeGameBoost,
        scanLocalGames,
        pickGameExecutable,
      },
    } as unknown as PlatformAdapter)

    const w = trackMount(mount(VpnGameBoostTab, { global: { plugins: [vuetify, i18nZh] } }))
    await flushPromises()

    // Scheme A detected games rendered; valid data:image/ cover rendered, external https:// URL strictly ignored!
    expect(scanLocalGames).toHaveBeenCalledTimes(1)
    expect(w.find('[data-testid="game-boost-detected-section"]').exists()).toBe(true)
    const steamImg = w.find('[data-testid="game-boost-detected-steam-730"] img')
    expect(steamImg.exists()).toBe(true)
    expect(steamImg.attributes('src')).toBe(validPngDataUrl)
    expect(w.find('[data-testid="game-boost-detected-custom-ext"] img').exists()).toBe(false)

    // With only 1 real telemetry sample, sparkline shows empty prompt (NEVER fabricated curve)
    expect(w.find('[data-testid="game-boost-sparkline"] svg').exists()).toBe(false)

    // After 2nd real sample from probe -> SVG sparkline renders!
    await w.find('[data-testid="game-boost-probe-btn"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="game-boost-sparkline"] svg').exists()).toBe(true)

    // Clicking native .exe picker appends EldenRing.exe and opens Advanced Settings
    await w.find('[data-testid="game-boost-pick-exe-btn"]').trigger('click')
    await flushPromises()
    expect(pickGameExecutable).toHaveBeenCalledTimes(1)
    expect(
      (w.find('[data-testid="game-boost-processes-input"] input').element as HTMLInputElement).value,
    ).toContain('EldenRing.exe')

    // Verify TauriAdapter IPC command names directly
    const invokeMock = vi.fn(async (cmd: string) => {
      if (cmd === 'cmd_game_library_scan') return { supported: true, os: 'windows', games: [] }
      if (cmd === 'cmd_game_pick_executable') return { cancelled: false, process_name: 'cs2.exe' }
      return {}
    })
    ;(globalThis as Record<string, unknown>).__TAURI__ = { core: { invoke: invokeMock } }
    const tauri = createTauriAdapter()
    await tauri.localVpn.scanLocalGames!()
    await tauri.localVpn.pickGameExecutable!()
    expect(invokeMock).toHaveBeenCalledWith('cmd_game_library_scan', {})
    expect(invokeMock).toHaveBeenCalledWith('cmd_game_pick_executable', {})
  })

  it('enforces single primary account without Saved Profiles while preserving multiple active temporary invitations', async () => {
    const inviteA = '65f1a2b3c4d5e6f708192a3b'
    const inviteB = '65f1a2b3c4d5e6f708192a3c'
    // Exact Rust wire shape from `agents/meshharbor-desktop/src/commands.rs::Invitations`:
    // `{ own_account: bool, grants: Vec<(agent_id, GrantInfo)> }`
    let grants: Array<[string, Record<string, unknown>]> = [
      [
        'agent-01',
        {
          invite_id: inviteA,
          inviter: 'alice@example.com',
          org: 'Lab Support A',
          access_until_ms: Date.now() + 3600_000,
          features: { desktop_view: true, desktop_control: true, files: true },
        },
      ],
      [
        'agent-02',
        {
          invite_id: inviteB,
          inviter: 'bob@example.com',
          org: 'Lab Support B',
          access_until_ms: Date.now() + 7200_000,
          features: { desktop_view: true, ssh: true },
        },
      ],
    ]
    const invokeMock = vi.fn(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === 'cmd_default_server_get') return 'https://www.itachi.fans/meshharbor'
      if (cmd === 'cmd_default_device_name') return 'Gaming-PC'
      if (cmd === 'cmd_invitations') return { own_account: true, grants: [...grants] }
      if (cmd === 'cmd_leave') {
        expect(typeof args?.inviteId).toBe('string')
        expect(String(args?.inviteId)).toMatch(/^[0-9a-f]+$/i)
        grants = grants.filter(([, g]) => g.invite_id !== args?.inviteId)
        return { ok: true }
      }
      return {}
    })
    ;(globalThis as Record<string, unknown>).__TAURI__ = { core: { invoke: invokeMock } }

    const memRouter = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/onboarding', component: DesktopOnboardingView },
        { path: '/sharing', component: { template: '<div />' } },
      ],
    })
    await memRouter.push('/onboarding')
    await memRouter.isReady()

    const w = trackMount(
      mount(DesktopOnboardingView, {
        global: { plugins: [vuetify, i18nZh, memRouter] },
      }),
    )
    await flushPromises()

    // ZERO multi-account Saved Profiles calls or UI!
    expect(invokeMock).not.toHaveBeenCalledWith('cmd_profiles_list', expect.anything())
    expect(invokeMock).not.toHaveBeenCalledWith('cmd_profile_switch', expect.anything())
    expect(w.text()).not.toContain('已保存账号档案')
    expect(w.text()).not.toContain('Saved Profiles')

    // Multiple Rust tuple grants render org + formatted features and can be left individually by exact hex invite_id
    const rowA = w.find(`[data-testid="desktop-invitation-${inviteA}"]`)
    const rowB = w.find(`[data-testid="desktop-invitation-${inviteB}"]`)
    expect(rowA.exists()).toBe(true)
    expect(rowB.exists()).toBe(true)
    expect(rowA.text()).toContain('Lab Support A')
    expect(rowA.text()).toContain('desktop_view')
    expect(rowB.text()).toContain('Lab Support B')
    expect(rowB.text()).toContain('ssh')

    await w.find(`[data-testid="desktop-invitation-leave-${inviteA}"]`).trigger('click')
    await flushPromises()
    expect(invokeMock).toHaveBeenCalledWith('cmd_leave', { inviteId: inviteA })
    expect(w.find(`[data-testid="desktop-invitation-${inviteA}"]`).exists()).toBe(false)
    expect(w.find(`[data-testid="desktop-invitation-${inviteB}"]`).exists()).toBe(true)
  })

  it('maps unadvertised curated game presets safely to custom + canonical processes and gates Add Local Game on host discovery support', async () => {
    // 1. Direct helper checks: older 8.5.x daemon vs 8.6.0 daemon advertising pubg
    const fallback = resolveBackendGameBoostSelection('pubg', [], null)
    expect(fallback.active_preset_id).toBe('custom')
    expect(fallback.custom_processes).toEqual(['TslGame.exe'])
    expect(fallback.mappedToCustom).toBe(true)

    const native = resolveBackendGameBoostSelection('pubg', [], [
      { id: 'pubg', name: 'PUBG', processes: ['TslGame.exe'], bypass_domains: [] },
    ])
    expect(native.active_preset_id).toBe('pubg')
    expect(native.mappedToCustom).toBe(false)

    // 2. When host scan rejects (unregistered command), Add Local Game is hidden & selecting PUBG saves as `custom` + `TslGame.exe`
    const saveGameBoost = vi.fn(async (cfg: VpnGameBoostConfig) => cfg)
    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getGameBoost: vi.fn(async () => ({
          enabled: false,
          active_preset_id: 'cs2',
          region: 'auto',
          exit_region: 'auto',
          entry_mode: 'auto',
          dual_path_enabled: true,
          pin_during_match: true,
          fec_policy: 'adaptive',
          udp_passthrough: true,
          bypass_fake_ip: true,
          custom_processes: [],
          custom_cidrs: [],
          presets: [{ id: 'cs2', name: 'CS2', processes: ['cs2.exe'], bypass_domains: [] }],
          engine_mode: 'stopped',
          telemetry: { engine_mode: 'stopped' },
        })),
        saveGameBoost,
        scanLocalGames: vi.fn(async () => {
          throw new Error('command cmd_game_library_scan not found')
        }),
        pickGameExecutable: vi.fn(async () => {
          throw new Error('command cmd_game_pick_executable not found')
        }),
      },
    } as unknown as PlatformAdapter)

    const w = trackMount(mount(VpnGameBoostTab, { global: { plugins: [vuetify, i18nZh] } }))
    await flushPromises()
    expect(w.find('[data-testid="game-boost-pick-exe-btn"]').exists()).toBe(false)

    await w.find('[data-testid="game-boost-preset-pubg"]').trigger('click')
    await w.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()

    expect(saveGameBoost).toHaveBeenCalledWith(
      expect.objectContaining({
        active_preset_id: 'custom',
        custom_processes: ['TslGame.exe'],
      }),
    )
  })

  it('enforces strict ipv6_policy values in VpnSettingsPanel and parses compound ShellCrash rules in VpnRulesPanel', async () => {
    const baseSnap: LocalVpnSnapshot = {
      running: true,
      gateway_mode: 'proxy',
      route_mode: 'rule',
      system_proxy: true,
      tun_enabled: false,
      core_engine: 'mihomo',
      core_version: '1.19.0',
      core_installed: true,
      up_bps: 0,
      down_bps: 0,
      upload_total: 0,
      download_total: 0,
      exit_ip: null,
      exit_region: null,
      revision: 1,
      revision_epoch: 1,
      ipv6_policy: 'disabled', // legacy invalid value from old client
      groups: [],
      nodes: {},
      subscriptions: [],
      active_subscription_id: 'auto',
    }
    const settingsW = trackMount(
      mount(VpnSettingsPanel, {
        props: { snapshot: baseSnap, templates: [], saving: false },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()
    // Legacy `disabled` normalized to strict `disable` without marking dirty
    const emitted = settingsW.emitted('apply')
    expect(emitted).toBeUndefined()
    // Save button emits normalized `disable` (never `disabled` or `prefer_ipv6`)
    ;(settingsW.vm as unknown as { draft: { cn_bypass: boolean } }).draft.cn_bypass = false
    await flushPromises()
    await settingsW.find('[data-testid="mcw-settings-save-btn"]').trigger('click')
    await flushPromises()
    const applyEvents = settingsW.emitted('apply')
    expect(applyEvents?.[0]?.[0]).toEqual(expect.objectContaining({ ipv6_policy: 'disable' }))

    const rulesW = trackMount(
      mount(VpnRulesPanel, {
        props: {
          activeRules: ['AND,((NETWORK,UDP),(SRC-PORT,43648-44415)),DIRECT'],
          customRules: [],
          ruleProviders: [],
          groupNames: ['Proxy'],
          routeMode: 'rule',
          adblockEnabled: false,
        },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()
    const text = rulesW.text()
    expect(text).toContain('AND')
    expect(text).toContain('((NETWORK,UDP),(SRC-PORT,43648-44415))')
    expect(text).toContain('DIRECT')
  })
})
