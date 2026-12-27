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
import {
  setPlatformAdapterForTest,
  type LocalVpnSnapshot,
  type PlatformAdapter,
  type VpnGameBoostConfig,
  type VpnGameProbeResponse,
} from '@/platform'
import { createTauriAdapter } from '@/platform/tauri'
import { createBrowserAdapter } from '@/platform/browser'
import { api } from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import VpnGameBoostTab from '@/components/vpn/VpnGameBoostTab.vue'
import MetaCubeVpnWorkspace from '@/components/vpn/MetaCubeVpnWorkspace.vue'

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

function sampleSotaConfig(over: Partial<VpnGameBoostConfig> = {}): VpnGameBoostConfig {
  return {
    enabled: true,
    standalone_without_vpn: true,
    active_preset_id: 'valorant',
    region: 'jp',
    exit_region: 'jp',
    entry_mode: 'manual',
    primary_entry_id: 'po0-gz',
    backup_entry_id: 'tencent-sh',
    dual_path_enabled: true,
    exit_node_id: 'jp-tokyo-01',
    target_proxy: 'jp-tokyo-01',
    pin_during_match: true,
    fec_policy: 'rs_parity',
    rs_k: 4,
    rs_r: 2,
    xor_k: 4,
    stagger_ms: 4,
    udp_passthrough: true,
    bypass_fake_ip: true,
    fec_mode: { mode: 'rs_parity', k: 4, r: 2 },
    custom_processes: ['VALORANT-Win64-Shipping.exe'],
    custom_cidrs: ['162.249.72.0/21'],
    presets: [],
    engine_mode: 'pure_rust_native',
    available_entries: [
      { id: 'po0-gz', name: 'Guangzhou Entry', region: 'cn', rtt_ms: 14, online: true },
      { id: 'tencent-sh', name: 'Shanghai Entry', region: 'cn', rtt_ms: 21, online: true },
    ],
    available_exits: [
      { id: 'jp-tokyo-01', name: 'Tokyo Exit 01', region: 'jp', rtt_ms: 36, online: true },
      { id: 'hk-edge-01', name: 'HK Exit 01', region: 'hk', rtt_ms: 19, online: true },
    ],
    telemetry: {
      engine_mode: 'pure_rust_native',
      standalone_without_vpn: true,
      vpn_running: false,
      active_primary_entry: 'po0-gz',
      active_backup_entry: 'tencent-sh',
      active_exit_node: 'jp-tokyo-01',
      match_exit_pinned: true,
      fec_mode_active: 'rs_parity(4,2)',
      rtt_ms: 31.2,
      direct_rtt_ms: 68.0,
      jitter_ms: 1.4,
      loss_pct: 0.0,
      raw_loss_pct: 3.2,
      effective_loss_pct: 0.0,
      fec_recovered_packets: 64,
      fec_recovery_rate_pct: 100.0,
      game_score: 34.7,
      nat_type: 'full_cone',
      nat_mapping: 'endpoint_independent',
      nat_filtering: 'endpoint_independent',
      nat_label: 'NAT-A (Full-Cone)',
      bulk_cdn_bypassed_packets: 420,
      local_udp_endpoint: '127.0.0.1:51920',
      dscp_ef_applied: true,
    },
    ...over,
  }
}

describe('Wave-SOTA-2 Pure-Rust Zero-Mihomo Game Accelerator UI & Platform Bridge', () => {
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
    localStorage.clear()
    vi.restoreAllMocks()
  })

  it('renders Pure-Rust standalone banner, dual Entry × Pinned Exit selector, RS(4,2) FEC controls, and live UDP/STUN/CDN telemetry', async () => {
    const saveGameBoost = vi.fn(async (cfg: VpnGameBoostConfig) => cfg)
    const probeGameBoost = vi.fn(async (): Promise<VpnGameProbeResponse> => ({
      ok: true,
      udp_echo_measured: true,
      stun_measured: true,
      telemetry: {
        engine_mode: 'pure_rust_native',
        standalone_without_vpn: true,
        vpn_running: false,
        active_primary_entry: 'po0-gz',
        active_backup_entry: 'tencent-sh',
        active_exit_node: 'jp-tokyo-01',
        match_exit_pinned: true,
        fec_mode_active: 'rs_parity(4,2)',
        rtt_ms: 26.5,
        direct_rtt_ms: 68.0,
        jitter_ms: 1.1,
        loss_pct: 0.0,
        raw_loss_pct: 2.5,
        effective_loss_pct: 0.0,
        fec_recovered_packets: 88,
        fec_recovery_rate_pct: 100.0,
        game_score: 29.3,
        nat_type: 'symmetric',
        nat_mapping: 'address_and_port_dependent',
        nat_filtering: 'address_and_port_dependent',
        nat_label: 'NAT-D (Symmetric)',
        bulk_cdn_bypassed_packets: 512,
        local_udp_endpoint: '127.0.0.1:51920',
      },
    }))

    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getGameBoost: vi.fn(async () => sampleSotaConfig()),
        saveGameBoost,
        probeGameBoost,
      },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(
      mount(VpnGameBoostTab, {
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()

    expect(wrapper.find('[data-testid="game-boost-engine-badge"]').text()).toContain('加速已开启')
    expect(wrapper.find('[data-testid="game-boost-engine-badge"]').text()).not.toContain('Mihomo')
    expect(wrapper.find('[data-testid="game-boost-standalone-toggle"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="game-boost-active-path"]').text()).toContain('[po0-gz + tencent-sh] → [jp-tokyo-01]')
    expect(wrapper.find('[data-testid="game-boost-pinned-chip"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="game-boost-dual-selector"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="game-boost-rs-params"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="game-boost-rtt"]').text()).toContain('31.2 ms')
    expect(wrapper.find('[data-testid="game-boost-jitter"]').text()).toContain('1.4 ms')
    expect(wrapper.find('[data-testid="game-boost-loss"]').text()).toContain('3.2% → 0.0%')
    expect(wrapper.find('[data-testid="game-boost-fec-loss"]').text()).toContain('64')
    expect(wrapper.find('[data-testid="game-boost-score"]').text()).toContain('34.7')
    expect(wrapper.find('[data-testid="game-boost-nat"]').text()).toContain('NAT-A (Full-Cone)')
    expect(wrapper.find('[data-testid="game-boost-cdn-bypass"]').text()).toContain('420')

    await wrapper.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    expect(saveGameBoost).toHaveBeenCalledWith(
      expect.objectContaining({
        enabled: true,
        standalone_without_vpn: true,
        entry_mode: 'manual',
        primary_entry_id: 'po0-gz',
        backup_entry_id: 'tencent-sh',
        dual_path_enabled: true,
        exit_region: 'jp',
        exit_node_id: 'jp-tokyo-01',
        pin_during_match: true,
        fec_policy: 'rs_parity',
        rs_k: 4,
        rs_r: 2,
      }),
    )

    await wrapper.find('[data-testid="game-boost-probe-btn"]').trigger('click')
    await flushPromises()
    expect(probeGameBoost).toHaveBeenCalledTimes(1)
    expect(wrapper.find('[data-testid="game-boost-rtt"]').text()).toContain('26.5 ms')
    expect(wrapper.find('[data-testid="game-boost-score"]').text()).toContain('29.3')
    expect(wrapper.find('[data-testid="game-boost-nat"]').text()).toContain('NAT-D (Symmetric)')
    expect(wrapper.find('[data-testid="game-boost-cdn-bypass"]').text()).toContain('512')
  })

  it('does NOT guess pure_rust_native when daemon engine telemetry is absent and disables local probe in remote mode', async () => {
    const localProbe = vi.fn()
    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getGameBoost: vi.fn(async () =>
          sampleSotaConfig({ enabled: true, engine_mode: null, telemetry: null }),
        ),
        saveGameBoost: vi.fn(async (c) => c),
        probeGameBoost: localProbe,
      },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(
      mount(VpnGameBoostTab, {
        props: {
          deviceScopeKey: 'remote:t1:agent-remote-1',
          isRemote: true,
          probeGameBoost: null,
        },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()

    // P1-11: Missing engine_mode reports unavailable, NEVER active!
    expect(wrapper.find('[data-testid="game-boost-engine-badge"]').text()).toContain('状态暂不可用')
    expect(wrapper.find('[data-testid="game-boost-engine-badge"]').text()).not.toContain('加速已开启')

    // P1-13: Remote mode without remote probe callback disables button & NEVER invokes local probe!
    const probeBtn = wrapper.find('[data-testid="game-boost-probe-btn"]')
    expect(probeBtn.attributes('disabled')).toBeDefined()
    await probeBtn.trigger('click')
    await flushPromises()
    expect(localProbe).not.toHaveBeenCalled()
  })

  it('fences stale in-flight probe/load responses and resets full state on mh:account-cleared & mh:session-ended', async () => {
    let resolveProbe: ((v: VpnGameProbeResponse) => void) | null = null
    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getGameBoost: vi.fn(async () => sampleSotaConfig()),
        saveGameBoost: vi.fn(async (c) => c),
        probeGameBoost: vi.fn(
          () =>
            new Promise<VpnGameProbeResponse>((resolve) => {
              resolveProbe = resolve
            }),
        ),
      },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(
      mount(VpnGameBoostTab, {
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()

    expect((wrapper.find('[data-testid="game-boost-processes-input"] input').element as HTMLInputElement).value).toContain('VALORANT-Win64-Shipping.exe')
    expect((wrapper.find('[data-testid="game-boost-cidrs-input"] input').element as HTMLInputElement).value).toContain('162.249.72.0/21')

    await wrapper.find('[data-testid="game-boost-probe-btn"]').trigger('click')
    await flushPromises()

    // P1-14: mh:session-ended wipes config, telemetry, custom processes, CIDRs, and fences late probe!
    window.dispatchEvent(new CustomEvent('mh:session-ended', { detail: { epoch: 10 } }))
    await flushPromises()

    expect((wrapper.find('[data-testid="game-boost-processes-input"] input').element as HTMLInputElement).value).toBe('')
    expect((wrapper.find('[data-testid="game-boost-cidrs-input"] input').element as HTMLInputElement).value).toBe('')
    expect(wrapper.find('[data-testid="game-boost-rtt"]').text()).toBe('—')
    expect(wrapper.find('[data-testid="game-boost-active-path"]').exists()).toBe(false)

    resolveProbe!({
      ok: true,
      telemetry: {
        rtt_ms: 999.0,
        jitter_ms: 50.0,
        loss_pct: 20.0,
        nat_type: 'symmetric',
        nat_label: 'STALE-NAT',
        direct_rtt_ms: null,
      },
    })
    await flushPromises()
    expect(wrapper.find('[data-testid="game-boost-rtt"]').text()).not.toContain('999.0')
    expect(wrapper.find('[data-testid="game-boost-nat"]').text()).not.toContain('STALE-NAT')

    // BrowserAdapter also wipes BROWSER_GAME_BOOST_KEY on mh:session-ended (`P1-14`)!
    const browser = createBrowserAdapter()
    await browser.localVpn.saveGameBoost(sampleSotaConfig({ active_preset_id: 'apex' }))
    expect((await browser.localVpn.getGameBoost()).active_preset_id).toBe('apex')
    window.dispatchEvent(new CustomEvent('mh:session-ended', { detail: { epoch: 11 } }))
    await flushPromises()
    expect((await browser.localVpn.getGameBoost()).active_preset_id).toBe('cs2')
  })

  it('fences same-mode device switch via deviceScopeKey and resets dirty drafts before loading next device', async () => {
    let resolveDeviceA: ((cfg: VpnGameBoostConfig) => void) | null = null
    let resolveDeviceB: ((cfg: VpnGameBoostConfig) => void) | null = null
    let currentDevice = 'dev-a'

    const loader = vi.fn(
      () =>
        new Promise<VpnGameBoostConfig>((resolve) => {
          if (currentDevice === 'dev-a') resolveDeviceA = resolve
          else resolveDeviceB = resolve
        }),
    )

    const wrapper = trackMount(
      mount(VpnGameBoostTab, {
        props: {
          deviceScopeKey: 'remote:t1:dev-a',
          isRemote: true,
          loadGameBoost: loader,
          saveGameBoost: vi.fn(async (c) => c),
        },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()

    // User types a dirty draft while Device A is still loading
    await wrapper.find('[data-testid="game-boost-processes-input"] input').setValue('dirty-dev-a.exe')
    await flushPromises()

    // Switch to Device B (SAME remote mode, SAME loader function identity!)
    currentDevice = 'dev-b'
    await wrapper.setProps({ deviceScopeKey: 'remote:t1:dev-b' })
    await flushPromises()

    // Dirty draft from Device A MUST be cleared immediately upon device switch (`P1-15`)!
    expect((wrapper.find('[data-testid="game-boost-processes-input"] input').element as HTMLInputElement).value).toBe('')

    // Device B resolves first, then stale Device A resolves late — Device A MUST be discarded!
    resolveDeviceB!(
      sampleSotaConfig({
        active_preset_id: 'apex',
        custom_processes: ['r5apex.exe'],
        telemetry: { ...sampleSotaConfig().telemetry!, rtt_ms: 19.5 },
      }),
    )
    await flushPromises()
    expect((wrapper.find('[data-testid="game-boost-processes-input"] input').element as HTMLInputElement).value).toBe('r5apex.exe')
    expect(wrapper.find('[data-testid="game-boost-rtt"]').text()).toContain('19.5 ms')

    resolveDeviceA!(
      sampleSotaConfig({
        active_preset_id: 'cs2',
        custom_processes: ['stale-dev-a.exe'],
        telemetry: { ...sampleSotaConfig().telemetry!, rtt_ms: 888.0 },
      }),
    )
    await flushPromises()
    expect((wrapper.find('[data-testid="game-boost-processes-input"] input').element as HTMLInputElement).value).toBe('r5apex.exe')
    expect(wrapper.find('[data-testid="game-boost-rtt"]').text()).toContain('19.5 ms')
  })

  it('discards stale late probe telemetry and engine_mode completely when a newer save occurred while probe was in flight (P1-15)', async () => {
    let resolveProbe: ((v: VpnGameProbeResponse) => void) | null = null
    const saveGameBoost = vi.fn(async (cfg: VpnGameBoostConfig) => ({
      ...cfg,
      exit_region: 'sg' as const,
      region: 'sg' as const,
      custom_processes: ['saved-newer.exe'],
      engine_mode: 'coexist_with_mihomo',
      telemetry: {
        ...sampleSotaConfig().telemetry!,
        engine_mode: 'coexist_with_mihomo',
        rtt_ms: 18.0,
      },
    }))

    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getGameBoost: vi.fn(async () => sampleSotaConfig()),
        saveGameBoost,
        probeGameBoost: vi.fn(
          () =>
            new Promise<VpnGameProbeResponse>((resolve) => {
              resolveProbe = resolve
            }),
        ),
      },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(
      mount(VpnGameBoostTab, {
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()

    // 1. Kick off a slow probe (whose payload will arrive AFTER a newer save!)
    await wrapper.find('[data-testid="game-boost-probe-btn"]').trigger('click')
    await flushPromises()

    // 2. While probe is in flight, user edits processes & saves a newer config (rtt_ms=18.0, coexist_with_mihomo),
    //    then makes another unsaved edit!
    const procInput = wrapper.find('[data-testid="game-boost-processes-input"] input')
    await procInput.setValue('saved-newer.exe')
    await wrapper.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="game-boost-rtt"]').text()).toContain('18.0 ms')
    expect(wrapper.find('[data-testid="game-boost-engine-badge"]').text()).toContain('加速已开启 · 与 VPN 共存')

    await procInput.setValue('unsaved-local-draft.exe')
    await flushPromises()

    // 3. Slow probe finishes with stale `config`, stale `telemetry`, and stale `engine_mode` ->
    //    MUST BE DISCARDED COMPLETELY and NEVER clobber newer telemetry, engine_mode, or draft (`P1-15`)!
    resolveProbe!({
      ok: true,
      udp_echo_measured: true,
      stun_measured: true,
      config: sampleSotaConfig({
        exit_region: 'jp',
        custom_processes: ['stale-from-probe.exe'],
      }),
      telemetry: {
        ...sampleSotaConfig().telemetry!,
        engine_mode: 'stopped',
        rtt_ms: 999.0,
      },
    })
    await flushPromises()

    expect(wrapper.find('[data-testid="game-boost-rtt"]').text()).toContain('18.0 ms')
    expect(wrapper.find('[data-testid="game-boost-rtt"]').text()).not.toContain('999.0')
    expect(wrapper.find('[data-testid="game-boost-engine-badge"]').text()).toContain('加速已开启 · 与 VPN 共存')
    expect(wrapper.find('[data-testid="game-boost-engine-badge"]').text()).not.toContain('未开启')
    expect((procInput.element as HTMLInputElement).value).toBe('unsaved-local-draft.exe')
  })

  it('preserves legacy RS (6,3), XOR (group_size=6), and Staggered (stagger_ms=8) parameters across load and save (P1-10)', async () => {
    const saveGameBoost = vi.fn(async (cfg: VpnGameBoostConfig) => cfg)
    const legacyRsConfig: VpnGameBoostConfig = {
      enabled: true,
      active_preset_id: 'valorant',
      region: 'jp',
      udp_passthrough: true,
      bypass_fake_ip: true,
      fec_mode: { mode: 'rs_parity', k: 6, r: 3 },
      custom_processes: ['VALORANT-Win64-Shipping.exe'],
      custom_cidrs: [],
      presets: [],
      telemetry: sampleSotaConfig().telemetry,
    }

    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getGameBoost: vi.fn(async () => legacyRsConfig),
        saveGameBoost,
      },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(
      mount(VpnGameBoostTab, {
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()

    const rsSelect = wrapper
      .findAllComponents(components.VSelect)
      .find((w) => w.attributes('data-testid') === 'game-boost-rs-params')
    expect(rsSelect).toBeDefined()
    expect(rsSelect!.props('modelValue')).toBe('6:3')

    await wrapper.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    expect(saveGameBoost).toHaveBeenCalledWith(
      expect.objectContaining({
        fec_policy: 'rs_parity',
        rs_k: 6,
        rs_r: 3,
        fec_mode: { mode: 'rs_parity', k: 6, r: 3 },
      }),
    )

    // Verify legacy XOR (group_size=6) and Staggered (stagger_ms=8) preservation too
    const saveXor = vi.fn(async (cfg: VpnGameBoostConfig) => cfg)
    const wXor = trackMount(
      mount(VpnGameBoostTab, {
        props: {
          loadGameBoost: vi.fn(async () => ({
            ...legacyRsConfig,
            fec_mode: { mode: 'xor_parity' as const, group_size: 6 },
          })),
          saveGameBoost: saveXor,
        },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()
    await wXor.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    expect(saveXor).toHaveBeenCalledWith(
      expect.objectContaining({
        fec_policy: 'xor_parity',
        xor_k: 6,
        fec_mode: { mode: 'xor_parity', group_size: 6 },
      }),
    )

    const saveStagger = vi.fn(async (cfg: VpnGameBoostConfig) => cfg)
    const wStagger = trackMount(
      mount(VpnGameBoostTab, {
        props: {
          loadGameBoost: vi.fn(async () => ({
            ...legacyRsConfig,
            fec_mode: { mode: 'staggered_burst' as const, stagger_ms: 8 },
          })),
          saveGameBoost: saveStagger,
        },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()
    await wStagger.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    expect(saveStagger).toHaveBeenCalledWith(
      expect.objectContaining({
        fec_policy: 'staggered_burst',
        stagger_ms: 8,
        fec_mode: { mode: 'staggered_burst', stagger_ms: 8 },
      }),
    )
  })

  it('renders unavailable badge on absent telemetry, failed GET, and browser fallback — NEVER Pure-Rust Engine Ready unless live telemetry reports stopped (P1-11)', async () => {
    // 1. Failed GET -> MUST render unavailable, NEVER stopped ("待命" / "Pure-Rust Engine Ready")
    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getGameBoost: vi.fn(async () => {
          throw new Error('daemon unreachable')
        }),
        saveGameBoost: vi.fn(async (c) => c),
      },
    } as unknown as PlatformAdapter)

    const failedWrapper = trackMount(
      mount(VpnGameBoostTab, {
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()
    const failedBadge = failedWrapper.find('[data-testid="game-boost-engine-badge"]').text()
    expect(failedBadge).toContain('状态暂不可用')
    expect(failedBadge).not.toContain('加速已开启')

    // 2. Browser default fallback without live daemon telemetry -> engine_mode MUST be 'unavailable'
    const browser = createBrowserAdapter()
    const browserDefault = await browser.localVpn.getGameBoost()
    expect(browserDefault.engine_mode).toBe('unavailable')
    expect(browserDefault.telemetry).toBeNull()

    const browserWrapper = trackMount(
      mount(VpnGameBoostTab, {
        props: {
          loadGameBoost: () => browser.localVpn.getGameBoost(),
          saveGameBoost: (c) => browser.localVpn.saveGameBoost(c),
        },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()
    const browserBadge = browserWrapper.find('[data-testid="game-boost-engine-badge"]').text()
    expect(browserBadge).toContain('状态暂不可用')
    expect(browserBadge).not.toContain('加速已开启')

    // 3. Explicit live telemetry reporting engine_mode === 'stopped' DOES render Ready ("待命")
    const stoppedWrapper = trackMount(
      mount(VpnGameBoostTab, {
        props: {
          loadGameBoost: vi.fn(async () =>
            sampleSotaConfig({
              enabled: false,
              engine_mode: 'stopped',
              telemetry: {
                ...sampleSotaConfig().telemetry!,
                engine_mode: 'stopped',
              },
            }),
          ),
          saveGameBoost: vi.fn(async (c) => c),
        },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()
    expect(stoppedWrapper.find('[data-testid="game-boost-engine-badge"]').text()).toContain(
      '加速未开启',
    )
  })

  it('fails closed on remote Game Boost save when command returns no new snapshot and follow-up refresh fails (P1-13)', async () => {
    const auth = useAuthStore()
    auth.user = {
      id: 'u-admin',
      email: 'admin@example.com',
      username: 'admin',
      display_name: 'Admin',
      is_platform_admin: true,
    }
    auth.platformActive = true
    auth.platformAccess = {
      eligible: true,
      tenant_id: 't1',
      paired: true,
      active: true,
      expires_at: Math.floor(Date.now() / 1000) + 3600,
      trusted_workspace: true,
    }

    const preSaveCfg = sampleSotaConfig({
      active_preset_id: 'cs2',
      custom_processes: ['pre-save.exe'],
    })
    const makeRemoteSnap = (gb: VpnGameBoostConfig | null, rev: number): LocalVpnSnapshot => ({
      running: true,
      gateway_mode: 'tun',
      route_mode: 'rule',
      system_proxy: false,
      tun_enabled: true,
      core_engine: 'mihomo',
      core_version: '1.19.0',
      core_installed: true,
      up_bps: 0,
      down_bps: 0,
      upload_total: 0,
      download_total: 0,
      revision: rev,
      revision_epoch: 1,
      device_vpn_revision: rev,
      groups: [],
      nodes: {},
      subscriptions: [],
      active_subscription_id: 'auto',
      game_boost: gb,
    })

    let refreshCount = 0
    const getRemoteSnapshot = vi.fn(async () => {
      refreshCount += 1
      if (refreshCount === 1) return makeRemoteSnap(preSaveCfg, 7)
      throw new Error('gateway refresh 503 unavailable')
    })
    const sendRemoteCommand = vi.fn(async () => ({
      ok: true,
      conflict: false,
      revision: 8,
      revision_epoch: 1,
      snapshot: {}, // No inline game_boost returned!
    }))

    setPlatformAdapterForTest({
      runtime: 'browser',
      buildTarget: 'workspace-web',
      localVpn: {
        getRemoteSnapshot,
        sendRemoteCommand,
      },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease: vi.fn() },
    } as unknown as PlatformAdapter)

    const ws = trackMount(
      mount(MetaCubeVpnWorkspace, {
        props: { mode: 'remote', tenantId: 't1', agentId: 'dev-a' },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()

    await ws.find('[data-testid="mcw-tab-game-boost"]').trigger('click')
    await flushPromises()

    const procInput = ws.find('[data-testid="game-boost-processes-input"] input')
    expect((procInput.element as HTMLInputElement).value).toBe('pre-save.exe')
    await procInput.setValue('updated-game.exe')
    await ws.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()

    expect(sendRemoteCommand).toHaveBeenCalledWith(
      't1',
      'dev-a',
      expect.objectContaining({ operation: 'set_game_boost' }),
    )
    // Save MUST fail closed and surface error — MUST NOT overwrite edited input with stale pre-save config!
    expect(ws.find('[data-testid="vpn-game-boost-tab"]').text()).toContain('gateway refresh 503 unavailable')
    expect((procInput.element as HTMLInputElement).value).toBe('updated-game.exe')

    // Neighbor passing case: command returns fresh inline `snapshot.game_boost` with explicit `device_vpn_revision` matching new revision -> succeeds directly!
    const inlineSavedCfg = sampleSotaConfig({
      active_preset_id: 'cs2',
      custom_processes: ['inline-verified.exe'],
    })
    sendRemoteCommand.mockResolvedValueOnce({
      ok: true,
      conflict: false,
      revision: 9,
      revision_epoch: 1,
      snapshot: { device_vpn_revision: 9, game_boost: inlineSavedCfg },
    })
    await ws.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    expect((procInput.element as HTMLInputElement).value).toBe('inline-verified.exe')
  })

  it('clears Device A snapshot immediately on same-mode remote switch A -> B and NEVER loads A config under B scope (P1-15)', async () => {
    const auth = useAuthStore()
    auth.user = {
      id: 'u-admin',
      email: 'admin@example.com',
      username: 'admin',
      display_name: 'Admin',
      is_platform_admin: true,
    }
    auth.platformActive = true
    auth.platformAccess = {
      eligible: true,
      tenant_id: 't1',
      paired: true,
      active: true,
      expires_at: Math.floor(Date.now() / 1000) + 3600,
      trusted_workspace: true,
    }

    const cfgA = sampleSotaConfig({
      active_preset_id: 'valorant',
      custom_processes: ['device-a-only.exe'],
      telemetry: { ...sampleSotaConfig().telemetry!, rtt_ms: 11.1 },
    })
    const cfgB = sampleSotaConfig({
      active_preset_id: 'apex',
      custom_processes: ['device-b-fresh.exe'],
      telemetry: { ...sampleSotaConfig().telemetry!, rtt_ms: 42.2 },
    })
    const makeSnap = (gb: VpnGameBoostConfig, rev: number): LocalVpnSnapshot => ({
      running: true,
      gateway_mode: 'tun',
      route_mode: 'rule',
      system_proxy: false,
      tun_enabled: true,
      core_engine: 'mihomo',
      core_version: '1.19.0',
      core_installed: true,
      up_bps: 0,
      down_bps: 0,
      upload_total: 0,
      download_total: 0,
      revision: rev,
      revision_epoch: 1,
      device_vpn_revision: rev,
      groups: [],
      nodes: {},
      subscriptions: [],
      active_subscription_id: 'auto',
      game_boost: gb,
    })

    let resolveDevB: ((snap: LocalVpnSnapshot) => void) | null = null
    const getRemoteSnapshot = vi.fn((_tid: string, aid: string) => {
      if (aid === 'dev-a') return Promise.resolve(makeSnap(cfgA, 5))
      return new Promise<LocalVpnSnapshot>((resolve) => {
        resolveDevB = resolve
      })
    })

    setPlatformAdapterForTest({
      runtime: 'browser',
      buildTarget: 'workspace-web',
      localVpn: {
        getRemoteSnapshot,
        sendRemoteCommand: vi.fn(),
      },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease: vi.fn() },
    } as unknown as PlatformAdapter)

    const ws = trackMount(
      mount(MetaCubeVpnWorkspace, {
        props: { mode: 'remote', tenantId: 't1', agentId: 'dev-a' },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()
    await ws.find('[data-testid="mcw-tab-game-boost"]').trigger('click')
    await flushPromises()
    expect(
      (ws.find('[data-testid="game-boost-processes-input"] input').element as HTMLInputElement).value,
    ).toBe('device-a-only.exe')

    // Switch same-mode remote target dev-a -> dev-b while Device B snapshot is STILL pending!
    await ws.setProps({ agentId: 'dev-b' })
    await flushPromises()

    // While Device B is pending, Device A's config MUST NEVER appear under Device B's scope!
    expect(
      (ws.find('[data-testid="game-boost-processes-input"] input').element as HTMLInputElement).value,
    ).toBe('')
    expect(ws.find('[data-testid="game-boost-rtt"]').text()).toBe('—')

    // Once Device B snapshot resolves, Game Boost tab awaits & loads Device B's config directly!
    resolveDevB!(makeSnap(cfgB, 9))
    await flushPromises()
    expect(
      (ws.find('[data-testid="game-boost-processes-input"] input').element as HTMLInputElement).value,
    ).toBe('device-b-fresh.exe')
    expect(ws.find('[data-testid="game-boost-rtt"]').text()).toContain('42.2 ms')
  })

  it('discards delayed remote command from Device A arriving after switching to Device B and NEVER retries conflict against Device B (P1-15)', async () => {
    const makeSnap = (routeMode: 'rule' | 'global', rev: number | null): LocalVpnSnapshot => ({
      running: true,
      gateway_mode: 'tun',
      route_mode: routeMode,
      system_proxy: false,
      tun_enabled: true,
      core_engine: 'mihomo',
      core_version: '1.19.0',
      core_installed: true,
      up_bps: 0,
      down_bps: 0,
      upload_total: 0,
      download_total: 0,
      revision: rev ?? 0,
      revision_epoch: rev !== null ? 2 : 0,
      device_vpn_revision: rev,
      groups: [],
      nodes: {},
      subscriptions: [],
      active_subscription_id: 'auto',
    })

    let resolveCmdA: ((v: Record<string, unknown>) => void) | null = null
    const sentTargets: Array<{ tenantId: string; agentId: string; expectedRev: number }> = []
    const getRemoteSnapshot = vi.fn(async (_tid: string, aid: string) =>
      aid === 'dev-a' ? makeSnap('rule', null) : makeSnap('global', 20),
    )
    const sendRemoteCommand = vi.fn((tid: string, aid: string, env: { expected_revision: number }) => {
      sentTargets.push({ tenantId: tid, agentId: aid, expectedRev: env.expected_revision })
      if (aid === 'dev-a') {
        return new Promise((resolve) => {
          resolveCmdA = resolve
        })
      }
      return Promise.resolve({
        ok: true,
        conflict: false,
        revision: env.expected_revision + 1,
        revision_epoch: 2,
        snapshot: {},
      })
    })

    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getRemoteSnapshot,
        sendRemoteCommand,
      },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease: vi.fn() },
    } as unknown as PlatformAdapter)

    const ws = trackMount(
      mount(MetaCubeVpnWorkspace, {
        props: { mode: 'remote', tenantId: 't1', agentId: 'dev-a' },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()
    await ws.find('[data-testid="mcw-tab-settings"]').trigger('click')
    await flushPromises()

    // Trigger remote command on Device A (unadvertised rev 0 -> would auto-retry on 409 conflict!)
    await ws.find('[data-testid="mcw-maint-flush-fake-ip"]').trigger('click')
    await flushPromises()
    expect(sentTargets).toEqual([{ tenantId: 't1', agentId: 'dev-a', expectedRev: 0 }])

    // Switch to Device B BEFORE Device A's command responds!
    await ws.setProps({ agentId: 'dev-b' })
    await flushPromises()

    // Delayed Device A response arrives with a 409 conflict & Device A's revision 99 + snapshot!
    resolveCmdA!({
      ok: false,
      conflict: true,
      revision: 99,
      revision_epoch: 9,
      error: 'stale dev-a conflict',
      snapshot: { revision: 99, route_mode: 'direct', running: false },
    })
    await flushPromises()

    // Device A's conflict MUST NOT retry against Device B and MUST NOT pollute Device B's error or snapshot!
    expect(sentTargets).toEqual([{ tenantId: 't1', agentId: 'dev-a', expectedRev: 0 }])
    expect(ws.text()).not.toContain('stale dev-a conflict')
    expect(ws.find('[data-testid="mcw-running-chip"]').text()).toContain('TUN')

    // Subsequent command on Device B MUST use Device B's own revision (20), NOT Device A's 99!
    await ws.find('[data-testid="mcw-maint-update-geodata"]').trigger('click')
    await flushPromises()
    expect(sentTargets[1]).toEqual({ tenantId: 't1', agentId: 'dev-b', expectedRev: 20 })
  })

  it('clearing the exit selector genuinely clears BOTH exit_node_id and target_proxy to null', async () => {
    const saveGameBoost = vi.fn(async (cfg: VpnGameBoostConfig) => cfg)
    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getGameBoost: vi.fn(async () =>
          sampleSotaConfig({ exit_node_id: 'jp-tokyo-01', target_proxy: 'jp-tokyo-01' }),
        ),
        saveGameBoost,
      },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(
      mount(VpnGameBoostTab, {
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()

    const exitSelect = wrapper
      .findAllComponents(components.VSelect)
      .find((w) => w.attributes('data-testid') === 'game-boost-exit-node-select')
    expect(exitSelect).toBeDefined()
    exitSelect!.vm.$emit('update:modelValue', null)
    await flushPromises()

    await wrapper.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    expect(saveGameBoost).toHaveBeenCalledWith(
      expect.objectContaining({
        exit_node_id: null,
        target_proxy: null,
      }),
    )
  })

  it('wires createTauriAdapter().localVpn.probeGameBoost directly to cmd_vpn_game_boost_probe and BrowserAdapter to POST /probe', async () => {
    const exactProbeResp: VpnGameProbeResponse = {
      ok: true,
      udp_echo_measured: true,
      stun_measured: true,
      udp_target_used: '198.51.100.2:443',
      stun_server_used: '198.51.100.3:3478',
      notes: [],
      telemetry: sampleSotaConfig().telemetry!,
      config: sampleSotaConfig({ engine_mode: 'coexist_with_mihomo' }),
    }
    const invokeMock = vi.fn(async (cmd: string) => {
      if (cmd === 'cmd_vpn_game_boost_probe') {
        return exactProbeResp
      }
      return sampleSotaConfig()
    })
    ;(globalThis as Record<string, unknown>).__TAURI__ = { core: { invoke: invokeMock } }

    const tauri = createTauriAdapter()
    const tauriProbe = await tauri.localVpn.probeGameBoost!({ probe_count: 10 })
    // P1-12: Direct dedicated IPC command returning exact VpnGameProbeResponse!
    expect(invokeMock).toHaveBeenCalledWith('cmd_vpn_game_boost_probe', {
      req: { probe_count: 10 },
    })
    expect(tauriProbe).toEqual(exactProbeResp)

    const postSpy = vi.spyOn(api, 'post').mockResolvedValueOnce({
      ok: true,
      udp_echo_measured: true,
      stun_measured: true,
      telemetry: sampleSotaConfig().telemetry!,
    })
    const browser = createBrowserAdapter()
    const browserProbe = await browser.localVpn.probeGameBoost!({ timeout_ms: 300 })
    expect(postSpy).toHaveBeenCalledWith('/local/vpn/game-boost/probe', { timeout_ms: 300 })
    expect(browserProbe.ok).toBe(true)
    expect(browserProbe.telemetry.game_score).toBe(34.7)
  })

  it('clears stale target_proxy when exit_node_id is explicitly null or "" in VpnGameBoostTab and browser.ts while preserving omitted legacy target_proxy (P1-10)', async () => {
    // 1. VpnGameBoostTab: explicit `exit_node_id: null` with stale `target_proxy` clears BOTH even without touching dropdown
    const saveNullExit = vi.fn(async (cfg: VpnGameBoostConfig) => cfg)
    const wNull = trackMount(
      mount(VpnGameBoostTab, {
        props: {
          proxyNodes: ['stale-hk', 'HK/01'],
          loadGameBoost: vi.fn(async () =>
            sampleSotaConfig({ exit_node_id: null, target_proxy: 'stale-hk' }),
          ),
          saveGameBoost: saveNullExit,
        },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()
    await wNull.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    expect(saveNullExit).toHaveBeenCalledWith(
      expect.objectContaining({ exit_node_id: null, target_proxy: null }),
    )

    // 2. VpnGameBoostTab: explicit `exit_node_id: ""` with stale `target_proxy` clears BOTH
    const saveEmptyExit = vi.fn(async (cfg: VpnGameBoostConfig) => cfg)
    const wEmpty = trackMount(
      mount(VpnGameBoostTab, {
        props: {
          proxyNodes: ['stale-hk', 'HK/01'],
          loadGameBoost: vi.fn(async () =>
            sampleSotaConfig({ exit_node_id: '', target_proxy: 'stale-hk' }),
          ),
          saveGameBoost: saveEmptyExit,
        },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()
    await wEmpty.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    expect(saveEmptyExit).toHaveBeenCalledWith(
      expect.objectContaining({ exit_node_id: null, target_proxy: null }),
    )

    // 3. VpnGameBoostTab: omitted `exit_node_id` (legacy payload with only `target_proxy: "HK/01"`) preserves `target_proxy`
    const legacyNoExitKey: VpnGameBoostConfig = {
      enabled: true,
      active_preset_id: 'cs2',
      region: 'hk',
      target_proxy: 'HK/01',
      udp_passthrough: true,
      bypass_fake_ip: true,
      custom_processes: ['cs2.exe'],
      custom_cidrs: [],
      presets: [],
    }
    const saveLegacy = vi.fn(async (cfg: VpnGameBoostConfig) => cfg)
    const wLegacy = trackMount(
      mount(VpnGameBoostTab, {
        props: {
          proxyNodes: ['HK/01'],
          loadGameBoost: vi.fn(async () => legacyNoExitKey),
          saveGameBoost: saveLegacy,
        },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()
    await wLegacy.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    expect(saveLegacy).toHaveBeenCalledTimes(1)
    const legacySent = saveLegacy.mock.calls[0][0] as VpnGameBoostConfig
    expect(legacySent.target_proxy).toBe('HK/01')
    expect(Object.prototype.hasOwnProperty.call(legacySent, 'exit_node_id')).toBe(false)

    // 4. BrowserAdapter (`getGameBoost` & `saveGameBoost`) enforces identical rule
    const browser = createBrowserAdapter()
    localStorage.setItem(
      'meshharbor.vpn.gameBoost',
      JSON.stringify({ ...sampleSotaConfig(), exit_node_id: null, target_proxy: 'stale-hk' }),
    )
    const loadedNull = await browser.localVpn.getGameBoost()
    expect(loadedNull.exit_node_id).toBeNull()
    expect(loadedNull.target_proxy).toBeNull()

    localStorage.setItem(
      'meshharbor.vpn.gameBoost',
      JSON.stringify({ ...sampleSotaConfig(), exit_node_id: '', target_proxy: 'stale-hk' }),
    )
    const loadedEmpty = await browser.localVpn.getGameBoost()
    expect(loadedEmpty.exit_node_id).toBeNull()
    expect(loadedEmpty.target_proxy).toBeNull()

    const savedNull = await browser.localVpn.saveGameBoost(
      sampleSotaConfig({ exit_node_id: null, target_proxy: 'stale-hk' }),
    )
    expect(savedNull.exit_node_id).toBeNull()
    expect(savedNull.target_proxy).toBeNull()
    const savedEmpty = await browser.localVpn.saveGameBoost(
      sampleSotaConfig({ exit_node_id: '', target_proxy: 'stale-hk' }),
    )
    expect(savedEmpty.exit_node_id).toBeNull()
    expect(savedEmpty.target_proxy).toBeNull()

    const savedLegacy = await browser.localVpn.saveGameBoost(legacyNoExitKey)
    expect(savedLegacy.target_proxy).toBe('HK/01')
    expect(Object.prototype.hasOwnProperty.call(savedLegacy, 'exit_node_id')).toBe(false)
    const reloadedLegacy = await browser.localVpn.getGameBoost()
    expect(reloadedLegacy.target_proxy).toBe('HK/01')
    expect(Object.prototype.hasOwnProperty.call(reloadedLegacy, 'exit_node_id')).toBe(false)
  })

  it('rejects unversioned or generic-revision-only inline snapshots without polluting snapshot.value and fails closed on unverifiable fallback refresh (P1-13)', async () => {
    const auth = useAuthStore()
    auth.user = {
      id: 'u-admin',
      email: 'admin@example.com',
      username: 'admin',
      display_name: 'Admin',
      is_platform_admin: true,
    }
    auth.platformActive = true
    auth.platformAccess = {
      eligible: true,
      tenant_id: 't1',
      paired: true,
      active: true,
      expires_at: Math.floor(Date.now() / 1000) + 3600,
      trusted_workspace: true,
    }

    const initialCfg = sampleSotaConfig({
      active_preset_id: 'cs2',
      custom_processes: ['initial-authoritative.exe'],
    })
    const staleInlineCfg = sampleSotaConfig({
      active_preset_id: 'cs2',
      custom_processes: ['unverified-stale-inline.exe'],
    })
    const makeSnap = (
      gb: VpnGameBoostConfig | null,
      rev: number,
      explicitDeviceRev: number | null,
    ): LocalVpnSnapshot => ({
      running: true,
      gateway_mode: 'tun',
      route_mode: 'rule',
      system_proxy: false,
      tun_enabled: true,
      core_engine: 'mihomo',
      core_version: '1.19.0',
      core_installed: true,
      up_bps: 0,
      down_bps: 0,
      upload_total: 0,
      download_total: 0,
      revision: rev,
      revision_epoch: 1,
      device_vpn_revision: explicitDeviceRev,
      groups: [],
      nodes: {},
      subscriptions: [],
      active_subscription_id: 'auto',
      game_boost: gb,
    })

    const getRemoteSnapshot = vi.fn()
    // 1. Initial load: authoritative rev 5
    getRemoteSnapshot.mockResolvedValueOnce(makeSnap(initialCfg, 5, 5))
    // 2. Fallback refresh after unversioned inline snapshot fails -> MUST NOT have polluted snapshot.value!
    getRemoteSnapshot.mockRejectedValueOnce(new Error('refresh 503 after unversioned inline'))
    // 3. Fallback refresh returns generic `revision: 7` ONLY (`device_vpn_revision: null`) -> MUST fail closed!
    getRemoteSnapshot.mockResolvedValueOnce(
      makeSnap(
        sampleSotaConfig({ custom_processes: ['generic-rev-only-copy.exe'] }),
        7,
        null,
      ),
    )
    // 4. Fallback refresh returns `device_vpn_revision: 0` -> MUST fail closed!
    getRemoteSnapshot.mockResolvedValueOnce(
      makeSnap(sampleSotaConfig({ custom_processes: ['zero-rev-copy.exe'] }), 8, 0),
    )
    // 4b. Fallback refresh returns explicit `device_vpn_revision: 8` (>= res.revision)
    //     WITHOUT `game_boost` -> MUST fail closed WITHOUT contaminating shared snapshot.value!
    getRemoteSnapshot.mockResolvedValueOnce({
      ...makeSnap(initialCfg, 8, 8),
      game_boost: undefined,
    })
    // 5. Fallback refresh returns explicit `device_vpn_revision: 9` -> SUCCEEDS!
    getRemoteSnapshot.mockResolvedValueOnce(
      makeSnap(sampleSotaConfig({ custom_processes: ['verified-rev-9.exe'] }), 9, 9),
    )

    const sendRemoteCommand = vi.fn()
    // Attempt 1: inline snapshot has NO `device_vpn_revision`/`command_revision` (unversioned!) + running: false
    sendRemoteCommand.mockResolvedValueOnce({
      ok: true,
      conflict: false,
      revision: 6,
      revision_epoch: 1,
      snapshot: { running: false, gateway_mode: 'off', game_boost: staleInlineCfg },
    })
    // Attempt 2: inline snapshot has ONLY generic `revision: 7` (NOT `device_vpn_revision`/`command_revision`)
    sendRemoteCommand.mockResolvedValueOnce({
      ok: true,
      conflict: false,
      revision: 7,
      revision_epoch: 1,
      snapshot: { revision: 7, running: false, gateway_mode: 'off', game_boost: staleInlineCfg },
    })
    // Attempt 3: empty inline snapshot -> refresh returns `device_vpn_revision: 0`
    sendRemoteCommand.mockResolvedValueOnce({
      ok: true,
      conflict: false,
      revision: 8,
      revision_epoch: 1,
      snapshot: {},
    })
    // Attempt 3b: empty inline snapshot -> refresh returns explicit `device_vpn_revision: 8` WITHOUT `game_boost`
    sendRemoteCommand.mockResolvedValueOnce({
      ok: true,
      conflict: false,
      revision: 8,
      revision_epoch: 1,
      snapshot: {},
    })
    // Attempt 4: empty inline snapshot -> refresh returns explicit `device_vpn_revision: 9`
    sendRemoteCommand.mockResolvedValueOnce({
      ok: true,
      conflict: false,
      revision: 9,
      revision_epoch: 1,
      snapshot: {},
    })

    setPlatformAdapterForTest({
      runtime: 'browser',
      buildTarget: 'workspace-web',
      localVpn: {
        getRemoteSnapshot,
        sendRemoteCommand,
      },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease: vi.fn() },
    } as unknown as PlatformAdapter)

    const ws = trackMount(
      mount(MetaCubeVpnWorkspace, {
        props: { mode: 'remote', tenantId: 't1', agentId: 'dev-a' },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()
    await ws.find('[data-testid="mcw-tab-game-boost"]').trigger('click')
    await flushPromises()

    const procInput = ws.find('[data-testid="game-boost-processes-input"] input')
    expect((procInput.element as HTMLInputElement).value).toBe('initial-authoritative.exe')
    expect(ws.find('[data-testid="mcw-running-chip"]').text()).toContain('TUN')

    // Attempt 1: Unversioned inline snapshot is rejected, does NOT pollute snapshot.value (chip stays TUN, not OFF!),
    // and failed fallback refresh fails closed without overwriting user edit!
    await procInput.setValue('user-desired.exe')
    await ws.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    expect(ws.find('[data-testid="mcw-running-chip"]').text()).toContain('TUN')
    expect((procInput.element as HTMLInputElement).value).toBe('user-desired.exe')
    expect(ws.find('[data-testid="vpn-game-boost-tab"]').text()).toContain(
      'refresh 503 after unversioned inline',
    )

    // Attempt 2: Generic `revision`-only inline snapshot is rejected (no snapshot.value pollution),
    // AND generic `revision`-only fallback refresh throws fail-closed Error WITHOUT contaminating
    // shared `snapshot.value`!
    await ws.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    expect(ws.find('[data-testid="mcw-running-chip"]').text()).toContain('TUN')
    expect((procInput.element as HTMLInputElement).value).toBe('user-desired.exe')
    expect(ws.find('[data-testid="vpn-game-boost-tab"]').text()).toContain(
      'remote refresh returned no updated configuration',
    )
    const gbTabAfterAttempt2 = ws.findComponent(VpnGameBoostTab)
    const reloadedAfterAttempt2 = await (
      gbTabAfterAttempt2.props('loadGameBoost') as () => Promise<VpnGameBoostConfig>
    )()
    expect(reloadedAfterAttempt2.custom_processes).toEqual(['initial-authoritative.exe'])

    // Attempt 3: `device_vpn_revision: 0` fallback refresh throws fail-closed Error AND
    // leaves shared `snapshot.value` completely uncontaminated!
    await ws.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    expect((procInput.element as HTMLInputElement).value).toBe('user-desired.exe')
    expect(ws.find('[data-testid="vpn-game-boost-tab"]').text()).toContain(
      'remote refresh returned no updated configuration',
    )
    const reloadedAfterAttempt3 = await (
      gbTabAfterAttempt2.props('loadGameBoost') as () => Promise<VpnGameBoostConfig>
    )()
    expect(reloadedAfterAttempt3.custom_processes).toEqual(['initial-authoritative.exe'])

    // Attempt 3b: Revision-valid (`device_vpn_revision: 8`) fallback refresh MISSING `game_boost`
    // MUST throw fail-closed AND leave shared `snapshot.value` completely uncontaminated!
    await ws.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    expect((procInput.element as HTMLInputElement).value).toBe('user-desired.exe')
    expect(ws.find('[data-testid="vpn-game-boost-tab"]').text()).toContain(
      'remote refresh returned no updated configuration',
    )
    const reloadedAfterAttempt3b = await (
      gbTabAfterAttempt2.props('loadGameBoost') as () => Promise<VpnGameBoostConfig>
    )()
    expect(reloadedAfterAttempt3b.custom_processes).toEqual(['initial-authoritative.exe'])

    // Attempt 4: Explicit `device_vpn_revision: 9` fallback refresh succeeds cleanly!
    await ws.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    expect((procInput.element as HTMLInputElement).value).toBe('verified-rev-9.exe')
  })

  it('preserves explicit-null exit semantics in VpnGameBoostTab even if target_proxy is mutated while exit_node_id is null (P1-10)', async () => {
    const saveMock = vi.fn(async (cfg: VpnGameBoostConfig) => ({
      ...cfg,
      telemetry: sampleSotaConfig().telemetry,
    }))
    const wrapper = trackMount(
      mount(VpnGameBoostTab, {
        props: {
          availableProxies: ['HK/01', 'jp-tokyo-01'],
          loadGameBoost: vi.fn(async () =>
            sampleSotaConfig({ exit_node_id: null, target_proxy: null }),
          ),
          saveGameBoost: saveMock,
        },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()
    const proxySelect = wrapper.find('[data-testid="game-boost-proxy-select"]')
    expect(proxySelect.attributes('class')).toContain('v-input--disabled')
    // Actually emit `update:modelValue` with `'HK/01'` on the proxy VSelect component while
    // `exit_node_id` is explicitly `null`, then save -> MUST still emit `{ exit_node_id: null, target_proxy: null }`
    // and NEVER convert explicit null into legacy omission!
    const proxySelectComp = wrapper
      .findAllComponents({ name: 'VSelect' })
      .find((c) => c.attributes('data-testid') === 'game-boost-proxy-select')
    expect(proxySelectComp?.exists()).toBe(true)
    proxySelectComp!.vm.$emit('update:modelValue', 'HK/01')
    await flushPromises()
    await wrapper.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    expect(saveMock).toHaveBeenCalledTimes(1)
    const sent = saveMock.mock.calls[0][0] as unknown as Record<string, unknown>
    expect(Object.prototype.hasOwnProperty.call(sent, 'exit_node_id')).toBe(true)
    expect(sent.exit_node_id).toBeNull()
    expect(sent.target_proxy).toBeNull()
  })

  it('blocks probes while saving/loading and discards any probe resolving after a pending save completes without overwriting saved telemetry or engine_mode (P1-15)', async () => {
    let resolveLoad: ((cfg: VpnGameBoostConfig) => void) | null = null
    let resolveSave: ((cfg: VpnGameBoostConfig) => void) | null = null
    let resolveProbe: ((res: VpnGameProbeResponse) => void) | null = null

    const probeGameBoost = vi.fn(
      () =>
        new Promise<VpnGameProbeResponse>((resolve) => {
          resolveProbe = resolve
        }),
    )
    const saveGameBoost = vi.fn(
      () =>
        new Promise<VpnGameBoostConfig>((resolve) => {
          resolveSave = resolve
        }),
    )

    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getGameBoost: vi.fn(
          () =>
            new Promise<VpnGameBoostConfig>((resolve) => {
              resolveLoad = resolve
            }),
        ),
        saveGameBoost,
        probeGameBoost,
      },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(
      mount(VpnGameBoostTab, {
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()

    // 1. While initial load is pending: probe button MUST be disabled and refuse clicks
    expect(wrapper.find('[data-testid="game-boost-probe-btn"]').attributes('disabled')).toBeDefined()
    await wrapper.find('[data-testid="game-boost-probe-btn"]').trigger('click')
    await flushPromises()
    expect(probeGameBoost).not.toHaveBeenCalled()

    resolveLoad!(sampleSotaConfig())
    await flushPromises()
    expect(wrapper.find('[data-testid="game-boost-probe-btn"]').attributes('disabled')).toBeUndefined()

    // 2. While save is pending: probe button MUST be disabled and runRealProbe refuses to start
    await wrapper.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="game-boost-probe-btn"]').attributes('disabled')).toBeDefined()
    await wrapper.find('[data-testid="game-boost-probe-btn"]').trigger('click')
    await flushPromises()
    expect(probeGameBoost).not.toHaveBeenCalled()

    resolveSave!(
      sampleSotaConfig({
        engine_mode: 'coexist_with_mihomo',
        telemetry: {
          ...sampleSotaConfig().telemetry!,
          engine_mode: 'coexist_with_mihomo',
          rtt_ms: 17.5,
          nat_label: 'NAT-A (Saved)',
        },
      }),
    )
    await flushPromises()
    expect(wrapper.find('[data-testid="game-boost-rtt"]').text()).toContain('17.5 ms')
    expect(wrapper.find('[data-testid="game-boost-engine-badge"]').text()).toContain('加速已开启 · 与 VPN 共存')
    expect(wrapper.find('[data-testid="game-boost-probe-btn"]').attributes('disabled')).toBeUndefined()

    // 3. Even when a probe is already in flight across a pending save (ZERO user edits between
    //    save start and save resolution), save advances configRevision at start AND after resolve,
    //    so the late probe MUST be strictly discarded and NEVER overwrite saved telemetry or engine_mode!
    await wrapper.find('[data-testid="game-boost-probe-btn"]').trigger('click')
    await flushPromises()
    expect(probeGameBoost).toHaveBeenCalledTimes(1)

    await wrapper.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    resolveSave!(
      sampleSotaConfig({
        engine_mode: 'pure_rust_native',
        telemetry: {
          ...sampleSotaConfig().telemetry!,
          engine_mode: 'pure_rust_native',
          rtt_ms: 14.2,
          nat_label: 'NAT-A (Post-Save)',
        },
      }),
    )
    await flushPromises()
    expect(wrapper.find('[data-testid="game-boost-rtt"]').text()).toContain('14.2 ms')
    expect(wrapper.find('[data-testid="game-boost-nat"]').text()).toContain('NAT-A (Post-Save)')
    expect(wrapper.find('[data-testid="game-boost-engine-badge"]').text()).toContain('加速已开启')

    resolveProbe!({
      ok: true,
      udp_echo_measured: true,
      stun_measured: true,
      telemetry: {
        ...sampleSotaConfig().telemetry!,
        engine_mode: 'stopped',
        rtt_ms: 888.8,
        nat_type: 'symmetric',
        nat_label: 'NAT-D (Stale-Probe)',
      },
    })
    await flushPromises()

    expect(wrapper.find('[data-testid="game-boost-rtt"]').text()).toContain('14.2 ms')
    expect(wrapper.find('[data-testid="game-boost-rtt"]').text()).not.toContain('888.8')
    expect(wrapper.find('[data-testid="game-boost-nat"]').text()).toContain('NAT-A (Post-Save)')
    expect(wrapper.find('[data-testid="game-boost-nat"]').text()).not.toContain('Stale-Probe')
    expect(wrapper.find('[data-testid="game-boost-engine-badge"]').text()).toContain('加速已开启')
    expect(wrapper.find('[data-testid="game-boost-engine-badge"]').text()).not.toContain('未开启')
  })
})
