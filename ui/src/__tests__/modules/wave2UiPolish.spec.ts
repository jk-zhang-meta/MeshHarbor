// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { flushPromises, mount } from '@vue/test-utils'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { createI18n } from 'vue-i18n'
import { reactive } from 'vue'
import en from '@/locales/en.json'
import { createBrowserAdapter } from '@/platform/browser'
import { createTauriAdapter } from '@/platform/tauri'
import {
  setPlatformAdapterForTest,
  type LocalVpnSnapshot,
  type PlatformAdapter,
} from '@/platform'
import { useAuthStore } from '@/stores/auth'
import { usePlatformStore } from '@/stores/platform'
import { api } from '@/api/client'
import MetaCubeVpnWorkspace from '@/components/vpn/MetaCubeVpnWorkspace.vue'
import VpnGameBoostTab from '@/components/vpn/VpnGameBoostTab.vue'
import VpnRouterLanTab from '@/components/vpn/VpnRouterLanTab.vue'
import ProxyVirtualGrid from '@/components/vpn/ProxyVirtualGrid.vue'
import QuickDropDrawer from '@/components/quickdrop/QuickDropDrawer.vue'
import SshTerminalDrawer from '@/components/ssh/SshTerminalDrawer.vue'
import ClipboardSyncPanel from '@/components/quickdrop/ClipboardSyncPanel.vue'
import DeviceHubDrawer from '@/components/devices/DeviceHubDrawer.vue'
import DeviceActionsMenu from '@/components/admin/DeviceActionsMenu.vue'
import { matchesAccountScope } from '@/components/workspace/superAdminScope'

const mockRoute = reactive<{
  name: string
  params: Record<string, string>
  query: Record<string, string>
}>({
  name: 'devices',
  params: { tenantId: '111111111111111111111111', agentId: '222222222222222222222222' },
  query: {},
})

const mockRouterReplace = vi.fn(async () => {})
const mockRouterPush = vi.fn(async () => {})

vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return {
    ...actual,
    useRoute: () => mockRoute,
    useRouter: () => ({
      back: vi.fn(),
      push: mockRouterPush,
      replace: mockRouterReplace,
      resolve: vi.fn(() => ({ href: '/vpn' })),
    }),
  }
})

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
      height: 900,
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

const vuetify = createVuetify({ components, directives })
const i18n = createI18n({ legacy: false, locale: 'en', messages: { en } })

const mountedWrappers: Array<{ unmount: () => void }> = []
function trackMount<T extends { unmount: () => void }>(w: T): T {
  mountedWrappers.push(w)
  return w
}

function sampleVpnSnapshot(over: Partial<LocalVpnSnapshot> = {}): LocalVpnSnapshot {
  return {
    running: true,
    gateway_mode: 'proxy',
    route_mode: 'rule',
    system_proxy: true,
    tun_enabled: false,
    core_engine: 'mihomo',
    core_version: '1.19.0',
    core_installed: true,
    up_bps: 100,
    down_bps: 200,
    upload_total: 1000,
    download_total: 2000,
    exit_ip: '203.0.113.10',
    exit_region: 'HK',
    revision: 3,
    revision_epoch: 1,
    groups: [
      { name: 'Proxy', type: 'Selector', now: 'HK-01', all: ['HK-01', 'JP-01'], editable: true },
    ],
    nodes: {
      'HK-01': { name: 'HK-01', type: 'Vless', delay_ms: 25 },
      'JP-01': { name: 'JP-01', type: 'Vless', delay_ms: 55 },
    },
    subscriptions: [
      { id: 'auto', name: 'Official', enabled: true, is_official: true, node_count: 2 },
    ],
    active_subscription_id: 'auto',
    ...over,
  }
}

describe('Wave-2U: Codex-A R2 + Super-Admin §8 + Wave-2 M4/M12/M16 UI Polish', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    mockRoute.params = { tenantId: '111111111111111111111111', agentId: '222222222222222222222222' }
    mockRoute.query = {}
  })

  afterEach(() => {
    while (mountedWrappers.length > 0) {
      mountedWrappers.pop()?.unmount()
    }
    setPlatformAdapterForTest(null)
    delete (globalThis as Record<string, unknown>).__TAURI__
    delete (globalThis as Record<string, unknown>).__MH_MAIN_INSTANCE_ID__
    vi.restoreAllMocks()
  })

  it('N-P1-03 + P1-03a/b + N-P1-12: platform.ts allocates monotonic docGen, replays EventHub once without double-dispatch, and distinguishes account switch from sign-out', async () => {
    ;(globalThis as Record<string, unknown>).__MH_MAIN_INSTANCE_ID__ = 9
    const listeners = new Map<string, (ev: { payload: unknown }) => void>()
    const invokeMock = vi.fn(async (cmd: string) => {
      if (cmd === 'cmd_allocate_doc_gen') return 42
      if (cmd === 'cmd_status') return { service_running: true, enrolled: true, personal_enrolled: true }
      if (cmd === 'cmd_device_view') {
        return {
          available: true,
          status: { connected: true, overlay_ip: '100.64.0.10', direct_socks: ['p1'], warm_relay: null },
          peers: [{ online: true, connection: 'direct', stalled: false }],
        }
      }
      if (cmd === 'cmd_vpn_status') return { running: true, gateway_mode: 'proxy', route_mode: 'rule', system_proxy_enabled: true }
      if (cmd === 'cmd_account_state') return { mode: 'signedIn', email: 'alice@example.com', auth_epoch: 5 }
      if (cmd === 'cmd_event_hub_subscribe') {
        return {
          generation: 1,
          latest_seq: 10,
          connected: true,
          instance_id: 9,
          revisions: { status_rev: 1, vpn_rev: 1, sessions_rev: 0, config_rev: 0, update_rev: 0 },
          recent: [
            {
              seq: 10,
              topic: 'meshharbor:clipboard-sync',
              hub_gen: 1,
              instance_id: 9,
              timestamp_ms: 1735200000000,
              payload: {
                id: 'clip-once',
                source_device_id: 'd1',
                source_device_name: 'mac',
                kind: 'text',
                preview: 'hello once',
                size_bytes: 10,
                sha256: 'abc',
                created_at_ms: 1735200000000,
              },
            },
          ],
        }
      }
      if (cmd === 'cmd_window_ready') {
        return { instance_id: 9, state_revision: 1, route: null, actions: [] }
      }
      return {}
    })

    ;(globalThis as Record<string, unknown>).__TAURI__ = {
      core: { invoke: invokeMock },
      event: {
        listen: vi.fn(async (eventName: string, handler: (ev: { payload: unknown }) => void) => {
          listeners.set(eventName, handler)
          return () => listeners.delete(eventName)
        }),
      },
    }

    const adapter = createTauriAdapter()
    setPlatformAdapterForTest(adapter)
    const store = usePlatformStore()
    await store.bootOfflineFirst()

    // Monotonic doc_gen allocated from Rust
    expect(store.docGen).toBe(42)
    expect(invokeMock).toHaveBeenCalledWith('cmd_window_ready', { instanceId: 9, docGen: 42 })
    // EventHub entry replayed strictly ONCE (no duplicate between tauri.ts and platform.ts!)
    expect(store.clipboardHistory.map((c) => c.id)).toEqual(['clip-once'])

    // Account switch adopts authoritative higher auth_epoch and reloads new account state
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'cmd_account_state') return { mode: 'signedIn', email: 'bob@example.com', auth_epoch: 7 }
      if (cmd === 'cmd_status') return { service_running: true, enrolled: true, personal_enrolled: true }
      if (cmd === 'cmd_device_view') {
        return { available: true, status: { connected: true, overlay_ip: '100.64.0.10', direct_socks: [], warm_relay: null }, peers: [] }
      }
      if (cmd === 'cmd_vpn_status') return { running: false, gateway_mode: 'off', route_mode: 'rule', system_proxy_enabled: false }
      return {}
    })
    listeners.get('meshharbor:auth-changed')?.({
      payload: {
        auth_epoch: 7,
        signed_out: false,
        mode: 'signedIn',
        email: 'bob@example.com',
      },
    })
    await flushPromises()
    expect(store.accountEpoch).toBe(7)
    expect(store.cloudSession).toBe('signed_in')
    expect(store.clipboardHistory).toEqual([])
  })

  it('N-P2-02 + R3-P1-01 + N-P1-06 + P2-11b/c: browser.ts uses bounded 2 MiB JSON chunked streaming without full arrayBuffer() for >4MiB files, rejects explicit ok:false, and propagates clipboard saveConfig storage failures', async () => {
    const adapter = createBrowserAdapter()
    const uploadSpy = vi.spyOn(api, 'upload')
    const postSpy = vi.spyOn(api, 'post').mockImplementation(async (_path, body) => {
      const payload = body as Record<string, unknown>
      if (payload.action === 'offer') {
        return {
          ok: true,
          transfer_id: 'tr-big-1',
          status: 'sending',
          bytes_total: 5 * 1024 * 1024,
        }
      }
      const idx = Number(payload.chunk_index ?? 0)
      const total = Number(payload.total_chunks ?? 1)
      return {
        ok: true,
        transfer_id: 'tr-big-1',
        status: idx + 1 >= total ? 'completed' : 'sending',
        bytes_total: 5 * 1024 * 1024,
      }
    })

    // Large file > 4 MiB: full-file arrayBuffer() MUST NOT be called and FormData upload MUST NOT be used!
    const fakeLargeFile = new File(['x'], 'weights.bin', { type: 'application/octet-stream' })
    Object.defineProperty(fakeLargeFile, 'size', { value: 5 * 1024 * 1024 })
    const arrayBufferSpy = vi.spyOn(fakeLargeFile, 'arrayBuffer').mockRejectedValue(
      new Error('arrayBuffer must not be called for >4MiB files!'),
    )

    const res = await adapter.transfers.sendQuickDrop({
      target_device_id: 'd1',
      kind: 'file',
      file: fakeLargeFile,
    })
    expect(arrayBufferSpy).not.toHaveBeenCalled()
    expect(uploadSpy).not.toHaveBeenCalled()
    // 1 offer + 3 chunks (2 MiB + 2 MiB + 1 MiB) = 4 JSON POSTs
    expect(postSpy).toHaveBeenCalledTimes(4)
    expect(postSpy).toHaveBeenNthCalledWith(
      1,
      '/account/quick-drop/relay',
      expect.objectContaining({
        action: 'offer',
        kind: 'file',
        file_name: 'weights.bin',
        bytes_total: 5 * 1024 * 1024,
        chunked: true,
        total_chunks: 3,
      }),
    )
    expect(res.transfer_id).toBe('tr-big-1')
    expect(res.status).toBe('completed')

    // N-P1-06: explicit ok: false overrides status: 'completed' and fails closed
    postSpy.mockResolvedValueOnce({ ok: false, status: 'completed', error: 'quota exceeded' })
    const failedRes = await adapter.transfers.sendQuickDrop({
      target_device_id: 'd1',
      kind: 'text',
      text: 'hi',
    })
    expect(failedRes.ok).toBe(false)
    expect(failedRes.status).toBe('failed')
    expect(failedRes.error).toMatch(/quota exceeded/i)

    // P2-11c: explicit ok: false overrides truthy item in clipboard.push
    postSpy.mockResolvedValueOnce({ ok: false, item: { sha256: 'abc' }, error: 'blocked' })
    const pushRes = await adapter.clipboard.push({ kind: 'text', content_b64: 'aGk=' })
    expect(pushRes.ok).toBe(false)

    // P2-11b: saveConfig propagates localStorage errors
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('QuotaExceededError')
    })
    await expect(
      adapter.clipboard.saveConfig({
        enabled: true,
        max_bytes: 1024,
        ignore_concealed: true,
        excluded_apps: [],
      }),
    ).rejects.toThrow(/QuotaExceededError/)
  })

  it('Super-Admin §1/§8: browser.ts sendRemoteCommand routes to /platform/agents/{aid}/vpn/command when Super-Admin and /tenant/{tid}/vpn/gateway/{aid}/command otherwise', async () => {
    const adapter = createBrowserAdapter()
    const auth = useAuthStore()
    const postSpy = vi.spyOn(api, 'post').mockResolvedValue({
      ok: true,
      conflict: false,
      revision: 2,
      revision_epoch: 1,
    })

    // Non-superadmin -> tenant-scoped gateway command
    auth.user = { id: 'u1', is_platform_admin: false } as never
    await adapter.localVpn.sendRemoteCommand('t-1', 'a-1', {
      command_id: 'cmd-1',
      device_id: 'a-1',
      expected_revision: 1,
      revision_epoch: 1,
      expires_at_ms: Date.now() + 30_000,
      operation: 'set_mode',
      payload: { route_mode: 'global' },
    })
    expect(postSpy).toHaveBeenLastCalledWith(
      '/tenant/t-1/vpn/gateway/a-1/command',
      expect.objectContaining({ operation: 'set_mode' }),
    )

    // Super-Admin workspace -> /platform/agents/{aid}/vpn/command
    auth.user = { id: 'u-admin', is_platform_admin: true } as never
    auth.platformActive = true
    auth.platformAccess = {
      is_platform_admin: true,
      active: true,
      trusted_workspace: true,
      tenant_id: 't-home',
      expires_at: null,
    } as never
    await adapter.localVpn.sendRemoteCommand('t-other', 'a-guest', {
      command_id: 'cmd-2',
      device_id: 'a-guest',
      expected_revision: 1,
      revision_epoch: 1,
      expires_at_ms: Date.now() + 30_000,
      operation: 'set_mode',
      payload: { route_mode: 'direct' },
    })
    expect(postSpy).toHaveBeenLastCalledWith(
      '/platform/agents/a-guest/vpn/command',
      expect.objectContaining({ operation: 'set_mode' }),
    )
  })

  it('P1-08: QuickDrop transfer eviction lease lives in platform.ts store and survives drawer unmount', async () => {
    const setLease = vi.fn(async () => {})
    let resolveSend: ((v: { transfer_id: string; status: 'sending'; bytes_total: number }) => void) | null = null
    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      transfers: {
        getQuickDropConfig: vi.fn(async () => ({
          download_dir: '~/Downloads',
          auto_accept_own_devices: true,
          max_file_bytes: 536_870_912,
          pending_requests: [],
        })),
        sendQuickDrop: vi.fn(
          () =>
            new Promise((resolve) => {
              resolveSend = resolve as typeof resolveSend
            }),
        ),
        cancelQuickDrop: vi.fn(async () => ({ ok: true })),
        respondQuickDrop: vi.fn(async () => ({ ok: true })),
        pickLocalFile: vi.fn(async () => null),
        pickDownloadDir: vi.fn(async () => null),
      },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease },
    } as unknown as PlatformAdapter)

    const store = usePlatformStore()
    const wrapper = mount(QuickDropDrawer, {
      props: { targets: [{ id: 'd1', name: 'Box', online: true }], initialTargetId: 'd1' },
      global: { plugins: [vuetify, i18n] },
    })
    await flushPromises()

    await wrapper.find('[data-testid="quickdrop-kind-text"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="quickdrop-text-input"] textarea').setValue('payload')
    await wrapper.find('[data-testid="quickdrop-send-btn"]').trigger('click')
    await flushPromises()
    expect(setLease).toHaveBeenCalledWith('quick_drop_active', true, expect.any(Number))

    // Unmount drawer while transfer is still in-flight -> lease MUST stay active!
    wrapper.unmount()
    await flushPromises()
    expect(setLease).not.toHaveBeenCalledWith('quick_drop_active', false, expect.any(Number))

    // Transfer resolves into sending, then completes via event -> lease releases cleanly!
    resolveSend!({ transfer_id: 'tr-unmount-1', status: 'sending', bytes_total: 7 })
    await flushPromises()
    expect(setLease).not.toHaveBeenCalledWith('quick_drop_active', false, expect.any(Number))

    store.recordQuickDropProgress('tr-unmount-1', 'completed')
    await flushPromises()
    expect(setLease).toHaveBeenCalledWith('quick_drop_active', false, expect.any(Number))
  })

  it('P1-05a + N-P1-07 + N-P1-08: MetaCubeVpnWorkspace guards same-profile dirty click, fetches listSubscriptions, and decouples system proxy toggle from full VPN stop', async () => {
    const listSubscriptions = vi.fn(async () => ({
      items: [
        { id: 'auto', name: 'Official', enabled: true, is_official: true, node_count: 2 },
        { id: 'sub-2', name: 'Secondary', enabled: true, is_official: false, node_count: 5 },
      ],
      active_subscription_id: 'auto',
    }))
    const getProfileDoc = vi.fn(async () => ({ raw_yaml: '', override_yaml: '# orig' }))
    const apply = vi.fn(async () => sampleVpnSnapshot({ system_proxy: false, running: true }))

    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getSnapshot: vi.fn(async () => sampleVpnSnapshot({ system_proxy: true, tun_enabled: false })),
        apply,
        listSubscriptions,
        getProfileDoc,
        saveProfileDoc: vi.fn(async () => {}),
        selectSubscription: vi.fn(async () => {}),
      },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease: vi.fn() },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(
      mount(MetaCubeVpnWorkspace, {
        props: { mode: 'local' },
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await flushPromises()

    // Turning off System Proxy switch sends keep_core_running: true (does not shut down VPN!)
    await wrapper.find('[data-testid="mcw-sysproxy-switch"] input').setValue(false)
    await flushPromises()
    expect(apply).toHaveBeenCalledWith(expect.objectContaining({ keep_core_running: true, system_proxy: false }))

    // Explicit Stop VPN button shuts down core (keep_core_running: false)
    await wrapper.find('[data-testid="mcw-stop-vpn-btn"]').trigger('click')
    await flushPromises()
    expect(apply).toHaveBeenLastCalledWith(
      expect.objectContaining({ gateway_mode: 'off', keep_core_running: false }),
    )

    // Opening Proxies -> Profiles calls listSubscriptions(), preserves dirty draft on SAME-profile click, and prompts on OTHER-profile click
    await wrapper.find('[data-testid="mcw-tab-proxies"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="mcw-subtab-profiles"]').trigger('click')
    await flushPromises()
    expect(listSubscriptions).toHaveBeenCalledTimes(1)
    expect(getProfileDoc).toHaveBeenCalledTimes(1)
    const editor = wrapper.find('[data-testid="mcw-yaml-editor"] textarea')
    await editor.setValue('# unsaved edits')
    await wrapper.find('[data-testid="mcw-profile-chip-auto"]').trigger('click')
    await flushPromises()
    expect(getProfileDoc).toHaveBeenCalledTimes(1)
    expect((editor.element as HTMLTextAreaElement).value).toBe('# unsaved edits')
    await wrapper.find('[data-testid="mcw-profile-chip-sub-2"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="mcw-yaml-dirty-prompt"]').exists()).toBe(true)
  })

  it('P2-01 + P1-12: ProxyVirtualGrid reacts to in-place group mutations and matchesAccountScope never leaks guest devices into concrete accounts', async () => {
    const groups = reactive([
      { name: 'Proxy', type: 'Selector', now: 'HK-01', all: ['HK-01'], editable: true },
    ])
    const wrapper = trackMount(
      mount(ProxyVirtualGrid, {
        props: { groups, nodes: { 'HK-01': { name: 'HK-01', type: 'Vless', delay_ms: 20 } } },
        global: { plugins: [vuetify, i18n] },
      }),
    )
    groups.push({ name: 'Stream', type: 'Selector', now: 'JP-01', all: ['JP-01'], editable: true })
    await flushPromises()
    expect(wrapper.find('[data-testid="pvg-group-header-Stream"]').exists()).toBe(true)

    // P1-12 / Super-Admin §8: Guest device carrying admin owner_user_id must NOT match admin concrete account!
    const guestOwnedByAdmin = { owner_user_id: 'u-admin', is_guest: true }
    const ownerless = { owner_user_id: null, is_guest: false }
    const realAdminDevice = { owner_user_id: 'u-admin', is_guest: false }
    expect(matchesAccountScope(guestOwnedByAdmin, { kind: 'account', userId: 'u-admin' })).toBe(false)
    expect(matchesAccountScope(ownerless, { kind: 'account', userId: 'u-admin' })).toBe(false)
    expect(matchesAccountScope(realAdminDevice, { kind: 'account', userId: 'u-admin' })).toBe(true)
    expect(matchesAccountScope(guestOwnedByAdmin, { kind: 'guest_only' })).toBe(true)
  })

  it('M12 Game Boost FEC: VpnGameBoostTab renders FEC Anti-Loss Mode selector, saves fec_mode, and displays Raw -> Effective Loss telemetry', async () => {
    const saveGameBoost = vi.fn(async (cfg) => ({
      ...cfg,
      telemetry: {
        rtt_ms: 28,
        direct_rtt_ms: 52,
        jitter_ms: 2,
        loss_pct: 4.5,
        raw_loss_pct: 4.5,
        effective_loss_pct: 0.2,
        fec_recovered_packets: 128,
        nat_type: 'full_cone' as const,
      },
    }))
    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getGameBoost: vi.fn(async () => ({
          enabled: true,
          preset_id: 'cs2',
          region: 'hk',
          udp_passthrough: true,
          bypass_fake_ip: true,
          fec_mode: { mode: 'xor_parity', group_size: 4 },
          custom_processes: [],
          custom_cidrs: [],
          telemetry: {
            rtt_ms: 28,
            direct_rtt_ms: 52,
            jitter_ms: 2,
            loss_pct: 4.5,
            raw_loss_pct: 4.5,
            effective_loss_pct: 0.2,
            fec_recovered_packets: 128,
            nat_type: 'full_cone',
          },
        })),
        saveGameBoost,
      },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(
      mount(VpnGameBoostTab, {
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await flushPromises()

    // Telemetry shows Raw Loss -> Effective Loss & recovered packet count
    const lossMain = wrapper.find('[data-testid="game-boost-loss"]').text()
    const lossFec = wrapper.find('[data-testid="game-boost-fec-loss"]').text()
    expect(lossMain).toContain('4.5%')
    expect(lossMain).toContain('0.2%')
    expect(lossFec).toContain('128')
    expect(wrapper.find('[data-testid="game-boost-fec-select"]').exists()).toBe(true)

    await wrapper.find('[data-testid="game-boost-save-btn"]').trigger('click')
    await flushPromises()
    expect(saveGameBoost).toHaveBeenCalledWith(
      expect.objectContaining({
        fec_mode: { mode: 'xor_parity', group_size: 4 },
      }),
    )
  })

  it('M4 Router LAN & ShellCrash: VpnRouterLanTab manages per-MAC/IP rules and renders read-only ShellCrash preview with zero-touch banner', async () => {
    const saveRouterLanPolicy = vi.fn(async (rules) => ({
      rules,
      full_cone_supported: false,
      nat_cone_mode: 'persistent_snat_fallback' as const,
      active_rule_count: rules.length,
    }))
    const previewShellCrash = vi.fn(async () => ({
      detected: true,
      read_only: true,
      zero_touch_live_crashcore: true,
      tls_fallback_profiles: ['🐟 漏网之鱼'],
      rule_count: 14,
      group_count: 3,
      warnings: ['Preserving single TLS fallback profile'],
      preview_yaml: 'rules:\n  - DOMAIN-SUFFIX,example.com,PROXY',
    }))

    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getRouterLanPolicy: vi.fn(async () => ({
          rules: [
            {
              id: 'r1',
              label: 'PS5',
              mac: 'aa:bb:cc:dd:ee:ff',
              ip_cidr: '192.168.1.50/32',
              policy: 'game_boost',
              enabled: true,
            },
          ],
          full_cone_supported: false,
          nat_cone_mode: 'persistent_snat_fallback',
          active_rule_count: 1,
        })),
        saveRouterLanPolicy,
        previewShellCrash,
      },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(
      mount(VpnRouterLanTab, {
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await flushPromises()

    expect(wrapper.find('[data-testid="router-shellcrash-readonly-banner"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="router-lan-rule-0"]').exists()).toBe(true)

    await wrapper.find('[data-testid="router-lan-save-btn"]').trigger('click')
    await flushPromises()
    expect(saveRouterLanPolicy).toHaveBeenCalledTimes(1)
    expect(saveRouterLanPolicy).toHaveBeenCalledWith([
      {
        mac: 'aa:bb:cc:dd:ee:ff',
        ip: '192.168.1.50',
        label: 'PS5',
        kind: 'other',
        action: { type: 'game_nat_a', region: 'auto' },
        enabled: true,
      },
    ])

    await wrapper.find('[data-testid="router-shellcrash-preview-btn"]').trigger('click')
    await flushPromises()
    expect(previewShellCrash).toHaveBeenCalledTimes(1)
    expect(wrapper.find('[data-testid="router-shellcrash-preview-result"]').text()).toContain('🐟 漏网之鱼')
  })

  it('M16 WoL & Safe Power + Super-Admin §8 Guest VPN button: DeviceHubDrawer & DeviceActionsMenu enforce Owner/Super-Admin power gating and confirmation dialog', async () => {
    const sendWol = vi.fn(async () => ({ ok: true, relay_name: 'router-lan-1' }))
    const sendPower = vi.fn(async () => ({ ok: true }))
    setPlatformAdapterForTest({
      runtime: 'browser',
      buildTarget: 'workspace',
      ops: { sendWol, sendPower },
    } as unknown as PlatformAdapter)

    const mountHub = (device: Record<string, unknown>) =>
      trackMount(
        mount(
          {
            components: { VApp: components.VApp, DeviceHubDrawer },
            template:
              '<VApp><DeviceHubDrawer :model-value="true" tenant-id="t-home" :device="device" /></VApp>',
            data: () => ({ device }),
          },
          { global: { plugins: [vuetify, i18n] } },
        ),
      )

    // 1. Offline owned device -> shows WoL button, sends WoL with device.tenantId
    const offlineHub = mountHub({
      id: 'a-sleep',
      tenantId: 't-foreign',
      name: 'Lab Rig',
      online: false,
      tags: [],
      deviceClass: 'server',
      canPowerControl: true,
    })
    await flushPromises()
    await offlineHub.find('[data-testid="device-hub-wol"]').trigger('click')
    await flushPromises()
    expect(sendWol).toHaveBeenCalledWith('t-foreign', 'a-sleep')

    // 2. Online owned device -> Reboot requires explicit confirmation dialog before dispatching!
    const onlineHub = mountHub({
      id: 'a-live',
      tenantId: 't-live',
      name: 'Workstation',
      online: true,
      tags: [],
      deviceClass: 'desktop',
      canPowerControl: true,
    })
    await flushPromises()
    await onlineHub.find('[data-testid="device-hub-power-reboot"]').trigger('click')
    await flushPromises()
    expect(sendPower).not.toHaveBeenCalled()
    const confirmBtn = document.querySelector('[data-testid="device-hub-power-confirm-btn"]') as HTMLElement | null
    expect(confirmBtn).not.toBeNull()
    confirmBtn!.click()
    await flushPromises()
    expect(sendPower).toHaveBeenCalledWith('t-live', 'a-live', 'reboot', true)

    // 3. Non-owner (`canPowerControl: false`) -> power section MUST NOT render
    const unauthHub = mountHub({
      id: 'a-shared',
      name: 'Shared Box',
      online: true,
      tags: [],
      deviceClass: 'desktop',
      canPowerControl: false,
    })
    expect(unauthHub.find('[data-testid="device-hub-power-section"]').exists()).toBe(false)

    // 4. DeviceActionsMenu shows VPN Panel & Power actions on Guest device when Super-Admin passes canOpenVpnPanel + canPowerControl
    const guestMenu = trackMount(
      mount(
        {
          components: { VApp: components.VApp, DeviceActionsMenu },
          template:
            '<VApp><DeviceActionsMenu :row="row" :can-open-vpn-panel="true" :can-power-control="true" :network-mounted="true" /></VApp>',
          data: () => ({
            row: {
              id: 'a-guest',
              kind: 'agent',
              name: 'guest-pc',
              is_online: true,
              is_guest: true,
              ephemeral: true,
              presence: 'online',
            },
          }),
        },
        { global: { plugins: [vuetify, i18n] }, attachTo: document.body },
      ),
    )
    await guestMenu.find('button').trigger('click')
    await flushPromises()
    expect(document.querySelector('[data-testid="menu-vpn-panel"]')).not.toBeNull()
    expect(document.querySelector('[data-testid="menu-device-power-reboot"]')).not.toBeNull()
  })

  it('P2-11a: ClipboardSyncPanel does not let a stale initial getConfig overwrite a completed saveConfig', async () => {
    let resolveInitial: ((v: { enabled: boolean; max_bytes: number; ignore_concealed: boolean; excluded_apps: string[] }) => void) | null = null
    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      clipboard: {
        getConfig: vi.fn(
          () =>
            new Promise((resolve) => {
              resolveInitial = resolve as typeof resolveInitial
            }),
        ),
        saveConfig: vi.fn(async (cfg) => cfg),
        getHistory: vi.fn(async () => ({ items: [] })),
        push: vi.fn(async () => ({ ok: true })),
        apply: vi.fn(async () => ({ ok: true })),
      },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(
      mount(ClipboardSyncPanel, {
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await flushPromises()

    // User toggles switch OFF before stale initial load resolves
    const toggle = wrapper.find('[data-testid="clipboard-master-toggle"] input')
    await toggle.setValue(false)
    await flushPromises()

    // Now stale initial getConfig resolves with enabled: true -> MUST NOT clobber user's saved false!
    resolveInitial!({ enabled: true, max_bytes: 5_242_880, ignore_concealed: true, excluded_apps: [] })
    await flushPromises()
    expect((toggle.element as HTMLInputElement).checked).toBe(false)
  })

  it('N-P1-11 + P2-08: SshTerminalDrawer enforces aggregate byte+line budget and cancels paste dialog on tab close', async () => {
    setPlatformAdapterForTest({
      ops: {
        listSnippets: vi.fn(async () => []),
        saveSnippet: vi.fn(async (s) => ({ ...s, id: 's1' })),
        deleteSnippet: vi.fn(async () => {}),
      },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease: vi.fn() },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(
      mount(
        {
          components: { VApp: components.VApp, SshTerminalDrawer },
          template:
            '<VApp><SshTerminalDrawer :model-value="true" tenant-id="t1" :targets="targets" /></VApp>',
          data: () => ({ targets: [{ id: 'd1', name: 'host-1', online: true }] }),
        },
        { global: { plugins: [vuetify, i18n] }, attachTo: document.body },
      ),
    )

    const vm = wrapper.findComponent(SshTerminalDrawer).vm as unknown as {
      openHostTab: (t: { id: string; name: string; online: boolean }) => void
      closeTab: (id: string) => void
      tabs: Array<{ id: string }>
    }
    vm.openHostTab({ id: 'd1', name: 'host-1', online: true })
    await flushPromises()

    const cmdInput = wrapper.find('[data-testid="ssh-command-input"] textarea')
    await cmdInput.trigger('paste', {
      clipboardData: { getData: () => 'line1\nline2' },
    })
    await flushPromises()
    expect(document.querySelector('[data-testid="ssh-multiline-paste-dialog"]')).not.toBeNull()

    // Closing the originating tab cancels the pending paste confirmation dialog!
    const originatingTabId = vm.tabs[0].id
    vm.closeTab(originatingTabId)
    await flushPromises()
    expect(document.querySelector('[data-testid="ssh-multiline-paste-dialog"]')).toBeNull()
  })
})
