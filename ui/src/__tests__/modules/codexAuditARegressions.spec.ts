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
import { createBrowserAdapter, StreamingSha256 } from '@/platform/browser'
import { createTauriAdapter } from '@/platform/tauri'
import {
  setPlatformAdapterForTest,
  type LocalVpnSnapshot,
  type PlatformAdapter,
} from '@/platform'
import { useAuthStore } from '@/stores/auth'
import { useCapabilitiesStore } from '@/stores/capabilities'
import { usePlatformStore } from '@/stores/platform'
import { useTenantStore } from '@/stores/tenant'
import { useAgentStore } from '@/stores/agents'
import { api, ApiError } from '@/api/client'
import { vpnApi } from '@/api/vpn'
import MetaCubeVpnWorkspace from '@/components/vpn/MetaCubeVpnWorkspace.vue'
import DeviceVpnPanelView from '@/views/vpn/DeviceVpnPanelView.vue'
import VpnDevicePanelsTab from '@/views/vpn/VpnDevicePanelsTab.vue'
import ProxyVirtualGrid from '@/components/vpn/ProxyVirtualGrid.vue'
import QuickDropDrawer from '@/components/quickdrop/QuickDropDrawer.vue'
import SshTerminalDrawer from '@/components/ssh/SshTerminalDrawer.vue'
import ClipboardSyncPanel from '@/components/quickdrop/ClipboardSyncPanel.vue'
import PlatformClipboardAdminPanel from '@/components/workspace/PlatformClipboardAdminPanel.vue'
import AlertsView from '@/views/monitoring/AlertsView.vue'
import SharingInvitationsView from '@/views/sharing/SharingInvitationsView.vue'
import TemporaryDevicesSection from '@/components/admin/TemporaryDevicesSection.vue'

const mockRoute = reactive<{ params: Record<string, string>; query: Record<string, string> }>({
  params: { tenantId: '111111111111111111111111', agentId: '222222222222222222222222' },
  query: {},
})

vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return {
    ...actual,
    useRoute: () => mockRoute,
    useRouter: () => ({
      back: vi.fn(),
      push: vi.fn(),
      replace: vi.fn(),
      resolve: vi.fn(() => ({ href: '/vpn' })),
    }),
  }
})

const mockPlatformClipboardApi = vi.hoisted(() => ({
  listHistory: vi.fn(async () => ({ items: [] as Array<Record<string, unknown>> })),
  push: vi.fn(async () => ({ ok: true, delivered_devices: 1 })),
  clearUserHistory: vi.fn(async () => ({ ok: true, cleared: 1 })),
}))

vi.mock('@/api/platformClipboard', () => ({
  platformClipboardApi: mockPlatformClipboardApi,
}))

vi.mock('@/api/platformAccounts', () => ({
  platformAccountsApi: {
    list: vi.fn(async () => ({
      items: [
        {
          user_id: 'u-alice',
          username: 'alice',
          email: 'alice@example.com',
          display_name: 'Alice',
        },
      ],
    })),
  },
}))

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
      { id: 'custom-1', name: 'Work Sub', enabled: true, is_official: false, node_count: 4 },
    ],
    active_subscription_id: 'auto',
    ...over,
  }
}

describe('Codex Audit A — P1 & P2 Regression Suite', () => {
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

  it('P1 #3 & P2 #12: tauri.ts derives 5 axes from live daemon telemetry (never conflating enrollment with direct mesh) and platform.ts consumes resync + reportReady cold-start route/actions', async () => {
    // 1. Enrolled + running daemon, but control server disconnected -> ControlPlane offline, HarborFabric inactive!
    ;(globalThis as Record<string, unknown>).__MH_MAIN_INSTANCE_ID__ = 7
    ;(globalThis as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: vi.fn(async (cmd: string) => {
          if (cmd === 'cmd_status') {
            return { service_running: true, enrolled: true, personal_enrolled: true, is_guest: false }
          }
          if (cmd === 'cmd_device_view') {
            return {
              available: true,
              status: { connected: false, overlay_ip: '100.64.0.10', direct_socks: [], warm_relay: null },
              peers: [],
            }
          }
          if (cmd === 'cmd_vpn_status') {
            return { running: true, gateway_mode: 'proxy', route_mode: 'rule' }
          }
          if (cmd === 'cmd_account_state') {
            return { mode: 'signedIn', email: 'alice@example.com', auth_epoch: 2 }
          }
          if (cmd === 'cmd_event_hub_subscribe') {
            return {
              generation: 12,
              connected: true,
              instance_id: 7,
              revisions: { status_rev: 3, vpn_rev: 5, sessions_rev: 1, config_rev: 2, update_rev: 0 },
              recent: [
                {
                  topic: 'meshharbor:clipboard-sync',
                  hub_gen: 12,
                  instance_id: 7,
                  timestamp_ms: 1735200000000,
                  payload: {
                    id: 'replayed-clip-1',
                    source_device_id: 'd1',
                    source_device_name: 'mac',
                    kind: 'text',
                    preview: 'replayed on boot',
                    size_bytes: 16,
                    sha256: 'abc',
                    created_at_ms: 1735200000000,
                  },
                },
                {
                  // Wrong instance_id must NOT be replayed
                  topic: 'meshharbor:clipboard-sync',
                  hub_gen: 12,
                  instance_id: 999,
                  timestamp_ms: 1735200000001,
                  payload: {
                    id: 'wrong-instance-clip',
                    source_device_id: 'd1',
                    source_device_name: 'mac',
                    kind: 'text',
                    preview: 'stale',
                    size_bytes: 5,
                    sha256: 'def',
                    created_at_ms: 1735200000001,
                  },
                },
              ],
            }
          }
          if (cmd === 'cmd_window_ready') {
            return {
              instance_id: 7,
              state_revision: 4,
              route: '/quickdrop',
              actions: [{ kind: 'open_manage_profiles' }],
            }
          }
          return {}
        }),
      },
      event: {
        listen: vi.fn(async () => () => {}),
      },
    }

    const adapter = createTauriAdapter()
    setPlatformAdapterForTest(adapter)

    const routerPush = vi.fn(async () => {})
    const receivedActions: Array<{ kind: string }> = []
    const store = usePlatformStore()
    await store.bootOfflineFirst({
      router: { push: routerPush, isReady: async () => {} },
      onAction: (action) => receivedActions.push(action),
    })

    // Authoritative 5-axis separation
    expect(store.axes.localDaemon).toBe('ready')
    expect(store.axes.vpnEngine).toBe('proxy')
    expect(store.axes.controlPlane).toBe('offline')
    expect(store.axes.harborFabric).toBe('inactive')
    expect(store.axes.cloudSession).toBe('offline_cached')

    // Consumed resync revisions & replayed applicable recent event (filtered wrong instance)
    expect(store.eventHubGeneration).toBe(12)
    expect(store.eventRevisions.vpn_rev).toBe(5)
    expect(store.clipboardHistory.map((i) => i.id)).toEqual(['replayed-clip-1'])

    // Dispatched cold-start route & tray action from reportReady()
    expect(routerPush).toHaveBeenCalledWith('/quickdrop')
    expect(store.lastAppliedRoute).toBe('/quickdrop')
    expect(receivedActions).toEqual([{ kind: 'open_manage_profiles' }])

    // 2. When connected with relay-only peer, HarborFabric is 'relay' (NOT 'direct')!
    const invokeMock = ((globalThis as Record<string, unknown>).__TAURI__ as { core: { invoke: ReturnType<typeof vi.fn> } }).core.invoke
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'cmd_status') return { service_running: true, enrolled: true }
      if (cmd === 'cmd_device_view') {
        return {
          available: true,
          status: { connected: true, overlay_ip: '100.64.0.10', direct_socks: [], warm_relay: { state: 'live' } },
          peers: [{ online: true, connection: 'relay', stalled: false }],
        }
      }
      return {}
    })
    const relayStatus = await adapter.localDaemon.getStatus()
    expect(relayStatus.control_plane_state).toBe('connected')
    expect(relayStatus.harbor_fabric_state).toBe('relay')
  })

  it('P1 #4 & P2 #6: MetaCubeVpnWorkspace isolates remote mode completely from localVpn methods, hides unsupported remote controls, and reconciles conflicts', async () => {
    const localSpies = {
      getSnapshot: vi.fn(),
      apply: vi.fn(),
      setMode: vi.fn(),
      selectMember: vi.fn(),
      probeGroup: vi.fn(),
      getConnections: vi.fn(),
      closeConnections: vi.fn(),
      getLogs: vi.fn(),
      clearLogs: vi.fn(),
      listSubscriptions: vi.fn(),
      syncSubscription: vi.fn(),
      selectSubscription: vi.fn(),
      upsertSubscription: vi.fn(),
      removeSubscription: vi.fn(),
      getProfileDoc: vi.fn(),
      saveProfileDoc: vi.fn(),
      maintenance: vi.fn(),
      getAppRules: vi.fn(),
      saveAppRules: vi.fn(),
      getGameBoost: vi.fn(),
      saveGameBoost: vi.fn(),
    }

    const getRemoteSnapshot = vi.fn(async () =>
      sampleVpnSnapshot({ revision: 7, device_vpn_revision: 7 }),
    )
    const sendRemoteCommand = vi.fn(async (_tid, _aid, env) => {
      if (env.operation === 'flush_fake_ip') {
        return {
          ok: false,
          conflict: true,
          revision: 9,
          revision_epoch: 1,
          error: 'Stale revision 7; current is 9',
          snapshot: { revision: 9, route_mode: 'global' },
        }
      }
      return { ok: true, conflict: false, revision: 8, revision_epoch: 1, snapshot: {} }
    })

    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        ...localSpies,
        getRemoteSnapshot,
        sendRemoteCommand,
      },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease: vi.fn() },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(
      mount(MetaCubeVpnWorkspace, {
        props: { mode: 'remote', tenantId: '111111111111111111111111', agentId: '222222222222222222222222' },
        global: { plugins: [vuetify, i18n] },
      }),
    )

    await flushPromises()
    expect(getRemoteSnapshot).toHaveBeenCalledWith('111111111111111111111111', '222222222222222222222222')

    // Unsupported remote tabs/subtabs are hidden cleanly
    expect(wrapper.find('[data-testid="mcw-tab-activity"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="mcw-subtab-profiles"]').exists()).toBe(false)

    // Switch to proxies -> probe button is hidden on remote mode
    await wrapper.find('[data-testid="mcw-tab-proxies"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="mcw-subtab-profiles"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="pvg-probe-Proxy"]').exists()).toBe(false)

    // Switch to settings (Troubleshooting & Repair) -> restart_core is hidden; flush_fake_ip uses sendRemoteCommand & handles conflict!
    await wrapper.find('[data-testid="mcw-tab-settings"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="mcw-maint-restart-core"]').exists()).toBe(false)
    await wrapper.find('[data-testid="mcw-maint-flush-fake-ip"]').trigger('click')
    await flushPromises()

    expect(sendRemoteCommand).toHaveBeenCalledWith(
      '111111111111111111111111',
      '222222222222222222222222',
      expect.objectContaining({ operation: 'flush_fake_ip', expected_revision: 7 }),
    )
    // Conflict message surfaced & authoritative snapshot refreshed
    expect(wrapper.text()).toContain('Stale revision 7; current is 9')
    expect(getRemoteSnapshot).toHaveBeenCalledTimes(2)

    // Switch to Routing (App Routing) and save -> uses sendRemoteCommand('set_app_rules'), NEVER localVpn.getAppRules/saveAppRules
    await wrapper.find('[data-testid="mcw-tab-routing"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="app-rules-save-btn"]').trigger('click')
    await flushPromises()
    expect(sendRemoteCommand).toHaveBeenCalledWith(
      '111111111111111111111111',
      '222222222222222222222222',
      expect.objectContaining({ operation: 'set_app_rules' }),
    )

    // ZERO local VPN methods were ever called!
    for (const [name, spy] of Object.entries(localSpies)) {
      expect(spy, `localVpn.${name} must never be called in remote mode`).not.toHaveBeenCalled()
    }
  })

  it('P1 #5 & P2 #5: MetaCubeVpnWorkspace loads YAML by profileId, guards dirty drafts on profile switch, and auto-fetches Connections/Logs on tab open', async () => {
    const getProfileDoc = vi.fn(async (id: string) => ({
      raw_yaml: '',
      override_yaml: `# doc for ${id}`,
    }))
    const saveProfileDoc = vi.fn(async () => {})
    const selectSubscription = vi.fn(async (_id: string) => {})
    const getConnections = vi.fn(async () => [
      { id: 'c1', host: 'example.com', network: 'tcp', rule: 'MATCH', chains: ['Proxy'], upload: 10, download: 20 },
    ])
    const getLogs = vi.fn(async () => [{ id: 1, ts_ms: 1735200000000, level: 'info', message: 'booted' }])

    let currentProfile = 'auto'
    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getSnapshot: vi.fn(async () => sampleVpnSnapshot({ active_subscription_id: currentProfile })),
        getProfileDoc,
        saveProfileDoc,
        selectSubscription: vi.fn(async (id: string) => {
          currentProfile = id
          await selectSubscription(id)
        }),
        getConnections,
        getLogs,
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

    // Opening Activity (Connections & Logs) auto-fetches their datasets
    await wrapper.find('[data-testid="mcw-tab-activity"]').trigger('click')
    await flushPromises()
    expect(getConnections).toHaveBeenCalledTimes(1)

    await wrapper.find('[data-testid="mcw-subtab-logs"]').trigger('click')
    await flushPromises()
    expect(getLogs).toHaveBeenCalledTimes(1)

    // Opening Proxies -> Subscriptions & Profiles loads existing YAML for 'auto'
    await wrapper.find('[data-testid="mcw-tab-proxies"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="mcw-subtab-profiles"]').trigger('click')
    await flushPromises()
    expect(getProfileDoc).toHaveBeenCalledWith('auto')
    const editor = wrapper.find('[data-testid="mcw-yaml-editor"] textarea')
    expect((editor.element as HTMLTextAreaElement).value).toBe('# doc for auto')

    // Make draft dirty and try switching to 'custom-1' -> MUST prompt before switching!
    await editor.setValue('# edited auto yaml')
    await flushPromises()
    await wrapper.find('[data-testid="mcw-profile-chip-custom-1"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="mcw-yaml-dirty-prompt"]').exists()).toBe(true)
    expect(selectSubscription).not.toHaveBeenCalled()

    // Choose Save & Switch -> saves strictly to 'auto', then switches & loads 'custom-1'
    await wrapper.find('[data-testid="mcw-yaml-save-and-switch"]').trigger('click')
    await flushPromises()
    expect(saveProfileDoc).toHaveBeenCalledWith('auto', '# edited auto yaml')
    expect(selectSubscription).toHaveBeenCalledWith('custom-1')
    expect(getProfileDoc).toHaveBeenCalledWith('custom-1')
    expect((editor.element as HTMLTextAreaElement).value).toBe('# doc for custom-1')
  })

  it('P2 #7: DeviceVpnPanelView reloads on (tenantId, agentId) param change and discards stale out-of-order responses', async () => {
    let resolveFirst!: (v: unknown) => void
    let resolveSecond!: (v: unknown) => void
    let callIdx = 0

    vi.spyOn(vpnApi, 'getDevicePanelMeta').mockImplementation(() => {
      callIdx += 1
      return new Promise<unknown>((resolve) => {
        if (callIdx === 1) resolveFirst = resolve
        else resolveSecond = resolve
      }) as ReturnType<typeof vpnApi.getDevicePanelMeta>
    })

    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getRemoteSnapshot: vi.fn(async () => sampleVpnSnapshot()),
        sendRemoteCommand: vi.fn(async () => ({ ok: true, conflict: false, revision: 1, revision_epoch: 1, snapshot: {} })),
      },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease: vi.fn() },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(
      mount(DeviceVpnPanelView, {
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await flushPromises()
    expect(vpnApi.getDevicePanelMeta).toHaveBeenCalledWith(
      '111111111111111111111111',
      '222222222222222222222222',
    )

    // Navigate to a second device BEFORE the first request resolves!
    mockRoute.params.agentId = '333333333333333333333333'
    await flushPromises()
    expect(vpnApi.getDevicePanelMeta).toHaveBeenCalledWith(
      '111111111111111111111111',
      '333333333333333333333333',
    )

    // Second request resolves first -> UI displays Device B
    resolveSecond({
      tenant_id: '111111111111111111111111',
      agent_id: '333333333333333333333333',
      agent_name: 'Device-B',
      online: true,
      os: 'linux',
      version: '8.0.0',
      supports_local_panel: true,
      can_update: false,
      allowed_exit_node_ids: [],
      grant_exit_node_ids: [],
    })
    await flushPromises()
    expect(wrapper.find('[data-testid="device-vpn-name"]').text()).toBe('Device-B')

    // Late out-of-order response for Device A resolves -> MUST be discarded!
    resolveFirst({
      tenant_id: '111111111111111111111111',
      agent_id: '222222222222222222222222',
      agent_name: 'Device-A-Stale',
      online: true,
      os: 'macos',
      version: '8.0.0',
      supports_local_panel: true,
      can_update: false,
      allowed_exit_node_ids: [],
      grant_exit_node_ids: [],
    })
    await flushPromises()
    expect(wrapper.find('[data-testid="device-vpn-name"]').text()).toBe('Device-B')
  })

  it('P1 #6, #8 & P2 #10: QuickDrop uploads real File bytes in browser, retains lease until terminal state, and keeps entries when ok=false', async () => {
    const postSpy = vi.spyOn(api, 'post').mockResolvedValue({
      transfer_id: 'tr-real-1',
      authorized: true,
      requires_receiver_consent: true,
      target_online: true,
    })

    const browserAdapter = createBrowserAdapter('personal-web')
    const realFile = new File(['hello real bytes!'], 'notes.txt', { type: 'text/plain' })
    const res = await browserAdapter.transfers.sendQuickDrop({
      target_device_id: '222222222222222222222222',
      kind: 'file',
      file: realFile,
      file_name: realFile.name,
      bytes_total: realFile.size,
    })
    expect(res.transfer_id).toBe('tr-real-1')
    expect(res.status).toBe('awaiting_accept')
    expect(postSpy).toHaveBeenCalledWith(
      '/account/quick-drop/relay',
      expect.objectContaining({
        kind: 'file',
        file_name: 'notes.txt',
        bytes_total: 17,
        inline_content_b64: btoa('hello real bytes!'),
      }),
    )

    // Filename-only without real File object must fail closed!
    await expect(
      browserAdapter.transfers.sendQuickDrop({
        target_device_id: '222222222222222222222222',
        kind: 'file',
        file_name: 'ghost.txt',
        bytes_total: 10,
      }),
    ).rejects.toThrow()

    // QuickDropDrawer per-transfer eviction lease + ok=false check
    let progressCb: ((ev: { transfer_id: string; status: string }) => void) | null = null
    const setLease = vi.fn()
    setPlatformAdapterForTest({
      runtime: 'browser',
      buildTarget: 'personal-web',
      transfers: {
        getQuickDropConfig: vi.fn(async () => ({
          download_dir: '~/Downloads/MeshHarbor-Drops/',
          auto_accept_own_devices: true,
          max_file_bytes: 512 * 1024 * 1024,
          pending_requests: [
            {
              transfer_id: 'pend-1',
              sender_device_id: 'd-other',
              sender_device_name: 'Bob',
              is_shared_device: true,
              kind: 'file',
              file_name: 'a.bin',
              bytes_total: 128,
              created_at_ms: 1735200000000,
            },
          ],
        })),
        saveQuickDropConfig: vi.fn(async (p) => ({
          download_dir: p.download_dir ?? '',
          auto_accept_own_devices: Boolean(p.auto_accept_own_devices),
          max_file_bytes: 512 * 1024 * 1024,
          pending_requests: [],
        })),
        sendQuickDrop: vi.fn(async (req) => {
          expect(req.file).toBeInstanceOf(File)
          return { transfer_id: 'tr-async-9', status: 'awaiting_accept', bytes_total: 17 }
        }),
        respondQuickDrop: vi.fn(async () => ({ ok: false, error: 'daemon offline' })),
        cancelQuickDrop: vi.fn(async () => ({ ok: false, error: 'cannot cancel' })),
        pickLocalFile: vi.fn(async () => null),
        pickDownloadDir: vi.fn(async () => null),
      },
      events: {
        subscribe: vi.fn(async (topic: string, cb: (ev: { transfer_id: string; status: string }) => void) => {
          if (topic === 'quickdrop-progress') progressCb = cb
          return () => {}
        }),
        resyncSnapshot: vi.fn(async () => ({ generation: 1, connected: true })),
      },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(
      mount(QuickDropDrawer, {
        props: { targets: [{ id: '222222222222222222222222', name: 'Mac', online: true }] },
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await flushPromises()

    // Rejected respondQuickDrop must retain pending request and display error
    await wrapper.find('[data-testid="quickdrop-accept-pend-1"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="quickdrop-pending-pend-1"]').exists()).toBe(true)
    expect(wrapper.text()).toContain('daemon offline')

    // Drop real file, pick target, send -> lease MUST stay held while awaiting_accept!
    const select = wrapper.findComponent(components.VSelect)
    select.vm.$emit('update:modelValue', '222222222222222222222222')
    await wrapper.find('[data-testid="quickdrop-dropzone"]').trigger('drop', {
      dataTransfer: { files: [realFile] },
    })
    await flushPromises()
    await wrapper.find('[data-testid="quickdrop-send-btn"]').trigger('click')
    await flushPromises()

    const platformStore = usePlatformStore()
    expect(platformStore.activeLeaseCounts.quick_drop_active).toBe(1)
    expect(setLease).toHaveBeenCalledWith('quick_drop_active', true, expect.any(Number))
    expect(setLease).not.toHaveBeenCalledWith('quick_drop_active', false, expect.any(Number))

    // Terminal progress event releases the per-transfer lease!
    progressCb!({ transfer_id: 'tr-async-9', status: 'completed' })
    await flushPromises()
    expect(platformStore.activeLeaseCounts.quick_drop_active).toBe(0)
    expect(setLease).toHaveBeenCalledWith('quick_drop_active', false, expect.any(Number))
  })

  it('P1 #7, #9 & P2 #8, #9: SshTerminalDrawer retains lease when drawer hides, awaits terminal file upload, bounds/virtualizes output, isolates per-tab drafts, and preserves paste selection range', async () => {
    let progressCb: ((ev: { transfer_id: string; status: string }) => void) | null = null
    const setLease = vi.fn()
    const sendQuickDrop = vi.fn(async (req) => {
      expect(req.file).toBeInstanceOf(File)
      return { transfer_id: 'ssh-up-1', status: 'sending', bytes_total: req.file.size }
    })

    setPlatformAdapterForTest({
      runtime: 'browser',
      buildTarget: 'personal-web',
      ops: {
        listSnippets: vi.fn(async () => []),
        saveSnippet: vi.fn(),
        deleteSnippet: vi.fn(),
      },
      transfers: { sendQuickDrop },
      events: {
        subscribe: vi.fn(async (topic: string, cb: (ev: { transfer_id: string; status: string }) => void) => {
          if (topic === 'quickdrop-progress') progressCb = cb
          return () => {}
        }),
        resyncSnapshot: vi.fn(async () => ({ generation: 1, connected: true })),
      },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease },
    } as unknown as PlatformAdapter)

    const Host = {
      components: { VApp: components.VApp, SshTerminalDrawer },
      template:
        '<VApp><SshTerminalDrawer ref="drawer" :model-value="open" tenant-id="t1" :targets="targets" /></VApp>',
      data() {
        return {
          open: true,
          targets: [
            { id: 'd1', name: 'gpu-01', online: true },
            { id: 'd2', name: 'gpu-02', online: true },
          ],
        }
      },
    }
    const wrapper = trackMount(
      mount(Host, {
        global: { plugins: [vuetify, i18n] },
        attachTo: document.body,
      }),
    )
    const drawer = wrapper.findComponent(SshTerminalDrawer)
    const vm = drawer.vm as unknown as {
      openHostTab: (target: { id: string; name: string; online: boolean }) => void
      closeTab: (id: string) => void
      tabs: Array<{ id: string; draft: string; history: Array<Record<string, unknown>> }>
      flattenedOutputLines: Array<unknown>
      visibleOutputRows: Array<unknown>
      appendBoundedHistory: (tab: unknown, entry: { command: string; stdout?: string }) => void
      onDropFiles: (ev: DragEvent) => Promise<void>
    }

    vm.openHostTab({ id: 'd1', name: 'gpu-01', online: true })
    vm.openHostTab({ id: 'd2', name: 'gpu-02', online: true })
    await flushPromises()

    // 1. Per-tab command drafts stay isolated across tab switches
    const textarea = drawer.find('[data-testid="ssh-command-input"] textarea')
    await textarea.setValue('draft-for-gpu-02')
    await drawer.find('[data-testid="ssh-tab-d1"]').trigger('click')
    await flushPromises()
    expect((textarea.element as HTMLTextAreaElement).value).toBe('')
    await textarea.setValue('echo start end')
    await drawer.find('[data-testid="ssh-tab-d2"]').trigger('click')
    await flushPromises()
    expect((textarea.element as HTMLTextAreaElement).value).toBe('draft-for-gpu-02')
    await drawer.find('[data-testid="ssh-tab-d1"]').trigger('click')
    await flushPromises()
    expect((textarea.element as HTMLTextAreaElement).value).toBe('echo start end')

    // 2. Multiline paste confirmation replaces exact [selectionStart, selectionEnd] range
    const el = textarea.element as HTMLTextAreaElement
    el.setSelectionRange(5, 10) // selects "start"
    await textarea.trigger('paste', {
      clipboardData: { getData: () => 'lineA\nlineB' },
    })
    await flushPromises()
    const confirmBtn = document.body.querySelector<HTMLButtonElement>(
      '[data-testid="ssh-paste-confirm-btn"]',
    )
    expect(confirmBtn).not.toBeNull()
    confirmBtn!.click()
    await flushPromises()
    expect(vm.tabs[0].draft).toBe('echo lineA\nlineB end')

    // 3. History bounding (<= 2,000 lines) + virtualized rendering (<< 2,000 DOM rows)
    const bigStdout = Array.from({ length: 2600 }, (_, i) => `line-${i}`).join('\n')
    vm.appendBoundedHistory(vm.tabs[0], { command: 'cat huge.log', stdout: bigStdout })
    await flushPromises()
    expect(vm.flattenedOutputLines.length).toBeLessThanOrEqual(2000)
    expect(drawer.findAll('[data-testid="ssh-output-line"]').length).toBeLessThan(80)

    // 4. Drag-drop file upload awaits terminal status before reporting delivered
    const uploadPromise = vm.onDropFiles({
      dataTransfer: { files: [new File(['payload'], 'train.py')] },
    } as unknown as DragEvent)
    await flushPromises()
    expect(sendQuickDrop).toHaveBeenCalledTimes(1)
    expect(drawer.find('[data-testid="ssh-sftp-status"]').text()).toContain('sending')
    expect(drawer.find('[data-testid="ssh-sftp-status"]').text()).not.toContain('Delivered')

    progressCb!({ transfer_id: 'ssh-up-1', status: 'completed' })
    await uploadPromise
    await flushPromises()
    expect(drawer.find('[data-testid="ssh-sftp-status"]').text()).toContain('Delivered 1 file(s)')

    // 5. Closing drawer (modelValue = false) MUST keep ssh_session_active lease alive while tabs exist!
    const platformStore = usePlatformStore()
    expect(platformStore.activeLeaseCounts.ssh_session_active).toBe(1)
    wrapper.setData({ open: false })
    await flushPromises()
    expect(platformStore.activeLeaseCounts.ssh_session_active).toBe(1)

    // Closing all tabs releases the lease!
    vm.closeTab('ssh-d1')
    vm.closeTab('ssh-d2')
    await flushPromises()
    expect(platformStore.activeLeaseCounts.ssh_session_active).toBe(0)
  })

  it('P1 #11 & P2 #11: browser.ts copies full content_b64 (never preview) & rejects unsupported image writes; ClipboardSyncPanel serializes saves, rolls back on failure, and validates push ok', async () => {
    const writeText = vi.fn(async () => {})
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    })

    const longContent = 'FULL_PAYLOAD_LINE_1\nFULL_PAYLOAD_LINE_2_' + 'X'.repeat(240)
    vi.spyOn(api, 'get').mockResolvedValue({
      items: [
        {
          id: 'txt-1',
          source_device_id: 'd1',
          source_device_name: 'mac',
          kind: 'text',
          preview: 'FULL_PAYLOAD_LINE_1…',
          content_b64: btoa(longContent),
          size_bytes: longContent.length,
          sha256: 'sha-txt',
          created_at_ms: 1,
        },
        {
          id: 'img-1',
          source_device_id: 'd1',
          source_device_name: 'mac',
          kind: 'image_png',
          preview: 'PNG image (1.0 KiB)',
          content_b64: btoa('pngdata'),
          size_bytes: 7,
          sha256: 'sha-img',
          created_at_ms: 2,
        },
      ],
    })

    const browser = createBrowserAdapter('personal-web')
    const okTxt = await browser.clipboard.apply('txt-1')
    expect(okTxt.ok).toBe(true)
    expect(writeText).toHaveBeenCalledWith(longContent)
    expect(writeText).not.toHaveBeenCalledWith('FULL_PAYLOAD_LINE_1…')

    // Unsupported image write in jsdom (no navigator.clipboard.write / ClipboardItem) returns explicit ok: false!
    const badImg = await browser.clipboard.apply('img-1')
    expect(badImg.ok).toBe(false)
    expect(badImg.error?.toLowerCase()).toContain('unsupported')

    // ClipboardSyncPanel rollback on save failure & ok=false push rejection
    const saveConfig = vi.fn().mockRejectedValueOnce(new Error('disk readonly'))
    const push = vi.fn(async () => ({ ok: false, error: 'rate limited' }))
    setPlatformAdapterForTest({
      clipboard: {
        getConfig: vi.fn(async () => ({
          enabled: true,
          max_bytes: 5 * 1024 * 1024,
          ignore_concealed: true,
          excluded_apps: ['1Password'],
        })),
        saveConfig,
        getHistory: vi.fn(async () => ({ items: [] })),
        push,
        apply: vi.fn(async () => ({ ok: false, error: 'unsupported' })),
      },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(mount(ClipboardSyncPanel, { global: { plugins: [vuetify, i18n] } }))
    await flushPromises()
    const vm = wrapper.vm as unknown as { config: { enabled: boolean } }
    expect(vm.config.enabled).toBe(true)

    // Toggle off -> saveConfig fails -> switch restores confirmed `true`!
    const sw = wrapper.findComponent(components.VSwitch)
    sw.vm.$emit('update:modelValue', false)
    await flushPromises()
    expect(saveConfig).toHaveBeenCalledTimes(1)
    expect(vm.config.enabled).toBe(true)
    expect(wrapper.text()).toContain('disk readonly')

    // Push returns ok: false -> input is NOT cleared and error is displayed!
    const ta = wrapper.find('[data-testid="clipboard-push-input"] textarea')
    await ta.setValue('keep me on failure')
    await wrapper.find('[data-testid="clipboard-push-btn"]').trigger('click')
    await flushPromises()
    expect((ta.element as HTMLTextAreaElement).value).toBe('keep me on failure')
    expect(wrapper.text()).toContain('rate limited')
  })

  it('P1 #12: PlatformClipboardAdminPanel models AccountScope as discriminated union so guest_only NEVER sends literal __guest__ as user_id', async () => {
    const agentStore = useAgentStore()
    agentStore.agents = [
      { id: 'dev-guest', name: 'kiosk-1', is_guest: true } as never,
      { id: 'dev-bob', name: 'bob-mbp', owner_user_id: 'u-bob', is_guest: false } as never,
    ]
    mockPlatformClipboardApi.listHistory.mockResolvedValue({
      items: [
        {
          id: 'c-bob',
          user_id: 'u-bob',
          owner_email: 'bob@example.com',
          source_device_id: 'dev-bob',
          source_device_name: 'bob-mbp',
          kind: 'text',
          preview: 'bob clip',
          size_bytes: 8,
          sha256: 's1',
          created_at_ms: 1,
        },
        {
          id: 'c-guest',
          user_id: '',
          source_device_id: 'dev-guest',
          source_device_name: 'kiosk-1',
          kind: 'text',
          preview: 'guest clip',
          size_bytes: 10,
          sha256: 's2',
          created_at_ms: 2,
        },
      ],
    })

    const wrapper = trackMount(
      mount(PlatformClipboardAdminPanel, { global: { plugins: [vuetify, i18n] } }),
    )
    await flushPromises()
    expect(mockPlatformClipboardApi.listHistory).toHaveBeenCalledWith(null)

    const vm = wrapper.vm as unknown as {
      onScopeChanged: (scope: { kind: 'all' } | { kind: 'guest_only' } | { kind: 'account'; userId: string }) => void
    }
    mockPlatformClipboardApi.listHistory.mockClear()
    vm.onScopeChanged({ kind: 'guest_only' })
    await flushPromises()

    // NEVER passes '__guest__' as user_id to listHistory!
    expect(mockPlatformClipboardApi.listHistory).toHaveBeenCalledWith(null)
    // Only guest clipboard row is visible; Clear Account Buffer button is hidden
    expect(wrapper.find('[data-testid="platform-clip-row-c-guest"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="platform-clip-row-c-bob"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="platform-clipboard-clear-user-btn"]').exists()).toBe(false)

    // Pushing in guest_only without a specific device refuses instead of sending target_user_id: '__guest__'
    await wrapper.find('[data-testid="platform-clipboard-push-input"] textarea').setValue('hi guest')
    await wrapper.find('[data-testid="platform-clipboard-push-btn"]').trigger('click')
    await flushPromises()
    expect(mockPlatformClipboardApi.push).not.toHaveBeenCalled()
  })

  it('P2 #1, #2, #3: ProxyVirtualGrid reconciles async/removed groups, computes allExpanded via every(), and clamps scrollTop after collapse', async () => {
    const wrapper = trackMount(
      mount(ProxyVirtualGrid, {
        props: { groups: [], nodes: {}, viewportHeight: 200 },
        global: { plugins: [vuetify, i18n] },
      }),
    )
    const vm = wrapper.vm as unknown as {
      allExpanded: boolean
      scrollTop: number
      toggleExpandAll: () => void
    }
    expect(vm.allExpanded).toBe(false)

    // Groups arrive asynchronously -> first group auto-expands cleanly!
    const g1 = { name: 'G1', type: 'Selector', now: 'N1', all: Array.from({ length: 30 }, (_, i) => `N${i}`), editable: true }
    const g2 = { name: 'G2', type: 'Selector', now: 'M1', all: ['M1', 'M2'], editable: true }
    await wrapper.setProps({ groups: [g1, g2] })
    await flushPromises()
    expect(wrapper.find('[data-testid="pvg-group-header-G1"] .pvg-group-toggle').attributes('aria-expanded')).toBe('true')
    expect(vm.allExpanded).toBe(false)

    // Expand all, scroll deeply, then collapse all -> scrollTop clamps to 0!
    vm.toggleExpandAll()
    await flushPromises()
    expect(vm.allExpanded).toBe(true)

    const viewport = wrapper.find('[data-testid="pvg-viewport"]').element as HTMLElement
    viewport.scrollTop = 600
    await wrapper.find('[data-testid="pvg-viewport"]').trigger('scroll')
    expect(vm.scrollTop).toBeGreaterThan(0)

    vm.toggleExpandAll()
    await flushPromises()
    expect(vm.allExpanded).toBe(false)
    expect(vm.scrollTop).toBe(0)
    expect(viewport.scrollTop).toBe(0)

    // Removing G1 and adding G3 must NOT fool allExpanded via set.size!
    await wrapper.setProps({ groups: [g1, g2] })
    vm.toggleExpandAll() // expanded = {G1, G2}
    await wrapper.setProps({ groups: [g2, { name: 'G3', type: 'Selector', now: 'K1', all: ['K1'], editable: true }] })
    await flushPromises()
    // Was allExpanded -> newly arrived G3 auto-expands and stale G1 is pruned!
    expect(vm.allExpanded).toBe(true)
  })
})

describe('Codex Audit A R4 — Full Closure of R3-P1-01..R3-P1-11', () => {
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
    vi.useRealTimers()
    setPlatformAdapterForTest(null)
    delete (globalThis as Record<string, unknown>).__TAURI__
    delete (globalThis as Record<string, unknown>).__MH_MAIN_INSTANCE_ID__
    vi.restoreAllMocks()
  })

  it('R3-P1-01: StreamingSha256 matches WebCrypto and browser >4 MiB Quick Drop streams bounded 2 MiB JSON chunks without full arrayBuffer()', async () => {
    // Verify StreamingSha256 against WebCrypto across block boundaries (0, 1, 55, 56, 64, 130 bytes)
    for (const len of [0, 1, 55, 56, 64, 130]) {
      const data = new Uint8Array(len)
      for (let i = 0; i < len; i++) data[i] = (i * 31 + 7) & 0xff
      const hasher = new StreamingSha256()
      hasher.update(data.subarray(0, Math.floor(len / 2)))
      hasher.update(data.subarray(Math.floor(len / 2)))
      const streamingHex = hasher.digestHex()
      const webBuf = await crypto.subtle.digest('SHA-256', data.buffer)
      const webHex = Array.from(new Uint8Array(webBuf))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('')
      expect(streamingHex).toBe(webHex)
    }

    const totalSize = 4 * 1024 * 1024 + 512 * 1024 // 4.5 MiB -> 3 chunks (2 + 2 + 0.5 MiB)
    const rawBytes = new Uint8Array(totalSize)
    rawBytes.fill(0x41)
    const largeFile = new File([rawBytes], 'model.safetensors', { type: 'application/octet-stream' })
    const fullArrayBufferSpy = vi
      .spyOn(largeFile, 'arrayBuffer')
      .mockRejectedValue(new Error('must NEVER call full file.arrayBuffer()'))
    const uploadSpy = vi.spyOn(api, 'upload')

    const calls: Array<Record<string, unknown>> = []
    vi.spyOn(api, 'post').mockImplementation(async (_path, body) => {
      const b = body as Record<string, unknown>
      calls.push(b)
      if (b.action === 'offer') {
        return { ok: true, transfer_id: 'tr-stream-1', status: 'sending', bytes_total: totalSize }
      }
      const idx = Number(b.chunk_index)
      const tot = Number(b.total_chunks)
      return {
        ok: true,
        transfer_id: 'tr-stream-1',
        status: idx + 1 >= tot ? 'completed' : 'sending',
        bytes_sent: Number(b.offset) + Number(b.chunk_bytes),
        bytes_total: totalSize,
      }
    })

    const adapter = createBrowserAdapter('personal-web')
    const res = await adapter.transfers.sendQuickDrop({
      target_device_id: '222222222222222222222222',
      kind: 'file',
      file: largeFile,
    })

    expect(fullArrayBufferSpy).not.toHaveBeenCalled()
    expect(uploadSpy).not.toHaveBeenCalled()
    expect(res.status).toBe('completed')
    expect(calls.length).toBe(4)
    expect(calls[0]).toMatchObject({
      action: 'offer',
      target_device_id: '222222222222222222222222',
      kind: 'file',
      file_name: 'model.safetensors',
      bytes_total: totalSize,
      chunked: true,
      total_chunks: 3,
    })
    expect(String(calls[0].sha256)).toMatch(/^[0-9a-f]{64}$/)
    for (let i = 0; i < 3; i++) {
      expect(calls[i + 1]).toMatchObject({
        action: 'chunk',
        transfer_id: 'tr-stream-1',
        target_device_id: '222222222222222222222222',
        kind: 'file',
        chunk_index: i,
        total_chunks: 3,
      })
      expect(String(calls[i + 1].chunk_sha256)).toMatch(/^[0-9a-f]{64}$/)
      expect(String(calls[i + 1].chunk_b64).length).toBeLessThan(3 * 1024 * 1024)
    }
  })

  it('R3-P1-02: browser Quick Drop polls GET /account/quick-drop/relay/{id} until terminal and emits terminal failed + releases lease on HTTP 404/405', async () => {
    vi.useFakeTimers()
    const adapter = createBrowserAdapter('personal-web')
    setPlatformAdapterForTest(adapter)
    const store = usePlatformStore()

    // Case A: HTTP 404 during polling publishes terminal `failed` AND releases eviction lease!
    vi.spyOn(api, 'post').mockResolvedValueOnce({
      ok: true,
      transfer_id: 'tr-404',
      status: 'sending',
      bytes_total: 5,
    })
    vi.spyOn(api, 'get').mockRejectedValueOnce(new ApiError(404, { message: 'Transfer expired' }))

    const lease = store.beginQuickDropSubmission()
    const sendRes = await adapter.transfers.sendQuickDrop({
      target_device_id: '222222222222222222222222',
      kind: 'text',
      text: 'hello',
    })
    expect(sendRes.status).toBe('sending')
    store.registerQuickDropTransfer(sendRes.transfer_id, sendRes.status, sendRes.error, lease)
    expect(store.activeLeaseCounts.quick_drop_active).toBe(1)

    const waitP = store.waitForQuickDropTerminal('tr-404', 30_000)
    await vi.advanceTimersByTimeAsync(1100)
    const terminal = await waitP
    expect(terminal.status).toBe('failed')
    expect(terminal.error).toContain('Transfer expired')
    expect(store.activeLeaseCounts.quick_drop_active).toBe(0)

    // Case B: Poll observes authoritative `rejected` terminal status cleanly
    vi.spyOn(api, 'post').mockResolvedValueOnce({
      ok: true,
      transfer_id: 'tr-rej',
      status: 'awaiting_accept',
      bytes_total: 5,
    })
    vi.spyOn(api, 'get').mockResolvedValueOnce({
      ok: true,
      transfer_id: 'tr-rej',
      status: 'rejected',
      error: 'Declined by receiver',
    })
    const lease2 = store.beginQuickDropSubmission()
    const send2 = await adapter.transfers.sendQuickDrop({
      target_device_id: '222222222222222222222222',
      kind: 'text',
      text: 'hello',
    })
    store.registerQuickDropTransfer(send2.transfer_id, send2.status, send2.error, lease2)
    const wait2 = store.waitForQuickDropTerminal('tr-rej', 30_000)
    await vi.advanceTimersByTimeAsync(1100)
    const term2 = await wait2
    expect(term2.status).toBe('rejected')
    expect(store.activeLeaseCounts.quick_drop_active).toBe(0)
  })

  it('R3-P1-03: tauri.ts exposes getQuickDropStatus backed by cmd_quick_drop_status and platformStore releases eviction lease on waiter timeout', async () => {
    vi.useFakeTimers()
    const invokeMock = vi.fn(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === 'cmd_quick_drop_status') {
        return { transfer_id: args?.transferId, status: 'sending', bytes_sent: 10, bytes_total: 100 }
      }
      return {}
    })
    ;(globalThis as Record<string, unknown>).__TAURI__ = {
      core: { invoke: invokeMock },
      event: { listen: vi.fn(async () => () => {}) },
    }
    const adapter = createTauriAdapter()
    setPlatformAdapterForTest(adapter)
    const store = usePlatformStore()

    const status = await adapter.transfers.getQuickDropStatus?.('tr-desk-1')
    expect(invokeMock).toHaveBeenCalledWith('cmd_quick_drop_status', { transferId: 'tr-desk-1' })
    expect(status?.status).toBe('sending')

    const lease = store.beginQuickDropSubmission()
    store.registerQuickDropTransfer('tr-timeout-1', 'sending', null, lease)
    expect(store.activeLeaseCounts.quick_drop_active).toBe(1)

    const waitP = store.waitForQuickDropTerminal('tr-timeout-1', 2000)
    await vi.advanceTimersByTimeAsync(2500)
    const outcome = await waitP
    expect(outcome.status).toBe('failed')
    expect(outcome.error).toMatch(/timed out/i)
    // Lease MUST be released on timeout (never wedged!)
    expect(store.activeLeaseCounts.quick_drop_active).toBe(0)
    expect(store.getQuickDropTerminalState('tr-timeout-1')?.status).toBe('failed')
  })

  it('R3-P1-04: QuickDropDrawer accepts daemon PendingDropRequest (no ok field) and browser respond/cancel include target_device_id + kind + action', async () => {
    const postSpy = vi.spyOn(api, 'post').mockResolvedValue({
      ok: true,
      transfer_id: 'pend-9',
      status: 'sending',
    })
    const browserAdapter = createBrowserAdapter('personal-web')
    const rResp = await browserAdapter.transfers.respondQuickDrop(
      'pend-9',
      true,
      '222222222222222222222222',
      'file',
    )
    expect(rResp.ok).toBe(true)
    expect(postSpy).toHaveBeenCalledWith(
      '/account/quick-drop/relay',
      expect.objectContaining({
        action: 'accept',
        transfer_id: 'pend-9',
        target_device_id: '222222222222222222222222',
        kind: 'file',
      }),
    )

    await browserAdapter.transfers.cancelQuickDrop('pend-9', '222222222222222222222222', 'text')
    expect(postSpy).toHaveBeenLastCalledWith(
      '/account/quick-drop/relay',
      expect.objectContaining({
        action: 'cancel',
        transfer_id: 'pend-9',
        target_device_id: '222222222222222222222222',
        kind: 'text',
      }),
    )

    // QuickDropDrawer accepts a serialized local daemon PendingDropRequest (no `ok` boolean!)
    const respondMock = vi.fn(async () => ({
      transfer_id: 'pend-local-1',
      status: 'completed',
    }))
    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      transfers: {
        getQuickDropConfig: vi.fn(async () => ({
          download_dir: '~/Downloads',
          auto_accept_own_devices: true,
          max_file_bytes: 536_870_912,
          pending_requests: [
            {
              transfer_id: 'pend-local-1',
              sender_device_id: 'dev-sender-1',
              sender_device_name: 'Alice Mac',
              is_shared_device: true,
              kind: 'text' as const,
              text_preview: 'secret link',
              bytes_total: 11,
              created_at_ms: 1735200000000,
            },
          ],
        })),
        saveQuickDropConfig: vi.fn(),
        sendQuickDrop: vi.fn(),
        respondQuickDrop: respondMock,
        cancelQuickDrop: vi.fn(),
        pickLocalFile: vi.fn(),
        pickDownloadDir: vi.fn(),
      },
      events: { subscribe: vi.fn(async () => () => {}), resyncSnapshot: vi.fn() },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease: vi.fn() },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(
      mount(QuickDropDrawer, {
        props: { targets: [] },
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await flushPromises()
    await wrapper.find('[data-testid="quickdrop-accept-pend-local-1"]').trigger('click')
    await flushPromises()

    expect(respondMock).toHaveBeenCalledWith('pend-local-1', true, 'dev-sender-1', 'text')
    expect(wrapper.find('[data-testid="quickdrop-pending-pend-local-1"]').exists()).toBe(false)
  })

  it('R3-P1-05: Desktop Quick Drop sends both text + inline_content_b64 + sha256 + size_bytes and supplies file_bytes_b64 + inline_content_b64 for dropped File without path', async () => {
    const sentPayloads: Array<Record<string, unknown>> = []
    ;(globalThis as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: vi.fn(async (cmd: string, args?: Record<string, unknown>) => {
          if (cmd === 'cmd_quick_drop_send') {
            sentPayloads.push(args?.req as Record<string, unknown>)
            return { transfer_id: 'tr-desk-dual', status: 'completed', bytes_total: 10 }
          }
          return {}
        }),
      },
      event: { listen: vi.fn(async () => () => {}) },
    }

    const adapter = createTauriAdapter()
    await adapter.transfers.sendQuickDrop({
      target_device_id: '222222222222222222222222',
      kind: 'text',
      text: 'hello dual',
    })
    expect(sentPayloads[0]).toMatchObject({
      kind: 'text',
      text: 'hello dual',
      inline_content_b64: btoa('hello dual'),
      bytes_total: 10,
      size_bytes: 10,
    })
    expect(String(sentPayloads[0].sha256)).toMatch(/^[0-9a-f]{64}$/)

    const droppedFile = new File(['dropped-data'], 'note.txt', { type: 'text/plain' })
    await adapter.transfers.sendQuickDrop({
      target_device_id: '222222222222222222222222',
      kind: 'file',
      file: droppedFile,
    })
    expect(sentPayloads[1]).toMatchObject({
      kind: 'file',
      file_name: 'note.txt',
      file_bytes_b64: btoa('dropped-data'),
      bytes_total: 12,
      size_bytes: 12,
    })
    // R4-P1-04: Never send duplicate Base64 (`inline_content_b64` must be omitted alongside `file_bytes_b64`)
    expect(sentPayloads[1].inline_content_b64).toBeUndefined()
  })

  it('R3-P1-06: platformStore rejects stale auth_epoch, keeps epoch bounded on duplicate signed_out, and fences same-epoch signed_in & VPN refresh', async () => {
    const listeners = new Map<string, (ev: { payload: unknown }) => void>()
    let resolveStatusDeferred!: (v: unknown) => void
    let resolveVpnDeferred!: (v: unknown) => void
    let deferNextStatus = false
    let deferNextVpn = false

    ;(globalThis as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: vi.fn(async (cmd: string) => {
          if (cmd === 'cmd_allocate_doc_gen') return 1
          if (cmd === 'cmd_status') {
            if (deferNextStatus) {
              deferNextStatus = false
              return new Promise((r) => {
                resolveStatusDeferred = r
              })
            }
            return { service_running: true, enrolled: true, control_connected: true }
          }
          if (cmd === 'cmd_device_view') {
            return { available: true, status: { connected: true, overlay_ip: '100.64.0.1' }, peers: [] }
          }
          if (cmd === 'cmd_vpn_status') {
            if (deferNextVpn) {
              deferNextVpn = false
              return new Promise((r) => {
                resolveVpnDeferred = r
              })
            }
            return { running: true, gateway_mode: 'proxy', route_mode: 'rule' }
          }
          if (cmd === 'cmd_account_state') {
            return { mode: 'signedIn', email: 'alice@example.com', auth_epoch: 5 }
          }
          if (cmd === 'cmd_event_hub_subscribe') {
            return { generation: 1, latest_seq: 0, connected: true, revisions: { status_rev: 1, vpn_rev: 1 }, recent: [] }
          }
          if (cmd === 'cmd_window_ready') {
            return { instance_id: 1, state_revision: 1, route: null, actions: [] }
          }
          return {}
        }),
      },
      event: {
        listen: vi.fn(async (ev: string, cb: (e: { payload: unknown }) => void) => {
          listeners.set(ev, cb)
          return () => listeners.delete(ev)
        }),
      },
    }

    setPlatformAdapterForTest(createTauriAdapter())
    const store = usePlatformStore()
    await store.bootOfflineFirst()
    expect(store.accountEpoch).toBe(5)
    expect(store.cloudSession).toBe('signed_in')

    // 1. Stale older auth_epoch (4 < 5) signed_out MUST be ignored!
    listeners.get('meshharbor:auth-changed')?.({
      payload: { auth_epoch: 4, signed_out: true, mode: 'idle' },
    })
    await flushPromises()
    expect(store.accountEpoch).toBe(5)
    expect(store.cloudSession).toBe('signed_in')

    // 2. Same-epoch signed_in in-flight + VPN refresh in-flight, interrupted by signed_out!
    deferNextStatus = true
    deferNextVpn = true
    listeners.get('meshharbor:auth-changed')?.({
      payload: { auth_epoch: 5, signed_out: false, mode: 'signedIn' },
    })
    listeners.get('meshharbor:daemon-events')?.({
      payload: { vpn: true, revisions: { vpn_rev: 2 } },
    })
    await flushPromises()

    // Now signed_out arrives at epoch 5 (and a duplicate signed_out at epoch 5)!
    listeners.get('meshharbor:auth-changed')?.({
      payload: { auth_epoch: 5, signed_out: true, mode: 'idle' },
    })
    listeners.get('meshharbor:auth-changed')?.({
      payload: { auth_epoch: 5, signed_out: true, mode: 'idle' },
    })
    await flushPromises()
    // Duplicate signed_out MUST NOT advance accountEpoch beyond authoritative 5!
    expect(store.accountEpoch).toBe(5)
    expect(store.cloudSession).toBe('signed_out')

    // Delayed responses from BEFORE sign-out resolve -> MUST NOT restore signed_in or clobber VPN!
    resolveStatusDeferred({ service_running: true, enrolled: true, control_connected: true })
    resolveVpnDeferred({ running: true, gateway_mode: 'tun', route_mode: 'global' })
    await flushPromises()
    expect(store.cloudSession).toBe('signed_out')
    expect(store.vpnEngine).toBe('proxy')
  })

  it('R3-P1-07: bootOfflineFirst drains buffered live daemon events before advancing watermark and refreshes VPN on cold prevVpnRev===0', async () => {
    const listeners = new Map<string, (ev: { payload: unknown }) => void>()
    let vpnCalls = 0
    ;(globalThis as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: vi.fn(async (cmd: string) => {
          if (cmd === 'cmd_allocate_doc_gen') return 1
          if (cmd === 'cmd_status') return { service_running: true, enrolled: true, control_connected: true }
          if (cmd === 'cmd_device_view') {
            return { available: true, status: { connected: true, overlay_ip: '100.64.0.1' }, peers: [] }
          }
          if (cmd === 'cmd_vpn_status') {
            vpnCalls += 1
            return vpnCalls === 1
              ? { running: false, gateway_mode: 'off', route_mode: 'rule' }
              : { running: true, gateway_mode: 'tun', route_mode: 'rule' }
          }
          if (cmd === 'cmd_account_state') return { mode: 'signedIn', auth_epoch: 1 }
          if (cmd === 'cmd_event_hub_subscribe') {
            // Simulate a live daemon event with hub_seq=5 arriving while boot is buffering!
            listeners.get('meshharbor:daemon-events')?.({
              payload: {
                hub_seq: 5,
                status: true,
                revisions: { status_rev: 9, vpn_rev: 2 },
              },
            })
            return {
              generation: 2,
              latest_seq: 5,
              connected: true,
              revisions: { status_rev: 1, vpn_rev: 2, sessions_rev: 0, config_rev: 0, update_rev: 0 },
              recent: [],
            }
          }
          if (cmd === 'cmd_window_ready') {
            return { instance_id: 1, state_revision: 1, route: null, actions: [] }
          }
          return {}
        }),
      },
      event: {
        listen: vi.fn(async (ev: string, cb: (e: { payload: unknown }) => void) => {
          listeners.set(ev, cb)
          return () => listeners.delete(ev)
        }),
      },
    }

    setPlatformAdapterForTest(createTauriAdapter())
    const store = usePlatformStore()
    await store.bootOfflineFirst()

    // Buffered daemon event with hub_seq=5 was NOT discarded by resync.latest_seq=5!
    expect(store.eventRevisions.status_rev).toBe(9)
    expect(store.lastProcessedHubSeq).toBe(5)
    // Cold startup prevVpnRev===0 -> nextVpnRev===2 triggered VPN snapshot refresh!
    expect(vpnCalls).toBeGreaterThanOrEqual(2)
    expect(store.vpnEngine).toBe('tun')
  })

  it('R3-P1-08: QuickDropDrawer resets all local account state on mh:account-cleared and fences stale loadConfig responses', async () => {
    let resolveStaleConfig!: (v: unknown) => void
    let configCalls = 0
    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      transfers: {
        getQuickDropConfig: vi.fn(() => {
          configCalls += 1
          if (configCalls === 1) {
            return Promise.resolve({
              download_dir: '~/Downloads',
              auto_accept_own_devices: true,
              max_file_bytes: 536_870_912,
              pending_requests: [
                {
                  transfer_id: 'old-pend',
                  sender_device_id: 'd-old',
                  sender_device_name: 'Old Device',
                  is_shared_device: true,
                  kind: 'text',
                  text_preview: 'old account',
                  bytes_total: 11,
                  created_at_ms: 1,
                },
              ],
            })
          }
          return new Promise((r) => {
            resolveStaleConfig = r
          })
        }),
        saveQuickDropConfig: vi.fn(),
        sendQuickDrop: vi.fn(),
        respondQuickDrop: vi.fn(),
        cancelQuickDrop: vi.fn(),
        pickLocalFile: vi.fn(),
        pickDownloadDir: vi.fn(),
      },
      events: { subscribe: vi.fn(async () => () => {}), resyncSnapshot: vi.fn() },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease: vi.fn() },
    } as unknown as PlatformAdapter)

    const store = usePlatformStore()
    const wrapper = trackMount(
      mount(QuickDropDrawer, {
        props: { targets: [{ id: 'd-old', name: 'Old', online: true }], initialTargetId: 'd-old' },
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await flushPromises()

    const vm = wrapper.vm as unknown as {
      selectedFile: File | null
      selectedFilePath: string
      textBody: string
      targetDeviceId: string
      config: { pending_requests: Array<{ transfer_id: string }> }
      activeTransferId: string | null
      error: string
    }
    vm.selectedFile = new File(['secret'], 'secret.txt')
    vm.selectedFilePath = '/Users/alice/secret.txt'
    vm.textBody = 'alice private note'
    vm.activeTransferId = 'tx-alice-1'
    vm.error = 'old error'
    expect(vm.config.pending_requests.length).toBe(1)

    // Kick off a slow loadConfig for Account A, then trigger account clear!
    await wrapper.find('button').trigger('click') // refresh button
    store.clearCloudCacheOnAccountChange({ signedOut: true })
    await flushPromises()

    expect(vm.selectedFile).toBeNull()
    expect(vm.selectedFilePath).toBe('')
    expect(vm.textBody).toBe('')
    expect(vm.targetDeviceId).toBe('')
    expect(vm.config.pending_requests).toEqual([])
    expect(vm.activeTransferId).toBeNull()
    expect(vm.error).toBe('')

    // Stale Account A loadConfig resolves AFTER clear -> MUST be discarded!
    resolveStaleConfig({
      download_dir: '~/Downloads',
      auto_accept_own_devices: true,
      max_file_bytes: 536_870_912,
      pending_requests: [
        {
          transfer_id: 'leaked-old',
          sender_device_id: 'd-old',
          sender_device_name: 'Old',
          is_shared_device: true,
          kind: 'text',
          text_preview: 'leaked',
          bytes_total: 6,
          created_at_ms: 2,
        },
      ],
    })
    await flushPromises()
    expect(vm.config.pending_requests).toEqual([])
    expect(store.pendingQuickDrops).toEqual([])
  })

  it('R3-P1-09: Remote VPN commands isolate DeviceVPNService revision from Mihomo applied_rev and reconcile conflicts without gateway overwrite', async () => {
    // 1. browser.ts getRemoteSnapshot NEVER copies applied_rev into revision or hardcodes epoch=1
    vi.spyOn(vpnApi, 'getGateway').mockResolvedValue({
      tenant_id: 't1',
      agent_id: 'a1',
      agent_name: 'Router',
      online: true,
      desired_rev: 50,
      applied_rev: 49,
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
      dns_port: 1053,
      allow_lan_proxy: false,
      entitlement_user_id: 'u1',
      apply_state: 'applied',
      active_paths: [],
    })
    const browserAdapter = createBrowserAdapter('personal-web')
    const snap = await browserAdapter.localVpn.getRemoteSnapshot('t1', 'a1')
    expect(snap.revision).toBe(0)
    expect(snap.revision_epoch).toBe(0)

    // 2. MetaCubeVpnWorkspace auto-reconciles from (0, 0) conflict and retains authoritative rev across gateway refreshes!
    const getRemoteSnapshot = vi.fn(async () =>
      sampleVpnSnapshot({ revision: 0, revision_epoch: 0, device_vpn_revision: null }),
    )
    const sentEnvelopes: Array<{ expected_revision: number; revision_epoch: number; operation: string }> = []
    const sendRemoteCommand = vi.fn(async (_tid, _aid, env) => {
      sentEnvelopes.push({
        expected_revision: env.expected_revision,
        revision_epoch: env.revision_epoch,
        operation: env.operation,
      })
      if (env.expected_revision === 0 && env.revision_epoch === 0) {
        return {
          ok: false,
          conflict: true,
          revision: 14,
          revision_epoch: 3,
          error: 'revision conflict',
          snapshot: {},
        }
      }
      return {
        ok: true,
        conflict: false,
        revision: env.expected_revision + 1,
        revision_epoch: env.revision_epoch,
        snapshot: {},
      }
    })
    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: { getRemoteSnapshot, sendRemoteCommand },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease: vi.fn() },
    } as unknown as PlatformAdapter)

    const ws = trackMount(
      mount(MetaCubeVpnWorkspace, {
        props: { mode: 'remote', tenantId: '111111111111111111111111', agentId: '222222222222222222222222' },
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await flushPromises()
    await ws.find('[data-testid="mcw-tab-settings"]').trigger('click')
    await flushPromises()
    await ws.find('[data-testid="mcw-maint-flush-fake-ip"]').trigger('click')
    await flushPromises()
    // First attempt sent (0, 0), got conflict (14, 3), auto-retried with (14, 3) -> moved to (15, 3)!
    expect(sentEnvelopes).toEqual([
      { expected_revision: 0, revision_epoch: 0, operation: 'flush_fake_ip' },
      { expected_revision: 14, revision_epoch: 3, operation: 'flush_fake_ip' },
    ])

    // Subsequent command uses (15, 3) — NOT overwritten back to 0 by refreshAll()!
    await ws.find('[data-testid="mcw-maint-update-geodata"]').trigger('click')
    await flushPromises()
    expect(sentEnvelopes[2]).toEqual({
      expected_revision: 15,
      revision_epoch: 3,
      operation: 'update_geodata',
    })

    // 3. VpnDevicePanelsTab never sends applied_rev=88 or hardcoded epoch=1!
    vi.spyOn(vpnApi, 'listDevices').mockResolvedValue({
      is_super_admin: true,
      devices: [
        {
          agent_id: 'dev-1',
          tenant_id: 't1',
          owner_user_id: 'u1',
          name: 'Box-1',
          os: 'linux',
          version: '8.0.0',
          online: true,
          supports_local_panel: true,
          enabled: true,
          gateway_mode: 'proxy',
          route_mode: 'rule',
          applied_rev: 88,
          apply_state: 'applied',
        },
      ],
    })
    const panelCmds: Array<{ expected_revision: number; revision_epoch: number }> = []
    setPlatformAdapterForTest({
      runtime: 'browser',
      buildTarget: 'workspace-web',
      localVpn: {
        sendRemoteCommand: vi.fn(async (_t, _a, env) => {
          panelCmds.push({
            expected_revision: env.expected_revision,
            revision_epoch: env.revision_epoch,
          })
          return { ok: true, conflict: false, revision: 1, revision_epoch: 2, snapshot: {} }
        }),
      },
    } as unknown as PlatformAdapter)

    const tabWrapper = trackMount(
      mount(VpnDevicePanelsTab, {
        props: { tenantId: 't1', superAdmin: true },
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await flushPromises()
    await tabWrapper.find('[data-testid="vpn-device-quick-toggle-dev-1"]').trigger('click')
    await flushPromises()
    expect(panelCmds[0]).toEqual({ expected_revision: 0, revision_epoch: 0 })
  })

  it('R3-P1-10: MetaCubeVpnWorkspace disables editor during profile switch and preserves newly typed YAML + eviction lease if edited mid-switch', async () => {
    let resolveSelect!: () => void
    const getProfileDoc = vi.fn(async (id: string) => ({
      raw_yaml: '',
      override_yaml: `# doc for ${id}`,
    }))
    const selectSubscription = vi.fn(
      () =>
        new Promise<void>((r) => {
          resolveSelect = r
        }),
    )
    const setLease = vi.fn()

    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getSnapshot: vi.fn(async () => sampleVpnSnapshot({ active_subscription_id: 'auto' })),
        listSubscriptions: vi.fn(async () => ({
          active_subscription_id: 'auto',
          items: [
            { id: 'auto', name: 'Official', enabled: true, is_official: true, node_count: 2 },
            { id: 'custom-1', name: 'Work Sub', enabled: true, is_official: false, node_count: 4 },
          ],
        })),
        getProfileDoc,
        saveProfileDoc: vi.fn(async () => {}),
        selectSubscription,
      },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease },
    } as unknown as PlatformAdapter)

    const store = usePlatformStore()
    const wrapper = trackMount(
      mount(MetaCubeVpnWorkspace, {
        props: { mode: 'local' },
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await flushPromises()

    await wrapper.find('[data-testid="mcw-tab-proxies"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="mcw-subtab-profiles"]').trigger('click')
    await flushPromises()
    expect(getProfileDoc).toHaveBeenCalledTimes(1)

    // Initiate clean profile switch to custom-1
    await wrapper.find('[data-testid="mcw-profile-chip-custom-1"]').trigger('click')
    await flushPromises()

    // Editor is disabled while switching (Layer 1 protection)
    const editor = wrapper.find('[data-testid="mcw-yaml-editor"] textarea')
    expect((editor.element as HTMLTextAreaElement).disabled).toBe(true)

    // Also verify Layer 2 protection: even if a race delivers an edit mid-switch before DOM disable,
    // post-await yamlDirty/yamlEditRev fencing prevents loadProfileDoc from discarding it!
    const vTextarea = wrapper.findComponent(components.VTextarea)
    vTextarea.vm.$emit('update:modelValue', '# typed mid-switch!')
    await flushPromises()
    expect(store.activeLeaseCounts.vpn_draft_dirty).toBe(1)

    // selectSubscription resolves -> MUST NOT call loadProfileDoc or discard the typed YAML!
    resolveSelect()
    await flushPromises()
    expect(getProfileDoc).toHaveBeenCalledTimes(1)
    expect((editor.element as HTMLTextAreaElement).value).toBe('# typed mid-switch!')
    expect(store.activeLeaseCounts.vpn_draft_dirty).toBe(1)
    expect(wrapper.find('[data-testid="mcw-yaml-dirty-prompt"]').exists()).toBe(true)
  })

  it('R3-P1-11: AlertsView discards stale scope responses and SharingInvitationsView + TemporaryDevicesSection forward & filter Super-Admin scope without unconditional scope=all', async () => {
    const auth = useAuthStore()
    auth.user = { id: 'u-admin', is_platform_admin: true } as never
    auth.platformActive = true
    auth.platformAccess = {
      is_platform_admin: true,
      active: true,
      trusted_workspace: true,
      tenant_id: '111111111111111111111111',
      expires_at: null,
    } as never

    // 1. AlertsView: slower Account A response MUST NOT overwrite Guest / Account B results!
    let resolveAccountARules!: (v: unknown) => void
    let resolveAccountAEvents!: (v: unknown) => void
    vi.spyOn(api, 'get').mockImplementation((path: string) => {
      if (path === '/platform/alerts/rules?user_id=u-alice') {
        return new Promise((r) => {
          resolveAccountARules = r
        })
      }
      if (path === '/platform/alerts/events?user_id=u-alice') {
        return new Promise((r) => {
          resolveAccountAEvents = r
        })
      }
      if (path === '/platform/alerts/rules?user_id=u-bob') {
        return Promise.resolve({
          rules: [{ id: 'rule-bob', name: 'Bob Rule', kind: 'device_offline', enabled: true, cooldown_secs: 60 }],
        })
      }
      if (path === '/platform/alerts/events?user_id=u-bob') {
        return Promise.resolve({ events: [] })
      }
      return Promise.resolve({ rules: [], events: [] })
    })

    mockRoute.query = { user_id: 'u-alice' }
    const alertsWrapper = trackMount(
      mount(AlertsView, {
        props: { tenantId: '111111111111111111111111' },
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await flushPromises()

    // Switch scope to Account B BEFORE Account A resolves!
    mockRoute.query = { user_id: 'u-bob' }
    await flushPromises()
    expect(alertsWrapper.find('[data-testid="alert-rule-rule-bob"]').exists()).toBe(true)

    // Slow Account A response arrives -> MUST be discarded!
    resolveAccountARules({
      rules: [{ id: 'rule-alice-stale', name: 'Alice Stale', kind: 'device_offline', enabled: true, cooldown_secs: 60 }],
    })
    resolveAccountAEvents({ events: [] })
    await flushPromises()
    expect(alertsWrapper.find('[data-testid="alert-rule-rule-bob"]').exists()).toBe(true)
    expect(alertsWrapper.find('[data-testid="alert-rule-rule-alice-stale"]').exists()).toBe(false)

    // 2. SharingInvitationsView + TemporaryDevicesSection: scope props forwarded, NO scope=all when narrowed!
    const tenantStore = useTenantStore()
    tenantStore.current = { id: '111111111111111111111111', name: 'Home', slug: 'home' } as never
    tenantStore.isOwner = true
    tenantStore.myPermissionsTenantId = '111111111111111111111111'
    const caps = useCapabilitiesStore()
    caps.modules = ['fleet', 'network'] as never

    const inviteQueries: string[] = []
    vi.spyOn(api, 'get').mockImplementation(async (path: string) => {
      if (path.includes('/device-invite')) {
        inviteQueries.push(path)
        return {
          items: [
            {
              id: 'inv-alice',
              inviter_user_id: 'u-alice',
              label: 'Alice Box',
              allow_role_ids: [],
              state: 'enrolled',
              access_until_ms: Date.now() + 3600_000,
              created_at_ms: Date.now() - 1000,
              redeemed_at_ms: Date.now() - 500,
              agent_id: 'ag-alice',
              device_name: 'alice-laptop',
              device_os: 'macos',
              ended_at_ms: null,
              end_reason: null,
              ended_by: null,
              converted: true,
              renewals: [],
            },
            {
              id: 'inv-guest',
              inviter_user_id: 'u-admin',
              label: 'Guest PC',
              allow_role_ids: [],
              state: 'enrolled',
              access_until_ms: Date.now() + 3600_000,
              created_at_ms: Date.now() - 1000,
              redeemed_at_ms: Date.now() - 500,
              agent_id: 'ag-guest',
              device_name: 'guest-pc',
              device_os: 'windows',
              ended_at_ms: null,
              end_reason: null,
              ended_by: null,
              converted: false,
              is_guest: true,
              renewals: [],
            },
          ],
          active_count: 2,
        }
      }
      return { items: [], shares: [] }
    })

    mockRoute.query = { tab: 'invitations', user_id: 'u-alice' }
    const sharingWrapper = trackMount(
      mount(SharingInvitationsView, {
        global: {
          plugins: [vuetify, i18n],
          stubs: {
            DeviceSharesView: { template: '<div />' },
            SuperAdminScopeBar: { template: '<div />' },
          },
        },
      }),
    )
    await flushPromises()

    // Neither probeTemporaryCount nor TemporaryDevicesSection used `scope=all` when narrowed to `u-alice`!
    expect(inviteQueries.length).toBeGreaterThanOrEqual(2)
    for (const q of inviteQueries) {
      expect(q).not.toContain('scope=all')
      expect(q).toContain('user_id=u-alice')
    }
    // Badge count & table rows reflect ONLY Alice's filtered invite (1, NOT unfiltered 2)!
    expect(sharingWrapper.find('[data-testid="sharing-temp-count"]').text()).toBe('1')
    const tempSec = sharingWrapper.findComponent(TemporaryDevicesSection)
    expect(tempSec.find('[data-testid="temp-row-inv-alice"]').exists()).toBe(true)
    expect(tempSec.find('[data-testid="temp-row-inv-guest"]').exists()).toBe(false)
  })

  it('R4-P1-03 & R4-P1-04: tauri.ts forwards targetDeviceId + kind to cmd_quick_drop_cancel and omits duplicate inline_content_b64 on dropped files', async () => {
    const invokeMock = vi.fn(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === 'cmd_quick_drop_cancel') {
        return { ok: true, transfer_id: args?.transferId, status: 'cancelled' }
      }
      if (cmd === 'cmd_quick_drop_send') {
        return { ok: true, transfer_id: 'tr-r4-04', status: 'sending', bytes_total: 4 }
      }
      return {}
    })
    ;(globalThis as Record<string, unknown>).__TAURI__ = {
      core: { invoke: invokeMock },
      event: { listen: vi.fn(async () => () => {}) },
    }
    const adapter = createTauriAdapter()

    const cancelRes = await adapter.transfers.cancelQuickDrop(
      'tr-relay-42',
      '222222222222222222222222',
      'text',
    )
    expect(cancelRes.ok).toBe(true)
    expect(invokeMock).toHaveBeenCalledWith('cmd_quick_drop_cancel', {
      transferId: 'tr-relay-42',
      targetDeviceId: '222222222222222222222222',
      kind: 'text',
    })

    const file = new File(['test'], 'drop.bin')
    await adapter.transfers.sendQuickDrop({
      target_device_id: '222222222222222222222222',
      kind: 'file',
      file,
    })
    const sendCall = invokeMock.mock.calls.find(([cmd]) => cmd === 'cmd_quick_drop_send')
    const reqPayload = (sendCall?.[1] as { req: Record<string, unknown> }).req
    expect(reqPayload.file_bytes_b64).toBe(btoa('test'))
    expect(reqPayload.inline_content_b64).toBeUndefined()
  })

  it('R4-P1-05: duplicate same-epoch signed_out and reauth_required ALWAYS bump sessionFenceGen to abort in-flight same-epoch signed_in', async () => {
    const listeners = new Map<string, (ev: { payload: unknown }) => void>()
    const statusResolvers: Array<(v: unknown) => void> = []
    let deferStatus = false

    ;(globalThis as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: vi.fn(async (cmd: string) => {
          if (cmd === 'cmd_allocate_doc_gen') return 1
          if (cmd === 'cmd_status') {
            if (deferStatus) {
              return new Promise((r) => statusResolvers.push(r))
            }
            return { service_running: true, enrolled: true, control_connected: true }
          }
          if (cmd === 'cmd_device_view') {
            return { available: true, status: { connected: true, overlay_ip: '100.64.0.1' }, peers: [] }
          }
          if (cmd === 'cmd_vpn_status') {
            return { running: false, gateway_mode: 'off', route_mode: 'rule' }
          }
          if (cmd === 'cmd_account_state') {
            return { mode: 'idle', auth_epoch: 5 }
          }
          if (cmd === 'cmd_event_hub_subscribe') {
            return { generation: 1, latest_seq: 0, connected: true, revisions: {}, recent: [] }
          }
          if (cmd === 'cmd_window_ready') {
            return { instance_id: 1, state_revision: 1, route: null, actions: [] }
          }
          return {}
        }),
      },
      event: {
        listen: vi.fn(async (ev: string, cb: (e: { payload: unknown }) => void) => {
          listeners.set(ev, cb)
          return () => listeners.delete(ev)
        }),
      },
    }

    setPlatformAdapterForTest(createTauriAdapter())
    const store = usePlatformStore()
    await store.bootOfflineFirst()
    expect(store.accountEpoch).toBe(5)
    expect(store.cloudSession).toBe('signed_out')

    // 1. Same-epoch signed_in starts while cloudSession === 'signed_out', awaiting cmd_status.
    deferStatus = true
    listeners.get('meshharbor:auth-changed')?.({
      payload: { auth_epoch: 5, signed_out: false, mode: 'signedIn' },
    })
    await flushPromises()
    expect(statusResolvers.length).toBe(1)

    // Duplicate same-epoch signed_out arrives while signed_in is still awaiting connectivity!
    listeners.get('meshharbor:auth-changed')?.({
      payload: { auth_epoch: 5, signed_out: true, mode: 'idle' },
    })
    await flushPromises()
    expect(store.accountEpoch).toBe(5)
    expect(store.cloudSession).toBe('signed_out')

    // Earlier signed_in connectivity check resolves -> MUST abort, NOT restore signed_in!
    statusResolvers.shift()!({ service_running: true, enrolled: true, control_connected: true })
    await flushPromises()
    expect(store.cloudSession).toBe('signed_out')

    // 2. Equivalent race for duplicate same-epoch reauth_required!
    listeners.get('meshharbor:auth-changed')?.({
      payload: { auth_epoch: 5, signed_out: false, mode: 'reauth_required' },
    })
    await flushPromises()
    expect(store.cloudSession).toBe('reauth_required')

    listeners.get('meshharbor:auth-changed')?.({
      payload: { auth_epoch: 5, signed_out: false, mode: 'signedIn' },
    })
    await flushPromises()
    expect(statusResolvers.length).toBe(1)

    listeners.get('meshharbor:auth-changed')?.({
      payload: { auth_epoch: 5, signed_out: false, mode: 'reauth_required' },
    })
    await flushPromises()
    statusResolvers.shift()!({ service_running: true, enrolled: true, control_connected: true })
    await flushPromises()
    expect(store.cloudSession).toBe('reauth_required')
  })

  it('R4-P1-06: bootOfflineFirst merges and sorts snapshot recent + bootBufferedEvents by hub_seq before advancing lastProcessedHubSeq', async () => {
    const listeners = new Map<string, (ev: { payload: unknown }) => void>()
    const processedOrder: string[] = []
    ;(globalThis as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: vi.fn(async (cmd: string) => {
          if (cmd === 'cmd_allocate_doc_gen') return 1
          if (cmd === 'cmd_status') return { service_running: true, enrolled: true, control_connected: true }
          if (cmd === 'cmd_device_view') {
            return { available: true, status: { connected: true, overlay_ip: '100.64.0.1' }, peers: [] }
          }
          if (cmd === 'cmd_vpn_status') return { running: false, gateway_mode: 'off', route_mode: 'rule' }
          if (cmd === 'cmd_account_state') return { mode: 'signedIn', auth_epoch: 1 }
          if (cmd === 'cmd_event_hub_subscribe') {
            // Earlier hub_seq=5 arrives in bootBufferedEvents while snapshot already contains hub_seq=6!
            listeners.get('meshharbor:clipboard-sync')?.({
              payload: {
                hub_seq: 5,
                id: 'clip-seq-5',
                source_device_id: 'd1',
                source_device_name: 'mac',
                kind: 'text',
                preview: 'seq-5',
                size_bytes: 5,
                sha256: 's5',
                created_at_ms: 1,
              },
            })
            // Duplicate seq=6 also arrives live -> must be deduplicated!
            listeners.get('meshharbor:clipboard-sync')?.({
              payload: {
                hub_seq: 6,
                id: 'clip-seq-6',
                source_device_id: 'd1',
                source_device_name: 'mac',
                kind: 'text',
                preview: 'seq-6',
                size_bytes: 5,
                sha256: 's6',
                created_at_ms: 2,
              },
            })
            return {
              generation: 1,
              latest_seq: 6,
              connected: true,
              instance_id: 1,
              revisions: { status_rev: 1, vpn_rev: 0, sessions_rev: 0, config_rev: 0, update_rev: 0 },
              recent: [
                {
                  seq: 6,
                  topic: 'meshharbor:clipboard-sync',
                  hub_gen: 1,
                  instance_id: 1,
                  timestamp_ms: 2,
                  payload: {
                    id: 'clip-seq-6',
                    source_device_id: 'd1',
                    source_device_name: 'mac',
                    kind: 'text',
                    preview: 'seq-6',
                    size_bytes: 5,
                    sha256: 's6',
                    created_at_ms: 2,
                  },
                },
              ],
            }
          }
          if (cmd === 'cmd_window_ready') {
            return { instance_id: 1, state_revision: 1, route: null, actions: [] }
          }
          return {}
        }),
      },
      event: {
        listen: vi.fn(async (ev: string, cb: (e: { payload: unknown }) => void) => {
          listeners.set(ev, cb)
          return () => listeners.delete(ev)
        }),
      },
    }

    setPlatformAdapterForTest(createTauriAdapter())
    const store = usePlatformStore()
    await store.bootOfflineFirst()

    // Both seq 5 AND seq 6 were replayed in ascending order (clipboardHistory prepends newest -> [seq-6, seq-5])!
    processedOrder.push(...store.clipboardHistory.map((c) => c.id))
    expect(processedOrder).toEqual(['clip-seq-6', 'clip-seq-5'])
    expect(store.lastProcessedHubSeq).toBe(6)
  })

  it('R4-P1-07: stale Quick Drop poll responses and previous-epoch progress events never reacquire an eviction lease after account reset', async () => {
    vi.useFakeTimers()
    try {
      let resolveDelayedPoll!: (v: unknown) => void
      vi.spyOn(api, 'post').mockResolvedValue({
        ok: true,
        transfer_id: 'tr-browser-old',
        status: 'sending',
        bytes_total: 5,
      })
      vi.spyOn(api, 'get').mockImplementation(
        () =>
          new Promise((r) => {
            resolveDelayedPoll = r
          }),
      )

      const browserAdapter = createBrowserAdapter('personal-web')
      setPlatformAdapterForTest(browserAdapter)
      const store = usePlatformStore()

      const emitted: unknown[] = []
      await browserAdapter.events.subscribe('quickdrop-progress', (p) => emitted.push(p))

      const res = await browserAdapter.transfers.sendQuickDrop({
        target_device_id: '222222222222222222222222',
        kind: 'text',
        text: 'hello',
      })
      store.registerQuickDropTransfer(res.transfer_id, res.status)
      expect(store.activeLeaseCounts.quick_drop_active).toBe(1)

      // Advance poll timer so GET /account/quick-drop/relay/tr-browser-old is in flight!
      await vi.advanceTimersByTimeAsync(1100)
      expect(resolveDelayedPoll).toBeDefined()

      // Account reset occurs while poll request is in flight!
      store.clearCloudCacheOnAccountChange({ signedOut: true })
      expect(store.activeLeaseCounts.quick_drop_active).toBe(0)

      // Delayed poll response arrives -> browser poller MUST NOT emit and lease MUST stay 0!
      resolveDelayedPoll({ transfer_id: 'tr-browser-old', status: 'sending', bytes_sent: 3 })
      await flushPromises()
      expect(emitted).toEqual([])
      expect(store.activeLeaseCounts.quick_drop_active).toBe(0)

      // Even direct stale progress events (cleared transfer ID OR mismatched auth_epoch)
      // MUST NOT reacquire a Quick Drop eviction lease!
      store.recordQuickDropProgress('tr-browser-old', 'sending')
      store.recordQuickDropProgress('tr-foreign-epoch', 'sending', null, {
        auth_epoch: store.accountEpoch - 1,
      })
      expect(store.activeLeaseCounts.quick_drop_active).toBe(0)
    } finally {
      vi.useRealTimers()
    }
  })

  it('R4-P1-08: QuickDropDrawer resets download_dir, auto_accept_own_devices, and sendKind on account reset and reloads fresh config on new sign-in', async () => {
    let call = 0
    const getQuickDropConfig = vi.fn(async () => {
      call += 1
      if (call === 1) {
        return {
          download_dir: '/Users/alice/PrivateDrops',
          auto_accept_own_devices: true,
          max_file_bytes: 536_870_912,
          pending_requests: [],
        }
      }
      return {
        download_dir: '/Users/bob/BobDrops',
        auto_accept_own_devices: false,
        max_file_bytes: 536_870_912,
        pending_requests: [],
      }
    })
    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      transfers: {
        getQuickDropConfig,
        saveQuickDropConfig: vi.fn(),
        sendQuickDrop: vi.fn(),
        respondQuickDrop: vi.fn(),
        cancelQuickDrop: vi.fn(),
        pickLocalFile: vi.fn(),
        pickDownloadDir: vi.fn(),
      },
      events: { subscribe: vi.fn(async () => () => {}), resyncSnapshot: vi.fn() },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease: vi.fn() },
    } as unknown as PlatformAdapter)

    const store = usePlatformStore()
    store.accountEpoch = 1
    store.cloudSession = 'signed_in'

    const wrapper = trackMount(
      mount(QuickDropDrawer, {
        props: { targets: [] },
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await flushPromises()

    const vm = wrapper.vm as unknown as {
      config: { download_dir: string; auto_accept_own_devices: boolean; pending_requests: unknown[] }
      sendKind: 'file' | 'text'
    }
    expect(vm.config.download_dir).toBe('/Users/alice/PrivateDrops')
    expect(vm.config.auto_accept_own_devices).toBe(true)

    // User edits unsaved receiver settings and switches send mode to text
    vm.config.download_dir = '/Users/alice/UnsavedSecretDir'
    vm.sendKind = 'text'

    // Sign out -> ALL receiver settings AND sendKind reset cleanly!
    store.clearCloudCacheOnAccountChange({ incomingEpoch: 2, signedOut: true })
    await flushPromises()
    expect(vm.config.download_dir).toBe('')
    expect(vm.config.auto_accept_own_devices).toBe(false)
    expect(vm.config.pending_requests).toEqual([])
    expect(vm.sendKind).toBe('file')
    expect(getQuickDropConfig).toHaveBeenCalledTimes(1)

    // Account B signs in while mounted -> triggers fresh loadConfig() automatically!
    store.accountEpoch = 3
    store.cloudSession = 'signed_in'
    await flushPromises()
    expect(getQuickDropConfig).toHaveBeenCalledTimes(2)
    expect(vm.config.download_dir).toBe('/Users/bob/BobDrops')
    expect(vm.config.auto_accept_own_devices).toBe(false)
  })

  it('R4-P1-09: generic snapshot revision NEVER initializes or overwrites authoritative DeviceVPNService command revision', async () => {
    // 1. tauri.ts ignores generic `raw.revision` without explicit `device_vpn_revision`/`command_revision`
    ;(globalThis as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: vi.fn(async (cmd: string) => {
          if (cmd === 'cmd_remote_device_vpn_snapshot') {
            return {
              running: true,
              gateway_mode: 'proxy',
              route_mode: 'rule',
              revision: 42,
              revision_epoch: 9,
            }
          }
          return {}
        }),
      },
      event: { listen: vi.fn(async () => () => {}) },
    }
    const tauriAdapter = createTauriAdapter()
    const normalized = await tauriAdapter.localVpn.getRemoteSnapshot('t1', 'a1')
    expect(normalized.device_vpn_revision).toBeNull()
    expect(normalized.revision).toBe(0)
    expect(normalized.revision_epoch).toBe(0)

    // 2. MetaCubeVpnWorkspace ignores generic `snap.revision: 42` both on initial load AND after
    // learning authoritative revision 7 from DeviceVPNService!
    const getRemoteSnapshot = vi.fn(async () =>
      sampleVpnSnapshot({ revision: 42, revision_epoch: 1, device_vpn_revision: null }),
    )
    const sent: Array<{ expected_revision: number; revision_epoch: number; operation: string }> = []
    const sendRemoteCommand = vi.fn(async (_t, _a, env) => {
      sent.push({
        expected_revision: env.expected_revision,
        revision_epoch: env.revision_epoch,
        operation: env.operation,
      })
      if (env.expected_revision === 0 && env.revision_epoch === 0) {
        return {
          ok: false,
          conflict: true,
          revision: 7,
          revision_epoch: 2,
          error: 'bootstrap conflict',
          snapshot: { revision: 42 },
        }
      }
      return {
        ok: true,
        conflict: false,
        revision: env.expected_revision + 1,
        revision_epoch: env.revision_epoch,
        snapshot: { revision: 42 },
      }
    })
    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: { getRemoteSnapshot, sendRemoteCommand },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease: vi.fn() },
    } as unknown as PlatformAdapter)

    const ws = trackMount(
      mount(MetaCubeVpnWorkspace, {
        props: { mode: 'remote', tenantId: '111111111111111111111111', agentId: '222222222222222222222222' },
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await flushPromises()
    await ws.find('[data-testid="mcw-tab-settings"]').trigger('click')
    await flushPromises()
    await ws.find('[data-testid="mcw-maint-flush-fake-ip"]').trigger('click')
    await flushPromises()

    // Initial attempt sent (0, 0) (NOT generic 42!), auto-retried with (7, 2) -> authoritative (8, 2)
    expect(sent).toEqual([
      { expected_revision: 0, revision_epoch: 0, operation: 'flush_fake_ip' },
      { expected_revision: 7, revision_epoch: 2, operation: 'flush_fake_ip' },
    ])

    // Refresh returned generic revision: 42 again -> next command MUST still send (8, 2), NOT 42!
    await ws.find('[data-testid="mcw-maint-update-geodata"]').trigger('click')
    await flushPromises()
    expect(sent[2]).toEqual({
      expected_revision: 8,
      revision_epoch: 2,
      operation: 'update_geodata',
    })
  })

  it('R4-P1-10: AlertsView and TemporaryDevicesSection/SharingInvitationsView immediately clear stale rows, dialogs, counts, and fence delayed createRule on scope change', async () => {
    const auth = useAuthStore()
    auth.user = { id: 'u-admin', is_platform_admin: true } as never
    auth.platformActive = true
    auth.platformAccess = {
      is_platform_admin: true,
      active: true,
      trusted_workspace: true,
      tenant_id: '111111111111111111111111',
      expires_at: null,
    } as never

    // 1. AlertsView: failed scope replacement clears previous scope's rules immediately,
    // AND delayed createRule from Account A does NOT append into Account B!
    let resolveDelayedCreate!: (v: unknown) => void
    vi.spyOn(api, 'get').mockImplementation(async (path: string) => {
      if (path === '/platform/alerts/rules?user_id=u-alice') {
        return {
          rules: [{ id: 'rule-alice', name: 'Alice Rule', kind: 'device_offline', enabled: true, cooldown_secs: 60 }],
        }
      }
      if (path === '/platform/alerts/events?user_id=u-alice') {
        return {
          events: [{ id: 'ev-alice', rule_id: 'rule-alice', kind: 'device_offline', severity: 'warning', message: 'Alice offline', triggered_at_ms: 1 }],
        }
      }
      if (path.includes('user_id=u-bob')) {
        throw new Error('Backend timeout for Bob')
      }
      return { rules: [], events: [] }
    })
    vi.spyOn(api, 'post').mockImplementation(
      () =>
        new Promise((r) => {
          resolveDelayedCreate = r
        }),
    )

    mockRoute.query = { user_id: 'u-alice' }
    const alertsWrapper = trackMount(
      mount(AlertsView, {
        props: { tenantId: '111111111111111111111111' },
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await flushPromises()
    expect(alertsWrapper.find('[data-testid="alert-rule-rule-alice"]').exists()).toBe(true)

    // Open create dialog and submit a slow createRule under Account A
    await alertsWrapper.find('[data-testid="alerts-add-rule-btn"]').trigger('click')
    await flushPromises()
    const nameInput = document.body.querySelector<HTMLInputElement>(
      '[data-testid="alert-draft-name"] input',
    )
    if (nameInput) {
      nameInput.value = 'Delayed Alice Rule'
      nameInput.dispatchEvent(new Event('input'))
    }
    await flushPromises()
    const saveBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="alert-draft-save"]')
    saveBtn?.click()
    await flushPromises()

    // Switch scope to Account B whose fetch FAILS -> Account A's rules & events MUST be gone!
    mockRoute.query = { user_id: 'u-bob' }
    await flushPromises()
    expect(alertsWrapper.find('[data-testid="alert-rule-rule-alice"]').exists()).toBe(false)
    expect(alertsWrapper.find('[data-testid="alert-event-ev-alice"]').exists()).toBe(false)

    // Delayed Account A createRule resolves -> MUST NOT append into Account B!
    if (resolveDelayedCreate) {
      resolveDelayedCreate({
        id: 'rule-alice-delayed',
        name: 'Delayed Alice Rule',
        kind: 'device_offline',
        enabled: true,
        cooldown_secs: 300,
      })
      await flushPromises()
    }
    expect(alertsWrapper.find('[data-testid="alert-rule-rule-alice-delayed"]').exists()).toBe(false)

    // 2. SharingInvitationsView + TemporaryDevicesSection: failed replacement fetch clears
    // previous scope's rows AND tab badge count immediately!
    const tenantStore = useTenantStore()
    tenantStore.current = { id: '111111111111111111111111', name: 'Home', slug: 'home' } as never
    tenantStore.isOwner = true
    tenantStore.myPermissionsTenantId = '111111111111111111111111'
    const caps = useCapabilitiesStore()
    caps.modules = ['fleet', 'network'] as never

    vi.spyOn(api, 'get').mockImplementation(async (path: string) => {
      if (path.includes('user_id=u-alice')) {
        return {
          items: [
            {
              id: 'inv-alice-1',
              inviter_user_id: 'u-alice',
              label: 'Alice Box',
              allow_role_ids: [],
              state: 'enrolled',
              access_until_ms: Date.now() + 3600_000,
              created_at_ms: Date.now() - 1000,
              redeemed_at_ms: Date.now() - 500,
              agent_id: 'ag-alice',
              device_name: 'alice-laptop',
              device_os: 'macos',
              ended_at_ms: null,
              end_reason: null,
              ended_by: null,
              converted: true,
              renewals: [],
            },
          ],
          active_count: 1,
        }
      }
      if (path.includes('user_id=u-bob')) {
        throw new Error('Bob scope fetch failed')
      }
      return { items: [], active_count: 0 }
    })

    mockRoute.query = { tab: 'invitations', user_id: 'u-alice' }
    const sharingWrapper = trackMount(
      mount(SharingInvitationsView, {
        global: {
          plugins: [vuetify, i18n],
          stubs: {
            DeviceSharesView: { template: '<div />' },
            SuperAdminScopeBar: { template: '<div />' },
          },
        },
      }),
    )
    await flushPromises()
    expect(sharingWrapper.find('[data-testid="sharing-temp-count"]').text()).toBe('1')
    expect(sharingWrapper.find('[data-testid="temp-row-inv-alice-1"]').exists()).toBe(true)

    // Switch scope to Account B whose fetch fails -> previous scope's row & count MUST be cleared!
    mockRoute.query = { tab: 'invitations', user_id: 'u-bob' }
    await flushPromises()
    expect(sharingWrapper.find('[data-testid="temp-row-inv-alice-1"]').exists()).toBe(false)
    expect(sharingWrapper.find('[data-testid="sharing-temp-count"]').exists()).toBe(false)
  })

  it('R4-P1-11: SshTerminalDrawer checks accountEpoch right after ensureTransferProgressSubscription so mid-setup account reset never leaks ssh_session_active lease', async () => {
    let resolveSub!: (unsub: () => void) => void
    const setLease = vi.fn()
    const sendQuickDrop = vi.fn(async () => ({
      transfer_id: 'should-not-run',
      status: 'completed' as const,
      bytes_total: 4,
    }))
    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      ops: { listSnippets: vi.fn(async () => []), saveSnippet: vi.fn(), deleteSnippet: vi.fn() },
      transfers: { sendQuickDrop },
      events: {
        subscribe: vi.fn(
          () =>
            new Promise<() => void>((r) => {
              resolveSub = r
            }),
        ),
        resyncSnapshot: vi.fn(async () => ({ generation: 1, connected: true })),
      },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease },
    } as unknown as PlatformAdapter)

    const Host = {
      components: { VApp: components.VApp, SshTerminalDrawer },
      template:
        '<VApp><SshTerminalDrawer ref="drawer" :model-value="true" tenant-id="t1" :targets="targets" /></VApp>',
      data() {
        return { targets: [{ id: 'd1', name: 'gpu-01', online: true }] }
      },
    }
    const wrapper = trackMount(
      mount(Host, {
        global: { plugins: [vuetify, i18n] },
        attachTo: document.body,
      }),
    )
    const drawer = wrapper.findComponent(SshTerminalDrawer)
    const vm = drawer.vm as unknown as {
      openHostTab: (target: { id: string; name: string; online: boolean }) => void
      onDropFiles: (ev: DragEvent) => Promise<void>
    }
    const store = usePlatformStore()

    vm.openHostTab({ id: 'd1', name: 'gpu-01', online: true })
    await flushPromises()
    expect(store.activeLeaseCounts.ssh_session_active).toBe(1)

    // Trigger file drop -> suspends inside ensureTransferProgressSubscription()!
    const dropPromise = vm.onDropFiles({
      dataTransfer: { files: [new File(['data'], 'job.py')] },
    } as unknown as DragEvent)
    await flushPromises()
    expect(resolveSub).toBeDefined()

    // Account reset occurs while subscription setup is pending!
    store.clearCloudCacheOnAccountChange({ signedOut: true })
    await flushPromises()
    expect(store.activeLeaseCounts.ssh_session_active).toBe(0)

    // Subscription setup resolves -> stale onDropFiles MUST abort without incrementing activeUploadCount!
    resolveSub(() => {})
    await dropPromise
    await flushPromises()

    expect(sendQuickDrop).not.toHaveBeenCalled()
    expect(store.activeLeaseCounts.ssh_session_active).toBe(0)
    expect(drawer.find('[data-testid="ssh-sftp-status"]').exists()).toBe(false)
  })
})

describe('Codex Audit A R6 — Final Closure of R5-P1-01..R5-P1-05', () => {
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
    vi.useRealTimers()
    setPlatformAdapterForTest(null)
    delete (globalThis as Record<string, unknown>).__TAURI__
    delete (globalThis as Record<string, unknown>).__MH_MAIN_INSTANCE_ID__
    vi.restoreAllMocks()
  })

  it('R5-P1-01: browser.ts and tauri.ts abort Quick Drop on account switch during async preparation and forward expected_auth_epoch across IPC', async () => {
    // 1. Browser inline file: account switches while awaiting `file.arrayBuffer()` -> MUST abort before HTTP POST!
    const postSpy = vi.spyOn(api, 'post').mockResolvedValue({
      ok: true,
      transfer_id: 'should-not-post',
      status: 'sending',
    })
    const browserAdapter = createBrowserAdapter('personal-web')
    let resolveFileBuf!: (buf: ArrayBuffer) => void
    const slowFile = new File(['account-a-secret'], 'secret.txt', { type: 'text/plain' })
    vi.spyOn(slowFile, 'arrayBuffer').mockImplementation(
      () =>
        new Promise<ArrayBuffer>((r) => {
          resolveFileBuf = r
        }),
    )
    const fileSendPromise = browserAdapter.transfers.sendQuickDrop({
      target_device_id: '222222222222222222222222',
      kind: 'file',
      file: slowFile,
    })
    await flushPromises()
    window.dispatchEvent(new CustomEvent('mh:account-cleared', { detail: { epoch: 2 } }))
    resolveFileBuf(new TextEncoder().encode('account-a-secret').buffer)
    await expect(fileSendPromise).rejects.toThrow(/Account session changed/i)
    expect(postSpy).not.toHaveBeenCalled()

    // 2. Browser text: account switches while awaiting SHA-256 digest -> MUST abort before HTTP POST!
    let resolveDigest!: (buf: ArrayBuffer) => void
    const digestSpy = vi.spyOn(crypto.subtle, 'digest').mockImplementation(
      () =>
        new Promise<ArrayBuffer>((r) => {
          resolveDigest = r
        }),
    )
    const textSendPromise = browserAdapter.transfers.sendQuickDrop({
      target_device_id: '222222222222222222222222',
      kind: 'text',
      text: 'account-a-note',
    })
    await flushPromises()
    window.dispatchEvent(new CustomEvent('mh:account-cleared', { detail: { epoch: 3 } }))
    resolveDigest(new Uint8Array(32).buffer)
    await expect(textSendPromise).rejects.toThrow(/Account session changed/i)
    expect(postSpy).not.toHaveBeenCalled()
    digestSpy.mockRestore()

    // 3. Tauri adapter: passes `expected_auth_epoch` on active epoch and aborts BEFORE IPC if epoch advances during preparation!
    const invokeCalls: Array<{ cmd: string; args?: Record<string, unknown> }> = []
    ;(globalThis as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: vi.fn(async (cmd: string, args?: Record<string, unknown>) => {
          invokeCalls.push({ cmd, args })
          if (cmd === 'cmd_quick_drop_send') {
            return { transfer_id: 'tr-tauri-7', status: 'sending', bytes_total: 4 }
          }
          return {}
        }),
      },
      event: { listen: vi.fn(async () => () => {}) },
    }
    const store = usePlatformStore()
    store.accountEpoch = 7
    const tauriAdapter = createTauriAdapter()

    const okResp = await tauriAdapter.transfers.sendQuickDrop({
      target_device_id: '222222222222222222222222',
      kind: 'text',
      text: 'ping',
    })
    expect(okResp.transfer_id).toBe('tr-tauri-7')
    expect(invokeCalls).toHaveLength(1)
    expect((invokeCalls[0].args?.req as Record<string, unknown>).expected_auth_epoch).toBe(7)

    // Now account epoch advances while reading dropped File bytes -> MUST abort BEFORE `cmd_quick_drop_send`!
    let resolveDesktopBuf!: (buf: ArrayBuffer) => void
    const desktopFile = new File(['old-acct'], 'drop.bin')
    vi.spyOn(desktopFile, 'arrayBuffer').mockImplementation(
      () =>
        new Promise<ArrayBuffer>((r) => {
          resolveDesktopBuf = r
        }),
    )
    const desktopSendP = tauriAdapter.transfers.sendQuickDrop({
      target_device_id: '222222222222222222222222',
      kind: 'file',
      file: desktopFile,
    })
    await flushPromises()
    store.clearCloudCacheOnAccountChange({ incomingEpoch: 8, signedOut: false })
    resolveDesktopBuf(new TextEncoder().encode('old-acct').buffer)
    await expect(desktopSendP).rejects.toThrow(/Account session changed/i)
    expect(invokeCalls).toHaveLength(1)

    // Explicit stale `expected_auth_epoch` in payload is also rejected immediately before IPC!
    await expect(
      tauriAdapter.transfers.sendQuickDrop({
        target_device_id: '222222222222222222222222',
        kind: 'text',
        text: 'stale',
        expected_auth_epoch: 6,
      } as never),
    ).rejects.toThrow(/Account session changed/i)
    expect(invokeCalls).toHaveLength(1)
  })

  it('R5-P1-02: platformStore merges multi-batch boot replay across async yields and recovers live hub_seq gaps via EventHub resync without stalling unsubscribed topics', async () => {
    const listeners = new Map<string, (ev: { payload: unknown }) => void>()
    let resolveMidReplayStatus!: (v: unknown) => void
    let statusCalls = 0
    let resyncCalls = 0

    const clipPayload = (seq: number) => ({
      hub_seq: seq,
      id: `clip-${seq}`,
      source_device_id: 'd1',
      source_device_name: 'mac',
      kind: 'text',
      preview: `p-${seq}`,
      size_bytes: 3,
      sha256: `s-${seq}`,
      created_at_ms: seq,
    })

    ;(globalThis as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: vi.fn(async (cmd: string) => {
          if (cmd === 'cmd_allocate_doc_gen') return 1
          if (cmd === 'cmd_status') {
            statusCalls += 1
            // Call 1 is initial boot connectivity; Call 2 is triggered by replaying seq=5 daemon-events!
            if (statusCalls === 2) {
              return new Promise((r) => {
                resolveMidReplayStatus = r
              })
            }
            return { service_running: true, enrolled: true, control_connected: true }
          }
          if (cmd === 'cmd_device_view') {
            return { available: true, status: { connected: true, overlay_ip: '100.64.0.1' }, peers: [] }
          }
          if (cmd === 'cmd_vpn_status') {
            return { running: false, gateway_mode: 'off', route_mode: 'rule' }
          }
          if (cmd === 'cmd_account_state') {
            return { mode: 'signedIn', auth_epoch: 1 }
          }
          if (cmd === 'cmd_window_ready') {
            return { instance_id: 1, state_revision: 1, route: null, actions: [] }
          }
          if (cmd === 'cmd_event_hub_subscribe') {
            resyncCalls += 1
            if (resyncCalls === 1) {
              // Boot snapshot has seq=5 (async daemon-events) and seq=7 (clipboard-sync).
              return {
                generation: 1,
                latest_seq: 7,
                connected: true,
                instance_id: 1,
                revisions: { status_rev: 1, vpn_rev: 0, sessions_rev: 0, config_rev: 0, update_rev: 0 },
                recent: [
                  {
                    seq: 5,
                    topic: 'meshharbor:daemon-events',
                    hub_gen: 1,
                    instance_id: 1,
                    timestamp_ms: 5,
                    payload: { status: true, revisions: { status_rev: 2 } },
                  },
                  {
                    seq: 7,
                    topic: 'meshharbor:clipboard-sync',
                    hub_gen: 1,
                    instance_id: 1,
                    timestamp_ms: 7,
                    payload: clipPayload(7),
                  },
                ],
              }
            }
            if (resyncCalls === 2) {
              // Live gap resync for missing seq=8 when seq=9 arrived out of order!
              return {
                generation: 2,
                latest_seq: 9,
                connected: true,
                instance_id: 1,
                revisions: { status_rev: 2, vpn_rev: 0, sessions_rev: 0, config_rev: 0, update_rev: 0 },
                recent: [
                  {
                    seq: 8,
                    topic: 'meshharbor:clipboard-sync',
                    hub_gen: 1,
                    instance_id: 1,
                    timestamp_ms: 8,
                    payload: clipPayload(8),
                  },
                  {
                    seq: 9,
                    topic: 'meshharbor:clipboard-sync',
                    hub_gen: 1,
                    instance_id: 1,
                    timestamp_ms: 9,
                    payload: clipPayload(9),
                  },
                ],
              }
            }
            // Live gap resync where seq=10 was an unsubscribed `rc-state` topic -> seq=11 MUST NOT stall!
            return {
              generation: 3,
              latest_seq: 11,
              connected: true,
              instance_id: 1,
              revisions: { status_rev: 2, vpn_rev: 0, sessions_rev: 0, config_rev: 0, update_rev: 0 },
              recent: [
                {
                  seq: 10,
                  topic: 'meshharbor:rc-state',
                  hub_gen: 2,
                  instance_id: 1,
                  timestamp_ms: 10,
                  payload: { state: 'connected' },
                },
                {
                  seq: 11,
                  topic: 'meshharbor:clipboard-sync',
                  hub_gen: 2,
                  instance_id: 1,
                  timestamp_ms: 11,
                  payload: clipPayload(11),
                },
              ],
            }
          }
          return {}
        }),
      },
      event: {
        listen: vi.fn(async (ev: string, cb: (e: { payload: unknown }) => void) => {
          listeners.set(ev, cb)
          return () => listeners.delete(ev)
        }),
      },
    }

    setPlatformAdapterForTest(createTauriAdapter())
    const store = usePlatformStore()
    const bootPromise = store.bootOfflineFirst()
    await flushPromises()

    // While seq=5 is awaiting cmd_status during boot replay, seq=6 arrives live into bootBufferedEvents!
    expect(resolveMidReplayStatus).toBeDefined()
    listeners.get('meshharbor:clipboard-sync')?.({ payload: clipPayload(6) })
    resolveMidReplayStatus({ service_running: true, enrolled: true, control_connected: true })
    await bootPromise

    // seq=6 MUST be processed strictly BEFORE seq=7 (clipboardHistory prepends newest -> [clip-7, clip-6])!
    expect(store.clipboardHistory.map((c) => c.id)).toEqual(['clip-7', 'clip-6'])
    expect(store.lastProcessedHubSeq).toBe(7)

    // Part B: Out-of-order live event seq=9 arrives before seq=8 -> triggers resync & delivers 8 then 9!
    listeners.get('meshharbor:clipboard-sync')?.({ payload: clipPayload(9) })
    await flushPromises()
    expect(resyncCalls).toBe(2)
    expect(store.clipboardHistory.map((c) => c.id)).toEqual(['clip-9', 'clip-8', 'clip-7', 'clip-6'])
    expect(store.lastProcessedHubSeq).toBe(9)

    // Part C: Gap caused by unsubscribed topic seq=10 (`rc-state`) triggers resync and cleanly delivers seq=11!
    listeners.get('meshharbor:clipboard-sync')?.({ payload: clipPayload(11) })
    await flushPromises()
    expect(resyncCalls).toBe(3)
    expect(store.clipboardHistory.map((c) => c.id)).toEqual([
      'clip-11',
      'clip-9',
      'clip-8',
      'clip-7',
      'clip-6',
    ])
    expect(store.lastProcessedHubSeq).toBe(11)
  })

  it('R5-P1-03: refreshDesktopAccountState routes authoritative auth_epoch advancement through clearCloudCacheOnAccountChange before auth-changed arrives', async () => {
    const listeners = new Map<string, (ev: { payload: unknown }) => void>()
    let currentAccountResp = { mode: 'signedIn', email: 'alice@example.com', auth_epoch: 5 }

    ;(globalThis as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: vi.fn(async (cmd: string) => {
          if (cmd === 'cmd_allocate_doc_gen') return 1
          if (cmd === 'cmd_status') return { service_running: true, enrolled: true, control_connected: true }
          if (cmd === 'cmd_device_view') {
            return { available: true, status: { connected: true, overlay_ip: '100.64.0.1' }, peers: [] }
          }
          if (cmd === 'cmd_vpn_status') return { running: false, gateway_mode: 'off', route_mode: 'rule' }
          if (cmd === 'cmd_account_state') return currentAccountResp
          if (cmd === 'cmd_event_hub_subscribe') {
            return { generation: 1, latest_seq: 0, connected: true, revisions: {}, recent: [] }
          }
          if (cmd === 'cmd_window_ready') {
            return { instance_id: 1, state_revision: 1, route: null, actions: [] }
          }
          return {}
        }),
      },
      event: {
        listen: vi.fn(async (ev: string, cb: (e: { payload: unknown }) => void) => {
          listeners.set(ev, cb)
          return () => listeners.delete(ev)
        }),
      },
    }

    setPlatformAdapterForTest(createTauriAdapter())
    const store = usePlatformStore()
    await store.bootOfflineFirst()
    expect(store.accountEpoch).toBe(5)
    expect(store.cloudSession).toBe('signed_in')

    // Populate Account A sensitive caches, pending Quick Drops, and an active transfer lease.
    store.clipboardHistory = [
      {
        id: 'clip-alice-1',
        source_device_id: 'd-alice',
        source_device_name: 'Alice Mac',
        kind: 'text',
        preview: 'alice secret token',
        size_bytes: 18,
        sha256: 'sha-a',
        created_at_ms: 100,
      },
    ]
    store.pendingQuickDrops = [
      {
        transfer_id: 'pend-alice-1',
        sender_device_id: 'd-alice',
        sender_device_name: 'Alice Mac',
        is_shared_device: false,
        kind: 'file',
        file_name: 'alice.key',
        bytes_total: 64,
        created_at_ms: 100,
      },
    ]
    const lease = store.beginQuickDropSubmission()
    store.registerQuickDropTransfer('tr-alice-1', 'sending', null, lease)
    expect(store.activeLeaseCounts.quick_drop_active).toBe(1)

    const clearedEvents: Array<{ epoch?: number; signedOut?: boolean }> = []
    const onCleared = (ev: Event) => {
      clearedEvents.push((ev as CustomEvent<{ epoch?: number; signedOut?: boolean }>).detail)
    }
    window.addEventListener('mh:account-cleared', onCleared)
    try {
      // Account B replaces Account A and `refreshDesktopAccountState()` observes epoch 6
      // BEFORE the corresponding `meshharbor:auth-changed` event arrives!
      currentAccountResp = { mode: 'signedIn', email: 'bob@example.com', auth_epoch: 6 }
      await store.refreshDesktopAccountState()

      expect(store.accountEpoch).toBe(6)
      expect(store.cloudSession).toBe('signed_in')
      expect(store.clipboardHistory).toEqual([])
      expect(store.pendingQuickDrops).toEqual([])
      expect(store.activeLeaseCounts.quick_drop_active).toBe(0)
      expect(clearedEvents).toEqual([{ epoch: 6, signedOut: false }])

      // Subsequent same-epoch `auth-changed` event must keep caches clean and stay signed_in.
      listeners.get('meshharbor:auth-changed')?.({
        payload: { auth_epoch: 6, signed_out: false, mode: 'signedIn' },
      })
      await flushPromises()
      expect(store.clipboardHistory).toEqual([])
      expect(store.pendingQuickDrops).toEqual([])
      expect(store.activeLeaseCounts.quick_drop_active).toBe(0)
      expect(store.cloudSession).toBe('signed_in')
    } finally {
      window.removeEventListener('mh:account-cleared', onCleared)
    }
  })

  it('R5-P1-04: AlertsView closes creation dialog and resets all scope-dependent draft fields, busy, and error states on scope change', async () => {
    const auth = useAuthStore()
    auth.user = { id: 'u-admin', is_platform_admin: true } as never
    auth.platformActive = true
    auth.platformAccess = {
      is_platform_admin: true,
      active: true,
      trusted_workspace: true,
      tenant_id: '111111111111111111111111',
      expires_at: null,
    } as never

    vi.spyOn(api, 'get').mockResolvedValue({ rules: [], events: [] })
    const postSpy = vi.spyOn(api, 'post').mockResolvedValue({
      id: 'rule-bob-new',
      name: 'Bob Rule',
      kind: 'device_offline',
      enabled: true,
      cooldown_secs: 300,
    })

    mockRoute.query = { user_id: 'u-alice', agent_id: 'ag-alice-1' }
    const wrapper = trackMount(
      mount(AlertsView, {
        props: { tenantId: '111111111111111111111111' },
        global: { plugins: [vuetify, i18n] },
        attachTo: document.body,
      }),
    )
    await flushPromises()

    const vm = wrapper.vm as unknown as {
      dialogOpen: boolean
      creating: boolean
      error: string
      draft: {
        name: string
        kind: string
        threshold: number | null
        cooldown_secs: number
        owner_user_id: string | null
        agent_id: string | null
      }
    }

    // Open creation dialog under Account A / Agent A and populate custom draft fields + error
    await wrapper.find('[data-testid="alerts-add-rule-btn"]').trigger('click')
    await flushPromises()
    expect(vm.dialogOpen).toBe(true)
    expect(vm.draft.owner_user_id).toBe('u-alice')
    expect(vm.draft.agent_id).toBe('ag-alice-1')

    vm.draft.name = 'Alice High Temp'
    vm.draft.kind = 'gpu_temp_high'
    vm.draft.threshold = 92
    vm.draft.cooldown_secs = 60
    vm.error = 'Prior scope error'

    // Switch scope to Account B / Agent B while dialog is open!
    mockRoute.query = { user_id: 'u-bob', agent_id: 'ag-bob-2' }
    await flushPromises()

    // Dialog MUST close and ALL draft fields + error/busy states MUST reset immediately!
    expect(vm.dialogOpen).toBe(false)
    expect(vm.creating).toBe(false)
    expect(vm.error).toBe('')
    expect(vm.draft.name).toBe('')
    expect(vm.draft.kind).toBe('device_offline')
    expect(vm.draft.threshold).toBe(85)
    expect(vm.draft.cooldown_secs).toBe(300)
    expect(vm.draft.owner_user_id).toBeNull()
    expect(vm.draft.agent_id).toBeNull()

    // Re-opening dialog under Account B initializes strictly to Bob's scope, NEVER Alice's!
    await wrapper.find('[data-testid="alerts-add-rule-btn"]').trigger('click')
    await flushPromises()
    expect(vm.dialogOpen).toBe(true)
    expect(vm.draft.owner_user_id).toBe('u-bob')
    expect(vm.draft.agent_id).toBe('ag-bob-2')

    vm.draft.name = 'Bob Rule'
    await flushPromises()
    const saveBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="alert-draft-save"]')
    saveBtn?.click()
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith(
      '/platform/alerts/rules',
      expect.objectContaining({
        name: 'Bob Rule',
        owner_user_id: 'u-bob',
        agent_id: 'ag-bob-2',
      }),
    )
  })

  it('R5-P1-05: TemporaryDevicesSection invalidates createSeq, closes creation & conversion dialogs, clears invitation credentials & selections, and resets busy/error on same-tenant scope changes', async () => {
    // 1. Direct TemporaryDevicesSection mount (same tenantId, NO parent component remount!)
    vi.spyOn(api, 'get').mockImplementation(async (path: string) => {
      if (path.includes('/device-invite')) return { items: [], active_count: 0 }
      return []
    })
    let resolveStaleCreate!: (v: unknown) => void
    vi.spyOn(api, 'post').mockImplementation((path: string) => {
      if (path.endsWith('/device-invite')) {
        return new Promise((r) => {
          resolveStaleCreate = r
        })
      }
      return Promise.resolve({})
    })

    const wrapper = trackMount(
      mount(TemporaryDevicesSection, {
        props: {
          tenantId: '111111111111111111111111',
          superAdmin: true,
          accountScope: 'account',
          userId: 'u-alice',
          agentId: null,
        },
        global: { plugins: [vuetify, i18n] },
        attachTo: document.body,
      }),
    )
    await flushPromises()

    const vm = wrapper.vm as unknown as {
      createOpen: boolean
      created: { code: string } | null
      convertOpen: boolean
      convertDone: string | null
      convertForm: { agents: string[]; roles: string[]; amount: number; unit: string }
      busy: boolean
      formError: string | null
      openCreate: () => void
      create: () => Promise<void>
      openConvert: () => void
    }

    // Start an in-flight invitation creation under Account A (`u-alice`)
    vm.openCreate()
    await flushPromises()
    expect(vm.createOpen).toBe(true)
    const pendingCreateP = vm.create()
    await flushPromises()
    expect(vm.busy).toBe(true)

    // Switch same-tenant scope to Account B (`u-bob`) BEFORE creation resolves!
    await wrapper.setProps({ userId: 'u-bob' })
    await flushPromises()

    expect(vm.createOpen).toBe(false)
    expect(vm.busy).toBe(false)
    expect(vm.created).toBeNull()
    expect(vm.formError).toBeNull()

    // Prior-scope creation response arrives -> `createSeq` invalidation MUST prevent populating `created`!
    resolveStaleCreate({
      id: 'inv-alice-leaked',
      inviter_user_id: 'u-alice',
      label: 'Alice Invite',
      allow_role_ids: [],
      state: 'open',
      access_until_ms: Date.now() + 3600_000,
      created_at_ms: Date.now(),
      redeemed_at_ms: null,
      agent_id: null,
      device_name: null,
      device_os: null,
      ended_at_ms: null,
      end_reason: null,
      ended_by: null,
      converted: false,
      renewals: [],
      code: '9999-8888',
      join_command: 'mh join 9999-8888',
    })
    await pendingCreateP
    await flushPromises()
    expect(vm.created).toBeNull()
    expect(vm.createOpen).toBe(false)
    expect(document.body.querySelector('[data-testid="temp-code"]')).toBeNull()

    // Populate BOTH already-generated credentials AND active conversion selections + busy/error,
    // then switch agentId within the same tenant + account!
    vm.openCreate()
    vm.created = { code: '1234-5678' }
    vm.openConvert()
    vm.convertForm.agents = ['ag-bob-1']
    vm.convertForm.roles = ['role-ops']
    vm.convertDone = 'Converted 1 device'
    vm.formError = 'Conversion warning'
    vm.busy = true
    await flushPromises()

    await wrapper.setProps({ agentId: 'ag-bob-2' })
    await flushPromises()

    expect(vm.createOpen).toBe(false)
    expect(vm.created).toBeNull()
    expect(vm.convertOpen).toBe(false)
    expect(vm.convertForm.agents).toEqual([])
    expect(vm.convertForm.roles).toEqual([])
    expect(vm.convertDone).toBeNull()
    expect(vm.formError).toBeNull()
    expect(vm.busy).toBe(false)

    // 2. SharingInvitationsView re-keys TemporaryDevicesSection on same-tenant account/agent transitions!
    const auth = useAuthStore()
    auth.user = { id: 'u-admin', is_platform_admin: true } as never
    auth.platformActive = true
    auth.platformAccess = {
      is_platform_admin: true,
      active: true,
      trusted_workspace: true,
      tenant_id: '111111111111111111111111',
      expires_at: null,
    } as never
    const tenantStore = useTenantStore()
    tenantStore.current = { id: '111111111111111111111111', name: 'Home', slug: 'home' } as never
    tenantStore.isOwner = true
    tenantStore.myPermissionsTenantId = '111111111111111111111111'
    const caps = useCapabilitiesStore()
    caps.modules = ['fleet', 'network'] as never

    mockRoute.query = { tab: 'invitations', user_id: 'u-alice' }
    const sharingWrapper = trackMount(
      mount(SharingInvitationsView, {
        global: {
          plugins: [vuetify, i18n],
          stubs: {
            DeviceSharesView: { template: '<div />' },
            SuperAdminScopeBar: { template: '<div />' },
          },
        },
        attachTo: document.body,
      }),
    )
    await flushPromises()
    const tempBefore = sharingWrapper.findComponent(TemporaryDevicesSection)
    const tempVmBefore = tempBefore.vm as unknown as {
      convertOpen: boolean
      convertForm: { agents: string[] }
      openConvert: () => void
    }
    tempVmBefore.openConvert()
    tempVmBefore.convertForm.agents = ['ag-alice-1']
    await flushPromises()
    expect(tempVmBefore.convertOpen).toBe(true)

    mockRoute.query = { tab: 'invitations', user_id: 'u-bob', agent_id: 'ag-bob-9' }
    await flushPromises()
    const tempAfter = sharingWrapper.findComponent(TemporaryDevicesSection)
    const tempVmAfter = tempAfter.vm as unknown as {
      convertOpen: boolean
      convertForm: { agents: string[] }
      createOpen: boolean
      created: unknown
    }
    expect(tempVmAfter.convertOpen).toBe(false)
    expect(tempVmAfter.convertForm.agents).toEqual([])
    expect(tempVmAfter.createOpen).toBe(false)
    expect(tempVmAfter.created).toBeNull()
  })
})

describe('Codex Audit A R7 — Final Closure of R5-P1-02, R5-P1-03, R5-P1-04', () => {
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
    vi.useRealTimers()
    setPlatformAdapterForTest(null)
    delete (globalThis as Record<string, unknown>).__TAURI__
    delete (globalThis as Record<string, unknown>).__MH_MAIN_INSTANCE_ID__
    vi.restoreAllMocks()
  })

  it('R5-P1-02 (R7): failed resyncSnapshot never advances resyncClearedUpToSeq, keeps delayed lower-sequence events accepted, and retries cleanly', async () => {
    vi.useFakeTimers()
    const listeners = new Map<string, (ev: { payload: unknown }) => void>()
    let resyncCalls = 0

    const clipPayload = (seq: number) => ({
      hub_seq: seq,
      id: `clip-${seq}`,
      source_device_id: 'd1',
      source_device_name: 'mac',
      kind: 'text',
      preview: `p-${seq}`,
      size_bytes: 3,
      sha256: `s-${seq}`,
      created_at_ms: seq,
    })

    ;(globalThis as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: vi.fn(async (cmd: string) => {
          if (cmd === 'cmd_allocate_doc_gen') return 1
          if (cmd === 'cmd_status') {
            return { service_running: true, enrolled: true, control_connected: true }
          }
          if (cmd === 'cmd_device_view') {
            return { available: true, status: { connected: true, overlay_ip: '100.64.0.1' }, peers: [] }
          }
          if (cmd === 'cmd_vpn_status') {
            return { running: false, gateway_mode: 'off', route_mode: 'rule' }
          }
          if (cmd === 'cmd_account_state') {
            return { mode: 'signedIn', auth_epoch: 1 }
          }
          if (cmd === 'cmd_window_ready') {
            return { instance_id: 1, state_revision: 1, route: null, actions: [] }
          }
          if (cmd === 'cmd_event_hub_subscribe') {
            resyncCalls += 1
            if (resyncCalls === 1) {
              return {
                generation: 1,
                latest_seq: 7,
                connected: true,
                instance_id: 1,
                revisions: { status_rev: 1, vpn_rev: 0, sessions_rev: 0, config_rev: 0, update_rev: 0 },
                recent: [
                  {
                    seq: 7,
                    topic: 'meshharbor:clipboard-sync',
                    hub_gen: 1,
                    instance_id: 1,
                    timestamp_ms: 7,
                    payload: clipPayload(7),
                  },
                ],
              }
            }
            if (resyncCalls === 2 || resyncCalls === 3) {
              // Simulate transient IPC / daemon failure during live-gap resync!
              throw new Error('transient eventhub resync failure')
            }
            // Retry succeeds and confirms seq=10 was an unsubscribed topic (`rc-state`)!
            return {
              generation: 2,
              latest_seq: 11,
              connected: true,
              instance_id: 1,
              revisions: { status_rev: 1, vpn_rev: 0, sessions_rev: 0, config_rev: 0, update_rev: 0 },
              recent: [
                {
                  seq: 10,
                  topic: 'meshharbor:rc-state',
                  hub_gen: 2,
                  instance_id: 1,
                  timestamp_ms: 10,
                  payload: { state: 'connected' },
                },
                {
                  seq: 11,
                  topic: 'meshharbor:clipboard-sync',
                  hub_gen: 2,
                  instance_id: 1,
                  timestamp_ms: 11,
                  payload: clipPayload(11),
                },
              ],
            }
          }
          return {}
        }),
      },
      event: {
        listen: vi.fn(async (ev: string, cb: (e: { payload: unknown }) => void) => {
          listeners.set(ev, cb)
          return () => listeners.delete(ev)
        }),
      },
    }

    setPlatformAdapterForTest(createTauriAdapter())
    const store = usePlatformStore()
    await store.bootOfflineFirst()
    expect(store.lastProcessedHubSeq).toBe(7)
    expect(store.clipboardHistory.map((c) => c.id)).toEqual(['clip-7'])

    // 1. Out-of-order seq=9 arrives -> triggers resync #2 which FAILS!
    // MUST NOT advance `resyncClearedUpToSeq` or drain seq=9 past unresolved missing seq=8!
    listeners.get('meshharbor:clipboard-sync')?.({ payload: clipPayload(9) })
    await flushPromises()
    expect(resyncCalls).toBe(2)
    expect(store.lastProcessedHubSeq).toBe(7)
    expect(store.clipboardHistory.map((c) => c.id)).toEqual(['clip-7'])

    // 2. Delayed missing seq=8 arrives -> MUST be processed cleanly BEFORE seq=9 (NEVER discarded)!
    listeners.get('meshharbor:clipboard-sync')?.({ payload: clipPayload(8) })
    await flushPromises()
    expect(store.lastProcessedHubSeq).toBe(9)
    expect(store.clipboardHistory.map((c) => c.id)).toEqual(['clip-9', 'clip-8', 'clip-7'])

    // 3. Unresolved gap (seq=11 arrives, seq=10 was unsubscribed) whose first resync #3 fails ->
    // stays held at seq=9, then scheduled retry #4 succeeds and drains seq=11 cleanly!
    listeners.get('meshharbor:clipboard-sync')?.({ payload: clipPayload(11) })
    await flushPromises()
    expect(resyncCalls).toBe(3)
    expect(store.lastProcessedHubSeq).toBe(9)
    expect(store.clipboardHistory.map((c) => c.id)).toEqual(['clip-9', 'clip-8', 'clip-7'])

    await vi.advanceTimersByTimeAsync(1000)
    await flushPromises()
    expect(resyncCalls).toBe(4)
    expect(store.lastProcessedHubSeq).toBe(11)
    expect(store.clipboardHistory.map((c) => c.id)).toEqual([
      'clip-11',
      'clip-9',
      'clip-8',
      'clip-7',
    ])
  })

  it('R5-P1-03 (R7): failed account refresh transitioning to signed_out and authoritative same-epoch signed_out/reauth_required always purge clipboard, QuickDrop, and leases', async () => {
    const listeners = new Map<string, (ev: { payload: unknown }) => void>()
    let failAccountState = false

    ;(globalThis as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: vi.fn(async (cmd: string) => {
          if (cmd === 'cmd_allocate_doc_gen') return 1
          if (cmd === 'cmd_status') {
            return { service_running: true, enrolled: true, control_connected: true }
          }
          if (cmd === 'cmd_device_view') {
            return { available: true, status: { connected: true, overlay_ip: '100.64.0.1' }, peers: [] }
          }
          if (cmd === 'cmd_vpn_status') {
            return { running: false, gateway_mode: 'off', route_mode: 'rule' }
          }
          if (cmd === 'cmd_account_state') {
            if (failAccountState) {
              throw new Error('account state IPC failed')
            }
            return { mode: 'signedIn', email: 'alice@example.com', auth_epoch: 5 }
          }
          if (cmd === 'cmd_event_hub_subscribe') {
            return { generation: 1, latest_seq: 0, connected: true, revisions: {}, recent: [] }
          }
          if (cmd === 'cmd_window_ready') {
            return { instance_id: 1, state_revision: 1, route: null, actions: [] }
          }
          return {}
        }),
      },
      event: {
        listen: vi.fn(async (ev: string, cb: (e: { payload: unknown }) => void) => {
          listeners.set(ev, cb)
          return () => listeners.delete(ev)
        }),
      },
    }

    setPlatformAdapterForTest(createTauriAdapter())
    const store = usePlatformStore()
    await store.bootOfflineFirst()
    expect(store.accountEpoch).toBe(5)
    expect(store.cloudSession).toBe('signed_in')

    const populateSensitiveCloudState = (suffix: string) => {
      store.clipboardHistory = [
        {
          id: `clip-alice-${suffix}`,
          source_device_id: 'd-alice',
          source_device_name: 'Alice Mac',
          kind: 'text',
          preview: `secret-${suffix}`,
          size_bytes: 12,
          sha256: `sha-${suffix}`,
          created_at_ms: 100,
        },
      ]
      store.pendingQuickDrops = [
        {
          transfer_id: `pend-alice-${suffix}`,
          sender_device_id: 'd-alice',
          sender_device_name: 'Alice Mac',
          is_shared_device: false,
          kind: 'file',
          file_name: `secret-${suffix}.key`,
          bytes_total: 64,
          created_at_ms: 100,
        },
      ]
      const lease = store.beginQuickDropSubmission()
      store.registerQuickDropTransfer(`tr-alice-${suffix}`, 'sending', null, lease)
    }

    const clearedEvents: Array<{ epoch?: number; signedOut?: boolean }> = []
    const onCleared = (ev: Event) => {
      clearedEvents.push((ev as CustomEvent<{ epoch?: number; signedOut?: boolean }>).detail)
    }
    window.addEventListener('mh:account-cleared', onCleared)
    try {
      // 1. Failed account refresh transitions signed_in -> signed_out AND immediately clears caches!
      populateSensitiveCloudState('1')
      expect(store.activeLeaseCounts.quick_drop_active).toBe(1)

      failAccountState = true
      await store.refreshDesktopAccountState()

      expect(store.cloudSession).toBe('signed_out')
      expect(store.accountEpoch).toBe(5)
      expect(store.clipboardHistory).toEqual([])
      expect(store.pendingQuickDrops).toEqual([])
      expect(store.activeLeaseCounts.quick_drop_active).toBe(0)
      expect(clearedEvents).toEqual([{ epoch: 5, signedOut: true }])

      // 2. Even if cached cloud state is populated while already `signed_out` at epoch 5
      // (e.g., late clipboard-sync / Quick Drop before authoritative sign-out), authoritative
      // same-epoch `signed_out` MUST still invoke `clearCloudCacheOnAccountChange()`!
      populateSensitiveCloudState('2')
      expect(store.cloudSession).toBe('signed_out')
      expect(store.clipboardHistory).toHaveLength(1)
      expect(store.pendingQuickDrops).toHaveLength(1)
      expect(store.activeLeaseCounts.quick_drop_active).toBe(1)

      listeners.get('meshharbor:auth-changed')?.({
        payload: { auth_epoch: 5, signed_out: true, mode: 'signedOut' },
      })
      await flushPromises()

      expect(store.accountEpoch).toBe(5)
      expect(store.cloudSession).toBe('signed_out')
      expect(store.clipboardHistory).toEqual([])
      expect(store.pendingQuickDrops).toEqual([])
      expect(store.activeLeaseCounts.quick_drop_active).toBe(0)
      expect(clearedEvents).toHaveLength(2)

      // 3. Authoritative same-epoch `reauth_required` also purges any residual cache!
      listeners.get('meshharbor:auth-changed')?.({
        payload: { auth_epoch: 5, signed_out: false, mode: 'reauth_required' },
      })
      await flushPromises()
      expect(store.cloudSession).toBe('reauth_required')

      populateSensitiveCloudState('3')
      listeners.get('meshharbor:auth-changed')?.({
        payload: { auth_epoch: 5, signed_out: false, mode: 'reauth_required' },
      })
      await flushPromises()

      expect(store.cloudSession).toBe('reauth_required')
      expect(store.clipboardHistory).toEqual([])
      expect(store.pendingQuickDrops).toEqual([])
      expect(store.activeLeaseCounts.quick_drop_active).toBe(0)
    } finally {
      window.removeEventListener('mh:account-cleared', onCleared)
    }
  })

  it('R5-P1-04 (R7): AlertsView clears creating after same-scope refresh during pending createRule so subsequent creations remain enabled', async () => {
    const auth = useAuthStore()
    auth.user = { id: 'u-admin', is_platform_admin: true } as never
    auth.platformActive = true
    auth.platformAccess = {
      is_platform_admin: true,
      active: true,
      trusted_workspace: true,
      tenant_id: '111111111111111111111111',
      expires_at: null,
    } as never

    let getCalls = 0
    vi.spyOn(api, 'get').mockImplementation(async (path: string) => {
      getCalls += 1
      if (path.startsWith('/platform/alerts/rules')) {
        return { rules: [] }
      }
      return { events: [] }
    })

    let resolveFirstCreate!: (v: unknown) => void
    let postCall = 0
    const postSpy = vi.spyOn(api, 'post').mockImplementation((_path, body) => {
      postCall += 1
      if (postCall === 1) {
        return new Promise((r) => {
          resolveFirstCreate = r
        })
      }
      const b = body as { name: string }
      return Promise.resolve({
        id: `rule-${postCall}`,
        name: b.name,
        kind: 'device_offline',
        enabled: true,
        cooldown_secs: 300,
      })
    })

    mockRoute.query = { user_id: 'u-alice', agent_id: 'ag-alice-1' }
    const wrapper = trackMount(
      mount(AlertsView, {
        props: { tenantId: '111111111111111111111111' },
        global: { plugins: [vuetify, i18n] },
        attachTo: document.body,
      }),
    )
    await flushPromises()
    const initialGetCalls = getCalls
    expect(initialGetCalls).toBeGreaterThanOrEqual(2)

    const vm = wrapper.vm as unknown as {
      dialogOpen: boolean
      creating: boolean
      rules: Array<{ id: string; name: string }>
      draft: { name: string }
    }

    // 1. Open dialog and start createRule() -> creating becomes true while POST is pending.
    await wrapper.find('[data-testid="alerts-add-rule-btn"]').trigger('click')
    await flushPromises()
    vm.draft.name = 'First Alert Rule'
    await flushPromises()

    const saveBtn1 = document.body.querySelector<HTMLButtonElement>('[data-testid="alert-draft-save"]')
    expect(saveBtn1).not.toBeNull()
    saveBtn1!.click()
    await flushPromises()
    expect(vm.creating).toBe(true)
    expect(postSpy).toHaveBeenCalledTimes(1)

    // 2. Close dialog and trigger a same-scope refresh (bumps loadGen) while createRule is pending!
    vm.dialogOpen = false
    await flushPromises()
    const refreshBtn = wrapper
      .findAll('button')
      .find((b) => b.text().toLowerCase().includes('refresh'))
    expect(refreshBtn).toBeDefined()
    await refreshBtn!.trigger('click')
    await flushPromises()
    expect(getCalls).toBeGreaterThan(initialGetCalls)
    expect(vm.creating).toBe(true)

    // 3. Pending createRule resolves -> MUST reset creating to false and append the created rule!
    resolveFirstCreate({
      id: 'rule-1',
      name: 'First Alert Rule',
      kind: 'device_offline',
      enabled: true,
      cooldown_secs: 300,
    })
    await flushPromises()

    expect(vm.creating).toBe(false)
    expect(vm.rules.map((r) => r.id)).toEqual(['rule-1'])

    // 4. Subsequent rule creation MUST remain enabled and succeed cleanly!
    await wrapper.find('[data-testid="alerts-add-rule-btn"]').trigger('click')
    await flushPromises()
    vm.draft.name = 'Second Alert Rule'
    await flushPromises()

    const saveBtn2 = document.body.querySelector<HTMLButtonElement>('[data-testid="alert-draft-save"]')
    expect(saveBtn2).not.toBeNull()
    expect(saveBtn2!.disabled).toBe(false)
    saveBtn2!.click()
    await flushPromises()

    expect(postSpy).toHaveBeenCalledTimes(2)
    expect(vm.creating).toBe(false)
    expect(vm.rules.map((r) => r.id)).toEqual(['rule-1', 'rule-2'])
  })
})
