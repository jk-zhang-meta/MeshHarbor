// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { mount } from '@vue/test-utils'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { createI18n } from 'vue-i18n'
import en from '@/locales/en.json'
import { createTauriAdapter } from '@/platform/tauri'
import { setPlatformAdapterForTest, type PlatformAdapter } from '@/platform'
import { usePlatformStore } from '@/stores/platform'
import { vpnApi } from '@/api/vpn'
import DeviceVpnPanelView from '@/views/vpn/DeviceVpnPanelView.vue'
// @ts-expect-error ESM script without .d.ts declaration
import { verifyDesktopBundle } from '../../../scripts/verify-desktop-bundle.mjs'

vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return {
    ...actual,
    useRoute: () => ({
      params: { tenantId: '111111111111111111111111', agentId: '222222222222222222222222' },
      query: {},
    }),
    useRouter: () => ({
      back: vi.fn(),
      push: vi.fn(),
      replace: vi.fn(),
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
})

const vuetify = createVuetify({ components, directives })
const i18n = createI18n({ legacy: false, locale: 'en', messages: { en } })

describe('Route-B PlatformAdapter, 5-Axis Offline Boot, EventHub Fencing & Zero-Iframe Desktop', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
  })

  afterEach(() => {
    setPlatformAdapterForTest(null)
    delete (globalThis as Record<string, unknown>).__TAURI__
    delete (globalThis as Record<string, unknown>).__MH_MAIN_INSTANCE_ID__
  })

  it('rejects stale-generation and wrong-instance EventHub events after WebView recreation', async () => {
    let listener: ((ev: { payload: Record<string, unknown> }) => void) | null = null
    ;(globalThis as Record<string, unknown>).__MH_MAIN_INSTANCE_ID__ = 4
    ;(globalThis as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: vi.fn(async (cmd: string) => {
          if (cmd === 'cmd_event_hub_subscribe') return { generation: 10, connected: true }
          return {}
        }),
      },
      event: {
        listen: vi.fn(async (_name: string, cb: (ev: { payload: Record<string, unknown> }) => void) => {
          listener = cb
          return () => {}
        }),
      },
    }

    const adapter = createTauriAdapter()
    await adapter.events.resyncSnapshot()

    const received: unknown[] = []
    await adapter.events.subscribe('daemon-events', (p) => received.push(p))

    expect(listener).not.toBeNull()
    // Stale hub_gen (< 10) must be dropped
    listener!({ payload: { hub_gen: 9, instance_id: 4, vpn: true } })
    // Wrong WebView instance_id (!= 4) must be dropped
    listener!({ payload: { hub_gen: 10, instance_id: 3, vpn: true } })
    // Fresh matching event must pass
    listener!({ payload: { hub_gen: 10, instance_id: 4, vpn: true } })

    expect(received).toHaveLength(1)
    expect(received[0]).toMatchObject({ hub_gen: 10, instance_id: 4, vpn: true })
  })

  it('boots Desktop offline-first across all 5 independent state axes and clears cloud cache on logout', async () => {
    const setLease = vi.fn()
    const fakeDesktopAdapter = {
      runtime: 'desktop',
      buildTarget: 'desktop',
      localDaemon: {
        getStatus: vi.fn(async () => ({
          running: true,
          enrolled: true,
          personal_enrolled: true,
          is_guest: false,
          connected: false, // Offline!
        })),
        getAccountState: vi.fn(async () => ({
          mode: 'signed_in',
          email: 'alice@example.com',
          server_url: 'https://mesh.example.com',
        })),
        signOut: vi.fn(async () => {}),
      },
      localVpn: {
        getSnapshot: vi.fn(async () => ({
          running: true,
          gateway_mode: 'proxy' as const,
          route_mode: 'rule' as const,
          system_proxy: true,
          tun_enabled: false,
          core_engine: 'mihomo',
          core_version: '1.19.0',
          core_installed: true,
          up_bps: 0,
          down_bps: 0,
          upload_total: 0,
          download_total: 0,
          revision: 1,
          revision_epoch: 1,
          groups: [],
          nodes: {},
          subscriptions: [],
          active_subscription_id: 'auto',
        })),
      },
      events: {
        subscribe: vi.fn(async () => () => {}),
        resyncSnapshot: vi.fn(async () => ({ generation: 1, connected: true })),
      },
      lifecycle: {
        reportReady: vi.fn(async () => ({
          instance_id: 1,
          state_revision: 1,
          route: null,
          actions: [],
        })),
        reportRoute: vi.fn(),
        setLease,
      },
    } as unknown as PlatformAdapter

    setPlatformAdapterForTest(fakeDesktopAdapter)
    const store = usePlatformStore()
    await store.bootOfflineFirst()

    // Local daemon + local Mihomo VPN are READY even while Cloud ControlPlane is OFFLINE
    expect(store.axes.localDaemon).toBe('ready')
    expect(store.axes.vpnEngine).toBe('proxy')
    expect(store.axes.controlPlane).toBe('offline')
    expect(store.axes.cloudSession).toBe('offline_cached')
    expect(store.isOfflineLocalMode).toBe(true)

    // Lease acquire/release forwards to WindowMgr eviction guard
    const release = store.acquireUiLease('ssh_session_active')
    expect(setLease).toHaveBeenCalledWith('ssh_session_active', true, expect.any(Number))
    release()
    expect(setLease).toHaveBeenCalledWith('ssh_session_active', false, expect.any(Number))

    // Account switch / logout clears all cloud caches and emits mh:account-cleared
    store.clipboardHistory = [
      {
        id: 'c1',
        source_device_id: 'd1',
        source_device_name: 'mac',
        kind: 'text',
        preview: 'secret',
        size_bytes: 6,
        sha256: 'abc',
        created_at_ms: 1,
      },
    ]
    const clearedSpy = vi.fn()
    window.addEventListener('mh:account-cleared', clearedSpy)
    store.clearCloudCacheOnAccountChange()
    window.removeEventListener('mh:account-cleared', clearedSpy)

    expect(store.axes.cloudSession).toBe('signed_out')
    expect(store.clipboardHistory).toEqual([])
    expect(clearedSpy).toHaveBeenCalledTimes(1)
  })

  it('renders DeviceVpnPanelView with ZERO iframes in Desktop runtime (Codex P0 #3)', async () => {
    vi.spyOn(vpnApi, 'getDevicePanelMeta').mockResolvedValue({
      tenant_id: '111111111111111111111111',
      agent_id: '222222222222222222222222',
      agent_name: 'Workstation',
      online: true,
      os: 'macos',
      version: '8.0.0',
      supports_local_panel: true,
      can_update: false,
      panel_block_reason: null,
      exit_scope_ids: [],
    } as unknown as Awaited<ReturnType<typeof vpnApi.getDevicePanelMeta>>)

    const fakeDesktopAdapter = {
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getRemoteSnapshot: vi.fn(async () => ({
          running: true,
          gateway_mode: 'tun' as const,
          route_mode: 'rule' as const,
          system_proxy: false,
          tun_enabled: true,
          core_engine: 'mihomo',
          core_version: '1.19.0',
          core_installed: true,
          up_bps: 1024,
          down_bps: 4096,
          upload_total: 10_000,
          download_total: 50_000,
          revision: 7,
          revision_epoch: 1,
          groups: [{ name: 'Proxy', type: 'Selector', now: 'HK-01', all: ['HK-01'], editable: true }],
          nodes: { 'HK-01': { name: 'HK-01', type: 'Vless', delay_ms: 28 } },
          subscriptions: [],
          active_subscription_id: 'auto',
        })),
        sendRemoteCommand: vi.fn(async () => ({ ok: true, revision: 8, revision_epoch: 1 })),
        getAppRules: vi.fn(async () => ({ rules: [] })),
      },
      lifecycle: {
        reportReady: vi.fn(async () => null),
        reportRoute: vi.fn(),
        setLease: vi.fn(),
      },
    } as unknown as PlatformAdapter
    setPlatformAdapterForTest(fakeDesktopAdapter)

    const wrapper = mount(DeviceVpnPanelView, {
      global: { plugins: [vuetify, i18n] },
    })
    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="metacube-vpn-workspace"]').exists()).toBe(true)
    })
    // Security invariant: ZERO iframe elements exist anywhere in Desktop remote VPN panel
    expect(wrapper.find('iframe').exists()).toBe(false)
    expect(wrapper.find('[data-testid="device-vpn-iframe"]').exists()).toBe(false)
  })

  it('desktop bundle verifier passes clean builds and fails closed on super-admin leaks', () => {
    const dir = mkdtempSync(join(tmpdir(), 'mh-desktop-bundle-test-'))
    try {
      writeFileSync(join(dir, 'index.html'), '<!doctype html><script src="/assets/app.js"></script>')
      writeFileSync(join(dir, 'app.js'), 'export const ok = "MeshHarbor Desktop";')
      expect(verifyDesktopBundle(dir).ok).toBe(true)

      // Injecting ANY forbidden super-admin marker must fail closed!
      writeFileSync(join(dir, 'leak.js'), 'const x = "/api/platform/clipboard";')
      const bad = verifyDesktopBundle(dir)
      expect(bad.ok).toBe(false)
      expect(
        bad.violations.some((v: { file: string; marker: string }) => v.marker === '/api/platform/clipboard'),
      ).toBe(true)

      // Placeholder blank HTML without script/assets must fail closed!
      const blankDir = mkdtempSync(join(tmpdir(), 'mh-desktop-blank-test-'))
      try {
        writeFileSync(join(blankDir, 'index.html'), '<!doctype html><html><body><div id="app"></div></body></html>')
        const blank = verifyDesktopBundle(blankDir)
        expect(blank.ok).toBe(false)
        expect(
          blank.violations.some(
            (v: { file: string; marker: string }) => v.marker === 'placeholder_or_missing_script_assets',
          ),
        ).toBe(true)
      } finally {
        rmSync(blankDir, { recursive: true, force: true })
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
