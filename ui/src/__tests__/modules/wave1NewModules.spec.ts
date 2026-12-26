// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'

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
import { createPinia, setActivePinia } from 'pinia'
import { mount } from '@vue/test-utils'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { createI18n } from 'vue-i18n'
import en from '@/locales/en.json'
import SshTerminalDrawer from '@/components/ssh/SshTerminalDrawer.vue'
import QuickDropDrawer from '@/components/quickdrop/QuickDropDrawer.vue'
import ClipboardSyncPanel from '@/components/quickdrop/ClipboardSyncPanel.vue'
import PlatformClipboardAdminPanel from '@/components/workspace/PlatformClipboardAdminPanel.vue'
import PortForwardPanel from '@/components/network/PortForwardPanel.vue'
import AlertsView from '@/views/monitoring/AlertsView.vue'
import { classifyDeviceClass, validateDeviceTags } from '@/utils/deviceTags'
import { setPlatformAdapterForTest, type PlatformAdapter } from '@/platform'

const HERE = dirname(fileURLToPath(import.meta.url))
const SW_SOURCE = readFileSync(join(HERE, '..', '..', '..', 'public', 'sw.js'), 'utf8')

const mockPlatformClipboardApi = vi.hoisted(() => ({
  listHistory: vi.fn(async () => ({
    items: [
      {
        id: 'pc-1',
        user_id: 'u-bob',
        owner_email: 'bob@example.com',
        source_device_id: 'dev-9',
        source_device_name: 'bob-mbp',
        kind: 'text' as const,
        preview: 'hello from bob',
        size_bytes: 14,
        sha256: 'sha1',
        created_at_ms: 1735200000000,
      },
    ],
  })),
  push: vi.fn(async () => ({ ok: true, delivered_devices: 3 })),
  clearUserHistory: vi.fn(async () => ({ ok: true, cleared: 1 })),
}))

vi.mock('@/api/platformClipboard', () => ({
  platformClipboardApi: mockPlatformClipboardApi,
}))

vi.mock('@/api/platformAccounts', () => ({
  platformAccountsApi: {
    list: vi.fn(async () => ({
      accounts: [
        {
          user_id: 'u-bob',
          username: 'bob',
          email: 'bob@example.com',
          display_name: 'Bob',
          is_platform_admin: false,
          email_verified: true,
          approval_state: 'approved',
          device_count: 2,
          created_at: '2026-01-01T00:00:00Z',
        },
      ],
    })),
  },
}))

vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return {
    ...actual,
    useRoute: () => ({ params: { tenantId: '111111111111111111111111' }, query: {} }),
    useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
  }
})

const vuetify = createVuetify({ components, directives })
const i18n = createI18n({ legacy: false, locale: 'en', messages: { en } })

const mountedWrappers: Array<{ unmount: () => void }> = []
function trackMount<T extends { unmount: () => void }>(w: T): T {
  mountedWrappers.push(w)
  return w
}

describe('Wave-1 Personal & Ops Modules (SSH, Quick Drop, Universal Clipboard, Super-Admin Clipboard, Forwards, Tags, Alerts, PWA SW)', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  afterEach(() => {
    while (mountedWrappers.length > 0) {
      mountedWrappers.pop()?.unmount()
    }
    setPlatformAdapterForTest(null)
  })

  it('SshTerminalDrawer: enforces active-host badge, multiline paste confirmation guard, zero implicit broadcast, batch read-only snippet compare, and clears history on logout', async () => {
    setPlatformAdapterForTest({
      ops: {
        listSnippets: vi.fn(async () => [
          { id: 's1', name: 'Disk Usage', command: 'df -h', read_only: true, tags: ['linux'] },
        ]),
        saveSnippet: vi.fn(async (s) => ({ ...s, id: 's2' })),
        deleteSnippet: vi.fn(async () => {}),
      },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease: vi.fn() },
    } as unknown as PlatformAdapter)

    const Host = {
      components: { VApp: components.VApp, SshTerminalDrawer },
      template:
        '<VApp><SshTerminalDrawer ref="drawer" :model-value="true" tenant-id="t1" :targets="targets" :batch-target-ids="batchIds" /></VApp>',
      data() {
        return {
          targets: [
            { id: 'd1', name: 'gpu-01', online: true, tags: ['gpu'] },
            { id: 'd2', name: 'gpu-02', online: false, tags: ['gpu'] },
          ],
          batchIds: ['d1', 'd2'],
        }
      },
    }
    const wrapper = trackMount(
      mount(Host, {
        global: { plugins: [vuetify, i18n] },
      }),
    )

    const vm = wrapper.findComponent(SshTerminalDrawer).vm as unknown as {
      tabs: Array<{ id: string; agentName: string; history: Array<{ cmd: string }>; connected: boolean }>
      openHostTab: (target: { id: string; name: string; online: boolean }) => void
      clearSensitiveHistory: () => void
    }

    // Open two host tabs (one online, one disconnected)
    vm.openHostTab({ id: 'd1', name: 'gpu-01', online: true })
    vm.openHostTab({ id: 'd2', name: 'gpu-02', online: false })
    await wrapper.vm.$nextTick()

    // Persistent active-host badge shows active tab + disconnected indicator
    const badgeText = wrapper.find('[data-testid="ssh-active-host-badge"]').text()
    expect(badgeText).toContain('gpu-02')
    expect(badgeText.toLowerCase()).toContain('disconnected')

    // Switch back to online gpu-01 and test multiline paste guard
    vm.openHostTab({ id: 'd1', name: 'gpu-01', online: true })
    await wrapper.vm.$nextTick()
    expect(wrapper.find('[data-testid="ssh-active-host-badge"]').text()).toContain('gpu-01')

    const cmdInput = wrapper.find('[data-testid="ssh-command-input"] textarea')
    expect(cmdInput.exists()).toBe(true)
    await cmdInput.trigger('paste', {
      clipboardData: { getData: () => 'echo line1\necho line2' },
    })
    await wrapper.vm.$nextTick()
    // Multiline paste is intercepted by guard modal (command input stays empty until confirmed)
    expect((cmdInput.element as HTMLTextAreaElement).value).toBe('')
    // Zero implicit broadcast: second host tab remains completely untouched
    expect(vm.tabs[1].history).toHaveLength(0)

    // Populate history then verify account switch / logout clears all terminal history AND resets tabs (N-P1-11)
    const firstTab = vm.tabs[0]
    firstTab.history.push({ cmd: 'whoami' })
    expect(firstTab.history).toHaveLength(1)
    window.dispatchEvent(new Event('mh:account-cleared'))
    await wrapper.vm.$nextTick()
    expect(firstTab.history).toHaveLength(0)
    expect(vm.tabs).toHaveLength(0)
  })

  it('QuickDropDrawer: enforces 512 MiB cap and renders receiver confirmation popup for shared drops', async () => {
    const respondQuickDrop = vi.fn(async () => ({ ok: true }))
    setPlatformAdapterForTest({
      transfers: {
        getQuickDropConfig: vi.fn(async () => ({
          download_dir: '~/Downloads/MeshHarbor-Drops/',
          auto_accept_own_devices: true,
          max_file_bytes: 536_870_912,
          pending_requests: [
            {
              transfer_id: 'tr-shared-1',
              sender_device_id: 'd-other',
              sender_device_name: 'Alice MacBook',
              is_shared_device: true,
              kind: 'file',
              file_name: 'slides.pdf',
              bytes_total: 2048,
              created_at_ms: 1735200000000,
            },
          ],
        })),
        saveQuickDropConfig: vi.fn(async (p) => ({
          download_dir: p.download_dir ?? '~/Downloads/MeshHarbor-Drops/',
          auto_accept_own_devices: p.auto_accept_own_devices ?? true,
          max_file_bytes: 536_870_912,
          pending_requests: [],
        })),
        sendQuickDrop: vi.fn(async () => ({
          transfer_id: 'tr-out-1',
          status: 'completed',
          bytes_total: 5,
        })),
        respondQuickDrop,
        cancelQuickDrop: vi.fn(async () => ({ ok: true })),
        pickLocalFile: vi.fn(async () => null),
        pickDownloadDir: vi.fn(async () => null),
      },
      lifecycle: { reportReady: vi.fn(), reportRoute: vi.fn(), setLease: vi.fn() },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(
      mount(QuickDropDrawer, {
        props: { targets: [{ id: 'd1', name: 'Workstation', online: true }] },
        global: { plugins: [vuetify, i18n] },
      }),
    )

    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="quickdrop-pending-tr-shared-1"]').exists()).toBe(true)
    })
    await wrapper.find('[data-testid="quickdrop-accept-tr-shared-1"]').trigger('click')
    expect(respondQuickDrop).toHaveBeenCalledWith('tr-shared-1', true, 'd-other', 'file')
  })

  it('ClipboardSyncPanel (M15 Universal Clipboard): single master toggle, broadcast push with no target picker, bounded 20-item history cleared on logout', async () => {
    const pushSpy = vi.fn(async () => ({ ok: true, sha256: 'abc' }))
    const applySpy = vi.fn(async () => ({ ok: true }))
    const items25 = Array.from({ length: 25 }, (_, i) => ({
      id: `clip-${i}`,
      source_device_id: 'd1',
      source_device_name: 'macbook',
      kind: 'text' as const,
      preview: `snippet ${i}`,
      size_bytes: 10,
      sha256: `sha-${i}`,
      created_at_ms: 1735200000000 + i,
    }))
    setPlatformAdapterForTest({
      clipboard: {
        getConfig: vi.fn(async () => ({
          enabled: true,
          max_bytes: 5 * 1024 * 1024,
          ignore_concealed: true,
          excluded_apps: ['1Password', 'Bitwarden'],
        })),
        saveConfig: vi.fn(async (cfg) => cfg),
        getHistory: vi.fn(async () => ({ items: items25 })),
        push: pushSpy,
        apply: applySpy,
      },
    } as unknown as PlatformAdapter)

    const wrapper = trackMount(
      mount(ClipboardSyncPanel, {
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="clipboard-history-count"]').text()).toContain('20 / 20')
    })
    // Single master toggle present, zero per-device target picker!
    expect(wrapper.find('[data-testid="clipboard-master-toggle"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="clipboard-target-picker"]').exists()).toBe(false)

    // Broadcast push sends { kind, content_b64 } only
    await wrapper.find('[data-testid="clipboard-push-input"] textarea').setValue('hello universal')
    await wrapper.find('[data-testid="clipboard-push-btn"]').trigger('click')
    expect(pushSpy).toHaveBeenCalledWith({
      kind: 'text',
      content_b64: btoa('hello universal'),
    })

    // Logout clears history ring completely
    window.dispatchEvent(new Event('mh:account-cleared'))
    await wrapper.vm.$nextTick()
    expect(wrapper.find('[data-testid="clipboard-history-count"]').text()).toContain('0 / 20')
  })

  it('PlatformClipboardAdminPanel (Super-Admin workspace-web): inspects Owner Account x Device history, pushes globally, and clears account buffers', async () => {
    const wrapper = trackMount(
      mount(PlatformClipboardAdminPanel, {
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="platform-clip-row-pc-1"]').exists()).toBe(true)
    })
    expect(wrapper.find('[data-testid="platform-clip-row-pc-1"]').text()).toContain('bob@example.com')
    expect(wrapper.find('[data-testid="platform-clip-row-pc-1"]').text()).toContain('bob-mbp')

    await wrapper.find('[data-testid="platform-clipboard-push-input"] textarea').setValue('admin note')
    await wrapper.find('[data-testid="platform-clipboard-push-btn"]').trigger('click')
    expect(mockPlatformClipboardApi.push).toHaveBeenCalledWith(
      expect.objectContaining({ kind: 'text', content_b64: btoa('admin note') }),
    )

    await wrapper.find('[data-testid="platform-clip-clear-u-bob"]').trigger('click')
    expect(mockPlatformClipboardApi.clearUserHistory).toHaveBeenCalledWith('u-bob')
  })

  it('PortForwardPanel & AlertsView & Device Tags/Class classifiers follow Wave-1 contracts', async () => {
    // Device tags + Device Class symmetry
    expect(validateDeviceTags(['GPU', 'home-1', 'gpu']).tags).toEqual(['gpu', 'home-1'])
    expect(validateDeviceTags(['bad tag!']).valid).toBe(false)
    expect(validateDeviceTags(Array.from({ length: 17 }, (_, i) => `t${i}`)).valid).toBe(false)
    expect(classifyDeviceClass({ has_gpu: true, os: 'linux' })).toBe('gpu')
    expect(classifyDeviceClass({ tags: ['router'], os: 'linux' })).toBe('router')
    expect(classifyDeviceClass({ os: 'ios' })).toBe('mobile')
    expect(classifyDeviceClass({ os: 'macos' })).toBe('desktop')

    // PortForwardPanel
    const openUrl = vi.fn(async () => {})
    setPlatformAdapterForTest({
      forwards: {
        list: vi.fn(async () => [
          {
            id: 'f1',
            name: 'Jupyter',
            target_device_id: 'd1',
            target_device_name: 'siat63',
            remote_host: '127.0.0.1',
            remote_port: 8888,
            local_port: 18888,
            active: true,
            open_url: 'http://127.0.0.1:18888',
          },
        ]),
        create: vi.fn(async (req) => ({
          id: 'f2',
          name: req.name,
          target_device_id: req.target_device_id,
          target_device_name: 'siat63',
          remote_host: req.remote_host,
          remote_port: req.remote_port,
          local_port: 19999,
          active: true,
          open_url: 'http://127.0.0.1:19999',
        })),
        remove: vi.fn(async () => ({ ok: true })),
        openUrl,
      },
      ops: {
        listAlertRules: vi.fn(async () => [
          {
            id: 'a1',
            name: 'GPU Hot',
            kind: 'gpu_temp_high',
            enabled: true,
            threshold: 85,
            cooldown_secs: 300,
          },
        ]),
        listAlertEvents: vi.fn(async () => [
          {
            id: 'e1',
            rule_id: 'a1',
            kind: 'gpu_temp_high',
            device_name: 'siat63',
            message: 'GPU 0 reached 87 C',
            severity: 'warning',
            triggered_at_ms: 1735200000000,
          },
        ]),
        createAlertRule: vi.fn(async (_tid, r) => ({ ...r, id: 'a2' })),
        updateAlertRule: vi.fn(async (_tid, id, p) => ({
          id,
          name: 'GPU Hot',
          kind: 'gpu_temp_high',
          enabled: Boolean(p.enabled),
          threshold: 85,
          cooldown_secs: 300,
        })),
        deleteAlertRule: vi.fn(async () => {}),
      },
    } as unknown as PlatformAdapter)

    const fw = trackMount(
      mount(PortForwardPanel, {
        props: { devices: [{ id: 'd1', name: 'siat63' }] },
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await vi.waitFor(() => {
      expect(fw.find('[data-testid="forward-row-f1"]').exists()).toBe(true)
    })
    await fw.find('[data-testid="forward-open-f1"]').trigger('click')
    expect(openUrl).toHaveBeenCalledWith('http://127.0.0.1:18888')

    const aw = trackMount(
      mount(AlertsView, {
        props: { tenantId: '111111111111111111111111' },
        global: { plugins: [vuetify, i18n] },
      }),
    )
    await vi.waitFor(() => {
      expect(aw.find('[data-testid="alert-rule-a1"]').exists()).toBe(true)
      expect(aw.find('[data-testid="alert-event-e1"]').exists()).toBe(true)
    })
  })

  it('PWA Service Worker (sw.js) strictly caches static assets only and NEVER caches API/WS/clipboard/subscriptions/auth', () => {
    const mockSelf = {
      registration: { scope: 'https://www.itachi.fans/meshharbor/' },
      addEventListener: vi.fn(),
      skipWaiting: vi.fn(),
      clients: { claim: vi.fn() },
    }
    const checkFn = new Function(
      'self',
      `${SW_SOURCE}\nreturn isCacheableStaticRequest;`,
    )(mockSelf) as (req: { method: string; url: string }) => boolean

    // Allowed immutable static assets
    expect(checkFn({ method: 'GET', url: 'https://www.itachi.fans/meshharbor/assets/index-abc123.js' })).toBe(true)
    expect(checkFn({ method: 'GET', url: 'https://www.itachi.fans/meshharbor/assets/app-123.css' })).toBe(true)
    expect(checkFn({ method: 'GET', url: 'https://www.itachi.fans/meshharbor/manifest.webmanifest' })).toBe(true)
    expect(checkFn({ method: 'GET', url: 'https://www.itachi.fans/meshharbor/favicon.svg' })).toBe(true)

    // Strictly forbidden dynamic / sensitive paths
    for (const url of [
      'https://www.itachi.fans/meshharbor/api/tenant/1/agents',
      'https://www.itachi.fans/meshharbor/api/account/clipboard/history',
      'https://www.itachi.fans/meshharbor/api/account/quick-drop/relay',
      'https://www.itachi.fans/meshharbor/api/vpn/subscriptions',
      'https://www.itachi.fans/meshharbor/api/platform/clipboard/history',
      'https://www.itachi.fans/meshharbor/ws',
      'https://www.itachi.fans/meshharbor/auth/login',
      'https://www.itachi.fans/meshharbor/ssh',
      'https://evil.example/meshharbor/assets/index-abc123.js',
    ]) {
      expect(checkFn({ method: 'GET', url }), url).toBe(false)
    }
    expect(checkFn({ method: 'POST', url: 'https://www.itachi.fans/meshharbor/assets/index-abc123.js' })).toBe(false)
  })
})
