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
  getCachedSafeBrowserCapabilities,
  getSafeBrowserCapabilities,
  resetSafeBrowserCapabilitiesCache,
  type SafeBrowserCapabilities,
  type SafeBrowserExitInfo,
  type SafeBrowserProfile,
} from '@/platform/safeBrowser'
import {
  setPlatformAdapterForTest,
  type PlatformAdapter,
  type QuickDropConfig,
  type QuickDropResolveRecipientResponse,
  type VpnGameBoostConfig,
} from '@/platform'
import { createBrowserAdapter } from '@/platform/browser'
import { createTauriAdapter } from '@/platform/tauri'
import { usePlatformStore } from '@/stores/platform'
import DesktopSafeBrowserView from '@/views/desktop/DesktopSafeBrowserView.vue'
import QuickDropDrawer from '@/components/quickdrop/QuickDropDrawer.vue'
import ClipboardSyncPanel from '@/components/quickdrop/ClipboardSyncPanel.vue'
import VpnGameBoostTab from '@/components/vpn/VpnGameBoostTab.vue'
import { KEEP_ALIVE_INCLUDE, KEEP_ALIVE_MAX_DESKTOP } from '@/composables/useKeepAliveState'
import { resolveLoadersForPath } from '@/plugins/routeLoaders'
import router from '@/plugins/router'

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
const i18nEn = createI18n({ legacy: false, locale: 'en', messages: { 'zh-CN': zhCN, en } })

const mountedWrappers: Array<{ unmount: () => void }> = []
function trackMount<T extends { unmount: () => void }>(w: T): T {
  mountedWrappers.push(w)
  return w
}

describe('MeshHarbor 8.6.0 Final UI Wiring: Safe Browser, Cross-Account Quick Drop & Single Game Boost CTA', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    resetSafeBrowserCapabilitiesCache()
    vi.clearAllMocks()
    localStorage.clear()
  })

  afterEach(() => {
    while (mountedWrappers.length > 0) {
      mountedWrappers.pop()?.unmount()
    }
    setPlatformAdapterForTest(null)
    resetSafeBrowserCapabilitiesCache()
    delete (globalThis as Record<string, unknown>).__TAURI__
    vi.restoreAllMocks()
  })

  it('wires Safe Browser into KeepAlive & route loaders and fails closed outside Desktop Tauri runtime', async () => {
    expect(KEEP_ALIVE_INCLUDE).toContain('DesktopSafeBrowserView')
    expect(KEEP_ALIVE_MAX_DESKTOP).toBe(12)
    expect(resolveLoadersForPath('/safe-browser').length).toBe(1)

    // Non-Tauri Web runtime MUST return supported: false without touching IPC
    const webCaps = await getSafeBrowserCapabilities(true)
    expect(webCaps.supported).toBe(false)
    expect(getCachedSafeBrowserCapabilities()?.supported).toBe(false)

    // Router `/safe-browser` beforeEnter guard: strictly Desktop Tauri + supported === true
    const sbRoute = router.getRoutes().find((r) => r.name === 'desktop-safe-browser')
    expect(sbRoute).toBeDefined()
    const beforeEnter = sbRoute?.beforeEnter as
      | (() => unknown | Promise<unknown>)
      | undefined
    expect(typeof beforeEnter).toBe('function')

    // 1. Browser Web -> redirects to desktop-overview
    expect(await beforeEnter!()).toEqual({ name: 'desktop-overview' })

    // 2. Linux Desktop (Tauri, supported: false) -> redirects to desktop-overview
    ;(globalThis as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: vi.fn(async () => ({
          supported: false,
          os: 'linux',
          browsers: [],
        })),
      },
    }
    resetSafeBrowserCapabilitiesCache()
    expect(await beforeEnter!()).toEqual({ name: 'desktop-overview' })

    // 3. Windows/macOS Desktop (Tauri, supported: true) -> allows, then cached sync true
    ;(globalThis as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: vi.fn(async () => ({
          supported: true,
          os: 'macos',
          browsers: [],
        })),
      },
    }
    resetSafeBrowserCapabilitiesCache()
    expect(await beforeEnter!()).toBe(true)
    // Cached fast-path returns synchronous boolean `true` (not a Promise!)
    expect(beforeEnter!()).toBe(true)

    // Singular Account label for Desktop nav (preserving plural Accounts for Web Super-Admin)
    expect(en.mh.nav.account).toBe('Account')
    expect(zhCN.mh.nav.account).toBe('账号')
    expect(en.mh.nav.safeBrowser).toBe('Safe Browser')
    expect(zhCN.mh.nav.safeBrowser).toBe('安全浏览器')
  })

  it('renders DesktopSafeBrowserView with Apple zero-false-red exit RTT tiers and wipes state on mh:account-cleared', async () => {
    const caps: SafeBrowserCapabilities = {
      supported: true,
      os: 'macos',
      browsers: [
        {
          engine: 'chrome',
          label: 'Google Chrome',
          path: '/Applications/Google Chrome.app',
          is_default: true,
        },
      ],
      default_browser: 'chrome',
      profiles_dir: '/tmp/sb',
      reason: null,
    }
    const exits: SafeBrowserExitInfo[] = [
      {
        id: 'ex-jp',
        name: 'Tokyo Home',
        region_code: 'jp',
        region_label: 'JP',
        online: true,
        rtt_ms: 48,
        suggested_timezone: 'Asia/Tokyo',
        suggested_locale: 'ja-JP',
        supports_ipv6: false,
        protocols: ['socks5'],
      },
      {
        id: 'ex-us',
        name: 'LA Node',
        region_code: 'us',
        region_label: 'US',
        online: true,
        rtt_ms: 215,
        suggested_timezone: 'America/Los_Angeles',
        suggested_locale: 'en-US',
        supports_ipv6: false,
        protocols: ['socks5'],
      },
      {
        id: 'ex-eu',
        name: 'Frankfurt Far',
        region_code: 'de',
        region_label: 'DE',
        online: true,
        rtt_ms: 460,
        suggested_timezone: 'Europe/Berlin',
        suggested_locale: 'de-DE',
        supports_ipv6: false,
        protocols: ['socks5'],
      },
    ]
    const profiles: SafeBrowserProfile[] = [
      {
        id: 'p-jp',
        name: 'Claude JP',
        exit_node_id: 'ex-jp',
        browser_engine: 'auto',
        timezone: 'Asia/Tokyo',
        locale: 'en-US',
        startup_url: 'https://claude.ai',
        color_tag: 'amber',
        created_at_ms: 1700000000000,
      },
      {
        id: 'p-us',
        name: 'ChatGPT US',
        exit_node_id: 'ex-us',
        browser_engine: 'chrome',
        timezone: 'America/Los_Angeles',
        locale: 'en-US',
        startup_url: 'https://chatgpt.com',
        color_tag: 'teal',
        created_at_ms: 1700000001000,
      },
      {
        id: 'p-eu',
        name: 'Research EU',
        exit_node_id: 'ex-eu',
        browser_engine: 'auto',
        timezone: 'Europe/Berlin',
        locale: 'de-DE',
        startup_url: 'https://example.org',
        color_tag: 'blue',
        created_at_ms: 1700000002000,
      },
    ]

    const invokeMock = vi.fn(async (cmd: string) => {
      if (cmd === 'cmd_safe_browser_capabilities') return caps
      if (cmd === 'cmd_safe_browser_exits') return { ok: true, exits }
      if (cmd === 'cmd_safe_browser_profiles') return profiles
      if (cmd === 'cmd_safe_browser_status') return []
      return {}
    })
    ;(globalThis as Record<string, unknown>).__TAURI__ = { core: { invoke: invokeMock } }

    const w = trackMount(
      mount(DesktopSafeBrowserView, {
        global: { plugins: [vuetify, i18nEn] },
      }),
    )
    await flushPromises()

    expect(getCachedSafeBrowserCapabilities()?.supported).toBe(true)
    expect(w.find('[data-testid="safe-browser-card-p-jp"] .sb-rtt').classes()).toContain('sb-rtt--good')
    expect(w.find('[data-testid="safe-browser-card-p-us"] .sb-rtt').classes()).toContain('sb-rtt--mid')
    // 460ms reachable exit MUST be amber warn, NEVER red error!
    const euRtt = w.find('[data-testid="safe-browser-card-p-eu"] .sb-rtt')
    expect(euRtt.classes()).toContain('sb-rtt--warn')
    expect(euRtt.classes().join(' ')).not.toContain('error')

    // Account switch bumps epoch -> clears profiles and MUST NOT auto-reload unpartitioned disk profiles!
    invokeMock.mockClear()
    usePlatformStore().accountEpoch += 1
    await flushPromises()
    expect(w.find('[data-testid="safe-browser-card-p-jp"]').exists()).toBe(false)
    expect(invokeMock).not.toHaveBeenCalledWith('cmd_safe_browser_profiles', expect.anything())

    // Clearing account + full KeepAlive unmount/remount MUST keep reload lock intact on replacement instance!
    window.dispatchEvent(new CustomEvent('mh:account-cleared', { detail: { epoch: 2 } }))
    await flushPromises()
    w.unmount()
    invokeMock.mockClear()

    const remounted = trackMount(
      mount(DesktopSafeBrowserView, {
        global: { plugins: [vuetify, i18nEn] },
      }),
    )
    await flushPromises()
    expect(remounted.find('[data-testid="safe-browser-reset-lock-banner"]').exists()).toBe(true)
    expect(remounted.find('[data-testid="safe-browser-card-p-jp"]').exists()).toBe(false)
    expect(invokeMock).not.toHaveBeenCalledWith('cmd_safe_browser_profiles', expect.anything())
    expect(invokeMock).not.toHaveBeenCalledWith('cmd_safe_browser_exits', expect.anything())
  })

  it('wires Cross-Account Quick Drop lookup, superadmin/cross-account incoming banners, policy save ordering, and keeps Clipboard current-account-only', async () => {
    const resolved: QuickDropResolveRecipientResponse = {
      recipient_user_id: 'uid-alice',
      recipient_label: 'alice (a***@example.com)',
      devices: [
        { device_id: 'dev-alice-mac', display_name: 'Alice MacBook', os_kind: 'macos', online: true },
        { device_id: 'dev-alice-win', display_name: 'Alice Gaming PC', os_kind: 'windows', online: true },
      ],
    }

    const resolveQuickDropRecipient = vi.fn(async () => resolved)
    const sendQuickDrop = vi.fn(async () => ({
      transfer_id: 'tx-cross-1',
      status: 'completed' as const,
      bytes_total: 12,
      bytes_sent: 12,
      ok: true,
      cross_account: true,
      superadmin_auto_accept: false,
    }))
    const callOrder: string[] = []
    const saveQuickDropAccountSettings = vi.fn(async (s) => {
      callOrder.push(`settings:${s.accept_cross_account_from}`)
      return s
    })
    const saveQuickDropConfig = vi.fn(async (patch) => {
      callOrder.push(`config:${patch.accept_cross_account_from}`)
      return {
        download_dir: patch.download_dir ?? '~/Downloads',
        auto_accept_own_devices: Boolean(patch.auto_accept_own_devices),
        accept_cross_account_from: patch.accept_cross_account_from ?? 'anyone_with_confirm',
        max_file_bytes: 536_870_912,
        pending_requests: [],
      }
    })

    const initialCfg: QuickDropConfig = {
      download_dir: '~/Downloads',
      auto_accept_own_devices: true,
      accept_cross_account_from: 'anyone_with_confirm',
      max_file_bytes: 536_870_912,
      pending_requests: [
        {
          transfer_id: 'tx-in-cross',
          sender_device_id: 'dev-bob',
          sender_device_name: 'Bob Laptop',
          sender_label: 'bob (b***@example.com)',
          kind: 'file',
          file_name: 'report.pdf',
          bytes_total: 4096,
          is_shared_device: false,
          cross_account: true,
          superadmin_auto_accept: false,
          created_at_ms: Date.now(),
        },
        {
          transfer_id: 'tx-in-sa',
          sender_device_id: 'dev-admin',
          sender_device_name: 'Admin Console',
          sender_label: 'root-admin',
          kind: 'file',
          file_name: 'hotfix.bin',
          bytes_total: 2048,
          is_shared_device: false,
          cross_account: true,
          superadmin_auto_accept: true,
          created_at_ms: Date.now(),
        },
      ],
    }

    setPlatformAdapterForTest({
      runtime: 'browser',
      buildTarget: 'workspace-web',
      transfers: {
        getQuickDropConfig: vi.fn(async () => initialCfg),
        saveQuickDropConfig,
        resolveQuickDropRecipient,
        getQuickDropAccountSettings: vi.fn(async () => ({
          accept_cross_account_from: 'shared_contacts' as const,
        })),
        saveQuickDropAccountSettings,
        sendQuickDrop,
        getQuickDropStatus: vi.fn(async () => null),
        respondQuickDrop: vi.fn(async () => ({ ok: true })),
        cancelQuickDrop: vi.fn(async () => ({ ok: true })),
        pickLocalFile: vi.fn(async () => null),
        pickDownloadDir: vi.fn(async () => null),
      },
      clipboard: {
        getConfig: vi.fn(async () => ({
          enabled: true,
          max_bytes: 1_048_576,
          ignore_concealed: true,
          excluded_apps: [],
        })),
        saveConfig: vi.fn(async (c) => c),
        getHistory: vi.fn(async () => ({ items: [] })),
        push: vi.fn(async () => ({ ok: true })),
        apply: vi.fn(async () => ({ ok: true })),
      },
      events: {
        subscribe: vi.fn(async () => () => {}),
        resyncSnapshot: vi.fn(async () => ({ generation: 1, connected: true })),
      },
      lifecycle: {
        reportReady: vi.fn(async () => null),
        reportRoute: vi.fn(),
        setLease: vi.fn(),
      },
    } as unknown as PlatformAdapter)

    const w = trackMount(
      mount(QuickDropDrawer, {
        props: { targets: [{ id: 'dev-mine', name: 'My PC', online: true }] },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()

    // Incoming banners: regular cross-account shows badge + accept/decline; superadmin hides buttons
    expect(w.find('[data-testid="quickdrop-pending-cross-badge-tx-in-cross"]').exists()).toBe(true)
    expect(w.find('[data-testid="quickdrop-accept-tx-in-cross"]').exists()).toBe(true)
    expect(w.find('[data-testid="quickdrop-pending-superadmin-badge-tx-in-sa"]').exists()).toBe(true)
    expect(w.find('[data-testid="quickdrop-accept-tx-in-sa"]').exists()).toBe(false)

    // Switch to Send to Account ("隔空传书"), lookup alice, pick second device, send text
    await w.find('[data-testid="quickdrop-mode-cross"]').trigger('click')
    await flushPromises()
    await w.find('[data-testid="quickdrop-recipient-input"] input').setValue('alice')
    await w.find('[data-testid="quickdrop-recipient-lookup-btn"]').trigger('click')
    await flushPromises()

    expect(resolveQuickDropRecipient).toHaveBeenCalledWith('alice')
    const resultBox = w.find('[data-testid="quickdrop-recipient-result"]')
    expect(resultBox.text()).toContain('alice (a***@example.com)')
    expect(resultBox.text()).toContain('Alice MacBook')
    expect(resultBox.text()).toContain('Alice Gaming PC')

    await w.find('[data-testid="quickdrop-recipient-device-dev-alice-win"]').trigger('click')
    await w.find('[data-testid="quickdrop-kind-text"]').trigger('click')
    await flushPromises()
    await w.find('[data-testid="quickdrop-text-input"] textarea').setValue('hello cross account')
    await w.find('[data-testid="quickdrop-send-btn"]').trigger('click')
    await flushPromises()

    expect(sendQuickDrop).toHaveBeenCalledWith(
      expect.objectContaining({
        target_device_id: 'dev-alice-win',
        kind: 'text',
        text: 'hello cross account',
      }),
    )

    // Saving unrelated config WITHOUT changing cross-account policy MUST NOT write server policy
    await w.find('[data-testid="quickdrop-save-cfg-btn"]').trigger('click')
    await flushPromises()
    expect(saveQuickDropAccountSettings).not.toHaveBeenCalled()
    expect(callOrder).toEqual(['config:undefined'])

    // Explicitly changing cross-account policy persists authoritative settings BEFORE local config
    callOrder.length = 0
    const policySelect = w
      .findAllComponents(components.VSelect)
      .find((c) => c.attributes('data-testid') === 'quickdrop-cross-policy-select')
    expect(policySelect).toBeDefined()
    policySelect!.vm.$emit('update:modelValue', 'none')
    await flushPromises()
    await w.find('[data-testid="quickdrop-save-cfg-btn"]').trigger('click')
    await flushPromises()
    expect(callOrder).toEqual(['settings:none', 'config:none'])

    // Failure-and-recovery sequence: dirty restrictive choice (`none`) MUST survive a failed refresh
    // followed by a recovered refresh without reverting to permissive `anyone_with_confirm`!
    let acctCalls = 0
    const recoverySaveAcct = vi.fn(async (s) => s)
    setPlatformAdapterForTest({
      runtime: 'browser',
      buildTarget: 'workspace-web',
      transfers: {
        getQuickDropConfig: vi.fn(async () => ({
          ...initialCfg,
          accept_cross_account_from: 'anyone_with_confirm' as const,
        })),
        saveQuickDropConfig: vi.fn(async (patch) => ({
          ...initialCfg,
          ...patch,
          pending_requests: [],
        })),
        resolveQuickDropRecipient,
        getQuickDropAccountSettings: vi.fn(async () => {
          acctCalls += 1
          if (acctCalls === 2) throw new Error('503 temporary outage')
          return { accept_cross_account_from: 'shared_contacts' as const }
        }),
        saveQuickDropAccountSettings: recoverySaveAcct,
        sendQuickDrop,
        getQuickDropStatus: vi.fn(async () => null),
        respondQuickDrop: vi.fn(async () => ({ ok: true })),
        cancelQuickDrop: vi.fn(async () => ({ ok: true })),
        pickLocalFile: vi.fn(async () => null),
        pickDownloadDir: vi.fn(async () => null),
      },
      events: {
        subscribe: vi.fn(async () => () => {}),
        resyncSnapshot: vi.fn(async () => ({ generation: 1, connected: true })),
      },
      lifecycle: {
        reportReady: vi.fn(async () => null),
        reportRoute: vi.fn(),
        setLease: vi.fn(),
      },
    } as unknown as PlatformAdapter)
    const wRec = trackMount(
      mount(QuickDropDrawer, {
        props: { targets: [{ id: 'dev-mine', name: 'My PC', online: true }] },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()
    const recSelect = wRec
      .findAllComponents(components.VSelect)
      .find((c) => c.attributes('data-testid') === 'quickdrop-cross-policy-select')
    recSelect!.vm.$emit('update:modelValue', 'none')
    await flushPromises()
    // Refresh #1 fails -> Save must NOT write while unloaded
    const refreshBtn = wRec.findAll('button').find((b) => b.text().includes('刷新'))
    expect(refreshBtn).toBeDefined()
    await refreshBtn!.trigger('click')
    await flushPromises()
    await wRec.find('[data-testid="quickdrop-save-cfg-btn"]').trigger('click')
    await flushPromises()
    expect(recoverySaveAcct).not.toHaveBeenCalled()
    // Refresh #2 recovers -> dirty `'none'` preserved, Save writes `'none'` (NEVER `'anyone_with_confirm'`)
    await refreshBtn!.trigger('click')
    await flushPromises()
    await wRec.find('[data-testid="quickdrop-save-cfg-btn"]').trigger('click')
    await flushPromises()
    expect(recoverySaveAcct).toHaveBeenCalledWith({ accept_cross_account_from: 'none' })

    // Concurrent edit during in-flight save MUST preserve newer restrictive choice and keep dirty!
    let resolveInFlight!: (v: { accept_cross_account_from: 'anyone_with_confirm' }) => void
    const concurrentSave = vi.fn(
      (s: { accept_cross_account_from: 'none' | 'shared_contacts' | 'anyone_with_confirm' }) => {
        if (s.accept_cross_account_from === 'anyone_with_confirm') {
          return new Promise<{ accept_cross_account_from: 'anyone_with_confirm' }>((r) => {
            resolveInFlight = r
          })
        }
        return Promise.resolve(s)
      },
    )
    setPlatformAdapterForTest({
      runtime: 'browser',
      buildTarget: 'workspace-web',
      transfers: {
        getQuickDropConfig: vi.fn(async () => initialCfg),
        saveQuickDropConfig: vi.fn(async (patch) => ({ ...initialCfg, ...patch, pending_requests: [] })),
        resolveQuickDropRecipient,
        getQuickDropAccountSettings: vi.fn(async () => ({ accept_cross_account_from: 'shared_contacts' as const })),
        saveQuickDropAccountSettings: concurrentSave,
        sendQuickDrop,
        getQuickDropStatus: vi.fn(async () => null),
        respondQuickDrop: vi.fn(async () => ({ ok: true })),
        cancelQuickDrop: vi.fn(async () => ({ ok: true })),
        pickLocalFile: vi.fn(async () => null),
        pickDownloadDir: vi.fn(async () => null),
      },
      events: {
        subscribe: vi.fn(async () => () => {}),
        resyncSnapshot: vi.fn(async () => ({ generation: 1, connected: true })),
      },
      lifecycle: {
        reportReady: vi.fn(async () => null),
        reportRoute: vi.fn(),
        setLease: vi.fn(),
      },
    } as unknown as PlatformAdapter)
    const wConc = trackMount(
      mount(QuickDropDrawer, {
        props: { targets: [{ id: 'dev-mine', name: 'My PC', online: true }] },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()
    const concSelect = wConc
      .findAllComponents(components.VSelect)
      .find((c) => c.attributes('data-testid') === 'quickdrop-cross-policy-select')!
    concSelect.vm.$emit('update:modelValue', 'anyone_with_confirm')
    await flushPromises()
    await wConc.find('[data-testid="quickdrop-save-cfg-btn"]').trigger('click')
    await flushPromises()
    // Policy selector disabled while saving; even if an edit races in-flight, newer 'none' is preserved!
    expect(concSelect.props('disabled')).toBe(true)
    concSelect.vm.$emit('update:modelValue', 'none')
    resolveInFlight({ accept_cross_account_from: 'anyone_with_confirm' })
    await flushPromises()
    await wConc.find('[data-testid="quickdrop-save-cfg-btn"]').trigger('click')
    await flushPromises()
    expect(concurrentSave).toHaveBeenLastCalledWith({ accept_cross_account_from: 'none' })

    // Account switch resets cross-account state cleanly
    window.dispatchEvent(new CustomEvent('mh:account-cleared', { detail: { epoch: 5 } }))
    await flushPromises()
    expect(w.find('[data-testid="quickdrop-cross-panel"]').exists()).toBe(false)

    // ClipboardSyncPanel remains strictly current-account-only (no cross-account picker!)
    const clipW = trackMount(
      mount(ClipboardSyncPanel, {
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()
    expect(clipW.find('[data-testid="quickdrop-mode-cross"]').exists()).toBe(false)
    expect(clipW.text()).not.toContain('发给他人账号')
    expect(clipW.text()).not.toContain('Send to Account')

    // BrowserAdapter exposes cross-account methods cleanly
    const browser = createBrowserAdapter()
    expect(typeof browser.transfers.resolveQuickDropRecipient).toBe('function')
    expect(typeof browser.transfers.getQuickDropAccountSettings).toBe('function')
    expect(typeof browser.transfers.saveQuickDropAccountSettings).toBe('function')

    // Desktop TauriAdapter wires native cross-account Quick Drop IPCs cleanly alongside receiver Save
    const tauriInvoke = vi.fn(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === 'cmd_quick_drop_config_get') {
        return {
          download_dir: 'C:\\Drops',
          auto_accept_own_devices: true,
          max_file_bytes: 536_870_912,
          pending_requests: [],
        }
      }
      if (cmd === 'cmd_quick_drop_config_set') {
        const patch = (args?.patch ?? {}) as Record<string, unknown>
        expect(typeof patch.download_dir).toBe('string')
        expect('accept_cross_account_from' in patch).toBe(false)
        return {
          download_dir: patch.download_dir,
          auto_accept_own_devices: Boolean(patch.auto_accept_own_devices),
          max_file_bytes: 536_870_912,
          pending_requests: [],
        }
      }
      if (cmd === 'cmd_quick_drop_settings_get') {
        return { accept_cross_account_from: 'anyone_with_confirm' }
      }
      if (cmd === 'cmd_quick_drop_settings_set') {
        return { accept_cross_account_from: String(args?.acceptCrossAccountFrom ?? 'anyone_with_confirm') }
      }
      if (cmd === 'cmd_quick_drop_resolve_recipient') {
        return {
          recipient_user_id: 'u-bob',
          recipient_label: 'bob (b***@example.com)',
          devices: [{ device_id: 'dev-bob-1', display_name: 'Bob MacBook', os_kind: 'macos', online: true }],
        }
      }
      throw new Error(`Unexpected unregistered IPC command: ${cmd}`)
    })
    ;(globalThis as Record<string, unknown>).__TAURI__ = { core: { invoke: tauriInvoke } }
    const tauri = createTauriAdapter()
    expect(typeof tauri.transfers.resolveQuickDropRecipient).toBe('function')
    expect(typeof tauri.transfers.getQuickDropAccountSettings).toBe('function')
    expect(typeof tauri.transfers.saveQuickDropAccountSettings).toBe('function')
    const desktopLookup = await tauri.transfers.resolveQuickDropRecipient!('bob')
    expect(desktopLookup.recipient_user_id).toBe('u-bob')
    expect(desktopLookup.devices[0]?.display_name).toBe('Bob MacBook')
    setPlatformAdapterForTest(tauri)

    const deskQd = trackMount(
      mount(QuickDropDrawer, {
        props: { targets: [{ id: 'dev-mine', name: 'My PC', online: true }] },
        global: { plugins: [vuetify, i18nZh] },
      }),
    )
    await flushPromises()
    expect(deskQd.find('[data-testid="quickdrop-mode-toggle"]').exists()).toBe(true)
    expect(deskQd.find('[data-testid="quickdrop-cross-policy-select"]').exists()).toBe(true)
    await deskQd.find('[data-testid="quickdrop-save-cfg-btn"]').trigger('click')
    await flushPromises()
    expect(tauriInvoke).toHaveBeenCalledWith('cmd_quick_drop_config_set', {
      patch: { download_dir: 'C:\\Drops', auto_accept_own_devices: true },
    })
  })

  it('renders ONE unified Start/Stop CTA in VpnGameBoostTab hero with zero duplicate toggle switch', async () => {
    const saveGameBoost = vi.fn(async (cfg: VpnGameBoostConfig) => ({
      ...cfg,
      engine_mode: cfg.enabled ? ('pure_rust_native' as const) : ('stopped' as const),
    }))
    setPlatformAdapterForTest({
      runtime: 'desktop',
      buildTarget: 'desktop',
      localVpn: {
        getGameBoost: vi.fn(async () => ({
          enabled: true,
          active_preset_id: 'cs2',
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
          telemetry: { engine_mode: 'pure_rust_native', rtt_ms: 32, direct_rtt_ms: 68 },
        })),
        saveGameBoost,
      },
    } as unknown as PlatformAdapter)

    const w = trackMount(
      mount(VpnGameBoostTab, {
        global: { plugins: [vuetify, i18nEn] },
      }),
    )
    await flushPromises()

    const banner = w.find('[data-testid="game-boost-engine-banner"]')
    // Zero v-switch inside the hero banner (no duplicate Stop Boost + Enable Game Boost!)
    expect(banner.find('.v-switch').exists()).toBe(false)

    const cta = banner.find('[data-testid="game-boost-enable-toggle"]')
    expect(cta.exists()).toBe(true)
    expect(cta.text()).toContain('Stop Boost')
    expect(cta.attributes('aria-pressed')).toBe('true')

    await cta.trigger('click')
    await flushPromises()
    expect(saveGameBoost).toHaveBeenCalledWith(expect.objectContaining({ enabled: false }))
    expect(cta.text()).toContain('Boost Now')
    expect(cta.attributes('aria-pressed')).toBe('false')
  })
})
