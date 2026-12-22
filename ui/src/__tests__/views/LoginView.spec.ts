// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { createMemoryHistory, createRouter } from 'vue-router'
import { createPinia } from 'pinia'
import { createI18n } from 'vue-i18n'
import en from '@/locales/en.json'

vi.mock('@/api/client', () => ({
  api: { get: vi.fn(), post: vi.fn(), put: vi.fn(), delete: vi.fn() },
}))
vi.mock('@/plugins/router', () => ({ default: { push: vi.fn() } }))
vi.mock('@/composables/usePush', () => ({
  subscribePush: vi.fn(() => Promise.resolve()),
  unsubscribePush: vi.fn(() => Promise.resolve()),
}))
vi.mock('@/stores/ws', () => ({ useWsStore: () => ({ connect: vi.fn() }) }))

import LoginView, { resolveServerHandledRedirect, sanitizeRedirect } from '@/views/auth/LoginView.vue'
import { api } from '@/api/client'

const vuetify = createVuetify({ components, directives })

async function mountAt(path: string) {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/login', name: 'login', component: LoginView },
      { path: '/register', name: 'register', component: { template: '<div />' } },
      { path: '/device-login', name: 'device-login', component: { template: '<div />' } },
      { path: '/', name: 'dashboard', component: { template: '<div />' } },
    ],
  })
  await router.push(path)
  await router.isReady()
  const i18n = createI18n({ legacy: false, locale: 'en', messages: { en } })
  const w = mount(LoginView, { global: { plugins: [vuetify, router, createPinia(), i18n] } })
  await flushPromises()
  return { w, router }
}

beforeEach(() => {
  sessionStorage.clear()
  localStorage.clear()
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
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  sessionStorage.clear()
  localStorage.clear()
})

describe('LoginView — sign-in controls', () => {
  it('keeps the provider controls BUTTONS (e2e/oauth.spec.ts finds them by that role)', async () => {
    const { w } = await mountAt('/login')
    const labels = w.findAll('button').map((b) => b.text().trim())
    expect(labels).toContain('Google')
    for (const removed of ['Facebook', 'GitHub', 'LinkedIn', 'Microsoft']) {
      expect(labels).not.toContain(removed)
    }
    expect(w.find('a[href^="/api/oauth/"]').exists()).toBe(false)
  })

  it('links to /register', async () => {
    const { w: plain } = await mountAt('/login')
    expect(plain.find('a[href^="/register"]').attributes('href')).toBe('/register')
  })
})

// FR-116 P7 — iOS capitalises the first letter of a text field by default,
// and the server matches the username exactly: "goran" typed on an iPhone
// arrived as "Goran" and was refused. The attributes must reach the <input>.
describe('LoginView — on a phone keyboard (FR-116)', () => {
  it('uses an email account identity without autocorrection or capitalisation', async () => {
    const { w } = await mountAt('/login')
    const user = w.find('input[autocomplete="username"]')
    expect(user.exists()).toBe(true)
    expect(user.attributes('type')).toBe('email')
    expect(w.text()).not.toContain('Username')
    expect(user.attributes('autocapitalize')).toBe('none')
    expect(user.attributes('autocorrect')).toBe('off')
    expect(user.attributes('spellcheck')).toBe('false')
  })

  it('names the password for the password manager', async () => {
    const { w } = await mountAt('/login')
    expect(w.find('input[autocomplete="current-password"]').exists()).toBe(true)
  })
})

describe('LoginView — server-handled post-login redirects (H3)', () => {
  it('detects account-handoff and /s/ paths, normalizes BASE_URL without doubling, and blocks open redirects', () => {
    const handoffQuery = '?route_id=6600112233445566778899aa&return_to=https%3A%2F%2Fdemo.s.itachi.fans%3A2083%2F'
    // Root deployment ('/')
    expect(
      resolveServerHandledRedirect(`/api/public-ingress/account-handoff${handoffQuery}`, '/'),
    ).toBe(`/api/public-ingress/account-handoff${handoffQuery}`)
    expect(
      resolveServerHandledRedirect(`/meshharbor/api/public-ingress/account-handoff${handoffQuery}`, '/'),
    ).toBe(`/meshharbor/api/public-ingress/account-handoff${handoffQuery}`)
    expect(resolveServerHandledRedirect('/api/public-ingress/account-handoff', '/')).toBe(
      '/api/public-ingress/account-handoff',
    )
    expect(resolveServerHandledRedirect('/api/public-ingress/account-handoff#done', '/')).toBe(
      '/api/public-ingress/account-handoff#done',
    )
    expect(resolveServerHandledRedirect('/s/demo/lab?token=1#cell', '/')).toBe(
      '/s/demo/lab?token=1#cell',
    )
    expect(resolveServerHandledRedirect('/meshharbor/s/demo/', '/')).toBe('/meshharbor/s/demo/')

    // Subpath deployment ('/meshharbor/')
    expect(
      resolveServerHandledRedirect(`/api/public-ingress/account-handoff${handoffQuery}`, '/meshharbor/'),
    ).toBe(`/meshharbor/api/public-ingress/account-handoff${handoffQuery}`)
    expect(
      resolveServerHandledRedirect(
        `/meshharbor/api/public-ingress/account-handoff${handoffQuery}`,
        '/meshharbor/',
      ),
    ).toBe(`/meshharbor/api/public-ingress/account-handoff${handoffQuery}`)
    expect(resolveServerHandledRedirect('/s/demo/lab?a=1', '/meshharbor/')).toBe(
      '/meshharbor/s/demo/lab?a=1',
    )
    expect(resolveServerHandledRedirect('/meshharbor/s/demo/lab?a=1', '/meshharbor/')).toBe(
      '/meshharbor/s/demo/lab?a=1',
    )

    // Custom subpath deployment ('/custom/')
    expect(resolveServerHandledRedirect('/api/public-ingress/account-handoff?route_id=1', '/custom/')).toBe(
      '/custom/api/public-ingress/account-handoff?route_id=1',
    )
    expect(
      resolveServerHandledRedirect('/custom/api/public-ingress/account-handoff?route_id=1', '/custom/'),
    ).toBe('/custom/api/public-ingress/account-handoff?route_id=1')

    // Normal SPA routes must stay null (routed by Vue Router)
    for (const spa of [
      '/device-login?code=ABCD-1234',
      '/tenant/t1/public-ingress',
      '/my-devices',
      '/settings',
      '/s',
      '/api/public-ingress/account-handoff-extra',
      '/api/public-ingress/account-handoff/sub',
    ]) {
      expect(resolveServerHandledRedirect(spa, '/')).toBeNull()
      expect(resolveServerHandledRedirect(spa, '/meshharbor/')).toBeNull()
    }

    // Open-redirect and traversal payloads must be rejected
    for (const unsafe of [
      'https://evil.com/s/demo/',
      'http://evil.com/api/public-ingress/account-handoff',
      '//evil.com/s/demo/',
      '///evil.com/s/demo/',
      '/\\evil.com/s/demo/',
      'javascript:alert(1)',
      '/javascript:alert(1)',
      '/s/..//evil.com',
      '/s/demo/../../evil',
      '/s/demo/%2e%2e/%2e%2e/api/auth/logout',
      '/s/demo/%5cevil',
      '/s/demo\r\nSet-Cookie: x=1',
    ]) {
      expect(resolveServerHandledRedirect(unsafe, '/')).toBeNull()
      expect(resolveServerHandledRedirect(unsafe, '/meshharbor/')).toBeNull()
    }
    expect(sanitizeRedirect('/s/..//evil.com')).toBeNull()
  })

  it('uses window.location.assign for server-handled redirects and router.push for SPA routes after password login', async () => {
    const assignSpy = vi.fn()
    const origLocation = window.location
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: { ...origLocation, assign: assignSpy },
    })
    try {
      vi.mocked(api.post).mockResolvedValue({
        user: { id: 'u1', email: 'alice@example.com', username: 'alice', display_name: 'Alice' },
      })

      // 1) Server-handled account-handoff redirect
      const handoff =
        '/meshharbor/api/public-ingress/account-handoff?route_id=6600112233445566778899aa&return_to=https%3A%2F%2Fdemo.s.itachi.fans%2F'
      const { w, router } = await mountAt(`/login?redirect=${encodeURIComponent(handoff)}`)
      const pushSpy = vi.spyOn(router, 'push')
      await w.find('input[autocomplete="username"]').setValue('alice@example.com')
      await w.find('input[autocomplete="current-password"]').setValue('secret-pass')
      await w.find('form').trigger('submit')
      await flushPromises()

      expect(assignSpy).toHaveBeenCalledExactlyOnceWith(handoff)
      expect(pushSpy).not.toHaveBeenCalled()

      // 2) Server-handled /s/<slug>/... redirect
      assignSpy.mockClear()
      const { w: wSlashS, router: routerSlashS } = await mountAt(
        `/login?redirect=${encodeURIComponent('/s/demo/lab?token=1')}`,
      )
      const pushSpySlashS = vi.spyOn(routerSlashS, 'push')
      await wSlashS.find('input[autocomplete="username"]').setValue('alice@example.com')
      await wSlashS.find('input[autocomplete="current-password"]').setValue('secret-pass')
      await wSlashS.find('form').trigger('submit')
      await flushPromises()

      expect(assignSpy).toHaveBeenCalledExactlyOnceWith('/s/demo/lab?token=1')
      expect(pushSpySlashS).not.toHaveBeenCalled()

      // 3) Normal SPA route uses router.push
      assignSpy.mockClear()
      const { w: w2, router: router2 } = await mountAt(
        `/login?redirect=${encodeURIComponent('/device-login?code=ABCD-1234')}`,
      )
      const pushSpy2 = vi.spyOn(router2, 'push')
      await w2.find('input[autocomplete="username"]').setValue('alice@example.com')
      await w2.find('input[autocomplete="current-password"]').setValue('secret-pass')
      await w2.find('form').trigger('submit')
      await flushPromises()

      expect(assignSpy).not.toHaveBeenCalled()
      expect(pushSpy2).toHaveBeenCalledExactlyOnceWith('/device-login?code=ABCD-1234')

      // 4) Open-redirect payload is rejected and falls back to dashboard
      assignSpy.mockClear()
      const { w: w3, router: router3 } = await mountAt(
        `/login?redirect=${encodeURIComponent('//evil.com/s/demo/')}`,
      )
      const pushSpy3 = vi.spyOn(router3, 'push')
      await w3.find('input[autocomplete="username"]').setValue('alice@example.com')
      await w3.find('input[autocomplete="current-password"]').setValue('secret-pass')
      await w3.find('form').trigger('submit')
      await flushPromises()

      expect(assignSpy).not.toHaveBeenCalled()
      expect(pushSpy3).toHaveBeenCalledExactlyOnceWith({ name: 'dashboard' })
    } finally {
      Object.defineProperty(window, 'location', { configurable: true, value: origLocation })
    }
  })
})
