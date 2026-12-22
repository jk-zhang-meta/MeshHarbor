// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//
// OAuth callback strips fragments/queries and validates the cookie session.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { createMemoryHistory, createRouter } from 'vue-router'

// The store is a stub here; what the callback does to the REAL store (the
// user menu's `isAuthenticated`) is OAuthCallbackView.session.spec.ts.
vi.mock('@/stores/auth', () => ({
  useAuthStore: () => ({
    adoptCookieSession: vi.fn(() => Promise.resolve()),
    forgetLocalSession: vi.fn(),
  }),
}))
vi.mock('@/stores/ws', () => ({ useWsStore: () => ({ connect: vi.fn() }) }))

import OAuthCallbackView, { resolveServerHandledRedirect } from '@/views/auth/OAuthCallbackView.vue'

const vuetify = createVuetify({ components, directives })

async function land(url: string, sessionOk = true) {
  window.history.replaceState({}, '', url)
  vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({ ok: sessionOk })))
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/oauth/callback', component: OAuthCallbackView },
      { path: '/device-login', name: 'device-login', component: { template: '<div />' } },
      { path: '/', name: 'dashboard', component: { template: '<div />' } },
      { path: '/login', component: { template: '<div />' } },
    ],
  })
  await router.push('/oauth/callback')
  await router.isReady()
  const w = mount(OAuthCallbackView, { global: { plugins: [vuetify, router] } })
  await flushPromises()
  return { w, router }
}

beforeEach(() => {
  // jsdom has none; the page's spinner (VProgressCircular) needs one.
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
  window.history.replaceState({}, '', '/')
})

describe('OAuthCallbackView — URL cleanup & session check', () => {
  it('cleans `#signup=1` fragment and completes sign-in', async () => {
    const { w } = await land('/oauth/callback#signup=1')
    expect(window.location.hash).toBe('')
    expect(w.text()).not.toContain('Failed to complete OAuth login')
  })

  it('signs in cleanly for a bare /oauth/callback', async () => {
    const { w } = await land('/oauth/callback')
    expect(w.text()).not.toContain('Failed to complete OAuth login')
  })

  it('strips legacy `#token=` fragments immediately', async () => {
    await land('/oauth/callback#token=secret-jwt&signup=1')
    expect(window.location.hash).toBe('')
    expect(window.location.href).not.toContain('secret-jwt')
  })

  it('shows failure alert when the session check fails', async () => {
    const { w } = await land('/oauth/callback#token=secret-jwt&signup=1', false)
    expect(w.text()).toContain('Failed to complete OAuth login')
  })
})

describe('OAuthCallbackView — server-handled post-login redirects (H3)', () => {
  it('resolves server-handled paths with or without BASE_URL prefix and rejects open redirects', () => {
    expect(
      resolveServerHandledRedirect('/api/public-ingress/account-handoff?route_id=1', '/meshharbor/'),
    ).toBe('/meshharbor/api/public-ingress/account-handoff?route_id=1')
    expect(
      resolveServerHandledRedirect(
        '/meshharbor/api/public-ingress/account-handoff?route_id=1',
        '/meshharbor/',
      ),
    ).toBe('/meshharbor/api/public-ingress/account-handoff?route_id=1')
    expect(resolveServerHandledRedirect('/s/demo/', '/meshharbor/')).toBe('/meshharbor/s/demo/')
    expect(resolveServerHandledRedirect('/device-login?code=ABCD-1234', '/meshharbor/')).toBeNull()
    expect(resolveServerHandledRedirect('//evil.com/s/demo/', '/meshharbor/')).toBeNull()
  })

  it('navigates via window.location.assign for server-handled query & storage redirects and router.push for SPA routes', async () => {
    const assignSpy = vi.fn()
    const origLocation = window.location

    const handoff =
      '/meshharbor/api/public-ingress/account-handoff?route_id=6600112233445566778899aa&return_to=https%3A%2F%2Fdemo.s.itachi.fans%2F'
    window.history.replaceState({}, '', `/oauth/callback?redirect=${encodeURIComponent(handoff)}`)
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: {
        ...origLocation,
        pathname: '/oauth/callback',
        search: `?redirect=${encodeURIComponent(handoff)}`,
        assign: assignSpy,
      },
    })
    try {
      vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({ ok: true })))
      const router = createRouter({
        history: createMemoryHistory(),
        routes: [
          { path: '/oauth/callback', component: OAuthCallbackView },
          { path: '/device-login', name: 'device-login', component: { template: '<div />' } },
          { path: '/', name: 'dashboard', component: { template: '<div />' } },
        ],
      })
      await router.push('/oauth/callback')
      await router.isReady()
      const pushSpy = vi.spyOn(router, 'push')

      mount(OAuthCallbackView, { global: { plugins: [vuetify, router] } })
      await flushPromises()

      expect(assignSpy).toHaveBeenCalledExactlyOnceWith(handoff)
      expect(pushSpy).not.toHaveBeenCalled()

      // sessionStorage fallback for /s/<slug>/...
      assignSpy.mockClear()
      sessionStorage.setItem('pending_redirect', '/s/demo/lab?token=1')
      Object.defineProperty(window, 'location', {
        configurable: true,
        value: {
          ...origLocation,
          pathname: '/oauth/callback',
          search: '',
          assign: assignSpy,
        },
      })
      mount(OAuthCallbackView, { global: { plugins: [vuetify, router] } })
      await flushPromises()

      expect(assignSpy).toHaveBeenCalledExactlyOnceWith('/s/demo/lab?token=1')
      expect(sessionStorage.getItem('pending_redirect')).toBeNull()
      expect(pushSpy).not.toHaveBeenCalled()

      // Normal SPA route uses router.push
      assignSpy.mockClear()
      Object.defineProperty(window, 'location', {
        configurable: true,
        value: {
          ...origLocation,
          pathname: '/oauth/callback',
          search: '?redirect=%2Fdevice-login%3Fcode%3DABCD-1234',
          assign: assignSpy,
        },
      })
      mount(OAuthCallbackView, { global: { plugins: [vuetify, router] } })
      await flushPromises()

      expect(assignSpy).not.toHaveBeenCalled()
      expect(pushSpy).toHaveBeenCalledExactlyOnceWith('/device-login?code=ABCD-1234')

      // Open-redirect payload is rejected and falls back to dashboard
      assignSpy.mockClear()
      pushSpy.mockClear()
      Object.defineProperty(window, 'location', {
        configurable: true,
        value: {
          ...origLocation,
          pathname: '/oauth/callback',
          search: '?redirect=%2F%2Fevil.com%2Fs%2Fdemo%2F',
          assign: assignSpy,
        },
      })
      mount(OAuthCallbackView, { global: { plugins: [vuetify, router] } })
      await flushPromises()

      expect(assignSpy).not.toHaveBeenCalled()
      expect(pushSpy).toHaveBeenCalledExactlyOnceWith({ name: 'dashboard' })
    } finally {
      Object.defineProperty(window, 'location', { configurable: true, value: origLocation })
    }
  })
})
