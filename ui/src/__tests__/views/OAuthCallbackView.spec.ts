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

import OAuthCallbackView from '@/views/auth/OAuthCallbackView.vue'

const vuetify = createVuetify({ components, directives })

async function land(url: string, sessionOk = true) {
  window.history.replaceState({}, '', url)
  vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({ ok: sessionOk })))
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/oauth/callback', component: OAuthCallbackView },
      { path: '/', name: 'dashboard', component: { template: '<div />' } },
      { path: '/login', component: { template: '<div />' } },
    ],
  })
  await router.push('/oauth/callback')
  await router.isReady()
  const w = mount(OAuthCallbackView, { global: { plugins: [vuetify, router] } })
  await flushPromises()
  return w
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
  vi.unstubAllGlobals()
  window.history.replaceState({}, '', '/')
})

describe('OAuthCallbackView — URL cleanup & session check', () => {
  it('cleans `#signup=1` fragment and completes sign-in', async () => {
    const w = await land('/oauth/callback#signup=1')
    expect(window.location.hash).toBe('')
    expect(w.text()).not.toContain('Failed to complete OAuth login')
  })

  it('signs in cleanly for a bare /oauth/callback', async () => {
    const w = await land('/oauth/callback')
    expect(w.text()).not.toContain('Failed to complete OAuth login')
  })

  it('strips legacy `#token=` fragments immediately', async () => {
    await land('/oauth/callback#token=secret-jwt&signup=1')
    expect(window.location.hash).toBe('')
    expect(window.location.href).not.toContain('secret-jwt')
  })

  it('shows failure alert when the session check fails', async () => {
    const w = await land('/oauth/callback#token=secret-jwt&signup=1', false)
    expect(w.text()).toContain('Failed to complete OAuth login')
  })
})
