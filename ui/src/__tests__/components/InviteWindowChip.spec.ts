// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//
// The "invited" badge beside a device's name: opening it shows when the device
// joined, when its access ends, the whole length and what is left — counted
// when it opens, not when the list loaded.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import InviteWindowChip from '@/components/admin/InviteWindowChip.vue'

const vuetify = createVuetify({ components, directives })
const WIN = { joined_at: '2026-12-01T00:00:00Z', access_until: '2026-12-31T12:00:00Z' }

let opened: ReturnType<typeof mount> | null = null
function chip(win = WIN) {
  opened = mount(InviteWindowChip, {
    props: { window: win },
    attrs: { class: 'ml-2' },
    global: { plugins: [vuetify] },
    attachTo: document.body,
  })
  return opened
}
const cell = (id: string) => document.body.querySelector(`[data-testid="device-invite-${id}"]`)?.textContent

// An overlay measures itself against the viewport; jsdom has neither of these.
beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] })
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  )
  vi.stubGlobal('visualViewport', {
    width: 1280,
    height: 800,
    offsetLeft: 0,
    offsetTop: 0,
    pageLeft: 0,
    pageTop: 0,
    scale: 1,
    addEventListener() {},
    removeEventListener() {},
  })
})

afterEach(() => {
  opened?.unmount()
  opened = null
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

describe('InviteWindowChip', () => {
  it('is a small labelled chip carrying the parent class', () => {
    vi.setSystemTime(new Date('2026-12-11T06:00:00Z'))
    const c = chip().find('[data-testid="device-invite-chip"]')
    expect(c.text()).toBe('Invited')
    expect(c.classes()).toContain('ml-2')
    expect(c.classes()).toContain('v-chip--size-x-small')
    expect(c.attributes('aria-label')).toContain('Invited device: joined')
  })

  it('shows joined, ends, total and remaining, as of the moment it opens', async () => {
    vi.setSystemTime(new Date('2026-12-01T06:00:00Z'))
    const w = chip()
    // The page sat open for ten days before anyone looked.
    vi.setSystemTime(new Date('2026-12-21T12:00:00Z'))
    await w.find('[data-testid="device-invite-chip"]').trigger('click')
    await flushPromises()
    expect(document.body.querySelector('[data-testid="device-invite-tip"]')).not.toBeNull()
    expect(cell('joined')).toContain('2026')
    expect(cell('ends')).toContain('2026')
    expect(cell('total')).toBe('30 d 12 h')
    expect(cell('remaining')).toBe('10 d 0 h')
  })

  it('turns amber in the last hour', () => {
    vi.setSystemTime(new Date('2026-12-31T11:30:00Z'))
    const c = chip().find('[data-testid="device-invite-chip"]')
    expect(c.classes()).toContain('text-warning')
  })

  it('renders nothing for a window it cannot read', () => {
    const w = chip({ joined_at: 'x', access_until: 'y' })
    expect(w.find('[data-testid="device-invite-chip"]').exists()).toBe(false)
  })
})
