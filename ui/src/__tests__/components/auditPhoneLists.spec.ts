// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//
// FR-116 P3d — the audit lists on a phone. 100 entries as full cards were
// 43,398 px at 360 px on production: a phone now shows 20 at a time. Wider
// screens keep every row. And a refusal without a message must never also read
// "granted" (a v-else paired with the wrong v-if, from P3a).
//
// FR-120 P4 — a phone card shows what decides (the device, when, the result,
// and an exec entry's command clamped to two lines) and opens on a tap for the
// rest; six labelled lines a card made the audits 3.3–3.6× their desktop
// height.
import { describe, it, expect, vi, beforeAll, beforeEach, afterEach } from 'vitest'
import { setActivePinia, createPinia } from 'pinia'
import { mount, flushPromises } from '@vue/test-utils'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'

beforeAll(() => {
  globalThis.ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  } as unknown as typeof ResizeObserver
})

vi.mock('@/api/client', () => ({
  api: { get: vi.fn(), post: vi.fn(), put: vi.fn(), delete: vi.fn() },
}))

import ExecAuditSection from '@/components/admin/ExecAuditSection.vue'
import type { ExecAuditEntry } from '@/stores/agents'
import { api } from '@/api/client'

const mockApi = vi.mocked(api)
const realWidth = window.innerWidth

function execEntry(i: number, command: string): ExecAuditEntry {
  return {
    tenant_id: 't1',
    agent_id: 'a1',
    user_id: 'u1',
    request_id: `r${i}`,
    source: 'cli',
    shell: 'sh',
    command,
    at: new Date(1_700_000_000_000 - i * 60_000).toISOString(),
    exit_code: 0,
  }
}

function serve(exec: ExecAuditEntry[] = []) {
  mockApi.get.mockImplementation(async (url: string) => {
    if (url.includes('exec-audit')) return { items: exec, total: exec.length } as never
    return { items: [] } as never
  })
}

/** Vuetify reads the window's width when it is created: a phone is 360 px. */
function vuetifyAt(width: number) {
  Object.defineProperty(window, 'innerWidth', { value: width, configurable: true })
  return createVuetify({ components, directives })
}
const execAt = (width: number) =>
  mount(ExecAuditSection, { props: { tenantId: 't1' }, global: { plugins: [vuetifyAt(width)] } })

beforeEach(() => {
  setActivePinia(createPinia())
  vi.clearAllMocks()
})

afterEach(() => {
  Object.defineProperty(window, 'innerWidth', { value: realWidth, configurable: true })
})

describe('the exec audit on a phone (FR-116 P3d)', () => {
  const long = Array.from({ length: 30 }, (_, i) => `step-${i} --flag value`).join(' && ')

  it('clamps a command until its card is tapped, which opens the rest too (FR-120 P4)', async () => {
    serve([execEntry(0, long), execEntry(1, 'uptime')])
    const w = execAt(360)
    await flushPromises()
    const rows = w.findAll('tbody tr')
    const toggle = rows[0].get('[data-testid="audit-row-toggle"]')
    expect(toggle.attributes('aria-expanded')).toBe('false')
    expect(toggle.text()).toContain('ok')
    expect(rows[0].get('code').classes()).not.toContain('audit-cmd--open')
    expect(rows[0].get('td[data-label="Who"]').classes()).toContain('stack-detail')
    // The old per-command "Show all" is gone: the card's own toggle opens it.
    expect(rows[0].get('td[data-label="Command"]').find('button').exists()).toBe(false)
    await toggle.trigger('click')
    const opened = w.findAll('tbody tr')
    expect(opened[0].classes()).toContain('stack-open')
    expect(opened[0].get('[data-testid="audit-row-toggle"]').attributes('aria-expanded')).toBe('true')
    expect(opened[0].get('code').classes()).toContain('audit-cmd--open')
    expect(opened[1].get('code').classes()).not.toContain('audit-cmd--open')
  })

  it('spells out the identity a command ran as, which a desktop keeps in a title', async () => {
    const entry = { ...execEntry(0, 'whoami'), ran_as: 'system' } as ExecAuditEntry
    serve([entry])
    const phone = execAt(360)
    await flushPromises()
    expect(phone.get('td[data-label="Ran as"]').text()).toBe("Ran as SYSTEM through the device's service")
    serve([entry])
    const desk = execAt(1300)
    await flushPromises()
    expect(desk.find('td[data-label="Ran as"]').exists()).toBe(false)
  })

  it('offers no toggle on a wider screen, where the whole command is in its title', async () => {
    serve([execEntry(0, long)])
    const w = execAt(1300)
    await flushPromises()
    expect(w.find('[data-testid="audit-row-toggle"]').exists()).toBe(false)
    const cell = w.get('td[data-label="Command"]')
    expect(cell.find('button').exists()).toBe(false)
    expect(cell.get('code').attributes('title')).toBe(long)
    expect(w.findAll('tbody tr td').map((td) => td.attributes('data-label'))).toEqual(['When', 'Device', 'Who', 'Via', 'Command', 'Result'])
  })
})
