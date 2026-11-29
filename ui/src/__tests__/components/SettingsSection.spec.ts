// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//
// Core Policies visible upfront (cards on desktop, summary panels on phone) +
// collapsed Advanced Policies section (require_system, RC session policy, Keep busy + history).
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import type { Ref } from 'vue'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { createI18n } from 'vue-i18n'
import en from '@/locales/en.json'

const hoisted = vi.hoisted(() => ({
  xs: null as unknown as Ref<boolean>,
  agent: {} as Record<string, unknown>,
}))

vi.mock('vuetify', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vuetify')>()
  const { ref } = await import('vue')
  hoisted.xs = ref(true)
  return { ...actual, useDisplay: () => ({ xs: hoisted.xs }) }
})
vi.mock('@/stores/agents', () => ({ useAgentStore: () => hoisted.agent }))
vi.mock('@/stores/tenant', () => ({
  useTenantStore: () => ({ current: { name: 'Acme Labs', slug: 'acme-labs' } }),
}))

import SettingsSection from '@/components/admin/SettingsSection.vue'

const vuetify = createVuetify({ components, directives })
const i18n = createI18n({ legacy: false, locale: 'en', messages: { en } })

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

function agentState(over: Record<string, unknown> = {}) {
  const fetches = [
    'fetchOrgRcSessionLimits',
    'fetchOrgExecEnabled',
    'fetchOrgSshEnabled',
    'fetchOrgKeepBusyDenied',
    'fetchOrgRcSessionPolicy',
  ]
  return {
    orgExecEnabled: true,
    orgExecRequireSystem: false,
    orgSshEnabled: false,
    orgKeepBusyDenied: false,
    orgKeepBusyDefaultPattern: null,
    orgRcSessionPolicy: { clipboard: 'on', files: 'ask', audio: 'off' },
    orgRcMaxSessionSecs: 3600,
    orgRcIdleSecs: null,
    ...Object.fromEntries(fetches.map((f) => [f, vi.fn()])),
    ...over,
  }
}

function mountAt(width: 'phone' | 'wide', agent: Record<string, unknown> = {}) {
  hoisted.xs.value = width === 'phone'
  hoisted.agent = agentState(agent)
  return mount(SettingsSection, {
    props: { tenantId: 't1' },
    global: { plugins: [vuetify, i18n], stubs: { KeepBusyHistorySection: true } },
    attachTo: document.body,
  })
}

/** Core panel title → its summary text, NBSPs read as spaces. */
function coreSummaries(w: ReturnType<typeof mountAt>): Record<string, string> {
  const out: Record<string, string> = {}
  for (const t of w.findAll('.v-expansion-panel-title')) {
    if (t.attributes('data-testid') === 'settings-advanced-toggle') continue
    const title = t.find('.font-weight-medium').text()
    const s = t.find('[data-testid="settings-gate-summary"]')
    out[title] = s.exists() ? s.text().replace(/ /g, ' ') : ''
  }
  return out
}

afterEach(() => {
  document.body.innerHTML = ''
})

describe('SettingsSection on a phone', () => {
  it('shows the 4 core policy gates with their state and omits removed External Access / Ephemeral Keys', () => {
    const w = mountAt('phone')
    expect(coreSummaries(w)).toEqual({
      'Workspace Settings': 'Acme Labs',
      'Remote command execution': 'On',
      'MeshHarbor SSH': 'Off',
      'Remote session limits': '1 hour max',
    })
    expect(w.text()).not.toContain('External access')
    expect(w.text()).not.toContain('Ephemeral enrollment keys')
    // Nothing of a gate's body until it is opened.
    expect(w.findAll('.v-switch')).toHaveLength(0)
    expect(w.find('[data-testid="settings-advanced-policies"]').exists()).toBe(true)
  })

  it('opens a core gate on demand, with its controls', async () => {
    const w = mountAt('phone')
    await w
      .findAll('.v-expansion-panel-title')
      .find((t) => t.text().includes('MeshHarbor SSH'))!
      .trigger('click')
    await flushPromises()
    expect(w.text()).toContain('Allow SSH sessions in this organization')
    expect(w.findAll('.v-switch')).toHaveLength(1)
  })
})

describe('SettingsSection from 600 px up', () => {
  it('shows 4 core policy cards upfront and keeps Advanced policies collapsed by default', async () => {
    const w = mountAt('wide')
    expect(w.findAll('.v-card')).toHaveLength(4)
    expect(w.find('[data-testid="settings-gate-summary"]').exists()).toBe(false)
    expect(w.text()).toContain('Allow SSH sessions in this organization')
    expect(w.text()).not.toContain('External access')
    expect(w.text()).not.toContain('Ephemeral enrollment keys')

    // Advanced policies start collapsed.
    expect(w.find('[data-testid="org-rc-session-card"]').exists()).toBe(false)
    expect(w.find('[data-testid="org-keep-busy-card"]').exists()).toBe(false)
    expect(w.find('[data-testid="exec-require-system"]').exists()).toBe(false)

    // Expanding Advanced policies reveals require_system, RC session policy, and Keep busy + collapsible history.
    await w.get('[data-testid="settings-advanced-toggle"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="exec-require-system"]').exists()).toBe(true)
    expect(w.find('[data-testid="org-rc-session-card"]').exists()).toBe(true)
    expect(w.find('[data-testid="org-keep-busy-card"]').exists()).toBe(true)
    expect(w.find('[data-testid="org-keep-busy-history-panel"]').exists()).toBe(true)
  })
})
