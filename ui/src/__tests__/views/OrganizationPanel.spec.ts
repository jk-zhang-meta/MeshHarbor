// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { reactive } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter, type RouteRecordRaw } from 'vue-router'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import i18n from '@/plugins/i18n'
import appRouter from '@/plugins/router'
import { ADMINISTRATOR } from '@/utils/permissions'

const hoisted = vi.hoisted(() => ({
  tenant: null as unknown as {
    current: { id: string; name: string; slug: string } | null
    myPermissions: number | null
    myPermissionsTenantId: string | null
    isOwner: boolean
  },
}))

vi.mock('@/stores/tenant', () => ({ useTenantStore: () => hoisted.tenant }))

import OrganizationPanel from '@/views/admin/OrganizationPanel.vue'

const vuetify = createVuetify({ components, directives })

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

function findAdminRecord(records: readonly RouteRecordRaw[]): RouteRecordRaw {
  for (const r of records) {
    if (r.path === 'admin') return r
    if (r.children) {
      try {
        return findAdminRecord(r.children)
      } catch {
        // continue
      }
    }
  }
  throw new Error('admin route record not found in router')
}

function makeTestRouter() {
  const adminRecord = findAdminRecord(appRouter.options.routes)
  return createRouter({
    history: createMemoryHistory(),
    routes: [
      {
        path: '/tenant/:tenantId',
        children: [
          {
            path: adminRecord.path,
            redirect: adminRecord.redirect,
            meta: adminRecord.meta,
            component: OrganizationPanel,
            children: adminRecord.children ?? [],
          },
        ],
      },
    ],
  })
}

beforeEach(() => {
  hoisted.tenant = reactive({
    current: { id: 't1', name: 'Acme', slug: 'acme' },
    myPermissions: ADMINISTRATOR,
    myPermissionsTenantId: 't1',
    isOwner: true,
  })
})

afterEach(() => {
  document.body.innerHTML = ''
})

describe('OrganizationPanel — owner grants and legacy /roles redirect', () => {
  it('includes grants only for an owner of the displayed organization', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const router = makeTestRouter()
    await router.push('/tenant/t1/admin/members')
    await router.isReady()

    const w = mount(OrganizationPanel, {
      global: {
        plugins: [pinia, vuetify, i18n, router],
        stubs: {
          MembersSection: { template: '<div data-testid="stub-members" />' },
          InviteManageView: { template: '<div data-testid="stub-invites" />' },
          SettingsSection: { template: '<div data-testid="stub-settings" />' },
          GrantsSection: { props: ['tenantId'], template: '<div data-testid="stub-grants">{{ tenantId }}</div>' },
        },
      },
      attachTo: document.body,
    })
    await flushPromises()

    expect(w.find('[data-testid="org-tab-members"]').exists()).toBe(true)
    expect(w.find('[data-testid="org-tab-policies"]').exists()).toBe(true)
    expect(w.find('[data-testid="org-tab-roles"]').exists()).toBe(false)
    expect(w.find('[data-testid="stub-members"]').exists()).toBe(true)
    expect(w.find('[data-testid="org-tab-grants"]').exists()).toBe(true)
    hoisted.tenant.myPermissionsTenantId = 't2'
    await flushPromises()
    expect(w.find('[data-testid="org-tab-grants"]').exists()).toBe(false)
    hoisted.tenant.myPermissionsTenantId = 't1'
    hoisted.tenant.isOwner = false
    await flushPromises()
    expect(w.find('[data-testid="org-tab-grants"]').exists()).toBe(false)
    hoisted.tenant.isOwner = true

    await router.push('/tenant/t1/admin/settings')
    await flushPromises()
    expect(w.find('[data-testid="stub-settings"]').exists()).toBe(true)

    await router.push('/tenant/t1/admin/grants')
    await flushPromises()
    expect(w.get('[data-testid="stub-grants"]').text()).toBe('t1')
    expect(w.find('[data-testid="stub-settings"]').exists()).toBe(false)
    w.unmount()
  })

  it('gracefully redirects legacy /admin/roles URL and named route to admin-members', async () => {
    const router = makeTestRouter()

    await router.push('/tenant/t1/admin/roles?foo=1')
    await router.isReady()
    expect(router.currentRoute.value.name).toBe('admin-members')
    expect(router.currentRoute.value.params.tenantId).toBe('t1')
    expect(router.currentRoute.value.query.foo).toBe('1')

    await router.push({ name: 'admin-roles', params: { tenantId: 't2' } })
    expect(router.currentRoute.value.name).toBe('admin-members')
    expect(router.currentRoute.value.params.tenantId).toBe('t2')
  })
})
