// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { reactive, type Ref } from 'vue'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import i18n, { setLocale } from '@/plugins/i18n'
import { ADMINISTRATOR } from '@/utils/permissions'
import type { Member } from '@/stores/members'

const hoisted = vi.hoisted(() => ({
  xs: null as unknown as Ref<boolean>,
  members: null as unknown as {
    items: Member[]
    total: number
    loading: boolean
    error: string | null
    fetchMembers: ReturnType<typeof vi.fn>
    addByEmail: ReturnType<typeof vi.fn>
    removeMember: ReturnType<typeof vi.fn>
  },
  tenant: null as unknown as {
    tenants: Array<{ id: string; name: string; slug: string; owner_id?: string }>
    current: { id: string; name: string; slug: string; owner_id?: string } | null
    myPermissions: number | null
    myPermissionsTenantId: string | null
    isOwner: boolean
  },
  auth: null as unknown as {
    user: { id: string; display_name: string; email: string; is_platform_admin?: boolean } | null
    isPlatformAdmin: boolean
  },
}))

vi.mock('vuetify', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vuetify')>()
  const { ref } = await import('vue')
  hoisted.xs = ref(false)
  return { ...actual, useDisplay: () => ({ xs: hoisted.xs }) }
})
vi.mock('@/stores/members', () => ({ useMembersStore: () => hoisted.members }))
vi.mock('@/stores/tenant', () => ({ useTenantStore: () => hoisted.tenant }))
vi.mock('@/stores/auth', () => ({ useAuthStore: () => hoisted.auth }))

import MembersSection from '@/components/admin/MembersSection.vue'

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
  if (!('visualViewport' in g)) {
    g.visualViewport = {
      width: 1280,
      height: 800,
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

function mkMember(over: Partial<Member> & { id: string; user_id: string }): Member {
  return {
    display_name: over.id,
    email: `${over.id}@example.com`,
    nickname: null,
    role_ids: [],
    joined_at: '2026-01-15T00:00:00Z',
    is_platform_admin: false,
    ...over,
  }
}

beforeEach(() => {
  setLocale('en')
  hoisted.xs.value = false
  hoisted.members = reactive({
    items: [
      mkMember({
        id: 'm1',
        user_id: 'u-plat',
        display_name: 'Platform Root',
        email: 'root@example.com',
        is_platform_admin: true,
      }),
      mkMember({
        id: 'm2',
        user_id: 'u-owner',
        display_name: 'Owner Alice',
        email: 'owner@example.com',
        is_platform_admin: false,
      }),
      mkMember({
        id: 'm3',
        user_id: 'u-admin',
        display_name: 'Tenant Admin Bob',
        email: 'admin@example.com',
        role_ids: ['r-admin'],
        is_platform_admin: false,
      }),
      mkMember({
        id: 'm4',
        user_id: 'u-user',
        display_name: 'Regular Carol',
        email: 'carol@example.com',
        role_ids: ['r-ops'],
        is_platform_admin: false,
      }),
    ],
    total: 4,
    loading: false,
    error: null,
    fetchMembers: vi.fn().mockResolvedValue(undefined),
    addByEmail: vi.fn().mockResolvedValue({ id: 'm5', user_id: 'u5', tenant_id: 't1' }),
    removeMember: vi.fn().mockResolvedValue({ removed: true }),
  })
  hoisted.tenant = reactive({
    tenants: [{ id: 't1', name: 'Acme', slug: 'acme', owner_id: 'u-owner' }],
    current: { id: 't1', name: 'Acme', slug: 'acme', owner_id: 'u-owner' },
    myPermissions: ADMINISTRATOR,
    myPermissionsTenantId: 't1',
    isOwner: false,
  })
  hoisted.auth = reactive({
    user: { id: 'u-plat', display_name: 'Platform Root', email: 'root@example.com', is_platform_admin: true },
    isPlatformAdmin: true,
  })
})

afterEach(() => {
  setLocale('en')
  document.body.innerHTML = ''
})

function mountMembers(tenantId = 't1') {
  return mount(MembersSection, {
    props: { tenantId },
    global: { plugins: [vuetify, i18n] },
    attachTo: document.body,
  })
}

describe('MembersSection — authoritative Platform SuperAdmin tier vs tenant roles', () => {
  it('classifies ONLY is_platform_admin=true as Super Admin; tenant owner and tenant ADMINISTRATOR display as User', async () => {
    const w = mountMembers()
    await flushPromises()

    const chips = w.findAll('[data-testid="member-tier-chip"]')
    expect(chips).toHaveLength(4)
    expect(chips.map((c) => c.attributes('data-tier'))).toEqual([
      'super_admin',
      'user',
      'user',
      'user',
    ])
    expect(chips.map((c) => c.text().trim())).toEqual(['Super Admin', 'User', 'User', 'User'])

    // No multi-role editor dialog or Roles column action buttons
    expect(w.text()).not.toContain('Operator')
    expect(w.find('.mdi-shield-account').exists()).toBe(false)

    // Tenant owner (Owner Alice) is locked with the crown even though she is not a Platform SuperAdmin;
    // non-owner members (Platform Root self -> Leave, Tenant Admin Bob -> Remove, Regular Carol -> Remove)
    // remain actionable.
    expect(w.findAll('[data-testid="member-owner-locked"]')).toHaveLength(1)
    const actionBtns = w.findAll('[data-testid="member-remove-btn"]')
    expect(actionBtns).toHaveLength(3)
    expect(actionBtns.map((b) => b.text().trim())).toEqual(['Leave', 'Remove', 'Remove'])
  })

  it('renders localized Chinese tier labels (超管 for platform admin, 普通用户 for tenant owner/admin/member)', async () => {
    setLocale('zh-CN')
    const w = mountMembers()
    await flushPromises()

    expect(w.text()).toContain('身份')
    const chips = w.findAll('[data-testid="member-tier-chip"]')
    expect(chips.map((c) => c.text().trim())).toEqual(['超管', '普通用户', '普通用户', '普通用户'])
  })

  it('falls back to authStore.isPlatformAdmin for self ONLY when member.is_platform_admin is undefined, never elevating tenant owner or admin', async () => {
    hoisted.tenant.isOwner = false
    hoisted.tenant.myPermissions = 0
    hoisted.auth.user = {
      id: 'u-plat',
      display_name: 'Platform Super',
      email: 'root@example.com',
      is_platform_admin: true,
    }
    hoisted.auth.isPlatformAdmin = true
    hoisted.members.items = [
      mkMember({
        id: 'm1',
        user_id: 'u-plat',
        display_name: 'Platform Super',
        email: 'root@example.com',
        is_platform_admin: undefined,
      }),
      mkMember({
        id: 'm2',
        user_id: 'u-owner',
        display_name: 'Org Owner',
        email: 'owner@example.com',
        is_platform_admin: undefined,
      }),
      mkMember({
        id: 'm3',
        user_id: 'u-admin',
        display_name: 'Org Admin',
        email: 'admin@example.com',
        role_ids: ['r-admin'],
        is_platform_admin: undefined,
      }),
    ]

    const w = mountMembers()
    await flushPromises()

    const chips = w.findAll('[data-testid="member-tier-chip"]')
    expect(chips.map((c) => c.attributes('data-tier'))).toEqual(['super_admin', 'user', 'user'])

    // Explicit `is_platform_admin: false` on self overrides stale authStore flag.
    hoisted.members.items[0]!.is_platform_admin = false
    await flushPromises()
    expect(
      w.findAll('[data-testid="member-tier-chip"]').map((c) => c.attributes('data-tier')),
    ).toEqual(['user', 'user', 'user'])
  })

  it('computes member remove/leave eligibility from tenant ownership & KICK_MEMBERS rather than display tier', async () => {
    // Ordinary non-owner member with zero tenant permissions viewing the org
    hoisted.auth.user = {
      id: 'u-user',
      display_name: 'Regular Carol',
      email: 'carol@example.com',
      is_platform_admin: false,
    }
    hoisted.auth.isPlatformAdmin = false
    hoisted.tenant.isOwner = false
    hoisted.tenant.myPermissions = 0

    const w = mountMembers()
    await flushPromises()

    // Cannot add members without INVITE_MEMBERS
    expect(w.text()).not.toContain('Add member')
    // Tenant owner still has crown lock
    expect(w.findAll('[data-testid="member-owner-locked"]')).toHaveLength(1)
    // Only self (Regular Carol) has a Leave button; cannot kick other members
    const actionBtns = w.findAll('[data-testid="member-remove-btn"]')
    expect(actionBtns).toHaveLength(1)
    expect(actionBtns[0]!.text().trim()).toBe('Leave')
  })

  it('supports adding a member by email and removing a non-owner member', async () => {
    const w = mountMembers()
    await flushPromises()

    // Remove regular user Carol (third action button: Leave u-plat, Remove u-admin, Remove u-user)
    const btns = w.findAll('[data-testid="member-remove-btn"]')
    await btns[2]!.trigger('click')
    await flushPromises()
    const confirmBtn = [...document.querySelectorAll('button')].find(
      (b) => b.textContent?.trim() === 'Confirm' || b.textContent?.includes('Confirm'),
    )
    expect(confirmBtn).toBeTruthy()
    confirmBtn!.click()
    await flushPromises()
    expect(hoisted.members.removeMember).toHaveBeenCalledWith('t1', 'u-user')

    // Add member by email
    const addTrigger = w.findAll('button').find((b) => b.text().includes('Add member'))
    expect(addTrigger).toBeTruthy()
    await addTrigger!.trigger('click')
    await flushPromises()
    const emailInput = document.querySelector('input[type="email"]') as HTMLInputElement | null
    expect(emailInput).toBeTruthy()
    emailInput!.value = 'new@example.com'
    emailInput!.dispatchEvent(new Event('input', { bubbles: true }))
    await flushPromises()
    const submitBtn = [...document.querySelectorAll<HTMLButtonElement>('.v-overlay__content button')].find(
      (b) => b.textContent?.trim() === 'Add',
    )
    expect(submitBtn).toBeTruthy()
    submitBtn!.click()
    await flushPromises()
    expect(hoisted.members.addByEmail).toHaveBeenCalledWith('t1', 'new@example.com')
  })

  it('shows authoritative tier pill and owner lock cleanly on phone rows', async () => {
    hoisted.xs.value = true
    const w = mountMembers()
    await flushPromises()

    const chips = w.findAll('[data-testid="member-tier-chip"]')
    expect(chips.map((c) => c.attributes('data-tier'))).toEqual([
      'super_admin',
      'user',
      'user',
      'user',
    ])

    // Expand tenant owner row (index 1) and regular user row (index 3)
    const toggles = w.findAll('[data-testid="member-row-toggle"]')
    await toggles[1]!.trigger('click')
    await toggles[3]!.trigger('click')
    await flushPromises()

    expect(w.findAll('[data-testid="member-row-details"]')).toHaveLength(2)
    expect(w.find('.mdi-shield-account').exists()).toBe(false)
    expect(w.findAll('[data-testid="member-owner-locked"]')).toHaveLength(1)
    expect(w.findAll('[data-testid="member-remove-btn"]')).toHaveLength(1)
  })
})
