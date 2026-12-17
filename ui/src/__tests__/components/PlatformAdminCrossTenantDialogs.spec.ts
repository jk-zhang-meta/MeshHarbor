// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//
// Regression tests for Platform-Admin cross-tenant controls across
// RemoteConfigDialog, SshPolicyDialog, ExecPolicyDialog, RemoteControl
// (canPublishTouch), and EN/zh-CN devDrawer locale parity.
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import RemoteConfigDialog from '@/components/admin/RemoteConfigDialog.vue'
import SshPolicyDialog from '@/components/admin/SshPolicyDialog.vue'
import ExecPolicyDialog from '@/components/admin/ExecPolicyDialog.vue'
import ManagedSwitch from '@/components/admin/ManagedSwitch.vue'
import { useAuthStore } from '@/stores/auth'
import { useTenantStore } from '@/stores/tenant'
import { useAgentStore, type Agent, type TenantMember } from '@/stores/agents'
import { api } from '@/api/client'
import { DEFAULT_MEMBER } from '@/utils/permissions'
import en from '@/locales/en.json'
import zhCN from '@/locales/zh-CN.json'
import { setLocale } from '@/plugins/i18n'

const vuetify = createVuetify({ components, directives })

const TENANT_A = 'aaaaaaaaaaaaaaaaaaaaaaaa'
const TENANT_B = 'bbbbbbbbbbbbbbbbbbbbbbbb'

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

let wrapper: VueWrapper | null = null
afterEach(() => {
  wrapper?.unmount()
  wrapper = null
  document.body.innerHTML = ''
})

function makeAgent(tenantId: string, id: string, name: string): Agent {
  return {
    id,
    tenant_id: tenantId,
    owner_user_id: 'owner-1',
    name,
    machine_id: `m-${id}`,
    os: 'linux',
    agent_version: '7.1.0',
    status: 'online',
    presence: 'online',
    is_online: true,
    last_seen_at: '2026-12-16T00:00:00Z',
    access_policy: {
      consent_mode: 'prompt',
      allowed_role_ids: [],
      allowed_user_ids: [],
      auto_terminate_idle_minutes: null,
    },
  }
}

function setupStores(opts: { platformAdmin: boolean }) {
  const pinia = createPinia()
  setActivePinia(pinia)
  const authStore = useAuthStore()
  authStore.user = {
    id: 'u-1',
    username: opts.platformAdmin ? 'rootadmin' : 'member',
    email: 'user@example.com',
    display_name: 'User',
    is_platform_admin: opts.platformAdmin,
  } as never

  const tenantStore = useTenantStore()
  tenantStore.myPermissions = DEFAULT_MEMBER
  tenantStore.isOwner = false

  const agentStore = useAgentStore()
  const fetchOrgExecEnabled = vi
    .spyOn(agentStore, 'fetchOrgExecEnabled')
    .mockImplementation(async (tid: string) => {
      const val = tid === TENANT_A
      agentStore.orgExecEnabledByTenant[tid] = val
      agentStore.orgExecEnabled = val
    })
  const fetchOrgSshEnabled = vi
    .spyOn(agentStore, 'fetchOrgSshEnabled')
    .mockImplementation(async (tid: string) => {
      const val = tid === TENANT_A
      agentStore.orgSshEnabledByTenant[tid] = val
      agentStore.orgSshEnabled = val
    })
  const fetchTenantMembers = vi
    .spyOn(agentStore, 'fetchTenantMembers')
    .mockImplementation(async (tid: string) => {
      const items: TenantMember[] = [
        { user_id: `u-${tid}`, display_name: `Member of ${tid}`, nickname: null },
      ]
      agentStore.tenantMembersByTenant[tid] = items
      agentStore.tenantMembers = items
    })

  return {
    pinia,
    authStore,
    tenantStore,
    agentStore,
    fetchOrgExecEnabled,
    fetchOrgSshEnabled,
    fetchTenantMembers,
  }
}

describe('Platform-Admin Cross-Tenant Dialogs & Permissions', () => {
  beforeEach(() => {
    setLocale('en')
    vi.clearAllMocks()
  })

  it('allows platform admin to grant exec and SSH in RemoteConfigDialog even without tenant membership permissions, and disables switches for ordinary members', async () => {
    const adminCtx = setupStores({ platformAdmin: true })
    wrapper = mount(RemoteConfigDialog, {
      props: {
        modelValue: true,
        tenantId: TENANT_B,
        agent: makeAgent(TENANT_B, 'ag-b', 'foreign-box'),
      },
      global: { plugins: [adminCtx.pinia, vuetify] },
      attachTo: document.body,
    })
    await flushPromises()

    const adminSwitches = wrapper.findAllComponents(ManagedSwitch)
    expect(adminSwitches).toHaveLength(2)
    expect(adminSwitches[0]!.props('disabled')).toBe(false)
    expect(adminSwitches[1]!.props('disabled')).toBe(false)
    expect(document.body.textContent).not.toContain('EXEC_DEVICE')
    expect(document.body.textContent).not.toContain('SSH_DEVICE')

    wrapper.unmount()
    wrapper = null
    document.body.innerHTML = ''

    const memberCtx = setupStores({ platformAdmin: false })
    wrapper = mount(RemoteConfigDialog, {
      props: {
        modelValue: true,
        tenantId: TENANT_B,
        agent: makeAgent(TENANT_B, 'ag-b', 'foreign-box'),
      },
      global: { plugins: [memberCtx.pinia, vuetify] },
      attachTo: document.body,
    })
    await flushPromises()

    const memberSwitches = wrapper.findAllComponents(ManagedSwitch)
    expect(memberSwitches).toHaveLength(2)
    expect(memberSwitches[0]!.props('disabled')).toBe(true)
    expect(memberSwitches[1]!.props('disabled')).toBe(true)
  })

  it('refetches org exec/SSH flags in RemoteConfigDialog whenever opening for a different tenantId', async () => {
    const ctx = setupStores({ platformAdmin: true })
    // Pre-populate store with stale data from another tenant before first open.
    ctx.agentStore.orgExecEnabled = true
    ctx.agentStore.orgSshEnabled = true

    wrapper = mount(RemoteConfigDialog, {
      props: {
        modelValue: true,
        tenantId: TENANT_A,
        agent: makeAgent(TENANT_A, 'ag-a', 'admin-box'),
      },
      global: { plugins: [ctx.pinia, vuetify] },
      attachTo: document.body,
    })
    await flushPromises()
    expect(ctx.fetchOrgExecEnabled).toHaveBeenCalledWith(TENANT_A)
    expect(ctx.fetchOrgSshEnabled).toHaveBeenCalledWith(TENANT_A)

    ctx.fetchOrgExecEnabled.mockClear()
    ctx.fetchOrgSshEnabled.mockClear()

    // Close and re-open on another account's tenant -> MUST refetch for TENANT_B!
    await wrapper.setProps({ modelValue: false })
    await wrapper.setProps({
      modelValue: true,
      tenantId: TENANT_B,
      agent: makeAgent(TENANT_B, 'ag-b', 'zhidazhou-box'),
    })
    await flushPromises()
    expect(ctx.fetchOrgExecEnabled).toHaveBeenCalledWith(TENANT_B)
    expect(ctx.fetchOrgSshEnabled).toHaveBeenCalledWith(TENANT_B)
  })

  it('refetches tenant members and org SSH flag in SshPolicyDialog whenever opening for a different tenantId', async () => {
    const ctx = setupStores({ platformAdmin: true })
    ctx.agentStore.tenantMembers = [{ user_id: 'stale', display_name: 'Stale', nickname: null }]
    ctx.agentStore.orgSshEnabled = true

    wrapper = mount(SshPolicyDialog, {
      props: {
        modelValue: true,
        tenantId: TENANT_A,
        agent: makeAgent(TENANT_A, 'ag-a', 'admin-box'),
      },
      global: { plugins: [ctx.pinia, vuetify] },
      attachTo: document.body,
    })
    await flushPromises()
    expect(ctx.fetchTenantMembers).toHaveBeenCalledWith(TENANT_A)
    expect(ctx.fetchOrgSshEnabled).toHaveBeenCalledWith(TENANT_A)

    ctx.fetchTenantMembers.mockClear()
    ctx.fetchOrgSshEnabled.mockClear()

    await wrapper.setProps({ modelValue: false })
    await wrapper.setProps({
      modelValue: true,
      tenantId: TENANT_B,
      agent: makeAgent(TENANT_B, 'ag-b', 'zhidazhou-box'),
    })
    await flushPromises()
    expect(ctx.fetchTenantMembers).toHaveBeenCalledWith(TENANT_B)
    expect(ctx.fetchOrgSshEnabled).toHaveBeenCalledWith(TENANT_B)
  })

  it('refetches tenant members and org exec flag in ExecPolicyDialog whenever opening for a different tenantId', async () => {
    const ctx = setupStores({ platformAdmin: true })
    ctx.agentStore.tenantMembers = [{ user_id: 'stale', display_name: 'Stale', nickname: null }]
    ctx.agentStore.orgExecEnabled = true

    wrapper = mount(ExecPolicyDialog, {
      props: {
        modelValue: true,
        tenantId: TENANT_A,
        agent: makeAgent(TENANT_A, 'ag-a', 'admin-box'),
      },
      global: { plugins: [ctx.pinia, vuetify] },
      attachTo: document.body,
    })
    await flushPromises()
    expect(ctx.fetchTenantMembers).toHaveBeenCalledWith(TENANT_A)
    expect(ctx.fetchOrgExecEnabled).toHaveBeenCalledWith(TENANT_A)

    ctx.fetchTenantMembers.mockClear()
    ctx.fetchOrgExecEnabled.mockClear()

    await wrapper.setProps({ modelValue: false })
    await wrapper.setProps({
      modelValue: true,
      tenantId: TENANT_B,
      agent: makeAgent(TENANT_B, 'ag-b', 'zhidazhou-box'),
    })
    await flushPromises()
    expect(ctx.fetchTenantMembers).toHaveBeenCalledWith(TENANT_B)
    expect(ctx.fetchOrgExecEnabled).toHaveBeenCalledWith(TENANT_B)
  })

  it('grants canPublishTouch in RemoteControl.vue to platform admins across tenants', () => {
    const src = readFileSync(resolve(process.cwd(), 'src/views/remote/RemoteControl.vue'), 'utf8')
    const idx = src.indexOf('const canPublishTouch = ref(false)')
    expect(idx).toBeGreaterThan(-1)
    const snippet = src.slice(idx, idx + 700)
    expect(snippet).toContain('authStore.user?.is_platform_admin')
    expect(snippet).toContain('canManageOrgSettings(tenants.myPermissions, tenants.isOwner)')
  })

  it('keeps 100% EN / ZH-CN parity for mh.devDrawer keys including policy status labels', () => {
    const enKeys = Object.keys(en.mh.devDrawer).sort()
    const zhKeys = Object.keys(zhCN.mh.devDrawer).sort()
    expect(enKeys).toEqual(zhKeys)
    expect(en.mh.devDrawer.policyOn).toBe('ON')
    expect(en.mh.devDrawer.policyOff).toBe('OFF')
    expect(zhCN.mh.devDrawer.policyOn).toBe('已开启')
    expect(zhCN.mh.devDrawer.policyOff).toBe('已关闭')
  })

  it('isolates tenant members and org settings when alternating Exec(A) -> SSH(B) -> Exec(A) on a shared store', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const authStore = useAuthStore()
    authStore.user = {
      id: 'u-root',
      username: 'rootadmin',
      email: 'root@example.com',
      display_name: 'Root Admin',
      is_platform_admin: true,
    } as never

    const apiGet = vi.spyOn(api, 'get').mockImplementation(async (path: string) => {
      if (path === `/tenant/${TENANT_A}/member`) {
        return { items: [{ user_id: 'ua-1', display_name: 'Alice Tenant A', nickname: null }] } as never
      }
      if (path === `/tenant/${TENANT_B}/member`) {
        return { items: [{ user_id: 'ub-1', display_name: 'Bob Tenant B', nickname: null }] } as never
      }
      if (path === `/tenant/${TENANT_A}/exec-settings`) {
        return { remote_exec_enabled: false } as never
      }
      if (path === `/tenant/${TENANT_B}/ssh-settings`) {
        return { remote_ssh_enabled: true } as never
      }
      throw new Error(`Unexpected GET ${path}`)
    })

    const agentStore = useAgentStore()

    const execWrapper = mount(ExecPolicyDialog, {
      props: {
        modelValue: true,
        tenantId: TENANT_A,
        agent: makeAgent(TENANT_A, 'ag-a', 'alpha-box'),
      },
      global: { plugins: [pinia, vuetify] },
      attachTo: document.body,
    })
    const sshWrapper = mount(SshPolicyDialog, {
      props: {
        modelValue: false,
        tenantId: TENANT_B,
        agent: makeAgent(TENANT_B, 'ag-b', 'beta-box'),
      },
      global: { plugins: [pinia, vuetify] },
      attachTo: document.body,
    })

    try {
      await flushPromises()
      expect(agentStore.membersForTenant(TENANT_A).map((m) => m.user_id)).toEqual(['ua-1'])
      expect(agentStore.orgExecEnabledForTenant(TENANT_A)).toBe(false)
      expect((execWrapper.vm as unknown as { orgDisabled: boolean }).orgDisabled).toBe(true)
      expect(
        (execWrapper.vm as unknown as { memberOptions: Array<{ value: string }> }).memberOptions.map(
          (o) => o.value,
        ),
      ).toEqual(['ua-1'])

      // Close Exec(A) and open SSH(B).
      await execWrapper.setProps({ modelValue: false })
      await sshWrapper.setProps({ modelValue: true })
      await flushPromises()

      expect(agentStore.membersForTenant(TENANT_B).map((m) => m.user_id)).toEqual(['ub-1'])
      expect(agentStore.orgSshEnabledForTenant(TENANT_B)).toBe(true)
      expect((sshWrapper.vm as unknown as { orgDisabled: boolean }).orgDisabled).toBe(false)
      expect(
        (sshWrapper.vm as unknown as { memberOptions: Array<{ value: string }> }).memberOptions.map(
          (o) => o.value,
        ),
      ).toEqual(['ub-1'])

      // Close SSH(B) and re-open Exec(A): MUST refetch for TENANT_A and NEVER show TENANT_B's members!
      apiGet.mockClear()
      await sshWrapper.setProps({ modelValue: false })
      await execWrapper.setProps({ modelValue: true })
      // Even BEFORE the re-open fetch resolves, keyed state for A shows A's members (never B's).
      expect(
        (execWrapper.vm as unknown as { memberOptions: Array<{ value: string }> }).memberOptions.map(
          (o) => o.value,
        ),
      ).toEqual(['ua-1'])
      expect((execWrapper.vm as unknown as { orgDisabled: boolean }).orgDisabled).toBe(true)

      await flushPromises()
      expect(apiGet).toHaveBeenCalledWith(`/tenant/${TENANT_A}/member`)
      expect(apiGet).toHaveBeenCalledWith(`/tenant/${TENANT_A}/exec-settings`)
      expect(
        (execWrapper.vm as unknown as { memberOptions: Array<{ value: string }> }).memberOptions.map(
          (o) => o.value,
        ),
      ).toEqual(['ua-1'])
    } finally {
      execWrapper.unmount()
      sshWrapper.unmount()
      apiGet.mockRestore()
    }
  })

  it('rejects out-of-order stale deferred responses across same-tenant and cross-tenant fetches', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const authStore = useAuthStore()
    authStore.user = {
      id: 'u-root',
      username: 'rootadmin',
      email: 'root@example.com',
      display_name: 'Root Admin',
      is_platform_admin: true,
    } as never

    type Deferred<T> = { promise: Promise<T>; resolve: (v: T) => void }
    const defer = <T,>(): Deferred<T> => {
      let resolve!: (v: T) => void
      const promise = new Promise<T>((r) => {
        resolve = r
      })
      return { promise, resolve }
    }

    const memberA1 = defer<{ items: TenantMember[] }>()
    const memberA2 = defer<{ items: TenantMember[] }>()
    const memberB1 = defer<{ items: TenantMember[] }>()
    const execA1 = defer<{ remote_exec_enabled: boolean }>()
    const execA2 = defer<{ remote_exec_enabled: boolean }>()
    const execB1 = defer<{ remote_exec_enabled: boolean }>()
    const sshA1 = defer<{ remote_ssh_enabled: boolean }>()
    const sshA2 = defer<{ remote_ssh_enabled: boolean }>()
    const sshB1 = defer<{ remote_ssh_enabled: boolean }>()

    let memberACalls = 0
    let execACalls = 0
    let sshACalls = 0

    const apiGet = vi.spyOn(api, 'get').mockImplementation((path: string) => {
      if (path === `/tenant/${TENANT_A}/member`) {
        return (++memberACalls === 1 ? memberA1.promise : memberA2.promise) as never
      }
      if (path === `/tenant/${TENANT_B}/member`) {
        return memberB1.promise as never
      }
      if (path === `/tenant/${TENANT_A}/exec-settings`) {
        return (++execACalls === 1 ? execA1.promise : execA2.promise) as never
      }
      if (path === `/tenant/${TENANT_B}/exec-settings`) {
        return execB1.promise as never
      }
      if (path === `/tenant/${TENANT_A}/ssh-settings`) {
        return (++sshACalls === 1 ? sshA1.promise : sshA2.promise) as never
      }
      if (path === `/tenant/${TENANT_B}/ssh-settings`) {
        return sshB1.promise as never
      }
      throw new Error(`Unexpected GET ${path}`)
    })

    const agentStore = useAgentStore()

    try {
      // Launch stale request #1 for A, then newer request #2 for A, plus concurrent request for B.
      const pMemberA1 = agentStore.fetchTenantMembers(TENANT_A)
      const pMemberA2 = agentStore.fetchTenantMembers(TENANT_A)
      const pMemberB1 = agentStore.fetchTenantMembers(TENANT_B)

      const pExecA1 = agentStore.fetchOrgExecEnabled(TENANT_A)
      const pExecA2 = agentStore.fetchOrgExecEnabled(TENANT_A)
      const pExecB1 = agentStore.fetchOrgExecEnabled(TENANT_B)

      const pSshA1 = agentStore.fetchOrgSshEnabled(TENANT_A)
      const pSshA2 = agentStore.fetchOrgSshEnabled(TENANT_A)
      const pSshB1 = agentStore.fetchOrgSshEnabled(TENANT_B)

      // Mount RemoteConfigDialog on TENANT_B (already in flight for B).
      wrapper = mount(RemoteConfigDialog, {
        props: {
          modelValue: true,
          tenantId: TENANT_B,
          agent: makeAgent(TENANT_B, 'ag-b', 'beta-box'),
        },
        global: { plugins: [pinia, vuetify] },
        attachTo: document.body,
      })

      // Resolve newer A2 & B1 FIRST.
      memberA2.resolve({ items: [{ user_id: 'ua-new', display_name: 'Alice New', nickname: null }] })
      memberB1.resolve({ items: [{ user_id: 'ub-1', display_name: 'Bob B', nickname: null }] })
      execA2.resolve({ remote_exec_enabled: true })
      execB1.resolve({ remote_exec_enabled: false })
      sshA2.resolve({ remote_ssh_enabled: true })
      sshB1.resolve({ remote_ssh_enabled: false })
      await Promise.all([pMemberA2, pMemberB1, pExecA2, pExecB1, pSshA2, pSshB1])
      await flushPromises()

      expect(agentStore.membersForTenant(TENANT_A).map((m) => m.user_id)).toEqual(['ua-new'])
      expect(agentStore.membersForTenant(TENANT_B).map((m) => m.user_id)).toEqual(['ub-1'])
      expect(agentStore.orgExecEnabledForTenant(TENANT_A)).toBe(true)
      expect(agentStore.orgExecEnabledForTenant(TENANT_B)).toBe(false)
      expect(agentStore.orgSshEnabledForTenant(TENANT_A)).toBe(true)
      expect(agentStore.orgSshEnabledForTenant(TENANT_B)).toBe(false)

      // Now resolve stale A1 with conflicting values -> MUST be ignored!
      memberA1.resolve({ items: [{ user_id: 'ua-stale', display_name: 'Alice Stale', nickname: null }] })
      execA1.resolve({ remote_exec_enabled: false })
      sshA1.resolve({ remote_ssh_enabled: false })
      await Promise.all([pMemberA1, pExecA1, pSshA1])
      await flushPromises()

      expect(agentStore.membersForTenant(TENANT_A).map((m) => m.user_id)).toEqual(['ua-new'])
      expect(agentStore.membersForTenant(TENANT_B).map((m) => m.user_id)).toEqual(['ub-1'])
      expect(agentStore.orgExecEnabledForTenant(TENANT_A)).toBe(true)
      expect(agentStore.orgExecEnabledForTenant(TENANT_B)).toBe(false)
      expect(agentStore.orgSshEnabledForTenant(TENANT_A)).toBe(true)
      expect(agentStore.orgSshEnabledForTenant(TENANT_B)).toBe(false)

      // RemoteConfigDialog on TENANT_B MUST reflect TENANT_B's disabled state, unaffected by TENANT_A.
      const rcfgVm = wrapper.vm as unknown as {
        orgExecDisabled: boolean
        orgSshDisabled: boolean
      }
      expect(rcfgVm.orgExecDisabled).toBe(true)
      expect(rcfgVm.orgSshDisabled).toBe(true)
    } finally {
      apiGet.mockRestore()
    }
  })
})
