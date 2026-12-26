// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//
// Tests for the streamlined DeviceActionsMenu (shared by desktop grid and
// phone cards) and the calm right-hand DeviceSettingsDrawer that now owns
// access policy, 2FA, SSH/exec policy, mesh/network, and ownership settings.
import { afterEach, beforeAll, describe, expect, it } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { createMemoryHistory, createRouter } from 'vue-router'
import DeviceActionsMenu from '@/components/admin/DeviceActionsMenu.vue'
import DeviceSettingsDrawer from '@/components/admin/DeviceSettingsDrawer.vue'
import type { Agent, AgentCapabilities } from '@/stores/agents'
import type { DeviceRow } from '@/stores/devices'
import type { OverlayNode } from '@/stores/overlayRoutes'
import type { TunnelClient } from '@/stores/tunnelClients'

const vuetify = createVuetify({ components, directives })
const router = createRouter({
  history: createMemoryHistory(),
  routes: [{ path: '/:pathMatch(.*)*', component: { template: '<div />' } }],
})

beforeAll(() => {
  // Vuetify overlays measure themselves against the viewport; jsdom has
  // neither a ResizeObserver nor a visualViewport.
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
      width: 390,
      height: 844,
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

const TID = 'aaaaaaaaaaaaaaaaaaaaaaaa'

function row(over: Partial<DeviceRow> = {}): DeviceRow {
  return {
    kind: 'agent',
    id: 'c00000000000000000000001',
    owner_user_id: 'u1',
    name: 'build-01',
    display_name: 'Build Server',
    machine_id: 'm1',
    os: 'linux',
    version: '0.4.146',
    status: 'online',
    presence: 'online',
    is_online: true,
    last_seen_at: '2026-10-19T12:00:00Z',
    created_at: '2026-09-01T12:00:00Z',
    ...over,
  }
}

function makeCaps(over: Partial<AgentCapabilities> = {}): AgentCapabilities {
  return {
    codecs: [],
    hw_encoders: [],
    has_input_permission: true,
    supports_clipboard: true,
    supports_file_transfer: true,
    max_simultaneous_sessions: 4,
    ...over,
  }
}

function makeAgent(over: Partial<Agent> = {}): Agent {
  return {
    id: 'c00000000000000000000001',
    tenant_id: TID,
    owner_user_id: 'u1',
    name: 'build-01',
    display_name: 'Build Server',
    machine_id: 'm1',
    os: 'linux',
    agent_version: '0.4.146',
    status: 'online',
    presence: 'online',
    is_online: true,
    last_seen_at: '2026-10-19T12:00:00Z',
    access_policy: {
      consent_mode: 'prompt',
      allowed_role_ids: [],
      allowed_user_ids: [],
      auto_terminate_idle_minutes: null,
    },
    ...over,
  }
}

const node = { id: 'd00000000000000000000001', name: 'build-01', will_rejoin: true } as OverlayNode

interface MenuProps {
  row: DeviceRow
  agent?: Agent
  client?: TunnelClient
  node?: OverlayNode
  canManageAgents?: boolean
  networkMounted?: boolean
  updateBusy?: boolean
  updateBlocked?: string
}

async function openMenu(props: MenuProps) {
  wrapper = mount(DeviceActionsMenu, {
    props,
    global: { plugins: [vuetify, router] },
    attachTo: document.body,
  })
  await wrapper.find('button').trigger('click')
  await flushPromises()
  return [...document.body.querySelectorAll('.v-list-item')] as HTMLElement[]
}

function titles(items: HTMLElement[]): string[] {
  return items.map((i) => i.querySelector('.v-list-item-title')?.textContent?.trim() ?? '')
}

async function mountDrawer(drawerProps: Record<string, unknown>) {
  const Host = {
    components: { VApp: components.VApp, DeviceSettingsDrawer },
    props: { drawerProps: { type: Object, required: true } },
    template: '<VApp><DeviceSettingsDrawer v-bind="drawerProps" /></VApp>',
  }
  wrapper = mount(Host, {
    props: {
      drawerProps: {
        modelValue: true,
        tenantId: TID,
        agent: makeAgent(),
        row: row(),
        ...drawerProps,
      },
    },
    global: { plugins: [vuetify, router] },
    attachTo: document.body,
  })
  await flushPromises()
  return wrapper.findComponent(DeviceSettingsDrawer)
}

describe('DeviceActionsMenu', () => {
  it('names the device in its button label by the name a person knows it by', () => {
    wrapper = mount(DeviceActionsMenu, {
      props: { row: row(), agent: makeAgent() },
      global: { plugins: [vuetify, router] },
    })
    expect(wrapper.find('button').attributes('aria-label')).toBe('Actions for Build Server')
  })

  it('offers high-frequency primary actions including direct SSH, Exec, and Remote Config shortcuts, keeping deeper settings in the drawer', async () => {
    const items = await openMenu({ row: row(), agent: makeAgent(), node })
    const list = titles(items)
    expect(list).toEqual([
      'Device settings',
      'Edit name & tags',
      'Device console',
      'SSH Sessions',
      'SSH policy',
      'Expose service',
      'Execution policy',
      'Device configuration',
      'Agent logs',
      'Crash reports',
      'Update now',
      'Mark as GPU server',
      'Delete device',
    ])
    expect(document.body.querySelector('[data-testid="menu-ssh-sessions"]')).not.toBeNull()
    expect(document.body.querySelector('[data-testid="menu-ssh-policy"]')).not.toBeNull()
    expect(document.body.querySelector('[data-testid="menu-expose-service"]')).not.toBeNull()
    expect(document.body.querySelector('[data-testid="menu-exec-policy"]')).not.toBeNull()
    expect(document.body.querySelector('[data-testid="menu-remote-config"]')).not.toBeNull()
    // Explicitly removed actions
    expect(list).not.toContain('External access')
    expect(list).not.toContain('Add to another organization')
    // Moved into DeviceSettingsDrawer
    expect(list).not.toContain('Two-factor (2FA)')
    expect(list).not.toContain('Zone assignment')
    expect(list).not.toContain('Relay node policy')
    expect(list).not.toContain('Reassign owner')
    expect(list).not.toContain('Rotate overlay key…')
  })

  it('hides SSH/Exec/Remote Config and GPU server toggle when caller lacks MANAGE_AGENTS while keeping Expose service', async () => {
    const items = await openMenu({
      row: row(),
      agent: makeAgent(),
      canManageAgents: false,
    })
    const list = titles(items)
    expect(list).not.toContain('SSH policy')
    expect(list).not.toContain('Execution policy')
    expect(list).not.toContain('Device configuration')
    expect(list).not.toContain('Mark as GPU server')
    expect(list).toContain('Device settings')
    expect(list).toContain('Expose service')
  })

  it('hides SSH policy and Expose service when the network module is not mounted while keeping Exec policy and Device configuration', async () => {
    const items = await openMenu({
      row: row(),
      agent: makeAgent(),
      networkMounted: false,
    })
    const list = titles(items)
    expect(list).not.toContain('SSH policy')
    expect(list).not.toContain('Expose service')
    expect(list).toContain('Execution policy')
    expect(list).toContain('Device configuration')
  })

  it('says why Update now will not take, and greys it', async () => {
    const items = await openMenu({
      row: row(),
      agent: makeAgent(),
      updateBlocked: 'auto-update is off on the device',
    })
    const update = items.find((i) => i.textContent?.includes('Update now'))!
    expect(update.textContent).toContain('auto-update is off on the device')
    expect(update.className).toContain('v-list-item--disabled')
  })

  it('renders the agent menu even when the full agent record is uncached and falls back to row.gpu_server', async () => {
    const items = await openMenu({ row: row({ gpu_server: true }) })
    const list = titles(items)
    expect(list).toContain('Device settings')
    expect(list).toContain('SSH policy')
    expect(list).toContain('Execution policy')
    expect(list).toContain('Device configuration')
    expect(list).toContain('Unmark GPU server')

    document.body.querySelector<HTMLElement>('[data-testid="menu-ssh-policy"]')!.click()
    document.body.querySelector<HTMLElement>('[data-testid="menu-gpu-server"]')!.click()
    expect(wrapper!.emitted('action')).toEqual([['ssh-policy'], ['toggle-gpu-server']])
  })

  it('gives a tunnel client its own short menu, Edit name & tags included', async () => {
    const items = await openMenu({
      row: row({ kind: 'tunnel_client', name: 'neo-laptop', display_name: 'My laptop' }),
      client: { id: 'c' } as TunnelClient,
      node,
    })
    expect(titles(items)).toEqual([
      'Edit name & tags',
      'Evict / reassign overlay address',
      'Delete tunnel client',
    ])
  })

  it('says which action was picked, including settings and direct policy shortcuts, and nothing more', async () => {
    const items = await openMenu({ row: row(), agent: makeAgent(), node })
    items.find((i) => i.textContent?.includes('Device settings'))!.click()
    items.find((i) => i.textContent?.includes('Edit name'))!.click()
    document.body.querySelector<HTMLElement>('[data-testid="menu-ssh-policy"]')!.click()
    document.body.querySelector<HTMLElement>('[data-testid="menu-expose-service"]')!.click()
    document.body.querySelector<HTMLElement>('[data-testid="menu-exec-policy"]')!.click()
    document.body.querySelector<HTMLElement>('[data-testid="menu-remote-config"]')!.click()
    items.find((i) => i.textContent?.includes('Delete device'))!.click()
    expect(wrapper!.emitted('action')).toEqual([
      ['settings'],
      ['edit'],
      ['ssh-policy'],
      ['expose-service'],
      ['exec-policy'],
      ['remote-config'],
      ['delete'],
    ])
  })
})

describe('DeviceSettingsDrawer', () => {
  it('displays device header, inline access policy fields, and omits removed external-access and join-org controls', async () => {
    await mountDrawer({
      agent: makeAgent({ capabilities: makeCaps({ rpc: ['exec', 'two-factor'] }) }),
      node,
      networkMounted: true,
    })

    expect(wrapper!.find('[data-testid="drawer-device-title"]').text()).toBe('Build Server')
    expect(wrapper!.find('[data-testid="drawer-device-canonical"]').text()).toBe('build-01')
    expect(wrapper!.find('[data-testid="drawer-os-version-chip"]').text()).toContain('Linux')
    expect(wrapper!.find('[data-testid="drawer-os-version-chip"]').text()).toContain('v0.4.146')
    expect(wrapper!.find('[data-testid="drawer-access-policy"]').exists()).toBe(true)
    expect(wrapper!.text()).not.toContain('External access')
    expect(wrapper!.text()).not.toContain('Add to another organization')
  })

  it('keeps Two-factor (2FA) gated by capability equality and always reachable when already on (FR-129)', async () => {
    for (const rpc of [undefined, [], ['two-factor-x', 'ssh']]) {
      await mountDrawer({
        agent: makeAgent({ capabilities: makeCaps({ rpc }) }),
      })
      const btn = wrapper!.find('[data-testid="drawer-two-factor-btn"]')
      expect(btn.attributes('disabled')).toBeDefined()
      expect(wrapper!.find('[data-testid="drawer-two-factor"]').text()).toContain('Update the device first')
      wrapper!.unmount()
      wrapper = null
      document.body.innerHTML = ''
    }

    const drawerCapable = await mountDrawer({
      agent: makeAgent({ capabilities: makeCaps({ rpc: ['exec', 'two-factor'] }) }),
    })
    const btnCapable = wrapper!.find('[data-testid="drawer-two-factor-btn"]')
    expect(btnCapable.attributes('disabled')).toBeUndefined()
    expect(wrapper!.find('[data-testid="drawer-2fa-status"]').text()).toBe('Off')
    await btnCapable.trigger('click')
    expect(drawerCapable.emitted('two-factor')).toHaveLength(1)
    wrapper!.unmount()
    wrapper = null
    document.body.innerHTML = ''

    // Already on (even without the rpc verb): stays reachable so it can be switched off.
    await mountDrawer({
      agent: makeAgent({ capabilities: makeCaps({ two_factor: true }) }),
    })
    expect(wrapper!.find('[data-testid="drawer-two-factor-btn"]').attributes('disabled')).toBeUndefined()
    expect(wrapper!.find('[data-testid="drawer-2fa-status"]').text()).toBe('On')
  })

  it('gates Relay policy strictly on isAdmin, Zone assignment on canAssignZone (FR-124), and network items on networkMounted (FR-69 P9)', async () => {
    const adminDrawer = await mountDrawer({
      node,
      networkMounted: true,
      isAdmin: true,
      canAssignZone: true,
    })
    expect(wrapper!.find('[data-testid="drawer-zone-assignment-btn"]').exists()).toBe(true)
    expect(wrapper!.find('[data-testid="drawer-peer-relay-policy-btn"]').exists()).toBe(true)
    await wrapper!.find('[data-testid="drawer-zone-assignment-btn"]').trigger('click')
    await wrapper!.find('[data-testid="drawer-peer-relay-policy-btn"]').trigger('click')
    expect(adminDrawer.emitted('zone-assignment')).toHaveLength(1)
    expect(adminDrawer.emitted('peer-relay-policy')).toHaveLength(1)

    // Overlay links preserve tenantId
    expect(wrapper!.find('[data-testid="drawer-overlay-routes-btn"]').attributes('href')).toBe(
      `/tenant/${TID}/network/subnet-routes?node=${node.id}`,
    )
    expect(wrapper!.find('[data-testid="drawer-overlay-acl-btn"]').attributes('href')).toBe(
      `/tenant/${TID}/network/acl?tab=overlay`,
    )

    wrapper!.unmount()
    wrapper = null
    document.body.innerHTML = ''

    // Ordinary member (canManageAgents: false, canAssignZone: false, isAdmin: false)
    await mountDrawer({
      node,
      networkMounted: true,
      canManageAgents: false,
      canAssignZone: false,
      isAdmin: false,
    })
    expect(wrapper!.find('[data-testid="drawer-zone-assignment-btn"]').exists()).toBe(false)
    expect(wrapper!.find('[data-testid="drawer-peer-relay-policy-btn"]').exists()).toBe(false)
    expect(wrapper!.find('[data-testid="drawer-reassign-btn"]').exists()).toBe(false)

    wrapper!.unmount()
    wrapper = null
    document.body.innerHTML = ''

    // networkMounted: false leaves out network-module items (FR-69 P9)
    await mountDrawer({
      networkMounted: false,
      isAdmin: true,
    })
    expect(wrapper!.find('[data-testid="drawer-ssh-policy-btn"]').exists()).toBe(false)
    expect(wrapper!.find('[data-testid="drawer-rotate-key-btn"]').exists()).toBe(false)
    expect(wrapper!.find('[data-testid="drawer-evict-btn"]').exists()).toBe(false)
    expect(wrapper!.find('[data-testid="drawer-overlay-routes-btn"]').exists()).toBe(false)
  })

  it('displays live ON/OFF status chips for SSH and Exec policies', async () => {
    await mountDrawer({
      networkMounted: true,
      agent: makeAgent({
        ssh_policy: {
          mode: 'off',
          can_originate: false,
          allowed_user_ids: [],
          allowed_role_ids: [],
          account_mode: 'named',
          account: null,
          consent_mode: null,
        },
        exec_policy: {
          mode: 'off',
          can_originate: false,
          allowed_user_ids: [],
          allowed_role_ids: [],
          consent_mode: null,
          shells: [],
        },
      }),
    })
    const sshOff = wrapper!.find('[data-testid="drawer-ssh-policy-status"]')
    const execOff = wrapper!.find('[data-testid="drawer-exec-policy-status"]')
    expect(sshOff.text()).toBe('OFF')
    expect(sshOff.classes().join(' ')).not.toContain('text-success')
    expect(execOff.text()).toBe('OFF')
    expect(execOff.classes().join(' ')).not.toContain('text-success')

    wrapper!.unmount()
    wrapper = null
    document.body.innerHTML = ''

    await mountDrawer({
      networkMounted: true,
      agent: makeAgent({
        ssh_policy: {
          mode: 'on',
          can_originate: false,
          allowed_user_ids: [],
          allowed_role_ids: [],
          account_mode: 'daemon',
          account: null,
          consent_mode: 'auto',
        },
        exec_policy: {
          mode: 'on',
          can_originate: false,
          allowed_user_ids: [],
          allowed_role_ids: [],
          consent_mode: 'auto',
          shells: ['bash'],
        },
      }),
    })
    const sshOn = wrapper!.find('[data-testid="drawer-ssh-policy-status"]')
    const execOn = wrapper!.find('[data-testid="drawer-exec-policy-status"]')
    expect(sshOn.text()).toBe('ON')
    expect(sshOn.classes().join(' ')).toContain('text-success')
    expect(execOn.text()).toBe('ON')
    expect(execOn.classes().join(' ')).toContain('text-success')
  })
})
