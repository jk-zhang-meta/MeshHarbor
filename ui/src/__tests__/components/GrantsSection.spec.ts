// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { api, ApiError } from '@/api/client'
import type { GrantPolicy, GrantsSnapshot } from '@/api/grants'
import GrantsSection from '@/components/admin/GrantsSection.vue'
import BrowserPairingDialog from '@/components/layout/BrowserPairingDialog.vue'
import { pairing } from '@/composables/useBrowserPairing'

const vuetify = createVuetify({ components, directives })
const global = {
  plugins: [vuetify],
  stubs: { VDialog: { props: ['modelValue'], template: '<div v-if="modelValue"><slot /></div>' } },
}
const path = '/tenant/t1/grants'
const owner = '1'.repeat(24)
const source = '2'.repeat(24)
const target = '3'.repeat(24)
const unpaired = { paired: false, paired_device_id: null, paired_until: null }
const paired = { paired: true, paired_device_id: source, paired_until: Math.floor(Date.now() / 1000) + 3600 }
const passes = { passed: true, results: [{ allow: true, matched: [1] }, { allow: false, matched: [] }] }
const policy: GrantPolicy = {
  groups: { 'group:ops': [owner] }, tags: { 'tag:server': [target] },
  postures: { 'posture:trusted': { devices: [source] } },
  grants: [{ src: ['group:ops'], dst: ['tag:server'], src_posture: ['posture:trusted'], app: ['ssh'] }],
  tests: [
    { user_id: owner, device_id: source, target_id: target, app: 'ssh', allow: true },
    { user_id: owner, device_id: null, target_id: target, app: 'ssh', allow: false },
  ],
}
const snapshot: GrantsSnapshot = {
  revision: 3, policy, owner_id: owner, can_write: true,
  users: [{ id: owner, name: 'Ada' }],
  devices: [
    { id: source, name: 'Laptop', os: 'macOS', contained: false },
    { id: target, name: 'Server', os: 'Linux', contained: false },
  ],
  ...paired,
}
const by = (id: string) => `[data-testid="${id}"]`
const render = async () => {
  const w = mount(GrantsSection, { props: { tenantId: 't1' }, global })
  await flushPromises()
  return w
}
const toggle = async (w: Awaited<ReturnType<typeof render>>, app: string) => {
  await w.get(`${by('grant-' + app)} input`).setValue(true)
}
enableAutoUnmount(afterEach)
beforeEach(() => {
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  vi.spyOn(api, 'get').mockResolvedValue(snapshot)
  vi.spyOn(api, 'post').mockResolvedValue(passes)
  vi.spyOn(api, 'put').mockResolvedValue({ ...snapshot, revision: 4 })
  vi.spyOn(api, 'delete').mockResolvedValue(undefined)
})
afterEach(() => {
  pairing.open = false
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('Access grants', () => {
  it('renders a new policy empty and never enrolls implicitly or fills in identities', async () => {
    vi.mocked(api.get).mockResolvedValueOnce({ ...snapshot, ...unpaired, revision: 0, policy: null })
    const w = await render()
    expect(api.get).toHaveBeenCalledWith(path)
    expect(w.find(by('grant-rule')).exists()).toBe(false)
    await w.get(by('add-rule')).trigger('click')
    await w.get(by('add-allow')).trigger('click')
    expect(w.get(by('rule-src')).text()).not.toContain('Ada')
    expect(w.get(by('test-user')).text()).not.toContain('Ada')
    expect(w.get(by('check-grants')).attributes('disabled')).toBeDefined()
    expect(w.get(by('save-grants')).attributes('disabled')).toBeDefined()
    expect(api.post).not.toHaveBeenCalled()
    expect(api.put).not.toHaveBeenCalled()
  })

  it('saves the exact checked draft and revision only after confirmation, invalidating results on edits', async () => {
    const w = await render()
    await toggle(w, 'files')
    await w.get(by('check-grants')).trigger('click')
    await flushPromises()
    expect(w.text()).toContain('Matched rules 1')
    expect(w.get(by('save-grants')).attributes('disabled')).toBeUndefined()
    await toggle(w, 'clipboard')
    expect(w.get(by('save-grants')).attributes('disabled')).toBeDefined()
    expect(w.text()).not.toContain('Matched rules 1')
    await w.get(by('check-grants')).trigger('click')
    await flushPromises()
    const expected = { ...policy, grants: [{ ...policy.grants[0], app: ['ssh', 'files', 'clipboard'] }] }
    expect(api.post).toHaveBeenLastCalledWith(path + '/check', { policy: expected })
    await w.get(by('save-grants')).trigger('click')
    expect(api.put).not.toHaveBeenCalled()
    await w.get(by('confirm-grants')).trigger('click')
    await flushPromises()
    expect(api.put).toHaveBeenCalledWith(path, { revision: 3, policy: expected })
    expect(w.text()).toContain('Revision 4')
    expect(w.get(by('save-grants')).attributes('disabled')).toBeDefined()
  })

  it('rejects both inconsistent results and server validation errors without overwriting edits', async () => {
    vi.mocked(api.post)
      .mockResolvedValueOnce({ passed: true, results: [passes.results[0], passes.results[0]] })
      .mockRejectedValueOnce(new ApiError(400, { message: 'Unknown member' }))
    const w = await render()
    await toggle(w, 'exec')
    await w.get(by('check-grants')).trigger('click')
    await flushPromises()
    expect(w.text()).toContain('Tests failed')
    expect(w.get(by('save-grants')).attributes('disabled')).toBeDefined()
    await w.get(by('check-grants')).trigger('click')
    await flushPromises()
    expect(w.text()).toContain('Unknown member')
    expect(w.get(by('save-grants')).attributes('disabled')).toBeDefined()
    expect(api.put).not.toHaveBeenCalled()
  })

  it('keeps a stale draft locked until the owner explicitly reloads', async () => {
    vi.mocked(api.put).mockRejectedValueOnce(new ApiError(409, {}))
    const w = await render()
    await toggle(w, 'exec')
    await w.get(by('check-grants')).trigger('click')
    await flushPromises()
    await w.get(by('save-grants')).trigger('click')
    await w.get(by('confirm-grants')).trigger('click')
    await flushPromises()
    expect(w.get(by('grants-locked')).text()).toContain('newer policy')
    expect(w.text()).toContain('Unsaved changes')
    expect(w.get(by('save-grants')).attributes('disabled')).toBeDefined()
    await w.get(by('grants-refresh')).trigger('click')
    expect(api.get).toHaveBeenCalledTimes(1)
    await w.get(by('confirm-grants')).trigger('click')
    await flushPromises()
    expect(api.get).toHaveBeenCalledTimes(2)
    expect(w.text()).not.toContain('Unsaved changes')
  })

  it.each([{ ...unpaired }, { can_write: false }, { paired_until: 1 }])(
    'locks enrolled policies on missing proof, insufficient authority or expiration (%#)', async (changes) => {
      vi.mocked(api.get).mockResolvedValueOnce({ ...snapshot, ...changes })
      const w = await render()
      expect(w.find(by('grants-locked')).exists()).toBe(true)
      expect(w.get(by('add-rule')).attributes('disabled')).toBeDefined()
      expect(w.get(by('check-grants')).attributes('disabled')).toBeDefined()
      pairing.generation++
      await flushPromises()
      expect(w.get(by('add-rule')).attributes('disabled')).toBeUndefined()
    })

  it('shows no policy or controls on a forbidden direct URL', async () => {
    vi.mocked(api.get).mockRejectedValueOnce(new ApiError(403, {}))
    const w = await render()
    expect(w.get(by('grants-locked')).text()).toContain('Only the organization owner')
    expect(w.find(by('save-grants')).exists()).toBe(false)
  })
})

describe('Browser pairing', () => {
  it('submits a normalized one-time code only to this organization, clears it on failure and can unpair', async () => {
    pairing.open = true
    const code = 'aB12'.repeat(5)
    vi.mocked(api.get).mockResolvedValueOnce(unpaired)
    vi.mocked(api.post).mockRejectedValueOnce(new ApiError(403, { message: code })).mockResolvedValueOnce(paired)
    const w = mount(BrowserPairingDialog, { props: { tenantId: 't1', organization: 'Acme' }, global })
    await flushPromises()
    expect(api.get).toHaveBeenCalledWith(path + '/pair')
    expect(w.get('code').text()).toBe('mh grants pair --tenant t1')
    const input = w.get<HTMLInputElement>(`${by('pair-code')} input`)
    await input.setValue('bad')
    expect(w.get(by('pair')).attributes('disabled')).toBeDefined()
    await input.setValue(code.match(/.{4}/g)!.join(' - '))
    await w.get(by('pair')).trigger('click')
    await flushPromises()
    expect(api.post).toHaveBeenCalledWith(path + '/pair', { code: code.toUpperCase() })
    expect(input.element.value).toBe('')
    expect(w.text()).not.toContain(code)
    await input.setValue(code)
    await w.get(by('pair')).trigger('click')
    await flushPromises()
    expect(w.find(by('pair-code')).exists()).toBe(false)
    await w.get(by('unpair')).trigger('click')
    await flushPromises()
    expect(api.delete).toHaveBeenCalledWith(path + '/pair')
    expect(w.find(by('pair-code')).exists()).toBe(true)
  })
})
