// SPDX-License-Identifier: AGPL-3.0-only
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { api } from '@/api/client'
import { setLocale } from '@/plugins/i18n'
import { useAuthStore } from '@/stores/auth'
import SshReturnAccess from '@/views/account/SshReturnAccess.vue'

vi.mock('@/api/client', () => ({ api: { get: vi.fn(), post: vi.fn() } }))
vi.mock('@/stores/auth', async () => {
  const { reactive } = await import('vue')
  const auth = reactive({ user: { id: 'a'.repeat(24) }, isAuthenticated: true, platformActive: false, leavingPlatform: false })
  return { useAuthStore: () => auth }
})

const auth = useAuthStore() as unknown as {
  user: { id: string; is_platform_admin?: boolean } | null
  isAuthenticated: boolean
  platformActive: boolean
  leavingPlatform: boolean
}
const vuetify = createVuetify({ components, directives })
const device = '1'.repeat(24), owned = '2'.repeat(24), grant = '3'.repeat(24), rule = '4'.repeat(24)
const endpoint = '/return-access/rules/' + rule
const actor = 'a'.repeat(24), otherActor = 'b'.repeat(24)
const empty = { actor_id: actor, sources: [], targets: [], rules: [] }
function fixture() {
  const expires_at_ms = Date.now() + 120_000
  return {
    actor_id: actor,
    sources: [{ kind: 'share', id: grant, device_id: device, name: 'Work system', expires_at_ms }],
    targets: [{ id: owned, name: 'Home system', os: 'linux', online: true }],
    rules: [{
      id: rule, source_kind: 'share', source_id: grant, device_id: device, source_name: 'Work system',
      target_id: owned, target_name: 'Home system', ssh_account: 'worker', expires_at_ms, available: true,
    }],
  }
}

let wrapper: VueWrapper
async function open(initialShare?: { id: string; device_id: string }) {
  wrapper = mount(SshReturnAccess, { props: { initialShare }, global: { plugins: [vuetify] } })
  await flushPromises()
}
const id = (name: string) => '[data-testid="return-' + name + '"]'
const element = (name: string) => wrapper.get(id(name))
const has = (name: string) => wrapper.find(id(name)).exists()
const disabled = (name: string) => element(name).attributes('disabled') !== undefined
const click = async (name: string) => { await element(name).trigger('click'); await flushPromises() }
const input = (name: string, value: string) => element(name).get('input').setValue(value)
const select = async (name: string, value: string | number) => {
  const field = wrapper.findAllComponents({ name: 'VSelect' }).find(c => c.attributes('data-testid') === 'return-' + name)
  field!.vm.$emit('update:modelValue', value)
  await flushPromises()
}
const save = async () => { await wrapper.get('form').trigger('submit'); await flushPromises() }
const requestFor = (id: string) => ({ signal: expect.any(AbortSignal), headers: { 'X-MeshHarbor-Return-Actor': id } })
beforeEach(() => {
  vi.resetAllMocks()
  Object.assign(auth, { user: { id: actor }, isAuthenticated: true, platformActive: false, leavingPlatform: false })
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  vi.mocked(api.get).mockResolvedValue(fixture())
  vi.mocked(api.post).mockResolvedValue({ ok: true })
})
afterEach(() => {
  wrapper?.unmount()
  setLocale('en', { persist: false })
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

describe('personal SSH return rules', () => {
  it.each([undefined, null, 'abc', actor.toUpperCase(), otherActor])(
    'rejects missing, malformed or mismatched account echoes (%s) before displaying anything', async actor_id => {
      vi.mocked(api.get).mockResolvedValue({ ...fixture(), actor_id })
      await open()
      expect(api.get).toHaveBeenCalledExactlyOnceWith('/return-access', requestFor(actor))
      expect(element('error').text()).toContain('session changed')
      expect(wrapper.text()).not.toContain('Home system')
      expect(has('save')).toBe(false)
      expect(has('revoke')).toBe(false)
      expect(api.post).not.toHaveBeenCalled()
    })

  it('never sends an unverified or noncanonical personal account id', async () => {
    auth.user = { id: actor.toUpperCase() }
    await open()
    await click('refresh')
    expect(api.get).not.toHaveBeenCalled()
    expect(has('rule-' + rule)).toBe(false)
  })

  it('requires a signed-in session as well as a valid local account id', async () => {
    auth.isAuthenticated = false
    await open()
    expect(api.get).not.toHaveBeenCalled()
    auth.isAuthenticated = true
    await flushPromises()
    expect(api.get).toHaveBeenCalledExactlyOnceWith('/return-access', requestFor(actor))
    expect(has('rule-' + rule)).toBe(true)
    auth.isAuthenticated = false
    await flushPromises()
    expect(has('rule-' + rule)).toBe(false)
  })

  it('clears the previously verified account on a rejected session', async () => {
    await open()
    vi.mocked(api.post).mockRejectedValueOnce({ status: 401 })
    await click('revoke')
    expect(has('rule-' + rule)).toBe(false)
    expect(has('save')).toBe(false)
    expect(element('error').text()).toContain('session changed')
    expect(disabled('refresh')).toBe(true)
    expect(api.post).toHaveBeenCalledTimes(1)
  })

  it('rejects a different cookie owner after remount with a stale app user, then accepts the verified new user', async () => {
    await open()
    expect(has('rule-' + rule)).toBe(true)
    wrapper.unmount()
    // The other tab changed the cookie while no return-access listeners were mounted.
    vi.mocked(api.get).mockResolvedValue({ ...fixture(), actor_id: otherActor })
    await open()
    expect(api.get).toHaveBeenLastCalledWith('/return-access', requestFor(actor))
    expect(element('error').text()).toContain('session changed')
    expect(has('rule-' + rule)).toBe(false)
    expect(has('save')).toBe(false)
    auth.user = { id: otherActor }
    await flushPromises()
    expect(api.get).toHaveBeenLastCalledWith('/return-access', requestFor(otherActor))
    expect(has('rule-' + rule)).toBe(true)
    await click('revoke')
    expect(api.post).toHaveBeenCalledExactlyOnceWith(endpoint + '/revoke', {}, requestFor(otherActor))
  })

  it('drops all controls on a conflict, rechecks the actor and never retries a write on a changed account', async () => {
    await open()
    vi.mocked(api.post).mockRejectedValueOnce({ status: 409 })
    vi.mocked(api.get).mockRejectedValueOnce({ status: 409 })
    await click('revoke')
    expect(api.post).toHaveBeenCalledExactlyOnceWith(endpoint + '/revoke', {}, requestFor(actor))
    expect(api.get).toHaveBeenCalledTimes(2)
    expect(api.get).toHaveBeenLastCalledWith('/return-access', requestFor(actor))
    expect(element('error').text()).toContain('session changed')
    expect(has('notice')).toBe(false)
    expect(has('rule-' + rule)).toBe(false)
    expect(has('save')).toBe(false)
  })

  it('reports a creation limit only after successfully rechecking the same actor', async () => {
    await open()
    vi.mocked(api.post).mockRejectedValueOnce({ status: 409 })
    await select('source', 'share/' + grant)
    await select('target', owned)
    await input('account', 'worker')
    await save()
    expect(api.get).toHaveBeenCalledTimes(2)
    expect(api.get).toHaveBeenLastCalledWith('/return-access', requestFor(actor))
    expect(element('error').text()).toContain('rule limit')
    expect(has('rule-' + rule)).toBe(true)
    expect(api.post).toHaveBeenCalledTimes(1)
  })

  it('shows when revocation takes effect in both languages before a decision', async () => {
    await open()
    expect(element('revoke-effect').text()).toContain('immediately')
    expect(element('revoke-effect').text()).toContain('within seconds')
    setLocale('zh-CN', { persist: false })
    await flushPromises()
    expect(element('revoke-effect').text()).toContain('立即')
    expect(element('revoke-effect').text()).toContain('几秒内')
    expect(api.post).not.toHaveBeenCalled()
  })

  it('defaults to no access, explains missing sources and targets and recovers from a denied load', async () => {
    vi.mocked(api.get).mockRejectedValueOnce({ status: 403 }).mockResolvedValueOnce(empty)
      .mockResolvedValueOnce({ ...empty, targets: fixture().targets })
    await open()
    expect(element('error').text()).toContain('pairing')
    expect(has('save')).toBe(false)
    await click('refresh')
    expect(element('empty').text()).toContain('off')
    expect(element('ineligible').text()).toContain('No eligible target')
    await click('refresh')
    expect(element('ineligible').text()).toContain('No eligible sources')
    expect(api.post).not.toHaveBeenCalled()
  })

  it('does not report a missing share when no targets are eligible for lookup', async () => {
    vi.mocked(api.get).mockResolvedValue(empty)
    await open({ id: grant, device_id: device })
    expect(element('ineligible').text()).toContain('No eligible target')
    expect(has('error')).toBe(false)
    expect(api.post).not.toHaveBeenCalled()
  })

  it('distinguishes a received share from an invitation with the same id and checks device identity', async () => {
    const data = fixture()
    data.sources[0].kind = 'invite'
    data.sources.push({ ...data.sources[0], kind: 'share', device_id: '9'.repeat(24) })
    vi.mocked(api.get).mockResolvedValue(data)
    await open({ id: grant, device_id: device })
    expect(element('error').text()).toContain('no longer eligible')
    expect(element('source').text()).not.toContain('Work system')
    expect(disabled('save')).toBe(true)
    expect(disabled('open')).toBe(true)
  })

  it('requires an exact eligible pair, ordinary account and bounded duration before saving an invitation rule', async () => {
    const data = fixture()
    data.sources[0].kind = 'invite'
    data.targets[0].online = false
    data.rules = []
    vi.mocked(api.get).mockResolvedValue(data)
    vi.mocked(api.post).mockRejectedValueOnce({ status: 403 }).mockResolvedValueOnce({ id: rule })
    await open()
    expect(disabled('save')).toBe(true)
    await select('source', 'invite/' + grant)
    await select('target', owned)
    for (const bad of ['', 'root', 'system', 'meshharbor', 'Admin', 'alice:root', 'x'.repeat(33)]) {
      await input('account', bad)
      await save()
      expect(disabled('save')).toBe(true)
    }
    await input('account', ' alice_1 ')
    await select('duration', 2592001)
    await save()
    expect(api.post).not.toHaveBeenCalled()
    for (const secs of [3600, 86400, 604800, 2592000]) {
      await select('duration', secs)
      expect(disabled('save')).toBe(false)
    }
    await save()
    expect(api.post).toHaveBeenCalledWith('/return-access/rules', {
      source_kind: 'invite', source_id: grant, target_id: owned, ssh_account: 'alice_1', expires_in_secs: 2592000,
    }, requestFor(actor))
    expect(element('error').text()).toContain('Access denied')
    expect(has('notice')).toBe(false)
    await save()
    expect(element('notice').text()).toContain('Rule saved')
    expect(disabled('save')).toBe(true)
    expect(api.get).toHaveBeenCalledTimes(2)
  })

  it('requires explicit review of the exact devices and SSH user, then posts only a normalized code', async () => {
    await open()
    expect(has('code')).toBe(false)
    await click('open')
    const summary = element('rule-' + rule).text()
    for (const text of [device, owned, 'Work system', 'Home system', 'worker', 'mh return-ssh', 'administrator']) {
      expect(summary).toContain(text)
    }
    expect(element('code').get('input').attributes('autocomplete')).toBe('off')
    for (const invalid of ['abc', 'ABCDEFABCDEF0', 'ABCDEFABCDEG']) {
      await input('code', invalid)
      expect(disabled('approve')).toBe(true)
    }
    await input('code', 'abcd-0123 ef45')
    expect(api.post).not.toHaveBeenCalled()
    await click('approve')
    expect(api.post).toHaveBeenCalledExactlyOnceWith(endpoint + '/approve', { code: 'ABCD0123EF45' }, requestFor(actor))
    expect(element('notice').text()).toContain('this connection only')
    expect(has('code')).toBe(false)
    await click('open')
    expect(disabled('approve')).toBe(true)
  })

  it('discards cancelled and rejected codes without echoing error text, including a rejected approval', async () => {
    vi.mocked(api.post).mockRejectedValueOnce({ status: 403, message: 'AABBCCDDEEFF' }).mockResolvedValueOnce({ ok: false })
    await open()
    await click('open')
    await input('code', 'AABBCCDDEEFF')
    await click('cancel')
    expect(api.post).not.toHaveBeenCalled()
    for (let i = 0; i < 2; ++i) {
      await click('open')
      expect(disabled('approve')).toBe(true)
      await input('code', 'AABBCCDDEEFF')
      await click('approve')
      expect(element('error').text()).toContain('new code')
      expect(has('code')).toBe(false)
      expect(wrapper.html()).not.toContain('AABBCCDDEEFF')
      expect(has('notice')).toBe(false)
    }
  })

  it('allows immediate revocation after pairing is lost and never reports a failed revoke as successful', async () => {
    const data = fixture()
    data.rules[0].available = false
    vi.mocked(api.get).mockResolvedValue({ ...empty, rules: data.rules })
    vi.mocked(api.post).mockRejectedValueOnce(new Error()).mockResolvedValueOnce({ ok: true })
    await open()
    expect(disabled('open')).toBe(true)
    expect(disabled('revoke')).toBe(false)
    await click('revoke')
    expect(element('error').text()).toContain('not confirmed')
    expect(has('rule-' + rule)).toBe(true)
    await click('revoke')
    expect(api.post).toHaveBeenLastCalledWith(endpoint + '/revoke', {}, requestFor(actor))
    expect(has('rule-' + rule)).toBe(false)
    expect(element('notice').text()).toContain('revoked')
    expect(element('revoke-effect').text()).toContain('within seconds')
  })

  it('clears an approval in progress at expiry and rejects stale submissions', async () => {
    vi.useFakeTimers({ toFake: ['Date', 'setInterval', 'clearInterval'] })
    await open()
    await click('open')
    await input('code', 'AABBCCDDEEFF')
    await vi.advanceTimersByTimeAsync(121000)
    await flushPromises()
    expect(has('code')).toBe(false)
    expect(disabled('open')).toBe(true)
    expect(element('rule-' + rule).text()).toContain('Expired')
    expect(api.post).not.toHaveBeenCalled()
  })

  it('blocks approval when either endpoint is missing, the target is offline or the account is reserved', async () => {
    const data = fixture()
    vi.mocked(api.get)
      .mockResolvedValueOnce({ ...data, sources: [] })
      .mockResolvedValueOnce({ ...data, targets: [] })
      .mockResolvedValueOnce({ ...data, targets: [{ ...data.targets[0], online: false }] })
      .mockResolvedValueOnce({ ...data, rules: [{ ...data.rules[0], ssh_account: 'root' }] })
    await open()
    for (let i = 0; i < 4; ++i) {
      if (i) await click('refresh')
      expect(disabled('open')).toBe(true)
      expect(disabled('revoke')).toBe(false)
      expect(has('code')).toBe(false)
    }
  })

  it('keeps a code bound to one rule and clears it when reviewing another rule', async () => {
    const data = fixture()
    const second = '6'.repeat(24)
    data.rules.push({ ...data.rules[0], id: second, ssh_account: 'another' })
    vi.mocked(api.get).mockResolvedValue(data)
    await open()
    await click('open')
    await input('code', 'ABCDEF012345')
    await element('rule-' + second).get(id('open')).trigger('click')
    expect(disabled('approve')).toBe(true)
    expect(element('confirm').text()).toContain('another')
    await input('code', '012345ABCDEF')
    await click('approve')
    expect(api.post).toHaveBeenCalledExactlyOnceWith('/return-access/rules/' + second + '/approve', { code: '012345ABCDEF' }, requestFor(actor))
  })

  it('ignores an older account lookup even if the transport resolves after abort', async () => {
    let finish!: (value: unknown) => void
    vi.mocked(api.get).mockReturnValueOnce(new Promise(resolve => { finish = resolve })).mockResolvedValueOnce({ ...empty, actor_id: otherActor })
    await open()
    const first = vi.mocked(api.get).mock.calls[0][1]?.signal
    auth.user = { id: otherActor }
    expect(first?.aborted).toBe(true)
    finish(fixture())
    await flushPromises()
    expect(has('empty')).toBe(true)
    expect(has('rule-' + rule)).toBe(false)
    expect(wrapper.text()).not.toContain('Home system')
  })

  it('clears the code immediately, prevents overlapping writes, and ignores approval results after an account change', async () => {
    let finish!: (value: unknown) => void
    vi.mocked(api.post).mockReturnValueOnce(new Promise(resolve => { finish = resolve }))
    await open()
    await click('open')
    await input('code', 'ABCDEF012345')
    await click('approve')
    expect(has('code')).toBe(false)
    expect(disabled('open')).toBe(true)
    expect(disabled('revoke')).toBe(true)
    const first = vi.mocked(api.post).mock.calls[0][2]?.signal
    vi.mocked(api.get).mockResolvedValue({ ...empty, actor_id: otherActor })
    auth.user = { id: otherActor }
    expect(first?.aborted).toBe(true)
    finish({ ok: true })
    await flushPromises()
    expect(has('notice')).toBe(false)
    expect(has('empty')).toBe(true)
    expect(api.post).toHaveBeenCalledTimes(1)
  })

  it.each(['logout', 'platform', 'operator', 'exit', 'session-end', 'other-tab'])(
    'closes the code prompt and releases personal state on %s', async event => {
      await open()
      await click('open')
      await input('code', 'ABCDEF012345')
      if (event === 'logout') auth.user = null
      if (event === 'platform') auth.platformActive = true
      if (event === 'operator') auth.user!.is_platform_admin = true
      if (event === 'exit') auth.leavingPlatform = true
      if (event === 'session-end') window.dispatchEvent(new Event('mh:session-ended'))
      if (event === 'other-tab') window.dispatchEvent(new StorageEvent('storage', { key: 'meshharbor-signed-in' }))
      await flushPromises()
      expect(has('code')).toBe(false)
      expect(has('rule-' + rule)).toBe(false)
      expect(api.post).not.toHaveBeenCalled()
      expect(api.get).toHaveBeenCalledTimes(1)
    },
  )

  it('never reads personal rules on behalf of a platform operator', async () => {
    auth.platformActive = true
    await open()
    await click('refresh')
    expect(api.get).not.toHaveBeenCalled()
    expect(api.post).not.toHaveBeenCalled()
  })

  it('discards a code before page caching and withholds controls after an invalid refresh', async () => {
    await open()
    await click('open')
    await input('code', 'ABCDEF012345')
    window.dispatchEvent(new Event('pagehide'))
    await flushPromises()
    expect(has('code')).toBe(false)
    await click('open')
    expect(disabled('approve')).toBe(true)
    const data = fixture()
    data.rules[0].id = '../other'
    vi.mocked(api.get).mockResolvedValue(data)
    await click('refresh')
    expect(element('error').text()).toContain('Could not load')
    expect(has('revoke')).toBe(false)
    expect(has('save')).toBe(false)
    expect(api.post).not.toHaveBeenCalled()
  })
})
