// SPDX-License-Identifier: AGPL-3.0-only
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { createRouter, createMemoryHistory } from 'vue-router'
import { api } from '@/api/client'
import { setLocale } from '@/plugins/i18n'
import DeviceSharesView from '@/views/account/DeviceSharesView.vue'
import { useAuthStore } from '@/stores/auth'
vi.mock('@/api/client', () => ({ api: { get: vi.fn(), post: vi.fn() } }))
vi.mock('@/stores/auth', async () => {
  const { reactive } = await import('vue')
  const state = reactive({ user: { id: '444444444444444444444444' }, isAuthenticated: true })
  return { useAuthStore: () => state }
})
const auth = useAuthStore() as unknown as { user: { id: string } | null }
const vuetify = createVuetify({ components, directives })
const grant = '111111111111111111111111', device = '222222222222222222222222', recipient = 'share_recipient'
const ownedPage = { items: [{ id: device, name: 'Fixture box', status: 'online' }], page: 1, total: 1 }
const no = { ssh: false, desktop_view: false, desktop_control: false, files_read: false, files_write: false }
const shared = () => ({ id: grant, device_id: device, owner_user_id: '333333333333333333333333', recipient_user_id: auth.user!.id, permissions: { ...no, ssh: true }, tcp_ports: [], expires_at_ms: Date.now() + 60_000, revoked_at_ms: null, revision: 0 })
const deviceAccounts = { accounts: [{ name: 'alice', uid: 1000, admin: false }, { name: 'ops', uid: 1001, admin: true }] }
const metadata = { id: device, name: 'Fixture shared SSH device', host_pubkey: 'ssh-ed25519 AAAAFIXTUREPUBLICKEY' }
let wrapper: VueWrapper | undefined
async function open(at = '/') {
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/', component: DeviceSharesView }, { path: '/device-shares/:shareId/remote', name: 'shared-remote', component: { template: '<div />' } }] })
  await router.push(at); await router.isReady()
  wrapper = mount(DeviceSharesView, { global: { plugins: [vuetify, router], stubs: { VDialog: { props: ['modelValue'], template: '<div v-if="modelValue"><slot /></div>' } } } })
  await flushPromises(); return wrapper
}
async function form() {
  const w = wrapper!
  await w.get('.v-expansion-panel-title').trigger('click'); await flushPromises()
  await w.findAllComponents({ name: 'VSelect' }).find(c => c.props('label') === 'Device (one you own)')!.setValue(device)
  await w.findAllComponents({ name: 'VTextField' }).find(c => c.props('label') === 'Recipient username or email')!.get('input').setValue(recipient)
}
async function account(name: string) { await wrapper!.get('[data-testid="share-ssh-account"] input').setValue(name) }
const recipientOptIn = () => wrapper!.get<HTMLInputElement>('[data-testid="share-authorize-ssh-recipient"] input')
async function sshForm() {
  const w = await open(); await form()
  await w.get('[data-testid="share-ssh-only"]').trigger('click')
  await account('alice')
  return w
}
async function checkbox(id: string, value: boolean) { const labels: Record<string, string> = { 'share-desktop-permission': 'View desktop', 'share-ssh-permission': 'SSH shell / exec (native client)', 'share-files-permission': 'Bidirectional file transfer (read AND write)' }; const control = wrapper!.findAllComponents({ name: 'VCheckbox' }).find(c => c.props('label') === labels[id]); expect(control, `explicit checkbox ${labels[id]}`).toBeDefined(); await control!.get('input').setValue(value) }
beforeEach(() => {
  vi.clearAllMocks(); auth.user = { id: '444444444444444444444444' }
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  vi.mocked(api.get).mockImplementation(async path => String(path).endsWith('/ssh') ? metadata : String(path).endsWith('/local-accounts') ? deviceAccounts : String(path).startsWith('/account/devices') ? ownedPage : { items: [shared()], total: 1 })
  vi.mocked(api.post).mockResolvedValue({})
})
afterEach(() => { wrapper?.unmount(); wrapper = undefined; vi.unstubAllGlobals() })
describe('single-device SSH share authorization and truthful native instructions', () => {
  it('keeps desktop as the default and requires a separate opt-in after choosing SSH only', async () => {
    const w = await open(); await form()
    expect(w.get<HTMLInputElement>('[data-testid="share-desktop-permission"] input').element.checked).toBe(true)
    await w.get('[data-testid="share-ssh-only"]').trigger('click')
    expect(api.post).not.toHaveBeenCalled()
    const optIn = recipientOptIn()
    expect(optIn.element.checked).toBe(false)
    expect(optIn.element.disabled).toBe(true)
    await account(' alice ')
    expect(optIn.element.disabled).toBe(false)
    expect(optIn.element.checked).toBe(false)
    await optIn.setValue(true)
    vi.mocked(api.post).mockResolvedValue({ ...shared(), ssh_recipient_authorized: true })
    await w.get('form').trigger('submit'); await flushPromises()
    expect(api.post).toHaveBeenCalledExactlyOnceWith('/device-shares', {
      device_id: device, recipient, permissions: { ...no, ssh: true }, tcp_ports: [],
      expires_in_secs: 86400, ssh_account: 'alice', authorize_ssh_recipient: true,
    })
    await w.get('.v-expansion-panel-title').trigger('click'); await flushPromises()
    expect(recipientOptIn().element.checked).toBe(false)
  })
  it('requires fresh consent after any change, even when returning to the original scope', async () => {
    const w = await sshForm()
    const select = (testId: string) => w.findAllComponents({ name: 'VSelect' }).find(c => c.attributes('data-testid') === testId)!
    const change = async (edit: () => Promise<unknown>, restore: () => Promise<unknown>, blocked = false) => {
      await recipientOptIn().setValue(true)
      expect(recipientOptIn().element.checked).toBe(true)
      await edit()
      expect(recipientOptIn().element.checked).toBe(false)
      expect(recipientOptIn().element.disabled).toBe(blocked)
      await restore()
      expect(recipientOptIn().element.checked).toBe(false)
    }
    const name = w.get('[data-testid="share-recipient-id"] input')
    const amount = w.get('[data-testid="share-amount"] input')
    await change(() => name.setValue('another'), () => name.setValue(recipient))
    await change(() => account('ops'), () => account('alice'))
    await change(() => account('../bad'), () => account('alice'), true)
    await change(() => amount.setValue(2), () => amount.setValue(1))
    await change(() => amount.setValue(0), () => amount.setValue(1), true)
    await change(() => select('share-unit').setValue('weeks'), () => select('share-unit').setValue('days'))
    await change(() => select('share-unit').setValue('permanent'), () => select('share-unit').setValue('days'), true)
    await change(() => select('share-device-id').setValue('f'.repeat(24)), () => select('share-device-id').setValue(device), true)
    for (const id of ['share-desktop-permission', 'share-files-permission']) {
      await change(() => checkbox(id, true), () => checkbox(id, false), true)
    }
    await recipientOptIn().setValue(true)
    await checkbox('share-ssh-permission', false); await checkbox('share-ssh-permission', true)
    expect(recipientOptIn().element.checked).toBe(false)
    await w.get('form').trigger('submit'); await flushPromises()
    expect(api.post).toHaveBeenCalledExactlyOnceWith('/device-shares', {
      device_id: device, recipient, permissions: { ...no, ssh: true }, tcp_ports: [], expires_in_secs: 86400, ssh_account: 'alice',
    })
  })
  it('does not submit the previous owner’s form in the same tick as an account switch', async () => {
    const w = await sshForm()
    await recipientOptIn().setValue(true)
    auth.user = { id: '8'.repeat(24) }
    await w.get('form').trigger('submit'); await flushPromises()
    expect(api.post).not.toHaveBeenCalled()
    expect(w.find('[data-testid="share-authorize-ssh-recipient"]').exists()).toBe(false)
    expect(w.get<HTMLInputElement>('[data-testid="share-recipient-id"] input').element.value).toBe('')
    await w.get('[data-testid="share-ssh-only"]').trigger('click')
    expect(recipientOptIn().element.checked).toBe(false)
    expect(recipientOptIn().element.disabled).toBe(true)
  })
  it('explains why mixed shares cannot add consent and leaves the old request unchanged', async () => {
    const w = await open(); await form()
    await checkbox('share-ssh-permission', true); await account('alice')
    const optIn = recipientOptIn()
    expect(optIn.element.disabled).toBe(true)
    const reason = w.get('#' + optIn.attributes('aria-describedby')).text()
    expect(reason).toContain('Select SSH only')
    expect(reason).toContain('All other policies still apply')
    await w.get('form').trigger('submit'); await flushPromises()
    expect(api.post).toHaveBeenCalledExactlyOnceWith('/device-shares', {
      device_id: device, recipient, permissions: { ...no, desktop_view: true, ssh: true },
      tcp_ports: [], expires_in_secs: 86400, ssh_account: 'alice',
    })
  })
  it('does not offer additional authorization for a device with no Unix account support', async () => {
    vi.mocked(api.get).mockImplementation(async path => path.startsWith('/account/devices?')
      ? { ...ownedPage, items: [{ ...ownedPage.items[0], os: 'windows' }] }
      : { items: [], total: 0 })
    const w = await sshForm()
    expect(recipientOptIn().element.disabled).toBe(true)
    expect(w.text()).toContain('Linux or macOS')
  })
  it('marks only confirmed SSH authorizations in both lists and distinguishes ended records', async () => {
    const approved = { ...shared(), ssh_account: 'alice', ssh_recipient_authorized: true }
    const rows = [
      approved, { ...approved, id: 'a'.repeat(24), revoked_at_ms: Date.now() - 1 },
      { ...approved, id: 'b'.repeat(24), expires_at_ms: Date.now() - 1 },
      { ...shared(), id: 'c'.repeat(24), ssh_account: 'alice' },
      { ...approved, id: 'd'.repeat(24), ssh_recipient_authorized: 'true' },
    ]
    vi.mocked(api.get).mockImplementation(async path => path.startsWith('/account/devices') ? ownedPage : { items: rows, total: rows.length })
    const w = await open()
    for (const direction of ['received', 'sent']) {
      if (direction === 'sent') { await w.findAll('[role="tab"]')[1].trigger('click'); await flushPromises() }
      expect(api.get).toHaveBeenCalledWith(`/device-shares?direction=${direction}&page=1&per_page=20`)
      expect(w.findAll('[data-testid="share-ssh-authorized"]').map(mark => mark.text())).toEqual([
        'Owner-authorized SSH recipient', 'SSH authorization ended', 'SSH authorization ended',
      ])
    }
  })
  it('does not assume a legacy success response confirmed additional SSH authorization', async () => {
    const w = await sshForm()
    await recipientOptIn().setValue(true)
    await w.get('form').trigger('submit'); await flushPromises()
    expect(api.post).toHaveBeenCalledTimes(1)
    expect(w.get('[data-testid="share-ssh-unconfirmed"]').text()).toContain('did not confirm')
    expect(w.find('[data-testid="share-ssh-authorized"]').exists()).toBe(false)
    auth.user = { id: '8'.repeat(24) }; await flushPromises()
    expect(w.find('[data-testid="share-ssh-unconfirmed"]').exists()).toBe(false)
  })
  it('explains full shell and root impact in both languages, including Windows access from WSL', async () => {
    const w = await sshForm()
    expect(w.get('[data-testid="share-ssh-scope"]').text()).toContain('full shell')
    expect(w.get('[data-testid="share-ssh-scope"]').text()).toContain('sudo')
    expect(w.find('[data-testid="share-root-warning"]').exists()).toBe(false)
    await account(' root ')
    expect(w.get('[data-testid="share-root-warning"]').text()).toMatch(/root.*WSL.*Windows/)
    try {
      setLocale('zh-CN', { persist: false }); await flushPromises()
      expect(w.get('[data-testid="share-ssh-only"]').text()).toBe('仅选 SSH')
      expect(w.get('[data-testid="share-ssh-scope"]').text()).toMatch(/命令.*文件.*sudo/)
      expect(w.get('[data-testid="share-root-warning"]').text()).toMatch(/root.*WSL.*Windows/)
      expect(w.get('[data-testid="share-authorize-ssh-recipient"]').text()).toContain('仅为本次分享')
    } finally { setLocale('en', { persist: false }) }
    await account('alice')
    expect(w.find('[data-testid="share-root-warning"]').exists()).toBe(false)
    expect(api.post).not.toHaveBeenCalled()
  })
  it('creates an SSH-only grant without silently enabling desktop, files or TCP ports', async () => {
    await open(); await form(); await checkbox('share-desktop-permission', false); await checkbox('share-ssh-permission', true); await account(' alice ')
    expect(wrapper!.get('[data-testid="share-manager-warning"]').text()).toContain('last management device')
    await wrapper!.get('form').trigger('submit'); await flushPromises()
    expect(api.post).toHaveBeenCalledWith('/device-shares', { device_id: device, recipient, permissions: { ...no, ssh: true }, tcp_ports: [], expires_in_secs: 86400, ssh_account: 'alice' })
  })
  it('asks for a permanent share explicitly, never by leaving the lifetime out', async () => {
    await open(); await form(); await checkbox('share-desktop-permission', false); await checkbox('share-ssh-permission', true); await account('alice')
    const unit = wrapper!.findAllComponents({ name: 'VSelect' }).find(c => c.attributes('data-testid') === 'share-unit')!
    unit.vm.$emit('update:modelValue', 'permanent'); await flushPromises()
    expect(wrapper!.find('[data-testid="share-amount"]').exists()).toBe(false)
    await wrapper!.get('form').trigger('submit'); await flushPromises()
    expect(api.post).toHaveBeenCalledWith('/device-shares', { device_id: device, recipient, permissions: { ...no, ssh: true }, tcp_ports: [], permanent: true, ssh_account: 'alice' })
  })
  it('asks for the device account only with SSH, and refuses a missing or malformed one without calling the server', async () => {
    await open(); await form()
    expect(wrapper!.find('[data-testid="share-ssh-account"]').exists()).toBe(false)
    await checkbox('share-ssh-permission', true)
    for (const bad of ['', 'Alice', '../etc', 'a b']) {
      await account(bad); await wrapper!.get('form').trigger('submit'); await flushPromises()
      expect(api.post).not.toHaveBeenCalled()
      expect(wrapper!.text()).toContain('Enter the device account for SSH')
    }
    await account('root'); await wrapper!.get('form').trigger('submit'); await flushPromises()
    expect(api.post).toHaveBeenCalledWith('/device-shares', expect.objectContaining({ ssh_account: 'root' }))
  })
  it('asks the device for its accounts and lets one be picked instead of typed', async () => {
    await open(); await form(); await checkbox('share-desktop-permission', false); await checkbox('share-ssh-permission', true); await flushPromises()
    expect(api.get).toHaveBeenCalledWith(`/account/devices/${device}/local-accounts`)
    expect(wrapper!.get('[data-testid="share-ssh-account-ops"]').text()).toContain('administrator')
    await wrapper!.get('[data-testid="share-ssh-account-alice"]').trigger('click')
    await wrapper!.get('form').trigger('submit'); await flushPromises()
    expect(api.post).toHaveBeenCalledWith('/device-shares', expect.objectContaining({ ssh_account: 'alice' }))
  })
  it('has the device create an administrator account and shares SSH as it', async () => {
    vi.mocked(api.post).mockImplementation(async path => String(path).endsWith('/local-accounts') ? { accounts: [...deviceAccounts.accounts, { name: 'share1', uid: 1002, admin: true }] } : {})
    await open(); await form(); await checkbox('share-desktop-permission', false); await checkbox('share-ssh-permission', true); await flushPromises()
    await wrapper!.get('[data-testid="share-new-account"] input').setValue('root')
    await wrapper!.get('[data-testid="share-new-account-create"]').trigger('click'); await flushPromises()
    expect(api.post).not.toHaveBeenCalled()
    await wrapper!.get('[data-testid="share-new-account"] input').setValue('share1')
    await wrapper!.get('[data-testid="share-new-account-admin"] input').setValue(true)
    await wrapper!.get('[data-testid="share-new-account-create"]').trigger('click'); await flushPromises()
    expect(api.post).toHaveBeenCalledWith(`/account/devices/${device}/local-accounts`, { name: 'share1', admin: true })
    expect(wrapper!.get('[data-testid="share-ssh-account-created"]').text()).toContain('share1')
    await wrapper!.get('form').trigger('submit'); await flushPromises()
    expect(api.post).toHaveBeenLastCalledWith('/device-shares', expect.objectContaining({ ssh_account: 'share1', permissions: { ...no, ssh: true } }))
  })
  it('still allows typing an account when the device cannot list them', async () => {
    vi.mocked(api.get).mockImplementation(async path => { if (String(path).endsWith('/local-accounts')) throw new Error('The device is not connected to this server'); return String(path).startsWith('/account/devices') ? ownedPage : { items: [shared()], total: 1 } })
    await open(); await form(); await checkbox('share-ssh-permission', true); await flushPromises()
    expect(wrapper!.get('[data-testid="share-ssh-accounts-error"]').text()).toContain('not connected')
    await account('alice'); await wrapper!.get('form').trigger('submit'); await flushPromises()
    expect(api.post).toHaveBeenCalledWith('/device-shares', expect.objectContaining({ ssh_account: 'alice' }))
  })
  it('sends no device account on a share without SSH', async () => {
    await open(); await form(); await wrapper!.get('form').trigger('submit'); await flushPromises()
    expect(vi.mocked(api.post).mock.calls[0]![1]).not.toHaveProperty('ssh_account')
  })
  it('offers the devices this account owns and names the recipient, never asking for raw ids', async () => {
    await open(); await wrapper!.get('.v-expansion-panel-title').trigger('click'); await flushPromises()
    expect(api.get).toHaveBeenCalledWith('/account/devices?page=1&per_page=25')
    const select = wrapper!.findAllComponents({ name: 'VSelect' }).find(c => c.props('label') === 'Device (one you own)')!
    expect(select.props('items')).toEqual([{ title: 'Fixture box (online)', value: device }])
    expect(wrapper!.findAllComponents({ name: 'VTextField' }).some(c => /user ID/i.test(String(c.props('label'))))).toBe(false)
  })
  it('refuses a blank recipient without calling the server', async () => {
    await open(); await form()
    await wrapper!.findAllComponents({ name: 'VTextField' }).find(c => c.props('label') === 'Recipient username or email')!.get('input').setValue('   ')
    await wrapper!.get('form').trigger('submit'); await flushPromises()
    expect(api.post).not.toHaveBeenCalled(); expect(wrapper!.text()).toContain('name the recipient')
  })
  it('opens the form with the device a "Share" link carried', async () => {
    await open(`/?direction=sent&share_device=${device}`)
    const select = wrapper!.findAllComponents({ name: 'VSelect' }).find(c => c.props('label') === 'Device (one you own)')!
    expect(select.props('modelValue')).toBe(device)
  })
  it('lists device and account names, keeping the device id visible beside the name', async () => {
    vi.mocked(api.get).mockImplementation(async path => String(path).startsWith('/account/devices') ? ownedPage : { items: [{ ...shared(), device_name: 'Office box', owner_username: 'alice', recipient_username: 'bob' }], total: 1 })
    await open()
    expect(wrapper!.text()).toContain('Office box'); expect(wrapper!.text()).toContain('alice → bob'); expect(wrapper!.text()).toContain(device)
    expect(wrapper!.get('[data-testid="shared-external-device"]').text()).toBe('External device')
    expect(wrapper!.get('[data-testid="share-one-way"]').text()).toContain('SSH return access is off by default')
  })
  it('preselects only the matching eligible SSH share, then returns to the received list', async () => {
    vi.mocked(api.get).mockImplementation(async path => path === '/return-access' ? {
      actor_id: auth.user!.id,
      sources: [{ id: grant, device_id: device, name: 'SSH box', kind: 'share', expires_at_ms: Date.now() + 60000 }],
      targets: [{ id: '5'.repeat(24), name: 'My PC', os: 'linux', online: true }], rules: [],
    } : path.startsWith('/account/devices') ? ownedPage : { items: [shared()], total: 1 })
    const w = await open()
    expect(w.get('[data-testid="share-return-tab"]').text()).toContain('SSH return')
    await w.get('[data-testid="shared-return-open"]').trigger('click')
    await flushPromises()
    expect(w.get('[data-testid="return-source"]').text()).toContain('SSH box')
    expect(w.find('[data-testid="share-create"]').exists()).toBe(false)
    await w.get('[data-testid="share-received-tab"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="return-source"]').exists()).toBe(false)
    expect(w.find('[data-testid="shared-return-open"]').exists()).toBe(true)
    expect(api.get).not.toHaveBeenCalledWith(expect.stringContaining('direction=return'))
    expect(api.post).not.toHaveBeenCalled()
  })
  it('keeps sent grants revocable with their own revision and never labels the owner’s device as external', async () => {
    await open('/?direction=sent')
    expect(wrapper!.find('[data-testid="shared-external-device"]').exists()).toBe(false)
    await wrapper!.get('tbody button').trigger('click')
    await wrapper!.get('.v-card-actions button:last-child').trigger('click')
    await flushPromises()
    expect(api.post).toHaveBeenCalledWith(`/device-shares/${grant}/revoke`, { expected_revision: 0 })
  })
  it('prefers device_display_name ahead of raw device_name when present', async () => {
    vi.mocked(api.get).mockImplementation(async path => String(path).startsWith('/account/devices') ? ownedPage : { items: [{ ...shared(), device_display_name: 'SIAT63 GPU', device_name: 'siat63', owner_username: 'alice', recipient_username: 'bob' }], total: 1 })
    await open()
    const firstCell = wrapper!.get('tbody tr td').text()
    expect(firstCell).toContain('SIAT63 GPU')
    expect(firstCell).toContain(device)
    expect(firstCell).not.toContain('siat63')
  })
  it('still refuses an entirely empty service selection', async () => {
    await open(); await form(); await checkbox('share-desktop-permission', false)
    await wrapper!.get('form').trigger('submit'); await flushPromises()
    expect(api.post).not.toHaveBeenCalled(); expect(wrapper!.text()).toContain('a supported capability')
  })
  it('preserves explicit desktop and bidirectional file permissions when SSH is also selected', async () => {
    await open(); await form(); await checkbox('share-ssh-permission', true); await account('alice'); await checkbox('share-files-permission', true)
    await wrapper!.get('form').trigger('submit'); await flushPromises()
    expect(api.post).toHaveBeenCalledWith('/device-shares', expect.objectContaining({ permissions: { ...no, ssh: true, desktop_view: true, files_read: true, files_write: true }, tcp_ports: [] }))
  })
  it('gives an SSH-only recipient a separate metadata-checked native instruction entry, not desktop/terminal access', async () => {
    await open(); await wrapper!.get('[data-testid="shared-ssh-open"]').trigger('click'); await flushPromises()
    expect(api.get).toHaveBeenCalledWith(`/device-shares/${grant}/ssh`)
    expect(wrapper!.get('[data-testid="shared-ssh-device"]').text()).toContain(metadata.name)
    expect(wrapper!.get('[data-testid="shared-ssh-host-key"]').text()).toBe(metadata.host_pubkey)
    const text = wrapper!.get('[data-testid="shared-ssh-instructions"]').text()
    expect(text).toContain('not an SSH session or a browser terminal'); expect(text).toContain('hidden terminal prompt'); expect(text).not.toContain('Native login / automatic handoff is not implemented here')
    const cmdText = wrapper!.get('[data-testid="shared-ssh-command"]').text()
    expect(cmdText).toContain(`--share ${grant} --login --email YOUR_ACCOUNT_EMAIL`)
    expect(cmdText).not.toContain('--username')
    expect(api.post).not.toHaveBeenCalled()
  })
  it('disables SSH entry for expired/revoked grants and omits it without explicit SSH permission', async () => {
    const a = { ...shared(), expires_at_ms: Date.now() - 1 }, b = { ...shared(), id: '666666666666666666666666', revoked_at_ms: 1 }, c = { ...shared(), id: '777777777777777777777777', permissions: { ...no, desktop_view: true } }
    vi.mocked(api.get).mockResolvedValue({ items: [a, b, c], total: 3 }); await open()
    const buttons = wrapper!.findAll('[data-testid="shared-ssh-open"]'); expect(buttons).toHaveLength(2); expect(buttons.every(b => b.attributes('disabled') !== undefined)).toBe(true)
    // No SSH metadata is fetched for a grant that cannot use it (the list and the owned-device
    // directory are the only reads).
    expect(vi.mocked(api.get).mock.calls.filter(([p]) => String(p).endsWith('/ssh'))).toHaveLength(0)
  })
  it('shows current server denial and exposes no launch details after revocation', async () => {
    vi.mocked(api.get).mockImplementation(async path => { if (String(path).endsWith('/ssh')) throw new Error('Share no longer permits SSH'); return { items: [shared()], total: 1 } })
    await open(); await wrapper!.get('[data-testid="shared-ssh-open"]').trigger('click'); await flushPromises()
    expect(wrapper!.get('[data-testid="shared-ssh-error"]').text()).toContain('Share no longer permits SSH')
    expect(wrapper!.find('[data-testid="shared-ssh-command"]').exists()).toBe(false)
  })
  it('does not promote metadata for a different device to a usable handoff', async () => {
    vi.mocked(api.get).mockImplementation(async path => String(path).endsWith('/ssh') ? { ...metadata, id: '888888888888888888888888' } : { items: [shared()], total: 1 })
    await open(); await wrapper!.get('[data-testid="shared-ssh-open"]').trigger('click'); await flushPromises()
    expect(wrapper!.get('[data-testid="shared-ssh-error"]').text()).toContain('shared device identity changed')
    expect(wrapper!.find('[data-testid="shared-ssh-command"]').exists()).toBe(false)
  })
  it('retains expired and revoked sharing history with an explicit state and grant revision', async () => {
    const expired = { ...shared(), expires_at_ms: Date.now() - 1000 }, revoked = { ...shared(), id: '666666666666666666666666', created_at_ms: Date.now() - 100000, revoked_at_ms: Date.now() - 2000, revision: 1 }
    vi.mocked(api.get).mockResolvedValue({ items: [expired, revoked], total: 2 }); await open()
    expect(wrapper!.get(`[data-testid="share-state-${grant}"]`).text()).toContain('Expired')
    expect(wrapper!.get('[data-testid="share-state-666666666666666666666666"]').text()).toContain('Revoked')
    expect(wrapper!.find('[data-testid="shared-external-device"]').exists()).toBe(false)
    expect(wrapper!.text()).toContain('2 retained sharing records'); expect(wrapper!.text()).toContain('Not reported by this server')
  })
  it('drops pending SSH metadata when the account changes and leaves no old dialog', async () => {
    let resolve!: (value: typeof metadata) => void
    vi.mocked(api.get).mockImplementation(async path => String(path).endsWith('/ssh') ? await new Promise<typeof metadata>(r => { resolve = r }) : { items: [shared()], total: 1 })
    await open(); await wrapper!.get('[data-testid="shared-ssh-open"]').trigger('click'); await flushPromises()
    auth.user = { id: '999999999999999999999999' }; await flushPromises(); resolve(metadata); await flushPromises()
    expect(wrapper!.find('[data-testid="shared-ssh-instructions"]').exists()).toBe(false)
    expect(wrapper!.text()).not.toContain(metadata.name)
  })
})
describe('a recipient\'s file transfers run as a chosen account, never as root', () => {
  function ownedAs(os: 'linux' | 'macos' | 'windows') {
    vi.mocked(api.get).mockImplementation(async path => String(path).endsWith('/local-accounts') ? deviceAccounts : String(path).startsWith('/account/devices') ? { ...ownedPage, items: [{ ...ownedPage.items[0], os }] } : { items: [shared()], total: 1 })
  }
  it('asks for the account when files are shared from a Linux device, and sends it', async () => {
    ownedAs('linux')
    await open(); await form(); await checkbox('share-desktop-permission', false); await checkbox('share-files-permission', true)
    const field = wrapper!.findAllComponents({ name: 'VTextField' }).find(c => c.props('label') === 'Device account for file transfers')
    expect(field, 'the files account field').toBeDefined()
    expect(String(field!.props('hint'))).toContain('never as root')
    await wrapper!.get('form').trigger('submit'); await flushPromises()
    expect(api.post).not.toHaveBeenCalled()
    expect(wrapper!.text()).toContain('Enter the device account for file transfers')
    await account('alice'); await wrapper!.get('form').trigger('submit'); await flushPromises()
    expect(api.post).toHaveBeenCalledWith('/device-shares', expect.objectContaining({ permissions: { ...no, files_read: true, files_write: true }, ssh_account: 'alice' }))
  })
  it('allows explicit root and refuses malformed accounts for macOS file shares', async () => {
    ownedAs('macos')
    await open(); await form(); await checkbox('share-files-permission', true); await account('../etc')
    await wrapper!.get('form').trigger('submit'); await flushPromises()
    expect(api.post).not.toHaveBeenCalled()
    await account('root')
    await wrapper!.get('form').trigger('submit'); await flushPromises()
    expect(api.post).toHaveBeenCalledWith('/device-shares', expect.objectContaining({ permissions: { ...no, desktop_view: true, files_read: true, files_write: true }, ssh_account: 'root' }))
  })
  it('takes no account for a Windows device: its file shares run as the device\'s own user', async () => {
    ownedAs('windows')
    await open(); await form(); await checkbox('share-files-permission', true)
    expect(wrapper!.find('[data-testid="share-ssh-account"]').exists()).toBe(false)
    await wrapper!.get('form').trigger('submit'); await flushPromises()
    const body = vi.mocked(api.post).mock.calls[0]?.[1] as Record<string, unknown>
    expect(body.permissions).toEqual({ ...no, desktop_view: true, files_read: true, files_write: true })
    expect(body).not.toHaveProperty('ssh_account')
  })
  it('suppresses the outer page heading when mounted with embedded=true', async () => {
    const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/', component: DeviceSharesView }, { path: '/device-shares/:shareId/remote', name: 'shared-remote', component: { template: '<div />' } }] })
    await router.push('/'); await router.isReady()
    wrapper = mount(DeviceSharesView, { props: { embedded: true }, global: { plugins: [vuetify, router], stubs: { VDialog: { props: ['modelValue'], template: '<div v-if="modelValue"><slot /></div>' } } } })
    await flushPromises()
    expect(wrapper.find('h1').exists()).toBe(false)
    expect(wrapper.find('[data-testid="share-return-tab"]').exists()).toBe(true)
  })
  it('hides the duplicate return sub-tab when hideReturnTab=true and syncs route.query on per-row return click', async () => {
    vi.mocked(api.get).mockImplementation(async path => path === '/return-access' ? {
      actor_id: auth.user!.id,
      sources: [{ id: grant, device_id: device, name: 'SSH box', kind: 'share', expires_at_ms: Date.now() + 60000 }],
      targets: [{ id: '5'.repeat(24), name: 'My PC', os: 'linux', online: true }], rules: [],
    } : path.startsWith('/account/devices') ? ownedPage : { items: [shared()], total: 1 })
    const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/', component: DeviceSharesView }, { path: '/device-shares/:shareId/remote', name: 'shared-remote', component: { template: '<div />' } }] })
    await router.push('/?invite=account&direction=received'); await router.isReady()
    wrapper = mount(DeviceSharesView, { props: { embedded: true, hideReturnTab: true }, global: { plugins: [vuetify, router], stubs: { VDialog: { props: ['modelValue'], template: '<div v-if="modelValue"><slot /></div>' } } } })
    await flushPromises()
    expect(wrapper.find('[data-testid="share-received-tab"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="share-return-tab"]').exists()).toBe(false)
    await wrapper.get('[data-testid="shared-return-open"]').trigger('click')
    await vi.waitFor(() => expect(router.currentRoute.value.query.direction).toBe('return'))
    await flushPromises()
    expect(wrapper.find('[data-testid="share-received-tab"]').exists()).toBe(false)
    expect(wrapper.get('[data-testid="return-source"]').text()).toContain('SSH box')
  })
  it('activates SSH return mode on cold load once auth.user / returnUser hydrates asynchronously (P1 #4)', async () => {
    auth.user = null
    vi.mocked(api.get).mockImplementation(async path => path === '/return-access' ? {
      actor_id: '444444444444444444444444',
      sources: [],
      targets: [],
      rules: [],
    } : path.startsWith('/account/devices') ? ownedPage : { items: [], total: 0 })
    const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/', component: DeviceSharesView }, { path: '/device-shares/:shareId/remote', name: 'shared-remote', component: { template: '<div />' } }] })
    await router.push('/?invite=account&direction=return'); await router.isReady()
    wrapper = mount(DeviceSharesView, { props: { embedded: true, hideReturnTab: true }, global: { plugins: [vuetify, router], stubs: { VDialog: { props: ['modelValue'], template: '<div v-if="modelValue"><slot /></div>' } } } })
    await flushPromises()
    expect(wrapper.find('[data-testid="ssh-return-access"]').exists()).toBe(false)

    // Async /auth/me hydration flips returnUser from '' -> user id; view immediately switches to SshReturnAccess.
    auth.user = { id: '444444444444444444444444' }
    await flushPromises()
    expect(wrapper.find('[data-testid="ssh-return-access"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="share-received-tab"]').exists()).toBe(false)
    expect(api.get).toHaveBeenCalledWith('/return-access', {
      signal: expect.any(AbortSignal),
      headers: { 'X-MeshHarbor-Return-Actor': '444444444444444444444444' },
    })
    expect(api.get).not.toHaveBeenCalledWith(expect.stringContaining('/device-shares?direction=received'))
  })
})
