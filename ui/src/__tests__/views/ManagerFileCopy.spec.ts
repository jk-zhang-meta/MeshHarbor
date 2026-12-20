// SPDX-License-Identifier: AGPL-3.0-only
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { reactive, ref, shallowRef } from 'vue'
import { api } from '@/api/client'
import { currentPlatformView, selectPlatformView } from '@/api/platformView'
import { copyable, inCopyDirectory } from '@/composables/managerFile'
import ManagerFileCopy from '@/components/remote/ManagerFileCopy.vue'
import SharedRemoteView from '@/views/remote/SharedRemoteView.vue'
import type { useRemoteControl } from '@/composables/useRemoteControl'

vi.mock('@/api/client', () => ({ api: { get: vi.fn() } }))
vi.mock('@/stores/auth', () => ({ useAuthStore: () => auth }))
vi.mock('vue-router', () => ({ useRoute: () => ({ params: { shareId: 'grant-a' } }) }))
vi.mock('@/composables/useRemoteControl', () => ({ useRemoteControl: () => sharedFiles }))

const auth = reactive({
  user: { id: 'manager', is_platform_admin: false },
  platformActive: false, leavingPlatform: false, isAuthenticated: true,
})
const entry = { name: 'report.txt', is_dir: false, size: 3 }
const stubs = {
  VContainer: { template: '<div><slot /></div>' },
  VAlert: { template: '<div><slot /></div>' },
  VBtn: { props: ['disabled'], template: '<button :disabled="disabled"><slot /></button>' },
  VTextField: { props: ['modelValue'], emits: ['update:modelValue'], template: '<input :value="modelValue" @input="$emit(\'update:modelValue\', $event.target.value)" />' },
  VTable: { template: '<table><slot /></table>' },
}

function files(id: string, shareId: string | null = null) {
  return {
    fileCopySession: shallowRef({
      userId: 'manager', agentId: id, shareId, tenantId: shareId ? undefined : 'tenant-' + id,
      sessionId: 'session-' + id, view: currentPlatformView(),
    }),
    readFileForCopy: vi.fn(async () => new File(['abc'], entry.name)),
    uploadFiles: vi.fn(async () => [{ ok: true as const, path: '/out/report.txt', name: entry.name, bytes: 3 }]),
    listDir: vi.fn(async () => ({ path: '/src', parent: '/', entries: [entry] })),
    disconnect: vi.fn(), phase: ref('connected'), error: ref(''), inputGranted: ref(false),
    remoteStream: ref(null), webcodecsCanvasEl: ref(null), webcodecsActive: ref(false),
  }
}
let sharedFiles: ReturnType<typeof files>
let share: { id: string; name: string; share_grant_id: string; expires_at_ms: number; permissions: { files_read: boolean; files_write: boolean } }
let wrapper: VueWrapper | undefined
function show(rc: ReturnType<typeof files>, directory: string) {
  wrapper?.unmount()
  const panel = mount(ManagerFileCopy, {
    props: { rc: rc as unknown as ReturnType<typeof useRemoteControl>, label: rc.fileCopySession.value.agentId, directory },
    global: { stubs },
  })
  wrapper = panel
  return panel
}
async function stage() {
  const source = files('A')
  const panel = show(source, '/src')
  await panel.vm.stage(entry)
  expect(panel.text()).toContain('report.txt from A')
  expect(source.readFileForCopy).toHaveBeenCalledWith('/src', entry, expect.anything())
  expect(panel.text()).not.toContain('Copy here')
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] })
  auth.user = { id: 'manager', is_platform_admin: false }
  auth.platformActive = false
  auth.isAuthenticated = true
  sharedFiles = files('A', 'grant-a')
  share = { id: 'A', name: 'A', share_grant_id: 'grant-a', expires_at_ms: Date.now() + 60_000,
    permissions: { files_read: true, files_write: true } }
  vi.mocked(api.get).mockReset().mockImplementation(async (path: string) => path === '/auth/me' ? auth.user : share)
})
afterEach(() => {
  window.dispatchEvent(new Event('mh:session-ended'))
  wrapper?.unmount()
  wrapper = undefined
  selectPlatformView(null)
  vi.useRealTimers()
})

describe('manager in-tab copies between independently granted sessions', () => {
  it('copies A to another tenant only on explicit confirmation in a browsed folder', async () => {
    await stage()
    const dest = files('B')
    const panel = show(dest, '')
    expect(panel.text()).not.toContain('Copy here')
    await panel.setProps({ directory: '/out' })
    expect(panel.text()).toContain('Send to B in /out')
    await panel.setProps({ uploadBusy: true })
    expect(panel.get('button').attributes('disabled')).toBeDefined()
    await panel.get('button').trigger('click')
    expect(dest.uploadFiles).not.toHaveBeenCalled()
    await panel.setProps({ uploadBusy: false })
    await panel.get('button').trigger('click')
    await flushPromises()
    expect(dest.uploadFiles).toHaveBeenCalledWith([expect.objectContaining({ name: entry.name, size: 3 })],
      { destPath: '/out', copySignal: expect.anything() })
    expect(panel.text()).toContain('Copied to /out/report.txt')
    expect(show(files('C'), '/out').text()).not.toContain(entry.name)
  })

  it('cancels a pending write if the session changes before authorization returns', async () => {
    await stage()
    const dest = files('B')
    const panel = show(dest, '/out')
    const check = Promise.withResolvers<typeof auth.user>()
    vi.mocked(api.get).mockReturnValueOnce(check.promise)
    await panel.get('button').trigger('click')
    dest.fileCopySession.value = { ...dest.fileCopySession.value, sessionId: 'reconnected' }
    check.resolve(auth.user)
    await flushPromises()
    expect(dest.uploadFiles).not.toHaveBeenCalled()
    expect(panel.text()).not.toContain(entry.name)
  })

  it('does not restore an in-flight read after its viewer was disposed', async () => {
    const source = files('A')
    const result = Promise.withResolvers<File>()
    source.readFileForCopy.mockReturnValue(result.promise)
    const panel = show(source, '/src')
    const reading = panel.vm.stage(entry)
    await flushPromises()
    expect(source.readFileForCopy).toHaveBeenCalledOnce()
    const next = show(files('B'), '/dest')
    result.resolve(new File(['abc'], entry.name))
    await reading
    expect(next.text()).not.toContain(entry.name)
  })

  it('allows the same verified platform operator to copy across tenant IDs and clears on exit', async () => {
    auth.platformActive = true
    auth.user.is_platform_admin = true
    selectPlatformView({ userId: 'manager', tenantId: 'admin', expiresAt: Date.now() / 1000 + 600 })
    await stage()
    const dest = files('B')
    const panel = show(dest, '/out')
    await panel.get('button').trigger('click')
    await flushPromises()
    expect(dest.uploadFiles).toHaveBeenCalledOnce()
    await stage()
    auth.platformActive = false
    auth.user.is_platform_admin = false
    selectPlatformView(null)
    expect(show(files('B'), '/dest').text()).not.toContain(entry.name)
  })

  it.each(['account', 'role', 'session-ended', 'expiry', 'pagehide', 'clear'])('discards the file on %s', async reason => {
    await stage()
    if (reason === 'clear') await wrapper!.get('button').trigger('click')
    wrapper?.unmount()
    wrapper = undefined
    if (reason === 'account') {
      auth.user.id = 'other'
      auth.user.id = 'manager'
    } else if (reason === 'role') {
      auth.user.is_platform_admin = true
      auth.user.is_platform_admin = false
    } else if (reason === 'session-ended') window.dispatchEvent(new Event('mh:session-ended'))
    else if (reason === 'pagehide') window.dispatchEvent(new Event('pagehide'))
    else if (reason === 'expiry') await vi.advanceTimersByTimeAsync(300_000)
    expect(show(files('B'), '/out').text()).not.toContain(entry.name)
  })

  it('does not send to a different signed-in account in another tab', async () => {
    await stage()
    const dest = files('B')
    const panel = show(dest, '/out')
    vi.mocked(api.get).mockResolvedValueOnce({ id: 'other' })
    await panel.get('button').trigger('click')
    await flushPromises()
    expect(dest.uploadFiles).not.toHaveBeenCalled()
    expect(panel.text()).toContain('Copy unconfirmed')
  })

  it('limits platform copies to the verified platform view lifetime', async () => {
    auth.platformActive = true
    auth.user.is_platform_admin = true
    selectPlatformView({ userId: 'manager', tenantId: 'admin', expiresAt: Date.now() / 1000 + 5 })
    await stage()
    await vi.advanceTimersByTimeAsync(5000)
    expect(show(files('B'), '/out').text()).not.toContain(entry.name)
  })

  it('requires a full live share even when the remote Files channel is available', async () => {
    share.permissions.files_write = false
    wrapper = mount(SharedRemoteView, { global: { stubs } })
    await flushPromises()
    expect(wrapper.findComponent(ManagerFileCopy).exists()).toBe(false)
  })

  it('rechecks a destination share after browsing before any write', async () => {
    await stage()
    wrapper?.unmount()
    sharedFiles.fileCopySession.value = { ...sharedFiles.fileCopySession.value, agentId: 'B' }
    share.id = 'B'
    wrapper = mount(SharedRemoteView, { global: { stubs } })
    await flushPromises()
    expect(wrapper.text()).not.toContain('Copy here')
    await wrapper.findAll('button').find(b => b.text() === 'Browse')!.trigger('click')
    await flushPromises()
    share = { ...share, permissions: { ...share.permissions, files_write: false } }
    await wrapper.findAll('button').find(b => b.text() === 'Copy here')!.trigger('click')
    expect(wrapper.get('input[type=file]').attributes('disabled')).toBeDefined()
    await flushPromises()
    expect(wrapper.get('input[type=file]').attributes('disabled')).toBeUndefined()
    expect(sharedFiles.uploadFiles).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('Copy unconfirmed')
  })

  it('disables edited share paths and rechecks revocation before sending to an owned device', async () => {
    wrapper = mount(SharedRemoteView, { global: { stubs } })
    await flushPromises()
    await wrapper.findAll('button').find(b => b.text() === 'Browse')!.trigger('click')
    await flushPromises()
    const button = wrapper.get('button[aria-label*="report.txt"]')
    const path = wrapper.get('input:not([type=file])')
    await path.setValue('/unconfirmed')
    expect(button.attributes('disabled')).toBeDefined()
    await path.setValue('/src')
    await button.trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('report.txt from A')
    const dest = files('B')
    const panel = show(dest, '/out')
    share.permissions.files_read = false
    await panel.get('button').trigger('click')
    await flushPromises()
    expect(dest.uploadFiles).not.toHaveBeenCalled()
    expect(panel.text()).toContain('Copy unconfirmed')
  })

  it('rejects roots, unsafe leaves and fallback paths across host conventions', () => {
    expect(copyable({ ...entry, name: '..\\other.txt' })).toBe(false)
    expect(copyable({ ...entry, size: null })).toBe(false)
    expect(inCopyDirectory('/out/other/file', '/out')).toBe(false)
    expect(inCopyDirectory('/file', '/')).toBe(false)
    expect(inCopyDirectory('\\\\?\\C:\\Out\\file (2).txt', '\\\\?\\C:\\Out')).toBe(true)
    expect(inCopyDirectory('C:\\Out2\\file', 'C:\\Out')).toBe(false)
  })
})
