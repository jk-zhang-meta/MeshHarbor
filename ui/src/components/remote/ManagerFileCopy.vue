<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<template>
  <section class="px-3 py-2 text-body-2 copy-panel" :aria-label="t('remote.copy.title')">
    <p v-if="message" role="status">{{ message }}</p>
    <template v-if="item">
      <p role="status">{{ t('remote.copy.source', { name: item.name, device: item.label }) }}</p>
      <p v-if="item.phase !== 'ready'" role="status">{{ item.phase === 'reading' ? t('remote.copy.reading') : t('remote.copy.writing') }}</p>
      <p v-else-if="!destination">{{ t('remote.copy.next', { minutes: COPY_MINUTES }) }}</p>
      <p v-else>{{ t('remote.copy.destination', { device: label, path: destination }) }}</p>
      <div class="d-flex flex-wrap ga-2 mt-1">
        <v-btn v-if="item.phase === 'ready' && destination" size="small" color="primary"
          :disabled="uploadBusy" :title="uploadBusy ? t('remote.copy.busy') : undefined" @click="paste">
          {{ t('remote.copy.send') }}
        </v-btn>
        <v-btn variant="text" size="small" @click="clear">
          {{ item.phase === 'ready' ? t('remote.copy.clear') : t('remote.copy.cancel') }}
        </v-btn>
      </div>
    </template>
    <p v-else class="text-caption text-medium-emphasis">{{ t('remote.copy.hint', { size: COPY_MIB }) }}</p>
  </section>
</template>

<script lang="ts">
import { computed, effectScope, onBeforeUnmount, ref, shallowRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '@/api/client'
import { currentPlatformView } from '@/api/platformView'
import { useAuthStore, type User } from '@/stores/auth'
import { COPY_MIB, COPY_MINUTES, copyable, copyDirectory, type CopyEntry } from '@/composables/managerFile'
import type { useRemoteControl } from '@/composables/useRemoteControl'
import type { DeviceSharePermissions } from '@/utils/deviceShare'

type Files = Pick<ReturnType<typeof useRemoteControl>, 'fileCopySession' | 'readFileForCopy' | 'uploadFiles'>
type Session = NonNullable<Files['fileCopySession']['value']>
type Endpoint = { session: Session; expiresAt: number }

// Only a completed read survives SPA navigation. No file is put into a store,
// browser storage, clipboard, URL, message channel or the control plane.
const staged = shallowRef<{
  source: Endpoint
  name: string
  label: string
  phase: 'reading' | 'ready' | 'writing'
  file?: File
  controller: AbortController
} | null>(null)

function clear() {
  const active = staged.value
  staged.value = null
  active?.controller.abort()
}

async function checkShare({ session, expiresAt }: Endpoint, signal: AbortSignal) {
  if (!session.shareId) return true
  const share = await api.get<{
    id: string; share_grant_id: string; expires_at_ms: number; permissions: DeviceSharePermissions
  }>('/device-shares/' + encodeURIComponent(session.shareId) + '/remote', { signal })
  return share.id === session.agentId && share.share_grant_id === session.shareId &&
    share.expires_at_ms >= expiresAt && share.permissions.files_read === true && share.permissions.files_write === true
}
</script>

<script setup lang="ts">
const props = defineProps<{
  rc: Files
  label: string
  directory: string
  shareExpires?: number
  uploadBusy?: boolean
}>()
const emit = defineEmits<{ copied: [directory: string] }>()
const { t } = useI18n()
const auth = useAuthStore()
const message = ref('')
let pending: AbortController | undefined
const session = computed(() => props.rc.fileCopySession.value)
const item = computed(() => staged.value?.source.session.userId === auth.user?.id &&
  staged.value?.source.session.view === currentPlatformView() ? staged.value : null)
const destination = computed(() => session.value && item.value && session.value.agentId !== item.value.source.session.agentId &&
  copyDirectory(props.directory) ? props.directory : '')
const canStage = computed(() => !staged.value && !!session.value && copyDirectory(props.directory))
const writing = computed(() => item.value?.phase === 'writing')
defineExpose({ stage, canStage, writing })

function endpoint(): Endpoint | null {
  const s = session.value
  if (!s || !auth.isAuthenticated || s.userId !== auth.user?.id || (s.view && s.view.userId !== s.userId) ||
    s.view !== currentPlatformView() || !!s.view !== auth.platformActive ||
    !!s.view !== !!auth.user.is_platform_admin || auth.leavingPlatform) return null
  const expiresAt = Math.min(Date.now() + COPY_MINUTES * 60_000, s.view ? s.view.expiresAt * 1000 : Infinity,
    s.shareId ? props.shareExpires ?? 0 : Infinity)
  return expiresAt > Date.now() ? { session: s, expiresAt } : null
}

// A tab can be left behind while another tab logs out or switches accounts.
// Check the cookie's current subject before each Files operation.
async function verify(target: Endpoint, signal: AbortSignal) {
  const me = await api.get<User>('/auth/me', { signal })
  return me.id === target.session.userId && !!me.is_platform_admin === !!target.session.view &&
    await checkShare(target, signal)
}

function expireAt(deadline: number, signal: AbortSignal) {
  const timer = setTimeout(clear, Math.max(0, deadline - Date.now()))
  signal.addEventListener('abort', () => clearTimeout(timer), { once: true })
}

async function stage(entry: CopyEntry) {
  const source = endpoint()
  const directory = props.directory
  if (!canStage.value || !copyable(entry)) return
  if (!source) {
    message.value = t('remote.copy.readFailed')
    return
  }
  message.value = ''
  const controller = new AbortController()
  pending = controller
  const { signal } = controller
  const selected = { name: entry.name, size: entry.size, is_dir: entry.is_dir }
  staged.value = { phase: 'reading', source, name: selected.name, label: props.label, controller }
  expireAt(source.expiresAt, signal)
  window.addEventListener('mh:session-ended', clear, { signal })
  window.addEventListener('pagehide', clear, { signal })
  window.addEventListener('storage', e => {
    if (!e.key || e.key === 'meshharbor-signed-in') clear()
  }, { signal })
  // Keep this watcher only until the file is sent, expires or is cleared,
  // including the time between the two independent viewer mounts.
  const scope = effectScope(true)
  scope.run(() => watch([
    () => auth.user?.id, () => auth.user?.is_platform_admin, () => auth.platformActive,
    () => auth.leavingPlatform, () => auth.isAuthenticated,
  ], clear, { flush: 'sync' }))
  signal.addEventListener('abort', () => scope.stop(), { once: true })
  try {
    if (!await verify(source, signal) || endpoint()?.session !== source.session ||
        directory !== props.directory || signal.aborted) throw new Error()
    const file = await props.rc.readFileForCopy(directory, selected, signal)
    if (signal.aborted || !staged.value) return
    if (endpoint()?.session !== source.session || Date.now() >= source.expiresAt) throw new Error()
    staged.value = { ...staged.value, phase: 'ready', file }
  } catch {
    if (!signal.aborted) {
      clear()
      message.value = t('remote.copy.readFailed')
    }
  } finally {
    if (pending === controller) pending = undefined
  }
}

async function paste() {
  const active = item.value
  const target = endpoint()
  const directory = destination.value
  if (props.uploadBusy || !directory || active?.phase !== 'ready' || !active.file) return
  if (!target || Date.now() >= active.source.expiresAt) {
    clear()
    message.value = t('remote.copy.writeFailed')
    return
  }
  pending = active.controller
  const { signal } = active.controller
  const deadline = Math.min(active.source.expiresAt, target.expiresAt)
  expireAt(deadline, signal)
  staged.value = { ...active, phase: 'writing' }
  try {
    if (!await verify(target, signal) || !await checkShare(active.source, signal) ||
        endpoint()?.session !== target.session || directory !== destination.value ||
        signal.aborted || Date.now() >= deadline) throw new Error()
    const [result] = await props.rc.uploadFiles([active.file], { destPath: directory, copySignal: signal })
    if (signal.aborted) return
    if (!result?.ok || endpoint()?.session !== target.session) throw new Error()
    message.value = t('remote.copy.done', { path: result.path })
    emit('copied', directory)
  } catch {
    if (!signal.aborted) message.value = t('remote.copy.writeFailed')
  } finally {
    if (!signal.aborted) clear()
    if (pending === active.controller) pending = undefined
  }
}

function cancelPending() {
  if (pending && staged.value?.controller === pending) clear()
}
watch(session, cancelPending, { flush: 'sync' })
onBeforeUnmount(cancelPending)
</script>

<style scoped>
.copy-panel { overflow-wrap: anywhere; }
</style>
