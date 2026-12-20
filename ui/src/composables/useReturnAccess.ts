// SPDX-License-Identifier: AGPL-3.0-only
import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue'
import { api } from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { useVisibleClock } from '@/composables/useVisibleClock'

type SourceKind = 'share' | 'invite'
interface Source {
  kind: SourceKind
  id: string
  device_id: string
  name: string
  expires_at_ms: number
}
interface Target { id: string; name: string; os: string; online: boolean }
interface Rule {
  id: string
  source_kind: SourceKind
  source_id: string
  device_id: string
  source_name: string
  target_id: string
  target_name: string
  ssh_account: string
  expires_at_ms: number
  available: boolean
}
interface Snapshot { actor_id: string; sources: Source[]; targets: Target[]; rules: Rule[] }
type InitialShare = Pick<Source, 'id' | 'device_id'>
type Action = 'create' | 'approve' | 'revoke'
const isId = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{24}$/.test(value)
const requestFor = (actor: string, signal: AbortSignal) =>
  ({ signal, headers: { 'X-MeshHarbor-Return-Actor': actor } })
const httpStatus = (error: unknown) => (error as { status?: number })?.status
const validAccount = (name: string) => typeof name === 'string' &&
  /^[a-z_][a-z0-9_-]{0,31}$/.test(name) && !['root', 'system', 'meshharbor'].includes(name)
export const durations = [
  { value: 3600, label: 'hour' }, { value: 86400, label: 'day' },
  { value: 604800, label: 'week' }, { value: 2592000, label: 'month' },
]
export const sourceKey = (source: Source) => source.kind + '/' + source.id

export function usePersonalReturnUser() {
  const auth = useAuthStore()
  return computed(() => {
    const id = auth.user?.id
    return isId(id) && !auth.platformActive && !auth.leavingPlatform && !auth.user?.is_platform_admin &&
      auth.isAuthenticated === true ? id : null
  })
}

export function useReturnAccess(initialShare?: InitialShare) {
  const user = usePersonalReturnUser()
  const data = shallowRef<Snapshot>()
  const busy = ref<Action | 'load' | ''>('')
  const error = ref(''), notice = ref('')
  const sourceId = ref(''), targetId = ref(''), account = ref(''), duration = ref(durations[0].value)
  const selected = shallowRef<Rule>(), code = ref('')
  const now = useVisibleClock(1000, () => !!data.value)
  const sources = computed(() => data.value?.sources.filter(s =>
    (s.kind === 'share' || s.kind === 'invite') && isId(s.device_id) &&
    Number.isSafeInteger(s.expires_at_ms) && s.expires_at_ms > now.value) ?? [])
  const source = computed(() => sources.value.find(s => sourceKey(s) === sourceId.value))
  const targets = computed(() => data.value?.targets.filter(t => t.id !== source.value?.device_id) ?? [])
  const target = computed(() => targets.value.find(t => t.id === targetId.value))
  const accountValid = computed(() => validAccount(account.value.trim()))
  const canCreate = computed(() => !!source.value && !!target.value && accountValid.value &&
    durations.some(item => item.value === duration.value))
  const codeValid = computed(() => /^[0-9a-fA-F]{12}$/.test(code.value.replace(/[ -]/g, '')))

  function status(rule: Rule, time = now.value) {
    if (rule.expires_at_ms <= time) return 'expired'
    const origin = sources.value.find(s => s.kind === rule.source_kind && s.id === rule.source_id)
    const dest = data.value?.targets.find(t => t.id === rule.target_id)
    if (rule.available !== true || !isId(rule.id) || !validAccount(rule.ssh_account) ||
      !Number.isFinite(rule.expires_at_ms) || !origin || origin.device_id !== rule.device_id ||
      origin.expires_at_ms <= time || !dest || dest.id === origin.device_id) return 'unavailable'
    return dest.online === true ? 'available' : 'offline'
  }

  function close() {
    selected.value = undefined
    code.value = ''
  }
  function resetFields() {
    close()
    sourceId.value = targetId.value = account.value = ''
    duration.value = durations[0].value
  }
  watch(() => selected.value && status(selected.value), state => {
    if (state && state !== 'available') close()
  }, { flush: 'sync' })
  watch(sourceId, () => { targetId.value = ''; account.value = '' })
  watch(targetId, () => { account.value = '' })

  // Each personal session owns its requests. Even a transport that resolves after abort
  // cannot repopulate another account's controls, rule list or approval prompt.
  let session = new AbortController()
  function reset() {
    session.abort()
    resetFields()
    busy.value = error.value = notice.value = ''
    data.value = undefined
  }
  function sessionEnded() {
    reset()
    error.value = 'signedOut'
  }
  function sessionChanged(event: StorageEvent) {
    if (event.key === null || event.key === 'meshharbor-signed-in') sessionEnded()
  }
  function failure(reason: unknown, fallback: string) {
    const status = httpStatus(reason)
    if (status === 403) return fallback === 'approveFailed' ? 'approveFailed' : 'denied'
    if (status === 404) return 'missing'
    if (status === 409 && fallback === 'createFailed') return 'limit'
    if (status === 503) return 'serviceUnavailable'
    return fallback
  }

  async function load(initial?: InitialShare) {
    const { signal } = session
    const actor = user.value
    if (!actor || signal.aborted || busy.value) return
    resetFields()
    data.value = undefined
    error.value = notice.value = ''
    busy.value = 'load'
    try {
      const result = await api.get<Snapshot>('/return-access', requestFor(actor, signal))
      if (signal.aborted) return
      // A different tab can replace the cookie even while this component is unmounted.
      if (result?.actor_id !== actor || user.value !== actor) return sessionEnded()
      if (![result?.sources, result?.targets, result?.rules].every(rows =>
        Array.isArray(rows) && rows.every(row => isId(row?.id)))) throw new Error()
      data.value = result
      if (initial) {
        const match = sources.value.find(s => s.kind === 'share' && s.id === initial.id && s.device_id === initial.device_id)
        if (match) sourceId.value = sourceKey(match)
        else if (result.targets.length) error.value = 'sourceMissing'
      }
    } catch (e) {
      if (signal.aborted) return
      if (httpStatus(e) === 401 || httpStatus(e) === 409) return sessionEnded()
      error.value = failure(e, 'loadFailed')
    } finally {
      if (!signal.aborted) busy.value = ''
    }
  }

  async function submit(action: Action, payload: object, rule?: Rule) {
    const { signal } = session
    const actor = user.value
    if (!actor || signal.aborted || busy.value || data.value?.actor_id !== actor ||
      (rule && (!isId(rule.id) || !data.value.rules.includes(rule)))) return
    close()
    busy.value = action
    error.value = notice.value = ''
    const path = '/return-access/rules' + (rule ? '/' + rule.id + '/' + action : '')
    try {
      const result = await api.post<{ id?: string; ok?: boolean }>(path, payload, requestFor(actor, signal))
      if (signal.aborted) return
      if (action === 'create' ? !isId(result?.id) : result?.ok !== true) throw new Error()
      if (action === 'create') {
        busy.value = ''
        await load()
        if (signal.aborted) return
      } else if (action === 'revoke' && data.value) {
        data.value = { ...data.value, rules: data.value.rules.filter(r => r !== rule) }
      }
      notice.value = action + 'Success'
    } catch (e) {
      if (signal.aborted) return
      if (httpStatus(e) === 401) return sessionEnded()
      // Both a changed cookie owner and the creation limit can produce a conflict.
      // Discard the snapshot and verify the owner again without replaying the action.
      if (httpStatus(e) === 409) {
        busy.value = ''
        await load()
        if (signal.aborted || data.value?.actor_id !== actor) return
      }
      error.value = failure(e, action + 'Failed')
    } finally {
      if (!signal.aborted) busy.value = ''
    }
  }

  function create() {
    if (selected.value || !canCreate.value || !source.value || source.value.expires_at_ms <= Date.now() || !target.value) return
    return submit('create', {
      source_kind: source.value.kind, source_id: source.value.id, target_id: target.value.id,
      ssh_account: account.value.trim(), expires_in_secs: duration.value,
    })
  }
  function open(rule: Rule) {
    if (busy.value || data.value?.actor_id !== user.value || !data.value?.rules.includes(rule) ||
      status(rule, Date.now()) !== 'available') return
    close()
    error.value = notice.value = ''
    selected.value = rule
  }
  function approve() {
    const rule = selected.value
    if (!rule || !codeValid.value) return
    if (status(rule, Date.now()) !== 'available') return close()
    return submit('approve', { code: code.value.replace(/[ -]/g, '').toUpperCase() }, rule)
  }
  function revoke(rule: Rule) { return submit('revoke', {}, rule) }

  watch(user, (id, previous) => {
    reset()
    if (!id) return
    session = new AbortController()
    void load(previous === undefined ? initialShare : undefined)
  }, { immediate: true, flush: 'sync' })
  window.addEventListener('mh:session-ended', sessionEnded)
  window.addEventListener('storage', sessionChanged)
  window.addEventListener('pagehide', close)
  onBeforeUnmount(() => {
    reset()
    window.removeEventListener('mh:session-ended', sessionEnded)
    window.removeEventListener('storage', sessionChanged)
    window.removeEventListener('pagehide', close)
  })

  return {
    data, busy, error, notice, load, sources, targets, source, sourceId, targetId, account,
    accountValid, duration, canCreate, create, selected, code, codeValid, status, open, close, approve, revoke,
  }
}
