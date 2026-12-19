// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { computed, onMounted, onUnmounted, ref, shallowRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, ApiError } from '@/api/client'
import { grantPath, type GrantCheck, type GrantPolicy, type GrantsSnapshot } from '@/api/grants'
import { pairing } from '@/composables/useBrowserPairing'

function emptyPolicy(): GrantPolicy {
  return { groups: {}, tags: {}, postures: {}, grants: [], tests: [] }
}

// One editor instance per tenant (keyed by OrganizationPanel). Keep the
// draft local, separate from the server revision and the exact policy checked.
export function useGrantsEditor(tenantId: string) {
  const { t } = useI18n()
  const path = grantPath(tenantId)
  const snapshot = shallowRef<GrantsSnapshot>()
  const draft = ref<GrantPolicy>(emptyPolicy())
  const original = ref('')
  const serialized = computed(() => JSON.stringify(draft.value))
  const dirty = computed(() => !!snapshot.value && original.value !== serialized.value)
  const check = shallowRef<GrantCheck>()
  const busy = ref<'' | 'load' | 'check' | 'save'>('')
  const error = ref('')
  const lock = ref('')
  const saved = ref(false)
  const now = ref(Date.now())
  const paired = computed(() => snapshot.value?.paired === true &&
    !!snapshot.value.paired_device_id && (snapshot.value.paired_until ?? 0) * 1000 > now.value)
  const readOnlyReason = computed(() => {
    if (lock.value || !snapshot.value) return lock.value
    if (snapshot.value?.policy && !paired.value) return 'mh.grants.pairRequired'
    return snapshot.value?.can_write === true ? '' : 'mh.grants.readOnly'
  })
  const disabled = computed(() => !!busy.value || !!readOnlyReason.value)
  const incomplete = computed(() => {
    const policy = draft.value
    if (!policy.grants.length || policy.grants.some(rule => !rule.src.length || !rule.dst.length || !rule.app.length)) {
      return 'mh.grants.ruleRequired'
    }
    if ([...Object.values(policy.groups), ...Object.values(policy.tags)].some(ids => !ids.length) ||
      Object.values(policy.postures).some(posture => !posture.devices.length)) return 'mh.grants.membersRequired'
    if (!policy.tests.some(test => test.allow) || !policy.tests.some(test => !test.allow)) {
      return 'mh.grants.bothTests'
    }
    return policy.tests.some(test => !test.user_id || !test.target_id || !test.app) ? 'mh.grants.testRequired' : ''
  })
  const canCheck = computed(() => !disabled.value && !incomplete.value)
  const canSave = computed(() => canCheck.value && dirty.value && check.value?.passed === true)

  watch(serialized, () => {
    check.value = undefined
    saved.value = false
    error.value = ''
  }, { flush: 'sync' })

  function adopt(data: GrantsSnapshot) {
    snapshot.value = data
    original.value = JSON.stringify(data.policy ?? emptyPolicy())
    draft.value = JSON.parse(original.value)
  }

  let refreshRequested = false
  function finish() {
    busy.value = ''
    if (refreshRequested) {
      refreshRequested = false
      void load(true)
    }
  }

  async function load(keepDraft = false) {
    if (busy.value) {
      refreshRequested = true
      return
    }
    busy.value = 'load'
    error.value = ''
    check.value = undefined
    saved.value = false
    try {
      const data = await api.get<GrantsSnapshot>(path)
      now.value = Date.now()
      lock.value = ''
      if (keepDraft && dirty.value) {
        if (data.revision !== snapshot.value?.revision) lock.value = 'mh.grants.stale'
        else snapshot.value = data
      } else {
        adopt(data)
      }
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) {
        snapshot.value = undefined
        draft.value = emptyPolicy()
        original.value = ''
        lock.value = 'mh.grants.ownerOnly'
      } else {
        lock.value = 'mh.grants.loadFailed'
      }
    } finally {
      finish()
    }
  }

  async function run(action: 'check' | 'save') {
    now.value = Date.now()
    if (!snapshot.value || (action === 'check' ? !canCheck.value : !canSave.value)) return
    const revision = snapshot.value.revision
    const submitted = serialized.value
    const policy: GrantPolicy = JSON.parse(submitted)
    busy.value = action
    error.value = ''
    saved.value = false
    check.value = undefined
    try {
      if (action === 'check') {
        const result = await api.post<GrantCheck>(`${path}/check`, { policy })
        if (serialized.value !== submitted) return
        if (result.results.length !== policy.tests.length ||
          result.results.some(row => typeof row.allow !== 'boolean' || !Array.isArray(row.matched))) {
          throw new Error()
        }
        check.value = {
          results: result.results,
          passed: result.passed === true && result.results.every((row, i) => row.allow === policy.tests[i].allow),
        }
      } else {
        const data = await api.put<GrantsSnapshot>(path, { revision, policy })
        if (!data.policy || !(data.revision > revision)) throw new Error()
        adopt(data)
        saved.value = true
      }
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) lock.value = 'mh.grants.stale'
      else if (e instanceof ApiError && e.status === 403) lock.value = 'mh.grants.readOnly'
      else if (e instanceof ApiError && e.status === 400) error.value = e.message
      else if (action === 'save') lock.value = 'mh.grants.saveUnconfirmed'
      else error.value = t('mh.grants.checkFailed')
    } finally {
      finish()
    }
  }

  watch(() => pairing.generation, () => { void load(true) })
  const clock = window.setInterval(() => { now.value = Date.now() }, 10_000)
  onUnmounted(() => {
    window.clearInterval(clock)
    refreshRequested = false
  })
  onMounted(() => load())

  return { snapshot, draft, dirty, check, busy, error, saved, paired, readOnlyReason, disabled,
    incomplete, canCheck, canSave, load, run }
}
