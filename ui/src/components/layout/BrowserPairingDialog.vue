<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-dialog v-model="pairing.open" max-width="480" :persistent="busy" aria-labelledby="pairing-title">
    <v-card data-testid="browser-pairing">
      <v-card-title id="pairing-title">{{ t('mh.pairing.title') }}</v-card-title>
      <v-card-text>
        <div class="font-weight-medium text-break mb-3">{{ organization }}</div>
        <v-progress-linear v-if="!status && busy" indeterminate color="primary" />
        <template v-if="status?.paired">
          <p>{{ t('mh.pairing.paired', { until: expires }) }}</p>
          <code class="mh-mono text-break">{{ status.paired_device_id }}</code>
        </template>
        <template v-else-if="status">
          <p>{{ t('mh.pairing.instructions') }}</p>
          <code class="mh-mono d-block bg-surface-light text-break rounded pa-3 my-3" dir="ltr">mh grants pair --tenant {{ tenantId }}</code>
          <v-text-field
            v-model="code"
            :disabled="busy"
            :label="t('mh.pairing.code')"
            :hint="t('mh.pairing.hint')"
            persistent-hint
            type="password"
            autocomplete="one-time-code"
            :spellcheck="false"
            data-testid="pair-code"
            @keydown.enter.prevent="submit"
          />
        </template>
        <v-alert v-if="error" class="mt-3" type="error" density="compact" role="alert">
          {{ t(error) }}
        </v-alert>
        <v-alert v-if="changed" class="mt-3" type="success" density="compact" role="status">
          {{ t(status?.paired ? 'mh.pairing.connected' : 'mh.pairing.disconnected') }}
        </v-alert>
      </v-card-text>
      <v-card-actions class="flex-wrap">
        <v-spacer />
        <v-btn :disabled="busy" @click="pairing.open = false">{{ t('common.close') }}</v-btn>
        <v-btn v-if="!status" :loading="busy" @click="load">{{ t('common.retry') }}</v-btn>
        <v-btn v-else-if="status.paired" color="error" :loading="busy" data-testid="unpair" @click="unpair">
          {{ t('mh.pairing.unpair') }}
        </v-btn>
        <v-btn v-else color="primary" variant="flat" :disabled="!valid" :loading="busy" data-testid="pair" @click="submit">
          {{ t('mh.pairing.pair') }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '@/api/client'
import { grantPath, type PairingStatus } from '@/api/grants'
import { pairing } from '@/composables/useBrowserPairing'

const props = defineProps<{ tenantId: string, organization: string }>()
const { t, locale } = useI18n()
const path = `${grantPath(props.tenantId)}/pair`
const status = ref<PairingStatus | null>(null)
const busy = ref(false)
const changed = ref(false)
const error = ref('')
const code = ref('')
const normalized = computed(() => code.value.replace(/[\s-]/g, '').toUpperCase())
const valid = computed(() => /^[A-F0-9]{20}$/.test(normalized.value))
const expires = computed(() => new Date((status.value?.paired_until ?? 0) * 1000).toLocaleString(locale.value))

async function load() {
  busy.value = true
  error.value = ''
  try {
    status.value = await api.get<PairingStatus>(path)
  } catch {
    error.value = 'mh.pairing.loadFailed'
  } finally {
    busy.value = false
  }
}

async function submit() {
  if (busy.value || !valid.value || status.value?.paired !== false) return
  const value = normalized.value
  code.value = ''
  await change(async () => {
    const next = await api.post<PairingStatus>(path, { code: value })
    if (next.paired !== true) throw new Error()
    return next
  }, 'mh.pairing.failed')
}

async function unpair() {
  if (busy.value || !status.value?.paired) return
  await change(async () => {
    await api.delete(path)
    return { paired: false, paired_device_id: null, paired_until: null }
  }, 'mh.pairing.unpairFailed')
}

async function change(request: () => Promise<PairingStatus>, failure: string) {
  busy.value = true
  changed.value = false
  error.value = ''
  try {
    status.value = await request()
    changed.value = true
    pairing.generation++
  } catch {
    // Never echo a server response that might include a pairing code.
    error.value = failure
  } finally {
    busy.value = false
  }
}

onMounted(load)
onBeforeUnmount(() => { code.value = '' })
</script>
