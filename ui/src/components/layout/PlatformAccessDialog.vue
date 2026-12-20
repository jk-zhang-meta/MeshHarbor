<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<template>
  <v-dialog
    :model-value="!pairing.open"
    :persistent="busy"
    max-width="480"
    aria-labelledby="platform-access-title"
    @update:model-value="open => { if (!open) emit('close') }"
  >
    <v-card data-testid="platform-access">
      <v-card-title id="platform-access-title" class="text-wrap">{{ t('mh.platformAccess.title') }}</v-card-title>
      <v-card-text>
        <v-progress-linear v-if="loading" color="primary" indeterminate :aria-label="t('mh.platformAccess.checking')" />
        <v-alert v-else-if="!access" type="warning" variant="tonal" role="alert">
          {{ t('mh.platformAccess.loadFailed') }}
        </v-alert>
        <p v-else-if="!access.eligible || !access.tenant_id">{{ t('mh.platformAccess.unavailable') }}</p>
        <template v-else>
          <div class="font-weight-medium text-break mb-2">{{ organization }}</div>
          <p>{{ t('mh.platformAccess.scope') }}</p>
          <p v-if="!access.paired" class="mt-3">{{ t('mh.platformAccess.pairFirst') }}</p>
          <p v-else-if="canResume" class="mt-3">{{ t('mh.platformAccess.resume', { until }) }}</p>
          <template v-else>
            <p class="mt-3">{{ t('mh.platformAccess.instructions') }}</p>
            <code class="mh-mono d-block bg-surface-light text-break rounded pa-3 my-3" dir="ltr">mh grants pair --tenant {{ access.tenant_id }}</code>
            <v-text-field
              v-model="code"
              type="password"
              autocomplete="one-time-code"
              :spellcheck="false"
              :disabled="busy"
              :label="t('mh.platformAccess.code')"
              :hint="t('mh.pairing.hint')"
              persistent-hint
              data-testid="platform-code"
              @keydown.enter.prevent="enter"
            />
          </template>
        </template>
        <v-alert v-if="failed" class="mt-3" type="error" variant="tonal" role="alert">
          {{ t('mh.platformAccess.failed') }}
        </v-alert>
      </v-card-text>
      <v-card-actions class="flex-wrap">
        <v-spacer />
        <v-btn :disabled="busy" @click="emit('close')">{{ t('common.cancel') }}</v-btn>
        <v-btn v-if="!access && !loading" color="primary" @click="load">{{ t('common.retry') }}</v-btn>
        <template v-else-if="!loading && access?.eligible && access.tenant_id">
          <v-btn v-if="!access.paired" color="primary" variant="flat" data-testid="platform-pair" @click="pairing.open = true">
            {{ t('mh.pairing.pair') }}
          </v-btn>
          <v-btn v-else color="primary" variant="flat" :loading="busy" :disabled="!canEnter" data-testid="platform-confirm" @click="enter">
            {{ t('mh.platformAccess.enter') }}
          </v-btn>
        </template>
      </v-card-actions>
    </v-card>
  </v-dialog>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useAuthStore } from '@/stores/auth'
import { hasActiveAccess } from '@/stores/platformAccess'
import { pairing } from '@/composables/useBrowserPairing'

defineProps<{ organization: string }>()
const emit = defineEmits<{ close: [], entered: [tenantId: string] }>()
const { t, locale } = useI18n()
const auth = useAuthStore()
const access = computed(() => auth.platformAccess)
const code = ref('')
const loading = ref(false)
const busy = ref(false)
const failed = ref(false)
const normalized = computed(() => code.value.replace(/[\s-]/g, '').toUpperCase())
const canResume = computed(() => hasActiveAccess(access.value))
const canEnter = computed(() => canResume.value || /^[A-F0-9]{20}$/.test(normalized.value))
const until = computed(() => new Date((access.value?.expires_at ?? 0) * 1000).toLocaleTimeString(locale.value))

async function load() {
  loading.value = true
  failed.value = false
  code.value = ''
  await auth.refreshPlatformAccess()
  loading.value = false
}

async function enter() {
  const tenantId = access.value?.tenant_id
  if (!tenantId || loading.value || busy.value || !canEnter.value) return
  const value = canResume.value ? undefined : normalized.value
  code.value = ''
  busy.value = true
  failed.value = false
  try {
    if (await auth.enterPlatform(value)) {
      emit('entered', tenantId)
      return
    }
  } catch {
    // Never display a server response that could contain the submitted code.
  } finally {
    busy.value = false
  }
  await load()
  failed.value = true
}

watch(() => pairing.open, open => { if (!open) void load() })
onMounted(load)
onBeforeUnmount(() => { code.value = '' })
</script>
