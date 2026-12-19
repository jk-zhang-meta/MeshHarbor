<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <section class="grants d-flex flex-column ga-4" data-testid="grants" :aria-busy="!!busy">
    <div class="toolbar">
      <h2 class="text-h6">{{ t('mh.grants.title') }}</h2>
      <span v-if="snapshot" class="text-body-2 text-medium-emphasis mh-tabular">
        {{ t('mh.grants.revision', { revision: snapshot.revision }) }}
      </span>
      <v-chip v-if="dirty" size="small" color="warning">{{ t('mh.grants.unsaved') }}</v-chip>
      <v-spacer />
      <v-btn
        v-if="snapshot" :disabled="!!busy" variant="tonal" :color="paired ? 'success' : 'primary'"
        :prepend-icon="paired ? 'mdi-shield-check-outline' : 'mdi-devices'"
        data-testid="grants-pair" @click="pairing.open = true"
      >{{ t(paired ? 'mh.pairing.title' : 'mh.pairing.pair') }}</v-btn>
      <v-btn
        variant="text" :disabled="!!busy" prepend-icon="mdi-refresh" data-testid="grants-refresh"
        @click="dirty ? (confirmation = 'reload') : load()"
      >{{ t('common.refresh') }}</v-btn>
    </div>
    <v-progress-linear v-if="busy === 'load'" color="primary" indeterminate />
    <v-alert v-if="readOnlyReason && busy !== 'load'" type="warning" role="alert" data-testid="grants-locked">
      {{ t(readOnlyReason) }}
    </v-alert>
    <template v-if="snapshot">
      <p class="text-body-2">{{ t('mh.grants.summary') }}</p>
      <v-alert v-if="!snapshot.policy" type="warning" density="compact">{{ t('mh.grants.enroll') }}</v-alert>

      <v-expansion-panels multiple variant="accordion">
        <GrantMembership
          v-for="kind in membershipKinds" :key="kind" v-model="draft"
          :kind="kind" :items="kind === 'groups' ? users : devices" :disabled="disabled"
        />
      </v-expansion-panels>

      <v-card>
        <v-card-text>
          <div class="toolbar">
            <h3 class="text-h6">{{ t('mh.grants.rules') }}</h3>
            <v-spacer />
            <v-btn
              prepend-icon="mdi-plus" variant="tonal" color="primary" :disabled="disabled"
              data-testid="add-rule" @click="draft.grants.push({ src: [], dst: [], src_posture: [], app: [] })"
            >{{ t('mh.grants.addRule') }}</v-btn>
          </div>
          <p class="text-body-2 text-medium-emphasis mt-2">{{ t('mh.grants.rulesHint') }}</p>
          <div v-for="(rule, i) in draft.grants" :key="rowKey(rule)" class="rule" data-testid="grant-rule">
            <div class="toolbar">
              <h4 class="text-subtitle-1 font-weight-medium">{{ t('mh.grants.rule', { n: i + 1 }) }}</h4>
              <v-spacer />
              <v-btn
                icon="mdi-delete-outline" variant="text" :disabled="disabled"
                :aria-label="t('mh.grants.remove', { name: t('mh.grants.rule', { n: i + 1 }) })"
                @click="draft.grants.splice(i, 1)"
              />
            </div>
            <div class="selectors mt-2">
              <v-autocomplete
                v-model="rule.src" :items="sources" :label="t('mh.grants.source')"
                :disabled="disabled" multiple chips closable-chips hide-details data-testid="rule-src"
              />
              <v-autocomplete
                v-model="rule.dst" :items="destinations" :label="t('mh.grants.destination')"
                :disabled="disabled" multiple chips closable-chips hide-details data-testid="rule-dst"
              />
              <v-autocomplete
                v-model="rule.src_posture" :items="Object.keys(draft.postures)"
                :label="t('mh.grants.posture')" :no-data-text="t('mh.grants.noPostures')"
                :disabled="disabled" multiple chips closable-chips hide-details data-testid="rule-posture"
              />
            </div>
            <fieldset class="mt-3">
              <legend class="font-weight-medium">{{ t('mh.grants.apps') }}</legend>
              <div class="capabilities">
                <v-checkbox
                  v-for="app in capabilities" :key="app" v-model="rule.app" :value="app"
                  :label="t(`mh.grants.app.${app}`)" :disabled="disabled"
                  density="comfortable" hide-details :data-testid="`grant-${app}`"
                />
              </div>
            </fieldset>
          </div>
        </v-card-text>
      </v-card>

      <v-card>
        <v-card-text>
          <div class="toolbar">
            <h3 class="text-h6">{{ t('mh.grants.tests') }}</h3>
            <v-spacer />
            <v-btn
              v-for="option in expectations" :key="String(option.value)"
              prepend-icon="mdi-plus" variant="tonal" color="primary" :disabled="disabled"
              :data-testid="option.value ? 'add-allow' : 'add-deny'"
              @click="draft.tests.push({ user_id: '', device_id: null, target_id: '', app: null, allow: option.value })"
            >{{ t(option.value ? 'mh.grants.addAllow' : 'mh.grants.addDeny') }}</v-btn>
          </div>
          <p class="text-body-2 text-medium-emphasis mt-2">{{ t('mh.grants.testsHint') }}</p>
          <div v-for="(test, i) in draft.tests" :key="rowKey(test)" class="rule" data-testid="grant-test">
            <div class="toolbar">
              <h4 class="text-subtitle-1 font-weight-medium">{{ t('mh.grants.test', { n: i + 1 }) }}</h4>
              <template v-if="check">
                <v-chip
                  size="small" :color="test.allow === check.results[i].allow ? 'success' : 'error'"
                  :prepend-icon="test.allow === check.results[i].allow ? 'mdi-check' : 'mdi-close'"
                >
                  {{ t(check.results[i].allow ? 'mh.grants.allowed' : 'mh.grants.denied') }}
                </v-chip>
                <span class="text-caption">
                  {{ check.results[i].matched.length
                    ? t('mh.grants.matched', { rules: check.results[i].matched.join(', ') })
                    : t('mh.grants.noMatch') }}
                </span>
              </template>
              <v-spacer />
              <v-btn
                icon="mdi-delete-outline" variant="text" :disabled="disabled"
                :aria-label="t('mh.grants.remove', { name: t('mh.grants.test', { n: i + 1 }) })"
                @click="draft.tests.splice(i, 1)"
              />
            </div>
            <div class="selectors mt-2">
              <v-autocomplete
                v-model="test.user_id" :items="users" :label="t('mh.grants.user')"
                :disabled="disabled" hide-details data-testid="test-user"
              />
              <v-autocomplete
                v-model="test.device_id" :items="devices" :label="t('mh.grants.verifiedSource')"
                :disabled="disabled" clearable hide-details data-testid="test-device"
              />
              <v-autocomplete
                v-model="test.target_id" :items="devices" :label="t('mh.grants.target')"
                :disabled="disabled" hide-details data-testid="test-target"
              />
              <v-select
                v-model="test.app" :items="apps" :label="t('mh.grants.capability')"
                :disabled="disabled" hide-details data-testid="test-app"
              />
              <v-select
                v-model="test.allow" :items="expectations" :label="t('mh.grants.expected')"
                :disabled="disabled" hide-details data-testid="test-expect"
              />
            </div>
          </div>
          <v-alert v-if="saved" type="success" role="status" class="mt-4">{{ t('mh.grants.saved') }}</v-alert>
          <v-alert v-if="error" type="error" role="alert" class="mt-4">{{ error }}</v-alert>
          <v-alert v-else-if="readOnlyReason" type="warning" class="mt-4">{{ t(readOnlyReason) }}</v-alert>
          <v-alert v-else-if="check" :type="check.passed ? 'success' : 'error'" role="status" class="mt-4">
            {{ t(check.passed ? 'mh.grants.passed' : 'mh.grants.failed') }}
          </v-alert>
          <div class="toolbar mt-4">
            <span class="text-body-2 text-medium-emphasis" role="status">
              {{ incomplete ? t(incomplete) : dirty && !check && !disabled ? t('mh.grants.recheck') : '' }}
            </span>
            <v-spacer />
            <v-btn
              variant="tonal" color="primary" prepend-icon="mdi-play-outline" data-testid="check-grants"
              :disabled="!canCheck" :loading="busy === 'check'" @click="run('check')"
            >{{ t('mh.grants.run') }}</v-btn>
            <v-btn
              color="primary" prepend-icon="mdi-check" :disabled="!canSave" :loading="busy === 'save'"
              data-testid="save-grants" @click="confirmation = 'save'"
            >{{ t('mh.grants.save') }}</v-btn>
          </div>
        </v-card-text>
      </v-card>
    </template>

    <v-dialog :model-value="!!confirmation" max-width="460" aria-labelledby="grants-confirm-title"
      @update:model-value="confirmation = null">
      <v-card>
        <v-card-title id="grants-confirm-title" class="text-wrap">
          {{ t(confirmation === 'reload' ? 'mh.grants.discard' : 'mh.grants.confirm') }}
        </v-card-title>
        <v-card-text>
          {{ t(confirmation === 'reload' ? 'mh.grants.discardHint' : 'mh.grants.confirmHint') }}
        </v-card-text>
        <v-card-actions class="flex-wrap">
          <v-spacer />
          <v-btn variant="text" @click="confirmation = null">{{ t('common.cancel') }}</v-btn>
          <v-btn
            :color="confirmation === 'reload' ? 'error' : 'primary'" variant="flat"
            :disabled="confirmation === 'save' && !canSave" data-testid="confirm-grants" @click="confirm"
          >{{ t(confirmation === 'reload' ? 'mh.grants.reload' : 'mh.grants.save') }}</v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
  </section>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { capabilities } from '@/api/grants'
import { pairing } from '@/composables/useBrowserPairing'
import { useGrantsEditor } from '@/composables/useGrantsEditor'
import GrantMembership from './GrantMembership.vue'

const props = defineProps<{ tenantId: string }>()
const { t } = useI18n()
const { snapshot, draft, dirty, check, busy, error, saved, paired, readOnlyReason, disabled,
  incomplete, canCheck, canSave, load, run } = useGrantsEditor(props.tenantId)

const confirmation = ref<'save' | 'reload' | null>(null)
function confirm() {
  if (confirmation.value === 'reload') void load()
  if (confirmation.value === 'save') void run('save')
  confirmation.value = null
}

const membershipKinds = ['groups', 'tags', 'postures'] as const
const expectations = computed(() => [
  { title: t('mh.grants.allow'), value: true },
  { title: t('mh.grants.deny'), value: false },
])
const apps = computed(() => capabilities.map(value => ({ title: t(`mh.grants.app.${value}`), value })))
const users = computed(() => (snapshot.value?.users ?? []).map(({ id, name }) => ({
  title: [name, id === snapshot.value?.owner_id ? t('mh.grants.owner') : '', id.slice(-6)].filter(Boolean).join(' · '),
  value: id, props: { subtitle: id },
})))
const devices = computed(() => (snapshot.value?.devices ?? []).map(({ id, name, os, contained }) => ({
  title: [name, os, contained ? t('mh.grants.contained') : '', id.slice(-6)].filter(Boolean).join(' · '),
  value: id, props: { subtitle: id },
})))
const tags = computed(() => Object.keys(draft.value.tags))
const deviceSources = computed(() => devices.value.map(item => ({
  ...item, title: t('mh.grants.deviceLabel', { name: item.title }), value: `device:${item.value}`,
})))
const sources = computed(() => [
  ...Object.keys(draft.value.groups), ...tags.value,
  ...users.value.map(item => ({
    ...item, title: t('mh.grants.userLabel', { name: item.title }), value: `user:${item.value}`,
  })),
  ...deviceSources.value,
])
const destinations = computed(() => [
  ...tags.value, ...deviceSources.value, { title: t('mh.grants.allDevices'), value: 'autogroup:devices' },
])

// Preserve open selectors across deletions without adding UI IDs to the policy.
const keys = new WeakMap<object, number>()
let sequence = 0
function rowKey(row: object) {
  if (!keys.has(row)) keys.set(row, ++sequence)
  return keys.get(row)
}
</script>

<style scoped>
.grants { min-width: 0; }
.toolbar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.rule {
  border-top: 1px solid var(--mh-hairline);
  margin-top: 16px;
  padding-top: 8px;
}
.selectors, .capabilities {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr));
  gap: 12px;
}
.capabilities { gap: 0 12px; }
fieldset { border: 0; min-width: 0; }
.grants :deep(.v-input), .grants :deep(.v-field), .grants :deep(.v-autocomplete__selection) { min-width: 0; }
/* Keep Vuetify's focused search width on blur. A wrapped chip row otherwise
   collapses between pointer down and up on the action below it. */
.grants :deep(.v-autocomplete--multiple .v-field input) { min-width: 64px; }
.grants :deep(.v-chip__content) {
  display: block;
  overflow: hidden;
  text-overflow: ellipsis;
}
</style>
