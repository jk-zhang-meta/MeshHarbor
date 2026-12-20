<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<template>
  <section class="return-access" :aria-label="t('mh.returnSsh.title')" data-testid="ssh-return-access">
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-2">
      <h2 class="text-h6">{{ t('mh.returnSsh.rules') }}</h2>
      <v-btn variant="text" prepend-icon="mdi-refresh" :loading="busy === 'load'" :disabled="!!busy || error === 'signedOut'"
        data-testid="return-refresh" @click="load()">{{ t('common.refresh') }}</v-btn>
    </div>
    <p class="text-body-2 mb-2">{{ t('mh.returnSsh.scope') }}</p>
    <p class="text-body-2 mb-3">{{ t('mh.returnSsh.trust') }}</p>
    <v-alert v-if="notice" type="success" variant="tonal" role="status" class="mb-3" data-testid="return-notice">
      {{ t('mh.returnSsh.' + notice) }}
    </v-alert>
    <v-alert v-if="error" type="error" variant="tonal" role="alert" class="mb-3" data-testid="return-error">
      {{ t('mh.returnSsh.' + error) }}
    </v-alert>
    <template v-if="data">
      <p v-if="!data.rules.length" class="text-body-2 text-medium-emphasis" data-testid="return-empty">
        {{ t('mh.returnSsh.empty') }}
      </p>
      <p v-if="data.rules.length || notice === 'revokeSuccess'" class="text-body-2 mb-3" data-testid="return-revoke-effect">
        {{ t('mh.returnSsh.revokeEffect') }}
      </p>
      <v-card v-for="rule in data.rules" :key="rule.id" class="mb-3 pa-4" variant="outlined"
        :data-testid="'return-rule-' + rule.id">
        <div class="return-grid">
          <div>
            <p class="text-caption text-medium-emphasis">{{ t('mh.returnSsh.source') }} · {{ t('mh.returnSsh.' + rule.source_kind) }}</p>
            <strong><bdi>{{ rule.source_name || '—' }}</bdi></strong>
            <code class="d-block text-caption">{{ rule.device_id }}</code>
          </div>
          <div>
            <p class="text-caption text-medium-emphasis">{{ t('mh.returnSsh.target') }}</p>
            <strong><bdi>{{ rule.target_name || '—' }}</bdi></strong>
            <code class="d-block text-caption">{{ rule.target_id }}</code>
          </div>
          <div>
            <p class="text-caption text-medium-emphasis">{{ t('mh.returnSsh.account') }}</p>
            <code>{{ rule.ssh_account }}</code>
          </div>
        </div>
        <div class="d-flex align-center flex-wrap ga-2 mt-3">
          <v-chip size="small" variant="tonal" :color="status(rule) === 'available' ? 'primary' : undefined">
            {{ t('mh.returnSsh.' + status(rule)) }}
          </v-chip>
          <span class="text-body-2">{{ t('mh.returnSsh.expires', { date: date(rule.expires_at_ms) }) }}</span>
          <v-spacer />
          <v-btn v-if="selected !== rule" variant="tonal" color="primary" class="text-none"
            :disabled="!!busy || status(rule) !== 'available'" data-testid="return-open" @click="open(rule)">
            {{ t('mh.returnSsh.review') }}
          </v-btn>
          <v-btn variant="text" color="error" class="text-none" :disabled="!!busy"
            data-testid="return-revoke" @click="revoke(rule)">{{ t('mh.returnSsh.revoke') }}</v-btn>
        </div>
        <div v-if="selected === rule" class="mt-3" data-testid="return-confirm" @keydown.esc="close">
          <v-divider class="mb-3" />
          <h3 class="text-subtitle-1 font-weight-medium">{{ t('mh.returnSsh.check') }}</h3>
          <p class="text-body-2 mb-2">
            {{ t('mh.returnSsh.start') }} <code>mh return-ssh</code>{{ t('mh.returnSsh.codeHint') }}
          </p>
          <v-alert type="warning" variant="tonal" class="mb-3">
            {{ t('mh.returnSsh.warning', { account: rule.ssh_account }) }}
          </v-alert>
          <v-text-field v-model="code" data-testid="return-code" :label="t('mh.returnSsh.code')"
            autocomplete="off" autocapitalize="characters" autocorrect="off" :spellcheck="false" hide-details />
          <div class="d-flex justify-end flex-wrap ga-2 mt-3">
            <v-btn variant="text" data-testid="return-cancel" @click="close">{{ t('common.cancel') }}</v-btn>
            <v-btn color="primary" class="text-none" :disabled="!!busy || !codeValid"
              data-testid="return-approve" @click="approve">{{ t('mh.returnSsh.approve') }}</v-btn>
          </div>
        </div>
      </v-card>

      <v-divider class="my-4" />
      <h2 class="text-h6 mb-2">{{ t('mh.returnSsh.add') }}</h2>
      <v-alert v-if="!sources.length || !data.targets.length" variant="tonal" type="info" data-testid="return-ineligible">
        {{ t(data.targets.length ? 'mh.returnSsh.noSources' : 'mh.returnSsh.noTargets') }}
      </v-alert>
      <v-form v-else :disabled="!!busy || !!selected" @submit.prevent="create">
        <p class="text-body-2 mb-3">{{ t('mh.returnSsh.lifetime') }}</p>
        <div class="return-grid">
          <v-select v-model="sourceId" :items="sourceItems" :label="t('mh.returnSsh.source')" required
            :hint="source?.device_id" persistent-hint data-testid="return-source" />
          <v-select v-model="targetId" :items="targetItems" :label="t('mh.returnSsh.target')" required
            :no-data-text="t('mh.returnSsh.noTargets')" :hint="targetId" persistent-hint data-testid="return-target" />
        </div>
        <div class="return-grid mt-3">
          <v-text-field v-model="account" :label="t('mh.returnSsh.account')" required
            :error-messages="account && !accountValid ? t('mh.returnSsh.accountInvalid') : ''"
            :hint="t('mh.returnSsh.accountHint')" persistent-hint autocomplete="off"
            autocapitalize="none" :spellcheck="false" data-testid="return-account" />
          <v-select v-model="duration" :items="durationItems" :label="t('mh.returnSsh.duration')"
            required data-testid="return-duration" />
        </div>
        <v-btn type="submit" color="primary" class="text-none mt-3" :loading="busy === 'create'"
          :disabled="!!busy || !!selected || !canCreate" data-testid="return-save">{{ t('mh.returnSsh.save') }}</v-btn>
      </v-form>
    </template>
  </section>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { durations, sourceKey, useReturnAccess } from '@/composables/useReturnAccess'
import { sharePermanent } from '@/utils/deviceShare'

const props = defineProps<{ initialShare?: { id: string; device_id: string } }>()
const { t, locale } = useI18n()
const {
  data, busy, error, notice, load, sources, targets, source, sourceId, targetId, account,
  accountValid, duration, canCreate, create, selected, code, codeValid, status, open, close, approve, revoke,
} = useReturnAccess(props.initialShare)
const date = (ms: number) => new Date(ms).toLocaleString(String(locale.value))
const sourceItems = computed(() => sources.value.map(item => ({
  title: [item.name || item.device_id, t('mh.returnSsh.' + item.kind)].join(' · '),
  value: sourceKey(item),
  props: { subtitle: item.device_id + (sharePermanent(item.expires_at_ms) ? '' : ' · ' + date(item.expires_at_ms)) },
})))
const targetItems = computed(() => targets.value.map(item => ({
  title: [item.name || item.id, item.os, t(item.online ? 'mh.returnSsh.online' : 'mh.returnSsh.offline')].join(' · '),
  value: item.id,
  props: { subtitle: item.id },
})))
const durationItems = computed(() => durations.map(({ value, label }) => ({
  value, title: t('mh.returnSsh.' + label),
})))
</script>

<style scoped>
.return-access {
  overflow-wrap: anywhere;
}
.return-grid {
  display: grid;
  gap: 0.875rem;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 15rem), 1fr));
}
.return-grid > * {
  min-width: 0;
}
</style>
