<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-expansion-panel :data-testid="kind">
    <v-expansion-panel-title>
      <v-icon :icon="icon" class="mr-2" color="primary" />
      <span class="font-weight-medium">{{ t(`mh.grants.${kind}.title`) }}</span>
      <span class="text-medium-emphasis ml-2 mh-tabular">{{ rows.length }}</span>
    </v-expansion-panel-title>
    <v-expansion-panel-text>
      <p class="text-body-2 text-medium-emphasis mb-3">{{ t(`mh.grants.${kind}.hint`) }}</p>
      <div v-for="row in rows" :key="row.key" class="membership-row mb-3">
        <v-autocomplete
          :model-value="row.ids"
          :items="items"
          :label="row.key"
          :disabled="disabled"
          multiple chips closable-chips hide-details="auto"
          :error-messages="row.ids.length ? [] : [t('mh.grants.membersRequired')]"
          :hint="row.used ? t('mh.grants.inUse') : ''"
          :persistent-hint="row.used"
          :data-testid="`members-${row.key}`"
          @update:model-value="setMembers(row.key, $event)"
        />
        <v-btn
          icon="mdi-delete-outline" variant="text"
          :disabled="disabled || row.used"
          :aria-label="t('mh.grants.remove', { name: row.key })"
          @click="delete policy[kind][row.key]"
        />
      </div>
      <div v-if="!disabled" class="membership-row">
        <v-text-field
          v-model="name"
          :label="t(`mh.grants.${kind}.name`)"
          :prefix="prefix"
          :error-messages="problem ? [t(problem)] : []"
          hide-details="auto" autocomplete="off" :spellcheck="false"
          :data-testid="`name-${kind}`"
          @keydown.enter.prevent="add"
        />
        <v-btn
          prepend-icon="mdi-plus" variant="tonal" color="primary"
          :disabled="!name || !!problem" :data-testid="`add-${kind}`" @click="add"
        >{{ t('mh.grants.add') }}</v-btn>
      </div>
    </v-expansion-panel-text>
  </v-expansion-panel>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { GrantPolicy } from '@/api/grants'

const props = defineProps<{
  kind: 'groups' | 'tags' | 'postures'
  items: { title: string, value: string }[]
  disabled: boolean
}>()
const policy = defineModel<GrantPolicy>({ required: true })
const { t } = useI18n()
const icon = { groups: 'mdi-account-group-outline', tags: 'mdi-tag-outline', postures: 'mdi-shield-check-outline' }[props.kind]
const prefix = { groups: 'group:', tags: 'tag:', postures: 'posture:' }[props.kind]
const name = ref('')
const problem = computed(() => {
  if (!name.value) return ''
  if (!/^[a-z][a-z0-9_-]{0,47}$/.test(name.value)) return 'mh.grants.invalidName'
  return prefix + name.value in policy.value[props.kind] ? 'mh.grants.duplicate' : ''
})
const rows = computed(() => Object.entries(policy.value[props.kind]).map(([key, members]) => ({
  key,
  ids: Array.isArray(members) ? members : members.devices,
  used: policy.value.grants.some(rule =>
    rule.src.includes(key) || rule.dst.includes(key) || rule.src_posture?.includes(key)),
})))

function setMembers(key: string, ids: string[]) {
  if (props.disabled) return
  if (props.kind === 'postures') policy.value.postures[key] = { devices: ids }
  else policy.value[props.kind][key] = ids
}

function add() {
  if (props.disabled || !name.value || problem.value) return
  setMembers(prefix + name.value, [])
  name.value = ''
}
</script>

<style scoped>
.membership-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: 8px;
  align-items: start;
}
.membership-row > .v-btn { margin-top: 2px; }
</style>
