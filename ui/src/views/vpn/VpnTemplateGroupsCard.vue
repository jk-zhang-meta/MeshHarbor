<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-card variant="outlined" class="vpn-surface-card">
    <v-card-text class="pa-4">
      <div class="d-flex align-center justify-space-between flex-wrap ga-3 mb-3">
        <div>
          <div class="text-subtitle-1 font-weight-semibold">
            {{ t('mh.vpn.groups.title') }}
          </div>
          <div class="text-caption text-medium-emphasis">
            {{ t('mh.vpn.groups.subtitle', { count: resolvedGroups.length }) }}
          </div>
        </div>
        <div class="d-flex align-center flex-wrap ga-2">
          <v-btn-toggle
            :model-value="preset"
            mandatory
            density="compact"
            color="primary"
            variant="outlined"
            divided
            @update:model-value="(val) => val && emit('update:preset', String(val))"
          >
            <v-btn value="full" size="small">{{ t('mh.vpn.preset.full') }}</v-btn>
            <v-btn value="essential" size="small">{{ t('mh.vpn.preset.essential') }}</v-btn>
            <v-btn value="minimal" size="small">{{ t('mh.vpn.preset.minimal') }}</v-btn>
          </v-btn-toggle>
          <v-btn
            v-if="showProbe"
            size="small"
            variant="tonal"
            color="primary"
            prepend-icon="mdi-speedometer"
            :loading="probing"
            :disabled="probeDisabled"
            @click="emit('probe')"
          >
            {{ t('mh.vpn.actions.probe') }}
          </v-btn>
        </div>
      </div>

      <div class="d-flex align-center flex-wrap ga-2 mb-3">
        <v-text-field
          v-model="search"
          density="compact"
          variant="outlined"
          hide-details
          clearable
          prepend-inner-icon="mdi-magnify"
          :placeholder="t('mh.vpn.groups.searchPlaceholder')"
          style="max-width: 280px"
        />
        <v-chip-group v-model="categoryFilter" mandatory color="primary">
          <v-chip value="all" size="small" filter variant="tonal">
            {{ t('mh.vpn.category.all') }}
          </v-chip>
          <v-chip value="meta" size="small" filter variant="tonal">
            {{ t('mh.vpn.category.meta') }}
          </v-chip>
          <v-chip value="region" size="small" filter variant="tonal">
            {{ t('mh.vpn.category.region') }}
          </v-chip>
          <v-chip value="ai" size="small" filter variant="tonal">
            {{ t('mh.vpn.category.ai') }}
          </v-chip>
          <v-chip value="dev_prod" size="small" filter variant="tonal">
            {{ t('mh.vpn.category.devProd') }}
          </v-chip>
          <v-chip value="media_social" size="small" filter variant="tonal">
            {{ t('mh.vpn.category.mediaSocial') }}
          </v-chip>
          <v-chip value="tech_commerce_gaming" size="small" filter variant="tonal">
            {{ t('mh.vpn.category.techGaming') }}
          </v-chip>
          <v-chip value="base" size="small" filter variant="tonal">
            {{ t('mh.vpn.category.base') }}
          </v-chip>
        </v-chip-group>
      </div>

      <v-alert
        v-if="!topology?.exits?.length"
        type="info"
        variant="tonal"
        density="compact"
        class="mb-3"
      >
        {{ t('mh.vpn.groups.noExitsHint') }}
      </v-alert>

      <div class="vpn-groups-grid">
        <div
          v-for="group in filteredGroups"
          :key="group.name"
          class="vpn-group-tile"
          :class="{ 'vpn-group-tile--readonly': !group.editable }"
        >
          <div class="d-flex align-center justify-space-between ga-2 mb-2">
            <span class="font-weight-medium text-body-2 text-truncate" :title="group.name">
              {{ group.name }}
            </span>
            <v-chip size="x-small" variant="tonal" :color="kindColor(group.kind)">
              {{ kindLabel(group.kind) }}
            </v-chip>
          </div>
          <v-select
            v-if="group.editable"
            :model-value="group.selected"
            :items="group.options"
            density="compact"
            variant="outlined"
            hide-details
            @update:model-value="(val) => onSelectGroup(group.name, String(val))"
          />
          <div v-else class="text-caption text-medium-emphasis text-truncate">
            {{ group.options.length ? group.options.join(' · ') : t('mh.vpn.groups.noNodes') }}
          </div>
        </div>
      </div>

      <v-divider class="my-4" />

      <div>
        <div class="d-flex align-center justify-space-between mb-2">
          <div>
            <div class="text-subtitle-2 font-weight-semibold">
              {{ t('mh.vpn.rules.title') }}
            </div>
            <div class="text-caption text-medium-emphasis">
              {{ t('mh.vpn.rules.hint') }}
            </div>
          </div>
          <v-chip size="x-small" variant="tonal">
            {{ customRules.length }}
          </v-chip>
        </div>

        <div class="d-flex align-center ga-2 mb-2">
          <v-text-field
            v-model="newRule"
            density="compact"
            variant="outlined"
            hide-details
            :placeholder="t('mh.vpn.rules.placeholder')"
            class="text-mono"
            @keyup.enter="addRule"
          />
          <v-btn
            size="small"
            color="primary"
            variant="tonal"
            prepend-icon="mdi-plus"
            :disabled="!newRule.trim()"
            @click="addRule"
          >
            {{ t('mh.vpn.rules.add') }}
          </v-btn>
        </div>

        <div v-if="customRules.length" class="d-flex flex-wrap ga-1 mt-2">
          <v-chip
            v-for="(rule, idx) in customRules"
            :key="`${idx}:${rule}`"
            size="small"
            closable
            variant="outlined"
            class="text-mono"
            @click:close="removeRule(idx)"
          >
            {{ rule }}
          </v-chip>
        </div>
        <div v-else class="text-caption text-medium-emphasis">
          {{ t('mh.vpn.rules.empty') }}
        </div>
      </div>
    </v-card-text>
  </v-card>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  buildVisibleTemplateGroups,
  type ResolvedTemplateGroup,
  type VpnTopologyPayload,
} from '@/api/vpn'

const props = withDefaults(
  defineProps<{
    topology: Pick<VpnTopologyPayload, 'exits' | 'regions'> | null
    preset: string
    groupSelections: Record<string, string>
    customRules: string[]
    showProbe?: boolean
    probing?: boolean
    probeDisabled?: boolean
  }>(),
  {
    showProbe: false,
    probing: false,
    probeDisabled: false,
  },
)

const emit = defineEmits<{
  (e: 'update:preset', value: string): void
  (e: 'update:groupSelections', value: Record<string, string>): void
  (e: 'update:customRules', value: string[]): void
  (e: 'probe'): void
}>()

const { t } = useI18n()
const search = ref('')
const categoryFilter = ref<string>('all')
const newRule = ref('')

const resolvedGroups = computed(() =>
  buildVisibleTemplateGroups(props.topology, props.preset, props.groupSelections),
)

const filteredGroups = computed(() => {
  const q = (search.value || '').trim().toLowerCase()
  return resolvedGroups.value.filter((g) => {
    if (categoryFilter.value !== 'all' && g.category !== categoryFilter.value) {
      return false
    }
    if (!q) return true
    return (
      g.name.toLowerCase().includes(q) ||
      g.selected.toLowerCase().includes(q) ||
      g.options.some((o) => o.toLowerCase().includes(q))
    )
  })
})

function kindLabel(kind: ResolvedTemplateGroup['kind']): string {
  switch (kind) {
    case 'url_test':
      return t('mh.vpn.kind.urlTest')
    case 'fallback':
      return t('mh.vpn.kind.fallback')
    case 'load_balance':
      return t('mh.vpn.kind.loadBalance')
    default:
      return t('mh.vpn.kind.select')
  }
}

function kindColor(kind: ResolvedTemplateGroup['kind']): string {
  switch (kind) {
    case 'url_test':
      return 'success'
    case 'fallback':
      return 'warning'
    case 'load_balance':
      return 'info'
    default:
      return 'primary'
  }
}

function onSelectGroup(groupName: string, member: string) {
  emit('update:groupSelections', {
    ...props.groupSelections,
    [groupName]: member,
  })
}

function addRule() {
  const trimmed = newRule.value.trim()
  if (!trimmed) return
  if (!props.customRules.includes(trimmed)) {
    emit('update:customRules', [...props.customRules, trimmed])
  }
  newRule.value = ''
}

function removeRule(idx: number) {
  const next = props.customRules.filter((_, i) => i !== idx)
  emit('update:customRules', next)
}
</script>

<style scoped>
.vpn-groups-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(236px, 1fr));
  gap: 10px;
}
.vpn-group-tile {
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  border-radius: 10px;
  padding: 10px 12px;
  background: rgba(var(--v-theme-surface), 1);
}
.vpn-group-tile--readonly {
  background: rgba(var(--v-theme-on-surface), 0.03);
}
</style>
