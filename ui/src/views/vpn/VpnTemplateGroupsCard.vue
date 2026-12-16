<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="clash-proxies-shell">
    <!-- 2-Zone Clash Verge Rev × MeshHarbor Proxies Toolbar -->
    <div class="clash-toolbar mb-3">
      <!-- Left Zone: Template Switcher + SHA + Sync -->
      <div class="clash-toolbar-left">
        <v-btn-toggle
          :model-value="normalizedPreset"
          mandatory
          density="compact"
          variant="outlined"
          divided
          class="mh-segmented"
          data-testid="vpn-template-switcher"
          @update:model-value="(val) => val && emit('update:preset', String(val))"
        >
          <v-btn
            v-for="item in templateChoices"
            :key="item.id"
            :value="item.id"
            size="small"
            :data-testid="`vpn-template-btn-${item.id}`"
          >
            {{ item.label }}
          </v-btn>
        </v-btn-toggle>

        <span
          v-if="shortTemplateSha"
          class="clash-sha-pill mh-mono"
          data-testid="vpn-proxies-template-sha"
        >
          #{{ shortTemplateSha }}
        </span>

        <v-tooltip
          v-if="showSync"
          :text="t('mh.vpn.templates.syncBtn')"
          location="bottom"
        >
          <template #activator="{ props: tooltipProps }">
            <v-btn
              v-bind="tooltipProps"
              icon="mdi-sync"
              size="small"
              variant="outlined"
              class="clash-sync-btn"
              :loading="loadingTemplate"
              :aria-label="t('mh.vpn.templates.syncBtn')"
              data-testid="vpn-proxies-sync-template-btn"
              @click="emit('syncTemplate')"
            />
          </template>
        </v-tooltip>
      </div>

      <!-- Right Zone: Compact Search + 3-Way Sort + Columns + Density + Hide Unavailable + Expand + Test All -->
      <div class="clash-toolbar-right">
        <v-text-field
          v-model="search"
          density="compact"
          variant="outlined"
          hide-details
          clearable
          prepend-inner-icon="mdi-magnify"
          :placeholder="t('mh.vpn.groups.searchPlaceholder')"
          class="clash-search-input"
          data-testid="vpn-proxies-search-input"
        />

        <v-btn-toggle
          v-model="sortMode"
          mandatory
          density="compact"
          variant="outlined"
          divided
          class="mh-segmented"
          data-testid="vpn-proxies-sort-toggle"
        >
          <v-btn value="default" size="small" data-testid="vpn-proxies-sort-default">
            {{ t('mh.vpn.groups.sortDefault') }}
          </v-btn>
          <v-btn value="latency" size="small" data-testid="vpn-proxies-sort-latency">
            {{ t('mh.vpn.groups.sortLatency') }}
          </v-btn>
          <v-btn value="name" size="small" data-testid="vpn-proxies-sort-name">
            {{ t('mh.vpn.groups.sortName') }}
          </v-btn>
        </v-btn-toggle>

        <v-btn-toggle
          v-model="groupColumns"
          mandatory
          density="compact"
          variant="outlined"
          divided
          class="mh-segmented clash-group-layout-toggle"
          :aria-label="t('mh.vpn.groups.groupLayoutLabel')"
          data-testid="vpn-proxies-group-layout-toggle"
        >
          <v-tooltip :text="t('mh.vpn.groups.groupLayoutTwoCol')" location="bottom">
            <template #activator="{ props: tooltipProps }">
              <v-btn
                v-bind="tooltipProps"
                value="2"
                size="small"
                :aria-label="t('mh.vpn.groups.groupLayoutTwoCol')"
                data-testid="vpn-proxies-group-layout-2"
              >
                <v-icon size="15">mdi-view-grid-outline</v-icon>
              </v-btn>
            </template>
          </v-tooltip>
          <v-tooltip :text="t('mh.vpn.groups.groupLayoutOneCol')" location="bottom">
            <template #activator="{ props: tooltipProps }">
              <v-btn
                v-bind="tooltipProps"
                value="1"
                size="small"
                :aria-label="t('mh.vpn.groups.groupLayoutOneCol')"
                data-testid="vpn-proxies-group-layout-1"
              >
                <v-icon size="15">mdi-view-agenda-outline</v-icon>
              </v-btn>
            </template>
          </v-tooltip>
        </v-btn-toggle>

        <v-btn-toggle
          v-model="columnLayout"
          mandatory
          density="compact"
          variant="outlined"
          divided
          class="mh-segmented clash-cols-toggle"
          :aria-label="t('mh.vpn.groups.colsLabel')"
          data-testid="vpn-proxies-columns-toggle"
        >
          <v-btn value="auto" size="small" data-testid="vpn-proxies-cols-auto">
            {{ t('mh.vpn.groups.colsAuto') }}
          </v-btn>
          <v-btn value="2" size="small" data-testid="vpn-proxies-cols-2">
            2
          </v-btn>
          <v-btn value="3" size="small" data-testid="vpn-proxies-cols-3">
            3
          </v-btn>
          <v-btn value="4" size="small" data-testid="vpn-proxies-cols-4">
            4
          </v-btn>
        </v-btn-toggle>

        <v-btn-toggle
          v-model="cardDensity"
          mandatory
          density="compact"
          variant="outlined"
          divided
          class="mh-segmented"
          :aria-label="t('mh.vpn.groups.densityLabel')"
          data-testid="vpn-proxies-density-toggle"
        >
          <v-btn value="basic" size="small" data-testid="vpn-proxies-density-basic">
            {{ t('mh.vpn.groups.densityBasic') }}
          </v-btn>
          <v-btn value="detail" size="small" data-testid="vpn-proxies-density-detail">
            {{ t('mh.vpn.groups.densityDetail') }}
          </v-btn>
        </v-btn-toggle>

        <v-tooltip :text="t('mh.vpn.groups.hideUnavailable')" location="bottom">
          <template #activator="{ props: tooltipProps }">
            <v-btn
              v-bind="tooltipProps"
              :icon="hideUnavailable ? 'mdi-eye-off-outline' : 'mdi-eye-outline'"
              size="small"
              :variant="hideUnavailable ? 'tonal' : 'outlined'"
              :color="hideUnavailable ? 'primary' : undefined"
              class="clash-icon-toggle-btn"
              :aria-pressed="hideUnavailable"
              :aria-label="t('mh.vpn.groups.hideUnavailable')"
              data-testid="vpn-proxies-hide-unavailable-btn"
              @click="hideUnavailable = !hideUnavailable"
            />
          </template>
        </v-tooltip>

        <v-btn
          size="small"
          variant="outlined"
          :prepend-icon="allExpanded ? 'mdi-unfold-less-horizontal' : 'mdi-unfold-more-horizontal'"
          data-testid="vpn-proxies-expand-all-btn"
          @click="toggleExpandAll"
        >
          {{ allExpanded ? t('mh.vpn.groups.collapseAll') : t('mh.vpn.groups.expandAll') }}
        </v-btn>

        <span
          v-if="showProbe"
          class="d-inline-flex"
          :title="probeDisabled && probeHint ? probeHint : undefined"
        >
          <v-btn
            size="small"
            variant="tonal"
            color="primary"
            prepend-icon="mdi-flash"
            :loading="probing"
            :disabled="probeDisabled"
            data-testid="vpn-proxies-test-all-btn"
            @click="emit('probe')"
          >
            {{ t('mh.vpn.actions.probeAll') }}
          </v-btn>
        </span>
      </div>
    </div>

    <v-progress-linear
      v-if="loadingTemplate"
      indeterminate
      color="primary"
      height="2"
      rounded
      class="mb-3"
    />

    <v-alert
      v-if="!topology?.exits?.length"
      type="info"
      variant="tonal"
      density="compact"
      class="mb-3"
    >
      {{ t('mh.vpn.groups.noExitsHint') }}
    </v-alert>

    <!-- 2-Column Side-by-Side Independent Masonry Policy Groups -->
    <div
      class="clash-group-masonry"
      :class="{ 'clash-group-masonry--single': effectiveGroupColumns === '1' }"
      :data-group-columns="effectiveGroupColumns"
      data-testid="vpn-proxy-group-masonry"
    >
      <div
        v-for="(colGroups, colIdx) in masonryColumns"
        :key="`col-${colIdx}`"
        class="clash-group-col"
        :data-col-index="colIdx"
        data-testid="vpn-proxy-group-col"
      >
        <div
          v-for="group in colGroups"
          :key="group.name"
          class="clash-group-card"
          :class="{ 'clash-group-card--open': isGroupExpanded(group.name) }"
          :data-testid="`vpn-proxy-group-${group.name}`"
        >
          <!-- Exact 2-Row Group Header (Row 1: Title/Badge/Latency/Actions/Chevron; Row 2: Active Chain + Always-Visible Dot Strip) -->
          <div
            role="button"
            tabindex="0"
            class="clash-group-header"
            :aria-expanded="isGroupExpanded(group.name)"
            @click="toggleGroup(group.name)"
            @keydown.enter.prevent="toggleGroup(group.name)"
            @keydown.space.prevent="toggleGroup(group.name)"
          >
            <!-- Row 1 -->
            <div class="clash-group-header-row1" data-testid="vpn-group-header-row1">
              <div class="clash-group-header-row1-left min-width-0">
                <span class="clash-group-title text-truncate" :title="group.name">
                  {{ group.name }}
                </span>
                <span
                  class="clash-kind-pill"
                  :class="`clash-kind-pill--${group.kind}`"
                  data-testid="vpn-group-kind-badge"
                >
                  {{ kindLabel(group.kind) }}
                </span>
                <span
                  v-if="group.manualOnly"
                  class="clash-lock-pill"
                  :title="t('mh.vpn.groups.manualOnlyHint')"
                >
                  <v-icon size="12">mdi-lock-outline</v-icon>
                </span>
                <span class="clash-count-label mh-tabular">
                  {{
                    hideUnavailable && visibleOptionsFor(group).length !== group.options.length
                      ? `${visibleOptionsFor(group).length}/${group.options.length}`
                      : group.options.length
                  }}
                </span>
              </div>

              <div class="clash-group-header-row1-right flex-shrink-0">
                <span
                  v-if="hasSelectedLatencyDisplay(group)"
                  class="clash-latency-pill mh-tabular"
                  :class="optionLatencyTierClass(effectiveSelectedTarget(group))"
                  data-testid="vpn-group-header-latency"
                >
                  <v-progress-circular
                    v-if="isOptionTesting(effectiveSelectedTarget(group))"
                    indeterminate
                    :size="11"
                    :width="2"
                    color="primary"
                  />
                  <template v-else>
                    {{ formatOptionLatency(effectiveSelectedTarget(group)) }}
                  </template>
                </span>
                <v-btn
                  icon="mdi-crosshairs-gps"
                  size="x-small"
                  variant="text"
                  class="clash-header-icon-btn"
                  :title="t('mh.vpn.groups.locateActive')"
                  :aria-label="t('mh.vpn.groups.locateActive')"
                  :data-testid="`vpn-group-locate-${group.name}`"
                  @click.stop="locateSelectedInGroup(group)"
                  @keydown.stop
                />
                <v-btn
                  v-if="showProbe"
                  icon="mdi-flash"
                  size="x-small"
                  variant="text"
                  color="primary"
                  class="clash-header-icon-btn"
                  :disabled="probeDisabled || probing"
                  :title="probeDisabled && probeHint ? probeHint : t('mh.vpn.actions.probe')"
                  :data-testid="`vpn-group-probe-${group.name}`"
                  @click.stop="onProbeGroup(group.name)"
                  @keydown.stop
                />
                <v-icon
                  size="17"
                  class="clash-group-chevron text-medium-emphasis"
                  data-testid="vpn-group-chevron"
                >
                  {{ isGroupExpanded(group.name) ? 'mdi-chevron-up' : 'mdi-chevron-down' }}
                </v-icon>
              </div>
            </div>

            <!-- Row 2 (ALWAYS visible in both expanded AND collapsed states) -->
            <div class="clash-group-header-row2" data-testid="vpn-group-header-row2">
              <div
                class="clash-active-chain min-width-0"
                :title="activeSelectionChainText(group)"
                data-testid="vpn-group-active-chain"
              >
                <span
                  class="clash-status-dot flex-shrink-0"
                  :class="activeStatusDotClass(group)"
                  aria-hidden="true"
                />
                <span class="clash-active-chain-text text-truncate">
                  {{ activeSelectionChainText(group) }}
                </span>
              </div>

              <div
                v-if="visibleOptionsFor(group).length"
                class="yacd-dot-strip"
                data-testid="vpn-group-dot-strip"
              >
                <button
                  v-for="opt in visibleOptionsFor(group)"
                  :key="`dot:${group.name}:${opt}`"
                  type="button"
                  class="yacd-dot"
                  :class="[
                    optionDotClass(opt),
                    { 'yacd-dot--selected': group.selected === opt },
                  ]"
                  :title="optionDotTooltip(opt)"
                  :aria-label="optionDotTooltip(opt)"
                  :aria-pressed="group.editable ? group.selected === opt : undefined"
                  :data-node-name="opt"
                  data-testid="vpn-group-dot"
                  @click.stop="group.editable ? onSelectGroup(group, opt) : toggleGroup(group.name)"
                  @keydown.stop
                />
              </div>
            </div>
          </div>

          <!-- Expanded Ultra-Compact Node Grid -->
          <div v-if="isGroupExpanded(group.name)" class="clash-group-body">
            <div
              v-if="visibleOptionsFor(group).length"
              class="clash-node-grid"
              :class="columnGridClass"
              :data-columns="columnLayout"
              data-testid="vpn-proxy-group-grid"
            >
              <div
                v-for="opt in visibleOptionsFor(group)"
                :key="opt"
                :ref="(el) => setNodeCardRef(group.name, opt, el)"
                :role="group.editable ? 'button' : undefined"
                :tabindex="group.editable ? 0 : undefined"
                class="clash-node-card"
                :class="{
                  'clash-node-card--selected': group.selected === opt,
                  'clash-node-card--readonly': !group.editable,
                  'clash-node-card--exhausted': exitHardExhausted(opt),
                  'clash-node-card--basic': cardDensity === 'basic',
                  'clash-node-card--located': locatedNodeKey === nodeRefKey(group.name, opt),
                }"
                :aria-disabled="!group.editable || undefined"
                :aria-pressed="group.editable ? group.selected === opt : undefined"
                :data-node-name="opt"
                data-testid="vpn-proxy-node-card"
                @click="onSelectGroup(group, opt)"
                @keydown.enter.prevent="onSelectGroup(group, opt)"
                @keydown.space.prevent="onSelectGroup(group, opt)"
              >
                <div class="clash-node-card-top">
                  <div class="d-flex align-center ga-1 min-width-0">
                    <span
                      v-if="cardDensity === 'basic' && exitOnlineState(opt) !== null"
                      class="mh-presence__dot clash-node-dot"
                      :class="
                        exitHardExhausted(opt)
                          ? 'clash-node-dot--exhausted'
                          : exitOnlineState(opt)
                            ? 'mh-presence--online'
                            : 'mh-presence--offline'
                      "
                      aria-hidden="true"
                    />
                    <span class="clash-node-name text-truncate" :title="opt">
                      {{ displayOptionName(opt) }}
                    </span>
                  </div>
                  <div
                    v-if="cardDensity === 'basic' && !isPresetOption(opt)"
                    class="d-flex align-center flex-shrink-0"
                  >
                    <button
                      type="button"
                      class="clash-node-rtt clash-node-rtt-btn mh-tabular"
                      :class="[
                        optionLatencyTierClass(opt),
                        {
                          'clash-node-rtt-btn--clickable': showProbe && !probeDisabled && !isOptionTesting(opt),
                          'clash-node-rtt-btn--untested':
                            !isOptionTesting(opt) && latencyForOption(opt) === null && !isOptionTimedOut(opt),
                          'clash-node-rtt-btn--testing': isOptionTesting(opt),
                        },
                      ]"
                      :disabled="!showProbe || probeDisabled || isOptionTesting(opt)"
                      :title="showProbe ? (probeDisabled && probeHint ? probeHint : t('mh.vpn.groups.checkDelayHint')) : undefined"
                      :aria-label="`${opt}: ${isOptionTesting(opt) ? t('mh.vpn.groups.testingLabel') : formatOptionLatency(opt)}`"
                      data-testid="vpn-node-rtt-btn"
                      @click.stop="onProbeNode(group.name, opt)"
                      @keydown.stop
                    >
                      <v-progress-circular
                        v-if="isOptionTesting(opt)"
                        indeterminate
                        :size="11"
                        :width="2"
                        color="primary"
                        data-testid="vpn-node-rtt-spinner"
                      />
                      <template v-else-if="latencyForOption(opt) !== null || isOptionTimedOut(opt)">
                        {{ formatOptionLatency(opt) }}
                      </template>
                      <template v-else>
                        <span class="clash-rtt-dash">—</span>
                        <span v-if="showProbe && !probeDisabled" class="clash-rtt-check-label">
                          {{ t('mh.vpn.groups.checkDelay') }}
                        </span>
                      </template>
                    </button>
                  </div>
                </div>
                <div
                  v-if="cardDensity === 'detail'"
                  class="clash-node-card-meta"
                  data-testid="vpn-node-submeta"
                >
                  <span class="clash-node-kind text-truncate">
                    <span
                      v-if="exitHardExhausted(opt) || exitOnlineState(opt) === false"
                      class="mh-presence__dot clash-node-dot"
                      :class="exitHardExhausted(opt) ? 'clash-node-dot--exhausted' : 'mh-presence--offline'"
                      aria-hidden="true"
                    />
                    <span
                      v-if="exitHardExhausted(opt)"
                      class="clash-quota-full-label text-truncate"
                      data-testid="vpn-exit-quota-full"
                    >
                      {{ t('mh.vpn.groups.quotaFull') }}
                    </span>
                    <span v-else class="text-truncate" data-testid="vpn-node-kind-label">
                      {{ optionKindLabel(opt) }}
                    </span>
                    <span
                      v-if="!exitHardExhausted(opt) && exitMultiplierBadge(opt)"
                      class="clash-node-multiplier mh-mono mh-tabular"
                      data-testid="vpn-node-multiplier"
                    >
                      {{ exitMultiplierBadge(opt) }}
                    </span>
                  </span>
                  <button
                    v-if="!isPresetOption(opt)"
                    type="button"
                    class="clash-node-rtt clash-node-rtt-btn mh-tabular flex-shrink-0"
                    :class="[
                      optionLatencyTierClass(opt),
                      {
                        'clash-node-rtt-btn--clickable': showProbe && !probeDisabled && !isOptionTesting(opt),
                        'clash-node-rtt-btn--untested':
                          !isOptionTesting(opt) && latencyForOption(opt) === null && !isOptionTimedOut(opt),
                        'clash-node-rtt-btn--testing': isOptionTesting(opt),
                      },
                    ]"
                    :disabled="!showProbe || probeDisabled || isOptionTesting(opt)"
                    :title="showProbe ? (probeDisabled && probeHint ? probeHint : t('mh.vpn.groups.checkDelayHint')) : undefined"
                    :aria-label="`${opt}: ${isOptionTesting(opt) ? t('mh.vpn.groups.testingLabel') : formatOptionLatency(opt)}`"
                    data-testid="vpn-node-rtt-btn"
                    @click.stop="onProbeNode(group.name, opt)"
                    @keydown.stop
                  >
                    <v-progress-circular
                      v-if="isOptionTesting(opt)"
                      indeterminate
                      :size="11"
                      :width="2"
                      color="primary"
                      data-testid="vpn-node-rtt-spinner"
                    />
                    <template v-else-if="latencyForOption(opt) !== null || isOptionTimedOut(opt)">
                      {{ formatOptionLatency(opt) }}
                    </template>
                    <template v-else>
                      <span class="clash-rtt-dash">—</span>
                      <span v-if="showProbe && !probeDisabled" class="clash-rtt-check-label">
                        {{ t('mh.vpn.groups.checkDelay') }}
                      </span>
                    </template>
                  </button>
                </div>
              </div>
            </div>
            <div v-else class="text-caption text-medium-emphasis pa-2">
              {{
                hideUnavailable && group.options.length > 0
                  ? t('mh.vpn.groups.allHiddenByFilter')
                  : t('mh.vpn.groups.noNodes')
              }}
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- Optional inline Custom Rules block (used inside Router Gateway tab) -->
    <div v-if="showRulesSection" class="clash-inline-rules mt-4">
      <div class="d-flex align-center justify-space-between mb-2">
        <div>
          <div class="text-subtitle-2 font-weight-semibold">
            {{ t('mh.vpn.rules.title') }}
          </div>
          <div class="text-caption text-medium-emphasis">
            {{ t('mh.vpn.rules.hint') }}
          </div>
        </div>
        <span class="clash-count-label mh-tabular">
          {{ customRules.length }}
        </span>
      </div>

      <div class="d-flex align-start ga-2 mb-2">
        <v-text-field
          v-model="newRule"
          density="compact"
          variant="outlined"
          :hide-details="!ruleError"
          :error-messages="ruleError || undefined"
          :placeholder="t('mh.vpn.rules.placeholder')"
          class="mh-mono flex-grow-1"
          @update:model-value="ruleError = null"
          @keyup.enter="addRule"
        />
        <v-btn
          color="primary"
          variant="tonal"
          height="40"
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
          class="mh-mono"
          @click:close="removeRule(idx)"
        >
          {{ rule }}
        </v-chip>
      </div>
      <div v-else class="text-caption text-medium-emphasis">
        {{ t('mh.vpn.rules.empty') }}
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import {
  computed,
  getCurrentInstance,
  nextTick,
  onUnmounted,
  ref,
  watch,
  type ComponentPublicInstance,
} from 'vue'
import { useI18n } from 'vue-i18n'
import {
  BUILTIN_NONE_TEMPLATE,
  DEFAULT_TEMPLATE_PRESET,
  DELAY_TESTING_SENTINEL,
  GROUP_AUTO_SELECT,
  GROUP_FAILOVER,
  GROUP_LOAD_BALANCE,
  GROUP_NODE_SELECT,
  IMPLAUSIBLE_DELAY_MS,
  NONE_TEMPLATE_PRESET,
  buildVisibleTemplateGroups,
  classifyProxyDelay,
  compareProxyDelayValues,
  compareXboardNodeNames,
  formatMultiplierBadge,
  formatProtocolLabel,
  isPresetProxyName,
  normalizeTemplatePreset,
  proxyDelayTier,
  validateVpnCustomRuleLine,
  type CustomRuleValidationErrorCode,
  type ResolvedTemplateGroup,
  type VpnTemplatePayload,
  type VpnTemplateSummary,
  type VpnTopologyPayload,
} from '@/api/vpn'

const props = withDefaults(
  defineProps<{
    topology: Pick<VpnTopologyPayload, 'exits' | 'regions'> | null
    preset: string
    templatePayload?: VpnTemplatePayload | null
    templates?: VpnTemplateSummary[]
    groupSelections: Record<string, string>
    customRules?: string[]
    latenciesByName?: Record<string, number | null>
    testingNodes?: Record<string, boolean>
    sortingFrozen?: boolean
    showRulesSection?: boolean
    showProbe?: boolean
    probing?: boolean
    probeDisabled?: boolean
    probeHint?: string | null
    loadingTemplate?: boolean
    templateSha?: string | null
    showSync?: boolean
  }>(),
  {
    templatePayload: null,
    templates: () => [],
    customRules: () => [],
    latenciesByName: () => ({}),
    testingNodes: () => ({}),
    sortingFrozen: false,
    showRulesSection: false,
    showProbe: false,
    probing: false,
    probeDisabled: false,
    probeHint: null,
    loadingTemplate: false,
    templateSha: null,
    showSync: false,
  },
)

const emit = defineEmits<{
  (e: 'update:preset', value: string): void
  (e: 'update:groupSelections', value: Record<string, string>): void
  (e: 'update:customRules', value: string[]): void
  (e: 'probe'): void
  (e: 'probeGroup', groupName: string): void
  (e: 'probeNode', groupName: string, member: string): void
  (e: 'syncTemplate'): void
}>()

const instance = getCurrentInstance()

function onProbeGroup(groupName: string) {
  emit('probeGroup', groupName)
  // Backwards-compatible fallback for parents that only bind `@probe` (e.g. VpnGatewayTab)
  const vnodeProps = instance?.vnode.props
  if (!vnodeProps?.onProbeGroup && vnodeProps?.onProbe) {
    emit('probe')
  }
}

function onProbeNode(groupName: string, member: string) {
  if (isPresetOption(member) || !props.showProbe || props.probeDisabled || isOptionTesting(member)) {
    return
  }
  emit('probeNode', groupName, member)
  const vnodeProps = instance?.vnode.props
  if (!vnodeProps?.onProbeNode && vnodeProps?.onProbe) {
    emit('probe')
  }
}

type SortMode = 'default' | 'latency' | 'name'
type ColumnLayout = 'auto' | '2' | '3' | '4'
type GroupColumnLayout = '2' | '1'
type CardDensity = 'basic' | 'detail'

const DEFAULT_EXPAND_LIMIT = 1
const GROUP_LAYOUT_STORAGE_KEY = 'mh_vpn_proxy_group_layout'

function readStoredGroupColumns(): GroupColumnLayout {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      const saved = window.localStorage.getItem(GROUP_LAYOUT_STORAGE_KEY)
      if (saved === '1' || saved === '2') return saved
    }
  } catch {
    /* ignore storage errors */
  }
  return '2'
}

const { t } = useI18n()
const search = ref('')
const sortMode = ref<SortMode>('default')
const groupColumns = ref<GroupColumnLayout>(readStoredGroupColumns())
watch(groupColumns, (next) => {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.setItem(GROUP_LAYOUT_STORAGE_KEY, next)
    }
  } catch {
    /* ignore storage errors */
  }
})
const columnLayout = ref<ColumnLayout>('auto')
const cardDensity = ref<CardDensity>('detail')
const hideUnavailable = ref(false)
const locatedNodeKey = ref<string | null>(null)
const newRule = ref('')
const ruleError = ref<string | null>(null)

const isWideViewport = ref(true)
let wideMediaQuery: MediaQueryList | null = null
function onWideViewportChange(e: MediaQueryListEvent) {
  isWideViewport.value = e.matches
}
if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
  wideMediaQuery = window.matchMedia('(min-width: 960px)')
  isWideViewport.value = wideMediaQuery.matches
  if (typeof wideMediaQuery.addEventListener === 'function') {
    wideMediaQuery.addEventListener('change', onWideViewportChange)
  }
}

const effectiveGroupColumns = computed<GroupColumnLayout>(() =>
  groupColumns.value === '2' && isWideViewport.value ? '2' : '1',
)

const nodeCardElements = new Map<string, HTMLElement>()
let locateHighlightTimer: ReturnType<typeof setTimeout> | null = null

const columnGridClass = computed(() => {
  if (columnLayout.value === '2') return 'clash-node-grid--cols-2'
  if (columnLayout.value === '3') return 'clash-node-grid--cols-3'
  if (columnLayout.value === '4') return 'clash-node-grid--cols-4'
  return ''
})

function nodeRefKey(groupName: string, opt: string): string {
  return `${groupName}::${opt}`
}

function setNodeCardRef(
  groupName: string,
  opt: string,
  el: Element | ComponentPublicInstance | null,
) {
  const key = nodeRefKey(groupName, opt)
  if (el instanceof HTMLElement) {
    nodeCardElements.set(key, el)
  } else {
    nodeCardElements.delete(key)
  }
}

// Default expanded: primary selector group only (up to DEFAULT_EXPAND_LIMIT) so initial render stays crisp & fast.
const expandedGroups = ref<Record<string, boolean>>({
  [GROUP_NODE_SELECT]: true,
})
const userToggledGroups = new Set<string>()

const normalizedPreset = computed(() => normalizeTemplatePreset(props.preset))

const templateChoices = computed(() => {
  const list: { id: string; label: string }[] = []
  const seen = new Set<string>()
  const pushChoice = (id: string, label: string) => {
    if (seen.has(id)) return
    seen.add(id)
    list.push({ id, label })
  }
  pushChoice(DEFAULT_TEMPLATE_PRESET, t('mh.vpn.preset.xboard'))
  pushChoice(NONE_TEMPLATE_PRESET, t('mh.vpn.preset.none'))
  for (const tpl of props.templates ?? []) {
    if (!seen.has(tpl.id)) {
      pushChoice(tpl.id, tpl.name || tpl.id)
    }
  }
  return list
})

const shortTemplateSha = computed(() => {
  const raw = (props.templateSha || (normalizedPreset.value !== NONE_TEMPLATE_PRESET ? props.templatePayload?.sha256 : '') || '').trim()
  if (!raw || raw === 'builtin-none') return ''
  return raw.slice(0, 8)
})

const effectiveTemplate = computed<VpnTemplatePayload>(() => {
  if (normalizedPreset.value === NONE_TEMPLATE_PRESET) {
    return BUILTIN_NONE_TEMPLATE
  }
  return props.templatePayload ?? BUILTIN_NONE_TEMPLATE
})

const resolvedGroups = computed(() =>
  buildVisibleTemplateGroups(props.topology, effectiveTemplate.value, props.groupSelections),
)

const filteredGroups = computed(() => {
  const q = (search.value || '').trim().toLowerCase()
  return resolvedGroups.value.filter((g) => {
    if (!q) return true
    return (
      g.name.toLowerCase().includes(q) ||
      g.selected.toLowerCase().includes(q) ||
      g.options.some((o) => o.toLowerCase().includes(q))
    )
  })
})

const groupByName = computed(() => {
  const map = new Map<string, ResolvedTemplateGroup>()
  for (const g of resolvedGroups.value) {
    map.set(g.name, g)
  }
  return map
})

const masonryColumns = computed<ResolvedTemplateGroup[][]>(() => {
  const list = filteredGroups.value
  if (!list.length) return []
  if (effectiveGroupColumns.value === '1' || list.length === 1) {
    return [list]
  }
  const left: ResolvedTemplateGroup[] = []
  const right: ResolvedTemplateGroup[] = []
  list.forEach((group, idx) => {
    if (idx % 2 === 0) {
      left.push(group)
    } else {
      right.push(group)
    }
  })
  return [left, right]
})

function compactProtocolLabel(raw?: string | null): string {
  const s = (raw ?? '').trim().toLowerCase().replace(/-/g, '_')
  if (!s) return ''
  if (s === 'ss2022' || s === 'shadowsocks2022' || s === 'shadowsocks' || s === 'ss') return 'SS'
  if (s === 'vless_reality' || s === 'vless') return 'VLESS'
  if (s === 'hysteria2' || s === 'hy2') return 'HY2'
  if (s === 'wireguard' || s === 'wg') return 'WG'
  if (s === 'mhvf1' || s === 'mhvf') return 'MHVF'
  return formatProtocolLabel(raw)
}

const exitByDisplayName = computed(() => {
  const map = new Map<
    string,
    {
      online: boolean
      name: string
      region: string
      protocol: string
      multiplier: string | null
      hardExhausted: boolean
    }
  >()
  for (const e of props.topology?.exits ?? []) {
    const primaryProto = e.endpoints?.[0]?.protocol ? compactProtocolLabel(e.endpoints[0].protocol) : ''
    const meta = {
      online: e.online,
      name: e.name,
      region: (e.region || '').trim().toUpperCase(),
      protocol: primaryProto,
      multiplier: formatMultiplierBadge(e.traffic_multiplier),
      hardExhausted: e.schedule_hint?.hard_exhausted === true,
    }
    map.set(`📍 ${e.name}`, meta)
    map.set(e.name, meta)
  }
  return map
})

const regionNameSet = computed(
  () => new Set(resolvedGroups.value.filter((g) => g.category === 'region').map((g) => g.name)),
)

const allExpanded = computed(() => {
  if (!filteredGroups.value.length) return false
  return filteredGroups.value.every((g) => expandedGroups.value[g.name] === true)
})

function defaultExpandedNames(groups: readonly ResolvedTemplateGroup[]): string[] {
  const names: string[] = []
  if (groups.some((g) => g.name === GROUP_NODE_SELECT) && names.length < DEFAULT_EXPAND_LIMIT) {
    names.push(GROUP_NODE_SELECT)
  }
  for (const g of groups) {
    if (names.length >= DEFAULT_EXPAND_LIMIT) break
    if (names.includes(g.name)) continue
    if (g.category === 'meta' || g.category === 'region') {
      names.push(g.name)
    }
  }
  if (names.length === 0 && groups.length > 0 && groups[0]?.name) {
    names.push(groups[0].name)
  }
  return names
}

watch(
  normalizedPreset,
  () => {
    userToggledGroups.clear()
    const nextMap: Record<string, boolean> = {}
    for (const name of defaultExpandedNames(resolvedGroups.value)) {
      nextMap[name] = true
    }
    if (!Object.keys(nextMap).length) {
      nextMap[GROUP_NODE_SELECT] = true
    }
    expandedGroups.value = nextMap
  },
  { immediate: true },
)

watch(
  resolvedGroups,
  (groups) => {
    const defaults = defaultExpandedNames(groups)
    let changed = false
    const next = { ...expandedGroups.value }
    for (const name of defaults) {
      if (!userToggledGroups.has(name) && next[name] === undefined) {
        next[name] = true
        changed = true
      }
    }
    if (changed) {
      expandedGroups.value = next
    }
  },
  { immediate: true },
)

function isGroupExpanded(name: string): boolean {
  return expandedGroups.value[name] === true
}

function toggleGroup(name: string) {
  userToggledGroups.add(name)
  expandedGroups.value = {
    ...expandedGroups.value,
    [name]: !expandedGroups.value[name],
  }
}

function toggleExpandAll() {
  const target = !allExpanded.value
  const next: Record<string, boolean> = { ...expandedGroups.value }
  for (const g of filteredGroups.value) {
    userToggledGroups.add(g.name)
    next[g.name] = target
  }
  expandedGroups.value = next
}

async function locateSelectedInGroup(group: ResolvedTemplateGroup) {
  // Relax conflicting filters so the active selected node is guaranteed to render and highlight.
  if (hideUnavailable.value && isOptionUnavailable(group.selected)) {
    hideUnavailable.value = false
  }
  const activeQuery = (search.value || '').trim().toLowerCase()
  if (activeQuery && !group.selected.toLowerCase().includes(activeQuery)) {
    search.value = ''
  }
  userToggledGroups.add(group.name)
  if (!isGroupExpanded(group.name)) {
    expandedGroups.value = {
      ...expandedGroups.value,
      [group.name]: true,
    }
  }
  await nextTick()
  const key = nodeRefKey(group.name, group.selected)
  locatedNodeKey.value = key
  if (locateHighlightTimer) {
    clearTimeout(locateHighlightTimer)
  }
  locateHighlightTimer = setTimeout(() => {
    if (locatedNodeKey.value === key) {
      locatedNodeKey.value = null
    }
    locateHighlightTimer = null
  }, 1400)

  const el = nodeCardElements.get(key)
  if (el && typeof el.scrollIntoView === 'function') {
    el.scrollIntoView({ behavior: 'smooth', block: 'center', inline: 'nearest' })
  }
}

onUnmounted(() => {
  if (locateHighlightTimer) {
    clearTimeout(locateHighlightTimer)
    locateHighlightTimer = null
  }
  if (wideMediaQuery && typeof wideMediaQuery.removeEventListener === 'function') {
    wideMediaQuery.removeEventListener('change', onWideViewportChange)
  }
  nodeCardElements.clear()
})

const committedSortLatencies = ref<Record<string, number | null>>({})

watch(
  [() => props.latenciesByName, () => props.sortingFrozen],
  ([latencies, frozen]) => {
    if (!frozen) {
      committedSortLatencies.value = { ...(latencies ?? {}) }
    }
  },
  { immediate: true, deep: true },
)

function stripPinPrefix(opt: string): string {
  return opt.replace(/^📍\s*/, '').trim()
}

function displayOptionName(opt: string): string {
  // Keep `📍` on explicit city/exit policy groups; strip pin prefix from leaf exits for compact cards.
  if (groupByName.value.has(opt)) return opt
  return stripPinPrefix(opt)
}

function resolveSelectionChain(group: ResolvedTemplateGroup): string[] {
  const chain: string[] = []
  const visited = new Set<string>([group.name])
  let current = group.selected
  for (let depth = 0; depth < 8 && current; depth += 1) {
    chain.push(current)
    if (visited.has(current)) break
    visited.add(current)
    const nested = groupByName.value.get(current)
    if (!nested || !nested.selected || visited.has(nested.selected)) break
    current = nested.selected
  }
  return chain
}

function activeSelectionChainText(group: ResolvedTemplateGroup): string {
  const chain = resolveSelectionChain(group)
  if (!chain.length) return group.selected
  return chain.map((seg) => displayOptionName(seg)).join(' › ')
}

function effectiveSelectedTarget(group: ResolvedTemplateGroup): string {
  const direct = group.selected
  const chain = resolveSelectionChain(group)
  const leaf = chain[chain.length - 1]
  // Prefer live leaf latency/testing state over cached intermediate group delay
  // so nested parent headers & active dots stay synchronized during streaming probes.
  if (
    leaf &&
    leaf !== direct &&
    !isPresetOption(leaf) &&
    (isOptionTesting(leaf) || latencyForOption(leaf) !== null || isOptionTimedOut(leaf))
  ) {
    return leaf
  }
  if (
    !isPresetOption(direct) &&
    (isOptionTesting(direct) || latencyForOption(direct) !== null || isOptionTimedOut(direct))
  ) {
    return direct
  }
  return leaf || direct
}

function hasSelectedLatencyDisplay(group: ResolvedTemplateGroup): boolean {
  const target = effectiveSelectedTarget(group)
  if (isPresetOption(target)) return false
  return (
    isOptionTesting(target) ||
    latencyForOption(target) !== null ||
    isOptionTimedOut(target)
  )
}

function activeStatusDotClass(group: ResolvedTemplateGroup): string {
  const target = effectiveSelectedTarget(group)
  if (isOptionTesting(target)) return 'clash-status-dot--testing'
  if (exitHardExhausted(target) || exitOnlineState(target) === false || isOptionTimedOut(target)) {
    return 'clash-status-dot--bad'
  }
  const ms = latencyForOption(target)
  if (ms !== null) {
    return `clash-status-dot--${proxyDelayTier(ms)}`
  }
  const upper = target.trim().toUpperCase()
  if (upper === 'REJECT' || upper === 'REJECT-DROP') return 'clash-status-dot--bad'
  return 'clash-status-dot--good'
}

function isPresetOption(opt: string): boolean {
  return isPresetProxyName(opt)
}

function rawLatencyValue(
  opt: string,
  map: Record<string, number | null> | undefined,
): { present: boolean; value: number | null | undefined } {
  if (!map) return { present: false, value: undefined }
  if (Object.prototype.hasOwnProperty.call(map, opt)) {
    return { present: true, value: map[opt] }
  }
  const stripped = stripPinPrefix(opt)
  if (stripped !== opt && Object.prototype.hasOwnProperty.call(map, stripped)) {
    return { present: true, value: map[stripped] }
  }
  return { present: false, value: undefined }
}

function isOptionTesting(opt: string): boolean {
  if (isPresetOption(opt)) return false
  const tMap = props.testingNodes
  if (tMap) {
    if (tMap[opt] === true) return true
    const stripped = stripPinPrefix(opt)
    if (stripped !== opt && tMap[stripped] === true) return true
  }
  const raw = rawLatencyValue(opt, props.latenciesByName)
  return raw.present && raw.value === DELAY_TESTING_SENTINEL
}

function latencyForOption(opt: string): number | null {
  if (isPresetOption(opt) || isOptionTesting(opt)) return null
  const raw = rawLatencyValue(opt, props.latenciesByName)
  if (!raw.present || typeof raw.value !== 'number' || !Number.isFinite(raw.value)) return null
  if (raw.value <= 0 || raw.value > IMPLAUSIBLE_DELAY_MS) return null
  return raw.value
}

function isOptionTimedOut(opt: string): boolean {
  if (isPresetOption(opt) || isOptionTesting(opt)) return false
  const raw = rawLatencyValue(opt, props.latenciesByName)
  if (!raw.present) return false
  const state = classifyProxyDelay(raw.value)
  return state === 'timeout' || state === 'error'
}

function sortDelayValueForOption(
  opt: string,
  map: Record<string, number | null> | undefined,
): number | null | undefined {
  if (isPresetOption(opt)) return undefined
  const raw = rawLatencyValue(opt, map)
  return raw.present ? raw.value : undefined
}

function isOptionUnavailable(opt: string): boolean {
  if (isPresetOption(opt)) return false
  const exit = exitByDisplayName.value.get(opt)
  if (exit) {
    if (!exit.online || exit.hardExhausted) return true
  }
  return isOptionTimedOut(opt)
}

function visibleOptionsFor(group: ResolvedTemplateGroup): string[] {
  const base = hideUnavailable.value
    ? group.options.filter((opt) => !isOptionUnavailable(opt))
    : group.options

  if (sortMode.value === 'latency') {
    const sortMap = props.sortingFrozen ? committedSortLatencies.value : props.latenciesByName
    return [...base].sort((a, b) =>
      compareProxyDelayValues(
        sortDelayValueForOption(a, sortMap),
        sortDelayValueForOption(b, sortMap),
      ),
    )
  }
  if (sortMode.value === 'name') {
    return [...base].sort((a, b) => compareXboardNodeNames(a, b))
  }
  return base
}

function optionDotClass(opt: string): string {
  if (isOptionTesting(opt)) return 'yacd-dot--testing'
  if (isPresetOption(opt)) return 'yacd-dot--preset'
  if (exitHardExhausted(opt) || exitOnlineState(opt) === false || isOptionTimedOut(opt)) {
    return 'yacd-dot--bad'
  }
  const ms = latencyForOption(opt)
  if (ms !== null) {
    return `yacd-dot--${proxyDelayTier(ms)}`
  }
  return 'yacd-dot--none'
}

function optionDotTooltip(opt: string): string {
  if (isPresetOption(opt)) return opt
  if (isOptionTesting(opt)) return `${opt} · ${t('mh.vpn.groups.testingLabel')}`
  if (exitHardExhausted(opt)) return `${opt} · ${t('mh.vpn.groups.quotaFull')}`
  if (latencyForOption(opt) !== null || isOptionTimedOut(opt)) {
    return `${opt} · ${formatOptionLatency(opt)}`
  }
  return opt
}

function latencyTierClass(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return 'clash-rtt--none'
  return `clash-rtt--${proxyDelayTier(ms)}`
}

function optionLatencyTierClass(opt: string): string {
  if (isPresetOption(opt) || isOptionTesting(opt)) return 'clash-rtt--none'
  if (isOptionTimedOut(opt)) return 'clash-rtt--bad'
  return latencyTierClass(latencyForOption(opt))
}

function formatLatency(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return '—'
  return `${Math.round(ms)} ms`
}

function formatOptionLatency(opt: string): string {
  if (isOptionTimedOut(opt)) return t('mh.vpn.groups.timeoutLabel')
  return formatLatency(latencyForOption(opt))
}

function exitOnlineState(opt: string): boolean | null {
  const hit = exitByDisplayName.value.get(opt)
  return hit ? hit.online : null
}

function exitHardExhausted(opt: string): boolean {
  return exitByDisplayName.value.get(opt)?.hardExhausted === true
}

function exitMultiplierBadge(opt: string): string | null {
  return exitByDisplayName.value.get(opt)?.multiplier ?? null
}

function optionKindLabel(opt: string): string {
  const upper = opt.trim().toUpperCase()
  if (upper === 'DIRECT') return 'Direct'
  if (upper === 'REJECT' || upper === 'REJECT-DROP') return 'Reject'
  if (opt === GROUP_AUTO_SELECT) return 'URLTest'
  if (opt === GROUP_FAILOVER) return 'Fallback'
  if (opt === GROUP_LOAD_BALANCE) return 'LoadBalance'
  if (opt === GROUP_NODE_SELECT) return 'Selector'
  const nestedGroup = groupByName.value.get(opt)
  if (nestedGroup) return kindLabel(nestedGroup.kind)
  if (regionNameSet.value.has(opt)) return 'URLTest'
  const exit = exitByDisplayName.value.get(opt)
  if (exit) {
    return exit.protocol || 'Proxy'
  }
  return 'Selector'
}

function kindLabel(kind: ResolvedTemplateGroup['kind']): string {
  switch (kind) {
    case 'url_test':
      return 'URLTest'
    case 'fallback':
      return 'Fallback'
    case 'load_balance':
      return 'LoadBalance'
    default:
      return 'Selector'
  }
}

function onSelectGroup(group: ResolvedTemplateGroup, member: string) {
  if (!group.editable) return
  emit('update:groupSelections', {
    ...props.groupSelections,
    [group.name]: member,
  })
}

function formatRuleValidationError(code: CustomRuleValidationErrorCode, detail?: string): string {
  switch (code) {
    case 'unsupportedType':
      return t('mh.vpn.rules.validation.unsupportedType', { type: detail ?? '' })
    case 'invalidCidr':
      return t('mh.vpn.rules.validation.invalidCidr', { cidr: detail ?? '' })
    case 'invalidCidr6':
      return t('mh.vpn.rules.validation.invalidCidr6', { cidr: detail ?? '' })
    case 'invalidRegex':
      return t('mh.vpn.rules.validation.invalidRegex', { pattern: detail ?? '' })
    case 'tooLong':
      return t('mh.vpn.rules.validation.tooLong', { max: detail ?? '256' })
    case 'tooMany':
      return t('mh.vpn.rules.validation.tooMany', { max: detail ?? '512' })
    case 'controlChars':
      return t('mh.vpn.rules.validation.controlChars')
    default:
      return t('mh.vpn.rules.validation.format')
  }
}

function addRule() {
  const res = validateVpnCustomRuleLine(newRule.value, props.customRules.length)
  if (!res.ok) {
    ruleError.value = formatRuleValidationError(res.code, res.detail)
    return
  }
  ruleError.value = null
  if (!props.customRules.includes(res.normalized)) {
    emit('update:customRules', [...props.customRules, res.normalized])
  }
  newRule.value = ''
}

function removeRule(idx: number) {
  const next = props.customRules.filter((_, i) => i !== idx)
  emit('update:customRules', next)
}
</script>

<style scoped>
.clash-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px 14px;
}

.clash-toolbar-left,
.clash-toolbar-right {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.clash-search-input {
  width: 220px;
  max-width: 100%;
}

.clash-sha-pill {
  display: inline-flex;
  align-items: center;
  height: 28px;
  padding: 0 9px;
  border-radius: 7px;
  font-size: 0.74rem;
  font-weight: 500;
  border: 1px solid var(--mh-hairline);
  background: rgb(var(--v-theme-surface));
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.clash-sync-btn,
.clash-icon-toggle-btn {
  width: 32px !important;
  height: 32px !important;
  border-radius: 8px !important;
}

.clash-cols-toggle :deep(.v-btn),
.clash-group-layout-toggle :deep(.v-btn) {
  min-width: 32px !important;
  padding-inline: 8px !important;
}

.clash-group-header:focus-visible,
.clash-node-card:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: 2px;
}

@media (prefers-reduced-motion: reduce) {
  .clash-group-card,
  .clash-group-header,
  .clash-node-card {
    transition: none;
  }
}

.clash-group-masonry {
  display: flex;
  align-items: flex-start;
  gap: 12px;
}

.clash-group-masonry--single {
  flex-direction: column;
}

.clash-group-col {
  flex: 1 1 0;
  min-width: 0;
  width: 100%;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

@media (max-width: 959.98px) {
  .clash-group-masonry {
    flex-direction: column;
  }

  .clash-group-layout-toggle {
    display: none;
  }
}

.clash-group-card {
  border: 1px solid var(--mh-hairline);
  border-radius: 11px;
  background: rgb(var(--v-theme-surface));
  overflow: hidden;
  content-visibility: auto;
  contain-intrinsic-size: auto 76px;
  contain: layout style;
  transition: border-color 140ms ease;
}

.clash-group-card--open {
  border-color: rgba(var(--v-theme-primary), 0.24);
}

.clash-group-header {
  width: 100%;
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px 12px;
  background: transparent;
  border: none;
  color: inherit;
  cursor: pointer;
  text-align: left;
  transition: background-color 120ms ease;
}

.clash-group-header:hover {
  background: rgba(var(--v-theme-on-surface), 0.025);
}

.clash-group-header-row1 {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-width: 0;
}

.clash-group-header-row1-left {
  display: flex;
  align-items: center;
  gap: 6px;
  flex: 1 1 auto;
  min-width: 0;
}

.clash-group-header-row1-right {
  display: flex;
  align-items: center;
  gap: 2px;
}

.clash-header-icon-btn {
  width: 24px !important;
  height: 24px !important;
  opacity: 0.78;
}

.clash-header-icon-btn:hover {
  opacity: 1;
}

.clash-group-chevron {
  margin-left: 2px;
}

.clash-group-header-row2 {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px 10px;
  flex-wrap: wrap;
  min-height: 18px;
}

.clash-active-chain {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  max-width: 100%;
  font-size: 0.75rem;
  font-weight: 500;
  line-height: 1.3;
  color: rgba(var(--v-theme-on-surface), 0.68);
}

.clash-active-chain-text {
  min-width: 0;
}

.clash-status-dot {
  width: 7px;
  height: 7px;
  border-radius: 999px;
  background: rgb(var(--v-theme-success));
}

.clash-status-dot--good {
  background: rgb(var(--v-theme-success));
}

.clash-status-dot--mid {
  background: rgb(var(--v-theme-info));
}

.clash-status-dot--warn {
  background: rgb(var(--v-theme-warning));
}

.clash-status-dot--bad {
  background: rgb(var(--v-theme-error));
}

.clash-status-dot--testing {
  background: rgb(var(--v-theme-primary));
  animation: yacd-dot-pulse 1s ease-in-out infinite;
}

.yacd-dot-strip {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  flex-wrap: wrap;
  gap: 4px;
  margin-left: auto;
}

.yacd-dot {
  width: 8px;
  height: 8px;
  padding: 0;
  border: none;
  border-radius: 999px;
  color: rgba(var(--v-theme-on-surface), 0.24);
  background: currentColor;
  cursor: pointer;
  flex-shrink: 0;
  transition: transform 110ms ease, background-color 110ms ease, border-color 110ms ease;
}

.yacd-dot:hover {
  transform: scale(1.3);
}

.yacd-dot:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: 2px;
}

.yacd-dot--good {
  color: rgb(var(--v-theme-success));
}

.yacd-dot--mid {
  color: rgb(var(--v-theme-info));
}

.yacd-dot--warn {
  color: rgb(var(--v-theme-warning));
}

.yacd-dot--bad {
  color: rgb(var(--v-theme-error));
}

.yacd-dot--preset {
  color: rgba(var(--v-theme-on-surface), 0.42);
}

.yacd-dot--none {
  color: rgba(var(--v-theme-on-surface), 0.24);
}

.yacd-dot--testing {
  color: rgb(var(--v-theme-primary));
  animation: yacd-dot-pulse 1s ease-in-out infinite;
}

.yacd-dot--selected {
  width: 9px;
  height: 9px;
  background: transparent !important;
  border: 2px solid currentColor;
  box-sizing: border-box;
}

.yacd-dot--selected.yacd-dot--none,
.yacd-dot--selected.yacd-dot--preset {
  color: rgb(var(--v-theme-primary));
}

@keyframes yacd-dot-pulse {
  0%,
  100% {
    opacity: 0.35;
  }
  50% {
    opacity: 1;
  }
}

@media (prefers-reduced-motion: reduce) {
  .yacd-dot,
  .yacd-dot--testing,
  .clash-status-dot--testing {
    animation: none;
    transition: none;
  }
}

.clash-group-title {
  font-size: 0.9rem;
  font-weight: 700;
  letter-spacing: -0.01em;
  line-height: 1.3;
}

.clash-count-label {
  font-size: 0.7rem;
  font-weight: 500;
  color: rgba(var(--v-theme-on-surface), 0.48);
  flex-shrink: 0;
}

.clash-kind-pill {
  font-size: 0.67rem;
  font-weight: 500;
  line-height: 1.4;
  padding: 1px 6px;
  border-radius: 5px;
  background: rgba(var(--v-theme-on-surface), 0.08);
  color: rgba(var(--v-theme-on-surface), 0.7);
  flex-shrink: 0;
}

.clash-kind-pill--select {
  background: rgba(var(--v-theme-on-surface), 0.09);
  color: rgba(var(--v-theme-on-surface), 0.74);
}

.clash-kind-pill--url_test {
  background: rgba(var(--v-theme-on-surface), 0.08);
  color: rgba(var(--v-theme-on-surface), 0.68);
}

.clash-lock-pill {
  display: inline-flex;
  align-items: center;
  color: rgba(var(--v-theme-warning), 0.9);
  flex-shrink: 0;
}

.clash-latency-pill {
  font-size: 0.76rem;
  font-weight: 600;
  margin-right: 4px;
  white-space: nowrap;
}

.clash-group-body {
  padding: 8px 10px 10px;
  border-top: 1px solid var(--mh-hairline);
  background: rgba(var(--v-theme-on-surface), 0.012);
}

.clash-node-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(126px, 1fr));
  gap: 6px;
}

.clash-node-grid--cols-2 {
  grid-template-columns: repeat(2, minmax(0, 1fr));
}

.clash-node-grid--cols-3 {
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

.clash-node-grid--cols-4 {
  grid-template-columns: repeat(4, minmax(0, 1fr));
}

@media (max-width: 900px) {
  .clash-node-grid--cols-4 {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 720px) {
  .clash-node-grid--cols-3 {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 520px) {
  .clash-node-grid--cols-2,
  .clash-node-grid--cols-3,
  .clash-node-grid--cols-4 {
    grid-template-columns: 1fr;
  }
}

.clash-node-card {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  min-width: 0;
  min-height: 46px;
  gap: 4px;
  padding: 6px 8px;
  border-radius: 8px;
  border: 1px solid var(--mh-hairline);
  background: rgba(var(--v-theme-on-surface), 0.025);
  color: inherit;
  text-align: left;
  cursor: pointer;
  transition: border-color 140ms ease, background-color 140ms ease, box-shadow 140ms ease;
}

.clash-node-card--basic {
  min-height: 34px;
  gap: 0;
  padding: 6px 8px;
}

.clash-node-card--located {
  border-color: rgb(var(--v-theme-primary)) !important;
  box-shadow: 0 0 0 2px rgba(var(--v-theme-primary), 0.34) !important;
}

.clash-node-card:hover:not(.clash-node-card--readonly) {
  border-color: rgba(var(--v-theme-primary), 0.5);
  background: rgba(var(--v-theme-on-surface), 0.04);
}

.clash-node-card--selected {
  border-color: rgb(var(--v-theme-primary));
  background: rgba(var(--v-theme-primary), 0.11);
  box-shadow: 0 0 0 1px rgba(var(--v-theme-primary), 0.22);
}

.clash-node-card--readonly {
  cursor: default;
  opacity: 0.88;
}

.clash-node-card--exhausted {
  border-color: rgba(var(--v-theme-error), 0.32);
}

.clash-node-card-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  min-width: 0;
}

.clash-node-name {
  font-size: 0.78rem;
  font-weight: 600;
  letter-spacing: -0.01em;
  line-height: 1.25;
}

.clash-node-card-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 4px;
  font-size: 0.68rem;
  line-height: 1.2;
}

.clash-node-kind {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  min-width: 0;
  color: rgba(var(--v-theme-on-surface), 0.56);
}

.clash-node-dot {
  width: 6px;
  height: 6px;
}

.clash-node-dot--exhausted {
  background: rgb(var(--v-theme-error)) !important;
  box-shadow: 0 0 0 2px rgba(var(--v-theme-error), 0.18);
}

.clash-quota-full-label {
  color: rgb(var(--v-theme-error));
  font-weight: 500;
}

.clash-node-multiplier {
  display: inline-flex;
  align-items: center;
  padding: 0 4px;
  border-radius: 4px;
  font-size: 0.64rem;
  font-weight: 600;
  background: rgba(var(--v-theme-warning), 0.14);
  color: rgb(var(--v-theme-warning));
  flex-shrink: 0;
}

.clash-node-rtt {
  font-weight: 600;
}

.clash-node-rtt-btn {
  display: inline-flex;
  align-items: center;
  justify-content: flex-end;
  min-width: 28px;
  min-height: 18px;
  padding: 1px 4px;
  margin: -1px -4px;
  border: none;
  border-radius: 4px;
  background: transparent;
  font-size: 0.69rem;
  line-height: 1.2;
  cursor: default;
  transition: background-color 120ms ease, color 120ms ease;
}

.clash-node-rtt-btn--clickable {
  cursor: pointer;
}

.clash-node-rtt-btn--clickable:hover {
  background: rgba(var(--v-theme-primary), 0.12);
}

.clash-node-rtt-btn:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: 1px;
}

.clash-rtt-check-label {
  display: none;
  color: rgb(var(--v-theme-primary));
  font-weight: 500;
}

.clash-node-card:hover .clash-node-rtt-btn--clickable.clash-node-rtt-btn--untested .clash-rtt-dash,
.clash-node-rtt-btn--clickable.clash-node-rtt-btn--untested:focus-visible .clash-rtt-dash {
  display: none;
}

.clash-node-card:hover .clash-node-rtt-btn--clickable.clash-node-rtt-btn--untested .clash-rtt-check-label,
.clash-node-rtt-btn--clickable.clash-node-rtt-btn--untested:focus-visible .clash-rtt-check-label {
  display: inline;
}

.clash-rtt--good {
  color: rgb(var(--v-theme-success));
}

.clash-rtt--mid {
  color: rgb(var(--v-theme-info));
}

.clash-rtt--warn {
  color: rgb(var(--v-theme-warning));
}

.clash-rtt--bad {
  color: rgb(var(--v-theme-error));
}

.clash-rtt--none {
  color: rgba(var(--v-theme-on-surface), 0.42);
}

.clash-inline-rules {
  padding: 14px 16px;
  border-radius: 12px;
  border: 1px solid var(--mh-hairline);
  background: rgb(var(--v-theme-surface));
}

.min-width-0 {
  min-width: 0;
}

@media (max-width: 599.98px) {
  .clash-search-input {
    width: 100%;
  }
}
</style>
