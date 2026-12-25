<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div
    class="clash-group-card"
    :class="{ 'clash-group-card--open': expanded }"
    :data-group-name="name"
    :data-testid="`vpn-proxy-group-${name}`"
  >
    <!-- Exact 2-Row Group Header (Zero Vuetify components) -->
    <div
      role="button"
      tabindex="0"
      class="clash-group-header"
      :aria-expanded="expanded"
      @click="emit('toggle', name)"
      @keydown.enter.prevent="emit('toggle', name)"
      @keydown.space.prevent="emit('toggle', name)"
    >
      <!-- Row 1 -->
      <div class="clash-group-header-row1" data-testid="vpn-group-header-row1">
        <div class="clash-group-header-row1-left min-width-0">
          <span class="clash-group-title text-truncate" :title="name">
            {{ name }}
          </span>
          <span
            class="clash-kind-pill"
            :class="`clash-kind-pill--${kind}`"
            data-testid="vpn-group-kind-badge"
          >
            {{ kindLabel }}
          </span>
          <span
            v-if="manualOnly"
            class="clash-lock-pill"
            :title="labels.manualOnlyHint"
          >
            <span class="mdi mdi-lock-outline clash-lock-icon" aria-hidden="true" />
          </span>
          <span class="clash-count-label mh-tabular">
            {{ countLabel }}
          </span>
        </div>

        <div class="clash-group-header-row1-right flex-shrink-0">
          <span
            v-if="hasLatency"
            class="clash-latency-pill mh-tabular"
            :class="headerLatencyTierClass"
            data-testid="vpn-group-header-latency"
          >
            <span
              v-if="headerTesting"
              class="clash-mini-spinner"
              aria-hidden="true"
            />
            <template v-else>
              {{ headerLatencyText }}
            </template>
          </span>
          <button
            type="button"
            class="clash-header-icon-btn"
            :title="labels.locateActive"
            :aria-label="labels.locateActive"
            :data-testid="`vpn-group-locate-${name}`"
            @click.stop="emit('locate', name)"
            @keydown.stop
          >
            <span class="mdi mdi-crosshairs-gps" aria-hidden="true" />
          </button>
          <button
            v-if="showProbe"
            type="button"
            class="clash-header-icon-btn clash-header-icon-btn--primary"
            :disabled="probeDisabled || probing"
            :title="probeDisabled && probeHint ? probeHint : labels.probe"
            :aria-label="probeDisabled && probeHint ? probeHint : labels.probe"
            :data-testid="`vpn-group-probe-${name}`"
            @click.stop="emit('probeGroup', name)"
            @keydown.stop
          >
            <span class="mdi mdi-flash" aria-hidden="true" />
          </button>
          <span
            class="mdi clash-group-chevron text-medium-emphasis"
            :class="expanded ? 'mdi-chevron-up' : 'mdi-chevron-down'"
            data-testid="vpn-group-chevron"
            aria-hidden="true"
          />
        </div>
      </div>

      <!-- Row 2 (ALWAYS visible in both expanded AND collapsed states) -->
      <div class="clash-group-header-row2" data-testid="vpn-group-header-row2">
        <div
          class="clash-active-chain min-width-0"
          :title="chainText"
          data-testid="vpn-group-active-chain"
        >
          <span
            class="clash-status-dot flex-shrink-0"
            :class="statusDotClass"
            aria-hidden="true"
          />
          <span class="clash-active-chain-text text-truncate">
            {{ chainText }}
          </span>
        </div>

        <div
          v-if="visibleOptions.length"
          class="yacd-dot-strip"
          data-testid="vpn-group-dot-strip"
        >
          <button
            v-for="opt in visibleOptions"
            :key="opt"
            v-memo="[opt, selected === opt, editable, getNodeProbe(opt)]"
            type="button"
            class="yacd-dot"
            :class="[
              getNodeProbe(opt).dotClass,
              { 'yacd-dot--selected': selected === opt },
            ]"
            :title="getNodeProbe(opt).dotTooltip"
            :aria-label="getNodeProbe(opt).dotTooltip"
            :aria-pressed="editable ? selected === opt : undefined"
            :data-node-name="opt"
            data-testid="vpn-group-dot"
            @click.stop="editable ? emit('selectNode', name, true, opt) : emit('toggle', name)"
            @keydown.stop
          />
        </div>
      </div>
    </div>

    <!-- Expanded Ultra-Compact Pure-CSS/Native-Button Node Grid (Zero Vuetify components, CSS contained) -->
    <div v-if="expanded" class="clash-group-body">
      <div
        v-if="visibleOptions.length"
        class="clash-node-grid"
        :class="columnGridClass"
        :data-columns="columnLayout"
        data-testid="vpn-proxy-group-grid"
      >
        <div
          v-for="opt in visibleOptions"
          :key="opt"
          v-memo="[
            opt,
            selected === opt,
            editable,
            cardDensity,
            locatedOpt === opt,
            getNodeMeta(opt),
            getNodeProbe(opt),
            probeCardActionKey,
          ]"
          class="clash-node-card"
          :class="{
            'clash-node-card--selected': selected === opt,
            'clash-node-card--readonly': !editable,
            'clash-node-card--exhausted': getNodeMeta(opt).hardExhausted,
            'clash-node-card--basic': cardDensity === 'basic',
            'clash-node-card--located': locatedOpt === opt,
          }"
          :aria-disabled="!editable || undefined"
          :data-node-name="opt"
          data-testid="vpn-proxy-node-card"
          @click="emit('selectNode', name, editable, opt)"
        >
          <button
            v-if="editable"
            type="button"
            class="clash-node-select-hit"
            :aria-pressed="selected === opt"
            :aria-label="getNodeProbe(opt).dotTooltip"
            :title="getNodeProbe(opt).dotTooltip"
            @click.stop="emit('selectNode', name, true, opt)"
          />
          <div class="clash-node-card-top">
            <div class="clash-node-name-wrap min-width-0">
              <span
                v-if="cardDensity === 'basic' && getNodeMeta(opt).onlineState !== null"
                class="mh-presence__dot clash-node-dot"
                :class="
                  getNodeMeta(opt).hardExhausted
                    ? 'clash-node-dot--exhausted'
                    : getNodeMeta(opt).onlineState
                      ? 'mh-presence--online'
                      : 'mh-presence--offline'
                "
                aria-hidden="true"
              />
              <span class="clash-node-name text-truncate" :title="opt">
                {{ getNodeMeta(opt).displayName }}
              </span>
            </div>
            <div
              v-if="cardDensity === 'basic' && !getNodeMeta(opt).isPreset"
              class="clash-node-rtt-wrap flex-shrink-0"
            >
              <button
                type="button"
                class="clash-node-rtt clash-node-rtt-btn mh-tabular"
                :class="[
                  getNodeProbe(opt).tierClass,
                  {
                    'clash-node-rtt-btn--clickable': showProbe && !probeDisabled && !getNodeProbe(opt).testing,
                    'clash-node-rtt-btn--untested':
                      !getNodeProbe(opt).testing && getNodeProbe(opt).rttMs === null && !getNodeProbe(opt).timedOut,
                    'clash-node-rtt-btn--testing': getNodeProbe(opt).testing,
                  },
                ]"
                :disabled="!showProbe || probeDisabled || getNodeProbe(opt).testing"
                :title="showProbe ? (probeDisabled && probeHint ? probeHint : labels.checkDelayHint) : undefined"
                :aria-label="`${opt}: ${getNodeProbe(opt).testing ? labels.testing : getNodeProbe(opt).latencyText}`"
                data-testid="vpn-node-rtt-btn"
                @click.stop="emit('probeNode', name, opt)"
                @keydown.stop
              >
                <span
                  v-if="getNodeProbe(opt).testing"
                  class="clash-mini-spinner"
                  data-testid="vpn-node-rtt-spinner"
                  aria-hidden="true"
                />
                <template v-else-if="getNodeProbe(opt).rttMs !== null || getNodeProbe(opt).timedOut">
                  {{ getNodeProbe(opt).latencyText }}
                </template>
                <template v-else>
                  <span class="clash-rtt-dash">—</span>
                  <span v-if="showProbe && !probeDisabled" class="clash-rtt-check-label">
                    {{ labels.checkDelay }}
                  </span>
                </template>
              </button>
            </div>
            <span
              v-else-if="cardDensity === 'detail' && selected === opt"
              class="clash-node-check flex-shrink-0"
              aria-hidden="true"
            >
              ✓
            </span>
          </div>
          <div
            v-if="cardDensity === 'detail'"
            class="clash-node-card-meta"
            data-testid="vpn-node-submeta"
          >
            <span class="clash-node-kind text-truncate">
              <span
                v-if="getNodeMeta(opt).hardExhausted || getNodeMeta(opt).onlineState === false"
                class="mh-presence__dot clash-node-dot"
                :class="getNodeMeta(opt).hardExhausted ? 'clash-node-dot--exhausted' : 'mh-presence--offline'"
                aria-hidden="true"
              />
              <span
                v-if="getNodeMeta(opt).hardExhausted"
                class="clash-quota-full-label text-truncate"
                data-testid="vpn-exit-quota-full"
              >
                {{ labels.quotaFull }}
              </span>
              <span v-else class="text-truncate" data-testid="vpn-node-kind-label">
                {{ getNodeMeta(opt).kindLabel }}
              </span>
              <span
                v-if="!getNodeMeta(opt).hardExhausted && getNodeMeta(opt).multiplier"
                class="clash-node-multiplier mh-mono mh-tabular"
                data-testid="vpn-node-multiplier"
              >
                {{ getNodeMeta(opt).multiplier }}
              </span>
            </span>
            <button
              v-if="!getNodeMeta(opt).isPreset"
              type="button"
              class="clash-node-rtt clash-node-rtt-btn mh-tabular flex-shrink-0"
              :class="[
                getNodeProbe(opt).tierClass,
                {
                  'clash-node-rtt-btn--clickable': showProbe && !probeDisabled && !getNodeProbe(opt).testing,
                  'clash-node-rtt-btn--untested':
                    !getNodeProbe(opt).testing && getNodeProbe(opt).rttMs === null && !getNodeProbe(opt).timedOut,
                  'clash-node-rtt-btn--testing': getNodeProbe(opt).testing,
                },
              ]"
              :disabled="!showProbe || probeDisabled || getNodeProbe(opt).testing"
              :title="showProbe ? (probeDisabled && probeHint ? probeHint : labels.checkDelayHint) : undefined"
              :aria-label="`${opt}: ${getNodeProbe(opt).testing ? labels.testing : getNodeProbe(opt).latencyText}`"
              data-testid="vpn-node-rtt-btn"
              @click.stop="emit('probeNode', name, opt)"
              @keydown.stop
            >
              <span
                v-if="getNodeProbe(opt).testing"
                class="clash-mini-spinner"
                data-testid="vpn-node-rtt-spinner"
                aria-hidden="true"
              />
              <template v-else-if="getNodeProbe(opt).rttMs !== null || getNodeProbe(opt).timedOut">
                {{ getNodeProbe(opt).latencyText }}
              </template>
              <template v-else>
                <span class="clash-rtt-dash">—</span>
                <span v-if="showProbe && !probeDisabled" class="clash-rtt-check-label">
                  {{ labels.checkDelay }}
                </span>
              </template>
            </button>
          </div>
        </div>
      </div>
      <div v-else class="text-caption text-medium-emphasis pa-2">
        {{
          hideUnavailable && totalOptionCount > 0
            ? labels.allHiddenByFilter
            : labels.noNodes
        }}
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import type { ResolvedTemplateGroup } from '@/api/vpn'

export interface VpnProxyNodeStaticMeta {
  readonly opt: string
  readonly stripped: string
  readonly displayName: string
  readonly isPreset: boolean
  readonly kindLabel: string
  readonly onlineState: boolean | null
  readonly hardExhausted: boolean
  readonly multiplier: string | null
}

export interface VpnProxyNodeProbeState {
  readonly ver: number
  readonly testing: boolean
  readonly rttMs: number | null
  readonly timedOut: boolean
  readonly tierClass: string
  readonly latencyText: string
  readonly dotClass: string
  readonly dotTooltip: string
  readonly unavailable: boolean
  readonly sortRawDelay: number | null | undefined
}

export interface VpnProxyGroupLabels {
  readonly locateActive: string
  readonly probe: string
  readonly manualOnlyHint: string
  readonly testing: string
  readonly quotaFull: string
  readonly checkDelay: string
  readonly checkDelayHint: string
  readonly allHiddenByFilter: string
  readonly noNodes: string
}

defineProps<{
  name: string
  kind: ResolvedTemplateGroup['kind']
  kindLabel: string
  editable: boolean
  manualOnly: boolean
  selected: string
  totalOptionCount: number
  expanded: boolean
  visibleOptions: readonly string[]
  locatedOpt: string | null
  probeRevision: number
  metaRevision: number
  chainText: string
  statusDotClass: string
  hasLatency: boolean
  headerTesting: boolean
  headerLatencyText: string
  headerLatencyTierClass: string
  countLabel: string
  cardDensity: 'basic' | 'detail'
  columnGridClass: string
  columnLayout: 'auto' | '2' | '3' | '4'
  hideUnavailable: boolean
  showProbe: boolean
  probeDisabled: boolean
  probing: boolean
  probeHint: string | null
  probeCardActionKey: string
  labels: VpnProxyGroupLabels
  getNodeMeta: (opt: string) => VpnProxyNodeStaticMeta
  getNodeProbe: (opt: string) => VpnProxyNodeProbeState
}>()

const emit = defineEmits<{
  (e: 'toggle', groupName: string): void
  (e: 'locate', groupName: string): void
  (e: 'probeGroup', groupName: string): void
  (e: 'selectNode', groupName: string, editable: boolean, member: string): void
  (e: 'probeNode', groupName: string, member: string): void
}>()
</script>

<style scoped>
.clash-group-header:focus-visible,
.clash-header-icon-btn:focus-visible,
.clash-node-card:has(.clash-node-select-hit:focus-visible),
.clash-node-select-hit:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: 2px;
}

.clash-lock-icon {
  font-size: 12px;
  line-height: 1;
}

.clash-mini-spinner {
  display: inline-block;
  width: 11px;
  height: 11px;
  border-radius: 999px;
  border: 2px solid rgba(var(--v-theme-primary), 0.22);
  border-top-color: rgb(var(--v-theme-primary));
  animation: clash-mini-spin 0.65s linear infinite;
  flex-shrink: 0;
}

@keyframes clash-mini-spin {
  to {
    transform: rotate(360deg);
  }
}

.clash-group-card {
  border: 1px solid var(--mh-hairline);
  border-radius: 11px;
  background: rgb(var(--v-theme-surface));
  overflow: hidden;
  content-visibility: auto;
  contain-intrinsic-size: auto 76px;
  contain: layout style paint;
}

.clash-group-card--open {
  border-color: rgba(var(--v-theme-primary), 0.24);
  contain-intrinsic-size: auto 180px;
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
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 24px;
  height: 24px;
  padding: 0;
  border: none;
  border-radius: 6px;
  background: transparent;
  color: inherit;
  font-size: 14px;
  line-height: 1;
  opacity: 0.78;
  cursor: pointer;
}

.clash-header-icon-btn--primary {
  color: rgb(var(--v-theme-primary));
}

.clash-header-icon-btn:hover:not(:disabled) {
  opacity: 1;
  background: rgba(var(--v-theme-on-surface), 0.06);
}

.clash-header-icon-btn:disabled {
  opacity: 0.36;
  cursor: default;
}

.clash-group-chevron {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 17px;
  line-height: 1;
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
  .yacd-dot--testing,
  .clash-status-dot--testing,
  .clash-mini-spinner {
    animation: none;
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
  contain: layout style paint;
}

.clash-node-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(126px, 1fr));
  gap: 6px;
  content-visibility: auto;
  contain-intrinsic-size: auto 180px;
  contain: layout style paint;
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
  position: relative;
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
  contain: layout style paint;
}

.clash-node-select-hit {
  position: absolute;
  inset: 0;
  z-index: 0;
  padding: 0;
  margin: 0;
  border: none;
  border-radius: inherit;
  background: transparent;
  cursor: pointer;
}

.clash-node-name-wrap,
.clash-node-rtt-wrap {
  display: flex;
  align-items: center;
  gap: 4px;
}

.clash-node-check {
  position: relative;
  z-index: 0;
  pointer-events: none;
  font-size: 0.72rem;
  font-weight: 700;
  line-height: 1;
  color: rgb(var(--v-theme-primary));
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
  position: relative;
  z-index: 1;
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

.min-width-0 {
  min-width: 0;
}
</style>
