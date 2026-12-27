<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div
    class="mh-page-shell"
    :class="{ 'mh-page-shell--compact': compact }"
    role="status"
    aria-live="polite"
    :data-testid="testId"
  >
    <div v-if="error" class="mh-page-shell__card">
      <div class="mh-page-shell__title">{{ title || defaultErrorTitle }}</div>
      <div class="mh-page-shell__sub">{{ error }}</div>
      <button
        type="button"
        class="mh-page-shell__retry"
        data-testid="desktop-page-load-retry"
        @click="$emit('retry')"
      >
        {{ retryLabel }}
      </button>
    </div>
    <div v-else class="mh-page-shell__card">
      <span class="mh-page-shell__spinner" aria-hidden="true" />
      <div v-if="title" class="mh-page-shell__title">{{ title }}</div>
      <div class="mh-page-shell__sub">{{ labelText }}</div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'

const props = withDefaults(
  defineProps<{
    title?: string
    loadingLabel?: string
    error?: string | null
    compact?: boolean
    testId?: string
  }>(),
  {
    title: '',
    loadingLabel: '',
    error: null,
    compact: false,
    testId: 'desktop-page-loading-shell',
  },
)

defineEmits<{
  (e: 'retry'): void
}>()

const { locale } = useI18n()
const isZh = computed(() => String(locale.value).startsWith('zh'))
const labelText = computed(() => {
  if (props.loadingLabel) return props.loadingLabel
  return isZh.value ? '正在加载…' : 'Loading…'
})
const defaultErrorTitle = computed(() => (isZh.value ? '页面加载失败' : 'Failed to load page'))
const retryLabel = computed(() => (isZh.value ? '重试' : 'Retry'))
</script>

<style scoped>
.mh-page-shell {
  flex: 1 1 auto;
  min-height: 240px;
  height: 100%;
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
}

.mh-page-shell--compact {
  min-height: 160px;
  height: auto;
  padding: 36px 16px;
}

.mh-page-shell__card {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  gap: 10px;
  max-width: 340px;
}

.mh-page-shell__spinner {
  width: 28px;
  height: 28px;
  border-radius: 50%;
  border: 2.5px solid rgba(var(--v-theme-on-surface), 0.14);
  border-top-color: rgb(var(--v-theme-primary));
  animation: mh-page-shell-spin 0.72s linear infinite;
  will-change: transform;
}

.mh-page-shell__title {
  font-size: 0.96rem;
  font-weight: 600;
  color: rgba(var(--v-theme-on-surface), 0.88);
  line-height: 1.3;
}

.mh-page-shell__sub {
  font-size: 0.8rem;
  color: rgba(var(--v-theme-on-surface), 0.56);
  line-height: 1.4;
}

.mh-page-shell__retry {
  margin-top: 4px;
  padding: 5px 14px;
  border-radius: 8px;
  border: 1px solid rgba(var(--v-theme-primary), 0.36);
  background: rgba(var(--v-theme-primary), 0.1);
  color: rgb(var(--v-theme-primary));
  font-size: 0.8rem;
  font-weight: 600;
  cursor: pointer;
}

.mh-page-shell__retry:hover {
  background: rgba(var(--v-theme-primary), 0.18);
}

@keyframes mh-page-shell-spin {
  to {
    transform: rotate(360deg);
  }
}

@media (prefers-reduced-motion: reduce) {
  .mh-page-shell__spinner {
    animation-duration: 1.4s;
  }
}
</style>
