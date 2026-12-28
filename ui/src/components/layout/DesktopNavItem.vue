<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <RouterLink :to="to" custom v-slot="{ href, isActive, isExactActive, navigate }">
    <v-list-item
      :href="href"
      :active="active ?? (exact ? isExactActive : isActive)"
      :ripple="false"
      :prepend-icon="sfIcon ? undefined : prependIcon"
      :title="title"
      :subtitle="subtitle"
      :data-testid="testId"
      :class="['mh-desktop-nav-item', { 'mh-desktop-nav-item--has-subtitle': Boolean(subtitle) }]"
      @pointerdown="onPointerDown($event)"
      @pointercancel="clearGesture"
      @click="onClick($event, navigate)"
    >
      <template v-if="sfIcon" #prepend>
        <span class="mh-nav-sf-icon">
          <SfIcon :name="sfIcon" :size="17" />
        </span>
      </template>
    </v-list-item>
  </RouterLink>
</template>

<script setup lang="ts">
import { onBeforeUnmount } from 'vue'
import { RouterLink, useRouter, type RouteLocationRaw } from 'vue-router'
import SfIcon, { type SfIconName } from '@/components/common/SfIcon.vue'

const props = withDefaults(
  defineProps<{
    to: RouteLocationRaw
    title: string
    subtitle?: string
    prependIcon?: string
    sfIcon?: SfIconName
    active?: boolean
    exact?: boolean
    testId?: string
  }>(),
  {
    subtitle: undefined,
    prependIcon: undefined,
    sfIcon: undefined,
    active: undefined,
    exact: false,
    testId: undefined,
  },
)

const router = useRouter()

/**
 * Single-owner gesture state for primary unmodified mouse pointerdown navigation.
 * Saves the press-to-release hold interval while ensuring:
 * - Touch/pen keep click-on-release so scrolling/cancellation works normally.
 * - Keyboard Enter/Space (`detail === 0`), assistive activation, modifier clicks,
 *   and synthetic `.click()` in tests use the standard RouterLink `navigate`.
 * - The matching `click` after a handled mouse press is consumed so it neither
 *   triggers a duplicate navigation nor bounces back if another navigation ran.
 */
let handledPointerId: number | null = null
let handledAt = 0
let gestureTimer: ReturnType<typeof setTimeout> | null = null

function clearGesture() {
  handledPointerId = null
  handledAt = 0
  if (gestureTimer !== null) {
    clearTimeout(gestureTimer)
    gestureTimer = null
  }
}

function isPrimaryUnmodifiedMousePress(e: PointerEvent): boolean {
  return (
    e.isPrimary &&
    e.pointerType === 'mouse' &&
    e.button === 0 &&
    !e.ctrlKey &&
    !e.metaKey &&
    !e.shiftKey &&
    !e.altKey
  )
}

function onPointerDown(e: PointerEvent) {
  if (!isPrimaryUnmodifiedMousePress(e)) {
    clearGesture()
    return
  }
  clearGesture()
  handledPointerId = e.pointerId
  handledAt = Date.now()
  gestureTimer = setTimeout(clearGesture, 800)
  void router.push(props.to).catch(() => {})
}

function onClick(
  e: MouseEvent | KeyboardEvent,
  navigate: (event?: MouseEvent) => Promise<void | unknown>,
) {
  const isMouse = 'detail' in e
  const isUnmodified = !e.ctrlKey && !e.metaKey && !e.shiftKey && !e.altKey
  const matchingPress =
    handledPointerId !== null &&
    Date.now() - handledAt < 800 &&
    isMouse &&
    e.detail > 0 &&
    isUnmodified
  if (matchingPress) {
    clearGesture()
    e.preventDefault()
    return
  }
  clearGesture()
  if (isMouse) {
    void navigate(e as MouseEvent)
  } else {
    void router.push(props.to).catch(() => {})
  }
}

onBeforeUnmount(() => {
  clearGesture()
})
</script>

<style scoped>
.mh-desktop-nav-item {
  min-height: 32px !important;
  border-radius: var(--mh-radius-sm) !important;
  margin-block: 1px;
  padding-inline: 10px !important;
  color: rgba(var(--v-theme-on-surface), 0.86);
  transition:
    background-color 140ms ease-out,
    color 140ms ease-out,
    border-color 140ms ease-out,
    box-shadow 140ms ease-out;
}

.mh-desktop-nav-item :deep(.v-list-item__overlay) {
  opacity: 0 !important;
}

.mh-desktop-nav-item:hover:not(.v-list-item--active):not(.v-list-item--disabled) {
  background: var(--mh-tonal-neutral-bg);
  color: rgb(var(--v-theme-on-surface));
}

.mh-desktop-nav-item.v-list-item--active {
  background: var(--mh-tonal-primary-bg) !important;
  color: var(--mh-primary-ink) !important;
  box-shadow: inset 0 0 0 0.5px rgba(var(--v-theme-primary), 0.16);
}

.mh-desktop-nav-item.v-list-item--active:hover {
  background: var(--mh-tonal-primary-hover) !important;
}

.mh-desktop-nav-item :deep(.v-list-item__content) {
  min-width: 0;
}

.mh-desktop-nav-item :deep(.v-list-item-title) {
  font-size: 0.8125rem !important;
  font-weight: 500 !important;
  letter-spacing: -0.005em !important;
  line-height: 1.25 !important;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.mh-desktop-nav-item.v-list-item--active :deep(.v-list-item-title) {
  font-weight: 600 !important;
}

.mh-desktop-nav-item :deep(.v-list-item-subtitle) {
  display: block;
  margin-top: 1px;
  font-size: 0.72rem !important;
  line-height: 1.3 !important;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity)) !important;
  opacity: 1 !important;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.mh-desktop-nav-item.v-list-item--active :deep(.v-list-item-subtitle) {
  color: var(--mh-primary-ink) !important;
  opacity: 0.82 !important;
}

/* macOS Sequoia Sidebar Device & Account Identity Card */
.mh-desktop-nav-item--has-subtitle {
  min-height: 46px !important;
  padding: 7px 10px !important;
  border-radius: 10px !important;
  background: var(--mh-tile-bg);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-tile-shadow);
}

.mh-desktop-nav-item--has-subtitle:hover:not(.v-list-item--active):not(.v-list-item--disabled) {
  background: var(--mh-tile-hover);
  border-color: var(--mh-border-strong);
}

.mh-desktop-nav-item--has-subtitle.v-list-item--active {
  background: var(--mh-tonal-primary-bg) !important;
  border-color: rgba(var(--v-theme-primary), 0.32) !important;
  box-shadow: none;
}

.mh-desktop-nav-item--has-subtitle .mh-nav-sf-icon {
  width: 28px;
  height: 28px;
  border-radius: var(--mh-radius-sm);
  margin-inline-end: 10px;
  opacity: 1;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline);
  color: rgba(var(--v-theme-on-surface), 0.84);
}

.mh-desktop-nav-item--has-subtitle.v-list-item--active .mh-nav-sf-icon {
  background: rgba(var(--v-theme-primary), 0.14);
  border-color: rgba(var(--v-theme-primary), 0.24);
  color: var(--mh-primary-ink);
}

@media (prefers-reduced-motion: reduce) {
  .mh-desktop-nav-item {
    transition: none;
  }
}
</style>
