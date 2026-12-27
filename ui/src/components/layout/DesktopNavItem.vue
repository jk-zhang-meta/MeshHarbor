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
