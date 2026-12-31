<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<!--
  SF-Symbols-inspired precision monochrome vector icon set.
  Uniform 1.5px stroke weight, round caps/joins, optical 20×20 grid, pure currentColor.
  Eliminates chunky/cartoonish Material glyphs in Apple-native navigation & headers.
-->
<template>
  <svg
    class="sf-icon"
    :width="sizePx"
    :height="sizePx"
    viewBox="0 0 20 20"
    fill="none"
    stroke="currentColor"
    :stroke-width="strokeWidth"
    stroke-linecap="round"
    stroke-linejoin="round"
    aria-hidden="true"
  >
    <!-- square.grid.2x2 (Overview) -->
    <template v-if="name === 'overview'">
      <rect x="2.75" y="2.75" width="5.75" height="5.75" rx="1.6" />
      <rect x="11.5" y="2.75" width="5.75" height="5.75" rx="1.6" />
      <rect x="2.75" y="11.5" width="5.75" height="5.75" rx="1.6" />
      <rect x="11.5" y="11.5" width="5.75" height="5.75" rx="1.6" />
    </template>

    <!-- laptopcomputer / devices -->
    <template v-else-if="name === 'devices'">
      <rect x="3.25" y="3.75" width="13.5" height="9.25" rx="1.8" />
      <path d="M1.75 15.75h16.5" />
    </template>

    <!-- laptop (device header) -->
    <template v-else-if="name === 'laptop'">
      <rect x="3.5" y="4.25" width="13" height="8.75" rx="1.7" />
      <path d="M2 15.5h16" />
    </template>

    <!-- shield / VPN & Proxy -->
    <template v-else-if="name === 'vpn'">
      <path d="M10 2.5L4 4.8v4.7c0 3.7 2.55 6.85 6 7.95 3.45-1.1 6-4.25 6-7.95V4.8L10 2.5z" />
      <path d="M7.5 10.1l1.75 1.75 3.35-3.5" />
    </template>

    <!-- gauge.with.dots / precision speed dial (Game Boost — zero cartoon controller) -->
    <template v-else-if="name === 'game-boost'">
      <path d="M4.2 14.75a7.25 7.25 0 1 1 11.6 0" />
      <path d="M10 11.25l3.2-3.45" />
      <circle cx="10" cy="11.25" r="1.15" fill="currentColor" stroke="none" />
      <path d="M6.25 15.25h7.5" />
    </template>

    <!-- person.2 (Sharing & Invitations) -->
    <template v-else-if="name === 'sharing'">
      <circle cx="7.75" cy="6.75" r="2.5" />
      <path d="M3 15.75c.45-2.4 2.25-3.75 4.75-3.75s4.3 1.35 4.75 3.75" />
      <circle cx="13.75" cy="7.5" r="1.9" />
      <path d="M13.5 12.25c1.85.2 3.15 1.3 3.55 3.25" />
    </template>

    <!-- arrow.left.arrow.right (Services & Tunnels / Forwards) -->
    <template v-else-if="name === 'forwards'">
      <path d="M3.5 7h12.5" />
      <path d="M12.75 4L16 7l-3.25 3" />
      <path d="M16.5 13H4" />
      <path d="M7.25 10L4 13l3.25 3" />
    </template>

    <!-- arrow.up.circle / AirDrop-inspired send (Quick Drop) -->
    <template v-else-if="name === 'quickdrop'">
      <path d="M10 14V5.25" />
      <path d="M6.75 8.5L10 5.25l3.25 3.25" />
      <path d="M4.25 13.75v1.5a1.75 1.75 0 0 0 1.75 1.75h8a1.75 1.75 0 0 0 1.75-1.75v-1.5" />
    </template>

    <!-- doc.on.clipboard (Universal Clipboard) -->
    <template v-else-if="name === 'clipboard'">
      <rect x="4.5" y="4" width="11" height="13.25" rx="2" />
      <path d="M7.75 4V3.4a1.15 1.15 0 0 1 1.15-1.15h2.2a1.15 1.15 0 0 1 1.15 1.15V4" />
      <path d="M7.5 9.25h5" />
      <path d="M7.5 12.5h3.5" />
    </template>

    <!-- cpu (GPU Servers — Apple Silicon chip) -->
    <template v-else-if="name === 'gpu'">
      <rect x="5" y="5" width="10" height="10" rx="2" />
      <rect x="7.75" y="7.75" width="4.5" height="4.5" rx="0.8" />
      <path d="M7.75 2.5V5M12.25 2.5V5M7.75 15v2.5M12.25 15v2.5M2.5 7.75H5M2.5 12.25H5M15 7.75h2.5M15 12.25h2.5" />
    </template>

    <!-- bell (Alerts) -->
    <template v-else-if="name === 'alerts'">
      <path d="M10 3a4.5 4.5 0 0 0-4.5 4.5v2.9c0 .8-.35 1.55-.95 2.1l-.55.5h12l-.55-.5a2.85 2.85 0 0 1-.95-2.1V7.5A4.5 4.5 0 0 0 10 3z" />
      <path d="M8.35 15.75a1.75 1.75 0 0 0 3.3 0" />
    </template>

    <!-- person.crop.circle (Accounts) -->
    <template v-else-if="name === 'accounts'">
      <circle cx="10" cy="10" r="7.25" />
      <circle cx="10" cy="7.9" r="2.25" />
      <path d="M5.4 15.35c1.1-1.75 2.75-2.6 4.6-2.6s3.5.85 4.6 2.6" />
    </template>

    <!-- gearshape (Settings) -->
    <template v-else-if="name === 'settings'">
      <circle cx="10" cy="10" r="2.4" />
      <path d="M10 2.75v1.6M10 15.65v1.6M4.87 4.87l1.13 1.13M14 14l1.13 1.13M2.75 10h1.6M15.65 10h1.6M4.87 15.13L6 14M14 6l1.13-1.13" />
    </template>

    <!-- globe (Network / Exits) -->
    <template v-else-if="name === 'network'">
      <circle cx="10" cy="10" r="7.25" />
      <ellipse cx="10" cy="10" rx="3.2" ry="7.25" />
      <path d="M3.1 7.6h13.8M3.1 12.4h13.8" />
    </template>

    <!-- waveform.path.ecg (Monitoring) -->
    <template v-else-if="name === 'monitoring'">
      <path d="M2.5 10.5h3l1.6-4.5 2.6 8 1.9-5.25 1.3 1.75h4.6" />
    </template>

    <!-- chart.xyaxis.line (Observability) -->
    <template v-else-if="name === 'observability'">
      <path d="M3.25 3.5v13.25h13.5" />
      <path d="M6 12.75l3-3.25 2.5 2 4-4.75" />
    </template>

    <!-- building.2 (Organization) -->
    <template v-else-if="name === 'org'">
      <rect x="3.5" y="3.25" width="7.5" height="13.5" rx="1.2" />
      <path d="M11 8h4.25a1.25 1.25 0 0 1 1.25 1.25v7.5H11" />
      <path d="M6.25 6.5h2M6.25 9.5h2M6.25 12.5h2M13.5 11.25h.75M13.5 14h.75" />
    </template>

    <!-- sidebar.left (macOS sidebar toggle) -->
    <template v-else-if="name === 'sidebar-left'">
      <rect x="2.75" y="3.5" width="14.5" height="13" rx="2.2" />
      <path d="M7.25 3.5v13" />
      <path d="M4.75 7h1M4.75 9.75h1" />
    </template>

    <!-- sun.max -->
    <template v-else-if="name === 'sun'">
      <circle cx="10" cy="10" r="3.1" />
      <path d="M10 2.75v1.65M10 15.6v1.65M4.87 4.87l1.17 1.17M13.96 13.96l1.17 1.17M2.75 10h1.65M15.6 10h1.65M4.87 15.13l1.17-1.17M13.96 6.04l1.17-1.17" />
    </template>

    <!-- moon -->
    <template v-else-if="name === 'moon'">
      <path d="M15.8 11.85A6.2 6.2 0 0 1 8.15 4.2a6.45 6.45 0 1 0 7.65 7.65z" />
    </template>

    <!-- cloud (Management server) -->
    <template v-else-if="name === 'cloud'">
      <path d="M6.25 14.75h8.1a2.9 2.9 0 0 0 .45-5.76A4.5 4.5 0 0 0 6.1 7.8a3.45 3.45 0 0 0 .15 6.95z" />
    </template>

    <!-- dot.radiowaves / mesh -->
    <template v-else-if="name === 'mesh'">
      <circle cx="5" cy="10" r="1.8" />
      <circle cx="15" cy="5.5" r="1.8" />
      <circle cx="15" cy="14.5" r="1.8" />
      <path d="M6.65 9.25l6.7-3M6.65 10.75l6.7 3" />
    </template>

    <!-- bolt (Boost CTA) -->
    <template v-else-if="name === 'bolt'">
      <path d="M11 2.75L4.75 11h4.75l-.5 6.25L15.25 9H10.5l.5-6.25z" />
    </template>

    <!-- stop.circle -->
    <template v-else-if="name === 'stop'">
      <circle cx="10" cy="10" r="7" />
      <rect x="7.5" y="7.5" width="5" height="5" rx="0.9" fill="currentColor" stroke="none" />
    </template>

    <!-- plus -->
    <template v-else-if="name === 'plus'">
      <path d="M10 4.25v11.5M4.25 10h11.5" />
    </template>

    <!-- sliders (Advanced settings) -->
    <template v-else-if="name === 'sliders'">
      <path d="M3.5 6h13M3.5 10h13M3.5 14h13" />
      <circle cx="7.5" cy="6" r="1.4" fill="currentColor" />
      <circle cx="13" cy="10" r="1.4" fill="currentColor" />
      <circle cx="8.5" cy="14" r="1.4" fill="currentColor" />
    </template>

    <!-- macwindow.badge.shield (Safe Browser — isolated workspace window) -->
    <template v-else-if="name === 'safe-browser'">
      <rect x="2.5" y="3.5" width="15" height="13" rx="2.4" />
      <path d="M2.5 7.25h15" />
      <circle cx="5.1" cy="5.4" r="0.6" fill="currentColor" stroke="none" />
      <circle cx="7.3" cy="5.4" r="0.6" fill="currentColor" stroke="none" />
      <path d="M10 9.25l3 .95v1.85c0 1.45-1.15 2.7-3 3.2-1.85-.5-3-1.75-3-3.2V10.2l3-.95z" />
    </template>

    <!-- terminal (Terminal & Fleet Exec) -->
    <template v-else-if="name === 'terminal'">
      <rect x="2.75" y="3.5" width="14.5" height="13" rx="2.2" />
      <path d="M6.25 8l2.5 2-2.5 2M10.5 12h3.25" />
    </template>

    <!-- shield.lefthalf.filled / crown-faceted superadmin precision icon -->
    <template v-else-if="name === 'superadmin'">
      <path d="M10 2.5L4 4.8v4.7c0 3.7 2.55 6.85 6 7.95 3.45-1.1 6-4.25 6-7.95V4.8L10 2.5z" />
      <path d="M10 6.35l1.05 2.15 2.35.35-1.7 1.65.4 2.35L10 11.75l-2.1 1.1.4-2.35-1.7-1.65 2.35-.35L10 6.35z" />
    </template>

    <!-- fallback dot -->
    <template v-else>
      <circle cx="10" cy="10" r="3" />
    </template>
  </svg>
</template>

<script setup lang="ts">
import { computed } from 'vue'

export type SfIconName =
  | 'overview'
  | 'devices'
  | 'laptop'
  | 'vpn'
  | 'game-boost'
  | 'safe-browser'
  | 'sharing'
  | 'forwards'
  | 'quickdrop'
  | 'clipboard'
  | 'gpu'
  | 'terminal'
  | 'alerts'
  | 'accounts'
  | 'superadmin'
  | 'settings'
  | 'network'
  | 'monitoring'
  | 'observability'
  | 'org'
  | 'sidebar-left'
  | 'sun'
  | 'moon'
  | 'cloud'
  | 'mesh'
  | 'bolt'
  | 'stop'
  | 'plus'
  | 'sliders'

const props = withDefaults(
  defineProps<{
    name: SfIconName
    size?: number | string
    strokeWidth?: number | string
  }>(),
  {
    size: 18,
    strokeWidth: 1.55,
  },
)

const sizePx = computed(() => Number(props.size) || 18)
</script>

<style scoped>
.sf-icon {
  display: inline-block;
  flex-shrink: 0;
  vertical-align: middle;
}
</style>
