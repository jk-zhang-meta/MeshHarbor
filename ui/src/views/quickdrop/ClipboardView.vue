<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div>
    <ClipboardSyncPanel />
    <!-- Super-Admin Global Clipboard Management (PersonalWeb :57006 / workspace-web ONLY) -->
    <v-container v-if="showPlatformAdmin" fluid class="pt-0 px-3 px-md-5">
      <component :is="PlatformClipboardAdminPanel" />
    </v-container>
  </div>
</template>

<script setup lang="ts">
import { computed, defineAsyncComponent } from 'vue'
import ClipboardSyncPanel from '@/components/quickdrop/ClipboardSyncPanel.vue'
import { isSuperAdminBuildEnabled } from '@/platform'
import { useAuthStore } from '@/stores/auth'

defineOptions({ name: 'ClipboardView' })

const auth = useAuthStore()
const showPlatformAdmin = computed(() => isSuperAdminBuildEnabled() && auth.isSuperAdminWorkspace)
const PlatformClipboardAdminPanel = isSuperAdminBuildEnabled()
  ? defineAsyncComponent(() => import('@/components/workspace/PlatformClipboardAdminPanel.vue'))
  : null
</script>
