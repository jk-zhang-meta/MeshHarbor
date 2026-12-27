<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5" data-testid="desktop-vpn-view">
    <MetaCubeVpnWorkspace mode="local" hide-game-boost-tab />
  </v-container>
</template>

<script setup lang="ts">
import MetaCubeVpnWorkspace from '@/components/vpn/MetaCubeVpnWorkspace.vue'

defineOptions({ name: 'DesktopVpnView' })
</script>
