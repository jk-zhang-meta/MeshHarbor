<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <!-- #1631 + Bounded LRU KeepAlive:
       - Top-level workspace/desktop tabs in `KEEP_ALIVE_INCLUDE` stay warm
         across sidebar switches (up to `KEEP_ALIVE_MAX` instances), preserving
         WebGL globe contexts, virtual scroll positions, and filter state while
         pausing timers in `onDeactivated`.
       - Ephemeral, auth, embed, and `meta.remountOn` views (`agent-remote`,
         `shared-remote`, `device-vpn`, `profile`, `monitoring-watch`) are
         STRICTLY excluded from `KEEP_ALIVE_INCLUDE` and keyed by
         `routeViewKey(route)`, so param changes always tear down & remount.
       - Bumping `keepAliveEpoch` (logout, account switch, Personal <->
         Super-Admin) atomically evicts every cached view instance. -->
  <router-view v-slot="{ Component, route }">
    <KeepAlive :key="keepAliveEpoch" :include="KEEP_ALIVE_INCLUDE" :max="KEEP_ALIVE_MAX">
      <component :is="Component" :key="routeViewKey(route)" />
    </KeepAlive>
  </router-view>
</template>

<script setup lang="ts">
import { routeViewKey } from '@/plugins/routeViewKey'
import {
  KEEP_ALIVE_INCLUDE,
  KEEP_ALIVE_MAX,
  useKeepAliveEpoch,
} from '@/composables/useKeepAliveState'

const keepAliveEpoch = useKeepAliveEpoch()
</script>
