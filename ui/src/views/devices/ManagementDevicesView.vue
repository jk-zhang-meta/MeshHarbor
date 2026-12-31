<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5 management-devices-view" data-testid="management-devices-view">
    <div class="mb-3">
      <v-btn
        size="small"
        variant="text"
        prepend-icon="mdi-arrow-left"
        :to="tenantId ? { name: 'devices', params: { tenantId } } : '/my-devices'"
        data-testid="mgmt-devices-back-btn"
      >
        {{ t('mh.nav.devices') }}
      </v-btn>
    </div>
    <ManagementDevicesPanel v-if="tenantId" :key="tenantId" :tenant-id="tenantId" />
  </v-container>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { useTenantStore } from '@/stores/tenant'
import ManagementDevicesPanel from '@/components/devices/ManagementDevicesPanel.vue'

defineOptions({ name: 'ManagementDevicesView' })

const { t } = useI18n()
const route = useRoute()
const tenantStore = useTenantStore()

const tenantId = computed(() => String(route.params.tenantId || tenantStore.current?.id || ''))
</script>
