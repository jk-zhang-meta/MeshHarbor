<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<template>
  <section :aria-label="t('mh.deviceInvitations.title')">
    <div
      v-if="organization"
      class="invitation-choices mb-4"
      role="group"
      :aria-label="t('mh.deviceInvitations.title')"
    >
      <v-btn
        class="text-none"
        :variant="activeSection === 'device' ? 'tonal' : 'outlined'"
        :color="activeSection === 'device' ? 'primary' : undefined"
        :aria-pressed="activeSection === 'device'"
        prepend-icon="mdi-monitor-arrow-down-variant"
        data-testid="invite-device"
        @click="choose('device')"
      >
        {{ t('mh.deviceInvitations.device', { organization: organization.name }) }}
      </v-btn>
      <v-btn
        class="text-none"
        :variant="activeSection === 'account' ? 'tonal' : 'outlined'"
        :color="activeSection === 'account' ? 'primary' : undefined"
        :aria-pressed="activeSection === 'account'"
        prepend-icon="mdi-account-arrow-right-outline"
        data-testid="invite-account"
        @click="choose('account')"
      >
        {{ t('mh.deviceInvitations.account') }}
      </v-btn>
      <v-btn
        v-if="returnUser"
        class="text-none"
        :variant="activeSection === 'return' ? 'tonal' : 'outlined'"
        :color="activeSection === 'return' ? 'primary' : undefined"
        :aria-pressed="activeSection === 'return'"
        prepend-icon="mdi-console"
        data-testid="invite-return"
        @click="choose('return')"
      >
        {{ t('mh.returnSsh.title') }}
      </v-btn>
    </div>
    <TemporaryDevicesSection
      v-if="organization && activeSection === 'device'"
      :key="`${auth.user?.id}:${organization.id}`"
      :tenant-id="organization.id"
      @updated="emit('updated', $event)"
    />
    <DeviceSharesView v-else embedded :hide-return-tab="Boolean(organization)" />
  </section>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter } from 'vue-router'
import TemporaryDevicesSection from '@/components/admin/TemporaryDevicesSection.vue'
import DeviceSharesView from '@/views/account/DeviceSharesView.vue'
import { usePersonalReturnUser } from '@/composables/useReturnAccess'
import { useAuthStore } from '@/stores/auth'
import { useCapabilitiesStore } from '@/stores/capabilities'
import { useTenantStore } from '@/stores/tenant'
import { canManageAgents } from '@/utils/permissions'

const emit = defineEmits<{ updated: [activeCount: number] }>()
const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const returnUser = usePersonalReturnUser()
const tenants = useTenantStore()
const caps = useCapabilitiesStore()

// Account shares do not require membership. A device code always belongs to
// the displayed organization, with the permissions fetched for that same ID.
const organization = computed(() => {
  const current = tenants.current
  if (!auth.user || !current || !caps.has('fleet') || tenants.myPermissionsTenantId !== current.id) return null
  if (route.params.tenantId && route.params.tenantId !== current.id) return null
  return canManageAgents(tenants.myPermissions, tenants.isOwner) ? current : null
})

// Keep both legacy links and native sent/received shortcuts working.
const deviceSelected = computed(() => {
  const { invite, tab, direction, share_device } = route.query
  if (share_device || direction === 'sent' || direction === 'received' || direction === 'return') return false
  return invite === 'device' || (invite !== 'account' && tab === 'temporary')
})

const activeSection = computed<'device' | 'account' | 'return'>(() => {
  if (returnUser.value && route.query.direction === 'return') return 'return'
  return deviceSelected.value ? 'device' : 'account'
})

function choose(next: 'device' | 'account' | 'return') {
  if (activeSection.value === next) return
  const query = { ...route.query }
  query.invite = next === 'return' ? 'account' : next
  if (next === 'return') query.direction = 'return'
  else delete query.direction
  delete query.share_device
  void router.replace({ query })
}
</script>

<style scoped>
.invitation-choices {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 18rem), 1fr));
  gap: 0.5rem;
}
.invitation-choices .v-btn {
  min-height: 48px;
  min-width: 0;
  height: auto;
  padding-block: 0.5rem;
}
.invitation-choices :deep(.v-btn__content) {
  white-space: normal;
  overflow-wrap: anywhere;
  text-align: start;
}
</style>
