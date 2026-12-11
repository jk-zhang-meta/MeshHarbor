<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<!-- The "invited" badge beside a device's name: hover (or tap) shows when it
     joined, when its access ends, how long that is in all and how long is
     left — "left" counted at the moment the tooltip opens. -->
<template>
  <v-tooltip
    v-if="facts"
    location="top"
    open-on-click
    :open-delay="150"
    max-width="320"
    @update:model-value="onToggle"
  >
    <template #activator="{ props: tip }">
      <v-chip
        v-bind="mergeProps($attrs, tip)"
        size="x-small"
        :color="facts.expired || facts.endingSoon ? 'warning' : 'teal'"
        variant="tonal"
        prepend-icon="mdi-account-clock-outline"
        data-testid="device-invite-chip"
        :aria-label="t('mh.dev.invite.aria', { joined: facts.joined, ends: facts.ends })"
        @click.stop
      >
        {{ t('mh.dev.invite.badge') }}
      </v-chip>
    </template>
    <div data-testid="device-invite-tip">
      <div class="font-weight-medium mb-1">{{ t('mh.dev.invite.title') }}</div>
      <table class="invite-window-tip">
        <tbody>
          <tr>
            <th>{{ t('mh.dev.invite.joined') }}</th>
            <td data-testid="device-invite-joined">{{ facts.joined }}</td>
          </tr>
          <tr>
            <th>{{ t('mh.dev.invite.ends') }}</th>
            <td data-testid="device-invite-ends">{{ facts.ends }}</td>
          </tr>
          <tr>
            <th>{{ t('mh.dev.invite.total') }}</th>
            <td data-testid="device-invite-total">{{ facts.total }}</td>
          </tr>
          <tr>
            <th>{{ t('mh.dev.invite.remaining') }}</th>
            <td data-testid="device-invite-remaining">{{ facts.remaining }}</td>
          </tr>
        </tbody>
      </table>
    </div>
  </v-tooltip>
</template>

<script setup lang="ts">
import { computed, mergeProps, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { inviteFacts, type InviteWindow } from '@/utils/inviteWindow'

defineOptions({ inheritAttrs: false })
const props = defineProps<{ window: InviteWindow }>()
const { t, locale } = useI18n()

const now = ref(Date.now())
const facts = computed(() => {
  void locale.value // a language switch re-formats the dates
  return inviteFacts(props.window, now.value)
})

function onToggle(open: boolean) {
  if (open) now.value = Date.now()
}
</script>

<style scoped>
.invite-window-tip {
  border-collapse: collapse;
}
.invite-window-tip th {
  font-weight: 400;
  opacity: 0.8;
  padding: 1px 12px 1px 0;
  text-align: start;
  white-space: nowrap;
}
.invite-window-tip td {
  padding: 1px 0;
  white-space: nowrap;
}
</style>
