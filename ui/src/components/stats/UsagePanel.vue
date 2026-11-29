<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div>
    <v-alert
      v-if="payload && payload.enabled === false"
      type="info"
      variant="tonal"
      class="mb-3"
    >
      {{ t('mh.stats.usage.disabled') }}
    </v-alert>

    <v-alert
      v-else-if="payload && payload.watchers_complete === false"
      type="info"
      variant="tonal"
      density="compact"
      class="mb-3"
    >
      {{ t('mh.stats.usage.watchersIncomplete') }}
    </v-alert>

    <usage-table
      :users="payload?.users ?? []"
      :loading="loading"
      :show-org="scope === 'platform'"
      :empty-text="emptyText"
      @select="openUser"
    />

    <!-- Detail: the from-when-till-when view for one person. FR-116: full
         screen on a phone — centred, it left the timeline's track ~36 px. -->
    <v-dialog v-model="dialog" max-width="1100" scrollable :fullscreen="xs">
      <v-card v-if="detail">
        <v-card-title class="d-flex align-center flex-wrap" style="gap: 8px">
          <span class="text-h6">{{ detail.user?.name || t('mh.stats.usage.userFallback') }}</span>
          <v-chip size="small" variant="tonal">{{ range }}</v-chip>
          <v-spacer />
          <v-btn icon="mdi-close" variant="text" size="small" @click="dialog = false" />
        </v-card-title>

        <v-card-text>
          <v-row dense class="mb-2">
            <v-col cols="6" md="4">
              <div class="text-caption text-medium-emphasis">{{ t('mh.stats.usage.remoteDesktop') }}</div>
              <div class="text-h6">{{ fmtMinutes(detail.totals?.rc_minutes) }}</div>
              <div class="text-caption text-medium-emphasis">
                {{ detail.totals?.rc_bytes ? fmtBytes(detail.totals.rc_bytes) : '—' }}
              </div>
            </v-col>
            <v-col cols="6" md="4">
              <div class="text-caption text-medium-emphasis">{{ t('mh.stats.usage.tunnel') }}</div>
              <div class="text-h6">{{ fmtMinutes(detail.totals?.tunnel_minutes) }}</div>
              <div class="text-caption text-medium-emphasis">
                {{ detail.totals?.tunnel_bytes ? fmtBytes(detail.totals.tunnel_bytes) : '—' }}
              </div>
            </v-col>
            <v-col cols="6" md="4">
              <div class="text-caption text-medium-emphasis">{{ t('mh.stats.usage.devicesViewed') }}</div>
              <div class="text-h6">{{ devicesViewed }}</div>
            </v-col>
          </v-row>

          <v-divider class="my-3" />

          <div class="text-subtitle-1 mb-1">{{ t('mh.stats.usage.screensViewed') }}</div>
          <p class="text-caption text-medium-emphasis mb-2">
            {{ t('mh.stats.usage.screensViewedHint') }}
          </p>
          <usage-timeline
            :windows="detail.viewing ?? []"
            :from="windowFrom"
            :to="windowTo"
            :show-org="scope === 'platform'"
            :watchers-complete="detail.watchers_complete !== false"
          />

          <template v-if="(detail.tunnels ?? []).length">
            <v-divider class="my-4" />
            <div class="text-subtitle-1 mb-2">{{ t('mh.stats.usage.tunnelSessions') }}</div>
            <v-table density="compact" class="table-stack-xs table-stack-xs--compact">
              <thead>
                <tr>
                  <th>{{ t('mh.stats.usage.col.targetDevice') }}</th>
                  <th v-if="scope === 'platform'">{{ t('mh.stats.usage.col.org') }}</th>
                  <th>{{ t('mh.stats.usage.col.from') }}</th>
                  <th>{{ t('mh.stats.usage.col.until') }}</th>
                  <th class="text-right">{{ t('mh.stats.usage.col.duration') }}</th>
                  <th class="text-right">{{ t('mh.stats.usage.col.traffic') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="(tun, i) in detail.tunnels" :key="i">
                  <td class="font-weight-medium">{{ tun.agent_display_name || tun.agent_name || tun.agent_id?.slice(-6) || '—' }}</td>
                  <td v-if="scope === 'platform'" :data-label="t('mh.stats.usage.col.org')">{{ tun.tenant_name || '—' }}</td>
                  <td :data-label="t('mh.stats.usage.col.from')">{{ fmtTime(tun.started_at) }}</td>
                  <td :data-label="t('mh.stats.usage.col.until')">{{ fmtTime(tun.ended_at) }}</td>
                  <td :data-label="t('mh.stats.usage.col.duration')" class="text-right">{{ fmtDuration(tun.seconds) }}</td>
                  <td :data-label="t('mh.stats.usage.col.traffic')" class="text-right" :class="{ 'text-medium-emphasis': !tun.bytes_known }">
                    {{ tun.bytes_known ? fmtBytes(tun.bytes ?? 0) : '—' }}
                  </td>
                </tr>
              </tbody>
            </v-table>
          </template>

          <v-alert v-if="detail.truncated" type="warning" variant="tonal" density="compact" class="mt-3">
            {{ t('mh.stats.usage.truncated') }}
          </v-alert>
        </v-card-text>
      </v-card>
      <v-card v-else>
        <v-card-text class="py-8 text-center">
          <v-progress-circular indeterminate />
        </v-card-text>
      </v-card>
    </v-dialog>
  </div>
</template>

<script setup lang="ts">
// Per-user usage for one org (`scope="org"`) or the whole platform
// (`scope="platform"`). The two differ only in which endpoint answers and
// whether the org column/lane-subtitle is shown, so they share this panel.
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useDisplay } from 'vuetify'
import UsageTable from './UsageTable.vue'
import UsageTimeline from './UsageTimeline.vue'
import { useStatsStore } from '@/stores/stats'
import type { UsagePayload, UsageDetailPayload } from '@/stores/stats'
import { formatBytes, formatMinutes, formatDuration } from '@/utils/format'

const props = defineProps<{
  scope: 'org' | 'platform'
  range: string
  /** Required for org scope; narrows the platform view when set. */
  tenantId?: string
}>()

const { t, locale } = useI18n()
const statsStore = useStatsStore()
const { xs } = useDisplay()
const payload = ref<UsagePayload | null>(null)
const detail = ref<UsageDetailPayload | null>(null)
const loading = ref(false)
const dialog = ref(false)
const selected = ref<string | null>(null)

const fmtBytes = formatBytes
const fmtMinutes = formatMinutes
const fmtDuration = formatDuration
const timeFmt = computed(
  () =>
    new Intl.DateTimeFormat(String(locale.value), {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    }),
)
function fmtTime(unixSecs: number): string {
  return timeFmt.value.format(new Date(unixSecs * 1000))
}

const emptyText = computed(() =>
  props.scope === 'platform'
    ? t('mh.stats.usage.emptyPlatform')
    : t('mh.stats.usage.emptyOrg'),
)

// Range → window bounds for the timeline. Mirrors range_spec() server-side;
// keeping it client-side avoids a round-trip just to learn the floor.
const RANGE_SECS: Record<string, number> = {
  '24h': 86_400,
  '7d': 7 * 86_400,
  '30d': 30 * 86_400,
  '1y': 365 * 86_400,
}
const windowTo = ref(Math.floor(Date.now() / 1000))
const windowFrom = computed(() => windowTo.value - (RANGE_SECS[props.range] ?? 86_400))

const devicesViewed = computed(() => {
  const ids = new Set((detail.value?.viewing ?? []).map((v) => v.agent_id))
  return ids.size
})

async function load() {
  if (props.scope === 'org' && !props.tenantId) return
  loading.value = true
  try {
    payload.value =
      props.scope === 'org'
        ? await statsStore.fetchTenantUsage(props.tenantId as string, props.range)
        : await statsStore.fetchAdminUsage(props.range, props.tenantId)
  } catch {
    payload.value = null
  } finally {
    loading.value = false
  }
}

async function openUser(userId: string) {
  selected.value = userId
  detail.value = null
  dialog.value = true
  // Freeze the window at open time so the bars don't shift under the cursor.
  windowTo.value = Math.floor(Date.now() / 1000)
  try {
    detail.value =
      props.scope === 'org'
        ? await statsStore.fetchTenantUsageDetail(props.tenantId as string, userId, props.range)
        : await statsStore.fetchAdminUsageDetail(userId, props.range, props.tenantId)
  } catch {
    dialog.value = false
  }
}

watch(
  () => [props.range, props.tenantId, props.scope],
  () => {
    windowTo.value = Math.floor(Date.now() / 1000)
    load()
    // A range change invalidates the open detail; refetch it in place.
    if (dialog.value && selected.value) openUser(selected.value)
  },
  { immediate: true },
)

defineExpose({ reload: load })
</script>
