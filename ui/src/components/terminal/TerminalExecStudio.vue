<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="d-flex flex-column ga-3" data-testid="web-exec-studio">
    <v-row dense>
      <v-col cols="12" lg="5">
        <v-card variant="outlined" class="pa-3 rounded-lg h-100">
          <div class="d-flex align-center justify-space-between mb-2">
            <span class="text-subtitle-2 font-weight-bold">{{ t('mh.terminal.targets') }}</span>
            <v-chip size="x-small" color="primary" variant="tonal">
              {{ selectedHostIds.length }} {{ t('mh.terminal.selected') }}
            </v-chip>
          </div>
          <div class="d-flex flex-wrap ga-1 mb-2">
            <v-chip
              v-for="tag in availableTags"
              :key="tag"
              size="x-small"
              variant="tonal"
              @click="selectTag(tag)"
            >
              @{{ tag }}
            </v-chip>
          </div>
          <div class="d-flex flex-wrap ga-2">
            <v-chip
              v-for="host in hostChoices"
              :key="host.id"
              size="small"
              :color="selectedHostIds.includes(host.id) ? 'primary' : undefined"
              :variant="selectedHostIds.includes(host.id) ? 'flat' : 'outlined'"
              @click="toggleHost(host.id)"
            >
              {{ host.name }}
            </v-chip>
          </div>
        </v-card>
      </v-col>

      <v-col cols="12" lg="7">
        <v-card variant="outlined" class="pa-3 rounded-lg">
          <div class="d-flex flex-wrap align-center justify-space-between ga-2 mb-2">
            <div class="d-flex align-center ga-2">
              <span class="text-subtitle-2 font-weight-bold">{{ t('mh.terminal.execEditor') }}</span>
              <v-chip size="x-small" color="primary" variant="tonal" class="font-mono">
                {{ execMode }}
              </v-chip>
            </div>
            <div class="d-flex ga-2">
              <v-btn size="x-small" variant="tonal" prepend-icon="mdi-bookmark-outline" @click="snippetsOpen = true">
                {{ t('mh.terminal.snippets') }} ({{ snippets.length }})
              </v-btn>
              <v-btn
                v-if="snippets[0]"
                size="x-small"
                variant="outlined"
                prepend-icon="mdi-tune"
                @click="openParamDialog(snippets[0])"
              >
                {{ t('mh.terminal.fillParams') }}
              </v-btn>
            </div>
          </div>

          <v-textarea
            v-model="commandText"
            rows="2"
            density="compact"
            variant="outlined"
            hide-details
            class="mb-2 font-mono"
            :placeholder="t('mh.terminal.commandPlaceholder')"
            @update:model-value="onCommandEdited"
          />

          <div
            v-if="stagedSnippetDraft && Object.keys(stagedSnippetDraft.secret_params).length > 0"
            class="d-flex align-center justify-space-between ga-2 mb-2 px-2 py-1 rounded bg-surface-variant text-caption"
            data-testid="web-staged-secret-draft"
          >
            <span>
              Snippet <strong>{{ stagedSnippetDraft.snippet_name }}</strong> staged with
              {{ Object.keys(stagedSnippetDraft.secret_params).length }} encrypted secret param(s) (preview redacted).
            </span>
            <v-btn
              size="x-small"
              variant="text"
              data-testid="web-clear-staged-draft-btn"
              @click="clearStagedDraft"
            >
              Clear
            </v-btn>
          </div>

          <v-alert
            v-if="redactedValidationError"
            type="warning"
            variant="tonal"
            density="compact"
            class="mb-2"
            data-testid="web-exec-redacted-alert"
          >
            {{ redactedValidationError }}
          </v-alert>

          <div class="d-flex flex-wrap align-center justify-space-between ga-2">
            <v-btn-toggle v-model="execMode" density="compact" mandatory color="primary">
              <v-btn value="Argv" size="x-small">Argv</v-btn>
              <v-btn value="ShellTyped" size="x-small">ShellTyped</v-btn>
              <v-btn value="RawShellTemplate" size="x-small">RawShell</v-btn>
            </v-btn-toggle>
            <v-btn
              color="primary"
              size="small"
              prepend-icon="mdi-play"
              :disabled="selectedHostIds.length === 0 || !commandText.trim()"
              data-testid="web-exec-run-btn"
              @click="submitRun"
            >
              {{ t('mh.terminal.runHosts', { count: selectedHostIds.length }) }}
            </v-btn>
          </div>
        </v-card>
      </v-col>
    </v-row>

    <v-alert
      v-if="hasSecretExpired"
      type="error"
      variant="tonal"
      density="compact"
      data-testid="web-secret-expired-alert"
    >
      {{ t('mh.terminal.secretExpiredNotice') }}
    </v-alert>

    <!-- Live Streaming Split Matrix -->
    <v-row v-if="activeJob" dense data-testid="web-exec-matrix">
      <v-col cols="12" md="5" lg="4">
        <v-card variant="outlined" class="rounded-lg overflow-hidden">
          <div class="d-flex flex-wrap align-center justify-space-between ga-1 pa-3 border-b">
            <span class="text-body-2 font-weight-bold text-truncate">{{ activeJob.title }}</span>
            <div class="d-flex ga-1">
              <v-btn size="x-small" variant="tonal" @click="$emit('rerun-job', activeJob.job_id, false)">
                {{ t('mh.terminal.rerunFailed') }}
              </v-btn>
              <v-btn size="x-small" variant="outlined" @click="$emit('rerun-job', activeJob.job_id, true)">
                {{ t('mh.terminal.rerunUnknown') }}
              </v-btn>
            </div>
          </div>
          <v-list density="compact" nav class="pa-2">
            <v-list-item
              v-for="run in activeJob.runs"
              :key="run.attempt_id"
              :active="activeRun?.attempt_id === run.attempt_id"
              rounded="lg"
              @click="selectedAttemptId = run.attempt_id"
            >
              <v-list-item-title class="text-body-2 font-weight-medium">
                {{ run.device_name }}
              </v-list-item-title>
              <v-list-item-subtitle class="text-caption font-mono">
                {{ run.exit_code !== null ? `exit ${run.exit_code}` : 'exit —' }} · {{ run.containment_status }}
              </v-list-item-subtitle>
              <template #append>
                <v-chip size="x-small" :color="runStatusColor(run.status)" variant="tonal">
                  {{ run.status }}
                </v-chip>
              </template>
            </v-list-item>
          </v-list>
        </v-card>
      </v-col>

      <v-col cols="12" md="7" lg="8">
        <v-theme-provider theme="dark">
          <div
            class="rounded-lg overflow-hidden"
            style="background: #111216; color: #e5e7eb; border: 1px solid rgba(128, 128, 140, 0.28)"
          >
            <div class="d-flex align-center justify-space-between pa-3" style="background: #18191f; border-bottom: 1px solid rgba(255,255,255,0.08)">
              <span class="text-body-2 font-weight-bold text-white">{{ activeRun?.device_name || '—' }}</span>
              <v-btn-toggle v-model="streamFilter" density="compact" mandatory color="primary">
                <v-btn value="all" size="x-small">all</v-btn>
                <v-btn value="stdout" size="x-small">stdout</v-btn>
                <v-btn value="stderr" size="x-small">stderr</v-btn>
              </v-btn-toggle>
            </div>
            <div class="pa-3 font-mono text-caption" style="min-height: 220px; max-height: 320px; overflow-y: auto; background: #111216">
              <div
                v-for="(chunk, idx) in filteredChunks"
                :key="idx"
                :style="{ color: chunk.stream === 'stderr' ? '#fda4af' : '#a7f3d0', whiteSpace: 'pre-wrap' }"
              >
                [{{ chunk.stream }}] {{ chunk.text }}
              </div>
            </div>
          </div>
        </v-theme-provider>
      </v-col>
    </v-row>

    <!-- Historical Execution Jobs List (Board C P1 #4) -->
    <v-card v-if="jobs.length > 0" variant="outlined" class="rounded-lg overflow-hidden" data-testid="web-exec-history-list">
      <div class="d-flex align-center justify-space-between pa-3 border-b">
        <span class="text-subtitle-2 font-weight-bold">
          {{ t('mh.terminal.execHistory') }} ({{ jobs.length }})
        </span>
      </div>
      <v-list density="compact" nav class="pa-2" style="max-height: 220px; overflow-y: auto">
        <v-list-item
          v-for="job in jobs"
          :key="job.job_id"
          :active="activeJob?.job_id === job.job_id"
          rounded="lg"
          :data-testid="`web-exec-history-item-${job.job_id}`"
          @click="selectHistoricalJob(job)"
        >
          <v-list-item-title class="text-body-2 font-weight-medium">
            {{ job.title || job.command_preview || job.job_id.slice(0, 8) }}
          </v-list-item-title>
          <v-list-item-subtitle class="text-caption font-mono">
            {{ job.command_preview }} · {{ job.execution_mode }} · {{ formatJobTime(job.created_at_ms) }}
          </v-list-item-subtitle>
          <template #append>
            <v-chip size="x-small" variant="tonal" color="primary" class="font-mono">
              {{ job.runs.filter((r) => r.status === 'succeeded').length }}/{{ job.runs.length }} ok
            </v-chip>
          </template>
        </v-list-item>
      </v-list>
    </v-card>

    <!-- Snippets Drawer -->
    <v-navigation-drawer v-model="snippetsOpen" location="right" temporary width="420">
      <div class="pa-4 d-flex flex-column ga-3">
        <div class="d-flex align-center justify-space-between">
          <span class="text-subtitle-1 font-weight-bold">{{ t('mh.terminal.snippets') }}</span>
          <v-btn icon="mdi-close" size="small" variant="text" @click="snippetsOpen = false" />
        </div>
        <v-card v-for="snip in snippets" :key="snip.id" variant="outlined" class="pa-3">
          <div class="d-flex align-center justify-space-between mb-1">
            <span class="text-body-2 font-weight-bold">{{ snip.name }}</span>
            <v-chip size="x-small" color="primary" variant="tonal">{{ snip.execution_mode }}</v-chip>
          </div>
          <div class="text-caption text-medium-emphasis mb-2">{{ snip.description }}</div>
          <pre class="pa-2 rounded bg-surface-variant text-caption font-mono mb-2" style="overflow-x: auto">{{ snip.command_template }}</pre>
          <v-btn size="x-small" color="primary" variant="tonal" @click="openParamDialog(snip)">
            {{ t('mh.terminal.fillParams') }}
          </v-btn>
        </v-card>
      </div>
    </v-navigation-drawer>

    <!-- Typed {{param}} Modal with Secret Redaction Badge -->
    <v-dialog v-model="paramDialogOpen" max-width="480">
      <v-card v-if="paramSnippet">
        <v-card-title>{{ paramSnippet.name }}</v-card-title>
        <v-card-text class="d-flex flex-column ga-3">
          <v-chip
            v-if="paramSnippet.params.some((p) => p.param_type === 'secret')"
            size="small"
            color="warning"
            variant="tonal"
            prepend-icon="mdi-key-variant"
            data-testid="web-secret-redaction-chip"
          >
            {{ t('mh.terminal.secretRedactedBadge') }}
          </v-chip>
          <v-alert
            v-if="paramError"
            type="warning"
            variant="tonal"
            density="compact"
            data-testid="web-param-validation-error"
          >
            {{ paramError }}
          </v-alert>
          <div v-for="p in paramSnippet.params" :key="p.name">
            <v-select
              v-if="p.param_type === 'enum' && p.enum_options"
              v-model="paramValues[p.name]"
              :label="`${p.label} ({{${p.name}}})`"
              :items="p.enum_options"
              density="compact"
              variant="outlined"
              hide-details
            />
            <v-text-field
              v-else
              v-model="paramValues[p.name]"
              :label="`${p.label} ({{${p.name}}})`"
              :type="p.param_type === 'secret' ? 'password' : p.param_type === 'integer' ? 'number' : 'text'"
              density="compact"
              variant="outlined"
              hide-details
            />
          </div>
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="paramSnippet = null">{{ t('common.cancel') }}</v-btn>
          <v-btn color="primary" variant="flat" @click="applyParams">{{ t('common.apply') }}</v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { WebExecJob, WebExecRunStatus, WebExecSnippet, WebSnippetMode, WebTerminalSession } from '@/api/terminal'

const props = defineProps<{
  sessions: WebTerminalSession[]
  jobs: WebExecJob[]
  snippets: WebExecSnippet[]
}>()

const emit = defineEmits<{
  (
    e: 'run-job',
    payload: {
      title?: string
      target_agent_ids: string[]
      command: string
      execution_mode: WebSnippetMode
      snippet_id?: string | null
      public_params?: Record<string, string>
      secret_params?: Record<string, string>
      timeout_secs?: number
    },
  ): void
  (e: 'rerun-job', jobId: string, includeUnknown: boolean): void
  (e: 'select-job', jobId: string): void
}>()

const { t } = useI18n()
const commandText = ref('uname -a && uptime')
const execMode = ref<WebSnippetMode>('ShellTyped')
const selectedHostIds = ref<string[]>([])
const selectedJobId = ref<string | null>(null)
const selectedAttemptId = ref<string | null>(null)
const streamFilter = ref<'all' | 'stdout' | 'stderr'>('all')
const snippetsOpen = ref(false)
const paramSnippet = ref<WebExecSnippet | null>(null)
const paramValues = ref<Record<string, string>>({})
const paramError = ref<string | null>(null)
const redactedValidationError = ref<string | null>(null)
// Board C P2 #1 / #7: keep display preview (`[REDACTED]`) strictly separate from execution payload
// so entered secrets pass cleanly in `secret_params` without ever submitting literal `[REDACTED]`!
const stagedSnippetDraft = ref<{
  snippet_id: string
  snippet_name: string
  command_template: string
  display_preview: string
  execution_mode: WebSnippetMode
  public_params: Record<string, string>
  secret_params: Record<string, string>
  required_secret_names: string[]
  timeout_secs: number
} | null>(null)

const paramDialogOpen = computed({
  get: () => Boolean(paramSnippet.value),
  set: (v: boolean) => {
    if (!v) paramSnippet.value = null
  },
})

const hostChoices = computed(() => {
  const seen = new Map<string, { id: string; name: string; tags: string[] }>()
  for (const s of props.sessions) {
    if (!seen.has(s.agent_id)) {
      seen.set(s.agent_id, { id: s.agent_id, name: s.device_name, tags: s.tags })
    }
  }
  return Array.from(seen.values())
})

const availableTags = computed(() => {
  const set = new Set<string>()
  for (const h of hostChoices.value) h.tags.forEach((t) => set.add(t))
  return Array.from(set)
})

watch(
  hostChoices,
  (hosts) => {
    if (selectedHostIds.value.length === 0 && hosts.length > 0) {
      selectedHostIds.value = hosts.slice(0, 3).map((h) => h.id)
    }
  },
  { immediate: true },
)

const activeJob = computed(() => {
  if (selectedJobId.value) {
    return props.jobs.find((j) => j.job_id === selectedJobId.value) ?? props.jobs[0] ?? null
  }
  return props.jobs[0] ?? null
})

watch(
  () => activeJob.value?.job_id ?? null,
  (jobId) => {
    if (jobId) {
      emit('select-job', jobId)
    }
  },
  { immediate: true },
)

function selectHistoricalJob(job: WebExecJob) {
  selectedJobId.value = job.job_id
  selectedAttemptId.value = job.runs[0]?.attempt_id ?? null
  emit('select-job', job.job_id)
}

function formatJobTime(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return '—'
  try {
    return new Date(ms).toLocaleTimeString()
  } catch {
    return '—'
  }
}

const activeRun = computed(() => {
  if (!activeJob.value) return null
  return (
    activeJob.value.runs.find((r) => r.attempt_id === selectedAttemptId.value) ??
    activeJob.value.runs[0] ??
    null
  )
})

const filteredChunks = computed(() => {
  if (!activeRun.value) return []
  return activeRun.value.chunks.filter((c) => streamFilter.value === 'all' || c.stream === streamFilter.value)
})

const hasSecretExpired = computed(() =>
  Boolean(activeJob.value?.runs.some((r) => r.status === 'secret_expired')),
)

function toggleHost(id: string) {
  selectedHostIds.value = selectedHostIds.value.includes(id)
    ? selectedHostIds.value.filter((x) => x !== id)
    : [...selectedHostIds.value, id]
}

function selectTag(tag: string) {
  const ids = hostChoices.value.filter((h) => h.tags.includes(tag)).map((h) => h.id)
  selectedHostIds.value = Array.from(new Set([...selectedHostIds.value, ...ids]))
}

function clearStagedDraft() {
  const prevPreview = stagedSnippetDraft.value?.display_preview
  stagedSnippetDraft.value = null
  redactedValidationError.value = null
  if (
    commandText.value === prevPreview ||
    commandText.value.includes('[REDACTED]')
  ) {
    commandText.value = ''
  }
}

function onCommandEdited(next: string) {
  redactedValidationError.value = null
  if (stagedSnippetDraft.value && next !== stagedSnippetDraft.value.display_preview) {
    stagedSnippetDraft.value = null
  }
  if (!stagedSnippetDraft.value && next.includes('[REDACTED]')) {
    redactedValidationError.value =
      'Redacted preview is not executable. Clear [REDACTED] or re-enter fresh secret parameters before running.'
  }
}

function submitRun() {
  redactedValidationError.value = null
  const draft = stagedSnippetDraft.value
  if (draft && commandText.value === draft.display_preview) {
    const missingSecret = draft.required_secret_names.find((name) => {
      const val = draft.secret_params[name]
      return !val || val.includes('[REDACTED]')
    })
    if (missingSecret) {
      redactedValidationError.value = `Fresh secret value required for "${missingSecret}" before running.`
      return
    }
    emit('run-job', {
      title: draft.snippet_name,
      target_agent_ids: selectedHostIds.value,
      command: draft.command_template,
      execution_mode: execMode.value,
      snippet_id: draft.snippet_id,
      public_params: { ...draft.public_params },
      secret_params: { ...draft.secret_params },
      timeout_secs: draft.timeout_secs,
    })
    // Immediately clear both secret values and redacted preview so repeat clicks
    // can NEVER submit literal `[REDACTED]`!
    stagedSnippetDraft.value = null
    if (draft.required_secret_names.length > 0 || commandText.value.includes('[REDACTED]')) {
      commandText.value = ''
    }
    return
  }

  const trimmed = commandText.value.trim()
  if (!trimmed) return
  if (trimmed.includes('[REDACTED]')) {
    redactedValidationError.value =
      'Cannot execute literal [REDACTED] placeholder. Re-enter fresh secret parameters before running.'
    return
  }
  emit('run-job', {
    target_agent_ids: selectedHostIds.value,
    command: trimmed,
    execution_mode: execMode.value,
  })
}

function openParamDialog(snip: WebExecSnippet) {
  snippetsOpen.value = false
  paramError.value = null
  paramSnippet.value = snip
  const next: Record<string, string> = {}
  for (const p of snip.params) {
    next[p.name] = p.param_type === 'secret' ? '' : (p.default_value ?? (p.enum_options?.[0] ?? ''))
  }
  paramValues.value = next
}

function applyParams() {
  if (!paramSnippet.value) return
  const snip = paramSnippet.value
  paramError.value = null
  let preview = snip.command_template
  const publicParams: Record<string, string> = {}
  const secretParams: Record<string, string> = {}
  const requiredSecretNames: string[] = []
  for (const p of snip.params) {
    const val = paramValues.value[p.name] ?? ''
    if (p.param_type === 'secret') {
      requiredSecretNames.push(p.name)
      if ((p.required && !val.trim()) || val.includes('[REDACTED]')) {
        paramError.value = `Fresh secret value is required for "${p.label || p.name}".`
        return
      }
      if (val) secretParams[p.name] = val
      preview = preview.replaceAll(`{{${p.name}}}`, '[REDACTED]')
    } else {
      publicParams[p.name] = val
      preview = preview.replaceAll(`{{${p.name}}}`, val)
    }
  }
  stagedSnippetDraft.value = {
    snippet_id: snip.id,
    snippet_name: snip.name,
    command_template: snip.command_template,
    display_preview: preview,
    execution_mode: snip.execution_mode,
    public_params: publicParams,
    secret_params: secretParams,
    required_secret_names: requiredSecretNames,
    timeout_secs: snip.timeout_secs,
  }
  commandText.value = preview
  execMode.value = snip.execution_mode
  redactedValidationError.value = null
  paramValues.value = {}
  paramSnippet.value = null
}

function runStatusColor(st: WebExecRunStatus): string {
  if (st === 'succeeded') return 'success'
  if (st === 'failed' || st === 'secret_expired') return 'error'
  if (st === 'timed_out' || st === 'unknown') return 'warning'
  if (st === 'running') return 'primary'
  return 'default'
}
</script>
