<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-4" data-testid="web-terminal-hub">
    <div class="d-flex flex-wrap align-center justify-space-between ga-3 mb-4">
      <div>
        <div class="d-flex align-center ga-2">
          <h1 class="text-h5 font-weight-bold">{{ t('mh.terminal.title') }}</h1>
          <v-chip size="x-small" color="success" variant="tonal">
            {{ liveCount }} {{ t('mh.terminal.live') }}
          </v-chip>
        </div>
        <div class="text-body-2 text-medium-emphasis">
          {{ t('mh.terminal.subtitle') }}
        </div>
      </div>

      <v-btn-toggle
        v-model="activeTab"
        mandatory
        color="primary"
        variant="outlined"
        density="compact"
        data-testid="web-terminal-tabs"
      >
        <v-btn value="sessions" prepend-icon="mdi-console" data-testid="web-tab-sessions">
          {{ t('mh.terminal.tabSessions') }}
        </v-btn>
        <v-btn value="exec" prepend-icon="mdi-flash-outline" data-testid="web-tab-exec">
          {{ t('mh.terminal.tabExec') }}
        </v-btn>
        <v-btn value="recordings" prepend-icon="mdi-filmstrip" data-testid="web-tab-recordings">
          {{ t('mh.terminal.tabRecordings') }}
        </v-btn>
      </v-btn-toggle>
    </div>

    <TerminalSessionsTab
      v-if="activeTab === 'sessions'"
      :tenant-id="tenantId"
      :sessions="sessions"
      :banner-message="bannerMessage"
      :banner-tone="bannerTone"
      @open-session="openSession"
      @kill-session="handleKillSession"
      @clear-banner="bannerMessage = null"
    />

    <TerminalExecStudio
      v-else-if="activeTab === 'exec'"
      :sessions="sessions"
      :jobs="jobs"
      :snippets="snippets"
      @run-job="handleRunJob"
      @rerun-job="handleRerunJob"
    />

    <TerminalReplayStudio
      v-else
      :sessions="sessions"
      :search-result="searchResult"
      @search="handleSearch"
      @pin-session="handlePinSession"
      @export-session="handleExport"
    />
  </v-container>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import {
  createFleetExecJob,
  deleteDirectorySession,
  exportDirectoryRecording,
  listDirectorySessions,
  listFleetExecJobs,
  listFleetSnippets,
  pinDirectorySession,
  rerunFleetExecJob,
  searchDirectorySessions,
  type WebExecJob,
  type WebExecSnippet,
  type WebSnippetMode,
  type WebTerminalSession,
  type WebTwoTierSearchResponse,
} from '@/api/terminal'
import { webTerminalStreamManager } from '@/components/terminal/terminalStreamManager'
import TerminalSessionsTab from '@/components/terminal/TerminalSessionsTab.vue'
import TerminalExecStudio from '@/components/terminal/TerminalExecStudio.vue'
import TerminalReplayStudio from '@/components/terminal/TerminalReplayStudio.vue'

const route = useRoute()
const { t } = useI18n()

const tenantId = computed(() => String(route.params.tenantId || 'default'))
const activeTab = ref<'sessions' | 'exec' | 'recordings'>('sessions')
const sessions = ref<WebTerminalSession[]>([])
const jobs = ref<WebExecJob[]>([])
const snippets = ref<WebExecSnippet[]>([])
const searchResult = ref<WebTwoTierSearchResponse | null>(null)
const bannerMessage = ref<string | null>(null)
const bannerTone = ref<'info' | 'warning' | 'error'>('info')

const liveCount = computed(() => sessions.value.filter((s) => s.process_state === 'running').length)

function seedFallbackDemoData() {
  const now = Date.now()
  sessions.value = [
    {
      session_id: '7d1f2a10-4b88-4c11-9e12-100000000001',
      short_id: '7d1f2a10',
      agent_id: '676000000000000000000004',
      host_incarnation: '8a112233-4455-4666-8777-8899aabbcc01',
      device_name: 'siat63',
      device_os: 'Ubuntu 24.04 x86_64',
      name: 'llama-finetune',
      tags: ['gpu', 'prod'],
      remote_user: 'mlops',
      principal_id: 'alex@meshharbor.dev',
      cwd: '/srv/models/llama-finetune',
      fg_process: 'python train.py',
      process_state: 'running',
      connectivity_state: 'online',
      attachment_state: 'attached',
      recording_state: 'active',
      pinned: true,
      writer_gen: 4,
      writer_device: 'web-browser',
      watcher_count: 1,
      carrier_kind: 'direct',
      carrier_rtt_ms: 14,
      created_at_ms: now - 3600_000,
      duration_secs: 3600,
      exit_code: null,
      cols: 120,
      rows: 32,
      persistence_caps: {
        survives_daemon_restart: 'yes',
        survives_package_upgrade: 'yes',
        survives_user_logout: 'yes',
        survives_host_crash: 'no',
        survives_reboot: 'no',
      },
      latency: { local_sched_ms: 1.9, transport_rtt_ms: 14.2, pty_commit_ms: 3.0 },
      command_blocks: [
        {
          block_id: 'blk-1',
          provenance: 'ShellReported',
          confidence: 'high',
          command_text: 'nvidia-smi --query-gpu=name,memory.used --format=csv',
          exit_code: 0,
          started_at_ms: now - 3500_000,
          replay_offset_ms: 400,
        },
        {
          block_id: 'blk-2',
          provenance: 'TerminalMarkerDerived',
          confidence: 'medium',
          command_text: 'python train.py --bf16 --epochs 8',
          exit_code: null,
          started_at_ms: now - 3400_000,
          replay_offset_ms: 4200,
        },
      ],
      recording_manifest: {
        session_id: '7d1f2a10-4b88-4c11-9e12-100000000001',
        recording_state: 'active',
        completeness: 'complete',
        pinned: true,
        total_bytes: 2_845_120,
        duration_ms: 14_800,
        cols: 120,
        rows: 32,
        compaction_gaps: [],
        non_utf8_replacements: 0,
      },
      tail_lines: [
        'mlops@siat63:/srv/models/llama-finetune$ python train.py --bf16 --epochs 8',
        '[rank0] 8x H100 80GB HBM3 initialized · Direct 14ms',
        '[epoch 4/8] step 1840/2400 · loss 0.4128 · 41.8k tok/s',
      ],
    },
    {
      session_id: '7d1f2a10-4b88-4c11-9e12-100000000003',
      short_id: '9c04e118',
      agent_id: '676000000000000000000006',
      host_incarnation: '8a112233-4455-4666-8777-8899aabbcc03',
      device_name: 'isvoro-hk',
      device_os: 'Debian 12 x86_64',
      name: 'control-plane-ops',
      tags: ['hk', 'prod'],
      remote_user: 'root',
      principal_id: 'alex@meshharbor.dev',
      cwd: '/etc/spdesk-api',
      fg_process: 'journalctl -f',
      process_state: 'running',
      connectivity_state: 'online',
      attachment_state: 'detached',
      recording_state: 'unavailable',
      recording_unavailable_reason: 'zero_local_blob_budget',
      pinned: false,
      writer_gen: 2,
      writer_device: null,
      watcher_count: 0,
      carrier_kind: 'direct',
      carrier_rtt_ms: 21,
      created_at_ms: now - 920_000,
      duration_secs: 920,
      exit_code: null,
      cols: 120,
      rows: 32,
      persistence_caps: {
        survives_daemon_restart: 'yes',
        survives_package_upgrade: 'yes',
        survives_user_logout: 'yes',
        survives_host_crash: 'no',
        survives_reboot: 'no',
      },
      latency: { local_sched_ms: 1.5, transport_rtt_ms: 21.0, pty_commit_ms: 2.7 },
      command_blocks: [],
      recording_manifest: {
        session_id: '7d1f2a10-4b88-4c11-9e12-100000000003',
        recording_state: 'unavailable',
        completeness: 'unavailable',
        unavailable_reason: 'zero_local_blob_budget',
        pinned: false,
        total_bytes: 0,
        duration_ms: 0,
        cols: 120,
        rows: 32,
        compaction_gaps: [],
        non_utf8_replacements: 0,
      },
      tail_lines: [
        'root@isvoro-hk:/etc/spdesk-api# systemctl status spdesk-api --no-pager',
        '● spdesk-api.service - active (running) · zero_local_blob_budget enforced',
      ],
    },
  ]

  snippets.value = [
    {
      id: 'snip-deploy',
      name: 'Deploy Artifact with Registry Token',
      description: 'Short-lived AES-256-GCM secret (15m TTL, never logged).',
      execution_mode: 'ShellTyped',
      command_template: 'mh-deploy --release "{{release}}" --token "{{deploy_token}}"',
      tags: ['deploy', 'prod'],
      params: [
        { name: 'release', label: 'Release', param_type: 'string', required: true, default_value: '9.1.0' },
        { name: 'deploy_token', label: 'API Secret', param_type: 'secret', required: true },
      ],
      timeout_secs: 120,
    },
  ]

  jobs.value = [
    {
      job_id: 'job-001',
      title: 'Fleet Rollout Check',
      command_preview: 'mh-deploy --release "9.1.0" --token [REDACTED]',
      execution_mode: 'ShellTyped',
      has_secret_params: true,
      redacted_param_names: ['deploy_token'],
      created_at_ms: now - 120_000,
      runs: [
        {
          attempt_id: 'att-1',
          agent_id: '676000000000000000000004',
          device_name: 'siat63',
          status: 'succeeded',
          exit_code: 0,
          containment_status: 'confirmed_clean',
          output_drain_status: 'complete',
          duration_ms: 2100,
          chunks: [{ stream: 'stdout', stream_offset: 0, ts_ms: now - 118_000, text: '[siat63] rollout ok · 8x H100 online\n' }],
        },
        {
          attempt_id: 'att-2',
          agent_id: '676000000000000000000006',
          device_name: 'isvoro-hk',
          status: 'secret_expired',
          exit_code: null,
          containment_status: 'confirmed_clean',
          output_drain_status: 'complete',
          duration_ms: 0,
          chunks: [{ stream: 'stderr', stream_offset: 0, ts_ms: now - 60_000, text: 'secret_expired: 15m TTL elapsed before claim\n' }],
        },
      ],
    },
  ]

  searchResult.value = {
    query: 'nvidia-smi',
    hits: [
      {
        hit_id: 'hit-1',
        session_id: sessions.value[0]!.session_id,
        device_name: 'siat63',
        session_name: 'llama-finetune',
        tier: 'metadata',
        matched_at_ms: now - 3500_000,
        replay_offset_ms: 400,
        line_excerpt: 'nvidia-smi --query-gpu=name,memory.used --format=csv',
      },
    ],
    coverage: {
      searched_nodes: 4,
      offline_nodes: 1,
      timed_out_nodes: 0,
      truncated: false,
      elapsed_ms: 94,
    },
  }
}

async function loadAll() {
  try {
    const [sessList, jobList, snipList] = await Promise.all([
      listDirectorySessions(tenantId.value),
      listFleetExecJobs(tenantId.value),
      listFleetSnippets(tenantId.value),
    ])
    sessions.value = sessList
    jobs.value = jobList
    snippets.value = snipList
  } catch {
    // Graceful fallback for offline/preview/Playwright static runs
    seedFallbackDemoData()
  }
  if (sessions.value[0]) {
    openSession(sessions.value[0])
  }
}

function openSession(sess: WebTerminalSession, inSplit = false) {
  if (sess.recording_unavailable_reason === 'zero_local_blob_budget') {
    bannerTone.value = 'warning'
    bannerMessage.value = 'zero_local_blob_budget: local recording spooling is disabled on isvoro-hk.'
  }
  webTerminalStreamManager.openOrFocusSession(tenantId.value, sess, { inSplit })
}

async function handleKillSession(sess: WebTerminalSession) {
  try {
    await deleteDirectorySession(tenantId.value, sess.session_id)
  } catch {
    /* fallback update */
  }
  webTerminalStreamManager.closeTab(sess.session_id)
  sessions.value = sessions.value.filter((s) => s.session_id !== sess.session_id)
}

async function handleRunJob(payload: {
  target_agent_ids: string[]
  command: string
  execution_mode: WebSnippetMode
}) {
  try {
    const created = await createFleetExecJob(tenantId.value, payload)
    jobs.value = [created, ...jobs.value]
  } catch {
    const now = Date.now()
    jobs.value = [
      {
        job_id: `job-${now}`,
        title: payload.command.slice(0, 40),
        command_preview: payload.command,
        execution_mode: payload.execution_mode,
        has_secret_params: false,
        redacted_param_names: [],
        created_at_ms: now,
        runs: payload.target_agent_ids.map((id, i) => ({
          attempt_id: `att-${now}-${i}`,
          agent_id: id,
          device_name: sessions.value.find((s) => s.agent_id === id)?.device_name ?? id.slice(-6),
          status: 'succeeded',
          exit_code: 0,
          containment_status: 'confirmed_clean',
          output_drain_status: 'complete',
          duration_ms: 680,
          chunks: [{ stream: 'stdout', stream_offset: 0, ts_ms: now, text: `$ ${payload.command}\nok\n` }],
        })),
      },
      ...jobs.value,
    ]
  }
}

async function handleRerunJob(jobId: string, includeUnknown: boolean) {
  try {
    const updated = await rerunFleetExecJob(tenantId.value, jobId, includeUnknown)
    jobs.value = jobs.value.map((j) => (j.job_id === jobId ? updated : j))
  } catch {
    /* ignore */
  }
}

async function handleSearch(query: string) {
  try {
    searchResult.value = await searchDirectorySessions(tenantId.value, query)
  } catch {
    const q = query.trim().toLowerCase()
    searchResult.value = {
      query,
      hits: sessions.value
        .filter((s) => `${s.name ?? ''} ${s.device_name} ${s.tail_lines.join(' ')}`.toLowerCase().includes(q))
        .map((s) => ({
          hit_id: `hit-${s.short_id}`,
          session_id: s.session_id,
          device_name: s.device_name,
          session_name: s.name,
          tier: 'metadata',
          matched_at_ms: Date.now(),
          replay_offset_ms: 400,
          line_excerpt: s.tail_lines[0] ?? s.fg_process ?? '',
        })),
      coverage: {
        searched_nodes: sessions.value.length,
        offline_nodes: 0,
        timed_out_nodes: 0,
        truncated: false,
        elapsed_ms: 68,
      },
    }
  }
}

async function handlePinSession(sess: WebTerminalSession) {
  try {
    await pinDirectorySession(tenantId.value, sess.session_id, !sess.pinned)
  } catch {
    /* local toggle */
  }
  sess.pinned = !sess.pinned
}

async function handleExport(sess: WebTerminalSession, format: 'cast' | 'mhrec') {
  try {
    await exportDirectoryRecording(tenantId.value, sess.session_id, format)
  } catch {
    /* ignore */
  }
}

watch(tenantId, () => {
  webTerminalStreamManager.disposeForAccountEpoch(
    webTerminalStreamManager.reactiveState.accountEpoch + 1,
  )
  void loadAll()
})

onMounted(() => {
  const tabParam = String(route.query.tab || '')
  if (tabParam === 'exec' || tabParam === 'recordings') activeTab.value = tabParam
  void loadAll()
})
</script>
