<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="d-flex flex-column ga-3" data-testid="web-replay-studio">
    <!-- Global Two-Tier Search + Coverage Footer -->
    <v-card variant="outlined" class="pa-3 rounded-lg">
      <div class="d-flex flex-wrap align-center ga-2 mb-2">
        <v-text-field
          v-model="searchQuery"
          density="compact"
          variant="outlined"
          hide-details
          prepend-inner-icon="mdi-magnify"
          :placeholder="t('mh.terminal.searchPlaceholder')"
          class="flex-grow-1"
          @keyup.enter="$emit('search', searchQuery)"
        />
        <v-btn color="primary" size="small" prepend-icon="mdi-magnify" @click="$emit('search', searchQuery)">
          {{ t('mh.terminal.twoTierSearch') }}
        </v-btn>
      </div>

      <div v-if="searchResult" class="d-flex flex-column ga-2">
        <v-list v-if="searchResult.hits.length > 0" density="compact" class="rounded border pa-1" style="max-height: 150px; overflow-y: auto">
          <v-list-item
            v-for="hit in searchResult.hits"
            :key="hit.hit_id"
            rounded="lg"
            :data-testid="`web-search-hit-${hit.hit_id}`"
            @click="jumpToHit(hit.session_id, hit.replay_offset_ms)"
          >
            <v-list-item-title class="text-body-2">
              <v-chip size="x-small" :color="hit.tier === 'metadata' ? 'primary' : 'success'" variant="tonal" class="mr-2">
                {{ hit.tier === 'metadata' ? 'Tier 1 · PG' : 'Tier 2 · Mesh' }}
              </v-chip>
              <strong>{{ hit.device_name }}</strong> · {{ hit.session_name || hit.session_id.slice(0, 8) }}
            </v-list-item-title>
            <v-list-item-subtitle class="font-mono text-caption">
              {{ hit.line_excerpt }}
            </v-list-item-subtitle>
          </v-list-item>
        </v-list>
        <div
          data-testid="web-search-coverage"
          class="d-flex flex-wrap justify-space-between text-caption font-mono pa-2 rounded bg-surface-variant"
        >
          <span>
            searched={{ searchResult.coverage.searched_nodes }} ·
            offline={{ searchResult.coverage.offline_nodes }} ·
            timed_out={{ searchResult.coverage.timed_out_nodes }} ·
            truncated={{ searchResult.coverage.truncated }}
          </span>
          <span>elapsed={{ searchResult.coverage.elapsed_ms }} ms</span>
        </div>
      </div>
    </v-card>

    <!-- Recordings List + Real Timed Replay Player (Board C P1 #15) -->
    <v-row dense>
      <v-col cols="12" md="4" lg="3">
        <v-card variant="outlined" class="rounded-lg overflow-hidden">
          <div class="pa-3 border-b text-subtitle-2 font-weight-bold">
            {{ t('mh.terminal.recordings') }}
          </div>
          <v-list density="compact" nav class="pa-2">
            <v-list-item
              v-for="sess in sessions"
              :key="sess.session_id"
              :active="selectedSessionId === sess.session_id"
              rounded="lg"
              @click="selectSession(sess.session_id)"
            >
              <v-list-item-title class="text-body-2 font-weight-medium">
                {{ sess.name || sess.short_id }}
              </v-list-item-title>
              <v-list-item-subtitle class="text-caption">
                {{ sess.device_name }} · {{ sess.recording_state }}
              </v-list-item-subtitle>
              <template #append>
                <v-chip size="x-small" :color="sess.recording_state === 'unavailable' ? 'warning' : 'success'" variant="tonal">
                  {{ sess.recording_state }}
                </v-chip>
              </template>
            </v-list-item>
          </v-list>
        </v-card>
      </v-col>

      <v-col cols="12" md="8" lg="9">
        <v-card v-if="activeSession" variant="outlined" class="rounded-lg overflow-hidden" data-testid="web-replay-player">
          <div class="d-flex flex-wrap align-center justify-space-between ga-2 pa-3 border-b">
            <div class="d-flex align-center flex-wrap ga-2">
              <span class="text-body-2 font-weight-bold">
                {{ activeSession.name || activeSession.short_id }} · {{ activeSession.device_name }}
              </span>
              <v-chip size="x-small" color="success" variant="tonal" prepend-icon="mdi-shield-check" data-testid="web-replay-sanitizer">
                {{ t('mh.terminal.restrictedSanitizer', { count: sanitizedTimeline.stripped }) }}
              </v-chip>
              <v-chip v-if="replayBundle?.truncated" size="x-small" color="warning" variant="tonal">
                truncated
              </v-chip>
            </div>
            <div class="d-flex align-center flex-wrap ga-1">
              <v-btn size="x-small" variant="tonal" data-testid="web-replay-toggle-plain" @click="plainText = !plainText">
                {{ plainText ? t('mh.terminal.terminalView') : t('mh.terminal.plainText') }}
              </v-btn>
              <v-btn size="x-small" variant="tonal" @click="$emit('pin-session', activeSession)">
                {{ activeSession.pinned ? t('mh.terminal.unpin') : t('mh.terminal.pin') }}
              </v-btn>
              <v-btn
                size="x-small"
                color="primary"
                variant="tonal"
                prepend-icon="mdi-download"
                :disabled="activeSession.recording_state === 'unavailable'"
                @click="exportDialog = true"
              >
                {{ t('mh.terminal.export') }}
              </v-btn>
            </div>
          </div>

          <v-progress-linear v-if="loadingEvents" indeterminate color="primary" />

          <v-alert
            v-if="loadError"
            type="error"
            variant="tonal"
            class="ma-3"
            data-testid="web-replay-error"
          >
            {{ loadError }}
          </v-alert>

          <v-alert
            v-else-if="activeSession.recording_state === 'unavailable' || replayBundle?.unavailable_reason"
            type="warning"
            variant="tonal"
            class="ma-3"
          >
            {{ replayBundle?.unavailable_reason || activeSession.recording_unavailable_reason || 'zero_local_blob_budget' }}:
            {{ t('mh.terminal.zeroBlobNotice') }}
          </v-alert>

          <template v-else>
            <pre
              v-if="plainText"
              data-testid="web-replay-plaintext"
              class="pa-3 font-mono text-caption"
              style="min-height: 240px; background: #111216; color: #e5e7eb; overflow: auto"
            >{{ plainLog || '(no recording events loaded)' }}</pre>
            <div
              v-else
              ref="xtermRef"
              data-testid="web-replay-xterm"
              style="min-height: 240px; padding: 10px; background: #111216"
            />

            <!-- OSC 133 Command Chapters -->
            <div v-if="chapterBlocks.length > 0" class="d-flex flex-wrap align-center ga-1 pa-2 border-t">
              <span class="text-caption text-medium-emphasis mr-1">{{ t('mh.terminal.chapters') }}:</span>
              <v-chip
                v-for="(blk, idx) in chapterBlocks"
                :key="blk.block_id"
                size="x-small"
                variant="tonal"
                color="primary"
                @click="seekTo(blk.replay_offset_ms ?? 0)"
              >
                #{{ idx + 1 }} {{ blk.command_text || '(process)' }}
              </v-chip>
            </div>

            <!-- Speed & Scrubber Controls -->
            <div class="d-flex flex-wrap align-center ga-3 pa-3 border-t">
              <v-btn size="x-small" color="primary" :prepend-icon="playing ? 'mdi-pause' : 'mdi-play'" @click="togglePlay">
                {{ playing ? t('mh.terminal.pause') : t('mh.terminal.play') }}
              </v-btn>
              <v-slider
                v-model="cursorMs"
                :min="0"
                :max="totalDurationMs"
                hide-details
                density="compact"
                class="flex-grow-1"
              />
              <span class="text-caption font-mono">
                {{ (cursorMs / 1000).toFixed(1) }}s / {{ (totalDurationMs / 1000).toFixed(1) }}s
              </span>
              <v-btn-toggle v-model="speed" density="compact" mandatory>
                <v-btn v-for="sp in [0.5, 1, 2, 4, 8]" :key="sp" :value="sp" size="x-small">{{ sp }}×</v-btn>
              </v-btn-toggle>
            </div>
          </template>
        </v-card>
      </v-col>
    </v-row>

    <!-- Export Modal -->
    <v-dialog v-model="exportDialog" max-width="480">
      <v-card v-if="activeSession">
        <v-card-title>{{ t('mh.terminal.exportTitle') }}</v-card-title>
        <v-card-text class="d-flex flex-column ga-3">
          <v-btn-toggle v-model="exportFormat" mandatory color="primary">
            <v-btn value="cast" size="small">Asciicast (.cast · UTF-8)</v-btn>
            <v-btn value="mhrec" size="small">MHRec (.mhrec · Byte-Exact)</v-btn>
          </v-btn-toggle>
          <v-alert v-if="exportFormat === 'cast'" type="info" variant="tonal" density="compact">
            {{
              t('mh.terminal.utf8LossNotice', {
                count: replayBundle?.replaced_non_utf8_bytes ?? activeSession.recording_manifest.non_utf8_replacements ?? 0,
              })
            }}
          </v-alert>
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="exportDialog = false">{{ t('common.close') }}</v-btn>
          <v-btn color="primary" variant="flat" @click="triggerExport">{{ t('mh.terminal.export') }}</v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import {
  getDirectoryRecordingEvents,
  type WebReplayEventsBundle,
  type WebTerminalSession,
  type WebTwoTierSearchResponse,
} from '@/api/terminal'
import { useAgentStore } from '@/stores/agents'
import { IncrementalReplaySanitizer, stripAnsiToPlainText } from './replaySanitizer'

const props = defineProps<{
  tenantId: string
  sessions: WebTerminalSession[]
  searchResult: WebTwoTierSearchResponse | null
}>()

const emit = defineEmits<{
  (e: 'search', query: string): void
  (e: 'pin-session', sess: WebTerminalSession): void
  (e: 'export-session', sess: WebTerminalSession, format: 'cast' | 'mhrec'): void
}>()

const { t } = useI18n()
const agentsStore = useAgentStore()
const searchQuery = ref('')
const selectedSessionId = ref<string | null>(props.sessions[0]?.session_id ?? null)
const replayBundle = ref<WebReplayEventsBundle | null>(null)
const loadingEvents = ref(false)
const loadError = ref<string | null>(null)
const plainText = ref(false)
const playing = ref(false)
const speed = ref(1)
const cursorMs = ref(0)
const exportDialog = ref(false)
const exportFormat = ref<'cast' | 'mhrec'>('cast')

const xtermRef = ref<HTMLElement | null>(null)
let term: Terminal | null = null
let timer: number | null = null
let pendingSeekMs: number | null = null
let fetchSeq = 0

watch(
  () => props.sessions,
  (list) => {
    if (!selectedSessionId.value && list[0]) {
      selectedSessionId.value = list[0].session_id
    }
  },
  { immediate: true },
)

const activeSession = computed(
  () => props.sessions.find((s) => s.session_id === selectedSessionId.value) ?? props.sessions[0] ?? null,
)

const chapterBlocks = computed(
  () => replayBundle.value?.session.command_blocks ?? activeSession.value?.command_blocks ?? [],
)

const totalDurationMs = computed(() => {
  const maxEv = (replayBundle.value?.events ?? []).reduce((m, e) => Math.max(m, e.offset_ms), 0)
  return Math.max(
    replayBundle.value?.duration_ms ?? 0,
    activeSession.value?.recording_manifest.duration_ms ?? 0,
    maxEv,
    1000,
  )
})

async function fetchRecordingEvents(sessionId: string) {
  const seq = ++fetchSeq
  const tid = props.tenantId
  loadingEvents.value = true
  loadError.value = null
  playing.value = false
  if (timer !== null) {
    window.clearInterval(timer)
    timer = null
  }
  try {
    const sess = props.sessions.find((s) => s.session_id === sessionId)
    const peerAuthKey =
      sess?.peer_auth_key ??
      (sess ? agentsStore.agents.find((a) => a.id === sess.agent_id)?.peer_auth_key : null) ??
      null
    const bundle = await getDirectoryRecordingEvents(tid, sessionId, { peerAuthKey })
    if (seq !== fetchSeq || tid !== props.tenantId) return
    replayBundle.value = bundle
    const maxDur = Math.max(
      bundle.duration_ms,
      bundle.events.reduce((m, e) => Math.max(m, e.offset_ms), 0),
      1000,
    )
    if (pendingSeekMs !== null) {
      cursorMs.value = Math.max(0, Math.min(maxDur, pendingSeekMs))
      pendingSeekMs = null
    } else {
      cursorMs.value = maxDur
    }
  } catch (err) {
    if (seq !== fetchSeq || tid !== props.tenantId) return
    replayBundle.value = null
    loadError.value = err instanceof Error ? err.message : 'Failed to load recording events'
  } finally {
    if (seq === fetchSeq) loadingEvents.value = false
  }
}

watch(
  [() => props.tenantId, () => activeSession.value?.session_id],
  ([, sid]) => {
    if (!sid) {
      replayBundle.value = null
      return
    }
    const sess = props.sessions.find((s) => s.session_id === sid)
    if (sess?.recording_state === 'unavailable') {
      replayBundle.value = null
      loadError.value = null
      return
    }
    void fetchRecordingEvents(sid)
  },
  { immediate: true },
)

// Sanitize real recording events sequentially through IncrementalReplaySanitizer!
const sanitizedTimeline = computed(() => {
  const rawEvents = replayBundle.value?.events ?? []
  const san = new IncrementalReplaySanitizer()
  let stripped = 0
  const events = rawEvents.map((ev) => {
    if (ev.kind === 'resize') {
      return { ...ev, sanitizedData: '' }
    }
    if (ev.kind === 'compaction_gap') {
      const msg = ev.data || `compaction gap (${ev.gap_dropped_bytes ?? 0} bytes omitted)`
      return { ...ev, sanitizedData: `\r\n\x1b[2m[meshharbor: ${msg}]\x1b[0m\r\n` }
    }
    if (ev.kind === 'keyframe') {
      san.reset()
      const a = san.push(ev.data)
      const b = san.flush()
      stripped += a.strippedCount + b.strippedCount
      return { ...ev, sanitizedData: `\x1bc${a.sanitized}${b.sanitized}` }
    }
    const res = san.push(ev.data)
    stripped += res.strippedCount
    return { ...ev, sanitizedData: res.sanitized }
  })
  const tail = san.flush()
  stripped += tail.strippedCount
  if (tail.sanitized && events.length > 0) {
    const last = events[events.length - 1]!
    events[events.length - 1] = { ...last, sanitizedData: last.sanitizedData + tail.sanitized }
  }
  return { events, stripped }
})

// Reconstruct screen strictly up to `cursorMs`, jumping from the latest keyframe <= cursorMs!
const reconstructedFrame = computed(() => {
  const upTo = sanitizedTimeline.value.events.filter((e) => e.offset_ms <= cursorMs.value)
  let startIdx = 0
  let cols = replayBundle.value?.cols || activeSession.value?.cols || 100
  let rows = replayBundle.value?.rows || activeSession.value?.rows || 20
  for (let i = 0; i < upTo.length; i += 1) {
    const ev = upTo[i]!
    if (ev.kind === 'resize' && ev.cols && ev.rows) {
      cols = Math.max(20, Math.min(512, ev.cols))
      rows = Math.max(6, Math.min(256, ev.rows))
    }
    if (ev.kind === 'keyframe') {
      startIdx = i
    }
  }
  return {
    text: upTo
      .slice(startIdx)
      .map((e) => e.sanitizedData)
      .join(''),
    cols,
    rows,
  }
})

const plainLog = computed(() => stripAnsiToPlainText(reconstructedFrame.value.text))

function renderIntoXterm() {
  if (!term || plainText.value) return
  try {
    term.resize(reconstructedFrame.value.cols, reconstructedFrame.value.rows)
  } catch {
    /* ignore */
  }
  term.reset()
  if (reconstructedFrame.value.text) {
    term.write(reconstructedFrame.value.text)
  }
}

function mountReplayXterm() {
  if (term) {
    try {
      term.dispose()
    } catch {
      /* ignore */
    }
    term = null
  }
  if (plainText.value || !xtermRef.value) return
  term = new Terminal({
    cols: reconstructedFrame.value.cols,
    rows: reconstructedFrame.value.rows,
    disableStdin: true,
    fontFamily: "'IBM Plex Mono', 'SF Mono', Menlo, Consolas, monospace",
    fontSize: 12.5,
    theme: { background: '#111216', foreground: '#e5e7eb' },
  })
  const fit = new FitAddon()
  term.loadAddon(fit)
  try {
    term.open(xtermRef.value)
    if (xtermRef.value.clientWidth > 0 && xtermRef.value.clientHeight > 0) fit.fit()
    renderIntoXterm()
  } catch {
    /* jsdom fallback */
  }
}

watch([() => activeSession.value?.session_id, plainText], () => {
  setTimeout(mountReplayXterm, 0)
})

watch(
  () => [reconstructedFrame.value.text, reconstructedFrame.value.cols, reconstructedFrame.value.rows],
  () => renderIntoXterm(),
)

function selectSession(sessionId: string) {
  pendingSeekMs = null
  selectedSessionId.value = sessionId
}

function seekTo(offsetMs: number) {
  playing.value = false
  if (timer !== null) {
    window.clearInterval(timer)
    timer = null
  }
  cursorMs.value = Math.max(0, Math.min(totalDurationMs.value, offsetMs))
}

function togglePlay() {
  playing.value = !playing.value
  if (timer !== null) {
    window.clearInterval(timer)
    timer = null
  }
  if (playing.value) {
    if (cursorMs.value >= totalDurationMs.value) cursorMs.value = 0
    timer = window.setInterval(() => {
      const next = cursorMs.value + Math.round(150 * speed.value)
      if (next >= totalDurationMs.value) {
        cursorMs.value = totalDurationMs.value
        playing.value = false
        if (timer !== null) window.clearInterval(timer)
        timer = null
      } else {
        cursorMs.value = next
      }
    }, 150)
  }
}

function jumpToHit(sessionId: string, offsetMs: number) {
  const target = Math.max(0, offsetMs)
  if (selectedSessionId.value === sessionId && replayBundle.value?.session.session_id === sessionId) {
    seekTo(target)
    return
  }
  pendingSeekMs = target
  selectedSessionId.value = sessionId
}

function triggerExport() {
  if (!activeSession.value) return
  emit('export-session', activeSession.value, exportFormat.value)
  exportDialog.value = false
}

onMounted(() => mountReplayXterm())
onBeforeUnmount(() => {
  fetchSeq += 1
  if (timer !== null) window.clearInterval(timer)
  try {
    term?.dispose()
  } catch {
    /* ignore */
  }
})
</script>
