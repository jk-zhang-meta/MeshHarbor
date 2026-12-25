<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-dialog v-model="open" max-width="1040" scrollable :fullscreen="fullscreen">
    <v-card class="ssh-sessions-card" data-testid="ssh-sessions-dialog">
      <v-card-title class="d-flex align-center flex-wrap ga-2 py-3 px-4">
        <v-icon icon="mdi-console-line" color="primary" />
        <div class="d-flex flex-column" style="min-width: 0">
          <span class="text-subtitle-1 font-weight-semibold text-truncate">
            {{ trOr('mh.sshSessions.title', 'Durable SSH Sessions — {name}', '持久化 SSH 会话 — {name}', { name: deviceLabel(agent) }) }}
          </span>
          <span class="text-caption text-medium-emphasis">
            {{
              trOr(
                'mh.sshSessions.subtitle',
                '{live} active/detached · {total} total',
                '{live} 个运行中/后台挂起 · 共 {total} 个会话',
                { live: liveCount, total: sessions.length },
              )
            }}
          </span>
        </div>
        <v-spacer />
        <v-switch
          v-model="includeExited"
          color="primary"
          density="compact"
          hide-details
          class="mr-2"
          :label="trOr('mh.sshSessions.showEnded', 'Show ended', '显示已结束')"
          @update:model-value="loadSessions"
        />
        <v-btn
          size="small"
          variant="tonal"
          prepend-icon="mdi-refresh"
          :loading="loading"
          data-testid="ssh-sessions-refresh"
          @click="loadSessions"
        >
          {{ trOr('common.refresh', 'Refresh', '刷新') }}
        </v-btn>
        <v-btn
          icon="mdi-close"
          size="small"
          variant="text"
          :aria-label="trOr('common.close', 'Close', '关闭')"
          @click="open = false"
        />
      </v-card-title>

      <v-divider />

      <v-card-text class="pa-4">
        <v-progress-linear v-if="loading" indeterminate color="primary" class="mb-3" rounded />

        <v-alert
          v-if="error"
          type="error"
          variant="tonal"
          density="compact"
          closable
          class="mb-3"
          data-testid="ssh-sessions-error"
          @click:close="error = ''"
        >
          {{ error }}
        </v-alert>

        <!-- Inline host warnings (high session count, RAM pressure, expiring soon). -->
        <div v-if="warnings.length > 0" class="d-flex flex-column ga-2 mb-4" data-testid="ssh-sessions-warnings">
          <v-alert
            v-for="(w, idx) in warnings"
            :key="`${w.code}-${w.session_id || idx}`"
            :type="warningAlertType(w.severity)"
            variant="tonal"
            density="compact"
            :icon="w.severity === 'critical' ? 'mdi-alert-octagon-outline' : 'mdi-alert-outline'"
          >
            {{ w.message }}
          </v-alert>
        </div>

        <div
          v-if="!loading && !error && sessions.length === 0"
          class="ssh-sessions-empty text-center py-8 px-4"
          data-testid="ssh-sessions-empty"
        >
          <v-icon icon="mdi-console-network-outline" size="40" color="medium-emphasis" class="mb-2" />
          <div class="text-body-1 font-weight-medium mb-1">
            {{ trOr('mh.sshSessions.emptyTitle', 'No durable SSH sessions on this device', '此设备上暂无持久化 SSH 会话') }}
          </div>
          <div class="text-caption text-medium-emphasis">
            {{
              trOr(
                'mh.sshSessions.emptyHint',
                'Start an interactive session with `mh ssh {name}` — it stays alive across Wi-Fi drops and agent updates.',
                '使用 `mh ssh {name}` 启动交互会话，断网或升级期间远端进程均保持存活。',
                { name: agent.name },
              )
            }}
          </div>
        </div>

        <v-table v-else-if="sessions.length > 0" density="comfortable" class="ssh-sessions-table">
          <thead>
            <tr>
              <th>{{ trOr('mh.sshSessions.colNameId', 'Name / ID', '名称 / ID') }}</th>
              <th>{{ trOr('mh.sshSessions.colState', 'State', '状态') }}</th>
              <th>{{ trOr('mh.sshSessions.colCwd', 'CWD', '当前目录') }}</th>
              <th>{{ trOr('mh.sshSessions.colForeground', 'Foreground', '前台进程') }}</th>
              <th>{{ trOr('mh.sshSessions.colTtl', 'TTL / Expires', '有效期 / 过期') }}</th>
              <th>{{ trOr('mh.sshSessions.colCarrier', 'Carrier', '传输通道') }}</th>
              <th>{{ trOr('mh.sshSessions.colTags', 'Tags', '标签') }}</th>
              <th class="text-right">{{ trOr('mh.sshSessions.colActions', 'Actions', '操作') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="s in sessions"
              :key="s.session_id"
              :data-testid="`ssh-session-row-${s.short_id}`"
            >
              <td>
                <div class="d-flex flex-column py-1">
                  <span class="font-weight-medium text-body-2">
                    {{ s.name || s.short_id }}
                  </span>
                  <div class="d-flex align-center ga-1">
                    <code class="text-caption text-medium-emphasis">{{ s.short_id }}</code>
                    <v-btn
                      :icon="copiedId === s.session_id ? 'mdi-check' : 'mdi-content-copy'"
                      size="x-small"
                      variant="text"
                      density="compact"
                      :color="copiedId === s.session_id ? 'success' : undefined"
                      :title="trOr('mh.sshSessions.copyId', 'Copy full session ID', '复制完整会话 ID')"
                      @click="copySessionId(s.session_id)"
                    />
                    <span v-if="s.run_as_user" class="text-caption text-medium-emphasis">
                      · {{ s.run_as_user }}
                    </span>
                  </div>
                </div>
              </td>

              <td>
                <div class="d-flex align-center flex-wrap ga-1">
                  <v-chip
                    size="x-small"
                    :color="stateColor(s.state)"
                    variant="tonal"
                    class="font-weight-medium"
                  >
                    {{ stateLabel(s) }}
                  </v-chip>
                  <v-chip
                    v-if="s.watcher_clients > 0"
                    size="x-small"
                    variant="outlined"
                    color="info"
                  >
                    +{{ s.watcher_clients }}w
                  </v-chip>
                </div>
              </td>

              <td>
                <span
                  class="ssh-mono-cell text-caption"
                  :title="s.cwd || undefined"
                >
                  {{ s.cwd || '—' }}
                </span>
              </td>

              <td>
                <span
                  class="ssh-mono-cell text-caption"
                  :title="s.fg_cmdline || s.fg_process || s.shell_or_cmd || undefined"
                >
                  {{ s.fg_process || s.shell_or_cmd || '—' }}
                </span>
              </td>

              <td>
                <div class="d-flex flex-column text-caption">
                  <span>{{ formatExpiry(s) }}</span>
                  <span class="text-medium-emphasis">
                    {{ trOr('mh.sshSessions.ageLabel', 'Age {age}', '已运行 {age}', { age: formatAge(s.age_secs) }) }}
                  </span>
                </div>
              </td>

              <td>
                <v-chip
                  v-if="s.carrier"
                  size="x-small"
                  variant="tonal"
                  class="text-uppercase"
                >
                  {{ s.carrier }}
                </v-chip>
                <span v-else class="text-caption text-medium-emphasis">—</span>
              </td>

              <td>
                <div v-if="s.tags && s.tags.length > 0" class="d-flex flex-wrap ga-1">
                  <v-chip
                    v-for="tag in s.tags"
                    :key="tag"
                    size="x-small"
                    variant="tonal"
                    color="primary"
                  >
                    {{ tag }}
                  </v-chip>
                </div>
                <span v-else class="text-caption text-medium-emphasis">—</span>
              </td>

              <td class="text-right">
                <div class="d-inline-flex align-center ga-1">
                  <v-btn
                    v-if="s.state === 'active' || s.attached_clients > 0"
                    size="x-small"
                    variant="tonal"
                    color="primary"
                    prepend-icon="mdi-link-off"
                    :loading="busySessionId === s.session_id && busyAction === 'detach'"
                    :disabled="busySessionId !== null"
                    :data-testid="`ssh-session-detach-${s.short_id}`"
                    @click="doDetach(s)"
                  >
                    {{ trOr('mh.sshSessions.detach', 'Detach', '分离') }}
                  </v-btn>

                  <v-btn
                    v-if="s.is_live"
                    size="x-small"
                    variant="tonal"
                    color="warning"
                    prepend-icon="mdi-stop-circle-outline"
                    :loading="busySessionId === s.session_id && busyAction === 'kill'"
                    :disabled="busySessionId !== null"
                    :data-testid="`ssh-session-kill-${s.short_id}`"
                    @click="openKillConfirm(s)"
                  >
                    {{ trOr('mh.sshSessions.kill', 'Kill', '终止') }}
                  </v-btn>

                  <v-btn
                    size="x-small"
                    variant="text"
                    color="error"
                    icon="mdi-delete-outline"
                    :loading="busySessionId === s.session_id && busyAction === 'delete'"
                    :disabled="!s.is_terminal || busySessionId !== null"
                    :title="
                      s.is_terminal
                        ? trOr('mh.sshSessions.deleteEnded', 'Delete ended session record', '删除已结束的会话记录')
                        : trOr('mh.sshSessions.deleteRequiresKill', 'Kill live session explicitly before deleting', '请先终止运行中的会话后再删除记录')
                    "
                    :data-testid="`ssh-session-delete-${s.short_id}`"
                    @click="doDelete(s)"
                  />
                </div>
              </td>
            </tr>
          </tbody>
        </v-table>
      </v-card-text>

      <v-divider />

      <v-card-actions class="px-4 py-2">
        <span class="text-caption text-medium-emphasis">
          {{
            trOr(
              'mh.sshSessions.footerNote',
              'Delete is only enabled for ended sessions. Kill running sessions explicitly first.',
              '删除操作仅适用于已结束的会话；运行中的会话必须先显式终止。',
            )
          }}
        </span>
        <v-spacer />
        <v-btn variant="text" @click="open = false">{{ trOr('common.close', 'Close', '关闭') }}</v-btn>
      </v-card-actions>
    </v-card>

    <!-- Explicit Kill Confirmation Dialog -->
    <v-dialog v-model="killDialogOpen" max-width="440">
      <v-card v-if="killTarget">
        <v-card-title class="d-flex align-center ga-2">
          <v-icon icon="mdi-alert-circle-outline" color="warning" />
          <span>{{ trOr('mh.sshSessions.killTitle', 'Terminate SSH Session?', '确认终止 SSH 会话？') }}</span>
        </v-card-title>
        <v-card-text>
          <p class="text-body-2 mb-3">
            {{
              trOr(
                'mh.sshSessions.killPrompt',
                'This will terminate the remote shell and foreground process ({fg}) in session {label} on {device}.',
                '此操作将终止设备 {device} 上会话 {label} 的远端 Shell 及前台进程（{fg}）。',
                {
                  fg: killTarget.fg_process || killTarget.shell_or_cmd || 'shell',
                  label: killTarget.name ? `${killTarget.name} (${killTarget.short_id})` : killTarget.short_id,
                  device: deviceLabel(agent),
                },
              )
            }}
          </p>
          <v-checkbox
            v-model="killForce"
            density="compact"
            hide-details
            color="error"
            :label="trOr('mh.sshSessions.forceKill', 'Force terminate immediately (SIGKILL)', '立即强制终止 (SIGKILL)')"
          />
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="killDialogOpen = false">
            {{ trOr('common.cancel', 'Cancel', '取消') }}
          </v-btn>
          <v-btn
            color="error"
            variant="flat"
            :loading="busyAction === 'kill'"
            data-testid="ssh-session-kill-confirm"
            @click="confirmKill"
          >
            {{ trOr('mh.sshSessions.killConfirm', 'Terminate Session', '确认终止') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
  </v-dialog>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useResponsiveDialog } from '@/composables/useResponsiveDialog'
import { deviceLabel } from '@/composables/useHideDeviceName'
import { useSnackbar } from '@/composables/useSnackbar'
import type { Agent } from '@/stores/agents'
import {
  deleteAgentSshSession,
  detachAgentSshSession,
  killAgentSshSession,
  listAgentSshSessions,
  type WebSshSession,
  type WebSshSessionWarning,
} from '@/api/agents'

const props = defineProps<{
  modelValue: boolean
  tenantId: string
  agent: Agent
}>()

const emit = defineEmits<{
  (e: 'update:modelValue', v: boolean): void
}>()

const { t, te, locale } = useI18n()
const { fullscreen } = useResponsiveDialog()
const snackbar = useSnackbar()

function trOr(
  key: string,
  enFallback: string,
  zhFallback: string,
  params?: Record<string, unknown>,
): string {
  if (te(key)) return params ? t(key, params) : t(key)
  const raw = String(locale.value).toLowerCase().startsWith('zh') ? zhFallback : enFallback
  if (!params) return raw
  return raw.replace(/\{(\w+)\}/g, (_, k: string) => String(params[k] ?? ''))
}

const open = computed({
  get: () => props.modelValue,
  set: (v) => emit('update:modelValue', v),
})

const loading = ref(false)
const error = ref('')
const includeExited = ref(true)
const sessions = ref<WebSshSession[]>([])
const warnings = ref<WebSshSessionWarning[]>([])
const busySessionId = ref<string | null>(null)
const busyAction = ref<'detach' | 'kill' | 'delete' | null>(null)
const copiedId = ref<string | null>(null)

const killDialogOpen = ref(false)
const killTarget = ref<WebSshSession | null>(null)
const killForce = ref(false)

const liveCount = computed(() => sessions.value.filter((s) => s.is_live).length)

watch(
  () => [props.modelValue, props.agent?.id, props.tenantId] as const,
  ([isOpen]) => {
    if (isOpen && props.agent?.id) {
      void loadSessions()
    }
  },
  { immediate: true },
)

async function loadSessions() {
  if (!props.agent?.id) return
  loading.value = true
  error.value = ''
  try {
    const resp = await listAgentSshSessions(props.tenantId, props.agent.id, includeExited.value)
    sessions.value = resp.sessions ?? []
    warnings.value = resp.warnings ?? []
  } catch (e) {
    error.value = (e as Error).message || trOr('mh.sshSessions.loadFailed', 'Failed to load SSH sessions', '加载 SSH 会话失败')
  } finally {
    loading.value = false
  }
}

async function doDetach(s: WebSshSession) {
  busySessionId.value = s.session_id
  busyAction.value = 'detach'
  error.value = ''
  try {
    await detachAgentSshSession(props.tenantId, props.agent.id, s.session_id)
    snackbar.showSuccess(
      trOr('mh.sshSessions.detachedOk', 'Detached controller from session {id}', '已分离会话 {id} 的当前控制连接', {
        id: s.name || s.short_id,
      }),
    )
    await loadSessions()
  } catch (e) {
    error.value = (e as Error).message || trOr('mh.sshSessions.detachFailed', 'Failed to detach session', '分离会话失败')
  } finally {
    busySessionId.value = null
    busyAction.value = null
  }
}

function openKillConfirm(s: WebSshSession) {
  killTarget.value = s
  killForce.value = false
  killDialogOpen.value = true
}

async function confirmKill() {
  const s = killTarget.value
  if (!s) return
  busySessionId.value = s.session_id
  busyAction.value = 'kill'
  error.value = ''
  try {
    await killAgentSshSession(props.tenantId, props.agent.id, s.session_id, killForce.value)
    killDialogOpen.value = false
    killTarget.value = null
    snackbar.showSuccess(
      trOr('mh.sshSessions.killedOk', 'Terminated session {id}', '已终止会话 {id}', {
        id: s.name || s.short_id,
      }),
    )
    await loadSessions()
  } catch (e) {
    error.value = (e as Error).message || trOr('mh.sshSessions.killFailed', 'Failed to terminate session', '终止会话失败')
  } finally {
    busySessionId.value = null
    busyAction.value = null
  }
}

async function doDelete(s: WebSshSession) {
  if (!s.is_terminal) return
  busySessionId.value = s.session_id
  busyAction.value = 'delete'
  error.value = ''
  try {
    await deleteAgentSshSession(props.tenantId, props.agent.id, s.session_id)
    snackbar.showSuccess(
      trOr('mh.sshSessions.deletedOk', 'Deleted ended session {id}', '已删除已结束的会话记录 {id}', {
        id: s.name || s.short_id,
      }),
    )
    await loadSessions()
  } catch (e) {
    error.value = (e as Error).message || trOr('mh.sshSessions.deleteFailed', 'Failed to delete session record', '删除会话记录失败')
  } finally {
    busySessionId.value = null
    busyAction.value = null
  }
}

async function copySessionId(sid: string) {
  try {
    await navigator.clipboard.writeText(sid)
    copiedId.value = sid
    setTimeout(() => {
      if (copiedId.value === sid) copiedId.value = null
    }, 1500)
  } catch {
    /* clipboard may be unavailable in restricted contexts */
  }
}

function warningAlertType(sev: string): 'error' | 'warning' | 'info' {
  if (sev === 'critical') return 'error'
  if (sev === 'warn') return 'warning'
  return 'info'
}

function stateColor(state: string): string {
  switch (state) {
    case 'active':
      return 'success'
    case 'detached':
      return 'primary'
    case 'orphaned':
      return 'warning'
    case 'unreachable':
      return 'error'
    default:
      return 'default'
  }
}

function stateLabel(s: WebSshSession): string {
  if (s.state === 'exited' && s.exit_code !== null && s.exit_code !== undefined) {
    return `${trOr('mh.sshSessions.state.exited', 'Exited', '已退出')} (${s.exit_code})`
  }
  const labels: Record<string, [string, string]> = {
    active: ['Active', '活跃'],
    detached: ['Detached', '已挂起'],
    orphaned: ['Orphaned', '孤立恢复中'],
    exited: ['Exited', '已退出'],
    terminated: ['Terminated', '已终止'],
    unreachable: ['Unreachable', '不可达'],
  }
  const pair = labels[s.state]
  return pair ? trOr(`mh.sshSessions.state.${s.state}`, pair[0], pair[1]) : s.state
}

function formatAge(secs: number): string {
  if (secs < 60) return `${secs}s`
  if (secs < 3600) return `${Math.floor(secs / 60)}m`
  if (secs < 86400) return `${Math.floor(secs / 3600)}h${Math.floor((secs % 3600) / 60)}m`
  return `${Math.floor(secs / 86400)}d${Math.floor((secs % 86400) / 3600)}h`
}

function formatExpiry(s: WebSshSession): string {
  if (s.ttl === 'forever' || !s.expires_at_ms) {
    return trOr('mh.sshSessions.forever', 'Forever', '永不过期')
  }
  const remMs = s.expires_at_ms - Date.now()
  if (remMs <= 0) return trOr('mh.sshSessions.expired', 'Expired', '已过期')
  const remSecs = Math.floor(remMs / 1000)
  return `${s.ttl} (${formatAge(remSecs)})`
}
</script>

<style scoped>
.ssh-sessions-table th {
  white-space: nowrap;
  font-size: 0.75rem;
  font-weight: 600;
  letter-spacing: 0.02em;
}

.ssh-mono-cell {
  font-family: 'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
  display: inline-block;
  max-width: 200px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  vertical-align: middle;
}

.ssh-sessions-empty {
  border: 1px dashed rgba(var(--v-border-color), var(--v-border-opacity));
  border-radius: 12px;
}
</style>
