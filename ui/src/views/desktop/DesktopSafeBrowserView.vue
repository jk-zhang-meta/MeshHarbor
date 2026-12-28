<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5 sb-root" data-testid="desktop-safe-browser-view">
    <!-- Top Header -->
    <div class="d-flex align-center justify-space-between flex-wrap ga-3 mb-4">
      <div class="min-width-0">
        <div class="d-flex align-center flex-wrap ga-2">
          <span class="sb-header-icon" aria-hidden="true">
            <SfIcon name="safe-browser" :size="17" />
          </span>
          <h1 class="text-h5 font-weight-semibold mb-0">
            {{ tr('安全浏览器', 'Safe Browser') }}
          </h1>
          <v-chip
            v-if="capabilities?.supported"
            size="x-small"
            variant="tonal"
            color="primary"
          >
            {{ capabilities.os === 'macos' ? 'macOS' : 'Windows' }}
          </v-chip>
        </div>
        <p class="text-caption text-medium-emphasis mt-1 mb-0">
          {{
            tr(
              '独立于日常 VPN 运行：为每个工作区锁定专属出口与独立缓存，阻断本地 DNS、WebRTC 与 QUIC 泄漏。',
              'Independent of daily VPN: pin each isolated workspace to a dedicated Exit with separate storage and DNS/WebRTC/QUIC leak protection.',
            )
          }}
        </p>
      </div>

      <div v-if="capabilities?.supported" class="d-flex align-center ga-2 flex-shrink-0">
        <v-btn
          size="small"
          variant="outlined"
          prepend-icon="mdi-refresh"
          :loading="loading"
          @click="refreshAll(true)"
        >
          {{ tr('刷新', 'Refresh') }}
        </v-btn>
        <v-btn
          size="small"
          color="primary"
          variant="flat"
          prepend-icon="mdi-plus"
          :disabled="reloadLockedAfterReset"
          data-testid="safe-browser-new-btn"
          @click="openCreateDialog()"
        >
          {{ tr('新建工作区', 'New Workspace') }}
        </v-btn>
      </div>
    </div>

    <v-alert
      v-if="notice"
      type="success"
      variant="tonal"
      density="compact"
      closable
      class="mb-3"
      @click:close="notice = ''"
    >
      {{ notice }}
    </v-alert>
    <v-alert
      v-if="error"
      type="error"
      variant="tonal"
      density="compact"
      closable
      class="mb-3"
      @click:close="error = ''"
    >
      {{ error }}
    </v-alert>
    <v-alert
      v-if="reloadLockedAfterReset"
      type="info"
      variant="tonal"
      density="compact"
      class="mb-3"
      data-testid="safe-browser-reset-lock-banner"
    >
      {{
        tr(
          '账号会话已切换，为防止加载旧账号本地工作区数据，已暂停自动读取。请确认当前账号后手动点击“刷新”。',
          'Account session changed. Automatic workspace loading is paused to avoid displaying previous-account local profiles; click Refresh when ready.',
        )
      }}
    </v-alert>

    <!-- Unsupported Platform Guard -->
    <div v-if="capabilities && !capabilities.supported" class="sb-surface sb-empty">
      <v-icon size="32" class="text-medium-emphasis mb-2">mdi-monitor-lock</v-icon>
      <div class="text-subtitle-1 font-weight-semibold">
        {{ tr('仅支持 Windows 与 macOS 桌面端', 'Windows & macOS Desktop Only') }}
      </div>
      <p class="text-body-2 text-medium-emphasis mt-1 mb-0 sb-empty-copy">
        {{
          tr(
            '安全浏览器需要本地桌面进程隔离与独立出口代理，网页端与 Linux 桌面端不提供此功能。',
            'Safe Browser relies on native Windows/macOS browser isolation and local pinned-exit proxying.',
          )
        }}
      </p>
    </div>

    <template v-else-if="capabilities?.supported">
      <!-- Missing Native Chromium Browser Notice -->
      <div
        v-if="capabilities.browsers.length === 0"
        class="sb-surface sb-notice-banner mb-4"
        data-testid="safe-browser-no-engine"
      >
        <div class="d-flex align-start ga-3">
          <v-icon size="20" color="warning" class="mt-1">mdi-alert-circle-outline</v-icon>
          <div class="flex-grow-1 min-width-0">
            <div class="text-subtitle-2 font-weight-semibold">
              {{ tr('未检测到系统已安装的 Chromium 浏览器', 'No Supported Chromium Browser Detected') }}
            </div>
            <p class="text-caption text-medium-emphasis mt-1 mb-2">
              {{
                tr(
                  '为保持安装包精简且保留系统原生签名安全验证，安全浏览器直接驱动本机已安装的 Google Chrome、Brave 或 Microsoft Edge。请先安装其中任意一款，或在创建工作区时手动指定本地浏览器可执行文件路径。',
                  'To keep installers lean and preserve OS code signing, Safe Browser launches your natively installed Google Chrome, Brave, or Microsoft Edge. Install any of them or specify a custom local browser path per workspace.',
                )
              }}
            </p>
            <div class="d-flex align-center flex-wrap ga-2">
              <v-chip size="x-small" variant="outlined">Google Chrome</v-chip>
              <v-chip size="x-small" variant="outlined">Brave Browser</v-chip>
              <v-chip size="x-small" variant="outlined">Microsoft Edge</v-chip>
              <v-btn
                size="x-small"
                variant="tonal"
                color="primary"
                class="ms-auto"
                @click="refreshAll(true)"
              >
                {{ tr('重新检测', 'Re-scan') }}
              </v-btn>
            </div>
          </div>
        </div>
      </div>

      <!-- Quiet Telemetry Summary Strip -->
      <div class="sb-summary-bar mb-4">
        <div class="sb-metric">
          <span class="sb-metric-label">{{ tr('运行中工作区', 'Running') }}</span>
          <span class="sb-metric-value mh-tabular">{{ runningCount }} / {{ profiles.length }}</span>
        </div>
        <div class="sb-metric-divider" />
        <div class="sb-metric">
          <span class="sb-metric-label">{{ tr('可用专属出口', 'Granted Exits') }}</span>
          <span class="sb-metric-value mh-tabular">{{ onlineExitCount }} / {{ exits.length }}</span>
        </div>
        <div class="sb-metric-divider" />
        <div class="sb-metric">
          <span class="sb-metric-label">{{ tr('默认引擎', 'Default Engine') }}</span>
          <span class="sb-metric-value">
            {{ defaultBrowserLabel }}
          </span>
        </div>
      </div>

      <!-- Empty State with 1-Click Presets -->
      <div
        v-if="!loading && !reloadLockedAfterReset && profiles.length === 0"
        class="sb-surface sb-empty"
        data-testid="safe-browser-empty"
      >
        <div class="sb-empty-icon">
          <v-icon size="24">mdi-web</v-icon>
        </div>
        <div class="text-subtitle-1 font-weight-semibold mt-3">
          {{ tr('创建您的第一个隔离工作区', 'Create Your First Isolated Workspace') }}
        </div>
        <p class="text-caption text-medium-emphasis mt-1 mb-4 sb-empty-copy">
          {{
            tr(
              '每个工作区拥有独立 Cookie、存储、专属固定出口与时区环境；可同时运行多个不同地区工作区互不干扰。',
              'Each workspace keeps isolated cookies, storage, pinned Exit IP, and timezone—run multiple regions side by side without cross-bleed.',
            )
          }}
        </p>

        <div class="sb-preset-grid">
          <button
            v-for="preset in WORKSPACE_PRESETS"
            :key="preset.key"
            type="button"
            class="sb-preset-card"
            @click="openCreateDialog(preset)"
          >
            <span class="sb-dot" :class="`sb-dot--${preset.colorTag}`" />
            <div class="text-left min-width-0">
              <div class="text-body-2 font-weight-semibold">{{ preset.label }}</div>
              <div class="text-caption text-medium-emphasis text-truncate mh-mono">
                {{ preset.startupUrl || tr('空白启动页', 'Blank start page') }}
              </div>
            </div>
            <v-icon size="16" class="text-medium-emphasis ms-auto">mdi-chevron-right</v-icon>
          </button>
        </div>
      </div>

      <!-- Workspaces List -->
      <div v-else class="sb-workspace-grid">
        <article
          v-for="profile in profiles"
          :key="profile.id"
          class="sb-surface sb-card"
          :class="{ 'sb-card--running': statusFor(profile.id)?.state === 'running' }"
          :data-testid="`safe-browser-card-${profile.id}`"
        >
          <!-- Card Header -->
          <div class="d-flex align-start justify-space-between ga-2 mb-3">
            <div class="d-flex align-center ga-2 min-width-0">
              <span class="sb-dot" :class="`sb-dot--${profile.color_tag || 'slate'}`" />
              <div class="min-width-0">
                <div class="text-subtitle-2 font-weight-semibold text-truncate">
                  {{ profile.name }}
                </div>
                <div
                  v-if="profile.startup_url"
                  class="text-caption text-medium-emphasis text-truncate mh-mono"
                >
                  {{ formatHostOnly(profile.startup_url) }}
                </div>
              </div>
            </div>

            <v-chip
              size="x-small"
              variant="tonal"
              :color="statusChip(profile).color"
              class="flex-shrink-0"
            >
              <v-icon start size="12">{{ statusChip(profile).icon }}</v-icon>
              {{ statusChip(profile).label }}
            </v-chip>
          </div>

          <!-- Exit & Environment Facts -->
          <div class="sb-fact-list">
            <div class="sb-fact-row">
              <span class="sb-fact-label">
                <v-icon size="14" class="me-1">mdi-earth</v-icon>
                {{ tr('固定出口', 'Pinned Exit') }}
              </span>
              <span class="sb-fact-value text-truncate">
                <span>{{ exitDisplayLabel(profile.exit_node_id) }}</span>
                <span
                  v-if="exitFor(profile.exit_node_id)?.rtt_ms != null"
                  class="sb-rtt mh-tabular ms-1"
                  :class="exitRttToneClass(exitFor(profile.exit_node_id)?.rtt_ms)"
                >
                  {{ exitFor(profile.exit_node_id)?.rtt_ms }} ms
                </span>
              </span>
            </div>

            <div class="sb-fact-row">
              <span class="sb-fact-label">
                <v-icon size="14" class="me-1">mdi-clock-outline</v-icon>
                {{ tr('环境时区 / 语言', 'Timezone / Locale') }}
              </span>
              <span class="sb-fact-value mh-mono text-truncate">
                {{ profile.timezone || 'UTC' }} · {{ profile.locale || 'en-US' }}
              </span>
            </div>

            <div class="sb-fact-row">
              <span class="sb-fact-label">
                <v-icon size="14" class="me-1">mdi-application-outline</v-icon>
                {{ tr('浏览器内核', 'Engine') }}
              </span>
              <span class="sb-fact-value text-truncate">
                {{ engineLabel(profile.browser_engine) }}
              </span>
            </div>
          </div>

          <!-- Live Running Telemetry Panel -->
          <div v-if="statusFor(profile.id)?.state === 'running'" class="sb-live-panel mt-3">
            <div class="d-flex align-center justify-space-between ga-2 flex-wrap">
              <div class="d-flex align-center ga-1 min-width-0">
                <v-icon
                  size="14"
                  :color="statusFor(profile.id)?.verified_exit_ip ? 'success' : 'medium-emphasis'"
                >
                  {{
                    statusFor(profile.id)?.verified_exit_ip
                      ? 'mdi-check-circle-outline'
                      : 'mdi-radar'
                  }}
                </v-icon>
                <span class="text-caption text-medium-emphasis">
                  {{ tr('出口 IP', 'Exit IP') }}:
                </span>
                <span class="text-caption font-weight-medium mh-mono">
                  {{ statusFor(profile.id)?.verified_exit_ip || tr('点击验证', 'Unverified') }}
                </span>
                <span
                  v-if="verifiedLocation(statusFor(profile.id))"
                  class="text-caption text-medium-emphasis"
                >
                  ({{ verifiedLocation(statusFor(profile.id)) }})
                </span>
              </div>
              <span
                v-if="statusFor(profile.id)?.underlay_bound"
                class="sb-underlay-pill"
                :title="tr('载体直连物理网卡，绕过日常 TUN', 'Carrier pinned to physical NIC bypassing daily TUN')"
              >
                {{ tr('直连防回环', 'Underlay') }}
              </span>
            </div>

            <div class="sb-live-stats mh-tabular mt-2">
              <span>
                {{ tr('活跃连接', 'Streams') }}
                <strong>{{ statusFor(profile.id)?.active_streams ?? 0 }}</strong>
              </span>
              <span>
                {{ tr('请求', 'Reqs') }}
                <strong>{{ statusFor(profile.id)?.total_requests ?? 0 }}</strong>
              </span>
              <span>
                ↑ {{ formatBytes(statusFor(profile.id)?.bytes_tx ?? 0) }} / ↓
                {{ formatBytes(statusFor(profile.id)?.bytes_rx ?? 0) }}
              </span>
            </div>
          </div>

          <!-- Truthful Blocked / Error Message -->
          <div
            v-if="statusFor(profile.id)?.last_error"
            class="sb-inline-error mt-3 text-caption"
          >
            <v-icon size="14" color="error" class="me-1 flex-shrink-0">mdi-alert-circle-outline</v-icon>
            <span class="min-width-0">{{ statusFor(profile.id)?.last_error }}</span>
          </div>

          <!-- Card Actions -->
          <div class="sb-card-actions mt-4">
            <v-btn
              v-if="statusFor(profile.id)?.state !== 'running'"
              size="small"
              color="primary"
              variant="flat"
              prepend-icon="mdi-play"
              :loading="busyProfileId === profile.id"
              :disabled="!canStartProfile(profile)"
              @click="handleStart(profile)"
            >
              {{ tr('启动', 'Launch') }}
            </v-btn>
            <v-btn
              v-else
              size="small"
              color="error"
              variant="tonal"
              prepend-icon="mdi-stop"
              :loading="busyProfileId === profile.id"
              @click="handleStop(profile)"
            >
              {{ tr('停止', 'Stop') }}
            </v-btn>

            <v-btn
              v-if="statusFor(profile.id)?.state === 'running'"
              size="small"
              variant="outlined"
              prepend-icon="mdi-radar"
              :loading="probingProfileId === profile.id"
              @click="handleProbeExit(profile)"
            >
              {{ tr('验证出口 IP', 'Verify Exit IP') }}
            </v-btn>

            <div class="ms-auto d-flex align-center ga-1">
              <v-btn
                size="x-small"
                variant="text"
                icon="mdi-pencil-outline"
                :title="tr('编辑工作区', 'Edit workspace')"
                @click="openEditDialog(profile)"
              />
              <v-btn
                size="x-small"
                variant="text"
                icon="mdi-trash-can-outline"
                :disabled="statusFor(profile.id)?.state === 'running'"
                :title="
                  statusFor(profile.id)?.state === 'running'
                    ? tr('请先停止后再删除', 'Stop workspace before deleting')
                    : tr('删除工作区', 'Delete workspace')
                "
                @click="confirmDeleteTarget = profile"
              />
            </div>
          </div>
        </article>
      </div>
    </template>

    <!-- Create / Edit Workspace Dialog -->
    <v-dialog v-model="dialogOpen" max-width="560" persistent>
      <v-card class="sb-dialog-card">
        <v-card-title class="d-flex align-center justify-space-between px-5 pt-4 pb-2">
          <span class="text-subtitle-1 font-weight-semibold">
            {{
              form.id
                ? tr('编辑安全浏览器工作区', 'Edit Safe Browser Workspace')
                : tr('新建安全浏览器工作区', 'New Safe Browser Workspace')
            }}
          </span>
          <v-btn icon="mdi-close" size="x-small" variant="text" @click="dialogOpen = false" />
        </v-card-title>

        <v-card-text class="px-5 pt-2 pb-4">
          <!-- Preset quick-fill bar (for new workspaces) -->
          <div v-if="!form.id" class="mb-4">
            <div class="text-caption text-medium-emphasis mb-2">
              {{ tr('快速预设', 'Quick Presets') }}
            </div>
            <div class="d-flex flex-wrap ga-2">
              <v-chip
                v-for="preset in WORKSPACE_PRESETS"
                :key="preset.key"
                size="small"
                :variant="activePresetKey === preset.key ? 'tonal' : 'outlined'"
                :color="activePresetKey === preset.key ? 'primary' : undefined"
                @click="applyPreset(preset)"
              >
                <span class="sb-dot me-2" :class="`sb-dot--${preset.colorTag}`" />
                {{ preset.label }}
              </v-chip>
            </div>
          </div>

          <v-text-field
            v-model="form.name"
            :label="tr('工作区名称', 'Workspace Name')"
            :placeholder="tr('例如：Claude · 东京家宽', 'e.g. Claude · Tokyo Home')"
            variant="outlined"
            density="compact"
            class="mb-3"
            maxlength="80"
            hide-details="auto"
          />

          <v-select
            v-model="form.exit_node_id"
            :items="exitSelectItems"
            item-title="title"
            item-value="value"
            :label="tr('独立固定出口节点', 'Pinned Exit Node')"
            :no-data-text="tr('暂无已授权出口节点，请联系管理员授权', 'No granted Exit nodes available')"
            variant="outlined"
            density="compact"
            class="mb-3"
            hide-details="auto"
            @update:model-value="onExitChanged"
          >
            <template #item="{ props: itemProps, item }">
              <v-list-item v-bind="itemProps" :title="undefined">
                <div class="d-flex align-center justify-space-between ga-2 w-100">
                  <div class="min-width-0">
                    <div class="text-body-2 font-weight-medium text-truncate">
                      {{ item.raw.regionLabel }} · {{ item.raw.name }}
                    </div>
                    <div class="text-caption text-medium-emphasis mh-mono">
                      {{ item.raw.suggestedTimezone }}
                    </div>
                  </div>
                  <div class="d-flex align-center ga-2 flex-shrink-0">
                    <span v-if="item.raw.rttMs != null" class="text-caption mh-tabular">
                      {{ item.raw.rttMs }} ms
                    </span>
                    <v-chip
                      size="x-small"
                      variant="tonal"
                      :color="item.raw.online ? 'success' : 'warning'"
                    >
                      {{ item.raw.online ? tr('在线', 'Online') : tr('离线', 'Offline') }}
                    </v-chip>
                  </div>
                </div>
              </v-list-item>
            </template>
          </v-select>

          <div class="sb-two-col mb-3">
            <v-combobox
              v-model="form.timezone"
              :items="COMMON_TIMEZONES"
              :label="tr('时区（自动跟随出口）', 'Timezone (Auto-follows Exit)')"
              variant="outlined"
              density="compact"
              hide-details="auto"
              @update:model-value="timezoneManuallyEdited = true"
            />
            <v-select
              v-model="form.locale"
              :items="COMMON_LOCALES"
              item-title="label"
              item-value="value"
              :label="tr('界面与请求语言', 'Locale / Accept-Language')"
              variant="outlined"
              density="compact"
              hide-details="auto"
            />
          </div>

          <v-select
            v-model="form.browser_engine"
            :items="browserEngineItems"
            item-title="label"
            item-value="value"
            :label="tr('浏览器内核', 'Browser Engine')"
            variant="outlined"
            density="compact"
            class="mb-3"
            hide-details="auto"
          />

          <v-text-field
            v-if="form.browser_engine === 'custom'"
            v-model="form.custom_browser_path"
            :label="tr('自定义本地浏览器可执行文件路径', 'Custom Local Browser Executable Path')"
            :placeholder="
              capabilities?.os === 'macos'
                ? '/Applications/Google Chrome.app'
                : 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe'
            "
            variant="outlined"
            density="compact"
            class="mb-3 mh-mono"
            hide-details="auto"
          />

          <v-text-field
            v-model="form.startup_url"
            :label="tr('启动网址（可选，仅支持 https://）', 'Startup URL (Optional, https:// only)')"
            placeholder="https://claude.ai"
            variant="outlined"
            density="compact"
            class="mb-3"
            hide-details="auto"
          />

          <!-- Quiet Color Dot Picker -->
          <div class="d-flex align-center justify-space-between mb-3">
            <span class="text-caption text-medium-emphasis">
              {{ tr('工作区标识色', 'Workspace Accent') }}
            </span>
            <div class="d-flex align-center ga-2">
              <button
                v-for="tag in COLOR_TAGS"
                :key="tag"
                type="button"
                class="sb-color-btn"
                :class="{ 'sb-color-btn--active': form.color_tag === tag }"
                :aria-label="tag"
                @click="form.color_tag = tag"
              >
                <span class="sb-dot" :class="`sb-dot--${tag}`" />
              </button>
            </div>
          </div>

          <div class="sb-dialog-footnote text-caption text-medium-emphasis">
            <v-icon size="14" class="me-1">mdi-lock-check-outline</v-icon>
            {{
              tr(
                '已默认启用独立用户数据目录、出口远程 DNS 解析、禁用非代理 WebRTC UDP、禁用 QUIC 与地理位置权限拦截。',
                'Automatically isolates user-data-dir, forces remote DNS on the Exit, blocks non-proxied WebRTC UDP, disables QUIC, and denies geolocation.',
              )
            }}
          </div>
        </v-card-text>

        <v-divider />
        <v-card-actions class="px-5 py-3">
          <v-spacer />
          <v-btn size="small" variant="text" @click="dialogOpen = false">
            {{ tr('取消', 'Cancel') }}
          </v-btn>
          <v-btn
            size="small"
            color="primary"
            variant="flat"
            :loading="saving"
            :disabled="!form.name.trim() || !form.exit_node_id"
            @click="handleSave"
          >
            {{ form.id ? tr('保存更改', 'Save Changes') : tr('创建工作区', 'Create Workspace') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>

    <!-- Delete Confirmation Dialog -->
    <v-dialog
      :model-value="Boolean(confirmDeleteTarget)"
      max-width="420"
      @update:model-value="(v) => { if (!v) confirmDeleteTarget = null }"
    >
      <v-card class="sb-dialog-card">
        <v-card-title class="text-subtitle-1 font-weight-semibold px-5 pt-4">
          {{ tr('删除安全浏览器工作区？', 'Delete Safe Browser Workspace?') }}
        </v-card-title>
        <v-card-text class="text-body-2 text-medium-emphasis px-5 pt-2">
          {{
            tr(
              `确定删除「${confirmDeleteTarget?.name ?? ''}」吗？该工作区隔离的本地 Cookie、登录状态与浏览器缓存目录将被一并清除，且无法恢复。`,
              `Delete "${confirmDeleteTarget?.name ?? ''}"? Its isolated local cookies, login sessions, and browser data directory will be permanently removed.`,
            )
          }}
        </v-card-text>
        <v-card-actions class="px-5 pb-4">
          <v-spacer />
          <v-btn size="small" variant="text" @click="confirmDeleteTarget = null">
            {{ tr('取消', 'Cancel') }}
          </v-btn>
          <v-btn
            size="small"
            color="error"
            variant="flat"
            :loading="deleting"
            @click="handleConfirmDelete"
          >
            {{ tr('确认删除', 'Delete') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
  </v-container>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import SfIcon from '@/components/common/SfIcon.vue'
import { scheduleAfterPaint, useViewActive } from '@/composables/useKeepAliveState'
import { usePlatformStore } from '@/stores/platform'
import { vpnLatencyTier } from '@/utils/latencyTone'
import {
  deleteSafeBrowserProfile,
  getSafeBrowserCapabilities,
  getSafeBrowserStatus,
  isSafeBrowserReloadLockedAfterReset,
  listSafeBrowserExits,
  listSafeBrowserProfiles,
  markSafeBrowserAccountReset,
  probeSafeBrowserExit,
  saveSafeBrowserProfile,
  startSafeBrowserProfile,
  stopSafeBrowserProfile,
  unlockSafeBrowserAfterManualRefresh,
  type SafeBrowserCapabilities,
  type SafeBrowserColorTag,
  type SafeBrowserEngine,
  type SafeBrowserExitInfo,
  type SafeBrowserProfile,
  type SafeBrowserRuntimeStatus,
} from '@/platform/safeBrowser'

defineOptions({ name: 'DesktopSafeBrowserView' })

interface WorkspacePreset {
  key: string
  label: string
  defaultName: string
  startupUrl: string
  colorTag: SafeBrowserColorTag
}

const WORKSPACE_PRESETS: WorkspacePreset[] = [
  {
    key: 'claude',
    label: 'Claude',
    defaultName: 'Claude',
    startupUrl: 'https://claude.ai',
    colorTag: 'amber',
  },
  {
    key: 'chatgpt',
    label: 'ChatGPT',
    defaultName: 'ChatGPT',
    startupUrl: 'https://chatgpt.com',
    colorTag: 'teal',
  },
  {
    key: 'gemini',
    label: 'Gemini',
    defaultName: 'Gemini',
    startupUrl: 'https://gemini.google.com',
    colorTag: 'blue',
  },
  {
    key: 'custom',
    label: '自定义 / Custom',
    defaultName: '',
    startupUrl: '',
    colorTag: 'slate',
  },
]

const COLOR_TAGS: SafeBrowserColorTag[] = [
  'slate',
  'blue',
  'teal',
  'indigo',
  'amber',
  'rose',
  'violet',
]

const COMMON_TIMEZONES = [
  'Asia/Tokyo',
  'America/Los_Angeles',
  'America/New_York',
  'America/Chicago',
  'Asia/Singapore',
  'Asia/Hong_Kong',
  'Asia/Taipei',
  'Europe/London',
  'Europe/Berlin',
  'Europe/Amsterdam',
  'Asia/Seoul',
  'Australia/Sydney',
  'UTC',
]

const COMMON_LOCALES = [
  { value: 'en-US', label: 'English (US) · en-US' },
  { value: 'ja-JP', label: '日本語 · ja-JP' },
  { value: 'zh-CN', label: '简体中文 · zh-CN' },
  { value: 'zh-HK', label: '繁體中文 (香港) · zh-HK' },
  { value: 'zh-TW', label: '繁體中文 (台灣) · zh-TW' },
  { value: 'en-GB', label: 'English (UK) · en-GB' },
  { value: 'en-SG', label: 'English (SG) · en-SG' },
  { value: 'de-DE', label: 'Deutsch · de-DE' },
  { value: 'ko-KR', label: '한국어 · ko-KR' },
]

const { locale } = useI18n()
const isZh = computed(() => String(locale.value).startsWith('zh'))
const tr = (zh: string, en: string) => (isZh.value ? zh : en)
const platformStore = usePlatformStore()

const { isActive, onActivate, onDeactivate } = useViewActive()

const capabilities = ref<SafeBrowserCapabilities | null>(null)
const exits = ref<SafeBrowserExitInfo[]>([])
const profiles = ref<SafeBrowserProfile[]>([])
const statusMap = ref<Record<string, SafeBrowserRuntimeStatus>>({})

const loading = ref(false)
const saving = ref(false)
const deleting = ref(false)
const busyProfileId = ref<string | null>(null)
const probingProfileId = ref<string | null>(null)
const notice = ref('')
const error = ref('')

const dialogOpen = ref(false)
const activePresetKey = ref<string>('claude')
const timezoneManuallyEdited = ref(false)
const confirmDeleteTarget = ref<SafeBrowserProfile | null>(null)

const form = reactive<{
  id: string | null
  name: string
  exit_node_id: string
  browser_engine: SafeBrowserEngine
  custom_browser_path: string
  timezone: string
  locale: string
  startup_url: string
  color_tag: SafeBrowserColorTag
}>({
  id: null,
  name: '',
  exit_node_id: '',
  browser_engine: 'auto',
  custom_browser_path: '',
  timezone: 'Asia/Tokyo',
  locale: 'en-US',
  startup_url: '',
  color_tag: 'slate',
})

let pollTimer: ReturnType<typeof setInterval> | null = null
let cancelActivateRefresh: (() => void) | null = null
let hasBeenDeactivated = false
let refreshSeq = 0
let accountResetSeq = 0
const reloadLockedAfterReset = ref(isSafeBrowserReloadLockedAfterReset())

function resetAccountScopedState() {
  accountResetSeq += 1
  refreshSeq += 1
  markSafeBrowserAccountReset()
  reloadLockedAfterReset.value = true
  stopPolling()
  exits.value = []
  profiles.value = []
  statusMap.value = {}
  dialogOpen.value = false
  confirmDeleteTarget.value = null
  busyProfileId.value = null
  probingProfileId.value = null
  notice.value = ''
  error.value = ''
}

watch(
  () => platformStore.accountEpoch,
  (nextEpoch, prevEpoch) => {
    if (prevEpoch !== undefined && nextEpoch !== prevEpoch) {
      // Clear local view state and persist module-level lock across KeepAlive
      // unmount/remount so unpartitioned disk profiles are never auto-reloaded.
      resetAccountScopedState()
    }
  },
)

const runningCount = computed(
  () => Object.values(statusMap.value).filter((s) => s.state === 'running').length,
)

const onlineExitCount = computed(() => exits.value.filter((e) => e.online).length)

const defaultBrowserLabel = computed(() => {
  const list = capabilities.value?.browsers ?? []
  if (list.length === 0) return tr('未检测到', 'Not detected')
  return list[0]?.label ?? list[0]?.engine ?? 'Chromium'
})

const exitSelectItems = computed(() =>
  exits.value.map((ex) => ({
    value: ex.id,
    title: `${ex.region_label} · ${ex.name}${ex.rtt_ms != null ? ` (${ex.rtt_ms} ms)` : ''}`,
    name: ex.name,
    regionLabel: ex.region_label,
    rttMs: ex.rtt_ms ?? null,
    online: ex.online,
    suggestedTimezone: ex.suggested_timezone,
  })),
)

const browserEngineItems = computed(() => {
  const detected = capabilities.value?.browsers ?? []
  const items: Array<{ value: SafeBrowserEngine; label: string }> = [
    {
      value: 'auto',
      label:
        detected.length > 0
          ? `${tr('自动选择（推荐）', 'Auto (Recommended)')} · ${detected[0].label}`
          : tr('自动选择（推荐）', 'Auto (Recommended)'),
    },
  ]
  for (const b of detected) {
    if (b.engine === 'chrome' || b.engine === 'brave' || b.engine === 'edge' || b.engine === 'chromium') {
      items.push({ value: b.engine, label: b.label })
    }
  }
  items.push({ value: 'custom', label: tr('自定义本地路径…', 'Custom local path…') })
  return items
})

function statusFor(profileId: string): SafeBrowserRuntimeStatus | undefined {
  return statusMap.value[profileId]
}

function exitFor(exitNodeId: string): SafeBrowserExitInfo | undefined {
  return exits.value.find((e) => e.id === exitNodeId)
}

function exitDisplayLabel(exitNodeId: string): string {
  const ex = exitFor(exitNodeId)
  if (!ex) return exitNodeId || tr('未指定出口', 'Unassigned')
  return `${ex.region_label} · ${ex.name}`
}

function engineLabel(engine: SafeBrowserEngine): string {
  switch (engine) {
    case 'chrome':
      return 'Google Chrome'
    case 'brave':
      return 'Brave Browser'
    case 'edge':
      return 'Microsoft Edge'
    case 'chromium':
      return 'Chromium'
    case 'custom':
      return tr('自定义浏览器', 'Custom Binary')
    default:
      return defaultBrowserLabel.value
  }
}

function statusChip(profile: SafeBrowserProfile): { color: string; icon: string; label: string } {
  const st = statusFor(profile.id)
  if (st?.state === 'running') {
    return {
      color: 'success',
      icon: 'mdi-lock-check-outline',
      label: tr('运行中 · 出口已锁定', 'Running · Exit Pinned'),
    }
  }
  if (st?.state === 'blocked') {
    return {
      color: 'error',
      icon: 'mdi-shield-alert-outline',
      label: tr('已阻断', 'Blocked'),
    }
  }
  const ex = exitFor(profile.exit_node_id)
  if (ex && !ex.online) {
    return {
      color: 'warning',
      icon: 'mdi-alert-circle-outline',
      label: tr('出口不可用', 'Exit Offline'),
    }
  }
  if (exits.value.length > 0 && !ex) {
    return {
      color: 'warning',
      icon: 'mdi-alert-circle-outline',
      label: tr('出口未授权', 'Exit Unavailable'),
    }
  }
  return {
    color: 'default',
    icon: 'mdi-circle-outline',
    label: tr('已停止', 'Stopped'),
  }
}

function canStartProfile(profile: SafeBrowserProfile): boolean {
  if (!capabilities.value?.supported) return false
  if (profile.browser_engine !== 'custom' && capabilities.value.browsers.length === 0) {
    return false
  }
  const ex = exitFor(profile.exit_node_id)
  if (ex && !ex.online) return false
  return true
}

function verifiedLocation(st?: SafeBrowserRuntimeStatus): string {
  if (!st) return ''
  return [st.verified_exit_country, st.verified_exit_city].filter(Boolean).join(' · ')
}

function formatHostOnly(url: string): string {
  try {
    return new URL(url).host
  } catch {
    return url
  }
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`
}

function extractError(e: unknown): string {
  if (e instanceof Error && e.message) return e.message
  if (typeof e === 'string' && e.trim()) return e
  return tr('操作失败，请检查本机服务状态', 'Operation failed; check local daemon status')
}

function applyPreset(preset: WorkspacePreset) {
  activePresetKey.value = preset.key
  if (preset.defaultName) {
    const chosenExit = exitFor(form.exit_node_id)
    form.name = chosenExit ? `${preset.defaultName} · ${chosenExit.name}` : preset.defaultName
  } else {
    form.name = ''
  }
  form.startup_url = preset.startupUrl
  form.color_tag = preset.colorTag
}

function onExitChanged(exitId: string) {
  const ex = exitFor(exitId)
  if (!ex) return
  if (!timezoneManuallyEdited.value && ex.suggested_timezone) {
    form.timezone = ex.suggested_timezone
  }
}

function exitRttToneClass(ms?: number | null): string {
  const tier = vpnLatencyTier(ms)
  if (tier === 'good') return 'sb-rtt--good'
  if (tier === 'mid') return 'sb-rtt--mid'
  if (tier === 'warn') return 'sb-rtt--warn'
  return ''
}

function openCreateDialog(preset?: WorkspacePreset) {
  error.value = ''
  form.id = null
  timezoneManuallyEdited.value = false
  const preferredExit = exits.value.find((e) => e.online) ?? exits.value[0]
  form.exit_node_id = preferredExit?.id ?? ''
  form.timezone = preferredExit?.suggested_timezone || 'Asia/Tokyo'
  form.locale = 'en-US'
  form.browser_engine = 'auto'
  form.custom_browser_path = ''
  const chosenPreset = preset ?? WORKSPACE_PRESETS[0]
  applyPreset(chosenPreset)
  dialogOpen.value = true
}

function openEditDialog(profile: SafeBrowserProfile) {
  error.value = ''
  form.id = profile.id
  form.name = profile.name
  form.exit_node_id = profile.exit_node_id
  form.browser_engine = profile.browser_engine
  form.custom_browser_path = profile.custom_browser_path ?? ''
  form.timezone = profile.timezone
  form.locale = profile.locale || 'en-US'
  form.startup_url = profile.startup_url
  form.color_tag = (COLOR_TAGS.includes(profile.color_tag as SafeBrowserColorTag)
    ? profile.color_tag
    : 'slate') as SafeBrowserColorTag
  timezoneManuallyEdited.value = true
  dialogOpen.value = true
}

async function handleSave() {
  saving.value = true
  error.value = ''
  try {
    const saved = await saveSafeBrowserProfile({
      id: form.id,
      name: form.name.trim(),
      exit_node_id: form.exit_node_id,
      browser_engine: form.browser_engine,
      custom_browser_path:
        form.browser_engine === 'custom' ? form.custom_browser_path.trim() || null : null,
      timezone: form.timezone.trim(),
      locale: form.locale.trim() || 'en-US',
      startup_url: form.startup_url.trim(),
      color_tag: form.color_tag,
    })
    dialogOpen.value = false
    notice.value = form.id
      ? tr(`已保存工作区「${saved.name}」`, `Saved workspace "${saved.name}"`)
      : tr(`已创建工作区「${saved.name}」`, `Created workspace "${saved.name}"`)
    await refreshAll(false)
  } catch (e) {
    error.value = extractError(e)
  } finally {
    saving.value = false
  }
}

async function handleConfirmDelete() {
  const target = confirmDeleteTarget.value
  if (!target) return
  deleting.value = true
  error.value = ''
  try {
    await deleteSafeBrowserProfile(target.id)
    confirmDeleteTarget.value = null
    notice.value = tr(`已删除工作区「${target.name}」`, `Deleted workspace "${target.name}"`)
    await refreshAll(false)
  } catch (e) {
    error.value = extractError(e)
  } finally {
    deleting.value = false
  }
}

async function handleStart(profile: SafeBrowserProfile) {
  busyProfileId.value = profile.id
  error.value = ''
  try {
    const st = await startSafeBrowserProfile(profile.id)
    statusMap.value = { ...statusMap.value, [profile.id]: st }
    notice.value = tr(
      `已启动「${profile.name}」并锁定出口 ${st.exit_name || profile.exit_node_id}`,
      `Launched "${profile.name}" pinned to ${st.exit_name || profile.exit_node_id}`,
    )
    ensurePolling()
  } catch (e) {
    error.value = extractError(e)
    await pollStatuses()
  } finally {
    busyProfileId.value = null
  }
}

async function handleStop(profile: SafeBrowserProfile) {
  busyProfileId.value = profile.id
  error.value = ''
  try {
    const st = await stopSafeBrowserProfile(profile.id)
    statusMap.value = { ...statusMap.value, [profile.id]: st }
    notice.value = tr(`已停止「${profile.name}」并释放出口代理`, `Stopped "${profile.name}"`)
  } catch (e) {
    error.value = extractError(e)
  } finally {
    busyProfileId.value = null
  }
}

async function handleProbeExit(profile: SafeBrowserProfile) {
  probingProfileId.value = profile.id
  error.value = ''
  try {
    const res = await probeSafeBrowserExit(profile.id)
    const loc = [res.country, res.city].filter(Boolean).join(' · ')
    notice.value = tr(
      `出口实测通过：${res.exit_ip}${loc ? ` (${loc})` : ''} · ${res.latency_ms} ms`,
      `Verified live Exit IP: ${res.exit_ip}${loc ? ` (${loc})` : ''} · ${res.latency_ms} ms`,
    )
    await pollStatuses()
  } catch (e) {
    error.value = extractError(e)
    await pollStatuses()
  } finally {
    probingProfileId.value = null
  }
}

async function pollStatuses() {
  if (!capabilities.value?.supported) return
  const reqReset = accountResetSeq
  const reqEpoch = platformStore.accountEpoch
  try {
    const statuses = await getSafeBrowserStatus()
    if (reqReset !== accountResetSeq || reqEpoch !== platformStore.accountEpoch) return
    const next: Record<string, SafeBrowserRuntimeStatus> = {}
    for (const s of statuses) {
      next[s.profile_id] = s
    }
    statusMap.value = next
    if (Object.values(next).every((s) => s.state !== 'running')) {
      stopPolling()
    }
  } catch {
    /* keep existing status snapshot on transient poll error */
  }
}

function ensurePolling() {
  if (pollTimer !== null || !isActive.value) return
  pollTimer = setInterval(() => {
    if (isActive.value && runningCount.value > 0) {
      void pollStatuses()
    }
  }, 5_000)
}

function stopPolling() {
  if (pollTimer !== null) {
    clearInterval(pollTimer)
    pollTimer = null
  }
}

async function refreshAll(forceCaps = false) {
  if (forceCaps) {
    unlockSafeBrowserAfterManualRefresh()
    reloadLockedAfterReset.value = false
  }
  const locked = isSafeBrowserReloadLockedAfterReset()
  reloadLockedAfterReset.value = locked
  const mySeq = ++refreshSeq
  const reqReset = accountResetSeq
  const reqEpoch = platformStore.accountEpoch
  loading.value = true
  error.value = ''
  try {
    const caps = await getSafeBrowserCapabilities(forceCaps)
    if (mySeq !== refreshSeq || reqReset !== accountResetSeq || reqEpoch !== platformStore.accountEpoch) {
      return
    }
    capabilities.value = caps
    if (!caps.supported || locked) return

    const [exitList, profList, statuses] = await Promise.all([
      listSafeBrowserExits().catch(() => [] as SafeBrowserExitInfo[]),
      listSafeBrowserProfiles(),
      getSafeBrowserStatus().catch(() => [] as SafeBrowserRuntimeStatus[]),
    ])
    if (mySeq !== refreshSeq || reqReset !== accountResetSeq || reqEpoch !== platformStore.accountEpoch) {
      return
    }
    exits.value = exitList
    profiles.value = profList
    const next: Record<string, SafeBrowserRuntimeStatus> = {}
    for (const s of statuses) {
      next[s.profile_id] = s
    }
    statusMap.value = next
    if (runningCount.value > 0) {
      ensurePolling()
    }
  } catch (e) {
    if (mySeq !== refreshSeq || reqReset !== accountResetSeq || reqEpoch !== platformStore.accountEpoch) {
      return
    }
    error.value = extractError(e)
  } finally {
    if (mySeq === refreshSeq) {
      loading.value = false
    }
  }
}

onActivate(() => {
  if (!hasBeenDeactivated) return
  if (cancelActivateRefresh) {
    cancelActivateRefresh()
    cancelActivateRefresh = null
  }
  cancelActivateRefresh = scheduleAfterPaint(() => {
    cancelActivateRefresh = null
    if (isActive.value) {
      void refreshAll(false)
    }
  })
})

onDeactivate(() => {
  hasBeenDeactivated = true
  stopPolling()
  if (cancelActivateRefresh) {
    cancelActivateRefresh()
    cancelActivateRefresh = null
  }
})

onMounted(() => {
  window.addEventListener('mh:account-cleared', resetAccountScopedState)
  window.addEventListener('mh:session-ended', resetAccountScopedState)
  void refreshAll(false)
})

onBeforeUnmount(() => {
  window.removeEventListener('mh:account-cleared', resetAccountScopedState)
  window.removeEventListener('mh:session-ended', resetAccountScopedState)
  stopPolling()
  if (cancelActivateRefresh) {
    cancelActivateRefresh()
    cancelActivateRefresh = null
  }
})
</script>

<style scoped>
.sb-root {
  max-width: 1120px;
}

.sb-header-icon {
  width: 30px;
  height: 30px;
  border-radius: 8px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border: 1px solid rgba(var(--v-theme-primary), 0.22);
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
  flex-shrink: 0;
}

.sb-surface {
  background: var(--mh-surface);
  border: 1px solid var(--mh-hairline);
  border-radius: 14px;
  box-shadow: var(--mh-card-shadow);
}

.sb-notice-banner {
  padding: 14px 16px;
}

.sb-summary-bar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 16px;
  padding: 12px 18px;
  border: 1px solid var(--mh-hairline);
  border-radius: 12px;
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
}

.sb-metric {
  display: flex;
  align-items: baseline;
  gap: 8px;
}

.sb-metric-label {
  font-size: 0.75rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.sb-metric-value {
  font-size: 0.86rem;
  font-weight: 600;
  color: rgb(var(--v-theme-on-surface));
}

.sb-metric-divider {
  width: 1px;
  height: 18px;
  background: var(--mh-hairline);
}

.sb-empty {
  padding: 36px 24px;
  text-align: center;
  display: flex;
  flex-direction: column;
  align-items: center;
}

.sb-empty-icon {
  width: 48px;
  height: 48px;
  border-radius: 14px;
  border: 1px solid rgba(var(--v-theme-primary), 0.22);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
}

.sb-empty-copy {
  max-width: 520px;
}

.sb-preset-grid {
  width: 100%;
  max-width: 640px;
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 10px;
}

.sb-preset-card {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 12px 14px;
  border-radius: 11px;
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-tile-bg);
  box-shadow: var(--mh-tile-shadow);
  color: rgb(var(--v-theme-on-surface));
  cursor: pointer;
  transition: border-color 140ms ease, background-color 140ms ease, box-shadow 140ms ease;
}

.sb-preset-card:hover {
  border-color: var(--mh-border-hover);
  background: var(--mh-tile-hover);
  box-shadow: var(--mh-card-shadow-hover);
}

.sb-workspace-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(340px, 1fr));
  gap: 14px;
}

.sb-card {
  padding: 17px 18px;
  border-radius: 14px;
  background: var(--mh-surface);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-card-shadow);
  display: flex;
  flex-direction: column;
  transition: border-color 150ms ease, box-shadow 150ms ease;
}

.sb-card:hover {
  box-shadow: var(--mh-card-shadow-hover);
}

.sb-card--running {
  border-color: rgba(var(--v-theme-success), 0.45);
  box-shadow: 0 0 0 3px rgba(var(--v-theme-success), 0.1), var(--mh-card-shadow);
}

.sb-card--running:hover {
  border-color: rgba(var(--v-theme-success), 0.62);
  box-shadow: 0 0 0 3px rgba(var(--v-theme-success), 0.14), var(--mh-card-shadow-hover);
}

.sb-fact-list {
  display: flex;
  flex-direction: column;
  gap: 7px;
  padding-top: 10px;
  border-top: 1px solid var(--mh-hairline-subtle);
}

.sb-fact-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  font-size: 0.8rem;
}

.sb-fact-label {
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  display: inline-flex;
  align-items: center;
  flex-shrink: 0;
}

.sb-fact-value {
  font-weight: 500;
  text-align: right;
}

.sb-rtt {
  font-size: 0.72rem;
  font-weight: 600;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}
.sb-rtt--good {
  color: var(--mh-success-ink);
}
.sb-rtt--mid {
  color: var(--mh-primary-ink);
}
.sb-rtt--warn {
  color: var(--mh-warning-ink);
}

.sb-live-panel {
  padding: 11px 13px;
  border-radius: 10px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface-subtle);
}

.sb-live-stats {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 12px;
  font-size: 0.75rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.sb-underlay-pill {
  font-size: 0.68rem;
  font-weight: 600;
  padding: 2px 7px;
  border-radius: 999px;
  background: var(--mh-tonal-neutral-bg);
  border: 1px solid var(--mh-hairline-subtle);
  color: rgba(var(--v-theme-on-surface), 0.74);
}

.sb-inline-error {
  display: flex;
  align-items: flex-start;
  padding: 8px 10px;
  border-radius: 9px;
  background: var(--mh-tonal-error-bg);
  border: 1px solid rgba(var(--v-theme-error), 0.22);
  color: var(--mh-error-ink);
}

.sb-card-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-top: auto;
  padding-top: 4px;
}

.sb-dialog-card {
  background: var(--mh-surface);
  border: 1px solid var(--mh-hairline);
  border-radius: 14px !important;
}

.sb-two-col {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 10px;
}

@media (max-width: 560px) {
  .sb-two-col {
    grid-template-columns: 1fr;
  }
}

.sb-dialog-footnote {
  display: flex;
  align-items: flex-start;
  padding: 9px 11px;
  border-radius: 9px;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline-subtle);
}

/* Muted Sequoia-grade workspace indicator dots */
.sb-dot {
  width: 8px;
  height: 8px;
  border-radius: 999px;
  display: inline-block;
  flex-shrink: 0;
}

.sb-dot--slate { background: #64748b; }
.sb-dot--blue { background: #2563eb; }
.sb-dot--teal { background: #0d9488; }
.sb-dot--indigo { background: #4f46e5; }
.sb-dot--amber { background: #d97706; }
.sb-dot--rose { background: #e11d48; }
.sb-dot--violet { background: #7c3aed; }

.sb-color-btn {
  width: 24px;
  height: 24px;
  border-radius: 999px;
  border: 1px solid transparent;
  background: transparent;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  transition: border-color 120ms ease, background-color 120ms ease;
}

.sb-color-btn:hover:not(.sb-color-btn--active) {
  background: var(--mh-tonal-neutral-bg);
}

.sb-color-btn--active {
  border-color: rgb(var(--v-theme-primary));
  background: var(--mh-tonal-primary-bg);
}
</style>
