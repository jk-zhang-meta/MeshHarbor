// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  ChevronDown,
  ChevronRight,
  Cpu,
  FolderOpen,
  Globe,
  Moon,
  RotateCw,
  Settings,
  Shield,
  SlidersHorizontal,
  Sun,
} from 'lucide-react'
import {
  desktopApi,
  isMacDesktop,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type DesktopConfigEntry,
} from '@/platform'
import { formatDisplayVersion } from '@/lib/format'
import { useI18n, type LocaleCode } from '@/lib/i18n'
import { useTheme, type ThemeMode } from '@/lib/theme'
import {
  Badge,
  Button,
  InsetGroup,
  InsetRow,
  LoadingShell,
  PageHeader,
  PresencePill,
  SearchInput,
  SectionTitle,
  SegmentedControl,
  Switch,
  useToast,
} from '@/design-system'

function configEntrySource(
  entry: DesktopConfigEntry,
  tr: (zh: string, en: string) => string,
): { label: string; tone: 'neutral' | 'primary' } {
  if (entry.value === null || entry.value === undefined || entry.value === '') {
    return { label: tr('默认值', 'Default'), tone: 'neutral' }
  }
  if (entry.default !== null && entry.default !== undefined && entry.value === entry.default) {
    return { label: tr('默认', 'Default'), tone: 'neutral' }
  }
  return { label: tr('已配置', 'Configured'), tone: 'primary' }
}

export function SettingsPage() {
  const { tr, locale, setLocale } = useI18n()
  const { theme, setTheme } = useTheme()
  const toast = useToast()
  const queryClient = useQueryClient()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()

  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [advancedFilter, setAdvancedFilter] = useState('')

  const autostartQuery = useQuery({
    queryKey: queryKeys.daemon.autostart(epoch),
    queryFn: () => desktopApi.daemon.getAutostart(),
    refetchInterval: visible ? 30_000 : false,
    staleTime: 10_000,
  })

  const filesDirQuery = useQuery({
    queryKey: queryKeys.daemon.filesDir(epoch),
    queryFn: () => desktopApi.daemon.getFilesDir(),
    refetchInterval: visible ? 30_000 : false,
    staleTime: 10_000,
  })

  const permissionsQuery = useQuery({
    queryKey: queryKeys.daemon.permissions(epoch),
    queryFn: () => desktopApi.daemon.getPermissions(),
    refetchInterval: visible ? 15_000 : false,
    staleTime: 8_000,
  })

  const statusQuery = useQuery({
    queryKey: queryKeys.daemon.status(epoch),
    queryFn: () => desktopApi.daemon.getStatus(),
    refetchInterval: visible ? 10_000 : false,
    staleTime: 6_000,
  })

  const configEntriesQuery = useQuery({
    queryKey: queryKeys.daemon.configEntries(epoch),
    queryFn: () => desktopApi.daemon.getConfigEntries(),
    enabled: advancedOpen,
    staleTime: 30_000,
  })

  const autostartMutation = useMutation({
    mutationFn: (enabled: boolean) => desktopApi.daemon.setAutostart(enabled),
    onSuccess: (next) => {
      queryClient.setQueryData(queryKeys.daemon.autostart(epoch), next)
      toast.success(
        next.enabled
          ? tr('已启用开机自启动', 'Launch at login enabled')
          : tr('已关闭开机自启动', 'Launch at login disabled'),
      )
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('更新自启动设置失败', 'Failed to update autostart'),
      )
    },
  })

  const pickFilesDirMutation = useMutation({
    mutationFn: () => desktopApi.daemon.pickFilesDir(),
    onSuccess: (res) => {
      if (res.cancelled) return
      void queryClient.invalidateQueries({ queryKey: queryKeys.daemon.filesDir(epoch) })
      void queryClient.invalidateQueries({ queryKey: queryKeys.quickDrop.config(epoch) })
      toast.success(tr('文件下载目录已更改', 'Download folder updated'))
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('更改下载目录失败', 'Failed to change download folder'),
      )
    },
  })

  const requestPermissionMutation = useMutation({
    mutationFn: (which: 'screen' | 'input') => desktopApi.daemon.requestPermission(which),
    onSuccess: (_res, which) => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.daemon.permissions(epoch) })
      toast.info(
        which === 'screen'
          ? tr('已打开屏幕录制权限授权指引', 'Opened Screen Recording permission prompt')
          : tr('已打开辅助功能与输入监控授权指引', 'Opened Accessibility permission prompt'),
      )
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('申请系统权限失败', 'Failed to request permission'),
      )
    },
  })

  const restartDaemonMutation = useMutation({
    mutationFn: () => desktopApi.daemon.restartDaemon('settings'),
    onSuccess: (report) => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.daemon.status(epoch) })
      if (report.refusal) {
        toast.warning(report.refusal)
      } else {
        toast.success(tr('本地守护服务已重启', 'Local daemon service restarted'))
      }
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('重启本地服务失败', 'Failed to restart local service'),
      )
    },
  })

  const openDirSafely = async (
    action: () => Promise<void>,
    errorZh: string,
    errorEn: string,
  ) => {
    try {
      await action()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : tr(errorZh, errorEn))
    }
  }

  const autostart = autostartQuery.data
  const filesDir = filesDirQuery.data
  const permissions = permissionsQuery.data
  const status = statusQuery.data
  const showPermissions = isMacDesktop() || Boolean(permissions?.applicable)

  const resolvedFilesDir =
    filesDir?.effective || filesDir?.configured_resolved || filesDir?.configured || '—'
  const versionTag = formatDisplayVersion(status?.agent_version || '9.0.0') || '9'

  const filteredEntries = useMemo(() => {
    const entries = configEntriesQuery.data ?? []
    const q = advancedFilter.trim().toLowerCase()
    if (!q) return entries
    return entries.filter(
      (e) =>
        e.key.toLowerCase().includes(q) ||
        (e.value ?? '').toLowerCase().includes(q) ||
        (e.description ?? '').toLowerCase().includes(q) ||
        (e.group_label ?? e.group ?? '').toLowerCase().includes(q),
    )
  }, [configEntriesQuery.data, advancedFilter])

  return (
    <div data-testid="settings-page" className="w-full space-y-5">
      <PageHeader
        icon={<Settings className="h-[18px] w-[18px]" aria-hidden="true" />}
        title={tr('系统设置', 'Settings')}
        subtitle={tr(
          '管理开机启动、默认存储目录、外观语言、系统授权及本地守护服务。',
          'Manage startup behavior, download folder, appearance, language, permissions, and local daemon diagnostics.',
        )}
      />

      <div className="grid grid-cols-1 items-start gap-5 min-[1920px]:grid-cols-2">
      {/* General */}
      <section data-testid="settings-general-group">
        <SectionTitle>{tr('常规', 'General')}</SectionTitle>
        <InsetGroup>
          <InsetRow
            title={tr('开机自启动', 'Launch at Login')}
            description={
              autostart?.note ||
              tr(
                '登录操作系统时自动启动 MeshHarbor 后台守护进程与托盘图标。',
                'Automatically launch MeshHarbor daemon and menu bar icon when you sign in.',
              )
            }
          >
            <Switch
              testId="settings-autostart-switch"
              checked={Boolean(autostart?.enabled)}
              disabled={autostart?.supported === false || autostartMutation.isPending}
              onCheckedChange={(checked) => autostartMutation.mutate(checked)}
            />
          </InsetRow>

          <InsetRow
            title={tr('下载目录', 'Download Folder')}
            description={
              <span
                data-testid="settings-files-dir-path"
                className="break-all mh-mono"
              >
                {resolvedFilesDir}
              </span>
            }
          >
            <Button
              variant="secondary"
              size="sm"
              data-testid="settings-pick-files-dir"
              disabled={filesDir?.supported === false}
              loading={pickFilesDirMutation.isPending}
              onClick={() => pickFilesDirMutation.mutate()}
            >
              {tr('更改目录', 'Change')}
            </Button>
            <Button
              variant="ghost"
              size="sm"
              data-testid="settings-open-files-dir"
              icon={<FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() =>
                void openDirSafely(
                  () => desktopApi.daemon.openFilesDir(),
                  '无法打开下载目录',
                  'Unable to open download folder',
                )
              }
            >
              {tr('打开', 'Open')}
            </Button>
          </InsetRow>
        </InsetGroup>
      </section>

      {/* Appearance & Language */}
      <section data-testid="settings-appearance-group">
        <SectionTitle>{tr('外观与语言', 'Appearance & Language')}</SectionTitle>
        <InsetGroup>
          <InsetRow
            icon={
              theme === 'dark' ? (
                <Moon className="h-4 w-4" aria-hidden="true" />
              ) : (
                <Sun className="h-4 w-4" aria-hidden="true" />
              )
            }
            title={tr('外观主题', 'Appearance')}
            description={tr(
              '切换浅色或深色界面主题，实时同步到桌面托盘与弹窗。',
              'Switch between Light and Dark appearance across the desktop app.',
            )}
          >
            <SegmentedControl<ThemeMode>
              testId="settings-theme-control"
              size="sm"
              value={theme}
              onChange={setTheme}
              ariaLabel={tr('外观主题', 'Appearance')}
              options={[
                {
                  value: 'light',
                  label: tr('浅色', 'Light'),
                  icon: <Sun className="h-3.5 w-3.5" aria-hidden="true" />,
                  testId: 'settings-theme-light',
                },
                {
                  value: 'dark',
                  label: tr('深色', 'Dark'),
                  icon: <Moon className="h-3.5 w-3.5" aria-hidden="true" />,
                  testId: 'settings-theme-dark',
                },
              ]}
            />
          </InsetRow>

          <InsetRow
            icon={<Globe className="h-4 w-4" aria-hidden="true" />}
            title={tr('显示语言', 'Language')}
            description={tr(
              '切换主界面与系统托盘菜单的显示语言。',
              'Choose the display language for the desktop UI and tray menu.',
            )}
          >
            <SegmentedControl<LocaleCode>
              testId="settings-locale-control"
              size="sm"
              value={locale}
              onChange={setLocale}
              ariaLabel={tr('显示语言', 'Display language')}
              options={[
                {
                  value: 'zh-CN',
                  label: '简体中文',
                  testId: 'settings-locale-zh',
                },
                {
                  value: 'en',
                  label: 'English',
                  testId: 'settings-locale-en',
                },
              ]}
            />
          </InsetRow>
        </InsetGroup>
      </section>

      {/* System Permissions (macOS / when permissions reported) */}
      {showPermissions && (
        <section data-testid="settings-permissions-group">
          <SectionTitle>{tr('系统权限', 'System Permissions')}</SectionTitle>
          <InsetGroup>
            <InsetRow
              icon={<Shield className="h-4 w-4" aria-hidden="true" />}
              title={tr('屏幕录制', 'Screen Recording')}
              description={tr(
                '用于远程桌面共享本机画面。授权后可能需要重启应用生效。',
                'Required to capture and stream this display during remote desktop sessions.',
              )}
            >
              <Badge
                tone={permissions?.screen_recording ? 'success' : 'warning'}
                data-testid="settings-perm-screen-badge"
              >
                {permissions?.screen_recording
                  ? tr('已授权', 'Granted')
                  : tr('未授权', 'Not Granted')}
              </Badge>
              <Button
                variant="secondary"
                size="sm"
                data-testid="settings-perm-screen-btn"
                loading={
                  requestPermissionMutation.isPending &&
                  requestPermissionMutation.variables === 'screen'
                }
                onClick={() => requestPermissionMutation.mutate('screen')}
              >
                {tr('申请权限', 'Grant')}
              </Button>
            </InsetRow>

            <InsetRow
              icon={<Shield className="h-4 w-4" aria-hidden="true" />}
              title={tr('辅助功能 / 输入监控', 'Accessibility / Input Monitoring')}
              description={tr(
                '用于允许远程会话在本机注入键盘与鼠标控制事件。',
                'Required to inject remote keyboard and mouse control events.',
              )}
            >
              <Badge
                tone={permissions?.accessibility ? 'success' : 'warning'}
                data-testid="settings-perm-input-badge"
              >
                {permissions?.accessibility
                  ? tr('已授权', 'Granted')
                  : tr('未授权', 'Not Granted')}
              </Badge>
              <Button
                variant="secondary"
                size="sm"
                data-testid="settings-perm-input-btn"
                loading={
                  requestPermissionMutation.isPending &&
                  requestPermissionMutation.variables === 'input'
                }
                onClick={() => requestPermissionMutation.mutate('input')}
              >
                {tr('申请权限', 'Grant')}
              </Button>
            </InsetRow>
          </InsetGroup>
        </section>
      )}

      {/* Local Service & Diagnostics */}
      <section data-testid="settings-service-group">
        <SectionTitle>{tr('服务与诊断', 'Local Service & Diagnostics')}</SectionTitle>
        <InsetGroup>
          <InsetRow
            icon={<Cpu className="h-4 w-4" aria-hidden="true" />}
            title={tr('本地守护服务', 'Local Daemon Service')}
            description={tr(
              `版本 MeshHarbor ${versionTag}${status?.service_kind ? ` · 托管方式: ${status.service_kind}` : ''}`,
              `MeshHarbor ${versionTag}${status?.service_kind ? ` · Supervisor: ${status.service_kind}` : ''}`,
            )}
          >
            <PresencePill
              testId="settings-daemon-status-pill"
              status={status?.service_running ? 'online' : 'offline'}
              label={
                status?.service_running
                  ? tr('运行中', 'Running')
                  : tr('未运行', 'Stopped')
              }
            />
            <Button
              variant="secondary"
              size="sm"
              data-testid="settings-restart-daemon-btn"
              loading={restartDaemonMutation.isPending}
              icon={<RotateCw className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => restartDaemonMutation.mutate()}
            >
              {tr('重启服务', 'Restart Service')}
            </Button>
          </InsetRow>

          <InsetRow
            icon={<FolderOpen className="h-4 w-4" aria-hidden="true" />}
            title={tr('配置与诊断日志目录', 'Configuration & Log Folders')}
            description={tr(
              '快速打开本地配置文件与运行日志所在目录用于排查。',
              'Open local configuration and diagnostic log directories.',
            )}
          >
            <Button
              variant="secondary"
              size="sm"
              data-testid="settings-open-config-dir"
              onClick={() =>
                void openDirSafely(
                  () => desktopApi.daemon.openConfigDir(),
                  '无法打开配置目录',
                  'Unable to open config folder',
                )
              }
            >
              {tr('打开配置目录', 'Open Config Folder')}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              data-testid="settings-open-log-dir"
              onClick={() =>
                void openDirSafely(
                  () => desktopApi.daemon.openLogDir(),
                  '无法打开日志目录',
                  'Unable to open logs folder',
                )
              }
            >
              {tr('打开日志目录', 'Open Logs Folder')}
            </Button>
          </InsetRow>
        </InsetGroup>
      </section>

      {/* Advanced Service Parameters (Collapsible Read-Only Disclosure) */}
      <section data-testid="settings-advanced-group" className="min-[1920px]:col-span-2">
        <SectionTitle>{tr('高级排查', 'Advanced Diagnostics')}</SectionTitle>
        <InsetGroup>
          <button
            type="button"
            data-testid="settings-advanced-toggle"
            aria-expanded={advancedOpen}
            onClick={() => setAdvancedOpen((prev) => !prev)}
            className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition-colors hover:[background:var(--mh-surface-subtle)]"
          >
            <div className="flex min-w-0 items-center gap-2.5">
              <SlidersHorizontal
                className="h-4 w-4 shrink-0 [color:var(--mh-ink-muted)]"
                aria-hidden="true"
              />
              <div className="min-w-0">
                <div className="text-[13px] font-medium [color:var(--mh-ink)]">
                  {tr('高级配置只读排查', 'Advanced Service Parameters')}
                </div>
                <div className="text-[12px] [color:var(--mh-ink-muted)]">
                  {tr(
                    '展开查看本地守护进程当前生效的只读配置键、值与来源。',
                    'Inspect effective read-only daemon parameters, values, and sources.',
                  )}
                </div>
              </div>
            </div>
            <div className="flex shrink-0 items-center gap-2 [color:var(--mh-ink-muted)]">
              {configEntriesQuery.data && (
                <Badge tone="neutral" size="xs" mono>
                  {configEntriesQuery.data.length}
                </Badge>
              )}
              {advancedOpen ? (
                <ChevronDown className="h-4 w-4" aria-hidden="true" />
              ) : (
                <ChevronRight className="h-4 w-4" aria-hidden="true" />
              )}
            </div>
          </button>

          {advancedOpen && (
            <div
              data-testid="settings-advanced-panel"
              className="space-y-3 px-4 py-3.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[11.5px] [color:var(--mh-ink-muted)]">
                  {tr('只读视图 · 变更请通过对应功能页或配置文件操作', 'Read-only view for diagnostics')}
                </span>
                <div className="w-[220px] max-w-full">
                  <SearchInput
                    size="sm"
                    testId="settings-advanced-search"
                    value={advancedFilter}
                    onChange={setAdvancedFilter}
                    placeholder={tr('筛选参数键或分组…', 'Filter keys or groups…')}
                    clearLabel={tr('清除筛选', 'Clear filter')}
                  />
                </div>
              </div>

              {configEntriesQuery.isLoading ? (
                <LoadingShell compact label={tr('正在读取服务参数…', 'Loading service parameters…')} />
              ) : (
                <div className="overflow-x-auto rounded-[10px] border [border-color:var(--mh-hairline)]">
                  <table className="w-full border-collapse text-left text-[12px]">
                    <thead>
                      <tr className="border-b [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] text-[11px] font-semibold uppercase tracking-[0.03em] [color:var(--mh-ink-muted)]">
                        <th className="px-3 py-2">{tr('参数键', 'Key')}</th>
                        <th className="px-3 py-2">{tr('当前值', 'Value')}</th>
                        <th className="px-3 py-2">{tr('来源 / 分组', 'Source')}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--mh-hairline-subtle)]">
                      {filteredEntries.length === 0 ? (
                        <tr>
                          <td
                            colSpan={3}
                            className="px-3 py-5 text-center text-[12px] [color:var(--mh-ink-muted)]"
                          >
                            {tr('没有匹配的配置项', 'No matching parameters')}
                          </td>
                        </tr>
                      ) : (
                        filteredEntries.map((entry) => {
                          const src = configEntrySource(entry, tr)
                          return (
                            <tr
                              key={entry.key}
                              data-testid={`settings-config-row-${entry.key}`}
                              className="align-top hover:bg-[var(--mh-surface-subtle)]/60"
                            >
                              <td className="px-3 py-2">
                                <div className="font-medium mh-mono [color:var(--mh-ink)]">
                                  {entry.key}
                                </div>
                                {entry.description && (
                                  <div className="mt-0.5 text-[11px] leading-snug [color:var(--mh-ink-muted)]">
                                    {entry.description}
                                  </div>
                                )}
                              </td>
                              <td className="px-3 py-2">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="break-all mh-mono [color:var(--mh-ink-secondary)]">
                                    {entry.value ?? '—'}
                                  </span>
                                  {entry.restart_required && (
                                    <Badge tone="warning" size="xs">
                                      {tr('需重启', 'Restart')}
                                    </Badge>
                                  )}
                                </div>
                              </td>
                              <td className="px-3 py-2 whitespace-nowrap">
                                <div className="flex flex-wrap items-center gap-1">
                                  <Badge tone={src.tone} size="xs">
                                    {src.label}
                                  </Badge>
                                  {(entry.group_label || entry.group) && (
                                    <Badge tone="neutral" size="xs">
                                      {entry.group_label || entry.group}
                                    </Badge>
                                  )}
                                </div>
                              </td>
                            </tr>
                          )
                        })
                      )}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </InsetGroup>
      </section>
      </div>
    </div>
  )
}

export default SettingsPage
