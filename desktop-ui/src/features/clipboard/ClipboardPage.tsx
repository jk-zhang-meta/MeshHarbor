// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { useEffect, useMemo, useRef, useState, type FormEvent, type KeyboardEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Check,
  ClipboardList,
  Copy,
  Lock,
  Plus,
  RefreshCw,
  Send,
  ShieldCheck,
  X,
} from 'lucide-react'
import {
  DEFAULT_CLIPBOARD_EXCLUDED_APPS,
  DEFAULT_CLIPBOARD_MAX_BYTES,
  desktopApi,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type ClipboardConfig,
  type ClipboardHistoryItem,
} from '@/platform'
import { formatBytes, formatRelativeTime } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import {
  Badge,
  Button,
  Card,
  EmptyState,
  Input,
  InsetGroup,
  InsetRow,
  LoadingShell,
  OsIcon,
  PageHeader,
  SearchInput,
  SectionTitle,
  Select,
  Switch,
  Textarea,
  useToast,
} from '@/design-system'

const SIZE_PRESETS = [
  { bytes: 1 * 1024 * 1024, label: '1 MiB' },
  { bytes: 5 * 1024 * 1024, label: '5 MiB' },
  { bytes: 10 * 1024 * 1024, label: '10 MiB' },
  { bytes: 20 * 1024 * 1024, label: '20 MiB' },
] as const

function encodeUtf8Base64(text: string): string {
  const bytes = new TextEncoder().encode(text)
  let binary = ''
  const chunkSize = 0x8000
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, Math.min(i + chunkSize, bytes.length))
    binary += String.fromCharCode(...chunk)
  }
  return btoa(binary)
}

function decodeUtf8Base64(b64: string): string | null {
  try {
    const binary = atob(b64)
    const bytes = new Uint8Array(binary.length)
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i)
    }
    return new TextDecoder().decode(bytes)
  } catch {
    return null
  }
}

export function ClipboardPage() {
  const { tr, locale } = useI18n()
  const toast = useToast()
  const queryClient = useQueryClient()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()

  const [pushText, setPushText] = useState('')
  const [newExcludedApp, setNewExcludedApp] = useState('')
  const [searchQuery, setSearchQuery] = useState('')
  const [copiedId, setCopiedId] = useState<string | null>(null)
  const epochRef = useRef(epoch)

  // Clear local drafts strictly on account epoch transitions.
  useEffect(() => {
    if (epochRef.current !== epoch) {
      epochRef.current = epoch
      setPushText('')
      setNewExcludedApp('')
      setSearchQuery('')
      setCopiedId(null)
    }
  }, [epoch])

  const configQuery = useQuery({
    queryKey: queryKeys.clipboard.config(epoch),
    queryFn: () => desktopApi.clipboard.getConfig(),
    refetchInterval: visible ? 15_000 : false,
    staleTime: 6_000,
  })

  const historyQuery = useQuery({
    queryKey: queryKeys.clipboard.history(epoch),
    queryFn: () => desktopApi.clipboard.getHistory(),
    refetchInterval: visible ? 5_000 : false,
    staleTime: 3_000,
  })

  const devicesQuery = useQuery({
    queryKey: queryKeys.daemon.devices(epoch),
    queryFn: () => desktopApi.daemon.getDevices(),
    staleTime: 30_000,
  })

  const deviceOsById = useMemo(() => {
    const map = new Map<string, string>()
    for (const d of devicesQuery.data ?? []) {
      if (d.os) map.set(d.id, d.os)
    }
    return map
  }, [devicesQuery.data])

  const currentConfig: ClipboardConfig = useMemo(
    () =>
      configQuery.data ?? {
        enabled: true,
        max_bytes: DEFAULT_CLIPBOARD_MAX_BYTES,
        ignore_concealed: true,
        excluded_apps: [...DEFAULT_CLIPBOARD_EXCLUDED_APPS],
      },
    [configQuery.data],
  )

  const saveConfigMutation = useMutation({
    mutationFn: (next: ClipboardConfig) => desktopApi.clipboard.saveConfig(next),
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKeys.clipboard.config(epoch), updated)
      toast.success(tr('剪贴板同步设置已更新', 'Clipboard sync settings updated'))
    },
    onError: (err) => {
      toast.error(
        err instanceof Error
          ? err.message
          : tr('保存剪贴板设置失败', 'Failed to save clipboard settings'),
      )
    },
  })

  const pushMutation = useMutation({
    mutationFn: async (text: string) => {
      const content_b64 = encodeUtf8Base64(text)
      const res = await desktopApi.clipboard.push({ kind: 'text', content_b64 })
      if (!res.ok) {
        throw new Error(res.error || tr('推送剪贴板失败', 'Failed to push clipboard'))
      }
      return res
    },
    onSuccess: () => {
      setPushText('')
      void queryClient.invalidateQueries({ queryKey: queryKeys.clipboard.history(epoch) })
      toast.success(tr('已推送至本账号同步剪贴板', 'Pushed to account clipboard'))
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('推送失败', 'Failed to push clipboard'),
      )
    },
  })

  const applyMutation = useMutation({
    mutationFn: async (itemId: string) => {
      const res = await desktopApi.clipboard.apply(itemId)
      if (!res.ok) {
        throw new Error(res.error || tr('应用到本机失败', 'Failed to apply clipboard entry'))
      }
      return res
    },
    onSuccess: () => {
      toast.success(tr('已应用到本机剪贴板', 'Applied to local clipboard'))
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('应用到本机失败', 'Failed to apply clipboard entry'),
      )
    },
  })

  const updateConfig = (patch: Partial<ClipboardConfig>) => {
    saveConfigMutation.mutate({
      ...currentConfig,
      ...patch,
    })
  }

  const handleAddExcludedApp = (e?: FormEvent) => {
    e?.preventDefault()
    const clean = newExcludedApp.trim()
    if (!clean) return
    const exists = currentConfig.excluded_apps.some(
      (app) => app.toLowerCase() === clean.toLowerCase(),
    )
    if (exists) {
      toast.info(tr('该应用已在排除列表中', 'Application is already excluded'))
      setNewExcludedApp('')
      return
    }
    setNewExcludedApp('')
    updateConfig({ excluded_apps: [...currentConfig.excluded_apps, clean] })
  }

  const handleRemoveExcludedApp = (appName: string) => {
    updateConfig({
      excluded_apps: currentConfig.excluded_apps.filter((app) => app !== appName),
    })
  }

  const handlePush = () => {
    const clean = pushText.trim()
    if (!clean) return
    const byteLen = new TextEncoder().encode(clean).byteLength
    if (byteLen > currentConfig.max_bytes) {
      toast.error(
        tr(
          `内容大小超出当前上限 (${formatBytes(currentConfig.max_bytes)})`,
          `Content exceeds maximum size (${formatBytes(currentConfig.max_bytes)})`,
        ),
      )
      return
    }
    pushMutation.mutate(clean)
  }

  const handlePushKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault()
      handlePush()
    }
  }

  const handleCopyItem = async (item: ClipboardHistoryItem) => {
    const fullText =
      item.kind === 'text' && item.content_b64
        ? (decodeUtf8Base64(item.content_b64) ?? item.preview)
        : item.preview
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(fullText)
      }
      setCopiedId(item.id)
      window.setTimeout(() => {
        setCopiedId((cur) => (cur === item.id ? null : cur))
      }, 1500)
      toast.success(tr('已复制文本内容', 'Copied to clipboard'))
    } catch {
      toast.error(tr('复制失败，请使用「应用到本机」', 'Copy failed — try "Apply Local"'))
    }
  }

  const handleRefresh = () => {
    void queryClient.invalidateQueries({ queryKey: queryKeys.clipboard.all(epoch) })
  }

  const items = historyQuery.data?.items ?? []
  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    if (!q) return items
    return items.filter(
      (item) =>
        item.preview.toLowerCase().includes(q) ||
        item.source_device_name.toLowerCase().includes(q),
    )
  }, [items, searchQuery])

  const sizeOptions = useMemo(() => {
    const list: Array<{ value: string; label: string }> = SIZE_PRESETS.map((p) => ({
      value: String(p.bytes),
      label: p.label,
    }))
    if (!SIZE_PRESETS.some((p) => p.bytes === currentConfig.max_bytes)) {
      list.push({
        value: String(currentConfig.max_bytes),
        label: formatBytes(currentConfig.max_bytes),
      })
    }
    return list
  }, [currentConfig.max_bytes])

  const pushByteLen = useMemo(
    () => (pushText ? new TextEncoder().encode(pushText).byteLength : 0),
    [pushText],
  )

  return (
    <div data-testid="clipboard-page" className="space-y-5">
      <PageHeader
        icon={<ClipboardList className="h-[18px] w-[18px]" aria-hidden="true" />}
        title={tr('同步剪贴板', 'Clipboard Sync')}
        badge={
          <Badge tone="success" data-testid="clipboard-isolation-badge">
            <Lock className="h-3 w-3" aria-hidden="true" />
            {tr('仅限当前登录账号内同步', 'Current Account Only')}
          </Badge>
        }
        subtitle={tr(
          '在当前登录账号的在线设备间端到端加密同步剪贴板，绝不跨越账号边界。',
          'End-to-end encrypted clipboard sync strictly isolated to your signed-in account.',
        )}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Switch
              testId="clipboard-enabled-switch"
              checked={currentConfig.enabled}
              disabled={saveConfigMutation.isPending}
              label={tr('启用同步', 'Sync Enabled')}
              labelPosition="left"
              onCheckedChange={(checked) => updateConfig({ enabled: checked })}
            />
            <Button
              variant="secondary"
              size="sm"
              data-testid="clipboard-refresh-btn"
              loading={historyQuery.isFetching}
              icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={handleRefresh}
            >
              {tr('刷新', 'Refresh')}
            </Button>
          </div>
        }
      />

      {/* Manual Push Bar */}
      <Card padding="md" data-testid="clipboard-push-card" className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <h2 className="text-[13.5px] font-semibold [color:var(--mh-ink)]">
              {tr('手动推送文本', 'Manual Push')}
            </h2>
            <span className="text-[11.5px] [color:var(--mh-ink-muted)]">
              {tr('即时广播到你的所有在线设备', 'Broadcast immediately to your online devices')}
            </span>
          </div>
          {pushByteLen > 0 && (
            <span className="text-[11.5px] mh-mono [color:var(--mh-ink-muted)]">
              {formatBytes(pushByteLen)}
            </span>
          )}
        </div>
        <Textarea
          rows={2}
          data-testid="clipboard-push-input"
          value={pushText}
          onChange={(e) => setPushText(e.target.value)}
          onKeyDown={handlePushKeyDown}
          placeholder={tr(
            '输入或粘贴文本内容，点击右侧按钮推送至本账号同步剪贴板（⌘/Ctrl + Enter）…',
            'Type or paste text to push to your account clipboard (⌘/Ctrl + Enter)…',
          )}
        />
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="inline-flex items-center gap-1.5 text-[11.5px] [color:var(--mh-ink-muted)]">
            <ShieldCheck className="h-3.5 w-3.5 [color:var(--mh-success)]" aria-hidden="true" />
            {tr('内容仅在本账号设备间加密同步', 'Encrypted strictly within your account')}
          </span>
          <Button
            variant="primary"
            size="sm"
            data-testid="clipboard-push-btn"
            disabled={!pushText.trim() || pushMutation.isPending}
            loading={pushMutation.isPending}
            icon={<Send className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={handlePush}
          >
            {tr('推送到同步剪贴板', 'Push to Clipboard')}
          </Button>
        </div>
      </Card>

      {/* Sync Settings InsetGroup */}
      <section data-testid="clipboard-settings-group">
        <SectionTitle>{tr('同步与隐私防护设置', 'Sync & Privacy Settings')}</SectionTitle>
        <InsetGroup>
          <InsetRow
            title={tr('自动剪贴板同步', 'Automatic Clipboard Sync')}
            description={tr(
              '开启后本机复制的普通文本将自动加密同步至同一账号下的其他在线设备。',
              'Automatically sync copied content across online devices signed into this account.',
            )}
          >
            <Switch
              testId="clipboard-settings-enabled"
              checked={currentConfig.enabled}
              disabled={saveConfigMutation.isPending}
              onCheckedChange={(checked) => updateConfig({ enabled: checked })}
            />
          </InsetRow>

          <InsetRow
            title={tr('敏感与隐藏内容过滤', 'Privacy & Sensitive Filter')}
            description={tr(
              '自动跳过系统标记为 Concealed / Transient 的密码、验证码等敏感剪贴板条目。',
              'Automatically skip concealed or transient clipboard entries such as passwords and OTP codes.',
            )}
          >
            <Switch
              testId="clipboard-concealed-switch"
              checked={currentConfig.ignore_concealed}
              disabled={saveConfigMutation.isPending}
              onCheckedChange={(checked) => updateConfig({ ignore_concealed: checked })}
            />
          </InsetRow>

          <InsetRow
            title={tr('单条最大同步体积', 'Maximum Entry Size')}
            description={tr(
              '超过该体积的剪贴板内容将跳过同步，以节省带宽与内存。',
              'Entries larger than this threshold are skipped automatically.',
            )}
          >
            <div className="w-[140px]">
              <Select
                size="sm"
                data-testid="clipboard-max-size-select"
                value={String(currentConfig.max_bytes)}
                disabled={saveConfigMutation.isPending}
                onChange={(e) => {
                  const parsed = Number.parseInt(e.target.value, 10)
                  if (Number.isFinite(parsed) && parsed > 0) {
                    updateConfig({ max_bytes: parsed })
                  }
                }}
                options={sizeOptions}
              />
            </div>
          </InsetRow>

          <InsetRow
            stacked
            title={tr('排除应用列表', 'Excluded Applications')}
            description={tr(
              '来自以下前台应用的复制内容永不上传（例如密码管理器与钥匙串）。',
              'Clipboard copies originating from these applications are never synced.',
            )}
          >
            <div className="space-y-2.5">
              <div
                data-testid="clipboard-excluded-list"
                className="flex flex-wrap items-center gap-1.5"
              >
                {currentConfig.excluded_apps.length === 0 ? (
                  <span className="text-[12px] [color:var(--mh-ink-muted)]">
                    {tr('暂无排除应用', 'No excluded applications')}
                  </span>
                ) : (
                  currentConfig.excluded_apps.map((app) => (
                    <span
                      key={app}
                      data-testid={`clipboard-excluded-chip-${app}`}
                      className="inline-flex items-center gap-1 rounded-full border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-2.5 py-1 text-[12px] font-medium [color:var(--mh-ink-secondary)]"
                    >
                      <span>{app}</span>
                      <button
                        type="button"
                        aria-label={tr(`移除 ${app}`, `Remove ${app}`)}
                        disabled={saveConfigMutation.isPending}
                        onClick={() => handleRemoveExcludedApp(app)}
                        className="ml-0.5 flex h-4 w-4 items-center justify-center rounded-full [color:var(--mh-ink-muted)] hover:[background:var(--mh-tonal-neutral-hover)] hover:[color:var(--mh-ink)]"
                      >
                        <X className="h-3 w-3" aria-hidden="true" />
                      </button>
                    </span>
                  ))
                )}
              </div>

              <form onSubmit={handleAddExcludedApp} className="flex flex-wrap items-center gap-2">
                <div className="min-w-[180px] flex-1 max-w-[300px]">
                  <Input
                    size="sm"
                    data-testid="clipboard-excluded-input"
                    value={newExcludedApp}
                    onChange={(e) => setNewExcludedApp(e.target.value)}
                    placeholder={tr(
                      '添加排除应用名，如 1Password…',
                      'Add app name, e.g. 1Password…',
                    )}
                  />
                </div>
                <Button
                  type="submit"
                  variant="secondary"
                  size="sm"
                  data-testid="clipboard-excluded-add-btn"
                  disabled={!newExcludedApp.trim() || saveConfigMutation.isPending}
                  icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  {tr('添加', 'Add')}
                </Button>
              </form>
            </div>
          </InsetRow>
        </InsetGroup>
      </section>

      {/* Sync History List */}
      <section data-testid="clipboard-history-section">
        <SectionTitle
          action={
            <div className="w-[220px] max-w-full">
              <SearchInput
                size="sm"
                testId="clipboard-history-search"
                value={searchQuery}
                onChange={setSearchQuery}
                placeholder={tr('搜索历史内容或设备…', 'Search history or device…')}
                clearLabel={tr('清除搜索', 'Clear search')}
              />
            </div>
          }
        >
          {tr(`同步历史 (${items.length})`, `Sync History (${items.length})`)}
        </SectionTitle>

        <Card padding="none">
          {historyQuery.isLoading ? (
            <LoadingShell compact label={tr('正在加载剪贴板历史…', 'Loading clipboard history…')} />
          ) : filteredItems.length === 0 ? (
            <EmptyState
              compact
              icon={<ClipboardList className="h-5 w-5" aria-hidden="true" />}
              title={
                searchQuery.trim()
                  ? tr('未找到匹配的剪贴板条目', 'No matching clipboard entries')
                  : tr('暂无同步历史', 'No clipboard history yet')
              }
              description={
                searchQuery.trim()
                  ? tr('尝试更换关键词或清除搜索条件。', 'Try another search query or clear the filter.')
                  : tr(
                      '在你的任意在线设备复制文本，或在上方手动推送后即可在此查看。',
                      'Copy text on any online device or push manually above to see entries here.',
                    )
              }
            />
          ) : (
            <div className="divide-y divide-[var(--mh-hairline-subtle)]">
              {filteredItems.map((item) => {
                const osHint = deviceOsById.get(item.source_device_id) ?? item.source_device_name
                const isCopied = copiedId === item.id
                return (
                  <div
                    key={item.id}
                    data-testid={`clipboard-item-${item.id}`}
                    className="space-y-2 px-4 py-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2 text-[12px] [color:var(--mh-ink-secondary)]">
                        <OsIcon os={osHint} size={15} />
                        <span
                          title={item.source_device_name}
                          className="min-w-0 truncate font-medium [color:var(--mh-ink)]"
                        >
                          {item.source_device_name}
                        </span>
                        <Badge tone="neutral" size="xs" className="shrink-0">
                          {item.kind === 'image_png' ? 'PNG' : tr('文本', 'Text')}
                        </Badge>
                        <span className="shrink-0 whitespace-nowrap mh-mono text-[11px] [color:var(--mh-ink-muted)]">
                          {formatBytes(item.size_bytes)}
                        </span>
                        <span className="shrink-0 whitespace-nowrap text-[11px] [color:var(--mh-ink-muted)]">
                          · {formatRelativeTime(item.created_at_ms, locale)}
                        </span>
                      </div>

                      <div className="flex shrink-0 items-center gap-1.5">
                        <Button
                          variant="tonal"
                          size="xs"
                          data-testid={`clipboard-apply-${item.id}`}
                          disabled={applyMutation.isPending}
                          onClick={() => applyMutation.mutate(item.id)}
                        >
                          {tr('应用到本机', 'Apply Local')}
                        </Button>
                        <Button
                          variant="secondary"
                          size="xs"
                          data-testid={`clipboard-copy-${item.id}`}
                          icon={
                            isCopied ? (
                              <Check className="h-3 w-3" aria-hidden="true" />
                            ) : (
                              <Copy className="h-3 w-3" aria-hidden="true" />
                            )
                          }
                          onClick={() => void handleCopyItem(item)}
                        >
                          {isCopied ? tr('已复制', 'Copied') : tr('复制', 'Copy')}
                        </Button>
                      </div>
                    </div>

                    <pre className="max-h-[96px] overflow-y-auto whitespace-pre-wrap break-all rounded-[9px] [background:var(--mh-surface-subtle)] px-3 py-2 text-[12px] leading-relaxed mh-mono mh-scroll [color:var(--mh-ink)]">
                      {item.preview}
                    </pre>
                  </div>
                )
              })}
            </div>
          )}
        </Card>
      </section>
    </div>
  )
}

export default ClipboardPage
