// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * VPN Subscriptions & Profile Override YAML Panel:
 * - Lists all subscriptions with active/official badges, node counts, relative sync time,
 *   traffic usage bar, and expiry info.
 * - Actions: Switch Active, Sync Now, Edit Override YAML (Drawer with `vpn_draft_dirty`
 *   lifecycle lease & unsaved-changes guard), Delete (with confirm Dialog).
 * - "Add Subscription" Dialog (Name, URL, auto-update interval).
 */
import { useCallback, useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  CheckCircle2,
  Clock,
  FileCode2,
  Link2,
  Plus,
  RefreshCw,
  Rss,
  Save,
  Trash2,
} from 'lucide-react'
import {
  desktopApi,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type LocalVpnSnapshot,
  type LocalVpnSubscriptionItem,
} from '@/platform'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  Dialog,
  Drawer,
  EmptyState,
  Input,
  LoadingShell,
  SegmentedControl,
  Textarea,
  useToast,
} from '@/design-system'
import { formatBytes, formatRelativeTime } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { cn } from '@/lib/cn'

export interface VpnSubscriptionsPanelProps {
  snapshot: LocalVpnSnapshot
}

type DocViewTab = 'override' | 'raw'

export function VpnSubscriptionsPanel({ snapshot }: VpnSubscriptionsPanelProps) {
  const { tr, locale } = useI18n()
  const toast = useToast()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()
  const queryClient = useQueryClient()

  const subsQuery = useQuery({
    queryKey: queryKeys.vpn.subscriptions(epoch),
    queryFn: () => desktopApi.vpn.listSubscriptions(),
    refetchInterval: visible ? 30_000 : false,
    staleTime: 10_000,
  })

  const items: LocalVpnSubscriptionItem[] = subsQuery.data?.items ?? snapshot.subscriptions ?? []
  const activeSubId = subsQuery.data?.active_subscription_id ?? snapshot.active_subscription_id

  // Add Subscription Dialog State
  const [addOpen, setAddOpen] = useState(false)
  const [newName, setNewName] = useState('')
  const [newUrl, setNewUrl] = useState('')

  // Delete Confirm Dialog State
  const [deleteTarget, setDeleteTarget] = useState<LocalVpnSubscriptionItem | null>(null)

  // Syncing per-profile state
  const [syncingId, setSyncingId] = useState<string | null>(null)

  // Override YAML Drawer State
  const [editingSub, setEditingSub] = useState<LocalVpnSubscriptionItem | null>(null)
  const [docViewTab, setDocViewTab] = useState<DocViewTab>('override')
  const [draftOverrideYaml, setDraftOverrideYaml] = useState('')
  const [savedOverrideYaml, setSavedOverrideYaml] = useState('')
  const [confirmDiscardOpen, setConfirmDiscardOpen] = useState(false)

  const profileDocQuery = useQuery({
    queryKey: queryKeys.vpn.profileDoc(epoch, editingSub?.id ?? ''),
    queryFn: () => desktopApi.vpn.getProfileDoc(editingSub!.id),
    enabled: Boolean(editingSub),
    staleTime: 0,
  })

  useEffect(() => {
    if (!editingSub || !profileDocQuery.data) return
    setDraftOverrideYaml(profileDocQuery.data.override_yaml ?? '')
    setSavedOverrideYaml(profileDocQuery.data.override_yaml ?? '')
  }, [editingSub, profileDocQuery.data])

  const isEditorDirty = Boolean(editingSub) && draftOverrideYaml !== savedOverrideYaml

  // Hold lifecycle dirty lease whenever YAML override has unsaved edits
  useEffect(() => {
    desktopApi.lifecycle.setLease('vpn_draft_dirty', isEditorDirty)
    return () => {
      desktopApi.lifecycle.setLease('vpn_draft_dirty', false)
    }
  }, [isEditorDirty])

  const invalidateVpn = useCallback(async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: queryKeys.vpn.subscriptions(epoch) }),
      queryClient.invalidateQueries({ queryKey: queryKeys.vpn.snapshot(epoch) }),
    ])
  }, [epoch, queryClient])

  const selectMutation = useMutation({
    mutationFn: (profileId: string) => desktopApi.vpn.selectSubscription(profileId),
    onSuccess: async () => {
      await invalidateVpn()
      toast.success(tr('已切换当前生效订阅', 'Switched active subscription'))
    },
    onError: (err) => {
      toast.error(
        tr(
          `切换订阅失败：${err instanceof Error ? err.message : String(err)}`,
          `Failed to switch subscription: ${err instanceof Error ? err.message : String(err)}`,
        ),
      )
    },
  })

  const upsertMutation = useMutation({
    mutationFn: async () => {
      await desktopApi.vpn.upsertSubscription({
        name: newName.trim(),
        url: newUrl.trim() || undefined,
      })
    },
    onSuccess: async () => {
      setAddOpen(false)
      setNewName('')
      setNewUrl('')
      await invalidateVpn()
      toast.success(tr('已添加并保存订阅配置', 'Subscription added successfully'))
    },
    onError: (err) => {
      toast.error(
        tr(
          `导入订阅失败：${err instanceof Error ? err.message : String(err)}`,
          `Failed to add subscription: ${err instanceof Error ? err.message : String(err)}`,
        ),
      )
    },
  })

  const removeMutation = useMutation({
    mutationFn: (profileId: string) => desktopApi.vpn.removeSubscription(profileId),
    onSuccess: async () => {
      setDeleteTarget(null)
      await invalidateVpn()
      toast.success(tr('已删除订阅', 'Subscription deleted'))
    },
    onError: (err) => {
      toast.error(
        tr(
          `删除订阅失败：${err instanceof Error ? err.message : String(err)}`,
          `Failed to delete subscription: ${err instanceof Error ? err.message : String(err)}`,
        ),
      )
    },
  })

  const saveDocMutation = useMutation({
    mutationFn: async () => {
      if (!editingSub) return
      await desktopApi.vpn.saveProfileDoc(editingSub.id, draftOverrideYaml)
    },
    onSuccess: async () => {
      setSavedOverrideYaml(draftOverrideYaml)
      setConfirmDiscardOpen(false)
      if (editingSub) {
        await queryClient.invalidateQueries({
          queryKey: queryKeys.vpn.profileDoc(epoch, editingSub.id),
        })
      }
      await invalidateVpn()
      toast.success(tr('已保存自定义覆盖配置', 'Override YAML saved'))
    },
    onError: (err) => {
      toast.error(
        tr(
          `保存配置失败：${err instanceof Error ? err.message : String(err)}`,
          `Failed to save override YAML: ${err instanceof Error ? err.message : String(err)}`,
        ),
      )
    },
  })

  const handleSync = useCallback(
    async (profileId?: string) => {
      const target = profileId ?? activeSubId
      setSyncingId(target)
      try {
        await desktopApi.vpn.syncSubscription(profileId)
        await invalidateVpn()
        toast.success(tr('订阅同步成功', 'Subscription synced'))
      } catch (err) {
        toast.error(
          tr(
            `订阅同步失败：${err instanceof Error ? err.message : String(err)}`,
            `Sync failed: ${err instanceof Error ? err.message : String(err)}`,
          ),
        )
      } finally {
        setSyncingId(null)
      }
    },
    [activeSubId, invalidateVpn, toast, tr],
  )

  const handleRequestCloseDrawer = useCallback(
    (nextOpen: boolean) => {
      if (nextOpen) return
      if (isEditorDirty) {
        setConfirmDiscardOpen(true)
        return
      }
      setEditingSub(null)
      setConfirmDiscardOpen(false)
    },
    [isEditorDirty],
  )

  const openEditor = useCallback((sub: LocalVpnSubscriptionItem) => {
    setDocViewTab('override')
    setConfirmDiscardOpen(false)
    setDraftOverrideYaml('')
    setSavedOverrideYaml('')
    setEditingSub(sub)
  }, [])

  const canSubmitAdd = useMemo(() => newName.trim().length > 0, [newName])

  return (
    <div className="space-y-4" data-testid="vpn-subscriptions-panel">
      {/* Header Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex items-center gap-2">
          <Rss className="h-4 w-4 [color:var(--mh-primary)]" aria-hidden="true" />
          <h2 className="text-[14px] font-semibold [color:var(--mh-ink)]">
            {tr('订阅管理', 'Subscriptions')}
          </h2>
          <Badge tone="neutral" size="xs" mono>
            {items.length}
          </Badge>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            loading={syncingId === activeSubId}
            data-testid="vpn-sync-active-sub-btn"
            icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => void handleSync(activeSubId)}
          >
            {tr('立即同步当前订阅', 'Sync Active')}
          </Button>
          <Button
            variant="primary"
            size="sm"
            data-testid="vpn-add-subscription-btn"
            icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => setAddOpen(true)}
          >
            {tr('导入订阅', 'Add Subscription')}
          </Button>
        </div>
      </div>

      {/* Subscriptions Grid */}
      {subsQuery.isLoading && items.length === 0 ? (
        <LoadingShell label={tr('正在加载订阅列表…', 'Loading subscriptions…')} />
      ) : items.length === 0 ? (
        <Card padding="lg">
          <EmptyState
            icon={<Rss className="h-5 w-5" aria-hidden="true" />}
            title={tr('暂无订阅配置', 'No Subscriptions Yet')}
            description={tr(
              '导入您的订阅链接或登录账号以同步节点列表。',
              'Import a subscription URL or sign in to sync your proxy profiles.',
            )}
            action={
              <Button
                variant="primary"
                size="sm"
                icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => setAddOpen(true)}
              >
                {tr('导入订阅', 'Add Subscription')}
              </Button>
            }
          />
        </Card>
      ) : (
        <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,380px),1fr))] gap-3" data-testid="vpn-subscriptions-list">
          {items.map((sub) => {
            const isActive = sub.id === activeSubId
            const isOfficial = Boolean(sub.is_official || sub.id === 'auto')
            const isSyncing = syncingId === sub.id
            const usedBytes = (sub.userinfo?.upload ?? 0) + (sub.userinfo?.download ?? 0)
            const totalBytes = sub.userinfo?.total ?? 0
            const usagePct =
              totalBytes > 0 ? Math.min(100, Math.round((usedBytes / totalBytes) * 100)) : null

            return (
              <Card
                key={sub.id}
                active={isActive}
                activeTone="primary"
                padding="md"
                className="flex flex-col justify-between gap-3.5"
                data-testid={`vpn-sub-card-${sub.id}`}
              >
                <div className="space-y-2.5">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <h3 className="truncate text-[14px] font-semibold [color:var(--mh-ink)]">
                          {sub.name}
                        </h3>
                        {isActive && (
                          <Badge tone="success" size="xs">
                            <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                            {tr('当前生效', 'Active')}
                          </Badge>
                        )}
                        {isOfficial && (
                          <Badge tone="primary" size="xs">
                            {tr('官方订阅', 'Official')}
                          </Badge>
                        )}
                      </div>

                      {sub.url && (
                        <div className="mt-1 flex items-center gap-1 text-[11.5px] mh-mono [color:var(--mh-ink-muted)]">
                          <Link2 className="h-3 w-3 shrink-0" aria-hidden="true" />
                          <span className="truncate" title={sub.url}>
                            {sub.url}
                          </span>
                        </div>
                      )}
                    </div>

                    <Badge tone="neutral" mono size="sm">
                      {sub.node_count ?? 0} {tr('节点', 'nodes')}
                    </Badge>
                  </div>

                  {/* Metadata & Traffic Bar */}
                  <div className="flex flex-wrap items-center gap-3 text-[11.5px] [color:var(--mh-ink-muted)]">
                    <span className="inline-flex items-center gap-1">
                      <Clock className="h-3 w-3" aria-hidden="true" />
                      {tr('更新于 ', 'Synced ')}
                      {formatRelativeTime(sub.updated_at_ms, locale)}
                    </span>
                    {sub.userinfo?.expire ? (
                      <span>
                        {tr('有效期：', 'Expires: ')}
                        {formatRelativeTime(sub.userinfo.expire, locale)}
                      </span>
                    ) : null}
                  </div>

                  {usagePct !== null && (
                    <div className="space-y-1">
                      <div className="flex items-center justify-between text-[11.5px] mh-mono [color:var(--mh-ink-secondary)]">
                        <span>
                          {formatBytes(usedBytes)} / {formatBytes(totalBytes)}
                        </span>
                        <span>{usagePct}%</span>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded-full [background:var(--mh-tonal-neutral)]">
                        <div
                          style={{ width: `${usagePct}%` }}
                          className={cn(
                            'h-full rounded-full transition-[width] duration-300',
                            usagePct >= 95
                              ? '[background:var(--mh-error)]'
                              : usagePct >= 80
                                ? '[background:var(--mh-warning)]'
                                : '[background:var(--mh-primary)]',
                          )}
                        />
                      </div>
                    </div>
                  )}
                </div>

                {/* Action Bar */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-t [border-color:var(--mh-hairline-subtle)] pt-3">
                  <div className="flex flex-wrap items-center gap-1.5">
                    {!isActive && (
                      <Button
                        variant="tonal"
                        size="xs"
                        loading={selectMutation.isPending}
                        data-testid={`vpn-sub-select-${sub.id}`}
                        onClick={() => selectMutation.mutate(sub.id)}
                      >
                        {tr('启用此订阅', 'Use Profile')}
                      </Button>
                    )}
                    <Button
                      variant="secondary"
                      size="xs"
                      loading={isSyncing}
                      data-testid={`vpn-sub-sync-${sub.id}`}
                      icon={<RefreshCw className="h-3 w-3" aria-hidden="true" />}
                      onClick={() => void handleSync(sub.id)}
                    >
                      {tr('同步', 'Sync')}
                    </Button>
                    <Button
                      variant="secondary"
                      size="xs"
                      data-testid={`vpn-sub-edit-${sub.id}`}
                      icon={<FileCode2 className="h-3 w-3" aria-hidden="true" />}
                      onClick={() => openEditor(sub)}
                    >
                      {tr('覆盖配置', 'Override YAML')}
                    </Button>
                  </div>

                  {!isOfficial && (
                    <Button
                      variant="ghost"
                      size="xs"
                      data-testid={`vpn-sub-delete-${sub.id}`}
                      aria-label={tr('删除订阅', 'Delete subscription')}
                      className="[color:var(--mh-error-ink)] hover:[background:var(--mh-tonal-error)]"
                      icon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
                      onClick={() => setDeleteTarget(sub)}
                    />
                  )}
                </div>
              </Card>
            )
          })}
        </div>
      )}

      {/* Add Subscription Dialog */}
      <Dialog
        open={addOpen}
        onOpenChange={setAddOpen}
        title={tr('导入外部订阅', 'Add Subscription')}
        description={tr(
          '输入订阅名称与链接地址，代理核心将自动拉取并解析可用节点。',
          'Provide a name and subscription URL. Proxy Core will fetch and parse nodes automatically.',
        )}
        maxWidth={480}
        testId="vpn-add-sub-dialog"
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setAddOpen(false)}>
              {tr('取消', 'Cancel')}
            </Button>
            <Button
              variant="primary"
              size="sm"
              disabled={!canSubmitAdd}
              loading={upsertMutation.isPending}
              data-testid="vpn-add-sub-submit"
              onClick={() => upsertMutation.mutate()}
            >
              {tr('导入并保存', 'Import & Save')}
            </Button>
          </>
        }
      >
        <div className="space-y-3.5">
          <div className="space-y-1.5">
            <label
              htmlFor="vpn-sub-name-input"
              className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
            >
              {tr('订阅名称', 'Subscription Name')}
            </label>
            <Input
              id="vpn-sub-name-input"
              value={newName}
              onChange={(e) => setNewName(e.currentTarget.value)}
              placeholder={tr('例如：公司专线备份', 'e.g. Lab Backup Profile')}
              data-testid="vpn-add-sub-name"
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="vpn-sub-url-input"
              className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
            >
              {tr('订阅链接 (URL)', 'Subscription URL')}
            </label>
            <Input
              id="vpn-sub-url-input"
              mono
              value={newUrl}
              onChange={(e) => setNewUrl(e.currentTarget.value)}
              placeholder="https://example.com/subscription.yaml"
              data-testid="vpn-add-sub-url"
            />
            <p className="text-[11.5px] [color:var(--mh-ink-muted)]">
              {tr(
                '支持标准订阅链接，添加后可随时点击「立即同步」更新节点列表。',
                'Supports standard subscription URLs; click Sync anytime to refresh nodes.',
              )}
            </p>
          </div>
        </div>
      </Dialog>

      {/* Delete Subscription Confirmation Dialog */}
      <Dialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null)
        }}
        title={tr('删除订阅配置', 'Delete Subscription')}
        description={
          deleteTarget
            ? tr(
                `确定要移除订阅“${deleteTarget.name}”吗？其自定义覆盖配置也将一并删除。`,
                `Remove subscription "${deleteTarget.name}"? Its override YAML will also be deleted.`,
              )
            : undefined
        }
        maxWidth={420}
        testId="vpn-sub-delete-dialog"
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setDeleteTarget(null)}>
              {tr('取消', 'Cancel')}
            </Button>
            <Button
              variant="danger"
              size="sm"
              loading={removeMutation.isPending}
              data-testid="vpn-sub-delete-confirm"
              onClick={() => {
                if (deleteTarget) removeMutation.mutate(deleteTarget.id)
              }}
            >
              {tr('确认删除', 'Delete')}
            </Button>
          </>
        }
      />

      {/* Override YAML Drawer with Dirty Lease & Guard */}
      <Drawer
        open={Boolean(editingSub)}
        onOpenChange={handleRequestCloseDrawer}
        title={
          editingSub
            ? tr(`配置覆盖 · ${editingSub.name}`, `Profile Override · ${editingSub.name}`)
            : tr('配置覆盖', 'Profile Override')
        }
        subtitle={
          isEditorDirty
            ? tr('有未保存的更改', 'Unsaved changes')
            : tr('用于微调策略组、DNS 或附加分流规则', 'Customize rules, DNS, or group overrides')
        }
        width={560}
        testId="vpn-profile-yaml-drawer"
        headerActions={
          isEditorDirty ? (
            <Badge tone="warning" size="xs">
              {tr('未保存', 'Unsaved')}
            </Badge>
          ) : undefined
        }
        footer={
          <>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => handleRequestCloseDrawer(false)}
            >
              {tr('关闭', 'Close')}
            </Button>
            <Button
              variant="primary"
              size="sm"
              disabled={!isEditorDirty}
              loading={saveDocMutation.isPending}
              data-testid="vpn-save-override-yaml-btn"
              icon={<Save className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => saveDocMutation.mutate()}
            >
              {tr('保存覆盖配置', 'Save Override')}
            </Button>
          </>
        }
      >
        <div className="space-y-3.5">
          {confirmDiscardOpen && (
            <AlertBanner
              tone="warning"
              title={tr('尚有未保存的 YAML 修改', 'Unsaved YAML changes')}
              action={
                <div className="flex items-center gap-1.5">
                  <Button
                    variant="secondary"
                    size="xs"
                    onClick={() => setConfirmDiscardOpen(false)}
                  >
                    {tr('继续编辑', 'Keep Editing')}
                  </Button>
                  <Button
                    variant="danger"
                    size="xs"
                    data-testid="vpn-discard-yaml-btn"
                    onClick={() => {
                      setConfirmDiscardOpen(false)
                      setEditingSub(null)
                    }}
                  >
                    {tr('放弃更改', 'Discard')}
                  </Button>
                </div>
              }
            >
              {tr('关闭面板将丢失当前未保存的修改。', 'Closing now will discard your unsaved edits.')}
            </AlertBanner>
          )}

          <div className="flex items-center justify-between gap-2">
            <SegmentedControl
              size="sm"
              value={docViewTab}
              onChange={setDocViewTab}
              options={[
                { value: 'override', label: tr('覆盖配置 (可编辑)', 'Override YAML') },
                { value: 'raw', label: tr('原始订阅 (只读)', 'Raw Profile (Read-Only)') },
              ]}
            />
          </div>

          {profileDocQuery.isLoading ? (
            <LoadingShell compact label={tr('正在读取配置文件…', 'Loading profile document…')} />
          ) : docViewTab === 'override' ? (
            <Textarea
              mono
              rows={20}
              value={draftOverrideYaml}
              onChange={(e) => setDraftOverrideYaml(e.currentTarget.value)}
              placeholder={tr(
                '# 在此编写 YAML 覆盖片段，例如：\n# rules:\n#   - DOMAIN-SUFFIX,example.com,DIRECT',
                '# Add YAML override snippets here, e.g.:\n# rules:\n#   - DOMAIN-SUFFIX,example.com,DIRECT',
              )}
              data-testid="vpn-override-yaml-textarea"
              className="h-[calc(100vh-280px)] min-h-[380px] resize-y"
            />
          ) : (
            <pre className="h-[calc(100vh-280px)] min-h-[380px] overflow-auto rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface)] p-3 text-[12px] leading-relaxed mh-mono [color:var(--mh-ink-secondary)] mh-scroll">
              {profileDocQuery.data?.raw_yaml || tr('# 当前订阅暂无原始配置文件内容', '# No raw profile content available')}
            </pre>
          )}
        </div>
      </Drawer>
    </div>
  )
}
