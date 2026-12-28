// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { useEffect, useMemo, useState, useTransition } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  ArrowUpRight,
  Clock,
  Inbox,
  KeyRound,
  LogOut,
  Monitor,
  Plus,
  RefreshCw,
  Share2,
  Trash2,
  UserPlus,
} from 'lucide-react'
import {
  desktopApi,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type DesktopCreateShareInput,
  type DesktopShareRow,
  type NormalizedDesktopInvitation,
} from '@/platform'
import { formatGrantFeatures, formatRelativeTime } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { useDesktopRouter } from '@/app/RouterContext'
import {
  Badge,
  Button,
  Card,
  Checkbox,
  Dialog,
  EmptyState,
  Input,
  LoadingShell,
  OsIcon,
  PageHeader,
  Select,
  TabBar,
  useToast,
} from '@/design-system'

type SharingTab = 'received' | 'sent' | 'invitations'

function parseInitialTab(raw?: string): SharingTab {
  if (raw === 'sent' || raw === 'invitations') return raw
  return 'received'
}

function shareFeatureTokens(share: DesktopShareRow): string[] {
  const raw = formatGrantFeatures({
    desktop_view: share.permissions?.desktop_view,
    desktop_control: share.permissions?.desktop_control,
    files: Boolean(share.permissions?.files_read || share.permissions?.files_write),
    ssh: share.permissions?.ssh,
  })
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
}

function inviteFeatureTokens(inv: NormalizedDesktopInvitation): string[] {
  const raw = formatGrantFeatures(inv.features)
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
}

function featureLabel(token: string, tr: (zh: string, en: string) => string): string {
  switch (token) {
    case 'desktop_view':
      return tr('远程查看', 'View')
    case 'desktop_control':
      return tr('远程控制', 'Control')
    case 'files':
      return tr('文件传输', 'Files')
    case 'clipboard':
      return tr('剪贴板', 'Clipboard')
    case 'ssh':
      return 'SSH'
    case 'exec':
      return tr('命令执行', 'Exec')
    case 'network':
      return tr('网络访问', 'Network')
    default:
      return token
  }
}

export function SharingPage() {
  const { tr, locale } = useI18n()
  const toast = useToast()
  const queryClient = useQueryClient()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()
  const { params, navigate } = useDesktopRouter()

  const [activeTab, setActiveTab] = useState<SharingTab>(() => parseInitialTab(params.tab))
  const [isTabPending, startTabTransition] = useTransition()

  useEffect(() => {
    if (params.tab === 'received' || params.tab === 'sent' || params.tab === 'invitations') {
      const nextTab = params.tab
      startTabTransition(() => {
        setActiveTab(nextTab)
      })
    }
  }, [params.tab])

  // Create Share Dialog state
  const [createOpen, setCreateOpen] = useState(false)
  const [deviceId, setDeviceId] = useState('')
  const [recipient, setRecipient] = useState('')
  const [permView, setPermView] = useState(true)
  const [permControl, setPermControl] = useState(false)
  const [permFiles, setPermFiles] = useState(true)
  const [expiryPreset, setExpiryPreset] = useState<string>('86400')

  // Confirmation dialogs state
  const [revokeTarget, setRevokeTarget] = useState<DesktopShareRow | null>(null)
  const [leaveTarget, setLeaveTarget] = useState<NormalizedDesktopInvitation | null>(null)
  const [connectingId, setConnectingId] = useState<string | null>(null)

  const receivedQuery = useQuery({
    queryKey: queryKeys.sharing.received(epoch),
    queryFn: () => desktopApi.sharing.listReceived(),
    refetchInterval: visible ? 15_000 : false,
    staleTime: 6_000,
  })

  const sentQuery = useQuery({
    queryKey: queryKeys.sharing.sent(epoch),
    queryFn: () => desktopApi.sharing.listSent(),
    refetchInterval: visible ? 15_000 : false,
    staleTime: 6_000,
  })

  const ownedDevicesQuery = useQuery({
    queryKey: queryKeys.sharing.owned(epoch),
    queryFn: () => desktopApi.sharing.listOwnedDevices(),
    staleTime: 30_000,
  })

  const invitationsQuery = useQuery({
    queryKey: queryKeys.daemon.invitations(epoch),
    queryFn: () => desktopApi.daemon.getInvitations(),
    refetchInterval: visible ? 15_000 : false,
    staleTime: 6_000,
  })

  const ownedDeviceById = useMemo(() => {
    const map = new Map<string, { os?: string; is_online?: boolean }>()
    for (const d of ownedDevicesQuery.data ?? []) {
      map.set(d.id, { os: d.os, is_online: d.is_online })
    }
    return map
  }, [ownedDevicesQuery.data])

  const createShareMutation = useMutation({
    mutationFn: (input: DesktopCreateShareInput) => desktopApi.sharing.createShare(input),
    onSuccess: () => {
      setCreateOpen(false)
      setRecipient('')
      setPermView(true)
      setPermControl(false)
      setPermFiles(true)
      setExpiryPreset('86400')
      void queryClient.invalidateQueries({ queryKey: queryKeys.sharing.sent(epoch) })
      toast.success(tr('设备分享已创建', 'Device share created'))
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('创建设备分享失败', 'Failed to create share'),
      )
    },
  })

  const revokeShareMutation = useMutation({
    mutationFn: (share: DesktopShareRow) =>
      desktopApi.sharing.revokeShare(share.id, share.revision ?? 1),
    onSuccess: () => {
      setRevokeTarget(null)
      void queryClient.invalidateQueries({ queryKey: queryKeys.sharing.sent(epoch) })
      toast.success(tr('已撤销该设备分享', 'Device share revoked'))
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('撤销分享失败', 'Failed to revoke share'),
      )
    },
  })

  const leaveInviteMutation = useMutation({
    mutationFn: (inviteId: string) => desktopApi.daemon.leaveInvite(inviteId),
    onSuccess: () => {
      setLeaveTarget(null)
      void queryClient.invalidateQueries({ queryKey: queryKeys.daemon.invitations(epoch) })
      void queryClient.invalidateQueries({ queryKey: queryKeys.daemon.accountState(epoch) })
      toast.success(tr('已退出临时邀请', 'Left temporary invitation'))
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('退出邀请失败', 'Failed to leave invitation'),
      )
    },
  })

  const handleTabChange = (next: SharingTab) => {
    startTabTransition(() => {
      setActiveTab(next)
    })
  }

  const handleOpenCreateDialog = () => {
    const owned = ownedDevicesQuery.data ?? []
    if (!deviceId && owned.length > 0) {
      setDeviceId(owned[0]!.id)
    }
    setCreateOpen(true)
  }

  const handleCreateSubmit = () => {
    const chosenDeviceId = deviceId || ownedDevicesQuery.data?.[0]?.id || ''
    if (!chosenDeviceId) {
      toast.warning(tr('暂无可分享的设备', 'No owned device available to share'))
      return
    }
    if (!recipient.trim()) {
      toast.warning(tr('请输入接收方邮箱或用户名', 'Enter a recipient email or username'))
      return
    }
    const isPermanent = expiryPreset === 'permanent'
    const secs = isPermanent ? null : Number.parseInt(expiryPreset, 10) || 86400
    createShareMutation.mutate({
      device_id: chosenDeviceId,
      recipient: recipient.trim(),
      desktop_view: permView || permControl,
      desktop_control: permControl,
      files: permFiles,
      expires_in_secs: secs,
      permanent: isPermanent,
    })
  }

  const handleConnectShared = async (share: DesktopShareRow) => {
    setConnectingId(share.id)
    try {
      await desktopApi.daemon.openSharedRemote(share.id)
      toast.success(
        tr(
          `正在连接 ${share.device_display_name || share.device_name || share.device_id}`,
          `Opening remote session for ${share.device_display_name || share.device_name || share.device_id}`,
        ),
      )
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : tr('发起远程连接失败', 'Failed to open remote session'),
      )
    } finally {
      setConnectingId(null)
    }
  }

  const handleRefresh = () => {
    void queryClient.invalidateQueries({ queryKey: queryKeys.sharing.all(epoch) })
    void queryClient.invalidateQueries({ queryKey: queryKeys.daemon.invitations(epoch) })
  }

  const received = receivedQuery.data ?? []
  const sent = sentQuery.data ?? []
  const invitations = invitationsQuery.data ?? []
  const ownedDevices = ownedDevicesQuery.data ?? []

  return (
    <div data-testid="sharing-page" className="space-y-5">
      <PageHeader
        icon={<Share2 className="h-[18px] w-[18px]" aria-hidden="true" />}
        title={tr('设备分享与邀请', 'Device Sharing')}
        subtitle={tr(
          '精细授予他人远程访问权限，或管理已接受的分享与临时协作邀请。',
          'Grant fine-grained remote access to your devices or connect to shared devices and guest invitations.',
        )}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              data-testid="sharing-refresh-btn"
              loading={
                receivedQuery.isFetching || sentQuery.isFetching || invitationsQuery.isFetching
              }
              icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={handleRefresh}
            >
              {tr('刷新', 'Refresh')}
            </Button>
            <Button
              variant="primary"
              size="sm"
              data-testid="sharing-create-btn"
              icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={handleOpenCreateDialog}
            >
              {tr('分享设备', 'Share Device')}
            </Button>
          </div>
        }
      />

      <TabBar<SharingTab>
        testId="sharing-tabs"
        value={activeTab}
        onChange={handleTabChange}
        pending={isTabPending}
        ariaLabel={tr('分享分类标签页', 'Sharing categories')}
        items={[
          {
            value: 'received',
            label: tr('他人分享给我', 'Shared With Me'),
            badge: (
              <Badge tone="neutral" size="xs" mono>
                {received.length}
              </Badge>
            ),
            testId: 'sharing-tab-received',
          },
          {
            value: 'sent',
            label: tr('我分享的设备', 'Shared By Me'),
            badge: (
              <Badge tone="neutral" size="xs" mono>
                {sent.length}
              </Badge>
            ),
            testId: 'sharing-tab-sent',
          },
          {
            value: 'invitations',
            label: tr('临时邀请', 'Invitations'),
            badge: (
              <Badge tone="neutral" size="xs" mono>
                {invitations.length}
              </Badge>
            ),
            testId: 'sharing-tab-invitations',
          },
        ]}
      />

      {/* Tab 1: Shared With Me */}
      {activeTab === 'received' && (
        <section data-testid="sharing-received-panel" className="space-y-3">
          {receivedQuery.isLoading ? (
            <LoadingShell compact label={tr('正在读取分享给我的设备…', 'Loading shared devices…')} />
          ) : received.length === 0 ? (
            <Card padding="none">
              <EmptyState
                icon={<Inbox className="h-5 w-5" aria-hidden="true" />}
                title={tr('暂未收到他人分享的设备', 'No devices shared with you')}
                description={tr(
                  '当其他 MeshHarbor 用户将设备分享给你后，可在此一键发起远程连接。',
                  'When someone shares a device with your account, it will appear here for 1-click remote access.',
                )}
              />
            </Card>
          ) : (
            <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,420px),1fr))] gap-3">
              {received.map((share) => {
                const name = share.device_display_name || share.device_name || share.device_id
                const tokens = shareFeatureTokens(share)
                return (
                  <Card
                    key={share.id}
                    padding="md"
                    data-testid={`sharing-received-${share.id}`}
                    className="flex min-w-0 flex-col justify-between gap-3.5"
                  >
                    <div className="space-y-2.5">
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex min-w-0 items-center gap-2.5">
                          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] [background:var(--mh-tonal-primary)] [color:var(--mh-primary-ink)]">
                            <OsIcon os={name} size={18} />
                          </div>
                          <div className="min-w-0">
                            <div className="truncate text-[14px] font-semibold [color:var(--mh-ink)]">
                              {name}
                            </div>
                            <div className="truncate text-[12px] [color:var(--mh-ink-muted)]">
                              {tr('所有者', 'Owner')}:{' '}
                              {share.owner_username || share.owner_user_id || '—'}
                            </div>
                          </div>
                        </div>
                        <Badge tone={share.permanent ? 'success' : 'neutral'} size="xs">
                          <Clock className="h-3 w-3" aria-hidden="true" />
                          {share.permanent
                            ? tr('永久有效', 'Permanent')
                            : formatRelativeTime(share.expires_at_ms, locale)}
                        </Badge>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        {tokens.length > 0 ? (
                          tokens.map((tok) => (
                            <Badge key={tok} tone="primary" size="xs">
                              {featureLabel(tok, tr)}
                            </Badge>
                          ))
                        ) : (
                          <Badge tone="neutral" size="xs">
                            {tr('仅基础访问', 'Basic access')}
                          </Badge>
                        )}
                      </div>
                    </div>

                    <div className="flex items-center justify-between gap-2 border-t [border-color:var(--mh-hairline)] pt-3">
                      <span className="text-[11.5px] [color:var(--mh-ink-muted)]">
                        {share.created_at_ms
                          ? `${tr('分享于', 'Shared')} ${formatRelativeTime(share.created_at_ms, locale)}`
                          : tr('实时有效', 'Active share')}
                      </span>
                      <Button
                        variant="primary"
                        size="sm"
                        data-testid={`sharing-connect-${share.id}`}
                        loading={connectingId === share.id}
                        icon={<Monitor className="h-3.5 w-3.5" aria-hidden="true" />}
                        onClick={() => void handleConnectShared(share)}
                      >
                        {tr('远程连接', 'Connect')}
                      </Button>
                    </div>
                  </Card>
                )
              })}
            </div>
          )}
        </section>
      )}

      {/* Tab 2: Shared By Me */}
      {activeTab === 'sent' && (
        <section data-testid="sharing-sent-panel" className="space-y-3">
          {sentQuery.isLoading ? (
            <LoadingShell compact label={tr('正在读取我分享的设备…', 'Loading outbound shares…')} />
          ) : sent.length === 0 ? (
            <Card padding="none">
              <EmptyState
                icon={<UserPlus className="h-5 w-5" aria-hidden="true" />}
                title={tr('你尚未分享任何设备', 'You have not shared any devices yet')}
                description={tr(
                  '将你的设备安全分享给协作者，可按需限制查看、控制、文件权限与有效期。',
                  'Share one of your devices with collaborators using scoped permissions and expiry.',
                )}
                action={
                  <Button
                    variant="primary"
                    size="sm"
                    data-testid="sharing-empty-create-btn"
                    icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={handleOpenCreateDialog}
                  >
                    {tr('分享设备', 'Share Device')}
                  </Button>
                }
              />
            </Card>
          ) : (
            <Card padding="none">
              <div className="divide-y divide-[var(--mh-hairline-subtle)]">
                {sent.map((share) => {
                  const devMeta = ownedDeviceById.get(share.device_id)
                  const name = share.device_display_name || share.device_name || share.device_id
                  const tokens = shareFeatureTokens(share)
                  return (
                    <div
                      key={share.id}
                      data-testid={`sharing-sent-${share.id}`}
                      className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5"
                    >
                      <div className="flex min-w-0 flex-1 items-start gap-3">
                        <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] [background:var(--mh-tonal-neutral)] [color:var(--mh-ink-secondary)]">
                          <OsIcon os={devMeta?.os ?? name} size={17} />
                        </div>
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="truncate text-[13.5px] font-semibold [color:var(--mh-ink)]">
                              {name}
                            </span>
                            <Badge tone={share.permanent ? 'success' : 'neutral'} size="xs">
                              {share.permanent
                                ? tr('永久有效', 'Permanent')
                                : formatRelativeTime(share.expires_at_ms, locale)}
                            </Badge>
                          </div>
                          <div className="text-[12px] [color:var(--mh-ink-muted)]">
                            {tr('接收方', 'Recipient')}:{' '}
                            <span className="font-medium [color:var(--mh-ink-secondary)]">
                              {share.recipient_username || share.recipient_user_id || '—'}
                            </span>
                          </div>
                          <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                            {tokens.map((tok) => (
                              <Badge key={tok} tone="primary" size="xs">
                                {featureLabel(tok, tr)}
                              </Badge>
                            ))}
                          </div>
                        </div>
                      </div>

                      <Button
                        variant="danger-tonal"
                        size="sm"
                        data-testid={`sharing-revoke-${share.id}`}
                        icon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
                        onClick={() => setRevokeTarget(share)}
                      >
                        {tr('撤销', 'Revoke')}
                      </Button>
                    </div>
                  )
                })}
              </div>
            </Card>
          )}
        </section>
      )}

      {/* Tab 3: Temporary Invitations */}
      {activeTab === 'invitations' && (
        <section data-testid="sharing-invitations-panel" className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-[12px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface)] px-4 py-3">
            <div className="min-w-0">
              <div className="text-[13px] font-medium [color:var(--mh-ink)]">
                {tr('需要加入新的临时协作邀请？', 'Joining a new temporary invitation?')}
              </div>
              <div className="text-[12px] [color:var(--mh-ink-muted)]">
                {tr(
                  '可在「账号与邀请」页面输入邀请码加入多个独立组织授权，不影响主账号登录。',
                  'Enter an invite code in the Account page to join multiple guest grants alongside your primary account.',
                )}
              </div>
            </div>
            <Button
              variant="tonal"
              size="sm"
              data-testid="sharing-goto-join-invite"
              iconRight={<ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => navigate('account', { focus: 'join' })}
            >
              {tr('前往加入邀请', 'Join in Account')}
            </Button>
          </div>

          {invitationsQuery.isLoading ? (
            <LoadingShell compact label={tr('正在读取临时邀请…', 'Loading invitations…')} />
          ) : invitations.length === 0 ? (
            <Card padding="none">
              <EmptyState
                compact
                icon={<KeyRound className="h-5 w-5" aria-hidden="true" />}
                title={tr('当前未加入任何临时邀请', 'No active temporary invitations')}
                description={tr(
                  '通过邀请码加入外部团队后，授权信息与到期时间将展示在此处。',
                  'Active guest invitations and their granted capabilities will appear here.',
                )}
              />
            </Card>
          ) : (
            <Card padding="none">
              <div className="divide-y divide-[var(--mh-hairline-subtle)]">
                {invitations.map((inv) => {
                  const tokens = inviteFeatureTokens(inv)
                  return (
                    <div
                      key={inv.id}
                      data-testid={`sharing-invite-${inv.id}`}
                      className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5"
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate text-[13.5px] font-semibold [color:var(--mh-ink)]">
                            {inv.org_name}
                          </span>
                          <Badge tone="neutral" size="xs">
                            <Clock className="h-3 w-3" aria-hidden="true" />
                            {inv.access_until_ms
                              ? formatRelativeTime(inv.access_until_ms, locale)
                              : tr('无固定期限', 'No expiry')}
                          </Badge>
                        </div>
                        {inv.inviter && (
                          <div className="text-[12px] [color:var(--mh-ink-muted)]">
                            {tr('邀请人', 'Inviter')}: {inv.inviter}
                          </div>
                        )}
                        <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                          {tokens.length > 0 ? (
                            tokens.map((tok) => (
                              <Badge key={tok} tone="primary" size="xs">
                                {featureLabel(tok, tr)}
                              </Badge>
                            ))
                          ) : (
                            <Badge tone="neutral" size="xs">
                              {tr('标准访客权限', 'Guest access')}
                            </Badge>
                          )}
                        </div>
                      </div>

                      <Button
                        variant="danger-tonal"
                        size="sm"
                        data-testid={`sharing-leave-invite-${inv.id}`}
                        icon={<LogOut className="h-3.5 w-3.5" aria-hidden="true" />}
                        onClick={() => setLeaveTarget(inv)}
                      >
                        {tr('退出邀请', 'Leave')}
                      </Button>
                    </div>
                  )
                })}
              </div>
            </Card>
          )}
        </section>
      )}

      {/* Create Share Dialog */}
      <Dialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        testId="sharing-create-dialog"
        title={tr('分享设备', 'Share Device')}
        description={tr(
          '选择要分享的本账号设备与接收方账号，并按最小权限原则勾选访问能力。',
          'Choose an owned device, recipient account, and least-privilege capabilities.',
        )}
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setCreateOpen(false)}>
              {tr('取消', 'Cancel')}
            </Button>
            <Button
              variant="primary"
              size="sm"
              data-testid="sharing-create-submit"
              loading={createShareMutation.isPending}
              disabled={ownedDevices.length === 0 || !recipient.trim()}
              onClick={handleCreateSubmit}
            >
              {tr('确认分享', 'Create Share')}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <div className="space-y-1.5">
            <label
              htmlFor="share-device-select"
              className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
            >
              {tr('选择设备', 'Device')}
            </label>
            <Select
              id="share-device-select"
              data-testid="sharing-device-select"
              value={deviceId || ownedDevices[0]?.id || ''}
              onChange={(e) => setDeviceId(e.target.value)}
              options={ownedDevices.map((d) => ({
                value: d.id,
                label: `${d.display_name || d.name} (${d.is_online ? tr('在线', 'Online') : tr('离线', 'Offline')})`,
              }))}
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="share-recipient-input"
              className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
            >
              {tr('接收方邮箱或用户名', 'Recipient Email or Username')}
            </label>
            <Input
              id="share-recipient-input"
              data-testid="sharing-recipient-input"
              value={recipient}
              onChange={(e) => setRecipient(e.target.value)}
              placeholder={tr('例如 colleague@example.com', 'e.g. colleague@example.com')}
            />
          </div>

          <div className="space-y-2">
            <div className="text-[12.5px] font-medium [color:var(--mh-ink)]">
              {tr('授予权限', 'Permissions')}
            </div>
            <div className="flex flex-wrap gap-4 rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-3.5 py-2.5">
              <Checkbox
                testId="sharing-perm-view"
                label={tr('远程查看', 'View')}
                checked={permView || permControl}
                disabled={permControl}
                onCheckedChange={(checked) => setPermView(checked)}
              />
              <Checkbox
                testId="sharing-perm-control"
                label={tr('远程控制', 'Control')}
                checked={permControl}
                onCheckedChange={(checked) => {
                  setPermControl(checked)
                  if (checked) setPermView(true)
                }}
              />
              <Checkbox
                testId="sharing-perm-files"
                label={tr('文件访问', 'Files')}
                checked={permFiles}
                onCheckedChange={(checked) => setPermFiles(checked)}
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="share-expiry-select"
              className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
            >
              {tr('有效期', 'Expiration')}
            </label>
            <Select
              id="share-expiry-select"
              data-testid="sharing-expiry-select"
              value={expiryPreset}
              onChange={(e) => setExpiryPreset(e.target.value)}
              options={[
                { value: '3600', label: tr('1 小时', '1 Hour') },
                { value: '86400', label: tr('24 小时', '24 Hours') },
                { value: '604800', label: tr('7 天', '7 Days') },
                { value: '2592000', label: tr('30 天', '30 Days') },
                { value: 'permanent', label: tr('永久有效', 'Permanent') },
              ]}
            />
          </div>
        </div>
      </Dialog>

      {/* Revoke Share Confirm Dialog */}
      <Dialog
        open={Boolean(revokeTarget)}
        onOpenChange={(open) => {
          if (!open) setRevokeTarget(null)
        }}
        testId="sharing-revoke-dialog"
        maxWidth={440}
        title={tr('确认撤销设备分享？', 'Revoke Device Share?')}
        description={
          revokeTarget
            ? tr(
                `撤销后，${revokeTarget.recipient_username || revokeTarget.recipient_user_id || ''} 将立即失去对「${revokeTarget.device_display_name || revokeTarget.device_name || revokeTarget.device_id}」的访问权限。`,
                `${revokeTarget.recipient_username || revokeTarget.recipient_user_id || 'This recipient'} will immediately lose access to ${revokeTarget.device_display_name || revokeTarget.device_name || revokeTarget.device_id}.`,
              )
            : undefined
        }
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setRevokeTarget(null)}>
              {tr('取消', 'Cancel')}
            </Button>
            <Button
              variant="danger"
              size="sm"
              data-testid="sharing-revoke-confirm"
              loading={revokeShareMutation.isPending}
              onClick={() => {
                if (revokeTarget) revokeShareMutation.mutate(revokeTarget)
              }}
            >
              {tr('确认撤销', 'Revoke')}
            </Button>
          </>
        }
      />

      {/* Leave Invitation Confirm Dialog */}
      <Dialog
        open={Boolean(leaveTarget)}
        onOpenChange={(open) => {
          if (!open) setLeaveTarget(null)
        }}
        testId="sharing-leave-dialog"
        maxWidth={440}
        title={tr('确认退出临时邀请？', 'Leave Temporary Invitation?')}
        description={
          leaveTarget
            ? tr(
                `退出「${leaveTarget.org_name}」后，该邀请授予的远控与文件访问将立即终止；不会影响你的主账号。`,
                `Leaving "${leaveTarget.org_name}" immediately ends its guest access without affecting your primary account.`,
              )
            : undefined
        }
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setLeaveTarget(null)}>
              {tr('取消', 'Cancel')}
            </Button>
            <Button
              variant="danger"
              size="sm"
              data-testid="sharing-leave-confirm"
              loading={leaveInviteMutation.isPending}
              onClick={() => {
                if (leaveTarget) leaveInviteMutation.mutate(leaveTarget.id)
              }}
            >
              {tr('退出邀请', 'Leave')}
            </Button>
          </>
        }
      />
    </div>
  )
}

export default SharingPage
