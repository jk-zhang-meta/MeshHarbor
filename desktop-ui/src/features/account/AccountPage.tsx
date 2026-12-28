// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Check,
  Clock,
  Copy,
  ExternalLink,
  KeyRound,
  Laptop,
  Loader2,
  LogIn,
  LogOut,
  Server,
  ShieldCheck,
  UserCircle2,
  X,
} from 'lucide-react'
import {
  bumpAccountEpoch,
  desktopApi,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type DesktopLoginStarted,
  type NormalizedDesktopInvitation,
} from '@/platform'
import { formatGrantFeatures, formatRelativeTime } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { useDesktopRouter } from '@/app/RouterContext'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  Checkbox,
  Dialog,
  EmptyState,
  Input,
  InsetGroup,
  InsetRow,
  LoadingShell,
  PresencePill,
  SectionTitle,
  PageHeader,
  useToast,
} from '@/design-system'

function inviteFeatureLabel(token: string, tr: (zh: string, en: string) => string): string {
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
      return tr('网络', 'Network')
    default:
      return token
  }
}

export function AccountPage() {
  const { tr, locale } = useI18n()
  const toast = useToast()
  const queryClient = useQueryClient()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()
  const { params, setRouteParams } = useDesktopRouter()

  const joinInputRef = useRef<HTMLInputElement>(null)
  const heldInvitesRef = useRef<HTMLDivElement>(null)
  const activeLoginOpRef = useRef<number | null>(null)
  const loginAttemptSeqRef = useRef<number>(0)
  const loginLeaseHeldRef = useRef<boolean>(false)

  // Sign-in form state
  const [serverUrl, setServerUrl] = useState('')
  const [deviceName, setDeviceName] = useState('')
  const [serverDirty, setServerDirty] = useState(false)
  const [deviceDirty, setDeviceDirty] = useState(false)
  const [pendingLogin, setPendingLogin] = useState<DesktopLoginStarted | null>(null)
  const [isWaitingLogin, setIsWaitingLogin] = useState(false)
  const [copiedCode, setCopiedCode] = useState(false)

  // Sign-out confirm dialog
  const [signOutOpen, setSignOutOpen] = useState(false)

  // Join temporary invitation form state
  const [inviteCode, setInviteCode] = useState('')
  const [inviteDeviceName, setInviteDeviceName] = useState('')
  const [inviteDeviceDirty, setInviteDeviceDirty] = useState(false)
  const [inviteFeatView, setInviteFeatView] = useState(true)
  const [inviteFeatFiles, setInviteFeatFiles] = useState(true)

  // Leave temporary invitation confirm dialog
  const [leaveTarget, setLeaveTarget] = useState<NormalizedDesktopInvitation | null>(null)

  const accountQuery = useQuery({
    queryKey: queryKeys.daemon.accountState(epoch),
    queryFn: () => desktopApi.daemon.getAccountState(),
    refetchInterval: visible ? 10_000 : false,
    staleTime: 5_000,
  })

  const statusQuery = useQuery({
    queryKey: queryKeys.daemon.status(epoch),
    queryFn: () => desktopApi.daemon.getStatus(),
    refetchInterval: visible ? 10_000 : false,
    staleTime: 5_000,
  })

  const defaultServerQuery = useQuery({
    queryKey: queryKeys.daemon.defaultServer(epoch),
    queryFn: () => desktopApi.daemon.getDefaultServer(),
    staleTime: 60_000,
  })

  const defaultDeviceNameQuery = useQuery({
    queryKey: queryKeys.daemon.defaultDeviceName(epoch),
    queryFn: () => desktopApi.daemon.getDefaultDeviceName(),
    staleTime: 60_000,
  })

  const invitationsQuery = useQuery({
    queryKey: queryKeys.daemon.invitations(epoch),
    queryFn: () => desktopApi.daemon.getInvitations(),
    refetchInterval: visible ? 12_000 : false,
    staleTime: 5_000,
  })

  // Pre-fill defaults cleanly without overwriting user edits.
  useEffect(() => {
    if (!serverDirty && defaultServerQuery.data) {
      setServerUrl(defaultServerQuery.data)
    }
  }, [defaultServerQuery.data, serverDirty])

  useEffect(() => {
    const preferred = statusQuery.data?.device_name || defaultDeviceNameQuery.data || ''
    if (!deviceDirty && preferred) {
      setDeviceName(preferred)
    }
    if (!inviteDeviceDirty && preferred) {
      setInviteDeviceName(preferred)
    }
  }, [statusQuery.data?.device_name, defaultDeviceNameQuery.data, deviceDirty, inviteDeviceDirty])

  // Honor deep-link params (`?focus=join`, `?focus=held`, `?leave=<invite_id>`).
  useEffect(() => {
    if (params.focus === 'join') {
      joinInputRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' })
      joinInputRef.current?.focus()
    } else if (params.focus === 'held') {
      heldInvitesRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }, [params.focus])

  useEffect(() => {
    if (!params.leave || !invitationsQuery.data?.length) return
    const match = invitationsQuery.data.find((inv) => inv.id === params.leave)
    if (match) {
      setLeaveTarget(match)
    }
  }, [params.leave, invitationsQuery.data])

  // Release interactive login lease on unmount even if loginStart has not resolved yet.
  useEffect(() => {
    return () => {
      loginAttemptSeqRef.current += 1
      activeLoginOpRef.current = null
      if (loginLeaseHeldRef.current) {
        loginLeaseHeldRef.current = false
        desktopApi.lifecycle.setLease('login_interactive', false)
      }
    }
  }, [])

  const signOutMutation = useMutation({
    mutationFn: async () => {
      const acc = accountQuery.data
      const res = await desktopApi.daemon.signOut({
        expectedEpoch: acc?.auth_epoch,
        expectedDeviceId: acc?.status?.agent_id ?? statusQuery.data?.agent_id ?? undefined,
        expectedServerUrl: acc?.server_url ?? statusQuery.data?.server_url ?? undefined,
        expectedGeneration: acc?.config_generation ?? undefined,
      })
      return res
    },
    onSuccess: (res) => {
      setSignOutOpen(false)
      bumpAccountEpoch(res.snapshot?.auth_epoch ?? null)
      toast.success(tr('已退出当前主账号', 'Signed out of primary account'))
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('退出登录失败', 'Failed to sign out'),
      )
    },
  })

  const joinInviteMutation = useMutation({
    mutationFn: async () => {
      const code = inviteCode.trim()
      if (!code) {
        throw new Error(tr('请输入邀请码', 'Enter an invite code'))
      }
      const featuresList: string[] = []
      if (inviteFeatView) featuresList.push('desktop_view')
      if (inviteFeatFiles) featuresList.push('files')
      const features = featuresList.length > 0 ? featuresList.join(',') : 'desktop_view'
      const chosenDevice =
        inviteDeviceName.trim() ||
        statusQuery.data?.device_name ||
        defaultDeviceNameQuery.data ||
        'MeshHarbor-Desktop'
      return desktopApi.daemon.joinInvite(
        code,
        chosenDevice,
        serverUrl.trim() || undefined,
        features,
      )
    },
    onSuccess: () => {
      setInviteCode('')
      void queryClient.invalidateQueries({ queryKey: queryKeys.daemon.invitations(epoch) })
      void queryClient.invalidateQueries({ queryKey: queryKeys.daemon.accountState(epoch) })
      void queryClient.invalidateQueries({ queryKey: queryKeys.daemon.status(epoch) })
      toast.success(tr('已加入临时邀请', 'Joined temporary invitation'))
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('加入临时邀请失败', 'Failed to join invitation'),
      )
    },
  })

  const leaveInviteMutation = useMutation({
    mutationFn: (inviteId: string) => desktopApi.daemon.leaveInvite(inviteId),
    onSuccess: () => {
      setLeaveTarget(null)
      if (params.leave) {
        setRouteParams({ leave: undefined })
      }
      void queryClient.invalidateQueries({ queryKey: queryKeys.daemon.invitations(epoch) })
      void queryClient.invalidateQueries({ queryKey: queryKeys.daemon.accountState(epoch) })
      toast.success(tr('已退出临时邀请', 'Left temporary invitation'))
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('退出临时邀请失败', 'Failed to leave invitation'),
      )
    },
  })

  const handleStartBrowserLogin = async (e: FormEvent) => {
    e.preventDefault()
    const cleanServer = serverUrl.trim() || defaultServerQuery.data || ''
    const cleanDevice =
      deviceName.trim() || defaultDeviceNameQuery.data || 'MeshHarbor-Desktop'
    if (!cleanServer) {
      toast.warning(tr('请填写服务器地址', 'Enter a server URL'))
      return
    }
    const attemptId = ++loginAttemptSeqRef.current
    activeLoginOpRef.current = null
    setIsWaitingLogin(true)
    loginLeaseHeldRef.current = true
    desktopApi.lifecycle.setLease('login_interactive', true)
    try {
      const started = await desktopApi.daemon.loginStart(cleanServer, cleanDevice)
      if (loginAttemptSeqRef.current !== attemptId) return
      activeLoginOpRef.current = started.op_id
      setPendingLogin(started)

      await desktopApi.daemon.loginWait(cleanDevice, started.op_id)
      if (loginAttemptSeqRef.current !== attemptId) return

      activeLoginOpRef.current = null
      setPendingLogin(null)
      setIsWaitingLogin(false)
      if (loginLeaseHeldRef.current) {
        loginLeaseHeldRef.current = false
        desktopApi.lifecycle.setLease('login_interactive', false)
      }
      void queryClient.invalidateQueries({ queryKey: ['daemon'] })
      toast.success(tr('账号登录成功', 'Signed in successfully'))
    } catch (err) {
      if (loginAttemptSeqRef.current !== attemptId) return
      activeLoginOpRef.current = null
      setPendingLogin(null)
      setIsWaitingLogin(false)
      if (loginLeaseHeldRef.current) {
        loginLeaseHeldRef.current = false
        desktopApi.lifecycle.setLease('login_interactive', false)
      }
      toast.error(
        err instanceof Error ? err.message : tr('浏览器登录未完成', 'Browser sign-in failed'),
      )
    }
  }

  const handleCancelLogin = async () => {
    const opId = pendingLogin?.op_id ?? activeLoginOpRef.current ?? undefined
    loginAttemptSeqRef.current += 1
    activeLoginOpRef.current = null
    setPendingLogin(null)
    setIsWaitingLogin(false)
    if (loginLeaseHeldRef.current) {
      loginLeaseHeldRef.current = false
      desktopApi.lifecycle.setLease('login_interactive', false)
    }
    try {
      await desktopApi.daemon.loginCancel(opId)
    } catch {
      /* best-effort cancel */
    }
    toast.info(tr('已取消登录', 'Sign-in cancelled'))
  }

  const handleCopyCode = async (code: string) => {
    try {
      await navigator.clipboard?.writeText(code)
      setCopiedCode(true)
      window.setTimeout(() => setCopiedCode(false), 1600)
      toast.success(tr('已复制验证码', 'Verification code copied'))
    } catch {
      toast.error(tr('复制验证码失败', 'Failed to copy code'))
    }
  }

  const handleJoinSubmit = (e: FormEvent) => {
    e.preventDefault()
    joinInviteMutation.mutate()
  }

  const account = accountQuery.data
  const status = statusQuery.data
  const invitations = invitationsQuery.data ?? []

  const isSignedIn = Boolean(
    account?.signed_in || account?.mode === 'signedIn' || status?.personal_enrolled,
  )
  const isReauth = account?.mode === 'reauthRequired' || account?.phase === 'reauthRequired'
  const email = account?.account?.email || account?.email || ''
  const displayName =
    account?.account?.display_name ||
    account?.account?.username ||
    email ||
    tr('MeshHarbor 账号', 'MeshHarbor Account')
  const avatarInitial = useMemo(() => {
    const base = (displayName || email || 'M').trim()
    return base ? base.charAt(0).toUpperCase() : 'M'
  }, [displayName, email])

  const effectiveServer =
    account?.server_url || account?.account?.server_url || status?.server_url || serverUrl || '—'
  const effectiveDevice =
    status?.device_name || defaultDeviceNameQuery.data || deviceName || '—'

  const effectivePendingCode = pendingLogin?.user_code || account?.pending_user_code || null
  const effectivePendingUrl =
    pendingLogin?.url || account?.pending_verification_url || null

  return (
    <div data-testid="account-page" className="w-full space-y-5">
      <PageHeader
        icon={<UserCircle2 className="h-[18px] w-[18px]" aria-hidden="true" />}
        title={tr('账号与临时邀请', 'Account & Invitations')}
        subtitle={tr(
          '本机绑定唯一主账号，同时可独立加入多个团队的临时协作邀请。',
          'Single primary account for this device, with independent support for multiple temporary invitations.',
        )}
      />

      <div className="grid grid-cols-1 items-start gap-5 min-[1920px]:grid-cols-2">
      {/* Primary Account Card (Single Primary Account — NO multi-account switcher) */}
      <section data-testid="account-primary-card">
        <SectionTitle>{tr('主账号', 'Primary Account')}</SectionTitle>

        {accountQuery.isLoading && statusQuery.isLoading ? (
          <Card>
            <LoadingShell compact label={tr('正在检查登录状态…', 'Checking account status…')} />
          </Card>
        ) : isSignedIn ? (
          <Card padding="none" data-testid="account-signed-in">
            <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4">
              <div className="flex min-w-0 items-center gap-3.5">
                <div
                  aria-hidden="true"
                  className="flex h-12 w-12 shrink-0 items-center justify-center rounded-full [background:var(--mh-primary)] text-[18px] font-semibold text-white [box-shadow:var(--mh-btn-shadow)]"
                >
                  {avatarInitial}
                </div>
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="truncate text-[16px] font-semibold tracking-[-0.015em] [color:var(--mh-ink)]">
                      {displayName}
                    </h2>
                    <PresencePill
                      testId="account-status-pill"
                      status={
                        isReauth
                          ? 'stale'
                          : status?.control_connected || status?.connected
                            ? 'online'
                            : 'reconnecting'
                      }
                      label={
                        isReauth
                          ? tr('需要重新认证', 'Reauth Required')
                          : status?.control_connected || status?.connected
                            ? tr('已登录 · 在线', 'Signed In · Active')
                            : tr('已登录 · 本地就绪', 'Signed In · Local')
                      }
                    />
                  </div>
                  {email && email !== displayName && (
                    <div className="mt-0.5 truncate text-[12.5px] [color:var(--mh-ink-muted)]">
                      {email}
                    </div>
                  )}
                </div>
              </div>

              <Button
                variant="danger-tonal"
                size="sm"
                data-testid="account-signout-btn"
                icon={<LogOut className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => setSignOutOpen(true)}
              >
                {tr('退出登录', 'Sign Out')}
              </Button>
            </div>

            <div className="divide-y divide-[var(--mh-hairline-subtle)] border-t [border-color:var(--mh-hairline)]">
              <InsetRow
                icon={<Server className="h-4 w-4" aria-hidden="true" />}
                title={tr('控制面服务器', 'Control Server')}
                description={tr('当前主账号注册并同步的 MeshHarbor 服务端点', 'Primary MeshHarbor server URL')}
              >
                <span
                  data-testid="account-server-url"
                  className="max-w-[300px] truncate text-[12.5px] mh-mono [color:var(--mh-ink-secondary)]"
                  title={effectiveServer}
                >
                  {effectiveServer}
                </span>
              </InsetRow>

              <InsetRow
                icon={<Laptop className="h-4 w-4" aria-hidden="true" />}
                title={tr('本机设备名称', 'Device Name')}
                description={tr('在设备列表、快传与剪贴板中显示的本机标识', 'Name shown across Devices, Quick Drop, and Clipboard')}
              >
                <span
                  data-testid="account-device-name"
                  className="text-[13px] font-medium [color:var(--mh-ink)]"
                >
                  {effectiveDevice}
                </span>
              </InsetRow>
            </div>
          </Card>
        ) : (
          <Card padding="md" data-testid="account-signed-out" className="space-y-4">
            <div className="flex items-start gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-[10px] [background:var(--mh-tonal-primary)] [color:var(--mh-primary-ink)]">
                <LogIn className="h-5 w-5" aria-hidden="true" />
              </div>
              <div className="min-w-0">
                <h2 className="text-[15px] font-semibold [color:var(--mh-ink)]">
                  {tr('登录 MeshHarbor 主账号', 'Sign In to MeshHarbor')}
                </h2>
                <p className="mt-0.5 text-[12.5px] leading-relaxed [color:var(--mh-ink-muted)]">
                  {tr(
                    '通过浏览器安全完成设备授权登录，同步你的设备列表、VPN 订阅、快传与加密剪贴板。',
                    'Authenticate safely in your browser to sync devices, VPN subscriptions, Quick Drop, and Clipboard.',
                  )}
                </p>
              </div>
            </div>

            {effectivePendingCode ? (
              <div
                data-testid="account-login-pending"
                className="space-y-3 rounded-[12px] border border-[var(--mh-primary)]/40 bg-[var(--mh-tonal-primary)] p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-[13px] font-semibold [color:var(--mh-primary-ink)]">
                    <Loader2 className="h-4 w-4 mh-spin" aria-hidden="true" />
                    <span>
                      {tr('正在等待浏览器完成授权…', 'Waiting for browser authorization…')}
                    </span>
                  </div>
                  <Button
                    variant="secondary"
                    size="xs"
                    data-testid="account-login-cancel-btn"
                    icon={<X className="h-3 w-3" aria-hidden="true" />}
                    onClick={() => void handleCancelLogin()}
                  >
                    {tr('取消', 'Cancel')}
                  </Button>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface)] px-3.5 py-2.5">
                  <div>
                    <div className="text-[11px] uppercase tracking-[0.04em] [color:var(--mh-ink-muted)]">
                      {tr('设备验证码', 'Verification Code')}
                    </div>
                    <div
                      data-testid="account-verification-code"
                      className="mt-0.5 text-[18px] font-bold tracking-[0.08em] mh-mono [color:var(--mh-ink)]"
                    >
                      {effectivePendingCode}
                    </div>
                  </div>
                  <Button
                    variant="tonal"
                    size="sm"
                    icon={
                      copiedCode ? (
                        <Check className="h-3.5 w-3.5" aria-hidden="true" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                      )
                    }
                    onClick={() => void handleCopyCode(effectivePendingCode)}
                  >
                    {copiedCode ? tr('已复制', 'Copied') : tr('复制验证码', 'Copy Code')}
                  </Button>
                </div>

                {effectivePendingUrl && (
                  <div className="flex items-center gap-1.5 text-[12px] [color:var(--mh-ink-secondary)]">
                    <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span className="truncate mh-mono" title={effectivePendingUrl}>
                      {effectivePendingUrl}
                    </span>
                  </div>
                )}
              </div>
            ) : (
              <form onSubmit={(e) => void handleStartBrowserLogin(e)} className="space-y-3.5">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <label
                      htmlFor="account-server-input"
                      className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
                    >
                      {tr('服务器地址', 'Server URL')}
                    </label>
                    <Input
                      id="account-server-input"
                      data-testid="account-server-input"
                      mono
                      value={serverUrl}
                      onChange={(e) => {
                        setServerDirty(true)
                        setServerUrl(e.target.value)
                      }}
                      placeholder="https://www.itachi.fans/meshharbor"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <label
                      htmlFor="account-device-name-input"
                      className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
                    >
                      {tr('本机设备名', 'Device Name')}
                    </label>
                    <Input
                      id="account-device-name-input"
                      data-testid="account-device-name-input"
                      value={deviceName}
                      onChange={(e) => {
                        setDeviceDirty(true)
                        setDeviceName(e.target.value)
                      }}
                      placeholder={tr('例如 MacBook-Pro', 'e.g. MacBook-Pro')}
                    />
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                  <span className="inline-flex items-center gap-1.5 text-[12px] [color:var(--mh-ink-muted)]">
                    <ShieldCheck className="h-3.5 w-3.5 [color:var(--mh-success)]" aria-hidden="true" />
                    {tr('通过系统浏览器完成 OAuth 授权，不保存明文密码', 'OAuth browser sign-in — no local plaintext passwords')}
                  </span>
                  <Button
                    type="submit"
                    variant="primary"
                    size="md"
                    data-testid="account-signin-btn"
                    loading={isWaitingLogin}
                    icon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />}
                  >
                    {tr('使用浏览器登录', 'Sign In via Browser')}
                  </Button>
                </div>
              </form>
            )}
          </Card>
        )}
      </section>

      {/* Temporary Invitations Card (Multiple Invitations Supported) */}
      <section data-testid="account-invitations-card" className="space-y-3">
        <SectionTitle>
          {tr(
            `临时邀请（支持同时加入多个 · 当前 ${invitations.length} 个）`,
            `Temporary Invitations (Multiple Supported · ${invitations.length} Active)`,
          )}
        </SectionTitle>

        <Card padding="md" data-testid="account-join-invite-form" className="space-y-3.5">
          <div>
            <h3 className="text-[14px] font-semibold [color:var(--mh-ink)]">
              {tr('加入新的临时邀请', 'Join a Temporary Invitation')}
            </h3>
            <p className="mt-0.5 text-[12px] [color:var(--mh-ink-muted)]">
              {tr(
                '输入他人发给你的邀请码，临时开放所选能力；可随时单独退出而不影响主账号。',
                'Enter an invite code to grant temporary scoped access; you can leave any invitation independently.',
              )}
            </p>
          </div>

          <form onSubmit={handleJoinSubmit} className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label
                  htmlFor="account-invite-code-input"
                  className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
                >
                  {tr('邀请码', 'Invite Code')}
                </label>
                <Input
                  ref={joinInputRef}
                  id="account-invite-code-input"
                  data-testid="account-invite-code-input"
                  mono
                  value={inviteCode}
                  onChange={(e) => setInviteCode(e.target.value)}
                  placeholder={tr('输入邀请码…', 'Enter invite code…')}
                  leading={<KeyRound className="h-4 w-4" aria-hidden="true" />}
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="account-invite-device-input"
                  className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
                >
                  {tr('访客设备名', 'Device Name')}
                </label>
                <Input
                  id="account-invite-device-input"
                  data-testid="account-invite-device-input"
                  value={inviteDeviceName}
                  onChange={(e) => {
                    setInviteDeviceDirty(true)
                    setInviteDeviceName(e.target.value)
                  }}
                  placeholder={tr('显示给邀请方的本机名称', 'Device name shown to inviter')}
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <div className="flex flex-wrap items-center gap-4">
                <Checkbox
                  testId="account-invite-feat-view"
                  label={tr('桌面查看 (desktop_view)', 'Desktop View')}
                  checked={inviteFeatView}
                  onCheckedChange={setInviteFeatView}
                />
                <Checkbox
                  testId="account-invite-feat-files"
                  label={tr('文件传输 (files)', 'Files')}
                  checked={inviteFeatFiles}
                  onCheckedChange={setInviteFeatFiles}
                />
              </div>

              <Button
                type="submit"
                variant="tonal"
                size="sm"
                data-testid="account-join-invite-btn"
                disabled={!inviteCode.trim() || (!inviteFeatView && !inviteFeatFiles)}
                loading={joinInviteMutation.isPending}
                icon={<KeyRound className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                {tr('加入邀请', 'Join Invite')}
              </Button>
            </div>
          </form>
        </Card>

        {/* Active Invitations List */}
        <div ref={heldInvitesRef} data-testid="account-held-invitations">
          <InsetGroup>
            {invitationsQuery.isLoading ? (
              <LoadingShell compact label={tr('正在加载已加入的邀请…', 'Loading active invitations…')} />
            ) : invitations.length === 0 ? (
              <EmptyState
                compact
                icon={<KeyRound className="h-5 w-5" aria-hidden="true" />}
                title={tr('当前没有活跃的临时邀请', 'No active temporary invitations')}
                description={tr(
                  '你加入的所有临时协作邀请都将列在这里，支持随时逐条退出。',
                  'All active guest invitations will be listed here and can be left individually.',
                )}
              />
            ) : (
              invitations.map((inv) => {
                const tokens = formatGrantFeatures(inv.features)
                  .split(',')
                  .map((s) => s.trim())
                  .filter(Boolean)
                return (
                  <div
                    key={inv.id}
                    data-testid={`account-invite-${inv.id}`}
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
                        {tokens.map((tok) => (
                          <Badge key={tok} tone="primary" size="xs">
                            {inviteFeatureLabel(tok, tr)}
                          </Badge>
                        ))}
                      </div>
                    </div>

                    <Button
                      variant="danger-tonal"
                      size="sm"
                      data-testid={`account-leave-invite-${inv.id}`}
                      icon={<LogOut className="h-3.5 w-3.5" aria-hidden="true" />}
                      onClick={() => setLeaveTarget(inv)}
                    >
                      {tr('退出', 'Leave')}
                    </Button>
                  </div>
                )
              })
            )}
          </InsetGroup>
        </div>

        {account?.reload_pending && (
          <AlertBanner tone="warning">
            {tr(
              '后台守护进程正在应用最新的账号状态变更，请稍候片刻。',
              'The background daemon is applying the latest account change.',
            )}
          </AlertBanner>
        )}
      </section>
      </div>

      {/* Sign Out Confirmation Dialog */}
      <Dialog
        open={signOutOpen}
        onOpenChange={setSignOutOpen}
        testId="account-signout-dialog"
        maxWidth={440}
        title={tr('确认退出主账号？', 'Sign Out of Primary Account?')}
        description={tr(
          '退出登录后，将停止当前账号的设备列表、VPN 订阅、快传与剪贴板同步，并清除本机缓存的账号视图。',
          'Signing out stops device sync, Quick Drop, and Clipboard Sync for this account and clears cached account state.',
        )}
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setSignOutOpen(false)}>
              {tr('取消', 'Cancel')}
            </Button>
            <Button
              variant="danger"
              size="sm"
              data-testid="account-signout-confirm"
              loading={signOutMutation.isPending}
              onClick={() => signOutMutation.mutate()}
            >
              {tr('确认退出', 'Sign Out')}
            </Button>
          </>
        }
      />

      {/* Leave Invitation Confirmation Dialog */}
      <Dialog
        open={Boolean(leaveTarget)}
        onOpenChange={(open) => {
          if (!open) {
            setLeaveTarget(null)
            if (params.leave) setRouteParams({ leave: undefined })
          }
        }}
        testId="account-leave-invite-dialog"
        maxWidth={440}
        title={tr('确认退出临时邀请？', 'Leave Temporary Invitation?')}
        description={
          leaveTarget
            ? tr(
                `退出「${leaveTarget.org_name}」后，该邀请的临时授权将立即失效，不影响主账号登录。`,
                `Leaving "${leaveTarget.org_name}" immediately revokes this temporary grant without affecting your primary account.`,
              )
            : undefined
        }
        footer={
          <>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                setLeaveTarget(null)
                if (params.leave) setRouteParams({ leave: undefined })
              }}
            >
              {tr('取消', 'Cancel')}
            </Button>
            <Button
              variant="danger"
              size="sm"
              data-testid="account-leave-invite-confirm"
              loading={leaveInviteMutation.isPending}
              onClick={() => {
                if (leaveTarget) leaveInviteMutation.mutate(leaveTarget.id)
              }}
            >
              {tr('确认退出', 'Leave')}
            </Button>
          </>
        }
      />
    </div>
  )
}

export default AccountPage
