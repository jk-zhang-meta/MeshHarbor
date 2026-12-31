// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { useEffect, useMemo, useRef, useState, type DragEvent, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Ban,
  Check,
  File as FileIcon,
  FileText,
  FolderOpen,
  Inbox,
  Search,
  Send,
  ShieldCheck,
  Upload,
  UserRound,
  Users,
  X,
} from 'lucide-react'
import {
  desktopApi,
  getAccountEpoch,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type CrossAccountDropPolicy,
  type QuickDropPendingRequest,
  type QuickDropRecipientDevice,
  type QuickDropResolveRecipientResponse,
  type QuickDropSendResponse,
} from '@/platform'
import { formatBytes, formatRelativeTime } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { cn } from '@/lib/cn'
import { isOwnNonGuestDevice } from '@/features/devices/DeviceInspectorDrawer'
import { useOptionalDesktopRouter } from '@/app/RouterContext'
import {
  AlertBanner,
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
  SectionTitle,
  SegmentedControl,
  Select,
  Switch,
  Textarea,
  useToast,
} from '@/design-system'

type TargetMode = 'own' | 'account'
type PayloadMode = 'file' | 'text'

interface SelectedFileDraft {
  name: string
  size?: number
  path?: string
  file?: File
}

interface OutgoingTransferEntry {
  transfer_id: string
  target_device_id: string
  target_name: string
  target_os?: string | null
  cross_account: boolean
  superadmin_auto_accept: boolean
  requires_receiver_consent: boolean
  kind: 'file' | 'text'
  label: string
  status: QuickDropSendResponse['status']
  bytes_total: number
  bytes_sent: number
  error?: string | null
  created_at_ms: number
}

const TERMINAL_STATUSES = new Set<QuickDropSendResponse['status']>([
  'completed',
  'failed',
  'rejected',
  'cancelled',
])

const MAX_INLINE_DROP_BYTES = 4 * 1024 * 1024

function statusTone(
  status: QuickDropSendResponse['status'],
): 'success' | 'primary' | 'warning' | 'error' | 'neutral' {
  switch (status) {
    case 'completed':
      return 'success'
    case 'sending':
    case 'queued':
      return 'primary'
    case 'awaiting_accept':
      return 'warning'
    case 'failed':
    case 'rejected':
      return 'error'
    case 'cancelled':
    default:
      return 'neutral'
  }
}

function formatTransferStatus(
  status: QuickDropSendResponse['status'],
  tr: (zh: string, en: string) => string,
): string {
  switch (status) {
    case 'queued':
      return tr('排队中', 'Queued')
    case 'sending':
      return tr('传输中', 'Sending')
    case 'awaiting_accept':
      return tr('等待对方确认', 'Awaiting Confirmation')
    case 'completed':
      return tr('已完成', 'Completed')
    case 'failed':
      return tr('传输失败', 'Failed')
    case 'rejected':
      return tr('对方已拒绝', 'Declined')
    case 'cancelled':
      return tr('已取消', 'Cancelled')
    default:
      return status
  }
}

export function QuickDropPage() {
  const { tr, locale } = useI18n()
  const toast = useToast()
  const queryClient = useQueryClient()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()
  const router = useOptionalDesktopRouter()
  const params = router?.params ?? {}
  const setRouteParams = router?.setRouteParams

  const [targetMode, setTargetMode] = useState<TargetMode>('own')
  const [payloadMode, setPayloadMode] = useState<PayloadMode>('file')
  const [selectedOwnDeviceId, setSelectedOwnDeviceId] = useState<string>('')
  const [directSuperadminTarget, setDirectSuperadminTarget] = useState<{
    id: string
    name: string
    os: string | null
    ownerLabel: string | null
    isGuest: boolean
  } | null>(null)

  const [recipientQuery, setRecipientQuery] = useState('')
  const [resolvedRecipient, setResolvedRecipient] =
    useState<QuickDropResolveRecipientResponse | null>(null)
  const [selectedCrossDeviceId, setSelectedCrossDeviceId] = useState<string>('')

  const [selectedFile, setSelectedFile] = useState<SelectedFileDraft | null>(null)
  const [textPayload, setTextPayload] = useState('')
  const [isDragging, setIsDragging] = useState(false)
  const [transfers, setTransfers] = useState<OutgoingTransferEntry[]>([])

  const epochRef = useRef(epoch)
  const handledTargetParamRef = useRef<string | null>(null)
  const hadOwnSelectionRef = useRef(false)

  // Reset per-account ephemeral state cleanly when account epoch changes.
  useEffect(() => {
    if (epochRef.current !== epoch) {
      epochRef.current = epoch
      handledTargetParamRef.current = null
      hadOwnSelectionRef.current = false
      setSelectedOwnDeviceId('')
      setDirectSuperadminTarget(null)
      setRecipientQuery('')
      setResolvedRecipient(null)
      setSelectedCrossDeviceId('')
      setSelectedFile(null)
      setTextPayload('')
      setTransfers([])
      setRouteParams?.({
        targetDevice: undefined,
        targetName: undefined,
        targetOs: undefined,
        targetOwner: undefined,
        targetGuest: undefined,
      })
    }
  }, [epoch, setRouteParams])

  const configQuery = useQuery({
    queryKey: queryKeys.quickDrop.config(epoch),
    queryFn: () => desktopApi.quickDrop.getConfig(),
    refetchInterval: visible ? 5_000 : false,
    staleTime: 3_000,
  })

  const accountSettingsQuery = useQuery({
    queryKey: queryKeys.quickDrop.accountSettings(epoch),
    queryFn: () => desktopApi.quickDrop.getAccountSettings(),
    refetchInterval: visible ? 20_000 : false,
    staleTime: 10_000,
  })

  const devicesQuery = useQuery({
    queryKey: queryKeys.daemon.devicesPage(epoch, 1, 100, 'own'),
    queryFn: () => desktopApi.daemon.getDevicesPage(1, 100, 'own'),
    refetchInterval: visible ? 12_000 : false,
    staleTime: 6_000,
  })

  const ownDevices = useMemo(
    () => (devicesQuery.data?.items ?? []).filter(isOwnNonGuestDevice),
    [devicesQuery.data?.items],
  )

  const onlineOwnDevices = useMemo(
    () =>
      ownDevices
        .filter((d) => !d.is_self && Boolean(d.is_online))
        .sort((a, b) =>
          (a.display_name || a.name).localeCompare(b.display_name || b.name),
        ),
    [ownDevices],
  )

  const offlineOwnCount = useMemo(
    () => ownDevices.filter((d) => !d.is_self && !d.is_online).length,
    [ownDevices],
  )

  // Deterministically resolve deep-link targets and own-device fallback in one effect.
  // Fail closed: if a previously selected or deep-linked own device goes offline, clear
  // selection and require explicit re-selection rather than silently re-targeting another host.
  useEffect(() => {
    const targetId = params.targetDevice?.trim()
    if (targetId && handledTargetParamRef.current !== targetId) {
      if (devicesQuery.isLoading) return
      handledTargetParamRef.current = targetId
      const ownMatch = onlineOwnDevices.find((d) => d.id === targetId)
      if (ownMatch) {
        hadOwnSelectionRef.current = true
        setDirectSuperadminTarget(null)
        setTargetMode('own')
        setSelectedOwnDeviceId(ownMatch.id)
        return
      }
      setDirectSuperadminTarget({
        id: targetId,
        name: params.targetName?.trim() || targetId,
        os: params.targetOs?.trim() || null,
        ownerLabel: params.targetOwner?.trim() || null,
        isGuest: params.targetGuest === '1',
      })
      return
    }
    if (!targetId) {
      handledTargetParamRef.current = null
    }
    if (onlineOwnDevices.length === 0) {
      if (selectedOwnDeviceId) {
        setSelectedOwnDeviceId('')
      }
      return
    }
    if (selectedOwnDeviceId) {
      const stillOnline = onlineOwnDevices.some((d) => d.id === selectedOwnDeviceId)
      if (!stillOnline) {
        setSelectedOwnDeviceId('')
      }
      return
    }
    if (!hadOwnSelectionRef.current && !targetId) {
      hadOwnSelectionRef.current = true
      setSelectedOwnDeviceId(onlineOwnDevices[0]?.id ?? '')
    }
  }, [
    devicesQuery.isLoading,
    onlineOwnDevices,
    params.targetDevice,
    params.targetGuest,
    params.targetName,
    params.targetOs,
    params.targetOwner,
    selectedOwnDeviceId,
  ])

  const resolvedOnlineDevices = useMemo<QuickDropRecipientDevice[]>(
    () => (resolvedRecipient?.devices ?? []).filter((d) => d.online),
    [resolvedRecipient],
  )

  const activeTarget = useMemo(() => {
    if (directSuperadminTarget) {
      return {
        id: directSuperadminTarget.id,
        name: directSuperadminTarget.name,
        os: directSuperadminTarget.os,
        crossAccount: true,
      }
    }
    if (targetMode === 'own') {
      const dev = onlineOwnDevices.find((d) => d.id === selectedOwnDeviceId)
      if (!dev) return null
      return {
        id: dev.id,
        name: dev.display_name || dev.name,
        os: dev.os ?? null,
        crossAccount: false,
      }
    }
    const dev = resolvedOnlineDevices.find((d) => d.device_id === selectedCrossDeviceId)
    if (!dev) return null
    return {
      id: dev.device_id,
      name: dev.display_name,
      os: dev.os_kind,
      crossAccount: true,
    }
  }, [
    directSuperadminTarget,
    targetMode,
    onlineOwnDevices,
    selectedOwnDeviceId,
    resolvedOnlineDevices,
    selectedCrossDeviceId,
  ])

  // Poll non-terminal outgoing transfers while the document is visible.
  const activeTransferIds = useMemo(
    () =>
      transfers
        .filter((t) => t.transfer_id && !TERMINAL_STATUSES.has(t.status))
        .map((t) => t.transfer_id),
    [transfers],
  )

  useEffect(() => {
    if (!visible || activeTransferIds.length === 0) return
    const startEpoch = getAccountEpoch()
    let cancelled = false
    const timer = window.setInterval(() => {
      if (cancelled || getAccountEpoch() !== startEpoch) return
      void Promise.all(
        activeTransferIds.map(async (id) => {
          const st = await desktopApi.quickDrop.getStatus(id)
          return { id, st }
        }),
      ).then((results) => {
        if (cancelled || getAccountEpoch() !== startEpoch) return
        setTransfers((prev) =>
          prev.map((item) => {
            const match = results.find((r) => r.id === item.transfer_id)?.st
            if (!match) return item
            return {
              ...item,
              status: match.status,
              bytes_sent: match.bytes_sent ?? item.bytes_sent,
              bytes_total: match.bytes_total ?? item.bytes_total,
              error: match.error ?? item.error,
            }
          }),
        )
      })
    }, 1500)
    return () => {
      cancelled = true
      window.clearInterval(timer)
    }
  }, [visible, activeTransferIds])

  const saveConfigMutation = useMutation({
    mutationFn: (
      patch: Parameters<typeof desktopApi.quickDrop.saveConfig>[0],
    ) => desktopApi.quickDrop.saveConfig(patch),
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKeys.quickDrop.config(epoch), updated)
      void queryClient.invalidateQueries({ queryKey: queryKeys.quickDrop.accountSettings(epoch) })
      toast.success(tr('快传设置已保存', 'Quick Drop settings saved'))
    },
    onError: (err) => {
      toast.error(
        err instanceof Error
          ? err.message
          : tr('保存快传设置失败', 'Failed to save Quick Drop settings'),
      )
    },
  })

  const saveAccountSettingsMutation = useMutation({
    mutationFn: (policy: CrossAccountDropPolicy) =>
      desktopApi.quickDrop.saveAccountSettings({ accept_cross_account_from: policy }),
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKeys.quickDrop.accountSettings(epoch), updated)
      void queryClient.invalidateQueries({ queryKey: queryKeys.quickDrop.config(epoch) })
      toast.success(tr('跨账号接收策略已更新', 'Cross-account receiving policy updated'))
    },
    onError: (err) => {
      toast.error(
        err instanceof Error
          ? err.message
          : tr('更新接收策略失败', 'Failed to update receiving policy'),
      )
    },
  })

  const resolveMutation = useMutation({
    mutationFn: async (account: string) => {
      const startEpoch = getAccountEpoch()
      try {
        const res = await desktopApi.quickDrop.resolveRecipient(account)
        return { res, startEpoch, stale: getAccountEpoch() !== startEpoch }
      } catch (err) {
        if (getAccountEpoch() !== startEpoch) {
          return { res: null, startEpoch, stale: true }
        }
        throw err
      }
    },
    onSuccess: ({ res, startEpoch, stale }) => {
      if (stale || !res || getAccountEpoch() !== startEpoch) return
      setResolvedRecipient(res)
      const firstOnline = res.devices.find((d) => d.online)
      setSelectedCrossDeviceId(firstOnline?.device_id ?? '')
      if (!firstOnline) {
        toast.info(
          tr('未发现该账号下在线设备', 'No online devices found for this account'),
        )
      }
    },
    onError: (err) => {
      setResolvedRecipient(null)
      setSelectedCrossDeviceId('')
      toast.error(
        err instanceof Error
          ? err.message
          : tr('查询接收账号失败', 'Failed to look up recipient account'),
      )
    },
  })

  const sendMutation = useMutation({
    mutationFn: async () => {
      const startEpoch = getAccountEpoch()
      if (!activeTarget) {
        throw new Error(tr('请先选择目标设备', 'Select a target device first'))
      }
      if (payloadMode === 'file') {
        if (!selectedFile) {
          throw new Error(tr('请先选择要发送的文件', 'Select a file to send'))
        }
        try {
          const res = await desktopApi.quickDrop.send({
            target_device_id: activeTarget.id,
            kind: 'file',
            file_path: selectedFile.path,
            file: selectedFile.file,
            file_name: selectedFile.name,
            bytes_total: selectedFile.size,
          })
          return {
            res,
            target: activeTarget,
            kind: 'file' as const,
            label: selectedFile.name,
            startEpoch,
            stale: getAccountEpoch() !== startEpoch,
          }
        } catch (err) {
          if (getAccountEpoch() !== startEpoch) {
            return { res: null, target: activeTarget, kind: 'file' as const, label: '', startEpoch, stale: true }
          }
          throw err
        }
      }
      const trimmed = textPayload.trim()
      if (!trimmed) {
        throw new Error(tr('请输入要发送的文本内容', 'Enter text to send'))
      }
      try {
        const res = await desktopApi.quickDrop.send({
          target_device_id: activeTarget.id,
          kind: 'text',
          text: trimmed,
          text_preview: trimmed.slice(0, 120),
        })
        return {
          res,
          target: activeTarget,
          kind: 'text' as const,
          label: trimmed.length > 72 ? `${trimmed.slice(0, 72)}…` : trimmed,
          startEpoch,
          stale: getAccountEpoch() !== startEpoch,
        }
      } catch (err) {
        if (getAccountEpoch() !== startEpoch) {
          return { res: null, target: activeTarget, kind: 'text' as const, label: '', startEpoch, stale: true }
        }
        throw err
      }
    },
    onSuccess: ({ res, target, kind, label, startEpoch, stale }) => {
      if (stale || !res || getAccountEpoch() !== startEpoch) return
      const entry: OutgoingTransferEntry = {
        transfer_id: res.transfer_id || `local-${Date.now()}`,
        target_device_id: target.id,
        target_name: target.name,
        target_os: target.os,
        cross_account: Boolean(res.cross_account ?? target.crossAccount),
        superadmin_auto_accept: Boolean(res.superadmin_auto_accept),
        requires_receiver_consent: Boolean(res.requires_receiver_consent),
        kind,
        label,
        status: res.status,
        bytes_total: res.bytes_total,
        bytes_sent: res.bytes_sent ?? (res.status === 'completed' ? res.bytes_total : 0),
        error: res.error ?? null,
        created_at_ms: Date.now(),
      }
      setTransfers((prev) => [entry, ...prev].slice(0, 20))
      if (res.status === 'failed' || res.ok === false) {
        toast.error(res.error || tr('发送失败', 'Transfer failed'))
        return
      }
      if (kind === 'file') setSelectedFile(null)
      else setTextPayload('')
      void queryClient.invalidateQueries({ queryKey: queryKeys.quickDrop.config(startEpoch) })
      toast.success(
        res.status === 'awaiting_accept'
          ? tr('已发送请求，等待对方确认', 'Request sent — awaiting recipient confirmation')
          : res.superadmin_auto_accept
            ? tr('已发送（按超级管理员策略自动接收）', 'Sent (auto-accepted by superadmin policy)')
            : tr('已发起快传', 'Quick Drop sent'),
      )
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('发送快传失败', 'Failed to send Quick Drop'),
      )
    },
  })

  const respondMutation = useMutation({
    mutationFn: async ({
      req,
      accept,
    }: {
      req: QuickDropPendingRequest
      accept: boolean
    }) => {
      const res = await desktopApi.quickDrop.respond(
        req.transfer_id,
        accept,
        req.target_device_id ?? undefined,
        req.kind,
      )
      if (!res || res.ok === false) {
        throw new Error(
          res?.error ||
            (accept
              ? tr('接受传入传输失败', 'Failed to accept incoming transfer')
              : tr('拒绝传入传输失败', 'Failed to decline incoming transfer')),
        )
      }
      return res
    },
    onSuccess: (_res, vars) => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.quickDrop.config(epoch) })
      toast.success(
        vars.accept
          ? tr('已接受传入传输', 'Incoming transfer accepted')
          : tr('已拒绝传入传输', 'Incoming transfer declined'),
      )
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('处理传输请求失败', 'Failed to respond to transfer'),
      )
    },
  })

  const cancelMutation = useMutation({
    mutationFn: async (entry: OutgoingTransferEntry) => {
      const startEpoch = getAccountEpoch()
      try {
        const res = await desktopApi.quickDrop.cancel(
          entry.transfer_id,
          entry.target_device_id,
          entry.kind,
        )
        if (getAccountEpoch() !== startEpoch) {
          return { res: null, startEpoch, stale: true }
        }
        if (!res || res.ok === false) {
          throw new Error(res?.error || tr('取消传输失败，传输可能仍在继续', 'Cancel failed — transfer may still be active'))
        }
        return { res, startEpoch, stale: false }
      } catch (err) {
        if (getAccountEpoch() !== startEpoch) {
          return { res: null, startEpoch, stale: true }
        }
        throw err
      }
    },
    onSuccess: ({ startEpoch, stale }, entry) => {
      if (stale || getAccountEpoch() !== startEpoch) return
      setTransfers((prev) =>
        prev.map((item) =>
          item.transfer_id === entry.transfer_id ? { ...item, status: 'cancelled' } : item,
        ),
      )
      void queryClient.invalidateQueries({ queryKey: queryKeys.quickDrop.config(startEpoch) })
      toast.info(tr('传输已取消', 'Transfer cancelled'))
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('取消传输失败', 'Failed to cancel transfer'),
      )
    },
  })

  const handlePickFile = async () => {
    const startEpoch = getAccountEpoch()
    try {
      const picked = await desktopApi.quickDrop.pickLocalFile()
      if (!picked || getAccountEpoch() !== startEpoch) return
      setSelectedFile({
        name: picked.name,
        path: picked.path,
        size: picked.size,
      })
    } catch (err) {
      if (getAccountEpoch() !== startEpoch) return
      toast.error(
        err instanceof Error ? err.message : tr('选择文件失败', 'Failed to pick file'),
      )
    }
  }

  const handlePickDownloadDir = async () => {
    try {
      const next = await desktopApi.quickDrop.pickDownloadDir()
      if (next) {
        await queryClient.invalidateQueries({ queryKey: queryKeys.quickDrop.config(epoch) })
        await queryClient.invalidateQueries({ queryKey: queryKeys.daemon.filesDir(epoch) })
        toast.success(tr('下载目录已更新', 'Download folder updated'))
      }
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : tr('更改下载目录失败', 'Failed to change download folder'),
      )
    }
  }

  const handleOpenFolder = async () => {
    try {
      await desktopApi.daemon.openFilesDir()
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : tr('无法打开下载目录', 'Unable to open download folder'),
      )
    }
  }

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault()
    setIsDragging(false)
    const dropped = e.dataTransfer.files?.[0]
    if (!dropped) return
    const maxBytes = configQuery.data?.max_file_bytes ?? 512 * 1024 * 1024
    if (dropped.size > maxBytes) {
      toast.error(
        tr(
          `文件超出上限（最大 ${formatBytes(maxBytes)}）`,
          `File exceeds maximum size (${formatBytes(maxBytes)})`,
        ),
      )
      return
    }
    if (dropped.size > MAX_INLINE_DROP_BYTES) {
      toast.warning(
        tr(
          '大于 4 MiB 的文件请点击「选择文件」以启用零拷贝本地磁盘流式传输。',
          'For files larger than 4 MiB, use "Choose File" so the daemon streams directly from disk.',
        ),
      )
      return
    }
    setSelectedFile({
      name: dropped.name,
      size: dropped.size,
      file: dropped,
    })
  }

  const handleResolveSubmit = (e: FormEvent) => {
    e.preventDefault()
    const clean = recipientQuery.trim()
    if (!clean) {
      toast.warning(tr('请输入 MeshHarbor 邮箱或用户名', 'Enter a MeshHarbor email or username'))
      return
    }
    resolveMutation.mutate(clean)
  }

  const config = configQuery.data
  const pendingRequests = config?.pending_requests ?? []
  const autoAcceptOwn = config?.auto_accept_own_devices ?? true
  const downloadDir = config?.download_dir || '—'
  const crossPolicy: CrossAccountDropPolicy =
    accountSettingsQuery.data?.accept_cross_account_from ??
    config?.accept_cross_account_from ??
    'anyone_with_confirm'

  const canSend =
    Boolean(activeTarget) &&
    !sendMutation.isPending &&
    (payloadMode === 'file' ? Boolean(selectedFile) : textPayload.trim().length > 0)

  const textByteSize = useMemo(
    () => (textPayload ? new TextEncoder().encode(textPayload).byteLength : 0),
    [textPayload],
  )

  return (
    <div data-testid="quickdrop-page" className="space-y-5">
      <PageHeader
        icon={<Send className="h-[18px] w-[18px]" aria-hidden="true" />}
        title={tr('快传', 'Quick Drop')}
        badge={
          <Badge tone="primary">
            {tr('支持本账号与跨账号投递', 'Own & Cross-Account')}
          </Badge>
        }
        subtitle={tr(
          '向名下在线设备或指定 MeshHarbor 账号安全传输文件与文本。',
          'Send files and text securely to your own online devices or another MeshHarbor account.',
        )}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Switch
              testId="quickdrop-auto-accept-switch"
              checked={autoAcceptOwn}
              disabled={saveConfigMutation.isPending}
              label={tr('自动接收本账号设备', 'Auto-accept Own')}
              labelPosition="left"
              onCheckedChange={(checked) =>
                saveConfigMutation.mutate({ auto_accept_own_devices: checked })
              }
            />
            <span
              data-testid="quickdrop-download-dir"
              title={downloadDir}
              className="inline-flex max-w-[280px] sm:max-w-[340px] items-center gap-1.5 rounded-full border [border-color:var(--mh-hairline)] [background:var(--mh-surface)] px-2.5 py-1 text-[11.5px] [color:var(--mh-ink-secondary)]"
            >
              <FolderOpen className="h-3.5 w-3.5 shrink-0 [color:var(--mh-ink-muted)]" aria-hidden="true" />
              <span className="truncate mh-mono">{downloadDir}</span>
            </span>
            <Button
              variant="secondary"
              size="sm"
              data-testid="quickdrop-open-folder-btn"
              icon={<FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => void handleOpenFolder()}
            >
              {tr('打开目录', 'Open Folder')}
            </Button>
          </div>
        }
      />

      {/* Incoming Pending Transfers Banner / Queue */}
      {pendingRequests.length > 0 && (
        <section data-testid="quickdrop-pending-section" className="space-y-2">
          <SectionTitle>
            {tr(
              `待确认的传入传输 (${pendingRequests.length})`,
              `Incoming Pending Transfers (${pendingRequests.length})`,
            )}
          </SectionTitle>
          <div className="space-y-2.5">
            {pendingRequests.map((req) => (
              <Card
                key={req.transfer_id}
                padding="sm"
                active
                activeTone="primary"
                data-testid={`quickdrop-pending-${req.transfer_id}`}
                className="flex flex-wrap items-center justify-between gap-3"
              >
                <div className="flex min-w-0 flex-1 items-start gap-3">
                  <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] [background:var(--mh-tonal-primary)] [color:var(--mh-primary-ink)]">
                    {req.kind === 'file' ? (
                      <FileIcon className="h-4 w-4" aria-hidden="true" />
                    ) : (
                      <FileText className="h-4 w-4" aria-hidden="true" />
                    )}
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="truncate text-[13.5px] font-semibold [color:var(--mh-ink)]">
                        {req.kind === 'file'
                          ? req.file_name || tr('未命名文件', 'Untitled file')
                          : req.text_preview || tr('文本消息', 'Text message')}
                      </span>
                      {req.cross_account && (
                        <Badge tone="warning" size="xs">
                          {tr('跨账号', 'Cross-Account')}
                        </Badge>
                      )}
                      {req.superadmin_auto_accept && (
                        <Badge tone="primary" size="xs">
                          {tr('超级管理员策略', 'Superadmin Policy')}
                        </Badge>
                      )}
                      <Badge tone="neutral" size="xs" mono>
                        {formatBytes(req.bytes_total)}
                      </Badge>
                    </div>
                    <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12px] [color:var(--mh-ink-muted)]">
                      <span>
                        {tr('来自', 'From')}: {req.sender_label || req.sender_device_name}
                        {req.sender_email ? ` (${req.sender_email})` : ''}
                      </span>
                      <span>·</span>
                      <span>{formatRelativeTime(req.created_at_ms, locale)}</span>
                    </div>
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <Button
                    variant="secondary"
                    size="sm"
                    data-testid={`quickdrop-decline-${req.transfer_id}`}
                    disabled={respondMutation.isPending}
                    onClick={() => respondMutation.mutate({ req, accept: false })}
                  >
                    {tr('拒绝', 'Decline')}
                  </Button>
                  <Button
                    variant="primary"
                    size="sm"
                    data-testid={`quickdrop-accept-${req.transfer_id}`}
                    loading={respondMutation.isPending}
                    icon={<Check className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={() => respondMutation.mutate({ req, accept: true })}
                  >
                    {tr('接收', 'Accept')}
                  </Button>
                </div>
              </Card>
            ))}
          </div>
        </section>
      )}

      {/* Main Composer Grid: Target Selection + Send Composer */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Left: Target Selection */}
        <Card padding="md" className="flex min-w-0 flex-col gap-4 lg:col-span-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-[14px] font-semibold [color:var(--mh-ink)]">
              {tr('1. 选择接收目标', '1. Select Target')}
            </h2>
            <SegmentedControl<TargetMode>
              testId="quickdrop-target-mode"
              size="sm"
              value={targetMode}
              onChange={(nextMode) => {
                if (directSuperadminTarget) {
                  setDirectSuperadminTarget(null)
                  setRouteParams?.({
                    targetDevice: undefined,
                    targetName: undefined,
                    targetOs: undefined,
                    targetOwner: undefined,
                    targetGuest: undefined,
                  })
                }
                setTargetMode(nextMode)
              }}
              ariaLabel={tr('投递目标模式', 'Target mode')}
              options={[
                {
                  value: 'own',
                  label: tr('我的设备', 'My Devices'),
                  testId: 'quickdrop-mode-own',
                },
                {
                  value: 'account',
                  label: tr('指定 MeshHarbor 账号', 'Send to Account'),
                  testId: 'quickdrop-mode-account',
                },
              ]}
            />
          </div>

          {directSuperadminTarget ? (
            <div className="flex-1 space-y-2.5">
              <div
                data-testid="quickdrop-superadmin-target"
                className="flex flex-col gap-2.5 rounded-[12px] border [border-color:var(--mh-primary)] [background:var(--mh-tonal-primary)] p-3.5"
              >
                <div className="flex items-start justify-between gap-2.5">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[9px] [background:var(--mh-primary)] text-white">
                      <OsIcon os={directSuperadminTarget.os} size={18} />
                    </span>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="truncate text-[13.5px] font-semibold [color:var(--mh-ink)]">
                          {directSuperadminTarget.name}
                        </span>
                        <Badge tone="primary" size="xs">
                          <ShieldCheck className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                          <span>{tr('超管自动接收', 'Superadmin Auto-Accept')}</span>
                        </Badge>
                        {directSuperadminTarget.isGuest ? (
                          <Badge tone="warning" size="xs">
                            <UserRound className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                            <span>{tr('未登录访客', 'Guest')}</span>
                          </Badge>
                        ) : directSuperadminTarget.ownerLabel ? (
                          <Badge tone="warning" size="xs">
                            <span className="truncate">{directSuperadminTarget.ownerLabel}</span>
                          </Badge>
                        ) : null}
                      </div>
                      <p className="mt-1 text-[12px] [color:var(--mh-ink-secondary)]">
                        {tr(
                          '已从超管页面锁定目标设备，发送后对方设备将按超管策略自动接收。',
                          'Targeted from Superadmin view. Drops are auto-accepted under superadmin policy.',
                        )}
                      </p>
                    </div>
                  </div>
                  <Button
                    variant="ghost"
                    size="xs"
                    aria-label={tr('切换回普通目标选择', 'Clear direct target')}
                    data-testid="quickdrop-dismiss-superadmin-target"
                    icon={<X className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={() => {
                      setDirectSuperadminTarget(null)
                      setRouteParams?.({
                        targetDevice: undefined,
                        targetName: undefined,
                        targetOs: undefined,
                        targetOwner: undefined,
                        targetGuest: undefined,
                      })
                    }}
                  />
                </div>
              </div>
              <p className="text-[11.5px] [color:var(--mh-ink-muted)]">
                {tr(
                  '点击右上角 × 或切换上方选项卡，可恢复选择本账号设备。',
                  'Dismiss or switch tabs above to return to your own devices.',
                )}
              </p>
            </div>
          ) : targetMode === 'own' ? (
            <div data-testid="quickdrop-own-devices" className="flex-1 space-y-2.5">
              {devicesQuery.isLoading ? (
                <LoadingShell compact label={tr('正在读取在线设备…', 'Loading online devices…')} />
              ) : onlineOwnDevices.length === 0 ? (
                <EmptyState
                  compact
                  icon={<Send className="h-5 w-5" aria-hidden="true" />}
                  title={tr('暂无其他在线设备', 'No other online devices')}
                  description={tr(
                    '请确保接收设备已登录同一 MeshHarbor 账号并保持在线，或切换至「指定 MeshHarbor 账号」发送。',
                    'Ensure another device is online on your account, or switch to "Send to Account".',
                  )}
                />
              ) : (
                <>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {onlineOwnDevices.map((dev) => {
                      const selected = dev.id === selectedOwnDeviceId
                      const label = dev.display_name || dev.name
                      return (
                        <button
                          key={dev.id}
                          type="button"
                          data-testid={`quickdrop-own-device-${dev.id}`}
                          aria-pressed={selected}
                          onClick={() => {
                            hadOwnSelectionRef.current = true
                            setSelectedOwnDeviceId(dev.id)
                          }}
                          className={cn(
                            'flex min-w-0 items-center gap-2.5 rounded-[11px] border px-3 py-2.5 text-left transition-all duration-150',
                            selected
                              ? '[border-color:var(--mh-primary)] [background:var(--mh-tonal-primary)] [box-shadow:0_0_0_1px_var(--mh-tonal-primary)]'
                              : '[border-color:var(--mh-hairline)] [background:var(--mh-tile)] hover:[border-color:var(--mh-border-hover)] hover:[background:var(--mh-tile-hover)]',
                          )}
                        >
                          <span
                            className={cn(
                              'flex h-8 w-8 shrink-0 items-center justify-center rounded-[8px]',
                              selected
                                ? '[background:var(--mh-primary)] text-white'
                                : '[background:var(--mh-tonal-neutral)] [color:var(--mh-ink-secondary)]',
                            )}
                          >
                            <OsIcon os={dev.os} size={16} />
                          </span>
                          <div className="min-w-0 flex-1">
                            <div className="truncate text-[13px] font-medium [color:var(--mh-ink)]">
                              {label}
                            </div>
                            <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] [color:var(--mh-ink-muted)]">
                              <span
                                aria-hidden="true"
                                className="h-[6px] w-[6px] shrink-0 rounded-full [background:var(--mh-success)]"
                              />
                              <span>{tr('在线', 'Online')}</span>
                            </div>
                          </div>
                          {selected && (
                            <Check
                              className="h-4 w-4 shrink-0 [color:var(--mh-primary)]"
                              aria-hidden="true"
                            />
                          )}
                        </button>
                      )
                    })}
                  </div>
                  {offlineOwnCount > 0 && (
                    <p className="text-[11.5px] [color:var(--mh-ink-muted)]">
                      {tr(
                        `已隐藏 ${offlineOwnCount} 台离线设备；仅在线设备可实时接收快传。`,
                        `${offlineOwnCount} offline device(s) hidden; only online devices can receive drops.`,
                      )}
                    </p>
                  )}
                </>
              )}
            </div>
          ) : (
            <div data-testid="quickdrop-cross-account" className="flex-1 space-y-3">
              <form onSubmit={handleResolveSubmit} className="flex flex-wrap items-center gap-2">
                <div className="min-w-0 flex-1">
                  <Input
                    data-testid="quickdrop-recipient-input"
                    value={recipientQuery}
                    onChange={(e) => setRecipientQuery(e.target.value)}
                    placeholder={tr(
                      '输入对方邮箱或 MeshHarbor 用户名…',
                      'Recipient email or username…',
                    )}
                    leading={<Users className="h-4 w-4" aria-hidden="true" />}
                  />
                </div>
                <Button
                  type="submit"
                  variant="tonal"
                  size="md"
                  data-testid="quickdrop-resolve-btn"
                  loading={resolveMutation.isPending}
                  icon={<Search className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  {tr('查询在线设备', 'Find Devices')}
                </Button>
              </form>

              {resolvedRecipient ? (
                <div data-testid="quickdrop-resolved-list" className="space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-[10px] [background:var(--mh-surface-subtle)] px-3 py-2 text-[12px]">
                    <div className="min-w-0 truncate font-medium [color:var(--mh-ink)]">
                      {tr('目标账号', 'Recipient')}: {resolvedRecipient.recipient_label}
                    </div>
                    <Badge tone="primary" size="xs">
                      <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                      {tr('跨账号确认 / 超级管理员自动策略', 'Consent / Superadmin Auto-Accept')}
                    </Badge>
                  </div>

                  {resolvedOnlineDevices.length === 0 ? (
                    <EmptyState
                      compact
                      icon={<Users className="h-5 w-5" aria-hidden="true" />}
                      title={tr('该账号暂无在线设备', 'No online devices for this account')}
                      description={tr(
                        '对方设备上线后即可在此选择并投递。',
                        'Devices will appear here as soon as the recipient comes online.',
                      )}
                    />
                  ) : (
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      {resolvedOnlineDevices.map((dev) => {
                        const selected = dev.device_id === selectedCrossDeviceId
                        return (
                          <button
                            key={dev.device_id}
                            type="button"
                            data-testid={`quickdrop-resolved-device-${dev.device_id}`}
                            aria-pressed={selected}
                            onClick={() => setSelectedCrossDeviceId(dev.device_id)}
                            className={cn(
                              'flex min-w-0 items-center gap-2.5 rounded-[11px] border px-3 py-2.5 text-left transition-all duration-150',
                              selected
                                ? '[border-color:var(--mh-primary)] [background:var(--mh-tonal-primary)] [box-shadow:0_0_0_1px_var(--mh-tonal-primary)]'
                                : '[border-color:var(--mh-hairline)] [background:var(--mh-tile)] hover:[border-color:var(--mh-border-hover)]',
                            )}
                          >
                            <span
                              className={cn(
                                'flex h-8 w-8 shrink-0 items-center justify-center rounded-[8px]',
                                selected
                                  ? '[background:var(--mh-primary)] text-white'
                                  : '[background:var(--mh-tonal-neutral)] [color:var(--mh-ink-secondary)]',
                              )}
                            >
                              <OsIcon os={dev.os_kind} size={16} />
                            </span>
                            <div className="min-w-0 flex-1">
                              <div className="truncate text-[13px] font-medium [color:var(--mh-ink)]">
                                {dev.display_name}
                              </div>
                              <div className="mt-0.5 flex items-center gap-1.5 text-[11px] [color:var(--mh-ink-muted)]">
                                <span
                                  aria-hidden="true"
                                  className="h-[6px] w-[6px] shrink-0 rounded-full [background:var(--mh-success)]"
                                />
                                <span>{tr('在线 · 隐私保护', 'Online · Private')}</span>
                              </div>
                            </div>
                            {selected && (
                              <Check
                                className="h-4 w-4 shrink-0 [color:var(--mh-primary)]"
                                aria-hidden="true"
                              />
                            )}
                          </button>
                        )
                      })}
                    </div>
                  )}
                </div>
              ) : (
                <AlertBanner tone="info">
                  {tr(
                    '跨账号查询仅返回对方在线设备名称与系统类型，绝不暴露任何内网或公网 IP 地址。',
                    'Cross-account lookup reveals only online device names and OS types — never internal or public IP addresses.',
                  )}
                </AlertBanner>
              )}
            </div>
          )}
        </Card>

        {/* Right: Send Composer */}
        <Card
          padding="md"
          data-testid="quickdrop-composer"
          className="flex min-w-0 flex-col justify-between gap-4 lg:col-span-6"
        >
          <div className="space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-[14px] font-semibold [color:var(--mh-ink)]">
                {tr('2. 准备发送内容', '2. Compose Drop')}
              </h2>
              <SegmentedControl<PayloadMode>
                testId="quickdrop-payload-mode"
                size="sm"
                value={payloadMode}
                onChange={setPayloadMode}
                ariaLabel={tr('传输内容类型', 'Drop payload kind')}
                options={[
                  {
                    value: 'file',
                    label: tr('文件', 'File'),
                    icon: <Upload className="h-3.5 w-3.5" aria-hidden="true" />,
                    testId: 'quickdrop-payload-file',
                  },
                  {
                    value: 'text',
                    label: tr('快速文本', 'Quick Text'),
                    icon: <FileText className="h-3.5 w-3.5" aria-hidden="true" />,
                    testId: 'quickdrop-payload-text',
                  },
                ]}
              />
            </div>

            {payloadMode === 'file' ? (
              <div className="space-y-3">
                <div
                  data-testid="quickdrop-dropzone"
                  onDragOver={(e) => {
                    e.preventDefault()
                    if (!isDragging) setIsDragging(true)
                  }}
                  onDragLeave={() => setIsDragging(false)}
                  onDrop={handleDrop}
                  className={cn(
                    'flex flex-col items-center justify-center gap-2.5 rounded-[12px] border border-dashed px-4 py-6 text-center transition-colors duration-150',
                    isDragging
                      ? '[border-color:var(--mh-primary)] [background:var(--mh-tonal-primary)]'
                      : '[border-color:var(--mh-border-strong)] bg-[var(--mh-surface-subtle)]/70 hover:[border-color:var(--mh-border-hover)]',
                  )}
                >
                  <div className="flex h-10 w-10 items-center justify-center rounded-[10px] [background:var(--mh-surface)] [color:var(--mh-primary)] [box-shadow:var(--mh-btn-shadow)]">
                    <Upload className="h-5 w-5" aria-hidden="true" />
                  </div>
                  <div className="space-y-0.5">
                    <div className="text-[13px] font-medium [color:var(--mh-ink)]">
                      {tr('拖放文件到此处，或通过系统选择器选取', 'Drop a file here, or pick from disk')}
                    </div>
                    <div className="text-[11.5px] [color:var(--mh-ink-muted)]">
                      {tr(
                        `最大支持 ${formatBytes(config?.max_file_bytes ?? 512 * 1024 * 1024)} · 大文件推荐「选择文件」流式发送`,
                        `Up to ${formatBytes(config?.max_file_bytes ?? 512 * 1024 * 1024)} · Use "Choose File" for large files`,
                      )}
                    </div>
                  </div>
                  <Button
                    variant="secondary"
                    size="sm"
                    data-testid="quickdrop-pick-file-btn"
                    icon={<FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={() => void handlePickFile()}
                  >
                    {tr('选择文件', 'Choose File')}
                  </Button>
                </div>

                {selectedFile && (
                  <div
                    data-testid="quickdrop-selected-file"
                    className="flex items-center justify-between gap-2.5 rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-3 py-2"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <FileIcon
                        className="h-4 w-4 shrink-0 [color:var(--mh-primary)]"
                        aria-hidden="true"
                      />
                      <span className="truncate text-[12.5px] font-medium [color:var(--mh-ink)]">
                        {selectedFile.name}
                      </span>
                      {selectedFile.size !== undefined && (
                        <Badge tone="neutral" size="xs" mono>
                          {formatBytes(selectedFile.size)}
                        </Badge>
                      )}
                    </div>
                    <button
                      type="button"
                      aria-label={tr('移除已选文件', 'Remove selected file')}
                      onClick={() => setSelectedFile(null)}
                      className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full [color:var(--mh-ink-muted)] hover:[background:var(--mh-tonal-neutral)] hover:[color:var(--mh-ink)]"
                    >
                      <X className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  </div>
                )}
              </div>
            ) : (
              <div className="space-y-1.5">
                <Textarea
                  rows={5}
                  data-testid="quickdrop-text-input"
                  value={textPayload}
                  onChange={(e) => setTextPayload(e.target.value)}
                  placeholder={tr(
                    '粘贴链接、命令片段或简短消息发送至目标设备…',
                    'Paste a link, command snippet, or short message to send…',
                  )}
                />
                <div className="flex items-center justify-between text-[11.5px] [color:var(--mh-ink-muted)]">
                  <span>{tr('端到端加密点对点传输', 'End-to-end encrypted transfer')}</span>
                  <span className="mh-mono">{formatBytes(textByteSize)}</span>
                </div>
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t [border-color:var(--mh-hairline)] pt-3">
            <div className="flex min-w-0 items-center gap-2 text-[12.5px] [color:var(--mh-ink-secondary)]">
              {activeTarget ? (
                <>
                  <OsIcon os={activeTarget.os} size={15} />
                  <span className="truncate font-medium [color:var(--mh-ink)]">
                    {activeTarget.name}
                  </span>
                  {activeTarget.crossAccount && (
                    <Badge tone="warning" size="xs">
                      {tr('跨账号', 'Cross-Account')}
                    </Badge>
                  )}
                </>
              ) : (
                <span className="[color:var(--mh-ink-muted)]">
                  {tr('尚未选择接收设备', 'No target device selected')}
                </span>
              )}
            </div>
            <Button
              variant="primary"
              size="md"
              data-testid="quickdrop-send-btn"
              disabled={!canSend}
              loading={sendMutation.isPending}
              icon={<Send className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => sendMutation.mutate()}
            >
              {tr('发送', 'Send')}
            </Button>
          </div>
        </Card>
      </div>

      {/* Active Transfers & Session History */}
      <section data-testid="quickdrop-history-section">
        <SectionTitle>
          {tr('传输进度与记录', 'Transfers & Activity')}
        </SectionTitle>
        <Card padding="none">
          {transfers.length === 0 ? (
            <EmptyState
              compact
              icon={<Inbox className="h-5 w-5" aria-hidden="true" />}
              title={tr('本次会话暂无发送记录', 'No transfers in this session yet')}
              description={tr(
                '选择目标设备并发送文件或文本后，实时传输进度与状态将显示在此处。',
                'Send a file or quick text above to monitor live progress and status here.',
              )}
            />
          ) : (
            <div className="divide-y divide-[var(--mh-hairline-subtle)]">
              {transfers.map((item) => {
                const isActive = !TERMINAL_STATUSES.has(item.status)
                const pct =
                  item.bytes_total > 0
                    ? Math.min(100, Math.round((item.bytes_sent / item.bytes_total) * 100))
                    : item.status === 'completed'
                      ? 100
                      : 0
                return (
                  <div
                    key={item.transfer_id}
                    data-testid={`quickdrop-transfer-${item.transfer_id}`}
                    className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
                  >
                    <div className="flex min-w-0 flex-1 items-start gap-2.5">
                      <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-[8px] [background:var(--mh-tonal-neutral)] [color:var(--mh-ink-secondary)]">
                        <OsIcon os={item.target_os} size={15} />
                      </span>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="truncate text-[13px] font-medium [color:var(--mh-ink)]">
                            {item.label}
                          </span>
                          <Badge tone={statusTone(item.status)} size="xs">
                            {formatTransferStatus(item.status, tr)}
                          </Badge>
                          {item.cross_account && (
                            <Badge tone="warning" size="xs">
                              {tr('跨账号', 'Cross-Account')}
                            </Badge>
                          )}
                          {item.superadmin_auto_accept && (
                            <Badge tone="primary" size="xs">
                              {tr('超级管理员自动接收', 'Superadmin Auto-Accept')}
                            </Badge>
                          )}
                        </div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-x-2 text-[11.5px] [color:var(--mh-ink-muted)]">
                          <span>
                            {tr('发往', 'To')}: {item.target_name}
                          </span>
                          <span>·</span>
                          <span className="mh-mono">{formatBytes(item.bytes_total)}</span>
                          <span>·</span>
                          <span>{formatRelativeTime(item.created_at_ms, locale)}</span>
                        </div>
                        {isActive && (
                          <div className="mt-2 h-1.5 w-full max-w-[320px] overflow-hidden rounded-full [background:var(--mh-tonal-neutral)]">
                            <div
                              className="h-full rounded-full [background:var(--mh-primary)] transition-[width] duration-200"
                              style={{ width: `${Math.max(pct, 8)}%` }}
                            />
                          </div>
                        )}
                        {item.error && (
                          <p className="mt-1 text-[11.5px] [color:var(--mh-error-ink)]">
                            {item.error}
                          </p>
                        )}
                      </div>
                    </div>
                    {isActive && (
                      <Button
                        variant="danger-tonal"
                        size="xs"
                        data-testid={`quickdrop-cancel-${item.transfer_id}`}
                        disabled={cancelMutation.isPending}
                        icon={<Ban className="h-3 w-3" aria-hidden="true" />}
                        onClick={() => cancelMutation.mutate(item)}
                      >
                        {tr('取消', 'Cancel')}
                      </Button>
                    )}
                  </div>
                )
              })}
            </div>
          )}
        </Card>
      </section>

      {/* Account Cross-Account Receiving Settings */}
      <section data-testid="quickdrop-settings-group">
        <SectionTitle>
          {tr('跨账号与接收策略设置', 'Cross-Account & Receiving Policy')}
        </SectionTitle>
        <InsetGroup>
          <InsetRow
            title={tr('跨账号接收权限', 'Cross-Account Receiving Policy')}
            description={tr(
              '控制其他 MeshHarbor 账号是否可以向你的设备发起快传请求。',
              'Control whether other MeshHarbor accounts can initiate Quick Drop transfers to your devices.',
            )}
          >
            <div className="w-[230px] max-w-full">
              <Select
                size="sm"
                data-testid="quickdrop-cross-policy-select"
                value={crossPolicy}
                disabled={saveAccountSettingsMutation.isPending}
                onChange={(e) =>
                  saveAccountSettingsMutation.mutate(
                    e.target.value as CrossAccountDropPolicy,
                  )
                }
                options={[
                  {
                    value: 'anyone_with_confirm',
                    label: tr('允许任意账号（需确认）', 'Anyone (Confirm Required)'),
                  },
                  {
                    value: 'shared_contacts',
                    label: tr('仅限共享联系人', 'Shared Contacts Only'),
                  },
                  {
                    value: 'none',
                    label: tr('禁止跨账号投递', 'Disabled'),
                  },
                ]}
              />
            </div>
          </InsetRow>

          <InsetRow
            title={tr('自动接收本账号设备', 'Auto-accept Own Devices')}
            description={tr(
              '来自当前登录账号名下其他在线设备的文件将直接保存到下载目录。',
              'Files from your own online devices are saved directly without prompting.',
            )}
          >
            <Switch
              testId="quickdrop-settings-auto-accept"
              checked={autoAcceptOwn}
              disabled={saveConfigMutation.isPending}
              onCheckedChange={(checked) =>
                saveConfigMutation.mutate({ auto_accept_own_devices: checked })
              }
            />
          </InsetRow>

          <InsetRow
            title={tr('文件保存位置', 'Download Folder')}
            description={
              <span className="break-all mh-mono">{downloadDir}</span>
            }
          >
            <Button
              variant="secondary"
              size="sm"
              data-testid="quickdrop-change-dir-btn"
              onClick={() => void handlePickDownloadDir()}
            >
              {tr('更改目录', 'Change Folder')}
            </Button>
          </InsetRow>

          <InsetRow
            icon={<ShieldCheck className="h-4 w-4 [color:var(--mh-primary)]" aria-hidden="true" />}
            title={tr('超级管理员策略说明', 'Superadmin Policy Notice')}
            description={tr(
              '由组织超级管理员发起的跨账号快传将按服务端策略自动接收，不受上述人工确认开关限制。',
              'Transfers initiated by a superadmin are accepted automatically by policy regardless of manual confirmation settings.',
            )}
          />
        </InsetGroup>
      </section>
    </div>
  )
}

export default QuickDropPage
