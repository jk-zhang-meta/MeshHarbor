// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  ArrowLeftRight,
  ArrowRight,
  BookOpen,
  Check,
  Code2,
  Copy,
  Database,
  ExternalLink,
  Globe,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
  Terminal,
  Trash2,
} from 'lucide-react'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  Dialog,
  EmptyState,
  Input,
  LoadingShell,
  OsIcon,
  PageHeader,
  PresencePill,
  SectionTitle,
  SegmentedControl,
  Select,
  useToast,
  type SelectOption,
} from '@/design-system'
import { cn } from '@/lib/cn'
import { useI18n } from '@/lib/i18n'
import {
  desktopApi,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type DesktopDeviceItem,
  type PortForwardCreateRequest,
  type PortForwardItem,
} from '@/platform'

type ProtocolKind = 'http' | 'tcp' | 'ssh'
type TargetMode = 'device' | 'manual'

interface ForwardPresetSpec {
  id: string
  label: string
  defaultName: string
  remotePort: number
  protocol: ProtocolKind
}

const FORWARD_PRESETS: readonly ForwardPresetSpec[] = [
  { id: 'ssh', label: 'SSH :22', defaultName: 'SSH', remotePort: 22, protocol: 'ssh' },
  {
    id: 'postgres',
    label: 'PostgreSQL :5432',
    defaultName: 'PostgreSQL',
    remotePort: 5432,
    protocol: 'tcp',
  },
  { id: 'redis', label: 'Redis :6379', defaultName: 'Redis', remotePort: 6379, protocol: 'tcp' },
  {
    id: 'jupyter',
    label: 'Jupyter :8888',
    defaultName: 'JupyterLab',
    remotePort: 8888,
    protocol: 'http',
  },
  {
    id: 'http-dev',
    label: 'HTTP Dev :3000',
    defaultName: 'HTTP Dev',
    remotePort: 3000,
    protocol: 'http',
  },
]

const NON_WEB_PORTS = new Set([22, 3306, 5432, 6379, 27017, 11211, 5672, 9092, 2379])
const KNOWN_WEB_PORTS = new Set([
  80, 443, 3000, 3001, 4000, 4173, 5000, 5173, 5175, 6006, 7860, 8000, 8080, 8081, 8443, 8888,
  9000, 9090,
])
const WEB_NAME_RE = /\b(http|https|web|jupyter|tensorboard|luci|grafana|ui|console|studio|dev)\b/i

interface CreateFormState {
  targetMode: TargetMode
  targetDeviceId: string
  manualTarget: string
  name: string
  protocol: ProtocolKind
  remoteHost: string
  remotePort: string
  localPort: string
}

function classifyForwardProtocol(item: PortForwardItem): ProtocolKind {
  if (item.remote_port === 22 || /\bssh\b/i.test(item.name)) return 'ssh'
  if (NON_WEB_PORTS.has(item.remote_port)) return 'tcp'
  if (
    KNOWN_WEB_PORTS.has(item.remote_port) ||
    WEB_NAME_RE.test(item.name) ||
    /^https?:\/\//i.test(item.open_url)
  ) {
    return 'http'
  }
  return 'tcp'
}

function resolveOpenUrl(item: PortForwardItem): string {
  const trimmed = item.open_url?.trim()
  if (trimmed && /^https?:\/\//i.test(trimmed)) return trimmed
  return `http://127.0.0.1:${item.local_port}`
}

function formatLocalAddress(item: PortForwardItem): string {
  return item.local_port > 0 ? `127.0.0.1:${item.local_port}` : '127.0.0.1:auto'
}

function formatErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message.trim()) return err.message.trim()
  if (typeof err === 'string' && err.trim()) return err.trim()
  return fallback
}

function PresetIcon({ id }: { id: string }) {
  const cls = 'h-3.5 w-3.5 shrink-0 [color:var(--mh-ink-muted)]'
  switch (id) {
    case 'ssh':
      return <Terminal className={cls} aria-hidden="true" />
    case 'postgres':
    case 'redis':
      return <Database className={cls} aria-hidden="true" />
    case 'jupyter':
      return <BookOpen className={cls} aria-hidden="true" />
    default:
      return <Code2 className={cls} aria-hidden="true" />
  }
}

async function copyTextSafe(text: string): Promise<boolean> {
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch {
    /* fallback below */
  }
  try {
    if (typeof document !== 'undefined') {
      const el = document.createElement('textarea')
      el.value = text
      el.setAttribute('readonly', '')
      el.style.position = 'fixed'
      el.style.opacity = '0'
      document.body.appendChild(el)
      el.select()
      const ok = document.execCommand('copy')
      document.body.removeChild(el)
      return ok
    }
  } catch {
    /* ignore */
  }
  return false
}

export function ForwardsPage() {
  const { tr } = useI18n()
  const toast = useToast()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()
  const queryClient = useQueryClient()

  const [copiedId, setCopiedId] = useState<string | null>(null)
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const [createOpen, setCreateOpen] = useState(false)

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current)
      }
    }
  }, [])
  const [formError, setFormError] = useState<string | null>(null)
  const [form, setForm] = useState<CreateFormState>({
    targetMode: 'device',
    targetDeviceId: '',
    manualTarget: '',
    name: '',
    protocol: 'http',
    remoteHost: '127.0.0.1',
    remotePort: '8080',
    localPort: '0',
  })
  const [deleteTarget, setDeleteTarget] = useState<PortForwardItem | null>(null)

  // ── Account-epoch fenced, visibility-aware queries ─────────────────────
  const forwardsQuery = useQuery({
    queryKey: queryKeys.forwards.list(epoch),
    queryFn: () => desktopApi.forwards.list(),
    refetchInterval: visible ? 8_000 : false,
  })

  const devicesQuery = useQuery({
    queryKey: queryKeys.daemon.devicesPage(epoch, 1, 100, 'own'),
    queryFn: () => desktopApi.daemon.getDevicesPage(1, 100, 'own'),
    staleTime: 15_000,
    refetchInterval: visible ? 20_000 : false,
  })

  const forwards = forwardsQuery.data ?? []
  const devices = useMemo(
    () =>
      (devicesQuery.data?.items ?? []).filter(
        (item) => !item.is_cross_tenant && !item.is_guest,
      ),
    [devicesQuery.data?.items],
  )

  const deviceById = useMemo(() => {
    const map = new Map<string, DesktopDeviceItem>()
    for (const dev of devices) map.set(dev.id, dev)
    return map
  }, [devices])

  const selectableDevices = useMemo(() => {
    return [...devices].sort((a, b) => {
      const aScore = (a.is_online ? 2 : 0) + (a.is_self ? -1 : 1)
      const bScore = (b.is_online ? 2 : 0) + (b.is_self ? -1 : 1)
      if (aScore !== bScore) return bScore - aScore
      return (a.display_name || a.name).localeCompare(b.display_name || b.name)
    })
  }, [devices])

  const activeCount = useMemo(
    () => forwards.filter((item) => item.active).length,
    [forwards],
  )

  // ── Mutations ──────────────────────────────────────────────────────────
  const createMutation = useMutation({
    mutationFn: (req: PortForwardCreateRequest) => desktopApi.forwards.create(req),
    onSuccess: (created) => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.forwards.list(epoch) })
      setCreateOpen(false)
      toast.success(
        tr(
          `已创建端口转发「${created.name}」(${formatLocalAddress(created)})`,
          `Created forward "${created.name}" (${formatLocalAddress(created)})`,
        ),
      )
    },
    onError: (err) => {
      const msg = formatErrorMessage(
        err,
        tr('创建端口转发失败，请检查端口占用与目标设备状态。', 'Failed to create port forward.'),
      )
      setFormError(msg)
      toast.error(msg)
    },
  })

  const removeMutation = useMutation({
    mutationFn: (item: PortForwardItem) => desktopApi.forwards.remove(item.id),
    onSuccess: (_res, item) => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.forwards.list(epoch) })
      setDeleteTarget(null)
      toast.success(
        tr(`已移除端口转发「${item.name}」`, `Removed port forward "${item.name}"`),
      )
    },
    onError: (err) => {
      toast.error(
        formatErrorMessage(err, tr('删除端口转发失败。', 'Failed to remove port forward.')),
      )
    },
  })

  const handleOpenWebConsole = useCallback(async () => {
    try {
      await desktopApi.daemon.openWebConsole()
    } catch (err) {
      toast.error(
        formatErrorMessage(
          err,
          tr('无法打开公网服务控制台。', 'Unable to open Web Console.'),
        ),
      )
    }
  }, [toast, tr])

  const handleOpenForward = useCallback(
    async (item: PortForwardItem) => {
      try {
        await desktopApi.forwards.openUrl(resolveOpenUrl(item))
      } catch (err) {
        toast.error(
          formatErrorMessage(
            err,
            tr('打开本地服务地址失败。', 'Failed to open local service URL.'),
          ),
        )
      }
    },
    [toast, tr],
  )

  const handleCopy = useCallback(
    async (key: string, text: string, labelZh: string, labelEn: string) => {
      const ok = await copyTextSafe(text)
      if (ok) {
        setCopiedId(key)
        toast.success(tr(`已复制${labelZh}：${text}`, `Copied ${labelEn}: ${text}`))
        if (copyTimerRef.current !== null) {
          clearTimeout(copyTimerRef.current)
        }
        copyTimerRef.current = setTimeout(() => {
          setCopiedId((cur) => (cur === key ? null : cur))
          copyTimerRef.current = null
        }, 1600)
      } else {
        toast.error(tr('复制失败，请手动选择复制。', 'Copy failed.'))
      }
    },
    [toast, tr],
  )

  // ── Create Dialog helpers ──────────────────────────────────────────────
  const openCreateDialog = useCallback(
    (preset?: ForwardPresetSpec) => {
      const preferredDevice =
        selectableDevices.find((d) => d.is_online && !d.is_self) ??
        selectableDevices.find((d) => !d.is_self) ??
        selectableDevices[0]
      const hasDevices = selectableDevices.length > 0
      setFormError(null)
      setForm({
        targetMode: hasDevices ? 'device' : 'manual',
        targetDeviceId: preferredDevice?.id ?? '',
        manualTarget: '',
        name: preset ? preset.defaultName : '',
        protocol: preset?.protocol ?? 'http',
        remoteHost: '127.0.0.1',
        remotePort: preset ? String(preset.remotePort) : '8080',
        localPort: '0',
      })
      setCreateOpen(true)
    },
    [selectableDevices],
  )

  const handleSubmitCreate = () => {
    const targetId =
      form.targetMode === 'device' ? form.targetDeviceId.trim() : form.manualTarget.trim()
    if (!targetId) {
      setFormError(
        form.targetMode === 'device'
          ? tr('请选择远端目标设备。', 'Please select a target device.')
          : tr('请输入目标设备 ID 或 Overlay IP。', 'Enter a target device ID or Overlay IP.'),
      )
      return
    }

    const remoteHost = form.remoteHost.trim() || '127.0.0.1'
    if (/\s/.test(remoteHost)) {
      setFormError(
        tr('远端主机地址不能包含空格。', 'Remote host must not contain whitespace.'),
      )
      return
    }

    const rawRemotePort = form.remotePort.trim()
    const remotePortNum = /^\d+$/.test(rawRemotePort) ? Number(rawRemotePort) : Number.NaN
    if (!Number.isInteger(remotePortNum) || remotePortNum < 1 || remotePortNum > 65535) {
      setFormError(
        tr('远端端口必须是 1–65535 之间的整数。', 'Remote port must be between 1 and 65535.'),
      )
      return
    }

    const rawLocal = form.localPort.trim()
    const localPortNum =
      rawLocal === '' ? 0 : /^\d+$/.test(rawLocal) ? Number(rawLocal) : Number.NaN
    if (!Number.isInteger(localPortNum) || localPortNum < 0 || localPortNum > 65535) {
      setFormError(
        tr(
          '本机端口必须是 0（自动分配）或 1–65535 之间的整数。',
          'Local port must be 0 (auto-assign) or between 1 and 65535.',
        ),
      )
      return
    }

    const selectedDevice = deviceById.get(targetId)
    const fallbackLabel = `${form.protocol.toUpperCase()} :${remotePortNum}${
      selectedDevice ? ` · ${selectedDevice.name}` : ''
    }`
    const cleanName = form.name.trim() || fallbackLabel

    setFormError(null)
    createMutation.mutate({
      name: cleanName,
      target_device_id: targetId,
      remote_host: remoteHost,
      remote_port: remotePortNum,
      local_port: localPortNum,
    })
  }

  const deviceSelectOptions = useMemo<SelectOption[]>(() => {
    if (selectableDevices.length === 0) {
      return [
        {
          value: '',
          label: tr('暂无可用 Mesh 设备', 'No Mesh devices available'),
          disabled: true,
        },
      ]
    }
    return selectableDevices.map((dev) => {
      const label = dev.display_name || dev.name
      const ip = dev.overlay_ip ? ` · ${dev.overlay_ip}` : ''
      const suffix = dev.is_self
        ? tr('（本机）', ' (This device)')
        : dev.is_online
          ? ''
          : tr('（离线）', ' (Offline)')
      return {
        value: dev.id,
        label: `${label}${ip}${suffix}`,
      }
    })
  }, [selectableDevices, tr])

  const protocolSelectOptions = useMemo<SelectOption[]>(
    () => [
      { value: 'http', label: tr('HTTP / Web', 'HTTP / Web') },
      { value: 'tcp', label: 'TCP' },
      { value: 'ssh', label: 'SSH' },
    ],
    [tr],
  )

  const previewTargetLabel = useMemo(() => {
    if (form.targetMode === 'manual') {
      return form.manualTarget.trim() || tr('目标节点', 'target')
    }
    const dev = deviceById.get(form.targetDeviceId)
    return dev?.name || dev?.display_name || tr('未选择设备', 'device')
  }, [deviceById, form.manualTarget, form.targetDeviceId, form.targetMode, tr])

  return (
    <div className="space-y-5" data-testid="forwards-page">
      <PageHeader
        icon={<ArrowLeftRight className="h-[18px] w-[18px]" strokeWidth={1.85} />}
        title={tr('端口转发与公网服务', 'Port Forwards & Public Services')}
        badge={
          <Badge
            tone={activeCount > 0 ? 'success' : 'neutral'}
            className="mh-tabular"
            data-testid="forwards-active-count"
          >
            {tr(`${activeCount} 条活跃转发`, `${activeCount} Active`)}
          </Badge>
        }
        subtitle={tr(
          '将远端 Mesh 设备上的私网服务映射到本机 127.0.0.1 回环端口，或一键前往 Web 控制台管理公网入口。',
          'Tunnel private services on remote Mesh devices to 127.0.0.1 locally, or manage Public Ingress in the Web Console.',
        )}
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              loading={forwardsQuery.isFetching}
              icon={<RefreshCw className="h-3.5 w-3.5" strokeWidth={1.9} />}
              onClick={() => void forwardsQuery.refetch()}
              data-testid="forwards-refresh-btn"
            >
              {tr('刷新', 'Refresh')}
            </Button>
            <Button
              variant="tonal"
              size="sm"
              icon={<Globe className="h-3.5 w-3.5" strokeWidth={1.85} />}
              iconRight={<ExternalLink className="h-3 w-3" strokeWidth={2} />}
              onClick={() => void handleOpenWebConsole()}
              data-testid="forwards-public-ingress-btn"
            >
              {tr('管理公网服务', 'Public Ingress (Web)')}
            </Button>
            <Button
              variant="primary"
              size="sm"
              icon={<Plus className="h-3.5 w-3.5" strokeWidth={2.1} />}
              onClick={() => openCreateDialog()}
              data-testid="forwards-create-btn"
            >
              {tr('新建端口转发', 'New Port Forward')}
            </Button>
          </>
        }
      />

      {/* Public Ingress Handoff Card */}
      <Card
        padding="md"
        data-testid="forwards-public-ingress-card"
        className="flex flex-col gap-3.5 md:flex-row md:items-center md:justify-between"
      >
        <div className="flex min-w-0 items-start gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] [background:var(--mh-tonal-primary)] [color:var(--mh-primary-ink)]">
            <Globe className="h-[18px] w-[18px]" strokeWidth={1.85} />
          </div>
          <div className="min-w-0 space-y-2">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-[14px] font-semibold [color:var(--mh-ink)]">
                  {tr('公网服务发布（Public Ingress）', 'Public Ingress Services')}
                </h2>
                <Badge tone="primary" size="xs">
                  Cloudflare Edge
                </Badge>
              </div>
              <p className="mt-0.5 text-[12.5px] leading-relaxed [color:var(--mh-ink-muted)]">
                {tr(
                  '需要将内网 Web 应用安全暴露给团队或外部协作者？在 Web 控制台即可零配置发布公网 HTTPS 入口。',
                  'Need to share an internal web app externally? Publish zero-config HTTPS endpoints directly from the Web Console.',
                )}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge tone="neutral" size="xs" mono>
                {tr('自动 Cloudflare 域名 <slug>.<domain>', 'Auto Cloudflare <slug>.<domain>')}
              </Badge>
              <Badge tone="neutral" size="xs">
                <ShieldCheck className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                <span>{tr('可选 Access Key', 'Optional Access Key')}</span>
              </Badge>
              <Badge tone="neutral" size="xs">
                {tr('MeshHarbor 账号直连授权', 'MeshHarbor Account Auth')}
              </Badge>
              <Badge tone="success" size="xs">
                {tr('Superadmin 无感直通', 'Superadmin Seamless Access')}
              </Badge>
            </div>
          </div>
        </div>

        <div className="shrink-0">
          <Button
            variant="secondary"
            size="sm"
            iconRight={<ExternalLink className="h-3.5 w-3.5" strokeWidth={1.9} />}
            onClick={() => void handleOpenWebConsole()}
            data-testid="forwards-open-ingress-console-btn"
          >
            {tr('打开公网服务控制台', 'Open Public Ingress')}
          </Button>
        </div>
      </Card>

      {/* Quick Presets Strip */}
      <section aria-label={tr('快捷服务模板', 'Quick Presets')} data-testid="forwards-presets">
        <SectionTitle>{tr('一键转发常用服务', 'Quick Service Presets')}</SectionTitle>
        <div className="flex flex-wrap items-center gap-2">
          {FORWARD_PRESETS.map((preset) => (
            <button
              key={preset.id}
              type="button"
              onClick={() => openCreateDialog(preset)}
              data-testid={`forwards-preset-${preset.id}`}
              className={cn(
                'inline-flex items-center gap-1.5 rounded-[9px] border px-3 py-1.5 text-[12.5px] font-medium transition-all duration-150',
                '[border-color:var(--mh-hairline)] [background:var(--mh-surface)] [color:var(--mh-ink)] [box-shadow:var(--mh-btn-shadow)]',
                'hover:[border-color:var(--mh-border-hover)] hover:[background:var(--mh-tile-hover)] active:scale-[0.985]',
              )}
            >
              <PresetIcon id={preset.id} />
              <span className="mh-mono">{preset.label}</span>
            </button>
          ))}
        </div>
      </section>

      {/* Query Error */}
      {forwardsQuery.isError && (
        <AlertBanner
          tone="error"
          title={tr('加载端口转发列表失败', 'Failed to load port forwards')}
          action={
            <Button size="xs" variant="secondary" onClick={() => void forwardsQuery.refetch()}>
              {tr('重试', 'Retry')}
            </Button>
          }
        >
          {formatErrorMessage(
            forwardsQuery.error,
            tr('请确认本地守护进程正在运行。', 'Check that the local daemon is running.'),
          )}
        </AlertBanner>
      )}

      {/* Active Port Forwards List */}
      <section aria-label={tr('本地端口转发列表', 'Local Port Forwards')}>
        <SectionTitle
          action={
            forwards.length > 0 ? (
              <span className="text-[11.5px] [color:var(--mh-ink-muted)] mh-tabular">
                {tr(`共 ${forwards.length} 条映射`, `${forwards.length} tunnels`)}
              </span>
            ) : undefined
          }
        >
          {tr('本地回环转发', 'Local Loopback Forwards')}
        </SectionTitle>

        {forwardsQuery.isLoading ? (
          <Card>
            <LoadingShell label={tr('正在加载端口转发…', 'Loading port forwards…')} compact />
          </Card>
        ) : forwards.length === 0 ? (
          <Card>
            <EmptyState
              icon={<ArrowLeftRight className="h-5 w-5" strokeWidth={1.8} />}
              title={tr('暂无本地端口转发', 'No active port forwards')}
              description={tr(
                '选择上方快捷模板或点击「新建端口转发」，即可将远端 SSH、数据库、JupyterLab 或本地开发服务映射到 127.0.0.1。',
                'Pick a quick preset above or create a port forward to tunnel remote SSH, databases, JupyterLab, or web apps to 127.0.0.1.',
              )}
              action={
                <Button
                  variant="primary"
                  size="sm"
                  icon={<Plus className="h-3.5 w-3.5" />}
                  onClick={() => openCreateDialog()}
                >
                  {tr('新建端口转发', 'New Port Forward')}
                </Button>
              }
              testId="forwards-empty-state"
            />
          </Card>
        ) : (
          <Card padding="none" className="overflow-hidden" data-testid="forwards-list">
            <div className="divide-y divide-[var(--mh-hairline-subtle)]">
              {forwards.map((item) => {
                const proto = classifyForwardProtocol(item)
                const isWeb = proto === 'http'
                const matchedDevice = deviceById.get(item.target_device_id)
                const localAddr = formatLocalAddress(item)
                const copyUrlTarget = isWeb ? resolveOpenUrl(item) : localAddr
                const localCopyKey = `local:${item.id}`
                const urlCopyKey = `url:${item.id}`

                return (
                  <div
                    key={item.id}
                    data-testid={`forward-row-${item.id}`}
                    className="flex flex-col gap-2.5 px-4 py-3.5 transition-colors hover:[background:var(--mh-tile-hover)]"
                  >
                    {/* Top Row: Label + Status + Actions */}
                    <div className="flex flex-wrap items-center justify-between gap-2.5">
                      <div className="flex min-w-0 items-center gap-2">
                        <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] [background:var(--mh-tonal-neutral)] [color:var(--mh-ink-secondary)]">
                          {proto === 'ssh' ? (
                            <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
                          ) : proto === 'http' ? (
                            <Globe className="h-3.5 w-3.5" aria-hidden="true" />
                          ) : (
                            <Server className="h-3.5 w-3.5" aria-hidden="true" />
                          )}
                        </span>
                        <span className="truncate text-[13.5px] font-semibold [color:var(--mh-ink)]">
                          {item.name}
                        </span>
                        <Badge tone={isWeb ? 'primary' : 'neutral'} size="xs" mono>
                          {proto.toUpperCase()}
                        </Badge>
                        <PresencePill
                          status={item.active ? 'online' : 'offline'}
                          label={
                            item.active ? tr('运行中', 'Active') : tr('已停用', 'Inactive')
                          }
                          testId={`forward-status-${item.id}`}
                        />
                      </div>

                      <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                        {isWeb && (
                          <Button
                            variant="tonal"
                            size="xs"
                            icon={<ExternalLink className="h-3 w-3" strokeWidth={2} />}
                            onClick={() => void handleOpenForward(item)}
                            data-testid={`forward-open-${item.id}`}
                          >
                            {tr('打开', 'Open')}
                          </Button>
                        )}
                        <Button
                          variant="secondary"
                          size="xs"
                          icon={
                            copiedId === urlCopyKey ? (
                              <Check className="h-3 w-3 [color:var(--mh-success)]" />
                            ) : (
                              <Copy className="h-3 w-3" strokeWidth={1.9} />
                            )
                          }
                          onClick={() =>
                            void handleCopy(
                              urlCopyKey,
                              copyUrlTarget,
                              isWeb ? '访问链接' : '本机地址',
                              isWeb ? 'URL' : 'address',
                            )
                          }
                          data-testid={`forward-copy-url-${item.id}`}
                        >
                          {isWeb ? tr('复制链接', 'Copy URL') : tr('复制地址', 'Copy Addr')}
                        </Button>
                        <Button
                          variant="ghost"
                          size="xs"
                          icon={<Trash2 className="h-3.5 w-3.5" strokeWidth={1.85} />}
                          aria-label={tr(`删除 ${item.name}`, `Delete ${item.name}`)}
                          title={tr('删除端口转发', 'Delete Forward')}
                          onClick={() => setDeleteTarget(item)}
                          data-testid={`forward-delete-${item.id}`}
                          className="hover:[background:var(--mh-tonal-error)] hover:[color:var(--mh-error-ink)]"
                        />
                      </div>
                    </div>

                    {/* Bottom Route Row: Local Loopback -> Remote Target */}
                    <div className="flex flex-wrap items-center gap-2 pl-0 sm:pl-9 text-[12px]">
                      <button
                        type="button"
                        onClick={() =>
                          void handleCopy(localCopyKey, localAddr, '回环地址', 'loopback address')
                        }
                        title={tr('点击复制本机回环地址', 'Click to copy local loopback address')}
                        data-testid={`forward-local-copy-${item.id}`}
                        className={cn(
                          'inline-flex max-w-full items-center gap-1.5 rounded-[7px] border px-2 py-1 mh-mono transition-colors',
                          '[border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] [color:var(--mh-ink)]',
                          'hover:[border-color:var(--mh-border-hover)]',
                        )}
                      >
                        <span className="truncate">{localAddr}</span>
                        {copiedId === localCopyKey ? (
                          <Check className="h-3 w-3 shrink-0 [color:var(--mh-success)]" />
                        ) : (
                          <Copy
                            className="h-3 w-3 shrink-0 [color:var(--mh-ink-muted)]"
                            aria-hidden="true"
                          />
                        )}
                      </button>

                      <ArrowRight
                        className="h-3.5 w-3.5 shrink-0 [color:var(--mh-ink-muted)]"
                        aria-hidden="true"
                      />

                      <div className="inline-flex min-w-0 max-w-full items-center gap-1.5 rounded-[7px] [background:var(--mh-tonal-neutral)] px-2.5 py-1 [color:var(--mh-ink-secondary)]">
                        <OsIcon
                          os={matchedDevice?.os}
                          size={13}
                          className="[color:var(--mh-ink-muted)]"
                        />
                        <span className="truncate font-medium [color:var(--mh-ink)]">
                          {item.target_device_name || item.target_device_id}
                        </span>
                        <span className="shrink-0 opacity-50">·</span>
                        <span className="truncate mh-mono [color:var(--mh-ink-muted)]">
                          {item.remote_host}:{item.remote_port}
                        </span>
                      </div>
                    </div>
                  </div>
                )
              })}
            </div>
          </Card>
        )}
      </section>

      {/* Create Port Forward Dialog */}
      <Dialog
        open={createOpen}
        onOpenChange={(open) => {
          setCreateOpen(open)
          if (!open) setFormError(null)
        }}
        title={tr('新建本地端口转发', 'New Port Forward')}
        description={tr(
          '通过 MeshHarbor 加密私网隧道将远端主机端口映射到本机 127.0.0.1。',
          'Map a remote device port securely over MeshHarbor to your local 127.0.0.1 interface.',
        )}
        maxWidth={520}
        testId="forwards-create-dialog"
        footer={
          <>
            <Button
              variant="secondary"
              size="sm"
              disabled={createMutation.isPending}
              onClick={() => setCreateOpen(false)}
            >
              {tr('取消', 'Cancel')}
            </Button>
            <Button
              variant="primary"
              size="sm"
              loading={createMutation.isPending}
              onClick={handleSubmitCreate}
              data-testid="forwards-create-submit-btn"
            >
              {tr('创建转发', 'Create Forward')}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          {formError && (
            <AlertBanner tone="error" testId="forwards-form-error">
              {formError}
            </AlertBanner>
          )}

          {/* Target Device Selector or Manual IP/ID */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label
                htmlFor="pf-target-control"
                className="text-[12.5px] font-medium [color:var(--mh-ink)]"
              >
                {tr('目标设备', 'Target Device')}
                <span className="ml-0.5 [color:var(--mh-error-ink)]">*</span>
              </label>
              <SegmentedControl<TargetMode>
                size="sm"
                value={form.targetMode}
                onChange={(val) => {
                  const fallbackDevice =
                    selectableDevices.find((d) => d.is_online && !d.is_self) ??
                    selectableDevices[0]
                  setForm((prev) => ({
                    ...prev,
                    targetMode: val,
                    targetDeviceId:
                      val === 'device' && !prev.targetDeviceId && fallbackDevice
                        ? fallbackDevice.id
                        : prev.targetDeviceId,
                  }))
                  setFormError(null)
                }}
                options={[
                  {
                    value: 'device',
                    label: tr('选择设备', 'Select Device'),
                    disabled: selectableDevices.length === 0,
                  },
                  { value: 'manual', label: tr('手动输入 ID / IP', 'Manual ID / IP') },
                ]}
                testId="forwards-target-mode"
              />
            </div>

            {form.targetMode === 'device' ? (
              <Select
                id="pf-target-control"
                value={form.targetDeviceId}
                options={deviceSelectOptions}
                aria-label={tr('选择目标设备', 'Select target device')}
                onChange={(e) => {
                  setForm((prev) => ({ ...prev, targetDeviceId: e.target.value }))
                  setFormError(null)
                }}
                data-testid="forwards-device-select"
              />
            ) : (
              <Input
                id="pf-target-control"
                mono
                value={form.manualTarget}
                placeholder="100.64.0.63 / 676000000000000000000004"
                aria-label={tr('输入目标设备 ID 或 Overlay IP', 'Target device ID or Overlay IP')}
                onChange={(e) => {
                  setForm((prev) => ({ ...prev, manualTarget: e.target.value }))
                  setFormError(null)
                }}
                data-testid="forwards-manual-target-input"
              />
            )}
          </div>

          {/* Service Label & Protocol */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="space-y-1.5 sm:col-span-2">
              <label
                htmlFor="pf-name-input"
                className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
              >
                {tr('服务名称 / 标签', 'Service Label')}
              </label>
              <Input
                id="pf-name-input"
                value={form.name}
                placeholder={tr('例如：JupyterLab · siat63', 'e.g. JupyterLab · siat63')}
                onChange={(e) => setForm((prev) => ({ ...prev, name: e.target.value }))}
                data-testid="forwards-name-input"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="pf-protocol-select"
                className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
              >
                {tr('协议类型', 'Protocol')}
              </label>
              <Select
                id="pf-protocol-select"
                value={form.protocol}
                options={protocolSelectOptions}
                onChange={(e) =>
                  setForm((prev) => ({
                    ...prev,
                    protocol: e.target.value as ProtocolKind,
                  }))
                }
                data-testid="forwards-protocol-select"
              />
            </div>
          </div>

          {/* Remote Host & Remote Port */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="space-y-1.5 sm:col-span-2">
              <label
                htmlFor="pf-remote-host"
                className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
              >
                {tr('远端监听主机', 'Remote Host')}
              </label>
              <Input
                id="pf-remote-host"
                mono
                value={form.remoteHost}
                placeholder="127.0.0.1"
                onChange={(e) => {
                  setForm((prev) => ({ ...prev, remoteHost: e.target.value }))
                  setFormError(null)
                }}
                data-testid="forwards-remote-host-input"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="pf-remote-port"
                className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
              >
                {tr('远端端口', 'Remote Port')}
                <span className="ml-0.5 [color:var(--mh-error-ink)]">*</span>
              </label>
              <Input
                id="pf-remote-port"
                mono
                type="number"
                min={1}
                max={65535}
                value={form.remotePort}
                placeholder="8888"
                onChange={(e) => {
                  setForm((prev) => ({ ...prev, remotePort: e.target.value }))
                  setFormError(null)
                }}
                data-testid="forwards-remote-port-input"
              />
            </div>
          </div>

          {/* Local Port */}
          <div className="space-y-1.5">
            <label
              htmlFor="pf-local-port"
              className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
            >
              {tr('本机监听端口', 'Local Port')}
            </label>
            <Input
              id="pf-local-port"
              mono
              type="number"
              min={0}
              max={65535}
              value={form.localPort}
              placeholder="0"
              onChange={(e) => {
                setForm((prev) => ({ ...prev, localPort: e.target.value }))
                setFormError(null)
              }}
              data-testid="forwards-local-port-input"
            />
            <p className="text-[11.5px] [color:var(--mh-ink-muted)]">
              {tr(
                '填 0 由系统自动分配空闲端口，或指定固定本机端口（建议 1024–65535）。',
                'Enter 0 to auto-assign a free port, or specify an explicit local port (1024–65535 recommended).',
              )}
            </p>
          </div>

          {/* Tunnel Route Preview */}
          <div className="rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-3 py-2 text-[12px]">
            <div className="text-[11px] font-medium [color:var(--mh-ink-muted)]">
              {tr('隧道映射预览', 'Tunnel Preview')}
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-1.5 mh-mono [color:var(--mh-ink)]">
              <span>
                127.0.0.1:
                {form.localPort.trim() && form.localPort.trim() !== '0'
                  ? form.localPort.trim()
                  : tr('自动', 'auto')}
              </span>
              <ArrowRight className="h-3 w-3 shrink-0 [color:var(--mh-ink-muted)]" />
              <span className="truncate">{previewTargetLabel}</span>
              <span className="[color:var(--mh-ink-muted)]">
                ({form.remoteHost.trim() || '127.0.0.1'}:{form.remotePort.trim() || '?'})
              </span>
            </div>
          </div>
        </div>
      </Dialog>

      {/* Delete Confirmation Dialog */}
      <Dialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null)
        }}
        title={tr('删除端口转发？', 'Delete Port Forward?')}
        description={
          deleteTarget
            ? tr(
                `将立即停止并移除「${deleteTarget.name}」的本地监听端口 ${formatLocalAddress(deleteTarget)}。`,
                `This stops and removes the local listener ${formatLocalAddress(deleteTarget)} for "${deleteTarget.name}".`,
              )
            : undefined
        }
        maxWidth={430}
        testId="forwards-delete-dialog"
        footer={
          <>
            <Button
              variant="secondary"
              size="sm"
              disabled={removeMutation.isPending}
              onClick={() => setDeleteTarget(null)}
            >
              {tr('取消', 'Cancel')}
            </Button>
            <Button
              variant="danger"
              size="sm"
              loading={removeMutation.isPending}
              onClick={() => {
                if (deleteTarget) removeMutation.mutate(deleteTarget)
              }}
              data-testid="forwards-delete-confirm-btn"
            >
              {tr('确认删除', 'Delete Forward')}
            </Button>
          </>
        }
      >
        {deleteTarget && (
          <div className="rounded-[9px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-3 py-2 text-[12px] mh-mono [color:var(--mh-ink-secondary)]">
            {formatLocalAddress(deleteTarget)} →{' '}
            {deleteTarget.target_device_name || deleteTarget.target_device_id} (
            {deleteTarget.remote_host}:{deleteTarget.remote_port})
          </div>
        )}
      </Dialog>
    </div>
  )
}

export default ForwardsPage
