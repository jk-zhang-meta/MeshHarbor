// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Alerts & Rules console for MeshHarbor 9.0.0 Desktop UI.
 *
 * Manages tenant-scoped alert policies (`AlertRule`) with live enable/disable
 * toggling, rule creation dialog, confirmation-protected deletion, and a
 * filterable Apple Sequoia timeline of firing & resolved alert events.
 */
import { useDeferredValue, useMemo, useState, useTransition, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  Bell,
  CheckCircle2,
  Clock,
  Cpu,
  HardDrive,
  Info,
  Plus,
  RefreshCw,
  ShieldAlert,
  Tag,
  Trash2,
  WifiOff,
} from 'lucide-react'
import {
  desktopApi,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type AlertEvent,
  type AlertRule,
  type AlertRuleKind,
} from '@/platform'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  Dialog,
  EmptyState,
  Input,
  InsetGroup,
  LoadingShell,
  PageHeader,
  SearchInput,
  SegmentedControl,
  Select,
  Switch,
  TabBar,
  useToast,
  type BadgeTone,
  type SegmentedOption,
  type SelectOption,
  type TabBarItem,
} from '@/design-system'
import { formatRelativeTime } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { cn } from '@/lib/cn'

type AlertsTab = 'rules' | 'events'
type SeverityLevel = 'critical' | 'warning' | 'info'
type SeverityFilter = 'all' | SeverityLevel

interface RuleKindMeta {
  kind: AlertRuleKind
  labelZh: string
  labelEn: string
  unitZh: string
  unitEn: string
  defaultThreshold: number
  minThreshold: number
  maxThreshold: number
  defaultSeverity: SeverityLevel
  hintZh: string
  hintEn: string
}

const RULE_KIND_META: Record<AlertRuleKind, RuleKindMeta> = {
  device_offline: {
    kind: 'device_offline',
    labelZh: '设备离线',
    labelEn: 'Device Offline',
    unitZh: '秒',
    unitEn: 'sec',
    defaultThreshold: 120,
    minThreshold: 15,
    maxThreshold: 86_400,
    defaultSeverity: 'critical',
    hintZh: '设备心跳中断超过该时长后触发告警',
    hintEn: 'Fires when device heartbeat is lost longer than this duration',
  },
  gpu_temp_high: {
    kind: 'gpu_temp_high',
    labelZh: 'GPU 高温过热',
    labelEn: 'GPU Temperature High',
    unitZh: '°C',
    unitEn: '°C',
    defaultThreshold: 82,
    minThreshold: 40,
    maxThreshold: 110,
    defaultSeverity: 'warning',
    hintZh: '任意 GPU 核心温度超过阈值时触发告警',
    hintEn: 'Fires when any GPU die temperature exceeds this threshold',
  },
  gpu_vram_high: {
    kind: 'gpu_vram_high',
    labelZh: 'GPU 显存过高',
    labelEn: 'GPU VRAM High',
    unitZh: '%',
    unitEn: '%',
    defaultThreshold: 95,
    minThreshold: 10,
    maxThreshold: 100,
    defaultSeverity: 'warning',
    hintZh: '显卡显存占用百分比持续高于阈值时触发',
    hintEn: 'Fires when GPU VRAM usage stays above this percentage',
  },
  gpu_idle: {
    kind: 'gpu_idle',
    labelZh: 'GPU 占卡空转',
    labelEn: 'GPU Held Idle',
    unitZh: '分钟',
    unitEn: 'min',
    defaultThreshold: 30,
    minThreshold: 5,
    maxThreshold: 1440,
    defaultSeverity: 'info',
    hintZh: '进程占用显存但算力利用率为 0% 超过指定时长时告警',
    hintEn: 'Fires when a process holds VRAM at 0% compute longer than this window',
  },
  disk_usage_high: {
    kind: 'disk_usage_high',
    labelZh: '磁盘使用率过高',
    labelEn: 'Disk Usage High',
    unitZh: '%',
    unitEn: '%',
    defaultThreshold: 90,
    minThreshold: 50,
    maxThreshold: 99,
    defaultSeverity: 'warning',
    hintZh: '根分区磁盘占用超过阈值时触发预警',
    hintEn: 'Fires when root disk utilization exceeds this percentage',
  },
  vpn_all_timeout: {
    kind: 'vpn_all_timeout',
    labelZh: 'VPN 节点全超时',
    labelEn: 'VPN All Nodes Timeout',
    unitZh: '秒',
    unitEn: 'sec',
    defaultThreshold: 60,
    minThreshold: 10,
    maxThreshold: 3600,
    defaultSeverity: 'critical',
    hintZh: '全部可用代理出口探测超时时触发紧急通知',
    hintEn: 'Fires when all active VPN proxy exits time out',
  },
}

const RULE_KIND_ORDER: readonly AlertRuleKind[] = [
  'device_offline',
  'gpu_temp_high',
  'gpu_vram_high',
  'gpu_idle',
  'disk_usage_high',
  'vpn_all_timeout',
]

function inferRuleSeverity(rule: Pick<AlertRule, 'kind' | 'threshold'>): SeverityLevel {
  const meta = RULE_KIND_META[rule.kind]
  if (!meta) return 'info'
  if (rule.kind === 'gpu_temp_high' && (rule.threshold ?? 0) >= 88) return 'critical'
  if (rule.kind === 'disk_usage_high' && (rule.threshold ?? 0) >= 95) return 'critical'
  return meta.defaultSeverity
}

function severityBadgeTone(severity: SeverityLevel): BadgeTone {
  switch (severity) {
    case 'critical':
      return 'error'
    case 'warning':
      return 'warning'
    default:
      return 'primary'
  }
}

function severityLabel(severity: SeverityLevel, tr: (zh: string, en: string) => string): string {
  switch (severity) {
    case 'critical':
      return tr('严重', 'Critical')
    case 'warning':
      return tr('警告', 'Warning')
    default:
      return tr('提示', 'Info')
  }
}

function ruleKindIcon(kind: AlertRuleKind): ReactNode {
  const cls = 'h-4 w-4 shrink-0'
  switch (kind) {
    case 'device_offline':
      return <WifiOff className={cls} aria-hidden="true" />
    case 'disk_usage_high':
      return <HardDrive className={cls} aria-hidden="true" />
    case 'vpn_all_timeout':
      return <ShieldAlert className={cls} aria-hidden="true" />
    case 'gpu_idle':
    case 'gpu_temp_high':
    case 'gpu_vram_high':
      return <Cpu className={cls} aria-hidden="true" />
    default:
      return <Activity className={cls} aria-hidden="true" />
  }
}

function severityIcon(severity: SeverityLevel): ReactNode {
  const cls = 'h-3.5 w-3.5 shrink-0'
  switch (severity) {
    case 'critical':
      return <AlertCircle className={cls} aria-hidden="true" />
    case 'warning':
      return <AlertTriangle className={cls} aria-hidden="true" />
    default:
      return <Info className={cls} aria-hidden="true" />
  }
}

function formatRuleCondition(
  rule: Pick<AlertRule, 'kind' | 'threshold'>,
  isZh: boolean,
): string {
  const meta = RULE_KIND_META[rule.kind]
  if (!meta) {
    return rule.threshold !== null && rule.threshold !== undefined && Number.isFinite(rule.threshold)
      ? `${rule.kind} > ${rule.threshold}`
      : rule.kind
  }
  const unit = isZh ? meta.unitZh : meta.unitEn
  if (rule.threshold === null || rule.threshold === undefined || !Number.isFinite(rule.threshold)) {
    return rule.kind
  }
  if (rule.kind === 'device_offline') {
    return `offline > ${rule.threshold}${unit}`
  }
  if (rule.kind === 'gpu_temp_high') {
    return `gpu_temp > ${rule.threshold}${unit}`
  }
  if (rule.kind === 'gpu_vram_high') {
    return `gpu_vram > ${rule.threshold}${unit}`
  }
  if (rule.kind === 'gpu_idle') {
    return `gpu_idle > ${rule.threshold}${unit}`
  }
  if (rule.kind === 'disk_usage_high') {
    return `disk > ${rule.threshold}${unit}`
  }
  return `vpn_timeout > ${rule.threshold}${unit}`
}

function formatCooldown(secs: number, isZh: boolean): string {
  if (!Number.isFinite(secs) || secs <= 0) return isZh ? '无冷却' : 'No cooldown'
  if (secs < 60) return isZh ? `${secs} 秒` : `${secs}s`
  const mins = Math.round(secs / 60)
  if (mins < 60) return isZh ? `${mins} 分钟` : `${mins}m`
  const hours = (secs / 3600).toFixed(secs % 3600 === 0 ? 0 : 1)
  return isZh ? `${hours} 小时` : `${hours}h`
}

// ── Create Alert Rule Dialog ───────────────────────────────────────────────

interface CreateRuleDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  submitting: boolean
  onSubmit: (rule: Omit<AlertRule, 'id'>, severity: SeverityLevel) => Promise<void>
}

function CreateRuleDialog({
  open,
  onOpenChange,
  submitting,
  onSubmit,
}: CreateRuleDialogProps) {
  const { tr, isZh } = useI18n()

  const [name, setName] = useState('')
  const [kind, setKind] = useState<AlertRuleKind>('gpu_temp_high')
  const [severity, setSeverity] = useState<SeverityLevel>(RULE_KIND_META.gpu_temp_high.defaultSeverity)
  const [severityTouched, setSeverityTouched] = useState(false)
  const [thresholdText, setThresholdText] = useState(String(RULE_KIND_META.gpu_temp_high.defaultThreshold))
  const [thresholdTouched, setThresholdTouched] = useState(false)
  const [cooldownSecs, setCooldownSecs] = useState('900')
  const [tagsText, setTagsText] = useState('')
  const [enabled, setEnabled] = useState(true)
  const [formError, setFormError] = useState<string | null>(null)

  const kindMeta = RULE_KIND_META[kind]

  const kindOptions: ReadonlyArray<SelectOption> = useMemo(
    () =>
      RULE_KIND_ORDER.map((k) => {
        const m = RULE_KIND_META[k]
        return {
          value: k,
          label: `${tr(m.labelZh, m.labelEn)} (${k})`,
        }
      }),
    [tr],
  )

  const severitySelectOptions: ReadonlyArray<SelectOption> = useMemo(
    () => [
      { value: 'info', label: tr('提示 (Info)', 'Info') },
      { value: 'warning', label: tr('警告 (Warning)', 'Warning') },
      { value: 'critical', label: tr('严重 (Critical)', 'Critical') },
    ],
    [tr],
  )

  const cooldownOptions: ReadonlyArray<SelectOption> = useMemo(
    () => [
      { value: '300', label: tr('5 分钟 (300s)', '5 minutes (300s)') },
      { value: '600', label: tr('10 分钟 (600s)', '10 minutes (600s)') },
      { value: '900', label: tr('15 分钟 (900s)', '15 minutes (900s)') },
      { value: '1800', label: tr('30 分钟 (1800s)', '30 minutes (1800s)') },
      { value: '3600', label: tr('1 小时 (3600s)', '1 hour (3600s)') },
      { value: '21600', label: tr('6 小时 (21600s)', '6 hours (21600s)') },
    ],
    [tr],
  )

  const resetForm = () => {
    setName('')
    setKind('gpu_temp_high')
    setSeverity(RULE_KIND_META.gpu_temp_high.defaultSeverity)
    setSeverityTouched(false)
    setThresholdText(String(RULE_KIND_META.gpu_temp_high.defaultThreshold))
    setThresholdTouched(false)
    setCooldownSecs('900')
    setTagsText('')
    setEnabled(true)
    setFormError(null)
  }

  const handleOpenChange = (nextOpen: boolean) => {
    if (!nextOpen) setFormError(null)
    onOpenChange(nextOpen)
  }

  const handleKindChange = (nextKind: AlertRuleKind) => {
    setKind(nextKind)
    if (!thresholdTouched) {
      setThresholdText(String(RULE_KIND_META[nextKind].defaultThreshold))
    }
    if (!severityTouched) {
      setSeverity(RULE_KIND_META[nextKind].defaultSeverity)
    }
    setFormError(null)
  }

  const handleCreate = async () => {
    const trimmedName = name.trim()
    if (!trimmedName) {
      setFormError(tr('请输入规则名称。', 'Please enter a rule name.'))
      return
    }
    const parsedThreshold = Number(thresholdText)
    if (!Number.isFinite(parsedThreshold) || parsedThreshold < kindMeta.minThreshold || parsedThreshold > kindMeta.maxThreshold) {
      setFormError(
        tr(
          `阈值需在 ${kindMeta.minThreshold} 至 ${kindMeta.maxThreshold} ${kindMeta.unitZh} 之间。`,
          `Threshold must be between ${kindMeta.minThreshold} and ${kindMeta.maxThreshold} ${kindMeta.unitEn}.`,
        ),
      )
      return
    }
    const parsedCooldown = Number.parseInt(cooldownSecs, 10)
    const deviceTags = tagsText
      .split(/[,，\s]+/)
      .map((t) => t.trim())
      .filter((t) => t.length > 0)

    setFormError(null)
    try {
      await onSubmit(
        {
          name: trimmedName,
          kind,
          enabled,
          threshold: parsedThreshold,
          cooldown_secs: Number.isFinite(parsedCooldown) && parsedCooldown > 0 ? parsedCooldown : 900,
          device_tags: deviceTags.length > 0 ? deviceTags : undefined,
        },
        severity,
      )
      resetForm()
      onOpenChange(false)
    } catch (err) {
      setFormError(
        err instanceof Error ? err.message : tr('创建告警规则失败。', 'Failed to create alert rule.'),
      )
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={handleOpenChange}
      title={tr('新建告警规则', 'New Alert Rule')}
      description={tr(
        '配置设备或 GPU 监控指标阈值，触发后将自动记录告警事件。',
        'Configure a fleet or GPU threshold policy to trigger alert events automatically.',
      )}
      maxWidth={520}
      testId="alerts-create-dialog"
      footer={
        <>
          <Button
            variant="secondary"
            size="sm"
            disabled={submitting}
            onClick={() => handleOpenChange(false)}
          >
            {tr('取消', 'Cancel')}
          </Button>
          <Button
            variant="primary"
            size="sm"
            loading={submitting}
            data-testid="alerts-create-submit"
            onClick={() => void handleCreate()}
          >
            {tr('创建规则', 'Create Rule')}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {formError && <AlertBanner tone="error">{formError}</AlertBanner>}

        {/* Rule Name */}
        <div>
          <label
            htmlFor="alert-rule-name"
            className="mb-1.5 block text-[12.5px] font-medium text-[var(--mh-ink)]"
          >
            {tr('规则名称', 'Rule Name')}
          </label>
          <Input
            id="alert-rule-name"
            data-testid="alerts-create-name"
            value={name}
            onChange={(e) => {
              setName(e.currentTarget.value)
              if (formError) setFormError(null)
            }}
            placeholder={tr('例如：H100 节点高温预警 (>82°C)', 'e.g., H100 thermal warning (>82°C)')}
            autoFocus
          />
        </div>

        {/* Metric Kind & Severity */}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
          <div>
            <label
              htmlFor="alert-rule-kind"
              className="mb-1.5 block text-[12.5px] font-medium text-[var(--mh-ink)]"
            >
              {tr('监控指标', 'Metric')}
            </label>
            <Select
              id="alert-rule-kind"
              data-testid="alerts-create-kind"
              value={kind}
              options={kindOptions}
              onChange={(e) => handleKindChange(e.currentTarget.value as AlertRuleKind)}
            />
          </div>

          <div>
            <label
              htmlFor="alert-rule-severity"
              className="mb-1.5 block text-[12.5px] font-medium text-[var(--mh-ink)]"
            >
              {tr('告警级别', 'Severity')}
            </label>
            <Select
              id="alert-rule-severity"
              data-testid="alerts-create-severity"
              value={severity}
              options={severitySelectOptions}
              onChange={(e) => {
                setSeverityTouched(true)
                setSeverity(e.currentTarget.value as SeverityLevel)
              }}
            />
          </div>
        </div>
        <p className="-mt-2 text-[11.5px] text-[var(--mh-ink-muted)]">
          {tr(kindMeta.hintZh, kindMeta.hintEn)}
        </p>

        {/* Threshold & Cooldown */}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div>
            <label
              htmlFor="alert-rule-threshold"
              className="mb-1.5 block text-[12.5px] font-medium text-[var(--mh-ink)]"
            >
              {tr('触发阈值', 'Threshold')}
            </label>
            <Input
              id="alert-rule-threshold"
              type="number"
              mono
              min={kindMeta.minThreshold}
              max={kindMeta.maxThreshold}
              data-testid="alerts-create-threshold"
              value={thresholdText}
              onChange={(e) => {
                setThresholdTouched(true)
                setThresholdText(e.currentTarget.value)
              }}
              trailing={
                <span className="text-[11.5px] font-medium text-[var(--mh-ink-muted)]">
                  {isZh ? kindMeta.unitZh : kindMeta.unitEn}
                </span>
              }
            />
          </div>

          <div>
            <label
              htmlFor="alert-rule-cooldown"
              className="mb-1.5 block text-[12.5px] font-medium text-[var(--mh-ink)]"
            >
              {tr('通知冷却窗口', 'Cooldown Window')}
            </label>
            <Select
              id="alert-rule-cooldown"
              data-testid="alerts-create-cooldown"
              value={cooldownSecs}
              options={cooldownOptions}
              onChange={(e) => setCooldownSecs(e.currentTarget.value)}
            />
          </div>
        </div>

        {/* Device Tags */}
        <div>
          <label
            htmlFor="alert-rule-tags"
            className="mb-1.5 block text-[12.5px] font-medium text-[var(--mh-ink)]"
          >
            {tr('设备标签过滤（可选）', 'Device Tags Filter (Optional)')}
          </label>
          <Input
            id="alert-rule-tags"
            data-testid="alerts-create-tags"
            mono
            value={tagsText}
            onChange={(e) => setTagsText(e.currentTarget.value)}
            placeholder={tr('留空匹配全部设备，如：gpu-cluster, prod', 'Empty matches all devices, e.g. gpu-cluster, prod')}
          />
        </div>

        {/* Enabled Toggle */}
        <div className="flex items-center justify-between rounded-[11px] border border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)]/70 px-3.5 py-2.5">
          <div>
            <div className="text-[13px] font-medium text-[var(--mh-ink)]">
              {tr('创建后立即启用', 'Enable immediately')}
            </div>
            <div className="text-[11.5px] text-[var(--mh-ink-muted)]">
              {tr('关闭则仅保存规则草稿，不产生通知', 'Turn off to save rule disabled')}
            </div>
          </div>
          <Switch
            checked={enabled}
            onCheckedChange={setEnabled}
            ariaLabel={tr('创建后立即启用', 'Enable immediately')}
            testId="alerts-create-enabled"
          />
        </div>
      </div>
    </Dialog>
  )
}

// ── Main Alerts & Rules Page ───────────────────────────────────────────────

export default function AlertsPage() {
  const { tr, locale, isZh } = useI18n()
  const toast = useToast()
  const qc = useQueryClient()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()

  const [activeTab, setActiveTab] = useState<AlertsTab>('rules')
  const [isTabPending, startTransition] = useTransition()
  const [createOpen, setCreateOpen] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<AlertRule | null>(null)
  const [togglingId, setTogglingId] = useState<string | null>(null)
  const [severityOverrides, setSeverityOverrides] = useState<Record<string, SeverityLevel>>({})
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all')
  const [eventSearchRaw, setEventSearchRaw] = useState('')
  const deferredEventSearch = useDeferredValue(eventSearchRaw.trim().toLowerCase())

  const statusQuery = useQuery({
    queryKey: queryKeys.daemon.status(epoch),
    queryFn: () => desktopApi.daemon.getStatus(),
    staleTime: 15_000,
  })

  const accountQuery = useQuery({
    queryKey: queryKeys.daemon.accountState(epoch),
    queryFn: () => desktopApi.daemon.getAccountState(),
    staleTime: 15_000,
  })

  const tenantId =
    statusQuery.data?.tenant_id ||
    accountQuery.data?.status?.tenant_id ||
    accountQuery.data?.account?.tenant_id ||
    'default'

  const rulesQuery = useQuery({
    queryKey: queryKeys.alerts.rules(epoch, tenantId),
    queryFn: () => desktopApi.alerts.listRules(tenantId),
    refetchInterval: visible ? 30_000 : false,
    staleTime: 10_000,
  })

  const eventsQuery = useQuery({
    queryKey: queryKeys.alerts.events(epoch, tenantId),
    queryFn: () => desktopApi.alerts.listEvents(tenantId),
    refetchInterval: visible ? 15_000 : false,
    staleTime: 5_000,
  })

  const createRuleMutation = useMutation({
    mutationFn: async ({
      rule,
      severity,
    }: {
      rule: Omit<AlertRule, 'id'>
      severity: SeverityLevel
    }) => {
      const created = await desktopApi.alerts.createRule(tenantId, rule)
      return { created, severity }
    },
    onSuccess: ({ created, severity }) => {
      setSeverityOverrides((prev) => ({ ...prev, [created.id]: severity }))
      void qc.invalidateQueries({ queryKey: queryKeys.alerts.rules(epoch, tenantId) })
      toast.success(
        tr(`已创建告警规则「${created.name}」`, `Created alert rule "${created.name}"`),
      )
    },
  })

  const toggleRuleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      desktopApi.alerts.updateRule(tenantId, id, { enabled }),
    onMutate: ({ id }) => {
      setTogglingId(id)
    },
    onSuccess: (updated) => {
      void qc.invalidateQueries({ queryKey: queryKeys.alerts.rules(epoch, tenantId) })
      toast.success(
        updated.enabled
          ? tr(`已启用「${updated.name}」`, `Enabled "${updated.name}"`)
          : tr(`已停用「${updated.name}」`, `Disabled "${updated.name}"`),
      )
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('更新规则状态失败', 'Failed to update rule'),
      )
    },
    onSettled: () => {
      setTogglingId(null)
    },
  })

  const deleteRuleMutation = useMutation({
    mutationFn: ({ id }: { id: string; name: string }) =>
      desktopApi.alerts.deleteRule(tenantId, id),
    onSuccess: (_data, vars) => {
      setDeleteTarget(null)
      setSeverityOverrides((prev) => {
        if (!(vars.id in prev)) return prev
        const next = { ...prev }
        delete next[vars.id]
        return next
      })
      void qc.invalidateQueries({ queryKey: queryKeys.alerts.rules(epoch, tenantId) })
      toast.success(
        tr(`已删除告警规则「${vars.name}」`, `Deleted alert rule "${vars.name}"`),
      )
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('删除规则失败', 'Failed to delete rule'),
      )
    },
  })

  const rules = rulesQuery.data ?? []
  const events = eventsQuery.data ?? []

  const activeRulesCount = useMemo(() => rules.filter((r) => r.enabled).length, [rules])
  const firingEventsCount = useMemo(
    () => events.filter((e) => e.resolved_at_ms === null || e.resolved_at_ms === undefined).length,
    [events],
  )

  const severityCounts = useMemo(() => {
    const counts = { all: events.length, critical: 0, warning: 0, info: 0 }
    for (const ev of events) {
      if (ev.severity === 'critical') counts.critical += 1
      else if (ev.severity === 'warning') counts.warning += 1
      else counts.info += 1
    }
    return counts
  }, [events])

  const filteredEvents = useMemo(() => {
    const sorted = [...events].sort((a, b) => b.triggered_at_ms - a.triggered_at_ms)
    return sorted.filter((ev) => {
      if (severityFilter !== 'all' && ev.severity !== severityFilter) return false
      if (!deferredEventSearch) return true
      const hay = [
        ev.rule_name ?? '',
        ev.message,
        ev.device_name ?? '',
        ev.kind,
        ev.severity,
      ]
        .join(' ')
        .toLowerCase()
      return hay.includes(deferredEventSearch)
    })
  }, [events, severityFilter, deferredEventSearch])

  const tabItems: ReadonlyArray<TabBarItem<AlertsTab>> = useMemo(
    () => [
      {
        value: 'rules',
        label: tr('告警规则', 'Alert Rules'),
        icon: <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />,
        badge: (
          <Badge tone="neutral" size="xs" mono>
            {rules.length}
          </Badge>
        ),
        testId: 'alerts-tab-rules',
      },
      {
        value: 'events',
        label: tr('告警记录', 'Alert Events'),
        icon: <Bell className="h-3.5 w-3.5" aria-hidden="true" />,
        badge: (
          <Badge tone={firingEventsCount > 0 ? 'warning' : 'neutral'} size="xs" mono>
            {events.length}
          </Badge>
        ),
        testId: 'alerts-tab-events',
      },
    ],
    [tr, rules.length, events.length, firingEventsCount],
  )

  const severityOptions: ReadonlyArray<SegmentedOption<SeverityFilter>> = useMemo(
    () => [
      {
        value: 'all',
        label: tr(`全部 (${severityCounts.all})`, `All (${severityCounts.all})`),
        testId: 'alerts-severity-all',
      },
      {
        value: 'critical',
        label: tr(`严重 (${severityCounts.critical})`, `Critical (${severityCounts.critical})`),
        testId: 'alerts-severity-critical',
      },
      {
        value: 'warning',
        label: tr(`警告 (${severityCounts.warning})`, `Warning (${severityCounts.warning})`),
        testId: 'alerts-severity-warning',
      },
      {
        value: 'info',
        label: tr(`提示 (${severityCounts.info})`, `Info (${severityCounts.info})`),
        testId: 'alerts-severity-info',
      },
    ],
    [tr, severityCounts],
  )

  const handleRefresh = () => {
    void rulesQuery.refetch()
    void eventsQuery.refetch()
  }

  const isRefreshing = rulesQuery.isFetching || eventsQuery.isFetching

  return (
    <div className="space-y-4" data-testid="alerts-page">
      <PageHeader
        icon={<Bell className="h-[18px] w-[18px]" aria-hidden="true" />}
        title={tr('告警与规则', 'Alerts & Rules')}
        badge={
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge tone="primary" size="sm" mono data-testid="alerts-active-rules-badge">
              {tr(`${activeRulesCount}/${rules.length} 启用`, `${activeRulesCount}/${rules.length} active`)}
            </Badge>
            <Badge
              tone={firingEventsCount > 0 ? 'warning' : 'success'}
              size="sm"
              mono
              data-testid="alerts-recent-events-badge"
            >
              {firingEventsCount > 0
                ? tr(`${firingEventsCount} 触发中`, `${firingEventsCount} firing`)
                : tr(`${events.length} 条记录`, `${events.length} events`)}
            </Badge>
          </div>
        }
        subtitle={tr(
          '统一管理主机、VPN 与 GPU 算力告警策略，追踪实时触发与自动恢复时间线。',
          'Manage device, VPN, and GPU alert policies and review firing and resolved event timelines.',
        )}
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              loading={isRefreshing}
              data-testid="alerts-refresh-btn"
              icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={handleRefresh}
            >
              {tr('刷新', 'Refresh')}
            </Button>

            <Button
              variant="primary"
              size="sm"
              data-testid="alerts-create-btn"
              icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => setCreateOpen(true)}
            >
              {tr('新建告警规则', 'New Alert Rule')}
            </Button>
          </>
        }
      />

      <TabBar
        value={activeTab}
        onChange={(next) => {
          startTransition(() => {
            setActiveTab(next)
          })
        }}
        items={tabItems}
        pending={isTabPending}
        ariaLabel={tr('告警管理标签', 'Alerts sections')}
        testId="alerts-tabs"
      />

      {activeTab === 'rules' ? (
        <div className="space-y-3" data-testid="alerts-rules-panel">
          {rulesQuery.error && (
            <AlertBanner
              tone="error"
              title={tr('加载告警规则失败', 'Failed to load alert rules')}
              action={
                <Button size="xs" variant="secondary" onClick={() => void rulesQuery.refetch()}>
                  {tr('重试', 'Retry')}
                </Button>
              }
            >
              {rulesQuery.error instanceof Error
                ? rulesQuery.error.message
                : tr('请检查网络连接后重试。', 'Check connectivity and try again.')}
            </AlertBanner>
          )}

          {rulesQuery.isLoading && rules.length === 0 ? (
            <Card>
              <LoadingShell label={tr('正在加载告警规则…', 'Loading alert rules…')} />
            </Card>
          ) : rules.length === 0 ? (
            <Card>
              <EmptyState
                icon={<ShieldAlert className="h-5 w-5" aria-hidden="true" />}
                title={tr('尚未配置告警规则', 'No alert rules configured')}
                description={tr(
                  '为关键设备离线、GPU 过热或占卡空转创建监控策略，第一时间掌握集群异常。',
                  'Create policies for offline nodes, GPU overheating, or idle VRAM reservations.',
                )}
                action={
                  <Button
                    variant="primary"
                    size="sm"
                    icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={() => setCreateOpen(true)}
                  >
                    {tr('新建告警规则', 'New Alert Rule')}
                  </Button>
                }
              />
            </Card>
          ) : (
            <InsetGroup>
              {rules.map((rule) => {
                const severity = severityOverrides[rule.id] ?? inferRuleSeverity(rule)
                const kindMeta = RULE_KIND_META[rule.kind]
                const isToggling = togglingId === rule.id
                return (
                  <div
                    key={rule.id}
                    data-testid="alert-rule-row"
                    data-rule-id={rule.id}
                    className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 transition-colors hover:bg-[var(--mh-surface-subtle)]/45"
                  >
                    <div className="flex min-w-0 flex-1 items-start gap-3">
                      <span
                        className={cn(
                          'mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-[9px]',
                          rule.enabled
                            ? severity === 'critical'
                              ? 'bg-[var(--mh-tonal-error)] text-[var(--mh-error-ink)]'
                              : severity === 'warning'
                                ? 'bg-[var(--mh-tonal-warning)] text-[var(--mh-warning-ink)]'
                                : 'bg-[var(--mh-tonal-primary)] text-[var(--mh-primary-ink)]'
                            : 'bg-[var(--mh-tonal-neutral)] text-[var(--mh-ink-muted)]',
                        )}
                      >
                        {ruleKindIcon(rule.kind)}
                      </span>

                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="truncate text-[13.5px] font-semibold leading-snug text-[var(--mh-ink)]">
                            {rule.name}
                          </span>
                          <Badge tone={severityBadgeTone(severity)} size="xs">
                            {severityLabel(severity, tr)}
                          </Badge>
                          {!rule.enabled && (
                            <Badge tone="neutral" size="xs">
                              {tr('已停用', 'Disabled')}
                            </Badge>
                          )}
                        </div>

                        <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[11.5px] text-[var(--mh-ink-muted)]">
                          <Badge tone="neutral" size="xs" mono>
                            {formatRuleCondition(rule, isZh)}
                          </Badge>
                          <span className="inline-flex items-center gap-1">
                            {kindMeta ? tr(kindMeta.labelZh, kindMeta.labelEn) : rule.kind}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span className="inline-flex items-center gap-1 mh-tabular">
                            <Clock className="h-3 w-3 shrink-0" aria-hidden="true" />
                            {tr('冷却', 'Cooldown')} {formatCooldown(rule.cooldown_secs, isZh)}
                          </span>
                          {rule.device_tags && rule.device_tags.length > 0 && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span className="inline-flex flex-wrap items-center gap-1">
                                <Tag className="h-3 w-3 shrink-0" aria-hidden="true" />
                                {rule.device_tags.map((tag) => (
                                  <Badge key={tag} tone="neutral" size="xs" mono>
                                    {tag}
                                  </Badge>
                                ))}
                              </span>
                            </>
                          )}
                        </div>
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-2.5">
                      <Switch
                        checked={rule.enabled}
                        disabled={isToggling}
                        onCheckedChange={(checked) => {
                          toggleRuleMutation.mutate({ id: rule.id, enabled: checked })
                        }}
                        ariaLabel={
                          rule.enabled
                            ? tr(`停用规则 ${rule.name}`, `Disable rule ${rule.name}`)
                            : tr(`启用规则 ${rule.name}`, `Enable rule ${rule.name}`)
                        }
                        testId={`alert-rule-switch-${rule.id}`}
                      />

                      <Button
                        variant="ghost"
                        size="xs"
                        aria-label={tr(`删除规则 ${rule.name}`, `Delete rule ${rule.name}`)}
                        title={tr('删除规则', 'Delete rule')}
                        data-testid={`alert-rule-delete-${rule.id}`}
                        icon={<Trash2 className="h-3.5 w-3.5 text-[var(--mh-error-ink)]" aria-hidden="true" />}
                        onClick={() => setDeleteTarget(rule)}
                      />
                    </div>
                  </div>
                )
              })}
            </InsetGroup>
          )}
        </div>
      ) : (
        <div className="space-y-3" data-testid="alerts-events-panel">
          {/* Severity Segmented Filter + Search */}
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <SegmentedControl
              value={severityFilter}
              onChange={setSeverityFilter}
              options={severityOptions}
              size="sm"
              ariaLabel={tr('按严重级别筛选', 'Filter by severity')}
              testId="alerts-events-severity"
            />

            <SearchInput
              value={eventSearchRaw}
              onChange={setEventSearchRaw}
              placeholder={tr('搜索设备、规则名或告警详情…', 'Search device, rule, or message…')}
              clearLabel={tr('清除搜索', 'Clear search')}
              size="sm"
              testId="alerts-events-search"
              className="min-w-[200px] flex-1 max-w-[320px]"
            />
          </div>

          {eventsQuery.error && (
            <AlertBanner
              tone="error"
              title={tr('加载告警记录失败', 'Failed to load alert events')}
              action={
                <Button size="xs" variant="secondary" onClick={() => void eventsQuery.refetch()}>
                  {tr('重试', 'Retry')}
                </Button>
              }
            >
              {eventsQuery.error instanceof Error
                ? eventsQuery.error.message
                : tr('请检查网络连接后重试。', 'Check connectivity and try again.')}
            </AlertBanner>
          )}

          {eventsQuery.isLoading && events.length === 0 ? (
            <Card>
              <LoadingShell label={tr('正在加载告警时间线…', 'Loading alert timeline…')} />
            </Card>
          ) : filteredEvents.length === 0 ? (
            <Card>
              <EmptyState
                compact
                icon={<CheckCircle2 className="h-5 w-5" aria-hidden="true" />}
                title={
                  events.length === 0
                    ? tr('暂无告警记录', 'No alert events yet')
                    : tr('没有匹配的告警记录', 'No matching alert events')
                }
                description={
                  events.length === 0
                    ? tr('当前集群与设备运行平稳，未触发任何告警。', 'Your fleet is healthy with no triggered alerts.')
                    : tr('尝试切换严重级别筛选或清空搜索词。', 'Try another severity filter or clear your search.')
                }
                action={
                  events.length > 0 ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setSeverityFilter('all')
                        setEventSearchRaw('')
                      }}
                    >
                      {tr('显示全部记录', 'Show All Events')}
                    </Button>
                  ) : undefined
                }
              />
            </Card>
          ) : (
            <Card padding="none" className="overflow-hidden">
              <div className="divide-y divide-[var(--mh-hairline-subtle)]">
                {filteredEvents.map((ev: AlertEvent) => {
                  const isResolved = ev.resolved_at_ms !== null && ev.resolved_at_ms !== undefined
                  const kindMeta = RULE_KIND_META[ev.kind]
                  const dotClass = isResolved
                    ? 'bg-[var(--mh-success)]'
                    : ev.severity === 'critical'
                      ? 'bg-[var(--mh-error)] animate-pulse'
                      : ev.severity === 'warning'
                        ? 'bg-[var(--mh-warning)] animate-pulse'
                        : 'bg-[var(--mh-primary)]'

                  return (
                    <div
                      key={ev.id}
                      data-testid="alert-event-row"
                      data-severity={ev.severity}
                      data-status={isResolved ? 'resolved' : 'firing'}
                      className="flex items-start gap-3 px-4 py-3 transition-colors hover:bg-[var(--mh-surface-subtle)]/45"
                    >
                      {/* Timeline Severity Dot */}
                      <div className="mt-1.5 flex shrink-0 flex-col items-center">
                        <span
                          aria-hidden="true"
                          className={cn('h-2.5 w-2.5 rounded-full', dotClass)}
                        />
                      </div>

                      {/* Event Body */}
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                            <Badge tone={severityBadgeTone(ev.severity)} size="xs">
                              {severityIcon(ev.severity)}
                              {severityLabel(ev.severity, tr)}
                            </Badge>
                            <span className="truncate text-[13px] font-semibold text-[var(--mh-ink)]">
                              {ev.rule_name || (kindMeta ? tr(kindMeta.labelZh, kindMeta.labelEn) : ev.kind)}
                            </span>
                            <Badge
                              tone={isResolved ? 'success' : ev.severity === 'critical' ? 'error' : 'warning'}
                              size="xs"
                            >
                              {isResolved ? tr('已恢复', 'Resolved') : tr('触发中', 'Firing')}
                            </Badge>
                          </div>

                          <span
                            className="shrink-0 text-[11.5px] mh-tabular text-[var(--mh-ink-muted)]"
                            title={new Date(ev.triggered_at_ms).toLocaleString()}
                          >
                            {formatRelativeTime(ev.triggered_at_ms, locale)}
                          </span>
                        </div>

                        <p className="mt-1 text-[12.5px] leading-relaxed text-[var(--mh-ink-secondary)]">
                          {ev.message}
                        </p>

                        <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11.5px] text-[var(--mh-ink-muted)]">
                          {ev.device_name && (
                            <Badge tone="neutral" size="xs" mono>
                              {ev.device_name}
                            </Badge>
                          )}
                          <span className="mh-mono text-[11px]">{ev.kind}</span>
                          {isResolved && ev.resolved_at_ms != null && (
                            <span className="inline-flex items-center gap-1 text-[var(--mh-success-ink)]">
                              <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />
                              {tr('已恢复：', 'Resolved: ')}
                              {formatRelativeTime(ev.resolved_at_ms, locale)}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                  )
                })}
              </div>
            </Card>
          )}
        </div>
      )}

      {/* Create Alert Rule Dialog */}
      <CreateRuleDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        submitting={createRuleMutation.isPending}
        onSubmit={async (payload, severity) => {
          await createRuleMutation.mutateAsync({ rule: payload, severity })
        }}
      />

      {/* Delete Confirmation Dialog */}
      <Dialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (!open && !deleteRuleMutation.isPending) setDeleteTarget(null)
        }}
        title={tr('确认删除告警规则', 'Delete Alert Rule')}
        description={tr(
          '删除后该策略将不再触发新的告警通知，历史告警记录不受影响。',
          'This policy will stop triggering new alerts. Existing event history is preserved.',
        )}
        maxWidth={440}
        testId="alerts-delete-dialog"
        footer={
          <>
            <Button
              variant="secondary"
              size="sm"
              disabled={deleteRuleMutation.isPending}
              onClick={() => setDeleteTarget(null)}
            >
              {tr('取消', 'Cancel')}
            </Button>
            <Button
              variant="danger"
              size="sm"
              loading={deleteRuleMutation.isPending}
              data-testid="alerts-delete-confirm"
              onClick={() => {
                if (deleteTarget) {
                  deleteRuleMutation.mutate({ id: deleteTarget.id, name: deleteTarget.name })
                }
              }}
            >
              {tr('确认删除', 'Delete Rule')}
            </Button>
          </>
        }
      >
        {deleteTarget && (
          <div className="rounded-[11px] border border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)] px-3.5 py-3">
            <div className="text-[13px] font-semibold text-[var(--mh-ink)]">
              {deleteTarget.name}
            </div>
            <div className="mt-1 text-[12px] mh-mono text-[var(--mh-ink-muted)]">
              {formatRuleCondition(deleteTarget, isZh)}
            </div>
          </div>
        )}
      </Dialog>
    </div>
  )
}
