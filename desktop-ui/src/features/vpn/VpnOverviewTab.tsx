// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * VPN Proxy Overview Tab:
 * - Quick routing mode segmented control, System Proxy / TUN / LAN takeover switches,
 *   local port badges, and 1-click Copy Terminal Export command.
 * - Quick Active Group selector with 1-click member switch & group latency probe.
 * - Live dual-area throughput sparkline (48-sample buffer) + 6 compact KPI metrics.
 * - 5 one-click website connectivity probes & Exit IP inspector.
 */
import { useCallback, useMemo, useState } from 'react'
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Check,
  ChevronRight,
  Copy,
  Gauge,
  Globe,
  HardDrive,
  Network,
  Radio,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react'
import {
  desktopApi,
  type LocalVpnApplyPatch,
  type LocalVpnIpInfo,
  type LocalVpnProxyGroup,
  type LocalVpnSiteTestResult,
  type LocalVpnSnapshot,
} from '@/platform'
import {
  Badge,
  Button,
  Card,
  DualAreaSparkline,
  LatencyPill,
  SectionTitle,
  SegmentedControl,
  Select,
  Switch,
  useToast,
} from '@/design-system'
import { formatBytes, formatRate } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { cn } from '@/lib/cn'

export interface VpnOverviewTabProps {
  snapshot: LocalVpnSnapshot
  rxHistory: readonly number[]
  txHistory: readonly number[]
  applying: boolean
  onApply: (patch: LocalVpnApplyPatch, successMsg?: string) => void
  onModeChange: (mode: 'rule' | 'global' | 'direct') => void
  onSelectMember: (group: string, member: string) => Promise<void>
  onProbeGroup: (group: string) => Promise<void>
  probingGroups: ReadonlySet<string>
  onNavigateTab: (
    tab: 'proxies' | 'subscriptions' | 'rules' | 'connections' | 'logs' | 'settings',
  ) => void
}

interface ProbeSiteSpec {
  id: string
  label: string
  host: string
  url: string
}

const PROBE_SITES: readonly ProbeSiteSpec[] = [
  { id: 'google', label: 'Google', host: 'google.com', url: 'https://www.google.com/generate_204' },
  { id: 'github', label: 'GitHub', host: 'github.com', url: 'https://github.com' },
  { id: 'claude', label: 'Claude', host: 'claude.ai', url: 'https://claude.ai' },
  {
    id: 'youtube',
    label: 'YouTube',
    host: 'youtube.com',
    url: 'https://www.youtube.com/generate_204',
  },
  {
    id: 'apple',
    label: 'Apple',
    host: 'apple.com',
    url: 'https://captive.apple.com/hotspot-detect.html',
  },
]

function isNodeTimedOut(delayMs: number | null | undefined, alive?: boolean): boolean {
  if (alive === false) return true
  if (typeof delayMs === 'number' && delayMs <= 0) return true
  return false
}

export function VpnOverviewTab({
  snapshot,
  rxHistory,
  txHistory,
  applying,
  onApply,
  onModeChange,
  onSelectMember,
  onProbeGroup,
  probingGroups,
  onNavigateTab,
}: VpnOverviewTabProps) {
  const { tr } = useI18n()
  const toast = useToast()

  const mixedPort = snapshot.mixed_port ?? 7897
  const editableGroups = useMemo<LocalVpnProxyGroup[]>(() => {
    const list = snapshot.groups ?? []
    const selectable = list.filter((g) => g.editable !== false && g.all.length > 0)
    return selectable.length > 0 ? selectable : list
  }, [snapshot.groups])

  const [focusedGroupName, setFocusedGroupName] = useState<string>('')
  const activeGroup = useMemo<LocalVpnProxyGroup | null>(() => {
    if (editableGroups.length === 0) return null
    const matched = editableGroups.find((g) => g.name === focusedGroupName)
    return matched ?? editableGroups[0] ?? null
  }, [editableGroups, focusedGroupName])

  const [copiedExport, setCopiedExport] = useState(false)
  const [copiedIp, setCopiedIp] = useState(false)
  const [siteResults, setSiteResults] = useState<Record<string, LocalVpnSiteTestResult>>({})
  const [probingSiteIds, setProbingSiteIds] = useState<Record<string, boolean>>({})
  const [ipInfo, setIpInfo] = useState<LocalVpnIpInfo | null>(null)
  const [checkingIp, setCheckingIp] = useState(false)

  const handleCopyTerminalExport = useCallback(async () => {
    const cmd = `export https_proxy=http://127.0.0.1:${mixedPort} http_proxy=http://127.0.0.1:${mixedPort} all_proxy=socks5://127.0.0.1:${mixedPort}`
    try {
      await navigator.clipboard.writeText(cmd)
      setCopiedExport(true)
      toast.success(tr('已复制终端代理环境变量命令', 'Copied terminal proxy export command'))
      window.setTimeout(() => setCopiedExport(false), 1800)
    } catch {
      toast.error(tr('无法访问系统剪贴板', 'Unable to access system clipboard'))
    }
  }, [mixedPort, toast, tr])

  const handleCopyIp = useCallback(
    async (ip: string) => {
      try {
        await navigator.clipboard.writeText(ip)
        setCopiedIp(true)
        toast.success(tr('已复制出口 IP', 'Copied exit IP'))
        window.setTimeout(() => setCopiedIp(false), 1600)
      } catch {
        toast.error(tr('无法访问系统剪贴板', 'Unable to access system clipboard'))
      }
    },
    [toast, tr],
  )

  const handleToggleSystemProxy = useCallback(
    (checked: boolean) => {
      const patch: LocalVpnApplyPatch = {
        system_proxy: checked,
        ...(checked && !snapshot.running ? { enabled: true, gateway_mode: 'proxy' } : {}),
      }
      onApply(
        patch,
        checked
          ? tr('已开启系统代理', 'System proxy enabled')
          : tr('已关闭系统代理', 'System proxy disabled'),
      )
    },
    [onApply, snapshot.running, tr],
  )

  const handleToggleTun = useCallback(
    (checked: boolean) => {
      const patch: LocalVpnApplyPatch = checked
        ? { enabled: true, gateway_mode: 'tun' }
        : { gateway_mode: snapshot.running ? 'proxy' : 'off' }
      onApply(
        patch,
        checked ? tr('已启用 TUN 虚拟网卡', 'TUN mode enabled') : tr('已关闭 TUN 虚拟网卡', 'TUN mode disabled'),
      )
    },
    [onApply, snapshot.running, tr],
  )

  const handleToggleAllowLan = useCallback(
    (checked: boolean) => {
      onApply(
        { allow_lan: checked },
        checked
          ? tr('已开启局域网共享', 'LAN sharing enabled')
          : tr('已关闭局域网共享', 'LAN sharing disabled'),
      )
    },
    [onApply, tr],
  )

  const runSiteProbe = useCallback(
    async (site: ProbeSiteSpec) => {
      setProbingSiteIds((prev) => ({ ...prev, [site.id]: true }))
      try {
        const res = await desktopApi.vpn.siteTest(site.url, mixedPort)
        setSiteResults((prev) => ({ ...prev, [site.id]: res }))
      } catch (err) {
        const msg = err instanceof Error ? err.message : tr('检测失败', 'Probe failed')
        setSiteResults((prev) => ({
          ...prev,
          [site.id]: { ok: false, url: site.url, latency_ms: null, error: msg },
        }))
      } finally {
        setProbingSiteIds((prev) => ({ ...prev, [site.id]: false }))
      }
    },
    [mixedPort, tr],
  )

  const runAllSiteProbes = useCallback(async () => {
    await Promise.allSettled(PROBE_SITES.map((site) => runSiteProbe(site)))
  }, [runSiteProbe])

  const handleCheckExitIp = useCallback(async () => {
    setCheckingIp(true)
    try {
      const info = await desktopApi.vpn.getIpInfo(mixedPort)
      setIpInfo(info)
      toast.success(
        info.ip
          ? tr(`已检测到出口 IP：${info.ip}`, `Exit IP detected: ${info.ip}`)
          : tr('已完成出口 IP 检测', 'Exit IP check completed'),
      )
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      toast.error(tr(`出口 IP 检测失败：${msg}`, `Exit IP check failed: ${msg}`))
    } finally {
      setCheckingIp(false)
    }
  }, [mixedPort, toast, tr])

  // Top 4 quick-pick fastest reachable members for the focused group
  const quickMembers = useMemo(() => {
    if (!activeGroup) return []
    const candidates = activeGroup.all.map((name) => {
      const node = snapshot.nodes[name]
      const sortDelay =
        typeof node?.delay_ms === 'number' && node.delay_ms > 0
          ? node.delay_ms
          : Number.POSITIVE_INFINITY
      return { name, delay: node?.delay_ms, sortDelay, alive: node?.alive }
    })
    const sorted = [...candidates].sort((a, b) => {
      if (a.name === activeGroup.now) return -1
      if (b.name === activeGroup.now) return 1
      if (a.sortDelay !== b.sortDelay) return a.sortDelay - b.sortDelay
      return a.name.localeCompare(b.name)
    })
    return sorted.slice(0, 4)
  }, [activeGroup, snapshot.nodes])

  const activeFlowsTotal = (snapshot.active_flows_tcp ?? 0) + (snapshot.active_flows_udp ?? 0)
  const totalTrafficBytes = (snapshot.upload_total ?? 0) + (snapshot.download_total ?? 0)
  const primaryGroupNow = snapshot.groups[0]?.now ?? null
  const activeGroupNowNode = activeGroup ? snapshot.nodes[activeGroup.now] : undefined
  const activeGroupProbing = activeGroup ? probingGroups.has(activeGroup.name) : false

  const displayExitIp = ipInfo?.ip ?? snapshot.exit_ip ?? null
  const displayExitLocation = useMemo(() => {
    if (ipInfo) {
      const parts = [ipInfo.country, ipInfo.city].filter(Boolean)
      if (parts.length > 0) return parts.join(' · ')
      if (ipInfo.country_code) return ipInfo.country_code
    }
    return snapshot.exit_region ?? null
  }, [ipInfo, snapshot.exit_region])

  const displayExitAsn = useMemo(() => {
    if (!ipInfo) return null
    const parts = [ipInfo.asn, ipInfo.isp || ipInfo.org].filter(Boolean)
    return parts.length > 0 ? parts.join(' · ') : null
  }, [ipInfo])

  const anySiteProbing = Object.values(probingSiteIds).some(Boolean)

  return (
    <div className="space-y-5" data-testid="vpn-overview-tab">
      {/* Row 1: Quick Mode & Takeover + Active Group Selector */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Quick Mode & Takeover Card */}
        <Card
          padding="md"
          className="flex flex-col justify-between gap-4 lg:col-span-7"
          data-testid="vpn-overview-takeover-card"
        >
          <div className="space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 [color:var(--mh-primary)]" aria-hidden="true" />
                <h2 className="text-[13.5px] font-semibold [color:var(--mh-ink)]">
                  {tr('流量分流与系统接管', 'Traffic Routing & Takeover')}
                </h2>
              </div>
              <Badge tone="neutral" mono size="sm" data-testid="vpn-overview-port-badge">
                {snapshot.allow_lan ? `0.0.0.0:${mixedPort}` : `127.0.0.1:${mixedPort}`}
              </Badge>
            </div>

            {/* Routing Mode Segmented Control */}
            <div className="flex flex-wrap items-center justify-between gap-2.5">
              <span className="text-[12.5px] font-medium [color:var(--mh-ink-secondary)]">
                {tr('路由模式', 'Routing Mode')}
              </span>
              <SegmentedControl
                value={snapshot.route_mode}
                onChange={onModeChange}
                ariaLabel={tr('路由模式', 'Routing Mode')}
                testId="vpn-route-mode-control"
                options={[
                  { value: 'rule', label: tr('规则', 'Rule'), testId: 'vpn-mode-rule' },
                  { value: 'global', label: tr('全局', 'Global'), testId: 'vpn-mode-global' },
                  { value: 'direct', label: tr('直连', 'Direct'), testId: 'vpn-mode-direct' },
                ]}
              />
            </div>

            {/* Takeover Switches Strip */}
            <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,175px),1fr))] gap-2">
              <div className="flex items-center justify-between gap-2 rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-3 py-2.5">
                <div className="min-w-0">
                  <div className="truncate text-[12.5px] font-medium [color:var(--mh-ink)]">
                    {tr('系统代理', 'System Proxy')}
                  </div>
                  <div className="truncate text-[11px] [color:var(--mh-ink-muted)]">
                    {tr('接管浏览器与应用', 'OS HTTP/SOCKS')}
                  </div>
                </div>
                <Switch
                  checked={snapshot.system_proxy}
                  onCheckedChange={handleToggleSystemProxy}
                  disabled={applying}
                  ariaLabel={tr('系统代理开关', 'Toggle System Proxy')}
                  testId="vpn-toggle-system-proxy"
                />
              </div>

              <div className="flex items-center justify-between gap-2 rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-3 py-2.5">
                <div className="min-w-0">
                  <div className="truncate text-[12.5px] font-medium [color:var(--mh-ink)]">
                    {tr('TUN 模式', 'TUN Mode')}
                  </div>
                  <div className="truncate text-[11px] [color:var(--mh-ink-muted)]">
                    {tr('全局虚拟网卡接管', 'Virtual NIC')}
                  </div>
                </div>
                <Switch
                  checked={snapshot.tun_enabled}
                  onCheckedChange={handleToggleTun}
                  disabled={applying}
                  ariaLabel={tr('TUN 模式开关', 'Toggle TUN Mode')}
                  testId="vpn-toggle-tun"
                />
              </div>

              <div className="flex items-center justify-between gap-2 rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-3 py-2.5">
                <div className="min-w-0">
                  <div className="truncate text-[12.5px] font-medium [color:var(--mh-ink)]">
                    {tr('局域网共享', 'Allow LAN')}
                  </div>
                  <div className="truncate text-[11px] [color:var(--mh-ink-muted)]">
                    {tr('供同网设备连接', 'Share on Wi-Fi')}
                  </div>
                </div>
                <Switch
                  checked={Boolean(snapshot.allow_lan)}
                  onCheckedChange={handleToggleAllowLan}
                  disabled={applying}
                  ariaLabel={tr('局域网共享开关', 'Toggle Allow LAN')}
                  testId="vpn-toggle-allow-lan"
                />
              </div>
            </div>
          </div>

          {/* Local Port & 1-Click Terminal Export Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-canvas)] px-3 py-2">
            <div className="flex min-w-0 items-center gap-2 text-[12px] [color:var(--mh-ink-secondary)]">
              <Terminal className="h-3.5 w-3.5 shrink-0 [color:var(--mh-ink-muted)]" aria-hidden="true" />
              <span className="truncate mh-mono">
                export http_proxy=http://127.0.0.1:{mixedPort}
              </span>
            </div>
            <Button
              variant="secondary"
              size="xs"
              data-testid="vpn-copy-export-btn"
              onClick={() => void handleCopyTerminalExport()}
              icon={
                copiedExport ? (
                  <Check className="h-3 w-3 [color:var(--mh-success)]" aria-hidden="true" />
                ) : (
                  <Copy className="h-3 w-3" aria-hidden="true" />
                )
              }
            >
              {copiedExport ? tr('已复制', 'Copied') : tr('复制终端命令', 'Copy Export')}
            </Button>
          </div>
        </Card>

        {/* Quick Active Group Selector Card */}
        <Card
          padding="md"
          className="flex flex-col justify-between gap-3.5 lg:col-span-5"
          data-testid="vpn-overview-group-card"
        >
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Radio className="h-4 w-4 [color:var(--mh-primary)]" aria-hidden="true" />
                <h2 className="text-[13.5px] font-semibold [color:var(--mh-ink)]">
                  {tr('快捷节点切换', 'Quick Node Selector')}
                </h2>
              </div>
              <Button
                variant="ghost"
                size="xs"
                onClick={() => onNavigateTab('proxies')}
                iconRight={<ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                {tr('全部节点', 'All Nodes')}
              </Button>
            </div>

            {activeGroup ? (
              <>
                {/* Group Switcher Chips (first 4 editable groups) */}
                {editableGroups.length > 1 && (
                  <div className="flex flex-wrap gap-1.5">
                    {editableGroups.slice(0, 4).map((g) => {
                      const isSelected = g.name === activeGroup.name
                      return (
                        <button
                          key={g.name}
                          type="button"
                          onClick={() => setFocusedGroupName(g.name)}
                          className={cn(
                            'rounded-full px-2.5 py-1 text-[11.5px] font-medium transition-colors',
                            isSelected
                              ? '[background:var(--mh-tonal-primary)] [color:var(--mh-primary-ink)]'
                              : '[background:var(--mh-tonal-neutral)] [color:var(--mh-ink-secondary)] hover:[color:var(--mh-ink)]',
                          )}
                        >
                          {g.name}
                        </button>
                      )
                    })}
                  </div>
                )}

                {/* Member Select Dropdown + Probe Button */}
                <div className="flex min-w-0 items-center gap-2">
                  <Select
                    size="sm"
                    value={activeGroup.now}
                    aria-label={tr('选择代理节点', 'Select proxy node')}
                    data-testid="vpn-quick-member-select"
                    disabled={activeGroup.editable === false}
                    className="min-w-0 flex-1"
                    onChange={(e) => void onSelectMember(activeGroup.name, e.currentTarget.value)}
                    options={activeGroup.all.map((m) => {
                      const n = snapshot.nodes[m]
                      const suffix =
                        typeof n?.delay_ms === 'number' && n.delay_ms > 0
                          ? ` (${Math.round(n.delay_ms)} ms)`
                          : ''
                      return { value: m, label: `${m}${suffix}` }
                    })}
                  />
                  <Button
                    variant="secondary"
                    size="sm"
                    loading={activeGroupProbing}
                    data-testid="vpn-quick-probe-btn"
                    className="shrink-0"
                    icon={<Zap className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={() => void onProbeGroup(activeGroup.name)}
                  >
                    {tr('测速', 'Probe')}
                  </Button>
                </div>

                {/* Quick Pick Fastest Chips */}
                <div className="grid grid-cols-1 gap-1.5 xl:grid-cols-2">
                  {quickMembers.map((item) => {
                    const isCurrent = item.name === activeGroup.now
                    const timedOut = isNodeTimedOut(item.delay, item.alive)
                    return (
                      <button
                        key={item.name}
                        type="button"
                        title={item.name}
                        disabled={activeGroup.editable === false}
                        onClick={() => void onSelectMember(activeGroup.name, item.name)}
                        className={cn(
                          'flex min-w-0 items-center justify-between gap-1.5 rounded-[8px] border px-2.5 py-1.5 text-left transition-colors',
                          isCurrent
                            ? 'border-[var(--mh-primary)] bg-[var(--mh-tonal-primary)]'
                            : 'border-[var(--mh-border-strong)] bg-[var(--mh-tile)] hover:border-[var(--mh-border-hover)] hover:bg-[var(--mh-tile-hover)]',
                        )}
                      >
                        <span className="min-w-0 truncate text-[11.5px] font-medium [color:var(--mh-ink)]">
                          {item.name}
                        </span>
                        <LatencyPill
                          mode="vpn"
                          ms={item.delay}
                          failed={timedOut}
                          statusText={tr('超时', 'Timeout')}
                          probing={activeGroupProbing}
                          className="shrink-0"
                        />
                      </button>
                    )
                  })}
                </div>
              </>
            ) : (
              <div className="rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] p-4 text-center text-[12.5px] [color:var(--mh-ink-muted)]">
                {tr('暂无可用节点分组，请先同步订阅。', 'No proxy groups yet. Sync a subscription first.')}
              </div>
            )}
          </div>

          {activeGroup && (
            <div className="flex items-center justify-between border-t [border-color:var(--mh-hairline-subtle)] pt-2.5 text-[11.5px] [color:var(--mh-ink-muted)]">
              <span className="truncate">
                {tr('当前活动：', 'Active: ')}
                <strong className="font-medium [color:var(--mh-ink)]">{activeGroup.now}</strong>
              </span>
              <LatencyPill
                mode="vpn"
                ms={activeGroupNowNode?.delay_ms}
                failed={isNodeTimedOut(activeGroupNowNode?.delay_ms, activeGroupNowNode?.alive)}
                statusText={tr('超时', 'Timeout')}
                probing={activeGroupProbing}
              />
            </div>
          )}
        </Card>
      </div>

      {/* Row 2: Real-Time Throughput Sparkline + 6 Metrics */}
      <Card padding="md" className="space-y-4" data-testid="vpn-overview-telemetry-card">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 [color:var(--mh-primary)]" aria-hidden="true" />
            <h2 className="text-[13.5px] font-semibold [color:var(--mh-ink)]">
              {tr('实时流量速率', 'Real-Time Throughput')}
            </h2>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-[12px] mh-mono">
            <span className="inline-flex items-center gap-1.5 [color:var(--mh-primary-ink)]">
              <span className="h-2 w-2 rounded-full [background:var(--mh-primary)]" aria-hidden="true" />
              <ArrowDown className="h-3 w-3" aria-hidden="true" />
              {formatRate(snapshot.down_bps)}
            </span>
            <span className="inline-flex items-center gap-1.5 [color:var(--mh-success-ink)]">
              <span className="h-2 w-2 rounded-full [background:var(--mh-success)]" aria-hidden="true" />
              <ArrowUp className="h-3 w-3" aria-hidden="true" />
              {formatRate(snapshot.up_bps)}
            </span>
          </div>
        </div>

        <DualAreaSparkline
          rxBytesPerSec={rxHistory}
          txBytesPerSec={txHistory}
          height={112}
          ariaLabel={tr('代理实时上传下载速率曲线', 'Proxy real-time upload and download throughput')}
        />

        {/* 6 Compact Metric Cards */}
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-6">
          <div className="rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-3 py-2.5">
            <div className="flex items-center gap-1 text-[11px] font-medium [color:var(--mh-ink-muted)]">
              <ArrowUp className="h-3 w-3 [color:var(--mh-success)]" aria-hidden="true" />
              {tr('上传速率', 'Upload Speed')}
            </div>
            <div className="mt-1 truncate text-[14.5px] font-semibold mh-mono [color:var(--mh-ink)]">
              {formatRate(snapshot.up_bps)}
            </div>
            <div className="mt-0.5 truncate text-[11px] mh-mono [color:var(--mh-ink-muted)]">
              {tr('累计 ', 'Total ')}
              {formatBytes(snapshot.upload_total)}
            </div>
          </div>

          <div className="rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-3 py-2.5">
            <div className="flex items-center gap-1 text-[11px] font-medium [color:var(--mh-ink-muted)]">
              <ArrowDown className="h-3 w-3 [color:var(--mh-primary)]" aria-hidden="true" />
              {tr('下载速率', 'Download Speed')}
            </div>
            <div className="mt-1 truncate text-[14.5px] font-semibold mh-mono [color:var(--mh-ink)]">
              {formatRate(snapshot.down_bps)}
            </div>
            <div className="mt-0.5 truncate text-[11px] mh-mono [color:var(--mh-ink-muted)]">
              {tr('累计 ', 'Total ')}
              {formatBytes(snapshot.download_total)}
            </div>
          </div>

          <div className="rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-3 py-2.5">
            <div className="flex items-center gap-1 text-[11px] font-medium [color:var(--mh-ink-muted)]">
              <Network className="h-3 w-3" aria-hidden="true" />
              {tr('活跃连接', 'Connections')}
            </div>
            <div className="mt-1 truncate text-[14.5px] font-semibold mh-mono [color:var(--mh-ink)]">
              {activeFlowsTotal}
            </div>
            <div className="mt-0.5 truncate text-[11px] mh-mono [color:var(--mh-ink-muted)]">
              TCP {snapshot.active_flows_tcp ?? 0} · UDP {snapshot.active_flows_udp ?? 0}
            </div>
          </div>

          <div className="rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-3 py-2.5">
            <div className="flex items-center gap-1 text-[11px] font-medium [color:var(--mh-ink-muted)]">
              <HardDrive className="h-3 w-3" aria-hidden="true" />
              {tr('会话总流量', 'Total Traffic')}
            </div>
            <div className="mt-1 truncate text-[14.5px] font-semibold mh-mono [color:var(--mh-ink)]">
              {formatBytes(totalTrafficBytes)}
            </div>
            <div className="mt-0.5 truncate text-[11px] [color:var(--mh-ink-muted)]">
              {snapshot.subscription_node_count ?? Object.keys(snapshot.nodes).length}{' '}
              {tr('个节点', 'nodes')}
            </div>
          </div>

          <div className="rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-3 py-2.5">
            <div className="flex items-center gap-1 text-[11px] font-medium [color:var(--mh-ink-muted)]">
              <Globe className="h-3 w-3" aria-hidden="true" />
              {tr('当前出口', 'Current Exit')}
            </div>
            <div className="mt-1 truncate text-[14.5px] font-semibold [color:var(--mh-ink)]">
              {snapshot.exit_region || tr('直连', 'Direct')}
            </div>
            <div
              className="mt-0.5 truncate text-[11px] [color:var(--mh-ink-muted)]"
              title={primaryGroupNow ?? undefined}
            >
              {snapshot.exit_ip || primaryGroupNow || '—'}
            </div>
          </div>

          <div className="rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-3 py-2.5">
            <div className="flex items-center gap-1 text-[11px] font-medium [color:var(--mh-ink-muted)]">
              <Gauge className="h-3 w-3" aria-hidden="true" />
              {tr('代理端口', 'Proxy Port')}
            </div>
            <div className="mt-1 truncate text-[14.5px] font-semibold mh-mono [color:var(--mh-ink)]">
              :{mixedPort}
            </div>
            <div className="mt-0.5 truncate text-[11px] [color:var(--mh-ink-muted)]">
              {snapshot.allow_lan ? tr('局域网可见', 'LAN Open') : tr('仅本机监听', 'Loopback')}
            </div>
          </div>
        </div>
      </Card>

      {/* Row 3: Site Connectivity & Exit IP Card */}
      <Card padding="md" className="space-y-4" data-testid="vpn-overview-connectivity-card">
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          {/* 5 One-Click Website Probe Tiles */}
          <div className="space-y-3 lg:col-span-8">
            <SectionTitle
              className="mb-0"
              action={
                <Button
                  variant="secondary"
                  size="xs"
                  loading={anySiteProbing}
                  data-testid="vpn-site-test-all-btn"
                  icon={<Zap className="h-3 w-3" aria-hidden="true" />}
                  onClick={() => void runAllSiteProbes()}
                >
                  {tr('全部测速', 'Test All')}
                </Button>
              }
            >
              {tr('常用网站连通性测试', 'Website Connectivity Probe')}
            </SectionTitle>

            <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,118px),1fr))] gap-2.5">
              {PROBE_SITES.map((site) => {
                const res = siteResults[site.id]
                const probing = Boolean(probingSiteIds[site.id])
                const failed = res ? !res.ok : false
                return (
                  <button
                    key={site.id}
                    type="button"
                    data-testid={`vpn-site-probe-${site.id}`}
                    disabled={probing}
                    onClick={() => void runSiteProbe(site)}
                    className={cn(
                      'flex min-w-0 flex-col items-start justify-between gap-2.5 rounded-[10px] border p-3 text-left transition-colors',
                      'border-[var(--mh-border-strong)] bg-[var(--mh-tile)] shadow-[var(--mh-tile-shadow)]',
                      'hover:border-[var(--mh-border-hover)] hover:bg-[var(--mh-tile-hover)]',
                    )}
                  >
                    <div className="w-full min-w-0">
                      <div className="truncate text-[13px] font-semibold [color:var(--mh-ink)]">
                        {site.label}
                      </div>
                      <div className="truncate text-[11px] [color:var(--mh-ink-muted)]">
                        {site.host}
                      </div>
                    </div>
                    <LatencyPill
                      mode="vpn"
                      ms={res?.ok ? res.latency_ms : null}
                      failed={failed}
                      probing={probing}
                      statusText={tr('不可达', 'Failed')}
                    />
                  </button>
                )
              })}
            </div>
          </div>

          {/* Exit IP Inspector */}
          <div className="flex flex-col justify-between gap-3 rounded-[12px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] p-3.5 lg:col-span-4">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-[12.5px] font-semibold [color:var(--mh-ink)]">
                <Globe className="h-3.5 w-3.5 [color:var(--mh-primary)]" aria-hidden="true" />
                {tr('出口 IP 归属', 'Exit IP Info')}
              </div>
              <Button
                variant="tonal"
                size="xs"
                loading={checkingIp}
                data-testid="vpn-check-ip-btn"
                icon={<RefreshCw className="h-3 w-3" aria-hidden="true" />}
                onClick={() => void handleCheckExitIp()}
              >
                {tr('检测出口 IP', 'Check Exit IP')}
              </Button>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span
                  data-testid="vpn-exit-ip-value"
                  className="truncate text-[15px] font-semibold mh-mono [color:var(--mh-ink)]"
                >
                  {displayExitIp || tr('未检测', 'Not checked')}
                </span>
                {displayExitIp && (
                  <Button
                    variant="ghost"
                    size="xs"
                    aria-label={tr('复制出口 IP', 'Copy exit IP')}
                    onClick={() => void handleCopyIp(displayExitIp)}
                    icon={
                      copiedIp ? (
                        <Check className="h-3 w-3 [color:var(--mh-success)]" aria-hidden="true" />
                      ) : (
                        <Copy className="h-3 w-3" aria-hidden="true" />
                      )
                    }
                  />
                )}
              </div>

              <div className="text-[12px] [color:var(--mh-ink-secondary)]">
                {displayExitLocation || tr('点击右侧按钮探测实时出口地理位置', 'Click Check Exit IP to inspect live egress location')}
              </div>

              {displayExitAsn && (
                <div className="truncate text-[11.5px] mh-mono [color:var(--mh-ink-muted)]">
                  {displayExitAsn}
                </div>
              )}
            </div>
          </div>
        </div>
      </Card>
    </div>
  )
}
