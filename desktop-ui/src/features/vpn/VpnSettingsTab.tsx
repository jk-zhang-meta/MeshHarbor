// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * VPN Proxy Settings Tab (macOS Sequoia System Settings `<InsetGroup>` layout):
 * - Network & Ports: Mixed Port, Allow LAN, LAN Sharing quick-guide box.
 * - System Proxy & TUN: System Proxy, Bypass domains, TUN Mode, TUN Stack, Strict Route, MTU.
 * - Routing & DNS: Routing Template (`listTemplates`), CN Direct, Block Ads, IPv6,
 *   Unified Delay, TCP Concurrent, Fake-IP DNS, Log Level.
 * - Immediate apply on tactile switches + explicit dirty Save Settings bar for form fields
 *   with `vpn_draft_dirty` lifecycle lease protection.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Check,
  Copy,
  Globe2,
  Layers,
  Network,
  RotateCcw,
  Save,
  Shield,
  Wifi,
} from 'lucide-react'
import {
  desktopApi,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type LocalVpnApplyPatch,
  type LocalVpnSnapshot,
  type LocalVpnTemplateItem,
} from '@/platform'
import {
  AlertBanner,
  Badge,
  Button,
  Input,
  InsetGroup,
  InsetRow,
  SectionTitle,
  Select,
  Switch,
  Textarea,
  useToast,
} from '@/design-system'
import { useI18n } from '@/lib/i18n'

export interface VpnSettingsTabProps {
  snapshot: LocalVpnSnapshot
  applying: boolean
  onApply: (patch: LocalVpnApplyPatch, successMsg?: string) => void
}

function serializeBypassList(list: readonly string[] | undefined): string {
  return (list ?? []).join('\n')
}

function parseBypassList(raw: string): string[] {
  return raw
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

export function VpnSettingsTab({ snapshot, applying, onApply }: VpnSettingsTabProps) {
  const { tr } = useI18n()
  const toast = useToast()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()

  const templatesQuery = useQuery({
    queryKey: queryKeys.vpn.templates(epoch),
    queryFn: () => desktopApi.vpn.listTemplates(),
    refetchInterval: visible ? 60_000 : false,
    staleTime: 60_000,
  })

  // Baseline values from live snapshot
  const basePort = String(snapshot.mixed_port ?? 7897)
  const baseBypass = serializeBypassList(snapshot.system_proxy_bypass)
  const baseTunStack = snapshot.tun_stack ?? 'mixed'
  const baseTunMtu = String(snapshot.tun_mtu ?? 1500)
  const baseTemplate = snapshot.template_preset ?? 'xboard'
  const baseLogLevel = snapshot.log_level ?? 'info'

  // Editable form drafts
  const [portDraft, setPortDraft] = useState(basePort)
  const [bypassDraft, setBypassDraft] = useState(baseBypass)
  const [tunStackDraft, setTunStackDraft] = useState(baseTunStack)
  const [tunMtuDraft, setTunMtuDraft] = useState(baseTunMtu)
  const [templateDraft, setTemplateDraft] = useState(baseTemplate)
  const [logLevelDraft, setLogLevelDraft] = useState(baseLogLevel)
  const [copiedLanGuide, setCopiedLanGuide] = useState(false)

  const isDirty =
    portDraft !== basePort ||
    bypassDraft !== baseBypass ||
    tunStackDraft !== baseTunStack ||
    tunMtuDraft !== baseTunMtu ||
    templateDraft !== baseTemplate ||
    logLevelDraft !== baseLogLevel

  const prevBaselineRef = useRef({
    port: basePort,
    bypass: baseBypass,
    tunStack: baseTunStack,
    tunMtu: baseTunMtu,
    template: baseTemplate,
    logLevel: baseLogLevel,
  })

  // Sync only untouched draft fields when snapshot baseline updates in the background
  useEffect(() => {
    const prev = prevBaselineRef.current
    setPortDraft((curr) => (curr === prev.port ? basePort : curr))
    setBypassDraft((curr) => (curr === prev.bypass ? baseBypass : curr))
    setTunStackDraft((curr) => (curr === prev.tunStack ? baseTunStack : curr))
    setTunMtuDraft((curr) => (curr === prev.tunMtu ? baseTunMtu : curr))
    setTemplateDraft((curr) => (curr === prev.template ? baseTemplate : curr))
    setLogLevelDraft((curr) => (curr === prev.logLevel ? baseLogLevel : curr))
    prevBaselineRef.current = {
      port: basePort,
      bypass: baseBypass,
      tunStack: baseTunStack,
      tunMtu: baseTunMtu,
      template: baseTemplate,
      logLevel: baseLogLevel,
    }
  }, [basePort, baseBypass, baseTunStack, baseTunMtu, baseTemplate, baseLogLevel])

  // Protect unsaved settings drafts via lifecycle lease
  useEffect(() => {
    desktopApi.lifecycle.setLease('vpn_draft_dirty', isDirty)
    return () => {
      desktopApi.lifecycle.setLease('vpn_draft_dirty', false)
    }
  }, [isDirty])

  const parsedPort = Number(portDraft)
  const portInvalid = !Number.isInteger(parsedPort) || parsedPort < 1024 || parsedPort > 65535

  const parsedMtu = Number(tunMtuDraft)
  const mtuInvalid = !Number.isInteger(parsedMtu) || parsedMtu < 1280 || parsedMtu > 9000

  const handleReset = useCallback(() => {
    setPortDraft(basePort)
    setBypassDraft(baseBypass)
    setTunStackDraft(baseTunStack)
    setTunMtuDraft(baseTunMtu)
    setTemplateDraft(baseTemplate)
    setLogLevelDraft(baseLogLevel)
  }, [baseBypass, baseLogLevel, basePort, baseTemplate, baseTunMtu, baseTunStack])

  const handleSaveForm = useCallback(() => {
    if (portInvalid) {
      toast.error(tr('混合端口范围必须为 1024–65535', 'Mixed port must be between 1024 and 65535'))
      return
    }
    if (mtuInvalid) {
      toast.error(tr('TUN MTU 范围必须为 1280–9000', 'TUN MTU must be between 1280 and 9000'))
      return
    }

    const patch: LocalVpnApplyPatch = {}
    if (portDraft !== basePort) patch.listen_port = parsedPort
    if (bypassDraft !== baseBypass) patch.system_proxy_bypass = parseBypassList(bypassDraft)
    if (tunStackDraft !== baseTunStack) patch.tun_stack = tunStackDraft
    if (tunMtuDraft !== baseTunMtu) patch.tun_mtu = parsedMtu
    if (templateDraft !== baseTemplate) patch.template_preset = templateDraft
    if (logLevelDraft !== baseLogLevel) patch.log_level = logLevelDraft

    onApply(patch, tr('代理设置已保存并生效', 'Proxy settings saved and applied'))
  }, [
    baseBypass,
    baseLogLevel,
    basePort,
    baseTemplate,
    baseTunMtu,
    baseTunStack,
    bypassDraft,
    logLevelDraft,
    mtuInvalid,
    onApply,
    parsedMtu,
    parsedPort,
    portDraft,
    portInvalid,
    templateDraft,
    toast,
    tr,
    tunMtuDraft,
    tunStackDraft,
  ])

  const templates: readonly LocalVpnTemplateItem[] = templatesQuery.data ?? []
  const templateOptions = useMemo(() => {
    const opts = templates.map((t) => ({ value: t.id, label: t.name }))
    if (!opts.some((o) => o.value === templateDraft)) {
      opts.unshift({ value: templateDraft, label: templateDraft })
    }
    return opts
  }, [templates, templateDraft])

  const selectedTemplateMeta = useMemo(
    () => templates.find((t) => t.id === templateDraft) ?? null,
    [templates, templateDraft],
  )

  const displayPort = portInvalid ? (snapshot.mixed_port ?? 7897) : parsedPort
  const ipv6Enabled = snapshot.ipv6_policy === 'enable' || snapshot.ipv6_policy === 'ipv6'
  const fakeIpEnabled = (snapshot.dns_enhanced_mode ?? 'fake-ip') === 'fake-ip'

  const handleCopyLanInfo = useCallback(async () => {
    const text = `HTTP/SOCKS5 Proxy Port: ${displayPort}`
    try {
      await navigator.clipboard.writeText(text)
      setCopiedLanGuide(true)
      toast.success(tr('已复制局域网代理端口信息', 'Copied LAN proxy port details'))
      window.setTimeout(() => setCopiedLanGuide(false), 1600)
    } catch {
      toast.error(tr('无法访问系统剪贴板', 'Unable to access system clipboard'))
    }
  }, [displayPort, toast, tr])

  return (
    <div className="space-y-5" data-testid="vpn-settings-tab">
      {/* Explicit Unsaved Changes Action Bar */}
      {isDirty && (
        <AlertBanner
          tone="info"
          testId="vpn-settings-dirty-bar"
          title={tr('有未保存的参数更改', 'You have unsaved configuration changes')}
          action={
            <div className="flex items-center gap-2">
              <Button
                variant="secondary"
                size="xs"
                data-testid="vpn-settings-reset-btn"
                icon={<RotateCcw className="h-3 w-3" aria-hidden="true" />}
                onClick={handleReset}
              >
                {tr('重置', 'Reset')}
              </Button>
              <Button
                variant="primary"
                size="xs"
                loading={applying}
                disabled={portInvalid || mtuInvalid}
                data-testid="vpn-settings-save-btn"
                icon={<Save className="h-3 w-3" aria-hidden="true" />}
                onClick={handleSaveForm}
              >
                {tr('保存设置', 'Save Settings')}
              </Button>
            </div>
          }
        >
          {tr('端口、绕过列表、TUN 协议栈或模板变更需点击“保存设置”后应用到代理核心。', 'Port, bypass list, TUN stack, or template edits apply when you click Save Settings.')}
        </AlertBanner>
      )}

      <div className="grid grid-cols-1 items-start gap-5 min-[1920px]:grid-cols-2">
      <div className="space-y-5">
      {/* Group 1: Network & Ports */}
      <section>
        <SectionTitle>{tr('网络与端口', 'Network & Ports')}</SectionTitle>
        <InsetGroup>
          <InsetRow
            icon={<Network className="h-4 w-4" aria-hidden="true" />}
            title={tr('本地混合监听端口 (HTTP / SOCKS5)', 'Mixed Proxy Port (HTTP / SOCKS5)')}
            description={tr('代理核心在同一端口同时提供 HTTP 与 SOCKS5 代理服务（1024–65535）。', 'Single local port serving both HTTP and SOCKS5 clients (1024–65535).')}
          >
            <Input
              type="number"
              mono
              size="sm"
              min={1024}
              max={65535}
              error={portInvalid}
              value={portDraft}
              onChange={(e) => setPortDraft(e.currentTarget.value)}
              data-testid="vpn-settings-mixed-port"
              className="w-28"
            />
          </InsetRow>

          <InsetRow
            icon={<Wifi className="h-4 w-4" aria-hidden="true" />}
            title={tr('允许局域网设备接入', 'Allow LAN Connections')}
            description={tr('监听 0.0.0.0 以允许同一 Wi-Fi 下的手机、平板或主机共享代理。', 'Bind to 0.0.0.0 so phones, tablets, or consoles on the same Wi-Fi can connect.')}
          >
            <Switch
              checked={Boolean(snapshot.allow_lan)}
              disabled={applying}
              onCheckedChange={(checked) =>
                onApply(
                  { allow_lan: checked },
                  checked
                    ? tr('已开启局域网共享', 'LAN sharing enabled')
                    : tr('已关闭局域网共享', 'LAN sharing disabled'),
                )
              }
              ariaLabel={tr('允许局域网设备接入', 'Allow LAN Connections')}
              testId="vpn-settings-allow-lan"
            />
          </InsetRow>

          {/* LAN Sharing Quick-Guide Box */}
          <div className="px-4 py-3">
            <div
              data-testid="vpn-lan-guide-box"
              className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-3.5 py-2.5"
            >
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2 text-[12px] font-semibold [color:var(--mh-ink)]">
                  <span>{tr('局域网共享接入指引', 'LAN Sharing Quick Guide')}</span>
                  <Badge tone={snapshot.allow_lan ? 'success' : 'neutral'} size="xs">
                    {snapshot.allow_lan ? tr('已开放局域网', 'LAN Active') : tr('仅本机监听', 'Local Only')}
                  </Badge>
                </div>
                <p className="text-[11.5px] leading-relaxed [color:var(--mh-ink-muted)]">
                  {tr(
                    `在同局域网设备的 Wi-Fi 手动 HTTP/SOCKS5 代理中，服务器填写本机局域网 IP，端口填写 ${displayPort}。`,
                    `On another device on the same Wi-Fi, configure manual HTTP/SOCKS5 proxy to this machine's LAN IP and port ${displayPort}.`,
                  )}
                </p>
              </div>
              <Button
                variant="secondary"
                size="xs"
                onClick={() => void handleCopyLanInfo()}
                icon={
                  copiedLanGuide ? (
                    <Check className="h-3 w-3 [color:var(--mh-success)]" aria-hidden="true" />
                  ) : (
                    <Copy className="h-3 w-3" aria-hidden="true" />
                  )
                }
              >
                {tr('复制端口', 'Copy Port')}
              </Button>
            </div>
          </div>
        </InsetGroup>
      </section>

      {/* Group 2: System Proxy & TUN */}
      <section>
        <SectionTitle>{tr('系统代理与 TUN', 'System Proxy & TUN')}</SectionTitle>
        <InsetGroup>
          <InsetRow
            icon={<Shield className="h-4 w-4" aria-hidden="true" />}
            title={tr('自动配置系统代理', 'System Proxy')}
            description={tr('启动代理核心时自动接管操作系统 HTTP/HTTPS 代理配置。', 'Automatically configure OS HTTP/HTTPS proxy settings while running.')}
          >
            <Switch
              checked={snapshot.system_proxy}
              disabled={applying}
              onCheckedChange={(checked) =>
                onApply(
                  {
                    system_proxy: checked,
                    ...(checked && !snapshot.running ? { enabled: true, gateway_mode: 'proxy' } : {}),
                  },
                  checked
                    ? tr('已开启系统代理', 'System proxy enabled')
                    : tr('已关闭系统代理', 'System proxy disabled'),
                )
              }
              ariaLabel={tr('系统代理', 'System Proxy')}
              testId="vpn-settings-system-proxy"
            />
          </InsetRow>

          <InsetRow
            stacked
            title={tr('系统代理绕过域名 / 网段', 'System Proxy Bypass List')}
            description={tr('每行或逗号分隔一条，匹配项将不经过系统代理直连访问。', 'One host or CIDR per line (or comma-separated) to bypass OS proxy.')}
          >
            <Textarea
              mono
              rows={3}
              value={bypassDraft}
              onChange={(e) => setBypassDraft(e.currentTarget.value)}
              placeholder={'localhost\n127.0.0.1\n192.168.0.0/16\n100.64.0.0/10'}
              data-testid="vpn-settings-bypass-textarea"
            />
          </InsetRow>

          <InsetRow
            title={tr('启用 TUN 虚拟网卡模式', 'TUN Virtual Network Interface')}
            description={tr('在网络层透明接管不支持系统代理的命令行工具与应用流量。', 'Transparently capture traffic from CLI tools and apps that ignore OS proxy settings.')}
          >
            <Switch
              checked={snapshot.tun_enabled}
              disabled={applying}
              onCheckedChange={(checked) =>
                onApply(
                  checked
                    ? { enabled: true, gateway_mode: 'tun' }
                    : { gateway_mode: snapshot.running ? 'proxy' : 'off' },
                  checked
                    ? tr('已启用 TUN 模式', 'TUN mode enabled')
                    : tr('已关闭 TUN 模式', 'TUN mode disabled'),
                )
              }
              ariaLabel={tr('启用 TUN 虚拟网卡模式', 'Enable TUN Mode')}
              testId="vpn-settings-tun-enabled"
            />
          </InsetRow>

          <InsetRow
            title={tr('TUN 协议栈', 'TUN Stack')}
            description={tr('mixed 兼顾性能与兼容性；system 吞吐最高；gvisor 隔离性更好。', 'mixed balances speed and stability; system maximizes throughput; gvisor isolates TCP.')}
          >
            <Select
              size="sm"
              value={tunStackDraft}
              onChange={(e) => setTunStackDraft(e.currentTarget.value)}
              aria-label={tr('TUN 协议栈', 'TUN Stack')}
              data-testid="vpn-settings-tun-stack"
              className="w-36"
              options={[
                { value: 'mixed', label: 'mixed' },
                { value: 'system', label: 'system' },
                { value: 'gvisor', label: 'gvisor' },
              ]}
            />
          </InsetRow>

          <InsetRow
            title={tr('严格路由 (Strict Route)', 'Strict Route')}
            description={tr('启用时阻止本地网络泄露，确保所有目标流量按分流表处理。', 'Prevents DNS/traffic leaks by enforcing strict routing table rules.')}
          >
            <Switch
              checked={Boolean(snapshot.tun_strict_route)}
              disabled={applying}
              onCheckedChange={(checked) =>
                onApply(
                  { tun_strict_route: checked },
                  checked
                    ? tr('已开启严格路由', 'Strict route enabled')
                    : tr('已关闭严格路由', 'Strict route disabled'),
                )
              }
              ariaLabel={tr('严格路由', 'Strict Route')}
              testId="vpn-settings-tun-strict"
            />
          </InsetRow>

          <InsetRow
            title={tr('TUN 接口 MTU', 'TUN Interface MTU')}
            description={tr('默认 1500；若遇到特定网络分片问题可下调至 1400 或 1280。', 'Default 1500; lower to 1400 or 1280 if experiencing fragmentation.')}
          >
            <Input
              type="number"
              mono
              size="sm"
              min={1280}
              max={9000}
              error={mtuInvalid}
              value={tunMtuDraft}
              onChange={(e) => setTunMtuDraft(e.currentTarget.value)}
              data-testid="vpn-settings-tun-mtu"
              className="w-28"
            />
          </InsetRow>
        </InsetGroup>
      </section>
      </div>

      {/* Group 3: Routing & DNS */}
      <section>
        <SectionTitle>{tr('路由与 DNS', 'Routing & DNS')}</SectionTitle>
        <InsetGroup>
          <InsetRow
            icon={<Layers className="h-4 w-4" aria-hidden="true" />}
            title={tr('分流规则模板', 'Routing Template')}
            description={
              selectedTemplateMeta?.description
                ? `${selectedTemplateMeta.description}${
                    selectedTemplateMeta.rule_count
                      ? ` · ${selectedTemplateMeta.rule_count.toLocaleString()} ${tr('条规则', 'rules')}`
                      : ''
                  }`
                : tr('控制策略组结构与默认国内外分流策略。', 'Defines proxy group topology and default traffic split behavior.')
            }
          >
            <Select
              size="sm"
              value={templateDraft}
              onChange={(e) => setTemplateDraft(e.currentTarget.value)}
              options={templateOptions}
              aria-label={tr('分流规则模板', 'Routing Template')}
              data-testid="vpn-settings-template"
              className="w-52"
            />
          </InsetRow>

          <InsetRow
            icon={<Globe2 className="h-4 w-4" aria-hidden="true" />}
            title={tr('中国大陆直连绕过', 'CN Direct Bypass')}
            description={tr('国内网站与 IP 段自动直连，降低延迟并节省代理流量。', 'Route China mainland domains and IPs directly for lower latency.')}
          >
            <Switch
              checked={Boolean(snapshot.cn_bypass)}
              disabled={applying}
              onCheckedChange={(checked) =>
                onApply(
                  { cn_bypass: checked },
                  checked
                    ? tr('已开启国内直连绕过', 'CN direct bypass enabled')
                    : tr('已关闭国内直连绕过', 'CN direct bypass disabled'),
                )
              }
              ariaLabel={tr('中国大陆直连绕过', 'CN Direct Bypass')}
              testId="vpn-settings-cn-bypass"
            />
          </InsetRow>

          <InsetRow
            title={tr('广告与追踪拦截', 'Block Ads & Trackers')}
            description={tr('启用内置广告过滤规则集以屏蔽常见弹窗与遥测域名。', 'Block common ad networks and tracker domains automatically.')}
          >
            <Switch
              checked={Boolean(snapshot.adblock_enabled)}
              disabled={applying}
              onCheckedChange={(checked) =>
                onApply(
                  { adblock_enabled: checked },
                  checked
                    ? tr('已开启广告拦截', 'Ad blocking enabled')
                    : tr('已关闭广告拦截', 'Ad blocking disabled'),
                )
              }
              ariaLabel={tr('广告与追踪拦截', 'Block Ads')}
              testId="vpn-settings-adblock"
            />
          </InsetRow>

          <InsetRow
            title={tr('启用 IPv6 流量支持', 'Enable IPv6')}
            description={tr('允许代理核心解析与转发 IPv6 请求；关闭时优先使用 IPv4。', 'Allow IPv6 DNS resolution and forwarding; defaults to IPv4 preference when off.')}
          >
            <Switch
              checked={ipv6Enabled}
              disabled={applying}
              onCheckedChange={(checked) =>
                onApply(
                  { ipv6_policy: checked ? 'enable' : 'prefer_ipv4' },
                  checked ? tr('已启用 IPv6', 'IPv6 enabled') : tr('已切换为 IPv4 优先', 'IPv4 preferred'),
                )
              }
              ariaLabel={tr('启用 IPv6', 'Enable IPv6')}
              testId="vpn-settings-ipv6"
            />
          </InsetRow>

          <InsetRow
            title={tr('统一测速延迟 (Unified Delay)', 'Unified Delay')}
            description={tr('剔除首次握手开销，使不同协议节点的测速延迟更具可比性。', 'Normalizes handshake overhead for fairer latency comparisons across protocols.')}
          >
            <Switch
              checked={Boolean(snapshot.unified_delay)}
              disabled={applying}
              onCheckedChange={(checked) =>
                onApply(
                  { unified_delay: checked },
                  checked
                    ? tr('已开启统一延迟测速', 'Unified delay enabled')
                    : tr('已关闭统一延迟测速', 'Unified delay disabled'),
                )
              }
              ariaLabel={tr('统一测速延迟', 'Unified Delay')}
              testId="vpn-settings-unified-delay"
            />
          </InsetRow>

          <InsetRow
            title={tr('TCP 并发连接', 'TCP Concurrent')}
            description={tr('对多 IP 解析结果并行建连并优先使用最快响应链路。', 'Connect to resolved IP addresses concurrently and pick the fastest path.')}
          >
            <Switch
              checked={Boolean(snapshot.tcp_concurrent)}
              disabled={applying}
              onCheckedChange={(checked) =>
                onApply(
                  { tcp_concurrent: checked },
                  checked
                    ? tr('已开启 TCP 并发连接', 'TCP concurrent enabled')
                    : tr('已关闭 TCP 并发连接', 'TCP concurrent disabled'),
                )
              }
              ariaLabel={tr('TCP 并发连接', 'TCP Concurrent')}
              testId="vpn-settings-tcp-concurrent"
            />
          </InsetRow>

          <InsetRow
            title={tr('Fake-IP 增强 DNS', 'Fake-IP Enhanced DNS')}
            description={tr('加速域名解析并减少 DNS 污染；关闭将回退为常规解析模式。', 'Accelerates DNS lookups and prevents DNS poisoning in TUN mode.')}
          >
            <Switch
              checked={fakeIpEnabled}
              disabled={applying}
              onCheckedChange={(checked) =>
                onApply(
                  { dns_enhanced_mode: checked ? 'fake-ip' : 'redir-host' },
                  checked
                    ? tr('已启用 Fake-IP DNS', 'Fake-IP DNS enabled')
                    : tr('已切换为常规 DNS 模式', 'Switched to standard DNS mode'),
                )
              }
              ariaLabel={tr('Fake-IP 增强 DNS', 'Fake-IP DNS')}
              testId="vpn-settings-fake-ip"
            />
          </InsetRow>

          <InsetRow
            title={tr('运行日志级别', 'Log Level')}
            description={tr('排障时可临时切为 info 或 debug，日常使用建议 warning。', 'Switch to info or debug when troubleshooting; warning is recommended daily.')}
          >
            <Select
              size="sm"
              value={logLevelDraft}
              onChange={(e) => setLogLevelDraft(e.currentTarget.value)}
              aria-label={tr('运行日志级别', 'Log Level')}
              data-testid="vpn-settings-log-level"
              className="w-36"
              options={[
                { value: 'silent', label: tr('静默 (silent)', 'Silent') },
                { value: 'error', label: tr('错误 (error)', 'Error') },
                { value: 'warning', label: tr('警告 (warning)', 'Warning') },
                { value: 'info', label: tr('信息 (info)', 'Info') },
                { value: 'debug', label: tr('调试 (debug)', 'Debug') },
              ]}
            />
          </InsetRow>
        </InsetGroup>
      </section>
      </div>

      {/* Bottom Save Button Mirror when Dirty */}
      {isDirty && (
        <div className="flex items-center justify-end gap-2 pt-1">
          <Button variant="secondary" size="sm" onClick={handleReset}>
            {tr('放弃更改', 'Discard')}
          </Button>
          <Button
            variant="primary"
            size="sm"
            loading={applying}
            disabled={portInvalid || mtuInvalid}
            onClick={handleSaveForm}
            icon={<Save className="h-3.5 w-3.5" aria-hidden="true" />}
          >
            {tr('保存设置', 'Save Settings')}
          </Button>
        </div>
      )}
    </div>
  )
}
