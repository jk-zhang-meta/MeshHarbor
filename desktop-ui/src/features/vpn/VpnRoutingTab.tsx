// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * VPN Traffic Routing & Rules Tab:
 * - Live Domain / IP Rule Tester (`desktopApi.vpn.evalRule`).
 * - Sub-tabs:
 *   1. `rules`: Add Custom Rule form + active/custom rules browser (virtualized).
 *   2. `providers`: Rule-set cards with counts, updated time, and per-item / refresh-all actions.
 *   3. `apps`: Process-based App Routing rules (`getAppRules` / `saveAppRules`).
 */
import { useCallback, useDeferredValue, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useVirtualizer } from '@tanstack/react-virtual'
import {
  AppWindow,
  Database,
  FileText,
  FlaskConical,
  Plus,
  RefreshCw,
  Trash2,
} from 'lucide-react'
import {
  desktopApi,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type LocalVpnApplyPatch,
  type LocalVpnEvalRuleResponse,
  type LocalVpnSnapshot,
  type VpnAppRule,
} from '@/platform'
import {
  Badge,
  Button,
  Card,
  EmptyState,
  Input,
  InsetGroup,
  InsetRow,
  LatencyPill,
  LoadingShell,
  SearchInput,
  SectionTitle,
  SegmentedControl,
  Select,
  Switch,
  useToast,
} from '@/design-system'
import { formatRelativeTime } from '@/lib/format'
import { useI18n } from '@/lib/i18n'

export interface VpnRoutingTabProps {
  snapshot: LocalVpnSnapshot
  applying: boolean
  onApply: (patch: LocalVpnApplyPatch, successMsg?: string) => void
}

type RoutingSubTab = 'rules' | 'providers' | 'apps'

const MATCH_TYPE_OPTIONS = [
  { value: 'DOMAIN-SUFFIX', label: 'DOMAIN-SUFFIX' },
  { value: 'DOMAIN-KEYWORD', label: 'DOMAIN-KEYWORD' },
  { value: 'DOMAIN', label: 'DOMAIN' },
  { value: 'IP-CIDR', label: 'IP-CIDR' },
] as const

function parseRuleLine(line: string): { type: string; pattern: string; policy: string } {
  const parts = line.split(',').map((s) => s.trim())
  if (parts.length >= 3) {
    return { type: parts[0] || 'RULE', pattern: parts[1] || '', policy: parts.slice(2).join(',') }
  }
  if (parts.length === 2) {
    return { type: parts[0] || 'MATCH', pattern: '—', policy: parts[1] || '' }
  }
  return { type: 'RULE', pattern: line, policy: '' }
}

function policyBadgeTone(policy: string): 'primary' | 'success' | 'error' | 'neutral' {
  const up = policy.trim().toUpperCase()
  if (up === 'DIRECT') return 'success'
  if (up === 'REJECT' || up === 'DROP') return 'error'
  if (up === 'PROXY' || policy.trim().length > 0) return 'primary'
  return 'neutral'
}

export function VpnRoutingTab({ snapshot, applying, onApply }: VpnRoutingTabProps) {
  const { tr, locale } = useI18n()
  const toast = useToast()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()
  const queryClient = useQueryClient()

  const [subTab, setSubTab] = useState<RoutingSubTab>('rules')

  // Live Rule Tester State
  const [evalInput, setEvalInput] = useState('')
  const [evalResult, setEvalResult] = useState<LocalVpnEvalRuleResponse | null>(null)
  const [evalLatencyMs, setEvalLatencyMs] = useState<number | null>(null)
  const [evaluating, setEvaluating] = useState(false)

  // Custom Rule Form State
  const [matchType, setMatchType] = useState<string>('DOMAIN-SUFFIX')
  const [patternInput, setPatternInput] = useState('')
  const [policySelect, setPolicySelect] = useState<string>('PROXY')
  const [ruleSearch, setRuleSearch] = useState('')
  const deferredRuleSearch = useDeferredValue(ruleSearch)

  // Rule Providers Refresh State
  const [refreshingProvider, setRefreshingProvider] = useState<string | null>(null)

  // App Rules Form State
  const [newAppProcess, setNewAppProcess] = useState('')
  const [newAppLabel, setNewAppLabel] = useState('')
  const [newAppAction, setNewAppAction] = useState('PROXY')

  const policyOptions = useMemo(() => {
    const base = [
      { value: 'PROXY', label: tr('PROXY (走代理)', 'PROXY') },
      { value: 'DIRECT', label: tr('DIRECT (直连)', 'DIRECT') },
      { value: 'REJECT', label: tr('REJECT (拦截)', 'REJECT') },
    ]
    const seen = new Set(base.map((b) => b.value))
    for (const g of snapshot.groups ?? []) {
      if (!seen.has(g.name)) {
        seen.add(g.name)
        base.push({ value: g.name, label: g.name })
      }
    }
    return base
  }, [snapshot.groups, tr])

  const appRulesQuery = useQuery({
    queryKey: queryKeys.vpn.appRules(epoch),
    queryFn: () => desktopApi.vpn.getAppRules(),
    enabled: subTab === 'apps',
    refetchInterval: visible && subTab === 'apps' ? 30_000 : false,
    staleTime: 10_000,
  })

  const saveAppRulesMutation = useMutation({
    mutationFn: (rules: VpnAppRule[]) => desktopApi.vpn.saveAppRules(rules),
    onSuccess: (res) => {
      queryClient.setQueryData(queryKeys.vpn.appRules(epoch), res)
      void queryClient.invalidateQueries({ queryKey: queryKeys.vpn.snapshot(epoch) })
      toast.success(tr('已更新应用分流规则', 'App routing rules saved'))
    },
    onError: (err) => {
      toast.error(
        tr(
          `保存应用规则失败：${err instanceof Error ? err.message : String(err)}`,
          `Failed to save app rules: ${err instanceof Error ? err.message : String(err)}`,
        ),
      )
    },
  })

  const handleEvalRule = useCallback(async () => {
    const q = evalInput.trim()
    if (!q) return
    setEvaluating(true)
    const startedAt = performance.now()
    try {
      const res = await desktopApi.vpn.evalRule({
        query: q,
        route_mode: snapshot.route_mode,
        active_group: snapshot.groups[0]?.name ?? null,
        adblock_enabled: Boolean(snapshot.adblock_enabled),
        template_preset: snapshot.template_preset ?? null,
        template_rules: snapshot.active_rules ?? [],
        custom_rules: snapshot.custom_rules ?? [],
      })
      setEvalResult(res)
      setEvalLatencyMs(Math.max(1, Math.round(performance.now() - startedAt)))
    } catch (err) {
      toast.error(
        tr(
          `规则匹配测试失败：${err instanceof Error ? err.message : String(err)}`,
          `Rule evaluation failed: ${err instanceof Error ? err.message : String(err)}`,
        ),
      )
    } finally {
      setEvaluating(false)
    }
  }, [evalInput, snapshot, toast, tr])

  const customRules = snapshot.custom_rules ?? []
  const activeRules = snapshot.active_rules ?? []
  const providers = snapshot.rule_providers ?? []

  const handleAddCustomRule = useCallback(() => {
    const cleanPattern = patternInput.trim()
    if (!cleanPattern) return
    const line = `${matchType},${cleanPattern},${policySelect}`
    if (customRules.includes(line)) {
      toast.info(tr('该自定义规则已存在', 'This custom rule already exists'))
      return
    }
    onApply(
      { custom_rules: [line, ...customRules] },
      tr('已添加自定义规则', 'Custom rule added'),
    )
    setPatternInput('')
  }, [customRules, matchType, onApply, patternInput, policySelect, toast, tr])

  const handleRemoveCustomRule = useCallback(
    (line: string) => {
      onApply(
        { custom_rules: customRules.filter((r) => r !== line) },
        tr('已删除自定义规则', 'Custom rule removed'),
      )
    },
    [customRules, onApply, tr],
  )

  const filteredActiveRules = useMemo(() => {
    const q = deferredRuleSearch.trim().toLowerCase()
    if (!q) return activeRules
    return activeRules.filter((r) => r.toLowerCase().includes(q))
  }, [activeRules, deferredRuleSearch])

  const [rulesScrollEl, setRulesScrollEl] = useState<HTMLDivElement | null>(null)
  const rulesVirtualizer = useVirtualizer({
    count: subTab === 'rules' ? filteredActiveRules.length : 0,
    getScrollElement: () => rulesScrollEl,
    estimateSize: () => 40,
    overscan: 8,
    initialRect: { width: 920, height: 480 },
  })

  const handleRefreshProvider = useCallback(
    async (name?: string) => {
      const key = name ?? '__all__'
      setRefreshingProvider(key)
      try {
        const updated = await desktopApi.vpn.refreshRuleProvider(name)
        queryClient.setQueryData(queryKeys.vpn.snapshot(epoch), updated)
        toast.success(
          name
            ? tr(`规则集 ${name} 已更新`, `Rule set ${name} refreshed`)
            : tr('全部规则集已刷新', 'All rule sets refreshed'),
        )
      } catch (err) {
        toast.error(
          tr(
            `更新规则集失败：${err instanceof Error ? err.message : String(err)}`,
            `Failed to refresh rule set: ${err instanceof Error ? err.message : String(err)}`,
          ),
        )
      } finally {
        setRefreshingProvider(null)
      }
    },
    [epoch, queryClient, toast, tr],
  )

  const appRules: VpnAppRule[] = appRulesQuery.data?.rules ?? snapshot.app_rules ?? []

  const handleAddAppRule = useCallback(() => {
    const proc = newAppProcess.trim()
    if (!proc) return
    const nextRule: VpnAppRule = {
      id: `app-${Date.now()}`,
      process_name: proc,
      display_name: newAppLabel.trim() || proc,
      action: newAppAction,
      enabled: true,
    }
    saveAppRulesMutation.mutate([...appRules, nextRule])
    setNewAppProcess('')
    setNewAppLabel('')
  }, [appRules, newAppAction, newAppLabel, newAppProcess, saveAppRulesMutation])

  const handleToggleAppRule = useCallback(
    (id: string, enabled: boolean) => {
      saveAppRulesMutation.mutate(appRules.map((r) => (r.id === id ? { ...r, enabled } : r)))
    },
    [appRules, saveAppRulesMutation],
  )

  const handleChangeAppRuleAction = useCallback(
    (id: string, action: string) => {
      saveAppRulesMutation.mutate(appRules.map((r) => (r.id === id ? { ...r, action } : r)))
    },
    [appRules, saveAppRulesMutation],
  )

  const handleRemoveAppRule = useCallback(
    (id: string) => {
      saveAppRulesMutation.mutate(appRules.filter((r) => r.id !== id))
    },
    [appRules, saveAppRulesMutation],
  )

  return (
    <div className="space-y-5" data-testid="vpn-routing-tab">
      {/* Live Domain / IP Rule Tester Card */}
      <Card padding="md" className="space-y-3.5" data-testid="vpn-rule-tester-card">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FlaskConical className="h-4 w-4 [color:var(--mh-primary)]" aria-hidden="true" />
            <h2 className="text-[13.5px] font-semibold [color:var(--mh-ink)]">
              {tr('实时域名 / IP 规则命中测试', 'Live Domain / IP Rule Tester')}
            </h2>
          </div>
          <Badge tone="neutral" size="xs">
            {tr('当前模式：', 'Mode: ')}
            {snapshot.route_mode.toUpperCase()}
          </Badge>
        </div>

        <form
          className="flex flex-wrap items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault()
            void handleEvalRule()
          }}
        >
          <div className="min-w-[220px] flex-1">
            <Input
              mono
              value={evalInput}
              onChange={(e) => setEvalInput(e.currentTarget.value)}
              placeholder={tr(
                '输入域名或 IP（如 api.anthropic.com、github.com、114.114.114.114）',
                'Enter domain or IP (e.g. api.anthropic.com, github.com, 1.1.1.1)',
              )}
              data-testid="vpn-rule-eval-input"
            />
          </div>
          <Button
            type="submit"
            variant="primary"
            size="md"
            loading={evaluating}
            disabled={!evalInput.trim()}
            data-testid="vpn-rule-eval-btn"
          >
            {tr('测试命中', 'Test Match')}
          </Button>
        </form>

        {evalResult && (
          <div
            data-testid="vpn-rule-eval-result"
            className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-3.5 py-2.5"
          >
            <div className="min-w-0 flex-1 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[12.5px] font-semibold mh-mono [color:var(--mh-ink)]">
                  {evalResult.query}
                </span>
                <Badge tone={policyBadgeTone(evalResult.action)} size="sm">
                  {evalResult.action}
                </Badge>
                <span className="text-[12px] [color:var(--mh-ink-muted)]">→</span>
                <Badge tone="primary" size="sm">
                  {evalResult.target}
                </Badge>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-[11.5px] [color:var(--mh-ink-muted)]">
                {evalResult.matched_rule && (
                  <span className="mh-mono [color:var(--mh-ink-secondary)]">
                    {evalResult.matched_rule}
                  </span>
                )}
                <span>· {evalResult.reason}</span>
              </div>
            </div>
            <LatencyPill mode="vpn" ms={evalLatencyMs} />
          </div>
        )}
      </Card>

      {/* Routing Sub-Tabs Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <SegmentedControl
          value={subTab}
          onChange={setSubTab}
          ariaLabel={tr('分流子视图', 'Routing sections')}
          testId="vpn-routing-subtabs"
          options={[
            {
              value: 'rules',
              label: tr('生效规则与自定义', 'Rules'),
              icon: <FileText className="h-3.5 w-3.5" aria-hidden="true" />,
              badge: (
                <Badge tone="neutral" size="xs" mono>
                  {customRules.length + activeRules.length}
                </Badge>
              ),
              testId: 'vpn-routing-tab-rules',
            },
            {
              value: 'providers',
              label: tr('规则集', 'Rule Sets'),
              icon: <Database className="h-3.5 w-3.5" aria-hidden="true" />,
              badge: (
                <Badge tone="neutral" size="xs" mono>
                  {providers.length}
                </Badge>
              ),
              testId: 'vpn-routing-tab-providers',
            },
            {
              value: 'apps',
              label: tr('应用分流', 'App Rules'),
              icon: <AppWindow className="h-3.5 w-3.5" aria-hidden="true" />,
              testId: 'vpn-routing-tab-apps',
            },
          ]}
        />
      </div>

      {/* Sub-Tab 1: Custom Rules & Active Rules */}
      {subTab === 'rules' && (
        <div className="space-y-4" data-testid="vpn-rules-panel">
          {/* Add Custom Rule Form */}
          <Card padding="md" className="space-y-3">
            <SectionTitle className="mb-0">
              {tr('添加自定义分流规则', 'Add Custom Routing Rule')}
            </SectionTitle>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-12">
              <div className="sm:col-span-3">
                <Select
                  size="sm"
                  value={matchType}
                  onChange={(e) => setMatchType(e.currentTarget.value)}
                  options={MATCH_TYPE_OPTIONS}
                  aria-label={tr('匹配类型', 'Match Type')}
                  data-testid="vpn-custom-rule-type"
                />
              </div>
              <div className="sm:col-span-5">
                <Input
                  size="sm"
                  mono
                  value={patternInput}
                  onChange={(e) => setPatternInput(e.currentTarget.value)}
                  placeholder={
                    matchType === 'IP-CIDR'
                      ? '10.0.0.0/8'
                      : tr('例如 example.com', 'e.g. example.com')
                  }
                  data-testid="vpn-custom-rule-pattern"
                />
              </div>
              <div className="sm:col-span-2">
                <Select
                  size="sm"
                  value={policySelect}
                  onChange={(e) => setPolicySelect(e.currentTarget.value)}
                  options={policyOptions}
                  aria-label={tr('分流策略', 'Policy')}
                  data-testid="vpn-custom-rule-policy"
                />
              </div>
              <div className="sm:col-span-2">
                <Button
                  variant="primary"
                  size="sm"
                  block
                  loading={applying}
                  disabled={!patternInput.trim()}
                  data-testid="vpn-add-custom-rule-btn"
                  icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                  onClick={handleAddCustomRule}
                >
                  {tr('添加', 'Add')}
                </Button>
              </div>
            </div>

            {customRules.length > 0 && (
              <div className="space-y-1.5 pt-2">
                <div className="text-[11.5px] font-medium [color:var(--mh-ink-muted)]">
                  {tr(`已配置 ${customRules.length} 条自定义规则（高优先级）`, `${customRules.length} Custom Rules (High Priority)`)}
                </div>
                <div className="divide-y divide-[var(--mh-hairline-subtle)] overflow-hidden rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)]">
                  {customRules.map((line) => {
                    const parsed = parseRuleLine(line)
                    return (
                      <div
                        key={line}
                        className="flex items-center justify-between gap-2 px-3 py-2 text-[12px]"
                      >
                        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                          <Badge tone="neutral" size="xs" mono>
                            {parsed.type}
                          </Badge>
                          <span
                            title={parsed.pattern}
                            className="truncate mh-mono [color:var(--mh-ink)]"
                          >
                            {parsed.pattern}
                          </span>
                          <Badge
                            tone={policyBadgeTone(parsed.policy)}
                            size="xs"
                            truncate
                            title={parsed.policy}
                            className="max-w-[200px]"
                          >
                            {parsed.policy}
                          </Badge>
                        </div>
                        <Button
                          variant="ghost"
                          size="xs"
                          aria-label={tr('删除规则', 'Remove rule')}
                          className="[color:var(--mh-error-ink)] hover:[background:var(--mh-tonal-error)]"
                          icon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
                          onClick={() => handleRemoveCustomRule(line)}
                        />
                      </div>
                    )
                  })}
                </div>
              </div>
            )}
          </Card>

          {/* Effective Active Rules List */}
          <Card padding="md" className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <h3 className="text-[13px] font-semibold [color:var(--mh-ink)]">
                  {tr('当前生效规则', 'Active Rules')}
                </h3>
                <Badge tone="neutral" size="xs" mono>
                  {filteredActiveRules.length}
                </Badge>
              </div>
              <SearchInput
                size="sm"
                value={ruleSearch}
                onChange={setRuleSearch}
                placeholder={tr('筛选规则…', 'Filter rules…')}
                className="w-full sm:w-[240px]"
                testId="vpn-active-rules-search"
              />
            </div>

            {filteredActiveRules.length === 0 ? (
              <EmptyState
                compact
                icon={<FileText className="h-5 w-5" aria-hidden="true" />}
                title={tr('无匹配的生效规则', 'No matching active rules')}
              />
            ) : (
              <div
                ref={setRulesScrollEl}
                className="h-[max(380px,calc(100vh-440px))] overflow-y-auto overflow-x-hidden rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-canvas)] mh-scroll"
              >
                <div
                  style={{
                    height: rulesVirtualizer.getTotalSize(),
                    position: 'relative',
                    width: '100%',
                  }}
                >
                  {rulesVirtualizer.getVirtualItems().map((vRow) => {
                    const line = filteredActiveRules[vRow.index]
                    if (!line) return null
                    const parsed = parseRuleLine(line)
                    return (
                      <div
                        key={vRow.key}
                        style={{
                          position: 'absolute',
                          top: 0,
                          left: 0,
                          width: '100%',
                          height: 40,
                          transform: `translateY(${vRow.start}px)`,
                        }}
                        className="flex items-center justify-between gap-2 border-b [border-color:var(--mh-hairline-subtle)] px-3 text-[12px]"
                      >
                        <div className="flex min-w-0 flex-1 items-center gap-2">
                          <Badge tone="neutral" size="xs" mono className="shrink-0">
                            {parsed.type}
                          </Badge>
                          <span
                            title={parsed.pattern}
                            className="min-w-0 truncate mh-mono [color:var(--mh-ink)]"
                          >
                            {parsed.pattern}
                          </span>
                        </div>
                        <Badge
                          tone={policyBadgeTone(parsed.policy)}
                          size="xs"
                          truncate
                          title={parsed.policy}
                          className="max-w-[200px] shrink-0"
                        >
                          {parsed.policy}
                        </Badge>
                      </div>
                    )
                  })}
                </div>
              </div>
            )}
          </Card>
        </div>
      )}

      {/* Sub-Tab 2: Rule Providers */}
      {subTab === 'providers' && (
        <div className="space-y-3" data-testid="vpn-providers-panel">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[12.5px] [color:var(--mh-ink-muted)]">
              {tr(
                `共加载 ${providers.length} 个规则集`,
                `${providers.length} rule sets loaded`,
              )}
            </span>
            <Button
              variant="secondary"
              size="sm"
              loading={refreshingProvider === '__all__'}
              data-testid="vpn-refresh-all-providers-btn"
              icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => void handleRefreshProvider()}
            >
              {tr('刷新全部规则集', 'Refresh All')}
            </Button>
          </div>

          {providers.length === 0 ? (
            <Card padding="lg">
              <EmptyState
                icon={<Database className="h-5 w-5" aria-hidden="true" />}
                title={tr('暂无外部规则集', 'No Rule Sets')}
                description={tr(
                  '当前模板未配置外部规则集或尚未加载完成。',
                  'No rule providers configured for the active routing template.',
                )}
              />
            </Card>
          ) : (
            <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,290px),1fr))] gap-3">
              {providers.map((p) => (
                <Card key={p.name} padding="md" className="flex flex-col justify-between gap-3">
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span
                        title={p.name}
                        className="truncate text-[13.5px] font-semibold mh-mono [color:var(--mh-ink)]"
                      >
                        {p.name}
                      </span>
                      <Badge tone="primary" size="xs" mono>
                        {p.rule_count.toLocaleString()}
                      </Badge>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge tone="neutral" size="xs">
                        {p.behavior}
                      </Badge>
                      <Badge tone="neutral" size="xs" mono>
                        {p.format}
                      </Badge>
                      <Badge tone="neutral" size="xs">
                        {p.vehicle_type}
                      </Badge>
                    </div>
                  </div>
                  <div className="flex items-center justify-between border-t [border-color:var(--mh-hairline-subtle)] pt-2.5 text-[11.5px] [color:var(--mh-ink-muted)]">
                    <span>
                      {tr('更新于 ', 'Updated ')}
                      {formatRelativeTime(p.updated_at, locale)}
                    </span>
                    <Button
                      variant="ghost"
                      size="xs"
                      loading={refreshingProvider === p.name}
                      icon={<RefreshCw className="h-3 w-3" aria-hidden="true" />}
                      onClick={() => void handleRefreshProvider(p.name)}
                    >
                      {tr('刷新', 'Refresh')}
                    </Button>
                  </div>
                </Card>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Sub-Tab 3: App Rules */}
      {subTab === 'apps' && (
        <div className="space-y-4" data-testid="vpn-app-rules-panel">
          <Card padding="md" className="space-y-3">
            <SectionTitle className="mb-0">
              {tr('添加应用进程分流规则', 'Add Application Routing Rule')}
            </SectionTitle>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-12">
              <div className="sm:col-span-4">
                <Input
                  size="sm"
                  mono
                  value={newAppProcess}
                  onChange={(e) => setNewAppProcess(e.currentTarget.value)}
                  placeholder={tr('进程名（如 Cursor.exe / curl）', 'Process name (e.g. Cursor.exe)')}
                  data-testid="vpn-app-rule-process-input"
                />
              </div>
              <div className="sm:col-span-3">
                <Input
                  size="sm"
                  value={newAppLabel}
                  onChange={(e) => setNewAppLabel(e.currentTarget.value)}
                  placeholder={tr('显示名称（可选）', 'Display name (optional)')}
                  data-testid="vpn-app-rule-label-input"
                />
              </div>
              <div className="sm:col-span-3">
                <Select
                  size="sm"
                  value={newAppAction}
                  onChange={(e) => setNewAppAction(e.currentTarget.value)}
                  options={policyOptions}
                  aria-label={tr('应用分流策略', 'App policy')}
                  data-testid="vpn-app-rule-action-select"
                />
              </div>
              <div className="sm:col-span-2">
                <Button
                  variant="primary"
                  size="sm"
                  block
                  disabled={!newAppProcess.trim()}
                  loading={saveAppRulesMutation.isPending}
                  data-testid="vpn-add-app-rule-btn"
                  icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                  onClick={handleAddAppRule}
                >
                  {tr('添加', 'Add')}
                </Button>
              </div>
            </div>
          </Card>

          {appRulesQuery.isLoading && appRules.length === 0 ? (
            <LoadingShell compact label={tr('正在加载应用规则…', 'Loading app rules…')} />
          ) : appRules.length === 0 ? (
            <Card padding="lg">
              <EmptyState
                compact
                icon={<AppWindow className="h-5 w-5" aria-hidden="true" />}
                title={tr('暂无应用分流规则', 'No Application Rules')}
                description={tr(
                  '可按进程名单独指定走代理、直连或拦截。',
                  'Route individual processes to Proxy, Direct, or Reject.',
                )}
              />
            </Card>
          ) : (
            <InsetGroup>
              {appRules.map((rule) => (
                <InsetRow
                  key={rule.id}
                  title={
                    <div className="flex flex-wrap items-center gap-2">
                      <span>{rule.display_name || rule.process_name}</span>
                      <Badge tone="neutral" size="xs" mono>
                        {rule.process_name}
                      </Badge>
                    </div>
                  }
                >
                  <div className="flex items-center gap-2">
                    <Select
                      size="sm"
                      value={rule.action}
                      onChange={(e) => handleChangeAppRuleAction(rule.id, e.currentTarget.value)}
                      options={
                        policyOptions.some((o) => o.value === rule.action)
                          ? policyOptions
                          : [...policyOptions, { value: rule.action, label: rule.action }]
                      }
                      aria-label={tr('修改应用策略', 'Change app policy')}
                      className="w-36"
                    />
                    <Switch
                      checked={rule.enabled}
                      onCheckedChange={(checked) => handleToggleAppRule(rule.id, checked)}
                      ariaLabel={tr(`启用 ${rule.process_name}`, `Enable ${rule.process_name}`)}
                    />
                    <Button
                      variant="ghost"
                      size="xs"
                      aria-label={tr('删除应用规则', 'Delete app rule')}
                      className="[color:var(--mh-error-ink)] hover:[background:var(--mh-tonal-error)]"
                      icon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
                      onClick={() => handleRemoveAppRule(rule.id)}
                    />
                  </div>
                </InsetRow>
              ))}
            </InsetGroup>
          )}
        </div>
      )}
    </div>
  )
}
