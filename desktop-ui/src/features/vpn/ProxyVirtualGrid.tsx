// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * High-performance virtualized Proxy Node Grid (`ProxyVirtualGrid`):
 * - Responsive column calculation via `ResizeObserver` (2 cols narrow, 3-4 cols @ 1440px).
 * - Virtualized rows via `@tanstack/react-virtual` for 1,000+ nodes at 60 FPS.
 * - Unmistakable bordered `.pvg-tile` cards over a recessed `--mh-canvas` surface,
 *   selected ring + circular checkmark (`✓`), and zero-false-red `<LatencyPill mode="vpn" />`.
 * - Deferred search (`useDeferredValue`), sorting, hide-unavailable filter,
 *   expand/collapse all groups, and per-group latency probing.
 */
import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from 'react'
import { useVirtualizer } from '@tanstack/react-virtual'
import {
  ChevronDown,
  ChevronRight,
  ChevronsDownUp,
  ChevronsUpDown,
  Layers,
  Lock,
  Radio,
  Zap,
} from 'lucide-react'
import type { LocalVpnProxyGroup, LocalVpnProxyNode, LocalVpnSnapshot } from '@/platform'
import {
  Badge,
  Button,
  Card,
  Checkbox,
  EmptyState,
  LatencyPill,
  SearchInput,
  SegmentedControl,
  useToast,
} from '@/design-system'
import { useI18n } from '@/lib/i18n'
import { cn } from '@/lib/cn'

export type ProxySortMode = 'default' | 'latency' | 'name'
export type ProxyColumnMode = '1' | '2' | '3' | '4' | 'auto'
export type ProxyGroupColumnMode = '1' | '2' | '3' | 'auto'

const PROXY_COLS_STORAGE_KEY = 'mh.vpn.proxyColumns'
const PROXY_GROUP_COLS_STORAGE_KEY = 'mh.vpn.proxyGroupColumns'
const DEFAULT_PROXY_COLUMN_MODE: ProxyColumnMode = '2'
const DEFAULT_PROXY_GROUP_COLUMN_MODE: ProxyGroupColumnMode = '2'

function readSavedColumnMode(): ProxyColumnMode {
  if (typeof window === 'undefined') return DEFAULT_PROXY_COLUMN_MODE
  try {
    const raw = window.localStorage.getItem(PROXY_COLS_STORAGE_KEY)
    if (raw === '1' || raw === '2' || raw === '3' || raw === '4' || raw === 'auto') {
      return raw
    }
  } catch {
    /* ignore storage errors */
  }
  return DEFAULT_PROXY_COLUMN_MODE
}

function readSavedGroupColumnMode(): ProxyGroupColumnMode {
  if (typeof window === 'undefined') return DEFAULT_PROXY_GROUP_COLUMN_MODE
  try {
    const raw = window.localStorage.getItem(PROXY_GROUP_COLS_STORAGE_KEY)
    if (raw === '1' || raw === '2' || raw === '3' || raw === 'auto') {
      return raw
    }
  } catch {
    /* ignore storage errors */
  }
  return DEFAULT_PROXY_GROUP_COLUMN_MODE
}

function computeGroupColumns(outerWidth: number, mode: ProxyGroupColumnMode): number {
  // Always gracefully fall back to 1 column on narrow windows so cards stay readable.
  if (outerWidth < 1040) return 1
  if (mode === 'auto') {
    return Math.max(1, Math.min(4, Math.floor((outerWidth + 14) / 620)))
  }
  const requested = Number.parseInt(mode, 10)
  const maxSafe = outerWidth < 1560 ? 2 : 3
  return Math.max(1, Math.min(requested, maxSafe))
}

export interface ProxyVirtualGridProps {
  snapshot: LocalVpnSnapshot
  onSelectMember: (group: string, member: string) => Promise<void>
  onProbeGroup: (group: string) => Promise<void>
  onProbeAllGroups?: () => Promise<void>
  probingGroups: ReadonlySet<string>
  probingAll?: boolean
  onOpenSubscriptions?: () => void
}

const TILE_HEIGHT = 76
const ROW_GAP = 10
const ROW_ESTIMATE = TILE_HEIGHT + ROW_GAP

function computeColumns(width: number, mode: ProxyColumnMode): number {
  const maxSafe = width < 460 ? 1 : width < 680 ? 2 : width < 960 ? 3 : width < 1380 ? 4 : 10
  if (mode === 'auto') {
    return Math.max(1, Math.min(10, Math.floor((width + 10) / 310)))
  }
  const requested = Number.parseInt(mode, 10)
  return Math.max(1, Math.min(requested, maxSafe))
}

function isUdpCapableProtocol(proto?: string | null): boolean {
  if (!proto) return false
  const p = proto.trim().toLowerCase()
  return (
    p === 'hy2' ||
    p === 'hysteria2' ||
    p === 'hysteria' ||
    p === 'vless' ||
    p === 'vmess' ||
    p === 'trojan' ||
    p === 'anytls' ||
    p === 'ss2022' ||
    p === 'ss' ||
    p === 'shadowsocks' ||
    p === 'tuic' ||
    p === 'wireguard'
  )
}

function formatGroupTypeLabel(type: string, tr: (zh: string, en: string) => string): string {
  switch (type) {
    case 'Selector':
      return tr('手动选择', 'Manual')
    case 'URLTest':
      return tr('自动优选', 'Auto Fastest')
    case 'Fallback':
      return tr('故障转移', 'Fallback')
    case 'LoadBalance':
      return tr('负载均衡', 'Load Balance')
    default:
      return type || tr('分组', 'Group')
  }
}

function isUnavailableNode(node: LocalVpnProxyNode | undefined): boolean {
  if (!node) return false
  if (node.alive === false) return true
  if (typeof node.delay_ms === 'number' && node.delay_ms <= 0) return true
  return false
}

interface GroupVirtualSectionProps {
  group: LocalVpnProxyGroup
  groupIndex: number
  nodes: Record<string, LocalVpnProxyNode>
  groupNamesSet: ReadonlySet<string>
  expanded: boolean
  onToggleExpand: () => void
  searchQuery: string
  sortMode: ProxySortMode
  columnMode: ProxyColumnMode
  maxCanvasHeight: number
  hideUnavailable: boolean
  optimisticMember?: string
  probing: boolean
  onSelectMember: (member: string) => void
  onProbe: () => void
  sectionRef?: (el: HTMLDivElement | null) => void
}

function GroupVirtualSection({
  group,
  groupIndex,
  nodes,
  groupNamesSet,
  expanded,
  onToggleExpand,
  searchQuery,
  sortMode,
  columnMode,
  maxCanvasHeight,
  hideUnavailable,
  optimisticMember,
  probing,
  onSelectMember,
  onProbe,
  sectionRef,
}: GroupVirtualSectionProps) {
  const { tr } = useI18n()
  const [scrollEl, setScrollEl] = useState<HTMLDivElement | null>(null)
  const [containerWidth, setContainerWidth] = useState(960)

  const activeMember = optimisticMember ?? group.now
  const isEditable = group.editable !== false
  const activeNode = nodes[activeMember]

  useEffect(() => {
    if (!expanded || !scrollEl) return
    const update = () => {
      const w = Math.floor(scrollEl.getBoundingClientRect().width)
      if (w > 0) setContainerWidth(w)
    }
    update()
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(update)
    ro.observe(scrollEl)
    return () => ro.disconnect()
  }, [expanded, scrollEl])

  const filteredMembers = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    const base = group.all.filter((memberName) => {
      const node = nodes[memberName]
      if (hideUnavailable && isUnavailableNode(node) && memberName !== activeMember) {
        return false
      }
      if (!q) return true
      const proto = (node?.protocol ?? node?.type ?? '').toLowerCase()
      const region = (node?.region ?? '').toLowerCase()
      return (
        memberName.toLowerCase().includes(q) ||
        proto.includes(q) ||
        region.includes(q)
      )
    })

    if (sortMode === 'default') return base

    return [...base].sort((a, b) => {
      if (sortMode === 'name') {
        return a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' })
      }
      const na = nodes[a]
      const nb = nodes[b]
      const da = typeof na?.delay_ms === 'number' && na.delay_ms > 0 ? na.delay_ms : Number.POSITIVE_INFINITY
      const db = typeof nb?.delay_ms === 'number' && nb.delay_ms > 0 ? nb.delay_ms : Number.POSITIVE_INFINITY
      if (da !== db) return da - db
      return a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' })
    })
  }, [group.all, nodes, searchQuery, hideUnavailable, sortMode, activeMember])

  const columns = computeColumns(containerWidth, columnMode)
  const rowCount = Math.ceil(filteredMembers.length / columns)

  const virtualizer = useVirtualizer({
    count: expanded ? rowCount : 0,
    getScrollElement: () => scrollEl,
    estimateSize: () => ROW_ESTIMATE,
    overscan: 4,
    initialRect: { width: 960, height: maxCanvasHeight },
  })

  const virtualRows = virtualizer.getVirtualItems()
  const totalHeight = virtualizer.getTotalSize()
  const contentHeight = rowCount > 0 ? Math.max(0, totalHeight - ROW_GAP) : 0
  const viewportHeight = Math.min(maxCanvasHeight, Math.max(102, contentHeight + 26))

  return (
    <Card
      ref={sectionRef}
      padding="none"
      className="overflow-hidden"
      data-testid={`vpn-proxy-group-${groupIndex}`}
    >
      {/* Accordion Header */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 px-4 py-3">
        <button
          type="button"
          onClick={onToggleExpand}
          aria-expanded={expanded}
          data-testid={`vpn-proxy-group-toggle-${groupIndex}`}
          className="flex min-w-0 flex-1 items-center gap-2.5 text-left"
        >
          <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-[7px] [background:var(--mh-tonal-neutral)] [color:var(--mh-ink-secondary)]">
            {expanded ? (
              <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
            )}
          </span>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="truncate text-[14px] font-semibold [color:var(--mh-ink)]">
                {group.name}
              </span>
              <Badge tone="neutral" size="xs">
                {formatGroupTypeLabel(group.type, tr)}
              </Badge>
              {!isEditable && (
                <Badge tone="neutral" size="xs">
                  <Lock className="h-2.5 w-2.5" aria-hidden="true" />
                  {tr('自动', 'Auto')}
                </Badge>
              )}
              <span className="text-[11.5px] mh-tabular [color:var(--mh-ink-muted)]">
                {filteredMembers.length === group.all.length
                  ? `${group.all.length} ${tr('个节点', 'nodes')}`
                  : `${filteredMembers.length} / ${group.all.length}`}
              </span>
            </div>
            <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[12px] [color:var(--mh-ink-muted)]">
              <span className="truncate">
                {tr('当前：', 'Current: ')}
                <span className="font-medium [color:var(--mh-ink-secondary)]">{activeMember}</span>
              </span>
              {group.exit_region && (
                <Badge tone="primary" size="xs">
                  {group.exit_region}
                </Badge>
              )}
            </div>
          </div>
        </button>

        <div className="flex shrink-0 items-center gap-2">
          <LatencyPill
            mode="vpn"
            ms={activeNode?.delay_ms}
            failed={isUnavailableNode(activeNode)}
            statusText={tr('超时', 'Timeout')}
            probing={probing}
          />
          <Button
            variant="secondary"
            size="xs"
            loading={probing}
            data-testid={`vpn-probe-group-${groupIndex}`}
            icon={<Zap className="h-3 w-3" aria-hidden="true" />}
            onClick={onProbe}
          >
            {tr('测速', 'Test Group')}
          </Button>
        </div>
      </div>

      {/* Virtualized Recessed Canvas Node Grid */}
      {expanded && (
        <div className="border-t [border-color:var(--mh-hairline)] p-3">
          {filteredMembers.length === 0 ? (
            <EmptyState
              compact
              icon={<Radio className="h-5 w-5" aria-hidden="true" />}
              title={tr('没有匹配的代理节点', 'No matching proxy nodes')}
              description={tr(
                '请尝试清空搜索关键词或取消勾选“隐藏超时节点”。',
                'Try clearing your search query or unchecking "Hide Unavailable".',
              )}
            />
          ) : (
            <div
              ref={setScrollEl}
              style={{ height: viewportHeight }}
              data-testid={`vpn-proxy-canvas-${groupIndex}`}
              className="overflow-y-auto overflow-x-hidden rounded-[12px] border border-[var(--mh-hairline)] bg-[var(--mh-canvas)] p-3 mh-scroll"
            >
              <div
                style={{
                  height: contentHeight,
                  position: 'relative',
                  width: '100%',
                }}
              >
                {virtualRows.map((vRow) => {
                  const startIdx = vRow.index * columns
                  const rowItems = filteredMembers.slice(startIdx, startIdx + columns)
                  return (
                    <div
                      key={vRow.key}
                      style={{
                        position: 'absolute',
                        top: 0,
                        left: 0,
                        width: '100%',
                        height: TILE_HEIGHT,
                        transform: `translateY(${vRow.start}px)`,
                        gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))`,
                      }}
                      className="grid gap-2.5"
                    >
                      {rowItems.map((memberName) => {
                        const node = nodes[memberName]
                        const selected = memberName === activeMember
                        const isNestedGroup = groupNamesSet.has(memberName)
                        const proto =
                          node?.protocol ??
                          node?.type ??
                          (isNestedGroup ? tr('策略组', 'Group') : memberName === 'DIRECT' ? 'DIRECT' : 'PROXY')
                        const showUdp = isUdpCapableProtocol(proto)
                        const mult = node?.multiplier && node.multiplier !== '1x' ? node.multiplier : null
                        const timedOut = isUnavailableNode(node)

                        return (
                          <button
                            key={memberName}
                            type="button"
                            onClick={() => onSelectMember(memberName)}
                            aria-pressed={selected}
                            data-selected={selected ? 'true' : 'false'}
                            data-node-name={memberName}
                            title={memberName}
                            className={cn(
                              'pvg-tile group flex h-[76px] min-w-0 flex-col justify-between px-3 py-2.5 text-left transition-[border-color,background-color,box-shadow] duration-150',
                              selected
                                ? 'rounded-[10px] border border-[var(--mh-primary)] bg-[var(--mh-tonal-primary)] shadow-[var(--mh-tile-shadow)] ring-1 ring-[var(--mh-primary)]/30'
                                : 'rounded-[10px] border border-[var(--mh-border-strong)] bg-[var(--mh-tile)] shadow-[var(--mh-tile-shadow)] hover:border-[var(--mh-border-hover)] hover:bg-[var(--mh-tile-hover)]',
                              !isEditable && 'cursor-default',
                            )}
                          >
                            {/* Top Row: Node Name + Circular Checkmark */}
                            <div className="flex w-full items-center justify-between gap-2">
                              <span
                                className={cn(
                                  'min-w-0 flex-1 truncate text-[12.5px] leading-snug',
                                  selected
                                    ? 'font-semibold [color:var(--mh-primary-ink)]'
                                    : 'font-medium [color:var(--mh-ink)]',
                                )}
                              >
                                {memberName}
                              </span>
                              {selected && (
                                <span
                                  aria-label={tr('已选中', 'Selected')}
                                  className="inline-flex h-[18px] w-[18px] shrink-0 items-center justify-center rounded-full bg-[var(--mh-primary)] text-[11px] font-bold leading-none text-white shadow-xs"
                                >
                                  ✓
                                </span>
                              )}
                            </div>

                            {/* Bottom Row: Protocol / UDP / Multiplier + LatencyPill */}
                            <div className="flex w-full min-w-0 items-center justify-between gap-1.5">
                              <div className="flex min-w-0 flex-1 items-center gap-1 overflow-hidden">
                                <Badge
                                  tone={selected ? 'primary' : 'neutral'}
                                  size="xs"
                                  truncate
                                  title={proto}
                                >
                                  {proto}
                                </Badge>
                                {showUdp && (
                                  <span className="inline-flex shrink-0 items-center rounded-[4px] border border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)] px-1 py-[1px] text-[9.5px] font-semibold tracking-tight [color:var(--mh-ink-muted)]">
                                    UDP
                                  </span>
                                )}
                                {mult && (
                                  <span className="shrink-0 text-[10px] font-medium mh-mono [color:var(--mh-warning-ink)]">
                                    {mult}
                                  </span>
                                )}
                              </div>
                              <LatencyPill
                                mode="vpn"
                                ms={node?.delay_ms}
                                failed={timedOut}
                                statusText={tr('超时', 'Timeout')}
                                probing={probing}
                                className="shrink-0"
                              />
                            </div>
                          </button>
                        )
                      })}
                    </div>
                  )
                })}
              </div>
            </div>
          )}
        </div>
      )}
    </Card>
  )
}

export function ProxyVirtualGrid({
  snapshot,
  onSelectMember,
  onProbeGroup,
  onProbeAllGroups,
  probingGroups,
  probingAll = false,
  onOpenSubscriptions,
}: ProxyVirtualGridProps) {
  const { tr } = useI18n()
  const toast = useToast()

  const groups = snapshot.groups ?? []
  const groupNamesSet = useMemo(() => new Set(groups.map((g) => g.name)), [groups])

  const [searchInput, setSearchInput] = useState('')
  const deferredSearch = useDeferredValue(searchInput)
  const [sortMode, setSortMode] = useState<ProxySortMode>('default')
  const [groupColumnMode, setGroupColumnMode] = useState<ProxyGroupColumnMode>(
    readSavedGroupColumnMode,
  )
  const [columnMode, setColumnMode] = useState<ProxyColumnMode>(readSavedColumnMode)
  const [hideUnavailable, setHideUnavailable] = useState(false)
  const [optimisticMap, setOptimisticMap] = useState<Record<string, string>>({})
  const [groupsGridEl, setGroupsGridEl] = useState<HTMLDivElement | null>(null)
  const [outerGridWidth, setOuterGridWidth] = useState<number>(() =>
    typeof window !== 'undefined' ? Math.max(320, window.innerWidth - 260) : 1180,
  )
  const [windowHeight, setWindowHeight] = useState<number>(() =>
    typeof window !== 'undefined' ? window.innerHeight : 900,
  )
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>(() => {
    const init: Record<string, boolean> = {}
    if (groups[0]?.name) init[groups[0].name] = true
    if (groups[1]?.name && readSavedGroupColumnMode() !== '1') init[groups[1].name] = true
    return init
  })

  const handleGroupColumnModeChange = useCallback((next: ProxyGroupColumnMode) => {
    setGroupColumnMode(next)
    try {
      window.localStorage.setItem(PROXY_GROUP_COLS_STORAGE_KEY, next)
    } catch {
      /* ignore storage errors */
    }
  }, [])

  const handleColumnModeChange = useCallback((next: ProxyColumnMode) => {
    setColumnMode(next)
    try {
      window.localStorage.setItem(PROXY_COLS_STORAGE_KEY, next)
    } catch {
      /* ignore storage errors */
    }
  }, [])

  useEffect(() => {
    if (!groupsGridEl) return
    const update = () => {
      const w = Math.floor(groupsGridEl.getBoundingClientRect().width)
      if (w > 0) setOuterGridWidth(w)
    }
    update()
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(update)
    ro.observe(groupsGridEl)
    return () => ro.disconnect()
  }, [groupsGridEl])

  useEffect(() => {
    if (typeof window === 'undefined') return
    const onResize = () => setWindowHeight(window.innerHeight)
    window.addEventListener('resize', onResize)
    return () => window.removeEventListener('resize', onResize)
  }, [])

  const effectiveGroupCols = computeGroupColumns(outerGridWidth, groupColumnMode)
  const activeGroupCols = Math.max(1, Math.min(effectiveGroupCols, Math.max(1, groups.length)))
  const groupColumns = useMemo(() => {
    const cols: Array<Array<{ group: LocalVpnProxyGroup; index: number }>> = Array.from(
      { length: activeGroupCols },
      () => [],
    )
    groups.forEach((group, index) => {
      cols[index % activeGroupCols]!.push({ group, index })
    })
    return cols
  }, [groups, activeGroupCols])
  const maxCanvasHeight = useMemo(
    () => Math.max(460, windowHeight - 310),
    [windowHeight],
  )

  const sectionRefs = useRef<Record<string, HTMLDivElement | null>>({})

  // Ensure primary group(s) open automatically once snapshot groups arrive
  useEffect(() => {
    if (groups.length === 0) return
    setExpandedGroups((prev) => {
      if (Object.keys(prev).length > 0) return prev
      const next: Record<string, boolean> = { [groups[0]!.name]: true }
      if (groups[1]?.name && groupColumnMode !== '1') next[groups[1].name] = true
      return next
    })
  }, [groups, groupColumnMode])

  const toggleGroup = useCallback((name: string) => {
    setExpandedGroups((prev) => ({ ...prev, [name]: !prev[name] }))
  }, [])

  const expandAll = useCallback(() => {
    const next: Record<string, boolean> = {}
    for (const g of groups) next[g.name] = true
    setExpandedGroups(next)
  }, [groups])

  const collapseAll = useCallback(() => {
    const next: Record<string, boolean> = {}
    for (const g of groups) next[g.name] = false
    setExpandedGroups(next)
  }, [groups])

  const jumpToGroup = useCallback((name: string) => {
    setExpandedGroups((prev) => ({ ...prev, [name]: true }))
    window.requestAnimationFrame(() => {
      sectionRefs.current[name]?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
    })
  }, [])

  const handleSelect = useCallback(
    async (group: LocalVpnProxyGroup, memberName: string) => {
      if (group.editable === false) {
        toast.info(
          tr(
            '该分组由系统自动优选最低延迟节点，无需手动切换。',
            'This group automatically selects the fastest node.',
          ),
        )
        return
      }
      const prevMember = group.now
      setOptimisticMap((prev) => ({ ...prev, [group.name]: memberName }))
      try {
        await onSelectMember(group.name, memberName)
      } catch {
        setOptimisticMap((prev) => ({ ...prev, [group.name]: prevMember }))
      } finally {
        setOptimisticMap((prev) => {
          const copy = { ...prev }
          delete copy[group.name]
          return copy
        })
      }
    },
    [onSelectMember, toast, tr],
  )

  if (groups.length === 0) {
    return (
      <Card padding="lg" data-testid="vpn-proxy-empty">
        <EmptyState
          icon={<Layers className="h-5 w-5" aria-hidden="true" />}
          title={tr('尚未加载代理节点分组', 'No Proxy Groups Loaded')}
          description={tr(
            '请先前往“订阅配置”同步或导入订阅，完成后即可在此选择与测速节点。',
            'Open Subscriptions to sync or import a profile, then select and test nodes here.',
          )}
          action={
            onOpenSubscriptions ? (
              <Button variant="primary" size="sm" onClick={onOpenSubscriptions}>
                {tr('前往订阅配置', 'Open Subscriptions')}
              </Button>
            ) : undefined
          }
        />
      </Card>
    )
  }

  return (
    <div className="space-y-3.5" data-testid="vpn-proxy-virtual-grid">
      {/* Quick Group Jump Bar */}
      <div className="flex flex-wrap items-center gap-1.5">
        {groups.map((g) => {
          const isOpen = Boolean(expandedGroups[g.name])
          return (
            <button
              key={g.name}
              type="button"
              onClick={() => jumpToGroup(g.name)}
              className={cn(
                'inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-[12px] font-medium transition-colors',
                isOpen
                  ? 'border-[var(--mh-primary)] bg-[var(--mh-tonal-primary)] [color:var(--mh-primary-ink)]'
                  : 'border-[var(--mh-hairline)] bg-[var(--mh-surface)] [color:var(--mh-ink-secondary)] hover:border-[var(--mh-border-strong)] hover:[color:var(--mh-ink)]',
              )}
            >
              <span>{g.name}</span>
              <span className="text-[11px] opacity-75 mh-tabular">{g.all.length}</span>
            </button>
          )
        })}
      </div>

      {/* Filter, Sort & Accordion Controls Toolbar */}
      <Card padding="sm" className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex min-w-[200px] flex-1 flex-wrap items-center gap-2.5">
          <SearchInput
            value={searchInput}
            onChange={setSearchInput}
            size="sm"
            placeholder={tr('搜索节点名称、地区或协议…', 'Search nodes, region, or protocol…')}
            clearLabel={tr('清空搜索', 'Clear search')}
            testId="vpn-proxy-search"
            className="w-full sm:w-[240px]"
          />
          <SegmentedControl
            size="sm"
            value={sortMode}
            onChange={setSortMode}
            ariaLabel={tr('节点排序方式', 'Node sort order')}
            testId="vpn-proxy-sort"
            options={[
              { value: 'default', label: tr('默认', 'Default'), testId: 'vpn-sort-default' },
              { value: 'latency', label: tr('延迟', 'Latency'), testId: 'vpn-sort-latency' },
              { value: 'name', label: tr('名称', 'Name'), testId: 'vpn-sort-name' },
            ]}
          />
          <div className="flex items-center gap-1.5">
            <span className="text-[11.5px] font-medium [color:var(--mh-ink-muted)]">
              {tr('分组列', 'Groups')}
            </span>
            <SegmentedControl
              size="sm"
              value={groupColumnMode}
              onChange={handleGroupColumnModeChange}
              ariaLabel={tr('策略分组排列列数', 'Proxy group layout columns')}
              testId="vpn-proxy-group-columns"
              options={[
                { value: '1', label: '1', testId: 'vpn-group-cols-1' },
                { value: '2', label: '2', testId: 'vpn-group-cols-2' },
                { value: '3', label: '3', testId: 'vpn-group-cols-3' },
                { value: 'auto', label: tr('自动', 'Auto'), testId: 'vpn-group-cols-auto' },
              ]}
            />
          </div>
          <div className="flex items-center gap-1.5">
            <span className="text-[11.5px] font-medium [color:var(--mh-ink-muted)]">
              {tr('节点列', 'Nodes')}
            </span>
            <SegmentedControl
              size="sm"
              value={columnMode}
              onChange={handleColumnModeChange}
              ariaLabel={tr('代理节点卡片列数', 'Proxy tile columns')}
              testId="vpn-proxy-columns"
              options={[
                { value: '1', label: '1', testId: 'vpn-cols-1' },
                { value: '2', label: '2', testId: 'vpn-cols-2' },
                { value: '3', label: '3', testId: 'vpn-cols-3' },
                { value: '4', label: '4', testId: 'vpn-cols-4' },
                { value: 'auto', label: tr('自动', 'Auto'), testId: 'vpn-cols-auto' },
              ]}
            />
          </div>
          <Checkbox
            checked={hideUnavailable}
            onCheckedChange={setHideUnavailable}
            label={tr('隐藏超时节点', 'Hide Unavailable')}
            testId="vpn-proxy-hide-unavailable"
          />
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          {onProbeAllGroups && (
            <Button
              variant="secondary"
              size="xs"
              loading={probingAll}
              data-testid="vpn-probe-all-groups-btn"
              icon={<Zap className="h-3 w-3" aria-hidden="true" />}
              onClick={() => void onProbeAllGroups()}
            >
              {tr('全部测速', 'Test All')}
            </Button>
          )}
          <Button
            variant="ghost"
            size="xs"
            data-testid="vpn-expand-all-btn"
            icon={<ChevronsUpDown className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={expandAll}
          >
            {tr('展开全部', 'Expand All')}
          </Button>
          <Button
            variant="ghost"
            size="xs"
            data-testid="vpn-collapse-all-btn"
            icon={<ChevronsDownUp className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={collapseAll}
          >
            {tr('收起全部', 'Collapse All')}
          </Button>
        </div>
      </Card>

      {/* Expandable Group Accordions stacked in independent vertical columns (masonry):
          unequal expanded/collapsed heights pack tightly within each column with zero row-alignment whitespace */}
      <div
        ref={setGroupsGridEl}
        data-testid="vpn-proxy-groups-grid"
        data-group-cols={activeGroupCols}
        data-layout="masonry-columns"
        style={{
          gridTemplateColumns: `repeat(${activeGroupCols}, minmax(0, 1fr))`,
        }}
        className="grid items-start gap-3.5"
      >
        {groupColumns.map((colItems, colIdx) => (
          <div
            key={colIdx}
            data-testid={`vpn-proxy-group-col-${colIdx}`}
            className="flex min-w-0 flex-col gap-3.5"
          >
            {colItems.map(({ group, index }) => (
              <GroupVirtualSection
                key={group.name}
                group={group}
                groupIndex={index}
                nodes={snapshot.nodes}
                groupNamesSet={groupNamesSet}
                expanded={Boolean(expandedGroups[group.name])}
                onToggleExpand={() => toggleGroup(group.name)}
                searchQuery={deferredSearch}
                sortMode={sortMode}
                columnMode={columnMode}
                maxCanvasHeight={maxCanvasHeight}
                hideUnavailable={hideUnavailable}
                optimisticMember={optimisticMap[group.name]}
                probing={probingGroups.has(group.name)}
                onSelectMember={(member) => void handleSelect(group, member)}
                onProbe={() => void onProbeGroup(group.name)}
                sectionRef={(el) => {
                  sectionRefs.current[group.name] = el
                }}
              />
            ))}
          </div>
        ))}
      </div>
    </div>
  )
}
