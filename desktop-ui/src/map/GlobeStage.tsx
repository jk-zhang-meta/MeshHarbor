// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//
// Sequoia Globe Card: hosts the imperative MapLibre 3D Earth Globe (when WebGL2 is available)
// and an interactive high-DPI 2D SVG Ring Topology fallback/toggle, with zero platform imports.

import { useEffect, useMemo, useRef, useState } from 'react'
import {
  Crosshair,
  Globe2,
  Maximize2,
  Minus,
  Network,
  Plus,
  RefreshCw,
} from 'lucide-react'
import { cn } from '@/lib/cn'
import {
  Badge,
  Button,
  Card,
  Dialog,
  EmptyState,
  LoadingShell,
  OsIcon,
  PresencePill,
  SegmentedControl,
  Switch,
} from '@/design-system'
import {
  BOUNDARY_ATTRIBUTION,
  FILTERABLE_CARRIERS,
  getCarrierColor,
  getGlobeTokens,
  type CarrierKind,
  type GlobeLang,
  type GlobeThemeMode,
} from './tokens'
import {
  detectWebGL2Support,
  GlobeController,
  type GlobeArc,
  type GlobeHoverEvent,
  type GlobeNode,
  type PmTilesFetcher,
} from './globeController'

export type GlobeViewMode = 'globe' | 'ring'

export interface GlobeStageProps {
  nodes: ReadonlyArray<GlobeNode>
  arcs: ReadonlyArray<GlobeArc>
  centerLabel?: string
  title?: string
  subtitle?: string
  theme?: GlobeThemeMode
  locale?: GlobeLang | string
  isZh?: boolean
  loading?: boolean
  defaultViewMode?: GlobeViewMode
  pmtilesUrl?: string
  pmtilesFetcher?: PmTilesFetcher
  selectedNodeId?: string | null
  onRefresh?: () => void
  onSelectDevice?: (nodeId: string) => void
  className?: string
  testId?: string
}

type FilterableCarrier = Exclude<CarrierKind, 'blocked'>

function resolveEffectiveTheme(propTheme?: GlobeThemeMode): GlobeThemeMode {
  if (propTheme) return propTheme
  if (typeof document !== 'undefined') {
    return document.documentElement.dataset.mhTheme === 'dark' ? 'dark' : 'light'
  }
  return 'light'
}

function truncateLabel(text: string, max = 16): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text
}

interface ImperativeGlobeCanvasProps {
  nodes: ReadonlyArray<GlobeNode>
  arcs: ReadonlyArray<GlobeArc>
  theme: GlobeThemeMode
  lang: GlobeLang
  pmtilesUrl?: string
  pmtilesFetcher?: PmTilesFetcher
  selectedNodeId?: string | null
  onSelectDevice?: (nodeId: string) => void
  onInitError?: () => void
  expanded?: boolean
}

function ImperativeGlobeCanvas({
  nodes,
  arcs,
  theme,
  lang,
  pmtilesUrl,
  pmtilesFetcher,
  selectedNodeId = null,
  onSelectDevice,
  onInitError,
  expanded = false,
}: ImperativeGlobeCanvasProps) {
  const hostRef = useRef<HTMLDivElement>(null)
  const ctrlRef = useRef<GlobeController | null>(null)
  const selectCbRef = useRef(onSelectDevice)
  const initErrCbRef = useRef(onInitError)
  const [hover, setHover] = useState<GlobeHoverEvent | null>(null)

  selectCbRef.current = onSelectDevice
  initErrCbRef.current = onInitError

  // Mount imperative MapLibre controller once per canvas instance.
  useEffect(() => {
    const el = hostRef.current
    if (!el) return
    let ctrl: GlobeController | null = null
    try {
      ctrl = new GlobeController({
        container: el,
        theme,
        lang,
        pmtilesUrl,
        pmtilesFetcher,
        onSelectNode: (id) => selectCbRef.current?.(id),
        onHoverNode: (ev) => setHover(ev),
      })
      ctrlRef.current = ctrl
      ctrl.setData(nodes, arcs, selectedNodeId)
    } catch {
      initErrCbRef.current?.()
      return
    }

    const ro =
      typeof ResizeObserver !== 'undefined'
        ? new ResizeObserver(() => {
            ctrlRef.current?.resize()
          })
        : null
    ro?.observe(el)

    return () => {
      ro?.disconnect()
      ctrl?.destroy()
      ctrlRef.current = null
    }
    // Intentionally recreate only when PMTiles source identity changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pmtilesUrl, pmtilesFetcher])

  useEffect(() => {
    ctrlRef.current?.setTheme(theme)
  }, [theme])

  useEffect(() => {
    ctrlRef.current?.setLang(lang)
  }, [lang])

  useEffect(() => {
    ctrlRef.current?.setData(nodes, arcs, selectedNodeId)
  }, [nodes, arcs, selectedNodeId])

  useEffect(() => {
    if (selectedNodeId) {
      ctrlRef.current?.focusNode(selectedNodeId)
    }
  }, [selectedNodeId])

  const tokens = getGlobeTokens(theme)

  return (
    <div
      className={cn(
        'relative w-full overflow-hidden rounded-b-[13px]',
        expanded ? 'h-[68vh] min-h-[460px]' : 'flex-1 min-h-[380px]',
      )}
      style={{ backgroundColor: tokens.space }}
    >
      <div ref={hostRef} className="h-full w-full" />

      {/* Subtle floating zoom & recenter controls */}
      <div className="pointer-events-auto absolute bottom-3 right-3 z-10 flex flex-col gap-1">
        <button
          type="button"
          aria-label={lang === 'zh-CN' ? '放大' : 'Zoom in'}
          onClick={() => ctrlRef.current?.zoomIn()}
          className="flex h-7 w-7 items-center justify-center rounded-[8px] border [border-color:var(--mh-border-strong)] [background:var(--mh-topbar)] [color:var(--mh-ink)] [box-shadow:var(--mh-btn-shadow)] backdrop-blur-md hover:[background:var(--mh-surface)]"
        >
          <Plus className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
        <button
          type="button"
          aria-label={lang === 'zh-CN' ? '缩小' : 'Zoom out'}
          onClick={() => ctrlRef.current?.zoomOut()}
          className="flex h-7 w-7 items-center justify-center rounded-[8px] border [border-color:var(--mh-border-strong)] [background:var(--mh-topbar)] [color:var(--mh-ink)] [box-shadow:var(--mh-btn-shadow)] backdrop-blur-md hover:[background:var(--mh-surface)]"
        >
          <Minus className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
        <button
          type="button"
          aria-label={lang === 'zh-CN' ? '重置视角' : 'Reset view'}
          onClick={() => ctrlRef.current?.resetView()}
          className="flex h-7 w-7 items-center justify-center rounded-[8px] border [border-color:var(--mh-border-strong)] [background:var(--mh-topbar)] [color:var(--mh-ink)] [box-shadow:var(--mh-btn-shadow)] backdrop-blur-md hover:[background:var(--mh-surface)]"
        >
          <Crosshair className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      </div>

      {/* Quiet neutral boundary attribution */}
      <div className="pointer-events-none absolute bottom-2.5 left-3 z-10 rounded-md px-1.5 py-0.5 text-[10px] [color:var(--mh-ink-muted)] [background:var(--mh-topbar)] backdrop-blur-sm">
        {BOUNDARY_ATTRIBUTION[lang]}
      </div>

      {/* Hover node popover */}
      {hover && (() => {
        const hostW = hostRef.current?.clientWidth ?? 0
        const clampedX =
          hostW > 260 ? Math.max(130, Math.min(hostW - 130, hover.x)) : hover.x
        const flipBelow = hover.y < 76
        return (
          <div
            className={cn(
              'pointer-events-none absolute z-20 min-w-[152px] max-w-[calc(100%-24px)] -translate-x-1/2 rounded-[10px] border [border-color:var(--mh-border-strong)] [background:var(--mh-surface)] [box-shadow:var(--mh-overlay-shadow)] px-2.5 py-2 text-[11.5px]',
              flipBelow ? 'translate-y-3' : '-translate-y-[calc(100%+12px)]',
            )}
            style={{ left: clampedX, top: hover.y }}
          >
            <div className="flex min-w-0 items-center gap-1.5 font-semibold [color:var(--mh-ink)]">
              <OsIcon os={hover.node.os} size={13} className="shrink-0 [color:var(--mh-ink-secondary)]" />
              <span className="min-w-0 truncate max-w-[240px]">{hover.node.name}</span>
            </div>
            {(hover.node.ip || hover.node.city || hover.node.latencyMs != null) && (
              <div className="mt-1 flex items-center gap-2 text-[11px] [color:var(--mh-ink-muted)] mh-mono">
                {hover.node.ip && <span className="shrink-0">{hover.node.ip}</span>}
                {hover.node.city && <span className="truncate font-sans">{hover.node.city}</span>}
                {typeof hover.node.latencyMs === 'number' && (
                  <span className="shrink-0">{Math.round(hover.node.latencyMs)} ms</span>
                )}
              </div>
            )}
          </div>
        )
      })()}
    </div>
  )
}

interface RingTopologySvgProps {
  nodes: ReadonlyArray<GlobeNode>
  arcs: ReadonlyArray<GlobeArc>
  hasRawArcs?: boolean
  centerLabel?: string
  theme: GlobeThemeMode
  zh: boolean
  selectedNodeId?: string | null
  onSelectDevice?: (nodeId: string) => void
  expanded?: boolean
}

function RingTopologySvg({
  nodes,
  arcs,
  hasRawArcs = false,
  centerLabel,
  theme,
  zh,
  selectedNodeId = null,
  onSelectDevice,
  expanded = false,
}: RingTopologySvgProps) {
  const [hoveredId, setHoveredId] = useState<string | null>(null)
  const tokens = getGlobeTokens(theme)

  const W = expanded ? 860 : 760
  const H = expanded ? 480 : 350
  const cx = W / 2
  const cy = H / 2
  const outerR = Math.min(W, H) * 0.365

  // Choose center hub: prefer self node, else virtual Mesh hub.
  const selfNode = useMemo(() => nodes.find((n) => n.isSelf) ?? null, [nodes])
  const orbitNodes = useMemo(() => {
    const rest = selfNode ? nodes.filter((n) => n.id !== selfNode.id) : [...nodes]
    const rank: Record<GlobeNode['presence'], number> = {
      online: 0,
      reconnecting: 1,
      stale: 2,
      offline: 3,
    }
    return rest.sort((a, b) => rank[a.presence] - rank[b.presence] || a.name.localeCompare(b.name))
  }, [nodes, selfNode])

  const positions = useMemo(() => {
    const map = new Map<string, { x: number; y: number; angle: number; node: GlobeNode }>()
    if (selfNode) {
      map.set(selfNode.id, { x: cx, y: cy, angle: 0, node: selfNode })
    }
    const count = orbitNodes.length
    orbitNodes.forEach((node, idx) => {
      const angle = -Math.PI / 2 + (idx / Math.max(1, count)) * Math.PI * 2
      // Gentle two-ring stagger when > 14 peers so labels stay airy and legible.
      const radius = count > 14 && idx % 2 === 1 ? outerR * 0.72 : outerR
      map.set(node.id, {
        x: cx + Math.cos(angle) * radius,
        y: cy + Math.sin(angle) * radius,
        angle,
        node,
      })
    })
    return map
  }, [selfNode, orbitNodes, cx, cy, outerR])

  const activeFocusId = hoveredId ?? selectedNodeId

  const presenceColor = (p: GlobeNode['presence']): string => {
    switch (p) {
      case 'online':
        return tokens.online
      case 'reconnecting':
        return tokens.reconnecting
      case 'stale':
        return tokens.stale
      default:
        return tokens.offline
    }
  }

  // Build visible arcs; if nodes exist without explicit arcs, draw light spoke links to center hub.
  const renderedArcs = useMemo(() => {
    const list: Array<{
      id: string
      x1: number
      y1: number
      x2: number
      y2: number
      sourceId: string
      targetId: string
      carrier: CarrierKind
      stalled: boolean
      latencyMs: number | null | undefined
    }> = []

    for (const arc of arcs) {
      const a = positions.get(arc.sourceId)
      const b = positions.get(arc.targetId)
      if (!a || !b) continue
      list.push({
        id: arc.id,
        x1: a.x,
        y1: a.y,
        x2: b.x,
        y2: b.y,
        sourceId: arc.sourceId,
        targetId: arc.targetId,
        carrier: arc.carrier,
        stalled: Boolean(arc.stalled),
        latencyMs: arc.latencyMs,
      })
    }

    if (list.length === 0 && !hasRawArcs && orbitNodes.length > 0) {
      for (const node of orbitNodes) {
        if (node.presence === 'offline') continue
        const p = positions.get(node.id)
        if (!p) continue
        list.push({
          id: `hub-${node.id}`,
          x1: cx,
          y1: cy,
          x2: p.x,
          y2: p.y,
          sourceId: selfNode?.id ?? '__hub__',
          targetId: node.id,
          carrier: node.carrier ?? 'direct',
          stalled: false,
          latencyMs: node.latencyMs,
        })
      }
    }
    return list
  }, [arcs, hasRawArcs, orbitNodes, positions, cx, cy, selfNode])

  const hubTitle = selfNode?.name ?? centerLabel ?? (zh ? 'Mesh 核心' : 'Mesh Core')

  return (
    <div
      className={cn(
        'relative flex w-full items-center justify-center overflow-hidden rounded-b-[13px]',
        expanded ? 'h-[68vh] min-h-[460px]' : 'flex-1 min-h-[380px]',
      )}
      style={{ backgroundColor: tokens.space }}
    >
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="h-full w-full select-none"
        role="img"
        aria-label={zh ? '2D 网络拓扑图' : '2D Network Topology'}
      >
        {/* Subtle concentric reference orbits */}
        <circle
          cx={cx}
          cy={cy}
          r={outerR}
          fill="none"
          stroke={tokens.graticule}
          strokeWidth="1"
          strokeDasharray="3 4"
        />
        <circle
          cx={cx}
          cy={cy}
          r={outerR * 0.54}
          fill="none"
          stroke={tokens.graticule}
          strokeWidth="1"
          strokeOpacity="0.65"
        />

        {/* Curved carrier arcs */}
        {renderedArcs.map((arc) => {
          const isHighlighted =
            activeFocusId !== null &&
            (arc.sourceId === activeFocusId || arc.targetId === activeFocusId)
          const isDimmed = activeFocusId !== null && !isHighlighted
          const color = arc.stalled ? tokens.stalled : getCarrierColor(tokens, arc.carrier)
          const dash =
            arc.stalled
              ? '2 3'
              : arc.carrier === 'relay'
                ? '5 3'
                : arc.carrier === 'derp'
                  ? '2.5 2.5'
                  : undefined

          // Pull midpoint gently toward center for organic Apple-style curves.
          const mx = (arc.x1 + arc.x2) * 0.5
          const my = (arc.y1 + arc.y2) * 0.5
          const qx = mx + (cx - mx) * 0.22
          const qy = my + (cy - my) * 0.22

          return (
            <g key={arc.id} opacity={isDimmed ? 0.16 : isHighlighted ? 0.96 : 0.62}>
              <path
                d={`M ${arc.x1} ${arc.y1} Q ${qx} ${qy} ${arc.x2} ${arc.y2}`}
                fill="none"
                stroke={color}
                strokeWidth={isHighlighted ? 2.2 : 1.45}
                strokeDasharray={dash}
                strokeLinecap="round"
              />
              {isHighlighted && typeof arc.latencyMs === 'number' && Number.isFinite(arc.latencyMs) && (
                <g transform={`translate(${(arc.x1 + 2 * qx + arc.x2) / 4}, ${(arc.y1 + 2 * qy + arc.y2) / 4})`}>
                  <rect
                    x="-22"
                    y="-9"
                    width="44"
                    height="18"
                    rx="9"
                    fill={tokens.hubFill}
                    stroke={color}
                    strokeWidth="1"
                  />
                  <text
                    textAnchor="middle"
                    dominantBaseline="central"
                    fill={tokens.labelPrimary}
                    fontSize="9.5"
                    fontWeight="600"
                    className="mh-mono"
                  >
                    {Math.round(arc.latencyMs)}ms
                  </text>
                </g>
              )}
            </g>
          )
        })}

        {/* Central Hub (self device or Mesh Core emblem) */}
        <g
          transform={`translate(${cx}, ${cy})`}
          className={selfNode ? 'cursor-pointer' : undefined}
          onMouseEnter={() => selfNode && setHoveredId(selfNode.id)}
          onMouseLeave={() => selfNode && setHoveredId(null)}
          onClick={() => selfNode && onSelectDevice?.(selfNode.id)}
        >
          <circle r="30" fill={tokens.hubRing} />
          <circle
            r="22"
            fill={tokens.hubFill}
            stroke={selfNode ? tokens.selfRing : tokens.coast}
            strokeWidth="2"
          />
          <circle
            r="5.5"
            fill={selfNode ? presenceColor(selfNode.presence) : tokens.selfRing}
          />
          <text
            y="38"
            textAnchor="middle"
            fill={tokens.labelPrimary}
            fontSize="11.5"
            fontWeight="600"
          >
            {truncateLabel(hubTitle, 18)}
          </text>
        </g>

        {/* Orbiting device nodes */}
        {orbitNodes.map((node) => {
          const pos = positions.get(node.id)
          if (!pos) return null
          const color = presenceColor(node.presence)
          const isSelected = selectedNodeId === node.id
          const isHovered = hoveredId === node.id
          const cos = Math.cos(pos.angle)
          const sin = Math.sin(pos.angle)

          let textAnchor: 'start' | 'end' | 'middle' = 'middle'
          let labelDx = 0
          let labelDy = sin < 0 ? -15 : 21
          if (Math.abs(cos) > 0.35) {
            textAnchor = cos > 0 ? 'start' : 'end'
            labelDx = cos > 0 ? 14 : -14
            labelDy = 4
          }

          return (
            <g
              key={node.id}
              transform={`translate(${pos.x}, ${pos.y})`}
              className="cursor-pointer"
              onMouseEnter={() => setHoveredId(node.id)}
              onMouseLeave={() => setHoveredId(null)}
              onClick={() => onSelectDevice?.(node.id)}
            >
              {node.presence !== 'offline' && (
                <circle
                  r={isHovered || isSelected ? 15 : 11.5}
                  fill={color}
                  fillOpacity={isHovered || isSelected ? 0.24 : 0.14}
                />
              )}
              {(isSelected || isHovered) && (
                <circle
                  r="11.5"
                  fill="none"
                  stroke={tokens.focusRing}
                  strokeWidth="1.6"
                />
              )}
              <circle
                r={node.isManagement ? 7.5 : 6.5}
                fill={color}
                stroke={tokens.nodeStroke}
                strokeWidth="2"
              />
              <text
                x={labelDx}
                y={labelDy}
                textAnchor={textAnchor}
                fill={node.presence === 'offline' ? tokens.labelMuted : tokens.labelPrimary}
                fontSize="11.5"
                fontWeight={isHovered || isSelected ? '600' : '500'}
              >
                {truncateLabel(node.name, 16)}
              </text>
              {typeof node.latencyMs === 'number' &&
                Number.isFinite(node.latencyMs) &&
                node.presence !== 'offline' && (
                  <text
                    x={labelDx}
                    y={labelDy + 13}
                    textAnchor={textAnchor}
                    fill={tokens.labelMuted}
                    fontSize="10"
                    className="mh-mono"
                  >
                    {Math.round(node.latencyMs)} ms
                  </text>
                )}
            </g>
          )
        })}
      </svg>
    </div>
  )
}

export function GlobeStage({
  nodes,
  arcs,
  centerLabel,
  title,
  subtitle,
  theme,
  locale,
  isZh,
  loading = false,
  defaultViewMode = 'globe',
  pmtilesUrl,
  pmtilesFetcher,
  selectedNodeId = null,
  onRefresh,
  onSelectDevice,
  className,
  testId,
}: GlobeStageProps) {
  const zh = isZh ?? (locale ? locale.toLowerCase().startsWith('zh') : true)
  const globeLang: GlobeLang = zh ? 'zh-CN' : 'en'
  const effectiveTheme = resolveEffectiveTheme(theme)
  const tokens = getGlobeTokens(effectiveTheme)

  const [webglFailed, setWebglFailed] = useState(false)
  const webglAvailable = useMemo(() => detectWebGL2Support() && !webglFailed, [webglFailed])
  const [viewMode, setViewMode] = useState<GlobeViewMode>(
    webglAvailable ? defaultViewMode : 'ring',
  )
  const [enabledCarriers, setEnabledCarriers] = useState<Record<FilterableCarrier, boolean>>({
    direct: true,
    tunnel: true,
    relay: true,
    derp: true,
  })
  const [showOffline, setShowOffline] = useState(true)
  const [showManagement, setShowManagement] = useState(true)
  const [expanded, setExpanded] = useState(false)

  const effectiveView: GlobeViewMode = webglAvailable ? viewMode : 'ring'

  const filteredNodes = useMemo(
    () =>
      nodes.filter((n) => {
        if (!showOffline && n.presence === 'offline') return false
        if (!showManagement && n.isManagement) return false
        return true
      }),
    [nodes, showOffline, showManagement],
  )

  const visibleNodeIds = useMemo(() => new Set(filteredNodes.map((n) => n.id)), [filteredNodes])

  const carrierCounts = useMemo(() => {
    const counts: Record<FilterableCarrier, number> = {
      direct: 0,
      tunnel: 0,
      relay: 0,
      derp: 0,
    }
    for (const arc of arcs) {
      if (!visibleNodeIds.has(arc.sourceId) || !visibleNodeIds.has(arc.targetId)) continue
      if (arc.carrier !== 'blocked') {
        counts[arc.carrier] += 1
      }
    }
    return counts
  }, [arcs, visibleNodeIds])

  const filteredArcs = useMemo(
    () =>
      arcs.filter((arc) => {
        if (!visibleNodeIds.has(arc.sourceId) || !visibleNodeIds.has(arc.targetId)) return false
        if (arc.carrier === 'blocked') return true
        return enabledCarriers[arc.carrier]
      }),
    [arcs, visibleNodeIds, enabledCarriers],
  )

  const onlineCount = useMemo(
    () => nodes.filter((n) => n.presence !== 'offline').length,
    [nodes],
  )

  const toggleCarrier = (kind: FilterableCarrier) => {
    setEnabledCarriers((prev) => ({ ...prev, [kind]: !prev[kind] }))
  }

  const cardTitle = title ?? (zh ? '网络拓扑' : 'Network Topology')
  const viewOptions = useMemo(
    () => [
      {
        value: 'globe' as const,
        label: zh ? '3D 地球' : '3D Globe',
        icon: <Globe2 className="h-[13px] w-[13px]" aria-hidden="true" />,
        disabled: !webglAvailable,
        testId: 'globe-mode-3d',
      },
      {
        value: 'ring' as const,
        label: zh ? '2D 拓扑' : '2D Topology',
        icon: <Network className="h-[13px] w-[13px]" aria-hidden="true" />,
        testId: 'globe-mode-2d',
      },
    ],
    [zh, webglAvailable],
  )

  const renderToolbar = () => (
    <div className="flex flex-wrap items-center justify-between gap-2.5 border-b [border-color:var(--mh-hairline-subtle)] [background:var(--mh-surface-subtle)] px-4 py-2">
      <div className="flex flex-wrap items-center gap-1.5">
        {FILTERABLE_CARRIERS.map((meta) => {
          const active = enabledCarriers[meta.kind]
          const color = getCarrierColor(tokens, meta.kind)
          const count = carrierCounts[meta.kind]
          return (
            <button
              key={meta.kind}
              type="button"
              aria-pressed={active}
              onClick={() => toggleCarrier(meta.kind)}
              className={cn(
                'inline-flex h-[26px] items-center gap-1.5 rounded-full border px-2.5 text-[11.5px] font-medium transition-all duration-150',
                active
                  ? '[border-color:var(--mh-border-strong)] [background:var(--mh-surface)] [color:var(--mh-ink)] [box-shadow:var(--mh-btn-shadow)]'
                  : 'border-transparent bg-transparent [color:var(--mh-ink-muted)] opacity-65 hover:opacity-100 hover:[background:var(--mh-tonal-neutral)]',
              )}
            >
              <span
                aria-hidden="true"
                className="h-[7px] w-[7px] shrink-0 rounded-full"
                style={{ backgroundColor: color }}
              />
              <span>{zh ? meta.labelZh : meta.labelEn}</span>
              <span className="mh-mono text-[10.5px] opacity-75">{count}</span>
            </button>
          )
        })}
      </div>

      <div className="flex flex-wrap items-center gap-4">
        <Switch
          checked={showOffline}
          onCheckedChange={setShowOffline}
          label={zh ? '离线设备' : 'Offline'}
          testId="globe-toggle-offline"
        />
        <Switch
          checked={showManagement}
          onCheckedChange={setShowManagement}
          label={zh ? '管理服务器' : 'Management'}
          testId="globe-toggle-management"
        />
      </div>
    </div>
  )

  const renderViewport = (isExpanded: boolean) => {
    if (loading && nodes.length === 0) {
      return (
        <LoadingShell
          label={zh ? '正在加载拓扑数据…' : 'Loading topology…'}
          className={isExpanded ? 'min-h-[460px]' : 'flex-1 min-h-[380px]'}
        />
      )
    }

    if (nodes.length === 0) {
      return (
        <EmptyState
          icon={<Globe2 className="h-5 w-5" aria-hidden="true" />}
          title={zh ? '暂无设备节点' : 'No devices yet'}
          description={
            zh
              ? '接入设备后，将在此实时展示全球互联拓扑与链路状态。'
              : 'Connected mesh devices and links will appear here in real time.'
          }
          className={isExpanded ? 'min-h-[460px]' : 'flex-1 min-h-[380px]'}
        />
      )
    }

    if (effectiveView === 'globe') {
      return (
        <ImperativeGlobeCanvas
          nodes={filteredNodes}
          arcs={filteredArcs}
          theme={effectiveTheme}
          lang={globeLang}
          pmtilesUrl={pmtilesUrl}
          pmtilesFetcher={pmtilesFetcher}
          selectedNodeId={selectedNodeId}
          onSelectDevice={onSelectDevice}
          onInitError={() => {
            setWebglFailed(true)
            setViewMode('ring')
          }}
          expanded={isExpanded}
        />
      )
    }

    return (
      <RingTopologySvg
        nodes={filteredNodes}
        arcs={filteredArcs}
        hasRawArcs={arcs.length > 0}
        centerLabel={centerLabel}
        theme={effectiveTheme}
        zh={zh}
        selectedNodeId={selectedNodeId}
        onSelectDevice={onSelectDevice}
        expanded={isExpanded}
      />
    )
  }

  return (
    <>
      <Card padding="none" className={cn('flex flex-col overflow-hidden', className)} data-testid={testId}>
        <header className="flex flex-wrap items-center justify-between gap-3 border-b [border-color:var(--mh-hairline)] px-4 py-3">
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[9px] [background:var(--mh-tonal-primary)] [color:var(--mh-primary-ink)]">
              <Globe2 className="h-[17px] w-[17px]" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="truncate text-[14.5px] font-semibold tracking-[-0.01em] [color:var(--mh-ink)]">
                  {cardTitle}
                </h2>
                <PresencePill
                  status={onlineCount > 0 ? 'online' : 'offline'}
                  label={
                    zh
                      ? `${onlineCount}/${nodes.length} 在线`
                      : `${onlineCount}/${nodes.length} Online`
                  }
                />
                {!webglAvailable && (
                  <Badge tone="neutral" size="xs">
                    {zh ? '2D 模式' : '2D Mode'}
                  </Badge>
                )}
              </div>
              {subtitle && (
                <p className="mt-0.5 truncate text-[12px] [color:var(--mh-ink-muted)]">
                  {subtitle}
                </p>
              )}
            </div>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <SegmentedControl
              value={effectiveView}
              onChange={setViewMode}
              options={viewOptions}
              size="sm"
              ariaLabel={zh ? '切换拓扑视图' : 'Switch topology view'}
            />
            {onRefresh && (
              <Button
                variant="secondary"
                size="sm"
                loading={loading}
                icon={<RefreshCw className="h-[13.5px] w-[13.5px]" aria-hidden="true" />}
                onClick={onRefresh}
                aria-label={zh ? '刷新拓扑' : 'Refresh topology'}
                title={zh ? '刷新拓扑' : 'Refresh topology'}
              />
            )}
            <Button
              variant="secondary"
              size="sm"
              icon={<Maximize2 className="h-[13.5px] w-[13.5px]" aria-hidden="true" />}
              onClick={() => setExpanded(true)}
              aria-label={zh ? '全屏查看' : 'Expand view'}
              title={zh ? '全屏查看' : 'Expand view'}
            />
          </div>
        </header>

        {renderToolbar()}

        {/* Pause inline WebGL instance while expanded modal is open to avoid dual GPU contexts */}
        {!expanded ? (
          renderViewport(false)
        ) : (
          <div
            className="flex flex-1 min-h-[380px] items-center justify-center text-[12.5px] [color:var(--mh-ink-muted)]"
            style={{ backgroundColor: tokens.space }}
          >
            {zh ? '已在大屏窗口中展开' : 'Expanded in modal view'}
          </div>
        )}
      </Card>

      <Dialog
        open={expanded}
        onOpenChange={setExpanded}
        title={cardTitle}
        description={subtitle}
        maxWidth={1120}
        className="[&>div]:p-0"
        testId="globe-fullscreen-dialog"
      >
        <div className="flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b [border-color:var(--mh-hairline)] px-4 py-2.5">
            <PresencePill
              status={onlineCount > 0 ? 'online' : 'offline'}
              label={
                zh
                  ? `${onlineCount}/${nodes.length} 在线`
                  : `${onlineCount}/${nodes.length} Online`
              }
            />
            <div className="flex items-center gap-2">
              <SegmentedControl
                value={effectiveView}
                onChange={setViewMode}
                options={viewOptions}
                size="sm"
                ariaLabel={zh ? '切换拓扑视图' : 'Switch topology view'}
              />
              {onRefresh && (
                <Button
                  variant="secondary"
                  size="sm"
                  loading={loading}
                  icon={<RefreshCw className="h-[13.5px] w-[13.5px]" aria-hidden="true" />}
                  onClick={onRefresh}
                >
                  {zh ? '刷新' : 'Refresh'}
                </Button>
              )}
            </div>
          </div>
          {renderToolbar()}
          {renderViewport(true)}
        </div>
      </Dialog>
    </>
  )
}
