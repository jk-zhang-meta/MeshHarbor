// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { useEffect, useRef, useState } from 'react'
import { cn } from '@/lib/cn'

function readThemePalette() {
  if (typeof window === 'undefined') {
    return {
      primary: '#007aff',
      success: '#248a3d',
      warning: '#b26800',
      muted: '#6e6e73',
      hairline: 'rgba(29,29,31,0.09)',
      fontMono: 'ui-monospace, Menlo, Consolas, monospace',
    }
  }
  const s = getComputedStyle(document.documentElement)
  const get = (name: string, fallback: string) => s.getPropertyValue(name).trim() || fallback
  return {
    primary: get('--mh-primary', '#007aff'),
    success: get('--mh-success', '#248a3d'),
    warning: get('--mh-warning', '#b26800'),
    muted: get('--mh-ink-muted', '#6e6e73'),
    hairline: get('--mh-hairline', 'rgba(29,29,31,0.09)'),
    fontMono: get('--mh-font-mono', 'ui-monospace, Menlo, Consolas, monospace'),
  }
}

function useThemeTick(theme?: 'light' | 'dark'): number {
  const [tick, setTick] = useState(0)
  useEffect(() => {
    setTick((t) => t + 1)
  }, [theme])
  useEffect(() => {
    if (typeof MutationObserver === 'undefined' || typeof document === 'undefined') return
    const obs = new MutationObserver(() => setTick((t) => t + 1))
    obs.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['data-mh-theme'],
    })
    return () => obs.disconnect()
  }, [])
  return tick
}

function formatBytesPerSec(bps: number): string {
  if (!Number.isFinite(bps) || bps <= 0) return '0 B/s'
  if (bps < 1024) return `${Math.round(bps)} B/s`
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(bps < 10 * 1024 ? 1 : 0)} KB/s`
  if (bps < 1024 * 1024 * 1024) return `${(bps / (1024 * 1024)).toFixed(1)} MB/s`
  return `${(bps / (1024 * 1024 * 1024)).toFixed(2)} GB/s`
}

function withAlpha(color: string, alpha: number): string {
  const clean = color.trim()
  if (clean.startsWith('#')) {
    const hex = clean.slice(1)
    const full =
      hex.length === 3 ? `${hex[0]}${hex[0]}${hex[1]}${hex[1]}${hex[2]}${hex[2]}` : hex
    if (full.length === 6) {
      const r = parseInt(full.slice(0, 2), 16)
      const g = parseInt(full.slice(2, 4), 16)
      const b = parseInt(full.slice(4, 6), 16)
      return `rgba(${r}, ${g}, ${b}, ${alpha})`
    }
  }
  return clean
}

function traceSmoothCurve(
  ctx: CanvasRenderingContext2D,
  coords: ReadonlyArray<readonly [number, number]>,
): void {
  if (coords.length === 0) return
  ctx.moveTo(coords[0]![0], coords[0]![1])
  if (coords.length === 1) return
  if (coords.length === 2) {
    ctx.lineTo(coords[1]![0], coords[1]![1])
    return
  }
  for (let i = 1; i < coords.length - 1; i++) {
    const curr = coords[i]!
    const next = coords[i + 1]!
    const mx = (curr[0] + next[0]) * 0.5
    const my = (curr[1] + next[1]) * 0.5
    ctx.quadraticCurveTo(curr[0], curr[1], mx, my)
  }
  const last = coords[coords.length - 1]!
  ctx.lineTo(last[0], last[1])
}

export interface DualAreaSparklineProps {
  rxBytesPerSec: ReadonlyArray<number>
  txBytesPerSec: ReadonlyArray<number>
  height?: number
  theme?: 'light' | 'dark'
  className?: string
  ariaLabel?: string
}

export function DualAreaSparkline({
  rxBytesPerSec,
  txBytesPerSec,
  height = 92,
  theme,
  className,
  ariaLabel = 'Throughput chart',
}: DualAreaSparklineProps) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const [width, setWidth] = useState(320)
  const themeTick = useThemeTick(theme)

  useEffect(() => {
    const el = wrapRef.current
    if (!el) return
    const update = () => {
      const w = Math.floor(el.getBoundingClientRect().width)
      if (w > 0) setWidth(w)
    }
    update()
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(update)
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas || width <= 0 || height <= 0) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    const dpr = Math.min(window.devicePixelRatio || 1, 2)
    canvas.width = Math.round(width * dpr)
    canvas.height = Math.round(height * dpr)
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    ctx.clearRect(0, 0, width, height)

    const pal = readThemePalette()
    const padTop = 18
    const padBottom = 6
    const padX = 2
    const plotW = Math.max(1, width - padX * 2)
    const plotH = Math.max(1, height - padTop - padBottom)
    const baseY = padTop + plotH

    // Subtle Apple hairline guides
    ctx.strokeStyle = pal.hairline
    ctx.lineWidth = 1
    ctx.beginPath()
    ctx.moveTo(padX, padTop)
    ctx.lineTo(width - padX, padTop)
    ctx.moveTo(padX, padTop + plotH * 0.5)
    ctx.lineTo(width - padX, padTop + plotH * 0.5)
    ctx.moveTo(padX, baseY)
    ctx.lineTo(width - padX, baseY)
    ctx.stroke()

    const count = Math.max(rxBytesPerSec.length, txBytesPerSec.length)
    let peak = 0
    for (let i = 0; i < count; i++) {
      const r = rxBytesPerSec[i] ?? 0
      const t = txBytesPerSec[i] ?? 0
      if (Number.isFinite(r) && r > peak) peak = r
      if (Number.isFinite(t) && t > peak) peak = t
    }
    const maxVal = peak > 0 ? peak * 1.12 : 1024

    const drawSeries = (series: ReadonlyArray<number>, color: string, fillAlpha: number) => {
      if (series.length === 0) return
      const pts: Array<readonly [number, number]> = []
      const n = Math.max(2, series.length)
      for (let i = 0; i < series.length; i++) {
        const v = Math.max(0, Number.isFinite(series[i]) ? series[i]! : 0)
        const x = padX + (series.length === 1 ? plotW : (i / (n - 1)) * plotW)
        const y = baseY - Math.min(1, v / maxVal) * plotH
        pts.push([x, y] as const)
      }
      if (pts.length === 1) {
        pts.unshift([padX, pts[0]![1]] as const)
      }

      // Gradient fill
      const grad = ctx.createLinearGradient(0, padTop, 0, baseY)
      grad.addColorStop(0, withAlpha(color, fillAlpha))
      grad.addColorStop(1, withAlpha(color, 0.01))
      ctx.beginPath()
      traceSmoothCurve(ctx, pts)
      ctx.lineTo(pts[pts.length - 1]![0], baseY)
      ctx.lineTo(pts[0]![0], baseY)
      ctx.closePath()
      ctx.fillStyle = grad
      ctx.fill()

      // Crisp stroke
      ctx.beginPath()
      traceSmoothCurve(ctx, pts)
      ctx.strokeStyle = color
      ctx.lineWidth = 1.75
      ctx.lineJoin = 'round'
      ctx.lineCap = 'round'
      ctx.stroke()
    }

    drawSeries(txBytesPerSec, pal.success, 0.16)
    drawSeries(rxBytesPerSec, pal.primary, 0.22)

    // Tabular peak Y-axis label
    ctx.font = `500 10.5px ${pal.fontMono}`
    ctx.fillStyle = pal.muted
    ctx.textAlign = 'right'
    ctx.textBaseline = 'top'
    ctx.fillText(formatBytesPerSec(peak), width - 4, 2)
  }, [rxBytesPerSec, txBytesPerSec, width, height, themeTick])

  return (
    <div ref={wrapRef} className={cn('w-full overflow-hidden', className)}>
      <canvas
        ref={canvasRef}
        role="img"
        aria-label={ariaLabel}
        style={{ width: '100%', height }}
        className="block"
      />
    </div>
  )
}

export interface LatencyComparePoint {
  boostedMs?: number | null
  directMs?: number | null
  loss?: boolean
}

export interface LatencyCompareSparklineProps {
  points: ReadonlyArray<LatencyComparePoint>
  height?: number
  theme?: 'light' | 'dark'
  className?: string
  ariaLabel?: string
}

export function LatencyCompareSparkline({
  points,
  height = 96,
  theme,
  className,
  ariaLabel = 'Latency comparison chart',
}: LatencyCompareSparklineProps) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const [width, setWidth] = useState(320)
  const themeTick = useThemeTick(theme)

  useEffect(() => {
    const el = wrapRef.current
    if (!el) return
    const update = () => {
      const w = Math.floor(el.getBoundingClientRect().width)
      if (w > 0) setWidth(w)
    }
    update()
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(update)
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas || width <= 0 || height <= 0) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    const dpr = Math.min(window.devicePixelRatio || 1, 2)
    canvas.width = Math.round(width * dpr)
    canvas.height = Math.round(height * dpr)
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    ctx.clearRect(0, 0, width, height)

    const pal = readThemePalette()
    const padTop = 18
    const padBottom = 10
    const padX = 3
    const plotW = Math.max(1, width - padX * 2)
    const plotH = Math.max(1, height - padTop - padBottom)
    const baseY = padTop + plotH

    ctx.strokeStyle = pal.hairline
    ctx.lineWidth = 1
    ctx.beginPath()
    ctx.moveTo(padX, padTop)
    ctx.lineTo(width - padX, padTop)
    ctx.moveTo(padX, padTop + plotH * 0.5)
    ctx.lineTo(width - padX, padTop + plotH * 0.5)
    ctx.moveTo(padX, baseY)
    ctx.lineTo(width - padX, baseY)
    ctx.stroke()

    let peak = 0
    for (const pt of points) {
      if (typeof pt.boostedMs === 'number' && Number.isFinite(pt.boostedMs) && pt.boostedMs > peak) {
        peak = pt.boostedMs
      }
      if (typeof pt.directMs === 'number' && Number.isFinite(pt.directMs) && pt.directMs > peak) {
        peak = pt.directMs
      }
    }
    const maxVal = peak > 0 ? Math.max(40, Math.ceil((peak * 1.15) / 10) * 10) : 100
    const n = Math.max(2, points.length)
    const xAt = (idx: number) =>
      padX + (points.length <= 1 ? plotW * 0.5 : (idx / (n - 1)) * plotW)
    const yAt = (ms: number) => baseY - Math.min(1, Math.max(0, ms) / maxVal) * plotH

    // 1. Direct RTT dashed neutral line
    ctx.save()
    ctx.setLineDash([4, 3])
    ctx.strokeStyle = pal.muted
    ctx.lineWidth = 1.4
    ctx.beginPath()
    let started = false
    for (let i = 0; i < points.length; i++) {
      const v = points[i]?.directMs
      if (typeof v === 'number' && Number.isFinite(v) && v >= 0) {
        const x = xAt(i)
        const y = yAt(v)
        if (!started) {
          ctx.moveTo(x, y)
          started = true
        } else {
          ctx.lineTo(x, y)
        }
      } else {
        started = false
      }
    }
    ctx.stroke()
    ctx.restore()

    // 2. Boosted RTT solid blue line + soft area fill
    const boostedSegments: Array<Array<readonly [number, number]>> = []
    let curSeg: Array<readonly [number, number]> = []
    for (let i = 0; i < points.length; i++) {
      const v = points[i]?.boostedMs
      if (typeof v === 'number' && Number.isFinite(v) && v >= 0) {
        curSeg.push([xAt(i), yAt(v)] as const)
      } else if (curSeg.length > 0) {
        boostedSegments.push(curSeg)
        curSeg = []
      }
    }
    if (curSeg.length > 0) boostedSegments.push(curSeg)

    for (const seg of boostedSegments) {
      if (seg.length >= 2) {
        const grad = ctx.createLinearGradient(0, padTop, 0, baseY)
        grad.addColorStop(0, withAlpha(pal.primary, 0.2))
        grad.addColorStop(1, withAlpha(pal.primary, 0.01))
        ctx.beginPath()
        traceSmoothCurve(ctx, seg)
        ctx.lineTo(seg[seg.length - 1]![0], baseY)
        ctx.lineTo(seg[0]![0], baseY)
        ctx.closePath()
        ctx.fillStyle = grad
        ctx.fill()
      }
      ctx.beginPath()
      traceSmoothCurve(ctx, seg)
      ctx.strokeStyle = pal.primary
      ctx.lineWidth = 2
      ctx.lineJoin = 'round'
      ctx.lineCap = 'round'
      ctx.stroke()
    }

    // 3. Amber packet-loss dots
    ctx.fillStyle = pal.warning
    for (let i = 0; i < points.length; i++) {
      if (!points[i]?.loss) continue
      const x = xAt(i)
      const ms = points[i]?.boostedMs
      const y =
        typeof ms === 'number' && Number.isFinite(ms) && ms >= 0
          ? yAt(ms)
          : padTop + 3
      ctx.beginPath()
      ctx.arc(x, y, 3, 0, Math.PI * 2)
      ctx.fill()
    }

    // Tabular peak ms label
    ctx.font = `500 10.5px ${pal.fontMono}`
    ctx.fillStyle = pal.muted
    ctx.textAlign = 'right'
    ctx.textBaseline = 'top'
    ctx.fillText(peak > 0 ? `${Math.round(maxVal)} ms` : '— ms', width - 4, 2)
  }, [points, width, height, themeTick])

  return (
    <div ref={wrapRef} className={cn('w-full overflow-hidden', className)}>
      <canvas
        ref={canvasRef}
        role="img"
        aria-label={ariaLabel}
        style={{ width: '100%', height }}
        className="block"
      />
    </div>
  )
}
