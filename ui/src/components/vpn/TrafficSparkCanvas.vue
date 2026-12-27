<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="tsc-card" data-testid="traffic-spark-canvas">
    <div class="tsc-head">
      <div class="tsc-metric">
        <span class="tsc-dot tsc-dot--down" />
        <span class="tsc-label">{{ t('mh.vpn.traffic.download') }}</span>
        <strong class="mh-tabular" data-testid="tsc-down-rate">{{ formatRate(downBps) }}</strong>
        <span class="tsc-total mh-tabular">{{ formatBytes(downloadTotal) }}</span>
      </div>
      <div class="tsc-metric">
        <span class="tsc-dot tsc-dot--up" />
        <span class="tsc-label">{{ t('mh.vpn.traffic.upload') }}</span>
        <strong class="mh-tabular" data-testid="tsc-up-rate">{{ formatRate(upBps) }}</strong>
        <span class="tsc-total mh-tabular">{{ formatBytes(uploadTotal) }}</span>
      </div>
    </div>
    <canvas
      ref="canvasRef"
      class="tsc-canvas"
      :width="width"
      :height="height"
      aria-label="Live VPN throughput"
    />
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

const MAX_SAMPLES = 60

const props = withDefaults(
  defineProps<{
    upBps: number
    downBps: number
    uploadTotal?: number
    downloadTotal?: number
    width?: number
    height?: number
  }>(),
  {
    uploadTotal: 0,
    downloadTotal: 0,
    width: 480,
    height: 92,
  },
)

const { t } = useI18n()
const canvasRef = ref<HTMLCanvasElement | null>(null)
const upHistory: number[] = Array(MAX_SAMPLES).fill(0)
const downHistory: number[] = Array(MAX_SAMPLES).fill(0)

function pushSample(up: number, down: number) {
  upHistory.push(Math.max(0, Number.isFinite(up) ? up : 0))
  downHistory.push(Math.max(0, Number.isFinite(down) ? down : 0))
  if (upHistory.length > MAX_SAMPLES) upHistory.shift()
  if (downHistory.length > MAX_SAMPLES) downHistory.shift()
  draw()
}

function drawSeries(
  ctx: CanvasRenderingContext2D,
  samples: number[],
  maxVal: number,
  w: number,
  h: number,
  stroke: string,
  fill: string,
) {
  const padY = 6
  const usableH = Math.max(1, h - padY * 2)
  const stepX = w / Math.max(1, samples.length - 1)
  ctx.beginPath()
  for (let i = 0; i < samples.length; i++) {
    const x = i * stepX
    const ratio = Math.min(1, samples[i] / maxVal)
    const y = h - padY - ratio * usableH
    if (i === 0) ctx.moveTo(x, y)
    else ctx.lineTo(x, y)
  }
  ctx.strokeStyle = stroke
  ctx.lineWidth = 1.8
  ctx.stroke()

  ctx.lineTo(w, h)
  ctx.lineTo(0, h)
  ctx.closePath()
  ctx.fillStyle = fill
  ctx.fill()
}

function draw() {
  const canvas = canvasRef.value
  if (!canvas) return
  const ctx = canvas.getContext?.('2d')
  if (!ctx) return
  const w = canvas.width
  const h = canvas.height
  ctx.clearRect(0, 0, w, h)

  // Subtle horizontal grid lines
  ctx.strokeStyle = 'rgba(128, 128, 128, 0.16)'
  ctx.lineWidth = 1
  for (let i = 1; i <= 2; i++) {
    const gy = Math.round((h / 3) * i) + 0.5
    ctx.beginPath()
    ctx.moveTo(0, gy)
    ctx.lineTo(w, gy)
    ctx.stroke()
  }

  let peak = 1024
  for (let i = 0; i < MAX_SAMPLES; i++) {
    if (upHistory[i] > peak) peak = upHistory[i]
    if (downHistory[i] > peak) peak = downHistory[i]
  }

  drawSeries(ctx, downHistory, peak, w, h, '#008b85', 'rgba(0, 139, 133, 0.14)')
  drawSeries(ctx, upHistory, peak, w, h, '#3b82f6', 'rgba(59, 130, 246, 0.12)')
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let v = bytes
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${i === 0 ? Math.round(v) : v.toFixed(1)} ${units[i]}`
}

function formatRate(bps: number): string {
  return `${formatBytes(bps)}/s`
}

watch([() => props.upBps, () => props.downBps], ([u, d]) => pushSample(u, d))
onMounted(() => pushSample(props.upBps, props.downBps))
</script>

<style scoped>
.tsc-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
  max-width: 100%;
  overflow: hidden;
  padding: 12px;
  border-radius: 10px;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  background: rgb(var(--v-theme-surface));
}
.tsc-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  font-size: 12px;
}
.tsc-metric {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.tsc-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
}
.tsc-dot--down {
  background: #008b85;
}
.tsc-dot--up {
  background: #3b82f6;
}
.tsc-label,
.tsc-total {
  opacity: 0.72;
}
.tsc-canvas {
  width: 100%;
  height: 92px;
  display: block;
}
</style>
