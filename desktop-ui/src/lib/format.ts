// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Formatting, OS detection, zero-false-red latency classification, invitation
 * normalization, and pure GPU telemetry helpers for MeshHarbor 9.0.0 Desktop UI.
 */
import type {
  GpuCardView,
  GpuFleetSummary,
  GpuHostView,
  GpuRuntimeKind,
  NormalizedDesktopInvitation,
  RawDesktopGrantFeatures,
  RawDesktopGrantInfo,
  RawDesktopInvitationsPayload,
} from '@/platform/types'

export type SemanticLatencyTier = 'good' | 'mid' | 'warn' | 'error' | 'muted'
export type OsKind = 'macos' | 'windows' | 'android' | 'ios' | 'linux' | 'unknown'

// ── Byte / Rate / Version / Time / Ping Formatters ─────────────────────────

/**
 * Format a byte count cleanly. `null` / `undefined` / non-finite render as `'—'`
 * so unmeasured counters are never coerced into a false zero.
 */
export function formatBytes(v: number | null | undefined): string {
  if (v === null || v === undefined || !Number.isFinite(v) || v < 0) return '—'
  if (v >= 1_099_511_627_776) return `${(v / 1_099_511_627_776).toFixed(2)} TiB`
  if (v >= 1_073_741_824) return `${(v / 1_073_741_824).toFixed(1)} GiB`
  if (v >= 1_048_576) return `${(v / 1_048_576).toFixed(1)} MiB`
  if (v >= 1024) return `${(v / 1024).toFixed(1)} KiB`
  return `${Math.round(v)} B`
}

/**
 * Format throughput in bytes/sec (`MB/s`, `KB/s`, `B/s`).
 */
export function formatRate(bps: number | null | undefined): string {
  if (bps === null || bps === undefined || !Number.isFinite(bps) || bps < 0) return '—'
  if (bps >= 1_073_741_824) return `${(bps / 1_073_741_824).toFixed(2)} GB/s`
  if (bps >= 1_048_576) return `${(bps / 1_048_576).toFixed(1)} MB/s`
  if (bps >= 1024) return `${(bps / 1024).toFixed(1)} KB/s`
  return `${Math.round(bps)} B/s`
}

/**
 * Format generation-style MeshHarbor versions (`9.0.0` → `9`, `9.1.0` → `9.1`,
 * `agent-v9.0.0` → `9`, `v9.0.0` → `9`) while preserving legacy `0.x.y`
 * strings (`0.7.2` → `0.7.2`) untouched.
 */
export function formatDisplayVersion(raw: string | null | undefined): string {
  const s = (raw ?? '').trim().replace(/^(?:agent-)?v/i, '')
  if (!s) return ''
  if (/^[1-9]\d*\.0\.0$/.test(s)) return s.slice(0, s.indexOf('.'))
  if (/^[1-9]\d*\.[1-9]\d*\.0$/.test(s)) return s.slice(0, s.lastIndexOf('.'))
  return s
}

/**
 * Format a timestamp (Unix ms, Unix seconds, or ISO string) relative to `nowMs`.
 * Supports both past timestamps ("3 分钟前" / "3m ago") and future expiry
 * timestamps ("剩余 2 小时" / "in 2h").
 */
export function formatRelativeTime(
  input: number | string | null | undefined,
  locale: 'zh-CN' | 'en' = 'zh-CN',
  nowMs: number = Date.now(),
): string {
  if (input === null || input === undefined || input === '') return '—'
  let tsMs: number
  if (typeof input === 'number') {
    if (!Number.isFinite(input) || input <= 0) return '—'
    // Auto-normalize Unix seconds (< 1e11) to milliseconds.
    tsMs = input < 100_000_000_000 ? input * 1000 : input
  } else {
    const parsed = Date.parse(input)
    if (!Number.isFinite(parsed)) return '—'
    tsMs = parsed
  }

  const isZh = locale === 'zh-CN'
  const diffMs = nowMs - tsMs
  const absSecs = Math.round(Math.abs(diffMs) / 1000)

  if (absSecs < 45) {
    return isZh ? '刚刚' : 'just now'
  }

  const mins = Math.round(absSecs / 60)
  const hours = Math.round(absSecs / 3600)
  const days = Math.round(absSecs / 86400)

  if (diffMs >= 0) {
    if (mins < 60) return isZh ? `${mins} 分钟前` : `${mins}m ago`
    if (hours < 24) return isZh ? `${hours} 小时前` : `${hours}h ago`
    if (days < 30) return isZh ? `${days} 天前` : `${days}d ago`
    const months = Math.round(days / 30)
    return isZh ? `${months} 个月前` : `${months}mo ago`
  }

  // Future timestamp (e.g. invitation / share expiration)
  if (mins < 60) return isZh ? `剩余 ${mins} 分钟` : `in ${mins}m`
  if (hours < 24) return isZh ? `剩余 ${hours} 小时` : `in ${hours}h`
  return isZh ? `剩余 ${days} 天` : `in ${days}d`
}

/**
 * Format a ping / RTT latency value in milliseconds.
 */
export function formatPingMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms <= 0) return '—'
  if (ms < 1) return '<1 ms'
  if (ms < 10) return `${ms.toFixed(1)} ms`
  return `${Math.round(ms)} ms`
}

// ── Zero-False-Red Semantic Latency Policy ─────────────────────────────────

/**
 * Apple HIG zero-false-red semantic latency scale for mesh peer / game RTT:
 * - `< 80 ms`   -> `'good'`  (Green)
 * - `80–179 ms` -> `'mid'`   (Blue — healthy cross-region link)
 * - `>= 180 ms` -> `'warn'`  (Amber — far but reachable; NEVER red!)
 * - Actual failure / timeout / stalled / unreachable -> `'error'` (Red)
 * - Untested / offline (`null` / `undefined` without failure) -> `'muted'` (Gray)
 */
export function meshLatencyTier(
  ms: number | null | undefined,
  opts?: { failed?: boolean; stalled?: boolean; unreachable?: boolean },
): SemanticLatencyTier {
  if (opts?.failed || opts?.stalled || opts?.unreachable) return 'error'
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return 'muted'
  if (ms <= 0) return 'error'
  if (ms < 80) return 'good'
  if (ms < 180) return 'mid'
  return 'warn'
}

/**
 * Apple HIG zero-false-red semantic latency scale for VPN proxy / website probe RTT:
 * - `< 150 ms`   -> `'good'`  (Green)
 * - `150–349 ms` -> `'mid'`   (Blue — healthy cross-region proxy)
 * - `>= 350 ms`  -> `'warn'`  (Amber — far but reachable; NEVER red!)
 * - Actual failure / timeout (`ms === null` or `ms <= 0`) -> `'error'` (Red)
 * - Untested (`undefined`) -> `'muted'` (Gray)
 */
export function vpnLatencyTier(ms: number | null | undefined): SemanticLatencyTier {
  if (ms === undefined) return 'muted'
  if (ms === null || !Number.isFinite(ms) || ms <= 0) return 'error'
  if (ms < 150) return 'good'
  if (ms < 350) return 'mid'
  return 'warn'
}

// ── OS Kind Detection (Zero False Linux Penguins) ──────────────────────────

const IOS_RE = /\b(?:ios|ipados|iphone|ipad)\b/
const ANDROID_RE = /\bandroid\b/
const MAC_RE = /\b(?:macos|mac\s*os|macintosh|darwin|osx|mac)\b/
const WIN_RE = /\b(?:windows|win32|win64|winnt|mingw|win)\b/
const LINUX_RE =
  /\b(?:linux|ubuntu|debian|centos|fedora|rhel|rocky|alma|opensuse|suse|manjaro|arch|archlinux|kali|alpine|openwrt|nixos|gentoo|mint)\b/

/**
 * Classify a device OS string into a clean platform kind:
 * - Checks `ios` and `android` before desktop OSes (Android UAs contain `linux`).
 * - Checks `mac|darwin` BEFORE `win` (`darwin` contains the substring `win`!).
 * - Matches Linux ONLY on explicit distro/kernel names with word boundaries
 *   (e.g. `\barch\b` never falsely triggers on `aarch64`).
 * - Unknown / absent strings ALWAYS return `'unknown'` (never false Linux!).
 */
export function detectOsKind(os?: string | null): OsKind {
  if (!os) return 'unknown'
  const s = os.trim().toLowerCase()
  if (!s) return 'unknown'
  if (IOS_RE.test(s)) return 'ios'
  if (ANDROID_RE.test(s)) return 'android'
  if (MAC_RE.test(s) || s.includes('darwin') || s.includes('macos')) return 'macos'
  if (WIN_RE.test(s) || s.includes('windows')) return 'windows'
  if (LINUX_RE.test(s)) return 'linux'
  return 'unknown'
}

// ── Invitation Payload Normalizers ─────────────────────────────────────────

export function formatGrantFeatures(
  features: RawDesktopGrantFeatures | string | null | undefined,
): string {
  if (!features) return ''
  if (typeof features === 'string') return features.trim()
  const enabled: string[] = []
  if (features.desktop_view) enabled.push('desktop_view')
  if (features.desktop_control) enabled.push('desktop_control')
  if (features.files) enabled.push('files')
  if (features.clipboard) enabled.push('clipboard')
  if (features.ssh) enabled.push('ssh')
  if (features.exec) enabled.push('exec')
  if (features.network) enabled.push('network')
  return enabled.join(', ')
}

/**
 * Normalize Rust `cmd_invitations` payload (`{ own_account, grants: Vec<(String, GrantInfo)> }`)
 * into a flat UI-ready array where `id` is ALWAYS `grant.invite_id` for `cmd_leave`.
 */
export function normalizeDesktopInvitations(
  payload: RawDesktopInvitationsPayload | null | undefined,
): NormalizedDesktopInvitation[] {
  const rawGrants = payload?.grants
  if (!Array.isArray(rawGrants)) return []
  const out: NormalizedDesktopInvitation[] = []
  for (const entry of rawGrants) {
    let agentId: string | undefined
    let grant: RawDesktopGrantInfo | null = null
    if (Array.isArray(entry) && entry.length >= 2 && entry[1] && typeof entry[1] === 'object') {
      agentId = typeof entry[0] === 'string' ? entry[0] : undefined
      grant = entry[1] as RawDesktopGrantInfo
    } else if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
      grant = entry as RawDesktopGrantInfo
    }
    if (!grant) continue
    const id = String(grant.invite_id ?? grant.id ?? '').trim()
    if (!id) continue
    const inviter = typeof grant.inviter === 'string' ? grant.inviter.trim() : ''
    const org = String(grant.org ?? grant.org_name ?? '').trim()
    const orgName = org || inviter || id
    const features = formatGrantFeatures(grant.features)
    out.push({
      id,
      agent_id: agentId,
      org_name: orgName,
      inviter: inviter || undefined,
      features,
      access_until_ms:
        typeof grant.access_until_ms === 'number' && Number.isFinite(grant.access_until_ms)
          ? grant.access_until_ms
          : undefined,
    })
  }
  return out
}

// ── Pure GPU Fleet / Card Telemetry Helpers ────────────────────────────────

const FAULT_HOST_STATUSES = new Set<string>([
  'driver_missing',
  'driver_reboot_pending',
  'driver_hung',
  'sampler_stalled',
  'unavailable',
])

const APP_LEVEL_XIDS: readonly number[] = [13, 31, 43, 45]
const SAFE_CUDA_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/

export function cardRuntimeKind(
  host: Pick<GpuHostView, 'backend'> | null | undefined,
  card: Pick<GpuCardView, 'backend' | 'uuid' | 'name'>,
): GpuRuntimeKind {
  const b = (card.backend || host?.backend || '').toLowerCase()
  const uuid = card.uuid || ''
  const name = (card.name || '').toLowerCase()
  if (b === 'ascend' || uuid.startsWith('ASCEND-') || name.includes('ascend')) return 'ascend'
  if (b === 'tpu' || uuid.startsWith('TPU-') || name.includes('tpu')) return 'tpu'
  if (b === 'pci' || uuid.startsWith('PCI-')) return 'pci'
  if (b === 'amd' || b === 'rocm') return 'amd'
  if (b === 'intel') return 'intel'
  if (b === 'apple') return 'apple'
  return 'nvidia'
}

export function cardHasFault(card: GpuCardView): boolean {
  if (card.fault_severity != null) return card.fault_severity === 'critical'
  if (card.fault_reasons?.length) return card.fault_reasons.some((r) => r.severity === 'critical')
  if (card.lost || card.remap_failure || card.remap_pending) return true
  if (card.ecc_uncorrected != null && card.ecc_uncorrected > 0) return true
  if (card.xid_errors?.some((c) => !APP_LEVEL_XIDS.includes(c))) return true
  return false
}

export function cardHasWarning(card: GpuCardView): boolean {
  if (card.fault_severity != null) return card.fault_severity === 'warning'
  if (cardHasFault(card)) return false
  if (card.fault_reasons?.length) return card.fault_reasons.some((r) => r.severity === 'warning')
  if (card.throttle && card.throttle.length > 0) return true
  if (card.remapped_rows != null && card.remapped_rows > 0) return true
  if (card.xid_errors && card.xid_errors.length > 0) return true
  return false
}

export function hostHasFault(host: GpuHostView): boolean {
  if (!host.is_online || host.freshness === 'offline') return false
  if (host.host_fault_severity === 'critical' || host.host_fault_severity === 'warning') return true
  if ((host.fault_count ?? 0) > 0) return true
  if (FAULT_HOST_STATUSES.has(host.status)) return true
  return host.gpus.some((g) => cardHasFault(g))
}

export function cardExportCmd(host: GpuHostView, card: GpuCardView): string | null {
  if (!SAFE_CUDA_ID_RE.test(card.uuid)) return null
  const rt = cardRuntimeKind(host, card)
  const quote = (v: string) => `'${v.replace(/'/g, "'\\''")}'`
  if (rt === 'ascend') {
    return `export ASCEND_RT_VISIBLE_DEVICES=${quote(String(card.vendor_index ?? card.idx))}`
  }
  if (rt === 'amd') {
    return `export ROCR_VISIBLE_DEVICES=${quote(String(card.vendor_index ?? card.idx))}`
  }
  if (rt === 'nvidia') {
    return `export CUDA_DEVICE_ORDER=PCI_BUS_ID CUDA_VISIBLE_DEVICES=${quote(card.uuid)}`
  }
  return null
}

export function computeGpuFleetSummary(hosts: readonly GpuHostView[]): GpuFleetSummary {
  const sum: GpuFleetSummary = {
    hosts_total: 0,
    hosts_online: 0,
    gpus_total: 0,
    gpus_free: 0,
    gpus_busy: 0,
    gpus_held_idle: 0,
    gpus_fault: 0,
    gpus_warning: 0,
    gpus_unknown: 0,
    gpus_offline: 0,
    fault_hosts: 0,
    fault_cards: 0,
  }
  for (const view of hosts) {
    sum.hosts_total += 1
    if (view.is_online) sum.hosts_online += 1
    sum.gpus_total += view.total_count

    const hostOffline = !view.is_online || view.freshness === 'offline'
    if (hostOffline) {
      sum.gpus_offline = (sum.gpus_offline ?? 0) + view.total_count
      continue
    }

    const faultCount = view.fault_count ?? 0
    if (view.host_fault_severity != null || faultCount > 0) {
      sum.fault_hosts = (sum.fault_hosts ?? 0) + 1
    }
    sum.fault_cards = (sum.fault_cards ?? 0) + faultCount

    const hostCritical = view.host_fault_severity === 'critical'
    for (const g of view.gpus) {
      const cardCritical = g.fault_severity === 'critical' || cardHasFault(g)
      const cardWarn = g.fault_severity === 'warning' || cardHasWarning(g)
      if (cardWarn) {
        sum.gpus_warning = (sum.gpus_warning ?? 0) + 1
      }
      if (hostCritical || cardCritical) {
        sum.gpus_fault += 1
      } else if (g.state === 'free' && view.freshness === 'fresh' && !view.lagging) {
        sum.gpus_free += 1
      } else if (g.state === 'busy' || g.state === 'unattributed') {
        sum.gpus_busy += 1
      } else if (g.state === 'held_idle') {
        sum.gpus_held_idle += 1
      } else {
        sum.gpus_unknown = (sum.gpus_unknown ?? 0) + 1
      }
    }
  }
  return sum
}
