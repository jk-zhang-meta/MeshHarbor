// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Dedicated Windows-only Game Boost screen for MeshHarbor 9.0.0 Desktop UI.
 *
 * Combines UU-inspired dual-path acceleration telemetry with Apple Sequoia calm
 * spatial design:
 * - Hero acceleration deck with live Boosted RTT vs Direct baseline sparkline,
 *   packet loss & FEC recovery dual progress bars, jitter, and NAT type.
 * - Dual-path Entry Relay (Auto/Manual + primary/backup) & Game Exit (region,
 *   node, Match Lock, probe summary) selectors.
 * - Scheme A Local Installed Games auto-scan strip (strict `data:image/` cover
 *   validation with Apple-style monogram fallback) + native `.exe` picker.
 * - 22 Curated Game Presets library with category filter & deferred search.
 * - Collapsible Advanced Settings disclosure (FEC redundancy, dual-path
 *   multipath, custom process names, custom destination CIDRs).
 */
import {
  type ReactNode,
  useCallback,
  useDeferredValue,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  Check,
  ChevronDown,
  FolderOpen,
  Gamepad2,
  Gauge,
  Globe,
  HardDrive,
  Lock,
  Network,
  RefreshCw,
  Route,
  Save,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Square,
  X,
  Zap,
} from 'lucide-react'
import {
  desktopApi,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type DetectedLocalGame,
  type VpnGameBoostConfig,
  type VpnGameEntryMode,
  type VpnGameFecMode,
  type VpnGameFecPolicy,
  type VpnGameNatType,
  type VpnGameNodeOption,
  type VpnGameRegion,
  type VpnGameTelemetry,
} from '@/platform'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  EmptyState,
  LatencyCompareSparkline,
  LatencyPill,
  LoadingShell,
  PageHeader,
  PresencePill,
  SearchInput,
  SegmentedControl,
  Select,
  Switch,
  Textarea,
  useToast,
  type BadgeTone,
  type LatencyComparePoint,
  type SelectOption,
} from '@/design-system'
import { useI18n } from '@/lib/i18n'
import { useTheme } from '@/lib/theme'
import { cn } from '@/lib/cn'
import { formatPingMs, formatRelativeTime } from '@/lib/format'
import {
  buildGameMonogram,
  findCuratedGamePreset,
  inferCuratedPresetFromProcesses,
  mergeGameBoostPresets,
  resolveBackendGameBoostSelection,
  type CuratedGamePreset,
} from '@/lib/gamePresets'

// ── Constants & Strict Security / Wire Helpers ─────────────────────────────

type PresetCategoryFilter = 'all' | 'fps' | 'moba' | 'action' | 'sandbox' | 'platform'
type FecUiTier = 'auto' | 'low' | 'high' | 'off'
type PendingSaveAction = 'toggle' | 'preset' | 'local' | 'route' | 'advanced' | 'exe' | null

const MAX_SPARKLINE_POINTS = 28

/**
 * Strict Scheme A cover image allowlist:
 * Permits ONLY base64-encoded raster `data:image/*` URLs so external CDN URLs,
 * `javascript:`, `file:`, `blob:`, `data:text/html`, and `data:image/svg+xml`
 * are unconditionally blocked under Desktop CSP & XSS hygiene.
 */
const SAFE_RASTER_DATA_IMAGE_RE =
  /^data:image\/(?:png|jpeg|jpg|webp|gif|bmp|avif|x-icon|vnd\.microsoft\.icon);base64,[A-Za-z0-9+/=\s]+$/i

const IPV4_CIDR_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\/(?:3[0-2]|[12]?\d)$/
const IPV6_CIDR_RE = /^[0-9a-fA-F:]*:[0-9a-fA-F:]*\/(?:12[0-8]|1[01]\d|[1-9]?\d)$/

function getSafeCoverDataUrl(raw?: string | null): string | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed.toLowerCase().startsWith('data:image/')) return null
  if (!SAFE_RASTER_DATA_IMAGE_RE.test(trimmed)) return null
  return trimmed
}

function isValidCidr(raw: string): boolean {
  const s = raw.trim()
  return IPV4_CIDR_RE.test(s) || IPV6_CIDR_RE.test(s)
}

function parseTokenList(raw: string): string[] {
  const parts = raw
    .split(/[\r\n,;]+/)
    .map((item) => item.trim())
    .filter(Boolean)
  const seen = new Set<string>()
  const out: string[] = []
  for (const item of parts) {
    const key = item.toLowerCase()
    if (!seen.has(key)) {
      seen.add(key)
      out.push(item)
    }
  }
  return out
}

function mergeUniqueStrings(
  base: readonly string[],
  additions: readonly string[],
): string[] {
  const out: string[] = []
  const seen = new Set<string>()
  for (const item of [...base, ...additions]) {
    const clean = item.trim()
    if (!clean) continue
    const key = clean.toLowerCase()
    if (!seen.has(key)) {
      seen.add(key)
      out.push(clean)
    }
  }
  return out
}

function fecPolicyToUiTier(
  policy?: VpnGameFecPolicy | null,
  fecMode?: VpnGameFecMode | null,
): FecUiTier {
  const p = policy ?? fecMode?.mode ?? 'adaptive'
  if (p === 'off') return 'off'
  if (p === 'xor_parity') return 'low'
  if (
    p === 'rs_parity' ||
    p === 'dual_path_race' ||
    p === 'dual_duplicate' ||
    p === 'staggered_burst'
  ) {
    return 'high'
  }
  return 'auto'
}

function uiTierToFecPatch(tier: FecUiTier): Pick<
  VpnGameBoostConfig,
  'fec_policy' | 'fec_mode' | 'rs_k' | 'rs_r' | 'xor_k'
> {
  switch (tier) {
    case 'off':
      return {
        fec_policy: 'off',
        fec_mode: { mode: 'off' },
      }
    case 'low':
      return {
        fec_policy: 'xor_parity',
        fec_mode: { mode: 'xor_parity', group_size: 4 },
        xor_k: 4,
      }
    case 'high':
      return {
        fec_policy: 'rs_parity',
        fec_mode: { mode: 'rs_parity', k: 4, r: 3 },
        rs_k: 4,
        rs_r: 3,
      }
    case 'auto':
    default:
      return {
        fec_policy: 'adaptive',
        fec_mode: { mode: 'adaptive', k: 4, r: 2 },
        rs_k: 4,
        rs_r: 2,
      }
  }
}

function formatLossPct(pct: number | null | undefined): string {
  if (pct === null || pct === undefined || !Number.isFinite(pct) || pct < 0) return '—'
  if (pct === 0) return '0%'
  if (pct < 0.1) return '<0.1%'
  return `${pct.toFixed(1)}%`
}

function formatJitterMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0) return '—'
  if (ms < 0.1) return '<0.1 ms'
  if (ms < 10) return `${ms.toFixed(1)} ms`
  return `${Math.round(ms)} ms`
}

function computeLossBarPercent(pct: number | null | undefined): number {
  if (pct === null || pct === undefined || !Number.isFinite(pct) || pct <= 0) return 0
  // Scale 0–10% onto 0–100% with a subtle 6% minimum floor so small non-zero drops remain legible.
  return Math.max(6, Math.min(100, (pct / 10) * 100))
}

function formatNodeOptionLabel(node: VpnGameNodeOption): string {
  const parts: string[] = [node.name]
  if (node.carrier_group) parts.push(node.carrier_group)
  if (typeof node.rtt_ms === 'number' && Number.isFinite(node.rtt_ms) && node.rtt_ms > 0) {
    parts.push(`${Math.round(node.rtt_ms)} ms`)
  }
  return parts.join(' · ')
}

function telemetryToSparklinePoint(telemetry: VpnGameTelemetry): LatencyComparePoint | null {
  const boostedMs =
    typeof telemetry.rtt_ms === 'number' && Number.isFinite(telemetry.rtt_ms) && telemetry.rtt_ms > 0
      ? telemetry.rtt_ms
      : null
  const directMs =
    typeof telemetry.direct_rtt_ms === 'number' &&
    Number.isFinite(telemetry.direct_rtt_ms) &&
    telemetry.direct_rtt_ms > 0
      ? telemetry.direct_rtt_ms
      : null
  if (boostedMs === null && directMs === null) return null
  const effLoss = telemetry.effective_loss_pct ?? telemetry.loss_pct ?? 0
  return {
    boostedMs,
    directMs,
    loss: typeof effLoss === 'number' && Number.isFinite(effLoss) && effLoss > 0.2,
  }
}

function formatGameSourceLabel(
  source: DetectedLocalGame['source'],
  tr: (zh: string, en: string) => string,
): string {
  switch (source) {
    case 'steam':
      return 'Steam'
    case 'epic':
      return 'Epic'
    case 'riot':
      return 'Riot'
    case 'registry':
      return tr('本机安装', 'Installed')
    case 'custom':
    default:
      return tr('自定义', 'Custom')
  }
}

// ── Reusable Sub-Visuals ───────────────────────────────────────────────────

interface GameArtworkTileProps {
  title: string
  monogram: string
  tint: string
  safeCoverUrl: string | null
  coverBroken: boolean
  onCoverError?: () => void
  size: 'sm' | 'md' | 'lg'
  testId?: string
}

function GameArtworkTile({
  title,
  monogram,
  tint,
  safeCoverUrl,
  coverBroken,
  onCoverError,
  size,
  testId,
}: GameArtworkTileProps) {
  const boxCls =
    size === 'lg'
      ? 'h-[60px] w-[124px] rounded-[12px]'
      : size === 'md'
        ? 'h-11 w-[88px] rounded-[10px]'
        : 'h-9 w-9 rounded-[9px]'
  const textCls =
    size === 'lg'
      ? 'text-[17px]'
      : size === 'md'
        ? 'text-[13px]'
        : 'text-[11px]'

  if (safeCoverUrl && !coverBroken) {
    return (
      <div
        data-testid={testId}
        className={cn(
          'relative shrink-0 overflow-hidden border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] [box-shadow:var(--mh-tile-shadow)]',
          boxCls,
        )}
      >
        <img
          src={safeCoverUrl}
          alt={title}
          onError={onCoverError}
          className="h-full w-full object-cover"
        />
      </div>
    )
  }

  return (
    <div
      data-testid={testId}
      aria-hidden="true"
      style={{
        backgroundImage: `radial-gradient(circle at 20% 20%, color-mix(in srgb, ${tint} 24%, transparent), transparent 68%), linear-gradient(135deg, color-mix(in srgb, ${tint} 12%, var(--mh-surface-subtle)), var(--mh-surface-subtle))`,
      }}
      className={cn(
        'relative flex shrink-0 items-center justify-center overflow-hidden border',
        '[border-color:var(--mh-border-strong)] [box-shadow:var(--mh-tile-shadow)]',
        boxCls,
      )}
    >
      <span
        className={cn(
          'font-bold tracking-[-0.03em] mh-mono [color:var(--mh-ink)] select-none',
          textCls,
        )}
      >
        {monogram}
      </span>
      <span
        className="absolute inset-x-0 bottom-0 h-[3px]"
        style={{ backgroundColor: tint }}
      />
    </div>
  )
}

interface GameCoverBannerProps {
  title: string
  monogram: string
  subtitleTag?: string
  tint: string
  safeCoverUrl: string | null
  coverBroken: boolean
  onCoverError?: () => void
  topLeftBadge?: ReactNode
  selected: boolean
  checkTestId?: string
  testId?: string
}

/**
 * Full-width Steam-header ratio (`460:215`) visual artwork banner for Installed
 * Games and Curated Game Presets. Renders cached Scheme A `data:image/*` art
 * when available, or a layered Apple Sequoia tonal monogram banner otherwise.
 */
function GameCoverBanner({
  title,
  monogram,
  subtitleTag,
  tint,
  safeCoverUrl,
  coverBroken,
  onCoverError,
  topLeftBadge,
  selected,
  checkTestId,
  testId,
}: GameCoverBannerProps) {
  const showImage = Boolean(safeCoverUrl && !coverBroken)

  return (
    <div
      data-testid={testId}
      data-has-cover={showImage ? 'true' : 'false'}
      className="relative aspect-[460/215] w-full overflow-hidden border-b [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)]"
    >
      {showImage ? (
        <>
          <img
            src={safeCoverUrl!}
            alt={title}
            loading="lazy"
            onError={onCoverError}
            className="h-full w-full object-cover transition-transform duration-200 ease-out group-hover:scale-[1.03]"
          />
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-0 bg-gradient-to-t from-black/40 via-transparent to-black/15"
          />
        </>
      ) : (
        <div
          aria-hidden="true"
          style={{
            backgroundImage: `radial-gradient(circle at 18% 22%, color-mix(in srgb, ${tint} 28%, transparent), transparent 62%), radial-gradient(circle at 86% 84%, color-mix(in srgb, ${tint} 18%, transparent), transparent 58%), linear-gradient(135deg, color-mix(in srgb, ${tint} 10%, var(--mh-surface-subtle)), var(--mh-canvas))`,
          }}
          className="relative flex h-full w-full flex-col items-center justify-center px-4 text-center"
        >
          <span className="text-[26px] font-bold leading-none tracking-[-0.04em] mh-mono [color:var(--mh-ink)] opacity-90 select-none">
            {monogram}
          </span>
          {subtitleTag && (
            <span className="mt-1.5 max-w-[85%] truncate text-[10.5px] font-medium tracking-[0.02em] [color:var(--mh-ink-muted)] select-none">
              {subtitleTag}
            </span>
          )}
          <span
            className="absolute inset-x-0 bottom-0 h-[3px]"
            style={{ backgroundColor: tint }}
          />
        </div>
      )}

      {topLeftBadge && (
        <div className="pointer-events-none absolute left-2.5 top-2.5 flex items-center gap-1">
          {topLeftBadge}
        </div>
      )}

      {selected && (
        <span
          data-testid={checkTestId}
          aria-hidden="true"
          className="absolute right-2.5 top-2.5 flex h-6 w-6 items-center justify-center rounded-full [background:var(--mh-primary)] text-white shadow-sm ring-2 ring-white/80"
        >
          <Check className="h-3.5 w-3.5" strokeWidth={2.75} />
        </span>
      )}
    </div>
  )
}

// ── Main Game Boost Page ───────────────────────────────────────────────────

export function GameBoostPage() {
  const { tr, locale } = useI18n()
  const { theme } = useTheme()
  const toast = useToast()
  const queryClient = useQueryClient()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()

  // Local UI state
  const [uiSelectedPresetId, setUiSelectedPresetId] = useState<string | null>(null)
  const [selectedLocalGameId, setSelectedLocalGameId] = useState<string | null>(null)
  const [presetCategory, setPresetCategory] = useState<PresetCategoryFilter>('all')
  const [presetSearch, setPresetSearch] = useState('')
  const deferredPresetSearch = useDeferredValue(presetSearch)

  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [draftFecTier, setDraftFecTier] = useState<FecUiTier>('auto')
  const [draftDualPath, setDraftDualPath] = useState(true)
  const [draftProcessesText, setDraftProcessesText] = useState('')
  const [draftCidrsText, setDraftCidrsText] = useState('')
  const [isAdvancedDirty, setIsAdvancedDirty] = useState(false)

  const [pendingAction, setPendingAction] = useState<PendingSaveAction>(null)
  const [pickingExe, setPickingExe] = useState(false)
  const [failedCoverIds, setFailedCoverIds] = useState<ReadonlySet<string>>(() => new Set())
  const [lastProbeNotes, setLastProbeNotes] = useState<string[]>([])
  const [latencyHistory, setLatencyHistory] = useState<LatencyComparePoint[]>([])

  const lastTelemetrySampleKeyRef = useRef<string | null>(null)

  // Reset per-account ephemeral UI state whenever the account epoch advances.
  useEffect(() => {
    setUiSelectedPresetId(null)
    setSelectedLocalGameId(null)
    setIsAdvancedDirty(false)
    setLastProbeNotes([])
    setLatencyHistory([])
    setFailedCoverIds(new Set())
    lastTelemetrySampleKeyRef.current = null
  }, [epoch])

  // Queries — strictly scoped to `queryKeys.gameBoost.*(epoch)` + `useDocumentVisible()`
  const configQuery = useQuery({
    queryKey: queryKeys.gameBoost.config(epoch),
    queryFn: () => desktopApi.gameBoost.getConfig(),
    refetchInterval: visible ? 5_000 : false,
    staleTime: 3_000,
  })

  const localGamesQuery = useQuery({
    queryKey: queryKeys.gameBoost.localGames(epoch),
    queryFn: () => desktopApi.gameBoost.scanLocalGames(),
    refetchInterval: false,
    staleTime: 60_000,
    enabled: visible,
  })

  const config = configQuery.data ?? null
  const telemetry = config?.telemetry ?? null
  const localGames = useMemo(
    () => localGamesQuery.data?.games ?? [],
    [localGamesQuery.data?.games],
  )
  const scanPresetCovers = useMemo(
    () => localGamesQuery.data?.preset_covers ?? {},
    [localGamesQuery.data?.preset_covers],
  )

  const installedPresetIds = useMemo(() => {
    const set = new Set<string>()
    for (const g of localGames) {
      if (g.preset_id) set.add(g.preset_id.trim().toLowerCase())
    }
    return set
  }, [localGames])

  // Scheme A local cover map for every preset: prefers installed local game art,
  // then falls back to cached Steam librarycache art (`preset_covers`) for uninstalled presets.
  const coverByPresetId = useMemo(() => {
    const map = new Map<string, string>()
    for (const [presetId, rawUrl] of Object.entries(scanPresetCovers)) {
      const safe = getSafeCoverDataUrl(rawUrl)
      if (safe) map.set(presetId.trim().toLowerCase(), safe)
    }
    for (const g of localGames) {
      if (!g.preset_id) continue
      const safe = getSafeCoverDataUrl(g.cover_data_url)
      if (safe) map.set(g.preset_id.trim().toLowerCase(), safe)
    }
    return map
  }, [localGames, scanPresetCovers])

  const appendSparklineSample = useCallback((nextTelemetry: VpnGameTelemetry | null | undefined) => {
    if (!nextTelemetry) return
    const point = telemetryToSparklinePoint(nextTelemetry)
    if (!point) return
    setLatencyHistory((prev) => {
      if (prev.length === 0) {
        // Seed two identical measured anchor points so canvas renders an honest baseline immediately.
        return [point, point]
      }
      return [...prev.slice(-(MAX_SPARKLINE_POINTS - 1)), point]
    })
  }, [])

  // Record incoming telemetry snapshots onto the rolling comparison chart without duplicating identical polls.
  useEffect(() => {
    if (!telemetry) return
    const key = [
      telemetry.probed_at_ms ?? 'na',
      telemetry.rtt_ms ?? 'na',
      telemetry.direct_rtt_ms ?? 'na',
      telemetry.effective_loss_pct ?? telemetry.loss_pct ?? 'na',
    ].join('|')
    if (key === lastTelemetrySampleKeyRef.current) return
    lastTelemetrySampleKeyRef.current = key
    appendSparklineSample(telemetry)
  }, [telemetry, appendSparklineSample])

  // Sync Advanced Settings draft from authoritative config when user has no unsaved edits.
  const configAdvancedSignature = useMemo(() => {
    if (!config) return ''
    return JSON.stringify({
      fec: fecPolicyToUiTier(config.fec_policy, config.fec_mode),
      dual: Boolean(config.dual_path_enabled),
      procs: config.custom_processes ?? [],
      cidrs: config.custom_cidrs ?? [],
    })
  }, [config])

  useEffect(() => {
    if (!config || isAdvancedDirty) return
    setDraftFecTier(fecPolicyToUiTier(config.fec_policy, config.fec_mode))
    setDraftDualPath(Boolean(config.dual_path_enabled))
    setDraftProcessesText((config.custom_processes ?? []).join('\n'))
    setDraftCidrsText((config.custom_cidrs ?? []).join('\n'))
  }, [config, configAdvancedSignature, isAdvancedDirty])

  // Mutations
  const saveConfigMutation = useMutation({
    mutationFn: async (vars: {
      nextConfig: VpnGameBoostConfig
      action: PendingSaveAction
      successMessage?: string
    }) => {
      const saved = await desktopApi.gameBoost.saveConfig(vars.nextConfig)
      return { saved, vars }
    },
    onMutate: (vars) => {
      setPendingAction(vars.action)
    },
    onSuccess: ({ saved, vars }) => {
      queryClient.setQueryData(queryKeys.gameBoost.config(epoch), saved)
      if (vars.action === 'advanced') {
        setIsAdvancedDirty(false)
      }
      if (vars.successMessage) {
        toast.success(vars.successMessage)
      }
    },
    onError: (err) => {
      const detail = err instanceof Error ? err.message : String(err)
      toast.error(
        tr(`保存游戏加速配置失败：${detail}`, `Failed to save Game Boost settings: ${detail}`),
      )
    },
    onSettled: () => {
      setPendingAction(null)
    },
  })

  const probeMutation = useMutation({
    mutationFn: () => desktopApi.gameBoost.probe({}),
    onSuccess: (res) => {
      if (res.config) {
        queryClient.setQueryData(queryKeys.gameBoost.config(epoch), res.config)
      } else if (res.telemetry) {
        queryClient.setQueryData<VpnGameBoostConfig | undefined>(
          queryKeys.gameBoost.config(epoch),
          (prev) => (prev ? { ...prev, telemetry: res.telemetry } : prev),
        )
      }
      if (res.telemetry) {
        lastTelemetrySampleKeyRef.current = [
          res.telemetry.probed_at_ms ?? Date.now(),
          res.telemetry.rtt_ms ?? 'na',
          res.telemetry.direct_rtt_ms ?? 'na',
          res.telemetry.effective_loss_pct ?? res.telemetry.loss_pct ?? 'na',
        ].join('|')
        appendSparklineSample(res.telemetry)
      }
      setLastProbeNotes(Array.isArray(res.notes) ? res.notes.filter(Boolean) : [])
      const rttText = formatPingMs(res.telemetry?.rtt_ms)
      toast.success(
        tr(`链路实测完成：加速延迟 ${rttText}`, `Path probe finished: boosted RTT ${rttText}`),
      )
    },
    onError: (err) => {
      const detail = err instanceof Error ? err.message : String(err)
      toast.error(tr(`链路实测失败：${detail}`, `Path probe failed: ${detail}`))
    },
  })

  // Derived preset catalog & active game identity
  const mergedPresets = useMemo(
    () => mergeGameBoostPresets(config?.presets),
    [config?.presets],
  )

  const curatedGameCount = useMemo(
    () => mergedPresets.filter((p) => p.id !== 'custom').length,
    [mergedPresets],
  )

  const selectedPresetId = useMemo(
    () =>
      inferCuratedPresetFromProcesses(
        config?.active_preset_id,
        config?.custom_processes,
        uiSelectedPresetId,
      ),
    [config?.active_preset_id, config?.custom_processes, uiSelectedPresetId],
  )

  const activePreset = useMemo<CuratedGamePreset | undefined>(
    () =>
      mergedPresets.find((p) => p.id === selectedPresetId) ??
      findCuratedGamePreset(selectedPresetId),
    [mergedPresets, selectedPresetId],
  )

  const activeProcessesLower = useMemo(() => {
    const set = new Set<string>()
    for (const p of config?.custom_processes ?? []) {
      const clean = p.trim().toLowerCase()
      if (clean) set.add(clean)
    }
    for (const p of activePreset?.processes ?? []) {
      const clean = p.trim().toLowerCase()
      if (clean) set.add(clean)
    }
    return set
  }, [config?.custom_processes, activePreset?.processes])

  const activeLocalGame = useMemo<DetectedLocalGame | undefined>(() => {
    if (selectedLocalGameId) {
      const direct = localGames.find((g) => g.id === selectedLocalGameId)
      if (direct) return direct
    }
    if (selectedPresetId && selectedPresetId !== 'custom') {
      const byPreset = localGames.find((g) => g.preset_id === selectedPresetId)
      if (byPreset) return byPreset
      const presetProcs = new Set(
        (activePreset?.processes ?? []).map((p) => p.trim().toLowerCase()).filter(Boolean),
      )
      if (presetProcs.size > 0) {
        return localGames.find((g) =>
          g.processes.some((proc) => presetProcs.has(proc.toLowerCase())),
        )
      }
      return undefined
    }
    return localGames.find(
      (g) =>
        g.processes.length > 0 &&
        g.processes.some((proc) => activeProcessesLower.has(proc.toLowerCase())),
    )
  }, [
    selectedLocalGameId,
    localGames,
    selectedPresetId,
    activePreset?.processes,
    activeProcessesLower,
  ])

  const activeGameTitle = useMemo(() => {
    if (activePreset && activePreset.id !== 'custom') {
      return tr(activePreset.nameZh, activePreset.name)
    }
    if (activeLocalGame) {
      return activeLocalGame.name
    }
    const firstCustom = config?.custom_processes?.[0]
    if (firstCustom) {
      return firstCustom.replace(/\.exe$/i, '')
    }
    return tr('自定义游戏', 'Custom Game')
  }, [activePreset, activeLocalGame, config?.custom_processes, tr])

  const activeMonogram = useMemo(() => {
    if (activePreset && activePreset.id !== 'custom') return activePreset.monogram
    if (activeLocalGame) return buildGameMonogram(activeLocalGame.name)
    return buildGameMonogram(activeGameTitle)
  }, [activePreset, activeLocalGame, activeGameTitle])

  const activeTint = activePreset?.tint ?? '#007AFF'
  const activeSafeCover =
    getSafeCoverDataUrl(activeLocalGame?.cover_data_url) ??
    (selectedPresetId && selectedPresetId !== 'custom'
      ? coverByPresetId.get(selectedPresetId.toLowerCase()) ?? null
      : null)
  const activeCoverKey = activeLocalGame?.id ?? `preset:${selectedPresetId || 'hero'}`

  const activeProcessList = useMemo(
    () => mergeUniqueStrings(activePreset?.processes ?? [], config?.custom_processes ?? []),
    [activePreset?.processes, config?.custom_processes],
  )

  // Filtered presets (category + deferred search)
  const filteredPresets = useMemo(() => {
    const q = deferredPresetSearch.trim().toLowerCase()
    return mergedPresets.filter((preset) => {
      if (presetCategory !== 'all' && preset.category !== presetCategory) {
        return false
      }
      if (!q) return true
      return (
        preset.name.toLowerCase().includes(q) ||
        preset.nameZh.toLowerCase().includes(q) ||
        preset.id.toLowerCase().includes(q) ||
        preset.shortTag.toLowerCase().includes(q) ||
        preset.monogram.toLowerCase().includes(q) ||
        preset.processes.some((p) => p.toLowerCase().includes(q))
      )
    })
  }, [mergedPresets, presetCategory, deferredPresetSearch])

  // Entry & Exit node options
  const availableEntries = useMemo(
    () => config?.available_entries ?? [],
    [config?.available_entries],
  )
  const availableExits = useMemo(
    () => config?.available_exits ?? [],
    [config?.available_exits],
  )

  const entryMode: VpnGameEntryMode = config?.entry_mode === 'manual' ? 'manual' : 'auto'
  const effectiveRegion: VpnGameRegion = config?.exit_region ?? config?.region ?? 'auto'

  const selectedEntry = useMemo(
    () =>
      availableEntries.find((e) => e.id === config?.primary_entry_id) ??
      availableEntries.find((e) => e.name === telemetry?.active_primary_entry) ??
      availableEntries[0] ??
      null,
    [availableEntries, config?.primary_entry_id, telemetry?.active_primary_entry],
  )

  const filteredExits = useMemo(() => {
    if (effectiveRegion === 'auto') return availableExits
    const matched = availableExits.filter(
      (ex) => (ex.region ?? '').toLowerCase() === effectiveRegion.toLowerCase(),
    )
    return matched.length > 0 ? matched : availableExits
  }, [availableExits, effectiveRegion])

  const selectedExit = useMemo(
    () =>
      availableExits.find((e) => e.id === config?.exit_node_id) ??
      availableExits.find((e) => e.name === telemetry?.active_exit_node) ??
      filteredExits[0] ??
      null,
    [availableExits, filteredExits, config?.exit_node_id, telemetry?.active_exit_node],
  )

  const primaryEntrySelectOptions = useMemo<SelectOption[]>(() => {
    const opts: SelectOption[] = [
      { value: '', label: tr('自动选择最优入口', 'Auto-select best entry') },
      ...availableEntries.map((entry) => ({
        value: entry.id,
        label: formatNodeOptionLabel(entry),
        disabled: entry.online === false,
      })),
    ]
    const currentId = config?.primary_entry_id ?? ''
    if (currentId && !availableEntries.some((entry) => entry.id === currentId)) {
      opts.push({ value: currentId, label: telemetry?.active_primary_entry || currentId })
    }
    return opts
  }, [availableEntries, config?.primary_entry_id, telemetry?.active_primary_entry, tr])

  const backupEntrySelectOptions = useMemo<SelectOption[]>(() => {
    const primaryId = config?.primary_entry_id ?? ''
    const opts: SelectOption[] = [
      { value: '', label: tr('自动分配备用入口', 'Auto-assign backup entry') },
      ...availableEntries.map((entry) => ({
        value: entry.id,
        label:
          entry.id === primaryId
            ? `${formatNodeOptionLabel(entry)} (${tr('主入口', 'Primary')})`
            : formatNodeOptionLabel(entry),
        disabled: entry.online === false || entry.id === primaryId,
      })),
    ]
    const currentId = config?.backup_entry_id ?? ''
    if (currentId && !availableEntries.some((entry) => entry.id === currentId)) {
      opts.push({ value: currentId, label: telemetry?.active_backup_entry || currentId })
    }
    return opts
  }, [
    availableEntries,
    config?.primary_entry_id,
    config?.backup_entry_id,
    telemetry?.active_backup_entry,
    tr,
  ])

  const regionSelectOptions = useMemo<SelectOption[]>(
    () => [
      { value: 'auto', label: tr('自动匹配区服', 'Auto Region') },
      { value: 'hk', label: tr('香港区服 (HK)', 'Hong Kong (HK)') },
      { value: 'jp', label: tr('日本东京 (JP)', 'Tokyo, Japan (JP)') },
      { value: 'sg', label: tr('新加坡 (SG)', 'Singapore (SG)') },
      { value: 'us_west', label: tr('美西节点 (US West)', 'US West (US)') },
      { value: 'eu', label: tr('欧洲节点 (EU)', 'Europe (EU)') },
    ],
    [tr],
  )

  const exitSelectOptions = useMemo<SelectOption[]>(() => {
    const opts: SelectOption[] = [
      { value: '', label: tr('自动选择最优出口', 'Auto-select best exit') },
      ...filteredExits.map((exit) => ({
        value: exit.id,
        label: formatNodeOptionLabel(exit),
        disabled: exit.online === false,
      })),
    ]
    const currentId = config?.exit_node_id ?? ''
    if (currentId && !filteredExits.some((exit) => exit.id === currentId)) {
      const fromAll = availableExits.find((exit) => exit.id === currentId)
      opts.push({
        value: currentId,
        label: fromAll ? formatNodeOptionLabel(fromAll) : telemetry?.active_exit_node || currentId,
      })
    }
    return opts
  }, [filteredExits, availableExits, config?.exit_node_id, telemetry?.active_exit_node, tr])

  // Telemetry derivations (strict zero-false-red)
  const boostedRtt = telemetry?.rtt_ms ?? null
  const directRtt = telemetry?.direct_rtt_ms ?? null
  const rttDelta =
    typeof boostedRtt === 'number' &&
    Number.isFinite(boostedRtt) &&
    boostedRtt > 0 &&
    typeof directRtt === 'number' &&
    Number.isFinite(directRtt) &&
    directRtt > 0
      ? Math.round(boostedRtt - directRtt)
      : null
  const rttImprovePct =
    rttDelta !== null && boostedRtt !== null && directRtt !== null && directRtt > 0
      ? Math.round(((directRtt - boostedRtt) / directRtt) * 100)
      : null

  const rawLossPct = telemetry?.raw_loss_pct ?? telemetry?.loss_pct ?? null
  const effectiveLossPct = telemetry?.effective_loss_pct ?? telemetry?.loss_pct ?? null
  const fecRecoveredCount = telemetry?.fec_recovered_packets ?? 0
  const jitterMs = telemetry?.jitter_ms ?? null
  const gameScore = telemetry?.game_score ?? null

  const jitterAssessment = useMemo<{ label: string; tone: BadgeTone }>(() => {
    if (jitterMs === null || !Number.isFinite(jitterMs)) {
      return { label: tr('待实测', 'Pending'), tone: 'neutral' }
    }
    if (jitterMs <= 3) return { label: tr('极稳', 'Ultra Stable'), tone: 'success' }
    if (jitterMs <= 10) return { label: tr('平稳', 'Stable'), tone: 'primary' }
    return { label: tr('轻度波动', 'Variable'), tone: 'warning' }
  }, [jitterMs, tr])

  const natDisplay = useMemo<{
    headline: string
    short: string
    badge: string
    tone: BadgeTone
  }>(() => {
    const natType: VpnGameNatType = telemetry?.nat_type ?? 'unknown'
    switch (natType) {
      case 'full_cone':
        return {
          headline: tr('NAT Type A · Full Cone', 'NAT Type A · Full Cone'),
          short: tr('全锥型 (A)', 'Full Cone'),
          badge: tr('最佳联机', 'Optimal'),
          tone: 'success',
        }
      case 'restricted':
        return {
          headline: tr('NAT Type B · 受限锥型', 'NAT Type B · Restricted'),
          short: tr('受限锥 (B)', 'Restricted'),
          badge: tr('良好', 'Good'),
          tone: 'primary',
        }
      case 'port_restricted':
        return {
          headline: tr('NAT Type C · 端口受限', 'NAT Type C · Port Restricted'),
          short: tr('端口受限 (C)', 'Port Restricted'),
          badge: tr('常规', 'Moderate'),
          tone: 'warning',
        }
      case 'symmetric':
        return {
          headline: tr('NAT Type D · 对称型', 'NAT Type D · Symmetric'),
          short: tr('对称型 (D)', 'Symmetric'),
          badge: tr('建议切线', 'Strict'),
          tone: 'warning',
        }
      case 'unknown':
      default:
        return {
          headline: tr('尚未检测 NAT', 'NAT Not Probed'),
          short: tr('待检测', 'Pending'),
          badge: tr('未实测', 'Idle'),
          tone: 'neutral',
        }
    }
  }, [telemetry?.nat_type, tr])

  const activeFecLabel = useMemo(() => {
    const tier = fecPolicyToUiTier(config?.fec_policy, config?.fec_mode)
    if (tier === 'off') return tr('关闭', 'Off')
    if (tier === 'low') return tr('轻度冗余 (XOR)', 'Low (XOR)')
    if (tier === 'high') return tr('强力抗丢包 (RS)', 'High (RS)')
    return tr('自适应抗丢包', 'Adaptive FEC')
  }, [config?.fec_policy, config?.fec_mode, tr])

  const coexistsWithVpn = Boolean(
    telemetry?.vpn_running ||
      telemetry?.engine_mode === 'coexist_with_mihomo' ||
      config?.engine_mode === 'coexist_with_mihomo',
  )

  // Advanced draft parsed values
  const draftProcessesParsed = useMemo(
    () => parseTokenList(draftProcessesText),
    [draftProcessesText],
  )
  const draftCidrsParsed = useMemo(() => parseTokenList(draftCidrsText), [draftCidrsText])
  const invalidCidrs = useMemo(
    () => draftCidrsParsed.filter((cidr) => !isValidCidr(cidr)),
    [draftCidrsParsed],
  )

  // Event Handlers
  const markCoverFailed = useCallback((id: string) => {
    setFailedCoverIds((prev) => {
      if (prev.has(id)) return prev
      const next = new Set(prev)
      next.add(id)
      return next
    })
  }, [])

  const handleToggleBoost = useCallback(() => {
    if (!config) return
    const nextEnabled = !config.enabled
    const resolved = resolveBackendGameBoostSelection(
      selectedPresetId,
      config.custom_processes ?? [],
      config.presets,
    )
    saveConfigMutation.mutate({
      action: 'toggle',
      nextConfig: {
        ...config,
        enabled: nextEnabled,
        active_preset_id: resolved.active_preset_id,
        custom_processes: resolved.custom_processes,
      },
      successMessage: nextEnabled
        ? tr(`已开启「${activeGameTitle}」加速`, `Boost started for ${activeGameTitle}`)
        : tr('已暂停游戏加速', 'Game Boost stopped'),
    })
  }, [config, selectedPresetId, activeGameTitle, saveConfigMutation, tr])

  const handleProbe = useCallback(() => {
    probeMutation.mutate()
  }, [probeMutation])

  const handleEntryModeChange = useCallback(
    (nextMode: VpnGameEntryMode) => {
      if (!config) return
      saveConfigMutation.mutate({
        action: 'route',
        nextConfig: {
          ...config,
          entry_mode: nextMode,
        },
        successMessage:
          nextMode === 'auto'
            ? tr('入口已切换为自动优选', 'Entry relay switched to Auto')
            : tr('入口已切换为手动指定', 'Entry relay switched to Manual'),
      })
    },
    [config, saveConfigMutation, tr],
  )

  const handlePrimaryEntryChange = useCallback(
    (nextId: string) => {
      if (!config) return
      const cleanId = nextId || null
      const nextMode: VpnGameEntryMode = cleanId ? 'manual' : 'auto'
      const nextBackup = config.backup_entry_id === cleanId ? null : config.backup_entry_id
      saveConfigMutation.mutate({
        action: 'route',
        nextConfig: {
          ...config,
          entry_mode: nextMode,
          primary_entry_id: cleanId,
          backup_entry_id: nextBackup,
        },
      })
    },
    [config, saveConfigMutation],
  )

  const handleBackupEntryChange = useCallback(
    (nextId: string) => {
      if (!config) return
      const cleanId = nextId || null
      saveConfigMutation.mutate({
        action: 'route',
        nextConfig: {
          ...config,
          backup_entry_id: cleanId,
          dual_path_enabled: cleanId ? true : config.dual_path_enabled,
        },
      })
    },
    [config, saveConfigMutation],
  )

  const handleRegionChange = useCallback(
    (nextRegionRaw: string) => {
      if (!config) return
      const nextRegion = nextRegionRaw as VpnGameRegion
      const regionExits =
        nextRegion === 'auto'
          ? availableExits
          : availableExits.filter(
              (ex) => (ex.region ?? '').toLowerCase() === nextRegion.toLowerCase(),
            )
      const currentStillMatches = regionExits.some((ex) => ex.id === config.exit_node_id)
      const nextExitId =
        nextRegion === 'auto'
          ? config.exit_node_id
          : currentStillMatches
            ? config.exit_node_id
            : (regionExits[0]?.id ?? null)

      saveConfigMutation.mutate({
        action: 'route',
        nextConfig: {
          ...config,
          region: nextRegion,
          exit_region: nextRegion,
          exit_node_id: nextExitId,
        },
      })
    },
    [config, availableExits, saveConfigMutation],
  )

  const handleExitNodeChange = useCallback(
    (nextExitIdRaw: string) => {
      if (!config) return
      const cleanExitId = nextExitIdRaw || null
      const exitMeta = cleanExitId
        ? availableExits.find((ex) => ex.id === cleanExitId)
        : undefined
      const validRegion =
        exitMeta?.region === 'hk' ||
        exitMeta?.region === 'jp' ||
        exitMeta?.region === 'sg' ||
        exitMeta?.region === 'us_west' ||
        exitMeta?.region === 'eu'
          ? exitMeta.region
          : undefined

      saveConfigMutation.mutate({
        action: 'route',
        nextConfig: {
          ...config,
          exit_node_id: cleanExitId,
          ...(validRegion ? { region: validRegion, exit_region: validRegion } : {}),
        },
      })
    },
    [config, availableExits, saveConfigMutation],
  )

  const handleMatchLockChange = useCallback(
    (checked: boolean) => {
      if (!config) return
      saveConfigMutation.mutate({
        action: 'route',
        nextConfig: {
          ...config,
          pin_during_match: checked,
        },
        successMessage: checked
          ? tr('已开启对局路线锁定', 'Match Lock enabled')
          : tr('已关闭对局路线锁定', 'Match Lock disabled'),
      })
    },
    [config, saveConfigMutation, tr],
  )

  const handleSelectLocalGame = useCallback(
    (game: DetectedLocalGame) => {
      if (!config) return
      const targetPresetId =
        game.preset_id && findCuratedGamePreset(game.preset_id) ? game.preset_id : 'custom'
      const mergedProcesses = mergeUniqueStrings(config.custom_processes ?? [], game.processes)
      const resolved = resolveBackendGameBoostSelection(
        targetPresetId,
        mergedProcesses,
        config.presets,
      )
      setUiSelectedPresetId(targetPresetId)
      setSelectedLocalGameId(game.id)
      saveConfigMutation.mutate({
        action: 'local',
        nextConfig: {
          ...config,
          active_preset_id: resolved.active_preset_id,
          custom_processes: resolved.custom_processes,
        },
        successMessage: tr(
          `已选择「${game.name}」并同步加速进程`,
          `Selected ${game.name} and updated boost processes`,
        ),
      })
    },
    [config, saveConfigMutation, tr],
  )

  const handleSelectPreset = useCallback(
    (preset: CuratedGamePreset) => {
      if (!config) return
      const resolved = resolveBackendGameBoostSelection(
        preset.id,
        config.custom_processes ?? [],
        config.presets,
      )
      setUiSelectedPresetId(preset.id)
      const matchingLocal = localGames.find((g) => g.preset_id === preset.id)
      setSelectedLocalGameId(matchingLocal?.id ?? null)
      const label = tr(preset.nameZh, preset.name)
      saveConfigMutation.mutate({
        action: 'preset',
        nextConfig: {
          ...config,
          active_preset_id: resolved.active_preset_id,
          custom_processes: resolved.custom_processes,
        },
        successMessage: tr(`已切换加速预设：${label}`, `Switched game preset to ${label}`),
      })
    },
    [config, localGames, saveConfigMutation, tr],
  )

  const handleScanLocalGames = useCallback(async () => {
    const result = await localGamesQuery.refetch()
    if (result.isError) {
      const detail = result.error instanceof Error ? result.error.message : String(result.error)
      toast.error(tr(`扫描本机游戏失败：${detail}`, `Local game scan failed: ${detail}`))
      return
    }
    const count = result.data?.games?.length ?? 0
    toast.info(
      tr(`扫描完成，发现 ${count} 款本机已安装游戏`, `Scan complete — found ${count} installed games`),
    )
  }, [localGamesQuery, toast, tr])

  const handlePickExecutable = useCallback(async () => {
    if (!config || pickingExe) return
    setPickingExe(true)
    try {
      const picked = await desktopApi.gameBoost.pickGameExecutable()
      if (picked.cancelled || !picked.process_name?.trim()) return
      const procName = picked.process_name.trim()
      const mergedProcesses = mergeUniqueStrings(config.custom_processes ?? [], [procName])
      setUiSelectedPresetId('custom')
      setSelectedLocalGameId(null)
      saveConfigMutation.mutate({
        action: 'exe',
        nextConfig: {
          ...config,
          active_preset_id: 'custom',
          custom_processes: mergedProcesses,
        },
        successMessage: tr(
          `已添加加速程序：${picked.display_name || procName}`,
          `Added executable: ${picked.display_name || procName}`,
        ),
      })
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err)
      toast.error(tr(`选择程序失败：${detail}`, `Failed to pick executable: ${detail}`))
    } finally {
      setPickingExe(false)
    }
  }, [config, pickingExe, saveConfigMutation, toast, tr])

  const handleRemoveDraftProcess = useCallback((targetProc: string) => {
    setDraftProcessesText((prev) => {
      const next = parseTokenList(prev).filter(
        (p) => p.toLowerCase() !== targetProc.toLowerCase(),
      )
      return next.join('\n')
    })
    setIsAdvancedDirty(true)
  }, [])

  const handleResetAdvancedDraft = useCallback(() => {
    if (!config) return
    setDraftFecTier(fecPolicyToUiTier(config.fec_policy, config.fec_mode))
    setDraftDualPath(Boolean(config.dual_path_enabled))
    setDraftProcessesText((config.custom_processes ?? []).join('\n'))
    setDraftCidrsText((config.custom_cidrs ?? []).join('\n'))
    setIsAdvancedDirty(false)
  }, [config])

  const handleSaveAdvanced = useCallback(() => {
    if (!config || invalidCidrs.length > 0) return
    const fecPatch = uiTierToFecPatch(draftFecTier)
    saveConfigMutation.mutate({
      action: 'advanced',
      nextConfig: {
        ...config,
        ...fecPatch,
        dual_path_enabled: draftDualPath,
        custom_processes: draftProcessesParsed,
        custom_cidrs: draftCidrsParsed,
      },
      successMessage: tr('高级加速设置已保存并生效', 'Advanced boost settings saved'),
    })
  }, [
    config,
    invalidCidrs.length,
    draftFecTier,
    draftDualPath,
    draftProcessesParsed,
    draftCidrsParsed,
    saveConfigMutation,
    tr,
  ])

  // Segmented control option lists
  const entryModeOptions = useMemo(
    () => [
      { value: 'auto' as const, label: tr('自动优选', 'Auto'), testId: 'entry-mode-auto' },
      { value: 'manual' as const, label: tr('手动选择', 'Manual'), testId: 'entry-mode-manual' },
    ],
    [tr],
  )

  const categoryOptions = useMemo(
    () => [
      { value: 'all' as const, label: tr('全部', 'All'), testId: 'game-cat-all' },
      { value: 'fps' as const, label: tr('射击', 'FPS'), testId: 'game-cat-fps' },
      { value: 'moba' as const, label: tr('MOBA', 'MOBA'), testId: 'game-cat-moba' },
      { value: 'action' as const, label: tr('动作', 'Action'), testId: 'game-cat-action' },
      { value: 'sandbox' as const, label: tr('沙盒', 'Sandbox'), testId: 'game-cat-sandbox' },
      { value: 'platform' as const, label: tr('平台', 'Platform'), testId: 'game-cat-platform' },
    ],
    [tr],
  )

  const fecTierOptions = useMemo(
    () => [
      { value: 'auto' as const, label: tr('自适应', 'Auto'), testId: 'fec-tier-auto' },
      { value: 'low' as const, label: tr('轻度', 'Low'), testId: 'fec-tier-low' },
      { value: 'high' as const, label: tr('强力', 'High'), testId: 'fec-tier-high' },
      { value: 'off' as const, label: tr('关闭', 'Off'), testId: 'fec-tier-off' },
    ],
    [tr],
  )

  // Initial loading / fatal error guard
  if (configQuery.isLoading && !config) {
    return (
      <div data-testid="game-boost-page" className="space-y-4">
        <PageHeader
          icon={<Gamepad2 className="h-[18px] w-[18px]" strokeWidth={1.9} />}
          title={tr('游戏加速', 'Game Boost')}
          badge={<Badge tone="primary" size="xs">Windows</Badge>}
          subtitle={tr(
            '游戏流量走独立低延迟加速专线，日常网页与应用不受影响，可与 VPN 并行使用。',
            'Game traffic takes a dedicated low-latency route while everyday web traffic stays untouched — works seamlessly alongside VPN.',
          )}
        />
        <Card padding="lg">
          <LoadingShell
            label={tr('正在读取本机游戏加速引擎状态…', 'Loading local Game Boost engine…')}
            testId="game-boost-loading"
          />
        </Card>
      </div>
    )
  }

  if (configQuery.isError && !config) {
    const errMsg =
      configQuery.error instanceof Error ? configQuery.error.message : String(configQuery.error)
    return (
      <div data-testid="game-boost-page" className="space-y-4">
        <PageHeader
          icon={<Gamepad2 className="h-[18px] w-[18px]" strokeWidth={1.9} />}
          title={tr('游戏加速', 'Game Boost')}
          badge={<Badge tone="primary" size="xs">Windows</Badge>}
        />
        <AlertBanner
          tone="error"
          title={tr('无法连接本机游戏加速服务', 'Unable to reach local Game Boost service')}
          action={
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void configQuery.refetch()}
              icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              {tr('重试', 'Retry')}
            </Button>
          }
          testId="game-boost-error"
        >
          {errMsg}
        </AlertBanner>
      </div>
    )
  }

  if (!config) return null

  const activeEntryLabel =
    telemetry?.active_primary_entry || selectedEntry?.name || tr('自动优选入口', 'Auto Entry')
  const activeExitLabel =
    telemetry?.active_exit_node || selectedExit?.name || tr('自动优选出口', 'Auto Exit')

  const isLocalGameSelected = (game: DetectedLocalGame): boolean => {
    if (selectedLocalGameId === game.id) return true
    if (game.preset_id && game.preset_id === selectedPresetId) return true
    if (
      game.processes.length > 0 &&
      game.processes.every((proc) => activeProcessesLower.has(proc.toLowerCase()))
    ) {
      return true
    }
    return false
  }

  return (
    <div data-testid="game-boost-page" className="space-y-4 pb-6">
      {/* Page Header + Coexistence Clarity */}
      <PageHeader
        icon={<Gamepad2 className="h-[18px] w-[18px]" strokeWidth={1.9} />}
        title={tr('游戏加速', 'Game Boost')}
        badge={
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge tone="primary" size="xs">
              Windows
            </Badge>
            {coexistsWithVpn && (
              <Badge tone="success" size="xs" data-testid="game-boost-vpn-coexist-badge">
                {tr('与 VPN 并行无冲突', 'Coexists with VPN')}
              </Badge>
            )}
          </div>
        }
        subtitle={tr(
          '游戏流量走独立低延迟加速专线，日常网页、下载与办公保持原有网络，与 VPN 同时开启互不干扰。',
          'Game traffic uses a dedicated low-latency path while browsers and everyday apps stay untouched — works cleanly alongside VPN.',
        )}
        actions={
          telemetry?.probed_at_ms ? (
            <span className="text-[12px] [color:var(--mh-ink-muted)] mh-tabular">
              {tr('最近实测：', 'Probed ')}
              {formatRelativeTime(telemetry.probed_at_ms, locale)}
            </span>
          ) : undefined
        }
      />

      {/* 1. Top Hero Acceleration Card */}
      <Card
        active={config.enabled}
        activeTone="success"
        padding="lg"
        data-testid="game-boost-hero"
      >
        {/* Hero Header: Active Game Identity + Start/Stop & Probe CTAs */}
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex min-w-0 flex-1 items-center gap-3.5">
            <GameArtworkTile
              title={activeGameTitle}
              monogram={activeMonogram}
              tint={activeTint}
              safeCoverUrl={activeSafeCover}
              coverBroken={failedCoverIds.has(activeCoverKey)}
              onCoverError={() => markCoverFailed(activeCoverKey)}
              size="lg"
              testId="game-boost-hero-artwork"
            />
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <h2
                  data-testid="game-boost-active-game"
                  className="truncate text-[18px] font-semibold leading-tight tracking-[-0.02em] [color:var(--mh-ink)]"
                >
                  {activeGameTitle}
                </h2>
                <PresencePill
                  status={config.enabled ? 'online' : 'offline'}
                  label={config.enabled ? tr('加速中', 'Boost Active') : tr('待机', 'Standby')}
                  testId="game-boost-status-pill"
                />
                {config.pin_during_match && (
                  <Badge tone="primary" size="xs">
                    <Lock className="h-[10px] w-[10px]" aria-hidden="true" />
                    {tr('对局锁定', 'Match Lock')}
                  </Badge>
                )}
              </div>

              <div className="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[12px] [color:var(--mh-ink-muted)]">
                <span className="inline-flex min-w-0 max-w-full items-center gap-1">
                  <Route className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span
                    className="min-w-0 truncate"
                    title={`${activeEntryLabel} → ${activeExitLabel}`}
                  >
                    {activeEntryLabel} → {activeExitLabel}
                  </span>
                </span>
                {activeProcessList.length > 0 && (
                  <span
                    title={activeProcessList.join(', ')}
                    className="inline-flex min-w-0 max-w-full items-center gap-1 mh-mono text-[11px] [color:var(--mh-ink-secondary)]"
                  >
                    <span className="min-w-0 truncate">{activeProcessList.slice(0, 2).join(', ')}</span>
                    {activeProcessList.length > 2 && (
                      <span className="shrink-0 [color:var(--mh-ink-muted)]">
                        +{activeProcessList.length - 2}
                      </span>
                    )}
                  </span>
                )}
              </div>
            </div>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              size="md"
              loading={probeMutation.isPending}
              disabled={saveConfigMutation.isPending}
              icon={<Activity className="h-[15px] w-[15px]" aria-hidden="true" />}
              onClick={handleProbe}
              data-testid="game-boost-probe-btn"
            >
              {tr('实测链路', 'Probe Path')}
            </Button>
            <Button
              variant={config.enabled ? 'danger-tonal' : 'primary'}
              size="md"
              loading={saveConfigMutation.isPending && pendingAction === 'toggle'}
              disabled={saveConfigMutation.isPending && pendingAction !== 'toggle'}
              icon={
                config.enabled ? (
                  <Square className="h-[12px] w-[12px] fill-current" aria-hidden="true" />
                ) : (
                  <Zap className="h-[15px] w-[15px]" aria-hidden="true" />
                )
              }
              onClick={handleToggleBoost}
              data-testid="game-boost-toggle-btn"
              className="min-w-[126px]"
            >
              {config.enabled ? tr('停止加速', 'Stop Boost') : tr('开启加速', 'Start Boost')}
            </Button>
          </div>
        </div>

        {/* 4 Real-Time Telemetry Tiles */}
        <div className="mt-5 grid grid-cols-2 gap-3 xl:grid-cols-4">
          {/* Tile 1: Boosted RTT + Direct Delta */}
          <div
            data-testid="game-boost-metric-rtt"
            className="flex min-w-0 flex-col justify-between gap-2 rounded-[12px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)]/75 p-3.5"
          >
            <div className="flex items-center justify-between gap-1.5">
              <span className="inline-flex min-w-0 items-center gap-1.5 text-[11.5px] font-medium [color:var(--mh-ink-muted)]">
                <Gauge className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span className="truncate">{tr('加速延迟', 'Boosted RTT')}</span>
              </span>
              <LatencyPill
                mode="mesh"
                ms={boostedRtt}
                probing={probeMutation.isPending}
                testId="game-boost-rtt-pill"
                className="shrink-0"
              />
            </div>

            <div className="text-[22px] font-semibold leading-none tracking-[-0.025em] mh-tabular [color:var(--mh-ink)]">
              {formatPingMs(boostedRtt)}
            </div>

            <div className="flex flex-wrap items-center gap-1.5 text-[11.5px]">
              {directRtt !== null && rttDelta !== null && rttDelta < 0 && rttImprovePct !== null ? (
                <>
                  <span
                    data-testid="game-boost-rtt-gain"
                    className="font-semibold mh-tabular [color:var(--mh-success-ink)]"
                  >
                    {`${rttDelta} ms (-${rttImprovePct}%)`}
                  </span>
                  <span className="mh-tabular [color:var(--mh-ink-muted)]">
                    {tr(`直连 ${Math.round(directRtt)} ms`, `Direct ${Math.round(directRtt)} ms`)}
                  </span>
                </>
              ) : directRtt !== null ? (
                <span className="mh-tabular [color:var(--mh-ink-muted)]">
                  {tr(`直连基线 ${Math.round(directRtt)} ms`, `Direct ${Math.round(directRtt)} ms`)}
                </span>
              ) : (
                <span className="[color:var(--mh-ink-muted)]">
                  {tr('点击实测对比直连基线', 'Probe to compare baseline')}
                </span>
              )}
            </div>
          </div>

          {/* Tile 2: Packet Loss & FEC Recovery (Dual Progress Bars) */}
          <div
            data-testid="game-boost-metric-loss"
            className="flex min-w-0 flex-col justify-between gap-2 rounded-[12px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)]/75 p-3.5"
          >
            <div className="flex items-center justify-between gap-1.5">
              <span className="inline-flex min-w-0 items-center gap-1.5 text-[11.5px] font-medium [color:var(--mh-ink-muted)]">
                <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span className="truncate">{tr('丢包修复', 'Loss & FEC')}</span>
              </span>
              {fecRecoveredCount > 0 && (
                <Badge tone="success" size="xs" mono className="shrink-0">
                  {tr(`修复 ${fecRecoveredCount}`, `${fecRecoveredCount} fixed`)}
                </Badge>
              )}
            </div>

            <div className="space-y-2">
              <div>
                <div className="mb-1 flex items-center justify-between text-[11px]">
                  <span className="[color:var(--mh-ink-muted)]">
                    {tr('原始丢包', 'Raw Loss')}
                  </span>
                  <span className="font-medium mh-mono [color:var(--mh-ink-secondary)]">
                    {formatLossPct(rawLossPct)}
                  </span>
                </div>
                <div className="h-[5px] w-full overflow-hidden rounded-full [background:var(--mh-tonal-neutral)]">
                  <div
                    className="h-full rounded-full [background:var(--mh-warning)] transition-[width] duration-200"
                    style={{ width: `${computeLossBarPercent(rawLossPct)}%` }}
                  />
                </div>
              </div>

              <div>
                <div className="mb-1 flex items-center justify-between text-[11px]">
                  <span className="[color:var(--mh-ink-muted)]">
                    {tr('纠错后残余', 'Post-FEC')}
                  </span>
                  <span className="font-semibold mh-mono [color:var(--mh-success-ink)]">
                    {formatLossPct(effectiveLossPct)}
                  </span>
                </div>
                <div className="h-[5px] w-full overflow-hidden rounded-full [background:var(--mh-tonal-neutral)]">
                  <div
                    className={cn(
                      'h-full rounded-full transition-[width] duration-200',
                      (effectiveLossPct ?? 0) <= 0.2
                        ? '[background:var(--mh-success)]'
                        : (effectiveLossPct ?? 0) <= 1.2
                          ? '[background:var(--mh-primary)]'
                          : '[background:var(--mh-warning)]',
                    )}
                    style={{ width: `${computeLossBarPercent(effectiveLossPct)}%` }}
                  />
                </div>
              </div>
            </div>
          </div>

          {/* Tile 3: Jitter */}
          <div
            data-testid="game-boost-metric-jitter"
            className="flex min-w-0 flex-col justify-between gap-2 rounded-[12px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)]/75 p-3.5"
          >
            <div className="flex items-center justify-between gap-1.5">
              <span className="inline-flex min-w-0 items-center gap-1.5 text-[11.5px] font-medium [color:var(--mh-ink-muted)]">
                <Activity className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span className="truncate">{tr('延迟抖动', 'Jitter')}</span>
              </span>
              <Badge tone={jitterAssessment.tone} size="xs" className="shrink-0">
                {jitterAssessment.label}
              </Badge>
            </div>

            <div className="text-[22px] font-semibold leading-none tracking-[-0.025em] mh-tabular [color:var(--mh-ink)]">
              {formatJitterMs(jitterMs)}
            </div>

            <div className="truncate text-[11.5px] [color:var(--mh-ink-muted)] mh-tabular">
              {gameScore !== null && Number.isFinite(gameScore)
                ? tr(`链路稳定分 ${Math.round(gameScore)} / 100`, `Link Score ${Math.round(gameScore)} / 100`)
                : tr('保障对枪与技能响应平稳', 'Steady frame-to-frame pacing')}
            </div>
          </div>

          {/* Tile 4: NAT Type & Active FEC Mode */}
          <div
            data-testid="game-boost-metric-nat"
            className="flex min-w-0 flex-col justify-between gap-2 rounded-[12px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)]/75 p-3.5"
          >
            <div className="flex items-center justify-between gap-1.5">
              <span className="inline-flex min-w-0 items-center gap-1.5 text-[11.5px] font-medium [color:var(--mh-ink-muted)]">
                <Network className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span className="truncate">{tr('NAT 类型与模式', 'NAT & Mode')}</span>
              </span>
              <Badge tone={natDisplay.tone} size="xs" className="shrink-0">
                {natDisplay.badge}
              </Badge>
            </div>

            <div
              title={natDisplay.headline}
              className="truncate text-[14.5px] font-semibold leading-snug [color:var(--mh-ink)]"
            >
              {natDisplay.headline}
            </div>

            <div className="truncate text-[11.5px] [color:var(--mh-ink-muted)]">
              {tr('模式：', 'Mode: ')}
              <span className="[color:var(--mh-ink-secondary)]">{activeFecLabel}</span>
            </div>
          </div>
        </div>

        {/* Dual-Line Live Comparison Chart (Direct vs Boosted RTT) */}
        <div
          data-testid="game-boost-sparkline-section"
          className="mt-4 rounded-[12px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)]/55 px-3.5 py-3"
        >
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <span className="text-[12px] font-medium [color:var(--mh-ink-secondary)]">
              {tr('直连基线 vs 加速专线延迟对比', 'Direct Baseline vs Boosted Path Latency')}
            </span>
            <div className="flex flex-wrap items-center gap-3 text-[11.5px] [color:var(--mh-ink-muted)]">
              <span className="inline-flex items-center gap-1.5">
                <span
                  aria-hidden="true"
                  className="inline-block w-3.5 border-t-[1.5px] border-dashed [border-color:var(--mh-ink-muted)]"
                />
                <span>{tr('直连', 'Direct')}</span>
                <span className="mh-mono [color:var(--mh-ink-secondary)]">
                  {formatPingMs(directRtt)}
                </span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span
                  aria-hidden="true"
                  className="inline-block h-[2px] w-3.5 rounded-full [background:var(--mh-primary)]"
                />
                <span>{tr('加速', 'Boosted')}</span>
                <span className="mh-mono font-medium [color:var(--mh-primary-ink)]">
                  {formatPingMs(boostedRtt)}
                </span>
              </span>
              <span className="inline-flex items-center gap-1">
                <span
                  aria-hidden="true"
                  className="inline-block h-[6px] w-[6px] rounded-full [background:var(--mh-warning)]"
                />
                <span>{tr('丢包点', 'Loss')}</span>
              </span>
            </div>
          </div>

          <LatencyCompareSparkline
            points={latencyHistory}
            height={96}
            theme={theme}
            ariaLabel={tr(
              '直连基线与加速专线延迟对比曲线',
              'Direct baseline versus boosted latency comparison chart',
            )}
          />
        </div>
      </Card>

      {/* 2. Dual-Path Entry & Exit Selector */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Left Card: Entry Relay */}
        <Card padding="md" data-testid="game-boost-entry-card" className="flex flex-col gap-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2">
              <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] [background:var(--mh-tonal-primary)] [color:var(--mh-primary-ink)]">
                <Route className="h-[15px] w-[15px]" aria-hidden="true" />
              </div>
              <div className="min-w-0">
                <h3 className="text-[14px] font-semibold [color:var(--mh-ink)]">
                  {tr('入口专线', 'Entry Relay')}
                </h3>
                <p className="text-[11.5px] [color:var(--mh-ink-muted)]">
                  {tr('离您最近的低延迟接入点', 'Nearest low-latency ingress point')}
                </p>
              </div>
            </div>
            <LatencyPill
              mode="mesh"
              ms={selectedEntry?.rtt_ms ?? null}
              pathLabel={tr('入口', 'Entry')}
              testId="game-boost-entry-latency"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[12.5px] font-medium [color:var(--mh-ink-secondary)]">
              {tr('选路策略', 'Selection Mode')}
            </span>
            <SegmentedControl
              size="sm"
              value={entryMode}
              onChange={handleEntryModeChange}
              options={entryModeOptions}
              ariaLabel={tr('入口专线选路策略', 'Entry relay selection mode')}
              testId="game-boost-entry-mode"
            />
          </div>

          <div className="space-y-3">
            <div>
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <label
                  htmlFor="gb-primary-entry"
                  className="text-[12px] font-medium [color:var(--mh-ink-secondary)]"
                >
                  {tr('主入口节点', 'Primary Entry Node')}
                </label>
                {entryMode === 'auto' && telemetry?.active_primary_entry && (
                  <span className="truncate text-[11px] [color:var(--mh-ink-muted)]">
                    {tr('当前自动：', 'Auto: ')}
                    {telemetry.active_primary_entry}
                  </span>
                )}
              </div>
              <Select
                id="gb-primary-entry"
                size="sm"
                value={config.primary_entry_id ?? ''}
                disabled={saveConfigMutation.isPending}
                options={primaryEntrySelectOptions}
                onChange={(e) => handlePrimaryEntryChange(e.currentTarget.value)}
                data-testid="game-boost-primary-entry"
              />
            </div>

            <div>
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <label
                  htmlFor="gb-backup-entry"
                  className="text-[12px] font-medium [color:var(--mh-ink-secondary)]"
                >
                  {tr('备用入口（双路冗余）', 'Backup Entry (Dual-Path)')}
                </label>
                <Badge tone={config.dual_path_enabled ? 'primary' : 'neutral'} size="xs">
                  {config.dual_path_enabled
                    ? tr('双路冗余已开启', 'Dual-Path On')
                    : tr('单路模式', 'Single Path')}
                </Badge>
              </div>
              <Select
                id="gb-backup-entry"
                size="sm"
                value={config.backup_entry_id ?? ''}
                disabled={saveConfigMutation.isPending}
                options={backupEntrySelectOptions}
                onChange={(e) => handleBackupEntryChange(e.currentTarget.value)}
                data-testid="game-boost-backup-entry"
              />
            </div>
          </div>

          <div className="mt-auto flex flex-wrap items-center justify-between gap-2 rounded-[10px] [background:var(--mh-surface-subtle)] px-3 py-2 text-[11.5px] [color:var(--mh-ink-muted)]">
            <span className="truncate">
              {selectedEntry
                ? tr(
                    `接入质量：抖动 ${formatJitterMs(selectedEntry.jitter_ms)} · 丢包 ${formatLossPct(selectedEntry.loss_pct)}`,
                    `Ingress: jitter ${formatJitterMs(selectedEntry.jitter_ms)} · loss ${formatLossPct(selectedEntry.loss_pct)}`,
                  )
                : tr(
                    '自动模式下将持续评估周边 BGP / 专线入口',
                    'Auto mode continuously evaluates nearby low-latency entries',
                  )}
            </span>
            {typeof selectedEntry?.score === 'number' && (
              <span className="shrink-0 font-medium mh-tabular [color:var(--mh-ink-secondary)]">
                {tr(`评分 ${Math.round(selectedEntry.score)}`, `Score ${Math.round(selectedEntry.score)}`)}
              </span>
            )}
          </div>
        </Card>

        {/* Right Card: Game Exit */}
        <Card padding="md" data-testid="game-boost-exit-card" className="flex flex-col gap-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2">
              <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] [background:var(--mh-tonal-success)] [color:var(--mh-success-ink)]">
                <Globe className="h-[15px] w-[15px]" aria-hidden="true" />
              </div>
              <div className="min-w-0">
                <h3 className="text-[14px] font-semibold [color:var(--mh-ink)]">
                  {tr('游戏出口', 'Game Exit')}
                </h3>
                <p className="text-[11.5px] [color:var(--mh-ink-muted)]">
                  {tr('匹配目标游戏服务器所在区服', 'Match the region of your game server')}
                </p>
              </div>
            </div>
            <LatencyPill
              mode="mesh"
              ms={selectedExit?.rtt_ms ?? boostedRtt}
              pathLabel={tr('出口', 'Exit')}
              testId="game-boost-exit-latency"
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="gb-exit-region"
                className="mb-1.5 block text-[12px] font-medium [color:var(--mh-ink-secondary)]"
              >
                {tr('目标区服', 'Game Region')}
              </label>
              <Select
                id="gb-exit-region"
                size="sm"
                value={effectiveRegion}
                disabled={saveConfigMutation.isPending}
                options={regionSelectOptions}
                onChange={(e) => handleRegionChange(e.currentTarget.value)}
                data-testid="game-boost-exit-region"
              />
            </div>

            <div>
              <label
                htmlFor="gb-exit-node"
                className="mb-1.5 block text-[12px] font-medium [color:var(--mh-ink-secondary)]"
              >
                {tr('出口节点', 'Exit Node')}
              </label>
              <Select
                id="gb-exit-node"
                size="sm"
                value={config.exit_node_id ?? ''}
                disabled={saveConfigMutation.isPending}
                options={exitSelectOptions}
                onChange={(e) => handleExitNodeChange(e.currentTarget.value)}
                data-testid="game-boost-exit-node"
              />
            </div>
          </div>

          {/* Match Lock Toggle */}
          <div className="flex items-center justify-between gap-3 rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)]/65 px-3 py-2.5">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-[12.5px] font-medium [color:var(--mh-ink)]">
                <Lock className="h-3.5 w-3.5 shrink-0 [color:var(--mh-primary-ink)]" aria-hidden="true" />
                <span>{tr('对局锁定', 'Match Lock')}</span>
              </div>
              <p className="mt-0.5 text-[11.5px] leading-snug [color:var(--mh-ink-muted)]">
                {tr(
                  '对局进行中保持当前线路固定，避免自动切线引发掉线重连。',
                  'Pins your active route during a match to avoid mid-game disconnects.',
                )}
              </p>
            </div>
            <Switch
              checked={Boolean(config.pin_during_match)}
              onCheckedChange={handleMatchLockChange}
              disabled={saveConfigMutation.isPending}
              ariaLabel={tr('对局锁定', 'Match Lock')}
              testId="game-boost-match-lock"
            />
          </div>

          {/* Probe Result Summary */}
          <div
            data-testid="game-boost-probe-summary"
            className="mt-auto rounded-[10px] [background:var(--mh-surface-subtle)] px-3 py-2.5"
          >
            <div className="grid grid-cols-2 gap-2.5 xl:grid-cols-4">
              <div className="min-w-0">
                <div className="text-[10.5px] [color:var(--mh-ink-muted)]">
                  {tr('直连延迟', 'Direct RTT')}
                </div>
                <div className="mt-0.5 text-[12.5px] font-semibold mh-mono [color:var(--mh-ink-secondary)]">
                  {formatPingMs(directRtt)}
                </div>
              </div>
              <div className="min-w-0">
                <div className="text-[10.5px] [color:var(--mh-ink-muted)]">
                  {tr('加速延迟', 'Boosted RTT')}
                </div>
                <div className="mt-0.5 text-[12.5px] font-semibold mh-mono [color:var(--mh-primary-ink)]">
                  {formatPingMs(boostedRtt)}
                </div>
              </div>
              <div className="min-w-0">
                <div className="text-[10.5px] [color:var(--mh-ink-muted)]">
                  {tr('残余丢包', 'Packet Loss')}
                </div>
                <div className="mt-0.5 text-[12.5px] font-semibold mh-mono [color:var(--mh-ink)]">
                  {formatLossPct(effectiveLossPct)}
                </div>
              </div>
              <div className="min-w-0">
                <div className="text-[10.5px] [color:var(--mh-ink-muted)]">
                  {tr('NAT 类型', 'NAT Type')}
                </div>
                <div className="mt-0.5 truncate text-[12.5px] font-semibold [color:var(--mh-ink)]">
                  {natDisplay.short}
                </div>
              </div>
            </div>

            {lastProbeNotes.length > 0 && (
              <div className="mt-2 flex flex-wrap gap-1.5 border-t [border-color:var(--mh-hairline-subtle)] pt-2">
                {lastProbeNotes.map((note) => (
                  <Badge key={note} tone="neutral" size="xs">
                    {note}
                  </Badge>
                ))}
              </div>
            )}
          </div>
        </Card>
      </div>

      {/* 3. Scheme A Local Installed Games Strip */}
      <Card padding="md" data-testid="game-boost-local-games">
        <div className="mb-3.5 flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <HardDrive
                className="h-4 w-4 shrink-0 [color:var(--mh-ink-muted)]"
                aria-hidden="true"
              />
              <h3 className="text-[14px] font-semibold [color:var(--mh-ink)]">
                {tr('本机已安装游戏', 'Installed Games')}
              </h3>
              <Badge tone="neutral" size="xs" mono>
                {localGames.length}
              </Badge>
            </div>
            <p className="mt-0.5 text-[12px] [color:var(--mh-ink-muted)]">
              {tr(
                '本地安全识别 Steam、Epic、Riot 与 WeGame 游戏目录，点击一键加入加速列表。',
                'Locally detects Steam, Epic, Riot & WeGame installs — click any game to apply boost.',
              )}
            </p>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              loading={localGamesQuery.isFetching}
              icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => void handleScanLocalGames()}
              data-testid="game-boost-scan-local"
            >
              {tr('重新扫描', 'Scan Local')}
            </Button>
            <Button
              variant="tonal"
              size="sm"
              loading={pickingExe || (saveConfigMutation.isPending && pendingAction === 'exe')}
              icon={<FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => void handlePickExecutable()}
              data-testid="game-boost-pick-exe"
            >
              {tr('手动添加 .exe', 'Add Executable')}
            </Button>
          </div>
        </div>

        {localGamesQuery.isLoading ? (
          <LoadingShell
            compact
            label={tr('正在扫描本机游戏目录…', 'Scanning local game libraries…')}
          />
        ) : localGames.length === 0 ? (
          <EmptyState
            compact
            icon={<Gamepad2 className="h-5 w-5" aria-hidden="true" />}
            title={tr('暂未发现本机已安装游戏', 'No installed games detected yet')}
            description={tr(
              '可点击「重新扫描」检测常见游戏平台，或直接通过「手动添加 .exe」选取任意游戏主程序。',
              'Click "Scan Local" to detect installed launchers, or use "Add Executable" to pick any .exe.',
            )}
          />
        ) : (
          <div
            data-testid="game-boost-local-games-grid"
            className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,280px),1fr))] gap-3.5"
          >
            {localGames.map((game) => {
              const matchedPreset = findCuratedGamePreset(game.preset_id)
              const displayTitle = matchedPreset
                ? tr(matchedPreset.nameZh, matchedPreset.name)
                : game.name
              const safeCover =
                getSafeCoverDataUrl(game.cover_data_url) ??
                (game.preset_id ? coverByPresetId.get(game.preset_id.toLowerCase()) ?? null : null)
              const selected = isLocalGameSelected(game)
              const primaryProc = game.processes[0] ?? ''
              const sourceLabel = formatGameSourceLabel(game.source, tr)

              return (
                <button
                  key={game.id}
                  type="button"
                  aria-pressed={selected}
                  disabled={saveConfigMutation.isPending}
                  onClick={() => handleSelectLocalGame(game)}
                  data-testid={`local-game-${game.id}`}
                  className={cn(
                    'group relative flex min-w-0 flex-col overflow-hidden rounded-[14px] border text-left',
                    'transition-[border-color,box-shadow,background-color,transform] duration-150 ease-out',
                    'disabled:opacity-60',
                    selected
                      ? '[border-color:var(--mh-primary)] [background:var(--mh-tonal-primary)]/30 [box-shadow:0_0_0_2px_var(--mh-tonal-primary),var(--mh-card-shadow-hover)]'
                      : '[border-color:var(--mh-border-strong)] [background:var(--mh-tile)] [box-shadow:var(--mh-tile-shadow)] hover:[border-color:var(--mh-border-hover)] hover:[background:var(--mh-tile-hover)] hover:[box-shadow:var(--mh-card-shadow-hover)]',
                  )}
                >
                  <GameCoverBanner
                    title={displayTitle}
                    monogram={matchedPreset?.monogram ?? buildGameMonogram(game.name)}
                    subtitleTag={matchedPreset?.shortTag ?? sourceLabel}
                    tint={matchedPreset?.tint ?? '#007AFF'}
                    safeCoverUrl={safeCover}
                    coverBroken={failedCoverIds.has(game.id)}
                    onCoverError={() => markCoverFailed(game.id)}
                    selected={selected}
                    checkTestId={`local-game-check-${game.id}`}
                    testId={`local-game-art-${game.id}`}
                    topLeftBadge={
                      <span
                        className={cn(
                          'inline-flex items-center rounded-full px-2 py-[3px] text-[10.5px] font-semibold leading-none backdrop-blur-md',
                          safeCover && !failedCoverIds.has(game.id)
                            ? 'bg-black/55 text-white'
                            : 'border [border-color:var(--mh-hairline)] [background:var(--mh-surface)]/85 [color:var(--mh-ink-secondary)]',
                        )}
                      >
                        {sourceLabel}
                      </span>
                    }
                  />

                  <div className="flex min-w-0 flex-1 flex-col justify-between gap-1.5 px-3.5 py-3">
                    <div
                      title={displayTitle}
                      className="truncate text-[13.5px] font-semibold leading-snug [color:var(--mh-ink)]"
                    >
                      {displayTitle}
                    </div>
                    <div className="flex min-w-0 items-center justify-between gap-2 text-[11.5px] [color:var(--mh-ink-muted)]">
                      {primaryProc ? (
                        <span
                          title={game.processes.join(', ')}
                          className="min-w-0 truncate mh-mono"
                        >
                          {primaryProc}
                        </span>
                      ) : (
                        <span className="truncate">{sourceLabel}</span>
                      )}
                      {game.processes.length > 1 && (
                        <Badge tone="neutral" size="xs" mono className="shrink-0">
                          +{game.processes.length - 1}
                        </Badge>
                      )}
                    </div>
                  </div>
                </button>
              )
            })}
          </div>
        )}
      </Card>

      {/* 4. 22 Curated Game Presets Library */}
      <Card padding="md" data-testid="game-boost-presets">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <Sparkles
                className="h-4 w-4 shrink-0 [color:var(--mh-primary-ink)]"
                aria-hidden="true"
              />
              <h3 className="text-[14px] font-semibold [color:var(--mh-ink)]">
                {tr('精选游戏预设库', 'Curated Game Presets')}
              </h3>
              <Badge tone="neutral" size="xs" mono>
                {curatedGameCount}
              </Badge>
            </div>
            <p className="mt-0.5 text-[12px] [color:var(--mh-ink-muted)]">
              {tr(
                '一键切换内置联机游戏规则，自动区分游戏对战流量与平台大文件更新下载。',
                'One-click profiles for popular titles with built-in process detection and update-download bypass.',
              )}
            </p>
          </div>
        </div>

        <div className="mb-3.5 flex flex-wrap items-center justify-between gap-2.5">
          <div className="max-w-full overflow-x-auto mh-scroll">
            <SegmentedControl
              size="sm"
              value={presetCategory}
              onChange={setPresetCategory}
              options={categoryOptions}
              ariaLabel={tr('按类型筛选游戏预设', 'Filter game presets by category')}
              testId="game-boost-category-filter"
            />
          </div>

          <SearchInput
            size="sm"
            value={presetSearch}
            onChange={setPresetSearch}
            placeholder={tr('搜索游戏名或进程…', 'Search games or .exe…')}
            clearLabel={tr('清空搜索', 'Clear search')}
            className="w-full sm:w-[220px]"
            testId="game-boost-preset-search"
          />
        </div>

        {filteredPresets.length === 0 ? (
          <EmptyState
            compact
            icon={<Gamepad2 className="h-5 w-5" aria-hidden="true" />}
            title={tr('未找到匹配的游戏预设', 'No matching game presets')}
            description={tr(
              '尝试更换关键词，或点击上方「手动添加 .exe」为任意游戏配置加速。',
              'Try a different search keyword, or use "Add Executable" above for any custom game.',
            )}
            action={
              <Button
                variant="secondary"
                size="sm"
                onClick={() => {
                  setPresetCategory('all')
                  setPresetSearch('')
                }}
              >
                {tr('重置筛选', 'Reset Filters')}
              </Button>
            }
          />
        ) : (
          <div
            data-testid="game-boost-presets-grid"
            className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,250px),1fr))] gap-3"
          >
            {filteredPresets.map((preset) => {
              const isSelected = selectedPresetId === preset.id
              const title = tr(preset.nameZh, preset.name)
              const procCount = preset.processes.length
              const coverKey = `preset:${preset.id}`
              const presetCoverUrl = coverByPresetId.get(preset.id.toLowerCase()) ?? null
              const isInstalled = installedPresetIds.has(preset.id.toLowerCase())

              return (
                <button
                  key={preset.id}
                  type="button"
                  aria-pressed={isSelected}
                  disabled={saveConfigMutation.isPending}
                  onClick={() => handleSelectPreset(preset)}
                  data-testid={`game-preset-${preset.id}`}
                  className={cn(
                    'group relative flex min-w-0 flex-col overflow-hidden rounded-[13px] border text-left',
                    'transition-[border-color,box-shadow,background-color,transform] duration-150 ease-out',
                    'disabled:opacity-60',
                    isSelected
                      ? '[border-color:var(--mh-primary)] [background:var(--mh-tonal-primary)]/30 [box-shadow:0_0_0_2px_var(--mh-tonal-primary),var(--mh-card-shadow-hover)]'
                      : '[border-color:var(--mh-border-strong)] [background:var(--mh-tile)] [box-shadow:var(--mh-tile-shadow)] hover:[border-color:var(--mh-border-hover)] hover:[background:var(--mh-tile-hover)] hover:[box-shadow:var(--mh-card-shadow-hover)]',
                  )}
                >
                  <GameCoverBanner
                    title={title}
                    monogram={preset.monogram}
                    subtitleTag={
                      preset.id === 'custom'
                        ? tr('自定义进程 / 网段', 'Custom .exe / CIDR')
                        : preset.shortTag
                    }
                    tint={preset.tint}
                    safeCoverUrl={presetCoverUrl}
                    coverBroken={failedCoverIds.has(coverKey)}
                    onCoverError={() => markCoverFailed(coverKey)}
                    selected={isSelected}
                    testId={`game-preset-art-${preset.id}`}
                    topLeftBadge={
                      isInstalled ? (
                        <span
                          className={cn(
                            'inline-flex items-center rounded-full px-2 py-[3px] text-[10.5px] font-semibold leading-none backdrop-blur-md',
                            presetCoverUrl && !failedCoverIds.has(coverKey)
                              ? 'bg-emerald-600/85 text-white'
                              : '[background:var(--mh-tonal-success)] [color:var(--mh-success-ink)]',
                          )}
                        >
                          {tr('已安装', 'Installed')}
                        </span>
                      ) : undefined
                    }
                  />

                  <div className="flex min-w-0 flex-1 flex-col justify-between gap-1 px-3 py-2.5">
                    <div
                      title={title}
                      className="truncate text-[13.5px] font-semibold leading-snug [color:var(--mh-ink)]"
                    >
                      {title}
                    </div>
                    <div className="flex min-w-0 items-center justify-between gap-1.5 text-[11.5px] [color:var(--mh-ink-muted)]">
                      <span className="min-w-0 truncate">
                        {preset.id === 'custom'
                          ? tr('自定义进程 / 网段', 'Custom .exe / CIDR')
                          : preset.shortTag}
                      </span>
                      <span className="shrink-0 mh-tabular">
                        {procCount > 0
                          ? tr(`${procCount} 进程`, `${procCount} proc`)
                          : tr('自定义', 'Custom')}
                      </span>
                    </div>
                  </div>
                </button>
              )
            })}
          </div>
        )}
      </Card>

      {/* 5. Collapsible Advanced Settings Disclosure */}
      <Card padding="none" data-testid="game-boost-advanced-card" className="overflow-hidden">
        <button
          type="button"
          aria-expanded={advancedOpen}
          onClick={() => setAdvancedOpen((prev) => !prev)}
          data-testid="game-boost-advanced-toggle"
          className="flex w-full items-center justify-between gap-3 px-4 py-3.5 text-left transition-colors hover:[background:var(--mh-surface-hover)]/50"
        >
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <SlidersHorizontal
              className="h-4 w-4 shrink-0 [color:var(--mh-ink-muted)]"
              aria-hidden="true"
            />
            <span className="text-[13.5px] font-semibold [color:var(--mh-ink)]">
              {tr('高级加速设置', 'Advanced Settings')}
            </span>
            <Badge tone="neutral" size="xs">
              {tr(`纠错：${activeFecLabel}`, `FEC: ${activeFecLabel}`)}
            </Badge>
            <Badge tone={config.dual_path_enabled ? 'primary' : 'neutral'} size="xs">
              {config.dual_path_enabled
                ? tr('双路并发', 'Dual-Path')
                : tr('单路传输', 'Single-Path')}
            </Badge>
            {isAdvancedDirty && (
              <Badge tone="warning" size="xs">
                {tr('未保存', 'Unsaved')}
              </Badge>
            )}
          </div>
          <ChevronDown
            className={cn(
              'h-4 w-4 shrink-0 [color:var(--mh-ink-muted)] transition-transform duration-150',
              advancedOpen && 'rotate-180',
            )}
            aria-hidden="true"
          />
        </button>

        {advancedOpen && (
          <div
            data-testid="game-boost-advanced-panel"
            className="space-y-4 border-t [border-color:var(--mh-hairline)] px-4 py-4"
          >
            {/* FEC Redundancy Mode */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="min-w-0 flex-1">
                <div className="text-[13px] font-medium [color:var(--mh-ink)]">
                  {tr('抗丢包纠错强度 (FEC)', 'Packet-Loss Recovery (FEC)')}
                </div>
                <p className="mt-0.5 text-[12px] [color:var(--mh-ink-muted)]">
                  {tr(
                    'Wi-Fi 或宽带抖动时自动附加恢复包，第一时间修复丢包，避免重传卡顿。',
                    'Adds lightweight recovery packets on unstable links so drops heal immediately without stutter.',
                  )}
                </p>
              </div>
              <SegmentedControl
                size="sm"
                value={draftFecTier}
                onChange={(nextTier) => {
                  setDraftFecTier(nextTier)
                  setIsAdvancedDirty(true)
                }}
                options={fecTierOptions}
                ariaLabel={tr('抗丢包纠错强度', 'FEC redundancy mode')}
                testId="game-boost-fec-mode"
              />
            </div>

            {/* Dual-Path Multipath Toggle */}
            <div className="flex items-center justify-between gap-4 border-t [border-color:var(--mh-hairline-subtle)] pt-4">
              <div className="min-w-0 flex-1">
                <div className="text-[13px] font-medium [color:var(--mh-ink)]">
                  {tr('双路并发冗余', 'Dual-Path Multipath')}
                </div>
                <p className="mt-0.5 text-[12px] [color:var(--mh-ink-muted)]">
                  {tr(
                    '同时经主入口与备用入口并发转发关键游戏数据包，单条线路波动时无感切换。',
                    'Sends critical game packets over primary and backup entries simultaneously for seamless failover.',
                  )}
                </p>
              </div>
              <Switch
                checked={draftDualPath}
                onCheckedChange={(checked) => {
                  setDraftDualPath(checked)
                  setIsAdvancedDirty(true)
                }}
                ariaLabel={tr('双路并发冗余', 'Dual-Path Multipath')}
                testId="game-boost-dual-path-switch"
              />
            </div>

            {/* Custom Processes & Custom CIDRs */}
            <div className="grid grid-cols-1 gap-4 border-t [border-color:var(--mh-hairline-subtle)] pt-4 lg:grid-cols-2">
              <div className="space-y-2">
                <label
                  htmlFor="gb-custom-processes"
                  className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
                >
                  {tr('自定义加速进程', 'Custom Process Names')}
                </label>
                <p className="text-[11.5px] [color:var(--mh-ink-muted)]">
                  {tr(
                    '每行或用逗号分隔一个可执行文件名（例如 MyGame.exe）',
                    'One executable name per line or comma-separated (e.g. MyGame.exe)',
                  )}
                </p>
                <Textarea
                  id="gb-custom-processes"
                  mono
                  rows={4}
                  value={draftProcessesText}
                  placeholder="MyGame.exe&#10;MyGame-Win64-Shipping.exe"
                  onChange={(e) => {
                    setDraftProcessesText(e.currentTarget.value)
                    setIsAdvancedDirty(true)
                  }}
                  data-testid="game-boost-custom-processes"
                />
                {draftProcessesParsed.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {draftProcessesParsed.map((proc) => (
                      <span
                        key={proc}
                        className="inline-flex items-center gap-1 rounded-full [background:var(--mh-tonal-neutral)] px-2 py-[2px] text-[11px] mh-mono [color:var(--mh-ink-secondary)]"
                      >
                        <span title={proc} className="max-w-[220px] truncate">{proc}</span>
                        <button
                          type="button"
                          aria-label={tr(`移除 ${proc}`, `Remove ${proc}`)}
                          onClick={() => handleRemoveDraftProcess(proc)}
                          className="rounded-full p-0.5 [color:var(--mh-ink-muted)] hover:[background:var(--mh-tonal-neutral-hover)] hover:[color:var(--mh-ink)]"
                        >
                          <X className="h-2.5 w-2.5" aria-hidden="true" />
                        </button>
                      </span>
                    ))}
                  </div>
                )}
              </div>

              <div className="space-y-2">
                <label
                  htmlFor="gb-custom-cidrs"
                  className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
                >
                  {tr('自定义目标网段 (CIDR)', 'Custom Destination CIDRs')}
                </label>
                <p className="text-[11.5px] [color:var(--mh-ink-muted)]">
                  {tr(
                    '可选：指定需要走加速专线的游戏服务器 IP 段（例如 162.254.192.0/21）',
                    'Optional: route specific game server IP ranges (e.g. 162.254.192.0/21)',
                  )}
                </p>
                <Textarea
                  id="gb-custom-cidrs"
                  mono
                  rows={4}
                  error={invalidCidrs.length > 0}
                  value={draftCidrsText}
                  placeholder="162.254.192.0/21&#10;45.121.184.0/22"
                  onChange={(e) => {
                    setDraftCidrsText(e.currentTarget.value)
                    setIsAdvancedDirty(true)
                  }}
                  data-testid="game-boost-custom-cidrs"
                />
                {invalidCidrs.length > 0 && (
                  <p className="text-[11.5px] [color:var(--mh-error-ink)]">
                    {tr(
                      `网段格式无效：${invalidCidrs.join(', ')}`,
                      `Invalid CIDR format: ${invalidCidrs.join(', ')}`,
                    )}
                  </p>
                )}
              </div>
            </div>

            {/* Save Changes Footer */}
            <div className="flex flex-wrap items-center justify-between gap-3 border-t [border-color:var(--mh-hairline-subtle)] pt-3">
              <span className="text-[12px] [color:var(--mh-ink-muted)]">
                {isAdvancedDirty
                  ? tr('检测到未保存的高级参数更改', 'You have unsaved advanced changes')
                  : tr('所有高级设置已与本机引擎同步', 'Advanced settings are synced with local engine')}
              </span>
              <div className="flex items-center gap-2">
                {isAdvancedDirty && (
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={saveConfigMutation.isPending}
                    onClick={handleResetAdvancedDraft}
                    data-testid="game-boost-advanced-reset"
                  >
                    {tr('还原', 'Reset')}
                  </Button>
                )}
                <Button
                  variant="primary"
                  size="sm"
                  loading={saveConfigMutation.isPending && pendingAction === 'advanced'}
                  disabled={!isAdvancedDirty || invalidCidrs.length > 0 || saveConfigMutation.isPending}
                  icon={<Save className="h-3.5 w-3.5" aria-hidden="true" />}
                  onClick={handleSaveAdvanced}
                  data-testid="game-boost-advanced-save"
                >
                  {tr('保存高级设置', 'Save Changes')}
                </Button>
              </div>
            </div>
          </div>
        )}
      </Card>
    </div>
  )
}

export default GameBoostPage
