// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { useCallback, useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Globe,
  GlobeLock,
  Lock,
  Network,
  Pencil,
  Play,
  Plus,
  Radio,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Square,
  Trash2,
} from 'lucide-react'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  Dialog,
  EmptyState,
  Input,
  InsetGroup,
  InsetRow,
  LatencyPill,
  LoadingShell,
  PageHeader,
  PresencePill,
  SectionTitle,
  Select,
  Switch,
  Textarea,
  useToast,
  type SelectOption,
} from '@/design-system'
import { cn } from '@/lib/cn'
import { formatBytes, formatPingMs, formatRelativeTime } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import {
  desktopApi,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type SafeBrowserColorTag,
  type SafeBrowserDetectedBrowser,
  type SafeBrowserEngine,
  type SafeBrowserExitInfo,
  type SafeBrowserProbeExitResult,
  type SafeBrowserProfile,
  type SafeBrowserRuntimeStatus,
  type SaveSafeBrowserProfileInput,
} from '@/platform'

const NOTES_STORAGE_KEY = 'mh.safeBrowser.notes.v1'

const COLOR_TAG_OPTIONS: ReadonlyArray<{
  id: SafeBrowserColorTag
  zh: string
  en: string
  dotClass: string
}> = [
  { id: 'blue', zh: '海蓝', en: 'Blue', dotClass: 'bg-[#007aff]' },
  { id: 'teal', zh: '青碧', en: 'Teal', dotClass: 'bg-[#0d9488]' },
  { id: 'indigo', zh: '靛蓝', en: 'Indigo', dotClass: 'bg-[#4f46e5]' },
  { id: 'amber', zh: '琥珀', en: 'Amber', dotClass: 'bg-[#d97706]' },
  { id: 'rose', zh: '玫瑰', en: 'Rose', dotClass: 'bg-[#e11d48]' },
  { id: 'violet', zh: '紫罗兰', en: 'Violet', dotClass: 'bg-[#7c3aed]' },
  { id: 'slate', zh: '石板灰', en: 'Slate', dotClass: 'bg-[#64748b]' },
]

interface QuickPresetSpec {
  id: string
  labelZh: string
  labelEn: string
  hintZh: string
  hintEn: string
  defaultNameZh: string
  defaultNameEn: string
  startupUrl: string
  preferredRegions: readonly string[]
  locale: string
  colorTag: SafeBrowserColorTag
}

const QUICK_PRESETS: readonly QuickPresetSpec[] = [
  {
    id: 'claude',
    labelZh: 'Claude.ai',
    labelEn: 'Claude.ai',
    hintZh: '美/日纯净出口',
    hintEn: 'US / JP Clean Exit',
    defaultNameZh: 'Claude.ai 隔离工作区',
    defaultNameEn: 'Claude.ai Workspace',
    startupUrl: 'https://claude.ai',
    preferredRegions: ['US', 'JP', 'SG'],
    locale: 'en-US',
    colorTag: 'amber',
  },
  {
    id: 'chatgpt',
    labelZh: 'ChatGPT',
    labelEn: 'ChatGPT',
    hintZh: '日本/美国低延迟',
    hintEn: 'JP / US Low Latency',
    defaultNameZh: 'ChatGPT 隔离工作区',
    defaultNameEn: 'ChatGPT Workspace',
    startupUrl: 'https://chatgpt.com',
    preferredRegions: ['JP', 'US', 'SG'],
    locale: 'en-US',
    colorTag: 'teal',
  },
  {
    id: 'github',
    labelZh: 'GitHub / 开发',
    labelEn: 'GitHub / Dev',
    hintZh: '研发账号隔离',
    hintEn: 'Isolated Dev Session',
    defaultNameZh: 'GitHub 开发工作区',
    defaultNameEn: 'GitHub Dev Workspace',
    startupUrl: 'https://github.com',
    preferredRegions: ['HK', 'SG', 'JP', 'US'],
    locale: 'en-US',
    colorTag: 'indigo',
  },
  {
    id: 'custom',
    labelZh: '自定义隔离',
    labelEn: 'Custom Isolated',
    hintZh: '空白独立配置',
    hintEn: 'Blank Isolated Profile',
    defaultNameZh: '',
    defaultNameEn: '',
    startupUrl: '',
    preferredRegions: [],
    locale: 'auto',
    colorTag: 'blue',
  },
]

const BASE_LOCALE_OPTIONS: ReadonlyArray<{ value: string; labelZh: string; labelEn: string }> = [
  { value: 'en-US', labelZh: 'English (en-US)', labelEn: 'English (en-US)' },
  { value: 'zh-CN', labelZh: '简体中文 (zh-CN)', labelEn: 'Chinese Simplified (zh-CN)' },
  { value: 'ja-JP', labelZh: '日本語 (ja-JP)', labelEn: 'Japanese (ja-JP)' },
  { value: 'zh-HK', labelZh: '繁體中文 (zh-HK)', labelEn: 'Chinese HK (zh-HK)' },
  { value: 'en-SG', labelZh: 'English (en-SG)', labelEn: 'English SG (en-SG)' },
]

interface ProfileFormState {
  id: string | null
  entryNodeId: string | null
  name: string
  exitNodeId: string
  browserEngine: SafeBrowserEngine
  customBrowserPath: string
  startupUrl: string
  localeChoice: string
  tzAutoFollow: boolean
  timezone: string
  colorTag: SafeBrowserColorTag
  notes: string
}

function getNotesStorageKey(accountScope: string): string {
  return `${NOTES_STORAGE_KEY}:${accountScope || 'local'}`
}

function readLocalNotes(accountScope: string): Record<string, string> {
  if (typeof globalThis.localStorage === 'undefined') return {}
  try {
    const raw = globalThis.localStorage.getItem(getNotesStorageKey(accountScope))
    if (!raw) return {}
    const parsed: unknown = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {}
    const out: Record<string, string> = {}
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof v === 'string' && v.trim()) out[k] = v
    }
    return out
  } catch {
    return {}
  }
}

function writeLocalNotes(accountScope: string, map: Record<string, string>): void {
  if (typeof globalThis.localStorage === 'undefined') return
  try {
    globalThis.localStorage.setItem(getNotesStorageKey(accountScope), JSON.stringify(map))
  } catch {
    /* ignore storage quota / private mode errors */
  }
}

function normalizeColorTag(raw: string | undefined): SafeBrowserColorTag {
  const clean = (raw ?? '').trim().toLowerCase()
  const match = COLOR_TAG_OPTIONS.find((item) => item.id === clean)
  return match ? match.id : 'slate'
}

function getColorDotClass(raw: string | undefined): string {
  const tag = normalizeColorTag(raw)
  return COLOR_TAG_OPTIONS.find((item) => item.id === tag)?.dotClass ?? 'bg-[#64748b]'
}

function formatEngineLabel(
  engine: string | null | undefined,
  detected: ReadonlyArray<SafeBrowserDetectedBrowser>,
  tr: (zh: string, en: string) => string,
): string {
  const clean = (engine ?? 'auto').trim().toLowerCase()
  const found = detected.find((b) => b.engine.toLowerCase() === clean)
  if (found) return found.label
  switch (clean) {
    case 'chrome':
      return 'Chrome'
    case 'brave':
      return 'Brave'
    case 'edge':
      return 'Edge'
    case 'chromium':
      return 'Chromium'
    case 'custom':
      return tr('自定义浏览器', 'Custom Browser')
    default:
      return tr('自动引擎', 'Auto Engine')
  }
}

function pickPreferredExit(
  exits: ReadonlyArray<SafeBrowserExitInfo>,
  preferredRegions: readonly string[],
): SafeBrowserExitInfo | undefined {
  if (exits.length === 0) return undefined
  const onlineExits = exits.filter((e) => e.online)
  const pool = onlineExits.length > 0 ? onlineExits : exits
  for (const region of preferredRegions) {
    const match = pool.find((e) => e.region_code.toUpperCase() === region.toUpperCase())
    if (match) return match
  }
  return pool[0]
}

function validateStartupUrlInput(
  raw: string,
  tr: (zh: string, en: string) => string,
): string | null {
  const trimmed = raw.trim()
  if (!trimmed) return null
  if (/\s/.test(trimmed)) {
    return tr('起始网址不能包含空白字符。', 'Homepage URL must not contain whitespace.')
  }
  try {
    const parsed = new URL(trimmed)
    if (parsed.protocol !== 'https:') {
      return tr(
        '出于隔离安全策略，起始网址必须使用 https:// 协议。',
        'Homepage URL must use the https:// protocol.',
      )
    }
    if (parsed.username || parsed.password) {
      return tr(
        '起始网址不能内嵌账号密码凭据。',
        'Homepage URL must not embed credentials.',
      )
    }
    return null
  } catch {
    return tr('请输入合法的 https:// 网址。', 'Enter a valid https:// URL.')
  }
}

function formatDisplayUrl(raw: string): string {
  const trimmed = raw.trim()
  if (!trimmed) return ''
  try {
    const parsed = new URL(trimmed)
    const path = parsed.pathname === '/' ? '' : parsed.pathname
    return `${parsed.host}${path}`
  } catch {
    return trimmed
  }
}

function formatErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message.trim()) return err.message.trim()
  if (typeof err === 'string' && err.trim()) return err.trim()
  return fallback
}

export function SafeBrowserPage() {
  const { tr, locale } = useI18n()
  const toast = useToast()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()
  const queryClient = useQueryClient()

  const accountStateQuery = useQuery({
    queryKey: queryKeys.daemon.accountState(epoch),
    queryFn: () => desktopApi.daemon.getAccountState(),
    staleTime: 15_000,
  })
  const accountScope = useMemo(() => {
    const acc = accountStateQuery.data
    return (
      acc?.identity_key ||
      acc?.account?.tenant_id ||
      acc?.email ||
      acc?.status?.tenant_id ||
      `epoch-${epoch}`
    )
  }, [accountStateQuery.data, epoch])

  const [notesByProfile, setNotesByProfile] = useState<Record<string, string>>(() =>
    readLocalNotes(accountScope),
  )

  useEffect(() => {
    setNotesByProfile(readLocalNotes(accountScope))
  }, [accountScope])

  const [probeResults, setProbeResults] = useState<Record<string, SafeBrowserProbeExitResult>>({})
  const [pendingStartIds, setPendingStartIds] = useState<Set<string>>(() => new Set())
  const [pendingStopIds, setPendingStopIds] = useState<Set<string>>(() => new Set())
  const [pendingProbeIds, setPendingProbeIds] = useState<Set<string>>(() => new Set())
  const [isRefreshing, setIsRefreshing] = useState(false)

  const [dialogOpen, setDialogOpen] = useState(false)
  const [formError, setFormError] = useState<string | null>(null)
  const [form, setForm] = useState<ProfileFormState>({
    id: null,
    entryNodeId: null,
    name: '',
    exitNodeId: '',
    browserEngine: 'auto',
    customBrowserPath: '',
    startupUrl: '',
    localeChoice: 'auto',
    tzAutoFollow: true,
    timezone: '',
    colorTag: 'blue',
    notes: '',
  })

  const [deleteTarget, setDeleteTarget] = useState<SafeBrowserProfile | null>(null)

  // ── Account-epoch fenced, visibility-aware queries ─────────────────────
  const capabilitiesQuery = useQuery({
    queryKey: queryKeys.safeBrowser.capabilities(epoch),
    queryFn: () => desktopApi.safeBrowser.getCapabilities(),
    staleTime: 30_000,
  })

  const supported = capabilitiesQuery.data?.supported !== false

  const exitsQuery = useQuery({
    queryKey: queryKeys.safeBrowser.exits(epoch),
    queryFn: () => desktopApi.safeBrowser.listExits(),
    enabled: capabilitiesQuery.isSuccess && supported,
    refetchInterval: visible ? 20_000 : false,
  })

  const profilesQuery = useQuery({
    queryKey: queryKeys.safeBrowser.profiles(epoch),
    queryFn: () => desktopApi.safeBrowser.listProfiles(),
    enabled: capabilitiesQuery.isSuccess && supported,
    refetchInterval: visible ? 15_000 : false,
  })

  const statusQuery = useQuery({
    queryKey: queryKeys.safeBrowser.status(epoch),
    queryFn: () => desktopApi.safeBrowser.getStatus(),
    enabled: capabilitiesQuery.isSuccess && supported,
    refetchInterval: (query) => {
      if (!visible) return false
      const list = query.state.data
      const anyRunning = Array.isArray(list) && list.some((item) => item.state === 'running')
      return anyRunning ? 4_000 : 12_000
    },
  })

  const capabilities = capabilitiesQuery.data
  const detectedBrowsers = capabilities?.browsers ?? []
  const exits = exitsQuery.data ?? []
  const profiles = profilesQuery.data ?? []
  const statuses = statusQuery.data ?? []

  const exitById = useMemo(() => {
    const map = new Map<string, SafeBrowserExitInfo>()
    for (const exit of exits) map.set(exit.id, exit)
    return map
  }, [exits])

  const statusByProfileId = useMemo(() => {
    const map = new Map<string, SafeBrowserRuntimeStatus>()
    for (const st of statuses) map.set(st.profile_id, st)
    return map
  }, [statuses])

  const runningCount = useMemo(
    () => statuses.filter((st) => st.state === 'running').length,
    [statuses],
  )

  // ── Mutations ──────────────────────────────────────────────────────────
  const invalidateSafeBrowser = useCallback(async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: queryKeys.safeBrowser.profiles(epoch) }),
      queryClient.invalidateQueries({ queryKey: queryKeys.safeBrowser.status(epoch) }),
    ])
  }, [epoch, queryClient])

  const saveMutation = useMutation({
    mutationFn: (payload: { input: SaveSafeBrowserProfileInput; notes: string }) =>
      desktopApi.safeBrowser.saveProfile(payload.input),
    onSuccess: (saved, variables) => {
      setNotesByProfile((prev) => {
        const next = { ...prev }
        const cleanNote = variables.notes.trim()
        if (cleanNote) next[saved.id] = cleanNote
        else delete next[saved.id]
        writeLocalNotes(accountScope, next)
        return next
      })
      void invalidateSafeBrowser()
      setDialogOpen(false)
      toast.success(
        variables.input.id
          ? tr(`已更新工作区「${saved.name}」`, `Updated workspace "${saved.name}"`)
          : tr(`已创建工作区「${saved.name}」`, `Created workspace "${saved.name}"`),
      )
    },
    onError: (err) => {
      const msg = formatErrorMessage(
        err,
        tr('保存工作区失败，请检查配置后重试。', 'Failed to save workspace.'),
      )
      setFormError(msg)
      toast.error(msg)
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (profile: SafeBrowserProfile) => desktopApi.safeBrowser.deleteProfile(profile.id),
    onSuccess: (_res, profile) => {
      setNotesByProfile((prev) => {
        if (!(profile.id in prev)) return prev
        const next = { ...prev }
        delete next[profile.id]
        writeLocalNotes(accountScope, next)
        return next
      })
      setProbeResults((prev) => {
        if (!(profile.id in prev)) return prev
        const next = { ...prev }
        delete next[profile.id]
        return next
      })
      void invalidateSafeBrowser()
      setDeleteTarget(null)
      toast.success(
        tr(`已删除隔离工作区「${profile.name}」`, `Deleted workspace "${profile.name}"`),
      )
    },
    onError: (err) => {
      toast.error(
        formatErrorMessage(
          err,
          tr('删除工作区失败，请稍后重试。', 'Failed to delete workspace.'),
        ),
      )
    },
  })

  const handleRefresh = useCallback(async () => {
    setIsRefreshing(true)
    try {
      await queryClient.fetchQuery({
        queryKey: queryKeys.safeBrowser.capabilities(epoch),
        queryFn: () => desktopApi.safeBrowser.getCapabilities(true),
      })
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.safeBrowser.exits(epoch) }),
        queryClient.invalidateQueries({ queryKey: queryKeys.safeBrowser.profiles(epoch) }),
        queryClient.invalidateQueries({ queryKey: queryKeys.safeBrowser.status(epoch) }),
      ])
    } catch (err) {
      toast.error(formatErrorMessage(err, tr('刷新状态失败', 'Failed to refresh status')))
    } finally {
      setIsRefreshing(false)
    }
  }, [epoch, queryClient, toast, tr])

  const handleStart = useCallback(
    async (profile: SafeBrowserProfile) => {
      setPendingStartIds((prev) => new Set(prev).add(profile.id))
      try {
        const runtime = await desktopApi.safeBrowser.start(profile.id)
        await invalidateSafeBrowser()
        if (runtime.state === 'running') {
          toast.success(
            tr(
              `已启动「${profile.name}」安全浏览器窗口`,
              `Launched "${profile.name}" isolated browser`,
            ),
          )
        } else if (runtime.last_error) {
          toast.error(runtime.last_error)
        }
      } catch (err) {
        toast.error(
          formatErrorMessage(
            err,
            tr(`启动「${profile.name}」失败`, `Failed to launch "${profile.name}"`),
          ),
        )
      } finally {
        setPendingStartIds((prev) => {
          const next = new Set(prev)
          next.delete(profile.id)
          return next
        })
      }
    },
    [invalidateSafeBrowser, toast, tr],
  )

  const handleStop = useCallback(
    async (profile: SafeBrowserProfile) => {
      setPendingStopIds((prev) => new Set(prev).add(profile.id))
      try {
        await desktopApi.safeBrowser.stop(profile.id)
        await invalidateSafeBrowser()
        toast.info(tr(`已停止「${profile.name}」`, `Stopped "${profile.name}"`))
      } catch (err) {
        toast.error(
          formatErrorMessage(
            err,
            tr(`停止「${profile.name}」失败`, `Failed to stop "${profile.name}"`),
          ),
        )
      } finally {
        setPendingStopIds((prev) => {
          const next = new Set(prev)
          next.delete(profile.id)
          return next
        })
      }
    },
    [invalidateSafeBrowser, toast, tr],
  )

  const handleProbeExit = useCallback(
    async (profile: SafeBrowserProfile) => {
      setPendingProbeIds((prev) => new Set(prev).add(profile.id))
      try {
        const result = await desktopApi.safeBrowser.probeExit(profile.id)
        setProbeResults((prev) => ({ ...prev, [profile.id]: result }))
        await queryClient.invalidateQueries({ queryKey: queryKeys.safeBrowser.status(epoch) })
        const location = [result.city, result.country].filter(Boolean).join(', ')
        const summary = [result.exit_ip, location, formatPingMs(result.latency_ms)]
          .filter((part) => part && part !== '—')
          .join(' · ')
        if (result.ok) {
          toast.success(tr(`出口验证通过：${summary}`, `Exit verified: ${summary}`))
        } else {
          toast.warning(tr(`出口探测异常：${summary}`, `Exit probe warning: ${summary}`))
        }
      } catch (err) {
        toast.error(
          formatErrorMessage(
            err,
            tr('出口 IP 验证失败，请确认工作区正在运行。', 'Exit IP verification failed.'),
          ),
        )
      } finally {
        setPendingProbeIds((prev) => {
          const next = new Set(prev)
          next.delete(profile.id)
          return next
        })
      }
    },
    [epoch, queryClient, toast, tr],
  )

  // ── Dialog open helpers ────────────────────────────────────────────────
  const resolveDefaultEngine = useCallback((): SafeBrowserEngine => {
    const def = (capabilities?.default_browser ?? '').toLowerCase()
    if (def === 'chrome' || def === 'brave' || def === 'edge' || def === 'chromium') {
      return def
    }
    return 'auto'
  }, [capabilities?.default_browser])

  const openCreateDialog = useCallback(
    (preset?: QuickPresetSpec) => {
      const chosenExit = pickPreferredExit(exits, preset?.preferredRegions ?? [])
      setFormError(null)
      setForm({
        id: null,
        entryNodeId: null,
        name: preset ? tr(preset.defaultNameZh, preset.defaultNameEn) : '',
        exitNodeId: chosenExit?.id ?? '',
        browserEngine: resolveDefaultEngine(),
        customBrowserPath: '',
        startupUrl: preset?.startupUrl ?? '',
        localeChoice: preset?.locale ?? 'auto',
        tzAutoFollow: true,
        timezone: chosenExit?.suggested_timezone ?? '',
        colorTag: preset?.colorTag ?? 'blue',
        notes: '',
      })
      setDialogOpen(true)
    },
    [exits, resolveDefaultEngine, tr],
  )

  const openEditDialog = useCallback(
    (profile: SafeBrowserProfile) => {
      const exit = exitById.get(profile.exit_node_id)
      const tzMatchesExit =
        !profile.timezone || (Boolean(exit) && profile.timezone === exit?.suggested_timezone)
      setFormError(null)
      setForm({
        id: profile.id,
        entryNodeId: profile.entry_node_id ?? null,
        name: profile.name,
        exitNodeId: profile.exit_node_id,
        browserEngine: profile.browser_engine ?? 'auto',
        customBrowserPath: profile.custom_browser_path ?? '',
        startupUrl: profile.startup_url ?? '',
        localeChoice: profile.locale || 'auto',
        tzAutoFollow: tzMatchesExit,
        timezone: profile.timezone || exit?.suggested_timezone || '',
        colorTag: normalizeColorTag(profile.color_tag),
        notes: notesByProfile[profile.id] ?? '',
      })
      setDialogOpen(true)
    },
    [exitById, notesByProfile],
  )

  const selectedFormExit = useMemo(
    () => exitById.get(form.exitNodeId),
    [exitById, form.exitNodeId],
  )

  const handleExitChange = (nextExitId: string) => {
    const nextExit = exitById.get(nextExitId)
    setForm((prev) => ({
      ...prev,
      exitNodeId: nextExitId,
      timezone: prev.tzAutoFollow
        ? (nextExit?.suggested_timezone ?? prev.timezone)
        : prev.timezone,
    }))
    setFormError(null)
  }

  const handleSubmitForm = () => {
    const cleanName = form.name.trim()
    if (!cleanName) {
      setFormError(tr('请输入工作区名称。', 'Please enter a workspace name.'))
      return
    }
    if (cleanName.length > 80) {
      setFormError(
        tr('工作区名称不能超过 80 个字符。', 'Workspace name must be 80 characters or fewer.'),
      )
      return
    }
    if (!form.exitNodeId.trim()) {
      setFormError(tr('请选择目标出口节点。', 'Please select a target exit node.'))
      return
    }
    if (form.browserEngine === 'custom' && !form.customBrowserPath.trim()) {
      setFormError(
        tr('选择自定义引擎时必须填写浏览器可执行文件路径。', 'Provide a browser binary path for Custom engine.'),
      )
      return
    }
    const urlError = validateStartupUrlInput(form.startupUrl, tr)
    if (urlError) {
      setFormError(urlError)
      return
    }

    const resolvedTimezone = form.tzAutoFollow
      ? (selectedFormExit?.suggested_timezone ?? form.timezone.trim())
      : form.timezone.trim()
    if (
      resolvedTimezone &&
      (resolvedTimezone.length > 64 ||
        resolvedTimezone.includes('..') ||
        !/^[A-Za-z0-9/_+-]+$/.test(resolvedTimezone))
    ) {
      setFormError(
        tr(
          '请输入合法的 IANA 时区名称（例如 Asia/Tokyo 或 America/Los_Angeles）。',
          'Enter a valid IANA timezone (e.g. Asia/Tokyo or America/Los_Angeles).',
        ),
      )
      return
    }
    const resolvedLocale =
      form.localeChoice === 'auto'
        ? (selectedFormExit?.suggested_locale ?? 'en-US')
        : form.localeChoice

    const input: SaveSafeBrowserProfileInput = {
      id: form.id,
      name: cleanName,
      exit_node_id: form.exitNodeId,
      entry_node_id: form.entryNodeId,
      browser_engine: form.browserEngine,
      custom_browser_path:
        form.browserEngine === 'custom' ? form.customBrowserPath.trim() : null,
      timezone: resolvedTimezone,
      locale: resolvedLocale,
      startup_url: form.startupUrl.trim(),
      color_tag: form.colorTag,
    }

    setFormError(null)
    saveMutation.mutate({ input, notes: form.notes })
  }

  // ── Select option lists ────────────────────────────────────────────────
  const exitSelectOptions = useMemo<SelectOption[]>(() => {
    const opts: SelectOption[] = []
    if (exits.length === 0) {
      opts.push({
        value: '',
        label: tr('暂无可用出口节点', 'No exit nodes available'),
        disabled: true,
      })
      return opts
    }
    opts.push({
      value: '',
      label: tr('请选择绑定出口节点…', 'Select target exit node…'),
      disabled: true,
    })
    for (const exit of exits) {
      const rtt = exit.rtt_ms != null ? ` · ${Math.round(exit.rtt_ms)} ms` : ''
      const offlineSuffix = exit.online ? '' : tr('（离线）', ' (Offline)')
      opts.push({
        value: exit.id,
        label: `[${exit.region_code}] ${exit.name} · ${exit.region_label}${rtt}${offlineSuffix}`,
      })
    }
    if (form.exitNodeId && !exits.some((e) => e.id === form.exitNodeId)) {
      opts.push({
        value: form.exitNodeId,
        label: `${form.exitNodeId} (${tr('当前已保存', 'Saved')})`,
      })
    }
    return opts
  }, [exits, form.exitNodeId, tr])

  const engineSelectOptions = useMemo<SelectOption[]>(() => {
    const seen = new Set<string>(['auto', 'custom'])
    const opts: SelectOption[] = [
      {
        value: 'auto',
        label: tr('自动选择默认浏览器', 'Auto (System Default)'),
      },
    ]
    for (const b of detectedBrowsers) {
      const eng = b.engine.toLowerCase()
      if (seen.has(eng)) continue
      seen.add(eng)
      opts.push({
        value: eng,
        label: b.is_default
          ? tr(`${b.label}（默认推荐）`, `${b.label} (Default)`)
          : b.label,
      })
    }
    if (form.browserEngine && !seen.has(form.browserEngine)) {
      opts.push({
        value: form.browserEngine,
        label: formatEngineLabel(form.browserEngine, detectedBrowsers, tr),
      })
    }
    opts.push({
      value: 'custom',
      label: tr('自定义浏览器路径…', 'Custom Browser Path…'),
    })
    return opts
  }, [detectedBrowsers, form.browserEngine, tr])

  const localeSelectOptions = useMemo<SelectOption[]>(() => {
    const autoHint = selectedFormExit?.suggested_locale ?? 'en-US'
    const opts: SelectOption[] = [
      {
        value: 'auto',
        label: tr(`自动跟随出口 (${autoHint})`, `Auto (${autoHint})`),
      },
      ...BASE_LOCALE_OPTIONS.map((item) => ({
        value: item.value,
        label: tr(item.labelZh, item.labelEn),
      })),
    ]
    if (
      form.localeChoice &&
      form.localeChoice !== 'auto' &&
      !BASE_LOCALE_OPTIONS.some((o) => o.value === form.localeChoice)
    ) {
      opts.push({ value: form.localeChoice, label: form.localeChoice })
    }
    return opts
  }, [form.localeChoice, selectedFormExit?.suggested_locale, tr])

  // ── Header readiness badge ─────────────────────────────────────────────
  const headerBadges = (
    <div className="flex flex-wrap items-center gap-1.5">
      {capabilitiesQuery.isSuccess && supported ? (
        <>
          <Badge
            tone={detectedBrowsers.length > 0 ? 'success' : 'warning'}
            data-testid="safe-browser-engine-badge"
          >
            {detectedBrowsers.length > 0
              ? tr(
                  `${detectedBrowsers.length} 个浏览器引擎就绪`,
                  `${detectedBrowsers.length} Engines Ready`,
                )
              : tr('未检测到浏览器', 'No Engine Detected')}
          </Badge>
          <Badge
            tone={runningCount > 0 ? 'primary' : 'neutral'}
            className="mh-tabular"
            data-testid="safe-browser-active-count"
          >
            {tr(`${runningCount} 个运行中`, `${runningCount} Active`)}
          </Badge>
        </>
      ) : capabilitiesQuery.isSuccess && !supported ? (
        <Badge tone="warning" data-testid="safe-browser-unsupported-badge">
          {tr('仅支持 macOS / Windows 桌面端', 'Desktop macOS & Windows Only')}
        </Badge>
      ) : null}
    </div>
  )

  return (
    <div className="space-y-5" data-testid="safe-browser-page">
      <PageHeader
        icon={<GlobeLock className="h-[18px] w-[18px]" strokeWidth={1.85} />}
        title={tr('安全隔离浏览器', 'Safe Isolated Browser')}
        badge={headerBadges}
        subtitle={tr(
          '独立隔离数据目录、固定绑定出口节点、内置防 WebRTC 泄露与物理网卡防回环，专为多账号与 AI 工作区打造。',
          'Isolated profile directories, pinned exit nodes, WebRTC leak prevention, and physical NIC anti-loopback for clean multi-account & AI workspaces.',
        )}
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              loading={isRefreshing}
              icon={<RefreshCw className="h-3.5 w-3.5" strokeWidth={1.9} />}
              onClick={() => void handleRefresh()}
              data-testid="safe-browser-refresh-btn"
            >
              {tr('刷新', 'Refresh')}
            </Button>
            {supported && (
              <Button
                variant="primary"
                size="sm"
                icon={<Plus className="h-3.5 w-3.5" strokeWidth={2.1} />}
                onClick={() => openCreateDialog()}
                data-testid="safe-browser-create-btn"
              >
                {tr('新建工作区', 'New Workspace')}
              </Button>
            )}
          </>
        }
      />

      {/* Initial capability check */}
      {capabilitiesQuery.isLoading ? (
        <Card>
          <LoadingShell
            label={tr('正在检测本机浏览器引擎与隔离环境…', 'Detecting browser engines and isolation support…')}
            testId="safe-browser-loading"
          />
        </Card>
      ) : !supported ? (
        <AlertBanner
          tone="warning"
          title={tr(
            '当前平台暂不支持安全隔离浏览器',
            'Safe Isolated Browser is unavailable on this platform',
          )}
          testId="safe-browser-unsupported-banner"
        >
          <p>
            {capabilities?.reason ||
              tr(
                '安全隔离浏览器依赖 macOS 与 Windows 原生签名 Chromium 检测、进程组隔离以及物理网卡防回环能力，仅在 macOS / Windows 桌面端提供。',
                'Safe Isolated Browser requires native OS-signed Chromium detection, process supervision, and physical NIC anti-loopback, and is exclusively available on macOS and Windows Desktop.',
              )}
          </p>
        </AlertBanner>
      ) : (
        <>
          {/* Missing local Chromium browser warning */}
          {detectedBrowsers.length === 0 && (
            <AlertBanner
              tone="warning"
              title={tr('未自动检测到受支持的浏览器', 'No supported Chromium browser detected')}
              testId="safe-browser-no-engine-banner"
            >
              {tr(
                '请安装 Google Chrome、Brave 或 Microsoft Edge，或在新建工作区时指定自定义浏览器可执行文件路径。',
                'Install Google Chrome, Brave, or Microsoft Edge, or specify a custom browser binary path when creating a workspace.',
              )}
            </AlertBanner>
          )}

          {/* 1-Click Quick Presets Strip */}
          <section aria-label={tr('一键快捷预设', 'Quick Presets')} data-testid="safe-browser-presets">
            <SectionTitle>
              {tr('一键创建场景工作区', '1-Click Workspace Presets')}
            </SectionTitle>
            <div className="flex flex-wrap items-center gap-2">
              {QUICK_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => openCreateDialog(preset)}
                  data-testid={`safe-browser-preset-${preset.id}`}
                  className={cn(
                    'group inline-flex items-center gap-2 rounded-[10px] border px-3 py-1.5 text-left transition-all duration-150',
                    '[border-color:var(--mh-hairline)] [background:var(--mh-surface)] [box-shadow:var(--mh-btn-shadow)]',
                    'hover:[border-color:var(--mh-border-hover)] hover:[background:var(--mh-tile-hover)] active:scale-[0.985]',
                  )}
                >
                  <span
                    aria-hidden="true"
                    className={cn('h-2 w-2 shrink-0 rounded-full', getColorDotClass(preset.colorTag))}
                  />
                  <span className="text-[12.5px] font-medium [color:var(--mh-ink)]">
                    {tr(preset.labelZh, preset.labelEn)}
                  </span>
                  <span className="text-[11.5px] [color:var(--mh-ink-muted)]">
                    {tr(preset.hintZh, preset.hintEn)}
                  </span>
                  <Sparkles
                    className="h-3 w-3 shrink-0 [color:var(--mh-ink-muted)] transition-colors group-hover:[color:var(--mh-primary)]"
                    aria-hidden="true"
                  />
                </button>
              ))}
            </div>
          </section>

          {/* Profiles Error */}
          {profilesQuery.isError && (
            <AlertBanner
              tone="error"
              title={tr('加载隔离工作区失败', 'Failed to load isolated workspaces')}
              action={
                <Button size="xs" variant="secondary" onClick={() => void profilesQuery.refetch()}>
                  {tr('重试', 'Retry')}
                </Button>
              }
            >
              {formatErrorMessage(
                profilesQuery.error,
                tr('请检查本地守护进程连接状态。', 'Check local daemon availability.'),
              )}
            </AlertBanner>
          )}

          {/* Workspace Cards Grid */}
          <section aria-label={tr('隔离工作区列表', 'Isolated Workspaces')}>
            <SectionTitle
              action={
                profiles.length > 0 ? (
                  <span className="text-[11.5px] [color:var(--mh-ink-muted)] mh-tabular">
                    {tr(`共 ${profiles.length} 个工作区`, `${profiles.length} workspaces`)}
                  </span>
                ) : undefined
              }
            >
              {tr('我的隔离工作区', 'Isolated Workspaces')}
            </SectionTitle>

            {profilesQuery.isLoading ? (
              <Card>
                <LoadingShell label={tr('正在加载工作区…', 'Loading workspaces…')} compact />
              </Card>
            ) : profiles.length === 0 ? (
              <Card>
                <EmptyState
                  icon={<GlobeLock className="h-5 w-5" strokeWidth={1.8} />}
                  title={tr('尚未创建安全隔离工作区', 'No isolated workspaces yet')}
                  description={tr(
                    '点击上方任意一键预设或「新建工作区」，为 Claude、ChatGPT、研发或跨区账号分配独立浏览器环境与固定出口节点。',
                    'Use a 1-click preset above or click New Workspace to bind an isolated browser profile to a dedicated exit node.',
                  )}
                  action={
                    <Button
                      variant="primary"
                      size="sm"
                      icon={<Plus className="h-3.5 w-3.5" />}
                      onClick={() => openCreateDialog()}
                    >
                      {tr('新建工作区', 'New Workspace')}
                    </Button>
                  }
                  testId="safe-browser-empty-state"
                />
              </Card>
            ) : (
              <div
                className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,440px),1fr))] gap-4"
                data-testid="safe-browser-grid"
              >
                {profiles.map((profile) => {
                  const runtime = statusByProfileId.get(profile.id)
                  const exit = exitById.get(profile.exit_node_id)
                  const probe = probeResults[profile.id]
                  const isRunning = runtime?.state === 'running'
                  const isBlocked = runtime?.state === 'blocked'
                  const isStarting = pendingStartIds.has(profile.id)
                  const isStopping = pendingStopIds.has(profile.id)
                  const isProbing = pendingProbeIds.has(profile.id)
                  const noteText = notesByProfile[profile.id]

                  const exitLabel =
                    exit?.name || runtime?.exit_name || profile.exit_node_id
                  const exitRegionCode = exit?.region_code || runtime?.exit_region || ''
                  const engineText = formatEngineLabel(
                    runtime?.browser_engine || profile.browser_engine,
                    detectedBrowsers,
                    tr,
                  )
                  const displayUrl = formatDisplayUrl(profile.startup_url)

                  const verifiedIp = probe?.exit_ip || runtime?.verified_exit_ip || null
                  const verifiedLocation = [
                    probe?.city || runtime?.verified_exit_city,
                    probe?.country || runtime?.verified_exit_country,
                  ]
                    .filter(Boolean)
                    .join(', ')
                  const tzSynced =
                    Boolean(profile.timezone) &&
                    Boolean(exit?.suggested_timezone) &&
                    profile.timezone === exit?.suggested_timezone

                  return (
                    <Card
                      key={profile.id}
                      active={isRunning}
                      activeTone="success"
                      padding="md"
                      data-testid={`safe-browser-card-${profile.id}`}
                      className="flex min-w-0 flex-col justify-between gap-3.5"
                    >
                      <div className="min-w-0 space-y-3">
                        {/* Card Top Row: Name + URL + Status */}
                        <div className="flex items-start justify-between gap-2.5">
                          <div className="flex min-w-0 items-start gap-2.5">
                            <span
                              aria-hidden="true"
                              className={cn(
                                'mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full',
                                getColorDotClass(profile.color_tag),
                              )}
                            />
                            <div className="min-w-0">
                              <h3
                                title={profile.name}
                                className="truncate text-[14.5px] font-semibold leading-snug [color:var(--mh-ink)]"
                              >
                                {profile.name}
                              </h3>
                              <div className="mt-0.5 flex items-center gap-1 text-[12px] [color:var(--mh-ink-muted)]">
                                <Globe className="h-3 w-3 shrink-0" aria-hidden="true" />
                                <span
                                  className="truncate mh-mono"
                                  title={profile.startup_url || undefined}
                                >
                                  {displayUrl || tr('空白启动页', 'Blank startup page')}
                                </span>
                              </div>
                            </div>
                          </div>

                          <PresencePill
                            status={isRunning ? 'online' : isBlocked ? 'stale' : 'offline'}
                            label={
                              isRunning
                                ? tr('运行中', 'Running')
                                : isBlocked
                                  ? tr('已阻断', 'Blocked')
                                  : tr('已停止', 'Stopped')
                            }
                            testId={`safe-browser-status-${profile.id}`}
                          />
                        </div>

                        {/* Exit Binding + Browser Engine */}
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge
                            tone={exit?.online === false ? 'warning' : 'primary'}
                            title={exitRegionCode ? `${exitRegionCode} · ${exitLabel}` : exitLabel}
                            className="min-w-0 max-w-full overflow-hidden"
                          >
                            {exitRegionCode && (
                              <span className="shrink-0 font-semibold mh-mono">
                                {exitRegionCode}
                              </span>
                            )}
                            <span className="min-w-0 truncate">{exitLabel}</span>
                          </Badge>

                          {exit?.region_label && (
                            <Badge
                              tone="neutral"
                              size="xs"
                              truncate
                              title={exit.region_label}
                              className="max-w-full"
                            >
                              {exit.region_label}
                            </Badge>
                          )}

                          {exit?.rtt_ms != null && (
                            <LatencyPill ms={exit.rtt_ms} mode="vpn" />
                          )}

                          <Badge tone="neutral">{engineText}</Badge>

                          {isRunning && runtime?.transport_protocol && (
                            <Badge tone="neutral" mono size="xs">
                              {runtime.transport_protocol}
                            </Badge>
                          )}
                        </div>

                        {/* Security & Isolation Badges */}
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge tone="neutral" size="xs">
                            <Lock className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                            <span>{tr('独立隔离目录', 'Isolated Profile')}</span>
                          </Badge>

                          <Badge tone="success" size="xs">
                            <ShieldCheck className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                            <span>{tr('防 WebRTC 泄露', 'WebRTC Protected')}</span>
                          </Badge>

                          <Badge tone="neutral" size="xs">
                            <Clock className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                            <span>
                              {tzSynced
                                ? tr(`时区同步 · ${profile.timezone}`, `TZ Synced · ${profile.timezone}`)
                                : profile.timezone || tr('自动时区', 'Auto TZ')}
                            </span>
                          </Badge>

                          {profile.locale && (
                            <Badge tone="neutral" size="xs" mono>
                              {profile.locale}
                            </Badge>
                          )}

                          {runtime?.underlay_bound && (
                            <Badge
                              tone="primary"
                              size="xs"
                              title={tr(
                                '出站隧道直接绑定物理网卡，绕过本机 VPN/TUN 回环',
                                'Pinned directly to physical underlay NIC to prevent local VPN/TUN loopback',
                              )}
                              data-testid={`safe-browser-underlay-${profile.id}`}
                            >
                              <Network className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                              <span>{tr('物理网卡防回环', 'Physical NIC Anti-Loopback')}</span>
                            </Badge>
                          )}
                        </div>

                        {/* Optional local note */}
                        {noteText && (
                          <p className="line-clamp-2 text-[12px] leading-relaxed [color:var(--mh-ink-secondary)]">
                            {noteText}
                          </p>
                        )}

                        {/* Runtime Error if present */}
                        {runtime?.last_error && (
                          <AlertBanner tone="error" className="py-2 text-[12px]">
                            {runtime.last_error}
                          </AlertBanner>
                        )}

                        {/* Live Runtime Telemetry Row */}
                        {(isRunning || probe) && (
                          <div
                            data-testid={`safe-browser-telemetry-${profile.id}`}
                            className="space-y-2 rounded-[10px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-3 py-2.5"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex min-w-0 flex-1 items-center gap-1.5 text-[12px]">
                                {probe ? (
                                  probe.matches_expected_ip === false ? (
                                    <AlertTriangle
                                      className="h-3.5 w-3.5 shrink-0 [color:var(--mh-warning)]"
                                      aria-hidden="true"
                                    />
                                  ) : (
                                    <CheckCircle2
                                      className="h-3.5 w-3.5 shrink-0 [color:var(--mh-success)]"
                                      aria-hidden="true"
                                    />
                                  )
                                ) : (
                                  <Activity
                                    className="h-3.5 w-3.5 shrink-0 [color:var(--mh-primary)]"
                                    aria-hidden="true"
                                  />
                                )}
                                <span className="shrink-0 whitespace-nowrap font-medium [color:var(--mh-ink-secondary)]">
                                  {tr('出口 IP', 'Exit IP')}
                                </span>
                                <span
                                  title={verifiedIp || undefined}
                                  className="min-w-0 truncate font-semibold mh-mono [color:var(--mh-ink)]"
                                >
                                  {verifiedIp || tr('待验证', 'Unverified')}
                                </span>
                                {verifiedLocation && (
                                  <span
                                    title={verifiedLocation}
                                    className="min-w-0 truncate text-[11.5px] [color:var(--mh-ink-muted)]"
                                  >
                                    · {verifiedLocation}
                                  </span>
                                )}
                              </div>

                              {probe && (
                                <LatencyPill
                                  ms={probe.latency_ms}
                                  failed={!probe.ok}
                                  mode="vpn"
                                  testId={`safe-browser-probe-rtt-${profile.id}`}
                                />
                              )}
                            </div>

                            {isRunning && runtime && (
                              <div className="grid grid-cols-3 gap-2 border-t [border-color:var(--mh-hairline-subtle)] pt-2 text-[11.5px]">
                                <div className="min-w-0">
                                  <div className="[color:var(--mh-ink-muted)]">
                                    {tr('活跃流 / 请求', 'Streams / Reqs')}
                                  </div>
                                  <div className="mt-0.5 truncate font-semibold mh-mono [color:var(--mh-ink)]">
                                    {runtime.active_streams} / {runtime.total_requests}
                                  </div>
                                </div>
                                <div className="min-w-0">
                                  <div className="[color:var(--mh-ink-muted)]">
                                    {tr('上传流量', 'Upload')}
                                  </div>
                                  <div className="mt-0.5 truncate font-semibold mh-mono [color:var(--mh-ink)]">
                                    {formatBytes(runtime.bytes_tx)}
                                  </div>
                                </div>
                                <div className="min-w-0">
                                  <div className="[color:var(--mh-ink-muted)]">
                                    {tr('下载流量', 'Download')}
                                  </div>
                                  <div className="mt-0.5 truncate font-semibold mh-mono [color:var(--mh-ink)]">
                                    {formatBytes(runtime.bytes_rx)}
                                  </div>
                                </div>
                              </div>
                            )}
                          </div>
                        )}

                        {!isRunning && profile.last_used_at_ms && (
                          <div className="text-[11.5px] [color:var(--mh-ink-muted)]">
                            {tr('上次启动：', 'Last used: ')}
                            {formatRelativeTime(profile.last_used_at_ms, locale)}
                          </div>
                        )}
                      </div>

                      {/* Card Footer Actions */}
                      <div className="flex flex-wrap items-center justify-between gap-2 border-t [border-color:var(--mh-hairline-subtle)] pt-3">
                        {isRunning ? (
                          <Button
                            variant="danger-tonal"
                            size="sm"
                            loading={isStopping}
                            icon={<Square className="h-3 w-3" fill="currentColor" />}
                            onClick={() => void handleStop(profile)}
                            data-testid={`safe-browser-stop-${profile.id}`}
                          >
                            {tr('停止', 'Stop')}
                          </Button>
                        ) : (
                          <Button
                            variant="primary"
                            size="sm"
                            loading={isStarting}
                            icon={<Play className="h-3.5 w-3.5" fill="currentColor" />}
                            onClick={() => void handleStart(profile)}
                            data-testid={`safe-browser-start-${profile.id}`}
                          >
                            {tr('启动', 'Start')}
                          </Button>
                        )}

                        <div className="flex flex-wrap items-center gap-1.5">
                          <Button
                            variant="tonal"
                            size="sm"
                            loading={isProbing}
                            disabled={!isRunning}
                            title={
                              isRunning
                                ? tr('验证当前隔离会话实际出口 IP', 'Verify live exit IP for this session')
                                : tr('请先启动工作区后再验证出口 IP', 'Start workspace first to verify exit IP')
                            }
                            icon={<Radio className="h-3.5 w-3.5" strokeWidth={1.9} />}
                            onClick={() => void handleProbeExit(profile)}
                            data-testid={`safe-browser-probe-${profile.id}`}
                          >
                            {tr('验证出口 IP', 'Verify Exit')}
                          </Button>

                          <Button
                            variant="secondary"
                            size="sm"
                            icon={<Pencil className="h-3.5 w-3.5" strokeWidth={1.85} />}
                            onClick={() => openEditDialog(profile)}
                            data-testid={`safe-browser-edit-${profile.id}`}
                          >
                            {tr('编辑', 'Edit')}
                          </Button>

                          <Button
                            variant="ghost"
                            size="sm"
                            icon={<Trash2 className="h-3.5 w-3.5" strokeWidth={1.85} />}
                            aria-label={tr(`删除 ${profile.name}`, `Delete ${profile.name}`)}
                            title={tr('删除工作区', 'Delete Workspace')}
                            onClick={() => setDeleteTarget(profile)}
                            data-testid={`safe-browser-delete-${profile.id}`}
                            className="hover:[background:var(--mh-tonal-error)] hover:[color:var(--mh-error-ink)]"
                          />
                        </div>
                      </div>
                    </Card>
                  )
                })}
              </div>
            )}
          </section>
        </>
      )}

      {/* Create / Edit Workspace Dialog */}
      <Dialog
        open={dialogOpen}
        onOpenChange={(open) => {
          setDialogOpen(open)
          if (!open) setFormError(null)
        }}
        title={
          form.id
            ? tr('编辑安全隔离工作区', 'Edit Isolated Workspace')
            : tr('新建安全隔离工作区', 'New Isolated Workspace')
        }
        description={tr(
          '每个工作区独立保存 Cookie 与本地缓存，并严格通过所选出口节点出站。',
          'Each workspace stores cookies and cache in an isolated directory and routes exclusively through its bound exit node.',
        )}
        maxWidth={560}
        testId="safe-browser-dialog"
        footer={
          <>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setDialogOpen(false)}
              disabled={saveMutation.isPending}
            >
              {tr('取消', 'Cancel')}
            </Button>
            <Button
              variant="primary"
              size="sm"
              loading={saveMutation.isPending}
              onClick={handleSubmitForm}
              data-testid="safe-browser-save-btn"
            >
              {form.id ? tr('保存更改', 'Save Changes') : tr('创建工作区', 'Create Workspace')}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          {formError && (
            <AlertBanner tone="error" testId="safe-browser-form-error">
              {formError}
            </AlertBanner>
          )}

          {/* Name + Color Tag */}
          <div className="space-y-1.5">
            <label
              htmlFor="sb-name-input"
              className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
            >
              {tr('工作区名称', 'Workspace Name')}
              <span className="ml-0.5 [color:var(--mh-error-ink)]">*</span>
            </label>
            <Input
              id="sb-name-input"
              value={form.name}
              maxLength={80}
              placeholder={tr('例如：Claude.ai 美区工作区', 'e.g. Claude.ai US Workspace')}
              onChange={(e) => {
                setForm((prev) => ({ ...prev, name: e.target.value }))
                setFormError(null)
              }}
              data-testid="safe-browser-name-input"
            />
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <span className="text-[11.5px] [color:var(--mh-ink-muted)]">
                {tr('色标', 'Color Tag')}
              </span>
              {COLOR_TAG_OPTIONS.map((tag) => {
                const selected = form.colorTag === tag.id
                return (
                  <button
                    key={tag.id}
                    type="button"
                    aria-label={tr(tag.zh, tag.en)}
                    aria-pressed={selected}
                    title={tr(tag.zh, tag.en)}
                    onClick={() => setForm((prev) => ({ ...prev, colorTag: tag.id }))}
                    className={cn(
                      'flex h-5 w-5 items-center justify-center rounded-full border transition-transform',
                      selected
                        ? 'scale-110 [border-color:var(--mh-primary)] [box-shadow:0_0_0_2px_var(--mh-tonal-primary)]'
                        : 'border-transparent hover:scale-105',
                    )}
                  >
                    <span className={cn('h-3.5 w-3.5 rounded-full', tag.dotClass)} />
                  </button>
                )
              })}
            </div>
          </div>

          {/* Target Exit Node */}
          <div className="space-y-1.5">
            <label
              htmlFor="sb-exit-select"
              className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
            >
              {tr('目标出口节点', 'Target Exit Node')}
              <span className="ml-0.5 [color:var(--mh-error-ink)]">*</span>
            </label>
            <Select
              id="sb-exit-select"
              value={form.exitNodeId}
              options={exitSelectOptions}
              onChange={(e) => handleExitChange(e.target.value)}
              data-testid="safe-browser-exit-select"
            />
            {selectedFormExit && (
              <p className="text-[11.5px] [color:var(--mh-ink-muted)]">
                {tr(
                  `推荐时区 ${selectedFormExit.suggested_timezone} · 推荐语言 ${selectedFormExit.suggested_locale}`,
                  `Suggested timezone ${selectedFormExit.suggested_timezone} · locale ${selectedFormExit.suggested_locale}`,
                )}
              </p>
            )}
          </div>

          {/* Browser Engine + Locale */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label
                htmlFor="sb-engine-select"
                className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
              >
                {tr('浏览器引擎', 'Browser Engine')}
              </label>
              <Select
                id="sb-engine-select"
                value={form.browserEngine}
                options={engineSelectOptions}
                onChange={(e) =>
                  setForm((prev) => ({
                    ...prev,
                    browserEngine: e.target.value as SafeBrowserEngine,
                  }))
                }
                data-testid="safe-browser-engine-select"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="sb-locale-select"
                className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
              >
                {tr('界面与请求语言', 'Browser Language')}
              </label>
              <Select
                id="sb-locale-select"
                value={form.localeChoice}
                options={localeSelectOptions}
                onChange={(e) =>
                  setForm((prev) => ({ ...prev, localeChoice: e.target.value }))
                }
                data-testid="safe-browser-locale-select"
              />
            </div>
          </div>

          {/* Custom Browser Path (conditional) */}
          {form.browserEngine === 'custom' && (
            <div className="space-y-1.5">
              <label
                htmlFor="sb-custom-path"
                className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
              >
                {tr('自定义浏览器路径', 'Custom Browser Binary Path')}
                <span className="ml-0.5 [color:var(--mh-error-ink)]">*</span>
              </label>
              <Input
                id="sb-custom-path"
                mono
                value={form.customBrowserPath}
                placeholder="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
                onChange={(e) => {
                  setForm((prev) => ({ ...prev, customBrowserPath: e.target.value }))
                  setFormError(null)
                }}
                data-testid="safe-browser-custom-path-input"
              />
            </div>
          )}

          {/* Homepage URL */}
          <div className="space-y-1.5">
            <label
              htmlFor="sb-url-input"
              className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
            >
              {tr('起始主页 URL', 'Homepage URL')}
            </label>
            <Input
              id="sb-url-input"
              mono
              value={form.startupUrl}
              placeholder="https://claude.ai"
              onChange={(e) => {
                setForm((prev) => ({ ...prev, startupUrl: e.target.value }))
                setFormError(null)
              }}
              data-testid="safe-browser-url-input"
            />
            <p className="text-[11.5px] [color:var(--mh-ink-muted)]">
              {tr(
                '可选；仅允许 https:// 网址，留空则打开空白页。',
                'Optional; https:// URLs only. Leave blank to open a clean tab.',
              )}
            </p>
          </div>

          {/* Fingerprint & Anti-Leak Switches */}
          <InsetGroup>
            <InsetRow
              title={tr('时区自动跟随出口节点', 'Auto-Follow Exit Timezone')}
              description={
                form.tzAutoFollow
                  ? tr(
                      `将自动设为 ${selectedFormExit?.suggested_timezone ?? '出口默认时区'}`,
                      `Synced to ${selectedFormExit?.suggested_timezone ?? 'exit default timezone'}`,
                    )
                  : tr(
                      '手动指定该工作区的 IANA 时区标识。',
                      'Manually specify an IANA timezone for this workspace.',
                    )
              }
            >
              <Switch
                checked={form.tzAutoFollow}
                onCheckedChange={(checked) =>
                  setForm((prev) => ({
                    ...prev,
                    tzAutoFollow: checked,
                    timezone: checked
                      ? (selectedFormExit?.suggested_timezone ?? prev.timezone)
                      : prev.timezone,
                  }))
                }
                ariaLabel={tr('时区自动跟随出口节点', 'Auto-Follow Exit Timezone')}
                testId="safe-browser-tz-autofollow-switch"
              />
            </InsetRow>

            {!form.tzAutoFollow && (
              <div className="px-4 py-3">
                <Input
                  mono
                  size="sm"
                  value={form.timezone}
                  placeholder="Asia/Tokyo"
                  aria-label={tr('自定义 IANA 时区', 'Custom IANA Timezone')}
                  onChange={(e) =>
                    setForm((prev) => ({ ...prev, timezone: e.target.value }))
                  }
                  data-testid="safe-browser-timezone-input"
                />
              </div>
            )}

            <InsetRow
              title={tr('阻断 WebRTC 真实 IP 泄露', 'WebRTC Leak Protection')}
              description={tr(
                '桌面端加固启动器默认强制禁用非代理 UDP 候选地址，并走远端 DNS 解析。',
                'Hardened desktop launcher enforces disable_non_proxied_udp and remote DNS by default.',
              )}
            >
              <Badge tone="success" data-testid="safe-browser-webrtc-enforced">
                {tr('始终强制开启', 'Always Enforced')}
              </Badge>
            </InsetRow>
          </InsetGroup>

          {/* Notes */}
          <div className="space-y-1.5">
            <label
              htmlFor="sb-notes-input"
              className="block text-[12.5px] font-medium [color:var(--mh-ink)]"
            >
              {tr('备注（仅保存在本机）', 'Notes (Local Only)')}
            </label>
            <Textarea
              id="sb-notes-input"
              rows={2}
              value={form.notes}
              placeholder={tr('记录用途、账号归属或注意事项…', 'Purpose, account label, or reminders…')}
              onChange={(e) => setForm((prev) => ({ ...prev, notes: e.target.value }))}
              data-testid="safe-browser-notes-input"
            />
          </div>
        </div>
      </Dialog>

      {/* Delete Confirmation Dialog */}
      <Dialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null)
        }}
        title={tr('删除隔离工作区？', 'Delete Isolated Workspace?')}
        description={
          deleteTarget
            ? tr(
                `将永久移除工作区「${deleteTarget.name}」及其独立隔离目录中的 Cookie、缓存与登录态。`,
                `This permanently removes "${deleteTarget.name}" along with its isolated cookies, cache, and local browser state.`,
              )
            : undefined
        }
        maxWidth={440}
        testId="safe-browser-delete-dialog"
        footer={
          <>
            <Button
              variant="secondary"
              size="sm"
              disabled={deleteMutation.isPending}
              onClick={() => setDeleteTarget(null)}
            >
              {tr('取消', 'Cancel')}
            </Button>
            <Button
              variant="danger"
              size="sm"
              loading={deleteMutation.isPending}
              onClick={() => {
                if (deleteTarget) deleteMutation.mutate(deleteTarget)
              }}
              data-testid="safe-browser-delete-confirm-btn"
            >
              {tr('确认删除', 'Delete Workspace')}
            </Button>
          </>
        }
      >
        {deleteTarget && statusByProfileId.get(deleteTarget.id)?.state === 'running' && (
          <AlertBanner tone="warning">
            {tr(
              '该工作区当前正在运行，删除前将自动终止其浏览器进程。',
              'This workspace is currently running and will be stopped before deletion.',
            )}
          </AlertBanner>
        )}
      </Dialog>
    </div>
  )
}

export default SafeBrowserPage
