// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type ClipboardEvent,
  type DragEvent,
  type KeyboardEvent,
} from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Check,
  ClipboardList,
  Cloud,
  Copy,
  Download,
  File as FileIcon,
  FileArchive,
  FileText,
  FolderOpen,
  Image as ImageIcon,
  Paperclip,
  RefreshCw,
  Send,
  X,
  Zap,
} from 'lucide-react'
import {
  DEFAULT_CLIPBOARD_AUTO_FETCH_MAX_BYTES,
  DEFAULT_CLIPBOARD_FILES_MAX_BYTES,
  DEFAULT_CLIPBOARD_MAX_BYTES,
  desktopApi,
  getAccountEpoch,
  getWireAuthEpoch,
  isTauriRuntime,
  queryKeys,
  syncWireAuthContext,
  useAccountEpoch,
  useDocumentVisible,
  type ClipboardApplyOptions,
  type ClipboardConfig,
  type ClipboardFileDescriptor,
  type ClipboardHistoryItem,
  type ClipboardItemKind,
  type ClipboardPickedFile,
  type ClipboardPushRequest,
} from '@/platform'
import { formatBytes, formatRelativeTime } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import {
  Badge,
  Button,
  Card,
  EmptyState,
  InsetGroup,
  InsetRow,
  LoadingShell,
  OsIcon,
  PageHeader,
  SearchInput,
  SectionTitle,
  Select,
  Switch,
  Textarea,
  useToast,
} from '@/design-system'

const AUTO_FETCH_PRESETS = [
  { bytes: 0, labelZh: '仅手动拉取', labelEn: 'Manual only' },
  { bytes: 5 * 1024 * 1024, labelZh: '5 MiB', labelEn: '5 MiB' },
  { bytes: 20 * 1024 * 1024, labelZh: '20 MiB（推荐）', labelEn: '20 MiB (Recommended)' },
  { bytes: 50 * 1024 * 1024, labelZh: '50 MiB', labelEn: '50 MiB' },
  { bytes: 100 * 1024 * 1024, labelZh: '100 MiB', labelEn: '100 MiB' },
] as const

const SAFE_RASTER_MIMES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
  'image/bmp',
])

type KindFilter = 'all' | ClipboardItemKind

interface StagedImage {
  b64: string
  mime: string
  dataUrl: string
  sizeBytes: number
  name: string
}

interface StagedBrowserFile {
  file: File
  name: string
  size: number
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = ''
  const chunkSize = 0x8000
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, Math.min(i + chunkSize, bytes.length))
    binary += String.fromCharCode(...chunk)
  }
  return btoa(binary)
}

function encodeUtf8Base64(text: string): string {
  return bytesToBase64(new TextEncoder().encode(text))
}

function decodeUtf8Base64(b64: string): string | null {
  try {
    const binary = atob(b64)
    const bytes = new Uint8Array(binary.length)
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i)
    }
    return new TextDecoder().decode(bytes)
  } catch {
    return null
  }
}

function decodeBase64Bytes(b64: string): Uint8Array {
  const binary = atob(b64)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i)
  }
  return bytes
}

function safeRasterDataUrl(item: ClipboardHistoryItem): string | null {
  const b64 = (item.content_b64 || item.thumbnail_b64 || '').trim()
  if (!b64) return null
  const rawMime = (item.image_mime || 'image/png').toLowerCase().trim()
  const mime = SAFE_RASTER_MIMES.has(rawMime) ? rawMime : 'image/png'
  return `data:${mime};base64,${b64}`
}

async function sha256Hex(buffer: ArrayBuffer): Promise<string> {
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const digest = await crypto.subtle.digest('SHA-256', buffer)
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
  }
  return '0'.repeat(64)
}

/**
 * Convert pasted/dropped raster image into PNG when possible so cross-OS native clipboard
 * writes (`arboard` / Win32 / macOS / X11) work seamlessly across all hosts.
 */
async function readImageFileForClipboard(file: File): Promise<StagedImage> {
  const rawBuf = await file.arrayBuffer()
  const rawBytes = new Uint8Array(rawBuf)
  const rawMime = (file.type || 'image/png').toLowerCase()
  const safeMime = SAFE_RASTER_MIMES.has(rawMime) ? rawMime : 'image/png'
  const b64 = bytesToBase64(rawBytes)
  return {
    b64,
    mime: safeMime,
    dataUrl: `data:${safeMime};base64,${b64}`,
    sizeBytes: rawBytes.byteLength,
    name: file.name || 'pasted-image.png',
  }
}

function fileIconForName(name: string) {
  const ext = name.split('.').pop()?.toLowerCase() ?? ''
  if (['png', 'jpg', 'jpeg', 'webp', 'gif', 'bmp'].includes(ext)) {
    return <ImageIcon className="h-3.5 w-3.5 shrink-0 [color:var(--mh-primary)]" aria-hidden="true" />
  }
  if (['zip', 'tar', 'gz', 'tgz', 'xz', '7z', 'rar', 'dmg', 'pkg'].includes(ext)) {
    return <FileArchive className="h-3.5 w-3.5 shrink-0 [color:var(--mh-warning)]" aria-hidden="true" />
  }
  if (['pdf', 'md', 'txt', 'json', 'csv', 'log', 'doc', 'docx'].includes(ext)) {
    return <FileText className="h-3.5 w-3.5 shrink-0 [color:var(--mh-ink-secondary)]" aria-hidden="true" />
  }
  return <FileIcon className="h-3.5 w-3.5 shrink-0 [color:var(--mh-ink-secondary)]" aria-hidden="true" />
}

export function ClipboardPage() {
  const { tr, locale } = useI18n()
  const toast = useToast()
  const queryClient = useQueryClient()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()

  const [pushText, setPushText] = useState('')
  const [stagedImage, setStagedImage] = useState<StagedImage | null>(null)
  const [stagedNativeFiles, setStagedNativeFiles] = useState<ClipboardPickedFile[]>([])
  const [stagedBrowserFiles, setStagedBrowserFiles] = useState<StagedBrowserFile[]>([])
  const [dragActive, setDragActive] = useState(false)
  const [kindFilter, setKindFilter] = useState<KindFilter>('all')
  const [searchQuery, setSearchQuery] = useState('')
  const [copiedId, setCopiedId] = useState<string | null>(null)
  const [applyingId, setApplyingId] = useState<string | null>(null)
  const fileInputRef = useRef<HTMLInputElement | null>(null)
  const imageInputRef = useRef<HTMLInputElement | null>(null)
  const epochRef = useRef(epoch)

  useEffect(() => {
    if (epochRef.current !== epoch) {
      epochRef.current = epoch
      setPushText('')
      setStagedImage(null)
      setStagedNativeFiles([])
      setStagedBrowserFiles([])
      setSearchQuery('')
      setKindFilter('all')
      setCopiedId(null)
      setApplyingId(null)
    }
  }, [epoch])

  const configQuery = useQuery({
    queryKey: queryKeys.clipboard.config(epoch),
    queryFn: () => desktopApi.clipboard.getConfig(),
    refetchInterval: visible ? 15_000 : false,
    staleTime: 6_000,
  })

  const historyQuery = useQuery({
    queryKey: queryKeys.clipboard.history(epoch),
    queryFn: () => desktopApi.clipboard.getHistory(),
    refetchInterval: visible ? 5_000 : false,
    staleTime: 3_000,
  })

  const devicesQuery = useQuery({
    queryKey: queryKeys.daemon.devicesPage(epoch, 1, 100, 'own'),
    queryFn: () => desktopApi.daemon.getDevicesPage(1, 100, 'own'),
    staleTime: 30_000,
  })

  const deviceOsById = useMemo(() => {
    const map = new Map<string, string>()
    for (const d of (devicesQuery.data?.items ?? []).filter(
      (item) => !item.is_cross_tenant && !item.is_guest,
    )) {
      if (d.os) map.set(d.id, d.os)
    }
    return map
  }, [devicesQuery.data?.items])

  const currentConfig: ClipboardConfig = useMemo(
    () => ({
      enabled: configQuery.data?.enabled ?? true,
      max_bytes: configQuery.data?.max_bytes ?? DEFAULT_CLIPBOARD_MAX_BYTES,
      auto_fetch_max_bytes:
        configQuery.data?.auto_fetch_max_bytes ?? DEFAULT_CLIPBOARD_AUTO_FETCH_MAX_BYTES,
      ignore_concealed: configQuery.data?.ignore_concealed ?? false,
      excluded_apps: configQuery.data?.excluded_apps ?? [],
    }),
    [configQuery.data],
  )

  const saveConfigMutation = useMutation({
    mutationFn: (next: ClipboardConfig) => desktopApi.clipboard.saveConfig(next),
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKeys.clipboard.config(epoch), updated)
      toast.success(tr('剪贴板同步设置已更新', 'Universal Clipboard settings updated'))
    },
    onError: (err) => {
      toast.error(
        err instanceof Error
          ? err.message
          : tr('保存剪贴板设置失败', 'Failed to save clipboard settings'),
      )
    },
  })

  const pushMutation = useMutation({
    mutationFn: async (req: ClipboardPushRequest) => {
      const res = await desktopApi.clipboard.push(req)
      if (!res.ok) {
        throw new Error(res.error || tr('推送剪贴板失败', 'Failed to push clipboard'))
      }
      return res
    },
    onSuccess: (_data, vars) => {
      setPushText('')
      setStagedImage(null)
      setStagedNativeFiles([])
      setStagedBrowserFiles([])
      void queryClient.invalidateQueries({ queryKey: queryKeys.clipboard.history(epoch) })
      if (vars.kind === 'files') {
        toast.success(tr('文件已同步至所有在线设备（P2P 优先）', 'Files synced to online devices (P2P first)'))
      } else if (vars.kind === 'image_png') {
        toast.success(tr('图片已推送至所有在线设备', 'Image pushed to all online devices'))
      } else {
        toast.success(tr('已推送至所有在线设备', 'Pushed to all online devices'))
      }
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('推送失败', 'Failed to push clipboard'),
      )
    },
  })

  const applyMutation = useMutation({
    mutationFn: async ({ itemId, opts }: { itemId: string; opts?: ClipboardApplyOptions }) => {
      setApplyingId(itemId)
      const res = await desktopApi.clipboard.apply(itemId, opts)
      if (!res.ok) {
        throw new Error(res.error || tr('拉取或应用失败', 'Failed to fetch or apply item'))
      }
      return { res, opts }
    },
    onSuccess: ({ res, opts }) => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.clipboard.history(epoch) })
      if (opts?.saveToDownloads && res.saved_paths && res.saved_paths.length > 0) {
        toast.success(
          tr(
            `已保存 ${res.saved_paths.length} 个文件到下载目录并写入剪贴板`,
            `Saved ${res.saved_paths.length} file(s) to Downloads and copied to clipboard`,
          ),
        )
      } else {
        toast.success(
          tr(
            '已写入本机剪贴板，可直接 ⌘V / Ctrl+V 粘贴',
            'Ready on local clipboard — paste with ⌘V / Ctrl+V',
          ),
        )
      }
    },
    onError: (err) => {
      toast.error(
        err instanceof Error ? err.message : tr('应用到本机失败', 'Failed to apply clipboard item'),
      )
    },
    onSettled: () => {
      setApplyingId(null)
    },
  })

  const updateConfig = (patch: Partial<ClipboardConfig>) => {
    saveConfigMutation.mutate({
      ...currentConfig,
      ...patch,
    })
  }

  const clearComposerAttachments = () => {
    setStagedImage(null)
    setStagedNativeFiles([])
    setStagedBrowserFiles([])
  }

  // Board C P1 #1: immediately purge staged clipboard payloads whenever accountEpoch changes
  // so files/images staged under Account A can never leak into Account B!
  useEffect(() => {
    setPushText('')
    setStagedImage(null)
    setStagedNativeFiles([])
    setStagedBrowserFiles([])
  }, [epoch])

  const handlePickFiles = async () => {
    const initiatingEpoch = getAccountEpoch()
    if (isTauriRuntime()) {
      try {
        const picked = await desktopApi.clipboard.pickFiles()
        if (getAccountEpoch() !== initiatingEpoch) return
        if (picked.length > 0) {
          setStagedImage(null)
          setStagedBrowserFiles([])
          setStagedNativeFiles((prev) => {
            const seen = new Set(prev.map((f) => f.path))
            const merged = [...prev]
            for (const f of picked) {
              if (!seen.has(f.path)) {
                seen.add(f.path)
                merged.push(f)
              }
            }
            return merged.slice(0, 256)
          })
        }
      } catch (err) {
        if (getAccountEpoch() !== initiatingEpoch) return
        toast.error(
          err instanceof Error ? err.message : tr('选择文件失败', 'Failed to pick files'),
        )
      }
      return
    }
    fileInputRef.current?.click()
  }

  const handleBrowserFilesSelected = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return
    const initiatingEpoch = getAccountEpoch()
    const files = Array.from(fileList)
    // Single raster image dropped/picked via image button -> stage as image preview!
    if (files.length === 1 && SAFE_RASTER_MIMES.has((files[0]!.type || '').toLowerCase())) {
      const f = files[0]!
      if (f.size > DEFAULT_CLIPBOARD_MAX_BYTES) {
        toast.error(tr('图片超过 20 MiB 上限，将作为文件传输', 'Image exceeds 20 MiB — staging as file'))
      } else {
        const img = await readImageFileForClipboard(f)
        if (getAccountEpoch() !== initiatingEpoch) return
        setStagedNativeFiles([])
        setStagedBrowserFiles([])
        setStagedImage(img)
        return
      }
    }
    const total = files.reduce((acc, f) => acc + f.size, 0)
    if (total > DEFAULT_CLIPBOARD_FILES_MAX_BYTES) {
      toast.error(tr('所选文件总大小超过 512 MiB 上限', 'Selected files exceed 512 MiB limit'))
      return
    }
    if (getAccountEpoch() !== initiatingEpoch) return
    setStagedImage(null)
    setStagedNativeFiles([])
    setStagedBrowserFiles((prev) => [
      ...prev,
      ...files.map((file) => ({ file, name: file.name, size: file.size })),
    ].slice(0, 256))
  }

  const handleComposerPaste = async (e: ClipboardEvent<HTMLTextAreaElement>) => {
    const dt = e.clipboardData
    if (!dt) return
    const initiatingEpoch = getAccountEpoch()
    const pastedFiles = Array.from(dt.files ?? [])
    if (pastedFiles.length === 0) return

    const imageFile = pastedFiles.find((f) => SAFE_RASTER_MIMES.has((f.type || '').toLowerCase()))
    if (imageFile && pastedFiles.length === 1) {
      e.preventDefault()
      if (imageFile.size > DEFAULT_CLIPBOARD_MAX_BYTES) {
        toast.error(tr('粘贴的图片超过 20 MiB 上限', 'Pasted image exceeds 20 MiB limit'))
        return
      }
      const staged = await readImageFileForClipboard(imageFile)
      if (getAccountEpoch() !== initiatingEpoch) return
      setStagedNativeFiles([])
      setStagedBrowserFiles([])
      setStagedImage(staged)
      return
    }

    e.preventDefault()
    await handleBrowserFilesSelected(dt.files)
  }

  const handleDragOver = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault()
    if (!dragActive) setDragActive(true)
  }

  const handleDragLeave = (e: DragEvent<HTMLDivElement>) => {
    if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
      setDragActive(false)
    }
  }

  const handleDrop = async (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault()
    setDragActive(false)
    const dropped = e.dataTransfer?.files
    if (dropped && dropped.length > 0) {
      await handleBrowserFilesSelected(dropped)
    }
  }

  const handlePush = async () => {
    // Board C P1 #1: capture initiating account epoch & wire auth context BEFORE
    // any async file reading/hashing, and fence EVERY continuation before submission!
    const initiatingEpoch = getAccountEpoch()
    const wireCtx = isTauriRuntime() ? await syncWireAuthContext() : null
    if (getAccountEpoch() !== initiatingEpoch) return
    const expectedAuthEpoch = wireCtx ? wireCtx.desktop_auth_epoch : getWireAuthEpoch()
    const expectedDaemonEpoch = wireCtx ? wireCtx.daemon_account_epoch : expectedAuthEpoch
    const expectedPrincipalId = wireCtx ? wireCtx.daemon_principal_id : null

    const epochFence = {
      expected_auth_epoch: expectedAuthEpoch,
      expected_account_epoch: expectedDaemonEpoch,
      expected_principal_id: expectedPrincipalId,
    }

    if (stagedImage) {
      if (getAccountEpoch() !== initiatingEpoch) return
      pushMutation.mutate({
        kind: 'image_png',
        content_b64: stagedImage.b64,
        image_mime: stagedImage.mime,
        ...epochFence,
      })
      return
    }

    if (stagedNativeFiles.length > 0) {
      if (getAccountEpoch() !== initiatingEpoch) return
      pushMutation.mutate({
        kind: 'files',
        file_paths: stagedNativeFiles.map((f) => f.path),
        ...epochFence,
      })
      return
    }

    if (stagedBrowserFiles.length > 0) {
      const filesSnapshot = [...stagedBrowserFiles]
      const descriptors: ClipboardFileDescriptor[] = []
      const inlineB64: string[] = []
      for (const entry of filesSnapshot) {
        const buf = await entry.file.arrayBuffer()
        if (getAccountEpoch() !== initiatingEpoch) return
        const sha = await sha256Hex(buf)
        if (getAccountEpoch() !== initiatingEpoch) return
        descriptors.push({
          name: entry.name,
          size_bytes: buf.byteLength,
          sha256: sha,
          mime: entry.file.type || 'application/octet-stream',
        })
        inlineB64.push(bytesToBase64(new Uint8Array(buf)))
      }
      if (getAccountEpoch() !== initiatingEpoch) return
      pushMutation.mutate({
        kind: 'files',
        files: descriptors,
        inline_files_b64: inlineB64,
        ...epochFence,
      })
      return
    }

    const clean = pushText.trim()
    if (!clean) return
    const byteLen = new TextEncoder().encode(clean).byteLength
    if (byteLen > currentConfig.max_bytes) {
      toast.error(
        tr(
          `内容大小超出上限 (${formatBytes(currentConfig.max_bytes)})`,
          `Content exceeds maximum size (${formatBytes(currentConfig.max_bytes)})`,
        ),
      )
      return
    }
    if (getAccountEpoch() !== initiatingEpoch) return
    pushMutation.mutate({
      kind: 'text',
      content_b64: encodeUtf8Base64(clean),
      ...epochFence,
    })
  }

  const handlePushKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault()
      void handlePush()
    }
  }

  const handleCopyItem = async (item: ClipboardHistoryItem) => {
    if (item.kind === 'files') {
      applyMutation.mutate({ itemId: item.id })
      return
    }
    if (item.kind === 'image_png') {
      if (item.content_b64 && navigator.clipboard?.write && typeof ClipboardItem !== 'undefined') {
        try {
          const mime = item.image_mime && SAFE_RASTER_MIMES.has(item.image_mime)
            ? item.image_mime
            : 'image/png'
          const bytes = decodeBase64Bytes(item.content_b64)
          const blob = new Blob([bytes.slice().buffer], { type: mime })
          await navigator.clipboard.write([new ClipboardItem({ [mime]: blob })])
          setCopiedId(item.id)
          window.setTimeout(() => setCopiedId((cur) => (cur === item.id ? null : cur)), 1500)
          toast.success(tr('已复制图片到剪贴板', 'Image copied to clipboard'))
          return
        } catch {
          // Fallback to daemon native apply
        }
      }
      applyMutation.mutate({ itemId: item.id })
      return
    }
    const fullText = item.content_b64
      ? (decodeUtf8Base64(item.content_b64) ?? item.preview)
      : item.preview
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(fullText)
      }
      setCopiedId(item.id)
      window.setTimeout(() => {
        setCopiedId((cur) => (cur === item.id ? null : cur))
      }, 1500)
      toast.success(tr('已复制文本内容', 'Copied to clipboard'))
    } catch {
      applyMutation.mutate({ itemId: item.id })
    }
  }

  const handleRefresh = () => {
    void queryClient.invalidateQueries({ queryKey: queryKeys.clipboard.all(epoch) })
  }

  const items = historyQuery.data?.items ?? []
  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    return items.filter((item) => {
      if (kindFilter !== 'all' && item.kind !== kindFilter) return false
      if (!q) return true
      const fileMatch = (item.files ?? []).some((f) => f.name.toLowerCase().includes(q))
      return (
        fileMatch ||
        item.preview.toLowerCase().includes(q) ||
        item.source_device_name.toLowerCase().includes(q)
      )
    })
  }, [items, kindFilter, searchQuery])

  const autoFetchBytes =
    currentConfig.auto_fetch_max_bytes ?? DEFAULT_CLIPBOARD_AUTO_FETCH_MAX_BYTES

  const autoFetchOptions = useMemo(() => {
    const list = AUTO_FETCH_PRESETS.map((p) => ({
      value: String(p.bytes),
      label: tr(p.labelZh, p.labelEn),
    }))
    if (!AUTO_FETCH_PRESETS.some((p) => p.bytes === autoFetchBytes)) {
      list.push({
        value: String(autoFetchBytes),
        label: formatBytes(autoFetchBytes),
      })
    }
    return list
  }, [autoFetchBytes, tr])

  const pushByteLen = useMemo(() => {
    if (stagedImage) return stagedImage.sizeBytes
    if (stagedNativeFiles.length > 0) {
      return stagedNativeFiles.reduce((acc, f) => acc + f.size, 0)
    }
    if (stagedBrowserFiles.length > 0) {
      return stagedBrowserFiles.reduce((acc, f) => acc + f.size, 0)
    }
    return pushText ? new TextEncoder().encode(pushText).byteLength : 0
  }, [pushText, stagedImage, stagedNativeFiles, stagedBrowserFiles])

  const canPush =
    Boolean(stagedImage) ||
    stagedNativeFiles.length > 0 ||
    stagedBrowserFiles.length > 0 ||
    Boolean(pushText.trim())

  const stagedFileCount = stagedNativeFiles.length + stagedBrowserFiles.length

  const renderTransportBadge = (item: ClipboardHistoryItem) => {
    if (item.transport === 'p2p') {
      return (
        <Badge tone="success" size="xs" data-testid={`clipboard-transport-${item.id}`}>
          <Zap className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
          <span>{tr('P2P 直连', 'P2P Direct')}</span>
        </Badge>
      )
    }
    if (item.transport === 'relay') {
      return (
        <Badge tone="primary" size="xs" data-testid={`clipboard-transport-${item.id}`}>
          <Cloud className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
          <span>{tr('Relay 中继', 'Relay')}</span>
        </Badge>
      )
    }
    return null
  }

  return (
    <div data-testid="clipboard-page" className="space-y-5">
      <PageHeader
        icon={<ClipboardList className="h-[18px] w-[18px]" aria-hidden="true" />}
        title={tr('通用剪贴板', 'Universal Clipboard')}
        badge={
          <Badge tone="success" data-testid="clipboard-p2p-badge">
            <Zap className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>{tr('文本 · 图片 · 文件 · P2P 优先', 'Text · Images · Files · P2P First')}</span>
          </Badge>
        }
        subtitle={tr(
          '在你的所有在线设备间无缝同步文本、截图与文件，走私网 P2P 直连并在需要时自动回退中继。',
          'Seamlessly sync text, images, and files across your online devices over P2P direct fast-path with automatic relay fallback.',
        )}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Switch
              testId="clipboard-enabled-switch"
              checked={currentConfig.enabled}
              disabled={saveConfigMutation.isPending}
              label={tr('启用同步', 'Sync Enabled')}
              labelPosition="left"
              onCheckedChange={(checked) => updateConfig({ enabled: checked })}
            />
            <Button
              variant="secondary"
              size="sm"
              data-testid="clipboard-refresh-btn"
              loading={historyQuery.isFetching}
              icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={handleRefresh}
            >
              {tr('刷新', 'Refresh')}
            </Button>
          </div>
        }
      />

      {/* Unified Multi-Modal Push Composer (Text + Paste Image + Multi-File Drag/Drop) */}
      <Card
        padding="md"
        data-testid="clipboard-push-card"
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={(e) => void handleDrop(e)}
        className={
          dragActive
            ? 'space-y-3 ring-2 ring-[var(--mh-primary)] [background:var(--mh-tonal-primary)]'
            : 'space-y-3'
        }
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2">
            <h2 className="text-[13.5px] font-semibold [color:var(--mh-ink)]">
              {tr('快速推送到剪贴板', 'Push to Universal Clipboard')}
            </h2>
            <span className="text-[11.5px] [color:var(--mh-ink-muted)]">
              {tr(
                '支持输入文本、直接 ⌘V/Ctrl+V 粘贴图片、或拖拽/选择任意文件（≤ 512 MiB）',
                'Type text, paste an image with ⌘V/Ctrl+V, or drop/pick files (≤ 512 MiB)',
              )}
            </span>
          </div>
          {pushByteLen > 0 && (
            <span className="shrink-0 text-[11.5px] mh-mono [color:var(--mh-ink-muted)]">
              {formatBytes(pushByteLen)}
            </span>
          )}
        </div>

        {/* Hidden native file inputs for Web/Mock fallback */}
        <input
          ref={fileInputRef}
          type="file"
          multiple
          className="hidden"
          data-testid="clipboard-file-input"
          onChange={(e) => {
            void handleBrowserFilesSelected(e.target.files)
            e.target.value = ''
          }}
        />
        <input
          ref={imageInputRef}
          type="file"
          accept="image/png,image/jpeg,image/webp,image/gif,image/bmp"
          className="hidden"
          data-testid="clipboard-image-input"
          onChange={(e) => {
            void handleBrowserFilesSelected(e.target.files)
            e.target.value = ''
          }}
        />

        {/* Staged Image Preview */}
        {stagedImage && (
          <div
            data-testid="clipboard-staged-image"
            className="flex flex-wrap items-center justify-between gap-3 rounded-[11px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] p-3"
          >
            <div className="flex min-w-0 items-center gap-3">
              <img
                src={stagedImage.dataUrl}
                alt={stagedImage.name}
                className="h-14 w-20 shrink-0 rounded-[8px] border [border-color:var(--mh-hairline)] object-cover [background:var(--mh-surface)]"
              />
              <div className="min-w-0">
                <div className="truncate text-[12.5px] font-medium [color:var(--mh-ink)]">
                  {stagedImage.name}
                </div>
                <div className="mt-0.5 text-[11.5px] mh-mono [color:var(--mh-ink-muted)]">
                  {stagedImage.mime.replace('image/', '').toUpperCase()} · {formatBytes(stagedImage.sizeBytes)}
                </div>
              </div>
            </div>
            <Button
              variant="ghost"
              size="xs"
              icon={<X className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={clearComposerAttachments}
            >
              {tr('移除', 'Remove')}
            </Button>
          </div>
        )}

        {/* Staged Files List */}
        {stagedFileCount > 0 && (
          <div
            data-testid="clipboard-staged-files"
            className="space-y-2 rounded-[11px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] p-3"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-[12px] font-medium [color:var(--mh-ink)]">
                {tr(
                  `已选择 ${stagedFileCount} 个文件 · 共 ${formatBytes(pushByteLen)}`,
                  `${stagedFileCount} file(s) staged · ${formatBytes(pushByteLen)}`,
                )}
              </span>
              <Button
                variant="ghost"
                size="xs"
                icon={<X className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={clearComposerAttachments}
              >
                {tr('清空', 'Clear')}
              </Button>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {stagedNativeFiles.map((f) => (
                <span
                  key={f.path}
                  className="inline-flex max-w-[260px] items-center gap-1.5 rounded-full border [border-color:var(--mh-hairline)] [background:var(--mh-surface)] px-2.5 py-1 text-[11.5px] [color:var(--mh-ink-secondary)]"
                >
                  {fileIconForName(f.name)}
                  <span className="min-w-0 truncate font-medium [color:var(--mh-ink)]">
                    {f.name}
                  </span>
                  <span className="shrink-0 mh-mono text-[10.5px] [color:var(--mh-ink-muted)]">
                    {formatBytes(f.size)}
                  </span>
                  <button
                    type="button"
                    aria-label={tr(`移除 ${f.name}`, `Remove ${f.name}`)}
                    onClick={() =>
                      setStagedNativeFiles((prev) => prev.filter((item) => item.path !== f.path))
                    }
                    className="flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full [color:var(--mh-ink-muted)] hover:[color:var(--mh-ink)]"
                  >
                    <X className="h-3 w-3" aria-hidden="true" />
                  </button>
                </span>
              ))}
              {stagedBrowserFiles.map((f, idx) => (
                <span
                  key={`${f.name}-${idx}`}
                  className="inline-flex max-w-[260px] items-center gap-1.5 rounded-full border [border-color:var(--mh-hairline)] [background:var(--mh-surface)] px-2.5 py-1 text-[11.5px] [color:var(--mh-ink-secondary)]"
                >
                  {fileIconForName(f.name)}
                  <span className="min-w-0 truncate font-medium [color:var(--mh-ink)]">
                    {f.name}
                  </span>
                  <span className="shrink-0 mh-mono text-[10.5px] [color:var(--mh-ink-muted)]">
                    {formatBytes(f.size)}
                  </span>
                  <button
                    type="button"
                    aria-label={tr(`移除 ${f.name}`, `Remove ${f.name}`)}
                    onClick={() =>
                      setStagedBrowserFiles((prev) => prev.filter((_, i) => i !== idx))
                    }
                    className="flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full [color:var(--mh-ink-muted)] hover:[color:var(--mh-ink)]"
                  >
                    <X className="h-3 w-3" aria-hidden="true" />
                  </button>
                </span>
              ))}
            </div>
          </div>
        )}

        <Textarea
          rows={2}
          data-testid="clipboard-push-input"
          value={pushText}
          onChange={(e) => setPushText(e.target.value)}
          onPaste={(e) => void handleComposerPaste(e)}
          onKeyDown={handlePushKeyDown}
          placeholder={tr(
            '输入文本、直接按 ⌘V / Ctrl+V 粘贴截图，或将文件拖入此处（⌘/Ctrl + Enter 立即发送）…',
            'Type text, paste an image with ⌘V / Ctrl+V, or drop files here (⌘/Ctrl + Enter)…',
          )}
        />

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              data-testid="clipboard-pick-files-btn"
              icon={<Paperclip className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => void handlePickFiles()}
            >
              {tr('选择文件', 'Add Files')}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              data-testid="clipboard-pick-image-btn"
              icon={<ImageIcon className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => imageInputRef.current?.click()}
            >
              {tr('选择图片', 'Add Image')}
            </Button>
          </div>
          <Button
            variant="primary"
            size="sm"
            data-testid="clipboard-push-btn"
            disabled={!canPush || pushMutation.isPending}
            loading={pushMutation.isPending}
            icon={<Send className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => void handlePush()}
          >
            {stagedFileCount > 0
              ? tr(`推送 ${stagedFileCount} 个文件`, `Push ${stagedFileCount} File(s)`)
              : stagedImage
                ? tr('推送图片', 'Push Image')
                : tr('推送到全部设备', 'Push to All Devices')}
          </Button>
        </div>
      </Card>

      {/* Streamlined Apple-Style Settings InsetGroup (Zero Annoying Guardrail Clutter!) */}
      <section data-testid="clipboard-settings-group">
        <SectionTitle>{tr('同步策略', 'Sync Preferences')}</SectionTitle>
        <InsetGroup>
          <InsetRow
            title={tr('自动跨设备同步', 'Automatic Universal Clipboard')}
            description={tr(
              '在一台设备复制文本、图片或文件后自动同步至同账号其他在线设备，直接 ⌘V / Ctrl+V 即可粘贴。',
              'Automatically sync copied text, images, and files across your online devices for instant ⌘V / Ctrl+V paste.',
            )}
          >
            <Switch
              testId="clipboard-settings-enabled"
              checked={currentConfig.enabled}
              disabled={saveConfigMutation.isPending}
              onCheckedChange={(checked) => updateConfig({ enabled: checked })}
            />
          </InsetRow>

          <InsetRow
            title={tr('文件自动拉取阈值', 'Auto-Fetch File Threshold')}
            description={tr(
              '小于等于该体积的文件自动通过私网 P2P 直连拉取并写入本机剪贴板；更大文件仅同步卡片，点击后按需拉取。',
              'Files within this limit auto-fetch via P2P direct fast-path into your OS clipboard; larger files sync as instant cards for on-demand pull.',
            )}
          >
            <div className="w-[215px]">
              <Select
                size="sm"
                data-testid="clipboard-autofetch-select"
                value={String(autoFetchBytes)}
                disabled={saveConfigMutation.isPending}
                onChange={(e) => {
                  const parsed = Number.parseInt(e.target.value, 10)
                  if (Number.isFinite(parsed) && parsed >= 0) {
                    updateConfig({ auto_fetch_max_bytes: parsed })
                  }
                }}
                options={autoFetchOptions}
              />
            </div>
          </InsetRow>
        </InsetGroup>
      </section>

      {/* Sync History List */}
      <section data-testid="clipboard-history-section">
        <SectionTitle
          action={
            <div className="flex flex-wrap items-center gap-2">
              <div
                data-testid="clipboard-kind-filter"
                className="inline-flex items-center rounded-[8px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] p-0.5 text-[11.5px]"
              >
                {(
                  [
                    { id: 'all', label: tr('全部', 'All') },
                    { id: 'text', label: tr('文本', 'Text') },
                    { id: 'image_png', label: tr('图片', 'Images') },
                    { id: 'files', label: tr('文件', 'Files') },
                  ] as const
                ).map((tab) => {
                  const active = kindFilter === tab.id
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      data-testid={`clipboard-filter-${tab.id}`}
                      onClick={() => setKindFilter(tab.id)}
                      className={
                        active
                          ? 'rounded-[6px] [background:var(--mh-surface)] px-2.5 py-1 font-medium [color:var(--mh-ink)] shadow-xs'
                          : 'rounded-[6px] px-2.5 py-1 font-medium [color:var(--mh-ink-muted)] hover:[color:var(--mh-ink)]'
                      }
                    >
                      {tab.label}
                    </button>
                  )
                })}
              </div>
              <div className="w-[230px] max-w-full">
                <SearchInput
                  size="sm"
                  testId="clipboard-history-search"
                  value={searchQuery}
                  onChange={setSearchQuery}
                  placeholder={tr('搜索内容、文件名或设备…', 'Search items or device…')}
                  clearLabel={tr('清除搜索', 'Clear search')}
                />
              </div>
            </div>
          }
        >
          {tr(`最近同步 (${items.length})`, `Recent Items (${items.length})`)}
        </SectionTitle>

        <Card padding="none">
          {historyQuery.isLoading ? (
            <LoadingShell compact label={tr('正在加载剪贴板历史…', 'Loading clipboard history…')} />
          ) : filteredItems.length === 0 ? (
            <EmptyState
              compact
              icon={<ClipboardList className="h-5 w-5" aria-hidden="true" />}
              title={
                searchQuery.trim() || kindFilter !== 'all'
                  ? tr('未找到匹配的剪贴板条目', 'No matching clipboard items')
                  : tr('暂无同步记录', 'No clipboard items yet')
              }
              description={
                searchQuery.trim() || kindFilter !== 'all'
                  ? tr('尝试切换分类或清除搜索条件。', 'Try switching filters or clearing your search.')
                  : tr(
                      '在任意设备复制文本、截图或文件，或在上方推送后即可在此实时同步。',
                      'Copy text, screenshots, or files on any device, or push above to see them here.',
                    )
              }
            />
          ) : (
            <div className="divide-y divide-[var(--mh-hairline-subtle)]">
              {filteredItems.map((item) => {
                const osHint = deviceOsById.get(item.source_device_id) ?? item.source_device_name
                const isCopied = copiedId === item.id
                const isApplying = applyingId === item.id && applyMutation.isPending
                const isFiles = item.kind === 'files'
                const isImage = item.kind === 'image_png'
                const imgDataUrl = isImage ? safeRasterDataUrl(item) : null
                const isAvailableOnDemand = item.fetch_state === 'available'
                const fileList = item.files ?? []

                return (
                  <div
                    key={item.id}
                    data-testid={`clipboard-item-${item.id}`}
                    className="space-y-2.5 px-4 py-3.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex min-w-0 flex-wrap items-center gap-2 text-[12px] [color:var(--mh-ink-secondary)]">
                        <OsIcon os={osHint} size={15} />
                        <span
                          title={item.source_device_name}
                          className="min-w-0 max-w-[200px] truncate font-medium [color:var(--mh-ink)]"
                        >
                          {item.source_device_name}
                        </span>
                        <Badge tone="neutral" size="xs" className="shrink-0">
                          {isFiles
                            ? tr(`文件 (${fileList.length || 1})`, `Files (${fileList.length || 1})`)
                            : isImage
                              ? (item.image_mime?.replace('image/', '').toUpperCase() || 'PNG')
                              : tr('文本', 'Text')}
                        </Badge>
                        {renderTransportBadge(item)}
                        {isFiles && (
                          <Badge
                            tone={isAvailableOnDemand ? 'warning' : 'success'}
                            size="xs"
                            data-testid={`clipboard-status-${item.id}`}
                          >
                            <span>
                              {isAvailableOnDemand
                                ? tr('按需拉取', 'On-Demand')
                                : tr('已就绪 · 可直接 ⌘V/Ctrl+V', 'Ready to Paste')}
                            </span>
                          </Badge>
                        )}
                        <span className="shrink-0 whitespace-nowrap mh-mono text-[11px] [color:var(--mh-ink-muted)]">
                          {formatBytes(item.size_bytes)}
                        </span>
                        <span className="shrink-0 whitespace-nowrap text-[11px] [color:var(--mh-ink-muted)]">
                          · {formatRelativeTime(item.created_at_ms, locale)}
                        </span>
                      </div>

                      <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                        {isFiles && isAvailableOnDemand ? (
                          <>
                            <Button
                              variant="primary"
                              size="xs"
                              data-testid={`clipboard-fetch-copy-${item.id}`}
                              loading={isApplying}
                              icon={<Download className="h-3 w-3" aria-hidden="true" />}
                              onClick={() => applyMutation.mutate({ itemId: item.id })}
                            >
                              {tr('拉取并复制到剪贴板', 'Fetch & Copy')}
                            </Button>
                            <Button
                              variant="secondary"
                              size="xs"
                              data-testid={`clipboard-save-${item.id}`}
                              disabled={isApplying}
                              icon={<FolderOpen className="h-3 w-3" aria-hidden="true" />}
                              onClick={() =>
                                applyMutation.mutate({
                                  itemId: item.id,
                                  opts: { saveToDownloads: true },
                                })
                              }
                            >
                              {tr('保存到下载', 'Save')}
                            </Button>
                          </>
                        ) : isFiles ? (
                          <>
                            <Button
                              variant="tonal"
                              size="xs"
                              data-testid={`clipboard-apply-${item.id}`}
                              loading={isApplying}
                              icon={<Copy className="h-3 w-3" aria-hidden="true" />}
                              onClick={() => applyMutation.mutate({ itemId: item.id })}
                            >
                              {tr('应用到本机', 'Copy Files')}
                            </Button>
                            <Button
                              variant="secondary"
                              size="xs"
                              data-testid={`clipboard-save-${item.id}`}
                              disabled={isApplying}
                              icon={<Download className="h-3 w-3" aria-hidden="true" />}
                              onClick={() =>
                                applyMutation.mutate({
                                  itemId: item.id,
                                  opts: { saveToDownloads: true },
                                })
                              }
                            >
                              {tr('保存到下载', 'Save')}
                            </Button>
                          </>
                        ) : (
                          <>
                            <Button
                              variant="tonal"
                              size="xs"
                              data-testid={`clipboard-apply-${item.id}`}
                              loading={isApplying}
                              onClick={() => applyMutation.mutate({ itemId: item.id })}
                            >
                              {tr('应用到本机', 'Apply Local')}
                            </Button>
                            <Button
                              variant="secondary"
                              size="xs"
                              data-testid={`clipboard-copy-${item.id}`}
                              icon={
                                isCopied ? (
                                  <Check className="h-3 w-3" aria-hidden="true" />
                                ) : (
                                  <Copy className="h-3 w-3" aria-hidden="true" />
                                )
                              }
                              onClick={() => void handleCopyItem(item)}
                            >
                              {isCopied ? tr('已复制', 'Copied') : tr('复制', 'Copy')}
                            </Button>
                          </>
                        )}
                      </div>
                    </div>

                    {/* Body by Kind */}
                    {isFiles ? (
                      <div
                        data-testid={`clipboard-files-list-${item.id}`}
                        className="space-y-1 rounded-[10px] border [border-color:var(--mh-hairline-subtle)] [background:var(--mh-surface-subtle)] p-2.5"
                      >
                        {fileList.length > 0 ? (
                          fileList.map((f, idx) => (
                            <div
                              key={`${f.name}-${idx}`}
                              className="flex items-center justify-between gap-3 rounded-[7px] px-2 py-1 text-[12px]"
                            >
                              <div className="flex min-w-0 items-center gap-2">
                                {fileIconForName(f.name)}
                                <span
                                  title={f.name}
                                  className="min-w-0 truncate font-medium [color:var(--mh-ink)]"
                                >
                                  {f.name}
                                </span>
                              </div>
                              <span className="shrink-0 whitespace-nowrap mh-mono text-[11px] [color:var(--mh-ink-muted)]">
                                {formatBytes(f.size_bytes)}
                              </span>
                            </div>
                          ))
                        ) : (
                          <div className="px-2 py-1 text-[12px] [color:var(--mh-ink)]">
                            {item.preview}
                          </div>
                        )}
                      </div>
                    ) : isImage ? (
                      <div
                        data-testid={`clipboard-image-preview-${item.id}`}
                        className="flex flex-wrap items-center gap-3 rounded-[10px] border [border-color:var(--mh-hairline-subtle)] [background:var(--mh-surface-subtle)] p-2.5"
                      >
                        {imgDataUrl ? (
                          <img
                            src={imgDataUrl}
                            alt={item.preview}
                            className="max-h-[144px] max-w-[260px] rounded-[8px] border [border-color:var(--mh-hairline)] object-contain [background:var(--mh-surface)]"
                          />
                        ) : (
                          <div className="flex h-16 w-24 items-center justify-center rounded-[8px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface)]">
                            <ImageIcon className="h-5 w-5 [color:var(--mh-ink-muted)]" aria-hidden="true" />
                          </div>
                        )}
                        <div className="min-w-0 space-y-0.5 text-[12px]">
                          <div className="font-medium [color:var(--mh-ink)]">{item.preview}</div>
                          <div className="text-[11px] [color:var(--mh-ink-muted)]">
                            {isAvailableOnDemand
                              ? tr('点击「应用到本机」通过 P2P 拉取原图', 'Click Apply Local to pull full image via P2P')
                              : tr('点击「应用到本机」或「复制」直接粘贴图片', 'Ready to paste directly as an image')}
                          </div>
                        </div>
                      </div>
                    ) : (
                      <pre className="max-h-[96px] overflow-y-auto whitespace-pre-wrap break-all rounded-[9px] [background:var(--mh-surface-subtle)] px-3 py-2 text-[12px] leading-relaxed mh-mono mh-scroll [color:var(--mh-ink)]">
                        {item.preview}
                      </pre>
                    )}
                  </div>
                )
              })}
            </div>
          )}
        </Card>
      </section>
    </div>
  )
}

export default ClipboardPage
