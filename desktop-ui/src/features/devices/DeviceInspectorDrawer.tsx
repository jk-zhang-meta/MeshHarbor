// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Slide-over Device Inspector Drawer + shared pure device/topology mapping helpers
 * for MeshHarbor 9.0.0 Desktop UI.
 */
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  Check,
  Clock,
  Copy,
  Cpu,
  ExternalLink,
  Globe2,
  Lock,
  MapPin,
  Monitor,
  Moon,
  Network,
  Plus,
  Power,
  Radio,
  RotateCw,
  ShieldCheck,
  Tag,
  User,
  UserCheck,
  UserRound,
  X,
  Zap,
} from 'lucide-react'
import {
  desktopApi,
  getAccountEpoch,
  launchRemoteControlSession,
  type DesktopDeviceItem,
  type DesktopDevicePeer,
  type DesktopDeviceView,
  type DesktopMeshView,
  type DevicePowerAction,
} from '@/platform'
import {
  Badge,
  Button,
  Dialog,
  Drawer,
  Input,
  InsetGroup,
  InsetRow,
  LatencyPill,
  OsIcon,
  PresencePill,
  SectionTitle,
  useToast,
  type PresenceStatus,
} from '@/design-system'
import { formatDisplayVersion, formatRelativeTime } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { cn } from '@/lib/cn'
import type {
  GlobeArc,
  GlobeNode,
  GlobePresence,
  PmTilesFetcher,
} from '@/map/globeController'
import { formatNeutralRegionName, type CarrierKind } from '@/map/tokens'

// ── Shared Device / Peer / Topology Helpers ────────────────────────────────

export interface LivePingSample {
  rttMs: number | null
  failed?: boolean
  error?: string
  probing?: boolean
  updatedAtMs?: number
}

export interface PeerLookup {
  get: (device: DesktopDeviceItem) => DesktopDevicePeer | null
}

/**
 * True when a device belongs strictly to the caller's own account and is not an
 * unauthenticated Guest device. Default desktop views MUST filter with this helper.
 */
export function isOwnNonGuestDevice(device: DesktopDeviceItem): boolean {
  return !device.is_cross_tenant && !device.is_guest
}

/**
 * True when a device does NOT participate in the local account's WireGuard netmap
 * (cross-account devices and non-self unauthenticated Guest devices).
 */
export function isExternalOverlayDevice(device: DesktopDeviceItem): boolean {
  return Boolean(device.is_cross_tenant || (device.is_guest && !device.is_self))
}

export interface DeviceTierBadgeInfo {
  readonly kind: 'management' | 'invited'
  readonly labelZh: string
  readonly labelEn: string
}

/**
 * Subtle Apple-Native tier indicator (`管理` / `Mgmt`, `受邀` / `Invited`) when
 * `is_management_device` or `device_tier` is reported by the control plane.
 */
export function resolveDeviceTierBadge(
  device: DesktopDeviceItem,
): DeviceTierBadgeInfo | null {
  if (device.device_tier === 'management' || device.is_management_device) {
    return { kind: 'management', labelZh: '管理', labelEn: 'Mgmt' }
  }
  if (device.device_tier === 'invited') {
    return { kind: 'invited', labelZh: '受邀', labelEn: 'Invited' }
  }
  return null
}

export function createPeerLookup(
  peers: ReadonlyArray<DesktopDevicePeer> | null | undefined,
): PeerLookup {
  const byAgentId = new Map<string, DesktopDevicePeer>()
  const byNodeId = new Map<string, DesktopDevicePeer>()
  const byOverlayIp = new Map<string, DesktopDevicePeer>()
  const byName = new Map<string, DesktopDevicePeer>()

  if (peers) {
    for (const p of peers) {
      if (p.agent_id) byAgentId.set(p.agent_id, p)
      if (p.node_id) byNodeId.set(p.node_id, p)
      if (p.overlay_ip) byOverlayIp.set(p.overlay_ip, p)
      if (p.name) byName.set(p.name.trim().toLowerCase(), p)
    }
  }

  return {
    get(device: DesktopDeviceItem): DesktopDevicePeer | null {
      // Cross-account and Guest devices never participate in this org's WireGuard netmap;
      // bail out early so identically named external devices never alias a local peer.
      if (isExternalOverlayDevice(device)) return null
      if (device.id) {
        const hit = byAgentId.get(device.id)
        if (hit) return hit
      }
      if (device.overlay_node_id) {
        const hit = byNodeId.get(device.overlay_node_id)
        if (hit) return hit
      }
      if (device.overlay_ip) {
        const hit = byOverlayIp.get(device.overlay_ip)
        if (hit) return hit
      }
      const lowerName = device.name?.trim().toLowerCase()
      if (lowerName) {
        const hit = byName.get(lowerName)
        if (hit) return hit
      }
      return null
    },
  }
}

export function isDeviceOnline(
  device: DesktopDeviceItem,
  peer?: DesktopDevicePeer | null,
): boolean {
  if (peer && typeof peer.online === 'boolean') return peer.online
  if (typeof device.is_online === 'boolean') return device.is_online
  const raw = (device.presence ?? device.status ?? '').trim().toLowerCase()
  return raw === 'online' || raw === 'connected' || raw === 'active'
}

export function resolveDevicePresence(
  device: DesktopDeviceItem,
  peer?: DesktopDevicePeer | null,
  daemonConnected?: boolean,
): PresenceStatus {
  if (device.is_self) {
    if (daemonConnected === false && device.is_online === false) return 'offline'
    return 'online'
  }
  if (peer?.upgrading) return 'reconnecting'
  if (peer?.stalled) return 'stale'
  const raw = (device.presence ?? device.status ?? '').trim().toLowerCase()
  if (raw === 'reconnecting' || raw === 'connecting' || raw === 'upgrading') {
    return 'reconnecting'
  }
  if (raw === 'stale' || raw === 'degraded') return 'stale'
  return isDeviceOnline(device, peer) ? 'online' : 'offline'
}

export function normalizeCarrierKind(
  raw?: string | null,
  relayKind?: string | null,
  online?: boolean,
): CarrierKind | null {
  const combined = `${raw ?? ''} ${relayKind ?? ''}`.trim().toLowerCase()
  if (!combined) return online ? 'direct' : null
  if (combined.includes('offline') || combined.includes('none')) return null
  if (combined.includes('derp')) return 'derp'
  if (combined.includes('relay') || combined.includes('turn') || combined.includes('warm')) {
    return 'relay'
  }
  if (combined.includes('tunnel') || combined.includes('wireguard') || combined.includes('tcp')) {
    return 'tunnel'
  }
  if (combined.includes('block') || combined.includes('deny')) return 'blocked'
  if (
    combined.includes('direct') ||
    combined.includes('p2p') ||
    combined.includes('udp') ||
    combined.includes('lan')
  ) {
    return 'direct'
  }
  return online ? 'direct' : null
}

export function formatCarrierLabel(
  carrier: CarrierKind | null | undefined,
  tr: (zh: string, en: string) => string,
): string | undefined {
  switch (carrier) {
    case 'direct':
      return tr('直连', 'Direct')
    case 'tunnel':
      return tr('隧道', 'Tunnel')
    case 'relay':
      return tr('中继', 'Relay')
    case 'derp':
      return 'DERP'
    case 'blocked':
      return tr('受限', 'Blocked')
    default:
      return undefined
  }
}

export function formatPresenceLabel(
  status: PresenceStatus,
  tr: (zh: string, en: string) => string,
): string {
  switch (status) {
    case 'online':
      return tr('在线', 'Online')
    case 'reconnecting':
      return tr('同步中', 'Syncing')
    case 'stale':
      return tr('链路受扰', 'Degraded')
    case 'offline':
    default:
      return tr('离线', 'Offline')
  }
}

export function formatCrossTenantOwnerLabel(device: DesktopDeviceItem): string | null {
  if (!device.is_cross_tenant || device.is_guest) return null
  const username = device.owner_username?.trim()
  if (username) return username.startsWith('@') ? username : `@${username}`
  const displayName = device.owner_display_name?.trim()
  if (displayName) return displayName
  const tenantName = device.tenant_name?.trim()
  if (tenantName) return tenantName
  return null
}

export function formatCrossTenantOwnerTooltip(
  device: DesktopDeviceItem,
  tr: (zh: string, en: string) => string,
): string | undefined {
  if (!device.is_cross_tenant || device.is_guest) return undefined
  const parts: string[] = []
  const displayName = device.owner_display_name?.trim()
  const username = device.owner_username?.trim()
  const handle = username ? (username.startsWith('@') ? username : `@${username}`) : ''
  const tenantName = device.tenant_name?.trim()

  if (displayName && handle && displayName.toLowerCase() !== username?.toLowerCase()) {
    parts.push(`${displayName} (${handle})`)
  } else if (handle) {
    parts.push(handle)
  } else if (displayName) {
    parts.push(displayName)
  }

  if (
    tenantName &&
    tenantName.toLowerCase() !== displayName?.toLowerCase() &&
    tenantName.toLowerCase() !== username?.toLowerCase()
  ) {
    parts.push(tenantName)
  }

  const detail = parts.join(' · ')
  return detail ? tr(`所属账号：${detail}`, `Account: ${detail}`) : tr('其他账号设备', 'Other account device')
}

export function extractDevicePingTarget(
  device: DesktopDeviceItem,
  peer?: DesktopDevicePeer | null,
): string {
  return device.overlay_ip || peer?.overlay_ip || device.name || device.id
}

export function formatDeviceLocation(
  device: DesktopDeviceItem,
  locale: 'zh-CN' | 'en',
): string {
  const parts: string[] = []
  const city = device.city?.trim()
  const region = device.region?.trim()
  const countryCode = device.country_code?.trim().toUpperCase()
  const countryFallback = device.country?.trim() || countryCode || ''
  const country = countryFallback
    ? formatNeutralRegionName(countryCode, countryFallback, locale)
    : ''

  if (city) parts.push(city)
  if (region && region.toLowerCase() !== city?.toLowerCase()) parts.push(region)
  if (
    country &&
    country.toLowerCase() !== city?.toLowerCase() &&
    country.toLowerCase() !== region?.toLowerCase()
  ) {
    parts.push(country)
  }
  return parts.join(', ')
}

export function buildGlobeTopology(params: {
  devices: ReadonlyArray<DesktopDeviceItem>
  deviceView?: DesktopDeviceView | null
  mesh?: DesktopMeshView | null
  livePings?: Readonly<Record<string, LivePingSample>>
  daemonConnected?: boolean
}): { nodes: GlobeNode[]; arcs: GlobeArc[] } {
  const { devices, deviceView, mesh, livePings, daemonConnected } = params
  const peerLookup = createPeerLookup(deviceView?.peers)

  const selfDevice =
    devices.find((d) => !isExternalOverlayDevice(d) && d.is_self) ??
    devices.find(
      (d) =>
        !isExternalOverlayDevice(d) &&
        Boolean(deviceView?.status?.node_id) &&
        d.overlay_node_id === deviceView?.status?.node_id,
    ) ??
    devices.find(
      (d) =>
        !isExternalOverlayDevice(d) &&
        Boolean(deviceView?.status?.overlay_ip) &&
        d.overlay_ip === deviceView?.status?.overlay_ip,
    ) ??
    null

  const nodeIdToDeviceId = new Map<string, string>()
  const validOverlayIds = new Set<string>()
  const nodes: GlobeNode[] = devices.map((dev) => {
    const peer = peerLookup.get(dev)
    const isExternal = isExternalOverlayDevice(dev)
    const isSelf = Boolean(!isExternal && (dev.is_self || (selfDevice && dev.id === selfDevice.id)))
    const presence: GlobePresence = resolveDevicePresence(dev, peer, daemonConnected)
    const online = presence !== 'offline'
    const carrier =
      isSelf || isExternal
        ? null
        : normalizeCarrierKind(peer?.connection, peer?.relay_kind, online)
    const ping = isExternal ? undefined : livePings?.[dev.id]
    const latencyMs =
      isExternal
        ? null
        : ping && typeof ping.rttMs === 'number' && !ping.failed
          ? ping.rttMs
          : typeof peer?.rtt_ms === 'number'
            ? peer.rtt_ms
            : null

    if (!isExternal) {
      validOverlayIds.add(dev.id)
      nodeIdToDeviceId.set(dev.id, dev.id)
      if (dev.overlay_node_id) nodeIdToDeviceId.set(dev.overlay_node_id, dev.id)
      if (peer?.node_id) nodeIdToDeviceId.set(peer.node_id, dev.id)
      if (dev.overlay_ip) nodeIdToDeviceId.set(dev.overlay_ip, dev.id)
      if (dev.name) nodeIdToDeviceId.set(dev.name.toLowerCase(), dev.id)
    }

    return {
      id: dev.id,
      name: dev.display_name?.trim() || dev.name,
      lat: typeof dev.lat === 'number' && Number.isFinite(dev.lat) ? dev.lat : null,
      lon: typeof dev.lon === 'number' && Number.isFinite(dev.lon) ? dev.lon : null,
      presence,
      isSelf,
      isManagement: Boolean(dev.is_relay),
      os: dev.os ?? null,
      ip: isExternal ? null : (dev.overlay_ip ?? peer?.overlay_ip ?? null),
      city: dev.city ?? null,
      countryCode: dev.country_code ?? null,
      region: dev.region ?? dev.country ?? null,
      latencyMs,
      carrier,
    }
  })

  // Also index mesh.nodes aliases -> canonical same-org device ID only
  if (mesh?.nodes) {
    for (const mn of mesh.nodes) {
      const targetId =
        (mn.agent_id_hex && nodeIdToDeviceId.get(mn.agent_id_hex)) ||
        (mn.overlay_ip && nodeIdToDeviceId.get(mn.overlay_ip)) ||
        (mn.name && nodeIdToDeviceId.get(mn.name.toLowerCase())) ||
        nodeIdToDeviceId.get(mn.id)
      if (targetId && validOverlayIds.has(targetId)) {
        nodeIdToDeviceId.set(mn.id, targetId)
      }
    }
  }

  const seenArcs = new Set<string>()
  const arcs: GlobeArc[] = []

  if (mesh?.edges?.length) {
    mesh.edges.forEach((edge, idx) => {
      const sourceId = nodeIdToDeviceId.get(edge.from) ?? edge.from
      const targetId = nodeIdToDeviceId.get(edge.to) ?? edge.to
      if (
        !validOverlayIds.has(sourceId) ||
        !validOverlayIds.has(targetId) ||
        sourceId === targetId
      ) {
        return
      }
      const dedupeKey =
        sourceId < targetId ? `${sourceId}::${targetId}` : `${targetId}::${sourceId}`
      if (seenArcs.has(dedupeKey)) return
      seenArcs.add(dedupeKey)

      const carrier = normalizeCarrierKind(edge.carrier || edge.kind, null, true) ?? 'direct'
      const targetPing = livePings?.[targetId]
      const sourcePing = livePings?.[sourceId]
      const liveRtt =
        targetPing && typeof targetPing.rttMs === 'number' && !targetPing.failed
          ? targetPing.rttMs
          : sourcePing && typeof sourcePing.rttMs === 'number' && !sourcePing.failed
            ? sourcePing.rttMs
            : null

      arcs.push({
        id: `edge-${idx}-${sourceId}-${targetId}`,
        sourceId,
        targetId,
        carrier,
        latencyMs: liveRtt ?? edge.rtt_ms ?? null,
        stalled: Boolean(edge.stalled),
        active: true,
      })
    })
  }

  // Fallback: synthesize arcs from self device to online same-org peers when mesh edges are absent
  if (arcs.length === 0 && selfDevice && validOverlayIds.has(selfDevice.id)) {
    for (const dev of devices) {
      if (dev.id === selfDevice.id || isExternalOverlayDevice(dev) || !validOverlayIds.has(dev.id)) continue
      const peer = peerLookup.get(dev)
      if (!isDeviceOnline(dev, peer)) continue
      const dedupeKey =
        selfDevice.id < dev.id ? `${selfDevice.id}::${dev.id}` : `${dev.id}::${selfDevice.id}`
      if (seenArcs.has(dedupeKey)) continue
      seenArcs.add(dedupeKey)

      const ping = livePings?.[dev.id]
      const latencyMs =
        ping && typeof ping.rttMs === 'number' && !ping.failed
          ? ping.rttMs
          : typeof peer?.rtt_ms === 'number'
            ? peer.rtt_ms
            : null
      const carrier = normalizeCarrierKind(peer?.connection, peer?.relay_kind, true) ?? 'direct'
      arcs.push({
        id: `peer-${selfDevice.id}-${dev.id}`,
        sourceId: selfDevice.id,
        targetId: dev.id,
        carrier,
        latencyMs,
        stalled: Boolean(peer?.stalled),
        active: true,
      })
    }
  }

  return { nodes, arcs }
}

function decodeBase64ToArrayBuffer(b64: string): ArrayBuffer {
  const clean = b64.trim()
  if (!clean) return new ArrayBuffer(0)
  const bin = atob(clean)
  const bytes = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i)
  }
  return bytes.buffer
}

function normalizeStrongEtag(raw: string | null | undefined): string | undefined {
  if (!raw) return undefined
  const trimmed = raw.trim()
  if (!trimmed || trimmed.startsWith('W/') || trimmed.startsWith('w/')) return undefined
  return trimmed
}

/**
 * Tauri IPC PMTiles byte-range fetcher wired to `desktopApi.daemon.pmtilesRange`.
 */
export const desktopPmTilesFetcher: PmTilesFetcher = async (
  offset,
  length,
  signal,
  etag,
) => {
  if (signal?.aborted) {
    throw new DOMException('The operation was aborted.', 'AbortError')
  }
  const reply = await desktopApi.daemon.pmtilesRange(
    Math.max(0, Math.floor(offset || 0)),
    Math.max(0, Math.floor(length || 0)),
    normalizeStrongEtag(etag),
  )
  if (signal?.aborted) {
    throw new DOMException('The operation was aborted.', 'AbortError')
  }
  if (!reply || typeof reply.data_b64 !== 'string' || reply.data_b64.length === 0) {
    throw new Error('PMTiles range unavailable')
  }
  return {
    data: decodeBase64ToArrayBuffer(reply.data_b64),
    etag: normalizeStrongEtag(reply.etag),
    cacheControl: reply.cache_control ?? undefined,
    expires: reply.expires ?? undefined,
  }
}

export async function copyTextToClipboard(text: string): Promise<boolean> {
  if (!text) return false
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch {
    /* fallback below */
  }
  if (typeof document === 'undefined') return false
  try {
    const textarea = document.createElement('textarea')
    textarea.value = text
    textarea.setAttribute('readonly', '')
    textarea.style.position = 'fixed'
    textarea.style.opacity = '0'
    document.body.appendChild(textarea)
    textarea.select()
    const ok = document.execCommand('copy')
    document.body.removeChild(textarea)
    return ok
  } catch {
    return false
  }
}

// ── DeviceInspectorDrawer Component ────────────────────────────────────────

export interface DeviceInspectorDrawerProps {
  device: DesktopDeviceItem | null
  peer?: DesktopDevicePeer | null
  tenantId?: string | null
  pingSample?: LivePingSample | null
  onPing?: (device: DesktopDeviceItem, peer?: DesktopDevicePeer | null) => void | Promise<unknown>
  open: boolean
  onOpenChange: (open: boolean) => void
}

export function DeviceInspectorDrawer({
  device,
  peer = null,
  tenantId = null,
  pingSample = null,
  onPing,
  open,
  onOpenChange,
}: DeviceInspectorDrawerProps) {
  const { tr, locale } = useI18n()
  const toast = useToast()
  const queryClient = useQueryClient()

  const [localTags, setLocalTags] = useState<string[]>([])
  const [tagDraft, setTagDraft] = useState('')
  const [savingTags, setSavingTags] = useState(false)
  const [openingRemote, setOpeningRemote] = useState(false)
  const [openingBrowserRemote, setOpeningBrowserRemote] = useState(false)
  const [sendingWol, setSendingWol] = useState(false)
  const [pendingPowerAction, setPendingPowerAction] = useState<DevicePowerAction | null>(null)
  const [sendingPower, setSendingPower] = useState(false)
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const mountedRef = useRef(true)
  const activeDeviceRef = useRef<{ id: string | null; tenantId: string }>({
    id: device?.id ?? null,
    tenantId: device?.tenant_id ?? tenantId ?? '',
  })
  activeDeviceRef.current = {
    id: device?.id ?? null,
    tenantId: device?.tenant_id ?? tenantId ?? '',
  }

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  const deviceTagsSignature = useMemo(
    () => (device?.tags ?? []).join('\u0000'),
    [device?.tags],
  )

  useEffect(() => {
    setLocalTags(device?.tags ? [...device.tags] : [])
  }, [device?.id, deviceTagsSignature])

  useEffect(() => {
    if (!open) {
      setTagDraft('')
      setPendingPowerAction(null)
    }
  }, [open, device?.id])

  const effectiveTenantId = device?.tenant_id ?? tenantId ?? ''

  const handleCopy = useCallback(
    async (fieldKey: string, value: string | null | undefined) => {
      if (!value) return
      const ok = await copyTextToClipboard(value)
      if (ok) {
        setCopiedKey(fieldKey)
        toast.success(tr(`已复制：${value}`, `Copied: ${value}`))
        window.setTimeout(() => {
          if (mountedRef.current) {
            setCopiedKey((prev) => (prev === fieldKey ? null : prev))
          }
        }, 1600)
      } else {
        toast.error(tr('复制失败，请手动复制', 'Failed to copy to clipboard'))
      }
    },
    [toast, tr],
  )

  const handleOpenRemote = useCallback(async () => {
    if (!device) return
    const startEpoch = getAccountEpoch()
    const targetName = device.display_name?.trim() || device.name
    setOpeningRemote(true)
    try {
      const outcome = await launchRemoteControlSession({
        agentId: device.id,
        agentName: targetName,
        tenantId: device.tenant_id ?? undefined,
        audioEnabled: true,
      })
      if (!mountedRef.current || outcome.stale || getAccountEpoch() !== startEpoch) return
      toast.success(
        outcome.surface === 'browser'
          ? tr(
              `已在浏览器中打开 ${targetName} 的远程会话`,
              `Opened ${targetName} remote session in browser`,
            )
          : tr(
              `正在打开 ${targetName} 的远程桌面…`,
              `Opening remote desktop for ${targetName}…`,
            ),
      )
    } catch (err) {
      if (!mountedRef.current || getAccountEpoch() !== startEpoch) return
      const msg = err instanceof Error ? err.message : String(err)
      toast.error(tr(`打开远程控制失败：${msg}`, `Failed to open remote session: ${msg}`))
    } finally {
      if (mountedRef.current) setOpeningRemote(false)
    }
  }, [device, toast, tr])

  const handleOpenRemoteInBrowser = useCallback(async () => {
    if (!device) return
    const startEpoch = getAccountEpoch()
    const targetName = device.display_name?.trim() || device.name
    setOpeningBrowserRemote(true)
    try {
      await desktopApi.daemon.openRemote(device.id, undefined, device.tenant_id ?? undefined)
      if (!mountedRef.current || getAccountEpoch() !== startEpoch) return
      toast.success(
        tr(
          `正在浏览器中打开 ${targetName} 的远程会话…`,
          `Opening ${targetName} remote session in browser…`,
        ),
      )
    } catch (err) {
      if (!mountedRef.current || getAccountEpoch() !== startEpoch) return
      const msg = err instanceof Error ? err.message : String(err)
      toast.error(tr(`在浏览器中打开失败：${msg}`, `Failed to open in browser: ${msg}`))
    } finally {
      if (mountedRef.current) setOpeningBrowserRemote(false)
    }
  }, [device, toast, tr])

  const persistTags = useCallback(
    async (nextTags: string[]) => {
      if (!device) return
      const startEpoch = getAccountEpoch()
      const targetDeviceId = device.id
      const targetTenantId = effectiveTenantId
      setSavingTags(true)
      try {
        const res = await desktopApi.daemon.updateDeviceTags(
          targetTenantId,
          targetDeviceId,
          nextTags,
        )
        if (
          !mountedRef.current ||
          getAccountEpoch() !== startEpoch ||
          activeDeviceRef.current.id !== targetDeviceId ||
          activeDeviceRef.current.tenantId !== targetTenantId
        ) {
          return
        }
        setLocalTags(Array.isArray(res?.tags) ? res.tags : nextTags)
        await queryClient.invalidateQueries({ queryKey: ['daemon', startEpoch, 'devices'] })
        toast.success(tr('设备标签已更新', 'Device tags updated'))
      } catch (err) {
        if (
          !mountedRef.current ||
          getAccountEpoch() !== startEpoch ||
          activeDeviceRef.current.id !== targetDeviceId ||
          activeDeviceRef.current.tenantId !== targetTenantId
        ) {
          return
        }
        const msg = err instanceof Error ? err.message : String(err)
        toast.error(tr(`更新标签失败：${msg}`, `Failed to update tags: ${msg}`))
      } finally {
        if (
          mountedRef.current &&
          getAccountEpoch() === startEpoch &&
          activeDeviceRef.current.id === targetDeviceId
        ) {
          setSavingTags(false)
        }
      }
    },
    [device, effectiveTenantId, queryClient, toast, tr],
  )

  const handleAddTag = useCallback(
    async (e: FormEvent) => {
      e.preventDefault()
      const clean = tagDraft.trim()
      if (!clean || savingTags) return
      if (localTags.some((t) => t.toLowerCase() === clean.toLowerCase())) {
        toast.info(tr('该标签已存在', 'Tag already exists'))
        setTagDraft('')
        return
      }
      setTagDraft('')
      await persistTags([...localTags, clean])
    },
    [localTags, persistTags, savingTags, tagDraft, toast, tr],
  )

  const handleRemoveTag = useCallback(
    async (target: string) => {
      if (savingTags) return
      await persistTags(localTags.filter((t) => t !== target))
    },
    [localTags, persistTags, savingTags],
  )

  const handleSendWol = useCallback(async () => {
    if (!device) return
    setSendingWol(true)
    try {
      const res = await desktopApi.daemon.sendWol(effectiveTenantId, device.id)
      if (res.ok) {
        const via = res.relay_name ? ` (${res.relay_name})` : ''
        toast.success(
          tr(
            `已发送网络唤醒魔术包${via}`,
            `Wake-on-LAN magic packet sent${via}`,
          ),
        )
      } else {
        toast.error(
          res.error || tr('网络唤醒发送失败', 'Failed to send Wake-on-LAN packet'),
        )
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      toast.error(tr(`网络唤醒失败：${msg}`, `Wake-on-LAN failed: ${msg}`))
    } finally {
      setSendingWol(false)
    }
  }, [device, effectiveTenantId, toast, tr])

  const handleConfirmPower = useCallback(async () => {
    if (!device || !pendingPowerAction) return
    setSendingPower(true)
    try {
      const res = await desktopApi.daemon.sendPower(
        effectiveTenantId,
        device.id,
        pendingPowerAction,
      )
      if (res.ok) {
        const actionLabel =
          pendingPowerAction === 'lock'
            ? tr('锁屏', 'Lock')
            : pendingPowerAction === 'sleep'
              ? tr('休眠', 'Sleep')
              : tr('重启', 'Reboot')
        toast.success(
          tr(
            `已向 ${device.display_name || device.name} 下发「${actionLabel}」指令`,
            `${actionLabel} command sent to ${device.display_name || device.name}`,
          ),
        )
        setPendingPowerAction(null)
      } else {
        toast.error(res.error || tr('电源指令执行失败', 'Power command failed'))
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      toast.error(tr(`下发电源指令失败：${msg}`, `Failed to send power command: ${msg}`))
    } finally {
      setSendingPower(false)
    }
  }, [device, effectiveTenantId, pendingPowerAction, toast, tr])

  const displayName = device ? device.display_name?.trim() || device.name : ''
  const isGuest = Boolean(device?.is_guest && !device?.is_self)
  const isCrossTenant = Boolean(device?.is_cross_tenant && !isGuest)
  const isExternalOverlay = Boolean(device && isExternalOverlayDevice(device))
  const tierInfo = device ? resolveDeviceTierBadge(device) : null
  const ownerLabel = device ? formatCrossTenantOwnerLabel(device) : null
  const ownerTooltip = device ? formatCrossTenantOwnerTooltip(device, tr) : undefined
  const presence: PresenceStatus = device
    ? resolveDevicePresence(device, peer)
    : 'offline'
  const online = device ? isDeviceOnline(device, peer) : false
  const carrier =
    device && !isExternalOverlay
      ? normalizeCarrierKind(peer?.connection, peer?.relay_kind, online)
      : null
  const carrierLabel = formatCarrierLabel(carrier, tr)
  const overlayIp = isExternalOverlay ? null : (device?.overlay_ip ?? peer?.overlay_ip ?? null)
  const publicIp = device?.public_ip ?? device?.physical_public_ip ?? null
  const locationText = device ? formatDeviceLocation(device, locale) : ''
  const versionText = formatDisplayVersion(device?.agent_version || device?.version)
  const effectiveRtt =
    !isExternalOverlay && pingSample && !pingSample.failed && typeof pingSample.rttMs === 'number'
      ? pingSample.rttMs
      : !isExternalOverlay
        ? (peer?.rtt_ms ?? null)
        : null

  const powerDialogCopy = useMemo(() => {
    if (!pendingPowerAction || !device) return null
    const targetName = device.display_name?.trim() || device.name
    switch (pendingPowerAction) {
      case 'lock':
        return {
          title: tr(`锁定「${targetName}」？`, `Lock "${targetName}"?`),
          description: tr(
            '目标设备的当前桌面会话将立即进入锁屏状态，未保存的工作不会丢失。',
            'The active desktop session on the target device will lock immediately without closing open apps.',
          ),
          confirmLabel: tr('确认锁屏', 'Lock Device'),
          danger: false,
        }
      case 'sleep':
        return {
          title: tr(`使「${targetName}」进入休眠？`, `Put "${targetName}" to sleep?`),
          description: tr(
            '设备休眠后将暂时断开 Mesh 网络与远程连接，后续可通过网络唤醒 (WoL) 恢复。',
            'The device will suspend and disconnect from the mesh until woken locally or via Wake-on-LAN.',
          ),
          confirmLabel: tr('确认休眠', 'Sleep Device'),
          danger: false,
        }
      case 'reboot':
        return {
          title: tr(`重启「${targetName}」？`, `Reboot "${targetName}"?`),
          description: tr(
            '此操作会立即重启目标设备并中断正在运行的任务与远程会话，请确认已保存重要数据。',
            'This will immediately restart the target device and terminate active tasks and remote sessions.',
          ),
          confirmLabel: tr('确认重启', 'Reboot Device'),
          danger: true,
        }
    }
  }, [device, pendingPowerAction, tr])

  return (
    <>
      <Drawer
        open={open && Boolean(device)}
        onOpenChange={onOpenChange}
        width={440}
        title={displayName}
        subtitle={
          device && device.display_name && device.display_name !== device.name
            ? device.name
            : device?.os || undefined
        }
        testId="device-inspector-drawer"
      >
        {device && (
          <div className="flex flex-col gap-5">
            {/* Identity Header */}
            <div className="rounded-[14px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface)] [box-shadow:var(--mh-card-shadow)] p-4">
              <div className="flex items-start gap-3">
                <div
                  className={cn(
                    'flex h-11 w-11 shrink-0 items-center justify-center rounded-[12px]',
                    online
                      ? '[background:var(--mh-tonal-primary)] [color:var(--mh-primary-ink)]'
                      : '[background:var(--mh-tonal-neutral)] [color:var(--mh-ink-muted)]',
                  )}
                >
                  <OsIcon os={device.os} size={24} />
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <h3 className="truncate text-[15px] font-semibold tracking-[-0.015em] [color:var(--mh-ink)]">
                      {displayName}
                    </h3>
                    <PresencePill
                      status={presence}
                      label={formatPresenceLabel(presence, tr)}
                    />
                  </div>
                  <p className="mt-0.5 truncate text-[12px] [color:var(--mh-ink-muted)]">
                    {device.os || tr('未知操作系统', 'Unknown OS')}
                  </p>
                  <div className="mt-2 flex flex-wrap items-center gap-1.5">
                    {device.is_self && (
                      <Badge tone="primary" size="xs">
                        {tr('本机', 'This device')}
                      </Badge>
                    )}
                    {tierInfo && (
                      <Badge
                        tone={tierInfo.kind === 'management' ? 'primary' : 'neutral'}
                        size="xs"
                        data-testid="inspector-tier-badge"
                      >
                        {tierInfo.kind === 'management' ? (
                          <ShieldCheck className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                        ) : (
                          <UserCheck className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                        )}
                        <span>{tr(tierInfo.labelZh, tierInfo.labelEn)}</span>
                      </Badge>
                    )}
                    {isGuest && (
                      <Badge
                        tone="warning"
                        size="xs"
                        data-testid="inspector-guest-badge"
                      >
                        <UserRound className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                        <span>{tr('未登录访客', 'Guest')}</span>
                      </Badge>
                    )}
                    {isCrossTenant && (
                      <Badge
                        tone="warning"
                        size="xs"
                        className="max-w-[180px]"
                        title={ownerTooltip}
                        data-testid="inspector-owner-badge"
                      >
                        <User className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                        <span className="min-w-0 truncate">
                          {ownerLabel ?? tr('其他账号', 'Other account')}
                        </span>
                      </Badge>
                    )}
                    {device.is_relay && (
                      <Badge tone="warning" size="xs">
                        <Radio className="h-2.5 w-2.5" aria-hidden="true" />
                        {tr('中继节点', 'Relay')}
                      </Badge>
                    )}
                    {(device.has_gpu || device.gpu_server) && (
                      <Badge tone="success" size="xs">
                        <Cpu className="h-2.5 w-2.5" aria-hidden="true" />
                        {device.gpu_count ? `${device.gpu_count}× GPU` : 'GPU'}
                      </Badge>
                    )}
                    {versionText && (
                      <Badge tone={device.is_outdated ? 'warning' : 'neutral'} size="xs" mono>
                        {`MeshHarbor ${versionText}`}
                      </Badge>
                    )}
                  </div>
                </div>
              </div>

              {!device.is_self && (
                <div className="mt-3.5 flex items-center gap-2 border-t [border-color:var(--mh-hairline-subtle)] pt-3">
                  <Button
                    variant="primary"
                    size="sm"
                    block={!online}
                    className={online ? 'min-w-0 flex-1' : undefined}
                    disabled={!online || openingBrowserRemote}
                    loading={openingRemote}
                    icon={<Monitor className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={() => void handleOpenRemote()}
                    data-testid="inspector-remote-btn"
                  >
                    {online
                      ? tr('远程控制', 'Remote Control')
                      : tr('设备离线，无法远控', 'Offline · Remote Unavailable')}
                  </Button>
                  {online && (
                    <Button
                      variant="secondary"
                      size="sm"
                      className="shrink-0"
                      disabled={openingRemote}
                      loading={openingBrowserRemote}
                      icon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />}
                      onClick={() => void handleOpenRemoteInBrowser()}
                      data-testid="inspector-remote-browser-btn"
                    >
                      {tr('在浏览器中打开', 'Open in Browser')}
                    </Button>
                  )}
                </div>
              )}
            </div>

            {/* Network & Reachability */}
            <section>
              <SectionTitle>{tr('网络与连通性', 'Network & Reachability')}</SectionTitle>
              <InsetGroup>
                {isGuest && (
                  <InsetRow
                    icon={<UserRound className="h-3.5 w-3.5" aria-hidden="true" />}
                    title={tr('设备身份', 'Device Identity')}
                    description={
                      online
                        ? tr('未登录账号的在线访客设备', 'Online unauthenticated guest device')
                        : tr('未登录账号的离线访客设备', 'Offline unauthenticated guest device')
                    }
                    data-testid="inspector-guest-row"
                  >
                    <Badge tone="warning" size="xs">
                      {tr('未登录访客', 'Guest')}
                    </Badge>
                  </InsetRow>
                )}

                {isCrossTenant && (
                  <InsetRow
                    icon={<User className="h-3.5 w-3.5" aria-hidden="true" />}
                    title={tr('所属账号', 'Owner Account')}
                    description={
                      device.tenant_name &&
                      device.tenant_name !== ownerLabel &&
                      device.tenant_name !== device.owner_display_name
                        ? device.tenant_name
                        : undefined
                    }
                    data-testid="inspector-owner-row"
                  >
                    <div className="flex min-w-0 flex-col items-end text-right">
                      <span className="max-w-[220px] truncate text-[12.5px] font-medium [color:var(--mh-ink)]">
                        {device.owner_display_name?.trim() ||
                          ownerLabel ||
                          tr('其他账号', 'Other account')}
                      </span>
                      {device.owner_username?.trim() &&
                        device.owner_display_name?.trim() &&
                        device.owner_display_name.trim().toLowerCase() !==
                          device.owner_username.trim().toLowerCase() && (
                          <span className="max-w-[220px] truncate mh-mono text-[11px] [color:var(--mh-ink-muted)]">
                            {`@${device.owner_username.trim().replace(/^@/, '')}`}
                          </span>
                        )}
                    </div>
                  </InsetRow>
                )}

                <InsetRow
                  icon={<Network className="h-3.5 w-3.5" aria-hidden="true" />}
                  title={tr('组网 IP', 'Mesh IP')}
                >
                  {overlayIp ? (
                    <div className="flex min-w-0 items-center gap-1.5">
                      <span
                        title={overlayIp}
                        className="mh-mono max-w-[230px] truncate text-[12.5px] font-medium [color:var(--mh-ink)]"
                      >
                        {overlayIp}
                      </span>
                      <Button
                        variant="ghost"
                        size="xs"
                        aria-label={tr('复制组网 IP', 'Copy Mesh IP')}
                        icon={
                          copiedKey === 'overlay_ip' ? (
                            <Check className="h-3 w-3 [color:var(--mh-success)]" aria-hidden="true" />
                          ) : (
                            <Copy className="h-3 w-3" aria-hidden="true" />
                          )
                        }
                        onClick={() => void handleCopy('overlay_ip', overlayIp)}
                      />
                    </div>
                  ) : (
                    <span className="text-[12.5px] [color:var(--mh-ink-muted)]">—</span>
                  )}
                </InsetRow>

                <InsetRow
                  icon={<Globe2 className="h-3.5 w-3.5" aria-hidden="true" />}
                  title="Magic DNS"
                >
                  {device.magic_dns_name ? (
                    <div className="flex min-w-0 items-center gap-1.5">
                      <span
                        title={device.magic_dns_name}
                        className="mh-mono max-w-[230px] truncate text-[12px] [color:var(--mh-ink-secondary)]"
                      >
                        {device.magic_dns_name}
                      </span>
                      <Button
                        variant="ghost"
                        size="xs"
                        aria-label={tr('复制 Magic DNS', 'Copy Magic DNS')}
                        icon={
                          copiedKey === 'magic_dns' ? (
                            <Check className="h-3 w-3 [color:var(--mh-success)]" aria-hidden="true" />
                          ) : (
                            <Copy className="h-3 w-3" aria-hidden="true" />
                          )
                        }
                        onClick={() => void handleCopy('magic_dns', device.magic_dns_name)}
                      />
                    </div>
                  ) : (
                    <span className="text-[12.5px] [color:var(--mh-ink-muted)]">—</span>
                  )}
                </InsetRow>

                <InsetRow
                  icon={<Globe2 className="h-3.5 w-3.5" aria-hidden="true" />}
                  title={tr('公网 IP', 'Public IP')}
                >
                  {publicIp ? (
                    <div className="flex min-w-0 items-center gap-1.5">
                      <span
                        title={publicIp}
                        className="mh-mono max-w-[230px] truncate text-[12.5px] [color:var(--mh-ink-secondary)]"
                      >
                        {publicIp}
                      </span>
                      <Button
                        variant="ghost"
                        size="xs"
                        aria-label={tr('复制公网 IP', 'Copy Public IP')}
                        icon={
                          copiedKey === 'public_ip' ? (
                            <Check className="h-3 w-3 [color:var(--mh-success)]" aria-hidden="true" />
                          ) : (
                            <Copy className="h-3 w-3" aria-hidden="true" />
                          )
                        }
                        onClick={() => void handleCopy('public_ip', publicIp)}
                      />
                    </div>
                  ) : (
                    <span className="text-[12.5px] [color:var(--mh-ink-muted)]">—</span>
                  )}
                </InsetRow>

                <InsetRow
                  icon={<MapPin className="h-3.5 w-3.5" aria-hidden="true" />}
                  title={tr('所在地区', 'Location')}
                >
                  <span
                    title={locationText || undefined}
                    className="max-w-[240px] truncate text-[12.5px] [color:var(--mh-ink-secondary)]"
                  >
                    {locationText || '—'}
                  </span>
                </InsetRow>

                <InsetRow
                  icon={<Radio className="h-3.5 w-3.5" aria-hidden="true" />}
                  title={tr('连接路径', 'Connection Path')}
                  description={
                    !isExternalOverlay && (peer?.relay_server || device.relay_home)
                      ? tr(
                          `归属中继：${peer?.relay_server || device.relay_home}`,
                          `Home relay: ${peer?.relay_server || device.relay_home}`,
                        )
                      : undefined
                  }
                >
                  {device.is_self ? (
                    <Badge tone="primary">{tr('本地回环', 'Local')}</Badge>
                  ) : isExternalOverlay ? (
                    <Badge tone="neutral" data-testid="inspector-cross-account-path">
                      {isGuest ? tr('访客直管', 'Guest') : tr('跨账号', 'Cross-account')}
                    </Badge>
                  ) : carrierLabel ? (
                    <Badge
                      tone={
                        carrier === 'direct' || carrier === 'tunnel'
                          ? 'success'
                          : carrier === 'relay' || carrier === 'derp'
                            ? 'warning'
                            : 'neutral'
                      }
                    >
                      {carrierLabel}
                    </Badge>
                  ) : (
                    <span className="text-[12.5px] [color:var(--mh-ink-muted)]">—</span>
                  )}
                </InsetRow>

                <InsetRow
                  icon={<Activity className="h-3.5 w-3.5" aria-hidden="true" />}
                  title={tr('实时延迟', 'Live Latency')}
                  description={
                    !isExternalOverlay && pingSample?.updatedAtMs
                      ? tr(
                          `测速于 ${formatRelativeTime(pingSample.updatedAtMs, locale)}`,
                          `Probed ${formatRelativeTime(pingSample.updatedAtMs, locale)}`,
                        )
                      : device.last_seen_at
                        ? tr(
                            `最近活跃 ${formatRelativeTime(device.last_seen_at, locale)}`,
                            `Last seen ${formatRelativeTime(device.last_seen_at, locale)}`,
                          )
                        : undefined
                  }
                >
                  <div className="flex items-center gap-2">
                    {device.is_self ? (
                      <Badge tone="neutral" data-testid="inspector-latency-pill">
                        {tr('本机', 'This device')}
                      </Badge>
                    ) : isExternalOverlay ? (
                      <span
                        className="text-[12px] [color:var(--mh-ink-muted)]"
                        data-testid="inspector-latency-na"
                      >
                        {tr('仅同账号组网支持', 'Same-account mesh only')}
                      </span>
                    ) : (
                      <LatencyPill
                        mode="mesh"
                        ms={effectiveRtt}
                        failed={Boolean(pingSample?.failed)}
                        stalled={Boolean(peer?.stalled)}
                        probing={Boolean(pingSample?.probing)}
                        statusText={pingSample?.failed ? tr('超时', 'Timeout') : undefined}
                        testId="inspector-latency-pill"
                      />
                    )}
                    {!device.is_self && !isExternalOverlay && onPing && (
                      <Button
                        variant="secondary"
                        size="xs"
                        disabled={!online}
                        loading={Boolean(pingSample?.probing)}
                        icon={<Activity className="h-3 w-3" aria-hidden="true" />}
                        onClick={() => void onPing(device, peer)}
                        data-testid="inspector-ping-btn"
                      >
                        {tr('测速', 'Ping')}
                      </Button>
                    )}
                  </div>
                </InsetRow>

                {device.last_seen_at && (
                  <InsetRow
                    icon={<Clock className="h-3.5 w-3.5" aria-hidden="true" />}
                    title={tr('最近在线', 'Last Seen')}
                  >
                    <span className="text-[12.5px] [color:var(--mh-ink-muted)]">
                      {formatRelativeTime(device.last_seen_at, locale)}
                    </span>
                  </InsetRow>
                )}
              </InsetGroup>
            </section>

            {/* Tags Editor */}
            <section>
              <SectionTitle>{tr('设备标签', 'Tags')}</SectionTitle>
              <InsetGroup>
                <InsetRow
                  stacked
                  icon={<Tag className="h-3.5 w-3.5" aria-hidden="true" />}
                  title={tr('管理标签', 'Manage Tags')}
                  description={tr(
                    '用于设备分组检索与告警规则匹配。',
                    'Used for filtering devices and matching alert rules.',
                  )}
                >
                  <div className="flex flex-wrap gap-1.5">
                    {localTags.length === 0 ? (
                      <span className="text-[12px] [color:var(--mh-ink-muted)]">
                        {tr('暂无标签', 'No tags yet')}
                      </span>
                    ) : (
                      localTags.map((tag) => (
                        <span
                          key={tag}
                          className="inline-flex items-center gap-1 rounded-full [background:var(--mh-tonal-neutral)] px-2.5 py-[3px] text-[11.5px] font-medium [color:var(--mh-ink-secondary)]"
                        >
                          <span>{tag}</span>
                          <button
                            type="button"
                            disabled={savingTags}
                            aria-label={tr(`移除标签 ${tag}`, `Remove tag ${tag}`)}
                            onClick={() => void handleRemoveTag(tag)}
                            className="flex h-3.5 w-3.5 items-center justify-center rounded-full [color:var(--mh-ink-muted)] transition-colors hover:[background:var(--mh-tonal-neutral-hover)] hover:[color:var(--mh-ink)] disabled:opacity-40"
                          >
                            <X className="h-2.5 w-2.5" aria-hidden="true" />
                          </button>
                        </span>
                      ))
                    )}
                  </div>

                  <form
                    onSubmit={(e) => void handleAddTag(e)}
                    className="mt-1 flex items-center gap-2"
                  >
                    <Input
                      size="sm"
                      value={tagDraft}
                      disabled={savingTags}
                      onChange={(e) => setTagDraft(e.target.value)}
                      placeholder={tr('输入新标签…', 'Add a new tag…')}
                      aria-label={tr('新标签名称', 'New tag name')}
                      data-testid="inspector-tag-input"
                    />
                    <Button
                      type="submit"
                      variant="secondary"
                      size="sm"
                      loading={savingTags}
                      disabled={!tagDraft.trim()}
                      icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                      data-testid="inspector-tag-add-btn"
                    >
                      {tr('添加', 'Add')}
                    </Button>
                  </form>
                </InsetRow>
              </InsetGroup>
            </section>

            {/* Power & Wake Controls (non-self devices only) */}
            {!device.is_self && (
              <section>
                <SectionTitle>{tr('电源与唤醒', 'Power & Wake Controls')}</SectionTitle>
                <InsetGroup>
                  <InsetRow
                    icon={<Zap className="h-3.5 w-3.5" aria-hidden="true" />}
                    title={tr('网络唤醒 (WoL)', 'Wake-on-LAN')}
                    description={tr(
                      '通过同局域网在线节点广播魔术包唤醒离线设备。',
                      'Broadcasts a magic packet via an online LAN peer.',
                    )}
                  >
                    <Button
                      variant="secondary"
                      size="sm"
                      loading={sendingWol}
                      icon={<Zap className="h-3.5 w-3.5" aria-hidden="true" />}
                      onClick={() => void handleSendWol()}
                      data-testid="inspector-wol-btn"
                    >
                      {tr('唤醒', 'Wake')}
                    </Button>
                  </InsetRow>

                  <InsetRow
                    stacked
                    icon={<Power className="h-3.5 w-3.5" aria-hidden="true" />}
                    title={tr('远程电源操作', 'Remote Power Actions')}
                    description={
                      online
                        ? tr(
                            '所有电源操作均需二次确认，防止误触发。',
                            'All power commands require explicit confirmation before executing.',
                          )
                        : tr(
                            '设备当前离线，请先使用网络唤醒使其上线。',
                            'Device is offline. Use Wake-on-LAN first.',
                          )
                    }
                  >
                    <div className="grid grid-cols-3 gap-2">
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={!online}
                        icon={<Lock className="h-3.5 w-3.5" aria-hidden="true" />}
                        onClick={() => setPendingPowerAction('lock')}
                        data-testid="inspector-power-lock-btn"
                      >
                        {tr('锁屏', 'Lock')}
                      </Button>
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={!online}
                        icon={<Moon className="h-3.5 w-3.5" aria-hidden="true" />}
                        onClick={() => setPendingPowerAction('sleep')}
                        data-testid="inspector-power-sleep-btn"
                      >
                        {tr('休眠', 'Sleep')}
                      </Button>
                      <Button
                        variant="danger-tonal"
                        size="sm"
                        disabled={!online}
                        icon={<RotateCw className="h-3.5 w-3.5" aria-hidden="true" />}
                        onClick={() => setPendingPowerAction('reboot')}
                        data-testid="inspector-power-reboot-btn"
                      >
                        {tr('重启', 'Reboot')}
                      </Button>
                    </div>
                  </InsetRow>
                </InsetGroup>
              </section>
            )}
          </div>
        )}
      </Drawer>

      {/* Power Action Confirmation Dialog (never 1-click accidental power action) */}
      <Dialog
        open={Boolean(powerDialogCopy)}
        onOpenChange={(next) => {
          if (!next && !sendingPower) setPendingPowerAction(null)
        }}
        title={powerDialogCopy?.title ?? ''}
        description={powerDialogCopy?.description}
        maxWidth={420}
        testId="device-power-confirm-dialog"
        footer={
          <>
            <Button
              variant="secondary"
              size="sm"
              disabled={sendingPower}
              onClick={() => setPendingPowerAction(null)}
            >
              {tr('取消', 'Cancel')}
            </Button>
            <Button
              variant={powerDialogCopy?.danger ? 'danger' : 'primary'}
              size="sm"
              loading={sendingPower}
              onClick={() => void handleConfirmPower()}
              data-testid="device-power-confirm-btn"
            >
              {powerDialogCopy?.confirmLabel}
            </Button>
          </>
        }
      />
    </>
  )
}
