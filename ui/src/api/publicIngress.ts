// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { api } from '@/api/client'

export type PublicIngressTarget =
  | { kind: 'loopback'; port: number; bind_ip?: string | null }
  | { kind: 'lan'; host: string; port: number }
  | { kind: 'unix_socket'; path: string }

export type PublicIngressUpstreamScheme = 'http' | 'https' | 'https_insecure'
export type PublicIngressAccessMode = 'public' | 'password' | 'account'

export const PLATFORM_EDGE_AGENT_ID = 'platform'

export interface PublicIngressEdgeOption {
  agent_id: string
  node_id?: string
  name: string
  display_name?: string | null
  overlay_ip: string
  public_ip?: string | null
  online: boolean
  is_default: boolean
  is_platform_pool?: boolean
  edge_count?: number
}

export type PublicIngressEdge = PublicIngressEdgeOption

export interface PublicIngressRegionalUrl {
  region: string
  url: string
}

export interface PublicIngressAllowedAccount {
  user_id: string
  username: string
  email_hint: string
}

export const MAX_INGRESS_ALLOWED_ACCOUNTS = 64

export function isPlatformPoolEdge(
  edge: Pick<PublicIngressEdgeOption, 'agent_id' | 'is_platform_pool'> | null | undefined,
): boolean {
  return Boolean(edge && (edge.is_platform_pool || edge.agent_id === PLATFORM_EDGE_AGENT_ID))
}

export function isPlatformPoolRoute(
  route: Pick<PublicIngressRoute, 'edge_agent_id' | 'is_platform_pool'> | null | undefined,
): boolean {
  return Boolean(route && (route.is_platform_pool || route.edge_agent_id === PLATFORM_EDGE_AGENT_ID))
}

export interface PublicIngressDeviceOption {
  agent_id: string
  node_id: string
  tenant_id: string
  name: string
  display_name: string
  os: string
  overlay_ip: string
  online: boolean
  supports_service_gateway: boolean
}

export interface PublicIngressEdgesResponse {
  base_public_url: string
  base_domain?: string | null
  public_port?: number
  region_subdomains?: string[]
  default_edge_agent_id?: string | null
  edges: PublicIngressEdgeOption[]
  devices: PublicIngressDeviceOption[]
}

export interface PublicIngressRoute {
  id: string
  tenant_id: string
  service_id: string
  service_name: string
  display_name: string
  slug: string
  public_url: string
  custom_domain: string | null
  custom_domain_url: string | null
  target_agent_id: string
  target_node_id: string
  target_device_name: string
  target_device_display_name: string
  target_device_online: boolean
  target_summary: string
  target: PublicIngressTarget
  vip_v4: string
  listen_port: number
  edge_agent_id: string
  edge_node_id: string
  edge_name: string
  edge_display_name: string
  edge_public_ip: string | null
  edge_online: boolean
  is_platform_pool?: boolean
  regional_urls?: PublicIngressRegionalUrl[]
  upstream_scheme: PublicIngressUpstreamScheme
  strip_prefix: boolean
  access_mode: PublicIngressAccessMode
  has_password: boolean
  allowed_user_ids?: string[]
  allowed_accounts?: PublicIngressAllowedAccount[]
  ip_allowlist: string[]
  rate_limit_rpm: number
  enabled: boolean
  expired: boolean
  expires_at: string | null
  requests_total: number
  bytes_in: number
  bytes_out: number
  active_connections: number
  last_access_at: string | null
  revision: number
  created_at: string
  updated_at: string
}

export interface PublicIngressRoutesResponse {
  base_public_url: string
  routes: PublicIngressRoute[]
}

export interface CreatePublicIngressRouteRequest {
  tenant_id?: string | null
  target_agent_id: string
  display_name: string
  slug: string
  custom_domain?: string | null
  target: PublicIngressTarget
  listen_port: number
  edge_agent_id?: string | null
  upstream_scheme: PublicIngressUpstreamScheme
  strip_prefix: boolean
  access_mode: PublicIngressAccessMode
  password?: string | null
  allowed_accounts?: string[]
  ip_allowlist?: string[]
  rate_limit_rpm?: number
  enabled?: boolean
  expires_in_secs?: number | null
  expires_at?: string | null
}

export interface UpdatePublicIngressRouteRequest {
  expected_revision?: number
  display_name?: string
  slug?: string
  custom_domain?: string | null
  target?: PublicIngressTarget
  listen_port?: number
  edge_agent_id?: string | null
  upstream_scheme?: PublicIngressUpstreamScheme
  strip_prefix?: boolean
  access_mode?: PublicIngressAccessMode
  password?: string | null
  allowed_accounts?: string[]
  ip_allowlist?: string[]
  rate_limit_rpm?: number
  enabled?: boolean
  expires_in_secs?: number | null
  clear_expiry?: boolean
}

export interface PublicIngressPreset {
  id: string
  label: string
  slugSuffix: string
  port: number | null
  upstreamScheme: PublicIngressUpstreamScheme
  stripPrefix: boolean
  icon: string
}

export const PUBLIC_INGRESS_PRESETS: readonly PublicIngressPreset[] = [
  {
    id: 'jupyter',
    label: 'Jupyter :8888',
    slugSuffix: 'jupyter',
    port: 8888,
    upstreamScheme: 'http',
    stripPrefix: true,
    icon: 'mdi-notebook-outline',
  },
  {
    id: 'comfyui',
    label: 'ComfyUI :8188',
    slugSuffix: 'comfyui',
    port: 8188,
    upstreamScheme: 'http',
    stripPrefix: true,
    icon: 'mdi-creation-outline',
  },
  {
    id: 'gradio',
    label: 'Gradio :7860',
    slugSuffix: 'gradio',
    port: 7860,
    upstreamScheme: 'http',
    stripPrefix: true,
    icon: 'mdi-tune-vertical-variant',
  },
  {
    id: 'tensorboard',
    label: 'TensorBoard :6006',
    slugSuffix: 'tensorboard',
    port: 6006,
    upstreamScheme: 'http',
    stripPrefix: true,
    icon: 'mdi-chart-line',
  },
  {
    id: 'vscode',
    label: 'VS Code :8080',
    slugSuffix: 'vscode',
    port: 8080,
    upstreamScheme: 'http',
    stripPrefix: true,
    icon: 'mdi-code-braces',
  },
  {
    id: 'web',
    label: 'Web :3000',
    slugSuffix: 'web',
    port: 3000,
    upstreamScheme: 'http',
    stripPrefix: true,
    icon: 'mdi-web',
  },
  {
    id: 'custom',
    label: 'Custom',
    slugSuffix: 'app',
    port: null,
    upstreamScheme: 'http',
    stripPrefix: true,
    icon: 'mdi-tune',
  },
] as const

export interface PublicIngressExpiryPreset {
  id: 'permanent' | '1h' | '24h' | '7d' | '30d'
  secs: number | null
}

export const PUBLIC_INGRESS_EXPIRY_PRESETS: readonly PublicIngressExpiryPreset[] = [
  { id: 'permanent', secs: null },
  { id: '1h', secs: 3600 },
  { id: '24h', secs: 86_400 },
  { id: '7d', secs: 604_800 },
  { id: '30d', secs: 2_592_000 },
] as const

/** Backend slug length bounds (`crates/db/src/models/public_ingress.rs::validate_ingress_slug`). */
export const INGRESS_SLUG_MIN_LEN = 2
export const INGRESS_SLUG_MAX_LEN = 48

/** Slugs reserved by the MeshHarbor control plane, SPA, static docs, proxy paths, and regional forwarding subdomains. */
export const RESERVED_INGRESS_SLUGS = [
  'api',
  'ws',
  'derp',
  'health',
  'login',
  'logout',
  'register',
  'assets',
  'docs',
  'blog',
  'links',
  'home',
  's',
  'static',
  'admin',
  'oauth',
  'invite',
  'meshharbor',
  'well-known',
  'favicon',
  'robots',
  'www',
  'mail',
  'ns1',
  'ns2',
  'cn',
  'hk',
  'sg',
  'jp',
  'us',
  'au',
  'eu',
  'edge',
  'relay',
  'status',
  'app',
  'berth',
  'vpn',
  'proxy',
  'cdn',
  'ingress',
  'platform',
  'portal',
  'dashboard',
  'console',
] as const

const RESERVED_INGRESS_SLUG_SET = new Set<string>(RESERVED_INGRESS_SLUGS)

export type IngressSlugValidationError = 'empty' | 'length' | 'format' | 'reserved'

/**
 * Exact frontend mirror of backend `validate_ingress_slug`:
 * - 2..=48 characters
 * - lowercase ASCII letters, digits, and '-' (double hyphens allowed)
 * - cannot start or end with '-'
 * - not in `RESERVED_INGRESS_SLUGS` or optional dynamic `regionSubdomains`
 */
export function validateIngressSlug(
  raw: string,
  regionSubdomains?: Iterable<string> | null,
): IngressSlugValidationError | null {
  const slug = raw.trim()
  if (!slug) return 'empty'
  if (slug.length < INGRESS_SLUG_MIN_LEN || slug.length > INGRESS_SLUG_MAX_LEN) {
    return 'length'
  }
  if (!/^[a-z0-9][a-z0-9-]{0,46}[a-z0-9]$/.test(slug)) {
    return 'format'
  }
  if (RESERVED_INGRESS_SLUG_SET.has(slug)) {
    return 'reserved'
  }
  if (regionSubdomains) {
    for (const region of regionSubdomains) {
      if (typeof region === 'string' && region.trim().toLowerCase() === slug) {
        return 'reserved'
      }
    }
  }
  return null
}

export function sanitizeIngressSlug(raw: string): string {
  return raw
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/-{2,}/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, INGRESS_SLUG_MAX_LEN)
    .replace(/-+$/g, '')
}

export function formatIngressBytes(rawBytes: number): string {
  const bytes = Number.isFinite(rawBytes) && rawBytes > 0 ? rawBytes : 0
  if (bytes < 1024) return `${Math.round(bytes)} B`
  const units = ['KiB', 'MiB', 'GiB', 'TiB']
  let val = bytes / 1024
  let idx = 0
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx += 1
  }
  const decimals = val >= 100 ? 0 : val >= 10 ? 1 : 2
  return `${val.toFixed(decimals)} ${units[idx]}`
}

export function formatIngressCount(rawCount: number): string {
  const count = Number.isFinite(rawCount) && rawCount > 0 ? Math.floor(rawCount) : 0
  if (count >= 1_000_000) return `${(count / 1_000_000).toFixed(count >= 10_000_000 ? 1 : 2)}M`
  if (count >= 10_000) return `${(count / 1_000).toFixed(1)}K`
  return count.toLocaleString()
}

export function generateStrongPassphrase(): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789'
  const bytes = new Uint8Array(16)
  if (typeof globalThis.crypto !== 'undefined' && typeof globalThis.crypto.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(bytes)
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256)
    }
  }
  const chars = Array.from(bytes, (b) => alphabet[b % alphabet.length])
  return `${chars.slice(0, 4).join('')}-${chars.slice(4, 8).join('')}-${chars.slice(8, 12).join('')}-${chars.slice(12, 16).join('')}`
}

function buildQuery(params?: { tenantId?: string; scope?: 'all' | 'tenant' }): string {
  if (!params) return ''
  const qs = new URLSearchParams()
  if (params.tenantId) qs.set('tenant_id', params.tenantId)
  if (params.scope) qs.set('scope', params.scope)
  const encoded = qs.toString()
  return encoded ? `?${encoded}` : ''
}

export const publicIngressApi = {
  listEdges(params?: { tenantId?: string; scope?: 'all' | 'tenant'; signal?: AbortSignal }) {
    const query = buildQuery(params)
    return api.get<PublicIngressEdgesResponse>(
      `/public-ingress/edges${query}`,
      params?.signal ? { signal: params.signal } : undefined,
    )
  },

  listRoutes(params?: { tenantId?: string; scope?: 'all' | 'tenant'; signal?: AbortSignal }) {
    const query = buildQuery(params)
    return api.get<PublicIngressRoutesResponse>(
      `/public-ingress/routes${query}`,
      params?.signal ? { signal: params.signal } : undefined,
    )
  },

  createRoute(payload: CreatePublicIngressRouteRequest) {
    return api.post<PublicIngressRoute>('/public-ingress/routes', payload)
  },

  updateRoute(id: string, payload: UpdatePublicIngressRouteRequest) {
    return api.patch<PublicIngressRoute>(
      `/public-ingress/routes/${encodeURIComponent(id)}`,
      payload,
    )
  },

  upsertForService(payload: CreatePublicIngressRouteRequest & { service_id?: string }) {
    return api.put<PublicIngressRoute>('/public-ingress/routes/for-service', payload)
  },

  deleteRoute(id: string) {
    return api.delete<void>(`/public-ingress/routes/${encodeURIComponent(id)}`)
  },
}
