// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//
// Imperative MapLibre GL + PMTiles 3D Globe controller decoupled from React reconciliation.
// Lazily imports maplibre-gl & pmtiles on mount so 2D fallback / jsdom tests pay zero WebGL
// bundle cost and never crash when URL.createObjectURL is absent.
// Zero imports from React or src/platform/: accepts plain data + optional pmtilesFetcher.

import type {
  ExpressionSpecification,
  GeoJSONSource,
  LayerSpecification,
  Map as MapLibreMap,
  SkySpecification,
  SourceSpecification,
  StyleSpecification,
} from 'maplibre-gl'
import type { RangeResponse, Source } from 'pmtiles'
import {
  getGlobeTokens,
  MAPLIBRE_LOCAL_TEXT_FONT,
  type CarrierKind,
  type GlobeLang,
  type GlobeThemeMode,
  type GlobeTokens,
} from './tokens'

export type GlobePresence = 'online' | 'reconnecting' | 'stale' | 'offline'

export interface GlobeNode {
  id: string
  name: string
  lat?: number | null
  lon?: number | null
  presence: GlobePresence
  isSelf?: boolean
  isManagement?: boolean
  os?: string | null
  ip?: string | null
  city?: string | null
  countryCode?: string | null
  region?: string | null
  latencyMs?: number | null
  carrier?: CarrierKind | null
}

export interface GlobeArc {
  id: string
  sourceId: string
  targetId: string
  carrier: CarrierKind
  latencyMs?: number | null
  stalled?: boolean
  active?: boolean
}

export interface PmTilesRangeResult {
  data: ArrayBuffer
  etag?: string
  cacheControl?: string
  expires?: string
}

export type PmTilesFetcher = (
  offset: number,
  length: number,
  signal?: AbortSignal,
  etag?: string,
) => Promise<PmTilesRangeResult>

export interface GlobeHoverEvent {
  node: GlobeNode
  x: number
  y: number
}

export interface GlobeControllerOptions {
  container: HTMLElement
  theme: GlobeThemeMode
  lang: GlobeLang
  pmtilesUrl?: string
  pmtilesFetcher?: PmTilesFetcher
  onSelectNode?: (nodeId: string) => void
  onHoverNode?: (event: GlobeHoverEvent | null) => void
  onBasemapError?: () => void
}

const TAURI_PMTILES_KEY = 'mh-boundaries-v1'
const BOUNDARY_SOURCE_ID = 'mhb'
const GRATICULE_SOURCE_ID = 'mh-graticule'
const ARCS_SOURCE_ID = 'mh-arcs'
const NODES_SOURCE_ID = 'mh-nodes'

type GeoJsonData = Parameters<GeoJSONSource['setData']>[0]

interface TauriInvokeLike {
  <T = unknown>(cmd: string, args?: Record<string, unknown>): Promise<T>
}

function getTauriInvoke(): TauriInvokeLike | null {
  const g = globalThis as unknown as {
    __TAURI__?: { core?: { invoke?: TauriInvokeLike } }
  }
  return typeof g.__TAURI__?.core?.invoke === 'function' ? g.__TAURI__.core.invoke : null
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

function normalizeStrongEtag(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined
  const s = raw.trim()
  if (!s || s.startsWith('W/') || s.startsWith('w/')) return undefined
  return s
}

function createTauriFetcher(
  invokeFn: TauriInvokeLike,
  EtagMismatchCtor: new (message?: string) => Error,
): PmTilesFetcher {
  return async (offset, length, signal, etag) => {
    if (signal?.aborted) {
      throw new DOMException('The operation was aborted.', 'AbortError')
    }
    const reqEtag = normalizeStrongEtag(etag)
    let reply: {
      data_b64?: string
      etag?: string | null
      cache_control?: string | null
      expires?: string | null
    }
    try {
      reply = await invokeFn('cmd_pmtiles_range', {
        offset: Math.max(0, Math.floor(offset || 0)),
        length: Math.max(0, Math.floor(length || 0)),
        etag: reqEtag ?? null,
      })
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err || '')
      if (msg.includes('ETAG_MISMATCH')) {
        throw new EtagMismatchCtor(msg)
      }
      throw err
    }
    if (signal?.aborted) {
      throw new DOMException('The operation was aborted.', 'AbortError')
    }
    const replyEtag = normalizeStrongEtag(reply?.etag)
    if (reqEtag && replyEtag && replyEtag !== reqEtag) {
      throw new EtagMismatchCtor('PMTiles ETag changed')
    }
    if (!reply || typeof reply.data_b64 !== 'string' || reply.data_b64.length === 0) {
      throw new Error('PMTiles range unavailable')
    }
    return {
      data: decodeBase64ToArrayBuffer(reply.data_b64),
      etag: replyEtag,
      cacheControl: reply.cache_control ?? undefined,
      expires: reply.expires ?? undefined,
    }
  }
}

// Module-level once-only PMTiles protocol registration with swappable fetcher delegation.
let protocolRegistered = false
let dynamicFetcher: PmTilesFetcher | null = null

function createDelegatedPmTilesSource(
  EtagMismatchCtor: new (message?: string) => Error,
): Source {
  return {
    getKey(): string {
      return TAURI_PMTILES_KEY
    },
    async getBytes(
      offset: number,
      length: number,
      signal?: AbortSignal,
      etag?: string,
    ): Promise<RangeResponse> {
      const fetcher =
        dynamicFetcher ??
        (() => {
          const inv = getTauriInvoke()
          return inv ? createTauriFetcher(inv, EtagMismatchCtor) : null
        })()
      if (!fetcher) {
        throw new Error('PMTiles fetcher unavailable')
      }
      return fetcher(offset, length, signal, etag)
    },
  }
}

/** Detect WebGL2 availability without leaking contexts or throwing in headless/jsdom. */
export function detectWebGL2Support(): boolean {
  if (typeof document === 'undefined') return false
  try {
    const canvas = document.createElement('canvas')
    const gl = canvas.getContext('webgl2', {
      failIfMajorPerformanceCaveat: false,
      antialias: true,
    })
    if (!gl) return false
    const ext = gl.getExtension('WEBGL_lose_context')
    ext?.loseContext()
    return true
  } catch {
    return false
  }
}

interface SimpleFeatureCollection {
  type: 'FeatureCollection'
  features: Array<{
    type: 'Feature'
    geometry:
      | { type: 'Point'; coordinates: [number, number] }
      | { type: 'LineString'; coordinates: Array<[number, number]> }
    properties: Record<string, string | number | boolean | null>
  }>
}

const EMPTY_FC: SimpleFeatureCollection = { type: 'FeatureCollection', features: [] }

/** Lightweight graticule shown as calm ocean grid or offline fallback when PMTiles is absent. */
function buildGraticuleGeoJson(): SimpleFeatureCollection {
  const features: SimpleFeatureCollection['features'] = []
  for (let lat = -60; lat <= 60; lat += 30) {
    const coords: Array<[number, number]> = []
    for (let lon = -180; lon <= 180; lon += 10) {
      coords.push([lon, lat])
    }
    features.push({
      type: 'Feature',
      geometry: { type: 'LineString', coordinates: coords },
      properties: { kind: 'lat' },
    })
  }
  for (let lon = -150; lon <= 180; lon += 30) {
    const coords: Array<[number, number]> = []
    for (let lat = -80; lat <= 80; lat += 10) {
      coords.push([lon, lat])
    }
    features.push({
      type: 'Feature',
      geometry: { type: 'LineString', coordinates: coords },
      properties: { kind: 'lon' },
    })
  }
  return { type: 'FeatureCollection', features }
}

/** Spherical great-circle interpolation with antimeridian unwrapping. */
export function sampleGreatCircle(
  lon1Deg: number,
  lat1Deg: number,
  lon2Deg: number,
  lat2Deg: number,
  segments = 36,
): Array<[number, number]> {
  const toRad = Math.PI / 180
  const toDeg = 180 / Math.PI
  const phi1 = lat1Deg * toRad
  const lam1 = lon1Deg * toRad
  const phi2 = lat2Deg * toRad
  const lam2 = lon2Deg * toRad

  const x1 = Math.cos(phi1) * Math.cos(lam1)
  const y1 = Math.cos(phi1) * Math.sin(lam1)
  const z1 = Math.sin(phi1)

  const x2 = Math.cos(phi2) * Math.cos(lam2)
  const y2 = Math.cos(phi2) * Math.sin(lam2)
  const z2 = Math.sin(phi2)

  const dot = Math.max(-1, Math.min(1, x1 * x2 + y1 * y2 + z1 * z2))
  const omega = Math.acos(dot)

  if (omega < 1e-4) {
    return [
      [lon1Deg, lat1Deg],
      [lon2Deg, lat2Deg],
    ]
  }

  const sinOmega = Math.sin(omega)
  const out: Array<[number, number]> = []
  let prevLon: number | null = null

  for (let i = 0; i <= segments; i += 1) {
    const f = i / segments
    const a = Math.sin((1 - f) * omega) / sinOmega
    const b = Math.sin(f * omega) / sinOmega
    const x = a * x1 + b * x2
    const y = a * y1 + b * y2
    const z = a * z1 + b * z2
    const lat = Math.atan2(z, Math.sqrt(x * x + y * y)) * toDeg
    let lon = Math.atan2(y, x) * toDeg
    if (prevLon !== null) {
      while (lon - prevLon > 180) lon -= 360
      while (lon - prevLon < -180) lon += 360
    }
    prevLon = lon
    out.push([lon, lat])
  }
  return out
}

function buildSkySpec(t: GlobeTokens): SkySpecification {
  return {
    'sky-color': t.space,
    'horizon-color': t.horizon,
    'fog-color': t.ocean,
    'atmosphere-blend': 0,
  }
}

function buildAdmin0TextField(lang: GlobeLang): ExpressionSpecification {
  if (lang === 'zh-CN') {
    return ['coalesce', ['get', 'name_zh_override'], ['get', 'name_zh'], ['get', 'name_en']]
  }
  return ['coalesce', ['get', 'name_en_override'], ['get', 'name_en']]
}

function buildSubLabelTextField(lang: GlobeLang): ExpressionSpecification {
  if (lang === 'zh-CN') {
    return ['coalesce', ['get', 'name_zh'], ['get', 'name_en']]
  }
  return ['coalesce', ['get', 'name_en'], ['get', 'name_zh']]
}

function buildNodeColorExpr(t: GlobeTokens): ExpressionSpecification {
  return [
    'match',
    ['get', 'presence'],
    'online',
    t.online,
    'reconnecting',
    t.reconnecting,
    'stale',
    t.stale,
    t.offline,
  ]
}

function buildStyle(
  theme: GlobeThemeMode,
  lang: GlobeLang,
  pmtilesKeyOrUrl: string | null,
): StyleSpecification {
  const t = getGlobeTokens(theme)
  const [op0, op1, op2] = t.borderOpacity
  const coastOpacity = theme === 'dark' ? 0.82 : 0.85

  const sources: Record<string, SourceSpecification> = {
    [GRATICULE_SOURCE_ID]: {
      type: 'geojson',
      data: buildGraticuleGeoJson() as unknown as GeoJsonData,
    },
    [ARCS_SOURCE_ID]: {
      type: 'geojson',
      data: EMPTY_FC as unknown as GeoJsonData,
    },
    [NODES_SOURCE_ID]: {
      type: 'geojson',
      data: EMPTY_FC as unknown as GeoJsonData,
    },
  }

  const layers: LayerSpecification[] = [
    {
      id: 'background',
      type: 'background',
      paint: { 'background-color': t.ocean },
    },
    {
      id: 'mh-graticule',
      type: 'line',
      source: GRATICULE_SOURCE_ID,
      paint: {
        'line-color': t.graticule,
        'line-width': 0.75,
      },
    },
  ]

  if (pmtilesKeyOrUrl) {
    sources[BOUNDARY_SOURCE_ID] = {
      type: 'vector',
      url: pmtilesKeyOrUrl.startsWith('pmtiles://')
        ? pmtilesKeyOrUrl
        : `pmtiles://${pmtilesKeyOrUrl}`,
    }

    layers.push(
      {
        id: 'land-low',
        type: 'fill',
        source: BOUNDARY_SOURCE_ID,
        'source-layer': 'land_low',
        maxzoom: 3,
        paint: { 'fill-color': t.land, 'fill-antialias': true },
      },
      {
        id: 'land-high',
        type: 'fill',
        source: BOUNDARY_SOURCE_ID,
        'source-layer': 'land_high',
        minzoom: 3,
        paint: { 'fill-color': t.land, 'fill-antialias': true },
      },
      {
        id: 'coast-low',
        type: 'line',
        source: BOUNDARY_SOURCE_ID,
        'source-layer': 'coast_low',
        maxzoom: 3,
        paint: {
          'line-color': t.coast,
          'line-opacity': coastOpacity,
          'line-width': ['interpolate', ['linear'], ['zoom'], 0, 0.75, 4, 0.9, 12, 1.1],
        },
      },
      {
        id: 'coast-high',
        type: 'line',
        source: BOUNDARY_SOURCE_ID,
        'source-layer': 'coast_high',
        minzoom: 3,
        paint: {
          'line-color': t.coast,
          'line-opacity': coastOpacity,
          'line-width': ['interpolate', ['linear'], ['zoom'], 0, 0.75, 4, 0.9, 12, 1.1],
        },
      },
      {
        id: 'admin2-other',
        type: 'line',
        source: BOUNDARY_SOURCE_ID,
        'source-layer': 'admin2',
        minzoom: 5,
        filter: ['!=', ['get', 'cc'], 'CHN'],
        paint: {
          'line-color': t.border,
          'line-opacity': ['interpolate', ['linear'], ['zoom'], 5.5, 0, 6.5, op2],
          'line-width': 0.5,
        },
      },
      {
        id: 'admin2-pref-chn',
        type: 'line',
        source: BOUNDARY_SOURCE_ID,
        'source-layer': 'admin2_pref',
        minzoom: 5,
        paint: {
          'line-color': t.border,
          'line-opacity': ['interpolate', ['linear'], ['zoom'], 5, 0, 6.5, Math.min(1, op2 * 1.45)],
          'line-width': 0.6,
        },
      },
      {
        id: 'admin1',
        type: 'line',
        source: BOUNDARY_SOURCE_ID,
        'source-layer': 'admin1',
        minzoom: 2,
        paint: {
          'line-color': t.border,
          'line-opacity': ['interpolate', ['linear'], ['zoom'], 2, 0, 3, op1],
          'line-width': ['interpolate', ['linear'], ['zoom'], 0, 0.4, 4, 0.6, 10, 0.9],
        },
      },
      {
        id: 'admin0-intl',
        type: 'line',
        source: BOUNDARY_SOURCE_ID,
        'source-layer': 'admin0',
        filter: ['==', ['get', 'cls'], 'intl'],
        paint: {
          'line-color': t.border,
          'line-opacity': op0,
          'line-width': ['interpolate', ['linear'], ['zoom'], 0, 0.6, 4, 0.9, 10, 1.3],
        },
      },
      {
        id: 'admin0-disputed',
        type: 'line',
        source: BOUNDARY_SOURCE_ID,
        'source-layer': 'admin0',
        filter: ['==', ['get', 'cls'], 'disputed'],
        paint: {
          'line-color': t.border,
          'line-opacity': op0,
          'line-width': 0.85,
          'line-dasharray': [3, 2],
        },
      },
      {
        id: 'label-admin1',
        type: 'symbol',
        source: BOUNDARY_SOURCE_ID,
        'source-layer': 'label_admin1',
        minzoom: 3.5,
        layout: {
          'text-field': buildSubLabelTextField(lang),
          'text-font': MAPLIBRE_LOCAL_TEXT_FONT,
          'text-size': 10,
          'text-padding': 6,
        },
        paint: {
          'text-color': t.labelMuted,
          'text-halo-color': t.labelHalo,
          'text-halo-width': 1.4,
        },
      },
      {
        id: 'label-admin0',
        type: 'symbol',
        source: BOUNDARY_SOURCE_ID,
        'source-layer': 'label_admin0',
        minzoom: 0.8,
        maxzoom: 6.5,
        layout: {
          'text-field': buildAdmin0TextField(lang),
          'text-font': MAPLIBRE_LOCAL_TEXT_FONT,
          'text-size': 11,
          'text-padding': 6,
        },
        paint: {
          'text-color': t.labelSecondary,
          'text-halo-color': t.labelHalo,
          'text-halo-width': 1.4,
        },
      },
    )
  }

  // Great-circle device link layers (styled per carrier + stalled state)
  layers.push(
    {
      id: 'mh-arcs-direct',
      type: 'line',
      source: ARCS_SOURCE_ID,
      filter: ['all', ['==', ['get', 'carrier'], 'direct'], ['!=', ['get', 'stalled'], true]],
      layout: { 'line-cap': 'round', 'line-join': 'round' },
      paint: {
        'line-color': t.direct,
        'line-width': ['case', ['==', ['get', 'active'], true], 2.4, 1.5],
        'line-opacity': ['case', ['==', ['get', 'active'], true], 0.92, 0.58],
      },
    },
    {
      id: 'mh-arcs-tunnel',
      type: 'line',
      source: ARCS_SOURCE_ID,
      filter: ['all', ['==', ['get', 'carrier'], 'tunnel'], ['!=', ['get', 'stalled'], true]],
      layout: { 'line-cap': 'round', 'line-join': 'round' },
      paint: {
        'line-color': t.tunnel,
        'line-width': ['case', ['==', ['get', 'active'], true], 2.4, 1.6],
        'line-opacity': ['case', ['==', ['get', 'active'], true], 0.92, 0.65],
      },
    },
    {
      id: 'mh-arcs-relay',
      type: 'line',
      source: ARCS_SOURCE_ID,
      filter: ['all', ['==', ['get', 'carrier'], 'relay'], ['!=', ['get', 'stalled'], true]],
      layout: { 'line-cap': 'butt', 'line-join': 'round' },
      paint: {
        'line-color': t.relay,
        'line-width': ['case', ['==', ['get', 'active'], true], 2.2, 1.5],
        'line-opacity': ['case', ['==', ['get', 'active'], true], 0.9, 0.62],
        'line-dasharray': [4, 3],
      },
    },
    {
      id: 'mh-arcs-derp',
      type: 'line',
      source: ARCS_SOURCE_ID,
      filter: ['all', ['==', ['get', 'carrier'], 'derp'], ['!=', ['get', 'stalled'], true]],
      layout: { 'line-cap': 'butt', 'line-join': 'round' },
      paint: {
        'line-color': t.derp,
        'line-width': ['case', ['==', ['get', 'active'], true], 2.1, 1.4],
        'line-opacity': ['case', ['==', ['get', 'active'], true], 0.9, 0.62],
        'line-dasharray': [2, 2],
      },
    },
    {
      id: 'mh-arcs-stalled',
      type: 'line',
      source: ARCS_SOURCE_ID,
      filter: ['==', ['get', 'stalled'], true],
      layout: { 'line-cap': 'round', 'line-join': 'round' },
      paint: {
        'line-color': t.stalled,
        'line-width': 1.8,
        'line-opacity': 0.88,
        'line-dasharray': [1, 2],
      },
    },
    // Interactive device markers (halo -> selected ring -> core dot -> label)
    {
      id: 'mh-nodes-halo',
      type: 'circle',
      source: NODES_SOURCE_ID,
      filter: ['!=', ['get', 'presence'], 'offline'],
      paint: {
        'circle-radius': ['case', ['==', ['get', 'isSelf'], true], 12, 9.5],
        'circle-color': buildNodeColorExpr(t),
        'circle-opacity': 0.2,
      },
    },
    {
      id: 'mh-nodes-selected',
      type: 'circle',
      source: NODES_SOURCE_ID,
      filter: ['==', ['get', 'selected'], true],
      paint: {
        'circle-radius': 11,
        'circle-color': 'transparent',
        'circle-stroke-width': 2,
        'circle-stroke-color': t.focusRing,
      },
    },
    {
      id: 'mh-nodes-dot',
      type: 'circle',
      source: NODES_SOURCE_ID,
      paint: {
        'circle-radius': [
          'case',
          ['==', ['get', 'isSelf'], true],
          6.5,
          ['==', ['get', 'isManagement'], true],
          6,
          5.2,
        ],
        'circle-color': buildNodeColorExpr(t),
        'circle-stroke-width': 1.8,
        'circle-stroke-color': [
          'case',
          ['==', ['get', 'isSelf'], true],
          t.selfRing,
          t.nodeStroke,
        ],
      },
    },
    {
      id: 'mh-nodes-labels',
      type: 'symbol',
      source: NODES_SOURCE_ID,
      layout: {
        'text-field': ['get', 'name'],
        'text-font': MAPLIBRE_LOCAL_TEXT_FONT,
        'text-size': 11,
        'text-offset': [0, 1.25],
        'text-anchor': 'top',
        'text-max-width': 12,
        'text-allow-overlap': false,
      },
      paint: {
        'text-color': t.labelPrimary,
        'text-halo-color': t.labelHalo,
        'text-halo-width': 1.5,
      },
    },
  )

  return {
    version: 8,
    name: 'meshharbor-desktop-globe',
    projection: { type: 'globe' },
    sky: buildSkySpec(t),
    sources,
    layers,
  }
}

export class GlobeController {
  private map: MapLibreMap | null = null
  private resizeObserver: ResizeObserver | null = null
  private nodeIndex = new Map<string, GlobeNode>()
  private currentTheme: GlobeThemeMode
  private currentLang: GlobeLang
  private pendingData: {
    nodes: ReadonlyArray<GlobeNode>
    arcs: ReadonlyArray<GlobeArc>
    selectedId: string | null
  } | null = null
  private loaded = false
  private destroyed = false
  private hasFittedOnce = false

  constructor(opts: GlobeControllerOptions) {
    this.currentTheme = opts.theme
    this.currentLang = opts.lang
    void this.initAsync(opts)
  }

  private async initAsync(opts: GlobeControllerOptions): Promise<void> {
    try {
      const [maplibreMod, pmtilesMod] = await Promise.all([
        import('maplibre-gl'),
        import('pmtiles'),
        import('maplibre-gl/dist/maplibre-gl.css'),
      ])
      if (this.destroyed) return

      const maplibregl = maplibreMod.default
      const { EtagMismatch, PMTiles, Protocol } = pmtilesMod

      if (opts.pmtilesFetcher) {
        dynamicFetcher = opts.pmtilesFetcher
      }
      if (!protocolRegistered) {
        protocolRegistered = true
        const protocol = new Protocol()
        protocol.add(new PMTiles(createDelegatedPmTilesSource(EtagMismatch)))
        maplibregl.addProtocol('pmtiles', protocol.tile)
      }

      const hasNativePmTiles = Boolean(opts.pmtilesFetcher || dynamicFetcher || getTauriInvoke())
      const pmtilesKeyOrUrl = opts.pmtilesUrl
        ? opts.pmtilesUrl
        : hasNativePmTiles
          ? TAURI_PMTILES_KEY
          : null

      const style = buildStyle(this.currentTheme, this.currentLang, pmtilesKeyOrUrl)

      const map = new maplibregl.Map({
        container: opts.container,
        style,
        center: [108, 28],
        zoom: 1.55,
        minZoom: 0.7,
        maxZoom: 12,
        attributionControl: false,
        pitchWithRotate: false,
        dragRotate: true,
        renderWorldCopies: false,
      })

      this.map = map

      map.on('style.load', () => {
        if (this.destroyed) return
        try {
          map.setProjection({ type: 'globe' })
        } catch {
          // Projection already active in style specification.
        }
      })

      map.on('load', () => {
        if (this.destroyed) return
        this.loaded = true
        // Re-apply latest theme/lang in case props changed while MapLibre was booting.
        this.setTheme(this.currentTheme)
        this.setLang(this.currentLang)
        if (this.pendingData) {
          const { nodes, arcs, selectedId } = this.pendingData
          this.pendingData = null
          this.applyData(nodes, arcs, selectedId)
        }
      })

      // Swallow missing basemap tile errors cleanly in offline/mock environments.
      map.on('error', (ev) => {
        const msg = ev?.error?.message ?? ''
        if (msg.includes('pmtiles') || msg.includes('Failed to fetch') || msg.includes('404')) {
          opts.onBasemapError?.()
        }
      })

      map.on('mouseenter', 'mh-nodes-dot', () => {
        map.getCanvas().style.cursor = 'pointer'
      })

      map.on('mouseleave', 'mh-nodes-dot', () => {
        map.getCanvas().style.cursor = ''
        opts.onHoverNode?.(null)
      })

      map.on('mousemove', 'mh-nodes-dot', (e) => {
        const feature = e.features?.[0]
        const id = typeof feature?.properties?.id === 'string' ? feature.properties.id : null
        if (!id) {
          opts.onHoverNode?.(null)
          return
        }
        const node = this.nodeIndex.get(id)
        if (node) {
          opts.onHoverNode?.({ node, x: e.point.x, y: e.point.y })
        }
      })

      map.on('click', 'mh-nodes-dot', (e) => {
        const feature = e.features?.[0]
        const id = typeof feature?.properties?.id === 'string' ? feature.properties.id : null
        if (id) {
          opts.onSelectNode?.(id)
        }
      })

      if (typeof ResizeObserver !== 'undefined') {
        const ro = new ResizeObserver(() => {
          if (!this.destroyed) this.map?.resize()
        })
        ro.observe(opts.container)
        this.resizeObserver = ro
      }
    } catch {
      opts.onBasemapError?.()
    }
  }

  /** Mutate theme in-place with ZERO setStyle() reload. */
  setTheme(theme: GlobeThemeMode): void {
    this.currentTheme = theme
    const map = this.map
    if (!map || this.destroyed || !this.loaded) return
    const t = getGlobeTokens(theme)
    const [op0, op1, op2] = t.borderOpacity
    const coastOpacity = theme === 'dark' ? 0.82 : 0.85

    map.setSky(buildSkySpec(t))
    this.tryPaint('background', 'background-color', t.ocean)
    this.tryPaint('mh-graticule', 'line-color', t.graticule)
    this.tryPaint('land-low', 'fill-color', t.land)
    this.tryPaint('land-high', 'fill-color', t.land)
    this.tryPaint('coast-low', 'line-color', t.coast)
    this.tryPaint('coast-low', 'line-opacity', coastOpacity)
    this.tryPaint('coast-high', 'line-color', t.coast)
    this.tryPaint('coast-high', 'line-opacity', coastOpacity)
    this.tryPaint('admin2-other', 'line-color', t.border)
    this.tryPaint('admin2-other', 'line-opacity', ['interpolate', ['linear'], ['zoom'], 5.5, 0, 6.5, op2])
    this.tryPaint('admin2-pref-chn', 'line-color', t.border)
    this.tryPaint('admin1', 'line-color', t.border)
    this.tryPaint('admin1', 'line-opacity', ['interpolate', ['linear'], ['zoom'], 2, 0, 3, op1])
    this.tryPaint('admin0-intl', 'line-color', t.border)
    this.tryPaint('admin0-intl', 'line-opacity', op0)
    this.tryPaint('admin0-disputed', 'line-color', t.border)
    this.tryPaint('admin0-disputed', 'line-opacity', op0)
    this.tryPaint('label-admin1', 'text-color', t.labelMuted)
    this.tryPaint('label-admin1', 'text-halo-color', t.labelHalo)
    this.tryPaint('label-admin0', 'text-color', t.labelSecondary)
    this.tryPaint('label-admin0', 'text-halo-color', t.labelHalo)

    this.tryPaint('mh-arcs-direct', 'line-color', t.direct)
    this.tryPaint('mh-arcs-tunnel', 'line-color', t.tunnel)
    this.tryPaint('mh-arcs-relay', 'line-color', t.relay)
    this.tryPaint('mh-arcs-derp', 'line-color', t.derp)
    this.tryPaint('mh-arcs-stalled', 'line-color', t.stalled)

    this.tryPaint('mh-nodes-halo', 'circle-color', buildNodeColorExpr(t))
    this.tryPaint('mh-nodes-selected', 'circle-stroke-color', t.focusRing)
    this.tryPaint('mh-nodes-dot', 'circle-color', buildNodeColorExpr(t))
    this.tryPaint('mh-nodes-dot', 'circle-stroke-color', [
      'case',
      ['==', ['get', 'isSelf'], true],
      t.selfRing,
      t.nodeStroke,
    ])
    this.tryPaint('mh-nodes-labels', 'text-color', t.labelPrimary)
    this.tryPaint('mh-nodes-labels', 'text-halo-color', t.labelHalo)
  }

  /** Mutate basemap label language in-place. */
  setLang(lang: GlobeLang): void {
    this.currentLang = lang
    const map = this.map
    if (!map || this.destroyed || !this.loaded) return
    if (map.getLayer('label-admin0')) {
      map.setLayoutProperty('label-admin0', 'text-field', buildAdmin0TextField(lang))
    }
    if (map.getLayer('label-admin1')) {
      map.setLayoutProperty('label-admin1', 'text-field', buildSubLabelTextField(lang))
    }
  }

  /** Push updated nodes and great-circle links into GeoJSON sources. */
  setData(
    nodes: ReadonlyArray<GlobeNode>,
    arcs: ReadonlyArray<GlobeArc>,
    selectedId: string | null = null,
  ): void {
    if (this.destroyed) return
    if (!this.loaded) {
      this.pendingData = { nodes, arcs, selectedId }
      return
    }
    this.applyData(nodes, arcs, selectedId)
  }

  zoomIn(): void {
    this.map?.zoomIn({ duration: 240 })
  }

  zoomOut(): void {
    this.map?.zoomOut({ duration: 240 })
  }

  resetView(): void {
    const coords = Array.from(this.nodeIndex.values()).filter(
      (n) => typeof n.lat === 'number' && typeof n.lon === 'number',
    )
    if (coords.length > 0) {
      const sumLon = coords.reduce((acc, n) => acc + (n.lon as number), 0)
      const sumLat = coords.reduce((acc, n) => acc + (n.lat as number), 0)
      this.map?.easeTo({
        center: [sumLon / coords.length, Math.max(-60, Math.min(60, sumLat / coords.length))],
        zoom: coords.length === 1 ? 3.2 : 1.75,
        duration: 420,
      })
      return
    }
    this.map?.easeTo({ center: [108, 28], zoom: 1.55, duration: 420 })
  }

  focusNode(nodeId: string): void {
    const node = this.nodeIndex.get(nodeId)
    if (!node || typeof node.lat !== 'number' || typeof node.lon !== 'number') return
    this.map?.easeTo({
      center: [node.lon, node.lat],
      zoom: Math.max(this.map.getZoom(), 3.2),
      duration: 480,
    })
  }

  resize(): void {
    if (!this.destroyed) this.map?.resize()
  }

  destroy(): void {
    if (this.destroyed) return
    this.destroyed = true
    this.resizeObserver?.disconnect()
    this.resizeObserver = null
    this.nodeIndex.clear()
    this.pendingData = null
    this.map?.remove()
    this.map = null
  }

  private tryPaint(layerId: string, prop: string, value: unknown): void {
    const map = this.map
    if (!map || !map.getLayer(layerId)) return
    map.setPaintProperty(layerId, prop, value as never)
  }

  private applyData(
    nodes: ReadonlyArray<GlobeNode>,
    arcs: ReadonlyArray<GlobeArc>,
    selectedId: string | null,
  ): void {
    const map = this.map
    if (!map || this.destroyed) return

    this.nodeIndex.clear()
    const geoNodes: SimpleFeatureCollection['features'] = []
    for (const node of nodes) {
      this.nodeIndex.set(node.id, node)
      if (
        typeof node.lat !== 'number' ||
        typeof node.lon !== 'number' ||
        !Number.isFinite(node.lat) ||
        !Number.isFinite(node.lon)
      ) {
        continue
      }
      geoNodes.push({
        type: 'Feature',
        geometry: { type: 'Point', coordinates: [node.lon, node.lat] },
        properties: {
          id: node.id,
          name: node.name,
          presence: node.presence,
          isSelf: Boolean(node.isSelf),
          isManagement: Boolean(node.isManagement),
          selected: selectedId === node.id,
        },
      })
    }

    const geoArcs: SimpleFeatureCollection['features'] = []
    for (const arc of arcs) {
      const src = this.nodeIndex.get(arc.sourceId)
      const dst = this.nodeIndex.get(arc.targetId)
      if (
        !src ||
        !dst ||
        typeof src.lat !== 'number' ||
        typeof src.lon !== 'number' ||
        typeof dst.lat !== 'number' ||
        typeof dst.lon !== 'number'
      ) {
        continue
      }
      const isSelectedLink =
        selectedId !== null && (arc.sourceId === selectedId || arc.targetId === selectedId)
      geoArcs.push({
        type: 'Feature',
        geometry: {
          type: 'LineString',
          coordinates: sampleGreatCircle(src.lon, src.lat, dst.lon, dst.lat, 32),
        },
        properties: {
          id: arc.id,
          carrier: arc.carrier,
          stalled: Boolean(arc.stalled),
          active: Boolean(arc.active || isSelectedLink),
          latencyMs: arc.latencyMs ?? null,
        },
      })
    }

    const nodeSource = map.getSource(NODES_SOURCE_ID) as GeoJSONSource | undefined
    nodeSource?.setData({
      type: 'FeatureCollection',
      features: geoNodes,
    } as unknown as GeoJsonData)

    const arcSource = map.getSource(ARCS_SOURCE_ID) as GeoJSONSource | undefined
    arcSource?.setData({
      type: 'FeatureCollection',
      features: geoArcs,
    } as unknown as GeoJsonData)

    if (!this.hasFittedOnce && geoNodes.length > 0) {
      this.hasFittedOnce = true
      this.resetView()
    }
  }
}
