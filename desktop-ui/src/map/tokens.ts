// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//
// Visual design tokens for MeshHarbor 9.0 3D Globe & 2D Ring Topology:
// Apple Maps crisp Light palette, Deep-Space Dark palette, neutral TWN/HKG/MAC naming,
// and zero-external-glyph local system + CJK font stack.

export type GlobeThemeMode = 'light' | 'dark'
export type GlobeLang = 'zh-CN' | 'en'
export type CarrierKind = 'direct' | 'tunnel' | 'relay' | 'derp' | 'blocked'

export interface GlobeTokens {
  mode: GlobeThemeMode
  space: string
  ocean: string
  land: string
  coast: string
  border: string
  borderOpacity: readonly [number, number, number]
  graticule: string
  horizon: string
  labelPrimary: string
  labelSecondary: string
  labelMuted: string
  labelHalo: string
  online: string
  reconnecting: string
  direct: string
  tunnel: string
  relay: string
  derp: string
  stale: string
  offline: string
  blocked: string
  stalled: string
  selfRing: string
  focusRing: string
  nodeStroke: string
  hubFill: string
  hubRing: string
}

export const LIGHT_TOKENS: GlobeTokens = {
  mode: 'light',
  space: '#F5F5F7',
  ocean: '#D2E4F5',
  land: '#FFFFFF',
  coast: '#86A3C3',
  border: '#5A7189',
  borderOpacity: [0.64, 0.36, 0.2],
  graticule: 'rgba(90, 113, 137, 0.22)',
  horizon: '#B6D3EE',
  labelPrimary: '#1D1D1F',
  labelSecondary: '#4B5563',
  labelMuted: '#6E6E73',
  labelHalo: 'rgba(255, 255, 255, 0.94)',
  online: '#248A3D',
  reconnecting: '#007AFF',
  direct: '#0068A8',
  tunnel: '#007054',
  relay: '#9E5C00',
  derp: '#9B4A78',
  stale: '#B26800',
  offline: '#6E7785',
  blocked: '#6E7785',
  stalled: '#C43E00',
  selfRing: '#007AFF',
  focusRing: '#1D1D1F',
  nodeStroke: '#FFFFFF',
  hubFill: '#FFFFFF',
  hubRing: 'rgba(0, 122, 255, 0.22)',
}

export const DARK_TOKENS: GlobeTokens = {
  mode: 'dark',
  space: '#0B1018',
  ocean: '#0D1926',
  land: '#1B2E42',
  coast: '#3A6282',
  border: '#8FA3BF',
  borderOpacity: [0.58, 0.3, 0.16],
  graticule: 'rgba(143, 163, 191, 0.18)',
  horizon: '#2A7AB0',
  labelPrimary: '#E6EDF6',
  labelSecondary: '#A9B6C8',
  labelMuted: '#7F91A8',
  labelHalo: 'rgba(11, 16, 24, 0.92)',
  online: '#30D158',
  reconnecting: '#0A84FF',
  direct: '#56B4E9',
  tunnel: '#2BB58A',
  relay: '#E69F00',
  derp: '#D98CB8',
  stale: '#FF9F0A',
  offline: '#8C96A5',
  blocked: '#8C96A5',
  stalled: '#F0703A',
  selfRing: '#0A84FF',
  focusRing: '#FFFFFF',
  nodeStroke: '#0D1926',
  hubFill: '#1B2E42',
  hubRing: 'rgba(10, 132, 255, 0.28)',
}

export function getGlobeTokens(mode: GlobeThemeMode): GlobeTokens {
  return mode === 'dark' ? DARK_TOKENS : LIGHT_TOKENS
}

/** Local system + CJK font stack — zero external glyph PBF requests. */
export const MAPLIBRE_LOCAL_TEXT_FONT: string[] = [
  'PingFang SC',
  'Noto Sans CJK SC',
  'Microsoft YaHei',
  'SF Pro Text',
  'Noto Sans',
  'sans-serif',
]

/** Neutral naming overrides for TWN / HKG / MAC. */
export const REGION_NAME_OVERRIDES: Readonly<Record<string, { zh: string; en: string }>> = {
  TW: { zh: '台湾', en: 'Taiwan' },
  TWN: { zh: '台湾', en: 'Taiwan' },
  HK: { zh: '香港', en: 'Hong Kong' },
  HKG: { zh: '香港', en: 'Hong Kong' },
  MO: { zh: '澳门', en: 'Macau' },
  MAC: { zh: '澳门', en: 'Macau' },
}

export function formatNeutralRegionName(
  code: string | null | undefined,
  fallback: string,
  lang: GlobeLang,
): string {
  const key = (code ?? '').trim().toUpperCase()
  const hit = REGION_NAME_OVERRIDES[key]
  if (hit) return lang === 'zh-CN' ? hit.zh : hit.en
  return fallback
}

export const BOUNDARY_ATTRIBUTION: Readonly<Record<GlobeLang, string>> = {
  'zh-CN': '边界：Natural Earth；geoBoundaries（CC BY 4.0）',
  en: 'Boundaries: Natural Earth; geoBoundaries (CC BY 4.0)',
}

export interface CarrierVisualMeta {
  kind: Exclude<CarrierKind, 'blocked'>
  labelZh: string
  labelEn: string
  dashArray?: string
}

export const FILTERABLE_CARRIERS: ReadonlyArray<CarrierVisualMeta> = [
  { kind: 'direct', labelZh: '直连', labelEn: 'Direct' },
  { kind: 'tunnel', labelZh: '隧道', labelEn: 'Tunnel' },
  { kind: 'relay', labelZh: '中继', labelEn: 'Relay', dashArray: '5 3' },
  { kind: 'derp', labelZh: 'DERP', labelEn: 'DERP', dashArray: '2.5 2.5' },
]

export function getCarrierColor(tokens: GlobeTokens, carrier: CarrierKind): string {
  switch (carrier) {
    case 'direct':
      return tokens.direct
    case 'tunnel':
      return tokens.tunnel
    case 'relay':
      return tokens.relay
    case 'derp':
      return tokens.derp
    case 'blocked':
      return tokens.blocked
  }
}
