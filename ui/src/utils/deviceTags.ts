// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD

export const MAX_DEVICE_TAGS = 16
export const DEVICE_TAG_PATTERN = /^[a-z0-9_-]{1,24}$/
export const PRESET_DEVICE_TAGS = ['gpu', 'router', 'home', 'overseas'] as const

export type DeviceClass = 'desktop' | 'server' | 'router' | 'gpu' | 'mobile'
export const DEVICE_CLASSES: readonly DeviceClass[] = [
  'desktop',
  'server',
  'router',
  'gpu',
  'mobile',
] as const

export interface DeviceClassInput {
  os?: string | null
  tags?: string[] | null
  has_gpu?: boolean | null
  gpu_count?: number | null
  role?: string | null
  name?: string | null
}

/**
 * Deterministic device-class classification for Personal (Device Class x Feature)
 * and Super-Admin filtering. Never depends on account identity.
 */
export function classifyDeviceClass(dev: DeviceClassInput): DeviceClass {
  const tags = (dev.tags ?? []).map(normalizeDeviceTag)
  const os = (dev.os ?? '').toLowerCase()
  const role = (dev.role ?? '').toLowerCase()
  const name = (dev.name ?? '').toLowerCase()

  if (dev.has_gpu || (dev.gpu_count ?? 0) > 0 || tags.includes('gpu')) return 'gpu'
  if (tags.includes('router') || role.includes('router') || os.includes('openwrt') || name.includes('router')) {
    return 'router'
  }
  if (os.includes('ios') || os.includes('android') || tags.includes('mobile')) return 'mobile'
  if (os.includes('linux') && (tags.includes('server') || role.includes('server') || tags.includes('overseas'))) {
    return 'server'
  }
  return 'desktop'
}

export function normalizeDeviceTag(raw: string): string {
  return raw.trim().toLowerCase()
}

export function validateDeviceTags(rawTags: string[]): {
  valid: boolean
  tags: string[]
  error?: string
} {
  const seen = new Set<string>()
  const out: string[] = []
  for (const item of rawTags) {
    const tag = normalizeDeviceTag(item)
    if (!tag) continue
    if (!DEVICE_TAG_PATTERN.test(tag)) {
      return {
        valid: false,
        tags: [],
        error: `Invalid tag "${item}": use 1-24 lowercase letters, digits, "_" or "-"`,
      }
    }
    if (!seen.has(tag)) {
      seen.add(tag)
      out.push(tag)
    }
  }
  if (out.length > MAX_DEVICE_TAGS) {
    return {
      valid: false,
      tags: [],
      error: `At most ${MAX_DEVICE_TAGS} tags allowed per device`,
    }
  }
  return { valid: true, tags: out }
}
