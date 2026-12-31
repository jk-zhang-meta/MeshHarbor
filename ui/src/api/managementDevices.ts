// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { api } from '@/api/client'

export type DeviceTier = 'management' | 'standard' | 'invited'

export interface ManagementDeviceItem {
  id: string
  name: string
  display_name?: string
  os?: string
  is_online?: boolean
  is_management_device: boolean
  is_pinned?: boolean
  tier: DeviceTier
}

export interface ManagementDevicesResponse {
  management_device_ids: string[]
  pinned_device_ids?: string[]
  revision: number
  devices: ManagementDeviceItem[]
}

const tenantMutationQueues = new Map<string, Promise<void>>()
let managementReadEpoch = 0

/** Monotonic epoch incremented on every management-device write across ALL UI
 *  surfaces so stale in-flight reads anywhere in the app are discarded. */
export function getManagementReadEpoch(): number {
  return managementReadEpoch
}

export function bumpManagementReadEpoch(): number {
  managementReadEpoch += 1
  return managementReadEpoch
}

/**
 * Serialize management-device read-modify-write mutations per tenant across
 * ALL UI entry points (AgentsSection quick menu, ManagementDevicesPanel drawer,
 * ManagementDevicesView, OrganizationPanel) so concurrent toggles never submit
 * overlapping full-set PUTs or overwrite each other.
 */
export function runSerializedManagementMutation<T>(
  tenantId: string,
  task: () => Promise<T>,
): Promise<T> {
  const prev = tenantMutationQueues.get(tenantId) ?? Promise.resolve()
  const next = prev.catch(() => {}).then(task)
  const tail = next.then(
    () => undefined,
    () => undefined,
  )
  tenantMutationQueues.set(tenantId, tail)
  void tail.finally(() => {
    if (tenantMutationQueues.get(tenantId) === tail) {
      tenantMutationQueues.delete(tenantId)
    }
  })
  return next
}

export function managementDevicesPath(tenantId: string): string {
  return `/tenant/${encodeURIComponent(tenantId)}/management-devices`
}

export function getManagementDevices(tenantId: string): Promise<ManagementDevicesResponse> {
  return api.get<ManagementDevicesResponse>(managementDevicesPath(tenantId))
}

export function putManagementDevices(
  tenantId: string,
  deviceIds: string[],
): Promise<ManagementDevicesResponse> {
  return api.put<ManagementDevicesResponse>(managementDevicesPath(tenantId), {
    device_ids: deviceIds,
  })
}

/**
 * Derive the 3-tier classification (`management` | `standard` | `invited`) from
 * a device row or management-device item, honoring explicit `device_tier` / `tier`
 * when present and falling back cleanly to `is_management_device` / `invite` / `is_shared`.
 */
export function resolveDeviceTier(row: {
  device_tier?: DeviceTier | null
  tier?: DeviceTier | null
  is_management_device?: boolean | null
  invite?: unknown
  is_shared?: boolean | null
}): DeviceTier {
  const explicit = row.device_tier ?? row.tier
  if (explicit === 'management' || explicit === 'standard' || explicit === 'invited') {
    return explicit
  }
  if (row.is_management_device) return 'management'
  if (row.invite || row.is_shared) return 'invited'
  return 'standard'
}
