// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import type { VpnGamePreset } from '@/platform/contracts'

export type GamePresetCategory = 'fps' | 'moba' | 'coop' | 'platform' | 'custom'

export interface CuratedGamePreset extends VpnGamePreset {
  readonly nameZh: string
  readonly shortTag: string
  readonly monogram: string
  readonly category: GamePresetCategory
  readonly icon: string
  /** Restrained Apple HIG accent hint (never loud rainbow pastel fills or external CDN imagery). */
  readonly tint: string
}

export const GAME_PRESET_CATEGORIES: ReadonlyArray<{
  readonly id: 'all' | GamePresetCategory
  readonly labelZh: string
  readonly labelEn: string
  readonly icon: string
}> = [
  { id: 'all', labelZh: '全部', labelEn: 'All', icon: '' },
  { id: 'fps', labelZh: 'FPS 射击', labelEn: 'FPS', icon: '' },
  { id: 'moba', labelZh: 'MOBA 竞技', labelEn: 'MOBA & Action', icon: '' },
  { id: 'coop', labelZh: '联机 / RPG', labelEn: 'Co-op & RPG', icon: '' },
  { id: 'platform', labelZh: '平台 / 语音', labelEn: 'Platforms & Voice', icon: '' },
  { id: 'custom', labelZh: '自定义', labelEn: 'Custom', icon: '' },
] as const

/**
 * Canonical 22 curated games + `custom` preset catalog.
 * IDs are mirrored 1:1 with Rust `builtin_game_boost_presets()`.
 */
export const CURATED_GAME_PRESETS: readonly CuratedGamePreset[] = [
  // FPS / 射击 (9)
  {
    id: 'cs2',
    name: 'Counter-Strike 2',
    nameZh: 'CS2',
    shortTag: 'FPS · Valve',
    monogram: 'CS2',
    category: 'fps',
    icon: 'mdi-crosshairs-gps',
    tint: '#FF9500',
    processes: ['cs2.exe', 'cs2'],
    bypass_domains: ['steampowered.com', 'steamserver.net'],
  },
  {
    id: 'valorant',
    name: 'Valorant',
    nameZh: '无畏契约',
    shortTag: 'FPS · Riot',
    monogram: 'VAL',
    category: 'fps',
    icon: 'mdi-target-variant',
    tint: '#FF3B30',
    processes: ['VALORANT-Win64-Shipping.exe', 'VALORANT.exe'],
    bypass_domains: ['riotgames.com', 'pvp.net'],
  },
  {
    id: 'apex',
    name: 'Apex Legends',
    nameZh: 'Apex 英雄',
    shortTag: 'FPS · EA',
    monogram: 'APX',
    category: 'fps',
    icon: 'mdi-shield-sword-outline',
    tint: '#D70015',
    processes: ['r5apex.exe', 'r5apex_dx12.exe'],
    bypass_domains: ['ea.com', 'respawn.com'],
  },
  {
    id: 'pubg',
    name: 'PUBG: Battlegrounds',
    nameZh: '绝地求生',
    shortTag: 'FPS · Krafton',
    monogram: 'PUBG',
    category: 'fps',
    icon: 'mdi-parachute',
    tint: '#8E8E93',
    processes: ['TslGame.exe'],
    bypass_domains: ['pubg.com', 'krafton.com'],
  },
  {
    id: 'delta_force',
    name: 'Delta Force',
    nameZh: '三角洲行动',
    shortTag: 'FPS · Tactical',
    monogram: 'DF',
    category: 'fps',
    icon: 'mdi-triangle-outline',
    tint: '#30B0C7',
    processes: ['DeltaForceClient-Win64-Shipping.exe', 'DFM.exe'],
    bypass_domains: ['playdeltaforce.com'],
  },
  {
    id: 'cod',
    name: 'Call of Duty',
    nameZh: '使命召唤',
    shortTag: 'FPS · Activision',
    monogram: 'COD',
    category: 'fps',
    icon: 'mdi-crosshairs',
    tint: '#34C759',
    processes: ['cod.exe', 'ModernWarfare.exe', 'BlackOps6.exe'],
    bypass_domains: ['callofduty.com', 'activision.com', 'battle.net'],
  },
  {
    id: 'overwatch',
    name: 'Overwatch 2',
    nameZh: '守望先锋 2',
    shortTag: 'FPS · Blizzard',
    monogram: 'OW2',
    category: 'fps',
    icon: 'mdi-radar',
    tint: '#FF9F0A',
    processes: ['Overwatch.exe'],
    bypass_domains: ['battle.net', 'blizzard.com'],
  },
  {
    id: 'tarkov',
    name: 'Escape from Tarkov',
    nameZh: '逃离塔科夫',
    shortTag: 'FPS · Extraction',
    monogram: 'EFT',
    category: 'fps',
    icon: 'mdi-compass-rose',
    tint: '#8E8E93',
    processes: ['EscapeFromTarkov.exe', 'BsgLauncher.exe'],
    bypass_domains: ['escapefromtarkov.com'],
  },
  {
    id: 'r6s',
    name: 'Rainbow Six Siege',
    nameZh: '彩虹六号：围攻',
    shortTag: 'FPS · Ubisoft',
    monogram: 'R6',
    category: 'fps',
    icon: 'mdi-security',
    tint: '#007AFF',
    processes: ['RainbowSix.exe', 'RainbowSix_BE.exe', 'RainbowSix_Vulkan.exe'],
    bypass_domains: ['ubisoft.com', 'ubi.com'],
  },

  // MOBA / 动作竞技 (4)
  {
    id: 'lol',
    name: 'League of Legends',
    nameZh: '英雄联盟',
    shortTag: 'MOBA · Riot',
    monogram: 'LoL',
    category: 'moba',
    icon: 'mdi-sword-cross',
    tint: '#0A84FF',
    processes: ['League of Legends.exe', 'LeagueClientUx.exe'],
    bypass_domains: ['riotgames.com', 'leagueoflegends.com'],
  },
  {
    id: 'dota2',
    name: 'Dota 2',
    nameZh: 'Dota 2',
    shortTag: 'MOBA · Valve',
    monogram: 'D2',
    category: 'moba',
    icon: 'mdi-shield-star-outline',
    tint: '#FF453A',
    processes: ['dota2.exe', 'dota2'],
    bypass_domains: ['steampowered.com', 'dota2.com'],
  },
  {
    id: 'naraka',
    name: 'Naraka: Bladepoint',
    nameZh: '永劫无间',
    shortTag: 'Action · 24 Ent',
    monogram: 'NRK',
    category: 'moba',
    icon: 'mdi-fencing',
    tint: '#FF375F',
    processes: ['NarakaBladepoint.exe'],
    bypass_domains: ['narakathegame.com'],
  },
  {
    id: 'marvel_rivals',
    name: 'Marvel Rivals',
    nameZh: '漫威争锋',
    shortTag: 'Hero · 6v6',
    monogram: 'MR',
    category: 'moba',
    icon: 'mdi-flash-outline',
    tint: '#5856D6',
    processes: ['Marvel-Win64-Shipping.exe', 'MarvelRivals_Launcher.exe'],
    bypass_domains: ['marvelrivals.com'],
  },

  // 联机 / 沙盒 / RPG (5)
  {
    id: 'mhwilds',
    name: 'Monster Hunter Wilds',
    nameZh: '怪物猎人：荒野',
    shortTag: 'Co-op · Capcom',
    monogram: 'MHW',
    category: 'coop',
    icon: 'mdi-paw',
    tint: '#30D158',
    processes: ['MonsterHunterWilds.exe'],
    bypass_domains: ['capcom.com'],
  },
  {
    id: 'helldivers2',
    name: 'Helldivers 2',
    nameZh: '绝地潜兵 2',
    shortTag: 'Co-op · Arrowhead',
    monogram: 'HD2',
    category: 'coop',
    icon: 'mdi-rocket-launch-outline',
    tint: '#FF9F0A',
    processes: ['helldivers2.exe'],
    bypass_domains: ['playstation.com', 'steampowered.com'],
  },
  {
    id: 'poe2',
    name: 'Path of Exile 2',
    nameZh: '流放之路 2',
    shortTag: 'ARPG · GGG',
    monogram: 'PoE',
    category: 'coop',
    icon: 'mdi-diamond-stone',
    tint: '#8E8E93',
    processes: ['PathOfExileSteam.exe', 'PathOfExile.exe', 'PathOfExile_x64.exe'],
    bypass_domains: ['pathofexile.com'],
  },
  {
    id: 'gta_online',
    name: 'GTA Online',
    nameZh: 'GTA Online',
    shortTag: 'Online · Rockstar',
    monogram: 'GTA',
    category: 'coop',
    icon: 'mdi-car-sports',
    tint: '#248A3D',
    processes: ['GTA5.exe', 'GTA5_Enhanced.exe', 'PlayGTAV.exe'],
    bypass_domains: ['rockstargames.com'],
  },
  {
    id: 'minecraft',
    name: 'Minecraft',
    nameZh: '我的世界',
    shortTag: 'Sandbox · Mojang',
    monogram: 'MC',
    category: 'coop',
    icon: 'mdi-cube-outline',
    tint: '#34C759',
    processes: ['javaw.exe', 'Minecraft.Windows.exe'],
    bypass_domains: ['minecraft.net', 'mojang.com'],
  },

  // 平台 / 语音 (4)
  {
    id: 'steam',
    name: 'Steam',
    nameZh: 'Steam 平台',
    shortTag: 'Platform',
    monogram: 'STM',
    category: 'platform',
    icon: 'mdi-steam',
    tint: '#007AFF',
    processes: ['steam.exe', 'steam_osx', 'steamwebhelper.exe'],
    bypass_domains: ['steampowered.com', 'steamcommunity.com', 'steamcontent.com'],
  },
  {
    id: 'epic',
    name: 'Epic Games',
    nameZh: 'Epic Games',
    shortTag: 'Platform',
    monogram: 'EPC',
    category: 'platform',
    icon: 'mdi-gamepad-square-outline',
    tint: '#6E6E73',
    processes: ['EpicGamesLauncher.exe'],
    bypass_domains: ['epicgames.com', 'unrealengine.com'],
  },
  {
    id: 'battlenet',
    name: 'Battle.net',
    nameZh: '战网客户端',
    shortTag: 'Platform · Blizzard',
    monogram: 'BN',
    category: 'platform',
    icon: 'mdi-orbit',
    tint: '#0A84FF',
    processes: ['Battle.net.exe', 'Agent.exe'],
    bypass_domains: ['battle.net', 'blizzard.com'],
  },
  {
    id: 'discord',
    name: 'Discord Voice',
    nameZh: 'Discord 语音',
    shortTag: 'Voice · UDP',
    monogram: 'DC',
    category: 'platform',
    icon: 'mdi-headset',
    tint: '#5856D6',
    processes: ['Discord.exe', 'Discord'],
    bypass_domains: ['discord.gg', 'discord.media', 'discord.com'],
  },

  // 自定义 (1)
  {
    id: 'custom',
    name: 'Custom Game',
    nameZh: '自定义游戏',
    shortTag: 'Custom .exe / CIDR',
    monogram: '+',
    category: 'custom',
    icon: 'mdi-tune-variant',
    tint: '#8E8E93',
    processes: [],
    bypass_domains: [],
  },
] as const

const PRESET_INDEX = new Map<string, CuratedGamePreset>(
  CURATED_GAME_PRESETS.map((p) => [p.id, p]),
)

/**
 * Built-in preset IDs recognized by MeshHarbor 8.5.x daemons (`builtin_game_boost_presets()`).
 * Newer daemons advertise their expanded list via `config.presets`; when talking to an older
 * daemon or before a host upgrades, curated games outside the advertised set fall back cleanly
 * to `active_preset_id: 'custom'` with their canonical processes merged into `custom_processes`.
 */
export const LEGACY_BACKEND_GAME_PRESET_IDS: ReadonlySet<string> = new Set([
  'cs2',
  'valorant',
  'apex',
  'lol',
  'steam',
  'overwatch',
  'discord',
  'epic',
  'custom',
])

export function findCuratedGamePreset(id?: string | null): CuratedGamePreset | undefined {
  if (!id) return undefined
  return PRESET_INDEX.get(id.trim().toLowerCase())
}

/**
 * Resolve a UI-selected curated preset ID into a backend-accepted `(active_preset_id, custom_processes)`
 * pair so every game in the 22-game library can always be enabled & saved without backend rejection.
 */
export function resolveBackendGameBoostSelection(
  selectedPresetId: string | undefined | null,
  customProcesses: readonly string[],
  backendAdvertisedPresets?: readonly VpnGamePreset[] | null,
): { active_preset_id: string; custom_processes: string[]; mappedToCustom: boolean } {
  const cleanId = (selectedPresetId ?? 'custom').trim().toLowerCase() || 'custom'
  const supported =
    Array.isArray(backendAdvertisedPresets) && backendAdvertisedPresets.length > 0
      ? new Set([
          'custom',
          ...backendAdvertisedPresets
            .map((p) => (typeof p?.id === 'string' ? p.id.trim().toLowerCase() : ''))
            .filter(Boolean),
        ])
      : LEGACY_BACKEND_GAME_PRESET_IDS

  const normalizedCustom = customProcesses.map((s) => s.trim()).filter(Boolean)
  if (supported.has(cleanId)) {
    return {
      active_preset_id: cleanId,
      custom_processes: normalizedCustom,
      mappedToCustom: false,
    }
  }

  const curated = findCuratedGamePreset(cleanId)
  const merged = [...normalizedCustom]
  const seen = new Set(merged.map((s) => s.toLowerCase()))
  for (const proc of curated?.processes ?? []) {
    const clean = proc.trim()
    if (clean && !seen.has(clean.toLowerCase())) {
      merged.push(clean)
      seen.add(clean.toLowerCase())
    }
  }
  return {
    active_preset_id: 'custom',
    custom_processes: merged,
    mappedToCustom: true,
  }
}

/**
 * When an older daemon echoes `active_preset_id: 'custom'` back for a curated game whose
 * processes were merged into `custom_processes`, infer the matching curated preset if unambiguous.
 */
export function inferCuratedPresetFromProcesses(
  activePresetId: string | undefined | null,
  customProcesses: readonly string[] | undefined | null,
  preferredId?: string | null,
): string {
  const cleanId = (activePresetId ?? '').trim().toLowerCase()
  if (cleanId && cleanId !== 'custom') return cleanId
  const procSet = new Set((customProcesses ?? []).map((p) => p.trim().toLowerCase()).filter(Boolean))
  if (procSet.size === 0) return cleanId || 'custom'
  if (preferredId) {
    const pref = findCuratedGamePreset(preferredId)
    if (
      pref &&
      pref.id !== 'custom' &&
      pref.processes.length > 0 &&
      pref.processes.every((p) => procSet.has(p.toLowerCase()))
    ) {
      return pref.id
    }
  }
  for (const curated of CURATED_GAME_PRESETS) {
    if (curated.id === 'custom' || curated.processes.length === 0) continue
    if (
      curated.processes.length === procSet.size &&
      curated.processes.every((p) => procSet.has(p.toLowerCase()))
    ) {
      return curated.id
    }
  }
  return cleanId || 'custom'
}

/**
 * Derive a clean 2-3 character typographic monogram for any arbitrary game title.
 */
export function buildGameMonogram(name?: string | null): string {
  const cleaned = (name ?? '').trim()
  if (!cleaned) return 'GM'
  const words = cleaned.replace(/[^A-Za-z0-9\s]+/g, ' ').trim().split(/\s+/).filter(Boolean)
  if (words.length >= 2) {
    return `${words[0][0] ?? ''}${words[1][0] ?? ''}`.toUpperCase()
  }
  if (words.length === 1) {
    return words[0].slice(0, 3).toUpperCase()
  }
  return cleaned.slice(0, 2)
}

/**
 * Merge backend-reported presets with the curated 22-game + custom catalog:
 * - Preserves backend process & bypass lists when supplied for a matching ID.
 * - Keeps curated localized names, categories, monograms, and restrained tints.
 * - Appends any extra backend-only custom presets cleanly under `custom`.
 */
export function mergeGameBoostPresets(backendPresets?: readonly VpnGamePreset[] | null): CuratedGamePreset[] {
  const byId = new Map<string, VpnGamePreset>()
  for (const item of backendPresets ?? []) {
    if (item && typeof item.id === 'string' && item.id.trim()) {
      byId.set(item.id.trim().toLowerCase(), item)
    }
  }
  const merged: CuratedGamePreset[] = CURATED_GAME_PRESETS.map((curated) => {
    const remote = byId.get(curated.id)
    if (!remote) return curated
    return {
      ...curated,
      processes:
        Array.isArray(remote.processes) && remote.processes.length > 0
          ? remote.processes
          : curated.processes,
      bypass_domains:
        Array.isArray(remote.bypass_domains) && remote.bypass_domains.length > 0
          ? remote.bypass_domains
          : curated.bypass_domains,
    }
  })
  for (const [id, remote] of byId.entries()) {
    if (PRESET_INDEX.has(id)) continue
    merged.push({
      id: remote.id,
      name: remote.name || remote.id,
      nameZh: remote.name || remote.id,
      shortTag: 'Custom',
      monogram: buildGameMonogram(remote.name || remote.id),
      category: 'custom',
      icon: 'mdi-tune-variant',
      tint: '#8E8E93',
      processes: Array.isArray(remote.processes) ? remote.processes : [],
      bypass_domains: Array.isArray(remote.bypass_domains) ? remote.bypass_domains : [],
    })
  }
  return merged
}
