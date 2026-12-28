// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { Badge, ToastProvider } from '@/design-system'
import { I18nProvider } from '@/lib/i18n'
import { ThemeProvider } from '@/lib/theme'
import { mockDesktopApi } from '@/platform/mockAdapter'
import GameBoostPage from '@/features/game-boost/GameBoostPage'
import GpuPage from '@/features/gpu/GpuPage'

const SRC_ROOT = resolve(__dirname, '../src')

function walkTsxFiles(dir: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry)
    const st = statSync(full)
    if (st.isDirectory()) out.push(...walkTsxFiles(full))
    else if (entry.endsWith('.tsx')) out.push(full)
  }
  return out
}

function renderWithProviders(ui: React.ReactElement) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  })
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <I18nProvider initialLocale="en">
          <ToastProvider>{ui}</ToastProvider>
        </I18nProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  )
}

const VALID_TINY_JPEG_DATA_URL = 'data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//'
const VALID_TINY_PNG_DATA_URL =
  'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII='

describe('UI polish regression guards', () => {
  afterEach(() => {
    cleanup()
    vi.restoreAllMocks()
  })

  it('never places CSS truncate directly on flex/inline-flex containers across desktop-ui/src', () => {
    const files = walkTsxFiles(SRC_ROOT)
    const offenders: string[] = []
    const classNameRe = /className="([^"]*)"/g

    for (const file of files) {
      const src = readFileSync(file, 'utf8')
      let match: RegExpExecArray | null
      while ((match = classNameRe.exec(src)) !== null) {
        const cls = match[1] ?? ''
        // `flex-1` / `flex-col` are not display:flex by themselves; check exact `flex` or `inline-flex`
        const tokens = cls.split(/\s+/)
        const hasFlexDisplay = tokens.some(
          (t) => t === 'flex' || t === 'inline-flex' || /(?:^|:)(?:inline-)?flex$/.test(t),
        )
        const hasTruncate = tokens.includes('truncate')
        if (hasFlexDisplay && hasTruncate) {
          const line = src.slice(0, match.index).split('\n').length
          offenders.push(`${file.slice(SRC_ROOT.length + 1)}:${line} (${cls})`)
        }
      }
    }

    expect(offenders).toEqual([])
  })

  it('Badge safely ellipsizes inside a child span instead of clipping on the inline-flex root', () => {
    const { container } = render(
      <div>
        <Badge truncate className="max-w-[200px] shrink-0" title="jingkunzhang">
          jingkunzhang
        </Badge>
        <Badge className="max-w-[220px] shrink-0 truncate" title="systemd:cwsh-12">
          systemd:cwsh-12
        </Badge>
      </div>,
    )

    const outerBadges = container.querySelectorAll(':scope > div > span')
    expect(outerBadges).toHaveLength(2)

    for (const badge of outerBadges) {
      const outerTokens = badge.className.split(/\s+/)
      expect(outerTokens).toContain('inline-flex')
      expect(outerTokens).toContain('overflow-hidden')
      expect(outerTokens).not.toContain('truncate')

      const inner = badge.querySelector(':scope > span')
      expect(inner).not.toBeNull()
      expect(inner!.className).toContain('truncate')
      expect(inner!.className).toContain('min-w-0')
    }
  })

  it('GameBoostPage renders generous cover-banner cards and wires safe Scheme A preset covers', async () => {
    vi.spyOn(mockDesktopApi.gameBoost, 'getConfig').mockResolvedValue({
      enabled: false,
      active_preset_id: 'dota2',
      region: 'jp',
      udp_passthrough: true,
      bypass_fake_ip: true,
      custom_processes: [],
      custom_cidrs: [],
      presets: [],
      available_entries: [],
      available_exits: [],
      telemetry: null,
    })
    vi.spyOn(mockDesktopApi.gameBoost, 'scanLocalGames').mockResolvedValue({
      supported: true,
      os: 'windows',
      games: [
        {
          id: 'dota2',
          preset_id: 'dota2',
          name: 'Dota 2',
          source: 'steam',
          steam_app_id: '570',
          install_dir: 'C:\\Steam\\dota 2 beta',
          processes: ['dota2.exe'],
          cover_data_url: VALID_TINY_JPEG_DATA_URL,
        },
      ],
      preset_covers: {
        cs2: VALID_TINY_PNG_DATA_URL,
        pubg: 'https://cdn.evil.example/pubg.jpg',
        apex: 'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=',
      },
    })

    renderWithProviders(<GameBoostPage />)

    await waitFor(() => {
      expect(screen.getByTestId('local-game-art-dota2')).toHaveAttribute('data-has-cover', 'true')
    })

    // Generous card tracks for both sections
    expect(screen.getByTestId('game-boost-local-games-grid').className).toContain('280px')
    expect(screen.getByTestId('game-boost-presets-grid').className).toContain('250px')

    // Installed game cover flows into matching curated preset card
    expect(screen.getByTestId('game-preset-art-dota2')).toHaveAttribute('data-has-cover', 'true')
    // Uninstalled preset receives cached Steam cover from `preset_covers`
    expect(screen.getByTestId('game-preset-art-cs2')).toHaveAttribute('data-has-cover', 'true')
    // External HTTPS and SVG data URLs are strictly blocked under Scheme A
    expect(screen.getByTestId('game-preset-art-pubg')).toHaveAttribute('data-has-cover', 'false')
    expect(screen.getByTestId('game-preset-art-apex')).toHaveAttribute('data-has-cover', 'false')
  })

  it('GpuPage renders full user and container badges without cramped 96px/100px flex clipping', async () => {
    vi.spyOn(mockDesktopApi.gpu, 'getFleet').mockResolvedValue({
      server_time_ms: Date.now(),
      summary: {
        hosts_total: 1,
        hosts_online: 1,
        gpus_total: 1,
        gpus_free: 0,
        gpus_busy: 1,
        gpus_held_idle: 0,
        gpus_fault: 0,
      },
      hosts: [
        {
          agent_id: 'host-1',
          name: 'gpu-node-01',
          display_name: 'gpu-node-01',
          os: 'Ubuntu 24.04',
          source: 'org',
          is_online: true,
          freshness: 'fresh',
          status: 'ok',
          interval_ms: 3000,
          free_count: 0,
          busy_count: 1,
          held_idle_count: 0,
          total_count: 1,
          gpus: [
            {
              uuid: 'GPU-0001',
              idx: 0,
              name: 'NVIDIA GeForce RTX 4090',
              state: 'busy',
              mem_used_mb: 16384,
              mem_total_mb: 24576,
              util_pct: 92,
              temp_c: 68,
              power_w: 320,
              power_limit_w: 450,
              procs_state: 'ok',
              procs: [
                {
                  pid: 1234567,
                  user: 'jingkunzhang',
                  container: 'systemd:cwsh-12',
                  name: 'python3 train.py --epochs 100',
                  mem_mb: 16384,
                  sm_pct: 92,
                },
              ],
            },
          ],
        },
      ],
    })

    renderWithProviders(<GpuPage />)

    await waitFor(() => {
      expect(screen.getByTestId('gpu-proc-row')).toBeInTheDocument()
    })

    const userBadge = screen.getByTitle('jingkunzhang')
    const containerBadge = screen.getByTitle('systemd:cwsh-12')

    expect(userBadge.className).toContain('max-w-[200px]')
    expect(userBadge.className).not.toContain('max-w-[96px]')
    expect(userBadge.className.split(/\s+/)).not.toContain('truncate')
    expect(userBadge.querySelector('span')?.className).toContain('truncate')

    expect(containerBadge.className).toContain('max-w-[220px]')
    expect(containerBadge.className).not.toContain('max-w-[100px]')
    expect(containerBadge.className.split(/\s+/)).not.toContain('truncate')
    expect(containerBadge.querySelector('span')?.className).toContain('truncate')
  })
})
