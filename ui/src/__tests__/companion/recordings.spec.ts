// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const HERE = dirname(fileURLToPath(import.meta.url))
const DESKTOP = join(HERE, '..', '..', '..', '..', 'agents', 'meshharbor-desktop')

/**
 * Route-B Desktop legacy cleanup contract:
 * - Legacy vanilla SPA files (`src/front/app.js`, `tunnels.js`, `vpn.js`, etc.) are removed.
 * - Standalone always-on-top consent & viewing panel assets remain intact for `panels.rs`.
 * - Rust `main.rs` no longer registers legacy `cmd_tunnels_view`, `cmd_route_*`,
 *   `cmd_open_account`, or `cmd_open_meshharbor` popup commands.
 */
describe('Desktop Route-B legacy SPA removal & overlay panel preservation', () => {
  it('removes legacy vanilla SPA files while keeping standalone consent/viewing panels', () => {
    const front = join(DESKTOP, 'src', 'front')
    for (const removed of ['app.js', 'tunnels.js', 'vpn.js', 'account.js', 'index.html']) {
      expect(existsSync(join(front, removed))).toBe(false)
    }
    for (const kept of [
      'panel-consent.html',
      'panel-consent.js',
      'panel-viewing.html',
      'panel-viewing.js',
      'i18n.js',
      'styles.css',
    ]) {
      expect(existsSync(join(front, kept))).toBe(true)
    }
  })

  it('removes legacy Routes and popup account/web IPC registrations from main.rs', () => {
    const mainRs = readFileSync(join(DESKTOP, 'src', 'main.rs'), 'utf8')
    expect(mainRs).not.toContain('commands::cmd_tunnels_view')
    expect(mainRs).not.toContain('commands::cmd_route_add')
    expect(mainRs).not.toContain('commands::cmd_open_account')
    expect(mainRs).not.toContain('commands::cmd_open_meshharbor')
    expect(mainRs).toContain('native_viewer::cmd_launch_native_viewer')
    expect(mainRs).toContain('event_stream::cmd_event_hub_subscribe')
  })
})
