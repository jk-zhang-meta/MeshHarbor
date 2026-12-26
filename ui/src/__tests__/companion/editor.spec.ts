// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const HERE = dirname(fileURLToPath(import.meta.url))
const DESKTOP = join(HERE, '..', '..', '..', '..', 'agents', 'meshharbor-desktop')

/**
 * Route-B Desktop packaging contract: verifies `tauri.conf.json` bundles the
 * shared Vue 3 `dist-desktop` build with lazy `"windows": []` startup, strict
 * zero-iframe CSP (`frame-src 'none'`), and that the shared edit-list fixture
 * stays valid for the Rust media editor commands (`editor.rs`).
 */
describe('Desktop Route-B Tauri configuration & media edit fixture', () => {
  it('points frontendDist to ../../ui/dist-desktop with lazy windows and zero-iframe CSP', () => {
    const conf = JSON.parse(readFileSync(join(DESKTOP, 'tauri.conf.json'), 'utf8'))
    expect(conf.build.frontendDist).toBe('../../ui/dist-desktop')
    expect(conf.app.windows).toEqual([])
    expect(conf.app.security.csp).toContain("frame-src 'none'")
    expect(conf.app.security.csp).toContain("object-src 'none'")
  })

  it('keeps the shared Rust media editor fixture schema intact', () => {
    const fixture = JSON.parse(
      readFileSync(join(DESKTOP, 'tests', 'fixtures', 'edit-list.json'), 'utf8'),
    )
    expect(fixture.version).toBe(1)
    expect(Array.isArray(fixture.segments)).toBe(true)
    expect(fixture.segments.length).toBeGreaterThan(0)
  })
})
