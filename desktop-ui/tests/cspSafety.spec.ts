// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Permanent Tauri-2 CSP Safety Guard for MeshHarbor 9.0.0 Desktop UI.
 *
 * Root-cause regression guard: Tauri 2 hashes every inline `<style>` tag in
 * `index.html` into `style-src 'sha256-...'`, which disables `'unsafe-inline'`
 * for all dynamic attributes and third-party overlays. `index.html` MUST load
 * external `prepaint.css` and contain ZERO inline `<style>` blocks, and runtime
 * UI modules MUST NEVER inject `<style>` elements into `<head>`.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

const ROOT = resolve(__dirname, '..')

function walkTsFiles(dir: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry)
    const st = statSync(full)
    if (st.isDirectory()) {
      out.push(...walkTsFiles(full))
    } else if (/\.(ts|tsx)$/.test(entry)) {
      out.push(full)
    }
  }
  return out
}

describe('Tauri-2 CSP static safety', () => {
  it('index.html has zero inline <style> tags and links external prepaint.css', () => {
    const html = readFileSync(join(ROOT, 'index.html'), 'utf8')
    expect(html).not.toMatch(/<style[\s>]/i)
    expect(html).toMatch(/href=["'][^"']*prepaint\.css["']/i)
  })

  it('public/prepaint.css defines both light and dark anti-flash grounds', () => {
    const css = readFileSync(join(ROOT, 'public/prepaint.css'), 'utf8')
    expect(css).toContain('#f5f5f7')
    expect(css).toContain('#141416')
    expect(css).toContain('data-mh-theme')
  })

  it('source files never inject runtime <style> elements via createElement("style")', () => {
    const files = walkTsFiles(join(ROOT, 'src'))
    const offenders: string[] = []
    for (const file of files) {
      const src = readFileSync(file, 'utf8')
      if (/createElement\(\s*['"]style['"]\s*\)/.test(src)) {
        offenders.push(file)
      }
    }
    expect(offenders).toEqual([])
  })
})
