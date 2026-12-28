// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

const INDEX_HTML_PATH = resolve(__dirname, '../../../index.html')
const PREPAINT_CSS_PATH = resolve(__dirname, '../../../public/prepaint.css')
const THEME_CSS_PATH = resolve(__dirname, '../../styles/theme.css')
const TAURI_CONF_PATH = resolve(__dirname, '../../../../agents/meshharbor-desktop/tauri.conf.json')

function extractCssBlock(css: string, selectorPattern: RegExp): string {
  const match = css.match(selectorPattern)
  expect(match, `Expected CSS block matching ${selectorPattern}`).not.toBeNull()
  return match![1]
}

describe('Tauri 2 CSP theme safety regression guard', () => {
  it('keeps ui/index.html free of inline <style> tags and links prepaint.css', () => {
    const html = readFileSync(INDEX_HTML_PATH, 'utf8')
    // Tauri 2 hashes every inline <style> tag in index.html and injects `'sha256-...'`
    // into `style-src`, which per CSP Level 2+ causes browsers/WKWebView/WebView2 to
    // IGNORE `'unsafe-inline'` and break runtime style injection.
    expect(html).not.toMatch(/<style\b/i)
    expect(html).toMatch(
      /<link\b[^>]*rel=["']stylesheet["'][^>]*href=["'][^"']*prepaint\.css["']/i,
    )
  })

  it('ships ui/public/prepaint.css with both Light (#f5f5f7) and Dark (#141416) grounds', () => {
    expect(existsSync(PREPAINT_CSS_PATH)).toBe(true)
    const prepaintCss = readFileSync(PREPAINT_CSS_PATH, 'utf8')
    const lower = prepaintCss.toLowerCase()
    expect(lower).toContain('#f5f5f7')
    expect(lower).toContain('#141416')
    expect(prepaintCss).toContain("data-mh-theme='light'")
    expect(prepaintCss).toContain("data-mh-theme='dark'")
    expect(prepaintCss).toContain('prefers-color-scheme: dark')
  })

  it('statically emits Light and Dark Vuetify tokens and concrete Sequoia surface tokens in theme.css', () => {
    const themeCss = readFileSync(THEME_CSS_PATH, 'utf8')

    const lightBlock = extractCssBlock(themeCss, /:root,\s*\.v-theme--light\s*\{([\s\S]*?)\n\}/)
    const darkBlock = extractCssBlock(
      themeCss,
      /html\[data-mh-theme='dark'\],\s*\.v-theme--dark\s*\{([\s\S]*?)\n\}/,
    )

    const requiredStaticTokens = [
      '--v-theme-primary:',
      '--v-theme-success:',
      '--v-theme-surface:',
      '--v-border-color:',
      '--v-border-opacity:',
      '--v-activated-opacity:',
      '--mh-hairline:',
      '--mh-border-strong:',
      '--mh-card-shadow:',
    ]

    for (const token of requiredStaticTokens) {
      expect(lightBlock, `Light theme missing static token ${token}`).toContain(token)
      expect(darkBlock, `Dark theme missing static token ${token}`).toContain(token)
    }

    // `--mh-hairline` must be concrete (never derived from `rgba(var(--v-border-color), ...)`
    // on `:root` which turns invalid if runtime Vuetify CSS variables are absent).
    expect(lightBlock).toMatch(/--mh-hairline:\s*rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,/)
    expect(lightBlock).not.toMatch(/--mh-hairline:\s*rgba\(\s*var\(--v-border-color\)/)
    expect(darkBlock).toMatch(/--mh-hairline:\s*rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,/)
    expect(darkBlock).not.toMatch(/--mh-hairline:\s*rgba\(\s*var\(--v-border-color\)/)

    // Bulletproof tonal button rule: never let Vuetify's `--v-activated-opacity` underlay paint opaque fill.
    expect(themeCss).toMatch(
      /\.v-btn--variant-tonal\s*>\s*\.v-btn__underlay\s*\{[^}]*opacity:\s*0\s*!important/,
    )
  })

  it('configures Tauri 2 CSP with style-src unsafe-inline and connect-src ipc:/blob:/data:', () => {
    const raw = readFileSync(TAURI_CONF_PATH, 'utf8')
    const conf = JSON.parse(raw) as { app?: { security?: { csp?: string } } }
    const csp = conf.app?.security?.csp ?? ''

    expect(csp).toContain("style-src 'self' 'unsafe-inline'")

    const directives = Object.fromEntries(
      csp
        .split(';')
        .map((part) => part.trim())
        .filter(Boolean)
        .map((part) => {
          const [name, ...values] = part.split(/\s+/)
          return [name, values]
        }),
    )

    expect(directives['style-src']).toEqual(expect.arrayContaining(["'self'", "'unsafe-inline'"]))
    expect(directives['connect-src']).toEqual(expect.arrayContaining(['ipc:', 'blob:', 'data:']))
  })
})
