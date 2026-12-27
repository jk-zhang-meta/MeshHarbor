// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Automated desktop bundle gate for MeshHarbor 8.0.0.
 *
 * Verifies TWO critical release invariants on `dist-desktop`:
 * 1. ZERO super-admin chunks, view modules, or admin markers (`PlatformAccountsView`,
 *    `PlatformClipboardAdminPanel`, `SuperAdminScopeBar`, `VpnAdminMatrixTab`,
 *    `VpnAdminNodesTab`, `VpnAdminTransitTab`, `VpnAdminGrantsTab`,
 *    `ObservabilityView`, `OrganizationPanel`, `ManagedDevicesSection`) exist anywhere
 *    in the built desktop bundle.
 * 2. Copies tiny standalone always-on-top panel files (`panel-consent.html`,
 *    `panel-consent.js`, `panel-viewing.html`, `panel-viewing.js`, `i18n.js`, `styles.css`)
 *    when present in `agents/meshharbor-desktop/src/front/` so Tauri's `panels.rs` works
 *    out of the box.
 */
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
const UI_ROOT = resolve(HERE, '..')
const DESKTOP_FRONT = resolve(UI_ROOT, '../agents/meshharbor-desktop/src/front')

export const FORBIDDEN_SUPERADMIN_IDENTIFIERS = [
  'PlatformAccountsView',
  'PlatformClipboardAdminPanel',
  'SuperAdminScopeBar',
  'VpnAdminMatrixTab',
  'VpnAdminNodesTab',
  'VpnAdminTransitTab',
  'VpnAdminGrantsTab',
  'ObservabilityView',
  'OrganizationPanel',
  'ManagedDevicesSection',
  'AccountApprovalView',
  'vpn-superadmin-console',
  '/api/platform/accounts',
  '/api/platform/clipboard',
]

const PANEL_FILES = [
  'panel-consent.html',
  'panel-consent.js',
  'panel-viewing.html',
  'panel-viewing.js',
  'i18n.js',
  'styles.css',
]

function walkFiles(dir) {
  const out = []
  if (!existsSync(dir)) return out
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry)
    const st = statSync(full)
    if (st.isDirectory()) out.push(...walkFiles(full))
    else out.push(full)
  }
  return out
}

export function copyDesktopPanelAssets(distDir) {
  const copied = []
  if (!existsSync(DESKTOP_FRONT)) return copied
  mkdirSync(distDir, { recursive: true })
  for (const file of PANEL_FILES) {
    const src = join(DESKTOP_FRONT, file)
    if (existsSync(src)) {
      copyFileSync(src, join(distDir, file))
      copied.push(file)
    }
  }
  return copied
}

export function verifyDesktopBundle(distDir) {
  const files = walkFiles(distDir).filter((f) => /\.(js|mjs|cjs|html|css)$/i.test(f))
  const violations = []
  for (const file of files) {
    const rel = file.slice(distDir.length + 1)
    for (const marker of FORBIDDEN_SUPERADMIN_IDENTIFIERS) {
      if (rel.includes(marker)) {
        violations.push({ file: rel, marker: `filename:${marker}` })
      }
    }
    const content = readFileSync(file, 'utf8')
    for (const marker of FORBIDDEN_SUPERADMIN_IDENTIFIERS) {
      if (content.includes(marker)) {
        violations.push({ file: rel, marker })
      }
    }
  }
  const indexPath = join(distDir, 'index.html')
  if (!existsSync(indexPath)) {
    violations.push({ file: 'index.html', marker: 'missing:index.html' })
  } else {
    const indexHtml = readFileSync(indexPath, 'utf8')
    if (!indexHtml.includes('<script') || !indexHtml.includes('assets/')) {
      violations.push({ file: 'index.html', marker: 'placeholder_or_missing_script_assets' })
    }
  }
  const hasAnyJs = files.some((f) => /\.(js|mjs|cjs)$/i.test(f))
  if (!hasAnyJs) {
    violations.push({ file: 'assets/', marker: 'missing:js_bundle' })
  }
  const metaCubeCss = files.find((f) => /assets[\\/]+MetaCubeVpnWorkspace-[^\\/]+\.css$/.test(f))
  if (metaCubeCss) {
    const cssName = metaCubeCss.slice(distDir.length + 1).replace(/\\/g, '/')
    const entryJs = files.find((f) => /assets[\\/]+index-[^\\/]+\.js$/.test(f))
    if (entryJs) {
      const entryText = readFileSync(entryJs, 'utf8')
      const depMatch = entryText.match(/__vite__mapDeps\([^)]*\)/g) || []
      if (!entryText.includes(cssName) || depMatch.length === 0) {
        violations.push({ file: entryJs.slice(distDir.length + 1), marker: `missing_css_preload:${cssName}` })
      }
      // Verify that DesktopVpnView's own __vite__mapDeps([...]) preload call includes
      // MetaCubeVpnWorkspace-*.css (prevents Rollup ternary CSS-preload drop).
      const mapArrayMatch = entryText.match(/__vite__mapDeps[\s\S]{0,60}?m\.f=\[([^\]]+)\]/)
      const dvCallMatch = entryText.match(
        /import\("\.\/DesktopVpnView-[^"]+\.js"\),\s*__vite__mapDeps\(\[([0-9,\s]+)\]\)/,
      )
      if (mapArrayMatch && dvCallMatch) {
        const deps = mapArrayMatch[1].split(',').map((s) => s.trim().replace(/^"|"$/g, ''))
        const cssIdx = deps.indexOf(cssName)
        const dvIdxs = dvCallMatch[1].split(',').map((s) => Number(s.trim()))
        if (cssIdx === -1 || !dvIdxs.includes(cssIdx)) {
          violations.push({
            file: entryJs.slice(distDir.length + 1),
            marker: `desktop_vpn_missing_css_preload:${cssName}`,
          })
        }
      } else {
        violations.push({
          file: entryJs.slice(distDir.length + 1),
          marker: 'desktop_vpn_unwrapped_dynamic_import',
        })
      }
    }
  }
  return {
    ok: violations.length === 0 && files.length > 0,
    scannedFiles: files.length,
    violations,
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const targetArg = process.argv[2] || 'dist-desktop'
  const distDir = resolve(UI_ROOT, targetArg)
  const copied = copyDesktopPanelAssets(distDir)
  const result = verifyDesktopBundle(distDir)
  if (!result.ok) {
    console.error(
      `[verify-desktop-bundle] FAILED on ${distDir} (${result.scannedFiles} files scanned):`,
      result.violations,
    )
    process.exit(1)
  }
  console.log(
    `[verify-desktop-bundle] PASS: ${result.scannedFiles} files scanned, 0 super-admin chunks/markers found (panel assets synced: ${copied.length}).`,
  )
}
