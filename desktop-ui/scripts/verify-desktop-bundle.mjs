// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Fail-closed desktop bundle gate for MeshHarbor 9.0.0 (`desktop-ui/dist`).
 *
 * Enforces THREE release invariants:
 * 1. Copies & verifies ALL 6 required standalone always-on-top native panel assets
 *    (`panel-consent.html`, `panel-consent.js`, `panel-viewing.html`,
 *    `panel-viewing.js`, `i18n.js`, `styles.css`) from `agents/meshharbor-desktop/src/front/`
 *    so Tauri `panels.rs` consent & viewing prompts work cleanly out of the box.
 * 2. Verifies `index.html` contains ZERO inline `<style>` tags and links external
 *    `prepaint.css` (Tauri 2 CSP safety invariant).
 * 3. Verifies ZERO super-admin console chunks or endpoints exist in the desktop bundle.
 */
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
const DESKTOP_UI_ROOT = resolve(HERE, '..')
const DESKTOP_FRONT_CANDIDATES = [
  resolve(DESKTOP_UI_ROOT, '../agents/meshharbor-desktop/src/front'),
  '/root/OneDrive/05_MyWork/MeshHarbor/agents/meshharbor-desktop/src/front',
]

export const REQUIRED_PANEL_FILES = [
  'panel-consent.html',
  'panel-consent.js',
  'panel-viewing.html',
  'panel-viewing.js',
  'i18n.js',
  'styles.css',
]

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

function resolveFrontDir() {
  if (process.env.MESHHARBOR_DESKTOP_FRONT && existsSync(process.env.MESHHARBOR_DESKTOP_FRONT)) {
    return process.env.MESHHARBOR_DESKTOP_FRONT
  }
  for (const candidate of DESKTOP_FRONT_CANDIDATES) {
    if (existsSync(candidate)) return candidate
  }
  return null
}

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
  const frontDir = resolveFrontDir()
  const copied = []
  if (!frontDir) return { frontDir: null, copied }
  mkdirSync(distDir, { recursive: true })
  for (const file of REQUIRED_PANEL_FILES) {
    const src = join(frontDir, file)
    if (existsSync(src)) {
      copyFileSync(src, join(distDir, file))
      copied.push(file)
    }
  }
  return { frontDir, copied }
}

export function verifyDesktopBundle(distDir) {
  const violations = []
  const files = walkFiles(distDir).filter((f) => /\.(js|mjs|cjs|html|css)$/i.test(f))

  // 1. Verify required native always-on-top panel files exist in distDir
  for (const panelFile of REQUIRED_PANEL_FILES) {
    if (!existsSync(join(distDir, panelFile))) {
      violations.push({ file: panelFile, marker: 'missing_required_panel_asset' })
    }
  }

  // 2. Verify index.html & prepaint.css CSP safety
  const indexPath = join(distDir, 'index.html')
  if (!existsSync(indexPath)) {
    violations.push({ file: 'index.html', marker: 'missing:index.html' })
  } else {
    const indexHtml = readFileSync(indexPath, 'utf8')
    if (!indexHtml.includes('<script') || !indexHtml.includes('assets/')) {
      violations.push({ file: 'index.html', marker: 'placeholder_or_missing_script_assets' })
    }
    if (/<style[\s>]/i.test(indexHtml)) {
      violations.push({ file: 'index.html', marker: 'forbidden_inline_style_tag' })
    }
    if (!/prepaint\.css/i.test(indexHtml) || !existsSync(join(distDir, 'prepaint.css'))) {
      violations.push({ file: 'prepaint.css', marker: 'missing_external_prepaint_css' })
    }
  }

  // 3. Verify zero super-admin markers leaked into desktop bundle
  for (const file of files) {
    const rel = file.slice(distDir.length + 1)
    const content = readFileSync(file, 'utf8')
    for (const marker of FORBIDDEN_SUPERADMIN_IDENTIFIERS) {
      if (rel.includes(marker) || content.includes(marker)) {
        violations.push({ file: rel, marker })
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
  const targetArg = process.argv[2] || 'dist'
  const distDir = resolve(DESKTOP_UI_ROOT, targetArg)
  const { frontDir, copied } = copyDesktopPanelAssets(distDir)
  const result = verifyDesktopBundle(distDir)
  if (!result.ok) {
    console.error(
      `[verify-desktop-bundle] FAILED on ${distDir} (frontDir=${frontDir ?? 'NOT_FOUND'}, copied=${copied.length}):`,
      result.violations,
    )
    process.exit(1)
  }
  console.log(
    `[verify-desktop-bundle] PASS: ${result.scannedFiles} files scanned, ${copied.length}/${REQUIRED_PANEL_FILES.length} native panel assets bundled, 0 CSP/super-admin violations.`,
  )
}
