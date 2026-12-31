// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { deploymentPath, normalizeBasePath } from './src/utils/deploymentPath'
import { defineConfig, type Plugin } from 'vite'
import vue from '@vitejs/plugin-vue'
import vuetify from 'vite-plugin-vuetify'
import { resolve } from 'path'

type BuildTarget = 'personal-web' | 'workspace-web' | 'desktop'

const DESKTOP_EXCLUDED_PATTERNS = [
  /views\/admin\/SuperadminView(?:\.vue)?$/,
  /views\/admin\/PlatformAccountsView(?:\.vue)?$/,
  /views\/admin\/OrganizationPanel(?:\.vue)?$/,
  /views\/account\/AccountApprovalView(?:\.vue)?$/,
  /views\/observability\/ObservabilityView(?:\.vue)?$/,
  /views\/vpn\/VpnView(?:\.vue)?$/,
  /views\/vpn\/VpnAdmin(?:Matrix|Nodes|Transit|Grants)Tab(?:\.vue)?$/,
  /components\/admin\/ManagedDevicesSection(?:\.vue)?$/,
  /components\/admin\/NetworkZonesSection(?:\.vue)?$/,
  /components\/admin\/PeerRelaysSection(?:\.vue)?$/,
  /components\/workspace\//,
  /api\/platformAccounts(?:\.ts)?$/,
  /api\/platformClipboard(?:\.ts)?$/,
]

function desktopExcludeSuperAdminPlugin(stubPath: string): Plugin {
  return {
    name: 'meshharbor-desktop-exclude-superadmin',
    enforce: 'pre',
    resolveId(source) {
      const normalized = source.replace(/\\/g, '/')
      if (DESKTOP_EXCLUDED_PATTERNS.some((re) => re.test(normalized))) {
        return stubPath
      }
      return null
    },
  }
}

export default defineConfig(({ mode }) => {
  const rawTarget = (process.env.VITE_BUILD_TARGET || mode || 'workspace-web').trim()
  const buildTarget: BuildTarget =
    rawTarget === 'desktop'
      ? 'desktop'
      : rawTarget === 'personal-web'
        ? 'personal-web'
        : 'workspace-web'
  const enableSuperAdmin = buildTarget === 'workspace-web'

  const apiTarget = process.env.VITE_API_URL || 'http://localhost:5001'
  // Desktop runs inside Tauri's custom protocol at root `/`; personal-web & workspace-web
  // preserve VITE_BASE_PATH (`/meshharbor/` subpath compatibility).
  const basePath =
    buildTarget === 'desktop' ? '/' : normalizeBasePath(process.env.VITE_BASE_PATH || '/')
  const stripBase = (path: string): string =>
    basePath === '/' ? path : `/${path.slice(basePath.length)}`

  const stubPath = resolve(__dirname, 'src/platform/desktopExcludedStub.ts')

  return {
    base: basePath,
    define: {
      __MH_BUILD_TARGET__: JSON.stringify(buildTarget),
      __MH_ENABLE_SUPERADMIN__: JSON.stringify(enableSuperAdmin),
    },
    plugins: [
      ...(buildTarget === 'desktop' ? [desktopExcludeSuperAdminPlugin(stubPath)] : []),
      vue(),
      vuetify({ autoImport: true }),
    ],
    resolve: {
      alias: {
        '@': resolve(__dirname, 'src'),
      },
    },
    build: {
      rollupOptions: {
        output: {
          // FR-136 — emit `.mjs` assets as `.js`. Production nginx maps only `js` to
          // `application/javascript`, so a `.mjs` file (the MapLibre worker, loaded as a
          // module worker) is served as `application/octet-stream`, and the browser's
          // strict module MIME check refuses it: the globe never draws.
          assetFileNames: (info) =>
            (info.names?.[0] ?? info.name ?? '').endsWith('.mjs')
              ? 'assets/[name]-[hash].js'
              : 'assets/[name]-[hash][extname]',
          manualChunks(id: string) {
            if (!id.includes('node_modules')) return
            if (/[\\/]node_modules[\\/]vuetify[\\/]/.test(id)) return 'vuetify'
            if (/[\\/]node_modules[\\/]d3-(array|scale|shape|time|time-format)[\\/]/.test(id)) {
              return 'charts'
            }
          },
        },
      },
    },
    server: {
      port: 5000,
      proxy: {
        [deploymentPath('/api', basePath)]: {
          rewrite: stripBase,
          target: apiTarget,
          changeOrigin: true,
        },
        [deploymentPath('/ws', basePath)]: {
          rewrite: stripBase,
          target: apiTarget,
          changeOrigin: true,
          ws: true,
          rewriteWsOrigin: true,
        },
      },
    },
  }
})
