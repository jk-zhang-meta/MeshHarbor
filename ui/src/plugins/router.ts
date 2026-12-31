// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { createRouter, createWebHashHistory, createWebHistory } from 'vue-router'
import type { RouteRecordRaw } from 'vue-router'
import { readonly, ref } from 'vue'
import { looksSignedIn } from '@/api/session'
import { currentPlatformView, platformHistoryHint, rememberPlatformView } from '@/api/platformView'
import {
  currentBuildTarget,
  getPlatformAdapter,
  isDesktopGameBoostSupported,
  isSuperAdminBuildEnabled,
  isTauriRuntime,
} from '@/platform'
import { loadOverviewView, loadVpnView, routeLoaders } from '@/plugins/routeLoaders'
import {
  getCachedSafeBrowserCapabilities,
  getSafeBrowserCapabilities,
} from '@/platform/safeBrowser'
import { defineDesktopPage } from '@/plugins/defineDesktopPage'
import { useAuthStore } from '@/stores/auth'
import { useCapabilitiesStore } from '@/stores/capabilities'
import { useTenantStore } from '@/stores/tenant'
import type { ModuleId } from '@/modules/registry'

declare module 'vue-router' {
  interface RouteMeta {
    /** Requires a signed-in session (the cookie hint). */
    auth?: boolean
    /** A page for the signed-out state (login, landing, …). */
    guest?: boolean
    /** Desktop offline-first route operable via local daemon without cloud session. */
    offlineLocal?: boolean
    /** FR-69 P9 — the server module this route belongs to. Absent on every
     *  core route; children inherit it through `to.matched`, so a `network`
     *  section needs no meta of its own. */
    module?: ModuleId
    /** #1631 — the param whose change must REMOUNT the routed view (see
     *  `plugins/routeViewKey.ts` + `components/layout/KeyedRouterView.vue`).
     *  Vue Router reuses the mounted component when only params change, so
     *  a view that resolves its subject once in `onMounted` (the remote
     *  viewer, the profile page) kept showing the previous subject under the
     *  new URL. Absent = today's reuse, which the views that rewrite
     *  `route.query` in place depend on — do not key by fullPath. */
    remountOn?: string
    /** T8b — route may render chrome-less (`100vw × 100dvh`) when opened with `?embed=1`. */
    allowEmbed?: boolean
    /** Localized i18n key used for both the app-bar title and reactive `document.title`. */
    titleKey?: string
  }
}

/** Lightweight leaf component for child routes whose tab bodies are rendered
 *  by their parent panel (`NetworkPanel`, `OrganizationPanel`). */
const TabRouteSlot = { render: () => null }

const isDesktopBuild = currentBuildTarget() === 'desktop'
const useDesktopPageShells = isDesktopBuild || isTauriRuntime()
const superAdminBuild = isSuperAdminBuildEnabled()

// Synchronous named route shells for every Desktop sidebar destination:
// clicking any sidebar item commits the route & paints a lightweight loading
// shell immediately, then imports & mounts the heavy body after paint.
// Wrapper component names match KEEP_ALIVE_INCLUDE verbatim so bounded LRU
// KeepAlive and keepAliveEpoch eviction remain unchanged.
const desktopPages = {
  overview: defineDesktopPage({
    name: 'DesktopOverviewView',
    titleKey: 'mh.nav.overview',
    load: routeLoaders.desktopOverview,
  }),
  devices: defineDesktopPage({
    name: 'DesktopDevicesView',
    titleKey: 'mh.nav.devices',
    load: routeLoaders.desktopDevices,
  }),
  vpn: defineDesktopPage({
    name: 'DesktopVpnView',
    titleKey: 'nav.vpn',
    load: routeLoaders.desktopVpn,
  }),
  gameBoost: defineDesktopPage({
    name: 'DesktopGameBoostView',
    titleKey: 'mh.vpn.gameBoost.tab',
    load: routeLoaders.desktopGameBoost,
  }),
  safeBrowser: defineDesktopPage({
    name: 'DesktopSafeBrowserView',
    titleKey: 'mh.nav.safeBrowser',
    load: routeLoaders.desktopSafeBrowser,
  }),
  sharing: defineDesktopPage({
    name: 'DesktopSharingView',
    titleKey: 'mh.nav.sharing',
    load: routeLoaders.desktopSharing,
  }),
  gpu: defineDesktopPage({
    name: 'DesktopGpuView',
    titleKey: 'nav.gpuServers',
    load: routeLoaders.desktopGpu,
  }),
  onboarding: defineDesktopPage({
    name: 'DesktopOnboardingView',
    titleKey: 'mh.nav.account',
    load: routeLoaders.desktopOnboarding,
  }),
  settings: defineDesktopPage({
    name: 'DesktopSettingsView',
    titleKey: 'nav.settings',
    load: routeLoaders.desktopSettings,
  }),
  quickDrop: defineDesktopPage({
    name: 'QuickDropView',
    titleKey: 'mh.quickDrop.title',
    load: routeLoaders.quickDrop,
  }),
  clipboard: defineDesktopPage({
    name: 'ClipboardView',
    titleKey: 'mh.clipboard.title',
    load: routeLoaders.clipboard,
  }),
  forwards: defineDesktopPage({
    name: 'ForwardsView',
    titleKey: 'mh.nav.servicesAndTunnels',
    load: routeLoaders.forwards,
  }),
  alerts: defineDesktopPage({
    name: 'AlertsView',
    titleKey: 'mh.alerts.title',
    load: routeLoaders.alerts,
  }),
} as const

const _routeNavigating = ref(false)
/** Reactive flag indicating an in-flight route transition (used with 150ms delayed top bar). */
export const isRouteNavigating = readonly(_routeNavigating)

const webSuperadminRootChildren: RouteRecordRaw[] = !isDesktopBuild && routeLoaders.superadmin
  ? [
      {
        // Dedicated Web Superadmin shortcut — resolves default tenant and opens `/tenant/:tid/superadmin`.
        path: 'superadmin',
        name: 'superadmin-root',
        component: routeLoaders.superadmin,
        meta: { module: 'fleet', titleKey: 'mh.superadmin.title' },
      },
    ]
  : []

const webSuperadminTenantChildren: RouteRecordRaw[] = !isDesktopBuild && routeLoaders.superadmin
  ? [
      {
        // Dedicated Web Superadmin Console — accessible ANYTIME logged into a platform admin account
        // (`auth.user?.is_platform_admin === true`), on BOTH `:443` and `:57006`.
        path: 'superadmin',
        name: 'superadmin',
        component: routeLoaders.superadmin,
        meta: { module: 'fleet', titleKey: 'mh.superadmin.title' },
      },
    ]
  : []

const personalGrantsFallbackChildren: RouteRecordRaw[] = !superAdminBuild && !isDesktopBuild
  ? [
      {
        path: 'admin/grants',
        name: 'admin-grants',
        component: routeLoaders.managementDevices,
        meta: { titleKey: 'mh.mgmtDevices.title' },
      },
    ]
  : []

const superAdminRootChildren: RouteRecordRaw[] = superAdminBuild
  ? [
      {
        // Flat Platform Accounts console — PersonalWeb Super-Admin (trusted_workspace) ONLY.
        path: 'accounts',
        name: 'platform-accounts',
        component: routeLoaders.platformAccounts!,
        meta: { titleKey: 'mh.nav.accounts' },
      },
      {
        // Global, not tenant membership. Redirects Super-Admin to unified Accounts view.
        path: 'account-approval',
        name: 'account-approval',
        component: routeLoaders.accountApproval!,
        meta: { titleKey: 'mh.nav.accountApprovals' },
      },
      {
        // Stats PR-4 — platform-operator observability (relay fleet, orgs).
        // Client-gated by user.is_platform_admin; the server 404s everyone else.
        path: 'observability',
        name: 'observability',
        component: routeLoaders.observability!,
        meta: { titleKey: 'nav.observability' },
      },
    ]
  : []

const superAdminTenantChildren: RouteRecordRaw[] = superAdminBuild
  ? [
      {
        // Organization console, including the owner's access grants.
        // Legacy `/admin/roles` bookmarks redirect cleanly to Members.
        path: 'admin',
        redirect: { name: 'admin-members' },
        component: routeLoaders.organizationPanel!,
        meta: { titleKey: 'mh.org.title' },
        children: [
          { path: 'members',  name: 'admin-members',  component: TabRouteSlot, meta: { titleKey: 'mh.org.tabs.membersInvites' } },
          {
            path: 'roles',
            name: 'admin-roles',
            redirect: (to) => ({ name: 'admin-members', params: to.params, query: to.query }),
          },
          { path: 'settings', name: 'admin-settings', component: TabRouteSlot, meta: { titleKey: 'mh.org.tabs.policies' } },
          { path: 'grants', name: 'admin-grants', component: TabRouteSlot, meta: { titleKey: 'mh.org.tabs.grants' } },
          { path: 'agents',          redirect: { name: 'devices' } },
          { path: 'tunnel-clients',  redirect: { name: 'devices' } },
          { path: 'tunnel-policies', redirect: { name: 'network-acl' } },
          { path: 'subnet-routes',   redirect: { name: 'network-routing' } },
          { path: 'magic-dns',       redirect: { name: 'network-routing' } },
        ],
      },
    ]
  : []

const routes: RouteRecordRaw[] = [
  {
    path: '/landing',
    name: 'landing',
    component: () => import('@/views/LandingView.vue'),
    meta: { guest: true, titleKey: 'mh.route.landing' },
  },
  {
    path: '/login',
    name: 'login',
    component: () => import('@/views/auth/LoginView.vue'),
    meta: { guest: true, titleKey: 'auth.login' },
  },
  {
    path: '/auth/login',
    redirect: { name: 'login' },
  },
  {
    path: '/register',
    name: 'register',
    component: () => import('@/views/auth/RegisterView.vue'),
    meta: { guest: true, titleKey: 'auth.register' },
  },
  {
    path: '/auth/activate',
    name: 'activate',
    component: () => import('@/views/auth/ActivateView.vue'),
    meta: { titleKey: 'auth.activate.title' },
  },
  {
    path: '/verify-email-change',
    name: 'verify-email-change',
    component: () => import('@/views/auth/VerifyEmailChangeView.vue'),
    meta: { titleKey: 'auth.emailChange.confirmTitle' },
  },
  {
    path: '/native-session-complete',
    name: 'native-session-complete',
    component: () => import('@/views/auth/NativeSessionCompleteView.vue'),
    meta: { titleKey: 'mh.route.nativeSession' },
  },
  {
    path: '/privacy',
    name: 'privacy',
    component: () => import('@/views/legal/PrivacyPolicyView.vue'),
    meta: { titleKey: 'mh.route.privacy' },
  },
  {
    path: '/terms',
    name: 'terms',
    component: () => import('@/views/legal/TermsView.vue'),
    meta: { titleKey: 'mh.route.terms' },
  },
  {
    path: '/imprint',
    name: 'imprint',
    component: () => import('@/views/legal/ImprintView.vue'),
    meta: { titleKey: 'mh.route.imprint' },
  },
  {
    path: '/oauth/callback',
    name: 'oauth-callback',
    component: () => import('@/views/auth/OAuthCallbackView.vue'),
    meta: { guest: true, titleKey: 'mh.route.oauthCallback' },
  },
  {
    path: '/invite/:code',
    name: 'invite',
    component: () => import('@/views/invite/InviteLandingView.vue'),
    meta: { titleKey: 'mh.invite.invited' },
  },
  {
    // Public owner-consent landing (Phase 4). No `meta.auth` — the token in the
    // path is the capability, so a logged-out owner can approve from the email
    // link / push tap.
    path: '/consent/:token',
    name: 'consent',
    component: () => import('@/views/remote/ConsentView.vue'),
    meta: { module: 'fleet', titleKey: 'mh.consent.title' },
  },
  {
    // 0.5.0 — Chromeless admin silent watch & takeover viewer (100vw × 100dvh,
    // outside AppLayout so no sidebar/app-bar obscures the monitored screen).
    path: '/tenant/:tenantId/monitoring/watch/:agentId',
    name: 'monitoring-watch',
    component: () => import('@/views/monitoring/MonitorWatchView.vue'),
    meta: { auth: true, module: 'remote', remountOn: 'agentId', titleKey: 'mh.monitoring.title' },
  },
  {
    path: '/',
    component: () => import('@/components/layout/AppLayout.vue'),
    meta: { auth: true },
    children: [
      {
        path: '',
        name: 'dashboard',
        component: routeLoaders.webDashboard,
        meta: { titleKey: 'nav.dashboard' },
      },
      {
        path: 'my-devices',
        name: 'my-devices',
        component: routeLoaders.personalDevices,
        meta: { titleKey: 'mh.nav.myDevices' },
      },
      {
        // Smart Mesh VPN shortcut route — renders local MetaCubeXD on Desktop or Web VPN view.
        path: 'vpn',
        name: 'vpn-shortcut',
        component: useDesktopPageShells ? desktopPages.vpn : loadVpnView,
        meta: { module: 'network', offlineLocal: true, titleKey: 'nav.vpn' },
      },
      {
        // Standalone Game Boost route on Desktop (completely independent from VPN & Proxy).
        path: 'game-boost',
        name: 'desktop-game-boost',
        component: desktopPages.gameBoost,
        meta: { offlineLocal: true, titleKey: 'mh.vpn.gameBoost.tab' },
      },
      {
        // Desktop-only Safe Isolated Browser (Windows & macOS Desktop strictly; hidden on Web & Linux).
        path: 'safe-browser',
        name: 'desktop-safe-browser',
        component: desktopPages.safeBrowser,
        meta: { offlineLocal: true, titleKey: 'mh.nav.safeBrowser' },
        beforeEnter: () => {
          if (!isTauriRuntime()) return { name: 'desktop-overview' }
          const cached = getCachedSafeBrowserCapabilities()
          if (cached) return cached.supported ? true : { name: 'desktop-overview' }
          return getSafeBrowserCapabilities().then((caps) =>
            caps.supported ? true : { name: 'desktop-overview' },
          )
        },
      },
      {
        path: 'overview',
        name: 'desktop-overview',
        component: useDesktopPageShells ? desktopPages.overview : loadOverviewView,
        meta: { offlineLocal: true, titleKey: 'mh.nav.overview' },
      },
      {
        path: 'devices',
        name: 'desktop-devices',
        component: desktopPages.devices,
        meta: { offlineLocal: true, titleKey: 'mh.nav.devices' },
      },
      {
        path: 'sharing',
        name: 'desktop-sharing',
        component: desktopPages.sharing,
        meta: { offlineLocal: true, titleKey: 'mh.nav.sharing' },
      },
      {
        path: 'gpu',
        name: 'desktop-gpu',
        component: desktopPages.gpu,
        meta: { offlineLocal: true, titleKey: 'nav.gpuServers' },
      },
      {
        path: 'onboarding',
        name: 'desktop-onboarding',
        component: desktopPages.onboarding,
        meta: { offlineLocal: true, titleKey: 'mh.nav.account' },
      },
      {
        path: 'account',
        redirect: { name: 'desktop-onboarding' },
        meta: { offlineLocal: true, titleKey: 'mh.nav.account' },
      },
      {
        path: 'welcome',
        name: 'desktop-welcome',
        component: desktopPages.onboarding,
        meta: { offlineLocal: true, titleKey: 'mh.nav.overview' },
      },
      {
        path: 'settings',
        name: 'desktop-settings',
        component: desktopPages.settings,
        meta: { offlineLocal: true, titleKey: 'nav.settings' },
      },
      {
        path: 'quickdrop',
        name: 'quickdrop-shortcut',
        component: useDesktopPageShells ? desktopPages.quickDrop : routeLoaders.quickDrop,
        meta: { offlineLocal: true, titleKey: 'mh.quickDrop.title' },
      },
      {
        path: 'clipboard',
        name: 'clipboard-shortcut',
        component: useDesktopPageShells ? desktopPages.clipboard : routeLoaders.clipboard,
        meta: { offlineLocal: true, titleKey: 'mh.clipboard.title' },
      },
      {
        path: 'forwards',
        name: 'forwards-shortcut',
        component: useDesktopPageShells ? desktopPages.forwards : routeLoaders.forwards,
        meta: { offlineLocal: true, titleKey: 'mh.nav.servicesAndTunnels' },
      },
      {
        path: 'alerts',
        name: 'alerts-shortcut',
        component: useDesktopPageShells ? desktopPages.alerts : routeLoaders.alerts,
        meta: { offlineLocal: true, titleKey: 'mh.alerts.title' },
      },
      {
        // `mh login` / the tray's sign-in lands here (`?code=XXXXX-XXXXX`).
        path: 'device-login',
        name: 'device-login',
        component: () => import('@/views/account/DeviceLoginView.vue'),
        meta: { titleKey: 'deviceLogin.title' },
      },
      {
        path: 'device-shares',
        name: 'device-shares',
        component: routeLoaders.personalDevices,
        meta: { titleKey: 'mh.deviceInvitations.title' },
      },
      {
        path: 'device-shares/:shareId/remote',
        name: 'shared-remote',
        component: () => import('@/views/remote/SharedRemoteView.vue'),
        meta: { module: 'remote', remountOn: 'shareId', titleKey: 'mh.nav.deviceShares' },
      },
      ...webSuperadminRootChildren,
      ...superAdminRootChildren,
      {
        path: 'profile/edit',
        name: 'profile-edit',
        component: () => import('@/views/profile/ProfileEditView.vue'),
        meta: { titleKey: 'mh.profile.edit' },
      },
      {
        path: 'profile/:userId',
        name: 'profile',
        component: () => import('@/views/profile/ProfileView.vue'),
        // #1631 — loads its user once in onMounted; a profile→profile hop
        // must be a fresh view, not the previous user under the new URL.
        meta: { remountOn: 'userId', titleKey: 'mh.layout.profile' },
      },
      {
        path: 'tenant/:tenantId',
        children: [
          {
            path: '',
            name: 'tenant-dashboard',
            component: routeLoaders.tenantDashboard,
            meta: { titleKey: 'mh.nav.overview' },
          },
          {
            path: 'invites',
            name: 'invites',
            redirect: (to) => ({
              name: 'admin-members',
              params: to.params,
              query: { ...to.query, sub: 'invites' },
            }),
          },
          {
            // S4 pivot — the fleet page, promoted out of Admin. The old
            // `admin-agents` path redirects here (below).
            path: 'devices',
            name: 'devices',
            component: routeLoaders.devices,
            meta: { module: 'fleet', titleKey: 'mh.nav.devices' },
          },
          {
            // Management Devices settings — accessible to EVERY logged-in account owner.
            path: 'management-devices',
            name: 'management-devices',
            component: routeLoaders.managementDevices,
            meta: { module: 'fleet', titleKey: 'mh.mgmtDevices.title' },
          },
          {
            // Unified standalone Sharing & Invitations module (Device Shares + Temporary Invitations).
            path: 'sharing',
            name: 'sharing',
            component: routeLoaders.sharing,
            meta: { module: 'fleet', titleKey: 'mh.nav.sharing' },
          },
          {
            // Built-in Account-Scoped Per-Device VPN Panel (fused with local_web_ui; supports ?embed=1).
            path: 'devices/:agentId/vpn',
            name: 'device-vpn',
            component: () => import('@/views/vpn/DeviceVpnPanelView.vue'),
            meta: {
              auth: true,
              module: 'network',
              remountOn: 'agentId',
              allowEmbed: true,
              titleKey: 'mh.vpn.devicePanel.title',
            },
          },
          {
            // FR-139 — GPU servers at a glance (fleet, history, users, alerts, bots).
            path: 'gpu',
            name: 'gpu-servers',
            component: routeLoaders.gpuServers,
            meta: { module: 'fleet', titleKey: 'nav.gpuServers' },
          },
          {
            path: 'terminal',
            name: 'terminal-hub',
            component: routeLoaders.terminalHub,
            meta: { titleKey: 'mh.terminal.title' },
          },
          {
            // Unified Smart Mesh VPN & Proxy (zero-subscription template groups, remote router gateways, admin RBAC/transit).
            path: 'vpn',
            name: 'vpn',
            component: loadVpnView,
            meta: { module: 'network', offlineLocal: true, titleKey: 'nav.vpn' },
          },
          {
            // Standalone Game Boost console per device (completely independent from VPN & Proxy).
            path: 'game-boost',
            name: 'game-boost',
            component: routeLoaders.webGameBoost,
            meta: { module: 'network', titleKey: 'mh.vpn.gameBoost.tab' },
          },
          {
            path: 'quickdrop',
            name: 'quickdrop',
            component: routeLoaders.quickDrop,
            meta: { offlineLocal: true, titleKey: 'mh.quickDrop.title' },
          },
          {
            path: 'clipboard',
            name: 'clipboard',
            component: routeLoaders.clipboard,
            meta: { offlineLocal: true, titleKey: 'mh.clipboard.title' },
          },
          {
            path: 'forwards',
            name: 'forwards',
            component: routeLoaders.forwards,
            meta: { offlineLocal: true, titleKey: 'mh.nav.servicesAndTunnels' },
          },
          {
            // Edge-forwarded Public Ingress console (Zero-Trust HTTPS publishing without exposing device IPs).
            path: 'public-ingress',
            name: 'public-ingress',
            component: routeLoaders.publicIngress,
            meta: { module: 'network', titleKey: 'mh.nav.publicIngress' },
          },
          {
            // T8b — full-page interactive 3D device globe; supports `?embed=1&lang=&theme=`
            // for the desktop companion (no app bar / no nav drawer) and normal full-page browsing.
            path: 'network/globe',
            name: 'network-globe',
            props: true,
            component: () => import('@/views/network/NetworkGlobeView.vue'),
            meta: { module: 'network', allowEmbed: true, titleKey: 'mh.globeV2.deviceNetworkTitle' },
          },
          {
            // Calm 4-tab Network console: Topology & Zones | Routing & DNS | Access Rules | Advanced.
            path: 'network',
            redirect: { name: 'network-servers' },
            component: routeLoaders.networkPanel,
            meta: { module: 'network', titleKey: 'nav.network' },
            children: [
              { path: 'servers',  name: 'network-servers',  component: TabRouteSlot, meta: { titleKey: 'mh.network.tabs.topologyZones' } },
              { path: 'routing',  name: 'network-routing',  component: TabRouteSlot, meta: { titleKey: 'mh.network.tabs.routingDns' } },
              { path: 'acl',      name: 'network-acl',      component: TabRouteSlot, meta: { titleKey: 'mh.network.tabs.accessRules' } },
              { path: 'advanced', name: 'network-advanced', component: TabRouteSlot, meta: { titleKey: 'mh.network.tabs.advanced' } },
              // Legacy paths preserved cleanly via redirects.
              { path: 'machines',       redirect: { name: 'devices' } },
              { path: 'tunnel-clients', redirect: { name: 'devices' } },
              { path: 'subnet-routes',  redirect: (to) => ({ name: 'network-routing', params: to.params, query: to.query }) },
              { path: 'dns',            redirect: (to) => ({ name: 'network-routing', params: to.params, query: to.query }) },
              { path: 'overlay-acl',    redirect: (to) => ({ name: 'network-acl', params: to.params, query: { ...to.query, tab: 'overlay' } }) },
              { path: 'forwards',       redirect: (to) => ({ name: 'network-advanced', params: to.params, query: { ...to.query, sub: 'forwards' } }) },
              { path: 'inventory',      redirect: (to) => ({ name: 'network-advanced', params: to.params, query: { ...to.query, sub: 'inventory' } }) },
            ],
          },
          ...webSuperadminTenantChildren,
          ...personalGrantsFallbackChildren,
          ...superAdminTenantChildren,
          {
            // 0.5.0 — Unified SSH & Remote Control Monitoring Console
            // (`监控中` live + `监控历史` history + `命令审计` exec + `统一告警` alerts).
            path: 'monitoring',
            redirect: { name: 'monitoring-live' },
            component: routeLoaders.monitoringPanel,
            meta: { titleKey: 'mh.monitoring.title' },
            children: [
              { path: 'live',    name: 'monitoring-live',    props: true, meta: { module: 'fleet', titleKey: 'nav.monitoringLive' }, component: routeLoaders.monitoringLive },
              { path: 'history', name: 'monitoring-history', props: true, meta: { module: 'fleet', titleKey: 'nav.monitoringHistory' }, component: routeLoaders.monitoringHistory },
              { path: 'exec',    name: 'monitoring-exec',    props: true, meta: { module: 'fleet', titleKey: 'nav.execAudit' }, component: routeLoaders.monitoringExec },
              { path: 'alerts',  name: 'monitoring-alerts',  props: true, meta: { module: 'fleet', titleKey: 'mh.alerts.title' }, component: routeLoaders.alerts },
            ],
          },
          {
            // Legacy `/audit/*` bookmarks redirect cleanly to `/monitoring/*`.
            path: 'audit',
            redirect: { name: 'monitoring-live' },
            children: [
              { path: 'exec',         name: 'audit-exec',         redirect: { name: 'monitoring-exec' } },
              { path: 'ssh',          name: 'audit-ssh',          redirect: { name: 'monitoring-history' } },
              { path: 'ssh-activity', name: 'audit-ssh-activity', redirect: { name: 'monitoring-history' } },
            ],
          },
          {
            path: 'agent/:agentId/remote',
            name: 'agent-remote',
            component: () => import('@/views/remote/RemoteControl.vue'),
            // #1631 — the viewer resolves its device in onMounted and owns a
            // live session; picking another device in the nav must tear that
            // view down and mount a fresh one for the new agentId, never
            // re-point the mounted one (its Connect kept dialling the old
            // device). Locked by KeyedRouterView.spec.ts on this record.
            meta: { module: 'remote', remountOn: 'agentId', titleKey: 'mh.route.remoteControl' },
          },
        ],
      },
    ],
  },
  // 404 catch-all
  {
    path: '/:pathMatch(.*)*',
    name: 'not-found',
    component: () => import('@/views/NotFoundView.vue'),
    meta: { titleKey: 'mh.notFound.title' },
  },
]

const router = createRouter({
  history:
    isDesktopBuild || isTauriRuntime()
      ? createWebHashHistory()
      : createWebHistory(import.meta.env.BASE_URL),
  routes,
})

function safeSessionGet(key: string): string | null {
  try {
    return sessionStorage.getItem(key)
  } catch {
    return null
  }
}

function safeSessionSet(key: string, value: string): void {
  try {
    sessionStorage.setItem(key, value)
  } catch {
    // Storage may be blocked in hardened/embedded browsers; login query preserves target.
  }
}

function safeSessionRemove(key: string): void {
  try {
    sessionStorage.removeItem(key)
  } catch {
    // ignore storage errors
  }
}

function sanitizeRedirect(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed || !trimmed.startsWith('/')) return null
  if (trimmed.startsWith('//') || trimmed.includes('\\')) return null
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) return null
  const pathOnly = trimmed.split(/[?#]/, 1)[0]
  if (pathOnly.includes(':')) return null
  try {
    const resolved = new URL(trimmed, 'https://meshharbor.local')
    if (resolved.origin !== 'https://meshharbor.local') return null
    return resolved.pathname + resolved.search + resolved.hash
  } catch {
    return null
  }
}

function isSafePostLoginTarget(path: string | null): path is string {
  return Boolean(path && !/^\/(login|register|oauth\/callback)(?:[/?#]|$)/.test(path))
}

router.beforeEach((to) => {
  _routeNavigating.value = true
  // A HINT, not a credential — the session is an HttpOnly cookie this code
  // cannot read. Guarding on it only decides which screen to render; every
  // request is still authorised by the server, and a stale hint just means the
  // first API call 401s and bounces back here.
  const signedIn = looksSignedIn()
  const isDesktop = isDesktopBuild || isTauriRuntime()
  if (isDesktop && (to.fullPath === '/' || to.fullPath === '')) {
    return { name: 'desktop-overview' }
  }
  if (isDesktop && to.name === 'desktop-game-boost' && !isDesktopGameBoostSupported()) {
    return { name: 'vpn-shortcut' }
  }
  const desktopOfflineAllowed = isDesktop && Boolean(to.meta.offlineLocal)
  if (to.meta.auth && !signedIn && !desktopOfflineAllowed) {
    if (to.fullPath === '/' || to.fullPath === '') {
      // Bare root: first-visit marketing page, nothing to return to.
      return { name: 'landing' }
    } else {
      // S2: remember the protected deep-link (e.g. the desktop app's
      // "View screen" → /tenant/{tid}/agent/{aid}/remote, or /device-login?code=...)
      // and go straight to login — the landing page would strand the link.
      // Pass the validated return target in the login query too so navigation
      // still succeeds when sessionStorage is blocked.
      const safeTarget = sanitizeRedirect(to.fullPath)
      if (safeTarget) {
        safeSessionSet('pending_redirect', safeTarget)
        return { name: 'login', query: { redirect: safeTarget } }
      } else {
        return { name: 'login' }
      }
    }
  } else if (to.meta.guest && signedIn) {
    // After login/register, check for pending invite or return target
    const pendingInvite = safeSessionGet('pending_invite_code')
    const rawQueryRedirect = Array.isArray(to.query.redirect)
      ? to.query.redirect[0]
      : to.query.redirect
    const queryRedirect = sanitizeRedirect(rawQueryRedirect)
    const storageRedirect = sanitizeRedirect(safeSessionGet('pending_redirect'))
    const pendingRedirect = isSafePostLoginTarget(queryRedirect)
      ? queryRedirect
      : isSafePostLoginTarget(storageRedirect)
        ? storageRedirect
        : null
    if (pendingInvite) {
      safeSessionRemove('pending_invite_code')
      return { name: 'invite', params: { code: pendingInvite } }
    } else if (pendingRedirect) {
      safeSessionRemove('pending_redirect')
      return pendingRedirect
    } else {
      return { name: 'my-devices' }
    }
  }
})

router.beforeEach((to, from) => {
  const personal = ['my-devices', 'device-shares', 'shared-remote', 'device-login'].includes(String(to.name))
  const view = currentPlatformView()
  const auth = useAuthStore()
  if (view && (personal || !to.meta.auth)) {
    if (to.name === 'device-shares' && (to.query.platform === '1' || auth.platformAccess?.trusted_workspace === true)) {
      return { name: 'sharing', params: { tenantId: view.tenantId }, query: to.query }
    }
    if (to.name === 'my-devices' && (to.query.platform === '1' || auth.platformAccess?.trusted_workspace === true)) {
      return { name: 'devices', params: { tenantId: view.tenantId } }
    }
    return auth.exitPlatform(sanitizeRedirect(to.fullPath) ?? '/my-devices').then(() => false)
  }
  if (!to.meta.auth) return
  if ((isDesktopBuild || isTauriRuntime()) && to.meta.offlineLocal) return

  const hint = !view && !from.name && !personal && to.query.platform !== '1' ? platformHistoryHint() : null
  const isDeviceSharesRedirect = to.name === 'device-shares'
  const isMyDevicesRedirect = to.name === 'my-devices' && to.query.desktop !== '1'
  const isDashboardRedirect =
    to.name === 'dashboard' &&
    !hint &&
    (!from.name || from.meta.guest || from.name === 'native-session-complete' || to.query.platform === '1')
  const isTenantAdminRoute =
    to.name === 'admin-members' ||
    to.name === 'admin-settings' ||
    to.name === 'admin-roles' ||
    to.name === 'invites'
  const isSuperadminConsoleRoute =
    to.name === 'superadmin' || to.name === 'superadmin-root'
  const operatorPage =
    to.name === 'platform-accounts' ||
    to.name === 'account-approval' ||
    to.name === 'observability'

  if (
    !isDeviceSharesRedirect &&
    !isMyDevicesRedirect &&
    !isDashboardRedirect &&
    !hint &&
    !operatorPage &&
    !isTenantAdminRoute &&
    !isSuperadminConsoleRoute
  ) {
    return
  }

  return (async () => {
    const ensureAuthAndPlatform = async () => {
      if (!auth.user) await auth.fetchMe()
      if (!auth.user) return false
      if (hint) await auth.restorePlatform(hint)
      if (!auth.platformAccess) await auth.refreshPlatformAccess()
      return true
    }

    const resolveDefaultTenantId = async (): Promise<string | null> => {
      const tenantStore = useTenantStore()
      if (tenantStore.current?.id) return tenantStore.current.id
      if (auth.platformAccess?.tenant_id && auth.isSuperAdminWorkspace) {
        return auth.platformAccess.tenant_id
      }
      if (tenantStore.tenants.length === 0) {
        try {
          await tenantStore.fetchTenants()
        } catch {
          return null
        }
      }
      return tenantStore.current?.id || tenantStore.tenants[0]?.id || null
    }

    // Parallelize `/tenant` fetch with `ensureAuthAndPlatform()` ONLY when the
    // workspace view cannot auto-switch into Super-Admin (`!superAdminBuild` or
    // `platformAccess` already resolved). Otherwise await `ensureAuthAndPlatform()`
    // first so `trusted_workspace` activates `selectPlatformView()` BEFORE `GET /tenant`.
    const ensureAuthAndResolveTenant = async (): Promise<string | null> => {
      const tenantStore = useTenantStore()
      const canParallelFetchTenants =
        (!superAdminBuild || Boolean(auth.platformAccess)) &&
        !tenantStore.current?.id &&
        tenantStore.tenants.length === 0
      const tenantsKickoff = canParallelFetchTenants
        ? tenantStore.fetchTenants().catch(() => null)
        : null
      await ensureAuthAndPlatform()
      if (auth.isSuperAdminWorkspace && auth.platformAccess?.tenant_id) {
        return auth.platformAccess.tenant_id
      }
      if (tenantsKickoff) await tenantsKickoff
      if (!tenantStore.current?.id && tenantStore.tenants.length === 0) {
        try {
          await tenantStore.fetchTenants()
        } catch {
          return null
        }
      }
      return tenantStore.current?.id || tenantStore.tenants[0]?.id || null
    }

    // Route `/device-shares` cleanly into the dedicated unified Sharing & Invitations
    // module (`/tenant/:tid/sharing`, preserving `?direction=sent|received`, `share_device`,
    // `invite`, and `desktop=1`). Route `/my-devices` (when not `?desktop=1`) to Devices.
    if (isDeviceSharesRedirect) {
      const tid = await ensureAuthAndResolveTenant()
      if (tid) {
        return { name: 'sharing', params: { tenantId: tid }, query: to.query, hash: to.hash }
      }
      return
    }
    if (isMyDevicesRedirect) {
      const tid = await ensureAuthAndResolveTenant()
      if (tid) {
        return { name: 'devices', params: { tenantId: tid }, query: to.query, hash: to.hash }
      }
      return
    }

    // Keep the organization picker reachable from the app's Home link.
    if (isDashboardRedirect) {
      const tid = await ensureAuthAndResolveTenant()
      if (tid) {
        return { name: 'devices', params: { tenantId: tid }, query: to.query, hash: to.hash }
      }
      return { name: 'my-devices', query: to.query, hash: to.hash }
    }

    const authed = await ensureAuthAndPlatform()
    if (!authed) return { name: 'my-devices' }

    if (isSuperadminConsoleRoute) {
      if (!auth.isPlatformAdmin) {
        const tid = String(to.params.tenantId || '') || (await resolveDefaultTenantId())
        return tid
          ? { name: 'devices', params: { tenantId: tid } }
          : { name: 'my-devices' }
      }
      if (to.name === 'superadmin-root') {
        const tid = await resolveDefaultTenantId()
        return tid
          ? { name: 'superadmin', params: { tenantId: tid }, query: to.query, hash: to.hash }
          : { name: 'my-devices' }
      }
      return
    }

    if (operatorPage) {
      if (!auth.isSuperAdminWorkspace) {
        const tid = await resolveDefaultTenantId()
        return tid
          ? { name: 'devices', params: { tenantId: tid } }
          : { name: 'my-devices' }
      }
      if (to.name === 'account-approval') {
        return { name: 'platform-accounts', query: { status: 'pending' } }
      }
      return
    }

    if (isTenantAdminRoute && !auth.isSuperAdminWorkspace) {
      const tid = String(to.params.tenantId || '') || (await resolveDefaultTenantId())
      return tid
        ? { name: 'devices', params: { tenantId: tid } }
        : { name: 'my-devices' }
    }
  })()
})

router.afterEach((to, _from, failure) => {
  _routeNavigating.value = false
  if (!failure) {
    rememberPlatformView()
    if (isDesktopBuild || isTauriRuntime()) {
      getPlatformAdapter().lifecycle.reportRoute(to.path)
    }
  }
})

router.onError(() => {
  _routeNavigating.value = false
})

// FR-69 P9 — a pillar the server does not mount is absent everywhere at
// once: the navigation hides it (AppLayout, TenantDashboard) and this guard
// refuses its routes, so a bookmark or a stale link lands on the org
// dashboard instead of a page whose every request 404s. Runs AFTER the
// auth guard above, so an anonymous deep-link still meets login first.
// `to.matched` carries the parents' meta, so a `network` section child needs
// no meta of its own. Fail-OPEN: an unanswered `/api/capabilities` gates
// nothing (see `stores/capabilities.ts`).
router.beforeEach((to) => {
  const wanted = to.matched.map((r) => r.meta.module).find((m): m is ModuleId => Boolean(m))
  if (!wanted) return true
  const caps = useCapabilitiesStore()
  const resolveModuleGate = () => {
    if (caps.has(wanted)) {
      return true
    }
    console.warn(
      `[modules] route '${String(to.name)}' needs module '${wanted}', which this server does not mount`,
    )
    const tenantId = to.params.tenantId
    return typeof tenantId === 'string' && tenantId !== ''
      ? { name: 'tenant-dashboard', params: { tenantId } }
      : { name: 'not-found' }
  }
  if (caps.loaded) return resolveModuleGate()
  return caps.ready().then(resolveModuleGate)
})

export default router
