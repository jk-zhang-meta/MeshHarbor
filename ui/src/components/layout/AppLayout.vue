<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-progress-linear v-if="auth.leavingPlatform" color="primary" indeterminate :aria-label="t('mh.platformAccess.leaving')" />
  <v-app v-else class="app-layout-root">
    <v-navigation-drawer
      v-if="!embedChromeHidden"
      :model-value="drawer && !immersiveViewer"
      :rail="!mobile && rail"
      :permanent="!mobile && !immersiveViewer"
      :temporary="mobile || immersiveViewer"
      :width="mobile ? undefined : navWidth"
      class="app-nav"
      @update:model-value="(v) => { if (!immersiveViewer) drawer = v }"
      @pointerover="onNavPointerOver"
      @pointerdown="onNavPointerDown"
      @focusin="onNavFocusIn"
      @pointerleave="intentPrefetch.cancel()"
    >
      <!-- Drag the right edge to resize (persisted). Hidden in rail mode —
           rail width is Vuetify's own. -->
      <div
        v-if="!mobile && !rail"
        class="nav-resize-handle"
        aria-hidden="true"
        @mousedown.prevent="startNavResize"
      />
      <!-- Brand = way home (org picker at '/'); the chevron owns the rail toggle. -->
      <v-list-item
        v-if="!mobile && rail"
        title=""
        @click="rail = false"
      >
        <template #prepend>
          <span class="mh-nav-sf-icon"><SfIcon name="sidebar-left" :size="17" /></span>
        </template>
      </v-list-item>
      <v-list-item v-else style="cursor: pointer" @click="goHome">
        <img :src="brandLogo" alt="MeshHarbor · 织港" width="160" height="32" class="app-brand-logo" />
        <template v-if="!mobile" #append>
          <v-btn
            icon
            size="x-small"
            variant="text"
            :aria-label="t('mh.layout.collapseSidebar')"
            @click.stop="rail = true"
          >
            <SfIcon name="sidebar-left" :size="16" />
          </v-btn>
        </template>
      </v-list-item>

      <v-divider />

      <!-- Desktop Local Device & Account Card (replaces Web Organization Switcher) -->
      <v-list v-if="!railActive && isDesktopLocalNav" density="compact" class="nav-device-header-list">
        <DesktopNavItem
          to="/onboarding"
          :title="desktopCtx.deviceName.value"
          :subtitle="desktopCtx.accountEmail.value || (desktopCtx.status.value?.is_guest ? t('mh.dev.guestBadge') : t('mh.nav.overview'))"
          sf-icon="laptop"
          test-id="desktop-device-header"
        />
      </v-list>

      <!-- Organization switcher: plain title when only 1 org; dropdown switcher when > 1 orgs exist. -->
      <v-list v-else-if="!railActive" density="compact" class="nav-org-switcher-list">
        <v-menu
          v-if="tenantStore.tenants.length > 1"
          @update:model-value="(open: boolean) => open && orgBadges.fetchSummary()"
        >
          <template #activator="{ props: menuProps }">
            <v-list-item
              v-bind="menuProps"
              :title="tenantStore.current?.name || t('mh.layout.selectOrg')"
              prepend-icon="mdi-domain"
              data-testid="org-switcher-trigger"
            >
              <template #append>
                <!-- P4 — dot = some OTHER org has unread activity -->
                <v-badge
                  v-if="orgBadges.anyForeignActivity(tenantStore.current?.id ?? null)"
                  dot
                  color="error"
                  inline
                  class="mr-1"
                />
                <v-icon size="small">mdi-chevron-down</v-icon>
              </template>
            </v-list-item>
          </template>
          <v-list density="compact">
            <v-list-item
              v-for="tenant in tenantStore.tenants"
              :key="tenant.id"
              :title="tenant.name"
              :subtitle="tenant.slug"
              :active="tenantStore.current?.id === tenant.id"
              color="primary"
              prepend-icon="mdi-domain"
              @click="selectTenant(tenant)"
            >
              <template #append>
                <!-- P4 — per-org badges: unread notifications, plus an
                     amber marker when devices went offline/stale while parked -->
                <v-badge
                  v-if="tenantStore.current?.id !== tenant.id && orgBadges.badgeCount(tenant.id) > 0"
                  :content="orgBadges.badgeCount(tenant.id)"
                  color="error"
                  inline
                />
                <v-icon
                  v-if="tenantStore.current?.id !== tenant.id && orgBadges.hasDeviceEvents(tenant.id)"
                  size="x-small"
                  color="warning"
                  class="ml-1"
                >
                  mdi-monitor-off
                </v-icon>
              </template>
            </v-list-item>
            <v-divider />
            <v-list-item
              :title="t('mh.layout.newOrg')"
              prepend-icon="mdi-plus"
              @click="showCreateOrg = true"
            />
            <v-list-item
              :title="t('mh.layout.allOrgs')"
              prepend-icon="mdi-view-grid-outline"
              @click="goHome"
            />
          </v-list>
        </v-menu>
        <v-list-item
          v-else
          :title="tenantStore.current?.name || t('mh.layout.selectOrg')"
          prepend-icon="mdi-domain"
          data-testid="org-title-static"
        />
      </v-list>

      <v-divider />

      <!-- Grouped Apple-Native Offline-First Desktop Sidebar (Game Boost is Windows-only on Desktop) -->
      <v-list v-if="isDesktopLocalNav" density="compact" nav class="nav-main-list" data-testid="nav-desktop-offline">
        <v-list-subheader v-if="!railActive" class="nav-section-header">
          {{ t('nav.sectionWorkspace') }}
        </v-list-subheader>
        <DesktopNavItem to="/overview" sf-icon="overview" :title="t('mh.nav.overview')" test-id="nav-desktop-overview" />
        <DesktopNavItem to="/devices" sf-icon="devices" :title="t('mh.nav.devices')" test-id="nav-desktop-devices" />
        <DesktopNavItem to="/vpn" sf-icon="vpn" :title="t('nav.vpn')" test-id="nav-desktop-vpn" />
        <DesktopNavItem
          v-if="showDesktopGameBoost"
          to="/game-boost"
          sf-icon="game-boost"
          :title="t('mh.vpn.gameBoost.tab')"
          test-id="nav-desktop-game-boost"
        />
        <DesktopNavItem
          v-if="showDesktopSafeBrowser"
          to="/safe-browser"
          sf-icon="safe-browser"
          :title="t('mh.nav.safeBrowser')"
          test-id="nav-desktop-safe-browser"
        />

        <v-divider class="my-2" />
        <v-list-subheader v-if="!railActive" class="nav-section-header">
          {{ isZhLocale ? '互联与共享' : 'Connect & Share' }}
        </v-list-subheader>
        <DesktopNavItem to="/sharing" sf-icon="sharing" :title="t('mh.nav.sharing')" test-id="nav-desktop-sharing" />
        <DesktopNavItem to="/forwards" sf-icon="forwards" :title="t('mh.nav.servicesAndTunnels')" test-id="nav-desktop-forwards" />
        <DesktopNavItem to="/quickdrop" sf-icon="quickdrop" :title="t('mh.quickDrop.title')" test-id="nav-desktop-quickdrop" />
        <DesktopNavItem to="/clipboard" sf-icon="clipboard" :title="t('mh.clipboard.title')" test-id="nav-desktop-clipboard" />

        <v-divider class="my-2" />
        <v-list-subheader v-if="!railActive" class="nav-section-header">
          {{ isZhLocale ? '算力与告警' : 'Compute & Alerts' }}
        </v-list-subheader>
        <DesktopNavItem to="/gpu" sf-icon="gpu" :title="t('nav.gpuServers')" test-id="nav-desktop-gpu" />
        <DesktopNavItem to="/alerts" sf-icon="alerts" :title="t('mh.alerts.title')" test-id="nav-desktop-alerts" />

        <v-divider class="my-2" />
        <DesktopNavItem to="/onboarding" sf-icon="accounts" :title="t('mh.nav.account')" test-id="nav-desktop-onboarding" />
        <DesktopNavItem to="/settings" sf-icon="settings" :title="t('nav.settings')" test-id="nav-desktop-settings" />
      </v-list>

      <!-- Calm, flat Apple-native Web sidebar IA: zero collapsible sub-trees. -->
      <v-list v-else-if="tenantId" density="compact" nav class="nav-main-list">
        <!-- 1. Workspace -->
        <v-list-subheader v-if="!railActive" class="nav-section-header">
          {{ t('nav.sectionWorkspace') }}
        </v-list-subheader>
        <v-list-item
          :to="`/tenant/${tenantId}`"
          :title="t('mh.nav.overview')"
          exact
          data-testid="nav-overview"
        >
          <template #prepend><span class="mh-nav-sf-icon"><SfIcon name="overview" :size="17" /></span></template>
        </v-list-item>
        <v-list-item
          v-if="showFleetNav"
          :to="`/tenant/${tenantId}/devices`"
          :active="isDevicesActive"
          :title="t('mh.nav.devices')"
          data-testid="nav-devices"
        >
          <template #prepend><span class="mh-nav-sf-icon"><SfIcon name="devices" :size="17" /></span></template>
        </v-list-item>
        <v-list-item
          v-if="caps.has('fleet')"
          :to="`/tenant/${tenantId}/sharing`"
          :active="isSharingActive"
          :title="t('mh.nav.sharing')"
          data-testid="nav-sharing"
        >
          <template #prepend><span class="mh-nav-sf-icon"><SfIcon name="sharing" :size="17" /></span></template>
        </v-list-item>
        <v-list-item
          v-if="showFleetNav"
          :to="`/tenant/${tenantId}/gpu`"
          :title="t('nav.gpuServers')"
          data-testid="nav-gpu-servers"
        >
          <template #prepend><span class="mh-nav-sf-icon"><SfIcon name="gpu" :size="17" /></span></template>
        </v-list-item>
        <v-list-item
          :to="`/tenant/${tenantId}/terminal`"
          :title="t('mh.terminal.title')"
          data-testid="nav-terminal"
        >
          <template #prepend><span class="mh-nav-sf-icon"><SfIcon name="terminal" :size="17" /></span></template>
        </v-list-item>
        <v-list-item
          v-if="caps.has('network')"
          :to="`/tenant/${tenantId}/vpn`"
          :title="t('nav.vpn')"
          data-testid="nav-vpn"
        >
          <template #prepend><span class="mh-nav-sf-icon"><SfIcon name="vpn" :size="17" /></span></template>
        </v-list-item>
        <v-list-item
          v-if="caps.has('network')"
          :to="`/tenant/${tenantId}/game-boost`"
          :title="t('mh.vpn.gameBoost.tab')"
          data-testid="nav-game-boost"
        >
          <template #prepend><span class="mh-nav-sf-icon"><SfIcon name="game-boost" :size="17" /></span></template>
        </v-list-item>
        <v-list-item
          v-if="caps.has('network')"
          :to="`/tenant/${tenantId}/public-ingress`"
          :title="t('mh.nav.servicesAndTunnels')"
          data-testid="nav-public-ingress"
        >
          <template #prepend><span class="mh-nav-sf-icon"><SfIcon name="forwards" :size="17" /></span></template>
        </v-list-item>
        <v-list-item
          v-if="showFleetNav && caps.has('network')"
          :to="`/tenant/${tenantId}/network/servers`"
          :active="isNetworkActive"
          :title="t('nav.network')"
          data-testid="nav-network"
        >
          <template #prepend><span class="mh-nav-sf-icon"><SfIcon name="network" :size="17" /></span></template>
        </v-list-item>
        <v-list-item
          :to="`/tenant/${tenantId}/quickdrop`"
          :title="t('mh.quickDrop.title')"
          data-testid="nav-quickdrop"
        >
          <template #prepend><span class="mh-nav-sf-icon"><SfIcon name="quickdrop" :size="17" /></span></template>
        </v-list-item>
        <v-list-item
          :to="`/tenant/${tenantId}/clipboard`"
          :title="t('mh.clipboard.title')"
          data-testid="nav-clipboard"
        >
          <template #prepend><span class="mh-nav-sf-icon"><SfIcon name="clipboard" :size="17" /></span></template>
        </v-list-item>

        <!-- 2. Operations -->
        <template v-if="canSeeMonitoring || canSeeExecAudit">
          <v-divider class="my-2" />
          <v-list-subheader v-if="!railActive" class="nav-section-header">
            {{ t('mh.nav.sectionOperations') }}
          </v-list-subheader>
          <v-list-item
            :to="monitoringTarget"
            :active="isMonitoringActive"
            :title="t('mh.nav.monitoring')"
            data-testid="nav-monitoring"
          >
            <template #prepend><span class="mh-nav-sf-icon"><SfIcon name="monitoring" :size="17" /></span></template>
          </v-list-item>
          <v-list-item
            :to="`/tenant/${tenantId}/monitoring/alerts`"
            :title="t('mh.alerts.title')"
            data-testid="nav-alerts"
          >
            <template #prepend><span class="mh-nav-sf-icon"><SfIcon name="alerts" :size="17" /></span></template>
          </v-list-item>
        </template>
      </v-list>

      <!-- 3. Dedicated Superadmin Console (ANY logged-in superadmin account, :443 & :57006)
              + PersonalWeb trusted_workspace operator pages -->
      <template v-if="(!isDesktopLocalNav && auth.isPlatformAdmin) || (superAdminBuild && auth.isSuperAdminWorkspace)">
        <v-divider class="my-1" />
        <v-list density="compact" nav class="nav-secondary-list">
          <v-list-subheader v-if="!railActive" class="nav-section-header">
            {{ t('nav.sectionPlatform') }}
          </v-list-subheader>
          <v-list-item
            v-if="!isDesktopLocalNav && auth.isPlatformAdmin"
            :to="tenantId ? `/tenant/${tenantId}/superadmin` : '/superadmin'"
            :active="isSuperadminActive"
            :title="t('mh.nav.superadmin')"
            data-testid="nav-superadmin"
          >
            <template #prepend><span class="mh-nav-sf-icon"><SfIcon name="superadmin" :size="17" /></span></template>
          </v-list-item>
          <v-list-item
            v-if="superAdminBuild && auth.isSuperAdminWorkspace"
            to="/accounts"
            :active="isAccountsActive"
            :title="t('mh.nav.accounts')"
            data-testid="nav-platform-accounts"
          >
            <template #prepend><span class="mh-nav-sf-icon"><SfIcon name="accounts" :size="17" /></span></template>
          </v-list-item>
          <v-list-item
            v-if="superAdminBuild && auth.isSuperAdminWorkspace"
            to="/observability"
            :title="t('nav.observability')"
            data-testid="nav-observability"
          >
            <template #prepend><span class="mh-nav-sf-icon"><SfIcon name="observability" :size="17" /></span></template>
          </v-list-item>
        </v-list>
      </template>
    </v-navigation-drawer>

    <!-- FR-125 — the remote viewer on a phone held sideways takes the whole
         page; its own pull-tab brings its toolbar back, and leaving the mode
         (or the page) brings this bar back. -->
    <v-app-bar v-if="!embedChromeHidden" density="compact" flat class="app-topbar" :model-value="!immersiveViewer">
      <template #prepend>
        <v-badge
          v-if="mobile"
          dot
          color="error"
          :model-value="orgBadges.anyForeignActivity(tenantStore.current?.id ?? null)"
          offset-x="10"
          offset-y="10"
        >
          <v-app-bar-nav-icon :aria-label="t('mh.layout.menu')" @click="drawer = !drawer" />
        </v-badge>
      </template>
      <v-app-bar-title class="app-bar-title-truncate">
        {{ pageTitle }}
      </v-app-bar-title>

      <template #append>
        <v-btn v-if="!isDesktopLocalNav" variant="text" icon="mdi-magnify" size="small" :aria-label="t('common.search')" @click="showSearch = true" />
        <v-btn
          variant="text"
          icon
          size="small"
          class="d-none d-sm-inline-flex"
          data-testid="appbar-theme-toggle"
          :aria-label="isDark ? t('mh.layout.lightMode') : t('mh.layout.darkMode')"
          @click="toggleTheme"
        >
          <SfIcon :name="isDark ? 'sun' : 'moon'" :size="17" />
        </v-btn>
        <v-menu>
          <template #activator="{ props: langProps }">
            <v-btn
              variant="text"
              icon="mdi-translate"
              size="small"
              v-bind="langProps"
              :title="$t('mh.lang.label')"
              :aria-label="$t('mh.lang.label')"
              data-testid="language-menu"
            />
          </template>
          <v-list density="compact">
            <v-list-item
              v-for="l in LOCALES"
              :key="l.code"
              :title="l.label"
              :active="currentLocale === l.code"
              color="primary"
              :data-testid="`language-${l.code}`"
              @click="onPickLocale(l.code)"
            />
          </v-list>
        </v-menu>
        <v-menu v-if="!isDesktopLocalNav" v-model="showNotifications" :close-on-content-click="false">
          <template #activator="{ props: menuProps }">
            <v-btn variant="text" icon size="small" v-bind="menuProps">
              <v-badge
                :content="notificationStore.unreadCount"
                :model-value="notificationStore.unreadCount > 0"
                color="error"
                overlap
              >
                <v-icon>mdi-bell-outline</v-icon>
              </v-badge>
            </v-btn>
          </template>
          <notification-panel @close="showNotifications = false" />
        </v-menu>
        <v-menu v-if="auth.isAuthenticated">
          <template #activator="{ props }">
            <v-btn variant="text" icon v-bind="props" size="small">
              <v-avatar size="28" color="primary">
                <span class="text-caption">{{ initials }}</span>
              </v-avatar>
            </v-btn>
          </template>
          <v-list density="compact">
            <v-list-item prepend-icon="mdi-account" :title="t('mh.layout.profile')" @click="goToProfile" />
            <v-list-item
              v-if="tenantId && !isDesktopLocalNav"
              prepend-icon="mdi-shield-crown-outline"
              :title="t('mh.mgmtDevices.title')"
              :to="{ name: 'management-devices', params: { tenantId } }"
              data-testid="user-menu-management-devices"
            />
            <v-list-item
              v-if="tenantId && !auth.isSuperAdminWorkspace"
              prepend-icon="mdi-devices"
              :title="t('mh.pairing.title')"
              data-testid="pair-browser-menu"
              @click="pairing.open = true"
            />
            <v-list-item
              prepend-icon="mdi-book-open-variant"
              :title="t('mh.layout.docs')"
              :href="appPath('/docs/')"
              target="_blank"
              rel="noopener"
            />
            <v-list-item
              v-if="xs"
              :prepend-icon="isDark ? 'mdi-weather-sunny' : 'mdi-weather-night'"
              :title="isDark ? t('mh.layout.lightMode') : t('mh.layout.darkMode')"
              @click="toggleTheme"
            />
            <v-list-item prepend-icon="mdi-logout" :title="t('auth.logout')" @click="handleLogout" />
          </v-list>
        </v-menu>
      </template>
    </v-app-bar>

    <v-main
      ref="mainRef"
      class="app-main-no-scroll"
      :class="{
        'app-main--embed': embedChromeHidden,
        'app-main--desktop-panes': isDesktopLocalNav && !embedChromeHidden,
      }"
    >
      <div v-if="showRouteProgress" class="mh-route-progress-slot" aria-hidden="true">
        <v-progress-linear color="primary" indeterminate height="2" />
      </div>
      <v-alert
        v-if="!embedChromeHidden && !isDesktopLocalNav && wsStore.status === 'connecting'"
        type="warning"
        density="compact"
        variant="tonal"
        closable
        class="ws-status-banner"
      >
        {{ t('mh.layout.connecting') }}
      </v-alert>
      <v-alert
        v-else-if="!embedChromeHidden && !isDesktopLocalNav && wsStore.status === 'disconnected'"
        type="error"
        density="compact"
        variant="tonal"
        closable
        class="ws-status-banner"
      >
        {{ t('mh.layout.reconnecting') }}
      </v-alert>
      <!-- #1631 — keyed by `meta.remountOn` so the remote viewer follows the
           device in the URL; every other route keeps the plain reuse. -->
      <keyed-router-view />
    </v-main>

    <!-- Global search dialog -->
    <search-dialog v-model="showSearch" />
    <BrowserPairingDialog
      v-if="pairing.open && pairingTenantId && auth.isAuthenticated"
      :key="pairingTenantId"
      :tenant-id="pairingTenantId"
      :organization="pairingOrganization"
    />

    <!-- New organization dialog (reachable from the org switcher) -->
    <v-dialog v-model="showCreateOrg" max-width="420">
      <v-card>
        <v-card-title>{{ t('mh.layout.newOrg') }}</v-card-title>
        <v-card-text>
          <v-form ref="createOrgForm" @submit.prevent="handleCreateOrg">
            <v-text-field
              v-model="orgName"
              :label="t('mh.layout.orgName')"
              :rules="[rules.required]"
              @update:model-value="autoSlugFromName"
            />
            <v-text-field
              v-model="orgSlug"
              :label="t('mh.layout.orgSlug')"
              :hint="t('mh.layout.orgSlugHint')"
              :rules="[rules.required, rules.slug]"
              @update:model-value="orgSlugTouched = true"
            />
          </v-form>
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="showCreateOrg = false">{{ t('common.cancel') }}</v-btn>
          <v-btn color="primary" :loading="creatingOrg" @click="handleCreateOrg">{{ t('mh.layout.create') }}</v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
  </v-app>
</template>

<script setup lang="ts">
import { appPath } from '@/utils/deployment'
import { ref, computed, watch, nextTick, onMounted, onUnmounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useTheme, useDisplay } from 'vuetify'
import { useI18n } from 'vue-i18n'
import { LOCALES, setLocale } from '@/plugins/i18n'
import { isRouteNavigating } from '@/plugins/router'
import { createIntentPrefetcher, scheduleIdleChunkWarmup } from '@/plugins/routeLoaders'
import { prefetchResource, useDelayedBusy } from '@/composables/useAsyncResource'
import { KEEP_ALIVE_INCLUDE, useKeepAliveEpoch } from '@/composables/useKeepAliveState'
import { useAuth } from '@/composables/useAuth'
import { useAccountApprovalStore } from '@/stores/accountApproval'
import { useBrand } from '@/composables/useBrand'
import { useRouteTenantSync } from '@/composables/useRouteTenantSync'
import { useTenantStore } from '@/stores/tenant'
import {
  canSeeFleetNav,
  canViewExecAudit,
  canViewMonitoring,
} from '@/utils/permissions'
import { useAgentStore } from '@/stores/agents'
import { useNotificationStore } from '@/stores/notification'
import { useOrgBadgesStore } from '@/stores/orgBadges'
import { useWsStore } from '@/stores/ws'
import { useCapabilitiesStore } from '@/stores/capabilities'
import NotificationPanel from '@/components/layout/NotificationPanel.vue'
import DesktopNavItem from '@/components/layout/DesktopNavItem.vue'
import SfIcon from '@/components/common/SfIcon.vue'
import KeyedRouterView from '@/components/layout/KeyedRouterView.vue'
import SearchDialog from '@/components/layout/SearchDialog.vue'
import BrowserPairingDialog from '@/components/layout/BrowserPairingDialog.vue'
import { pairing } from '@/composables/useBrowserPairing'
import { useSnackbar } from '@/composables/useSnackbar'
import { useValidation } from '@/composables/useValidation'
import { immersiveViewer } from '@/composables/useImmersiveViewer'
import { isEmbedChromeHidden } from '@/views/network/globeEmbedParams'
import {
  currentBuildTarget,
  getPlatformAdapter,
  isDesktopGameBoostSupported,
  isSuperAdminBuildEnabled,
  isTauriRuntime,
} from '@/platform'
import { getSafeBrowserCapabilities } from '@/platform/safeBrowser'
import { invokeDesktop, useDesktopContext } from '@/composables/useDesktopContext'

const superAdminBuild = isSuperAdminBuildEnabled()
const isDesktopLocalNav = computed(() => currentBuildTarget() === 'desktop' || isTauriRuntime())
const showDesktopGameBoost = computed(() => isDesktopGameBoostSupported())
const safeBrowserSupported = ref(false)
const showDesktopSafeBrowser = computed(() => isTauriRuntime() && safeBrowserSupported.value)
const desktopCtx = useDesktopContext()
const { t: i18nT, locale: i18nLocale } = useI18n()
const isZhLocale = computed(() => String(i18nLocale.value).startsWith('zh'))
void i18nT

const { mobile, xs } = useDisplay()
const { showError: showCreateOrgError } = useSnackbar()
const { rules } = useValidation()
const { auth, logout: handleLogout } = useAuth()
const accountApproval = useAccountApprovalStore()
const tenantStore = useTenantStore()
const notificationStore = useNotificationStore()
const orgBadges = useOrgBadgesStore()
const wsStore = useWsStore()
const caps = useCapabilitiesStore()
const agentStore = useAgentStore()
const route = useRoute()
const router = useRouter()
const theme = useTheme()
const { logo: brandLogo } = useBrand()

const embedChromeHidden = computed(() => isEmbedChromeHidden(route))

function goToProfile() {
  if (auth.user?.id) {
    router.push({ name: 'profile', params: { userId: auth.user.id } })
  }
}

const drawer = ref(!mobile.value)
const rail = ref(false)
const railActive = computed(() => !mobile.value && rail.value)

const mainRef = ref<{ $el: HTMLElement } | null>(null)
const showRouteProgress = useDelayedBusy(isRouteNavigating, 150)
const keepAliveEpoch = useKeepAliveEpoch()
const scrollTopByPath = new Map<string, number>()

watch(keepAliveEpoch, () => {
  scrollTopByPath.clear()
})

watch(
  () => route.path,
  (nextPath, prevPath) => {
    // Desktop pages each own their own `.mh-desktop-page-pane` scroll container
    // (passive tracking + post-paint restore inside `defineDesktopPage`).
    if (isDesktopLocalNav.value) return
    const el = mainRef.value?.$el
    if (!el) return
    if (prevPath) {
      scrollTopByPath.set(prevPath, el.scrollTop)
      if (scrollTopByPath.size > 32) {
        const oldest = scrollTopByPath.keys().next().value
        if (oldest !== undefined) scrollTopByPath.delete(oldest)
      }
    }
    const matchedComp = route.matched[route.matched.length - 1]?.components?.default as
      | { name?: string; __name?: string }
      | undefined
    const compName = matchedComp?.name || matchedComp?.__name || ''
    const shouldRestore = Boolean(compName && KEEP_ALIVE_INCLUDE.includes(compName))
    const targetTop = shouldRestore ? (scrollTopByPath.get(nextPath) ?? 0) : 0
    void nextTick(() => {
      el.scrollTo?.({ top: targetTop })
    })
  },
)

function extractNavPath(target: EventTarget | null): string | null {
  if (!(target instanceof Element)) return null
  const anchor = target.closest('a[href]') as HTMLAnchorElement | null
  if (!anchor) return null
  const rawHref = anchor.getAttribute('href') || ''
  if (!rawHref) return null
  if (rawHref.startsWith('#/')) {
    return rawHref.slice(1).split(/[?#]/, 1)[0] || null
  }
  if (rawHref.startsWith('/')) {
    const base = (import.meta.env.BASE_URL || '/').replace(/\/+$/, '')
    const stripped = base && rawHref.startsWith(`${base}/`) ? rawHref.slice(base.length) : rawHref
    return stripped.split(/[?#]/, 1)[0] || '/'
  }
  return null
}

function warmDataForPath(path: string): void {
  if (disposed || !path || path === route.path || isDesktopLocalNav.value) return

  // Web tenant data warmers (strictly non-clobbering: skip filter-dependent or
  // live-polled singleton stores so hovering never overwrites active filters or scopes).
  const tid = tenantId.value
  if (!tid || !auth.isAuthenticated) return
  if (path === `/tenant/${tid}/public-ingress` && caps.has('network')) {
    const isAdmin = auth.isSuperAdminWorkspace
    prefetchResource(`web:ingress:${tid}:${isAdmin}`, async () => {
      const { buildPublicIngressScopeKey, usePublicIngressStore } = await import('@/stores/publicIngress')
      const store = usePublicIngressStore()
      const wantedKey = buildPublicIngressScopeKey({ tenantId: tid, isPlatformAdmin: isAdmin })
      if (store.loadedScopeKey === wantedKey || store.loading) return true
      await store.fetchAll({ tenantId: tid, isPlatformAdmin: isAdmin })
      return true
    }, { staleTimeMs: 12_000 })
  } else if (path === `/tenant/${tid}/clipboard`) {
    prefetchResource('web:clipboard:history', () => getPlatformAdapter().clipboard.getHistory(), { staleTimeMs: 8_000 })
  }
}

const intentPrefetch = createIntentPrefetcher({
  hoverDelayMs: 60,
  warmData: warmDataForPath,
})

function onNavPointerOver(e: Event) {
  if (isDesktopLocalNav.value) return
  const path = extractNavPath(e.target)
  if (path && path !== route.path) intentPrefetch.onHover(path)
}

function onNavPointerDown(e: Event) {
  // Desktop sidebar items navigate immediately on primary mouse pointerdown via
  // `DesktopNavItem` without running speculative chunk/IPC warmers first.
  if (isDesktopLocalNav.value) return
  const path = extractNavPath(e.target)
  if (!path || path === route.path) return
  intentPrefetch.onIntent(path)
}

function onNavFocusIn(e: Event) {
  if (isDesktopLocalNav.value) return
  const path = extractNavPath(e.target)
  if (path && path !== route.path) intentPrefetch.onHover(path)
}

// ── Resizable drawer ─────────────────────────────────────────────
const NAV_WIDTH_KEY = 'meshharbor-nav-width'
const NAV_WIDTH_DEFAULT = 224
function loadNavWidth(): number {
  try {
    const v = Number(localStorage.getItem(NAV_WIDTH_KEY))
    if (Number.isFinite(v) && v >= 192 && v <= 520) return v
  } catch {
    /* private browsing */
  }
  return NAV_WIDTH_DEFAULT
}
const navWidth = ref(loadNavWidth())
function onNavResizeMove(e: MouseEvent) {
  navWidth.value = Math.min(520, Math.max(192, e.clientX))
}
function stopNavResize() {
  document.removeEventListener('mousemove', onNavResizeMove)
  document.removeEventListener('mouseup', stopNavResize)
  document.body.style.cursor = ''
  document.body.style.userSelect = ''
  try {
    localStorage.setItem(NAV_WIDTH_KEY, String(navWidth.value))
  } catch {
    /* private browsing */
  }
}
function startNavResize() {
  document.addEventListener('mousemove', onNavResizeMove)
  document.addEventListener('mouseup', stopNavResize)
  document.body.style.cursor = 'col-resize'
  document.body.style.userSelect = 'none'
}

const showNotifications = ref(false)
const showSearch = ref(false)

const isDark = computed(() => theme.global.current.value.dark)

function syncDocumentThemeGround(mode: 'light' | 'dark') {
  if (typeof document === 'undefined') return
  const root = document.documentElement
  root.setAttribute('data-mh-theme', mode)
  root.style.backgroundColor = mode === 'dark' ? '#141416' : '#F5F5F7'
  root.style.colorScheme = mode
}

watch(
  isDark,
  (dark) => {
    syncDocumentThemeGround(dark ? 'dark' : 'light')
  },
  { immediate: true },
)

function toggleTheme() {
  const next = isDark.value ? 'light' : 'dark'
  theme.global.name.value = next
  syncDocumentThemeGround(next)
  localStorage.setItem('meshharbor-theme', next)
  if (isTauriRuntime()) {
    void invokeDesktop('cmd_ui_appearance_set', { mode: next }).catch(() => {})
  }
}

function onPickLocale(code: (typeof LOCALES)[number]['code']) {
  setLocale(code)
  if (isTauriRuntime()) {
    void invokeDesktop('set_ui_language', { language: code }).catch(() => {})
  }
}

const tenantId = computed(
  () => (route.params.tenantId as string | undefined) || tenantStore.current?.id || '',
)
const pairingTenantId = computed(() => tenantId.value)
const pairingOrganization = computed(() =>
  tenantStore.tenants.find(tenant => tenant.id === pairingTenantId.value)?.name || pairingTenantId.value,
)

function platformEntered(id: string) {
  showSearch.value = false
  void router.replace(caps.has('fleet')
    ? { name: 'devices', params: { tenantId: id } }
    : { name: 'observability' })
}

watch(() => auth.user?.id, () => {
  pairing.open = false
}, { immediate: true })
watch(tenantId, () => { pairing.open = false })
watch(() => pairing.generation, () => {
  void auth.refreshPlatformAccess()
})
watch([() => auth.user?.id, () => route.query.platform], async ([id, requested]) => {
  if (!id || requested !== '1') return
  const query = { ...route.query }
  delete query.platform
  void router.replace({ query, hash: route.hash })
  // Only PersonalWeb trusted_workspace may enter Super-Admin mode; ordinary :443 stays personal.
  if (auth.isSuperAdminWorkspace && auth.platformAccess?.tenant_id) {
    if (route.name === 'my-devices' || route.name === 'dashboard') {
      platformEntered(auth.platformAccess.tenant_id)
    }
    return
  }
  const access = auth.platformAccess ?? await auth.refreshPlatformAccess()
  if (auth.user?.id !== id) return
  if (auth.isSuperAdminWorkspace && access?.tenant_id) {
    platformEntered(access.tenant_id)
  }
}, { immediate: true })
watch([() => auth.user?.id, () => auth.platformActive], ([id, active]) => {
  accountApproval.reset()
  if (!id || !auth.isAuthenticated || auth.leavingPlatform) return
  if (!active && !auth.platformAccess) {
    void auth.refreshPlatformAccess()
  }
}, { immediate: true })
watch(
  () => auth.isSuperAdminWorkspace,
  (active) => {
    if (!active) return
    pairing.open = false
    if (
      auth.platformAccess?.tenant_id &&
      (route.name === 'my-devices' || route.name === 'dashboard')
    ) {
      platformEntered(auth.platformAccess.tenant_id)
    }
  },
  { immediate: true },
)

useRouteTenantSync(route)

watch(
  () => tenantStore.current?.id ?? null,
  (tid) => {
    wsStore.setTenantAffinity(tid)
    if (tid) void tenantStore.fetchMyMembership(tid)
  },
  { immediate: true },
)

const showFleetNav = computed(
  () => caps.has('fleet') && (auth.isSuperAdminWorkspace || canSeeFleetNav(tenantStore.myPermissions, tenantStore.isOwner)),
)
const canSeeExecAudit = computed(() =>
  canViewExecAudit(tenantStore.myPermissions, tenantStore.isOwner),
)
const canSeeMonitoring = computed(() =>
  canViewMonitoring(tenantStore.myPermissions, tenantStore.isOwner),
)

const monitoringTarget = computed(() =>
  canSeeMonitoring.value
    ? `/tenant/${tenantId.value}/monitoring/live`
    : `/tenant/${tenantId.value}/monitoring/exec`,
)

const isDevicesActive = computed(
  () =>
    route.name === 'devices' ||
    route.name === 'management-devices' ||
    route.name === 'agent-remote' ||
    route.name === 'device-vpn',
)
const isSuperadminActive = computed(
  () => route.name === 'superadmin' || route.name === 'superadmin-root',
)
const isSharingActive = computed(
  () => route.name === 'sharing' || route.name === 'device-shares',
)
const isNetworkActive = computed(
  () => Boolean(tenantId.value) && route.path.startsWith(`/tenant/${tenantId.value}/network`),
)
const isMonitoringActive = computed(
  () => Boolean(tenantId.value) && route.path.startsWith(`/tenant/${tenantId.value}/monitoring`),
)
const isAccountsActive = computed(
  () =>
    route.name === 'platform-accounts' ||
    route.name === 'account-approval' ||
    (Boolean(tenantId.value) && route.path.startsWith(`/tenant/${tenantId.value}/admin`)),
)

watch(
  [tenantId, showFleetNav, () => auth.platformActive] as const,
  ([tid, fleet]) => {
    if (tid && fleet) void agentStore.fetchAgents(tid, { scope: 'own' }).catch(() => {})
  },
  { immediate: true },
)

const { t, locale: currentLocale } = useI18n()
const pageTitle = computed(() => {
  const titleKey = route.meta?.titleKey
  return typeof titleKey === 'string' && titleKey ? t(titleKey) : t('app.name')
})

const initials = computed(() => {
  const name = auth.user?.display_name || auth.user?.username || '?'
  return name.charAt(0).toUpperCase()
})

interface Tenant {
  id: string
  name: string
  slug: string
}

function goHome() {
  router.push(isDesktopLocalNav.value ? '/overview' : '/')
}

function selectTenant(t: Tenant) {
  tenantStore.setCurrent(t as never)
  orgBadges.clearForTenant(t.id)
  router.push(`/tenant/${t.id}`)
}

// ── New-organization dialog ─────────────────────────────────────
const showCreateOrg = ref(false)
const createOrgForm = ref()
const orgName = ref('')
const orgSlug = ref('')
const orgSlugTouched = ref(false)
const creatingOrg = ref(false)

function slugify(name: string): string {
  return name
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
}

function autoSlugFromName() {
  if (!orgSlugTouched.value) orgSlug.value = slugify(orgName.value)
}

async function handleCreateOrg() {
  const { valid } = await createOrgForm.value.validate()
  if (!valid) return
  creatingOrg.value = true
  try {
    const tenant = await tenantStore.createTenant(orgName.value, orgSlug.value)
    showCreateOrg.value = false
    orgName.value = ''
    orgSlug.value = ''
    orgSlugTouched.value = false
    router.push(`/tenant/${tenant.id}`)
  } catch (e) {
    const msg = e instanceof Error ? e.message : t('mh.layout.createOrgFailed')
    showCreateOrgError(
      msg.includes('duplicate') || msg.includes('E11000')
        ? t('mh.layout.slugTaken')
        : msg,
    )
  } finally {
    creatingOrg.value = false
  }
}

function onSearchShortcut(e: KeyboardEvent) {
  if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
    e.preventDefault()
    showSearch.value = true
  }
}

let disposed = false
let wsResyncPending = false
let cancelIdleWarmup: (() => void) | null = null

function runWsResync() {
  if (disposed) return
  wsResyncPending = false
  orgBadges.fetchSummary()
  if (!tenantId.value) return
  if (showFleetNav.value) void agentStore.fetchAgents(tenantId.value, { scope: 'own' }).catch(() => {})
}

function onWsReconnected() {
  if (disposed) return
  if (typeof document !== 'undefined' && document.hidden) {
    wsResyncPending = true
    return
  }
  runWsResync()
}

function onAppVisibilityChange() {
  if (disposed) return
  if (wsResyncPending && typeof document !== 'undefined' && !document.hidden) {
    runWsResync()
  }
}

onMounted(async () => {
  // P1-26: Register lifecycle-owned listeners synchronously before any `await`
  // and guard post-await initialization with `disposed` so rapid unmounts
  // during `fetchTenants()` can never leak global listeners or stale callbacks.
  window.addEventListener('keydown', onSearchShortcut)
  window.addEventListener('ws:reconnected', onWsReconnected)
  document.addEventListener('visibilitychange', onAppVisibilityChange)
  if (route.query.platformExit === 'unconfirmed') {
    showCreateOrgError(t('mh.platformAccess.exitUnconfirmed'))
    const query = { ...route.query }
    delete query.platformExit
    void router.replace({ query })
  }
  if (isDesktopLocalNav.value) {
    // Desktop routes use instant synchronous page shells (`defineDesktopPage`)
    // and load their selected body after the shell paints, avoiding background
    // import/eval bursts contending with early user clicks.
    if (isTauriRuntime()) {
      void getSafeBrowserCapabilities()
        .then((caps) => {
          if (!disposed) safeBrowserSupported.value = Boolean(caps.supported)
        })
        .catch(() => {
          if (!disposed) safeBrowserSupported.value = false
        })
    }
    return
  }
  await tenantStore.fetchTenants()
  if (disposed) return
  if (!embedChromeHidden.value) {
    notificationStore.fetchUnreadCount()
    orgBadges.fetchSummary()
    const tid = tenantId.value
    if (tid) {
      cancelIdleWarmup = scheduleIdleChunkWarmup([
        `/tenant/${tid}/devices`,
        `/tenant/${tid}/vpn`,
        `/tenant/${tid}/gpu`,
        `/tenant/${tid}/sharing`,
        `/tenant/${tid}`,
      ])
    }
  }
})

onUnmounted(() => {
  disposed = true
  wsResyncPending = false
  intentPrefetch.cancel()
  cancelIdleWarmup?.()
  cancelIdleWarmup = null
  window.removeEventListener('keydown', onSearchShortcut)
  window.removeEventListener('ws:reconnected', onWsReconnected)
  document.removeEventListener('visibilitychange', onAppVisibilityChange)
  document.removeEventListener('mousemove', onNavResizeMove)
  document.removeEventListener('mouseup', stopNavResize)
})
</script>

<style scoped>
.app-brand-logo {
  display: block;
  height: 26px;
  max-width: 138px;
  width: auto;
  object-fit: contain;
}

.app-nav :deep(.v-navigation-drawer__content) {
  scrollbar-width: thin; /* Firefox */
  scrollbar-color: transparent transparent;
}
.app-nav:hover :deep(.v-navigation-drawer__content) {
  scrollbar-color: rgba(var(--v-theme-on-surface), 0.25) transparent;
}
.app-nav :deep(.v-navigation-drawer__content)::-webkit-scrollbar {
  width: 6px;
}
.app-nav :deep(.v-navigation-drawer__content)::-webkit-scrollbar-track {
  background: transparent;
}
.app-nav :deep(.v-navigation-drawer__content)::-webkit-scrollbar-thumb {
  background: transparent;
  border-radius: 3px;
}
.app-nav:hover :deep(.v-navigation-drawer__content)::-webkit-scrollbar-thumb {
  background: rgba(var(--v-theme-on-surface), 0.25);
}

.nav-resize-handle {
  position: absolute;
  top: 0;
  bottom: 0;
  right: 0;
  width: 5px;
  cursor: col-resize;
  z-index: 10;
  transition: background-color 140ms ease-out;
}
.nav-resize-handle:hover {
  background: rgba(var(--v-theme-primary), 0.28);
}

.nav-device-header-list,
.nav-org-switcher-list {
  padding: 8px 10px !important;
}

.nav-org-switcher-list :deep(.v-list-item) {
  min-height: 36px !important;
  border-radius: 9px !important;
  background: var(--mh-tile-bg);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-tile-shadow);
  transition:
    background-color 140ms ease-out,
    border-color 140ms ease-out,
    box-shadow 140ms ease-out;
}

.nav-org-switcher-list :deep(.v-list-item:hover) {
  background: var(--mh-tile-hover);
  border-color: var(--mh-border-strong);
}

.nav-section-header {
  font-size: 11px !important;
  font-weight: 600 !important;
  letter-spacing: 0.012em;
  text-transform: none !important;
  line-height: 1.25 !important;
  min-height: 22px !important;
  height: auto !important;
  padding: 8px 10px 3px !important;
  color: rgba(var(--v-theme-on-surface), 0.5) !important;
}

.nav-main-list > .nav-section-header:first-child,
.nav-secondary-list > .nav-section-header:first-child {
  padding-top: 3px !important;
}

.nav-main-list,
.nav-secondary-list {
  padding-top: 4px !important;
  padding-bottom: 6px !important;
}

.nav-main-list :deep(.v-divider),
.nav-secondary-list :deep(.v-divider) {
  border-color: var(--mh-hairline-subtle) !important;
  margin-inline: 8px;
}

.app-topbar :deep(.v-toolbar__prepend) {
  padding-inline-start: 4px;
}

.app-topbar :deep(.v-toolbar__append) {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding-inline-end: 8px;
}

.app-topbar :deep(.v-btn--icon),
.app-topbar :deep(.v-app-bar-nav-icon) {
  width: 30px !important;
  height: 30px !important;
  border-radius: var(--mh-radius-sm) !important;
  border: 1px solid transparent;
  color: rgba(var(--v-theme-on-surface), 0.78);
  transition:
    background-color 140ms ease-out,
    border-color 140ms ease-out,
    color 140ms ease-out;
}

.app-topbar :deep(.v-btn--icon > .v-btn__overlay),
.app-topbar :deep(.v-app-bar-nav-icon > .v-btn__overlay) {
  opacity: 0 !important;
}

.app-topbar :deep(.v-btn--icon:hover),
.app-topbar :deep(.v-app-bar-nav-icon:hover) {
  background: var(--mh-tonal-neutral-bg) !important;
  border-color: var(--mh-hairline-subtle);
  color: rgb(var(--v-theme-on-surface));
}

.app-topbar :deep(.v-btn--icon[aria-expanded='true']) {
  background: var(--mh-tonal-primary-bg) !important;
  border-color: rgba(var(--v-theme-primary), 0.24);
  color: var(--mh-primary-ink);
}

.app-layout-root :deep(.v-application__wrap) {
  min-height: 0 !important;
  flex: 1 1 0 !important;
  overflow: hidden;
  height: 100%;
}

.app-main-no-scroll {
  overflow-y: auto !important;
  overflow-x: hidden !important;
  flex: 1 1 0 !important;
  min-height: 0 !important;
  display: flex !important;
  flex-direction: column !important;
}
.app-main--desktop-panes {
  overflow: hidden !important;
}
.app-main--embed {
  padding: 0 !important;
  overflow: hidden !important;
  width: 100vw;
  height: 100vh;
  height: 100dvh;
}

.ws-status-banner {
  flex: 0 0 auto;
  border-radius: 0;
}
.mh-route-progress-slot {
  position: sticky;
  top: 0;
  z-index: 20;
  height: 2px;
  margin-bottom: -2px;
  pointer-events: none;
}
.app-bar-title-truncate {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

@media (prefers-reduced-motion: reduce) {
  .nav-resize-handle,
  .nav-org-switcher-list :deep(.v-list-item),
  .app-topbar :deep(.v-btn--icon),
  .app-topbar :deep(.v-app-bar-nav-icon) {
    transition: none;
  }
}
</style>
