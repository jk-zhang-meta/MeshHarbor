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
        prepend-icon="mdi-menu"
        title=""
        @click="rail = false"
      />
      <v-list-item v-else style="cursor: pointer" @click="goHome">
        <img :src="brandLogo" alt="MeshHarbor · 织港" width="160" height="32" class="app-brand-logo" />
        <template v-if="!mobile" #append>
          <v-btn
            icon="mdi-chevron-double-left"
            size="x-small"
            variant="text"
            :aria-label="t('mh.layout.collapseSidebar')"
            @click.stop="rail = true"
          />
        </template>
      </v-list-item>

      <v-divider />

      <!-- Organization switcher: plain title when only 1 org; dropdown switcher when > 1 orgs exist. -->
      <v-list v-if="!railActive" density="compact">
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

      <!-- Calm, flat 7–8 item sidebar IA: zero collapsible sub-trees. -->
      <v-list v-if="tenantId" density="compact" nav class="nav-main-list">
        <!-- 1. Workspace -->
        <v-list-subheader v-if="!railActive" class="nav-section-header">
          {{ t('nav.sectionWorkspace') }}
        </v-list-subheader>
        <v-list-item
          :to="`/tenant/${tenantId}`"
          prepend-icon="mdi-view-dashboard-outline"
          :title="t('mh.nav.overview')"
          exact
          data-testid="nav-overview"
        />
        <v-list-item
          v-if="showFleetNav"
          :to="`/tenant/${tenantId}/devices`"
          :active="isDevicesActive"
          prepend-icon="mdi-monitor-multiple"
          :title="t(auth.platformActive ? 'mh.platformAccess.inventory' : 'mh.nav.devices')"
          data-testid="nav-devices"
        />
        <v-list-item
          v-if="showFleetNav"
          :to="`/tenant/${tenantId}/gpu`"
          prepend-icon="mdi-expansion-card"
          :title="t('nav.gpuServers')"
          data-testid="nav-gpu-servers"
        />
        <v-list-item
          v-if="caps.has('network')"
          :to="`/tenant/${tenantId}/vpn`"
          prepend-icon="mdi-shield-lock-outline"
          :title="t('nav.vpn')"
          data-testid="nav-vpn"
        />
        <v-list-item
          v-if="caps.has('network')"
          :to="`/tenant/${tenantId}/public-ingress`"
          prepend-icon="mdi-web"
          :title="t('mh.nav.publicIngress')"
          data-testid="nav-public-ingress"
        />
        <v-list-item
          v-if="showFleetNav && caps.has('network')"
          :to="`/tenant/${tenantId}/network/servers`"
          :active="isNetworkActive"
          prepend-icon="mdi-lan"
          :title="t('nav.network')"
          data-testid="nav-network"
        />

        <!-- 2. Operations -->
        <template v-if="canSeeMonitoring || canSeeExecAudit">
          <v-divider class="my-2" />
          <v-list-subheader v-if="!railActive" class="nav-section-header">
            {{ t('mh.nav.sectionOperations') }}
          </v-list-subheader>
          <v-list-item
            :to="monitoringTarget"
            :active="isMonitoringActive"
            prepend-icon="mdi-radar"
            :title="t('mh.nav.monitoring')"
            data-testid="nav-monitoring"
          />
        </template>
      </v-list>

      <!-- 3. Personal -->
      <v-divider class="my-1" />
      <v-list v-if="!auth.platformActive" density="compact" nav class="nav-secondary-list">
        <v-list-subheader v-if="!railActive" class="nav-section-header">
          {{ t('nav.sectionPersonal') }}
        </v-list-subheader>
        <v-list-item
          :to="{ path: '/my-devices', query: route.query.desktop === '1' ? { desktop: '1' } : {} }"
          :active="isPersonalActive"
          prepend-icon="mdi-laptop"
          :title="t('mh.nav.myDevices')"
          data-testid="personal-devices-nav"
        />
      </v-list>

      <!-- 4. Admin (visible when user holds admin / member / invite / policy permissions) -->
      <template v-if="tenantId && showAdminNav">
        <v-divider class="my-1" />
        <v-list density="compact" nav class="nav-secondary-list">
          <v-list-subheader v-if="!railActive" class="nav-section-header">
            {{ t('mh.nav.sectionAdmin') }}
          </v-list-subheader>
          <v-list-item
            :to="`/tenant/${tenantId}/admin/members`"
            :active="isOrganizationActive"
            prepend-icon="mdi-office-building-cog-outline"
            :title="t('mh.nav.organization')"
            data-testid="nav-organization"
          />
        </v-list>
      </template>

      <!-- An eligible operator must explicitly switch this tab's view. -->
      <template v-if="auth.platformAccess?.eligible || isPlatformAdmin || canApprove">
        <v-divider class="my-1" />
        <v-list density="compact" nav class="nav-secondary-list">
          <v-list-subheader v-if="!railActive" class="nav-section-header">
            {{ t('nav.sectionPlatform') }}
          </v-list-subheader>
          <v-list-item
            v-if="auth.platformAccess?.eligible && !auth.platformActive"
            prepend-icon="mdi-shield-key-outline"
            :title="t('mh.platformAccess.enter')"
            data-testid="platform-enter"
            @click="openPlatform"
          />
          <v-list-item
            v-if="isPlatformAdmin"
            to="/observability"
            prepend-icon="mdi-chart-timeline-variant-shimmer"
            :title="t('nav.observability')"
          />
          <v-list-item
            v-if="canApprove"
            to="/account-approval"
            prepend-icon="mdi-account-check-outline"
            :title="t('mh.nav.accountApprovals')"
            data-testid="account-approval-nav"
          />
          <v-list-item
            v-if="auth.platformActive && !isTrustedWorkspace"
            prepend-icon="mdi-exit-to-app"
            :title="t('mh.platformAccess.exit')"
            data-testid="platform-exit"
            @click="auth.exitPlatform()"
          />
        </v-list>
      </template>
    </v-navigation-drawer>

    <!-- FR-125 — the remote viewer on a phone held sideways takes the whole
         page; its own pull-tab brings its toolbar back, and leaving the mode
         (or the page) brings this bar back. -->
    <v-app-bar v-if="!embedChromeHidden" density="compact" flat :model-value="!immersiveViewer">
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
        <v-btn
          v-if="auth.platformActive && !isTrustedWorkspace"
          prepend-icon="mdi-shield-check-outline"
          color="primary"
          variant="tonal"
          class="text-none"
          :aria-label="t('mh.platformAccess.exitAt', { until: platformUntil })"
          :title="t('mh.platformAccess.exitAt', { until: platformUntil })"
          data-testid="platform-active"
          @click="auth.exitPlatform()"
        >
          {{ xs ? platformUntil : t('mh.platformAccess.activeUntil', { until: platformUntil }) }}
        </v-btn>
        <v-btn icon="mdi-magnify" size="small" :aria-label="t('common.search')" @click="showSearch = true" />
        <v-btn
          :icon="isDark ? 'mdi-weather-sunny' : 'mdi-weather-night'"
          size="small"
          class="d-none d-sm-inline-flex"
          :aria-label="isDark ? t('mh.layout.lightMode') : t('mh.layout.darkMode')"
          @click="toggleTheme"
        />
        <v-menu>
          <template #activator="{ props: langProps }">
            <v-btn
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
              :data-testid="`language-${l.code}`"
              @click="setLocale(l.code)"
            />
          </v-list>
        </v-menu>
        <v-menu v-model="showNotifications" :close-on-content-click="false">
          <template #activator="{ props: menuProps }">
            <v-btn icon size="small" v-bind="menuProps">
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
            <v-btn icon v-bind="props" size="small">
              <v-avatar size="28" color="primary">
                <span class="text-caption">{{ initials }}</span>
              </v-avatar>
            </v-btn>
          </template>
          <v-list density="compact">
            <v-list-item prepend-icon="mdi-account" :title="t('mh.layout.profile')" @click="goToProfile" />
            <v-list-item
              v-if="tenantId && !isTrustedWorkspace"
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
      :class="{ 'app-main--embed': embedChromeHidden }"
    >
      <v-alert
        v-if="!embedChromeHidden && wsStore.status === 'connecting'"
        type="warning"
        density="compact"
        variant="tonal"
        closable
        class="ws-status-banner"
      >
        {{ t('mh.layout.connecting') }}
      </v-alert>
      <v-alert
        v-else-if="!embedChromeHidden && wsStore.status === 'disconnected'"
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
    <PlatformAccessDialog
      v-if="showPlatform && auth.user"
      :organization="pairingOrganization"
      @close="showPlatform = false"
      @entered="platformEntered"
    />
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
import { ref, computed, watch, onMounted, onUnmounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useTheme, useDisplay } from 'vuetify'
import { useI18n } from 'vue-i18n'
import { LOCALES, setLocale } from '@/plugins/i18n'
import { useAuth } from '@/composables/useAuth'
import { useAccountApprovalStore } from '@/stores/accountApproval'
import { useBrand } from '@/composables/useBrand'
import { useRouteTenantSync } from '@/composables/useRouteTenantSync'
import { useTenantStore } from '@/stores/tenant'
import {
  canSeeFleetNav,
  canViewExecAudit,
  canViewMonitoring,
  hasPermission,
} from '@/utils/permissions'
import { useAgentStore } from '@/stores/agents'
import { useNotificationStore } from '@/stores/notification'
import { useOrgBadgesStore } from '@/stores/orgBadges'
import { useWsStore } from '@/stores/ws'
import { useCapabilitiesStore } from '@/stores/capabilities'
import NotificationPanel from '@/components/layout/NotificationPanel.vue'
import KeyedRouterView from '@/components/layout/KeyedRouterView.vue'
import SearchDialog from '@/components/layout/SearchDialog.vue'
import BrowserPairingDialog from '@/components/layout/BrowserPairingDialog.vue'
import PlatformAccessDialog from '@/components/layout/PlatformAccessDialog.vue'
import { pairing } from '@/composables/useBrowserPairing'
import { useSnackbar } from '@/composables/useSnackbar'
import { useValidation } from '@/composables/useValidation'
import { immersiveViewer } from '@/composables/useImmersiveViewer'
import { isEmbedChromeHidden } from '@/views/network/globeEmbedParams'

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
watch(
  () => route.path,
  () => mainRef.value?.$el?.scrollTo?.({ top: 0 }),
)

// ── Resizable drawer ─────────────────────────────────────────────
const NAV_WIDTH_KEY = 'meshharbor-nav-width'
const NAV_WIDTH_DEFAULT = 260
function loadNavWidth(): number {
  try {
    const v = Number(localStorage.getItem(NAV_WIDTH_KEY))
    if (Number.isFinite(v) && v >= 220 && v <= 520) return v
  } catch {
    /* private browsing */
  }
  return NAV_WIDTH_DEFAULT
}
const navWidth = ref(loadNavWidth())
function onNavResizeMove(e: MouseEvent) {
  navWidth.value = Math.min(520, Math.max(220, e.clientX))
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

function toggleTheme() {
  const next = isDark.value ? 'light' : 'dark'
  theme.global.name.value = next
  localStorage.setItem('meshharbor-theme', next)
}

const tenantId = computed(
  () => (route.params.tenantId as string | undefined) || tenantStore.current?.id || '',
)
const isTrustedWorkspace = computed(() => Boolean(auth.platformAccess?.trusted_workspace))
const showPlatform = ref(false)
const checkingPlatformEntry = ref(false)
const pairingTenantId = computed(() =>
  showPlatform.value ? auth.platformAccess?.tenant_id ?? '' : tenantId.value,
)
const pairingOrganization = computed(() =>
  tenantStore.tenants.find(tenant => tenant.id === pairingTenantId.value)?.name || pairingTenantId.value,
)
const platformUntil = computed(() =>
  new Date((auth.platformAccess?.expires_at ?? 0) * 1000).toLocaleTimeString(currentLocale.value, {
    hour: '2-digit', minute: '2-digit',
  }),
)
const canApprove = computed(() =>
  accountApproval.isOwner && (auth.platformActive || auth.platformAccess?.eligible === false),
)

function openPlatform() {
  if (mobile.value) drawer.value = false
  showPlatform.value = true
}

function platformEntered(id: string) {
  showPlatform.value = false
  showSearch.value = false
  void router.replace(caps.has('fleet')
    ? { name: 'devices', params: { tenantId: id } }
    : { name: 'observability' })
}

watch(() => auth.user?.id, () => {
  showPlatform.value = false
  pairing.open = false
}, { immediate: true })
watch(tenantId, () => { if (!showPlatform.value) pairing.open = false })
watch(() => pairing.generation, () => {
  if (!showPlatform.value) void auth.refreshPlatformAccess()
})
watch([() => auth.user?.id, () => route.query.platform], async ([id, requested]) => {
  if (!id || requested !== '1') return
  const query = { ...route.query }
  delete query.platform
  void router.replace({ query, hash: route.hash })
  if (auth.platformActive) {
    if ((route.name === 'my-devices' || route.name === 'dashboard') && auth.platformAccess?.tenant_id) {
      platformEntered(auth.platformAccess.tenant_id)
    }
    return
  }
  checkingPlatformEntry.value = true
  try {
    const access = auth.platformAccess ?? await auth.refreshPlatformAccess()
    if (auth.user?.id !== id) return
    if (auth.platformActive && access?.tenant_id) {
      platformEntered(access.tenant_id)
      return
    }
    openPlatform()
  } finally {
    checkingPlatformEntry.value = false
  }
}, { immediate: true })
watch([() => auth.user?.id, () => auth.platformActive, () => auth.platformAccess?.eligible], ([id, active, eligible]) => {
  accountApproval.reset()
  if (!id || !auth.isAuthenticated || auth.leavingPlatform) return
  if (!active && !showPlatform.value && !checkingPlatformEntry.value && !auth.platformAccess) {
    void auth.refreshPlatformAccess()
  } else if ((active || eligible === false) && route.name !== 'account-approval') {
    void accountApproval.loadAccess(id)
  }
}, { immediate: true })
watch(
  () => auth.platformActive,
  (active) => {
    if (!active || !auth.platformAccess?.trusted_workspace) return
    showPlatform.value = false
    pairing.open = false
    if (
      auth.platformAccess.tenant_id &&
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
  () => caps.has('fleet') && (auth.platformActive || canSeeFleetNav(tenantStore.myPermissions, tenantStore.isOwner)),
)
const canSeeExecAudit = computed(() =>
  canViewExecAudit(tenantStore.myPermissions, tenantStore.isOwner),
)
const canSeeMonitoring = computed(() =>
  canViewMonitoring(tenantStore.myPermissions, tenantStore.isOwner),
)
const ADMIN_NAV_BITS = [1 << 2, 1 << 3, 1 << 4, 1 << 5, 1 << 6] // MANAGE_ROLES, MANAGE_TENANT, KICK_MEMBERS, BAN_MEMBERS, INVITE_MEMBERS
const showAdminNav = computed(() => {
  if (tenantStore.isOwner) return true
  const mask = tenantStore.myPermissions
  if (mask === null) return false
  return ADMIN_NAV_BITS.some((bit) => hasPermission(mask, bit))
})
const isPlatformAdmin = computed(() => auth.isPlatformAdmin &&
  (auth.platformActive || auth.platformAccess?.eligible !== true),
)

const monitoringTarget = computed(() =>
  canSeeMonitoring.value
    ? `/tenant/${tenantId.value}/monitoring/live`
    : `/tenant/${tenantId.value}/monitoring/exec`,
)

const isDevicesActive = computed(
  () => route.name === 'devices' || route.name === 'agent-remote',
)
const isNetworkActive = computed(
  () => Boolean(tenantId.value) && route.path.startsWith(`/tenant/${tenantId.value}/network`),
)
const isMonitoringActive = computed(
  () => Boolean(tenantId.value) && route.path.startsWith(`/tenant/${tenantId.value}/monitoring`),
)
const isPersonalActive = computed(
  () => route.name === 'my-devices' || route.name === 'device-shares' || route.name === 'shared-remote',
)
const isOrganizationActive = computed(
  () =>
    Boolean(tenantId.value) &&
    (route.path.startsWith(`/tenant/${tenantId.value}/admin`) ||
      route.path === `/tenant/${tenantId.value}/invites` ||
      route.name === 'invites'),
)

watch(
  [tenantId, showFleetNav, () => auth.platformActive] as const,
  ([tid, fleet]) => {
    if (tid && fleet) void agentStore.fetchAgents(tid).catch(() => {})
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
  router.push('/')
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

function runWsResync() {
  if (disposed) return
  wsResyncPending = false
  orgBadges.fetchSummary()
  if (!tenantId.value) return
  if (showFleetNav.value) void agentStore.fetchAgents(tenantId.value).catch(() => {})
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
  await tenantStore.fetchTenants()
  if (disposed) return
  if (!embedChromeHidden.value) {
    notificationStore.fetchUnreadCount()
    orgBadges.fetchSummary()
  }
})

onUnmounted(() => {
  disposed = true
  wsResyncPending = false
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
  height: 32px;
  width: auto;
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
}
.nav-resize-handle:hover {
  background: rgba(var(--v-theme-primary), 0.25);
}

.nav-section-header {
  font-size: 11px !important;
  font-weight: 700 !important;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  min-height: 24px !important;
  height: 24px !important;
  padding-top: 4px !important;
  padding-bottom: 2px !important;
  color: rgba(var(--v-theme-on-surface), 0.54) !important;
}

.nav-main-list,
.nav-secondary-list {
  padding-top: 4px !important;
  padding-bottom: 4px !important;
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
.app-bar-title-truncate {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
