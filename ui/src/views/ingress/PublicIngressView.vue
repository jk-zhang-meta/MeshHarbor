<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5 ingress-view">
    <!-- Hero Header -->
    <header class="ingress-hero mb-5">
      <div class="ingress-hero-title-group min-width-0">
        <div class="d-flex align-center flex-wrap ga-2">
          <h1 class="mh-page-title ingress-title">
            {{ t('mh.ingress.title') }}
          </h1>
          <span class="ingress-shield-pill">
            <v-icon size="13">mdi-shield-check-outline</v-icon>
            <span>{{ t('mh.ingress.edgeForwardedBadge') }}</span>
          </span>
        </div>
        <p class="ingress-subtitle mb-0">
          {{ t('mh.ingress.subtitle') }}
        </p>
      </div>

      <div class="ingress-hero-actions">
        <v-btn
          variant="outlined"
          size="small"
          prepend-icon="mdi-refresh"
          :loading="store.loading"
          data-testid="ingress-refresh-btn"
          @click="refreshData"
        >
          {{ t('common.refresh') }}
        </v-btn>
        <v-btn
          color="primary"
          variant="flat"
          size="small"
          prepend-icon="mdi-plus"
          class="ingress-primary-cta"
          :disabled="!store.scopeReady"
          data-testid="ingress-create-btn"
          @click="openCreateDrawer()"
        >
          {{ t('mh.ingress.newService') }}
        </v-btn>
      </div>
    </header>

    <!-- Super-Admin 3-Axis Scope Bar (`workspace-web` ONLY) -->
    <component
      :is="SuperAdminScopeBar"
      v-if="showSuperAdminScopeBar"
      :user-id="scopeUserId"
      :agent-id="scopeAgentId"
      @update:user-id="(v: string | null) => (scopeUserId = v)"
      @update:agent-id="(v: string | null) => (scopeAgentId = v)"
    />

    <!-- Unified Services & Tunnels 2-Tab Switch: Public Services + Private Forwards -->
    <v-tabs
      :model-value="serviceTab"
      color="primary"
      density="compact"
      class="mb-4"
      data-testid="ingress-surface-tabs"
      @update:model-value="selectServiceTab"
    >
      <v-tab value="public" prepend-icon="mdi-web" data-testid="ingress-tab-public">
        {{ t('mh.ingressTabs.publicServices') }}
      </v-tab>
      <v-tab
        value="forwards"
        prepend-icon="mdi-transit-connection-variant"
        data-testid="ingress-tab-forwards"
      >
        {{ t('mh.ingressTabs.privateForwards') }}
      </v-tab>
    </v-tabs>

    <DesktopPageLoadingShell
      v-if="isSwitchingServiceTab"
      compact
      test-id="ingress-tab-loading-shell"
    />
    <div v-else-if="renderedServiceTab === 'forwards'" data-testid="ingress-private-forwards-pane">
      <ForwardsView embedded />
    </div>

    <template v-else>
    <v-alert
      v-if="store.error"
      type="error"
      variant="tonal"
      density="compact"
      closable
      class="mb-4"
      data-testid="ingress-error-alert"
      @click:close="store.error = null"
    >
      {{ store.error }}
    </v-alert>

    <!-- 4-Card Glassmorphic KPI Strip -->
    <section
      class="ingress-kpi-strip mb-5"
      :aria-label="t('mh.ingress.title')"
      data-testid="ingress-kpi-strip"
    >
      <div class="ingress-kpi-card" data-testid="kpi-active">
        <div class="ingress-kpi-icon ingress-kpi-icon--success" aria-hidden="true">
          <v-icon size="18">mdi-web-check</v-icon>
        </div>
        <div class="ingress-kpi-body min-width-0">
          <div class="ingress-kpi-label">{{ t('mh.ingress.kpi.activeServices') }}</div>
          <div class="ingress-kpi-value mh-tabular">
            {{ store.activeCount }}<span class="ingress-kpi-dim"> / {{ store.totalCount }}</span>
          </div>
        </div>
      </div>

      <div class="ingress-kpi-card" data-testid="kpi-edges">
        <div class="ingress-kpi-icon ingress-kpi-icon--primary" aria-hidden="true">
          <v-icon size="18">mdi-shield-home-outline</v-icon>
        </div>
        <div class="ingress-kpi-body min-width-0">
          <div class="ingress-kpi-label">{{ t('mh.ingress.kpi.edgeGateways') }}</div>
          <div class="ingress-kpi-value mh-tabular">
            {{ store.onlineEdgeCount }}<span class="ingress-kpi-dim"> / {{ store.totalEdgeCount }}</span>
          </div>
          <div class="ingress-kpi-meta text-truncate">
            {{
              store.defaultEdge
                ? t('mh.ingress.kpi.defaultEdge', { name: formatEdgeLabel(store.defaultEdge) })
                : t('mh.ingress.kpi.noEdgeOnline')
            }}
          </div>
        </div>
      </div>

      <div class="ingress-kpi-card" data-testid="kpi-requests">
        <div class="ingress-kpi-icon ingress-kpi-icon--info" aria-hidden="true">
          <v-icon size="18">mdi-swap-vertical-bold</v-icon>
        </div>
        <div class="ingress-kpi-body min-width-0">
          <div class="ingress-kpi-label">{{ t('mh.ingress.kpi.totalRequests') }}</div>
          <div class="ingress-kpi-value mh-tabular">
            {{ formatIngressCount(store.totalRequests) }}
          </div>
        </div>
      </div>

      <div class="ingress-kpi-card" data-testid="kpi-traffic">
        <div class="ingress-kpi-icon ingress-kpi-icon--accent" aria-hidden="true">
          <v-icon size="18">mdi-chart-donut</v-icon>
        </div>
        <div class="ingress-kpi-body min-width-0">
          <div class="ingress-kpi-label">{{ t('mh.ingress.kpi.totalTraffic') }}</div>
          <div class="ingress-kpi-value mh-tabular">
            {{ formatIngressBytes(store.totalBytes) }}
          </div>
        </div>
      </div>
    </section>

    <!-- Search & Filter Bar -->
    <div v-if="store.routes.length > 0" class="ingress-toolbar mb-4">
      <v-text-field
        v-model="searchQuery"
        density="compact"
        variant="outlined"
        hide-details
        clearable
        prepend-inner-icon="mdi-magnify"
        :placeholder="t('mh.ingress.searchPlaceholder')"
        class="ingress-search-input"
        data-testid="ingress-search"
      />

      <div
        class="ingress-filter-group"
        role="group"
        :aria-label="t('mh.ingress.filterAria')"
        data-testid="ingress-filter-bar"
      >
        <button
          v-for="pill in filterPills"
          :key="pill.value"
          type="button"
          class="mh-pick-chip"
          :class="{ 'mh-pick-chip--active': statusFilter === pill.value }"
          :aria-pressed="statusFilter === pill.value"
          :data-testid="`ingress-filter-${pill.value}`"
          @click="statusFilter = pill.value"
        >
          <span>{{ pill.label }}</span>
          <span class="mh-pick-chip__count mh-tabular">{{ pill.count }}</span>
        </button>
      </div>
    </div>

    <!-- Loading Skeleton -->
    <div v-if="store.loading && store.routes.length === 0" class="ingress-cards-stack">
      <template v-if="showInitialSkeleton">
        <v-skeleton-loader
          v-for="n in 3"
          :key="n"
          type="article"
          class="rounded-xl border"
        />
      </template>
    </div>

    <!-- Welcoming Empty State -->
    <section
      v-else-if="store.scopeReady && store.routes.length === 0"
      class="ingress-empty-card"
      data-testid="ingress-empty-state"
    >
      <div class="ingress-empty-orb" aria-hidden="true">
        <v-icon size="32" color="primary">mdi-web-plus</v-icon>
      </div>
      <h2 class="ingress-empty-title">{{ t('mh.ingress.empty.title') }}</h2>
      <p class="ingress-empty-subtitle">{{ t('mh.ingress.empty.subtitle') }}</p>
      <div class="ingress-empty-actions">
        <button
          type="button"
          class="mh-pick-chip mh-pick-chip--cta"
          data-testid="ingress-quick-jupyter"
          @click="openCreateDrawer({ presetId: 'jupyter' })"
        >
          <v-icon size="15">mdi-notebook-outline</v-icon>
          <span>{{ t('mh.ingress.empty.quickJupyter') }}</span>
        </button>
        <button
          type="button"
          class="mh-pick-chip mh-pick-chip--cta"
          data-testid="ingress-quick-comfyui"
          @click="openCreateDrawer({ presetId: 'comfyui' })"
        >
          <v-icon size="15">mdi-creation-outline</v-icon>
          <span>{{ t('mh.ingress.empty.quickComfyui') }}</span>
        </button>
        <button
          type="button"
          class="mh-pick-chip mh-pick-chip--cta"
          data-testid="ingress-quick-web"
          @click="openCreateDrawer({ presetId: 'web' })"
        >
          <v-icon size="15">mdi-web</v-icon>
          <span>{{ t('mh.ingress.empty.quickWeb') }}</span>
        </button>
        <button
          type="button"
          class="mh-pick-chip"
          data-testid="ingress-quick-custom"
          @click="openCreateDrawer({ presetId: 'custom' })"
        >
          <v-icon size="15">mdi-tune</v-icon>
          <span>{{ t('mh.ingress.empty.quickCustom') }}</span>
        </button>
      </div>
    </section>

    <!-- Filtered Empty -->
    <div
      v-else-if="store.routes.length > 0 && filteredRoutes.length === 0"
      class="ingress-filter-empty"
      data-testid="ingress-filter-empty"
    >
      <v-icon size="24" class="mb-2 text-medium-emphasis">mdi-filter-off-outline</v-icon>
      <div class="text-body-2 text-medium-emphasis">{{ t('mh.ingress.filterEmpty') }}</div>
    </div>

    <!-- Scannable Forwarding-Chain Service Cards -->
    <div v-else-if="filteredRoutes.length > 0" class="ingress-cards-stack" data-testid="ingress-route-list">
      <article
        v-for="item in filteredRoutes"
        :key="item.id"
        class="ingress-service-card"
        :class="`ingress-service-card--${routeStatusTone(item)}`"
        :data-testid="`ingress-route-card-${item.id}`"
      >
        <!-- Top Row: Status + Display Name + Gate Badges + Controls -->
        <div class="ingress-card-top">
          <div class="ingress-card-title-row min-width-0">
            <span
              class="ingress-status-dot"
              :class="`ingress-status-dot--${routeStatusTone(item)}`"
              :title="routeStatusLabel(item)"
              aria-hidden="true"
            />
            <h3 class="ingress-card-name text-truncate">
              {{ item.display_name }}
            </h3>

            <!-- State Warning Pill if Paused / Expired / Offline -->
            <span
              v-if="routeStatusTone(item) !== 'active'"
              class="ingress-badge"
              :class="
                routeStatusTone(item) === 'paused'
                  ? 'ingress-badge--warning'
                  : 'ingress-badge--error'
              "
            >
              {{ routeStatusLabel(item) }}
            </span>

            <!-- Access Gate Badge -->
            <span
              class="ingress-badge"
              :class="accessGateBadgeClass(item.access_mode)"
              :data-testid="`ingress-gate-badge-${item.id}`"
            >
              <v-icon size="12">{{ accessGateIcon(item.access_mode) }}</v-icon>
              <span>{{ accessGateLabel(item.access_mode) }}</span>
            </span>

            <!-- Designated External Accounts Badge (Account mode only) -->
            <span
              v-if="item.access_mode === 'account' && (item.allowed_accounts?.length ?? 0) > 0"
              class="ingress-badge ingress-badge--neutral mh-tabular"
              :title="(item.allowed_accounts ?? []).map((a) => `${a.username} (${a.email_hint})`).join(', ')"
              :data-testid="`ingress-allowed-accounts-badge-${item.id}`"
            >
              <v-icon size="12">mdi-account-check-outline</v-icon>
              <span>
                {{
                  isZhLocale
                    ? `+${item.allowed_accounts?.length} 指定账号`
                    : `+${item.allowed_accounts?.length} accounts`
                }}
              </span>
            </span>

            <!-- IP Allowlist Badge -->
            <span
              v-if="item.ip_allowlist.length > 0"
              class="ingress-badge ingress-badge--neutral mh-tabular"
            >
              <v-icon size="12">mdi-ip-network-outline</v-icon>
              <span>{{ t('mh.ingress.gate.ipAllowlist', { count: item.ip_allowlist.length }) }}</span>
            </span>

            <!-- Expiry Countdown Pill -->
            <span
              v-if="item.expires_at"
              class="ingress-badge mh-tabular"
              :class="item.expired ? 'ingress-badge--error' : 'ingress-badge--neutral'"
              :title="formatFullDate(item.expires_at)"
            >
              <v-icon size="12">mdi-timer-outline</v-icon>
              <span>{{ formatExpiryCountdown(item) }}</span>
            </span>
          </div>

          <div class="ingress-card-controls">
            <button
              type="button"
              role="switch"
              class="mh-ios-switch"
              :class="{
                'mh-ios-switch--on': item.enabled && !item.expired,
                'mh-ios-switch--busy': store.togglingId === item.id,
              }"
              :aria-checked="item.enabled && !item.expired"
              :aria-label="t('mh.ingress.status.toggleAria', { name: item.display_name })"
              :disabled="store.togglingId === item.id || item.expired || !store.scopeReady"
              :data-testid="`ingress-toggle-${item.id}`"
              @click="onToggleEnabled(item)"
            >
              <span class="mh-ios-switch__thumb" />
            </button>

            <v-btn
              icon="mdi-pencil-outline"
              size="x-small"
              variant="text"
              :disabled="!store.scopeReady"
              :title="t('common.edit')"
              :aria-label="t('common.edit')"
              :data-testid="`ingress-edit-${item.id}`"
              @click="openEditDrawer(item)"
            />
            <v-btn
              icon="mdi-delete-outline"
              size="x-small"
              variant="text"
              color="error"
              :disabled="!store.scopeReady"
              :title="t('mh.ingress.deleteAction')"
              :aria-label="t('mh.ingress.deleteAction')"
              :data-testid="`ingress-delete-${item.id}`"
              @click="askDeleteRoute(item)"
            />
          </div>
        </div>

        <!-- Clickable Public URL Strip (+ Custom Domain + DNS Helper Popover) -->
        <div class="ingress-url-strip">
          <div class="ingress-url-primary min-width-0">
            <v-icon size="15" color="primary" class="flex-shrink-0">mdi-link-variant</v-icon>
            <a
              :href="item.public_url"
              target="_blank"
              rel="noopener noreferrer"
              class="ingress-url-link mh-mono text-truncate"
              :data-testid="`ingress-public-url-${item.id}`"
            >
              {{ item.public_url }}
            </a>
            <div class="ingress-url-actions flex-shrink-0">
              <button
                type="button"
                class="ingress-copy-pill"
                :class="{ 'ingress-copy-pill--done': copiedKey === `url:${item.id}` }"
                :data-testid="`ingress-copy-url-${item.id}`"
                @click="copyText(item.public_url, `url:${item.id}`)"
              >
                <v-icon size="13">
                  {{ copiedKey === `url:${item.id}` ? 'mdi-check' : 'mdi-content-copy' }}
                </v-icon>
                <span>
                  {{ copiedKey === `url:${item.id}` ? t('mh.ingress.url.copied') : t('mh.ingress.url.copy') }}
                </span>
              </button>
              <v-btn
                icon="mdi-open-in-new"
                size="x-small"
                variant="text"
                :href="item.public_url"
                target="_blank"
                rel="noopener noreferrer"
                :title="t('mh.ingress.url.openTab')"
                :aria-label="t('mh.ingress.url.openTab')"
              />
            </div>
          </div>

          <!-- Regional Nearest-Edge Copy Pills -->
          <div
            v-if="item.regional_urls && item.regional_urls.length > 0"
            class="ingress-regional-row"
            :data-testid="`ingress-regional-urls-${item.id}`"
          >
            <span class="ingress-regional-label">
              <v-icon size="12">mdi-earth</v-icon>
              <span>{{ t('mh.ingress.url.nearestEdge') }}</span>
            </span>
            <div class="ingress-regional-pills">
              <button
                v-for="reg in item.regional_urls"
                :key="reg.region"
                type="button"
                class="ingress-region-pill mh-mono"
                :class="{
                  'ingress-region-pill--done': copiedKey === `region:${item.id}:${reg.region}`,
                }"
                :title="reg.url"
                :aria-label="
                  t('mh.ingress.url.copyRegionalAria', {
                    region: reg.region.toUpperCase(),
                    url: reg.url,
                  })
                "
                :data-testid="`ingress-region-pill-${item.id}-${reg.region.toLowerCase()}`"
                @click="copyText(reg.url, `region:${item.id}:${reg.region}`)"
              >
                <v-icon
                  v-if="copiedKey === `region:${item.id}:${reg.region}`"
                  size="11"
                >
                  mdi-check
                </v-icon>
                <span>{{ reg.region.toUpperCase() }}</span>
              </button>
            </div>
            <span
              v-if="copiedRegionForRoute(item.id)"
              class="ingress-regional-copied"
              :data-testid="`ingress-region-copied-${item.id}`"
            >
              {{ t('mh.ingress.url.regionalCopied', { region: copiedRegionForRoute(item.id) }) }}
            </span>
          </div>

          <!-- Custom Domain Badge + DNS CNAME/A Popover -->
          <div v-if="item.custom_domain" class="ingress-custom-domain-row">
            <a
              :href="item.custom_domain_url || `https://${item.custom_domain}/`"
              target="_blank"
              rel="noopener noreferrer"
              class="ingress-domain-chip mh-mono"
              :data-testid="`ingress-custom-domain-${item.id}`"
            >
              <v-icon size="13">mdi-earth</v-icon>
              <span>https://{{ item.custom_domain }}/</span>
            </a>
            <button
              type="button"
              class="ingress-copy-pill"
              :class="{ 'ingress-copy-pill--done': copiedKey === `domain:${item.id}` }"
              @click="copyText(item.custom_domain_url || `https://${item.custom_domain}/`, `domain:${item.id}`)"
            >
              <v-icon size="12">
                {{ copiedKey === `domain:${item.id}` ? 'mdi-check' : 'mdi-content-copy' }}
              </v-icon>
              <span>
                {{ copiedKey === `domain:${item.id}` ? t('mh.ingress.url.copied') : t('mh.ingress.url.copy') }}
              </span>
            </button>

            <v-menu v-if="item.edge_public_ip && !isPlatformPoolRoute(item)" :close-on-content-click="false" location="bottom start">
              <template #activator="{ props: dnsMenuProps }">
                <button
                  v-bind="dnsMenuProps"
                  type="button"
                  class="ingress-dns-trigger"
                  :data-testid="`ingress-dns-helper-${item.id}`"
                >
                  <v-icon size="13">mdi-dns-outline</v-icon>
                  <span>DNS · A → {{ item.edge_public_ip }}</span>
                </button>
              </template>
              <v-card class="ingress-dns-popover pa-3" max-width="340" elevation="8">
                <div class="text-caption font-weight-semibold mb-1">
                  {{ t('mh.ingress.url.dnsHelperTitle') }}
                </div>
                <div class="text-caption text-medium-emphasis mb-2">
                  {{
                    t('mh.ingress.url.dnsHelperInstruction', {
                      domain: item.custom_domain,
                      ip: item.edge_public_ip,
                    })
                  }}
                </div>
                <div class="ingress-dns-code-row mh-mono mb-2">
                  <span class="ingress-dns-type">A</span>
                  <span class="text-truncate">{{ item.custom_domain }}</span>
                  <span class="text-medium-emphasis">→</span>
                  <strong>{{ item.edge_public_ip }}</strong>
                  <button
                    type="button"
                    class="ingress-copy-pill ml-auto"
                    :class="{ 'ingress-copy-pill--done': copiedKey === `ip:${item.id}` }"
                    @click="item.edge_public_ip && copyText(item.edge_public_ip, `ip:${item.id}`)"
                  >
                    <v-icon size="12">
                      {{ copiedKey === `ip:${item.id}` ? 'mdi-check' : 'mdi-content-copy' }}
                    </v-icon>
                    <span>
                      {{ copiedKey === `ip:${item.id}` ? t('mh.ingress.url.ipCopied') : t('mh.ingress.url.copyIp') }}
                    </span>
                  </button>
                </div>
                <div class="text-caption text-medium-emphasis">
                  {{ t('mh.ingress.url.dnsHelperNote', { edge: item.edge_display_name || item.edge_name }) }}
                </div>
              </v-card>
            </v-menu>
          </div>
        </div>

        <!-- Visual 3-Hop Forwarding Chain Bar -->
        <div class="ingress-chain-bar" :data-testid="`ingress-chain-${item.id}`">
          <div class="ingress-chain-hops">
            <span class="ingress-hop-pill ingress-hop-pill--public">
              <v-icon size="13" aria-hidden="true">mdi-earth</v-icon>
              <span>{{ t('mh.ingress.chain.publicHttps') }}</span>
            </span>

            <span class="ingress-chain-arrow" aria-hidden="true">
              <span class="ingress-chain-line" />
              <v-icon size="13">mdi-chevron-right</v-icon>
            </span>

            <span
              class="ingress-hop-pill ingress-hop-pill--edge"
              :title="
                isPlatformPoolRoute(item)
                  ? t('mh.ingress.edge.platformPool')
                  : item.edge_public_ip
                    ? `${item.edge_display_name || item.edge_name} (${item.edge_public_ip})`
                    : item.edge_display_name || item.edge_name
              "
              :data-testid="`ingress-edge-badge-${item.id}`"
            >
              <span
                class="ingress-mini-dot"
                :class="item.edge_online ? 'ingress-mini-dot--on' : 'ingress-mini-dot--off'"
                aria-hidden="true"
              />
              <v-icon size="13" aria-hidden="true">mdi-shield-outline</v-icon>
              <span class="font-weight-medium">
                {{
                  isPlatformPoolRoute(item)
                    ? t('mh.ingress.edge.platformPool')
                    : item.edge_display_name || item.edge_name
                }}
              </span>
              <span
                v-if="!isPlatformPoolRoute(item) && item.edge_public_ip"
                class="mh-mono text-medium-emphasis"
              >
                ({{ item.edge_public_ip }})
              </span>
            </span>

            <span
              class="ingress-chain-arrow ingress-chain-arrow--encrypted"
              :title="t('mh.ingress.chain.encryptedOverlay')"
              aria-hidden="true"
            >
              <span class="ingress-chain-line" />
              <v-icon size="12">mdi-lock-outline</v-icon>
              <span class="ingress-chain-line" />
              <v-icon size="13">mdi-chevron-right</v-icon>
            </span>

            <span
              class="ingress-hop-pill ingress-hop-pill--target"
              :class="{ 'ingress-hop-pill--offline': !item.target_device_online }"
              :title="
                item.target_device_online
                  ? `VIP ${item.vip_v4}:${item.listen_port}`
                  : t('mh.ingress.chain.targetOfflineHint')
              "
            >
              <span
                class="ingress-mini-dot"
                :class="item.target_device_online ? 'ingress-mini-dot--on' : 'ingress-mini-dot--off'"
                aria-hidden="true"
              />
              <v-icon size="13" aria-hidden="true">mdi-lock-outline</v-icon>
              <span class="font-weight-medium">{{ item.target_device_display_name || item.target_device_name }}</span>
              <span class="text-medium-emphasis">·</span>
              <span class="mh-mono">{{ item.target_summary }}</span>
            </span>
          </div>

          <div class="ingress-chain-metrics mh-mono mh-tabular">
            <span class="ingress-metric-chip">
              <v-icon size="12">mdi-pulse</v-icon>
              <span>{{ t('mh.ingress.chain.requestsCount', { count: formatIngressCount(item.requests_total) }) }}</span>
            </span>
            <span class="ingress-metric-chip">
              <v-icon size="12">mdi-swap-horizontal</v-icon>
              <span>{{ formatIngressBytes((item.bytes_in || 0) + (item.bytes_out || 0)) }}</span>
            </span>
            <span v-if="item.active_connections > 0" class="ingress-metric-chip ingress-metric-chip--live">
              <span>{{ t('mh.ingress.chain.activeConns', { count: item.active_connections }) }}</span>
            </span>
          </div>
        </div>
      </article>
    </div>

    <!-- 30-Second Slide-Over Create / Edit Drawer -->
    <v-navigation-drawer
      v-model="drawerOpen"
      location="end"
      temporary
      :width="drawerWidth"
      class="ingress-drawer"
      data-testid="ingress-drawer"
    >
      <div class="ingress-drawer-shell">
        <header class="ingress-drawer-head">
          <div class="d-flex align-center ga-2 min-width-0">
            <div class="ingress-drawer-head-icon" aria-hidden="true">
              <v-icon size="18" color="primary">
                {{ editingRoute ? 'mdi-pencil-outline' : 'mdi-web-plus' }}
              </v-icon>
            </div>
            <h2 class="ingress-drawer-title text-truncate">
              {{ editingRoute ? t('mh.ingress.drawer.editTitle') : t('mh.ingress.drawer.createTitle') }}
            </h2>
          </div>
          <v-btn
            icon="mdi-close"
            size="small"
            variant="text"
            :aria-label="t('common.close')"
            @click="closeDrawer"
          />
        </header>

        <div class="ingress-drawer-body">
          <v-alert
            v-if="drawerError"
            type="error"
            variant="tonal"
            density="compact"
            closable
            data-testid="ingress-drawer-error"
            @click:close="drawerError = null"
          >
            {{ drawerError }}
          </v-alert>

          <!-- Step 1: Select Target Node -->
          <section class="ingress-step-card">
            <div class="ingress-step-head">
              <span class="ingress-step-num mh-tabular">1</span>
              <div class="min-width-0">
                <div class="ingress-step-title">{{ t('mh.ingress.drawer.step1Title') }}</div>
                <div class="ingress-step-hint">
                  {{
                    editingRoute
                      ? t('mh.ingress.drawer.deviceEditLocked')
                      : t('mh.ingress.drawer.step1Hint')
                  }}
                </div>
              </div>
            </div>

            <v-autocomplete
              v-model="form.target_agent_id"
              :items="deviceSelectItems"
              item-title="searchTitle"
              item-value="agent_id"
              :label="t('mh.ingress.drawer.deviceLabel')"
              :placeholder="t('mh.ingress.drawer.devicePlaceholder')"
              :no-data-text="t('mh.ingress.drawer.deviceEmpty')"
              :disabled="Boolean(editingRoute)"
              density="compact"
              variant="outlined"
              hide-details="auto"
              data-testid="ingress-device-select"
              @update:model-value="onDeviceChanged"
            >
              <template #selection="{ item }">
                <div class="d-flex align-center ga-2 min-width-0">
                  <span
                    class="ingress-mini-dot flex-shrink-0"
                    :class="item.raw.online ? 'ingress-mini-dot--on' : 'ingress-mini-dot--off'"
                  />
                  <span class="font-weight-medium text-truncate">{{ item.raw.displayLabel }}</span>
                  <span class="ingress-os-badge flex-shrink-0">{{ formatOsLabel(item.raw.os) }}</span>
                  <span v-if="item.raw.overlay_ip" class="mh-mono text-caption text-medium-emphasis flex-shrink-0">
                    {{ item.raw.overlay_ip }}
                  </span>
                </div>
              </template>
              <template #item="{ item, props: itemProps }">
                <v-list-item v-bind="itemProps" :title="undefined" density="compact">
                  <template #prepend>
                    <span
                      class="ingress-mini-dot mr-2"
                      :class="item.raw.online ? 'ingress-mini-dot--on' : 'ingress-mini-dot--off'"
                    />
                  </template>
                  <v-list-item-title class="d-flex align-center ga-2 text-body-2 font-weight-medium">
                    <span class="text-truncate">{{ item.raw.displayLabel }}</span>
                    <span class="ingress-os-badge">{{ formatOsLabel(item.raw.os) }}</span>
                  </v-list-item-title>
                  <v-list-item-subtitle class="mh-mono text-caption">
                    {{ item.raw.overlay_ip }}
                    <span v-if="item.raw.name && item.raw.name !== item.raw.displayLabel">
                      · {{ item.raw.name }}
                    </span>
                  </v-list-item-subtitle>
                </v-list-item>
              </template>
            </v-autocomplete>
          </section>

          <!-- Step 2: Local Service & Quick Presets -->
          <section class="ingress-step-card">
            <div class="ingress-step-head">
              <span class="ingress-step-num mh-tabular">2</span>
              <div class="ingress-step-title">{{ t('mh.ingress.drawer.step2Title') }}</div>
            </div>

            <div class="ingress-field-label mb-1">{{ t('mh.ingress.drawer.presetsLabel') }}</div>
            <div class="ingress-chip-wrap mb-3" role="group" :aria-label="t('mh.ingress.drawer.presetsLabel')">
              <button
                v-for="preset in PUBLIC_INGRESS_PRESETS"
                :key="preset.id"
                type="button"
                class="mh-pick-chip"
                :class="{ 'mh-pick-chip--active': selectedPresetId === preset.id }"
                :aria-pressed="selectedPresetId === preset.id"
                :data-testid="`ingress-preset-${preset.id}`"
                @click="applyPreset(preset.id)"
              >
                <v-icon size="13">{{ preset.icon }}</v-icon>
                <span>{{ preset.id === 'custom' ? t('mh.ingress.drawer.presetCustom') : preset.label }}</span>
              </button>
            </div>

            <div class="ingress-field-label mb-1">{{ t('mh.ingress.drawer.targetKindLabel') }}</div>
            <div class="ingress-chip-wrap mb-3" role="group" :aria-label="t('mh.ingress.drawer.targetKindLabel')">
              <button
                v-for="tk in targetKindOptions"
                :key="tk.value"
                type="button"
                class="mh-pick-chip"
                :class="{ 'mh-pick-chip--active': form.target_kind === tk.value }"
                :aria-pressed="form.target_kind === tk.value"
                :data-testid="`ingress-target-kind-${tk.value}`"
                @click="form.target_kind = tk.value"
              >
                <span>{{ tk.label }}</span>
              </button>
            </div>

            <!-- Loopback Fields -->
            <v-row v-if="form.target_kind === 'loopback'" dense class="mb-2">
              <v-col cols="12" sm="6">
                <v-text-field
                  v-model.number="form.port"
                  type="number"
                  min="1"
                  max="65535"
                  :label="t('mh.ingress.drawer.portLabel')"
                  density="compact"
                  variant="outlined"
                  hide-details="auto"
                  data-testid="ingress-port-input"
                  @update:model-value="onTargetPortInput"
                />
              </v-col>
              <v-col cols="12" sm="6">
                <v-text-field
                  v-model="form.bind_ip"
                  :label="t('mh.ingress.drawer.bindIpLabel')"
                  :placeholder="t('mh.ingress.drawer.bindIpPlaceholder')"
                  density="compact"
                  variant="outlined"
                  hide-details="auto"
                />
              </v-col>
            </v-row>

            <!-- LAN Fields -->
            <v-row v-else-if="form.target_kind === 'lan'" dense class="mb-2">
              <v-col cols="12" sm="7">
                <v-text-field
                  v-model="form.lan_host"
                  :label="t('mh.ingress.drawer.lanHostLabel')"
                  :placeholder="t('mh.ingress.drawer.lanHostPlaceholder')"
                  density="compact"
                  variant="outlined"
                  hide-details="auto"
                  data-testid="ingress-lan-host-input"
                />
              </v-col>
              <v-col cols="12" sm="5">
                <v-text-field
                  v-model.number="form.port"
                  type="number"
                  min="1"
                  max="65535"
                  :label="t('mh.ingress.drawer.portLabel')"
                  density="compact"
                  variant="outlined"
                  hide-details="auto"
                  data-testid="ingress-port-input"
                  @update:model-value="onTargetPortInput"
                />
              </v-col>
            </v-row>

            <!-- Unix Socket Fields -->
            <v-row v-else dense class="mb-2">
              <v-col cols="12" sm="7">
                <v-text-field
                  v-model="form.unix_path"
                  :label="t('mh.ingress.drawer.unixPathLabel')"
                  :placeholder="t('mh.ingress.drawer.unixPathPlaceholder')"
                  density="compact"
                  variant="outlined"
                  hide-details="auto"
                  data-testid="ingress-unix-path-input"
                />
              </v-col>
              <v-col cols="12" sm="5">
                <v-text-field
                  v-model.number="form.listen_port"
                  type="number"
                  min="1"
                  max="65535"
                  :label="t('mh.ingress.drawer.listenPortLabel')"
                  density="compact"
                  variant="outlined"
                  hide-details="auto"
                  data-testid="ingress-listen-port-input"
                  @update:model-value="listenPortFollowsTargetPort = false"
                />
              </v-col>
            </v-row>

            <!-- Preserve and expose custom overlay listen_port when decoupled from target port -->
            <v-text-field
              v-if="editingRoute && form.target_kind !== 'unix_socket' && !listenPortFollowsTargetPort"
              v-model.number="form.listen_port"
              type="number"
              min="1"
              max="65535"
              :label="t('mh.ingress.drawer.listenPortLabel')"
              density="compact"
              variant="outlined"
              hide-details="auto"
              class="mb-2"
              data-testid="ingress-listen-port-input"
            />

            <div class="ingress-field-label mt-2 mb-1">{{ t('mh.ingress.drawer.upstreamSchemeLabel') }}</div>
            <div class="ingress-chip-wrap mb-3" role="group" :aria-label="t('mh.ingress.drawer.upstreamSchemeLabel')">
              <button
                v-for="scheme in upstreamSchemeOptions"
                :key="scheme.value"
                type="button"
                class="mh-pick-chip"
                :class="{ 'mh-pick-chip--active': form.upstream_scheme === scheme.value }"
                :aria-pressed="form.upstream_scheme === scheme.value"
                :data-testid="`ingress-scheme-${scheme.value}`"
                @click="form.upstream_scheme = scheme.value"
              >
                <span>{{ scheme.label }}</span>
              </button>
            </div>

            <v-text-field
              v-model="form.display_name"
              :label="t('mh.ingress.drawer.displayNameLabel')"
              :placeholder="t('mh.ingress.drawer.displayNamePlaceholder')"
              density="compact"
              variant="outlined"
              hide-details="auto"
              data-testid="ingress-display-name-input"
              @update:model-value="onDisplayNameInput"
            />
          </section>

          <!-- Step 3: Forwarding Edge & Public URL -->
          <section class="ingress-step-card">
            <div class="ingress-step-head">
              <span class="ingress-step-num mh-tabular">3</span>
              <div class="ingress-step-title">{{ t('mh.ingress.drawer.step3Title') }}</div>
            </div>

            <v-select
              v-model="form.edge_agent_id"
              :items="edgeSelectItems"
              item-title="displayLabel"
              item-value="agent_id"
              :label="t('mh.ingress.drawer.edgeLabel')"
              density="compact"
              variant="outlined"
              hide-details="auto"
              class="mb-3"
              data-testid="ingress-edge-select"
            >
              <template #selection="{ item }">
                <div class="d-flex align-center ga-2 min-width-0">
                  <span
                    class="ingress-mini-dot flex-shrink-0"
                    :class="item.raw.online ? 'ingress-mini-dot--on' : 'ingress-mini-dot--off'"
                  />
                  <span class="font-weight-medium text-truncate">{{ item.raw.displayLabel }}</span>
                  <span
                    v-if="!item.raw.isPlatformPool && item.raw.public_ip"
                    class="mh-mono text-caption text-medium-emphasis"
                  >
                    {{ item.raw.public_ip }}
                  </span>
                </div>
              </template>
              <template #item="{ item, props: itemProps }">
                <v-list-item v-bind="itemProps" :title="undefined" density="compact">
                  <template #prepend>
                    <span
                      class="ingress-mini-dot mr-2"
                      :class="item.raw.online ? 'ingress-mini-dot--on' : 'ingress-mini-dot--off'"
                    />
                  </template>
                  <v-list-item-title class="d-flex align-center ga-2 text-body-2 font-weight-medium">
                    <span>{{ item.raw.displayLabel }}</span>
                    <v-chip v-if="item.raw.is_default" size="x-small" color="primary" variant="tonal">
                      {{ t('mh.ingress.drawer.edgeDefaultTag') }}
                    </v-chip>
                    <v-chip v-if="!item.raw.online" size="x-small" color="error" variant="tonal">
                      {{ t('mh.ingress.drawer.edgeOfflineTag') }}
                    </v-chip>
                  </v-list-item-title>
                  <v-list-item-subtitle
                    v-if="item.raw.isPlatformPool"
                    class="text-caption"
                  >
                    {{ t('mh.ingress.edge.platformPoolSubtitle') }}
                  </v-list-item-subtitle>
                  <v-list-item-subtitle
                    v-else-if="item.raw.public_ip || item.raw.overlay_ip"
                    class="mh-mono text-caption"
                  >
                    {{ [item.raw.public_ip, item.raw.overlay_ip].filter(Boolean).join(' · ') }}
                  </v-list-item-subtitle>
                </v-list-item>
              </template>
            </v-select>

            <v-text-field
              v-model="form.slug"
              :label="t('mh.ingress.drawer.slugLabel')"
              :placeholder="t('mh.ingress.drawer.slugPlaceholder')"
              density="compact"
              variant="outlined"
              hide-details="auto"
              class="mb-2"
              data-testid="ingress-slug-input"
              @update:model-value="onSlugInput"
            />

            <!-- Real-time Live URL Preview -->
            <div class="ingress-url-preview mb-3" data-testid="ingress-url-preview">
              <div class="ingress-field-label mb-1">{{ t('mh.ingress.drawer.slugPreviewLabel') }}</div>
              <div class="mh-mono ingress-url-preview-val text-truncate">
                {{ livePublicUrlPreview }}
              </div>
            </div>

            <v-text-field
              v-model="form.custom_domain"
              :label="t('mh.ingress.drawer.customDomainLabel')"
              :placeholder="t('mh.ingress.drawer.customDomainPlaceholder')"
              density="compact"
              variant="outlined"
              clearable
              hide-details="auto"
              class="mb-2"
              data-testid="ingress-custom-domain-input"
            />

            <!-- Inline Live DNS Instruction Box -->
            <div
              v-if="trimmedCustomDomain"
              class="ingress-dns-live-box mb-3"
              data-testid="ingress-dns-live-box"
            >
              <div class="d-flex align-center justify-space-between ga-2">
                <div class="min-width-0">
                  <div class="text-caption font-weight-semibold d-flex align-center ga-1">
                    <v-icon size="14" color="primary">mdi-dns-outline</v-icon>
                    <span>
                      {{
                        isPlatformPoolEdge(selectedEdge)
                          ? t('mh.ingress.drawer.dnsPlatformTitle')
                          : t('mh.ingress.drawer.dnsLiveTitle')
                      }}
                    </span>
                  </div>
                  <div class="text-caption text-medium-emphasis mt-0.5">
                    {{
                      isPlatformPoolEdge(selectedEdge)
                        ? store.baseDomain
                          ? t('mh.ingress.drawer.dnsPlatformCname', { target: store.baseDomain })
                          : t('mh.ingress.drawer.dnsPlatformGeneric')
                        : t('mh.ingress.drawer.dnsLiveBody', {
                            ip: selectedEdge?.public_ip || '—',
                            edge: selectedEdge?.display_name || selectedEdge?.name || 'Edge',
                          })
                    }}
                  </div>
                </div>
                <button
                  v-if="selectedEdge?.public_ip && !isPlatformPoolEdge(selectedEdge)"
                  type="button"
                  class="ingress-copy-pill flex-shrink-0"
                  :class="{ 'ingress-copy-pill--done': copiedKey === 'drawer-edge-ip' }"
                  @click="copyText(selectedEdge.public_ip, 'drawer-edge-ip')"
                >
                  <v-icon size="12">
                    {{ copiedKey === 'drawer-edge-ip' ? 'mdi-check' : 'mdi-content-copy' }}
                  </v-icon>
                  <span>
                    {{ copiedKey === 'drawer-edge-ip' ? t('mh.ingress.url.ipCopied') : t('mh.ingress.url.copyIp') }}
                  </span>
                </button>
              </div>
            </div>

            <!-- Strip Prefix iOS Switch -->
            <div class="ingress-switch-row mt-2 pt-3">
              <div class="min-width-0">
                <div class="text-body-2 font-weight-medium">
                  {{ t('mh.ingress.drawer.stripPrefixLabel') }}
                </div>
                <div class="text-caption text-medium-emphasis">
                  {{ t('mh.ingress.drawer.stripPrefixHint') }}
                </div>
              </div>
              <button
                type="button"
                role="switch"
                class="mh-ios-switch flex-shrink-0"
                :class="{ 'mh-ios-switch--on': form.strip_prefix }"
                :aria-checked="form.strip_prefix"
                :aria-label="t('mh.ingress.drawer.stripPrefixLabel')"
                data-testid="ingress-strip-prefix-switch"
                @click="form.strip_prefix = !form.strip_prefix"
              >
                <span class="mh-ios-switch__thumb" />
              </button>
            </div>
          </section>

          <!-- Step 4: Zero-Trust Access Gate -->
          <section class="ingress-step-card">
            <div class="ingress-step-head">
              <span class="ingress-step-num mh-tabular">4</span>
              <div class="ingress-step-title">{{ t('mh.ingress.drawer.step4Title') }}</div>
            </div>

            <div class="ingress-field-label mb-1">{{ t('mh.ingress.drawer.accessModeLabel') }}</div>
            <div class="ingress-chip-wrap mb-2" role="group" :aria-label="t('mh.ingress.drawer.accessModeLabel')">
              <button
                v-for="mode in accessModeOptions"
                :key="mode.value"
                type="button"
                class="mh-pick-chip"
                :class="{ 'mh-pick-chip--active': form.access_mode === mode.value }"
                :aria-pressed="form.access_mode === mode.value"
                :data-testid="`ingress-access-${mode.value}`"
                @click="form.access_mode = mode.value"
              >
                <v-icon size="13">{{ mode.icon }}</v-icon>
                <span>{{ mode.label }}</span>
              </button>
            </div>
            <div class="text-caption text-medium-emphasis mb-3">
              {{ activeAccessModeHint }}
            </div>

            <!-- Passphrase Controls when access_mode === 'password' -->
            <div v-if="form.access_mode === 'password'" class="ingress-password-box mb-3">
              <v-text-field
                v-model="form.password"
                :type="showPassword ? 'text' : 'password'"
                :label="t('mh.ingress.drawer.passwordLabel')"
                :placeholder="
                  editingRoute && editingRoute.has_password
                    ? t('mh.ingress.drawer.passwordEditPlaceholder')
                    : t('mh.ingress.drawer.passwordPlaceholder')
                "
                :hint="
                  editingRoute && editingRoute.has_password
                    ? t('mh.ingress.drawer.passwordEditHint')
                    : undefined
                "
                :persistent-hint="Boolean(editingRoute && editingRoute.has_password)"
                density="compact"
                variant="outlined"
                hide-details="auto"
                :append-inner-icon="showPassword ? 'mdi-eye-off-outline' : 'mdi-eye-outline'"
                data-testid="ingress-password-input"
                @click:append-inner="showPassword = !showPassword"
              />
              <div class="d-flex align-center flex-wrap ga-2 mt-2">
                <button
                  type="button"
                  class="mh-pick-chip"
                  data-testid="ingress-gen-password"
                  @click="onGeneratePassword"
                >
                  <v-icon size="13">mdi-key-variant</v-icon>
                  <span>{{ t('mh.ingress.drawer.generatePassword') }}</span>
                </button>
                <button
                  type="button"
                  class="mh-pick-chip"
                  :disabled="!form.password"
                  data-testid="ingress-copy-password"
                  @click="copyText(form.password, 'drawer-password')"
                >
                  <v-icon size="13">
                    {{ copiedKey === 'drawer-password' ? 'mdi-check' : 'mdi-content-copy' }}
                  </v-icon>
                  <span>
                    {{
                      copiedKey === 'drawer-password'
                        ? t('mh.ingress.url.copied')
                        : t('mh.ingress.drawer.copyPassword')
                    }}
                  </span>
                </button>
              </div>
            </div>

            <!-- Designated External Account Allowlist when access_mode === 'account' -->
            <div
              v-if="form.access_mode === 'account'"
              class="ingress-accounts-box mb-3"
              data-testid="ingress-allowed-accounts-box"
            >
              <div class="d-flex align-center justify-space-between ga-2 mb-2">
                <span class="ingress-field-label mb-0">
                  {{ isZhLocale ? '指定可访问的 MeshHarbor 账号' : 'Designated MeshHarbor Accounts' }}
                </span>
                <span class="text-caption text-medium-emphasis mh-tabular">
                  {{ form.allowed_accounts.length }} / {{ MAX_INGRESS_ALLOWED_ACCOUNTS }}
                </span>
              </div>

              <div class="d-flex align-center ga-2 mb-2">
                <v-text-field
                  v-model="allowedAccountInput"
                  density="compact"
                  variant="outlined"
                  hide-details
                  :disabled="form.allowed_accounts.length >= MAX_INGRESS_ALLOWED_ACCOUNTS"
                  :placeholder="isZhLocale ? '输入用户名或邮箱（如 alice 或 bob@example.com）' : 'Username or email (e.g. alice or bob@example.com)'"
                  data-testid="ingress-allowed-account-input"
                  @keydown.enter.prevent="addAllowedAccount"
                />
                <v-btn
                  size="small"
                  color="primary"
                  variant="tonal"
                  :disabled="!allowedAccountInput.trim() || form.allowed_accounts.length >= MAX_INGRESS_ALLOWED_ACCOUNTS"
                  data-testid="ingress-allowed-account-add"
                  @click="addAllowedAccount"
                >
                  {{ isZhLocale ? '添加' : 'Add' }}
                </v-btn>
              </div>

              <div v-if="allowedAccountNotice" class="text-caption text-warning mb-2">
                {{ allowedAccountNotice }}
              </div>

              <div
                v-if="form.allowed_accounts.length > 0"
                class="d-flex flex-wrap ga-1 mb-2"
                data-testid="ingress-allowed-accounts-list"
              >
                <v-chip
                  v-for="(acct, idx) in form.allowed_accounts"
                  :key="acct.query.toLowerCase()"
                  size="small"
                  variant="tonal"
                  color="primary"
                  closable
                  :data-testid="`ingress-allowed-account-chip-${idx}`"
                  @click:close="removeAllowedAccount(idx)"
                >
                  <span class="font-weight-medium">{{ acct.username || acct.query }}</span>
                  <span v-if="acct.email_hint" class="text-caption opacity-75 ml-1">
                    · {{ acct.email_hint }}
                  </span>
                </v-chip>
              </div>

              <div class="text-caption text-medium-emphasis">
                {{
                  isZhLocale
                    ? '服务所有者、组织成员及平台超管始终可访问；已添加的外部账号登录 MeshHarbor 后免密直达，移除后权限立即撤销。'
                    : 'Owner, organization members, and superadmins always have access. Added external accounts access directly when signed in without a password; removing revokes access immediately.'
                }}
              </div>
            </div>

            <!-- Expiry Preset Pills -->
            <div class="ingress-field-label mb-1">{{ t('mh.ingress.drawer.expiryLabel') }}</div>
            <div class="ingress-chip-wrap mb-2" role="group" :aria-label="t('mh.ingress.drawer.expiryLabel')">
              <button
                v-for="exp in expiryOptions"
                :key="exp.id"
                type="button"
                class="mh-pick-chip"
                :class="{ 'mh-pick-chip--active': selectedExpiryId === exp.id }"
                :aria-pressed="selectedExpiryId === exp.id"
                :data-testid="`ingress-expiry-${exp.id}`"
                @click="selectExpiry(exp.id)"
              >
                <span>{{ exp.label }}</span>
                <span v-if="exp.sublabel" class="mh-pick-chip__count mh-tabular">{{ exp.sublabel }}</span>
              </button>
            </div>
            <div
              v-if="editingRoute?.expires_at && selectedExpiryId === 'keep'"
              class="text-caption text-medium-emphasis mb-3"
              data-testid="ingress-current-expiry-hint"
            >
              {{ t('mh.ingress.drawer.currentExpiry', { date: formatFullDate(editingRoute.expires_at) }) }}
            </div>

            <!-- IP Allowlist + Rate Limit -->
            <v-combobox
              :model-value="form.ip_allowlist"
              :label="t('mh.ingress.drawer.ipAllowlistLabel')"
              :placeholder="t('mh.ingress.drawer.ipAllowlistPlaceholder')"
              :hint="t('mh.ingress.drawer.ipAllowlistHint')"
              persistent-hint
              multiple
              chips
              closable-chips
              density="compact"
              variant="outlined"
              class="mt-3 mb-3"
              data-testid="ingress-ip-allowlist-input"
              @update:model-value="onIpAllowlistChange"
            />

            <v-text-field
              v-model.number="form.rate_limit_rpm"
              type="number"
              min="0"
              max="60000"
              :label="t('mh.ingress.drawer.rateLimitLabel')"
              :suffix="t('mh.ingress.drawer.rateLimitSuffix')"
              :hint="t('mh.ingress.drawer.rateLimitHint')"
              persistent-hint
              density="compact"
              variant="outlined"
              hide-details="auto"
              data-testid="ingress-rate-limit-input"
            />
          </section>

          <v-alert
            v-if="validationErrors.length > 0 && validationAttempted"
            type="warning"
            variant="tonal"
            density="compact"
            data-testid="ingress-validation-alert"
          >
            <div v-for="(err, idx) in validationErrors" :key="idx">{{ err }}</div>
          </v-alert>
        </div>

        <footer class="ingress-drawer-foot">
          <v-btn
            size="small"
            variant="text"
            :disabled="store.saving"
            @click="closeDrawer"
          >
            {{ t('common.cancel') }}
          </v-btn>
          <v-btn
            size="small"
            color="primary"
            variant="flat"
            :prepend-icon="editingRoute ? 'mdi-content-save' : 'mdi-rocket-launch-outline'"
            :loading="store.saving"
            :disabled="!store.scopeReady"
            data-testid="ingress-drawer-submit"
            @click="submitDrawer"
          >
            {{ editingRoute ? t('mh.ingress.drawer.saveBtn') : t('mh.ingress.drawer.createBtn') }}
          </v-btn>
        </footer>
      </div>
    </v-navigation-drawer>

    <!-- Delete Confirmation Dialog -->
    <v-dialog v-model="deleteDialogOpen" max-width="440" data-testid="ingress-delete-dialog">
      <v-card v-if="pendingDeleteRoute">
        <v-card-title class="text-subtitle-1 font-weight-semibold">
          {{ t('mh.ingress.deleteDialog.title') }}
        </v-card-title>
        <v-card-text class="text-body-2">
          {{
            t('mh.ingress.deleteDialog.body', {
              name: pendingDeleteRoute.display_name,
              url: pendingDeleteRoute.public_url,
            })
          }}
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn
            variant="text"
            size="small"
            :disabled="Boolean(store.deletingId)"
            @click="deleteDialogOpen = false"
          >
            {{ t('common.cancel') }}
          </v-btn>
          <v-btn
            color="error"
            variant="flat"
            size="small"
            :loading="store.deletingId === pendingDeleteRoute.id"
            :disabled="!store.scopeReady"
            data-testid="ingress-delete-confirm"
            @click="confirmDeleteRoute"
          >
            {{ t('mh.ingress.deleteDialog.confirmBtn') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
    </template>
  </v-container>
</template>

<script setup lang="ts">
import { computed, defineAsyncComponent, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useDisplay } from 'vuetify'
import { useI18n } from 'vue-i18n'
import ForwardsView from '@/views/network/ForwardsView.vue'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'
import { isSuperAdminBuildEnabled } from '@/platform'
import { useAgentStore } from '@/stores/agents'
import {
  MAX_INGRESS_ALLOWED_ACCOUNTS,
  PLATFORM_EDGE_AGENT_ID,
  PUBLIC_INGRESS_EXPIRY_PRESETS,
  PUBLIC_INGRESS_PRESETS,
  formatIngressBytes,
  formatIngressCount,
  generateStrongPassphrase,
  isPlatformPoolEdge,
  isPlatformPoolRoute,
  sanitizeIngressSlug,
  validateIngressSlug,
  type CreatePublicIngressRouteRequest,
  type PublicIngressAccessMode,
  type PublicIngressAllowedAccount,
  type PublicIngressDeviceOption,
  type PublicIngressEdgeOption,
  type PublicIngressExpiryPreset,
  type PublicIngressRoute,
  type PublicIngressTarget,
  type PublicIngressUpstreamScheme,
  type UpdatePublicIngressRouteRequest,
} from '@/api/publicIngress'
import {
  buildPublicIngressScopeKey,
  isPublicIngressRouteRunning,
  isStaleRevisionConflictError,
  usePublicIngressStore,
} from '@/stores/publicIngress'
import { useAuthStore } from '@/stores/auth'
import { useTenantStore } from '@/stores/tenant'
import { useSnackbar } from '@/composables/useSnackbar'
import { useDeferredTab, useViewActive } from '@/composables/useKeepAliveState'
import { useDelayedBusy } from '@/composables/useAsyncResource'

defineOptions({ name: 'PublicIngressView' })

type RouteFilterMode = 'all' | 'active' | 'paused' | 'custom_domain'
type TargetKind = 'loopback' | 'lan' | 'unix_socket'
type ExpirySelectionId = 'keep' | PublicIngressExpiryPreset['id']

const MAX_RATE_LIMIT_RPM = 60_000

const { t, locale } = useI18n()
const isZhLocale = computed(() => String(locale.value).startsWith('zh'))
const { xs } = useDisplay()
const route = useRoute()
const router = useRouter()
const store = usePublicIngressStore()
const authStore = useAuthStore()
const tenantStore = useTenantStore()
const agentStore = useAgentStore()
const { showSuccess, showError } = useSnackbar()
const { isActive, onActivate } = useViewActive()
const showInitialSkeleton = useDelayedBusy(() => store.loading && store.routes.length === 0)

const showSuperAdminScopeBar = computed(
  () => isSuperAdminBuildEnabled() && authStore.isSuperAdminWorkspace,
)
const SuperAdminScopeBar = isSuperAdminBuildEnabled()
  ? defineAsyncComponent(() => import('@/components/workspace/SuperAdminScopeBar.vue'))
  : null

function ingressScopeUserFromQuery(q: Record<string, unknown>): string | null {
  if (q.account_scope === 'guest_only' || q.user_id === '__guest__') return '__guest__'
  return typeof q.user_id === 'string' && q.user_id.trim() ? q.user_id.trim() : null
}
function ingressScopeAgentFromQuery(q: Record<string, unknown>): string | null {
  const raw = q.agent_id ?? q.device_id
  return typeof raw === 'string' && raw.trim() ? raw.trim() : null
}

const scopeUserId = ref<string | null>(ingressScopeUserFromQuery(route.query as Record<string, unknown>))
const scopeAgentId = ref<string | null>(ingressScopeAgentFromQuery(route.query as Record<string, unknown>))

watch(
  () => route.query,
  (q) => {
    if (!isActive.value) return
    scopeUserId.value = ingressScopeUserFromQuery(q as Record<string, unknown>)
    scopeAgentId.value = ingressScopeAgentFromQuery(q as Record<string, unknown>)
  },
)

const serviceTab = ref<'public' | 'forwards'>(
  route.query.tab === 'forwards' ? 'forwards' : 'public',
)
const {
  renderedTab: renderedServiceTab,
  isSwitching: isSwitchingServiceTab,
  resetWarm: resetServiceTab,
} = useDeferredTab(serviceTab, { trackWarm: false })

watch(
  () => route.query.tab,
  (tab) => {
    if (!isActive.value) return
    const next: 'public' | 'forwards' = tab === 'forwards' ? 'forwards' : 'public'
    if (serviceTab.value !== next) {
      serviceTab.value = next
    }
  },
)

function selectServiceTab(next: unknown) {
  const target: 'public' | 'forwards' = next === 'forwards' ? 'forwards' : 'public'
  serviceTab.value = target
  const query = { ...route.query }
  if (target === 'forwards') query.tab = 'forwards'
  else delete query.tab
  void router.replace({ query })
}

const tenantId = computed(() =>
  String(route.params.tenantId || tenantStore.current?.id || ''),
)
const isPlatformAdmin = computed(() => authStore.isSuperAdminWorkspace)
const drawerWidth = computed(() => (xs.value ? 360 : 520))

const searchQuery = ref('')
const statusFilter = ref<RouteFilterMode>('all')

const copiedKey = ref<string | null>(null)
let copiedTimer: ReturnType<typeof setTimeout> | null = null

const drawerOpen = ref(false)
const editingRoute = ref<PublicIngressRoute | null>(null)
const selectedPresetId = ref<string>('jupyter')
const selectedExpiryId = ref<ExpirySelectionId>('permanent')
const listenPortFollowsTargetPort = ref(true)
const nameTouched = ref(false)
const slugTouched = ref(false)
const showPassword = ref(false)
const drawerError = ref<string | null>(null)
const validationAttempted = ref(false)

const deleteDialogOpen = ref(false)
const pendingDeleteRoute = ref<PublicIngressRoute | null>(null)

interface AllowedAccountDraftChip {
  query: string
  username?: string
  email_hint?: string
}

const allowedAccountInput = ref('')
const allowedAccountNotice = ref('')

const form = reactive<{
  target_agent_id: string
  target_kind: TargetKind
  port: number | null
  bind_ip: string
  lan_host: string
  unix_path: string
  listen_port: number | null
  upstream_scheme: PublicIngressUpstreamScheme
  display_name: string
  edge_agent_id: string
  slug: string
  custom_domain: string
  strip_prefix: boolean
  access_mode: PublicIngressAccessMode
  password: string
  allowed_accounts: AllowedAccountDraftChip[]
  ip_allowlist: string[]
  rate_limit_rpm: number
}>({
  target_agent_id: '',
  target_kind: 'loopback',
  port: 8888,
  bind_ip: '',
  lan_host: '',
  unix_path: '',
  listen_port: 8080,
  upstream_scheme: 'http',
  display_name: '',
  edge_agent_id: '',
  slug: '',
  custom_domain: '',
  strip_prefix: true,
  access_mode: 'password',
  password: '',
  allowed_accounts: [],
  ip_allowlist: [],
  rate_limit_rpm: 600,
})

function addAllowedAccount() {
  allowedAccountNotice.value = ''
  const rawTokens = allowedAccountInput.value
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  if (rawTokens.length === 0) return

  const seen = new Set(form.allowed_accounts.map((a) => a.query.toLowerCase()))
  const next = [...form.allowed_accounts]
  for (const token of rawTokens) {
    if (next.length >= MAX_INGRESS_ALLOWED_ACCOUNTS) {
      allowedAccountNotice.value = isZhLocale.value
        ? `最多可添加 ${MAX_INGRESS_ALLOWED_ACCOUNTS} 个外部账号`
        : `Up to ${MAX_INGRESS_ALLOWED_ACCOUNTS} external accounts allowed`
      break
    }
    const key = token.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    next.push({ query: token })
  }
  form.allowed_accounts = next
  allowedAccountInput.value = ''
}

function removeAllowedAccount(idx: number) {
  allowedAccountNotice.value = ''
  form.allowed_accounts = form.allowed_accounts.filter((_, i) => i !== idx)
}

function hydrateAllowedAccountChips(
  accounts?: readonly PublicIngressAllowedAccount[] | null,
): AllowedAccountDraftChip[] {
  if (!Array.isArray(accounts)) return []
  return accounts
    .map((a) => ({
      query: (a.username || a.user_id || '').trim(),
      username: a.username,
      email_hint: a.email_hint,
    }))
    .filter((a) => Boolean(a.query))
}

const filterPills = computed(() => {
  const all = store.routes.length
  const active = store.routes.filter(isPublicIngressRouteRunning).length
  const paused = store.routes.filter((r) => !isPublicIngressRouteRunning(r)).length
  const customDomain = store.routes.filter((r) => Boolean(r.custom_domain?.trim())).length
  return [
    { value: 'all' as RouteFilterMode, label: t('mh.ingress.filter.all'), count: all },
    { value: 'active' as RouteFilterMode, label: t('mh.ingress.filter.active'), count: active },
    { value: 'paused' as RouteFilterMode, label: t('mh.ingress.filter.paused'), count: paused },
    {
      value: 'custom_domain' as RouteFilterMode,
      label: t('mh.ingress.filter.customDomain'),
      count: customDomain,
    },
  ]
})

const filteredRoutes = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  return store.routes.filter((item) => {
    if (scopeAgentId.value && item.target_agent_id !== scopeAgentId.value) return false
    if (showSuperAdminScopeBar.value && scopeUserId.value) {
      const targetAgent = agentStore.agents.find((a) => a.id === item.target_agent_id) as
        | {
            owner_user_id?: string | null
            user_id?: string | null
            is_guest?: boolean | null
            guest_enrollment?: boolean | null
            ephemeral?: boolean | null
          }
        | undefined
      const rawItem = item as unknown as {
        owner_user_id?: string | null
        is_guest?: boolean | null
        ephemeral?: boolean | null
      }
      const ownerId = (rawItem.owner_user_id || targetAgent?.owner_user_id || targetAgent?.user_id || '').trim()
      const isGuest = Boolean(
        rawItem.is_guest ||
          rawItem.ephemeral ||
          targetAgent?.is_guest ||
          targetAgent?.guest_enrollment ||
          targetAgent?.ephemeral ||
          !ownerId,
      )
      if (scopeUserId.value === '__guest__') {
        if (!isGuest) return false
      } else if (isGuest || !ownerId || ownerId !== scopeUserId.value) {
        return false
      }
    }
    if (statusFilter.value === 'active' && !isPublicIngressRouteRunning(item)) return false
    if (statusFilter.value === 'paused' && isPublicIngressRouteRunning(item)) return false
    if (statusFilter.value === 'custom_domain' && !item.custom_domain?.trim()) return false
    if (!q) return true
    const haystack = [
      item.display_name,
      item.slug,
      item.custom_domain ?? '',
      item.target_device_display_name,
      item.target_device_name,
      isPlatformPoolRoute(item) ? t('mh.ingress.edge.platformPool') : item.edge_display_name,
      isPlatformPoolRoute(item) ? '' : item.edge_name,
      item.target_summary,
    ]
      .join(' ')
      .toLowerCase()
    return haystack.includes(q)
  })
})

const eligibleDevicesForScope = computed<PublicIngressDeviceOption[]>(() => {
  if (!store.scopeReady) return []
  if (isPlatformAdmin.value || !tenantId.value) return store.devices
  return store.devices.filter((d) => !d.tenant_id || d.tenant_id === tenantId.value)
})

const deviceSelectItems = computed(() =>
  eligibleDevicesForScope.value.map((d: PublicIngressDeviceOption) => {
    const displayLabel = d.display_name || d.name || d.agent_id
    return {
      ...d,
      displayLabel,
      searchTitle: `${displayLabel} ${d.name} ${d.overlay_ip} ${d.os}`.trim(),
    }
  }),
)

function formatEdgeLabel(edge: PublicIngressEdgeOption): string {
  if (isPlatformPoolEdge(edge)) {
    const count =
      typeof edge.edge_count === 'number' && Number.isFinite(edge.edge_count) && edge.edge_count >= 0
        ? Math.floor(edge.edge_count)
        : null
    if (count === 1) return t('mh.ingress.edge.platformPoolOne')
    if (count !== null) return t('mh.ingress.edge.platformPoolWithCount', { count })
    return t('mh.ingress.edge.platformPool')
  }
  return edge.display_name || edge.name || edge.agent_id
}

function copiedRegionForRoute(routeId: string): string | null {
  const prefix = `region:${routeId}:`
  if (!copiedKey.value || !copiedKey.value.startsWith(prefix)) return null
  return copiedKey.value.slice(prefix.length).toUpperCase()
}

const edgeSelectItems = computed(() =>
  store.edges.map((e: PublicIngressEdgeOption) => ({
    ...e,
    isPlatformPool: isPlatformPoolEdge(e),
    displayLabel: formatEdgeLabel(e),
  })),
)

const selectedDevice = computed<PublicIngressDeviceOption | null>(
  () => eligibleDevicesForScope.value.find((d) => d.agent_id === form.target_agent_id) ?? null,
)

const selectedEdge = computed<PublicIngressEdgeOption | null>(() => {
  if (form.edge_agent_id) {
    const hit = store.edges.find((e) => e.agent_id === form.edge_agent_id)
    if (hit) return hit
  }
  return store.defaultEdge
})

const targetKindOptions = computed(() => [
  { value: 'loopback' as TargetKind, label: t('mh.ingress.drawer.targetKindLoopback') },
  { value: 'lan' as TargetKind, label: t('mh.ingress.drawer.targetKindLan') },
  { value: 'unix_socket' as TargetKind, label: t('mh.ingress.drawer.targetKindUnix') },
])

const upstreamSchemeOptions = computed(() => [
  { value: 'http' as PublicIngressUpstreamScheme, label: t('mh.ingress.drawer.schemeHttp') },
  { value: 'https' as PublicIngressUpstreamScheme, label: t('mh.ingress.drawer.schemeHttps') },
  {
    value: 'https_insecure' as PublicIngressUpstreamScheme,
    label: t('mh.ingress.drawer.schemeHttpsInsecure'),
  },
])

const accessModeOptions = computed(() => [
  {
    value: 'public' as PublicIngressAccessMode,
    label: t('mh.ingress.drawer.accessPublic'),
    icon: 'mdi-earth',
  },
  {
    value: 'password' as PublicIngressAccessMode,
    label: t('mh.ingress.drawer.accessPassword'),
    icon: 'mdi-key-variant',
  },
  {
    value: 'account' as PublicIngressAccessMode,
    label: t('mh.ingress.drawer.accessAccount'),
    icon: 'mdi-shield-account-outline',
  },
])

const activeAccessModeHint = computed(() => {
  if (form.access_mode === 'public') return t('mh.ingress.drawer.accessPublicHint')
  if (form.access_mode === 'password') return t('mh.ingress.drawer.accessPasswordHint')
  return t('mh.ingress.drawer.accessAccountHint')
})

const expiryOptions = computed<
  Array<{ id: ExpirySelectionId; secs: number | null; label: string; sublabel?: string }>
>(() => {
  const opts: Array<{
    id: ExpirySelectionId
    secs: number | null
    label: string
    sublabel?: string
  }> = []
  if (editingRoute.value?.expires_at) {
    opts.push({
      id: 'keep',
      secs: null,
      label: t('mh.ingress.drawer.expiryKeepCurrent'),
      sublabel: formatFullDate(editingRoute.value.expires_at),
    })
  }
  const labelMap: Record<PublicIngressExpiryPreset['id'], string> = {
    permanent: t('mh.ingress.drawer.expiryPermanent'),
    '1h': t('mh.ingress.drawer.expiry1h'),
    '24h': t('mh.ingress.drawer.expiry24h'),
    '7d': t('mh.ingress.drawer.expiry7d'),
    '30d': t('mh.ingress.drawer.expiry30d'),
  }
  for (const p of PUBLIC_INGRESS_EXPIRY_PRESETS) {
    opts.push({ id: p.id, secs: p.secs, label: labelMap[p.id] })
  }
  return opts
})

const trimmedCustomDomain = computed(() => String(form.custom_domain || '').trim())

const livePublicUrlPreview = computed(() => {
  const customDomain = trimmedCustomDomain.value
    .replace(/^https?:\/\//i, '')
    .replace(/\/+$/, '')
  if (customDomain) {
    return `https://${customDomain}/`
  }
  const slug = form.slug.trim() || '<slug>'
  if (store.baseDomain) {
    const portSuffix = store.publicPort && store.publicPort !== 443 ? `:${store.publicPort}` : ''
    return `https://${slug}.${store.baseDomain}${portSuffix}/`
  }
  const base = (store.basePublicUrl || 'https://www.itachi.fans/meshharbor').replace(/\/+$/, '')
  return `${base}/s/${slug}/`
})

const validationErrors = computed<string[]>(() => {
  const errs: string[] = []
  if (!editingRoute.value && !form.target_agent_id.trim()) {
    errs.push(t('mh.ingress.validation.deviceRequired'))
  }
  if (!form.display_name.trim()) {
    errs.push(t('mh.ingress.validation.displayNameRequired'))
  }
  const slugErr = validateIngressSlug(form.slug, store.regionSubdomains)
  if (slugErr === 'empty') {
    errs.push(t('mh.ingress.validation.slugRequired'))
  } else if (slugErr === 'reserved') {
    errs.push(t('mh.ingress.validation.slugReserved', { slug: form.slug.trim() }))
  } else if (slugErr !== null) {
    errs.push(t('mh.ingress.validation.slugInvalid'))
  }

  let portInvalid = false
  if (form.target_kind === 'loopback') {
    const p = Number(form.port)
    if (!Number.isInteger(p) || p < 1 || p > 65535) {
      portInvalid = true
    }
  } else if (form.target_kind === 'lan') {
    if (!form.lan_host.trim()) {
      errs.push(t('mh.ingress.validation.lanHostRequired'))
    }
    const p = Number(form.port)
    if (!Number.isInteger(p) || p < 1 || p > 65535) {
      portInvalid = true
    }
  } else {
    if (!form.unix_path.trim().startsWith('/')) {
      errs.push(t('mh.ingress.validation.unixPathRequired'))
    }
    const lp = Number(form.listen_port)
    if (!Number.isInteger(lp) || lp < 1 || lp > 65535) {
      portInvalid = true
    }
  }
  if (!portInvalid && form.target_kind !== 'unix_socket' && !listenPortFollowsTargetPort.value) {
    const lp = Number(form.listen_port)
    if (!Number.isInteger(lp) || lp < 1 || lp > 65535) {
      portInvalid = true
    }
  }
  if (portInvalid) {
    errs.push(t('mh.ingress.validation.portInvalid'))
  }

  if (form.access_mode === 'password') {
    const alreadyHasPassword = Boolean(editingRoute.value?.has_password)
    if (!alreadyHasPassword && !form.password.trim()) {
      errs.push(t('mh.ingress.validation.passwordRequired'))
    }
  }

  const rawRpm = form.rate_limit_rpm as number | string | null | undefined
  const rpm = rawRpm === '' || rawRpm === null || rawRpm === undefined ? NaN : Number(rawRpm)
  if (!Number.isInteger(rpm) || rpm < 0 || rpm > MAX_RATE_LIMIT_RPM) {
    errs.push(t('mh.ingress.validation.rateLimitInvalid'))
  }

  return errs
})

function formatOsLabel(os: string): string {
  const map: Record<string, string> = {
    linux: 'Linux',
    macos: 'macOS',
    darwin: 'macOS',
    windows: 'Windows',
    android: 'Android',
    ios: 'iOS',
  }
  return map[(os || '').toLowerCase()] || os || 'OS'
}

function routeStatusTone(item: PublicIngressRoute): 'active' | 'paused' | 'alert' {
  if (!item.enabled) return 'paused'
  if (item.expired || !item.target_device_online || !item.edge_online) return 'alert'
  return 'active'
}

function routeStatusLabel(item: PublicIngressRoute): string {
  if (item.expired) return t('mh.ingress.status.expired')
  if (!item.enabled) return t('mh.ingress.status.paused')
  if (!item.edge_online) return t('mh.ingress.status.edgeOffline')
  if (!item.target_device_online) return t('mh.ingress.status.targetOffline')
  return t('mh.ingress.status.active')
}

function accessGateIcon(mode: PublicIngressAccessMode): string {
  if (mode === 'password') return 'mdi-key-variant'
  if (mode === 'account') return 'mdi-shield-account-outline'
  return 'mdi-earth'
}

function accessGateLabel(mode: PublicIngressAccessMode): string {
  if (mode === 'password') return t('mh.ingress.gate.password')
  if (mode === 'account') return t('mh.ingress.gate.account')
  return t('mh.ingress.gate.public')
}

function accessGateBadgeClass(mode: PublicIngressAccessMode): string {
  if (mode === 'password') return 'ingress-badge--warning'
  if (mode === 'account') return 'ingress-badge--primary'
  return 'ingress-badge--info'
}

function formatExpiryCountdown(item: PublicIngressRoute): string {
  if (item.expired || !item.expires_at) return t('mh.ingress.gate.expired')
  const targetMs = Date.parse(item.expires_at)
  if (!Number.isFinite(targetMs)) return item.expires_at
  const diffMs = targetMs - Date.now()
  if (diffMs <= 0) return t('mh.ingress.gate.expired')
  const totalMins = Math.max(1, Math.floor(diffMs / 60_000))
  const days = Math.floor(totalMins / (60 * 24))
  const hours = Math.floor((totalMins % (60 * 24)) / 60)
  const mins = totalMins % 60
  if (days > 0) return t('mh.ingress.gate.expiresInDays', { d: days, h: hours })
  if (hours > 0) return t('mh.ingress.gate.expiresInHours', { h: hours, m: mins })
  return t('mh.ingress.gate.expiresInMins', { m: mins })
}

function formatFullDate(iso: string): string {
  try {
    return new Date(iso).toLocaleString()
  } catch {
    return iso
  }
}

async function copyText(text: string, key: string): Promise<boolean> {
  if (!text) return false
  let copied = false
  if (typeof navigator !== 'undefined' && typeof navigator.clipboard?.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text)
      copied = true
    } catch {
      copied = false
    }
  }
  if (!copied && typeof document !== 'undefined' && typeof document.execCommand === 'function') {
    const textarea = document.createElement('textarea')
    textarea.value = text
    textarea.setAttribute('readonly', '')
    textarea.style.position = 'fixed'
    textarea.style.opacity = '0'
    textarea.style.pointerEvents = 'none'
    document.body.appendChild(textarea)
    try {
      textarea.select()
      textarea.setSelectionRange(0, text.length)
      copied = Boolean(document.execCommand('copy'))
    } catch {
      copied = false
    } finally {
      document.body.removeChild(textarea)
    }
  }

  if (!copied) {
    if (copiedKey.value === key) copiedKey.value = null
    showError(t('mh.ingress.toast.copyFailed'))
    return false
  }

  copiedKey.value = key
  if (copiedTimer) clearTimeout(copiedTimer)
  copiedTimer = setTimeout(() => {
    if (copiedKey.value === key) copiedKey.value = null
    copiedTimer = null
  }, 2000)
  return true
}

function updateAutoNameAndSlug() {
  if (editingRoute.value) return
  const preset = PUBLIC_INGRESS_PRESETS.find((p) => p.id === selectedPresetId.value)
  const dev = selectedDevice.value
  const devLabel = dev?.display_name || dev?.name || ''
  const presetBaseName = preset && preset.id !== 'custom' ? preset.label.split(' ')[0] : ''
  const suffix = preset?.slugSuffix || 'app'

  if (!nameTouched.value) {
    if (devLabel && presetBaseName) {
      form.display_name = `${devLabel} ${presetBaseName}`
    } else if (presetBaseName) {
      form.display_name = presetBaseName
    } else if (devLabel) {
      form.display_name = `${devLabel} Service`
    }
  }

  if (!slugTouched.value) {
    const rawSlug = devLabel ? `${devLabel}-${suffix}` : suffix
    form.slug = sanitizeIngressSlug(rawSlug)
  }
}

function applyPreset(presetId: string) {
  selectedPresetId.value = presetId
  const preset = PUBLIC_INGRESS_PRESETS.find((p) => p.id === presetId)
  if (!preset) return
  if (preset.port !== null) {
    form.target_kind = 'loopback'
    form.port = preset.port
    if (!editingRoute.value || listenPortFollowsTargetPort.value) {
      form.listen_port = preset.port
    }
    form.upstream_scheme = preset.upstreamScheme
    form.strip_prefix = preset.stripPrefix
  }
  updateAutoNameAndSlug()
}

function onTargetPortInput(val: string | number | null) {
  if (!listenPortFollowsTargetPort.value) return
  const num = typeof val === 'number' ? val : Number(val)
  form.listen_port = Number.isFinite(num) ? num : null
}

function onDeviceChanged() {
  updateAutoNameAndSlug()
}

function onDisplayNameInput() {
  nameTouched.value = true
}

function onSlugInput(val: string) {
  slugTouched.value = true
  form.slug = val.toLowerCase().replace(/[^a-z0-9-]/g, '-')
}

function onGeneratePassword() {
  form.password = generateStrongPassphrase()
  showPassword.value = true
}

function selectExpiry(id: ExpirySelectionId) {
  selectedExpiryId.value = id
}

function onIpAllowlistChange(raw: unknown) {
  const arr = Array.isArray(raw) ? raw : []
  const cleaned: string[] = []
  const seen = new Set<string>()
  for (const item of arr) {
    const s = String(item ?? '').trim()
    if (s && !seen.has(s)) {
      seen.add(s)
      cleaned.push(s)
    }
  }
  form.ip_allowlist = cleaned
}

function resetDrawerState() {
  drawerOpen.value = false
  editingRoute.value = null
  drawerError.value = null
  validationAttempted.value = false
  nameTouched.value = false
  slugTouched.value = false
  showPassword.value = false
  listenPortFollowsTargetPort.value = true
  selectedPresetId.value = 'jupyter'
  selectedExpiryId.value = 'permanent'
  form.target_agent_id = ''
  form.target_kind = 'loopback'
  form.port = 8888
  form.bind_ip = ''
  form.lan_host = ''
  form.unix_path = ''
  form.listen_port = 8888
  form.upstream_scheme = 'http'
  form.display_name = ''
  form.edge_agent_id = ''
  form.slug = ''
  form.custom_domain = ''
  form.strip_prefix = true
  form.access_mode = 'password'
  form.password = ''
  form.allowed_accounts = []
  allowedAccountInput.value = ''
  allowedAccountNotice.value = ''
  form.ip_allowlist = []
  form.rate_limit_rpm = 600
  deleteDialogOpen.value = false
  pendingDeleteRoute.value = null
  searchQuery.value = ''
  statusFilter.value = 'all'
}

function openCreateDrawer(opts?: { deviceId?: string; presetId?: string }) {
  if (!store.scopeReady) return
  editingRoute.value = null
  drawerError.value = null
  validationAttempted.value = false
  nameTouched.value = false
  slugTouched.value = false
  showPassword.value = false
  listenPortFollowsTargetPort.value = true

  const presetId = opts?.presetId || 'jupyter'
  const preset = PUBLIC_INGRESS_PRESETS.find((p) => p.id === presetId) ?? PUBLIC_INGRESS_PRESETS[0]
  selectedPresetId.value = preset.id
  selectedExpiryId.value = 'permanent'

  const eligible = eligibleDevicesForScope.value
  const requestedDevice = opts?.deviceId
    ? eligible.find((d) => d.agent_id === opts.deviceId)?.agent_id
    : undefined
  const preDeviceId =
    requestedDevice ||
    eligible.find((d) => d.online)?.agent_id ||
    eligible[0]?.agent_id ||
    ''

  form.target_agent_id = preDeviceId
  form.target_kind = 'loopback'
  form.port = preset.port ?? 3000
  form.bind_ip = ''
  form.lan_host = ''
  form.unix_path = ''
  form.listen_port = preset.port ?? 3000
  form.upstream_scheme = preset.upstreamScheme
  form.display_name = ''
  form.edge_agent_id = store.defaultEdge?.agent_id || store.defaultEdgeAgentId || ''
  form.slug = ''
  form.custom_domain = ''
  form.strip_prefix = preset.stripPrefix
  form.access_mode = 'password'
  form.password = generateStrongPassphrase()
  form.allowed_accounts = []
  allowedAccountInput.value = ''
  allowedAccountNotice.value = ''
  form.ip_allowlist = []
  form.rate_limit_rpm = 600

  updateAutoNameAndSlug()
  drawerOpen.value = true
}

function openEditDrawer(item: PublicIngressRoute) {
  if (!store.scopeReady) return
  editingRoute.value = item
  drawerError.value = null
  validationAttempted.value = false
  nameTouched.value = true
  slugTouched.value = true
  showPassword.value = false

  selectedPresetId.value = 'custom'
  selectedExpiryId.value = item.expires_at ? 'keep' : 'permanent'

  form.target_agent_id = item.target_agent_id
  if (item.target.kind === 'loopback') {
    form.target_kind = 'loopback'
    form.port = item.target.port
    form.bind_ip = item.target.bind_ip ?? ''
    form.lan_host = ''
    form.unix_path = ''
    listenPortFollowsTargetPort.value = item.listen_port === item.target.port
  } else if (item.target.kind === 'lan') {
    form.target_kind = 'lan'
    form.lan_host = item.target.host
    form.port = item.target.port
    form.bind_ip = ''
    form.unix_path = ''
    listenPortFollowsTargetPort.value = item.listen_port === item.target.port
  } else {
    form.target_kind = 'unix_socket'
    form.unix_path = item.target.path
    form.port = item.listen_port
    form.bind_ip = ''
    form.lan_host = ''
    listenPortFollowsTargetPort.value = false
  }
  form.listen_port = item.listen_port
  form.upstream_scheme = item.upstream_scheme
  form.display_name = item.display_name
  form.edge_agent_id =
    item.edge_agent_id ||
    (item.is_platform_pool ? PLATFORM_EDGE_AGENT_ID : store.defaultEdge?.agent_id || '')
  form.slug = item.slug
  form.custom_domain = item.custom_domain ?? ''
  form.strip_prefix = item.strip_prefix
  form.access_mode = item.access_mode
  form.password = ''
  form.allowed_accounts = hydrateAllowedAccountChips(item.allowed_accounts)
  allowedAccountInput.value = ''
  allowedAccountNotice.value = ''
  form.ip_allowlist = [...(item.ip_allowlist || [])]
  form.rate_limit_rpm = item.rate_limit_rpm ?? 600

  drawerOpen.value = true
}

function closeDrawer() {
  drawerOpen.value = false
}

function targetsEqual(a: PublicIngressTarget, b: PublicIngressTarget): boolean {
  if (a.kind !== b.kind) return false
  if (a.kind === 'loopback' && b.kind === 'loopback') {
    return a.port === b.port && (a.bind_ip?.trim() || null) === (b.bind_ip?.trim() || null)
  }
  if (a.kind === 'lan' && b.kind === 'lan') {
    return a.host.trim() === b.host.trim() && a.port === b.port
  }
  if (a.kind === 'unix_socket' && b.kind === 'unix_socket') {
    return a.path.trim() === b.path.trim()
  }
  return false
}

function stringArraysEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false
  }
  return true
}

function buildTargetPayload(): { target: PublicIngressTarget; listenPort: number } {
  if (form.target_kind === 'loopback') {
    const port = Math.floor(Number(form.port) || 80)
    const bindIp = form.bind_ip.trim()
    const listenPort = listenPortFollowsTargetPort.value
      ? port
      : Math.floor(Number(form.listen_port ?? port))
    return {
      target: bindIp ? { kind: 'loopback', port, bind_ip: bindIp } : { kind: 'loopback', port },
      listenPort,
    }
  }
  if (form.target_kind === 'lan') {
    const port = Math.floor(Number(form.port) || 80)
    const listenPort = listenPortFollowsTargetPort.value
      ? port
      : Math.floor(Number(form.listen_port ?? port))
    return {
      target: { kind: 'lan', host: form.lan_host.trim(), port },
      listenPort,
    }
  }
  const listenPort = Math.floor(Number(form.listen_port) || 8080)
  return {
    target: { kind: 'unix_socket', path: form.unix_path.trim() },
    listenPort,
  }
}

async function submitDrawer() {
  if (form.access_mode === 'account' && allowedAccountInput.value.trim()) {
    addAllowedAccount()
  }
  validationAttempted.value = true
  drawerError.value = null
  if (!store.scopeReady) return
  if (validationErrors.value.length > 0) return

  const { target, listenPort } = buildTargetPayload()
  const chosenExpiry =
    selectedExpiryId.value === 'keep'
      ? undefined
      : PUBLIC_INGRESS_EXPIRY_PRESETS.find((p) => p.id === selectedExpiryId.value)
  const customDomain = trimmedCustomDomain.value || null
  const parsedRpm = Number(form.rate_limit_rpm ?? 600)
  const rateLimit = Math.min(
    MAX_RATE_LIMIT_RPM,
    Math.max(0, Math.floor(Number.isFinite(parsedRpm) ? parsedRpm : 600)),
  )
  const edgeAgentId = form.edge_agent_id || store.defaultEdge?.agent_id || null

  let editPayload: UpdatePublicIngressRouteRequest | undefined
  try {
    if (editingRoute.value) {
      const orig = editingRoute.value
      const payload: UpdatePublicIngressRouteRequest = {
        expected_revision: orig.revision,
      }
      const nextDisplayName = form.display_name.trim()
      if (nextDisplayName !== orig.display_name) {
        payload.display_name = nextDisplayName
      }
      const nextSlug = form.slug.trim()
      if (nextSlug !== orig.slug) {
        payload.slug = nextSlug
      }
      const origCustomDomain = orig.custom_domain?.trim() || null
      if (customDomain !== origCustomDomain) {
        payload.custom_domain = customDomain
      }
      if (!targetsEqual(target, orig.target)) {
        payload.target = target
      }
      if (listenPort !== orig.listen_port) {
        payload.listen_port = listenPort
      }
      if (edgeAgentId && edgeAgentId !== orig.edge_agent_id) {
        payload.edge_agent_id = edgeAgentId
      }
      if (form.upstream_scheme !== orig.upstream_scheme) {
        payload.upstream_scheme = form.upstream_scheme
      }
      if (form.strip_prefix !== orig.strip_prefix) {
        payload.strip_prefix = form.strip_prefix
      }
      if (form.access_mode !== orig.access_mode) {
        payload.access_mode = form.access_mode
      }
      if (form.access_mode === 'password' && form.password.trim()) {
        payload.password = form.password.trim()
      }
      if (form.access_mode === 'account') {
        const nextAllowed = form.allowed_accounts.map((a) => a.query.trim()).filter(Boolean)
        const origAllowed = hydrateAllowedAccountChips(orig.allowed_accounts).map((a) => a.query)
        const modeJustSwitchedToAccount = orig.access_mode !== 'account' && nextAllowed.length > 0
        if (modeJustSwitchedToAccount || !stringArraysEqual(nextAllowed, origAllowed)) {
          payload.allowed_accounts = nextAllowed
        }
      }
      if (!stringArraysEqual(form.ip_allowlist, orig.ip_allowlist || [])) {
        payload.ip_allowlist = [...form.ip_allowlist]
      }
      const origRateLimit = orig.rate_limit_rpm ?? 600
      if (rateLimit !== origRateLimit) {
        payload.rate_limit_rpm = rateLimit
      }
      if (selectedExpiryId.value === 'permanent') {
        if (orig.expires_at !== null) {
          payload.clear_expiry = true
        }
      } else if (selectedExpiryId.value !== 'keep' && chosenExpiry?.secs) {
        payload.expires_in_secs = chosenExpiry.secs
      }

      const hasChanges = Object.keys(payload).some((k) => k !== 'expected_revision')
      if (!hasChanges) {
        drawerOpen.value = false
        return
      }
      editPayload = payload
      const updated = await store.updateRoute(orig.id, payload)
      drawerOpen.value = false
      showSuccess(t('mh.ingress.toast.updated', { name: updated.display_name }))
    } else {
      const targetTenantId = selectedDevice.value?.tenant_id || tenantId.value || null
      const payload: CreatePublicIngressRouteRequest = {
        tenant_id: targetTenantId,
        target_agent_id: form.target_agent_id,
        display_name: form.display_name.trim(),
        slug: form.slug.trim(),
        custom_domain: customDomain,
        target,
        listen_port: listenPort,
        edge_agent_id: edgeAgentId,
        upstream_scheme: form.upstream_scheme,
        strip_prefix: form.strip_prefix,
        access_mode: form.access_mode,
        password: form.access_mode === 'password' ? form.password.trim() : null,
        ...(form.access_mode === 'account' && form.allowed_accounts.length > 0
          ? { allowed_accounts: form.allowed_accounts.map((a) => a.query.trim()).filter(Boolean) }
          : {}),
        ip_allowlist: [...form.ip_allowlist],
        rate_limit_rpm: rateLimit,
        enabled: true,
        expires_in_secs: chosenExpiry?.secs ?? null,
      }
      const created = await store.createRoute(payload)
      drawerOpen.value = false
      showSuccess(t('mh.ingress.toast.created', { name: created.display_name }))
    }
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e)
    if (editingRoute.value && isStaleRevisionConflictError(e, editPayload)) {
      drawerOpen.value = false
      editingRoute.value = null
      showError(msg)
    } else {
      drawerError.value = msg
    }
  }
}

async function onToggleEnabled(item: PublicIngressRoute) {
  const next = !item.enabled
  try {
    const updated = await store.toggleRouteEnabled(item, next)
    showSuccess(
      t(updated.enabled ? 'mh.ingress.toast.enabled' : 'mh.ingress.toast.disabled', {
        name: updated.display_name,
      }),
    )
  } catch (e) {
    showError(e instanceof Error ? e.message : String(e))
  }
}

function askDeleteRoute(item: PublicIngressRoute) {
  pendingDeleteRoute.value = item
  deleteDialogOpen.value = true
}

async function confirmDeleteRoute() {
  const target = pendingDeleteRoute.value
  if (!target) return
  try {
    await store.deleteRoute(target.id)
    deleteDialogOpen.value = false
    pendingDeleteRoute.value = null
    showSuccess(t('mh.ingress.toast.deleted', { name: target.display_name }))
  } catch (e) {
    showError(e instanceof Error ? e.message : String(e))
  }
}

async function consumeNewQueryTrigger() {
  const rawNew = Array.isArray(route.query.new) ? route.query.new[0] : route.query.new
  if (rawNew !== '1' && rawNew !== 'true') return
  if (!store.scopeReady) return
  const rawDevice = Array.isArray(route.query.device) ? route.query.device[0] : route.query.device
  const deviceId = typeof rawDevice === 'string' && rawDevice.trim() ? rawDevice.trim() : undefined
  openCreateDrawer({ deviceId })
  const nextQuery = { ...route.query }
  delete nextQuery.new
  delete nextQuery.device
  await router.replace({ query: nextQuery })
}

async function refreshData() {
  await store.fetchAll({
    tenantId: tenantId.value || undefined,
    isPlatformAdmin: isPlatformAdmin.value,
  })
  if (store.scopeReady) {
    await consumeNewQueryTrigger()
  }
}

let dirtyScope = false

watch(
  [tenantId, isPlatformAdmin],
  () => {
    if (!isActive.value) {
      dirtyScope = true
      return
    }
    dirtyScope = false
    resetDrawerState()
    void refreshData()
  },
)

watch(
  () => [route.query.new, route.query.device],
  () => {
    if (!isActive.value) return
    void consumeNewQueryTrigger()
  },
)

onActivate(() => {
  scopeUserId.value = ingressScopeUserFromQuery(route.query as Record<string, unknown>)
  scopeAgentId.value = ingressScopeAgentFromQuery(route.query as Record<string, unknown>)
  const queryTab: 'public' | 'forwards' = route.query.tab === 'forwards' ? 'forwards' : 'public'
  if (serviceTab.value !== queryTab) {
    serviceTab.value = queryTab
  } else if (isSwitchingServiceTab.value) {
    resetServiceTab()
  }
  const wantedScopeKey = buildPublicIngressScopeKey({
    tenantId: tenantId.value || undefined,
    isPlatformAdmin: isPlatformAdmin.value,
  })
  if (dirtyScope || store.activeScopeKey !== wantedScopeKey) {
    dirtyScope = false
    resetDrawerState()
    void refreshData()
  } else {
    void consumeNewQueryTrigger()
  }
})

onMounted(async () => {
  await refreshData()
  await consumeNewQueryTrigger()
})

onUnmounted(() => {
  if (copiedTimer) {
    clearTimeout(copiedTimer)
    copiedTimer = null
  }
})
</script>

<style scoped>
.ingress-view {
  max-width: 1280px;
  margin-inline: auto;
}

.min-width-0 {
  min-width: 0;
}

/* ── Hero Header ──────────────────────────────────────────────────────── */
.ingress-hero {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 14px 20px;
}

.ingress-hero-title-group {
  flex: 1 1 320px;
}

.ingress-title {
  margin: 0;
}

.ingress-subtitle {
  margin-top: 6px;
  font-size: 0.875rem;
  line-height: 1.45;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  max-width: 68ch;
}

.ingress-shield-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 10px;
  border-radius: 999px;
  font-size: 0.72rem;
  font-weight: 600;
  color: var(--mh-success-ink);
  background: var(--mh-tonal-success-bg);
  border: 1px solid rgba(var(--v-theme-success), 0.24);
}

.ingress-hero-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.ingress-primary-cta {
  border-radius: 10px !important;
  font-weight: 600;
}

/* ── 4-Card Apple Sequoia KPI Strip ───────────────────────────────────── */
.ingress-kpi-strip {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}

.ingress-kpi-card {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  padding: 14px 16px;
  border-radius: var(--mh-radius-lg);
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
  transition:
    border-color 160ms ease-out,
    box-shadow 160ms ease-out;
}

.ingress-kpi-card:hover {
  border-color: var(--mh-border-strong);
  box-shadow: var(--mh-card-shadow-hover);
}

.ingress-kpi-icon {
  width: 34px;
  height: 34px;
  border-radius: 10px;
  border: 1px solid var(--mh-hairline-subtle);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.ingress-kpi-icon--success {
  color: var(--mh-success-ink);
  background: var(--mh-tonal-success-bg);
}

.ingress-kpi-icon--primary {
  color: var(--mh-primary-ink);
  background: var(--mh-tonal-primary-bg);
}

.ingress-kpi-icon--info {
  color: var(--mh-primary-ink);
  background: var(--mh-tonal-primary-bg);
}

.ingress-kpi-icon--accent {
  color: var(--mh-warning-ink);
  background: var(--mh-tonal-warning-bg);
}

.ingress-kpi-label {
  font-size: 0.74rem;
  font-weight: 500;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  line-height: 1.2;
}

.ingress-kpi-value {
  margin-top: 3px;
  font-size: 1.35rem;
  font-weight: 650;
  letter-spacing: -0.02em;
  line-height: 1.15;
  color: rgb(var(--v-theme-on-surface));
}

.ingress-kpi-dim {
  font-size: 0.92rem;
  font-weight: 500;
  color: rgba(var(--v-theme-on-surface), 0.48);
}

.ingress-kpi-meta {
  margin-top: 3px;
  font-size: 0.72rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

/* ── Search & Filter Toolbar ──────────────────────────────────────────── */
.ingress-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px 14px;
}

.ingress-search-input {
  flex: 1 1 240px;
  max-width: 380px;
  min-width: 200px;
}

.ingress-filter-group {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

/* ── Apple-Native Tactile Pill Chip (.mh-pick-chip) ───────────────────── */
.mh-pick-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 5px 12px;
  min-height: 30px;
  border-radius: 999px;
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-tile-bg);
  box-shadow: var(--mh-tile-shadow);
  color: rgba(var(--v-theme-on-surface), 0.86);
  font-size: 0.77rem;
  font-weight: 500;
  cursor: pointer;
  user-select: none;
  transition:
    border-color 140ms ease-out,
    background-color 140ms ease-out,
    color 140ms ease-out,
    box-shadow 140ms ease-out,
    transform 100ms ease-out;
}

.mh-pick-chip:hover:not(:disabled) {
  background: var(--mh-tile-hover);
  border-color: var(--mh-border-hover);
  color: rgb(var(--v-theme-on-surface));
}

.mh-pick-chip:active:not(:disabled) {
  transform: scale(0.97);
}

.mh-pick-chip:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: 2px;
}

.mh-pick-chip:disabled {
  opacity: 0.45;
  cursor: not-allowed;
  box-shadow: none;
}

.mh-pick-chip--active {
  border-color: var(--mh-border-hover);
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
  box-shadow: none;
  font-weight: 600;
}

.mh-pick-chip--active:hover:not(:disabled) {
  background: var(--mh-tonal-primary-hover);
  color: var(--mh-primary-ink);
}

.mh-pick-chip--cta {
  border-color: rgba(var(--v-theme-primary), 0.34);
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
  box-shadow: var(--mh-tile-shadow);
  padding: 7px 14px;
  font-weight: 600;
}

.mh-pick-chip--cta:hover:not(:disabled) {
  background: var(--mh-tonal-primary-hover);
  border-color: var(--mh-border-hover);
  color: var(--mh-primary-ink);
}

.mh-pick-chip__count {
  font-size: 0.7rem;
  opacity: 0.74;
}

/* ── Apple-Native iOS Toggle Switch (.mh-ios-switch) ──────────────────── */
.mh-ios-switch {
  position: relative;
  display: inline-flex;
  align-items: center;
  width: 42px;
  height: 24px;
  padding: 2px;
  border: none;
  border-radius: 999px;
  background: rgba(120, 120, 128, 0.32);
  cursor: pointer;
  flex-shrink: 0;
  transition: background-color 200ms cubic-bezier(0.22, 1, 0.36, 1), opacity 140ms ease;
}

.mh-ios-switch:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: 2px;
}

.mh-ios-switch:disabled {
  opacity: 0.48;
  cursor: not-allowed;
}

.mh-ios-switch--on {
  background: rgb(var(--v-theme-success));
}

.mh-ios-switch--busy {
  opacity: 0.65;
}

.mh-ios-switch__thumb {
  width: 20px;
  height: 20px;
  border-radius: 999px;
  background: #ffffff;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.26), 0 0 0 0.5px rgba(0, 0, 0, 0.06);
  transform: translateX(0);
  transition: transform 200ms cubic-bezier(0.22, 1, 0.36, 1);
}

.mh-ios-switch--on .mh-ios-switch__thumb {
  transform: translateX(18px);
}

/* ── Empty State Card ─────────────────────────────────────────────────── */
.ingress-empty-card {
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
  padding: 40px 24px;
  border-radius: 16px;
  border: 1px dashed var(--mh-border-strong);
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
}

.ingress-empty-orb {
  width: 60px;
  height: 60px;
  border-radius: 18px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  color: var(--mh-primary-ink);
  background: var(--mh-tonal-primary-bg);
  border: 1px solid rgba(var(--v-theme-primary), 0.24);
  margin-bottom: 14px;
}

.ingress-empty-title {
  margin: 0;
  font-size: 1.08rem;
  font-weight: 600;
  letter-spacing: -0.01em;
}

.ingress-empty-subtitle {
  margin: 8px 0 20px;
  max-width: 56ch;
  font-size: 0.86rem;
  line-height: 1.5;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.ingress-empty-actions {
  display: flex;
  align-items: center;
  justify-content: center;
  flex-wrap: wrap;
  gap: 8px;
}

.ingress-filter-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  padding: 40px 16px;
  border-radius: var(--mh-radius-lg);
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
}

/* ── Scannable Forwarding-Chain Service Cards ─────────────────────────── */
.ingress-cards-stack {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.ingress-service-card {
  display: flex;
  flex-direction: column;
  gap: 11px;
  padding: 15px 18px;
  border-radius: var(--mh-radius-lg);
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
  transition:
    border-color 150ms ease-out,
    box-shadow 150ms ease-out;
}

.ingress-service-card:hover {
  border-color: var(--mh-border-hover);
  box-shadow: var(--mh-card-shadow-hover);
}

.ingress-service-card--active {
  box-shadow: inset 3px 0 0 rgb(var(--v-theme-success)), var(--mh-card-shadow);
}

.ingress-service-card--active:hover {
  box-shadow: inset 3px 0 0 rgb(var(--v-theme-success)), var(--mh-card-shadow-hover);
}

.ingress-service-card--paused {
  box-shadow: inset 3px 0 0 rgb(var(--v-theme-warning)), var(--mh-card-shadow);
}

.ingress-service-card--paused:hover {
  box-shadow: inset 3px 0 0 rgb(var(--v-theme-warning)), var(--mh-card-shadow-hover);
}

.ingress-service-card--alert {
  box-shadow: inset 3px 0 0 rgb(var(--v-theme-error)), var(--mh-card-shadow);
}

.ingress-service-card--alert:hover {
  box-shadow: inset 3px 0 0 rgb(var(--v-theme-error)), var(--mh-card-shadow-hover);
}

.ingress-card-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.ingress-card-title-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 7px;
  flex: 1 1 260px;
}

.ingress-card-name {
  margin: 0;
  font-size: 0.96rem;
  font-weight: 600;
  letter-spacing: -0.01em;
}

.ingress-status-dot {
  width: 9px;
  height: 9px;
  border-radius: 999px;
  flex-shrink: 0;
}

.ingress-status-dot--active {
  background: rgb(var(--v-theme-success));
  box-shadow: 0 0 0 3px var(--mh-tonal-success-bg);
}

.ingress-status-dot--paused {
  background: rgb(var(--v-theme-warning));
  box-shadow: 0 0 0 3px var(--mh-tonal-warning-bg);
}

.ingress-status-dot--alert {
  background: rgb(var(--v-theme-error));
  box-shadow: 0 0 0 3px var(--mh-tonal-error-bg);
}

.ingress-badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 0.71rem;
  font-weight: 600;
  border: 1px solid transparent;
}

.ingress-badge--primary {
  color: var(--mh-primary-ink);
  background: var(--mh-tonal-primary-bg);
  border-color: rgba(var(--v-theme-primary), 0.24);
}

.ingress-badge--info {
  color: var(--mh-primary-ink);
  background: var(--mh-tonal-primary-bg);
  border-color: rgba(var(--v-theme-primary), 0.24);
}

.ingress-badge--warning {
  color: var(--mh-warning-ink);
  background: var(--mh-tonal-warning-bg);
  border-color: rgba(var(--v-theme-warning), 0.28);
}

.ingress-badge--error {
  color: var(--mh-error-ink);
  background: var(--mh-tonal-error-bg);
  border-color: rgba(var(--v-theme-error), 0.28);
}

.ingress-badge--neutral {
  color: rgba(var(--v-theme-on-surface), 0.8);
  background: var(--mh-tonal-neutral-bg);
  border-color: var(--mh-hairline);
}

.ingress-card-controls {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
}

/* ── URL Strip ────────────────────────────────────────────────────────── */
.ingress-url-strip {
  display: flex;
  flex-direction: column;
  gap: 7px;
}

.ingress-url-primary {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 7px 11px;
  border-radius: 10px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface-subtle);
}

.ingress-url-link {
  font-size: 0.83rem;
  font-weight: 500;
  color: var(--mh-primary-ink);
  text-decoration: none;
  flex: 1 1 auto;
}

.ingress-url-link:hover {
  text-decoration: underline;
}

.ingress-url-actions {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.ingress-copy-pill {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px 9px;
  border-radius: 999px;
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-tile-bg);
  box-shadow: var(--mh-tile-shadow);
  color: rgba(var(--v-theme-on-surface), 0.86);
  font-size: 0.72rem;
  font-weight: 500;
  cursor: pointer;
  transition:
    border-color 130ms ease-out,
    color 130ms ease-out,
    background-color 130ms ease-out,
    box-shadow 130ms ease-out;
}

.ingress-copy-pill:hover {
  background: var(--mh-tile-hover);
  border-color: var(--mh-border-hover);
  color: var(--mh-primary-ink);
}

.ingress-copy-pill--done {
  border-color: rgba(var(--v-theme-success), 0.42);
  background: var(--mh-tonal-success-bg);
  color: var(--mh-success-ink);
  box-shadow: none;
}

.ingress-custom-domain-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 7px;
}

.ingress-regional-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px 8px;
}

.ingress-regional-label {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 0.71rem;
  font-weight: 500;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  flex-shrink: 0;
}

.ingress-regional-pills {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 5px;
}

.ingress-region-pill {
  display: inline-flex;
  align-items: center;
  gap: 3px;
  padding: 2px 7px;
  min-height: 22px;
  border-radius: 6px;
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-tile-bg);
  box-shadow: var(--mh-tile-shadow);
  color: rgba(var(--v-theme-on-surface), 0.84);
  font-size: 0.69rem;
  font-weight: 600;
  letter-spacing: 0.02em;
  cursor: pointer;
  user-select: none;
  transition:
    border-color 130ms ease-out,
    color 130ms ease-out,
    background-color 130ms ease-out;
}

.ingress-region-pill:hover {
  border-color: var(--mh-border-hover);
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
}

.ingress-region-pill:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: 2px;
}

.ingress-region-pill--done {
  border-color: rgba(var(--v-theme-success), 0.42);
  background: var(--mh-tonal-success-bg);
  color: var(--mh-success-ink);
  box-shadow: none;
}

.ingress-regional-copied {
  font-size: 0.7rem;
  font-weight: 600;
  color: var(--mh-success-ink);
}

.ingress-domain-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 9px;
  border-radius: var(--mh-radius-sm);
  font-size: 0.76rem;
  font-weight: 500;
  color: var(--mh-primary-ink);
  background: var(--mh-tonal-primary-bg);
  border: 1px solid rgba(var(--v-theme-primary), 0.24);
  text-decoration: none;
}

.ingress-dns-trigger {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px 9px;
  border-radius: var(--mh-radius-sm);
  font-size: 0.72rem;
  font-weight: 500;
  color: rgba(var(--v-theme-on-surface), 0.78);
  background: var(--mh-surface-subtle);
  border: 1px dashed var(--mh-border-strong);
  cursor: pointer;
  transition:
    border-color 130ms ease-out,
    color 130ms ease-out,
    background-color 130ms ease-out;
}

.ingress-dns-trigger:hover {
  border-color: var(--mh-border-hover);
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
}

.ingress-dns-code-row {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 6px 8px;
  border-radius: var(--mh-radius-sm);
  font-size: 0.74rem;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline);
}

.ingress-dns-type {
  padding: 1px 5px;
  border-radius: 4px;
  font-weight: 700;
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
}

/* ── Visual 3-Hop Forwarding Chain Bar ────────────────────────────────── */
.ingress-chain-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px 14px;
  padding-top: 10px;
  border-top: 1px solid var(--mh-hairline-subtle);
}

.ingress-chain-hops {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.ingress-hop-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 9px;
  border-radius: var(--mh-radius-sm);
  font-size: 0.75rem;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface-subtle);
}

.ingress-hop-pill--edge {
  border-color: rgba(var(--v-theme-primary), 0.26);
  background: var(--mh-tonal-primary-bg);
}

.ingress-hop-pill--target {
  border-color: rgba(var(--v-theme-success), 0.26);
  background: var(--mh-tonal-success-bg);
}

.ingress-hop-pill--offline {
  border-color: rgba(var(--v-theme-error), 0.28);
  background: var(--mh-tonal-error-bg);
}

.ingress-chain-arrow {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  color: rgba(var(--v-theme-on-surface), 0.42);
}

.ingress-chain-arrow--encrypted {
  color: var(--mh-success-ink);
}

.ingress-chain-line {
  display: inline-block;
  width: 12px;
  height: 1.5px;
  background: currentColor;
  opacity: 0.55;
}

.ingress-mini-dot {
  display: inline-block;
  width: 7px;
  height: 7px;
  border-radius: 999px;
}

.ingress-mini-dot--on {
  background: rgb(var(--v-theme-success));
}

.ingress-mini-dot--off {
  background: rgba(var(--v-theme-on-surface), 0.32);
}

.ingress-chain-metrics {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  font-size: 0.74rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.ingress-metric-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.ingress-metric-chip--live {
  padding: 1px 7px;
  border-radius: 999px;
  color: var(--mh-success-ink);
  background: var(--mh-tonal-success-bg);
  font-weight: 600;
}

/* ── Slide-Over Drawer ────────────────────────────────────────────────── */
.ingress-drawer-shell {
  height: 100%;
  display: flex;
  flex-direction: column;
  background: var(--mh-surface);
}

.ingress-drawer-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 15px 18px;
  border-bottom: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  flex-shrink: 0;
}

.ingress-drawer-head-icon {
  width: 30px;
  height: 30px;
  border-radius: var(--mh-radius-sm);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  color: var(--mh-primary-ink);
  background: var(--mh-tonal-primary-bg);
  border: 1px solid rgba(var(--v-theme-primary), 0.2);
}

.ingress-drawer-title {
  margin: 0;
  font-size: 1rem;
  font-weight: 600;
  letter-spacing: -0.015em;
}

.ingress-drawer-body {
  flex: 1 1 auto;
  overflow-y: auto;
  padding: 16px 18px 20px;
  display: flex;
  flex-direction: column;
  gap: 14px;
  background: var(--mh-canvas);
}

.ingress-step-card {
  padding: 13px 14px;
  border-radius: var(--mh-radius);
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
}

.ingress-step-head {
  display: flex;
  align-items: flex-start;
  gap: 9px;
  margin-bottom: 11px;
}

.ingress-step-num {
  width: 20px;
  height: 20px;
  border-radius: 999px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 0.72rem;
  font-weight: 700;
  flex-shrink: 0;
  color: var(--mh-primary-ink);
  background: var(--mh-tonal-primary-bg);
  margin-top: 1px;
}

.ingress-step-title {
  font-size: 0.84rem;
  font-weight: 600;
  color: rgb(var(--v-theme-on-surface));
}

.ingress-step-hint {
  font-size: 0.74rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  margin-top: 1px;
}

.ingress-field-label {
  font-size: 0.74rem;
  font-weight: 600;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.ingress-chip-wrap {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.ingress-os-badge {
  padding: 1px 6px;
  border-radius: 5px;
  font-size: 0.68rem;
  font-weight: 600;
  background: var(--mh-tonal-neutral-bg);
  border: 1px solid var(--mh-hairline-subtle);
  color: rgba(var(--v-theme-on-surface), 0.76);
}

.ingress-url-preview {
  padding: 8px 11px;
  border-radius: 9px;
  border: 1px solid rgba(var(--v-theme-primary), 0.24);
  background: var(--mh-tonal-primary-bg);
}

.ingress-url-preview-val {
  font-size: 0.8rem;
  font-weight: 600;
  color: var(--mh-primary-ink);
}

.ingress-dns-live-box {
  padding: 9px 11px;
  border-radius: 9px;
  border: 1px dashed rgba(var(--v-theme-primary), 0.36);
  background: var(--mh-tonal-primary-bg);
}

.ingress-switch-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  border-top: 1px solid var(--mh-hairline-subtle);
}

.ingress-password-box {
  padding: 10px 11px;
  border-radius: 10px;
  border: 1px solid rgba(var(--v-theme-warning), 0.3);
  background: var(--mh-tonal-warning-bg);
}

.ingress-accounts-box {
  padding: 12px;
  border-radius: 10px;
  border: 1px solid rgba(var(--v-theme-primary), 0.26);
  background: var(--mh-tonal-primary-bg);
}

.ingress-drawer-foot {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  padding: 12px 18px;
  border-top: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  flex-shrink: 0;
}

/* ── Responsive & Accessibility Fallbacks ─────────────────────────────── */
@media (max-width: 960px) {
  .ingress-kpi-strip {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 599.98px) {
  .ingress-search-input {
    max-width: none;
    width: 100%;
  }
  .ingress-service-card {
    padding: 13px 14px;
  }
}

@media (prefers-reduced-motion: reduce) {
  .mh-pick-chip,
  .mh-ios-switch,
  .mh-ios-switch__thumb,
  .ingress-kpi-card,
  .ingress-service-card,
  .ingress-copy-pill,
  .ingress-region-pill,
  .ingress-dns-trigger {
    transition: none;
  }
}
</style>
