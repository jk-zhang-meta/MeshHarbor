// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//
// Headless regression tests for Desktop `#/vpn` (Apple Native × Clash Verge Rev 5-Tab + Admin-Only 6th Tab):
//  1) Zero innerHTML / outerHTML / insertAdjacentHTML, zero setInterval, and zero requestAnimationFrame in vpn.js.
//  2) Real index.html parsing:
//     - 5 user tabs (home, proxies, connections, rules, settings) + hidden-by-default 6th Admin tab
//     - Home has ZERO Routing Template switcher and renders the 4 Bento cards + SVG sparkline
//     - Proxies toolbar is the unique home of Routing Template (Smart Groups / Single + Sync + SHA pill)
//     - Settings is 100% pure Local Client Settings (ZERO Server-Hosted Templates, ZERO VPN Administration)
//     - Admin tab holds all 4 admin sub-tabs (nodes, transit, grants, templates)
//     - app.js shell exports, main.rs command registration, i18n EN/ZH labels, and WCAG CSS contracts
//  3) Pure helpers: 10 built-in `none` rules, IPv6 policy alias parity, strict port validation,
//     speed formatting, Unix/Windows Copy Proxy Env builder, SVG sparkline path builder,
//     traffic class & multi-entry load normalizer (live entry_loads + same-zone fallback),
//     per-field dirty tracking, daemon group metadata preference, active_rules subtraction, custom rule validation.
//  4) Runtime tests:
//     - Home 2×2 Bento Dashboard: Allow LAN quick sync, Copy Proxy Env + feedback timer cleanup,
//       zero-timer SVG sparkline (explicit tx_bps/rx_bps + bytes delta + hidden/off clearing + 30-sample cap),
//       Smart Route + Client Zone + Multi-Entry Load Distribution (live & fallback), Network Info + Quota
//     - Connections Multi-Entry Load Balancing Breakdown + Active Paths `traffic_class` & `active_flows`
//     - Strict Admin 6th tab gating (non-admin blocked -> home, admin -> 4 sub-tabs incl. Templates,
//       live is_admin flip true->false auto-switches cleanly back to home)
//     - All existing hydration, dirty-tracking, coalescing, rule-tester, and authEpoch/identityReset invariants.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const desktopDir = path.join(__dirname, '..');
const frontDir = path.join(desktopDir, 'src/front');
const vpnSrc = fs.readFileSync(path.join(frontDir, 'vpn.js'), 'utf8');
const htmlSrc = fs.readFileSync(path.join(frontDir, 'index.html'), 'utf8');
const cssSrc = fs.readFileSync(path.join(frontDir, 'styles.css'), 'utf8');
const appSrc = fs.readFileSync(path.join(frontDir, 'app.js'), 'utf8');
const mainRs = fs.readFileSync(path.join(desktopDir, 'src/main.rs'), 'utf8');
const commandsRs = fs.readFileSync(path.join(desktopDir, 'src/commands.rs'), 'utf8');
const i18nMod = require(path.join(frontDir, 'i18n.js'));
const vpnMod = require(path.join(frontDir, 'vpn.js'));

function slicePanelHtml(sec, panelId, nextMarker) {
  const start = sec.indexOf(`id="${panelId}"`);
  assert.ok(start >= 0, `index.html missing panel #${panelId}`);
  const end = nextMarker ? sec.indexOf(nextMarker, start) : sec.length;
  assert.ok(end > start, `could not bound panel #${panelId}`);
  return sec.slice(start, end);
}

function parseHtmlVpnMeta() {
  const vpnSecStart = htmlSrc.indexOf('<section id="view-vpn"');
  const vpnSecEnd = htmlSrc.indexOf('</section>', vpnSecStart);
  assert.ok(vpnSecStart > 0 && vpnSecEnd > vpnSecStart, 'index.html must contain #view-vpn section');
  const sec = htmlSrc.slice(vpnSecStart, vpnSecEnd);

  const tabs = [...sec.matchAll(/data-vpn-tab="([^"]+)"/g)].map((m) => m[1]);
  const adminSubs = [...sec.matchAll(/data-vpn-admin-sub="([^"]+)"/g)].map((m) => m[1]);
  const routeModes = [...sec.matchAll(/data-vpn-route-mode="([^"]+)"/g)].map((m) => m[1]);
  const sortModes = [...sec.matchAll(/data-vpn-sort="([^"]+)"/g)].map((m) => m[1]);
  const groupLayouts = [...sec.matchAll(/data-vpn-group-layout="([^"]+)"/g)].map((m) => m[1]);
  const proxyCols = [...sec.matchAll(/data-vpn-cols="([^"]+)"/g)].map((m) => m[1]);
  const rulesSubs = [...sec.matchAll(/data-vpn-rules-sub="([^"]+)"/g)].map((m) => m[1]);
  const adminRoleFilters = [...sec.matchAll(/data-vpn-admin-role="([^"]+)"/g)].map((m) => m[1]);
  const adminNodeViews = [...sec.matchAll(/data-vpn-admin-nodes-view="([^"]+)"/g)].map((m) => m[1]);
  const adminGrantsFilters = [...sec.matchAll(/data-vpn-grants-filter="([^"]+)"/g)].map((m) => m[1]);
  const transitModes = [...sec.matchAll(/data-vpn-transit-mode="([^"]+)"/g)].map((m) => m[1]);
  const ipv6Block = sec.match(/<select[^>]*id="vpn-ipv6-policy"[^>]*>([\s\S]*?)<\/select>/);
  assert.ok(ipv6Block, 'index.html must contain #vpn-ipv6-policy select');
  const ipv6Options = [...ipv6Block[1].matchAll(/<option[^>]*value="([^"]+)"/g)].map((m) => m[1]);
  const allIds = [...sec.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]);
  return {
    sec,
    tabs,
    adminSubs,
    routeModes,
    sortModes,
    groupLayouts,
    proxyCols,
    rulesSubs,
    adminRoleFilters,
    adminNodeViews,
    adminGrantsFilters,
    transitModes,
    ipv6Options,
    allIds,
  };
}

function checkStaticContracts() {
  // 1. Zero unsafe HTML injection, zero setInterval, and zero requestAnimationFrame in vpn.js.
  assert.doesNotMatch(vpnSrc, /\.innerHTML\b/, 'vpn.js must never use innerHTML');
  assert.doesNotMatch(vpnSrc, /\.outerHTML\b/, 'vpn.js must never use outerHTML');
  assert.doesNotMatch(vpnSrc, /insertAdjacentHTML/, 'vpn.js must never use insertAdjacentHTML');
  assert.doesNotMatch(vpnSrc, /\bsetInterval\s*\(/, 'vpn.js must never use setInterval');
  assert.doesNotMatch(vpnSrc, /\brequestAnimationFrame\s*\(/, 'vpn.js must never use requestAnimationFrame');

  // 2. Shell API parity with real app.js exports (no stale isPersonalAuthorized / getAppMode).
  assert.doesNotMatch(vpnSrc, /\bisPersonalAuthorized\b/, 'vpn.js must use R.isPersonalSignedIn, not isPersonalAuthorized');
  assert.doesNotMatch(vpnSrc, /\bgetAppMode\b/, 'vpn.js must use R.appMode, not getAppMode');
  assert.match(vpnSrc, /\bR\.isPersonalSignedIn\b/, 'vpn.js must call R.isPersonalSignedIn');
  assert.match(vpnSrc, /\bR\.appMode\b/, 'vpn.js must call R.appMode');
  assert.match(appSrc, /\bappMode:\s*\(\)\s*=>\s*state\.appMode\b/, 'app.js must export appMode');
  assert.match(appSrc, /\bisPersonalSignedIn\b/, 'app.js must export isPersonalSignedIn');
  assert.match(appSrc, /\bisInvitedOnly\b/, 'app.js must export isInvitedOnly');

  // 3. Sidebar placement immediately below GPU Servers (`data-view="gpu"`).
  const gpuLinkIdx = htmlSrc.indexOf('data-view="gpu"');
  const vpnLinkIdx = htmlSrc.indexOf('data-view="vpn"');
  const accountLinkIdx = htmlSrc.indexOf('data-view="account"');
  assert.ok(gpuLinkIdx > 0 && vpnLinkIdx > gpuLinkIdx && vpnLinkIdx < accountLinkIdx);
  assert.ok(htmlSrc.includes('<a href="#/vpn" data-view="vpn" hidden>'));

  const gpuSecIdx = htmlSrc.indexOf('id="view-gpu"');
  const vpnSecIdx = htmlSrc.indexOf('id="view-vpn"');
  const tunnelsSecIdx = htmlSrc.indexOf('id="view-tunnels"');
  assert.ok(vpnSecIdx > gpuSecIdx && vpnSecIdx < tunnelsSecIdx);
  assert.equal(htmlSrc.split('id="view-vpn"').length - 1, 1);

  const gpuScriptIdx = htmlSrc.indexOf('<script src="gpu.js"></script>');
  const vpnScriptIdx = htmlSrc.indexOf('<script src="vpn.js"></script>');
  assert.ok(vpnScriptIdx > gpuScriptIdx);

  assert.match(appSrc, /VIEWS\s*=\s*\[[^\]]*'gpu',\s*'vpn'/);
  assert.match(appSrc, /PROTECTED_VIEWS\s*=\s*new Set\(\[[^\]]*'vpn'/);
  assert.match(appSrc, /signedIn:\s*new Set\(\[[^\]]*'gpu',\s*'vpn'/);

  // 4. Parse real index.html tab structure (8 Clash Verge Rev tabs: Home, Proxies, Profiles,
  //    Connections, Rules, Logs, Settings, Admin), Proxies unique Routing Template,
  //    pure local Settings, and strict Admin tab with 4 sub-tabs.
  const meta = parseHtmlVpnMeta();
  assert.ok(!htmlSrc.includes('id="vpn-target-switcher"'), 'Desktop VPN header must be single-device only');
  assert.deepEqual(meta.tabs, ['home', 'proxies', 'profiles', 'connections', 'rules', 'logs', 'settings', 'admin']);
  assert.deepEqual(meta.adminSubs, ['nodes', 'transit', 'grants', 'templates']);
  assert.deepEqual(meta.routeModes, ['rule', 'global', 'direct', 'rule', 'global', 'direct']);
  assert.deepEqual(meta.sortModes, ['default', 'latency', 'name']);
  assert.deepEqual(meta.groupLayouts, ['2', '1']);
  assert.deepEqual(meta.proxyCols, ['auto', '2', '3', '4']);
  assert.deepEqual(meta.rulesSubs, ['rules', 'providers']);
  assert.deepEqual(meta.adminRoleFilters, ['all', 'entry', 'exit', 'both', 'none']);
  assert.deepEqual(meta.adminNodeViews, ['cards', 'list']);
  assert.deepEqual(meta.adminGrantsFilters, ['all', 'configured', 'unconfigured']);
  assert.deepEqual(meta.transitModes, ['auto', 'pin_chain', 'direct_only']);
  assert.deepEqual(meta.ipv6Options, ['prefer_ipv4', 'dual_stack', 'disable']);
  for (const t of meta.tabs) {
    assert.ok(meta.allIds.includes('vpn-panel-' + t), `index.html missing #vpn-panel-${t}`);
  }
  assert.match(
    meta.sec,
    /<button[^>]*data-vpn-tab="admin"[^>]*data-vpn-admin-tab="1"[^>]*\bhidden\b/,
    'Admin top-level tab must carry data-vpn-admin-tab="1" and hidden by default',
  );

  // Home panel: Clash Verge Rev 3-Band layout (compact Active Profile strip linking to Profiles tab; ZERO buried #vpn-subs-card).
  const homeHtml = slicePanelHtml(meta.sec, 'vpn-panel-home', 'id="vpn-panel-proxies"');
  assert.ok(!homeHtml.includes('vpn-home-preset'), 'Home must NOT contain #vpn-home-preset switcher');
  assert.ok(!homeHtml.includes('vpn-home-tpl-'), 'Home must NOT contain #vpn-home-tpl-* Routing Template card');
  assert.ok(!homeHtml.includes('id="vpn-subs-card"'), 'Home must NOT bury legacy #vpn-subs-card (moved to Profiles tab)');
  assert.ok(!homeHtml.includes('vpn-hero-identity'), 'Home must NOT contain removed .vpn-hero-identity top-left block');
  assert.ok(!homeHtml.includes('id="vpn-hero-dot"'), 'Home must NOT contain removed #vpn-hero-dot');
  assert.ok(!homeHtml.includes('id="vpn-stat-exit"'), 'Home must NOT contain removed #vpn-stat-exit');
  assert.ok(!homeHtml.includes('id="vpn-client-zone-chip"'), 'Home must NOT contain removed #vpn-client-zone-chip');
  assert.ok(!homeHtml.includes('id="vpn-stat-path"'), 'Home must NOT contain removed #vpn-stat-path');
  assert.ok(meta.sec.includes('id="vpn-hero-status-pill"'), 'Header must contain #vpn-hero-status-pill presence pill');
  assert.equal((homeHtml.match(/class="card vpn-hero-card"/g) || []).length, 1, 'Home must render Current Node Hero Card');
  assert.equal((homeHtml.match(/vpn-bento-card/g) || []).length, 2, 'Home must render balanced 2-column Band 3 utility cards (Website Test + IP Info)');
  assert.ok(!homeHtml.includes('vpn-overline'), 'Home must NOT render ALL-CAPS overlines');
  assert.match(
    homeHtml,
    /id="vpn-home-entry-loads"[^>]*data-vpn-admin-only="1"[^>]*\bhidden\b/,
    '#vpn-home-entry-loads must carry data-vpn-admin-only="1" and hidden by default',
  );
  assert.ok(!homeHtml.includes('id="vpn-enabled"'), 'Home must NOT contain redundant #vpn-enabled master switch');
  assert.ok(!homeHtml.includes('id="vpn-local-mode"'), 'Home must NOT contain redundant #vpn-local-mode segmented control');
  for (const reqId of [
    'vpn-route-mode',
    'vpn-local-mode-hint',
    'vpn-route-mode-hint',
    'vpn-home-quick-group',
    'vpn-home-quick-node',
    'vpn-home-active-profile',
    'vpn-home-profile-name',
    'vpn-home-profile-meta',
    'vpn-home-profile-err',
    'vpn-btn-go-profiles',
    'vpn-system-proxy-quick',
    'vpn-tun-mode-quick',
    'vpn-btn-stop-local',
    'vpn-allow-lan-quick',
    'vpn-btn-copy-env',
    'vpn-stat-up-speed',
    'vpn-stat-down-speed',
    'vpn-stat-total-up',
    'vpn-stat-total-down',
    'vpn-stat-quota-kpi',
    'vpn-stat-flows',
    'vpn-stat-traffic',
    'vpn-spark-peak',
    'vpn-speed-svg',
    'vpn-spark-rx-line',
    'vpn-spark-tx-line',
    'vpn-home-proxy-title',
    'vpn-home-entry-loads',
    'vpn-btn-go-proxies',
    'vpn-btn-probe-home',
    'vpn-info-core',
    'vpn-info-tls-fallback',
    'vpn-info-listen',
    'vpn-info-tpl-link',
    'vpn-info-policy-pills',
    'vpn-quota-bar',
    'vpn-site-test-card',
    'vpn-btn-site-test-all',
    'vpn-btn-site-add',
    'vpn-site-add-bar',
    'vpn-site-test-grid',
    'vpn-ip-info-card',
    'vpn-btn-ip-refresh',
    'vpn-ip-flag',
    'vpn-ip-country',
    'vpn-ip-addr',
    'vpn-btn-ip-mask',
    'vpn-ip-asn',
    'vpn-ip-isp',
    'vpn-ip-org',
    'vpn-ip-loc',
    'vpn-ip-tz',
  ]) {
    assert.ok(homeHtml.includes(`id="${reqId}"`), `Home panel missing #${reqId}`);
  }

  // Profiles panel: dedicated Clash Verge Rev profile manager + YAML/Overrides modal editor (zero raw checkboxes).
  const profilesHtml = slicePanelHtml(meta.sec, 'vpn-panel-profiles', 'id="vpn-panel-connections"');
  for (const profId of [
    'vpn-profiles-card',
    'vpn-profiles-active-chip',
    'vpn-btn-profiles-import-url',
    'vpn-btn-profiles-import-local',
    'vpn-btn-profiles-refresh-all',
    'vpn-profiles-migration-banner',
    'vpn-profiles-import-url-bar',
    'vpn-profiles-url-name',
    'vpn-profiles-url-input',
    'vpn-profiles-url-interval',
    'vpn-profiles-url-confirm',
    'vpn-profiles-url-cancel',
    'vpn-profiles-import-local-bar',
    'vpn-profiles-local-name',
    'vpn-profiles-local-yaml',
    'vpn-profiles-local-confirm',
    'vpn-profiles-local-cancel',
    'vpn-profiles-auto-card',
    'vpn-profiles-auto-status',
    'vpn-profiles-auto-nodes',
    'vpn-btn-profiles-auto-overrides',
    'vpn-btn-profiles-sync-auto',
    'vpn-btn-profiles-use-auto',
    'vpn-profiles-auto-quota',
    'vpn-profiles-auto-reset',
    'vpn-profiles-auto-expiry',
    'vpn-profiles-auto-quota-track',
    'vpn-profiles-auto-quota-fill',
    'vpn-btn-sub-copy-clash',
    'vpn-btn-sub-copy-shadowrocket',
    'vpn-btn-sub-copy-v2ray',
    'vpn-btn-sub-copy-singbox',
    'vpn-profiles-custom-count',
    'vpn-profiles-custom-list',
    'vpn-profiles-custom-empty',
    'vpn-profile-editor-modal',
    'vpn-profile-editor-tabs',
    'vpn-profile-editor-raw',
    'vpn-profile-editor-override',
    'vpn-profile-editor-preview',
    'vpn-profile-editor-save',
  ]) {
    assert.ok(profilesHtml.includes(`id="${profId}"`), `Profiles panel missing #${profId}`);
  }
  assert.doesNotMatch(profilesHtml, /type="checkbox"/i, 'Profiles panel HTML must contain ZERO raw HTML checkboxes');

  // Connections panel: Clash Verge Live Connections table + Admin-only zone-grouped Multi-Entry + Active Exit Paths.
  const connHtml = slicePanelHtml(meta.sec, 'vpn-panel-connections', 'id="vpn-panel-rules"');
  assert.match(
    connHtml,
    /id="vpn-conn-entries-card"[^>]*data-vpn-admin-only="1"[^>]*\bhidden\b/,
    '#vpn-conn-entries-card must carry data-vpn-admin-only="1" and hidden by default',
  );
  for (const connId of [
    'vpn-live-conns-card',
    'vpn-live-conns-count',
    'vpn-btn-conn-pause',
    'vpn-btn-close-all-conns',
    'vpn-conn-search',
    'vpn-conn-sort',
    'vpn-live-conns-list',
    'vpn-live-conns-empty',
    'vpn-conn-entries-card',
    'vpn-conn-entry-loads',
    'vpn-connections-list',
  ]) {
    assert.ok(connHtml.includes(`id="${connId}"`), `Connections panel missing #${connId}`);
  }

  // Proxies panel: unique home of #vpn-preset + Clash Verge Rev toolbar parity.
  const proxiesHtml = slicePanelHtml(meta.sec, 'vpn-panel-proxies', 'id="vpn-panel-profiles"');
  for (const pId of [
    'vpn-proxies-route-mode',
    'vpn-preset',
    'vpn-btn-sync-tpl',
    'vpn-proxies-tpl-sha',
    'vpn-group-search',
    'vpn-group-sort',
    'vpn-btn-hide-unavail',
    'vpn-btn-detail-toggle',
    'vpn-group-layout',
    'vpn-proxy-cols',
    'vpn-btn-expand-all',
    'vpn-btn-probe',
  ]) {
    assert.ok(proxiesHtml.includes(`id="${pId}"`), `Proxies toolbar missing #${pId}`);
  }
  assert.equal(i18nMod.MESSAGES.en['vpn.preset.none'], 'Single');
  assert.equal(i18nMod.MESSAGES['zh-CN']['vpn.preset.none'], '极简模式');
  assert.equal(i18nMod.MESSAGES.en['vpn.preset.xboard'], 'Smart Groups');
  assert.equal(i18nMod.MESSAGES['zh-CN']['vpn.preset.xboard'], '智能分组');
  assert.equal(i18nMod.MESSAGES.en['vpn.tab.admin'], 'Admin');
  assert.equal(i18nMod.MESSAGES['zh-CN']['vpn.tab.admin'], '管理');

  // Rules panel: ShellCrash Yacd-meta Rules + Rule Providers sub-tabs, inline custom rule bar, dense table.
  const rulesHtml = slicePanelHtml(meta.sec, 'vpn-panel-rules', 'id="vpn-panel-logs"');
  for (const rId of [
    'vpn-rules-subtabs',
    'vpn-rules-count',
    'vpn-rule-providers-count',
    'vpn-btn-rule-add-toggle',
    'vpn-btn-providers-update-all',
    'vpn-rule-add-bar',
    'vpn-rule-add-cancel',
    'vpn-rules-subpanel-rules',
    'vpn-rules-subpanel-providers',
    'vpn-rule-providers-status',
    'vpn-rule-providers-list',
    'vpn-rule-providers-empty',
  ]) {
    assert.ok(rulesHtml.includes(`id="${rId}"`), `Rules panel missing #${rId}`);
  }

  // Logs panel: Live Mihomo core logs ring buffer controls.
  const logsHtml = slicePanelHtml(meta.sec, 'vpn-panel-logs', 'id="vpn-panel-settings"');
  for (const lId of [
    'vpn-logs-card',
    'vpn-logs-count',
    'vpn-logs-level-seg',
    'vpn-logs-search',
    'vpn-btn-logs-pause',
    'vpn-btn-logs-autoscroll',
    'vpn-btn-logs-clear',
    'vpn-btn-logs-copy',
    'vpn-btn-logs-export',
    'vpn-logs-list',
    'vpn-logs-empty',
  ]) {
    assert.ok(logsHtml.includes(`id="${lId}"`), `Logs panel missing #${lId}`);
  }

  // Settings panel: 100% pure local client settings — 3 Apple grouped cards with full Clash Verge Rev parity!
  const settingsHtml = slicePanelHtml(meta.sec, 'vpn-panel-settings', 'id="vpn-panel-admin"');
  assert.equal((settingsHtml.match(/vpn-settings-card"/g) || []).length, 3, 'Settings must render 3 grouped Apple settings cards');
  for (const localId of [
    'vpn-listen-port',
    'vpn-system-proxy',
    'vpn-system-bypass',
    'vpn-allow-lan',
    'vpn-tun-stack',
    'vpn-tun-strict-route',
    'vpn-tun-mtu',
    'vpn-dns-mode',
    'vpn-dns-fallback-mode',
    'vpn-unified-delay',
    'vpn-tcp-concurrent',
    'vpn-ipv6-policy',
    'vpn-cn-bypass',
    'vpn-adblock',
    'vpn-settings-core-row',
    'vpn-settings-core-val',
    'vpn-btn-sync-core',
    'vpn-btn-update-geo',
    'vpn-log-level',
    'vpn-device-scopes-card',
    'vpn-device-scopes-count',
    'vpn-device-scopes-list',
  ]) {
    assert.ok(settingsHtml.includes(`id="${localId}"`), `Settings panel missing local control #${localId}`);
  }
  assert.doesNotMatch(
    settingsHtml,
    /id="vpn-device-scopes-card"[^>]*data-vpn-admin-only/,
    '#vpn-device-scopes-card must NOT be admin-only',
  );
  for (const forbidden of [
    'vpn.templates.title',
    'vpn-templates-list',
    'vpn-btn-sync-tpl-settings',
    'vpn.settings.adminTitle',
    'vpn-settings-admin-section',
    'vpn-admin-subtabs',
    'vpn-panel-admin-',
    'vpn-admin-nodes-list',
    'vpn-admin-grants-list',
  ]) {
    assert.ok(!settingsHtml.includes(forbidden), `Settings panel must NOT contain ${forbidden}`);
  }

  // Admin panel: contains all 4 sub-tabs & panels (nodes master-detail + drawer, transit, grants, templates).
  const adminHtml = slicePanelHtml(meta.sec, 'vpn-panel-admin', null);
  for (const adminId of [
    'vpn-admin-subtabs',
    'vpn-panel-admin-nodes',
    'vpn-admin-nodes-toolbar',
    'vpn-admin-nodes-search',
    'vpn-admin-nodes-role-filter',
    'vpn-admin-nodes-view-toggle',
    'vpn-admin-nodes-list',
    'vpn-admin-node-drawer',
    'vpn-admin-drawer-panel',
    'vpn-admin-drawer-title',
    'vpn-admin-drawer-sub',
    'vpn-admin-drawer-close',
    'vpn-admin-drawer-discard-bar',
    'vpn-admin-drawer-keep',
    'vpn-admin-drawer-discard',
    'vpn-admin-drawer-body',
    'vpn-admin-drawer-reset',
    'vpn-admin-drawer-cancel',
    'vpn-admin-drawer-save',
    'vpn-panel-admin-transit',
    'vpn-transit-mode-seg',
    'vpn-transit-entries-clear',
    'vpn-transit-protos-clear',
    'vpn-transit-no-udp',
    'vpn-panel-admin-grants',
    'vpn-admin-grants-toolbar',
    'vpn-admin-grants-search',
    'vpn-admin-grants-filter',
    'vpn-grants-count-all',
    'vpn-grants-count-configured',
    'vpn-grants-count-unconfigured',
    'vpn-grant-drawer',
    'vpn-grant-drawer-panel',
    'vpn-grant-drawer-avatar',
    'vpn-grant-drawer-title',
    'vpn-grant-drawer-sub',
    'vpn-grant-drawer-rev',
    'vpn-grant-drawer-close',
    'vpn-grant-drawer-body',
    'vpn-grant-drawer-reset-traffic',
    'vpn-grant-drawer-cancel',
    'vpn-grant-drawer-save',
    'vpn-panel-admin-templates',
    'vpn-btn-sync-tpl-admin',
    'vpn-templates-list',
  ]) {
    assert.ok(adminHtml.includes(`id="${adminId}"`), `Admin panel missing #${adminId}`);
  }
  const transitHtml = slicePanelHtml(meta.sec, 'vpn-panel-admin-transit', 'id="vpn-panel-admin-grants"');
  const grantsHtml = slicePanelHtml(meta.sec, 'vpn-panel-admin-grants', 'id="vpn-panel-admin-templates"');
  assert.doesNotMatch(transitHtml, /type="checkbox"/i, 'Transit Policies HTML must contain ZERO raw HTML checkboxes');
  assert.doesNotMatch(grantsHtml, /type="checkbox"/i, 'Account Grants HTML must contain ZERO raw HTML checkboxes');
  assert.ok(transitHtml.includes('id="vpn-admin-entry-loads" class="vpn-lb-zone-grid"'), 'Transit Multi-Entry Loads must use compact .vpn-lb-zone-grid');

  // 5. Rust commands registration (including 13 Clash Verge Rev bridge commands + cmd_vpn_eval_rule; dead commands removed).
  for (const cmd of [
    'cmd_vpn_status',
    'cmd_vpn_apply',
    'cmd_vpn_select_group',
    'cmd_vpn_probe',
    'cmd_vpn_close_connections',
    'cmd_vpn_sync_core',
    'cmd_vpn_refresh_rule_provider',
    'cmd_vpn_subscriptions_list',
    'cmd_vpn_subscription_sync',
    'cmd_vpn_subscription_select',
    'cmd_vpn_subscription_upsert',
    'cmd_vpn_subscription_remove',
    'cmd_vpn_profile_doc_get',
    'cmd_vpn_profile_doc_save',
    'cmd_vpn_set_mode',
    'cmd_vpn_select_member',
    'cmd_vpn_probe_group',
    'cmd_vpn_connections_fast',
    'cmd_vpn_logs',
    'cmd_vpn_logs_clear',
    'cmd_vpn_flush_fakeip',
    'cmd_vpn_update_geodata',
    'cmd_vpn_restart_core',
    'cmd_vpn_eval_rule',
    'cmd_vpn_site_test',
    'cmd_vpn_ip_info',
    'cmd_vpn_topology',
    'cmd_vpn_templates',
    'cmd_vpn_template_get',
    'cmd_vpn_profile_save',
    'cmd_vpn_device_exit_scope_save',
    'cmd_vpn_admin_nodes',
    'cmd_vpn_admin_node_update',
    'cmd_vpn_admin_node_calibrate_quota',
    'cmd_vpn_admin_grants',
    'cmd_vpn_admin_grant_update',
    'cmd_vpn_admin_grant_reset_traffic',
    'cmd_vpn_admin_transit_list',
    'cmd_vpn_admin_transit_upsert',
  ]) {
    assert.ok(mainRs.includes('commands::' + cmd), 'main.rs must register commands::' + cmd);
    assert.ok(commandsRs.includes('pub async fn ' + cmd), 'commands.rs must define ' + cmd);
  }
  for (const dead of ['cmd_vpn_gateway_get', 'cmd_vpn_gateway_put', 'cmd_vpn_gateway_probe', 'cmd_vpn_admin_template_put']) {
    assert.ok(!mainRs.includes(dead), 'dead command must not remain in main.rs: ' + dead);
    assert.ok(!commandsRs.includes(dead), 'dead command must not remain in commands.rs: ' + dead);
  }
  assert.ok(
    commandsRs.includes('/admin/nodes/{nid}/calibrate-quota'),
    'commands.rs cmd_vpn_admin_node_calibrate_quota must hit /admin/nodes/{nid}/calibrate-quota',
  );
  assert.ok(
    commandsRs.includes('/gateway/{aid}/exit-scope'),
    'commands.rs cmd_vpn_device_exit_scope_save must hit /gateway/{aid}/exit-scope',
  );
  assert.ok(
    commandsRs.includes('validate_vpn_oid(&agent_id, "agent_id")') &&
      commandsRs.includes('validate_vpn_oid(&raw, "exit_node_id")'),
    'commands.rs cmd_vpn_device_exit_scope_save must validate agent_id and every exit_node_id via validate_vpn_oid',
  );
  assert.equal(i18nMod.MESSAGES.en['vpn.groups.quotaFull'], 'Quota full');
  assert.equal(i18nMod.MESSAGES['zh-CN']['vpn.groups.quotaFull'], '流量已满');
  for (const bm of vpnMod.CARRIER_BILLING_MODES) {
    assert.ok(i18nMod.MESSAGES.en['vpn.admin.cap.billing.' + bm], 'Missing en i18n for billing mode: ' + bm);
    assert.ok(i18nMod.MESSAGES['zh-CN']['vpn.admin.cap.billing.' + bm], 'Missing zh-CN i18n for billing mode: ' + bm);
  }

  // 6. CSS accessibility, overflow, focus ring, Bento grid, sparkline, node card alignment, and dead-selector cleanup.
  assert.match(cssSrc, /\.clash-rtt-good\s*\{\s*color:\s*var\(--clash-rtt-good,\s*var\(--ok\)\);/);
  assert.match(cssSrc, /\.clash-rtt-mid\s*\{\s*color:\s*var\(--clash-rtt-mid,\s*var\(--primary\)\);/);
  assert.match(cssSrc, /\.clash-rtt-warn\s*\{\s*color:\s*var\(--clash-rtt-warn,\s*var\(--warn\)\);/);
  assert.match(cssSrc, /\.clash-rtt-bad\s*\{\s*color:\s*var\(--clash-rtt-bad,\s*var\(--error\)\);/);
  assert.match(cssSrc, /\.clash-rtt-spinner\s*\{/);
  assert.match(cssSrc, /\.clash-rtt-check\s*\{/);
  assert.match(cssSrc, /\.clash-node-card\s*\{[^}]*align-items:\s*stretch;[^}]*text-align:\s*left;/);
  assert.match(cssSrc, /\.clash-node-top,\s*\.clash-node-meta\s*\{[^}]*width:\s*100%;/);
  assert.match(cssSrc, /\.vpn-rules-payload\s*\{[^}]*min-width:\s*0;[^}]*overflow-wrap:\s*anywhere;/);
  assert.match(cssSrc, /\.vpn-rules-target\s*\{[^}]*width:\s*fit-content;/);
  assert.match(cssSrc, /\.clash-group-header:focus-visible\s*\{[^}]*outline-offset:\s*-2px;/);
  assert.match(cssSrc, /\.vpn-bento-grid\s*\{[^}]*repeat\(2,\s*minmax\(0,\s*1fr\)\)/);
  assert.match(cssSrc, /\.vpn-sparkline-svg\s*\{/);
  assert.match(cssSrc, /\.vpn-live-conn-row\s*\{/);
  assert.match(cssSrc, /\.vpn-core-settings-row\s*\{/);
  assert.match(cssSrc, /\.vpn-entry-load-sub\s*\{/);
  assert.match(cssSrc, /\.vpn-entry-load-item\.is-card\s+\.vpn-entry-load-head\s*\{[^}]*flex-wrap:\s*nowrap;[^}]*justify-content:\s*space-between;/);
  assert.match(cssSrc, /\.clash-node-quota-full\s*\{/);
  assert.match(cssSrc, /\.clash-groups-masonry\s*\{[^}]*grid-template-columns:\s*repeat\(2,\s*minmax\(0,\s*1fr\)\);[^}]*align-items:\s*start;/);
  assert.match(cssSrc, /\.clash-groups-col\s*\{[^}]*flex-direction:\s*column;/);
  assert.match(cssSrc, /@media\s*\(max-width:\s*819px\)\s*\{\s*\.clash-groups-masonry\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\);/);
  assert.match(cssSrc, /\.clash-group-head-row\s*\{/);
  assert.match(cssSrc, /\.clash-group-sub-row\s*\{/);
  assert.match(cssSrc, /\.clash-group-current\s*\{/);
  assert.match(cssSrc, /\.clash-group-active-dot\s*\{/);
  assert.match(cssSrc, /\.clash-group-chain\s*\{/);
  assert.match(cssSrc, /\.clash-node-grid\s*\{[^}]*minmax\(126px,\s*1fr\)/);
  assert.match(cssSrc, /\.clash-node-card\s*\{[^}]*min-height:\s*46px;[^}]*border-radius:\s*8px;/);
  assert.match(cssSrc, /\.clash-status-dot\.is-selected\s*\{[^}]*background:\s*transparent;[^}]*border:\s*2px solid currentColor;/);
  assert.match(cssSrc, /\.clash-group-dots\s*\{/);
  assert.match(cssSrc, /\.clash-status-dot\s*\{/);
  assert.ok(!cssSrc.includes('.clash-selected-chip'), 'dead .clash-selected-chip CSS must be removed');
  assert.ok(!cssSrc.includes('.clash-node-check'), 'dead .clash-node-check CSS must be removed');
  assert.match(cssSrc, /\.vpn-rule-type-pill\s*\{/);
  assert.match(cssSrc, /\.vpn-provider-card\s*\{/);
  assert.match(cssSrc, /\.vpn-admin-node-item\s*\{/);
  assert.match(cssSrc, /\.vpn-drawer-backdrop\s*\{/);
  assert.match(cssSrc, /\.vpn-drawer-panel\s*\{/);
  assert.match(cssSrc, /\.vpn-admin-cap-section\s*\{/);
  assert.match(cssSrc, /\.vpn-exit-chip\s*\{/);
  assert.match(cssSrc, /\.vpn-lb-zone-grid\s*\{[^}]*repeat\(auto-fill,\s*minmax\(260px,\s*1fr\)\)/);
  assert.match(cssSrc, /\.vpn-pick-chip\s*\{/);
  assert.match(cssSrc, /\.vpn-ios-switch\s*\{/);
  assert.match(cssSrc, /\.vpn-transit-composer\s*\{/);
  assert.match(cssSrc, /\.vpn-grant-card\s*\{/);
  assert.ok(!cssSrc.includes('.vpn-hero-identity'), 'dead .vpn-hero-identity CSS must be removed');
  assert.ok(!cssSrc.includes('.vpn-target-bar'), 'dead .vpn-target-bar CSS must be removed');
  assert.ok(!cssSrc.includes('.vpn-summary-grid'), 'dead .vpn-summary-grid CSS must be removed');
  assert.ok(!cssSrc.includes('.vpn-home-tpl-footer'), 'dead .vpn-home-tpl-footer CSS must be removed');
  const vpnCssStart = cssSrc.indexOf('.vpn-head {');
  const vpnCssEnd = cssSrc.indexOf('/* ── Accessibility Media Queries', vpnCssStart);
  assert.ok(vpnCssStart > 0 && vpnCssEnd > vpnCssStart);
  const vpnCssChunk = cssSrc.slice(vpnCssStart, vpnCssEnd);
  assert.doesNotMatch(vpnCssChunk, /#[0-9a-fA-F]{3,8}\b/, 'VPN/Clash CSS must use semantic CSS variables only (zero hardcoded hex colors)');
}

function sampleServerXboardTemplate(sha = 'deadbeef1234') {
  return {
    id: 'xboard',
    name: 'XBoard 完整分组',
    description: 'Server-hosted XBoard fixture',
    sha256: sha,
    updated_at: '2026-12-15T00:00:00Z',
    is_default: true,
    groups: [
      {
        name: 'Anthropic · Claude',
        category: 'ai',
        default_target: '🇺🇸 美国',
        preferred_candidates: ['🇺🇸 美国', '🇯🇵 日本', vpnMod.GROUP_NODE_SELECT, vpnMod.GROUP_AUTO_SELECT, 'DIRECT'],
        offer_direct: true,
        offer_reject: false,
        manual_only: false,
      },
      {
        name: 'OpenAI · ChatGPT',
        category: 'ai',
        default_target: '🇺🇸 美国',
        preferred_candidates: ['🇺🇸 美国', '🇯🇵 日本', vpnMod.GROUP_NODE_SELECT, vpnMod.GROUP_AUTO_SELECT, 'DIRECT'],
        offer_direct: true,
        offer_reject: false,
        manual_only: false,
      },
      {
        name: vpnMod.GROUP_SHARED_AUTH,
        category: 'dev',
        default_target: vpnMod.GROUP_NODE_SELECT,
        preferred_candidates: [vpnMod.GROUP_NODE_SELECT, 'DIRECT'],
        offer_direct: true,
        offer_reject: false,
        manual_only: true,
      },
      {
        name: vpnMod.GROUP_DOMESTIC,
        category: 'base',
        default_target: 'DIRECT',
        preferred_candidates: ['DIRECT', vpnMod.GROUP_NODE_SELECT],
        offer_direct: true,
        offer_reject: false,
        manual_only: false,
      },
      {
        name: vpnMod.GROUP_FINAL,
        category: 'base',
        default_target: vpnMod.GROUP_NODE_SELECT,
        preferred_candidates: [vpnMod.GROUP_NODE_SELECT, 'DIRECT'],
        offer_direct: true,
        offer_reject: false,
        manual_only: false,
      },
    ],
    rules: [
      'DOMAIN,dl1.steam.clngaa.com,🧭 国内优先',
      'DOMAIN,challenges.cloudflare.com,🔐 共享认证',
      'DOMAIN-SUFFIX,claude.ai,Anthropic · Claude',
      'GEOIP,PRIVATE,DIRECT,no-resolve',
      'MATCH,🐟 漏网之鱼',
    ],
  };
}

function checkPureHelpers() {
  // Preset normalization.
  assert.equal(vpnMod.normalizeTemplatePreset('full'), 'xboard');
  assert.equal(vpnMod.normalizeTemplatePreset('essential'), 'xboard');
  assert.equal(vpnMod.normalizeTemplatePreset('minimal'), 'none');
  assert.equal(vpnMod.normalizeTemplatePreset('none'), 'none');

  // IPv6 canonical & legacy daemon value mapping.
  assert.equal(vpnMod.normalizeIpv6Policy('prefer_ipv4'), 'prefer_ipv4');
  assert.equal(vpnMod.normalizeIpv6Policy('allow_direct'), 'prefer_ipv4');
  assert.equal(vpnMod.normalizeIpv6Policy('direct'), 'prefer_ipv4');
  assert.equal(vpnMod.normalizeIpv6Policy('dual_stack'), 'dual_stack');
  assert.equal(vpnMod.normalizeIpv6Policy('proxy'), 'dual_stack');
  assert.equal(vpnMod.normalizeIpv6Policy('disable'), 'disable');
  assert.equal(vpnMod.normalizeIpv6Policy('block_on_v4_only'), 'disable');

  // Strict port parsing.
  assert.equal(vpnMod.parseStrictPort('7890'), 7890);
  assert.equal(vpnMod.parseStrictPort(1), 1);
  assert.equal(vpnMod.parseStrictPort('65535'), 65535);
  assert.equal(vpnMod.parseStrictPort('0'), null);
  assert.equal(vpnMod.parseStrictPort('65536'), null);
  assert.equal(vpnMod.parseStrictPort('7890.5'), null);
  assert.equal(vpnMod.parseStrictPort('abc'), null);
  assert.equal(vpnMod.parseStrictPort(''), null);

  // Built-in `none` template must match all 10 Rust built-in rules.
  assert.equal(vpnMod.BUILTIN_NONE_TEMPLATE.rules.length, 10);
  assert.equal(vpnMod.BUILTIN_NONE_TEMPLATE.rules[0], 'GEOSITE,private,DIRECT');
  assert.equal(vpnMod.BUILTIN_NONE_TEMPLATE.rules[6], 'IP-CIDR,100.64.0.0/10,DIRECT,no-resolve');
  assert.equal(vpnMod.BUILTIN_NONE_TEMPLATE.rules[9], 'MATCH,🐟 漏网之鱼');

  // Dynamic server template compilation + RBAC isolation + daemon group metadata preference.
  const xboardTpl = sampleServerXboardTemplate();
  const groups = vpnMod.buildVisibleTemplateGroups(
    {
      exits: [
        { node_id: 'e1', name: 'jp-01', region: 'JP', region_label: '🇯🇵 日本' },
        { node_id: 'e2', name: 'jp-02', region: 'JP', region_label: '🇯🇵 日本' },
      ],
      regions: [{ region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['e1', 'e2'], online_count: 2 }],
    },
    xboardTpl,
    { 'OpenAI · ChatGPT': '📍 secret-us' },
  );
  const openai = groups.find((g) => g.name === 'OpenAI · ChatGPT');
  assert.equal(openai.selected, '🇯🇵 日本');
  assert.ok(!openai.options.includes('📍 secret-us'));
  assert.ok(openai.options.includes('📍 jp-01'));

  const jpRegion = groups.find((g) => g.name === '🇯🇵 日本');
  assert.equal(jpRegion.kind, 'url_test', 'Region group defaults to Rust url_test');
  assert.equal(jpRegion.editable, false, 'url_test region group must not be editable');

  const sharedAuth = groups.find((g) => g.name === vpnMod.GROUP_SHARED_AUTH);
  assert.deepEqual(sharedAuth.options, ['📍 jp-01', '📍 jp-02', 'DIRECT']);
  assert.ok(!sharedAuth.options.includes(vpnMod.GROUP_NODE_SELECT));
  assert.ok(!sharedAuth.options.includes(vpnMod.GROUP_AUTO_SELECT));

  // Daemon-compiled city group (e.g. `📍 Tokyo` from `Hyonix(TYO)`) is visible when its members are authorized exits!
  const cityGroupCheck = vpnMod.buildVisibleTemplateGroups(
    {
      exits: [{ node_id: 'e-tyo', name: 'Hyonix(TYO)', region: 'JP', region_label: '🇯🇵 日本' }],
      regions: [{ region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['e-tyo'], online_count: 1 }],
    },
    xboardTpl,
    {},
    {
      groups: {
        groups: [
          { name: '📍 Tokyo', type: 'url-test', selected: 'Hyonix(TYO)', members: [{ name: 'Hyonix(TYO)' }, { name: 'secret-ungranted' }] },
        ],
      },
    },
  );
  const tokyoCity = cityGroupCheck.find((g) => g.name === '📍 Tokyo');
  assert.ok(tokyoCity, '📍 Tokyo city group from Hyonix(TYO) must be visible');
  assert.deepEqual(tokyoCity.options, ['Hyonix(TYO)'], 'Unauthorized exits must be stripped from city group');

  // Rust-builtin fallback running=true must NOT treat synthesized 0-count rule providers as live!
  const rustBuiltinProviders = vpnMod.extractRuleProviders(
    {
      running: true,
      gateway_mode: 'proxy',
      core_engine: 'rust-builtin',
      rule_providers: [{ name: 'rs-openai', behavior: 'domain', format: 'yaml', vehicle_type: 'HTTP', rule_count: 0, updated_at: '' }],
    },
    null,
    [],
  );
  assert.equal(rustBuiltinProviders.length, 1);
  assert.equal(rustBuiltinProviders[0].live, false);
  assert.equal(rustBuiltinProviders[0].ruleCount, null);

  // Daemon-compiled group metadata overrides kind & selected while respecting authorized options.
  const daemonMetaGroups = vpnMod.buildVisibleTemplateGroups(
    {
      exits: [
        { node_id: 'e1', name: 'jp-01', region: 'JP', region_label: '🇯🇵 日本' },
        { node_id: 'e2', name: 'jp-02', region: 'JP', region_label: '🇯🇵 日本' },
      ],
      regions: [{ region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['e1', 'e2'], online_count: 2 }],
    },
    xboardTpl,
    {},
    {
      groups: {
        groups: [
          { name: '🇯🇵 日本', type: 'url-test', selected: '📍 jp-02', members: [{ name: '📍 jp-01' }, { name: '📍 jp-02' }] },
        ],
      },
    },
  );
  const jpWithMeta = daemonMetaGroups.find((g) => g.name === '🇯🇵 日本');
  assert.equal(jpWithMeta.kind, 'url_test');
  assert.equal(jpWithMeta.selected, '📍 jp-02');

  // active_rules subtraction prevents deleted custom rules from ghosting under Template.
  const subtracted = vpnMod.resolveTemplateRulesForDisplay(
    null,
    {
      custom_rules: ['DOMAIN,deleted.example.com,DIRECT'],
      active_rules: [
        'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve',
        'DOMAIN,deleted.example.com,DIRECT',
        'GEOSITE,cn,🧭 国内优先',
        'MATCH,🐟 漏网之鱼',
      ],
    },
    'xboard',
  );
  assert.ok(!subtracted.includes('DOMAIN,deleted.example.com,DIRECT'), 'Deleted custom rule must not ghost from active_rules');
  assert.ok(subtracted.includes('GEOSITE,cn,🧭 国内优先'));

  // Custom rule validation.
  assert.equal(vpnMod.validateCustomRuleLine('DOMAIN-SUFFIX,example.com,DIRECT').ok, true);
  assert.equal(vpnMod.validateCustomRuleLine('IP-CIDR,10.0.0.0/8,DIRECT,no-resolve').ok, true);
  assert.equal(vpnMod.validateCustomRuleLine('MATCH,🐟 漏网之鱼').ok, true);
  assert.equal(vpnMod.validateCustomRuleLine('not-a-valid-rule').ok, false);
  assert.equal(vpnMod.validateCustomRuleLine('UNKNOWN-TYPE,a.com,DIRECT').ok, false);
  assert.equal(vpnMod.validateCustomRuleLine('IP-CIDR,999.0.0.1/24,DIRECT').ok, false);

  // Per-field dirty tracking & monotonic version in draft store.
  const store = vpnMod.createTargetDraftStore();
  store.hydrate('local', { route_mode: 'rule', allow_lan: false, listen_port: 7890, listen_port_input: '7890' }, true);
  assert.equal(store.get('local').dirty, false);
  const v1 = store.edit('local', { route_mode: 'global' }).version;
  assert.equal(store.get('local').dirty, true);
  // Incoming hydration updates untouched `allow_lan`, preserves dirty `route_mode`.
  store.hydrate('local', { route_mode: 'rule', allow_lan: true, listen_port: 7891, listen_port_input: '7891' }, false);
  assert.equal(store.get('local').route_mode, 'global');
  assert.equal(store.get('local').allow_lan, true);
  assert.equal(store.get('local').listen_port, 7891);
  // User edits `allow_lan` after v1 while save of v1 is in flight -> markSaved(v1) clears route_mode only!
  store.edit('local', { allow_lan: false });
  store.markSaved('local', v1);
  assert.equal(store.get('local').dirtyFields.route_mode, undefined);
  assert.ok(store.get('local').dirtyFields.allow_lan > v1);
  assert.equal(store.get('local').dirty, true);

  // Fallback Rule Tester + formatting + sparkline + Copy Proxy Env + Multi-Entry load helpers.
  assert.equal(vpnMod.evaluateVpnRuleMatch('claude.ai', [], xboardTpl.rules).target, 'Anthropic · Claude');
  assert.equal(vpnMod.evaluateVpnRuleMatch('claude.ai', ['DOMAIN,claude.ai,DIRECT'], xboardTpl.rules).target, 'DIRECT');
  assert.equal(vpnMod.evaluateVpnRuleMatch('127.0.0.1', [], xboardTpl.rules, { route_mode: 'global' }).target, 'DIRECT');
  assert.equal(vpnMod.formatTrafficBytes(18.4 * vpnMod.BYTES_PER_GB), '18.4 GB');
  assert.equal(vpnMod.formatMultiplierBadge(1.0), null);
  assert.equal(vpnMod.formatMultiplierBadge(3.0), '3.0x');

  assert.equal(vpnMod.formatSpeedBps(0), '0 B/s');
  assert.equal(vpnMod.formatSpeedBps(512), '512 B/s');
  assert.equal(vpnMod.formatSpeedBps(2048), '2.0 KB/s');
  assert.equal(vpnMod.formatSpeedBps(2.5 * 1024 * 1024), '2.50 MB/s');
  assert.equal(
    vpnMod.buildProxyEnvCommand(7890, false),
    'export http_proxy=http://127.0.0.1:7890 https_proxy=http://127.0.0.1:7890 all_proxy=socks5://127.0.0.1:7890',
  );
  assert.equal(
    vpnMod.buildProxyEnvCommand(8890, true),
    '$env:HTTP_PROXY="http://127.0.0.1:8890"; $env:HTTPS_PROXY="http://127.0.0.1:8890"; $env:ALL_PROXY="socks5://127.0.0.1:8890"',
  );

  const emptySpark = vpnMod.buildSparklinePaths([]);
  assert.equal(emptySpark.rxLine, '');
  assert.equal(emptySpark.txLine, '');
  const oneSpark = vpnMod.buildSparklinePaths([{ tx: 1000, rx: 4000 }]);
  assert.ok(oneSpark.rxLine.startsWith('M 0 ') && oneSpark.rxLine.includes('L 300 '));
  assert.equal(oneSpark.peakBps, 4000);
  const multiSpark = vpnMod.buildSparklinePaths([
    { tx: 100, rx: 500 },
    { tx: 400, rx: 2000 },
    { tx: 200, rx: 1200 },
  ]);
  assert.ok(multiSpark.rxLine.includes(' Q ') && multiSpark.rxArea.endsWith(' Z'));
  assert.equal(multiSpark.peakBps, 2000);

  assert.equal(vpnMod.normalizeTrafficClass('Interactive'), 'interactive');
  assert.equal(vpnMod.normalizeTrafficClass('BULK'), 'bulk');
  assert.equal(vpnMod.normalizeTrafficClass('UDP'), 'udp');
  assert.equal(vpnMod.normalizeTrafficClass('realtime_udp'), 'udp', 'P1-2: realtime_udp must normalize to udp');
  assert.equal(vpnMod.normalizeTrafficClass('realtime-udp'), 'udp', 'P1-2: realtime-udp must normalize to udp');

  // P1-1: Idle entry with active_* === 0 and cumulative total_flows === 99 MUST have total === 0!
  const idleLoads = vpnMod.normalizeEntryLoads(
    {
      entry_loads: [
        { entry_id: 'en1', entry_name: 'gz-idle', protocol: 'vless_reality', rtt_ms: 18, healthy: true, active_interactive: 0, active_bulk: 0, active_udp: 0, total_flows: 99 },
      ],
    },
    { entries: [] },
  );
  assert.equal(idleLoads.totalFlows, 0, 'P1-1: idle entry must report 0 active totalFlows');
  assert.equal(idleLoads.items[0].total, 0, 'P1-1: idle entry must NOT fall back to cumulative total_flows');
  assert.equal(idleLoads.items[0].cumulativeTotal, 99, 'P1-1: cumulative total_flows preserved separately');

  // Core engine label formatting (compact default vs verbose tooltip/Settings) + carrier_config validation + Live connections.
  assert.equal(
    vpnMod.formatCoreEngineLabel({ core_engine: 'mihomo-itachi', core_version: 'v1.19.32', core_installed: true }),
    'Mihomo v1.19.32 · itachi',
  );
  assert.equal(
    vpnMod.formatCoreEngineLabel({ core_engine: 'mihomo-itachi', core_version: 'v1.19.32-agg-v3-discovery-dns (itachi-tls-fallback)', core_installed: true }),
    'Mihomo v1.19.32 · itachi',
  );
  assert.equal(
    vpnMod.formatCoreEngineLabel(
      { core_engine: 'mihomo-itachi', core_version: 'v1.19.32-agg-v3-discovery-dns (itachi-tls-fallback)', core_installed: true },
      { verbose: true },
    ),
    'Mihomo v1.19.32-agg-v3-discovery-dns (itachi-tls-fallback)',
  );
  assert.equal(
    vpnMod.formatCoreEngineLabel(
      { core_engine: 'mihomo-itachi', core_version: 'v1.19.32-agg-v3-discovery-dns', core_installed: true },
      { verbose: true },
    ),
    'Mihomo v1.19.32-agg-v3-discovery-dns (itachi-tls-fallback)',
  );
  assert.equal(
    vpnMod.formatCoreEngineLabel({ core_engine: 'mihomo-itachi', core_version: 'Mihomo v1.19.32 · itachi-tls-fallback', core_installed: true }),
    'Mihomo v1.19.32 · itachi',
  );
  assert.equal(
    vpnMod.formatCoreEngineLabel({ core_engine: 'mihomo-itachi', core_version: 'Mihomo Meta v1.19.32 linux amd64 with go1.24.0', core_installed: true }),
    'Mihomo v1.19.32 · itachi',
  );
  assert.equal(
    vpnMod.formatCoreEngineLabel(
      { core_engine: 'mihomo-itachi', core_version: 'Mihomo Meta v1.19.32-agg-v3-discovery-dns linux amd64 with go1.24.0', core_installed: true },
      { verbose: true },
    ),
    'Mihomo v1.19.32-agg-v3-discovery-dns (itachi-tls-fallback)',
  );
  assert.equal(
    vpnMod.formatCoreEngineLabel({ core_engine: 'mihomo-itachi', core_version: null, core_installed: false }),
    'Mihomo (download on start)',
  );

  // Carrier config pure validation (matching Rust VpnNodeCapacity::normalize_and_validate).
  assert.equal(vpnMod.CARRIER_BILLING_MODES.length, 6);
  const validCap = vpnMod.validateAndBuildCarrierConfig({
    priority: '80',
    cpu_cores: '4',
    memory_mb: '4096',
    max_bandwidth_mbps: '1000',
    billing_mode: 'single_leg_egress',
    monthly_quota_gb: '500',
    monthly_quota_edited: true,
    quota_reset_day: '15',
    soft_limit_pct: '80',
    hard_limit_pct: '95',
    traffic_policy: 'interactive_only',
  });
  assert.equal(validCap.ok, true);
  assert.deepEqual(validCap.value, {
    priority: 80,
    cpu_cores: 4,
    memory_mb: 4096,
    max_bandwidth_mbps: 1000,
    billing_mode: 'single_leg_egress',
    monthly_quota_bytes: 500 * vpnMod.BYTES_PER_GB,
    quota_reset_day: 15,
    soft_limit_pct: 80,
    hard_limit_pct: 95,
    traffic_policy: 'interactive_only',
  });
  const unlimCap = vpnMod.validateAndBuildCarrierConfig({ monthly_quota_gb: '', monthly_quota_edited: true });
  assert.equal(unlimCap.ok, true);
  assert.equal(unlimCap.value.monthly_quota_bytes, null);
  assert.equal(unlimCap.value.priority, 50);
  assert.equal(unlimCap.value.billing_mode, 'bidirectional_2x');
  assert.equal(unlimCap.value.traffic_policy, 'all');
  const preserveRawCap = vpnMod.validateAndBuildCarrierConfig({
    monthly_quota_gb: '0.001',
    raw_monthly_quota_bytes: 1048576,
    monthly_quota_edited: false,
  });
  assert.equal(preserveRawCap.ok, true);
  assert.equal(preserveRawCap.value.monthly_quota_bytes, 1048576, 'Untouched quota preserves exact raw bytes');
  assert.equal(vpnMod.validateAndBuildCarrierConfig({ priority: '101' }).ok, false);
  assert.equal(vpnMod.validateAndBuildCarrierConfig({ cpu_cores: '0' }).ok, false);
  assert.equal(vpnMod.validateAndBuildCarrierConfig({ memory_mb: '64' }).ok, false);
  assert.equal(vpnMod.validateAndBuildCarrierConfig({ max_bandwidth_mbps: '0' }).ok, false);
  assert.equal(vpnMod.validateAndBuildCarrierConfig({ quota_reset_day: '29' }).ok, false);
  assert.equal(vpnMod.validateAndBuildCarrierConfig({ soft_limit_pct: '95', hard_limit_pct: '95' }).ok, false);
  assert.equal(vpnMod.validateAndBuildCarrierConfig({ monthly_quota_gb: '0.0001', monthly_quota_edited: true }).ok, false);
  const normConns = vpnMod.normalizeLiveConnections({
    live_connections: [
      { id: 'c1', host: 'claude.ai', dst_ip: '160.79.104.10', dst_port: 443, network: 'tcp', rule: 'DOMAIN-SUFFIX', rule_payload: 'claude.ai', chains: ['Anthropic · Claude', '📍 jp-01'], upload: 1024, download: 8192, start: '2026-12-16T01:00:00Z', process: 'chrome' },
      { id: 'c2', host: '', dst_ip: '1.1.1.1', dst_port: 53, network: 'udp', rule: 'GEOIP', rule_payload: 'CN', chains: ['DIRECT'], upload: 64, download: 128, start: '2026-12-16T01:00:01Z', process: 'dns' },
    ],
  });
  assert.equal(normConns.length, 2);
  assert.equal(normConns[0].hostPort, 'claude.ai:443');
  assert.equal(normConns[0].ruleText, 'DOMAIN-SUFFIX · claude.ai');
  assert.equal(normConns[0].chainText, 'Anthropic · Claude → 📍 jp-01');
  assert.equal(normConns[1].hostPort, '1.1.1.1:53');
  assert.equal(vpnMod.filterLiveConnections(normConns, 'claude').length, 1);
  assert.equal(vpnMod.filterLiveConnections(normConns, 'direct').length, 1);

  const liveLoads = vpnMod.normalizeEntryLoads(
    {
      client_region: 'CN',
      entry_loads: [
        { entry_id: 'en1', entry_name: 'gz-1', protocol: 'vless_reality', rtt_ms: 18, healthy: true, active_interactive: 5, active_bulk: 2, active_udp: 1, total_flows: 80 },
        { entry_id: 'en2', entry_name: 'sh-2', protocol: 'hysteria2', rtt_ms: 26, healthy: true, active_interactive: 2, active_bulk: 4, active_udp: 0, total_flows: 42 },
      ],
    },
    { entries: [] },
  );
  assert.equal(liveLoads.isLive, true);
  assert.equal(liveLoads.clientZone, 'CN');
  assert.equal(liveLoads.totalFlows, 14);
  assert.equal(liveLoads.items[0].interactive, 5);
  assert.equal(liveLoads.items[1].bulk, 4);

  const fallbackLoads = vpnMod.normalizeEntryLoads(
    { active_paths: [] },
    {
      client_region_code: 'CN',
      entries: [
        { node_id: 'en-us', name: 'la-entry', region: 'US', online: true },
        { node_id: 'en-cn', name: 'gz-entry', region: 'CN', online: true },
      ],
    },
  );
  assert.equal(fallbackLoads.isLive, false);
  assert.equal(fallbackLoads.items[0].name, 'gz-entry', 'Same-zone entry must sort first in idle fallback');
  assert.equal(fallbackLoads.items[0].same_zone, true);

  // Strict RBAC empty server topology must NOT be overridden by localStatus.
  const emptyServerGroups = vpnMod.buildVisibleTemplateGroups(
    { exits: [], regions: [], is_admin: false },
    'full',
    {},
    {
      groups: {
        mesh_exit_nodes: [{ node_id: 'hk1', name: 'hyonix-hk', online: true }],
        groups: [{ name: '🚀 节点选择', type: 'select', selected: '📍 hyonix-hk', members: [{ name: '📍 hyonix-hk' }] }],
      },
    },
  );
  const emptyAuto = emptyServerGroups.find((g) => g.name === vpnMod.GROUP_AUTO_SELECT);
  assert.deepEqual(emptyAuto.options, []);

  // Clash Verge Rev v2.6.0 pure helpers + neutral multi-zone entry grouping.
  assert.equal(vpnMod.validateSiteTestUrl('https://www.apple.com'), 'https://www.apple.com');
  assert.equal(vpnMod.validateSiteTestUrl('http://example.com/ok'), 'http://example.com/ok');
  assert.equal(vpnMod.validateSiteTestUrl('ftp://example.com'), null);
  assert.equal(vpnMod.validateSiteTestUrl('https://example.com/bad space'), null);
  assert.equal(vpnMod.validateSiteTestUrl('https://example.com/' + 'x'.repeat(250)), null);
  // UTF-8 byte length parity with Rust `raw.len() <= 256`: 20 + 80*3 = 260 bytes (>256) rejected; 20 + 78*3 = 254 bytes accepted!
  assert.equal(vpnMod.validateSiteTestUrl('https://example.com/' + '中'.repeat(80)), null, 'URL > 256 UTF-8 bytes must be rejected');
  assert.ok(vpnMod.validateSiteTestUrl('https://example.com/' + '中'.repeat(78)), 'URL <= 256 UTF-8 bytes must be accepted');

  // Live Connections chain sanitizer: strips internal transit/entry hops for ordinary users, preserves for admins!
  const cleanUserChain = vpnMod.sanitizeConnectionChainForUser(
    { chains: ['Anthropic · Claude', 'po0-gz → tencent-sh', '📍 jp-01'] },
    false,
    ['po0-gz', 'tencent-sh'],
  );
  assert.deepEqual(cleanUserChain.chains, ['Anthropic · Claude', '📍 jp-01']);
  assert.equal(cleanUserChain.chainText, 'Anthropic · Claude → 📍 jp-01');
  const transitOnlyChain = vpnMod.sanitizeConnectionChainForUser(
    { chains: ['po0-gz', 'tencent-sh'] },
    false,
    ['po0-gz', 'tencent-sh'],
  );
  assert.ok(!transitOnlyChain.chainText.includes('po0-gz') && !transitOnlyChain.chainText.includes('tencent-sh'));
  const adminChain = vpnMod.sanitizeConnectionChainForUser(
    { chains: ['Anthropic · Claude', 'po0-gz → tencent-sh', '📍 jp-01'] },
    true,
    ['po0-gz', 'tencent-sh'],
  );
  assert.equal(adminChain.chainText, 'Anthropic · Claude → po0-gz → tencent-sh → 📍 jp-01');
  assert.equal(vpnMod.countryCodeToFlagEmoji('JP'), '🇯🇵');
  assert.equal(vpnMod.countryCodeToFlagEmoji('us'), '🇺🇸');
  assert.equal(vpnMod.countryCodeToFlagEmoji('invalid'), '🌐');
  assert.equal(vpnMod.maskIpAddress('1.2.3.4'), '•••.•••.•••.•••');
  assert.equal(vpnMod.maskIpAddress('2001:db8::1'), '••••:••••:••••:••••');
  assert.equal(vpnMod.parseStrictMtu('1500'), 1500);
  assert.equal(vpnMod.parseStrictMtu('575'), null);
  assert.equal(vpnMod.parseStrictMtu('9001'), null);

  // Name sort ignores leading emojis cleanly; hideUnavailable hides offline / quota-full / timed-out nodes.
  const sortedNames = vpnMod.filterAndSortProxyMembers(
    ['📍 sg-01', '📍 hk-01', '📍 jp-01', 'DIRECT'],
    { sort: 'name' },
  );
  assert.deepEqual(sortedNames, ['DIRECT', '📍 hk-01', '📍 jp-01', '📍 sg-01']);
  const availOnly = vpnMod.filterAndSortProxyMembers(
    ['📍 ok-1', '📍 offline-1', '📍 quota-1', '📍 timeout-1'],
    {
      hideUnavailable: true,
      latMap: { '📍 ok-1': 30 },
      failedProbeSet: new Set(['📍 timeout-1']),
      exitMetaByOpt: new Map([
        ['📍 ok-1', { online: true }],
        ['📍 offline-1', { online: false }],
        ['📍 quota-1', { online: true, schedule_hint: { hard_exhausted: true } }],
        ['📍 timeout-1', { online: true }],
      ]),
    },
  );
  assert.deepEqual(availOnly, ['📍 ok-1']);

  // Multi-zone entry grouping is strictly neutral/alphabetical across ALL zones (never CN-default).
  const zoned = vpnMod.groupEntryLoadsByZone({
    clientZone: 'US',
    items: [
      { node_id: 'e-us', name: 'la-1', region: 'US', healthy: true, total: 5 },
      { node_id: 'e-cn', name: 'gz-1', region: 'CN-GD', healthy: true, total: 9 },
      { node_id: 'e-jp', name: 'tyo-1', region: 'JP', healthy: true, total: 2 },
      { node_id: 'e-hk', name: 'hk-1', region: 'HK', healthy: true, total: 4 },
      { node_id: 'e-none', name: 'misc-1', region: '', healthy: true, total: 1 },
    ],
  });
  assert.deepEqual(zoned.map((z) => z.zone), ['CN-GD', 'HK', 'JP', 'US', '']);
  assert.equal(zoned.find((z) => z.zone === 'US').isClientZone, true);
  assert.equal(zoned.find((z) => z.zone === 'CN-GD').isClientZone, false);

  // Masonry layout, default expansion, nested selection chain, and compact protocol labels.
  assert.equal(vpnMod.normalizeGroupLayout('2'), '2');
  assert.equal(vpnMod.normalizeGroupLayout('1'), '1');
  assert.equal(vpnMod.normalizeGroupLayout('single'), '1');
  assert.equal(vpnMod.normalizeGroupLayout('invalid'), '2');
  assert.equal(vpnMod.compactProtocolLabel('vless_reality'), 'VLESS');
  assert.equal(vpnMod.compactProtocolLabel('ss2022'), 'SS');
  assert.equal(vpnMod.compactProtocolLabel('hysteria2'), 'HY2');
  assert.equal(vpnMod.compactProtocolLabel('mhvf1'), 'MHVF');
  assert.equal(vpnMod.compactProtocolLabel('wireguard'), 'WG');

  const sampleMasonryCols = vpnMod.distributeMasonryColumns(['g0', 'g1', 'g2', 'g3', 'g4'], 2);
  assert.deepEqual(sampleMasonryCols, [['g0', 'g2', 'g4'], ['g1', 'g3']]);
  assert.deepEqual(vpnMod.distributeMasonryColumns(['g0', 'g1', 'g2'], 1), [['g0', 'g1', 'g2']]);
  assert.deepEqual(vpnMod.distributeMasonryColumns(['only-one'], 2), [['only-one']]);

  const chainGroupMap = new Map([
    [vpnMod.GROUP_NODE_SELECT, { name: vpnMod.GROUP_NODE_SELECT, selected: vpnMod.GROUP_AUTO_SELECT }],
    [vpnMod.GROUP_AUTO_SELECT, { name: vpnMod.GROUP_AUTO_SELECT, selected: '📍 tokyo-01' }],
    ['LoopA', { name: 'LoopA', selected: 'LoopB' }],
    ['LoopB', { name: 'LoopB', selected: 'LoopA' }],
  ]);
  assert.deepEqual(
    vpnMod.resolveGroupSelectionChain(chainGroupMap.get(vpnMod.GROUP_NODE_SELECT), chainGroupMap),
    [vpnMod.GROUP_AUTO_SELECT, '📍 tokyo-01'],
    'Nested selection chain must resolve through policy groups',
  );
  assert.deepEqual(
    vpnMod.resolveGroupSelectionChain(chainGroupMap.get('LoopA'), chainGroupMap),
    ['LoopB', 'LoopA'],
    'Selection chain must terminate safely on cycles',
  );

  assert.equal(vpnMod.DEFAULT_LATENCY_TEST_URL, 'https://cp.cloudflare.com/generate_204', 'Default latency test URL must use HTTPS Cloudflare 204 endpoint');
  assert.equal(vpnMod.DEFAULT_EXPANDED_GROUP_LIMIT, 1, 'Default expanded group limit must be 1 (primary selector only)');

  const defExpanded = vpnMod.computeDefaultExpandedGroups([
    { name: vpnMod.GROUP_NODE_SELECT, kind: 'select' },
    { name: vpnMod.GROUP_AUTO_SELECT, kind: 'url_test' },
    { name: vpnMod.GROUP_FAILOVER, kind: 'fallback' },
    { name: vpnMod.GROUP_LOAD_BALANCE, kind: 'load_balance' },
    { name: '🇭🇰 香港', category: 'region', kind: 'url_test' },
    { name: '🇯🇵 日本', category: 'region', kind: 'url_test' },
    { name: '🇸🇬 新加坡', category: 'region', kind: 'url_test' },
    { name: '🇺🇸 美国', category: 'region', kind: 'url_test' },
    { name: '🇬🇧 英国', category: 'region', kind: 'url_test' },
    { name: 'Anthropic · Claude', category: 'ai', kind: 'select' },
    { name: vpnMod.GROUP_FINAL, category: 'base', kind: 'select' },
  ]);
  assert.equal(Object.keys(defExpanded).length, vpnMod.DEFAULT_EXPANDED_GROUP_LIMIT, 'Default expansion caps at 1 primary group');
  assert.equal(defExpanded[vpnMod.GROUP_NODE_SELECT], true);
  assert.equal(defExpanded[vpnMod.GROUP_AUTO_SELECT], undefined, 'Secondary meta group starts collapsed by default');
  assert.equal(defExpanded['🇭🇰 香港'], undefined, 'Region group starts collapsed by default');
  assert.equal(defExpanded['Anthropic · Claude'], undefined, 'Business group starts collapsed by default');
  assert.equal(defExpanded[vpnMod.GROUP_FINAL], undefined, 'Catch-all group starts collapsed by default');

  // formatActivePath hideEntryInfra masks internal entry names cleanly for ordinary users.
  const userPathStr = vpnMod.formatActivePath(
    { entry_name: 'po0-gz', chain_name: 'gz-chain', transport: 'vless_reality', rtt_ms: 42 },
    [],
    { hideEntryInfra: true },
  );
  assert.ok(!userPathStr.includes('po0-gz') && !userPathStr.includes('gz-chain'));
  assert.ok(userPathStr.includes('42 ms'));
}

function makeFakeClock(startMs = 1_700_000_000_000) {
  let now = startMs;
  let nextId = 1;
  const timers = new Map();
  return {
    now: () => now,
    activeCount: () => timers.size,
    setTimeout(fn, delay) {
      const id = nextId++;
      timers.set(id, { id, fn, at: now + Math.max(0, Number(delay) || 0) });
      return id;
    },
    clearTimeout(id) {
      timers.delete(id);
    },
    advance(ms) {
      const target = now + ms;
      while (true) {
        let earliest = null;
        for (const t of timers.values()) {
          if (t.at <= target && (!earliest || t.at < earliest.at || (t.at === earliest.at && t.id < earliest.id))) {
            earliest = t;
          }
        }
        if (!earliest) break;
        now = earliest.at;
        timers.delete(earliest.id);
        earliest.fn();
      }
      now = target;
    },
  };
}

function makeDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeEl(tag = 'div', id = '') {
  const listeners = new Map();
  const classes = new Set();
  const attrs = new Map();
  const el = {
    tagName: tag.toUpperCase(),
    id,
    type: tag === 'input' ? 'text' : '',
    hidden: false,
    disabled: false,
    checked: false,
    value: '',
    textContent: '',
    title: '',
    style: {},
    dataset: {},
    children: [],
    replaceCount: 0,
    setAttrCount: 0,
    classList: {
      add: (...xs) => xs.forEach((x) => classes.add(x)),
      remove: (...xs) => xs.forEach((x) => classes.delete(x)),
      toggle: (x, force) => {
        const on = force === undefined ? !classes.has(x) : Boolean(force);
        if (on) classes.add(x); else classes.delete(x);
        return on;
      },
      contains: (x) => classes.has(x),
    },
    set className(v) {
      classes.clear();
      String(v || '').split(/\s+/).filter(Boolean).forEach((x) => classes.add(x));
    },
    get className() {
      return [...classes].join(' ');
    },
    setAttribute(k, v) { this.setAttrCount += 1; attrs.set(k, String(v)); },
    getAttribute(k) { return attrs.get(k) ?? null; },
    appendChild(child) { this.children.push(child); return child; },
    append(...kids) { kids.forEach((k) => this.children.push(k)); },
    replaceChildren(...kids) {
      this.replaceCount += 1;
      this.children = [...kids];
    },
    querySelector(sel) {
      const m = sel.match(/\.([a-zA-Z0-9_-]+)/g);
      if (!m) return null;
      const reqClasses = m.map((x) => x.slice(1));
      return findElements(this, (node) => reqClasses.every((c) => node.classList.contains(c)))[0] || null;
    },
    scrollIntoViewCount: 0,
    scrollIntoView() {
      this.scrollIntoViewCount += 1;
    },
    addEventListener(ev, fn) {
      (listeners.get(ev) || listeners.set(ev, []).get(ev)).push(fn);
    },
    dispatchEvent(ev, payload) {
      for (const fn of listeners.get(ev) || []) fn(payload || { target: this, preventDefault() {}, stopPropagation() {} });
    },
    click() {
      this.dispatchEvent('click');
    },
  };
  return el;
}

function collectText(node) {
  let txt = node.textContent || '';
  for (const c of node.children || []) txt += ' ' + collectText(c);
  return txt;
}

function findElements(rootNode, pred, out = []) {
  if (!rootNode) return out;
  if (pred(rootNode)) out.push(rootNode);
  for (const c of rootNode.children || []) findElements(c, pred, out);
  return out;
}

async function flushMicrotasks(n = 24) {
  for (let i = 0; i < n; i++) await Promise.resolve();
}

function createHarness(opts = {}) {
  const meta = parseHtmlVpnMeta();
  const clock = makeFakeClock(opts.startMs);
  const docListeners = new Map();
  const byId = new Map();

  for (const id of meta.allIds) {
    let tag = 'div';
    if (
      id.includes('btn') ||
      id === 'vpn-rule-add' ||
      id === 'vpn-rule-add-cancel' ||
      id === 'vpn-transit-save' ||
      id === 'vpn-transit-entries-clear' ||
      id === 'vpn-transit-protos-clear' ||
      id === 'vpn-transit-no-udp' ||
      id === 'vpn-conn-refresh' ||
      id === 'vpn-info-tpl-link' ||
      id === 'vpn-tab-admin' ||
      id === 'vpn-admin-drawer-close' ||
      id === 'vpn-admin-drawer-keep' ||
      id === 'vpn-admin-drawer-discard' ||
      id === 'vpn-admin-drawer-reset' ||
      id === 'vpn-admin-drawer-cancel' ||
      id === 'vpn-admin-drawer-save' ||
      id === 'vpn-grant-drawer-close' ||
      id === 'vpn-grant-drawer-reset-traffic' ||
      id === 'vpn-grant-drawer-cancel' ||
      id === 'vpn-grant-drawer-save' ||
      id === 'vpn-profiles-url-confirm' ||
      id === 'vpn-profiles-url-cancel' ||
      id === 'vpn-profiles-local-confirm' ||
      id === 'vpn-profiles-local-cancel' ||
      id === 'vpn-profile-editor-close' ||
      id === 'vpn-profile-editor-cancel' ||
      id === 'vpn-profile-editor-save' ||
      id === 'vpn-conn-detail-close' ||
      id === 'vpn-conn-detail-copy-host' ||
      id === 'vpn-conn-detail-copy-rule' ||
      id === 'vpn-conn-detail-close-conn' ||
      id === 'vpn-conn-detail-done' ||
      id === 'vpn-subs-add-confirm' ||
      id === 'vpn-subs-add-cancel'
    ) {
      tag = 'button';
    } else if (
      id === 'vpn-ipv6-policy' ||
      id === 'vpn-home-quick-group' ||
      id === 'vpn-home-quick-node' ||
      id === 'vpn-profiles-url-interval' ||
      id === 'vpn-conn-sort' ||
      id === 'vpn-tun-stack' ||
      id === 'vpn-dns-mode' ||
      id === 'vpn-dns-fallback-mode' ||
      id === 'vpn-log-level' ||
      id === 'vpn-transit-exit' ||
      id === 'vpn-transit-user' ||
      id === 'vpn-transit-mode'
    ) {
      tag = 'select';
    } else if (
      id === 'vpn-profiles-local-yaml' ||
      id === 'vpn-profile-editor-raw' ||
      id === 'vpn-profile-editor-override' ||
      id === 'vpn-profile-editor-preview' ||
      id === 'vpn-dns-nameservers' ||
      id === 'vpn-dns-fallback' ||
      id === 'vpn-dns-fake-ip-filter'
    ) {
      tag = 'textarea';
    } else if (
      id === 'vpn-system-proxy' ||
      id === 'vpn-system-proxy-quick' ||
      id === 'vpn-system-proxy-guard' ||
      id === 'vpn-keep-core-running' ||
      id === 'vpn-tun-mode-quick' ||
      id === 'vpn-allow-lan' ||
      id === 'vpn-allow-lan-quick' ||
      id === 'vpn-tun-strict-route' ||
      id === 'vpn-unified-delay' ||
      id === 'vpn-tcp-concurrent' ||
      id === 'vpn-cn-bypass' ||
      id === 'vpn-adblock'
    ) {
      tag = 'input';
    } else if (
      id === 'vpn-listen-port' ||
      id === 'vpn-system-proxy-guard-interval' ||
      id === 'vpn-system-bypass' ||
      id === 'vpn-tun-mtu' ||
      id === 'vpn-delay-test-url' ||
      id === 'vpn-delay-timeout-ms' ||
      id === 'vpn-site-add-name' ||
      id === 'vpn-site-add-url' ||
      id === 'vpn-profiles-url-name' ||
      id === 'vpn-profiles-url-input' ||
      id === 'vpn-profiles-local-name' ||
      id === 'vpn-profiles-local-file' ||
      id === 'vpn-subs-add-name' ||
      id === 'vpn-subs-add-url' ||
      id === 'vpn-group-search' ||
      id === 'vpn-conn-search' ||
      id === 'vpn-logs-search' ||
      id === 'vpn-rule-search' ||
      id === 'vpn-rule-test-input' ||
      id === 'vpn-rule-input' ||
      id === 'vpn-admin-nodes-search' ||
      id === 'vpn-admin-grants-search'
    ) {
      tag = 'input';
    }
    const el = makeEl(tag, id);
    if (
      [
        'vpn-system-proxy',
        'vpn-system-proxy-quick',
        'vpn-system-proxy-guard',
        'vpn-keep-core-running',
        'vpn-tun-mode-quick',
        'vpn-allow-lan',
        'vpn-allow-lan-quick',
        'vpn-tun-strict-route',
        'vpn-unified-delay',
        'vpn-tcp-concurrent',
        'vpn-cn-bypass',
        'vpn-adblock',
      ].includes(id)
    ) {
      el.type = 'checkbox';
    }
    if (id === 'vpn-keep-core-running') el.checked = true;
    if (id === 'vpn-system-proxy-guard-interval') el.value = '30';
    if (id === 'vpn-transit-no-udp') {
      el.className = 'vpn-ios-switch';
      el.setAttribute('role', 'switch');
      el.setAttribute('aria-checked', 'false');
    }
    if (id === 'vpn-listen-port') el.value = '7890';
    if (id === 'vpn-system-bypass') el.value = vpnMod.DEFAULT_SYSTEM_PROXY_BYPASS;
    if (id === 'vpn-tun-stack') el.value = 'mixed';
    if (id === 'vpn-tun-mtu') el.value = '1500';
    if (id === 'vpn-dns-mode') el.value = 'fake-ip';
    if (id === 'vpn-dns-fallback-mode') el.value = 'inherit';
    if (id === 'vpn-log-level') el.value = 'info';
    if (id === 'vpn-ipv6-policy') el.value = 'prefer_ipv4';
    if (id === 'vpn-transit-mode') el.value = 'auto';
    if (id === 'vpn-profiles-url-interval') el.value = '21600';
    if (id === 'vpn-conn-sort') el.value = 'traffic';
    if (id === 'vpn-delay-test-url') el.value = 'https://cp.cloudflare.com/generate_204';
    if (id === 'vpn-delay-timeout-ms') el.value = '5000';
    if (id.startsWith('vpn-panel-') && id !== 'vpn-panel-home' && id !== 'vpn-panel-admin-nodes') {
      el.hidden = true;
    }
    if (
      id === 'vpn-tab-admin' ||
      id === 'vpn-btn-stop-local' ||
      id === 'vpn-proxies-tpl-sha' ||
      id === 'vpn-info-tls-fallback' ||
      id === 'vpn-home-entry-loads' ||
      id === 'vpn-home-profile-err' ||
      id === 'vpn-conn-entries-card' ||
      id === 'vpn-site-add-bar' ||
      id === 'vpn-profiles-migration-banner' ||
      id === 'vpn-profiles-import-url-bar' ||
      id === 'vpn-profiles-import-local-bar' ||
      id === 'vpn-profiles-auto-quota-track' ||
      id === 'vpn-profiles-auto-error' ||
      id === 'vpn-profile-editor-modal' ||
      id === 'vpn-profile-editor-error' ||
      id === 'vpn-profile-editor-ro-hint' ||
      id === 'vpn-subs-add-bar' ||
      id === 'vpn-subs-quota-track' ||
      id === 'vpn-ip-asn' ||
      id === 'vpn-rule-add-bar' ||
      id === 'vpn-rules-subpanel-providers' ||
      id === 'vpn-rule-providers-status' ||
      id === 'vpn-btn-providers-update-all' ||
      id === 'vpn-admin-node-drawer' ||
      id === 'vpn-admin-drawer-discard-bar' ||
      id === 'vpn-admin-drawer-status-chip' ||
      id === 'vpn-grant-drawer' ||
      id === 'vpn-error' ||
      id === 'vpn-notice' ||
      id === 'vpn-invited-gate'
    ) {
      el.hidden = true;
    }
    byId.set(id, el);
  }

  const subtabs = meta.tabs.map((tab, i) => {
    const b = tab === 'admin' ? byId.get('vpn-tab-admin') : makeEl('button');
    b.className = 'vpn-subtab' + (i === 0 ? ' active' : '');
    b.dataset.vpnTab = tab;
    if (tab === 'admin') {
      b.dataset.vpnAdminTab = '1';
      b.hidden = true;
    }
    b.setAttribute('aria-selected', i === 0 ? 'true' : 'false');
    return b;
  });
  const adminTabBtn = subtabs.find((b) => b.dataset.vpnTab === 'admin');
  const adminSubtabs = meta.adminSubs.map((sub, i) => {
    const b = makeEl('button');
    b.className = 'vpn-seg-btn' + (i === 0 ? ' active' : '');
    b.hidden = true;
    b.dataset.vpnAdminSub = sub;
    b.dataset.vpnAdminTab = '1';
    b.setAttribute('aria-selected', i === 0 ? 'true' : 'false');
    return b;
  });
  const allAdminTabButtons = [adminTabBtn, ...adminSubtabs].filter(Boolean);
  const routeModeBtns = ['rule', 'global', 'direct'].map((m) => Object.assign(makeEl('button'), { dataset: { vpnRouteMode: m } }));
  const profileEditorTabBtns = ['raw', 'override', 'preview'].map((t, i) => {
    const b = makeEl('button');
    b.className = 'vpn-seg-btn' + (i === 0 ? ' active' : '');
    b.dataset.vpnEditorTab = t;
    b.setAttribute('aria-selected', i === 0 ? 'true' : 'false');
    return b;
  });
  const logsLevelBtns = ['all', 'debug', 'info', 'warning', 'error'].map((lvl, i) => {
    const b = makeEl('button');
    b.className = 'vpn-seg-btn' + (i === 0 ? ' active' : '');
    b.dataset.vpnLogLevel = lvl;
    return b;
  });
  const proxyPresetBtns = ['xboard', 'none'].map((p) => Object.assign(makeEl('button'), { dataset: { vpnPreset: p } }));
  const sortBtns = meta.sortModes.map((s) => Object.assign(makeEl('button'), { dataset: { vpnSort: s } }));
  const groupLayoutBtns = meta.groupLayouts.map((l) => Object.assign(makeEl('button'), { dataset: { vpnGroupLayout: l } }));
  const proxyColsBtns = meta.proxyCols.map((c) => Object.assign(makeEl('button'), { dataset: { vpnCols: c } }));
  const rulesSubtabs = meta.rulesSubs.map((sub, i) => {
    const b = makeEl('button');
    b.className = 'vpn-seg-btn' + (i === 0 ? ' active' : '');
    b.dataset.vpnRulesSub = sub;
    b.setAttribute('aria-selected', i === 0 ? 'true' : 'false');
    return b;
  });
  const adminRoleFilterBtns = meta.adminRoleFilters.map((r, i) => {
    const b = makeEl('button');
    b.className = 'vpn-seg-btn' + (i === 0 ? ' active' : '');
    b.dataset.vpnAdminRole = r;
    b.setAttribute('aria-pressed', i === 0 ? 'true' : 'false');
    return b;
  });
  const adminViewToggleBtns = meta.adminNodeViews.map((v, i) => {
    const b = makeEl('button');
    b.className = 'vpn-seg-btn' + (i === 0 ? ' active' : '');
    b.dataset.vpnAdminNodesView = v;
    b.setAttribute('aria-pressed', i === 0 ? 'true' : 'false');
    return b;
  });
  const adminGrantsFilterBtns = meta.adminGrantsFilters.map((f, i) => {
    const b = makeEl('button');
    b.className = 'vpn-seg-btn' + (i === 0 ? ' active' : '');
    b.dataset.vpnGrantsFilter = f;
    b.setAttribute('aria-pressed', i === 0 ? 'true' : 'false');
    return b;
  });
  const transitModeSegBtns = meta.transitModes.map((m, i) => {
    const b = makeEl('button');
    b.className = 'vpn-seg-btn' + (i === 0 ? ' active' : '');
    b.dataset.vpnTransitMode = m;
    b.setAttribute('aria-pressed', i === 0 ? 'true' : 'false');
    return b;
  });

  const storageMap = new Map(Object.entries(opts.initialStorage || {}));
  const localStorageMock = {
    getItem: (k) => (storageMap.has(k) ? storageMap.get(k) : null),
    setItem: (k, v) => { storageMap.set(String(k), String(v)); },
    removeItem: (k) => { storageMap.delete(String(k)); },
    _map: storageMap,
  };

  let activeView = opts.initialView || 'overview';
  let mode = opts.initialAppMode || 'signedIn';
  let authEpoch = 1;
  const storeListeners = { identityReset: [], auth: [], status: [], deviceView: [] };
  const invoked = [];
  const copiedTexts = [];
  const leaseEvents = [];

  const doc = {
    readyState: 'complete',
    hidden: false,
    visibilityState: 'visible',
    activeElement: null,
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => makeEl(tag),
    createElementNS: (_ns, tag) => makeEl(tag),
    querySelectorAll: (sel) => {
      if (sel === '#vpn-subtabs .vpn-subtab') return subtabs;
      if (sel === '[data-vpn-admin-tab="1"]') return allAdminTabButtons;
      if (sel === '#vpn-admin-subtabs .vpn-seg-btn') return adminSubtabs;
      if (sel === '#vpn-route-mode .vpn-seg-btn' || sel === '#vpn-route-mode .vpn-seg-btn, #vpn-proxies-route-mode .vpn-seg-btn') return routeModeBtns;
      if (sel === '#vpn-profile-editor-tabs .vpn-seg-btn') return profileEditorTabBtns;
      if (sel === '#vpn-logs-level-seg .vpn-seg-btn') return logsLevelBtns;
      if (sel === '#vpn-preset .vpn-seg-btn') return proxyPresetBtns;
      if (sel === '#vpn-group-sort .vpn-seg-btn') return sortBtns;
      if (sel === '#vpn-group-layout .vpn-seg-btn') return groupLayoutBtns;
      if (sel === '#vpn-proxy-cols .vpn-seg-btn') return proxyColsBtns;
      if (sel === '#vpn-rules-subtabs .vpn-seg-btn') return rulesSubtabs;
      if (sel === '#vpn-admin-nodes-role-filter .vpn-seg-btn') return adminRoleFilterBtns;
      if (sel === '#vpn-admin-nodes-view-toggle .vpn-seg-btn') return adminViewToggleBtns;
      if (sel === '#vpn-admin-grants-filter .vpn-seg-btn') return adminGrantsFilterBtns;
      if (sel === '#vpn-transit-mode-seg .vpn-seg-btn') return transitModeSegBtns;
      return [];
    },
    addEventListener(ev, fn) {
      (docListeners.get(ev) || docListeners.set(ev, []).get(ev)).push(fn);
    },
    dispatch(ev, detail) {
      const eventObj = (detail && typeof detail === 'object' && ('key' in detail || 'target' in detail))
        ? Object.assign({ type: ev, preventDefault() {} }, detail)
        : { type: ev, detail, preventDefault() {} };
      for (const fn of docListeners.get(ev) || []) fn(eventObj);
    },
  };

  // Real app.js exports surface!
  const DateShim = class extends Date {
    static now() { return clock.now(); }
  };

  const realm = {
    document: doc,
    console,
    Date: DateShim,
    URL,
    URLSearchParams,
    TextEncoder,
    localStorage: localStorageMock,
    navigator: { platform: opts.platform || 'Linux x86_64', userAgent: opts.userAgent || 'Mozilla/5.0 (X11; Linux x86_64)' },
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
    setInterval: () => { throw new Error('vpn.js must never call setInterval'); },
    clearInterval: () => {},
    requestAnimationFrame: () => { throw new Error('vpn.js must never call requestAnimationFrame'); },
    window: {
      MeshHarbor: {
        $: (id) => byId.get(id) || null,
        show: (el) => { if (el) el.hidden = false; },
        hide: (el) => { if (el) el.hidden = true; },
        on: (k, fn) => { (storeListeners[k] || (storeListeners[k] = [])).push(fn); },
        get: (k) => (k === 'authEpoch' ? authEpoch : null),
        navigate: () => {},
        currentView: () => activeView,
        appMode: () => mode,
        isPersonalSignedIn: () => mode === 'signedIn',
        isInvitedOnly: () => mode === 'guest',
        fmtBytes: (n) => `${n || 0} B`,
        setLifecycleLease: (kind, active) => {
          leaseEvents.push({ kind, active: Boolean(active) });
        },
        copyText: async (text) => {
          copiedTexts.push(String(text));
          return opts.copyOk !== false;
        },
        invoke: async (cmd, payload) => {
          invoked.push({ cmd, payload });
          if (opts.invoke) return opts.invoke(cmd, payload);
          return {};
        },
      },
    },
  };
  if (opts.i18n) realm.window.MeshHarborI18n = opts.i18n;
  realm.window.document = doc;
  realm.globalThis = realm;

  const ctx = vm.createContext(realm);
  if (opts.loadVpnModules) {
    for (const rel of ['vpn/api.js', 'vpn/profiles.js']) {
      vm.runInContext(fs.readFileSync(path.join(frontDir, rel), 'utf8'), ctx, { filename: rel });
    }
  }
  vm.runInContext(vpnSrc, ctx);

  return {
    clock,
    doc,
    byId,
    subtabs,
    adminTabBtn,
    adminSubtabs,
    routeModeBtns,
    proxyPresetBtns,
    sortBtns,
    groupLayoutBtns,
    proxyColsBtns,
    rulesSubtabs,
    adminRoleFilterBtns,
    adminViewToggleBtns,
    adminGrantsFilterBtns,
    transitModeSegBtns,
    localStorage: localStorageMock,
    storeListeners,
    invoked,
    copiedTexts,
    leaseEvents,
    api: realm.window.MeshHarborVpn,
    setView: (v) => {
      activeView = v;
      doc.dispatch('meshharbor:view', v);
    },
    setMode: (m) => {
      mode = m;
    },
    bumpAuthEpoch: () => {
      authEpoch += 1;
      return authEpoch;
    },
  };
}

function defaultTopology(overrides = {}) {
  return Object.assign({
    tenant_id: '65f000000000000000000001',
    user_id: 'u1',
    is_admin: false,
    allow_direct_exit: false,
    exits: [
      { node_id: 'e1', name: 'jp-01', overlay_ip: '100.64.0.10', role: 'exit', region: 'JP', region_label: '🇯🇵 日本', online: true, traffic_multiplier: 3.0, endpoints: [] },
      { node_id: 'e2', name: 'hk-01', overlay_ip: '100.64.0.11', role: 'exit', region: 'HK', region_label: '🇭🇰 香港', online: true, traffic_multiplier: 1.0, endpoints: [] },
    ],
    entries: [{ node_id: 'en1', name: 'po0-gz', overlay_ip: '100.64.0.20', role: 'entry', online: true, traffic_multiplier: 1.0, endpoints: [] }],
    regions: [
      { region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['e1'], online_count: 1 },
      { region: 'HK', label: '🇭🇰 香港', exit_node_ids: ['e2'], online_count: 1 },
    ],
    transit_policies: [],
    credential_rev: 2,
    template_sha256: 'deadbeef1234',
    available_templates: [
      { id: 'xboard', name: 'XBoard 完整分组', description: 'desc', group_count: 5, rule_count: 5, sha256: 'deadbeef1234', is_default: true },
    ],
    usage: {
      speed_limit_mbps: 200,
      traffic_quota_bytes: 100 * vpnMod.BYTES_PER_GB,
      traffic_used_bytes: 18.4 * vpnMod.BYTES_PER_GB,
      traffic_reset_day: 1,
      device_limit: 3,
      active_devices: 2,
      suspended: false,
      quota_exceeded: false,
    },
    profile: {
      route_mode: 'rule',
      template_preset: 'xboard',
      group_selections: {},
      custom_rules: [],
      adblock_enabled: false,
      cn_bypass: true,
      ipv6_policy: 'prefer_ipv4',
      revision: 7,
    },
  }, overrides);
}

function defaultStatus(overrides = {}) {
  return Object.assign({
    running: true,
    gateway_mode: 'proxy',
    route_mode: 'rule',
    listen_addr: '127.0.0.1:7890',
    system_proxy_enabled: true,
    allow_lan: false,
    template_preset: 'xboard',
    template_sha256: 'deadbeef1234',
    cn_bypass: true,
    adblock_enabled: false,
    ipv6_policy: 'prefer_ipv4',
    custom_rules: [],
    active_rules: [],
    active_flows_tcp: 4,
    active_flows_udp: 2,
    bytes_tx: 1024,
    bytes_rx: 2048,
    applied_rev: 1,
    apply_state: 'applied',
    apply_error: null,
    last_error: null,
    active_paths: [{ group: '🚀 节点选择', target: 'jp-01', exit_node_id: 'e1', entry_node_id: 'en1', entry_name: 'po0-gz', transport: 'vless_reality', rtt_ms: 42, healthy: true }],
    groups: {
      groups: [
        {
          name: '🚀 节点选择',
          type: 'select',
          selected: '📍 jp-01',
          members: [
            { name: '♻️ 自动选择', rtt_ms: null },
            { name: '🇯🇵 日本', rtt_ms: 42 },
            { name: '🇭🇰 香港', rtt_ms: 88 },
            { name: '📍 jp-01', rtt_ms: 42 },
            { name: '📍 hk-01', rtt_ms: 88 },
          ],
        },
        {
          name: '🇯🇵 日本',
          type: 'url-test',
          selected: '📍 jp-01',
          members: [{ name: '📍 jp-01', rtt_ms: 42 }],
        },
      ],
    },
    topology_loaded: true,
  }, overrides);
}

async function checkPrematureSaveGatingAndPerFieldDirtyTracking() {
  const topoDef = makeDeferred();
  const statusDef = makeDeferred();
  const saveProfDef = makeDeferred();
  const saveApplyDef = makeDeferred();
  let initialDone = false;

  const h = createHarness({
    i18n: i18nMod,
    invoke: async (cmd, payload) => {
      if (cmd === 'cmd_vpn_topology') {
        if (!initialDone) return topoDef.promise;
        return defaultTopology({ profile: Object.assign(defaultTopology().profile, { cn_bypass: false }) });
      }
      if (cmd === 'cmd_vpn_status') {
        if (!initialDone) return statusDef.promise;
        return defaultStatus({ allow_lan: true });
      }
      if (cmd === 'cmd_vpn_template_get') return sampleServerXboardTemplate();
      if (cmd === 'cmd_vpn_profile_save') return saveProfDef.promise;
      if (cmd === 'cmd_vpn_apply') return saveApplyDef.promise;
      return {};
    },
  });

  // Before entering #/vpn: zero timers, zero RPCs.
  assert.equal(h.clock.activeCount(), 0);
  assert.equal(h.invoked.length, 0);

  // Enter #/vpn while hydration is pending -> Save & controls MUST be gated!
  h.setView('vpn');
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-btn-save').disabled, true, 'Save must be disabled during initial hydration');
  assert.equal(h.byId.get('vpn-system-proxy-quick').disabled, true, 'System Proxy toggle must be disabled during initial hydration');
  assert.equal(h.byId.get('vpn-tun-mode-quick').disabled, true, 'TUN toggle must be disabled during initial hydration');
  assert.ok(h.byId.get('vpn-convergence-chip').textContent.includes('Loading'), 'Chip must show loading state');

  // Premature Save attempt sends ZERO IPC.
  await h.api.saveLocalSettings();
  assert.ok(!h.invoked.some((x) => x.cmd === 'cmd_vpn_apply' || x.cmd === 'cmd_vpn_profile_save'), 'Premature save must not call IPC');

  // Complete initial hydration.
  initialDone = true;
  topoDef.resolve(defaultTopology());
  statusDef.resolve(defaultStatus());
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-btn-save').disabled, false, 'Save must unlock after initial hydration');
  assert.equal(h.byId.get('vpn-btn-save').classList.contains('primary'), false, 'Clean Save button must stay quiet secondary');
  assert.equal(h.byId.get('vpn-btn-save').classList.contains('is-dirty'), false, 'Clean Save button must not carry is-dirty');
  assert.equal(h.byId.get('vpn-system-proxy-quick').checked, true);
  assert.equal(h.byId.get('vpn-tun-mode-quick').checked, false);
  assert.ok(h.byId.get('vpn-hero-status-text').textContent.includes('Connected'), 'Header presence pill must show Connected when running');

  // Edit custom rules -> promotes Save button to primary.is-dirty; background 5s poll merges untouched `allow_lan: true` without clobbering `custom_rules`!
  const ruleInputEl = h.byId.get('vpn-rule-input');
  ruleInputEl.value = 'DOMAIN,custom1.example.com,DIRECT';
  h.byId.get('vpn-rule-add').click();
  assert.deepEqual(h.api.getDraft().custom_rules, ['DOMAIN,custom1.example.com,DIRECT']);
  assert.equal(h.api.getDraft().dirty, true);
  assert.equal(h.byId.get('vpn-btn-save').classList.contains('primary'), true, 'Dirty Save button must promote to primary');
  assert.equal(h.byId.get('vpn-btn-save').classList.contains('is-dirty'), true, 'Dirty Save button must carry is-dirty');

  h.clock.advance(5000);
  await flushMicrotasks();
  assert.deepEqual(h.api.getDraft().custom_rules, ['DOMAIN,custom1.example.com,DIRECT'], 'Dirty custom_rules must not be overwritten by poll');
  assert.equal(h.api.getDraft().allow_lan, true, 'Untouched allow_lan must merge from poll');

  // Start Save (passes expected_revision: 7); add a second custom rule while save is in flight!
  const savePromise = h.api.saveLocalSettings();
  await flushMicrotasks();
  const profCall = h.invoked.find((x) => x.cmd === 'cmd_vpn_profile_save');
  assert.equal(profCall.payload.profile.expected_revision, 7, 'Must send expected_revision when profile.revision is known');

  // Add second rule while Save is still in flight -> monotonic draft version > saveVersion!
  ruleInputEl.value = 'DOMAIN,custom2.example.com,REJECT';
  h.byId.get('vpn-rule-add').click();

  saveProfDef.resolve(Object.assign(defaultTopology().profile, { custom_rules: ['DOMAIN,custom1.example.com,DIRECT'], revision: 8 }));
  saveApplyDef.resolve(defaultStatus({ allow_lan: true, custom_rules: ['DOMAIN,custom1.example.com,DIRECT'] }));
  await savePromise;
  await flushMicrotasks();

  const dAfter = h.api.getDraft();
  assert.ok(dAfter.dirtyFields.custom_rules > 0, 'In-flight edit to custom_rules must remain dirty');
  assert.equal(dAfter.dirty, true);
  assert.deepEqual(dAfter.custom_rules, ['DOMAIN,custom2.example.com,REJECT', 'DOMAIN,custom1.example.com,DIRECT']);

  h.setView('overview');
  assert.equal(h.clock.activeCount(), 0);
}

async function checkEnableGatewayCouplingTunAndStrictPortValidation() {
  const applyReqs = [];
  const modeCalls = [];
  const profileSaves = [];
  let nextApplyStatus = null;
  let failNextApply = false;
  let nextApplyDeferred = null;
  let currentStatus = defaultStatus({ running: false, gateway_mode: 'off', system_proxy_enabled: false, ipv6_policy: 'block_on_v4_only' });
  const h = createHarness({
    i18n: i18nMod,
    invoke: async (cmd, payload) => {
      if (cmd === 'cmd_vpn_topology') return defaultTopology();
      if (cmd === 'cmd_vpn_status') return currentStatus;
      if (cmd === 'cmd_vpn_template_get') return sampleServerXboardTemplate();
      if (cmd === 'cmd_vpn_set_mode') {
        modeCalls.push(payload.mode);
        currentStatus = Object.assign({}, currentStatus, { route_mode: payload.mode });
        return { ok: true, mode: payload.mode, applied: true };
      }
      if (cmd === 'cmd_vpn_profile_save') {
        profileSaves.push(payload.profile);
        return Object.assign({}, defaultTopology().profile, payload.profile, { revision: 8 });
      }
      if (cmd === 'cmd_vpn_apply') {
        applyReqs.push(payload.req);
        if (nextApplyDeferred) {
          const d = nextApplyDeferred;
          nextApplyDeferred = null;
          const resolved = await d.promise;
          currentStatus = resolved;
          return resolved;
        }
        if (failNextApply) {
          failNextApply = false;
          throw new Error('tun requires administrator');
        }
        const merged = nextApplyStatus || defaultStatus({
          running: payload.req.enabled !== undefined ? payload.req.enabled : currentStatus.running,
          gateway_mode: payload.req.gateway_mode !== undefined ? payload.req.gateway_mode : currentStatus.gateway_mode,
          system_proxy_enabled: payload.req.system_proxy !== undefined ? payload.req.system_proxy : currentStatus.system_proxy_enabled,
          route_mode: payload.req.route_mode !== undefined ? payload.req.route_mode : currentStatus.route_mode,
          allow_lan: payload.req.allow_lan !== undefined ? payload.req.allow_lan : currentStatus.allow_lan,
          ipv6_policy: payload.req.ipv6_policy || currentStatus.ipv6_policy || 'disable',
        });
        nextApplyStatus = null;
        currentStatus = merged;
        return merged;
      }
      return {};
    },
  });

  h.setView('vpn');
  await flushMicrotasks();

  // Legacy daemon `block_on_v4_only` must reconcile to canonical `disable` on UI select.
  assert.equal(h.api.getDraft().ipv6_policy, 'disable');
  assert.equal(h.api.getDraft().enabled, false);
  assert.equal(h.api.getDraft().gateway_mode, 'off');
  assert.equal(h.byId.get('vpn-system-proxy-quick').checked, false);
  assert.equal(h.byId.get('vpn-tun-mode-quick').checked, false);

  // Clash Verge parity: toggling System Proxy ON immediately enables VPN in proxy mode (no Enable VPN, no Save & Apply!).
  const sysQuickEl = h.byId.get('vpn-system-proxy-quick');
  sysQuickEl.checked = true;
  sysQuickEl.dispatchEvent('change');
  await flushMicrotasks();
  assert.equal(applyReqs.length, 1);
  assert.equal(applyReqs[0].enabled, true);
  assert.equal(applyReqs[0].gateway_mode, 'proxy');
  assert.equal(applyReqs[0].system_proxy, true);
  assert.equal(h.api.getDraft().enabled, true);
  assert.equal(h.api.getDraft().gateway_mode, 'proxy');
  assert.equal(h.api.getDraft().system_proxy, true);
  assert.equal(h.api.getDraft().dirty, false, 'Quick System Proxy toggle must not dirty Settings Save button');
  assert.equal(h.byId.get('vpn-system-proxy').checked, true);

  // Toggling TUN Mode ON directly switches from System Proxy -> TUN in 1 click without disabling System Proxy toggle!
  const tunQuickEl = h.byId.get('vpn-tun-mode-quick');
  tunQuickEl.checked = true;
  tunQuickEl.dispatchEvent('change');
  await flushMicrotasks();
  assert.equal(applyReqs.length, 2);
  assert.equal(applyReqs[1].enabled, true);
  assert.equal(applyReqs[1].gateway_mode, 'tun');
  assert.equal(applyReqs[1].system_proxy, false);
  assert.equal(h.api.getDraft().gateway_mode, 'tun');
  assert.equal(h.api.getDraft().system_proxy, false);
  assert.equal(h.byId.get('vpn-system-proxy-quick').checked, false);
  assert.equal(h.byId.get('vpn-system-proxy-quick').disabled, false, 'System Proxy toggle must stay directly clickable in TUN mode');
  assert.equal(h.byId.get('vpn-system-proxy').disabled, false, 'Settings System Proxy toggle must stay directly clickable in TUN mode');

  // Clicking Settings System Proxy ON from TUN switches back to System Proxy in 1 click.
  const sysSettingsEl = h.byId.get('vpn-system-proxy');
  sysSettingsEl.checked = true;
  sysSettingsEl.dispatchEvent('change');
  await flushMicrotasks();
  assert.equal(applyReqs.length, 3);
  assert.equal(applyReqs[2].gateway_mode, 'proxy');
  assert.equal(applyReqs[2].system_proxy, true);
  assert.equal(h.byId.get('vpn-tun-mode-quick').checked, false);
  assert.equal(h.byId.get('vpn-system-proxy-quick').checked, true);

  // Decoupled Clash Verge lifecycle: toggling System Proxy OFF disables OS proxy while keeping mixed-port core alive (`keep_core_running: true`)!
  sysQuickEl.checked = false;
  sysQuickEl.dispatchEvent('change');
  await flushMicrotasks();
  assert.equal(applyReqs.length, 4);
  assert.equal(applyReqs[3].enabled, true);
  assert.equal(applyReqs[3].gateway_mode, 'proxy');
  assert.equal(applyReqs[3].system_proxy, false);
  assert.equal(applyReqs[3].keep_core_running, true);
  assert.equal(h.api.getDraft().enabled, true);
  assert.equal(h.api.getDraft().system_proxy, false);
  assert.equal(h.byId.get('vpn-btn-stop-local').hidden, false, 'Stop button must stay visible while local mixed-port core runs');

  // Explicit Stop button stops the core (`keep_core_running: false`) cleanly in 1 click!
  h.byId.get('vpn-btn-stop-local').click();
  await flushMicrotasks();
  assert.equal(applyReqs.length, 5);
  assert.equal(applyReqs[4].enabled, false);
  assert.equal(applyReqs[4].gateway_mode, 'off');
  assert.equal(applyReqs[4].keep_core_running, false);
  assert.equal(h.byId.get('vpn-btn-stop-local').hidden, true);

  // Failed TUN activation rolls back cleanly to OFF and surfaces error banner.
  failNextApply = true;
  tunQuickEl.checked = true;
  tunQuickEl.dispatchEvent('change');
  await flushMicrotasks();
  assert.equal(applyReqs.length, 6);
  assert.equal(h.byId.get('vpn-tun-mode-quick').checked, false, 'Failed TUN start must roll switch back to OFF');
  assert.equal(h.byId.get('vpn-error').hidden, false);

  // Proxy Mode (Rule/Global/Direct) uses fast `cmd_vpn_set_mode` (ZERO heavyweight cmd_vpn_apply!) AND syncs cloud profile!
  const applyBeforeMode = applyReqs.length;
  h.routeModeBtns.find((b) => b.dataset.vpnRouteMode === 'global').click();
  await flushMicrotasks();
  assert.deepEqual(modeCalls, ['global']);
  assert.equal(applyReqs.length, applyBeforeMode, 'Fast mode switch must not call cmd_vpn_apply');
  assert.equal(profileSaves.some((p) => p.route_mode === 'global'), true, 'Instant Proxy Mode switch must sync cloud profile');
  assert.equal(h.api.getDraft().dirty, false);

  // Coalescing & Refresh guard: rapid System Proxy ON + Allow LAN ON while first apply is in flight!
  nextApplyDeferred = makeDeferred();
  const inFlightDef = nextApplyDeferred;
  sysQuickEl.checked = true;
  sysQuickEl.dispatchEvent('change');
  await flushMicrotasks();
  assert.equal(applyReqs.length, applyBeforeMode + 1);
  // Click Refresh while quick-apply is still in flight -> must NOT snap switch back to OFF!
  h.byId.get('vpn-btn-refresh').click();
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-system-proxy-quick').checked, true, 'Refresh mid quick-apply must not revert optimistic toggle');
  // Rapidly click Allow LAN ON while first call is in flight -> coalesces cleanly.
  const lanQuickEl = h.byId.get('vpn-allow-lan-quick');
  lanQuickEl.checked = true;
  lanQuickEl.dispatchEvent('change');
  inFlightDef.resolve(defaultStatus({ running: true, gateway_mode: 'proxy', system_proxy_enabled: true, route_mode: 'global', allow_lan: false, ipv6_policy: 'disable' }));
  await flushMicrotasks();
  assert.equal(applyReqs.length, applyBeforeMode + 2);
  assert.equal(applyReqs[applyReqs.length - 1].allow_lan, true);
  assert.equal(h.api.getDraft().allow_lan, true);
  assert.equal(h.api.getDraft().system_proxy, true);

  // Test invalid port validation blocks blur commit & Settings Save IPC!
  const portEl = h.byId.get('vpn-listen-port');
  for (const badPort of ['0', '65536', '7890.5', 'abc', '']) {
    portEl.value = badPort;
    portEl.dispatchEvent('input');
    const beforeCount = h.invoked.length;
    portEl.dispatchEvent('blur');
    await h.api.saveLocalSettings();
    assert.equal(h.invoked.length, beforeCount, `Invalid port "${badPort}" must block IPC`);
    assert.equal(h.byId.get('vpn-error').hidden, false);
  }

  // Valid port + IPv6 dual_stack -> instant IPv6 apply + Save reconciles legacy daemon 'proxy' -> 'dual_stack'.
  portEl.value = '8890';
  portEl.dispatchEvent('input');
  const ipv6El = h.byId.get('vpn-ipv6-policy');
  nextApplyStatus = defaultStatus({ running: true, gateway_mode: 'proxy', system_proxy_enabled: true, listen_addr: '127.0.0.1:8890', ipv6_policy: 'proxy' });
  ipv6El.value = 'dual_stack';
  ipv6El.dispatchEvent('change');
  await flushMicrotasks();
  assert.equal(applyReqs[applyReqs.length - 1].ipv6_policy, 'dual_stack');
  assert.equal(h.api.getDraft().ipv6_policy, 'dual_stack', 'Daemon legacy "proxy" must round-trip cleanly to dual_stack');

  const applyBeforeSave = applyReqs.length;
  nextApplyStatus = defaultStatus({ running: true, gateway_mode: 'proxy', system_proxy_enabled: true, listen_addr: '127.0.0.1:8890', ipv6_policy: 'proxy' });
  await h.api.saveLocalSettings();
  assert.equal(applyReqs.length, applyBeforeSave + 1);
  assert.equal(applyReqs[applyBeforeSave].listen_port, 8890);
  assert.equal(h.api.getDraft().dirty, false);

  h.setView('overview');
}

async function checkFailureSurfacingCoalescingAndPollRaceGuards() {
  const selectDefs = [];
  let failProfileSave = true;
  let failNextSelect = false;
  let statusOverride = defaultStatus();

  const h = createHarness({
    i18n: i18nMod,
    invoke: async (cmd, payload) => {
      if (cmd === 'cmd_vpn_topology') return defaultTopology();
      if (cmd === 'cmd_vpn_status') return statusOverride;
      if (cmd === 'cmd_vpn_template_get') return sampleServerXboardTemplate();
      if (cmd === 'cmd_vpn_profile_save') {
        if (failProfileSave) throw new Error('409 revision conflict');
        return payload.profile;
      }
      if (cmd === 'cmd_vpn_apply') return statusOverride;
      if (cmd === 'cmd_vpn_select_member' || cmd === 'cmd_vpn_select_group') {
        if (failNextSelect) throw new Error('exit offline');
        const d = makeDeferred();
        selectDefs.push({ d, payload, cmd });
        return d.promise;
      }
      return {};
    },
  });

  h.setView('vpn');
  await flushMicrotasks();

  // 1. Partial save failure: cmd_vpn_profile_save fails, cmd_vpn_apply succeeds -> NEVER swallowed, draft stays dirty!
  const ruleFailEl = h.byId.get('vpn-rule-input');
  ruleFailEl.value = 'DOMAIN,partial-fail.example.com,DIRECT';
  h.byId.get('vpn-rule-add').click();
  await h.api.saveLocalSettings();
  assert.equal(h.byId.get('vpn-error').hidden, false, 'Partial profile save failure must be surfaced');
  assert.ok(h.byId.get('vpn-error-msg').textContent.includes('409 revision conflict'));
  assert.equal(h.api.getDraft().dirty, true, 'Draft must stay dirty after partial save failure');

  // Background 5s poll must NOT wipe actionError!
  h.clock.advance(5000);
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-error').hidden, false, 'Background poll must not wipe actionError');

  // 2. Coalesced per-group select clicks + rollback on failure (fast-path `cmd_vpn_select_member`).
  h.api.switchTab('proxies');
  await flushMicrotasks();
  const findNodeBtn = (name) => findElements(
    h.byId.get('vpn-groups-grid'),
    (el) => el.tagName === 'BUTTON' && el.classList.contains('clash-node-card') && collectText(el).includes(name),
  )[0];

  findNodeBtn('📍 hk-01').click();
  findNodeBtn('📍 jp-01').click();
  findNodeBtn('DIRECT').click();
  await flushMicrotasks();
  // Only 1 in-flight request so far (first click); subsequent clicks coalesced into latest ('DIRECT').
  assert.equal(selectDefs.length, 1);
  assert.equal(selectDefs[0].cmd, 'cmd_vpn_select_member');
  assert.equal(selectDefs[0].payload.member, '📍 hk-01');
  // Resolve stale first response -> dropped, immediately dispatches coalesced 'DIRECT'.
  selectDefs[0].d.resolve({ revision: 1, group: '🚀 节点选择', selected: '📍 hk-01', applied: true, persisted: true });
  await flushMicrotasks();
  assert.equal(selectDefs.length, 2);
  assert.equal(selectDefs[1].payload.member, 'DIRECT');
  selectDefs[1].d.resolve({ revision: 2, group: '🚀 节点选择', selected: 'DIRECT', applied: true, persisted: true });
  await flushMicrotasks();
  assert.equal(h.api.getDraft().group_selections['🚀 节点选择'], 'DIRECT');

  // Failing select click rolls back to 'DIRECT' and surfaces error.
  failNextSelect = true;
  findNodeBtn('📍 hk-01').click();
  await flushMicrotasks();
  assert.equal(h.api.getDraft().group_selections['🚀 节点选择'], 'DIRECT', 'Failed select must roll back');
  assert.equal(h.byId.get('vpn-error').hidden, false);
  assert.ok(h.byId.get('vpn-error-msg').textContent.includes('exit offline'));

  // 3. `apply_state === 'unsupported'` explicitly handled with Unsupported chip + last_error + disabled controls.
  statusOverride = defaultStatus({
    running: false,
    gateway_mode: 'off',
    apply_state: 'unsupported',
    last_error: 'smart VPN is not compiled into this build',
  });
  await h.api.refreshLive(true);
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-convergence-chip').textContent, 'Unsupported');
  assert.equal(h.byId.get('vpn-btn-save').disabled, true);
  assert.equal(h.byId.get('vpn-btn-probe').disabled, true);
  assert.ok(h.byId.get('vpn-error-msg').textContent.includes('not compiled into this build'));

  h.setView('overview');
}

async function checkTemplateSyncCatalogShaDedupeAndRuleTesterIpc() {
  let tplGetCount = 0;
  const tplGetDef = makeDeferred();
  let deferFirstTplGet = true;
  const evalCalls = [];
  const applyCalls = [];

  const h = createHarness({
    i18n: i18nMod,
    invoke: async (cmd, payload) => {
      if (cmd === 'cmd_vpn_topology') {
        return defaultTopology({
          // Deliberately mismatched top-level SHA vs catalog SHA to prove catalog SHA is used!
          template_sha256: 'other-default-sha',
          available_templates: [
            { id: 'xboard', name: 'XBoard 完整分组', description: 'desc', group_count: 5, rule_count: 5, sha256: 'cat-sha-001', is_default: true },
          ],
        });
      }
      if (cmd === 'cmd_vpn_status') return defaultStatus({ template_sha256: 'cat-sha-001' });
      if (cmd === 'cmd_vpn_templates') {
        return {
          templates: [
            { id: 'xboard', name: 'XBoard 完整分组', description: 'desc', group_count: 5, rule_count: 5, sha256: 'cat-sha-002', is_default: true },
          ],
        };
      }
      if (cmd === 'cmd_vpn_template_get') {
        tplGetCount += 1;
        if (deferFirstTplGet) {
          deferFirstTplGet = false;
          return tplGetDef.promise;
        }
        return sampleServerXboardTemplate('cat-sha-002');
      }
      if (cmd === 'cmd_vpn_apply') {
        applyCalls.push(payload.req);
        return defaultStatus({ template_sha256: payload.req.template_payload_json ? payload.req.template_payload_json.sha256 : 'cat-sha-002' });
      }
      if (cmd === 'cmd_vpn_eval_rule') {
        evalCalls.push(payload.req);
        return {
          query: payload.req.query.toLowerCase(),
          action: 'TARGET',
          target: 'Anthropic · Claude',
          matched_rule: 'DOMAIN-SUFFIX,claude.ai,Anthropic · Claude',
          rule_source: 'template',
          reason: 'rule_match',
        };
      }
      return {};
    },
  });

  // Trigger initial load + a concurrent refresh -> template fetch MUST be deduped to 1 call!
  h.setView('vpn');
  await flushMicrotasks();
  assert.equal(tplGetCount, 1);
  tplGetDef.resolve(sampleServerXboardTemplate('cat-sha-001'));
  await flushMicrotasks();

  // Subsequent 5s polls where catalog SHA === cached SHA ('cat-sha-001') MUST NOT re-download!
  h.clock.advance(5000);
  await flushMicrotasks();
  h.clock.advance(5000);
  await flushMicrotasks();
  assert.equal(tplGetCount, 1, 'Catalog SHA match must prevent redundant 5s template re-downloads');

  // Sync Templates pushes `template_payload_json` + `force_template_sync: true` to daemon via `cmd_vpn_apply`!
  await h.api.syncServerTemplates();
  await flushMicrotasks();
  assert.equal(tplGetCount, 2);
  assert.equal(applyCalls.length, 1);
  assert.equal(applyCalls[0].force_template_sync, true);
  assert.equal(applyCalls[0].template_payload_json.sha256, 'cat-sha-002');

  // Switch to Rules tab: Rule Tester calls native Rust `cmd_vpn_eval_rule` after debounce!
  h.api.switchTab('rules');
  const testInput = h.byId.get('vpn-rule-test-input');
  testInput.value = 'claude.ai';
  testInput.dispatchEvent('input');
  assert.equal(evalCalls.length, 0, 'Rule Tester should debounce before invoking IPC');
  h.clock.advance(150);
  await flushMicrotasks();
  assert.equal(evalCalls.length, 1);
  assert.equal(evalCalls[0].query, 'claude.ai');
  assert.equal(h.byId.get('vpn-rule-test-result').hidden, false);
  assert.ok(collectText(h.byId.get('vpn-rule-test-result')).includes('Anthropic · Claude'));

  // Custom rule validation + delete by raw index (handles duplicates cleanly).
  const ruleIn = h.byId.get('vpn-rule-input');
  ruleIn.value = 'BAD_RULE_SYNTAX';
  h.byId.get('vpn-rule-add').click();
  assert.equal(h.api.getDraft().custom_rules.length, 0, 'Invalid custom rule must be rejected');
  assert.equal(h.byId.get('vpn-error').hidden, false);

  ruleIn.value = 'DOMAIN,first.example.com,DIRECT';
  h.byId.get('vpn-rule-add').click();
  ruleIn.value = 'DOMAIN,second.example.com,REJECT';
  h.byId.get('vpn-rule-add').click();
  assert.deepEqual(h.api.getDraft().custom_rules, [
    'DOMAIN,second.example.com,REJECT',
    'DOMAIN,first.example.com,DIRECT',
  ]);
  const delBtns = findElements(h.byId.get('vpn-rules-list'), (el) => el.classList.contains('vpn-rule-del'));
  delBtns[0].click();
  assert.deepEqual(h.api.getDraft().custom_rules, ['DOMAIN,first.example.com,DIRECT']);

  h.setView('overview');
  assert.equal(h.clock.activeCount(), 0, 'Leaving view must clear both poll and rule-eval timers');
}

async function checkPerformanceActiveTabOnlyTransitPreservationAdminGrantsAndAuthReset() {
  let isAdminResp = false;
  let adminFetchCount = 0;
  let grantUpdatePayload = null;
  let statusRtt = 42;

  const h = createHarness({
    startMs: 1_700_000_000_000,
    invoke: async (cmd, payload) => {
      if (cmd === 'cmd_vpn_topology') return defaultTopology({ is_admin: isAdminResp });
      if (cmd === 'cmd_vpn_status') {
        return defaultStatus({
          active_paths: [{ group: '🚀 节点选择', target: 'jp-01', exit_node_id: 'e1', entry_node_id: 'en1', entry_name: 'po0-gz', transport: 'vless_reality', rtt_ms: statusRtt, healthy: true }],
          groups: {
            groups: [
              { name: '🚀 节点选择', type: 'select', selected: '📍 jp-01', members: [{ name: '📍 jp-01', rtt_ms: statusRtt }, { name: '📍 hk-01', rtt_ms: 95 }] },
            ],
          },
        });
      }
      if (cmd === 'cmd_vpn_template_get') return sampleServerXboardTemplate();
      if (cmd === 'cmd_vpn_probe_group') {
        return { group: payload.group, delays: { '📍 jp-01': 190 }, tested_at_ms: h.clock.now() };
      }
      if (cmd === 'cmd_vpn_probe') {
        return [{ target: 'jp-01', ok: true, rtt_ms: 190 }];
      }
      if (cmd === 'cmd_vpn_admin_nodes') {
        adminFetchCount += 1;
        return {
          nodes: [
            { node_id: 'e1', name: 'jp-01', overlay_ip: '100.64.0.10', online: true, vpn_role: 'exit', vpn_region: 'JP', vpn_region_label: '🇯🇵 日本', enabled_protocols: ['vless_reality'], vpn_endpoints: [] },
            { node_id: 'en1', name: 'po0-gz', overlay_ip: '100.64.0.20', online: true, vpn_role: 'entry', enabled_protocols: ['hysteria2'], vpn_endpoints: [] },
          ],
        };
      }
      if (cmd === 'cmd_vpn_admin_grants') {
        return {
          members: [
            {
              user_id: 'u2',
              display_name: 'Alice',
              is_admin: false,
              credential_rev: 3,
              allowed_exit_node_ids: ['e1'],
              allowed_entry_node_ids: ['en1'],
              allow_direct_exit: false,
              speed_limit_mbps: 150,
              traffic_quota_bytes: 500_000_000, // Exact non-GiB integer!
              traffic_reset_day: 15,
              device_limit: 4,
              max_concurrent_flows: 512,
              expires_at_ms: 1_790_000_123_456, // Exact sub-day timestamp!
              suspended: false,
            },
          ],
        };
      }
      if (cmd === 'cmd_vpn_admin_transit_list') return { policies: [] };
      if (cmd === 'cmd_vpn_admin_grant_update') {
        grantUpdatePayload = payload;
        return { credential_rev: 4 };
      }
      return {};
    },
  });

  // Enter #/vpn on default 'home' tab.
  h.setView('vpn');
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-groups-grid').replaceCount, 0, 'Hidden Proxies tab MUST NOT render while on Home');
  assert.equal(h.byId.get('vpn-rules-list').replaceCount, 0, 'Hidden Rules tab MUST NOT render while on Home');
  assert.equal(h.byId.get('vpn-stat-exit'), undefined, 'Removed top-left #vpn-stat-exit must not exist');
  assert.equal(h.byId.get('vpn-stat-path'), undefined, 'Removed top-left #vpn-stat-path must not exist');
  assert.equal(h.byId.get('vpn-client-zone-chip'), undefined, 'Removed top-left #vpn-client-zone-chip must not exist');
  assert.ok(!collectText(h.byId.get('vpn-home-quick-node')).includes('po0-gz'), 'Non-admin Home selectors must NOT leak internal entry node names');
  assert.ok(h.byId.get('vpn-quota-text').textContent.includes('18.4 GB'));

  // 5s poll on Home MUST NOT rebuild hidden Proxies or Rules tabs!
  h.clock.advance(5000);
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-groups-grid').replaceCount, 0, '5s poll on Home must NOT rebuild hidden Proxies tab');
  assert.equal(h.byId.get('vpn-rules-list').replaceCount, 0, '5s poll on Home must NOT rebuild hidden Rules tab');

  // Test all 7 user tabs switch + ARIA state.
  for (const tab of ['proxies', 'profiles', 'connections', 'rules', 'logs', 'settings', 'home']) {
    h.api.switchTab(tab);
    for (const b of h.subtabs) {
      assert.equal(b.getAttribute('aria-selected'), b.dataset.vpnTab === tab ? 'true' : 'false');
    }
    for (const p of ['home', 'proxies', 'profiles', 'connections', 'rules', 'logs', 'settings']) {
      assert.equal(h.byId.get('vpn-panel-' + p).hidden, p !== tab);
    }
  }

  // Proxies tab: timestamped latency reconciliation (probe -> then fresher status RTT overrides stale probe!).
  h.api.switchTab('proxies');
  h.byId.get('vpn-btn-probe').click();
  await flushMicrotasks();
  assert.ok(collectText(h.byId.get('vpn-groups-grid')).includes('190 ms'), 'Fresh probe RTT should render');
  statusRtt = 35;
  h.clock.advance(5000);
  await flushMicrotasks();
  assert.ok(collectText(h.byId.get('vpn-groups-grid')).includes('35 ms'), 'Fresher status RTT must override older probe sample');

  // Collapse All respects debounced search filter scope & empty-search shows localized state.
  const gSearch = h.byId.get('vpn-group-search');
  gSearch.value = 'Anthropic';
  gSearch.dispatchEvent('input');
  h.clock.advance(130);
  h.byId.get('vpn-btn-expand-all').click(); // expands ONLY Anthropic
  assert.equal(h.api.getState().expandedGroups['Anthropic · Claude'], true);
  assert.notEqual(h.api.getState().expandedGroups['OpenAI · ChatGPT'], true, 'Expand All must respect search filter');
  gSearch.value = 'no-such-group-xyz';
  gSearch.dispatchEvent('input');
  h.clock.advance(130);
  assert.ok(collectText(h.byId.get('vpn-groups-grid')).includes('no-such-group-xyz'));
  assert.equal(h.byId.get('vpn-btn-expand-all').disabled, true);
  gSearch.value = '';
  gSearch.dispatchEvent('input');
  h.clock.advance(130);

  // Non-admin: 6th Admin tab is completely hidden, and trying to switch to 'admin' auto-reverts to 'home'!
  assert.equal(h.adminTabBtn.hidden, true, 'Non-admin must hide 6th Admin top-level tab');
  assert.ok(h.adminSubtabs.every((b) => b.hidden === true), 'Non-admin must hide all 4 admin sub-tabs');
  h.api.switchTab('admin');
  assert.equal(h.api.getState().tab, 'home', 'Non-admin switchTab(admin) must cleanly revert to home');
  assert.equal(h.byId.get('vpn-panel-admin').hidden, true);

  // Settings tab is pure local settings (zero admin fetch); when is_admin flips true, 6th Admin tab reveals!
  h.api.switchTab('settings');
  assert.equal(adminFetchCount, 0);
  isAdminResp = true;
  h.clock.advance(5000);
  await flushMicrotasks();
  assert.equal(h.adminTabBtn.hidden, false, 'Admin must reveal 6th Admin top-level tab');
  assert.ok(h.adminSubtabs.every((b) => b.hidden === false), 'Admin must reveal all 4 admin sub-tabs');

  // Switching to dedicated 6th Admin tab fetches admin data & shows all 4 sub-tabs (nodes, transit, grants, templates).
  h.api.switchTab('admin');
  await flushMicrotasks();
  assert.equal(adminFetchCount, 1, 'Entering Admin tab must fetch admin data');
  assert.equal(h.byId.get('vpn-panel-admin').hidden, false);

  // 4th Admin sub-tab: Templates renders server-hosted template catalog cleanly out of Settings!
  h.api.switchAdminSubTab('templates');
  assert.equal(h.byId.get('vpn-panel-admin-templates').hidden, false);
  assert.ok(h.byId.get('vpn-templates-list').children.length >= 2, 'Admin Templates sub-tab must render template cards');

  // Transit Policy pill chips MUST survive re-renders / refreshes (ZERO raw checkboxes)!
  h.api.switchAdminSubTab('transit');
  assert.equal(
    findElements(h.byId.get('vpn-transit-entries-box'), (el) => el.tagName === 'INPUT' && el.type === 'checkbox').length,
    0,
    'Transit entries must render zero raw checkboxes',
  );
  assert.equal(
    findElements(h.byId.get('vpn-transit-protos-box'), (el) => el.tagName === 'INPUT' && el.type === 'checkbox').length,
    0,
    'Transit protocols must render zero raw checkboxes',
  );
  const entryChip = findElements(h.byId.get('vpn-transit-entries-box'), (el) => el.classList.contains('vpn-pick-chip'))[0];
  entryChip.click();
  const protoChip = findElements(h.byId.get('vpn-transit-protos-box'), (el) => el.classList.contains('vpn-pick-chip'))[0];
  protoChip.click();
  // Trigger a refresh + re-render of Transit subtab.
  h.clock.advance(5000);
  await flushMicrotasks();
  h.api.switchAdminSubTab('transit');
  const entryChipAfter = findElements(h.byId.get('vpn-transit-entries-box'), (el) => el.classList.contains('vpn-pick-chip'))[0];
  const protoChipAfter = findElements(h.byId.get('vpn-transit-protos-box'), (el) => el.classList.contains('vpn-pick-chip'))[0];
  assert.equal(entryChipAfter.getAttribute('aria-checked'), 'true', 'Transit entry pill chip must survive re-render');
  assert.equal(protoChipAfter.getAttribute('aria-checked'), 'true', 'Transit protocol pill chip must survive re-render');

  // Admin Grants: zero raw checkboxes on cards/drawer; toggling allow_direct_exit via iOS switch and saving MUST preserve exact `traffic_quota_bytes` & `expires_at_ms`!
  h.api.switchAdminSubTab('grants');
  assert.equal(
    findElements(h.byId.get('vpn-admin-grants-list'), (el) => el.tagName === 'INPUT' && el.type === 'checkbox').length,
    0,
    'Account Grants cards must contain zero raw checkboxes',
  );
  h.api.openAdminGrantDrawer('u2');
  assert.equal(h.byId.get('vpn-grant-drawer').hidden, false, 'Grant drawer must open for non-admin member');
  assert.equal(
    findElements(h.byId.get('vpn-grant-drawer-body'), (el) => el.tagName === 'INPUT' && el.type === 'checkbox').length,
    0,
    'Account Grants drawer must contain zero raw checkboxes',
  );
  const directSw = findElements(h.byId.get('vpn-grant-drawer-body'), (el) => el.dataset.vpnGrantDirectSwitch === '1')[0];
  assert.ok(directSw, 'Allow Direct Exit must render as an Apple-native iOS switch');
  directSw.click();
  await h.api.saveAdminGrant('u2');
  await flushMicrotasks();
  assert.ok(grantUpdatePayload, 'cmd_vpn_admin_grant_update must be called');
  assert.equal(grantUpdatePayload.update.allow_direct_exit, true);
  assert.equal(grantUpdatePayload.update.traffic_quota_bytes, 500_000_000, 'Exact traffic_quota_bytes must be preserved without lossy GB rounding');
  assert.equal(grantUpdatePayload.update.expires_at_ms, 1_790_000_123_456, 'Exact expires_at_ms must be preserved without dateInputToMs rewrite');
  assert.equal(grantUpdatePayload.update.traffic_reset_day, 15);
  assert.equal(grantUpdatePayload.update.speed_limit_mbps, 150);

  // Admin flips false while currently on Admin tab -> auto-switches cleanly back to Home!
  isAdminResp = false;
  h.clock.advance(5000);
  await flushMicrotasks();
  assert.equal(h.api.getState().tab, 'home', 'Admin flipping false while on Admin tab must auto-switch cleanly to home');
  assert.equal(h.adminTabBtn.hidden, true);
  assert.equal(h.byId.get('vpn-panel-admin').hidden, true);
  assert.equal(h.byId.get('vpn-panel-home').hidden, false);

  // Guest / identityReset MUST clear timers, account DOM, admin visibility, and reset tab ARIA to Home!
  h.bumpAuthEpoch();
  h.setMode('guest');
  for (const fn of h.storeListeners.identityReset) fn();
  for (const fn of h.storeListeners.auth) fn();
  assert.equal(h.clock.activeCount(), 0, 'identityReset must clear all timers');
  assert.equal(h.byId.get('vpn-invited-gate').hidden, false, 'guest mode via appMode() must show invited gate');
  assert.equal(h.byId.get('vpn-content').hidden, true);
  assert.equal(h.adminTabBtn.hidden, true);
  assert.ok(h.adminSubtabs.every((b) => b.hidden === true));
  assert.equal(h.byId.get('vpn-groups-grid').children.length, 0);
  assert.equal(h.byId.get('vpn-admin-grants-list').children.length, 0);
  assert.equal(h.subtabs[0].getAttribute('aria-selected'), 'true', 'Auth reset must restore Home tab ARIA');
  assert.equal(h.byId.get('vpn-panel-home').hidden, false);
  assert.equal(h.byId.get('vpn-panel-settings').hidden, true);
  assert.equal(h.byId.get('vpn-panel-admin').hidden, true);
}

async function checkHomeBentoSparklineCopyEnvAndConnectionsBreakdown() {
  let pollStep = 0;
  let vpnRunning = true;
  let includeEntryLoads = true;

  const h = createHarness({
    platform: 'Win32',
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
    invoke: async (cmd) => {
      if (cmd === 'cmd_vpn_topology') {
        return defaultTopology({
          client_region_code: 'CN',
          entries: [
            { node_id: 'en1', name: 'po0-gz', region: 'CN', online: true, endpoints: [{ protocol: 'vless_reality', port: 443 }] },
            { node_id: 'en2', name: 'po1-sh', region: 'CN', online: true, endpoints: [{ protocol: 'hysteria2', port: 8443 }] },
          ],
        });
      }
      if (cmd === 'cmd_vpn_status') {
        pollStep += 1;
        return defaultStatus({
          running: vpnRunning,
          gateway_mode: vpnRunning ? 'proxy' : 'off',
          client_region: 'CN',
          bytes_tx: pollStep * 100_000,
          bytes_rx: pollStep * 500_000,
          tx_bps: vpnRunning ? pollStep * 10_240 : 0,
          rx_bps: vpnRunning ? pollStep * 51_200 : 0,
          entry_loads: includeEntryLoads
            ? [
                { entry_id: 'en1', entry_name: 'po0-gz', protocol: 'vless_reality', rtt_ms: 19, healthy: true, active_interactive: 6, active_bulk: 1, active_udp: 2, total_flows: 120 },
                { entry_id: 'en2', entry_name: 'po1-sh', protocol: 'hysteria2', rtt_ms: 28, healthy: true, active_interactive: 1, active_bulk: 5, active_udp: 0, total_flows: 64 },
              ]
            : [],
          active_paths: [
            {
              group: '🚀 节点选择',
              target: 'jp-01',
              exit_node_id: 'e1',
              entry_node_id: 'en1',
              entry_name: 'po0-gz',
              transport: 'vless_reality',
              traffic_class: 'interactive',
              active_flows: 6,
              rtt_ms: 42,
              healthy: true,
            },
          ],
        });
      }
      if (cmd === 'cmd_vpn_apply') {
        return defaultStatus({
          running: vpnRunning,
          gateway_mode: vpnRunning ? 'proxy' : 'off',
          allow_lan: payload && payload.req && typeof payload.req.allow_lan === 'boolean' ? payload.req.allow_lan : false,
          bytes_tx: pollStep * 100_000,
          bytes_rx: pollStep * 500_000,
          tx_bps: vpnRunning ? pollStep * 10_240 : 0,
          rx_bps: vpnRunning ? pollStep * 51_200 : 0,
        });
      }
      if (cmd === 'cmd_vpn_template_get') return sampleServerXboardTemplate('deadbeef1234');
      return {};
    },
  });

  h.setView('vpn');
  await flushMicrotasks();

  // Card 1: Allow LAN quick toggle stays synced with Settings checkbox & Copy Proxy Env copies Windows syntax.
  const lanQuick = h.byId.get('vpn-allow-lan-quick');
  lanQuick.checked = true;
  lanQuick.dispatchEvent('change');
  assert.equal(h.api.getDraft().allow_lan, true);
  assert.equal(h.byId.get('vpn-allow-lan').checked, true);

  h.byId.get('vpn-btn-copy-env').click();
  await flushMicrotasks();
  assert.equal(h.copiedTexts.length, 1);
  assert.ok(h.copiedTexts[0].includes('$env:HTTP_PROXY="http://127.0.0.1:7890"'));
  assert.equal(h.byId.get('vpn-btn-copy-env').classList.contains('is-copied'), true);
  h.clock.advance(2000);
  assert.equal(h.byId.get('vpn-btn-copy-env').classList.contains('is-copied'), false);

  // Card 2: Sparkline updates ONLY on daemon status snapshots (zero timers/RAF), caps at 30 samples, clears when VPN OFF.
  assert.equal(h.api.getState().speedHistory.length, 2);
  assert.ok(h.byId.get('vpn-stat-up-speed').textContent.includes('KB/s'));
  assert.ok(h.byId.get('vpn-stat-down-speed').textContent.includes('KB/s'));
  assert.ok((h.byId.get('vpn-spark-rx-line').getAttribute('d') || '').startsWith('M '));

  // Hidden document MUST NOT append sparkline samples!
  const beforeHiddenLen = h.api.getState().speedHistory.length;
  h.doc.hidden = true;
  h.doc.dispatch('visibilitychange');
  h.clock.advance(20_000);
  await flushMicrotasks();
  assert.equal(h.api.getState().speedHistory.length, beforeHiddenLen, 'Hidden window must not sample or poll sparkline');

  // Visible again -> poll 32 times -> capped strictly at 30 samples.
  h.doc.hidden = false;
  h.doc.dispatch('visibilitychange');
  await flushMicrotasks();
  for (let i = 0; i < 32; i++) {
    h.clock.advance(5000);
    await flushMicrotasks();
  }
  assert.equal(h.api.getState().speedHistory.length, 30, 'Sparkline history must cap at 30 samples');

  // Ordinary (non-admin) users MUST NOT see entry node names or Multi-Entry Load Balancing on Home or Connections!
  assert.equal(h.byId.get('vpn-client-zone-chip'), undefined, 'Removed top-left zone chip must not exist on Home');
  assert.equal(h.byId.get('vpn-stat-path'), undefined, 'Removed top-left path summary must not exist on Home');
  assert.equal(h.byId.get('vpn-home-entry-loads').hidden, true, 'Non-admin Home must hide #vpn-home-entry-loads');
  assert.equal(h.byId.get('vpn-home-entry-loads').children.length, 0, 'Non-admin Home must not render entry load items');
  assert.ok(!collectText(h.byId.get('vpn-home-quick-node')).includes('po0-gz'), 'Non-admin Home selectors must never leak entry node name');

  // Runtime rows + clickable Routing Template pill jumping to Proxies.
  assert.equal(h.byId.get('vpn-info-listen').textContent, '127.0.0.1:7890');
  assert.ok(h.byId.get('vpn-info-tpl-link').textContent.includes('Smart Groups'));
  assert.ok(collectText(h.byId.get('vpn-info-policy-pills')).includes('IPv6'));
  h.byId.get('vpn-info-tpl-link').click();
  assert.equal(h.api.getState().tab, 'proxies', 'Clicking Network Info template pill must jump to Proxies');
  assert.equal(h.byId.get('vpn-proxies-tpl-sha').hidden, false);
  assert.equal(h.byId.get('vpn-proxies-tpl-sha').textContent, '#deadbeef');

  // Connections tab (non-admin): Multi-Entry Load Balancing card strictly hidden; Active Exit Paths hides entry infra while preserving traffic_class & active_flows!
  h.api.switchTab('connections');
  assert.equal(h.byId.get('vpn-conn-entries-card').hidden, true, 'Non-admin Connections must hide Multi-Entry Load Balancing card');
  assert.equal(h.byId.get('vpn-conn-entry-loads').children.length, 0, 'Non-admin Connections must not populate entry load DOM');
  const connPathsText = collectText(h.byId.get('vpn-connections-list'));
  assert.ok(!connPathsText.includes('po0-gz') && !connPathsText.includes('po1-sh'), 'Non-admin Active Exit Paths must not leak internal entry node names');
  assert.ok(connPathsText.includes('Interactive'), 'Active path must show traffic_class badge');
  assert.ok(connPathsText.includes('6 flows'), 'Active path must show active_flows badge');

  // Return to Home and test VPN turning OFF -> sparkline clears cleanly!
  h.api.switchTab('home');
  includeEntryLoads = false;
  vpnRunning = false;
  h.clock.advance(5000);
  await flushMicrotasks();
  assert.equal(h.api.getState().speedHistory.length, 0, 'Sparkline history must clear when VPN is OFF');
  assert.equal(h.byId.get('vpn-spark-rx-line').getAttribute('d'), '');
  assert.equal(h.byId.get('vpn-spark-tx-line').getAttribute('d'), '');

  h.setView('overview');
  assert.equal(h.clock.activeCount(), 0, 'Leaving view must clear all timers');
}

async function checkLocalStatusFallbackWhenTopologyRejects() {
  const h = createHarness({
    initialView: 'vpn',
    invoke: async (cmd) => {
      if (cmd === 'cmd_vpn_topology') {
        throw new Error('no desktop user JWT for target server');
      }
      if (cmd === 'cmd_vpn_status') {
        return defaultStatus({
          system_proxy_enabled: false,
          template_preset: 'full',
          active_paths: [],
          groups: {
            mesh_exit_nodes: [
              { node_id: 'hk1', name: 'hyonix-hk-e2e', overlay_ip: '100.65.0.1', online: true },
              { node_id: 'jp1', name: 'hyonix-tokyo-e2e', overlay_ip: '100.65.0.2', online: true },
            ],
            groups: [
              {
                name: '🚀 节点选择',
                type: 'select',
                selected: '📍 hyonix-tokyo-e2e',
                members: [
                  { name: '♻️ 自动选择', rtt_ms: null, error: null },
                  { name: '📍 hyonix-hk-e2e', rtt_ms: 88, error: null },
                  { name: '📍 hyonix-tokyo-e2e', rtt_ms: 52, error: null },
                ],
              },
              {
                name: 'Tokyo Japan',
                type: 'select',
                selected: '📍 hyonix-tokyo-e2e',
                members: [{ name: '📍 hyonix-tokyo-e2e', rtt_ms: 52, error: null }],
              },
            ],
          },
        });
      }
      return {};
    },
  });

  h.doc.dispatch('meshharbor:view', 'vpn');
  await flushMicrotasks();

  assert.equal(h.byId.get('vpn-error').hidden, true, 'Fallback status load with topology_loaded=true must not display error banner');
  assert.ok(h.api.getState().topologyLoadError, 'Separate topologyLoadError should still be tracked in state');
  assert.ok(h.adminSubtabs.every((b) => b.hidden === true));

  // Switch to Proxies tab -> renders fallback daemon exits!
  h.api.switchTab('proxies');
  const grid = h.byId.get('vpn-groups-grid');
  assert.ok(grid.children.length > 0);
  const allText = collectText(grid);
  assert.ok(allText.includes('📍 hyonix-hk-e2e'));
  assert.ok(allText.includes('📍 hyonix-tokyo-e2e'));
  assert.ok(!allText.includes('No visible exits granted for this account.'));

  h.setView('devices');
  assert.equal(h.clock.activeCount(), 0);
}

async function checkCodexP1P2FixesAndMihomoLiveConnections() {
  // 1. P1-1 idle total_flows DOM bar = 0%, P1-2 realtime_udp badge + is-udp class,
  //    P2-4 live listen_addr port priority in copyProxyEnv, P2-10 header Refresh preserves dirty drafts,
  //    P2-11 hidden SVG teardown defers clearing until next visible Home render,
  //    Mihomo Core badge + TLS Fallback pill + Settings Sync Core + Live Connections Close / Close All!
  let isAdminResp = true;
  let vpnRunning = true;
  let coreInstalled = false;
  let coreVersion = null;
  let liveConns = [
    {
      id: 'conn-1',
      host: 'claude.ai',
      dst_ip: '160.79.104.10',
      dst_port: 443,
      network: 'tcp',
      rule: 'DOMAIN-SUFFIX',
      rule_payload: 'claude.ai',
      chains: ['Anthropic · Claude', '📍 jp-01'],
      upload: 2048,
      download: 16384,
      start: '2026-12-16T01:00:00Z',
      process: 'chrome',
    },
    {
      id: 'conn-2',
      host: '',
      dst_ip: '1.1.1.1',
      dst_port: 53,
      network: 'udp',
      rule: 'MATCH',
      rule_payload: '',
      chains: ['🐟 漏网之鱼', '📍 hk-01'],
      upload: 128,
      download: 256,
      start: '2026-12-16T01:00:02Z',
      process: 'systemd-resolved',
    },
  ];
  let closeCalls = [];
  let syncCoreCalls = 0;
  let adminNodeSaveDef = null;
  let adminGrantSaveDef = null;
  let transitSaveDef = null;
  let statusFetchCount = 0;

  const h = createHarness({
    i18n: i18nMod,
    invoke: async (cmd, payload) => {
      if (cmd === 'cmd_vpn_topology') {
        return defaultTopology({ is_admin: isAdminResp });
      }
      if (cmd === 'cmd_vpn_status') {
        statusFetchCount += 1;
        return defaultStatus({
          running: vpnRunning,
          gateway_mode: vpnRunning ? 'proxy' : 'off',
          listen_addr: vpnRunning ? '127.0.0.1:7890' : null,
          tx_bps: vpnRunning ? 4096 : 0,
          rx_bps: vpnRunning ? 16384 : 0,
          core_engine: 'mihomo-itachi',
          core_version: coreVersion,
          core_installed: coreInstalled,
          tls_fallback_enabled: false,
          entry_loads: [
            {
              entry_id: 'en1',
              entry_name: 'po0-gz',
              protocol: 'vless_reality',
              rtt_ms: 19,
              healthy: true,
              active_interactive: 0,
              active_bulk: 0,
              active_udp: 0,
              total_flows: 99,
            },
          ],
          active_paths: [
            {
              group: '🚀 节点选择',
              target: 'jp-01',
              exit_node_id: 'e1',
              entry_node_id: 'en1',
              entry_name: 'po0-gz',
              transport: 'hysteria2',
              traffic_class: 'realtime_udp',
              active_flows: 3,
              rtt_ms: 31,
              healthy: true,
            },
          ],
          live_connections: liveConns.slice(),
        });
      }
      if (cmd === 'cmd_vpn_template_get') return sampleServerXboardTemplate();
      if (cmd === 'cmd_vpn_sync_core') {
        syncCoreCalls += 1;
        coreInstalled = true;
        coreVersion = 'v1.19.32 · itachi-tls-fallback';
        return defaultStatus({
          running: vpnRunning,
          gateway_mode: vpnRunning ? 'proxy' : 'off',
          core_engine: 'mihomo-itachi',
          core_version: coreVersion,
          core_installed: true,
          tls_fallback_enabled: true,
          live_connections: liveConns.slice(),
        });
      }
      if (cmd === 'cmd_vpn_close_connections') {
        closeCalls.push(payload);
        if (payload && payload.connectionId) {
          liveConns = liveConns.filter((c) => c.id !== payload.connectionId);
        } else {
          liveConns = [];
        }
        return defaultStatus({
          running: vpnRunning,
          gateway_mode: vpnRunning ? 'proxy' : 'off',
          core_engine: 'mihomo-itachi',
          core_version: coreVersion,
          core_installed: coreInstalled,
          live_connections: liveConns.slice(),
        });
      }
      if (cmd === 'cmd_vpn_admin_nodes') {
        return {
          nodes: [
            { node_id: 'e1', name: 'jp-01', overlay_ip: '100.64.0.10', online: true, vpn_role: 'exit', vpn_region: 'JP', vpn_region_label: '🇯🇵 日本', enabled_protocols: ['vless_reality'], vpn_endpoints: [] },
            { node_id: 'en1', name: 'po0-gz', overlay_ip: '100.64.0.20', online: true, vpn_role: 'entry', enabled_protocols: ['hysteria2'], vpn_endpoints: [] },
          ],
        };
      }
      if (cmd === 'cmd_vpn_admin_grants') {
        return {
          members: [
            { user_id: 'u2', display_name: 'Alice', is_admin: false, credential_rev: 2, allowed_exit_node_ids: ['e1'], allowed_entry_node_ids: ['en1'], allow_direct_exit: false },
          ],
        };
      }
      if (cmd === 'cmd_vpn_admin_transit_list') return { policies: [{ id: 'pol-1', mode: 'pin_chain', target_exit_node_id: 'e1', target_user_id: null }] };
      if (cmd === 'cmd_vpn_admin_node_update') {
        if (adminNodeSaveDef) return adminNodeSaveDef.promise;
        return {};
      }
      if (cmd === 'cmd_vpn_admin_grant_update') {
        if (adminGrantSaveDef) return adminGrantSaveDef.promise;
        return { credential_rev: 3 };
      }
      if (cmd === 'cmd_vpn_admin_transit_upsert') {
        if (transitSaveDef) return transitSaveDef.promise;
        return { policies: payload.policy && payload.policy.delete ? [] : [{ id: 'pol-2', mode: payload.policy.mode }] };
      }
      return {};
    },
  });

  h.setView('vpn');
  await flushMicrotasks();

  // Core badge before download + TLS Fallback pill active for Smart Groups.
  assert.equal(h.byId.get('vpn-info-core').textContent, 'Mihomo (download on start)');
  assert.equal(h.byId.get('vpn-info-tls-fallback').hidden, false, 'Smart Groups must show TLS Fallback pill');
  assert.ok(h.byId.get('vpn-info-tls-fallback').textContent.includes('漏网之鱼'));

  // Home keeps #vpn-home-entry-loads hidden cleanly; P1-1 idle 0% bar verified in Admin Connections view below!
  assert.equal(h.byId.get('vpn-home-entry-loads').hidden, true);
  assert.equal(h.byId.get('vpn-home-entry-loads').children.length, 0);

  // Settings tab: Check / Update Core invokes cmd_vpn_sync_core and updates core badge everywhere!
  h.api.switchTab('settings');
  assert.equal(h.byId.get('vpn-settings-core-val').textContent, 'Mihomo (download on start)');
  h.byId.get('vpn-btn-sync-core').click();
  await flushMicrotasks();
  assert.equal(syncCoreCalls, 1);
  assert.equal(h.byId.get('vpn-settings-core-val').textContent, 'Mihomo v1.19.32 · itachi-tls-fallback');
  h.api.switchTab('home');
  assert.equal(h.byId.get('vpn-info-core').textContent, 'Mihomo v1.19.32 · itachi');
  assert.equal(h.byId.get('vpn-info-core').title, 'Mihomo v1.19.32 · itachi-tls-fallback');

  // P2-4: copyProxyEnv prefers LIVE localStatus.listen_addr port (7890) over unsaved draft port (9999),
  //       and falls back to draft port (9999) when VPN is stopped!
  const portEl = h.byId.get('vpn-listen-port');
  portEl.value = '9999';
  portEl.dispatchEvent('input');
  assert.equal(h.api.getDraft().listen_port, 9999);
  await h.api.copyProxyEnv();
  assert.ok(h.copiedTexts[h.copiedTexts.length - 1].includes('127.0.0.1:7890'), 'P2-4: live running listen_addr port must take precedence over unsaved draft port');

  // P2-10: Clicking header Refresh (#vpn-btn-refresh) MUST NOT overwrite dirty local drafts!
  const ruleDirtyEl = h.byId.get('vpn-rule-input');
  ruleDirtyEl.value = 'DOMAIN,keep-dirty.example.com,DIRECT';
  h.byId.get('vpn-rule-add').click();
  assert.deepEqual(h.api.getDraft().custom_rules, ['DOMAIN,keep-dirty.example.com,DIRECT']);
  assert.equal(h.api.getDraft().dirty, true);
  h.byId.get('vpn-btn-refresh').click();
  await flushMicrotasks();
  assert.deepEqual(h.api.getDraft().custom_rules, ['DOMAIN,keep-dirty.example.com,DIRECT'], 'P2-10: header Refresh must preserve dirty custom_rules draft');

  // When VPN is stopped, copyProxyEnv falls back to saved/draft port (9999).
  portEl.value = '9999';
  portEl.dispatchEvent('input');
  vpnRunning = false;
  await h.api.refreshLive(false);
  await flushMicrotasks();
  await h.api.copyProxyEnv();
  assert.ok(h.copiedTexts[h.copiedTexts.length - 1].includes('127.0.0.1:9999'), 'P2-4: stopped VPN must fall back to draft port');
  vpnRunning = true;
  await h.api.refreshLive(true);
  await flushMicrotasks();

  // Connections tab: P1-2 realtime_udp badge + Live Connections table + Search + Close + Close All!
  h.api.switchTab('connections');
  const tcBadges = findElements(h.byId.get('vpn-connections-list'), (el) => el.classList.contains('vpn-tc-badge'));
  assert.equal(tcBadges.length, 1);
  assert.equal(tcBadges[0].textContent, 'UDP', 'P1-2: realtime_udp must render localized UDP label');
  assert.equal(tcBadges[0].classList.contains('is-udp'), true, 'P1-2: realtime_udp must carry is-udp class');

  const connEntriesText = collectText(h.byId.get('vpn-conn-entry-loads'));
  assert.ok(connEntriesText.includes('99 total'), 'P1-1: cumulative total_flows rendered as secondary badge');
  const connLoadFills = findElements(h.byId.get('vpn-conn-entry-loads'), (el) => el.classList.contains('vpn-load-fill'));
  assert.equal(connLoadFills[0].style.width, '0%', 'P1-1: Connections tab idle entry bar must be 0%');

  // Live connections table renders both connections cleanly.
  assert.equal(h.byId.get('vpn-live-conns-count').textContent, '2');
  assert.equal(h.byId.get('vpn-live-conns-empty').hidden, true);
  assert.equal(h.byId.get('vpn-btn-close-all-conns').disabled, false);
  const liveTableText = collectText(h.byId.get('vpn-live-conns-list'));
  assert.ok(liveTableText.includes('claude.ai:443') && liveTableText.includes('DOMAIN-SUFFIX · claude.ai') && liveTableText.includes('chrome'));
  assert.ok(liveTableText.includes('1.1.1.1:53') && liveTableText.includes('🐟 漏网之鱼 → 📍 hk-01'));

  // Filter live connections via #vpn-conn-search.
  const connSearch = h.byId.get('vpn-conn-search');
  connSearch.value = 'claude';
  connSearch.dispatchEvent('input');
  let closeRowBtns = findElements(h.byId.get('vpn-live-conns-list'), (el) => el.classList.contains('vpn-conn-close-btn'));
  assert.equal(closeRowBtns.length, 1, 'Search filter must narrow visible live connections');

  // Per-row Close calls cmd_vpn_close_connections with exact connectionId!
  closeRowBtns[0].click();
  await flushMicrotasks();
  assert.equal(closeCalls.length, 1);
  assert.equal(closeCalls[0].connectionId, 'conn-1');
  connSearch.value = '';
  connSearch.dispatchEvent('input');
  assert.equal(h.byId.get('vpn-live-conns-count').textContent, '1');

  // Header Close All calls cmd_vpn_close_connections with { connectionId: null } and renders empty state!
  h.byId.get('vpn-btn-close-all-conns').click();
  await flushMicrotasks();
  assert.equal(closeCalls.length, 2);
  assert.equal(closeCalls[1].connectionId, null);
  assert.equal(h.byId.get('vpn-live-conns-count').textContent, '0');
  assert.equal(h.byId.get('vpn-live-conns-empty').hidden, false);
  assert.equal(h.byId.get('vpn-btn-close-all-conns').disabled, true);

  // P2-2 + P2-3: Admin saves resume polling AND never clobber concurrent edits!
  h.api.switchTab('admin');
  await flushMicrotasks();

  // P2-3 on adminNodeDrafts: click compact Master card to open slide-over drawer, then verify concurrent edit keeps dirty=true!
  const masterCards = findElements(h.byId.get('vpn-admin-nodes-list'), (el) => el.classList.contains('vpn-admin-node-item'));
  assert.ok(masterCards.length >= 1, 'Admin Nodes master list must render compact clickable cards');
  masterCards[0].click();
  assert.equal(h.byId.get('vpn-admin-node-drawer').hidden, false, 'Clicking master node card must open detail drawer');
  const hostInputs = findElements(h.byId.get('vpn-admin-drawer-body'), (el) => el.tagName === 'INPUT' && el.placeholder === 'jp1.example.com');
  hostInputs[0].value = 'v1.example.com';
  hostInputs[0].dispatchEvent('input');
  adminNodeSaveDef = makeDeferred();
  const nodeSaveP = h.api.saveAdminNode('e1');
  await flushMicrotasks();
  hostInputs[0].value = 'v2.example.com';
  hostInputs[0].dispatchEvent('input');
  adminNodeSaveDef.resolve({});
  adminNodeSaveDef = null;
  await nodeSaveP;
  await flushMicrotasks();
  assert.equal(h.api.getState().adminNodeDrafts.e1.dirty, true, 'P2-3: concurrent adminNode edit must stay dirty');
  assert.equal(h.api.getState().adminNodeDrafts.e1.vpn_public_host, 'v2.example.com', 'P2-3: concurrent adminNode edit must not be clobbered');
  h.api.getState().adminNodeDrafts.e1.dirty = false;
  h.api.closeAdminNodeDrawer(true);

  // P2-3 + P2-2 on adminGrantDrafts: concurrent edit stays dirty AND polling resumes!
  h.api.switchAdminSubTab('grants');
  h.api.openAdminGrantDrawer('u2');
  const directSw1 = findElements(h.byId.get('vpn-grant-drawer-body'), (el) => el.dataset.vpnGrantDirectSwitch === '1')[0];
  assert.ok(directSw1);
  directSw1.click();
  adminGrantSaveDef = makeDeferred();
  const grantSaveP = h.api.saveAdminGrant('u2');
  await flushMicrotasks();
  // Concurrent edit while save is in flight!
  const directSw2 = findElements(h.byId.get('vpn-grant-drawer-body'), (el) => el.dataset.vpnGrantDirectSwitch === '1')[0];
  directSw2.click();
  adminGrantSaveDef.resolve({ credential_rev: 4 });
  adminGrantSaveDef = null;
  await grantSaveP;
  await flushMicrotasks();
  assert.equal(h.api.getState().adminGrantDrafts.u2.dirty, true, 'P2-3: concurrent adminGrant edit must stay dirty');
  assert.equal(h.api.hasActiveTimer(), true, 'P2-2: polling must resume after saveAdminGrant');
  const beforeGrantPoll = statusFetchCount;
  h.clock.advance(5000);
  await flushMicrotasks();
  assert.ok(statusFetchCount > beforeGrantPoll, 'P2-2: 5s poll must fire after saveAdminGrant');
  h.api.getState().adminGrantDrafts.u2.dirty = false;
  h.api.closeAdminGrantDrawer();

  // P2-3 + P2-2 on transitFormDraft: concurrent edit survives saveTransitPolicy AND polling resumes after save & delete!
  h.api.switchAdminSubTab('transit');
  const modeSel = h.byId.get('vpn-transit-mode');
  modeSel.value = 'pin_chain';
  modeSel.dispatchEvent('change');
  transitSaveDef = makeDeferred();
  const transitSaveP = h.api.saveTransitPolicy();
  await flushMicrotasks();
  // Concurrent edit while saveTransitPolicy is in flight!
  modeSel.value = 'direct_only';
  modeSel.dispatchEvent('change');
  transitSaveDef.resolve({ policies: [{ id: 'pol-new', mode: 'pin_chain' }] });
  transitSaveDef = null;
  await transitSaveP;
  await flushMicrotasks();
  assert.equal(h.api.getState().transitFormDraft.mode, 'direct_only', 'P2-3: concurrent transitForm edit must not be reset by in-flight save');
  assert.equal(h.api.hasActiveTimer(), true, 'P2-2: polling must resume after saveTransitPolicy');

  const beforeDelPoll = statusFetchCount;
  await h.api.deleteTransitPolicy({ id: 'pol-new', mode: 'pin_chain' });
  await flushMicrotasks();
  assert.equal(h.api.hasActiveTimer(), true, 'P2-2: polling must resume after deleteTransitPolicy');
  h.clock.advance(5000);
  await flushMicrotasks();
  assert.ok(statusFetchCount > beforeDelPoll, 'P2-2: 5s poll must fire after deleteTransitPolicy');

  // P2-1: Dirty transitFormDraft lease MUST clear cleanly when admin is revoked!
  assert.equal(h.api.hasDirtyDrafts(), true);
  isAdminResp = false;
  h.clock.advance(5000);
  await flushMicrotasks();
  assert.equal(h.api.getState().transitFormDraft.mode, 'auto', 'P2-1: transitFormDraft must reset on admin revoke');
  assert.equal(h.api.hasDirtyDrafts(), false, 'P2-1: dirty lease must clear on admin revoke');
  assert.equal(h.leaseEvents[h.leaseEvents.length - 1].kind, 'vpn_draft_dirty');
  assert.equal(h.leaseEvents[h.leaseEvents.length - 1].active, false, 'P2-1: vpn_draft_dirty lease must be released');

  // P2-11: Hidden SVG teardown defers clearing until next visible Home render!
  assert.equal(h.api.getState().tab, 'home');
  assert.ok((h.byId.get('vpn-spark-rx-line').getAttribute('d') || '').startsWith('M '), 'Sparkline path populated on Home');
  const rxLineEl = h.byId.get('vpn-spark-rx-line');
  const beforeResetAttrWrites = rxLineEl.setAttrCount;
  h.doc.hidden = true;
  h.doc.dispatch('visibilitychange');
  h.bumpAuthEpoch();
  h.setMode('guest');
  for (const fn of h.storeListeners.identityReset) fn();
  for (const fn of h.storeListeners.auth) fn();
  assert.equal(rxLineEl.setAttrCount, beforeResetAttrWrites, 'P2-11: hidden identityReset must NOT mutate SVG d attributes');
  assert.equal(h.api.getState().sparklineNeedsClear, true, 'P2-11: clearing must be deferred');
  // Next visible Home render clears the stale SVG path cleanly!
  vpnRunning = false;
  h.setMode('signedIn');
  h.doc.hidden = false;
  h.doc.dispatch('visibilitychange');
  await flushMicrotasks();
  assert.equal(rxLineEl.getAttribute('d'), '', 'P2-11: next visible Home render must clear deferred SVG path');
  assert.equal(h.api.getState().sparklineNeedsClear, false);

  h.setView('overview');
  assert.equal(h.clock.activeCount(), 0);
}

async function checkTemplateSyncVsPresetSwitchUnifiedSeq() {
  // P1-7: Unifying templateSyncSeq + templateSwitchSeq into st.templateOpSeq prevents
  // a slow syncServerTemplates('xboard') from overwriting a newer onTemplatePresetSelected('none')!
  const templatesDef = makeDeferred();
  const applyReqs = [];

  const h = createHarness({
    i18n: i18nMod,
    invoke: async (cmd, payload) => {
      if (cmd === 'cmd_vpn_topology') return defaultTopology();
      if (cmd === 'cmd_vpn_status') return defaultStatus({ template_preset: 'xboard' });
      if (cmd === 'cmd_vpn_templates') return templatesDef.promise;
      if (cmd === 'cmd_vpn_template_get') return sampleServerXboardTemplate('sha-sync-1');
      if (cmd === 'cmd_vpn_apply') {
        applyReqs.push(payload.req);
        return defaultStatus({ template_preset: payload.req.template_preset });
      }
      return {};
    },
  });

  h.setView('vpn');
  await flushMicrotasks();

  // Start Sync on 'xboard' (pauses on cmd_vpn_templates)...
  const syncP = h.api.syncServerTemplates();
  await flushMicrotasks();

  // ...meanwhile user switches preset to 'none' (Single)!
  await h.api.onTemplatePresetSelected('none');
  await flushMicrotasks();

  // Now the older cmd_vpn_templates resolves -> stale Sync MUST bail out and NEVER call cmd_vpn_apply('xboard')!
  templatesDef.resolve({
    templates: [{ id: 'xboard', name: 'XBoard', group_count: 5, rule_count: 5, sha256: 'sha-sync-2' }],
  });
  await syncP;
  await flushMicrotasks();

  assert.equal(applyReqs.length, 1, 'P1-7: stale syncServerTemplates must NOT invoke cmd_vpn_apply after newer preset switch');
  assert.equal(applyReqs[0].template_preset, 'none');
  assert.equal(h.api.getDraft().template_preset, 'none');

  h.setView('overview');
  assert.equal(h.clock.activeCount(), 0);
}

async function checkPlanAAdminCarrierQuotaEntryCardsCoreLabelAndHardExhausted() {
  const nodeUpdates = [];
  const calibrateCalls = [];
  let statusFetchCount = 0;
  let adminNodeSaveDef = null;
  let billedBytes = 420 * vpnMod.BYTES_PER_GB;
  const quotaBytes = 500 * vpnMod.BYTES_PER_GB;
  let softThrottled = true;
  let hardExhausted = false;

  const currentAdminNode = () => ({
    node_id: 'e1',
    name: 'jp-01',
    overlay_ip: '100.64.0.10',
    online: true,
    vpn_role: 'exit',
    vpn_region: 'JP',
    vpn_region_label: '🇯🇵 日本',
    vpn_public_host: 'jp1.example.com',
    vpn_flow_port: 18443,
    vpn_traffic_multiplier: 1.0,
    enabled_protocols: ['vless_reality'],
    vpn_endpoints: [{ protocol: 'vless_reality', port: 443 }],
    carrier_config: {
      priority: 65,
      cpu_cores: 2,
      memory_mb: 2048,
      max_bandwidth_mbps: 500,
      billing_mode: 'bidirectional_2x',
      monthly_quota_bytes: quotaBytes,
      quota_reset_day: 5,
      soft_limit_pct: 80,
      hard_limit_pct: 95,
      traffic_policy: 'all',
    },
    carrier_usage: {
      period_start_ms: 1700000000000,
      used_tx_bytes: 100 * vpnMod.BYTES_PER_GB,
      used_rx_bytes: 110 * vpnMod.BYTES_PER_GB,
      used_bytes_billed: billedBytes,
      calibrated_offset_bytes: 0,
      monthly_quota_bytes: quotaBytes,
      used_pct: (billedBytes / quotaBytes) * 100,
      soft_throttled: softThrottled,
      hard_exhausted: hardExhausted,
      days_remaining: 12,
    },
  });

  const h = createHarness({
    i18n: i18nMod,
    invoke: async (cmd, payload) => {
      if (cmd === 'cmd_vpn_topology') {
        return defaultTopology({
          is_admin: true,
          exits: [
            {
              node_id: 'e1',
              name: 'jp-01',
              region: 'JP',
              region_label: '🇯🇵 日本',
              online: true,
              schedule_hint: { hard_exhausted: true, soft_throttled: true },
            },
            {
              node_id: 'e2',
              name: 'sg-01',
              region: 'SG',
              region_label: '🇸🇬 新加坡',
              online: true,
              schedule_hint: { hard_exhausted: false, soft_throttled: false },
            },
          ],
          regions: [
            { region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['e1'], online_count: 1 },
            { region: 'SG', label: '🇸🇬 新加坡', exit_node_ids: ['e2'], online_count: 1 },
          ],
        });
      }
      if (cmd === 'cmd_vpn_status') {
        statusFetchCount += 1;
        return defaultStatus({
          running: true,
          gateway_mode: 'proxy',
          core_engine: 'mihomo-itachi',
          core_version: 'v1.19.32-agg-v3-discovery-dns (itachi-tls-fallback)',
          core_installed: true,
          groups: [
            {
              name: vpnMod.GROUP_NODE_SELECT,
              kind: 'select',
              selected: '📍 jp-01',
              members: [
                { name: '📍 jp-01', rtt_ms: 18 },
                { name: '📍 sg-01', rtt_ms: 25 },
              ],
            },
          ],
          entry_loads: [
            {
              entry_id: 'en1',
              entry_name: 'po0-gz',
              protocol: 'vless_reality',
              rtt_ms: 14,
              healthy: true,
              active_interactive: 9,
              active_bulk: 2,
              active_udp: 3,
              total_flows: 412,
            },
            {
              entry_id: 'en2',
              entry_name: 'tencent-sh',
              protocol: 'hysteria2',
              rtt_ms: 21,
              healthy: true,
              active_interactive: 0,
              active_bulk: 0,
              active_udp: 0,
              total_flows: 44,
            },
          ],
        });
      }
      if (cmd === 'cmd_vpn_template_get') return sampleServerXboardTemplate();
      if (cmd === 'cmd_vpn_admin_nodes') return { nodes: [currentAdminNode()] };
      if (cmd === 'cmd_vpn_admin_grants') return { members: [] };
      if (cmd === 'cmd_vpn_admin_transit_list') return { policies: [] };
      if (cmd === 'cmd_vpn_admin_node_update') {
        nodeUpdates.push(payload);
        if (adminNodeSaveDef) return adminNodeSaveDef.promise;
        return currentAdminNode();
      }
      if (cmd === 'cmd_vpn_admin_node_calibrate_quota') {
        calibrateCalls.push(payload);
        if (payload.reset) {
          billedBytes = 0;
          softThrottled = false;
          hardExhausted = false;
        } else if (typeof payload.usedBytesBilled === 'number') {
          billedBytes = payload.usedBytesBilled;
          softThrottled = billedBytes >= quotaBytes * 0.8;
          hardExhausted = billedBytes >= quotaBytes * 0.95;
        }
        return currentAdminNode();
      }
      return {};
    },
  });

  h.setView('vpn');
  await flushMicrotasks();

  // 1. Home Core Engine compact display + verbose title tooltip + Settings verbose display.
  assert.equal(h.byId.get('vpn-info-core').textContent, 'Mihomo v1.19.32 · itachi');
  assert.equal(h.byId.get('vpn-info-core').title, 'Mihomo v1.19.32-agg-v3-discovery-dns (itachi-tls-fallback)');
  h.api.switchTab('settings');
  assert.equal(h.byId.get('vpn-settings-core-val').textContent, 'Mihomo v1.19.32-agg-v3-discovery-dns (itachi-tls-fallback)');
  assert.equal(findElements(h.byId.get('vpn-panel-settings'), (el) => el.classList.contains('vpn-admin-cap-section')).length, 0);
  h.api.switchTab('home');
  assert.equal(findElements(h.byId.get('vpn-panel-home'), (el) => el.classList.contains('vpn-admin-cap-section')).length, 0);

  // 2. Home keeps #vpn-home-entry-loads strictly hidden; Admin Connections renders zone-grouped 2-row entry cards!
  assert.equal(h.byId.get('vpn-home-entry-loads').hidden, true);
  assert.equal(h.byId.get('vpn-home-entry-loads').children.length, 0);

  h.api.switchTab('connections');
  assert.equal(h.byId.get('vpn-conn-entries-card').hidden, false, 'Admin must see Multi-Entry Load Balancing on Connections');
  const connZoneGroups = findElements(h.byId.get('vpn-conn-entry-loads'), (el) => el.classList.contains('vpn-entry-zone-group'));
  assert.ok(connZoneGroups.length >= 1, 'Admin Connections must group entry loads by zone');
  const connItems = findElements(h.byId.get('vpn-conn-entry-loads'), (el) => el.classList.contains('vpn-entry-load-item'));
  assert.equal(connItems.length, 2);
  assert.equal(connItems[0].classList.contains('is-card'), true);
  assert.equal(connItems[0].children.length, 3, 'Connections entry card must render head + sub row + load track');
  assert.equal(connItems[0].children[0].classList.contains('vpn-entry-load-head'), true);
  assert.equal(connItems[0].children[1].classList.contains('vpn-entry-load-sub'), true);
  assert.equal(connItems[0].children[2].classList.contains('vpn-load-track'), true);
  // Head contains Entry Name + RTT only (stats moved cleanly to row 2 so name never clips to 1 char).
  assert.ok(collectText(connItems[0].children[0]).includes('po0-gz'));
  assert.ok(collectText(connItems[0].children[0]).includes('14 ms'));
  assert.equal(findElements(connItems[0].children[0], (el) => el.classList.contains('vpn-entry-load-stats')).length, 0);
  assert.ok(collectText(connItems[0].children[1]).includes('14 active') && collectText(connItems[0].children[1]).includes('412 total'));
  assert.ok(collectText(connItems[1].children[0]).includes('tencent-sh') && collectText(connItems[1].children[0]).includes('21 ms'));
  assert.ok(collectText(connItems[1].children[1]).includes('Ready') && collectText(connItems[1].children[1]).includes('44 total'));

  // 3. Proxies tab: hard_exhausted exit renders localized "Quota full" / "流量已满" tag instead of green RTT!
  h.api.switchTab('proxies');
  const nodeCards = findElements(h.byId.get('vpn-groups-grid'), (el) => el.classList.contains('clash-node-card'));
  const jpCard = nodeCards.find((el) => collectText(el).includes('📍 jp-01'));
  const sgCard = nodeCards.find((el) => collectText(el).includes('📍 sg-01'));
  assert.ok(jpCard && sgCard, 'Both jp-01 and sg-01 exit cards must render');
  assert.equal(jpCard.classList.contains('is-quota-full'), true);
  const jpQuotaTags = findElements(jpCard, (el) => el.classList.contains('clash-node-quota-full'));
  assert.equal(jpQuotaTags.length, 1);
  assert.equal(jpQuotaTags[0].textContent, 'Quota full');
  assert.equal(findElements(jpCard, (el) => el.classList.contains('clash-rtt-good')).length, 0, 'hard_exhausted exit must NOT show green RTT');
  assert.equal(sgCard.classList.contains('is-quota-full'), false);
  assert.equal(findElements(sgCard, (el) => el.classList.contains('clash-node-quota-full')).length, 0);
  assert.equal(findElements(sgCard, (el) => el.classList.contains('clash-rtt-good')).length, 1);

  // Switch to zh-CN and verify localized "流量已满" renders!
  i18nMod.setLang('zh-CN', { syncNative: false });
  h.doc.dispatch('meshharbor:lang');
  const jpCardZh = findElements(h.byId.get('vpn-groups-grid'), (el) => el.classList.contains('clash-node-card') && collectText(el).includes('📍 jp-01'))[0];
  assert.equal(findElements(jpCardZh, (el) => el.classList.contains('clash-node-quota-full'))[0].textContent, '流量已满');
  i18nMod.setLang('en', { syncNative: false });
  h.doc.dispatch('meshharbor:lang');

  // 4. Admin -> Nodes & Protocols: Compact Master-Detail list (ZERO inline form inputs!) -> Slide-Over Drawer with Capacity & Carrier Quota!
  h.api.switchTab('admin');
  await flushMicrotasks();
  const adminNodesList = h.byId.get('vpn-admin-nodes-list');
  assert.equal(
    findElements(adminNodesList, (el) => el.tagName === 'INPUT' || el.tagName === 'SELECT').length,
    0,
    'Master Admin Nodes list must stay compact with ZERO inline <input>/<select> clutter',
  );
  const adminMasterItems = findElements(adminNodesList, (el) => el.classList.contains('vpn-admin-node-item'));
  assert.equal(adminMasterItems.length, 1);
  assert.ok(collectText(adminMasterItems[0]).includes('420.0 GB / 500.0 GB'));
  assert.ok(collectText(adminMasterItems[0]).includes('P65'));
  // Click the Master card to open the Slide-Over Detail Drawer!
  adminMasterItems[0].click();
  assert.equal(h.byId.get('vpn-admin-node-drawer').hidden, false, 'Clicking Admin node card must open detail drawer');
  const drawerBody = h.byId.get('vpn-admin-drawer-body');
  const capSections = findElements(drawerBody, (el) => el.classList.contains('vpn-admin-cap-section'));
  assert.equal(capSections.length, 1, 'Admin node detail drawer must render grouped Capacity & Carrier Quota section');
  assert.ok(collectText(capSections[0]).includes('Capacity & Carrier Quota'));
  assert.ok(collectText(capSections[0]).includes('Soft ≥80%'));
  assert.ok(collectText(capSections[0]).includes('420.0 GB / 500.0 GB'));

  const fieldEl = (key) => findElements(capSections[0], (el) => el.dataset && el.dataset.vpnCapField === key)[0];
  const prioEl = fieldEl('priority');
  const polEl = fieldEl('traffic_policy');
  const cpuEl = fieldEl('cpu_cores');
  const memEl = fieldEl('memory_mb');
  const bwEl = fieldEl('max_bandwidth_mbps');
  const quotaEl = fieldEl('monthly_quota_gb');
  const billEl = fieldEl('billing_mode');
  const resetDayEl = fieldEl('quota_reset_day');
  const softEl = fieldEl('soft_limit_pct');
  const hardEl = fieldEl('hard_limit_pct');
  for (const el of [prioEl, polEl, cpuEl, memEl, bwEl, quotaEl, billEl, resetDayEl, softEl, hardEl]) {
    assert.ok(el, 'All 10 carrier_config inputs/selects must render in Admin Nodes');
  }
  assert.equal(billEl.children.length, 6, 'Billing Mode select must expose all 6 carrier billing modes');
  assert.equal(polEl.children.length, 3, 'Traffic Policy select must expose all 3 traffic policies');

  // Validation error blocks invalid soft >= hard before invoking IPC.
  softEl.value = '95';
  softEl.dispatchEvent('input');
  hardEl.value = '90';
  hardEl.dispatchEvent('input');
  assert.equal(h.api.hasDirtyDrafts(), true, 'Editing carrier_config marks admin node draft dirty');
  assert.equal(h.leaseEvents[h.leaseEvents.length - 1].kind, 'vpn_draft_dirty');
  assert.equal(h.leaseEvents[h.leaseEvents.length - 1].active, true);
  await h.api.saveAdminNode('e1');
  assert.equal(nodeUpdates.length, 0, 'Invalid carrier_config must NOT call cmd_vpn_admin_node_update');
  assert.equal(h.byId.get('vpn-error').hidden, false);

  // Set valid values and test save + concurrent editRev protection!
  prioEl.value = '85';
  prioEl.dispatchEvent('input');
  polEl.value = 'interactive_only';
  polEl.dispatchEvent('change');
  cpuEl.value = '4';
  cpuEl.dispatchEvent('input');
  memEl.value = '4096';
  memEl.dispatchEvent('input');
  bwEl.value = '1000';
  bwEl.dispatchEvent('input');
  quotaEl.value = '600';
  quotaEl.dispatchEvent('input');
  billEl.value = 'single_leg_egress';
  billEl.dispatchEvent('change');
  resetDayEl.value = '15';
  resetDayEl.dispatchEvent('input');
  softEl.value = '80';
  softEl.dispatchEvent('input');
  hardEl.value = '95';
  hardEl.dispatchEvent('input');

  adminNodeSaveDef = makeDeferred();
  const saveP = h.api.saveAdminNode('e1');
  await flushMicrotasks();
  assert.equal(nodeUpdates.length, 1);
  assert.deepEqual(JSON.parse(JSON.stringify(nodeUpdates[0].update.carrier_config)), {
    priority: 85,
    cpu_cores: 4,
    memory_mb: 4096,
    max_bandwidth_mbps: 1000,
    billing_mode: 'single_leg_egress',
    monthly_quota_bytes: 600 * vpnMod.BYTES_PER_GB,
    quota_reset_day: 15,
    soft_limit_pct: 80,
    hard_limit_pct: 95,
    traffic_policy: 'interactive_only',
  });
  // Concurrent edit during in-flight save keeps dirty=true!
  prioEl.value = '92';
  prioEl.dispatchEvent('input');
  adminNodeSaveDef.resolve(currentAdminNode());
  adminNodeSaveDef = null;
  await saveP;
  await flushMicrotasks();
  assert.equal(h.api.getState().adminNodeDrafts.e1.dirty, true, 'Concurrent carrier_config edit stays dirty via editRev');
  assert.equal(h.api.getState().adminNodeDrafts.e1.carrier_config.priority, '92');
  h.api.getState().adminNodeDrafts.e1.dirty = false;

  // Inline Calibrate GB validation (negative rejected before IPC) inside detail drawer.
  const calInput = findElements(drawerBody, (el) => el.dataset && el.dataset.vpnCapCalInput === 'e1')[0];
  const calBtn = findElements(drawerBody, (el) => el.dataset && el.dataset.vpnCapCalApply === 'e1')[0];
  const resetBtn = findElements(drawerBody, (el) => el.dataset && el.dataset.vpnCapCalReset === 'e1')[0];
  assert.ok(calInput && calBtn && resetBtn);
  calInput.value = '-5';
  calInput.dispatchEvent('input');
  calBtn.click();
  await flushMicrotasks();
  assert.equal(calibrateCalls.length, 0, 'Negative calibrate GB must not invoke IPC');
  assert.equal(h.byId.get('vpn-error').hidden, false);

  // Inline Calibrate GB -> invokes cmd_vpn_admin_node_calibrate_quota and resumes polling!
  calInput.value = '480';
  calInput.dispatchEvent('input');
  calBtn.click();
  await flushMicrotasks();
  assert.equal(calibrateCalls.length, 1);
  assert.deepEqual(JSON.parse(JSON.stringify(calibrateCalls[0])), {
    nodeId: 'e1',
    usedBytesBilled: 480 * vpnMod.BYTES_PER_GB,
    reset: null,
  });
  assert.equal(h.api.hasActiveTimer(), true, 'Polling must resume after calibrateAdminNodeQuota');
  assert.ok(collectText(drawerBody).includes('Hard ≥95%'), 'Calibrated usage above 95% renders Hard badge in drawer');
  assert.ok(collectText(h.byId.get('vpn-admin-nodes-list')).includes('480.0 GB / 500.0 GB'), 'Master list refreshes calibrated quota');

  // Inline Reset button -> invokes cmd_vpn_admin_node_calibrate_quota({ reset: true }) and resumes polling!
  const resetBtn2 = findElements(drawerBody, (el) => el.dataset && el.dataset.vpnCapCalReset === 'e1')[0];
  const beforeResetPoll = statusFetchCount;
  resetBtn2.click();
  await flushMicrotasks();
  assert.equal(calibrateCalls.length, 2);
  assert.deepEqual(JSON.parse(JSON.stringify(calibrateCalls[1])), {
    nodeId: 'e1',
    usedBytesBilled: null,
    reset: true,
  });
  assert.ok(collectText(drawerBody).includes('Normal'), 'Reset usage restores Normal status badge in drawer');
  assert.ok(collectText(h.byId.get('vpn-admin-nodes-list')).includes('0 B / 500.0 GB'), 'Master list refreshes reset quota');
  assert.equal(h.api.hasActiveTimer(), true, 'Polling must resume after reset calibration');
  h.clock.advance(5000);
  await flushMicrotasks();
  assert.ok(statusFetchCount > beforeResetPoll, '5s poll must fire after carrier quota calibration/reset');

  h.setView('overview');
  assert.equal(h.clock.activeCount(), 0);
}

async function checkClashVergeV26HomeProxiesSettingsAndZoneEntryIsolation() {
  const siteCalls = [];
  const ipCalls = [];
  const selectCalls = [];
  const probeCalls = [];
  const applyReqs = [];
  let syncCoreCalls = 0;
  let updateGeoCalls = 0;
  let isAdminResp = false;

  const h = createHarness({
    i18n: i18nMod,
    invoke: async (cmd, payload) => {
      if (cmd === 'cmd_vpn_topology') {
        return defaultTopology({
          is_admin: isAdminResp,
          exits: [
            { node_id: 'e1', name: 'jp-01', region: 'JP', region_label: '🇯🇵 日本', online: true, traffic_multiplier: 2.0, endpoints: [{ protocol: 'vless_reality', port: 443 }] },
            { node_id: 'e2', name: 'hk-01', region: 'HK', region_label: '🇭🇰 香港', online: true, traffic_multiplier: 1.0, endpoints: [{ protocol: 'hysteria2', port: 8443 }] },
            { node_id: 'e3', name: 'sg-off', region: 'SG', region_label: '🇸🇬 新加坡', online: false, traffic_multiplier: 1.0, endpoints: [] },
          ],
          entries: [
            { node_id: 'en-us', name: 'us-lax-entry', region: 'US', online: true, endpoints: [{ protocol: 'vless_reality', port: 443 }] },
            { node_id: 'en-hk', name: 'hk-edge-entry', region: 'HK', online: true, endpoints: [{ protocol: 'hysteria2', port: 8443 }] },
            { node_id: 'en-cn', name: 'cn-gd-entry', region: 'CN-GD', online: true, endpoints: [{ protocol: 'vless_reality', port: 443 }] },
          ],
          regions: [
            { region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['e1'], online_count: 1 },
            { region: 'HK', label: '🇭🇰 香港', exit_node_ids: ['e2'], online_count: 1 },
            { region: 'SG', label: '🇸🇬 新加坡', exit_node_ids: ['e3'], online_count: 0 },
          ],
        });
      }
      if (cmd === 'cmd_vpn_status') {
        return defaultStatus({
          running: true,
          gateway_mode: 'proxy',
          listen_addr: '127.0.0.1:7890',
          bytes_tx: 4096,
          bytes_rx: 16384,
          tx_bps: 1024,
          rx_bps: 8192,
          entry_loads: [
            { entry_id: 'en-us', entry_name: 'us-lax-entry', region: 'US', protocol: 'vless_reality', rtt_ms: 145, healthy: true, active_interactive: 4, active_bulk: 0, active_udp: 1, total_flows: 50 },
            { entry_id: 'en-hk', entry_name: 'hk-edge-entry', region: 'HK', protocol: 'hysteria2', rtt_ms: 22, healthy: true, active_interactive: 2, active_bulk: 3, active_udp: 0, total_flows: 30 },
            { entry_id: 'en-cn', entry_name: 'cn-gd-entry', region: 'CN-GD', protocol: 'vless_reality', rtt_ms: 11, healthy: true, active_interactive: 7, active_bulk: 1, active_udp: 2, total_flows: 80 },
          ],
          active_paths: [
            { group: vpnMod.GROUP_NODE_SELECT, target: 'jp-01', exit_node_id: 'e1', entry_node_id: 'en-cn', entry_name: 'cn-gd-entry', transport: 'vless_reality', rtt_ms: 36, healthy: true },
          ],
          live_connections: [
            {
              id: 'lc-1',
              host: 'api.anthropic.com',
              dst_port: 443,
              network: 'tcp',
              rule: 'DOMAIN-SUFFIX',
              rule_payload: 'anthropic.com',
              chains: ['Anthropic · Claude', 'po0-gz → tencent-sh', '📍 jp-01'],
              upload: 512,
              download: 4096,
              process: 'curl',
            },
            {
              id: 'lc-2',
              host: 'example.org',
              dst_port: 443,
              network: 'tcp',
              rule: 'MATCH',
              rule_payload: '',
              chains: ['po0-gz', 'tencent-sh'],
              upload: 128,
              download: 256,
              process: 'node',
            },
          ],
        });
      }
      if (cmd === 'cmd_vpn_template_get') return sampleServerXboardTemplate();
      if (cmd === 'cmd_vpn_site_test') {
        siteCalls.push(payload);
        if (payload.url.includes('youtube')) {
          return { ok: false, latency_ms: null, error: 'timed out', url: payload.url };
        }
        return { ok: true, latency_ms: 94, status: 200, url: payload.url };
      }
      if (cmd === 'cmd_vpn_ip_info') {
        ipCalls.push(payload);
        const isSecond = ipCalls.length >= 2;
        return {
          ip: isSecond ? '198.51.100.22' : '203.0.113.88',
          country: isSecond ? 'Hong Kong' : 'Japan',
          country_code: isSecond ? 'HK' : 'JP',
          region: isSecond ? 'Hong Kong' : 'Tokyo',
          city: isSecond ? 'Hong Kong' : 'Shibuya',
          isp: 'Cloudflare',
          org: 'Cloudflare, Inc.',
          asn: 'AS13335',
          timezone: isSecond ? 'Asia/Hong_Kong' : 'Asia/Tokyo',
          latitude: 35.65,
          longitude: 139.70,
        };
      }
      if (cmd === 'cmd_vpn_select_member') {
        throw new Error('Command cmd_vpn_select_member not found');
      }
      if (cmd === 'cmd_vpn_select_group') {
        selectCalls.push(payload);
        return defaultStatus({
          groups: {
            groups: [
              { name: payload.group, type: 'select', selected: payload.member, members: [{ name: '📍 jp-01', rtt_ms: 36 }, { name: '📍 hk-01', rtt_ms: 62 }, { name: '📍 sg-off', rtt_ms: null }] },
            ],
          },
        });
      }
      if (cmd === 'cmd_vpn_probe_group') {
        throw new Error('Command cmd_vpn_probe_group not found');
      }
      if (cmd === 'cmd_vpn_probe') {
        probeCalls.push(payload);
        return [
          { target: 'jp-01', ok: true, rtt_ms: 38 },
          { target: 'hk-01', ok: false, rtt_ms: null, error: 'timeout' },
        ];
      }
      if (cmd === 'cmd_vpn_sync_core') {
        syncCoreCalls += 1;
        return defaultStatus({ core_engine: 'mihomo-itachi', core_version: 'v1.19.32', core_installed: true });
      }
      if (cmd === 'cmd_vpn_update_geodata') {
        updateGeoCalls += 1;
        return { ok: true, status: 'updated', detail: 'GeoIP & GeoSite refreshed', core_restarted: false };
      }
      if (cmd === 'cmd_vpn_profile_save') return payload.profile;
      if (cmd === 'cmd_vpn_apply') {
        applyReqs.push(payload.req);
        return defaultStatus({ listen_addr: '127.0.0.1:' + (payload.req.listen_port || 7890) });
      }
      if (cmd === 'cmd_vpn_admin_nodes') return { nodes: [] };
      if (cmd === 'cmd_vpn_admin_grants') return { members: [] };
      if (cmd === 'cmd_vpn_admin_transit_list') return { policies: [] };
      return {};
    },
  });

  h.setView('vpn');
  await flushMicrotasks();

  // 1. Home 6-module verification: Quick Group/Node Selectors, 6 KPI tiles, dynamic hints, Website Test, Exit IP Info (masked by default).
  assert.equal(h.byId.get('vpn-stat-total-up').textContent, '4096 B');
  assert.equal(h.byId.get('vpn-stat-total-down').textContent, '16384 B');
  assert.ok(h.byId.get('vpn-stat-quota-kpi').textContent.includes('18.4 GB / 100.0 GB'));
  assert.ok(h.byId.get('vpn-local-mode-hint').textContent.includes('7890'));
  assert.ok(h.byId.get('vpn-route-mode-hint').textContent.toLowerCase().includes('rule'));

  // Initial lazy Exit IP Info fetched ONCE on first Home entry with active proxyPort 7890, masked by default!
  assert.equal(ipCalls.length, 1);
  assert.equal(ipCalls[0].proxyPort, 7890);
  assert.equal(h.byId.get('vpn-ip-flag').textContent, '🇯🇵');
  assert.equal(h.byId.get('vpn-ip-country').textContent, 'Japan');
  assert.equal(h.byId.get('vpn-ip-addr').textContent, '•••.•••.•••.•••', 'IP must be masked by default');
  assert.equal(h.byId.get('vpn-ip-asn').textContent, 'AS13335');
  assert.equal(h.byId.get('vpn-ip-isp').textContent, 'Cloudflare');
  assert.equal(h.byId.get('vpn-ip-loc').textContent, 'Shibuya, Tokyo');
  assert.equal(h.byId.get('vpn-ip-tz').textContent, 'Asia/Tokyo');

  // Quick 1-click node switch right from Home (without touching hidden Proxies tab!) AND automatically refreshes Exit IP ONCE for new exit!
  const quickNodeSel = h.byId.get('vpn-home-quick-node');
  quickNodeSel.value = '📍 hk-01';
  quickNodeSel.dispatchEvent('change');
  await flushMicrotasks();
  assert.equal(selectCalls.length, 1);
  assert.equal(selectCalls[0].group, vpnMod.GROUP_NODE_SELECT);
  assert.equal(selectCalls[0].member, '📍 hk-01');
  assert.equal(h.byId.get('vpn-groups-grid').replaceCount, 0, 'Quick node switch on Home must not rebuild hidden Proxies DOM');
  assert.equal(ipCalls.length, 2, 'Switching exit must trigger one fresh Exit IP fetch (no stale IP)');
  assert.equal(h.byId.get('vpn-ip-flag').textContent, '🇭🇰');
  assert.equal(h.byId.get('vpn-ip-country').textContent, 'Hong Kong');

  // Eye button reveals & re-hides real IP cleanly!
  h.byId.get('vpn-btn-ip-mask').click();
  assert.equal(h.byId.get('vpn-ip-addr').textContent, '198.51.100.22');
  assert.equal(h.byId.get('vpn-btn-ip-mask').getAttribute('aria-pressed'), 'true');
  h.byId.get('vpn-btn-ip-mask').click();
  assert.equal(h.byId.get('vpn-ip-addr').textContent, '•••.•••.•••.•••');

  // 5s background poll with unchanged exit MUST NOT re-poll IP Info automatically (zero aggressive polling)!
  const ipCountBeforePoll = ipCalls.length;
  h.clock.advance(5000);
  await flushMicrotasks();
  // Note: mock status returns jp-01 again on poll so exitKey changes once; another poll with same status must stay flat!
  const ipCountAfterFirstPoll = ipCalls.length;
  h.clock.advance(5000);
  await flushMicrotasks();
  assert.equal(ipCalls.length, ipCountAfterFirstPoll, 'Background poll with unchanged exit must never auto-poll cmd_vpn_ip_info');

  // Manual IP Refresh calls cmd_vpn_ip_info on demand.
  h.byId.get('vpn-btn-ip-refresh').click();
  await flushMicrotasks();
  assert.equal(ipCalls.length, ipCountAfterFirstPoll + 1);
  assert.ok(ipCountBeforePoll >= 2);

  // Website Test: 5 default tiles (Apple, GitHub, Google, YouTube, Claude), single click & Test All & Add Custom site persisted in localStorage!
  const defaultSiteTiles = findElements(h.byId.get('vpn-site-test-grid'), (el) => el.classList.contains('vpn-site-tile'));
  assert.equal(defaultSiteTiles.length, 5);
  defaultSiteTiles[0].click(); // Apple
  await flushMicrotasks();
  assert.equal(siteCalls.length, 1);
  assert.equal(siteCalls[0].url, 'https://www.apple.com');
  assert.equal(siteCalls[0].proxyPort, 7890);
  assert.ok(collectText(h.byId.get('vpn-site-test-grid')).includes('94 ms'));

  // Test All probes all 5 sites and displays Timeout for failing YouTube!
  h.byId.get('vpn-btn-site-test-all').click();
  await flushMicrotasks();
  assert.equal(siteCalls.length, 6);
  assert.ok(collectText(h.byId.get('vpn-site-test-grid')).includes('Timeout'));

  // Add custom site persists under localStorage['mh_vpn_test_sites'] and renders remove button.
  h.byId.get('vpn-btn-site-add').click();
  assert.equal(h.byId.get('vpn-site-add-bar').hidden, false);
  h.byId.get('vpn-site-add-name').value = 'OpenAI';
  h.byId.get('vpn-site-add-url').value = 'https://openai.com';
  h.byId.get('vpn-site-add-confirm').click();
  assert.equal(h.byId.get('vpn-site-add-bar').hidden, true);
  assert.equal(findElements(h.byId.get('vpn-site-test-grid'), (el) => el.classList.contains('vpn-site-tile')).length, 6);
  const savedSites = JSON.parse(h.localStorage.getItem('mh_vpn_test_sites'));
  assert.equal(savedSites.length, 1);
  assert.equal(savedSites[0].url, 'https://openai.com');

  // 2. Proxies Tab Parity: 3-way sort, Hide Unavailable, Basic/Detail toggle, Column layout, Locate Active, Per-Group Probe, Per-Node Latency click!
  h.api.switchTab('proxies');
  // Column switcher -> 3 columns
  h.proxyColsBtns.find((b) => b.dataset.vpnCols === '3').click();
  assert.ok(findElements(h.byId.get('vpn-groups-grid'), (el) => el.classList.contains('clash-node-grid') && el.classList.contains('cols-3')).length >= 1);

  // Detail toggle -> shows .clash-node-detail-row with protocol / region / multiplier badges!
  assert.equal(findElements(h.byId.get('vpn-groups-grid'), (el) => el.classList.contains('clash-node-detail-row')).length, 0, 'Basic mode hides detail metadata row');
  h.byId.get('vpn-btn-detail-toggle').click();
  assert.equal(h.byId.get('vpn-btn-detail-toggle').getAttribute('aria-pressed'), 'true');
  const detailRows = findElements(h.byId.get('vpn-groups-grid'), (el) => el.classList.contains('clash-node-detail-row'));
  assert.ok(detailRows.length >= 1, 'Detail mode renders extra node metadata badges');
  assert.ok(collectText(h.byId.get('vpn-groups-grid')).includes('2.0x'));

  // Per-group Delay Test (⚡) probes exact group's non-preset members asynchronously WITHOUT collapsing it!
  const groupProbeBtns = findElements(h.byId.get('vpn-groups-grid'), (el) => el.classList.contains('clash-group-probe-btn'));
  assert.ok(groupProbeBtns.length >= 1);
  groupProbeBtns[0].click();
  h.clock.advance(200);
  await flushMicrotasks();
  assert.ok(probeCalls.length >= 1, 'Per-group probe must invoke cmd_vpn_probe');
  assert.ok(probeCalls.every((c) => c.group === vpnMod.GROUP_NODE_SELECT), 'Per-group probe must target exact group');
  assert.ok(probeCalls.every((c) => c.proxy !== 'DIRECT'), 'Per-group probe must NEVER probe preset DIRECT');
  assert.equal(h.api.getState().expandedGroups[vpnMod.GROUP_NODE_SELECT], true, 'Per-group probe must not collapse the group');

  // Clicking latency pill inside a node card probes ONLY that single node WITHOUT calling cmd_vpn_select_group!
  const selectCountBeforePing = selectCalls.length;
  const probeCountBeforeSingle = probeCalls.length;
  const rttPills = findElements(h.byId.get('vpn-groups-grid'), (el) => el.classList.contains('clash-rtt-pill'));
  const jpPill = rttPills.find((el) => el.dataset.vpnNodePing === '📍 jp-01') || rttPills[0];
  assert.ok(jpPill, 'Healthy jp-01 latency pill must render');
  jpPill.click();
  await flushMicrotasks();
  assert.equal(selectCalls.length, selectCountBeforePing, 'Clicking latency pill must NOT switch selected node');
  assert.equal(probeCalls.length, probeCountBeforeSingle + 1, 'Clicking latency pill must invoke cmd_vpn_probe once for that node');
  assert.equal(probeCalls[probeCalls.length - 1].proxy, jpPill.dataset.vpnNodePing, 'Single-node probe must pass exact proxy name');

  // Hide Unavailable hides offline (`sg-off`) and timed-out (`hk-01`) node cards!
  h.byId.get('vpn-btn-hide-unavail').click();
  const visibleCardText = findElements(
    h.byId.get('vpn-groups-grid'),
    (el) => el.classList.contains('clash-node-card'),
  ).map(collectText).join(' ');
  assert.ok(!visibleCardText.includes('📍 sg-off'), 'Hide Unavailable must hide offline exit card');
  assert.ok(!visibleCardText.includes('📍 hk-01'), 'Hide Unavailable must hide timed-out exit card');
  assert.ok(visibleCardText.includes('📍 jp-01'), 'Hide Unavailable must keep healthy exit card visible');
  h.byId.get('vpn-btn-hide-unavail').click(); // restore

  // Name sort orders members alphabetically!
  h.sortBtns.find((b) => b.dataset.vpnSort === 'name').click();
  assert.equal(h.api.getState().groupSort, 'name');

  // Locate Active (◎) expands group, clears conflicting hideUnavailable filter if active node was hidden, highlights `.is-located`, and calls scrollIntoView!
  // Select timed-out `📍 hk-01`, turn ON hideUnavailable (so `📍 hk-01` is filtered out), then click Locate!
  const hkBtnForLocate = findElements(h.byId.get('vpn-groups-grid'), (el) => el.classList.contains('clash-node-card') && collectText(el).includes('📍 hk-01'))[0];
  hkBtnForLocate.click();
  await flushMicrotasks();
  h.byId.get('vpn-btn-hide-unavail').click();
  assert.equal(h.api.getState().hideUnavailable, true);
  assert.equal(
    findElements(h.byId.get('vpn-groups-grid'), (el) => el.classList.contains('clash-node-card') && collectText(el).includes('📍 hk-01')).length,
    0,
    'Timed-out active node is hidden while hideUnavailable is enabled',
  );
  const locateBtns = findElements(h.byId.get('vpn-groups-grid'), (el) => el.classList.contains('clash-group-locate-btn'));
  locateBtns[0].click();
  assert.equal(h.api.getState().hideUnavailable, false, 'Locate must clear conflicting hideUnavailable filter so active node is revealed');
  const locatedCards = findElements(h.byId.get('vpn-groups-grid'), (el) => el.classList.contains('is-located'));
  assert.equal(locatedCards.length, 1);
  assert.ok(collectText(locatedCards[0]).includes('📍 hk-01'));
  assert.equal(locatedCards[0].scrollIntoViewCount, 1, 'Locate must scroll active node into view');

  // 3. Settings Tab Parity: Bypass, TUN Stack/Strict/MTU validation, DNS mode, Unified Delay, TCP Concurrent, Log Level, Update GeoData!
  h.api.switchTab('settings');
  h.byId.get('vpn-system-bypass').value = 'localhost;127.*;*.corp';
  h.byId.get('vpn-system-bypass').dispatchEvent('input');
  h.byId.get('vpn-tun-stack').value = 'gvisor';
  h.byId.get('vpn-tun-stack').dispatchEvent('change');
  h.byId.get('vpn-tun-strict-route').checked = false;
  h.byId.get('vpn-tun-strict-route').dispatchEvent('change');
  h.byId.get('vpn-dns-mode').value = 'redir-host';
  h.byId.get('vpn-dns-mode').dispatchEvent('change');
  h.byId.get('vpn-unified-delay').checked = false;
  h.byId.get('vpn-unified-delay').dispatchEvent('change');
  h.byId.get('vpn-tcp-concurrent').checked = false;
  h.byId.get('vpn-tcp-concurrent').dispatchEvent('change');
  h.byId.get('vpn-log-level').value = 'debug';
  h.byId.get('vpn-log-level').dispatchEvent('change');
  await flushMicrotasks();

  // Invalid TUN MTU blocks blur commit & saveLocalSettings IPC cleanly.
  const applyCountBeforeBadMtu = applyReqs.length;
  h.byId.get('vpn-tun-mtu').value = '100';
  h.byId.get('vpn-tun-mtu').dispatchEvent('input');
  h.byId.get('vpn-tun-mtu').dispatchEvent('blur');
  await h.api.saveLocalSettings();
  assert.equal(applyReqs.length, applyCountBeforeBadMtu, 'Invalid TUN MTU must block saveLocalSettings IPC');
  assert.equal(h.byId.get('vpn-error').hidden, false);

  // Valid TUN MTU saves & sends all Clash Verge client settings cleanly!
  h.byId.get('vpn-tun-mtu').value = '1420';
  h.byId.get('vpn-tun-mtu').dispatchEvent('input');
  await h.api.saveLocalSettings();
  const lastApply = applyReqs[applyReqs.length - 1];
  assert.equal(lastApply.system_proxy_bypass, 'localhost;127.*;*.corp');
  assert.equal(lastApply.tun_stack, 'gvisor');
  assert.equal(lastApply.tun_strict_route, false);
  assert.equal(lastApply.tun_mtu, 1420);
  assert.equal(lastApply.dns_enhanced_mode, 'redir-host');
  assert.equal(lastApply.unified_delay, false);
  assert.equal(lastApply.tcp_concurrent, false);
  assert.equal(lastApply.log_level, 'debug');

  // Update GeoData button invokes dedicated cmd_vpn_update_geodata (NEVER cmd_vpn_sync_core)!
  h.byId.get('vpn-btn-update-geo').click();
  await flushMicrotasks();
  assert.equal(updateGeoCalls, 1, 'Update GeoData must invoke cmd_vpn_update_geodata');
  assert.equal(syncCoreCalls, 0, 'Update GeoData must NEVER invoke cmd_vpn_sync_core');
  assert.ok(h.byId.get('vpn-notice-msg').textContent.includes('GeoIP'));

  // 4. Live Connections chain privacy (P1) + Multi-Zone Entry Grouping for Admins vs complete hiding for Ordinary Users!
  h.api.switchTab('connections');
  await h.api.refreshLive(false);
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-conn-entries-card').hidden, true, 'Ordinary user Connections must hide entry loads');
  const userLiveList = h.byId.get('vpn-live-conns-list');
  const userLiveText = collectText(userLiveList);
  const userChainCells = findElements(userLiveList, (el) => el.classList.contains('vpn-live-conn-chain'));
  assert.equal(userChainCells.length, 2);
  assert.ok(!userLiveText.includes('po0-gz') && !userLiveText.includes('tencent-sh'), 'Non-admin Live Connections must NEVER show entry/transit hop names');
  for (const cell of userChainCells) {
    assert.ok(!cell.title.includes('po0-gz') && !cell.title.includes('tencent-sh'), 'Non-admin chain tooltip must NEVER leak entry/transit hop names');
  }
  assert.equal(userChainCells[0].textContent, 'Anthropic · Claude → 📍 jp-01');
  assert.equal(userChainCells[1].textContent, 'Smart Route');
  // Searching `po0-gz` or `tencent-sh` as an ordinary user must match 0 connections!
  const connSearchEl = h.byId.get('vpn-conn-search');
  connSearchEl.value = 'po0-gz';
  connSearchEl.dispatchEvent('input');
  assert.equal(findElements(userLiveList, (el) => el.classList.contains('vpn-live-conn-chain')).length, 0, 'Non-admin search must NEVER match hidden entry hop po0-gz');
  connSearchEl.value = 'tencent-sh';
  connSearchEl.dispatchEvent('input');
  assert.equal(findElements(userLiveList, (el) => el.classList.contains('vpn-live-conn-chain')).length, 0, 'Non-admin search must NEVER match hidden entry hop tencent-sh');
  connSearchEl.value = '';
  connSearchEl.dispatchEvent('input');

  isAdminResp = true;
  await h.api.refreshLive(true);
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-conn-entries-card').hidden, false, 'Admin Connections must reveal zone-grouped entry loads');
  const adminChainCells = findElements(h.byId.get('vpn-live-conns-list'), (el) => el.classList.contains('vpn-live-conn-chain'));
  assert.ok(adminChainCells[0].textContent.includes('po0-gz → tencent-sh'), 'Admin Live Connections preserves full transit chain');
  const zoneSections = findElements(h.byId.get('vpn-conn-entry-loads'), (el) => el.classList.contains('vpn-entry-zone-group'));
  assert.deepEqual(zoneSections.map((el) => el.dataset.vpnEntryZone), ['CN-GD', 'HK', 'US'], 'Zones must sort neutrally alphabetically across all regions');

  // Admin -> Transit also renders zone-grouped Multi-Entry Load Balancing!
  h.api.switchTab('admin');
  await flushMicrotasks();
  h.api.switchAdminSubTab('transit');
  const adminZones = findElements(h.byId.get('vpn-admin-entry-loads'), (el) => el.classList.contains('vpn-entry-zone-group'));
  assert.deepEqual(adminZones.map((el) => el.dataset.vpnEntryZone), ['CN-GD', 'HK', 'US']);

  h.setView('overview');
  assert.equal(h.clock.activeCount(), 0, 'Leaving view must clear all timers including locate highlight timer');
}

async function checkClashVergeAsyncDelayStreamingAndImmediateGroupSelect() {
  // 1. Unit verification of exact Clash Verge Rev delay classification & color tier thresholds.
  assert.equal(vpnMod.classifyDelay(-2, 5000), 'testing');
  assert.equal(vpnMod.classifyDelay(-1, 5000), 'untested');
  assert.equal(vpnMod.classifyDelay(null, 5000), 'untested');
  assert.equal(vpnMod.classifyDelay(NaN, 5000), 'untested');
  assert.equal(vpnMod.classifyDelay(0, 5000), 'timeout');
  assert.equal(vpnMod.classifyDelay(5000, 5000), 'timeout');
  assert.equal(vpnMod.classifyDelay(1e6, 5000), 'error');
  assert.equal(vpnMod.classifyDelay(1, 5000), 'measured');
  assert.equal(vpnMod.classifyDelay(4999, 5000), 'measured');

  assert.equal(vpnMod.rttTierClass(42, 5000), 'clash-rtt-good', '< 250ms must be Green (clash-rtt-good)');
  assert.equal(vpnMod.rttTierClass(249, 5000), 'clash-rtt-good', '249ms must be Green');
  assert.equal(vpnMod.rttTierClass(250, 5000), 'clash-rtt-mid', '250ms must be Blue (clash-rtt-mid)');
  assert.equal(vpnMod.rttTierClass(399, 5000), 'clash-rtt-mid', '399ms must be Blue');
  assert.equal(vpnMod.rttTierClass(400, 5000), 'clash-rtt-warn', '>= 400ms must be Amber warning (NEVER red!)');
  assert.equal(vpnMod.rttTierClass(1850, 5000), 'clash-rtt-warn', 'Reachable high-latency node must NEVER be red');
  assert.equal(vpnMod.rttTierClass(0, 5000), 'clash-rtt-bad', 'Timeout (0) must be Red (clash-rtt-bad)');
  assert.equal(vpnMod.rttTierClass(5000, 5000), 'clash-rtt-bad', '>= timeout must be Red');
  assert.equal(vpnMod.rttTierClass(1e6, 5000), 'clash-rtt-bad', 'Error (>1e5) must be Red');
  assert.equal(vpnMod.rttTierClass(-1, 5000), 'clash-rtt-none');
  assert.equal(vpnMod.rttTierClass(-2, 5000), 'clash-rtt-none');

  for (const preset of ['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE']) {
    assert.equal(vpnMod.isPresetProxyName(preset), true, `Preset ${preset} must be recognized`);
  }
  assert.equal(vpnMod.isPresetProxyName('📍 node-a'), false);

  // 2. Per-node async streaming, single-node probe isolation, preset exclusion, color tiers,
  //    frozen sort during batch, and immediate group selection (even when VPN is STOPPED!).
  const probeCalls = [];
  const selectCalls = [];
  const profileSaveCalls = [];
  const pendingByProxy = new Map();
  let useDeferredMode = true;
  let runningState = false; // Start with VPN STOPPED to prove immediate group switching works when stopped!
  let selectedMember = '📍 node-a';

  const customTpl = {
    id: 'xboard',
    name: 'CVR Test',
    description: 'Fixture with REJECT + DIRECT presets',
    sha256: 'cvr-test-sha',
    updated_at: '2026-12-16T00:00:00Z',
    is_default: true,
    groups: [
      {
        name: vpnMod.GROUP_ADBLOCK,
        category: 'base',
        default_target: 'REJECT',
        preferred_candidates: ['REJECT', 'DIRECT'],
        offer_direct: true,
        offer_reject: true,
        manual_only: false,
      },
    ],
    rules: ['MATCH,' + vpnMod.GROUP_NODE_SELECT],
  };

  const makeTopo = () => defaultTopology({
    exits: [
      { node_id: 'ea', name: 'node-a', region: 'JP', region_label: '🇯🇵 日本', online: true },
      { node_id: 'eb', name: 'node-b', region: 'HK', region_label: '🇭🇰 香港', online: true },
      { node_id: 'es', name: 'node-slow', region: 'US', region_label: '🇺🇸 美国', online: true },
      { node_id: 'ed', name: 'node-dead', region: 'SG', region_label: '🇸🇬 新加坡', online: true },
    ],
    regions: [],
    profile: {
      route_mode: 'rule',
      template_preset: 'xboard',
      group_selections: { [vpnMod.GROUP_NODE_SELECT]: selectedMember },
      custom_rules: [],
      adblock_enabled: true,
      cn_bypass: true,
      ipv6_policy: 'prefer_ipv4',
      revision: 3,
    },
    available_templates: [
      { id: 'xboard', name: 'CVR Test', description: '', group_count: 1, rule_count: 1, sha256: 'cvr-test-sha', is_default: true },
    ],
  });

  const makeStatus = () => defaultStatus({
    running: runningState,
    gateway_mode: runningState ? 'proxy' : 'off',
    template_preset: 'xboard',
    template_sha256: 'cvr-test-sha',
    active_paths: [],
    groups: {
      groups: [
        {
          name: vpnMod.GROUP_NODE_SELECT,
          type: 'select',
          selected: selectedMember,
          members: [
            { name: '📍 node-a', rtt_ms: null },
            { name: '📍 node-b', rtt_ms: null },
            { name: '📍 node-slow', rtt_ms: null },
            { name: '📍 node-dead', rtt_ms: null },
            { name: 'DIRECT', rtt_ms: null },
          ],
        },
        {
          name: vpnMod.GROUP_ADBLOCK,
          type: 'select',
          selected: 'REJECT',
          members: [
            { name: 'REJECT', rtt_ms: null },
            { name: 'DIRECT', rtt_ms: null },
          ],
        },
      ],
    },
  });

  const controlledNodes = new Set(['📍 node-a', '📍 node-b', '📍 node-slow', '📍 node-dead']);

  const h = createHarness({
    i18n: i18nMod,
    invoke: async (cmd, payload) => {
      if (cmd === 'cmd_vpn_topology') return makeTopo();
      if (cmd === 'cmd_vpn_status') return makeStatus();
      if (cmd === 'cmd_vpn_template_get') return customTpl;
      if (cmd === 'cmd_vpn_apply') return makeStatus();
      if (cmd === 'cmd_vpn_select_member') {
        selectCalls.push(payload);
        selectedMember = payload.member;
        return { revision: 2, group: payload.group, selected: payload.member, applied: true, persisted: true };
      }
      if (cmd === 'cmd_vpn_select_group') {
        selectCalls.push(payload);
        selectedMember = payload.member;
        return makeStatus();
      }
      if (cmd === 'cmd_vpn_probe_group') {
        throw new Error('Command cmd_vpn_probe_group not found');
      }
      if (cmd === 'cmd_vpn_profile_save') {
        profileSaveCalls.push(payload.profile);
        return Object.assign({}, payload.profile, { revision: 4 });
      }
      if (cmd === 'cmd_vpn_probe') {
        probeCalls.push(payload);
        if (useDeferredMode && controlledNodes.has(payload.proxy)) {
          const d = makeDeferred();
          const list = pendingByProxy.get(payload.proxy) || [];
          list.push(d);
          pendingByProxy.set(payload.proxy, list);
          return d.promise;
        }
        return [{ target: payload.proxy, ok: true, rtt_ms: 55 }];
      }
      return {};
    },
  });

  h.setView('vpn');
  await flushMicrotasks();
  h.api.switchTab('proxies');
  // Expand AdBlock group as well so REJECT card renders alongside DIRECT!
  h.api.getState().expandedGroups[vpnMod.GROUP_ADBLOCK] = true;
  h.api.renderActiveTab(false);
  await flushMicrotasks();

  // Save & Apply must be hidden when draft is clean!
  assert.equal(h.byId.get('vpn-btn-save').hidden, true, 'Clean state must hide Save & Apply');

  // Preset cards (DIRECT, REJECT) MUST NOT render .clash-rtt-pill latency badges!
  const findCard = (name) => findElements(
    h.byId.get('vpn-groups-grid'),
    (el) => el.classList.contains('clash-node-card') && el.dataset.vpnNode === name,
  )[0];
  const findPill = (name) => findElements(
    h.byId.get('vpn-groups-grid'),
    (el) => el.classList.contains('clash-rtt-pill') && el.dataset.vpnNodePing === name,
  )[0];

  assert.ok(findCard('DIRECT'), 'DIRECT card should render');
  assert.ok(findCard('REJECT'), 'REJECT card should render');
  assert.equal(findPill('DIRECT'), undefined, 'Preset DIRECT must NOT render a latency pill');
  assert.equal(findPill('REJECT'), undefined, 'Preset REJECT must NOT render a latency pill');

  // Untested non-preset card renders `—` + hover `Check` affordance.
  const initPillA = findPill('📍 node-a');
  assert.ok(initPillA, 'Non-preset node-a must render a latency pill');
  assert.equal(initPillA.dataset.delayState, 'untested');
  assert.ok(initPillA.classList.contains('is-untested'));
  assert.ok(findElements(initPillA, (el) => el.classList.contains('clash-rtt-dash')).length === 1);
  assert.ok(findElements(initPillA, (el) => el.classList.contains('clash-rtt-check') && el.textContent === 'Check').length === 1);

  // Calling runSingleNodeProbe on presets DIRECT / REJECT sends ZERO IPC!
  await h.api.runSingleNodeProbe(vpnMod.GROUP_NODE_SELECT, 'DIRECT');
  await h.api.runSingleNodeProbe(vpnMod.GROUP_ADBLOCK, 'REJECT');
  assert.equal(probeCalls.length, 0, 'Presets DIRECT/REJECT must NEVER trigger cmd_vpn_probe');

  // Enable latency sort BEFORE streaming to prove sort order is frozen during active batch!
  h.sortBtns.find((b) => b.dataset.vpnSort === 'latency').click();
  await flushMicrotasks();

  // Trigger Group ⚡ probe on 🚀 节点选择 (async streaming)!
  const groupProbeBtn = findElements(h.byId.get('vpn-groups-grid'), (el) => el.classList.contains('clash-group-probe-btn'))[0];
  const nodeOrderInMainGroup = () => {
    const mainCard = findElements(
      h.byId.get('vpn-groups-grid'),
      (el) => el.classList.contains('clash-group-card') && el.dataset.vpnGroupName === vpnMod.GROUP_NODE_SELECT,
    )[0];
    return findElements(mainCard, (el) => el.classList.contains('clash-node-card')).map((el) => el.dataset.vpnNode);
  };
  const orderBeforeBatch = nodeOrderInMainGroup();
  const replaceCountBeforeBatch = h.byId.get('vpn-groups-grid').replaceCount;
  groupProbeBtn.click();
  // Advance 250ms in small steps so all staggered workers launch (including second wave after fast sub-groups settle!).
  for (let i = 0; i < 5; i++) {
    h.clock.advance(100);
    await flushMicrotasks();
  }

  // Immediately ALL 4 non-preset nodes are marked -2 (testing) with spinners, and ZERO presets were probed!
  assert.equal(h.api.getState().activeProbeBatches, 1);
  for (const nm of ['📍 node-a', '📍 node-b', '📍 node-slow', '📍 node-dead']) {
    assert.equal(h.api.getState().delayMap[nm], -2, `${nm} must be marked -2 (testing) immediately`);
    const pill = findPill(nm);
    assert.ok(pill.classList.contains('is-testing'), `${nm} pill must show is-testing spinner`);
    assert.equal(findElements(pill, (el) => el.classList.contains('clash-rtt-spinner')).length, 1);
  }
  assert.ok(probeCalls.every((c) => !vpnMod.isPresetProxyName(c.proxy)), 'Batch probe must NEVER probe preset proxies');
  assert.equal(vpnMod.DEFAULT_LATENCY_TEST_URL, 'https://cp.cloudflare.com/generate_204');
  assert.ok(probeCalls.every((c) => c.url === 'https://cp.cloudflare.com/generate_204' && c.timeoutMs === 5000), 'Probe must pass default HTTPS Cloudflare 204 url & timeoutMs');
  assert.equal(h.byId.get('vpn-groups-grid').replaceCount, replaceCountBeforeBatch, 'Starting batch must update spinners in-place with ZERO grid teardown');

  // Resolve node-a FIRST (10ms) while node-b is STILL unresolved!
  pendingByProxy.get('📍 node-a')[0].resolve([{ target: '📍 node-a', ok: true, rtt_ms: 42 }]);
  await flushMicrotasks();

  // node-a MUST render 42 ms (Green) IMMEDIATELY while node-b STILL shows testing spinner (-2)!
  const pillAAfter = findPill('📍 node-a');
  const pillBStill = findPill('📍 node-b');
  assert.equal(pillAAfter.textContent, '42 ms', 'Fast node A must stream its result immediately before slow node B');
  assert.ok(pillAAfter.classList.contains('clash-rtt-good'), '42 ms must render Green (clash-rtt-good)');
  assert.equal(pillAAfter.dataset.delayState, 'measured');
  assert.equal(h.api.getState().delayMap['📍 node-b'], -2, 'Slow node B must remain -2 while in-flight');
  assert.ok(pillBStill.classList.contains('is-testing'), 'Slow node B must still show testing spinner');
  assert.equal(h.byId.get('vpn-groups-grid').replaceCount, replaceCountBeforeBatch, 'Streaming updates must patch DOM in-place (ZERO grid teardown!)');

  // Resolve node-b (310ms -> Blue clash-rtt-mid) and node-slow (520ms -> Amber clash-rtt-warn, NEVER red!).
  pendingByProxy.get('📍 node-b')[0].resolve([{ target: '📍 node-b', ok: true, rtt_ms: 310 }]);
  pendingByProxy.get('📍 node-slow')[0].resolve([{ target: '📍 node-slow', ok: true, rtt_ms: 520 }]);
  await flushMicrotasks();

  assert.equal(findPill('📍 node-b').textContent, '310 ms');
  assert.ok(findPill('📍 node-b').classList.contains('clash-rtt-mid'), '310 ms must render Blue (clash-rtt-mid)');
  assert.equal(findPill('📍 node-slow').textContent, '520 ms');
  assert.ok(findPill('📍 node-slow').classList.contains('clash-rtt-warn'), '520 ms must render Amber (clash-rtt-warn), NEVER red');
  assert.equal(findPill('📍 node-slow').classList.contains('clash-rtt-bad'), false);

  // Even if renderActiveTab runs mid-batch while sort === 'latency', frozen order MUST prevent reshuffling under cursor!
  h.api.renderActiveTab(false);
  assert.deepEqual(nodeOrderInMainGroup(), orderBeforeBatch, 'Latency sort must stay frozen while activeProbeBatches > 0');

  // Dead node times out on attempt 1 -> triggers 1 silent automatic retry before publishing Timeout!
  pendingByProxy.get('📍 node-dead')[0].resolve([{ target: '📍 node-dead', ok: false, rtt_ms: null, error: 'timeout' }]);
  await flushMicrotasks();
  assert.equal(pendingByProxy.get('📍 node-dead').length, 2, 'Transient timeout must trigger 1 silent automatic retry');
  assert.equal(h.api.getState().delayMap['📍 node-dead'], -2, 'Dead node must still show testing during silent retry');

  // Attempt 2 also times out -> settles to red Timeout (clash-rtt-bad), batch finishes and releases sort freeze!
  pendingByProxy.get('📍 node-dead')[1].resolve([{ target: '📍 node-dead', ok: false, rtt_ms: null, error: 'timeout' }]);
  await flushMicrotasks();

  assert.equal(h.api.getState().activeProbeBatches, 0, 'Batch must settle when all workers finish');
  assert.equal(findPill('📍 node-dead').textContent, 'Timeout');
  assert.ok(findPill('📍 node-dead').classList.contains('clash-rtt-bad'), 'Timeout must render Red (clash-rtt-bad)');
  const settledOrder = nodeOrderInMainGroup();
  assert.ok(
    settledOrder.indexOf('📍 node-a') < settledOrder.indexOf('📍 node-b') &&
    settledOrder.indexOf('📍 node-b') < settledOrder.indexOf('📍 node-slow') &&
    settledOrder.indexOf('📍 node-slow') < settledOrder.indexOf('📍 node-dead'),
    'After batch settles, latency sort must order measured ascending then Timeout',
  );

  // 3. Single-node click probes ONLY that node (and allows concurrent clicks on another node + IPC error -> red Error!).
  const callsBeforeSingle = probeCalls.length;
  pendingByProxy.clear();
  findPill('📍 node-a').click();
  await flushMicrotasks();
  assert.equal(probeCalls.length, callsBeforeSingle + 1, 'Single-node click must invoke cmd_vpn_probe once');
  assert.equal(probeCalls[probeCalls.length - 1].proxy, '📍 node-a');
  assert.equal(h.api.getState().delayMap['📍 node-a'], -2);
  assert.equal(h.api.getState().delayMap['📍 node-b'], 310, 'Single-node click must NOT touch other nodes');

  // Clicking node-b's pill while node-a is still in-flight is allowed (per-node lock, NOT global lockout!).
  findPill('📍 node-b').click();
  await flushMicrotasks();
  assert.equal(probeCalls.length, callsBeforeSingle + 2, 'Concurrent single-node click on node-b must NOT be blocked by node-a');
  assert.equal(probeCalls[probeCalls.length - 1].proxy, '📍 node-b');
  pendingByProxy.get('📍 node-a')[0].resolve([{ target: '📍 node-a', ok: true, rtt_ms: 28 }]);
  pendingByProxy.get('📍 node-b')[0].reject(new Error('IPC error'));
  await flushMicrotasks();
  assert.equal(findPill('📍 node-a').textContent, '28 ms');
  assert.equal(findPill('📍 node-b').textContent, 'Error');
  assert.ok(findPill('📍 node-b').classList.contains('clash-rtt-bad'), 'IPC error must render Red Error');
  assert.equal(findPill('📍 node-b').dataset.delayState, 'error');

  // 4. Immediate Group Selection when VPN is STOPPED — ZERO Save & Apply required!
  assert.equal(h.api.getState().localStatus.running, false, 'Verify VPN is currently stopped');
  findCard('📍 node-b').click();
  // Even BEFORE cmd_vpn_select_group finishes: draft.dirty is FALSE and Save & Apply stays hidden!
  assert.equal(h.api.getDraft().group_selections[vpnMod.GROUP_NODE_SELECT], '📍 node-b', 'Optimistic selection must update immediately');
  assert.equal(h.api.getDraft().dirty, false, 'Group switch must NEVER set draft.dirty = true');
  assert.equal(h.byId.get('vpn-btn-save').hidden, true, 'Group switch must NEVER reveal Save & Apply');
  await flushMicrotasks();
  assert.equal(selectCalls.length, 1, 'Stopped VPN MUST still immediately call cmd_vpn_select_group');
  assert.equal(selectCalls[0].group, vpnMod.GROUP_NODE_SELECT);
  assert.equal(selectCalls[0].member, '📍 node-b');
  assert.equal(profileSaveCalls.length, 1, 'Group switch should best-effort sync group_selections to cloud profile in background');
  assert.equal(profileSaveCalls[0].group_selections[vpnMod.GROUP_NODE_SELECT], '📍 node-b');
  assert.equal(h.api.getDraft().dirty, false, 'After group switch + background sync, draft.dirty stays false');
  assert.equal(h.byId.get('vpn-btn-save').hidden, true, 'Save & Apply remains hidden');

  // Switching template preset on Proxies also applies immediately without lighting up Save & Apply!
  await h.api.onTemplatePresetSelected('none');
  await flushMicrotasks();
  assert.equal(h.api.getDraft().dirty, false, 'Template preset switch must NOT leave draft dirty');
  assert.equal(h.byId.get('vpn-btn-save').hidden, true);

  // Editing custom rules DOES mark draft dirty and reveal Save & Apply!
  const customRuleEl = h.byId.get('vpn-rule-input');
  customRuleEl.value = 'DOMAIN,dirty-check.example.com,DIRECT';
  h.byId.get('vpn-rule-add').click();
  assert.equal(h.api.getDraft().dirty, true);
  assert.equal(h.byId.get('vpn-btn-save').hidden, false, 'Unsaved custom rule edit must reveal Save & Apply');
  assert.equal(h.byId.get('vpn-btn-save').classList.contains('primary'), true);

  // 5. Cancellation / session-epoch guard on view leave: late probe responses ignored, zero active timers!
  pendingByProxy.clear();
  findPill('📍 node-a').click();
  await flushMicrotasks();
  h.setView('overview');
  assert.equal(h.clock.activeCount(), 0, 'Leaving VPN view must clear all probe & poll timers');
  pendingByProxy.get('📍 node-a')[0].resolve([{ target: '📍 node-a', ok: true, rtt_ms: 999 }]);
  await flushMicrotasks();
  assert.notEqual(h.api.getState().delayMap['📍 node-a'], 999, 'Late probe result after view leave must be ignored');
}

async function checkSerializedProfileSyncConflictRebaseAndPerTargetProbeGenerations() {
  let profileRev = 10;
  let serverSelections = {
    [vpnMod.GROUP_NODE_SELECT]: '📍 node-a',
    [vpnMod.GROUP_ADBLOCK]: 'REJECT',
  };
  const selectDeferreds = [];
  const profileSaveDeferreds = [];
  const applyReqs = [];
  let topoFetches = 0;

  const probeDeferredsByProxy = new Map();
  const customTpl = {
    id: 'xboard',
    name: 'Race Test',
    description: 'Race test template',
    sha256: 'race-test-sha',
    updated_at: '2026-12-16T00:00:00Z',
    is_default: true,
    groups: [
      {
        name: vpnMod.GROUP_ADBLOCK,
        category: 'base',
        default_target: 'REJECT',
        preferred_candidates: ['REJECT', 'DIRECT'],
        offer_direct: true,
        offer_reject: true,
        manual_only: false,
      },
    ],
    rules: ['MATCH,' + vpnMod.GROUP_NODE_SELECT],
  };
  const makeTopo = () => defaultTopology({
    exits: [
      { node_id: 'ex-a', name: 'node-a', region: 'HK', region_label: '🇭🇰 香港', online: true },
      { node_id: 'ex-b', name: 'node-b', region: 'JP', region_label: '🇯🇵 日本', online: true },
    ],
    regions: [],
    profile: {
      route_mode: 'rule',
      template_preset: 'xboard',
      group_selections: Object.assign({}, serverSelections),
      custom_rules: [],
      adblock_enabled: true,
      cn_bypass: true,
      ipv6_policy: 'prefer_ipv4',
      revision: profileRev,
    },
    available_templates: [
      { id: 'xboard', name: 'Race Test', description: '', group_count: 1, rule_count: 1, sha256: 'race-test-sha', is_default: true },
    ],
  });

  const liveSelections = Object.assign({}, serverSelections);
  const makeStatus = () => defaultStatus({
    running: true,
    gateway_mode: 'proxy',
    template_preset: 'xboard',
    template_sha256: 'race-test-sha',
    groups: {
      groups: [
        {
          name: vpnMod.GROUP_NODE_SELECT,
          type: 'select',
          selected: liveSelections[vpnMod.GROUP_NODE_SELECT],
          members: [{ name: '📍 node-a' }, { name: '📍 node-b' }, { name: 'DIRECT' }],
        },
        {
          name: vpnMod.GROUP_ADBLOCK,
          type: 'select',
          selected: liveSelections[vpnMod.GROUP_ADBLOCK],
          members: [{ name: 'REJECT' }, { name: 'DIRECT' }],
        },
      ],
    },
  });

  const h = createHarness({
    i18n: i18nMod,
    invoke: async (cmd, payload) => {
      if (cmd === 'cmd_vpn_topology') {
        topoFetches += 1;
        return makeTopo();
      }
      if (cmd === 'cmd_vpn_status') return makeStatus();
      if (cmd === 'cmd_vpn_templates') return [];
      if (cmd === 'cmd_vpn_template_get') return customTpl;
      if (cmd === 'cmd_vpn_ip_info') return { ip: '1.1.1.1' };
      if (cmd === 'cmd_vpn_select_member' || cmd === 'cmd_vpn_select_group') {
        const d = makeDeferred();
        selectDeferreds.push({ payload, d });
        return d.promise;
      }
      if (cmd === 'cmd_vpn_probe_group') {
        throw new Error('Command cmd_vpn_probe_group not found');
      }
      if (cmd === 'cmd_vpn_profile_save') {
        const d = makeDeferred();
        profileSaveDeferreds.push({ payload: payload.profile, d });
        return d.promise;
      }
      if (cmd === 'cmd_vpn_apply') {
        applyReqs.push(payload.req);
        return makeStatus();
      }
      if (cmd === 'cmd_vpn_probe') {
        if (!payload || !payload.proxy) return [];
        const d = makeDeferred();
        const k = payload.proxy;
        if (!probeDeferredsByProxy.has(k)) probeDeferredsByProxy.set(k, []);
        probeDeferredsByProxy.get(k).push(d);
        return d.promise;
      }
      return {};
    },
  });

  h.setView('vpn');
  await flushMicrotasks();
  h.api.switchTab('proxies');
  h.api.getState().expandedGroups[vpnMod.GROUP_ADBLOCK] = true;
  h.api.renderActiveTab(false);
  await flushMicrotasks();

  const findCardInGroup = (groupName, nodeName) => {
    const grp = findElements(
      h.byId.get('vpn-groups-grid'),
      (el) => el.classList.contains('clash-group-card') && el.dataset.vpnGroupName === groupName,
    )[0];
    return findElements(
      grp,
      (el) => el.classList.contains('clash-node-card') && el.dataset.vpnNode === nodeName,
    )[0];
  };
  const findPill = (name) => findElements(
    h.byId.get('vpn-groups-grid'),
    (el) => el.classList.contains('clash-rtt-pill') && el.dataset.vpnNodePing === name,
  )[0];

  // 1. P1 #3a: Click Group A (Node Select -> node-b) AND Group B (AdBlock -> DIRECT) concurrently.
  //    Group A confirms first while Group B is STILL in-flight (unconfirmed).
  //    Background profile save MUST NOT leak unconfirmed Group B ('DIRECT')!
  findCardInGroup(vpnMod.GROUP_NODE_SELECT, '📍 node-b').click();
  findCardInGroup(vpnMod.GROUP_ADBLOCK, 'DIRECT').click();
  await flushMicrotasks();
  assert.equal(selectDeferreds.length, 2);

  // Confirm ONLY Group A!
  liveSelections[vpnMod.GROUP_NODE_SELECT] = '📍 node-b';
  selectDeferreds[0].d.resolve(makeStatus());
  await flushMicrotasks();

  assert.equal(profileSaveDeferreds.length, 1, 'Only one serialized background profile save must be in flight');
  assert.equal(profileSaveDeferreds[0].payload.expected_revision, 10);
  assert.equal(profileSaveDeferreds[0].payload.group_selections[vpnMod.GROUP_NODE_SELECT], '📍 node-b');
  assert.equal(
    profileSaveDeferreds[0].payload.group_selections[vpnMod.GROUP_ADBLOCK],
    'REJECT',
    'Unconfirmed in-flight Group B selection must NOT leak into Group A profile save',
  );

  // Now Group B confirms WHILE Group A's profile save is STILL in flight!
  // Single-flight queue MUST NOT launch a second concurrent cmd_vpn_profile_save!
  liveSelections[vpnMod.GROUP_ADBLOCK] = 'DIRECT';
  selectDeferreds[1].d.resolve(makeStatus());
  await flushMicrotasks();
  assert.equal(
    profileSaveDeferreds.length,
    1,
    'Second group confirmation must coalesce into serialized queue while first save is in flight',
  );

  // Resolve save #1 -> server rev advances 10 -> 11 -> queue automatically drains save #2 with rev 11!
  profileRev = 11;
  serverSelections = Object.assign({}, profileSaveDeferreds[0].payload.group_selections);
  profileSaveDeferreds[0].d.resolve(Object.assign({}, profileSaveDeferreds[0].payload, { revision: 11 }));
  await flushMicrotasks();

  assert.equal(profileSaveDeferreds.length, 2, 'Queued save #2 must drain sequentially after save #1');
  assert.equal(profileSaveDeferreds[1].payload.expected_revision, 11, 'Save #2 must use updated revision 11');
  assert.equal(profileSaveDeferreds[1].payload.group_selections[vpnMod.GROUP_NODE_SELECT], '📍 node-b');
  assert.equal(profileSaveDeferreds[1].payload.group_selections[vpnMod.GROUP_ADBLOCK], 'DIRECT');

  // 2. P1 #3b: Save #2 hits a 409 revision conflict (another device bumped rev to 15) ->
  //    must refresh cmd_vpn_topology once and retry with revision 15 & merged confirmed selections!
  profileRev = 15;
  serverSelections = {
    [vpnMod.GROUP_NODE_SELECT]: '📍 node-a',
    [vpnMod.GROUP_ADBLOCK]: 'REJECT',
    '📺 YouTube': '📍 node-a',
  };
  const topoBeforeConflict = topoFetches;
  profileSaveDeferreds[1].d.reject(new Error('vpn profile revision conflict: expected revision 11 (HTTP 409)'));
  await flushMicrotasks();

  assert.equal(topoFetches, topoBeforeConflict + 1, '409 conflict must refresh topology once');
  assert.equal(profileSaveDeferreds.length, 3, '409 conflict must retry cmd_vpn_profile_save once');
  assert.equal(profileSaveDeferreds[2].payload.expected_revision, 15, 'Retry must use refreshed revision 15');
  assert.equal(profileSaveDeferreds[2].payload.group_selections[vpnMod.GROUP_NODE_SELECT], '📍 node-b');
  assert.equal(profileSaveDeferreds[2].payload.group_selections[vpnMod.GROUP_ADBLOCK], 'DIRECT');
  assert.equal(
    profileSaveDeferreds[2].payload.group_selections['📺 YouTube'],
    '📍 node-a',
    'Rebased retry must preserve unrelated group selection from refreshed server profile',
  );
  profileRev = 16;
  serverSelections = Object.assign({}, profileSaveDeferreds[2].payload.group_selections);
  profileSaveDeferreds[2].d.resolve(Object.assign({}, profileSaveDeferreds[2].payload, { revision: 16 }));
  await flushMicrotasks();

  // 3. P1 #3c: Overlapping Save & Apply waits for active background sync, uses latest revision,
  //    and excludes in-flight group switches from cmd_vpn_apply so it never restores stale values!
  const ruleRaceEl = h.byId.get('vpn-rule-input');
  ruleRaceEl.value = 'DOMAIN,race-guard.example.com,DIRECT';
  h.byId.get('vpn-rule-add').click();
  // Start a new switch on AdBlock -> 'REJECT' (left in-flight while Save & Apply runs!).
  findCardInGroup(vpnMod.GROUP_ADBLOCK, 'REJECT').click();
  await flushMicrotasks();
  assert.equal(selectDeferreds.length, 3);

  const savePromise = h.api.saveLocalSettings();
  await flushMicrotasks();
  assert.equal(profileSaveDeferreds.length, 4);
  assert.equal(profileSaveDeferreds[3].payload.expected_revision, 16);
  assert.equal(
    profileSaveDeferreds[3].payload.group_selections[vpnMod.GROUP_ADBLOCK],
    'DIRECT',
    'Save & Apply profile write must keep last confirmed AdBlock selection while new switch is in flight',
  );
  profileRev = 17;
  profileSaveDeferreds[3].d.resolve(Object.assign({}, profileSaveDeferreds[3].payload, { revision: 17 }));
  await savePromise;
  assert.equal(applyReqs.length, 1);
  assert.equal(
    Object.prototype.hasOwnProperty.call(applyReqs[0].group_selections, vpnMod.GROUP_ADBLOCK),
    false,
    'Save & Apply cmd_vpn_apply must exclude in-flight group so it never overwrites pending click',
  );
  assert.equal(applyReqs[0].group_selections[vpnMod.GROUP_NODE_SELECT], '📍 node-b');
  // Settle the in-flight AdBlock switch cleanly.
  liveSelections[vpnMod.GROUP_ADBLOCK] = 'REJECT';
  selectDeferreds[2].d.resolve(makeStatus());
  await flushMicrotasks();
  assert.equal(profileSaveDeferreds.length, 5);
  profileRev = 18;
  profileSaveDeferreds[4].d.resolve(Object.assign({}, profileSaveDeferreds[4].payload, { revision: 18 }));
  await flushMicrotasks();

  // 4. P2 #4: Canonical per-target probe generation numbers prevent stale slow completions
  //    from overwriting newer measurements across overlapping single-node & batch probes!
  // 4a: Start single-node probe on node-a (gen 1), then start batch probe (gen 2 for node-a).
  //     Batch resolves 33 ms FIRST; slow single-node resolves 999 ms LATER -> 33 ms MUST win!
  probeDeferredsByProxy.clear();
  findPill('📍 node-a').click();
  await flushMicrotasks();
  assert.equal(probeDeferredsByProxy.get('📍 node-a').length, 1);

  const groupProbeBtn = findElements(
    h.byId.get('vpn-groups-grid'),
    (el) => el.classList.contains('clash-group-probe-btn'),
  )[0];
  groupProbeBtn.click();
  for (let i = 0; i < 4; i++) {
    h.clock.advance(100);
    await flushMicrotasks();
  }
  assert.equal(probeDeferredsByProxy.get('📍 node-a').length, 2, 'Batch probe launches gen 2 for node-a');

  // Resolve newer batch probe (gen 2) FIRST with 33 ms.
  probeDeferredsByProxy.get('📍 node-a')[1].resolve([{ target: '📍 node-a', ok: true, rtt_ms: 33 }]);
  await flushMicrotasks();
  assert.equal(h.api.getState().delayMap['📍 node-a'], 33);

  // Now resolve older slow single-node probe (gen 1) with 999 ms -> MUST be discarded!
  probeDeferredsByProxy.get('📍 node-a')[0].resolve([{ target: '📍 node-a', ok: true, rtt_ms: 999 }]);
  await flushMicrotasks();
  assert.equal(h.api.getState().delayMap['📍 node-a'], 33, 'Stale single-node probe must NEVER overwrite newer batch result');

  // 4b: Reverse direction — while batch probe (gen 2) is STILL in-flight for node-b,
  //     click node-b pill directly (gen 3). Single-node resolves 19 ms FIRST;
  //     older batch resolves 888 ms LATER -> 19 ms MUST win!
  assert.equal(probeDeferredsByProxy.get('📍 node-b').length, 1);
  findPill('📍 node-b').click();
  await flushMicrotasks();
  assert.equal(probeDeferredsByProxy.get('📍 node-b').length, 2, 'Single-node click launches gen 3 for node-b');

  probeDeferredsByProxy.get('📍 node-b')[1].resolve([{ target: '📍 node-b', ok: true, rtt_ms: 19 }]);
  await flushMicrotasks();
  assert.equal(h.api.getState().delayMap['📍 node-b'], 19);

  probeDeferredsByProxy.get('📍 node-b')[0].resolve([{ target: '📍 node-b', ok: true, rtt_ms: 888 }]);
  await flushMicrotasks();
  assert.equal(h.api.getState().delayMap['📍 node-b'], 19, 'Stale batch probe must NEVER overwrite newer single-node result');
}

async function checkYacdMetaRedesignStreamingRulesProvidersAndMasterDetailAdmin() {
  // 1. Pure XBoard/router ordering, rule type classes, rule providers extraction, and Admin node filtering!
  assert.ok(vpnMod.compareNodeNamesXboard('alpha-01', '香港-01') < 0, 'English names sort before Chinese names');
  assert.ok(vpnMod.compareNodeNamesXboard('beta-01', 'DIRECT') < 0, 'DIRECT always sorts last');

  const rawMembers = [
    'DIRECT',
    'REJECT',
    vpnMod.GROUP_AUTO_SELECT,
    '🇯🇵 日本',
    '📍 tokyo-01',
    'hk-edge-02',
    'hk-edge-01',
    '🇭🇰 香港',
  ];
  const sortedMembers = vpnMod.sortGroupMembersXboardOrder(rawMembers, {
    regionNames: new Set(['🇯🇵 日本', '🇭🇰 香港']),
    otherGroupNames: new Set([vpnMod.GROUP_AUTO_SELECT, '📍 tokyo-01']),
  });
  assert.deepEqual(
    sortedMembers,
    ['hk-edge-01', 'hk-edge-02', '📍 tokyo-01', '🇯🇵 日本', '🇭🇰 香港', vpnMod.GROUP_AUTO_SELECT, 'REJECT', 'DIRECT'],
    'XBoard $choiceRank must order leaves -> 📍 city -> country -> meta groups -> REJECT -> DIRECT last',
  );

  const rawGroups = [
    { name: vpnMod.GROUP_FINAL, kind: 'select' },
    { name: '📺 YouTube', kind: 'select' },
    { name: '📍 jp-01', kind: 'url-test' },
    { name: '🇯🇵 日本', kind: 'url-test' },
    { name: vpnMod.GROUP_DOMESTIC, kind: 'select' },
    { name: vpnMod.GROUP_NODE_SELECT, kind: 'select' },
    { name: vpnMod.GROUP_AUTO_SELECT, kind: 'url-test' },
    { name: 'Anthropic · Claude', kind: 'select' },
    { name: '🇭🇰 香港', kind: 'url-test' },
  ];
  const sortedGroupNames = vpnMod.sortGroupsRouterOrder(rawGroups).map((g) => g.name);
  assert.deepEqual(
    sortedGroupNames,
    [
      vpnMod.GROUP_NODE_SELECT,
      vpnMod.GROUP_AUTO_SELECT,
      '🇭🇰 香港',
      '🇯🇵 日本',
      '📍 jp-01',
      '📺 YouTube',
      'Anthropic · Claude',
      vpnMod.GROUP_DOMESTIC,
      vpnMod.GROUP_FINAL,
    ],
    'Router group order must be Meta -> Country -> 📍 City/Exit -> Business -> Catch-all/Fixed',
  );

  assert.equal(vpnMod.ruleTypeClass('DOMAIN-SUFFIX'), 'is-domain');
  assert.equal(vpnMod.ruleTypeClass('RULE-SET'), 'is-ruleset');
  assert.equal(vpnMod.ruleTypeClass('IP-CIDR'), 'is-ip');
  assert.equal(vpnMod.ruleTypeClass('GEOIP'), 'is-geo');
  assert.equal(vpnMod.ruleTypeClass('PROCESS-NAME'), 'is-other');
  assert.equal(vpnMod.ruleTypeClass('MATCH'), 'is-match');

  const extractedProviders = vpnMod.extractRuleProviders(
    {
      rule_providers: {
        reject_domains: { behavior: 'domain', vehicleType: 'HTTP', ruleCount: 12450, updatedAt: '2026-12-16T08:00:00Z' },
      },
    },
    {
      rule_providers: {
        reject_domains: { type: 'http', behavior: 'domain', format: 'mrs', url: 'https://example.com/reject.mrs' },
      },
    },
    ['RULE-SET,reject_domains,🛑 广告拦截', 'RULE-SET,ai_domains,Anthropic · Claude'],
  );
  assert.equal(extractedProviders.length, 2, 'Must merge template, live status, and RULE-SET fallback providers');
  assert.equal(extractedProviders.find((p) => p.name === 'reject_domains').ruleCount, 12450);
  assert.equal(extractedProviders.find((p) => p.name === 'reject_domains').live, true);
  assert.equal(extractedProviders.find((p) => p.name === 'ai_domains').behavior, 'domain');

  const sampleAdminNodes = [
    { node_id: 'n1', name: 'po0-gz', display_name: 'Guangzhou Edge', vpn_role: 'entry', vpn_region: 'CN', vpn_region_label: '🇨🇳 中国', overlay_ip: '100.64.0.1' },
    { node_id: 'n2', name: 'tokyo-01', display_name: 'Tokyo Exit', vpn_role: 'exit', vpn_region: 'JP', vpn_region_label: '🇯🇵 日本', overlay_ip: '100.64.0.2' },
    { node_id: 'n3', name: 'hk-relay', vpn_role: 'both', vpn_region: 'HK', vpn_region_label: '🇭🇰 香港', overlay_ip: '100.64.0.3' },
    { node_id: 'n4', name: 'idle-box', vpn_role: 'none', vpn_region: '', overlay_ip: '100.64.0.4' },
  ];
  assert.equal(vpnMod.adminNodeDisplayName(sampleAdminNodes[0]), 'Guangzhou Edge');
  assert.equal(vpnMod.adminNodeDisplayName(sampleAdminNodes[2]), 'hk-relay');
  assert.equal(vpnMod.filterAdminNodes(sampleAdminNodes, {}, 'tokyo', 'all').length, 1);
  assert.equal(vpnMod.filterAdminNodes(sampleAdminNodes, {}, '', 'entry').length, 1);
  assert.equal(vpnMod.filterAdminNodes(sampleAdminNodes, {}, '', 'both').length, 1);
  assert.equal(vpnMod.filterAdminNodes(sampleAdminNodes, {}, '', 'none').length, 1);

  // 2. Runtime tests: Streaming Test All (expanded + collapsed dot strips + Home ⚡ Test), Rules & Rule Providers, Master-Detail Admin Drawer!
  let vpnRunning = true;
  let providerRefreshUnsupported = false;
  let rejectRuleCount = 12450;
  const providerRefreshCalls = [];
  const pendingProbes = new Map();

  const adminNodesFixture = () => [
    {
      node_id: 'n1',
      name: 'po0-gz',
      display_name: 'Guangzhou Entry',
      overlay_ip: '100.64.0.10',
      online: true,
      vpn_role: 'entry',
      vpn_region: 'CN',
      vpn_region_label: '🇨🇳 广州',
      vpn_public_host: 'gz.example.com',
      vpn_flow_port: 18443,
      vpn_traffic_multiplier: 1.0,
      enabled_protocols: ['vless_reality'],
      carrier_config: { priority: 80, billing_mode: 'bidirectional_2x', monthly_quota_bytes: 0, quota_reset_day: 1, soft_limit_pct: 80, hard_limit_pct: 95, traffic_policy: 'all' },
      carrier_usage: { used_bytes_billed: 5 * vpnMod.BYTES_PER_GB, monthly_quota_bytes: 0, used_pct: 0, soft_throttled: false, hard_exhausted: false, days_remaining: 20 },
    },
    {
      node_id: 'n2',
      name: 'jp-tokyo-01',
      display_name: 'Tokyo Exit Alpha',
      overlay_ip: '100.64.0.11',
      online: true,
      vpn_role: 'exit',
      vpn_region: 'JP',
      vpn_region_label: '🇯🇵 日本',
      vpn_public_host: 'jp.example.com',
      vpn_flow_port: 18443,
      vpn_traffic_multiplier: 1.5,
      enabled_protocols: ['vless_reality', 'hysteria2'],
      carrier_config: { priority: 90, billing_mode: 'single_leg_egress', monthly_quota_bytes: 2048 * vpnMod.BYTES_PER_GB, quota_reset_day: 1, soft_limit_pct: 80, hard_limit_pct: 95, traffic_policy: 'all' },
      carrier_usage: { used_bytes_billed: 12 * vpnMod.BYTES_PER_GB, monthly_quota_bytes: 2048 * vpnMod.BYTES_PER_GB, used_pct: 0.6, soft_throttled: false, hard_exhausted: false, days_remaining: 20 },
    },
    {
      node_id: 'n3',
      name: 'off-node',
      overlay_ip: '100.64.0.12',
      online: false,
      vpn_role: 'none',
      vpn_region: '',
      vpn_region_label: '',
      vpn_public_host: '',
      vpn_flow_port: 18443,
      vpn_traffic_multiplier: 1.0,
      enabled_protocols: [],
      carrier_config: { priority: 50, billing_mode: 'bidirectional_2x', monthly_quota_bytes: 0, quota_reset_day: 1, soft_limit_pct: 80, hard_limit_pct: 95, traffic_policy: 'all' },
      carrier_usage: null,
    },
  ];

  const tplWithProviders = {
    id: 'xboard',
    name: 'Router Smart',
    description: 'Router Smart template',
    sha256: 'router-sha-99',
    updated_at: '2026-12-16T08:00:00Z',
    is_default: true,
    groups: [
      { name: vpnMod.GROUP_FINAL, category: 'base', default_target: vpnMod.GROUP_NODE_SELECT, preferred_candidates: [vpnMod.GROUP_NODE_SELECT, 'DIRECT'], offer_direct: true },
      { name: 'Anthropic · Claude', category: 'ai', default_target: '🇯🇵 日本', preferred_candidates: ['🇯🇵 日本', '🇭🇰 香港', 'DIRECT'], offer_direct: true },
    ],
    rule_providers: {
      reject_domains: { type: 'http', behavior: 'domain', format: 'mrs', url: 'https://rules.example.com/reject.mrs', interval: 86400 },
      apple_cn: { type: 'file', behavior: 'domain', format: 'yaml', path: './ruleset/apple_cn.yaml' },
    },
    rules: [
      'RULE-SET,reject_domains,🛑 广告拦截',
      'DOMAIN-SUFFIX,anthropic.com,Anthropic · Claude',
      'IP-CIDR,198.18.0.0/16,DIRECT,no-resolve',
      'GEOIP,CN,🎯 全球直连',
      'MATCH,🐟 漏网之鱼',
    ],
  };

  const makeLiveStatus = () => defaultStatus({
    running: vpnRunning,
    gateway_mode: vpnRunning ? 'proxy' : 'off',
    template_preset: 'xboard',
    template_sha256: 'router-sha-99',
    rule_providers: vpnRunning
      ? {
          reject_domains: { behavior: 'domain', vehicleType: 'HTTP', format: 'mrs', ruleCount: rejectRuleCount, updatedAt: '2026-12-16T08:15:00Z' },
          apple_cn: { behavior: 'domain', vehicleType: 'File', format: 'yaml', ruleCount: 312, updatedAt: '2026-12-15T10:00:00Z' },
        }
      : undefined,
    groups: {
      groups: [
        {
          name: vpnMod.GROUP_FINAL,
          type: 'select',
          selected: vpnMod.GROUP_NODE_SELECT,
          members: [{ name: vpnMod.GROUP_NODE_SELECT }, { name: 'DIRECT' }],
        },
        {
          name: 'Anthropic · Claude',
          type: 'select',
          selected: '📍 fast-jp',
          members: [
            { name: 'DIRECT' },
            { name: '🇯🇵 日本' },
            { name: '📍 fast-jp' },
            { name: '📍 mid-hk' },
            { name: '📍 slow-us' },
            { name: '📍 dead-sg' },
          ],
        },
        {
          name: '🇯🇵 日本',
          type: 'url-test',
          selected: '📍 fast-jp',
          members: [{ name: '📍 fast-jp' }],
        },
        {
          name: vpnMod.GROUP_NODE_SELECT,
          type: 'select',
          selected: '📍 fast-jp',
          members: [
            { name: 'DIRECT' },
            { name: '🇯🇵 日本' },
            { name: '📍 slow-us' },
            { name: '📍 fast-jp' },
            { name: '📍 mid-hk' },
            { name: '📍 dead-sg' },
          ],
        },
      ],
    },
  });

  const h = createHarness({
    i18n: i18nMod,
    invoke: async (cmd, payload) => {
      if (cmd === 'cmd_vpn_topology') {
        return defaultTopology({
          is_admin: true,
          exits: [
            { node_id: 'e1', name: 'fast-jp', region: 'JP', region_label: '🇯🇵 日本', online: true },
            { node_id: 'e2', name: 'mid-hk', region: 'HK', region_label: '🇭🇰 香港', online: true },
            { node_id: 'e3', name: 'slow-us', region: 'US', region_label: '🇺🇸 美国', online: true },
            { node_id: 'e4', name: 'dead-sg', region: 'SG', region_label: '🇸🇬 新加坡', online: true },
          ],
          regions: [{ region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['e1'], online_count: 1 }],
        });
      }
      if (cmd === 'cmd_vpn_status') return makeLiveStatus();
      if (cmd === 'cmd_vpn_template_get') return tplWithProviders;
      if (cmd === 'cmd_vpn_probe') {
        const d = makeDeferred();
        const key = payload.proxy || payload.group;
        if (!pendingProbes.has(key)) pendingProbes.set(key, []);
        pendingProbes.get(key).push(d);
        return d.promise;
      }
      if (cmd === 'cmd_vpn_refresh_rule_provider') {
        providerRefreshCalls.push(payload);
        if (providerRefreshUnsupported) throw new Error('Command cmd_vpn_refresh_rule_provider not found');
        rejectRuleCount += 100;
        return { ok: true };
      }
      if (cmd === 'cmd_vpn_admin_nodes') return { nodes: adminNodesFixture() };
      if (cmd === 'cmd_vpn_admin_grants') return { members: [] };
      if (cmd === 'cmd_vpn_admin_transit_list') return { policies: [] };
      if (cmd === 'cmd_vpn_admin_node_update') return adminNodesFixture()[0];
      return {};
    },
  });

  h.setView('vpn');
  await flushMicrotasks();

  // 2a. Home card: removed top-left identity block + Home ⚡ Test streams per-node into quick selector immediately!
  assert.equal(h.byId.get('vpn-hero-dot'), undefined);
  assert.equal(h.byId.get('vpn-stat-exit'), undefined);
  assert.equal(h.byId.get('vpn-client-zone-chip'), undefined);
  assert.equal(h.byId.get('vpn-stat-path'), undefined);
  assert.ok(h.byId.get('vpn-home-proxy-title'), 'Home card must render clean Current Proxy header');

  h.byId.get('vpn-btn-probe-home').click();
  for (let i = 0; i < 4; i++) {
    h.clock.advance(80);
    await flushMicrotasks();
  }
  assert.ok(pendingProbes.has('📍 fast-jp') && pendingProbes.has('📍 mid-hk'), 'Home ⚡ Test must fire per-node probes');
  pendingProbes.get('📍 fast-jp')[0].resolve([{ target: '📍 fast-jp', ok: true, rtt_ms: 28 }]);
  await flushMicrotasks();
  const quickNodeText = collectText(h.byId.get('vpn-home-quick-node'));
  assert.ok(quickNodeText.includes('28 ms'), 'Home quick node selector must update immediately when fast node resolves');
  // Settle all remaining Home probes so batch finishes cleanly before Proxies Test All
  for (let round = 0; round < 6; round++) {
    for (const [k, defs] of pendingProbes.entries()) {
      for (const d of defs) {
        d.resolve([{ target: k, ok: true, rtt_ms: k === '📍 fast-jp' ? 28 : 95 }]);
      }
    }
    h.clock.advance(200);
    await flushMicrotasks();
  }
  assert.equal(h.api.getState().activeProbeBatches, 0, 'Home Test batch must settle cleanly');

  // 2b. Proxies page: True 2-column independent masonry layout, two-row header with nested selection chain,
  //     always-visible status dot strip (with selected hollow ring), default expanded Meta+Country groups,
  //     1-Col/2-Col toggle persistence, and TRUE streaming Test All!
  pendingProbes.clear();
  h.api.switchTab('proxies');
  const groupsGrid = h.byId.get('vpn-groups-grid');
  assert.ok(groupsGrid.classList.contains('clash-groups-masonry'), 'Proxies must default to 2-column independent masonry layout');
  const masonryCols = findElements(groupsGrid, (el) => el.classList.contains('clash-groups-col'));
  assert.equal(masonryCols.length, 2, '2-column masonry must render exactly 2 independent column containers');
  const leftCards = findElements(masonryCols[0], (el) => el.classList.contains('clash-group-card'));
  const rightCards = findElements(masonryCols[1], (el) => el.classList.contains('clash-group-card'));
  assert.deepEqual(
    leftCards.map((c) => c.dataset.vpnGroupName),
    [vpnMod.GROUP_NODE_SELECT, vpnMod.GROUP_FAILOVER, '🇭🇰 香港', '🇸🇬 新加坡', 'Anthropic · Claude'],
    'Left masonry column must receive even-indexed router-ordered groups (0, 2, 4, 6, 8)',
  );
  assert.deepEqual(
    rightCards.map((c) => c.dataset.vpnGroupName),
    [vpnMod.GROUP_AUTO_SELECT, vpnMod.GROUP_LOAD_BALANCE, '🇯🇵 日本', '🇺🇸 美国', vpnMod.GROUP_FINAL],
    'Right masonry column must receive odd-indexed router-ordered groups (1, 3, 5, 7, 9)',
  );
  const expectedRouterOrder = [
    vpnMod.GROUP_NODE_SELECT,
    vpnMod.GROUP_AUTO_SELECT,
    vpnMod.GROUP_FAILOVER,
    vpnMod.GROUP_LOAD_BALANCE,
    '🇭🇰 香港',
    '🇯🇵 日本',
    '🇸🇬 新加坡',
    '🇺🇸 美国',
    'Anthropic · Claude',
    vpnMod.GROUP_FINAL,
  ];
  const groupCards = findElements(groupsGrid, (el) => el.classList.contains('clash-group-card'));
  const interleavedOrder = [];
  for (let i = 0; i < Math.max(leftCards.length, rightCards.length); i += 1) {
    if (leftCards[i]) interleavedOrder.push(leftCards[i].dataset.vpnGroupName);
    if (rightCards[i]) interleavedOrder.push(rightCards[i].dataset.vpnGroupName);
  }
  assert.deepEqual(interleavedOrder, expectedRouterOrder, 'Interleaved masonry columns must match exact router order');

  // Default expanded groups: ONLY primary selector (🚀 节点选择) starts open; all other groups start collapsed with dot strips!
  const mainDefaultCard = groupCards.find((x) => x.dataset.vpnGroupName === vpnMod.GROUP_NODE_SELECT);
  assert.ok(mainDefaultCard.classList.contains('is-open'), 'Primary selector group 🚀 节点选择 must expand by default');
  for (const name of expectedRouterOrder.slice(1)) {
    const c = groupCards.find((x) => x.dataset.vpnGroupName === name);
    assert.equal(c.classList.contains('is-open'), false, `Non-primary group ${name} must start collapsed by default`);
  }
  const anthropicCard = groupCards.find((c) => c.dataset.vpnGroupName === 'Anthropic · Claude');
  const finalCard = groupCards.find((c) => c.dataset.vpnGroupName === vpnMod.GROUP_FINAL);

  // Row 2 nested selection chain: 🐟 漏网之鱼 -> 🚀 节点选择 -> 📍 fast-jp!
  const finalChain = findElements(finalCard, (el) => el.classList.contains('clash-group-chain'))[0];
  assert.ok(finalChain, 'Collapsed card must still render Row 2 selection chain');
  assert.equal(finalChain.textContent, vpnMod.GROUP_NODE_SELECT + ' › 📍 fast-jp', 'Nested selection chain must show › hops');

  // Row 2 status dot strip is ALWAYS visible in BOTH expanded AND collapsed cards, with active ring `.is-selected`!
  const mainCard = leftCards[0];
  const mainDots = findElements(mainCard, (el) => el.classList.contains('clash-status-dot'));
  assert.ok(mainDots.length >= 5, 'Expanded card must ALSO render Row 2 status dot strip');
  const mainSelectedDot = mainDots.find((d) => d.classList.contains('is-selected'));
  assert.ok(mainSelectedDot && mainSelectedDot.dataset.vpnDotNode === '📍 fast-jp', 'Active node dot must carry .is-selected ring class');

  // Title-case Clash type badges & right-aligned SVG chevrons
  const kindBadges = findElements(groupsGrid, (el) => el.classList.contains('clash-group-kind-badge')).map((b) => b.textContent);
  assert.ok(kindBadges.includes('Selector') && kindBadges.includes('URLTest') && kindBadges.includes('Fallback') && kindBadges.includes('LoadBalance'), 'Group headers must show Clash title-case type badges');
  assert.equal(findElements(groupsGrid, (el) => el.classList.contains('clash-group-chevron')).length, 10);

  // 1-Col / 2-Col layout toggle persists to localStorage and toggles masonry cleanly!
  h.groupLayoutBtns.find((b) => b.dataset.vpnGroupLayout === '1').click();
  assert.ok(groupsGrid.classList.contains('clash-group-stack'), '1 Col mode must switch grid to single-column .clash-group-stack');
  assert.equal(findElements(groupsGrid, (el) => el.classList.contains('clash-groups-col')).length, 0);
  assert.deepEqual(
    findElements(groupsGrid, (el) => el.classList.contains('clash-group-card')).map((c) => c.dataset.vpnGroupName),
    expectedRouterOrder,
    '1 Col mode must render all groups directly in exact router order',
  );
  assert.equal(JSON.parse(h.localStorage.getItem('mh_vpn_proxy_prefs')).groupLayout, '1', '1 Col preference must persist to localStorage');

  h.groupLayoutBtns.find((b) => b.dataset.vpnGroupLayout === '2').click();
  assert.ok(groupsGrid.classList.contains('clash-groups-masonry'), '2 Cols toggle must restore 2-column masonry');
  assert.equal(JSON.parse(h.localStorage.getItem('mh_vpn_proxy_prefs')).groupLayout, '2', '2 Cols preference must persist to localStorage');

  // Refresh card references after toggling layout back to 2 Cols
  const masonryCardsAfter = findElements(groupsGrid, (el) => el.classList.contains('clash-group-card'));
  const mainCardLive = masonryCardsAfter.find((c) => c.dataset.vpnGroupName === vpnMod.GROUP_NODE_SELECT);
  const anthropicCardLive = masonryCardsAfter.find((c) => c.dataset.vpnGroupName === 'Anthropic · Claude');
  const finalCardLive = masonryCardsAfter.find((c) => c.dataset.vpnGroupName === vpnMod.GROUP_FINAL);

  // Expanded first group follows XBoard $choiceRank (📍 exits -> 🇯🇵 日本 -> DIRECT last)
  const firstGroupNodes = findElements(mainCardLive, (el) => el.classList.contains('clash-node-card')).map((el) => el.dataset.vpnNode);
  assert.equal(firstGroupNodes[firstGroupNodes.length - 1], 'DIRECT', 'DIRECT must sort last in expanded node grid');
  assert.ok(firstGroupNodes.indexOf('📍 fast-jp') < firstGroupNodes.indexOf('🇯🇵 日本'), 'City/Exit nodes must sort before country groups');

  // Collapsed Anthropic group renders Row 2 .clash-group-dots status dot strip!
  const anthropicDots = findElements(anthropicCardLive, (el) => el.classList.contains('clash-status-dot'));
  assert.ok(anthropicDots.length >= 4, 'Collapsed policy group must render status dot strip for non-preset nodes');

  // Click ⚡ Test All -> marks expanded pills, expanded Row 2 dots, AND collapsed Row 2 dots testing in-place (ZERO grid teardown!)
  const gridReplaceBefore = groupsGrid.replaceCount;
  h.byId.get('vpn-btn-probe').click();
  for (let i = 0; i < 6; i++) {
    h.clock.advance(80);
    await flushMicrotasks();
  }
  assert.equal(groupsGrid.replaceCount, gridReplaceBefore, 'Test All must stream in-place with ZERO grid rebuild');
  const findDot = (name) => findElements(anthropicCardLive, (el) => el.classList.contains('clash-status-dot') && el.dataset.vpnDotNode === name)[0];
  const findExpandedDot = (name) => findElements(mainCardLive, (el) => el.classList.contains('clash-status-dot') && el.dataset.vpnDotNode === name)[0];
  const findPill = (name) => findElements(mainCardLive, (el) => el.classList.contains('clash-rtt-pill') && el.dataset.vpnNodePing === name)[0];
  assert.ok(findDot('📍 fast-jp').classList.contains('clash-dot-testing'), 'Collapsed dot must pulse while testing');
  assert.ok(findExpandedDot('📍 fast-jp').classList.contains('clash-dot-testing'), 'Expanded Row 2 dot must ALSO pulse while testing');
  assert.ok(findPill('📍 fast-jp').classList.contains('is-testing'), 'Expanded pill must spin while testing');

  // Resolve ONLY fast-jp -> expanded pill, expanded Row 2 dot, collapsed Row 2 dot, AND nested header RTT turn green IMMEDIATELY!
  pendingProbes.get('📍 fast-jp')[0].resolve([{ target: '📍 fast-jp', ok: true, rtt_ms: 44 }]);
  await flushMicrotasks();
  assert.equal(findPill('📍 fast-jp').textContent, '44 ms');
  assert.ok(findPill('📍 fast-jp').classList.contains('clash-rtt-good'));
  assert.ok(findExpandedDot('📍 fast-jp').classList.contains('clash-dot-good'), 'Expanded Row 2 status dot must update live to green (<250ms)');
  assert.ok(findDot('📍 fast-jp').classList.contains('clash-dot-good'), 'Collapsed status dot must update live to green (<250ms)');
  assert.ok(findDot('📍 mid-hk').classList.contains('clash-dot-testing'), 'Unresolved node dot must remain testing');
  const finalHeaderRtt = findElements(finalCardLive, (el) => el.classList.contains('clash-rtt'))[0];
  assert.ok(finalHeaderRtt && finalHeaderRtt.textContent === '44 ms', 'Nested parent group header must inherit leaf node live latency in-place');

  // Resolve mid-hk (310ms -> blue), slow-us (480ms -> amber), dead-sg (timeout x2 -> red), 🇯🇵 日本 (48ms -> green)
  pendingProbes.get('📍 mid-hk')[0].resolve([{ target: '📍 mid-hk', ok: true, rtt_ms: 310 }]);
  pendingProbes.get('📍 slow-us')[0].resolve([{ target: '📍 slow-us', ok: true, rtt_ms: 480 }]);
  pendingProbes.get('📍 dead-sg')[0].resolve([{ target: '📍 dead-sg', ok: false, rtt_ms: null, error: 'timeout' }]);
  await flushMicrotasks();
  pendingProbes.get('📍 dead-sg')[1].resolve([{ target: '📍 dead-sg', ok: false, rtt_ms: null, error: 'timeout' }]);
  if (pendingProbes.get('🇯🇵 日本')) pendingProbes.get('🇯🇵 日本')[0].resolve([{ target: '🇯🇵 日本', ok: true, rtt_ms: 48 }]);
  await flushMicrotasks();
  assert.ok(findDot('📍 mid-hk').classList.contains('clash-dot-mid'), '250-399ms dot must turn blue');
  assert.ok(findDot('📍 slow-us').classList.contains('clash-dot-warn'), '>=400ms dot must turn amber');
  assert.ok(findDot('📍 dead-sg').classList.contains('clash-dot-bad'), 'Timeout dot must turn red');
  assert.equal(groupsGrid.replaceCount, gridReplaceBefore, 'Entire Test All stream must complete with ZERO grid rebuilds');

  // Drain any remaining group probes from Test All so activeProbeBatches returns to 0
  for (let round = 0; round < 4; round++) {
    for (const [k, defs] of pendingProbes.entries()) {
      for (const d of defs) {
        d.resolve([{ target: k, ok: true, rtt_ms: 88 }]);
      }
    }
    h.clock.advance(200);
    await flushMicrotasks();
  }
  assert.equal(h.api.getState().activeProbeBatches, 0, 'Proxies Test All batch must settle cleanly');

  // Collapsing all groups persists across subsequent refreshes (user preference never overwritten by defaults!)
  h.byId.get('vpn-btn-expand-all').click(); // all 10 open
  assert.equal(findElements(groupsGrid, (el) => el.classList.contains('clash-group-card') && el.classList.contains('is-open')).length, 10);
  h.byId.get('vpn-btn-expand-all').click(); // collapse all 10
  assert.equal(findElements(groupsGrid, (el) => el.classList.contains('clash-group-card') && el.classList.contains('is-open')).length, 0);
  h.api.renderActiveTab(false);
  assert.equal(findElements(groupsGrid, (el) => el.classList.contains('clash-group-card') && el.classList.contains('is-open')).length, 0, 'Explicitly collapsed groups must stay collapsed on re-render');

  // 2c. Rules Page: Yacd-meta Rules table + copyable payload + Add Rule drawer + Rule Providers sub-tab!
  h.api.switchTab('rules');
  assert.equal(h.byId.get('vpn-rules-count').textContent, '5');
  assert.equal(h.byId.get('vpn-rule-providers-count').textContent, '2');
  const ruleHeaderRows = findElements(h.byId.get('vpn-rules-list'), (el) => el.classList.contains('vpn-rules-row') && el.classList.contains('is-head'));
  assert.equal(ruleHeaderRows.length, 1, 'Rules table must render Yacd-meta column header row');
  const ruleRows = findElements(h.byId.get('vpn-rules-list'), (el) => el.classList.contains('vpn-rules-row') && !el.classList.contains('is-head'));
  assert.equal(ruleRows.length, 5);
  assert.ok(findElements(ruleRows[0], (el) => el.classList.contains('vpn-rule-type-pill') && el.classList.contains('is-ruleset')).length === 1);
  assert.ok(findElements(ruleRows[1], (el) => el.classList.contains('vpn-rule-type-pill') && el.classList.contains('is-domain')).length === 1);

  // Clicking a rule payload copies it to clipboard!
  const payloadBtn = findElements(ruleRows[1], (el) => el.classList.contains('vpn-rules-payload'))[0];
  const copiesBefore = h.copiedTexts.length;
  payloadBtn.click();
  await flushMicrotasks();
  assert.equal(h.copiedTexts.length, copiesBefore + 1);
  assert.equal(h.copiedTexts[h.copiedTexts.length - 1], 'anthropic.com');

  // Toggle + Add Custom Rule bar open and cancel cleanly!
  assert.equal(h.byId.get('vpn-rule-add-bar').hidden, true);
  h.byId.get('vpn-btn-rule-add-toggle').click();
  assert.equal(h.byId.get('vpn-rule-add-bar').hidden, false);
  h.byId.get('vpn-rule-add-cancel').click();
  assert.equal(h.byId.get('vpn-rule-add-bar').hidden, true);

  // Switch to Rule Providers sub-tab while VPN is stopped -> shows stopped status bar!
  vpnRunning = false;
  await h.api.refreshLive(false);
  await flushMicrotasks();
  h.rulesSubtabs.find((b) => b.dataset.vpnRulesSub === 'providers').click();
  assert.equal(h.byId.get('vpn-rules-subpanel-rules').hidden, true);
  assert.equal(h.byId.get('vpn-rules-subpanel-providers').hidden, false);
  assert.equal(h.byId.get('vpn-btn-providers-update-all').hidden, false);
  assert.equal(h.byId.get('vpn-rule-providers-status').hidden, false, 'Stopped Mihomo must display clear providers status hint');
  const providerCards = findElements(h.byId.get('vpn-rule-providers-list'), (el) => el.classList.contains('vpn-provider-card'));
  assert.equal(providerCards.length, 2);
  const rejectProviderCard = providerCards.find((c) => collectText(c).includes('reject_domains'));
  assert.ok(rejectProviderCard && collectText(rejectProviderCard).includes('domain'), 'reject_domains provider card must display name and behavior');

  // Turn VPN running -> live ruleCount renders, per-provider Update & Update All call cmd_vpn_refresh_rule_provider!
  vpnRunning = true;
  await h.api.refreshLive(false);
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-rule-providers-status').hidden, true);
  assert.ok(collectText(h.byId.get('vpn-rule-providers-list')).includes('12450 rules'));
  const liveRejectCard = findElements(h.byId.get('vpn-rule-providers-list'), (el) => el.classList.contains('vpn-provider-card') && collectText(el).includes('reject_domains'))[0];
  const updateBtn = findElements(liveRejectCard, (el) => el.dataset && el.dataset.vpnProviderRefresh === 'reject_domains')[0];
  assert.ok(updateBtn, 'reject_domains card must render Update button');
  updateBtn.click();
  await flushMicrotasks();
  assert.equal(providerRefreshCalls.length, 1);
  assert.equal(providerRefreshCalls[0].name, 'reject_domains');
  assert.ok(collectText(h.byId.get('vpn-rule-providers-list')).includes('12550 rules'));

  // Update All refreshes configured providers cleanly!
  h.byId.get('vpn-btn-providers-update-all').click();
  await flushMicrotasks();
  assert.ok(providerRefreshCalls.length >= 2, 'Update All should refresh rule providers');

  // Graceful fallback when backend does not register cmd_vpn_refresh_rule_provider!
  providerRefreshUnsupported = true;
  await h.api.refreshRuleProvider('reject_domains');
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-notice').hidden, false, 'Unsupported rule provider refresh must show graceful localized notice');

  // 2d. Admin -> Nodes: Compact Master-Detail (Search, Role Filter, Card/List View Toggle, Slide-Over Drawer + Unsaved Guard)!
  h.api.switchTab('admin');
  await flushMicrotasks();
  const masterList = h.byId.get('vpn-admin-nodes-list');
  assert.equal(findElements(masterList, (el) => el.tagName === 'INPUT' || el.tagName === 'SELECT').length, 0);
  const allItems = findElements(masterList, (el) => el.classList.contains('vpn-admin-node-item'));
  assert.equal(allItems.length, 3);
  assert.ok(collectText(allItems[0]).includes('Guangzhou Entry'), 'Must display display_name || name');
  assert.ok(collectText(allItems[0]).includes('Unlimited'), 'Zero monthly quota renders Unlimited');
  assert.ok(collectText(allItems[1]).includes('Tokyo Exit Alpha') && collectText(allItems[1]).includes('P90'));

  // Search filter
  const adminSearch = h.byId.get('vpn-admin-nodes-search');
  adminSearch.value = 'Tokyo';
  adminSearch.dispatchEvent('input');
  assert.equal(findElements(masterList, (el) => el.classList.contains('vpn-admin-node-item')).length, 1);
  adminSearch.value = '';
  adminSearch.dispatchEvent('input');

  // Role filter chips
  h.adminRoleFilterBtns.find((b) => b.dataset.vpnAdminRole === 'exit').click();
  assert.equal(findElements(masterList, (el) => el.classList.contains('vpn-admin-node-item')).length, 1);
  h.adminRoleFilterBtns.find((b) => b.dataset.vpnAdminRole === 'all').click();
  assert.equal(findElements(masterList, (el) => el.classList.contains('vpn-admin-node-item')).length, 3);

  // Card / List view toggle persists to localStorage!
  assert.equal(masterList.classList.contains('is-cards'), true);
  h.adminViewToggleBtns.find((b) => b.dataset.vpnAdminNodesView === 'list').click();
  assert.equal(masterList.classList.contains('is-list'), true);
  assert.equal(JSON.parse(h.localStorage.getItem('mh_vpn_admin_nodes_view')), 'list');
  h.adminViewToggleBtns.find((b) => b.dataset.vpnAdminNodesView === 'cards').click();
  assert.equal(masterList.classList.contains('is-cards'), true);

  // Click card to open Slide-Over Drawer -> edit -> Escape shows non-blocking unsaved-change bar -> Keep Editing -> Backdrop -> Discard!
  findElements(masterList, (el) => el.classList.contains('vpn-admin-node-item'))[1].click();
  assert.equal(h.byId.get('vpn-admin-node-drawer').hidden, false);
  assert.equal(h.byId.get('vpn-admin-drawer-title').textContent, 'Tokyo Exit Alpha');

  const drawerHostInput = findElements(h.byId.get('vpn-admin-drawer-body'), (el) => el.tagName === 'INPUT' && el.placeholder === 'jp1.example.com')[0];
  drawerHostInput.value = 'jp-edited.example.com';
  drawerHostInput.dispatchEvent('input');
  assert.equal(h.api.hasDirtyDrafts(), true);

  // Escape while dirty reveals inline discard confirmation instead of silently dropping edits!
  h.doc.dispatch('keydown', { key: 'Escape' });
  assert.equal(h.byId.get('vpn-admin-node-drawer').hidden, false, 'Dirty drawer must not close silently on Escape');
  assert.equal(h.byId.get('vpn-admin-drawer-discard-bar').hidden, false, 'Dirty close attempt must show inline discard confirmation bar');

  // Keep Editing hides confirmation and preserves edits
  h.byId.get('vpn-admin-drawer-keep').click();
  assert.equal(h.byId.get('vpn-admin-drawer-discard-bar').hidden, true);
  assert.equal(h.api.getState().adminNodeDrafts.n2.vpn_public_host, 'jp-edited.example.com');

  // Reset Draft reverts cleanly without closing drawer
  h.byId.get('vpn-admin-drawer-reset').click();
  assert.equal(h.byId.get('vpn-admin-node-drawer').hidden, false);
  assert.equal(h.api.getState().adminNodeDrafts.n2.dirty, false);
  assert.equal(h.api.getState().adminNodeDrafts.n2.vpn_public_host, 'jp.example.com');

  // Dirty again -> Backdrop click -> Discard closes drawer & resets draft!
  const drawerHostInput2 = findElements(h.byId.get('vpn-admin-drawer-body'), (el) => el.tagName === 'INPUT' && el.placeholder === 'jp1.example.com')[0];
  drawerHostInput2.value = 'jp-temp.example.com';
  drawerHostInput2.dispatchEvent('input');
  h.byId.get('vpn-admin-node-drawer').click();
  assert.equal(h.byId.get('vpn-admin-drawer-discard-bar').hidden, false);
  h.byId.get('vpn-admin-drawer-discard').click();
  assert.equal(h.byId.get('vpn-admin-node-drawer').hidden, true, 'Discarding must close detail drawer');
  assert.equal(h.api.hasDirtyDrafts(), false, 'Discarding must clear dirty draft lease');

  // Open clean drawer -> Escape closes immediately!
  findElements(masterList, (el) => el.classList.contains('vpn-admin-node-item'))[0].click();
  assert.equal(h.byId.get('vpn-admin-node-drawer').hidden, false);
  h.doc.dispatch('keydown', { key: 'Escape' });
  assert.equal(h.byId.get('vpn-admin-node-drawer').hidden, true, 'Clean drawer must close immediately on Escape');

  h.setView('overview');
  assert.equal(h.clock.activeCount(), 0, 'Leaving VPN view must leave zero active timers');
}

async function checkHttpsDefaultLatencyUrlMigrationAndTabSwitchDomReuse() {
  // 1. Legacy auto-saved http://cp.cloudflare.com/generate_204 in localStorage migrates cleanly to HTTPS
  //    while preserving other saved client prefs (e.g. tun_mtu).
  const migratedProbeCalls = [];
  let liveRttMs = 45;
  const h = createHarness({
    initialView: 'vpn',
    initialStorage: {
      mh_vpn_client_prefs: JSON.stringify({
        tun_mtu: 1420,
        latency_test_url: 'http://cp.cloudflare.com/generate_204',
        latency_timeout_ms: 5000,
      }),
    },
    invoke: async (cmd, args) => {
      if (cmd === 'cmd_vpn_status') {
        return {
          running: true,
          gateway_mode: 'proxy',
          route_mode: 'rule',
          listen_addr: '127.0.0.1:7890',
          template_preset: 'xboard',
          template_sha256: 'abc12345deadbeef',
          applied_rev: 2,
          apply_state: 'applied',
          active_paths: [{ target: 'tokyo-home', rtt_ms: liveRttMs }],
          group_selections: { [vpnMod.GROUP_NODE_SELECT]: '📍 tokyo-home' },
        };
      }
      if (cmd === 'cmd_vpn_topology') {
        return {
          is_admin: false,
          exits: [
            { node_id: 'ex-jp', name: 'tokyo-home', region: 'jp', online: true, endpoints: [{ protocol: 'vless_reality' }] },
            { node_id: 'ex-sg', name: 'sg-edge', region: 'sg', online: true, endpoints: [{ protocol: 'hysteria2' }] },
          ],
          profile: {
            route_mode: 'rule',
            template_preset: 'xboard',
            group_selections: { [vpnMod.GROUP_NODE_SELECT]: '📍 tokyo-home' },
            custom_rules: [],
            cn_bypass: true,
            adblock_enabled: true,
            ipv6_policy: 'prefer_ipv4',
            revision: 2,
          },
        };
      }
      if (cmd === 'cmd_vpn_templates') {
        return { templates: [{ id: 'xboard', name: 'Smart Groups', sha256: 'abc12345deadbeef', group_count: 3, rule_count: 2 }] };
      }
      if (cmd === 'cmd_vpn_template_get') {
        return {
          id: 'xboard',
          name: 'Smart Groups',
          sha256: 'abc12345deadbeef',
          groups: [
            { name: vpnMod.GROUP_NODE_SELECT, kind: 'select', category: 'meta', editable: true, options: ['📍 tokyo-home', '📍 sg-edge', 'DIRECT'] },
            { name: vpnMod.GROUP_AUTO_SELECT, kind: 'url_test', category: 'meta', editable: false, options: ['📍 tokyo-home', '📍 sg-edge'] },
            { name: 'Anthropic · Claude', kind: 'select', category: 'ai', editable: true, options: [vpnMod.GROUP_NODE_SELECT, '📍 tokyo-home', 'DIRECT'] },
          ],
          rules: ['MATCH,🚀 节点选择'],
        };
      }
      if (cmd === 'cmd_vpn_probe') {
        migratedProbeCalls.push(args);
        return [{ target: args.proxy || '📍 tokyo-home', ok: true, rtt_ms: 33 }];
      }
      return {};
    },
  });

  await h.api.refreshLive(true);
  await flushMicrotasks();

  assert.equal(h.api.getDraft('local').latency_test_url, 'https://cp.cloudflare.com/generate_204', 'Legacy HTTP default in localStorage must migrate to HTTPS');
  assert.equal(h.api.getDraft('local').tun_mtu, 1420, 'Migration must preserve other persisted client prefs');
  const persistedAfterMigrate = JSON.parse(h.localStorage.getItem('mh_vpn_client_prefs'));
  assert.equal(persistedAfterMigrate.latency_test_url, 'https://cp.cloudflare.com/generate_204', 'Persisted localStorage prefs must be upgraded to HTTPS');
  assert.equal(persistedAfterMigrate.tun_mtu, 1420);

  // Switch to Proxies tab and trigger a single-node probe -> verifies migrated HTTPS URL is sent over IPC.
  h.api.switchTab('proxies');
  await flushMicrotasks();
  await h.api.runSingleNodeProbe(vpnMod.GROUP_NODE_SELECT, '📍 tokyo-home');
  assert.equal(migratedProbeCalls.length, 1);
  assert.equal(migratedProbeCalls[0].url, 'https://cp.cloudflare.com/generate_204');

  // 2. Switching away from Proxies and back (and unchanged 5s polls) MUST reuse exact DOM group cards with ZERO replaceChildren()!
  const grid = h.byId.get('vpn-groups-grid');
  const cardsBefore = findElements(grid, (el) => el.classList.contains('clash-group-card'));
  assert.ok(cardsBefore.length >= 3, 'Expected visible policy group cards');
  assert.equal(cardsBefore.filter((c) => c.classList.contains('is-open')).length, 1, 'Only primary selector card expands by default');
  const replaceCountBefore = grid.replaceCount;

  h.api.switchTab('home');
  h.api.switchTab('proxies');
  const cardsAfterSwitch = findElements(grid, (el) => el.classList.contains('clash-group-card'));
  assert.equal(grid.replaceCount, replaceCountBefore, 'Tab switch Home -> Proxies with unchanged state must NOT rebuild DOM');
  assert.equal(cardsAfterSwitch.length, cardsBefore.length);
  for (let i = 0; i < cardsBefore.length; i += 1) {
    assert.strictEqual(cardsAfterSwitch[i], cardsBefore[i], `Card ${i} must be the exact reused DOM element`);
  }

  // Simulated 5s poll that only updates live RTT in localStatus MUST also skip rebuild AND update pill in-place!
  liveRttMs = 79;
  h.clock.advance(5000);
  await flushMicrotasks();
  assert.equal(grid.replaceCount, replaceCountBefore, 'Unchanged 5s status poll must NOT rebuild Proxies DOM');
  const pillAfterPoll = findElements(grid, (el) => el.classList.contains('clash-rtt-pill') && el.dataset.vpnNodePing === '📍 tokyo-home')[0];
  assert.equal(pillAfterPoll.textContent, '79 ms', 'Live RTT from 5s poll must still patch existing pill in-place');

  // Language change MUST invalidate structural cache and rebuild cards cleanly.
  h.doc.dispatch('meshharbor:lang', 'zh');
  assert.equal(grid.replaceCount, replaceCountBefore + 1, 'Language change must invalidate render cache and rebuild');

  h.setView('overview');
  assert.equal(h.clock.activeCount(), 0);

  // 3. Explicit custom latency_test_url in localStorage MUST NOT be clobbered by migration!
  const customProbeCalls = [];
  const hCustom = createHarness({
    initialView: 'vpn',
    initialStorage: {
      mh_vpn_client_prefs: JSON.stringify({
        latency_test_url: 'https://www.gstatic.com/generate_204',
        latency_timeout_ms: 4000,
      }),
    },
    invoke: async (cmd, args) => {
      if (cmd === 'cmd_vpn_status') {
        return { running: true, gateway_mode: 'proxy', route_mode: 'rule', template_preset: 'none', applied_rev: 1, apply_state: 'applied' };
      }
      if (cmd === 'cmd_vpn_topology') {
        return {
          is_admin: false,
          exits: [{ node_id: 'ex-jp', name: 'tokyo-home', region: 'jp', online: true }],
          profile: { route_mode: 'rule', template_preset: 'none', group_selections: {}, custom_rules: [], cn_bypass: true, adblock_enabled: true, ipv6_policy: 'prefer_ipv4', revision: 1 },
        };
      }
      if (cmd === 'cmd_vpn_templates') return { templates: [] };
      if (cmd === 'cmd_vpn_probe') {
        customProbeCalls.push(args);
        return [{ target: args.proxy || '📍 tokyo-home', ok: true, rtt_ms: 28 }];
      }
      return {};
    },
  });

  await hCustom.api.refreshLive(true);
  await flushMicrotasks();
  assert.equal(hCustom.api.getDraft('local').latency_test_url, 'https://www.gstatic.com/generate_204', 'Custom latency_test_url in localStorage must be preserved');
  assert.equal(JSON.parse(hCustom.localStorage.getItem('mh_vpn_client_prefs')).latency_test_url, 'https://www.gstatic.com/generate_204');
  await hCustom.api.runSingleNodeProbe(vpnMod.GROUP_NODE_SELECT, '📍 tokyo-home');
  assert.equal(customProbeCalls.length, 1);
  assert.equal(customProbeCalls[0].url, 'https://www.gstatic.com/generate_204');
  assert.equal(customProbeCalls[0].timeoutMs, 4000);

  hCustom.setView('overview');
  assert.equal(hCustom.clock.activeCount(), 0);
}

async function checkDelayTestingNotStuckAcrossTabSwitchWhenRttUnchanged() {
  // Finding #10 regression: 33 ms -> retest (DELAY_TESTING spinner) -> switch to Home
  // -> retest resolves with identical 33 ms while on Home -> return to Proxies ->
  // MUST diff cleanly against recorded DELAY_TESTING snapshot and repaint 33 ms (never stuck in testing!).
  let resolveSecondProbe = null;
  let probeCallCount = 0;
  const h = createHarness({
    initialView: 'vpn',
    invoke: async (cmd, args) => {
      if (cmd === 'cmd_vpn_status') {
        return {
          running: true,
          gateway_mode: 'proxy',
          route_mode: 'rule',
          template_preset: 'xboard',
          applied_rev: 1,
          apply_state: 'applied',
          groups: [
            {
              name: vpnMod.GROUP_NODE_SELECT,
              type: 'select',
              selected: '📍 tokyo-home',
              members: [
                { name: '📍 tokyo-home', rtt_ms: 33 },
                { name: '📍 sg-edge', rtt_ms: 60 },
              ],
            },
          ],
        };
      }
      if (cmd === 'cmd_vpn_topology') {
        return {
          is_admin: false,
          exits: [
            { node_id: 'ex-jp', name: 'tokyo-home', region: 'jp', online: true },
            { node_id: 'ex-sg', name: 'sg-edge', region: 'sg', online: true },
          ],
          regions: [
            { region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['ex-jp'], online_count: 1 },
            { region: 'SG', label: '🇸🇬 新加坡', exit_node_ids: ['ex-sg'], online_count: 1 },
          ],
          profile: {
            route_mode: 'rule',
            template_preset: 'xboard',
            group_selections: { [vpnMod.GROUP_NODE_SELECT]: '📍 tokyo-home' },
            custom_rules: [],
            cn_bypass: true,
            adblock_enabled: true,
            ipv6_policy: 'prefer_ipv4',
            revision: 1,
          },
        };
      }
      if (cmd === 'cmd_vpn_templates') {
        return { templates: [{ id: 'xboard', name: 'Smart Groups', sha256: 'sha-retest', group_count: 2, rule_count: 1 }] };
      }
      if (cmd === 'cmd_vpn_template_get') {
        return {
          id: 'xboard',
          name: 'Smart Groups',
          sha256: 'sha-retest',
          groups: [
            { name: vpnMod.GROUP_NODE_SELECT, kind: 'select', category: 'meta', editable: true, options: ['📍 tokyo-home', '📍 sg-edge', 'DIRECT'] },
            { name: vpnMod.GROUP_AUTO_SELECT, kind: 'url_test', category: 'meta', editable: false, options: ['📍 tokyo-home', '📍 sg-edge'] },
          ],
          rules: ['MATCH,🚀 节点选择'],
        };
      }
      if (cmd === 'cmd_vpn_probe') {
        probeCallCount += 1;
        if (probeCallCount === 1) {
          return [{ target: args.proxy || '📍 tokyo-home', ok: true, rtt_ms: 33 }];
        }
        return new Promise((resolve) => {
          resolveSecondProbe = resolve;
        });
      }
      return {};
    },
  });

  await h.api.refreshLive(true);
  await flushMicrotasks();

  h.api.switchTab('proxies');
  await flushMicrotasks();

  // 1. First probe establishes 33 ms on visible Proxies tab.
  await h.api.runSingleNodeProbe(vpnMod.GROUP_NODE_SELECT, '📍 tokyo-home');
  await flushMicrotasks();

  const grid = h.byId.get('vpn-groups-grid');
  const getTokyoPill = () =>
    findElements(grid, (el) => el.classList.contains('clash-rtt-pill') && el.dataset.vpnNodePing === '📍 tokyo-home')[0];
  const getTokyoDot = () =>
    findElements(grid, (el) => el.classList.contains('clash-status-dot') && el.dataset.vpnNodeName === '📍 tokyo-home')[0];
  const getMainHeaderRtt = () => {
    const mainCard = findElements(grid, (el) => el.dataset.vpnGroupName === vpnMod.GROUP_NODE_SELECT)[0];
    return findElements(mainCard, (el) => el.classList.contains('clash-rtt') && !el.classList.contains('clash-rtt-pill'))[0];
  };

  const pillBefore = getTokyoPill();
  assert.ok(pillBefore, 'Expected tokyo-home latency pill');
  assert.equal(pillBefore.dataset.delayState, 'measured');
  assert.equal(pillBefore.textContent, '33 ms');
  const replaceCountBefore = grid.replaceCount;

  // 2. Start retest -> visible pill, dot, and header RTT immediately enter DELAY_TESTING spinner state.
  const retestPromise = h.api.runSingleNodeProbe(vpnMod.GROUP_NODE_SELECT, '📍 tokyo-home');
  await flushMicrotasks();
  assert.equal(pillBefore.dataset.delayState, 'testing', 'Pill must show testing spinner while retest is in flight');
  const headerRtt = getMainHeaderRtt();
  if (headerRtt) {
    assert.equal(headerRtt.dataset.delayState, 'testing', 'Header RTT must show testing spinner while retest is in flight');
  }
  const dot = getTokyoDot();
  if (dot) {
    assert.equal(dot.dataset.delayState, 'testing', 'Status dot must show testing state while retest is in flight');
  }

  // 3. Switch away to Home while retest is still pending.
  h.api.switchTab('home');
  await flushMicrotasks();

  // 4. Retest completes on Home with the EXACT same 33 ms value!
  assert.ok(typeof resolveSecondProbe === 'function', 'Expected deferred second probe resolver');
  resolveSecondProbe([{ target: '📍 tokyo-home', ok: true, rtt_ms: 33 }]);
  await retestPromise;
  await flushMicrotasks();

  // 5. Return to Proxies -> DOM card reused AND pill/dot/header RTT repaint cleanly to 33 ms (NOT stuck in testing!).
  h.api.switchTab('proxies');
  await flushMicrotasks();
  assert.equal(grid.replaceCount, replaceCountBefore, 'Returning to Proxies must reuse existing group cards');
  const pillAfter = getTokyoPill();
  assert.strictEqual(pillAfter, pillBefore, 'Exact pill DOM node should be reused');
  assert.equal(pillAfter.dataset.delayState, 'measured', 'Pill must NOT remain stuck in testing after returning with identical 33 ms RTT');
  assert.equal(pillAfter.textContent, '33 ms', 'Pill must repaint 33 ms');
  if (headerRtt) {
    assert.equal(headerRtt.dataset.delayState, 'measured', 'Header RTT must NOT remain stuck in testing');
    assert.equal(headerRtt.textContent, '33 ms');
  }
  if (dot) {
    assert.equal(dot.dataset.delayState, 'measured', 'Status dot must NOT remain stuck in testing');
  }

  h.setView('overview');
  assert.equal(h.clock.activeCount(), 0);
}

async function checkNonAdminDeviceExitScopesInSettings() {
  const scopeCalls = [];
  let topoFetches = 0;
  let serverGateways = [
    {
      agent_id: 'ag-mac',
      name: 'MacBook Pro',
      online: true,
      enabled: true,
      gateway_mode: 'proxy',
      desired_rev: 2,
      applied_rev: 2,
      apply_state: 'applied',
      allowed_exit_node_ids: [],
    },
    {
      agent_id: 'ag-gpu',
      name: 'Ubuntu GPU',
      online: false,
      enabled: false,
      gateway_mode: 'off',
      desired_rev: 0,
      applied_rev: 0,
      apply_state: 'pending',
      allowed_exit_node_ids: ['ex-jp'],
    },
  ];

  const h = createHarness({
    initialView: 'vpn',
    invoke: async (cmd, args) => {
      if (cmd === 'cmd_vpn_status') {
        return {
          running: true,
          enabled: true,
          gateway_mode: 'proxy',
          route_mode: 'rule',
          listen_addr: '127.0.0.1:7890',
          allow_lan: false,
          system_proxy: false,
          cn_bypass: true,
          adblock_enabled: false,
          ipv6_policy: 'prefer_ipv4',
          template_preset: 'none',
          group_selections: {},
          custom_rules: [],
          apply_state: 'applied',
        };
      }
      if (cmd === 'cmd_vpn_topology') {
        topoFetches += 1;
        return {
          tenant_id: '65f000000000000000000001',
          user_id: 'u-regular',
          is_admin: false,
          allow_direct_exit: false,
          exits: [
            {
              node_id: 'ex-jp',
              name: 'tokyo-home',
              region: 'JP',
              region_label: '🇯🇵 日本',
              online: true,
            },
            {
              node_id: 'ex-us',
              name: 'la-edge',
              region: 'US',
              region_label: '🇺🇸 美国',
              online: true,
            },
          ],
          entries: [],
          regions: [
            { region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['ex-jp'], online_count: 1 },
            { region: 'US', label: '🇺🇸 美国', exit_node_ids: ['ex-us'], online_count: 1 },
          ],
          manageable_gateways: serverGateways.map((g) => Object.assign({}, g, {
            allowed_exit_node_ids: (g.allowed_exit_node_ids || []).slice(),
          })),
          profile: {
            route_mode: 'rule',
            template_preset: 'none',
            group_selections: {},
            custom_rules: [],
            cn_bypass: true,
            adblock_enabled: false,
            ipv6_policy: 'prefer_ipv4',
            revision: 1,
          },
        };
      }
      if (cmd === 'cmd_vpn_device_exit_scope_save') {
        scopeCalls.push(args);
        const nextIds = Array.isArray(args.allowedExitNodeIds) ? args.allowedExitNodeIds.slice() : [];
        serverGateways = serverGateways.map((g) =>
          g.agent_id === args.agentId ? Object.assign({}, g, { allowed_exit_node_ids: nextIds.slice() }) : g,
        );
        const hit = serverGateways.find((g) => g.agent_id === args.agentId);
        return {
          agent_id: args.agentId,
          agent_name: hit ? hit.name : args.agentId,
          online: hit ? hit.online : false,
          enabled: hit ? hit.enabled : false,
          gateway_mode: hit ? hit.gateway_mode : 'off',
          desired_rev: hit ? hit.desired_rev : 0,
          applied_rev: hit ? hit.applied_rev : 0,
          apply_state: hit ? hit.apply_state : 'pending',
          allowed_exit_node_ids: nextIds,
        };
      }
      if (cmd === 'cmd_vpn_templates') return { templates: [] };
      return {};
    },
  });

  await h.api.refreshLive(true);
  await flushMicrotasks();

  // Admin tab must stay hidden for non-admin users, while Settings renders Device Exit Scopes!
  assert.equal(h.byId.get('vpn-tab-admin').hidden, true, 'Non-admin user must NOT see Admin tab');
  h.api.switchTab('settings');
  await flushMicrotasks();

  const card = h.byId.get('vpn-device-scopes-card');
  const list = h.byId.get('vpn-device-scopes-list');
  const countEl = h.byId.get('vpn-device-scopes-count');
  assert.equal(card.hidden, false, 'Device exit scopes card must render for non-admin with manageable_gateways');
  assert.equal(countEl.textContent, '2');

  const macPillBefore = findElements(list, (el) => el.dataset.vpnDeviceScopePill === 'ag-mac')[0];
  const gpuPillBefore = findElements(list, (el) => el.dataset.vpnDeviceScopePill === 'ag-gpu')[0];
  assert.ok(macPillBefore && macPillBefore.textContent.includes('All Exits'), 'ag-mac should initially inherit all exits');
  assert.ok(gpuPillBefore && gpuPillBefore.textContent.includes('1 Exits'), 'ag-gpu should initially show 1 Exits');

  // Expand ag-mac, toggle ex-jp chip, click Save & Push -> exact IPC payload + topology refresh + notice!
  const toggleBtn = findElements(list, (el) => el.dataset.vpnDeviceToggle === 'ag-mac')[0];
  assert.ok(toggleBtn, 'Expected Edit toggle button for ag-mac');
  toggleBtn.click();
  await flushMicrotasks();

  const jpChip = findElements(list, (el) => el.dataset.vpnDeviceChipAgent === 'ag-mac' && el.dataset.vpnExitId === 'ex-jp')[0];
  const usChip = findElements(list, (el) => el.dataset.vpnDeviceChipAgent === 'ag-mac' && el.dataset.vpnExitId === 'ex-us')[0];
  assert.ok(jpChip && usChip, 'Expanding device must render toggleable chips for every authorized exit');
  assert.equal(jpChip.getAttribute('aria-pressed'), 'false');

  jpChip.click();
  await flushMicrotasks();
  assert.equal(h.api.hasDirtyDrafts(), true, 'Unsaved device exit scope edit must mark VPN drafts dirty');

  const topoBeforeSave = topoFetches;
  const saveBtn = findElements(list, (el) => el.dataset.vpnDeviceSave === 'ag-mac')[0];
  assert.ok(saveBtn, 'Expected Save & Push button for ag-mac');
  saveBtn.click();
  await flushMicrotasks();
  await flushMicrotasks();

  assert.equal(scopeCalls.length, 1, 'Save & Push must invoke cmd_vpn_device_exit_scope_save once');
  assert.deepEqual(JSON.parse(JSON.stringify(scopeCalls[0])), { agentId: 'ag-mac', allowedExitNodeIds: ['ex-jp'] });
  assert.ok(topoFetches > topoBeforeSave, 'Saving exit scope must trigger a fresh topology refresh');
  assert.deepEqual(
    JSON.parse(JSON.stringify(h.api.getState().topology.manageable_gateways.find((g) => g.agent_id === 'ag-mac').allowed_exit_node_ids)),
    ['ex-jp'],
  );
  assert.equal(h.api.hasDirtyDrafts(), false, 'Dirty flag must clear after successful save');
  assert.equal(h.byId.get('vpn-notice').hidden, false, 'Success notice must appear after saving exit scope');
  assert.ok(h.byId.get('vpn-notice-msg').textContent.includes('MacBook Pro'));

  const macPillAfterSave = findElements(list, (el) => el.dataset.vpnDeviceScopePill === 'ag-mac')[0];
  assert.ok(macPillAfterSave && macPillAfterSave.textContent.includes('1 Exits'));

  // Clicking "Inherit All (Default)" invokes cmd_vpn_device_exit_scope_save with allowedExitNodeIds: []!
  const inheritBtn = findElements(list, (el) => el.dataset.vpnDeviceInherit === 'ag-mac')[0];
  assert.ok(inheritBtn, 'Expected Inherit All button for ag-mac');
  inheritBtn.click();
  await flushMicrotasks();
  await flushMicrotasks();

  assert.equal(scopeCalls.length, 2, 'Inherit All must invoke cmd_vpn_device_exit_scope_save');
  assert.deepEqual(JSON.parse(JSON.stringify(scopeCalls[1])), { agentId: 'ag-mac', allowedExitNodeIds: [] });
  const macPillAfterInherit = findElements(list, (el) => el.dataset.vpnDeviceScopePill === 'ag-mac')[0];
  assert.ok(macPillAfterInherit && macPillAfterInherit.textContent.includes('All Exits'));

  // When manageable_gateways becomes empty, the card hides cleanly.
  serverGateways = [];
  await h.api.refreshLive(false);
  await flushMicrotasks();
  assert.equal(card.hidden, true, 'Device exit scopes card must hide when manageable_gateways is empty');

  h.setView('overview');
  assert.equal(h.clock.activeCount(), 0);
}

async function checkDeviceExitScopeGrantFilterStaleRemovalAndFailedInherit() {
  const scopeCalls = [];
  let failNextSave = false;
  const STALE_ID = '65f00000000000000000dead';
  let serverGateways = [
    {
      agent_id: 'ag-scoped',
      name: 'Delegated GPU',
      online: true,
      enabled: true,
      gateway_mode: 'proxy',
      desired_rev: 3,
      applied_rev: 3,
      apply_state: 'applied',
      // P2 #13: Only ex-jp is within this device's grant ceiling; ex-us must NOT be selectable!
      grant_exit_node_ids: ['ex-jp'],
      // P2 #14: Contains a revoked/deleted exit ID alongside nothing selectable!
      allowed_exit_node_ids: [STALE_ID],
    },
  ];

  const h = createHarness({
    initialView: 'vpn',
    invoke: async (cmd, args) => {
      if (cmd === 'cmd_vpn_status') {
        return {
          running: true,
          enabled: true,
          gateway_mode: 'proxy',
          route_mode: 'rule',
          listen_addr: '127.0.0.1:7890',
          allow_lan: false,
          system_proxy: false,
          cn_bypass: true,
          adblock_enabled: false,
          ipv6_policy: 'prefer_ipv4',
          template_preset: 'none',
          group_selections: {},
          custom_rules: [],
          apply_state: 'applied',
        };
      }
      if (cmd === 'cmd_vpn_topology') {
        return {
          tenant_id: '65f000000000000000000001',
          user_id: 'u-admin',
          is_admin: true,
          allow_direct_exit: false,
          exits: [
            { node_id: 'ex-jp', name: 'tokyo-home', region: 'JP', region_label: '🇯🇵 日本', online: true },
            { node_id: 'ex-us', name: 'la-edge', region: 'US', region_label: '🇺🇸 美国', online: true },
          ],
          entries: [],
          regions: [],
          manageable_gateways: serverGateways.map((g) => Object.assign({}, g, {
            allowed_exit_node_ids: (g.allowed_exit_node_ids || []).slice(),
            grant_exit_node_ids: (g.grant_exit_node_ids || []).slice(),
          })),
          profile: {
            route_mode: 'rule',
            template_preset: 'none',
            group_selections: {},
            custom_rules: [],
            cn_bypass: true,
            adblock_enabled: false,
            ipv6_policy: 'prefer_ipv4',
            revision: 1,
          },
        };
      }
      if (cmd === 'cmd_vpn_device_exit_scope_save') {
        scopeCalls.push(args);
        if (failNextSave) {
          failNextSave = false;
          throw new Error('500 internal error');
        }
        const nextIds = Array.isArray(args.allowedExitNodeIds) ? args.allowedExitNodeIds.slice() : [];
        serverGateways = serverGateways.map((g) =>
          g.agent_id === args.agentId ? Object.assign({}, g, { allowed_exit_node_ids: nextIds.slice() }) : g,
        );
        const hit = serverGateways.find((g) => g.agent_id === args.agentId);
        return {
          agent_id: args.agentId,
          agent_name: hit ? hit.name : args.agentId,
          online: true,
          enabled: true,
          gateway_mode: 'proxy',
          desired_rev: 4,
          applied_rev: 4,
          apply_state: 'applied',
          grant_exit_node_ids: hit ? hit.grant_exit_node_ids.slice() : [],
          allowed_exit_node_ids: nextIds,
        };
      }
      if (cmd === 'cmd_vpn_templates') return { templates: [] };
      return {};
    },
  });

  await h.api.refreshLive(true);
  await flushMicrotasks();
  h.api.switchTab('settings');
  await flushMicrotasks();

  const list = h.byId.get('vpn-device-scopes-list');
  const toggleBtn = findElements(list, (el) => el.dataset.vpnDeviceToggle === 'ag-scoped')[0];
  assert.ok(toggleBtn);
  toggleBtn.click();
  await flushMicrotasks();

  // P2 #13: ex-jp is selectable, ex-us (outside grant_exit_node_ids) MUST be hidden!
  const jpChip = findElements(list, (el) => el.dataset.vpnDeviceChipAgent === 'ag-scoped' && el.dataset.vpnExitId === 'ex-jp')[0];
  const usChip = findElements(list, (el) => el.dataset.vpnDeviceChipAgent === 'ag-scoped' && el.dataset.vpnExitId === 'ex-us')[0];
  assert.ok(jpChip, 'P2 #13: granted exit ex-jp must render');
  assert.equal(usChip, undefined, 'P2 #13: non-granted exit ex-us must NOT render');

  // P2 #14: stale ID renders as removable Unavailable (<short-id>) chip
  const staleChip = findElements(list, (el) => el.dataset.vpnDeviceChipAgent === 'ag-scoped' && el.dataset.vpnExitId === STALE_ID)[0];
  assert.ok(staleChip, 'P2 #14: stale draft ID must render as a removable chip');
  assert.equal(staleChip.dataset.vpnExitStale, '1');
  const staleText = staleChip.children.map((c) => c.textContent || '').join('');
  assert.ok(staleText.includes('Unavailable (65f00000…)'), 'P2 #14: stale chip must display Unavailable (<short-id>), got: ' + staleText);

  // P2 #11 parity: Failed Inherit All must NOT overwrite the device's draft or pill!
  failNextSave = true;
  const inheritBtn = findElements(list, (el) => el.dataset.vpnDeviceInherit === 'ag-scoped')[0];
  assert.ok(inheritBtn);
  inheritBtn.click();
  await flushMicrotasks();
  await flushMicrotasks();
  const pillAfterFail = findElements(list, (el) => el.dataset.vpnDeviceScopePill === 'ag-scoped')[0];
  assert.ok(pillAfterFail && pillAfterFail.textContent.includes('1 Exits'), 'Failed Inherit All must preserve existing scope pill');
  assert.ok(
    findElements(list, (el) => el.dataset.vpnDeviceChipAgent === 'ag-scoped' && el.dataset.vpnExitId === STALE_ID)[0],
    'Failed Inherit All must keep stale chip visible in draft',
  );

  // P2 #14: Remove stale chip, select ex-jp, and atomically Save & Push -> saves ['ex-jp'] without Inherit All!
  findElements(list, (el) => el.dataset.vpnDeviceChipAgent === 'ag-scoped' && el.dataset.vpnExitId === STALE_ID)[0].click();
  await flushMicrotasks();
  assert.equal(
    findElements(list, (el) => el.dataset.vpnDeviceChipAgent === 'ag-scoped' && el.dataset.vpnExitId === STALE_ID).length,
    0,
    'Clicking stale chip must remove it from draft',
  );
  findElements(list, (el) => el.dataset.vpnDeviceChipAgent === 'ag-scoped' && el.dataset.vpnExitId === 'ex-jp')[0].click();
  await flushMicrotasks();

  const saveBtn = findElements(list, (el) => el.dataset.vpnDeviceSave === 'ag-scoped')[0];
  saveBtn.click();
  await flushMicrotasks();
  await flushMicrotasks();

  const lastCall = scopeCalls[scopeCalls.length - 1];
  assert.deepEqual(JSON.parse(JSON.stringify(lastCall)), { agentId: 'ag-scoped', allowedExitNodeIds: ['ex-jp'] });
  assert.equal(h.api.hasDirtyDrafts(), false);

  h.setView('overview');
  assert.equal(h.clock.activeCount(), 0);
}

async function checkAdminGrantsAndTransitAppleNativeRedesign() {
  let grantUpdateCalls = [];
  let transitUpsertCalls = [];
  let resetTrafficCalls = [];
  let policiesState = [];

  const adminNodes = [
    { node_id: 'ex-tyo', name: 'vps-tyo-01', display_name: 'V.PS(TYO)', vpn_role: 'exit', vpn_region: 'JP', online: true },
    { node_id: 'ex-fra', name: 'ruvds-fra-01', display_name: 'RuVDS(FRA)', vpn_role: 'exit', vpn_region: 'DE', online: true },
    { node_id: 'en-hk', name: 'po0-hk-01', display_name: 'PO0(HK)', vpn_role: 'both', vpn_region: 'HK', online: true },
    { node_id: 'en-hou', name: 'houston-01', display_name: 'Houston(chentao)', vpn_role: 'entry', vpn_region: 'US', online: false },
  ];
  let membersState = [
    {
      user_id: 'u-admin',
      username: 'owner',
      display_name: 'Owner Admin',
      email: 'owner@example.com',
      is_admin: true,
      allowed_exit_node_ids: [],
      allowed_entry_node_ids: [],
      allow_direct_exit: true,
      credential_rev: 3,
      traffic_used_bytes: 0,
      traffic_quota_bytes: null,
    },
    {
      user_id: 'u-alice',
      username: 'alice',
      display_name: 'Alice Chen',
      email: 'alice@example.com',
      is_admin: false,
      allowed_exit_node_ids: ['ex-tyo', 'ex-fra', 'en-hk'],
      allowed_entry_node_ids: ['en-hk'],
      allow_direct_exit: true,
      credential_rev: 2,
      traffic_used_bytes: 12 * 1024 * 1024,
      traffic_quota_bytes: 500 * vpnMod.BYTES_PER_GB,
      traffic_reset_day: 1,
      speed_limit_mbps: 200,
      device_limit: 5,
      suspended: false,
    },
    {
      user_id: 'u-bob',
      username: 'bob',
      display_name: 'Bob Guest',
      email: 'bob@example.com',
      is_admin: false,
      allowed_exit_node_ids: [],
      allowed_entry_node_ids: [],
      allow_direct_exit: false,
      credential_rev: 0,
      traffic_used_bytes: 0,
      traffic_quota_bytes: null,
      traffic_reset_day: 1,
      suspended: false,
    },
  ];

  const h = createHarness({
    initialView: 'vpn',
    invoke: async (cmd, args) => {
      if (cmd === 'cmd_vpn_status') {
        return {
          running: true,
          enabled: true,
          gateway_mode: 'proxy',
          route_mode: 'rule',
          listen_addr: '127.0.0.1:7890',
          template_preset: 'none',
          group_selections: {},
          custom_rules: [],
          apply_state: 'applied',
          entry_loads: [
            { entry_node_id: 'en-gd', entry_name: 'gz-01', display_name: 'Guangzhou(CN)', zone: 'CN-GD', protocol: 'vless_reality', rtt_ms: 14, healthy: true, active_interactive: 2, active_bulk: 0, active_udp: 0 },
            { entry_node_id: 'en-sh', entry_name: 'sh-01', display_name: 'Shanghai(CN)', zone: 'CN-SH', protocol: 'hysteria2', rtt_ms: 18, healthy: true, active_interactive: 1, active_bulk: 0, active_udp: 0 },
            { entry_node_id: 'en-hk', entry_name: 'po0-hk-01', display_name: 'PO0(HK)', zone: 'HK', protocol: 'vless_reality', rtt_ms: 28, healthy: true, active_interactive: 3, active_bulk: 1, active_udp: 0 },
            { entry_node_id: 'en-jp', entry_name: 'jp-01', display_name: 'V.PS(TYO)', zone: 'JP', protocol: 'wireguard', rtt_ms: 48, healthy: true, active_interactive: 0, active_bulk: 0, active_udp: 0 },
            { entry_node_id: 'en-jpiplc', entry_name: 'jpiplc-01', display_name: 'DataWave(JP-IPLC)', zone: 'JP-IPLC', protocol: 'ss2022', rtt_ms: 35, healthy: true, active_interactive: 0, active_bulk: 0, active_udp: 0 },
            { entry_node_id: 'en-sg', entry_name: 'sg-01', display_name: 'DataWave(SG)', zone: 'SG', protocol: 'vless_reality', rtt_ms: 52, healthy: true, active_interactive: 0, active_bulk: 0, active_udp: 0 },
          ],
        };
      }
      if (cmd === 'cmd_vpn_topology') {
        return defaultTopology({ is_admin: true });
      }
      if (cmd === 'cmd_vpn_admin_nodes') return { nodes: adminNodes };
      if (cmd === 'cmd_vpn_admin_grants') return { members: membersState };
      if (cmd === 'cmd_vpn_admin_transit_list') return { policies: policiesState };
      if (cmd === 'cmd_vpn_admin_grant_update') {
        grantUpdateCalls.push(args);
        membersState = membersState.map((m) =>
          m.user_id === args.userId
            ? Object.assign({}, m, args.update, { credential_rev: (m.credential_rev || 0) + 1 })
            : m,
        );
        return membersState.find((m) => m.user_id === args.userId);
      }
      if (cmd === 'cmd_vpn_admin_grant_reset_traffic') {
        resetTrafficCalls.push(args);
        return { ok: true };
      }
      if (cmd === 'cmd_vpn_admin_transit_upsert') {
        transitUpsertCalls.push(args.policy);
        if (args.policy.delete) {
          policiesState = policiesState.filter((p) => p.id !== args.policy.id);
        } else {
          policiesState = [Object.assign({ id: 'pol-42' }, args.policy)];
        }
        return { policies: policiesState };
      }
      if (cmd === 'cmd_vpn_templates') return { templates: [] };
      return {};
    },
  });

  await h.api.refreshLive(true);
  await flushMicrotasks();
  h.api.switchTab('admin');
  await flushMicrotasks();

  // ── A. Account Grants Master-Detail (ZERO raw checkboxes!) ───────────
  h.api.switchAdminSubTab('grants');
  await flushMicrotasks();

  assert.equal(h.byId.get('vpn-grants-count-all').textContent, '3');
  assert.equal(h.byId.get('vpn-grants-count-configured').textContent, '2', 'Admin + Alice with grants are Configured');
  assert.equal(h.byId.get('vpn-grants-count-unconfigured').textContent, '1', 'Bob with 0 grants & rev 0 is Unconfigured');

  const grantsList = h.byId.get('vpn-admin-grants-list');
  assert.equal(findElements(grantsList, (el) => el.tagName === 'INPUT' && el.type === 'checkbox').length, 0);
  const allCards = findElements(grantsList, (el) => el.classList.contains('vpn-grant-card'));
  assert.equal(allCards.length, 3);

  // Verify display_name preference & compact summary chips on Alice's card.
  const aliceCard = allCards.find((c) => c.dataset.vpnGrantUserId === 'u-alice');
  const aliceText = collectText(aliceCard);
  assert.ok(aliceText.includes('Alice Chen'));
  assert.ok(aliceText.includes('3 Exits · V.PS(TYO), RuVDS(FRA) +1'), 'Exit summary must use display_name with +M overflow, got: ' + aliceText);
  assert.ok(aliceText.includes('1 Entries · PO0(HK)'), 'Entry summary must use display_name, got: ' + aliceText);
  assert.ok(aliceText.includes('Direct Exit'), 'Direct Exit pill must render when enabled');

  // Filter pills: Unconfigured -> only Bob; Configured -> Owner + Alice; Search -> Alice.
  h.adminGrantsFilterBtns.find((b) => b.dataset.vpnGrantsFilter === 'unconfigured').click();
  assert.equal(findElements(grantsList, (el) => el.classList.contains('vpn-grant-card')).length, 1);
  assert.equal(findElements(grantsList, (el) => el.classList.contains('vpn-grant-card'))[0].dataset.vpnGrantUserId, 'u-bob');

  h.adminGrantsFilterBtns.find((b) => b.dataset.vpnGrantsFilter === 'all').click();
  const grantsSearch = h.byId.get('vpn-admin-grants-search');
  grantsSearch.value = 'alice@example';
  grantsSearch.dispatchEvent('input');
  assert.equal(findElements(grantsList, (el) => el.classList.contains('vpn-grant-card')).length, 1);
  grantsSearch.value = '';
  grantsSearch.dispatchEvent('input');

  // Admin card Reset Traffic works and clicking admin card never opens drawer.
  const adminResetBtn = findElements(grantsList, (el) => el.dataset.vpnGrantReset === 'u-admin')[0];
  assert.ok(adminResetBtn);
  adminResetBtn.click();
  await flushMicrotasks();
  assert.equal(resetTrafficCalls.length, 1);
  assert.equal(h.byId.get('vpn-grant-drawer').hidden, true);

  // Click Bob's card -> opens slide-over drawer -> ZERO raw checkboxes!
  const bobCard = findElements(grantsList, (el) => el.classList.contains('vpn-grant-card') && el.dataset.vpnGrantUserId === 'u-bob')[0];
  bobCard.click();
  assert.equal(h.byId.get('vpn-grant-drawer').hidden, false);
  assert.equal(h.byId.get('vpn-grant-drawer-title').textContent, 'Bob Guest');
  assert.equal(h.byId.get('vpn-grant-drawer-avatar').textContent, 'B');
  const drawerBody = h.byId.get('vpn-grant-drawer-body');
  assert.equal(findElements(drawerBody, (el) => el.tagName === 'INPUT' && el.type === 'checkbox').length, 0);

  // Check node chip uses display_name + flag and tooltip includes raw name.
  const tyoChip = findElements(drawerBody, (el) => el.dataset.vpnGrantExitId === 'ex-tyo')[0];
  assert.ok(tyoChip && collectText(tyoChip).includes('V.PS(TYO)'), 'Exit chip must prefer display_name');
  assert.ok(tyoChip.title.includes('vps-tyo-01'), 'Exit chip tooltip must include raw hostname when display_name differs');

  // Select All Exits -> counter becomes 3 / 3 -> Clear Exits -> 0 / 3 -> toggle ex-tyo -> 1 / 3!
  findElements(drawerBody, (el) => el.dataset.vpnGrantExitsAll === '1')[0].click();
  assert.equal(findElements(drawerBody, (el) => el.dataset.vpnGrantExitsCount === '1')[0].textContent, '3 / 3');
  findElements(drawerBody, (el) => el.dataset.vpnGrantExitsClear === '1')[0].click();
  assert.equal(findElements(drawerBody, (el) => el.dataset.vpnGrantExitsCount === '1')[0].textContent, '0 / 3');
  findElements(drawerBody, (el) => el.dataset.vpnGrantExitId === 'ex-tyo')[0].click();
  assert.equal(findElements(drawerBody, (el) => el.dataset.vpnGrantExitsCount === '1')[0].textContent, '1 / 3');

  // Select All Entries + toggle Allow Direct Exit iOS switch + edit speed limit!
  findElements(drawerBody, (el) => el.dataset.vpnGrantEntriesAll === '1')[0].click();
  assert.equal(findElements(drawerBody, (el) => el.dataset.vpnGrantEntriesCount === '1')[0].textContent, '2 / 2');
  findElements(drawerBody, (el) => el.dataset.vpnGrantDirectSwitch === '1')[0].click();
  const speedInp = findElements(drawerBody, (el) => el.dataset.vpnGrantField === 'speed_limit_mbps')[0];
  speedInp.value = '300';
  speedInp.dispatchEvent('input');

  // Press Escape -> closes drawer while preserving dirty draft!
  h.doc.dispatch('keydown', { key: 'Escape' });
  assert.equal(h.byId.get('vpn-grant-drawer').hidden, true, 'Escape must close grant drawer');
  assert.equal(h.api.getState().adminGrantDrafts['u-bob'].dirty, true, 'Closing drawer must preserve dirty draft');

  // Reopen via Manage button and click Save & Push -> saves payload and closes drawer!
  findElements(grantsList, (el) => el.dataset.vpnGrantManage === 'u-bob')[0].click();
  assert.equal(h.byId.get('vpn-grant-drawer').hidden, false);
  h.byId.get('vpn-grant-drawer-save').click();
  await flushMicrotasks();
  assert.equal(grantUpdateCalls.length, 1);
  assert.deepEqual(Array.from(grantUpdateCalls[0].update.allowed_exit_node_ids), ['ex-tyo']);
  assert.deepEqual(Array.from(grantUpdateCalls[0].update.allowed_entry_node_ids), ['en-hk', 'en-hou']);
  assert.equal(grantUpdateCalls[0].update.allow_direct_exit, true);
  assert.equal(grantUpdateCalls[0].update.speed_limit_mbps, 300);
  assert.equal(h.byId.get('vpn-grant-drawer').hidden, true, 'Save & Push must close grant drawer on clean success');

  // ── B. Transit Policies & Compact Zone Grid (ZERO raw checkboxes!) ───
  h.api.switchAdminSubTab('transit');
  await flushMicrotasks();

  // 6 zone cluster cards rendered with display_name labels!
  const zoneGroups = findElements(h.byId.get('vpn-admin-entry-loads'), (el) => el.classList.contains('vpn-entry-zone-group'));
  assert.deepEqual(zoneGroups.map((z) => z.dataset.vpnEntryZone), ['CN-GD', 'CN-SH', 'HK', 'JP', 'JP-IPLC', 'SG']);
  assert.ok(collectText(h.byId.get('vpn-admin-entry-loads')).includes('Guangzhou(CN)'), 'Zone load card must prefer display_name');

  // ZERO raw checkboxes in Transit Policies!
  assert.equal(findElements(h.byId.get('vpn-transit-entries-box'), (el) => el.tagName === 'INPUT').length, 0);
  assert.equal(findElements(h.byId.get('vpn-transit-protos-box'), (el) => el.tagName === 'INPUT').length, 0);

  // Mode segmented pill clicks sync hidden select & draft!
  h.transitModeSegBtns.find((b) => b.dataset.vpnTransitMode === 'pin_chain').click();
  assert.equal(h.api.getState().transitFormDraft.mode, 'pin_chain');
  assert.equal(h.byId.get('vpn-transit-mode').value, 'pin_chain');

  // Numbered Pinned Entry Priority chips: pick en-hou (#1), then en-hk (#2); unpick en-hou -> en-hk renumbers to #1!
  const enHouChip = () => findElements(h.byId.get('vpn-transit-entries-box'), (el) => el.dataset.transitEntryId === 'en-hou')[0];
  const enHkChip = () => findElements(h.byId.get('vpn-transit-entries-box'), (el) => el.dataset.transitEntryId === 'en-hk')[0];
  assert.ok(collectText(enHouChip()).includes('Houston(chentao)'), 'Transit entry chip must prefer display_name');
  enHouChip().click();
  enHkChip().click();
  assert.deepEqual(Array.from(h.api.getState().transitFormDraft.pinned_entry_node_ids), ['en-hou', 'en-hk']);
  assert.equal(findElements(enHouChip(), (el) => el.classList.contains('vpn-pick-order'))[0].textContent, '1');
  assert.equal(findElements(enHkChip(), (el) => el.classList.contains('vpn-pick-order'))[0].textContent, '2');
  enHouChip().click();
  assert.deepEqual(Array.from(h.api.getState().transitFormDraft.pinned_entry_node_ids), ['en-hk']);
  assert.equal(findElements(enHkChip(), (el) => el.classList.contains('vpn-pick-order'))[0].textContent, '1', 'Removing #1 must renumber remaining entry to #1');

  // Numbered Protocol Priority chips + Forbid Direct UDP iOS switch!
  findElements(h.byId.get('vpn-transit-protos-box'), (el) => el.dataset.transitProto === 'vless_reality')[0].click();
  findElements(h.byId.get('vpn-transit-protos-box'), (el) => el.dataset.transitProto === 'hysteria2')[0].click();
  assert.deepEqual(Array.from(h.api.getState().transitFormDraft.protocol_order), ['vless_reality', 'hysteria2']);
  const noUdpSw = h.byId.get('vpn-transit-no-udp');
  assert.equal(noUdpSw.getAttribute('role'), 'switch');
  assert.equal(noUdpSw.getAttribute('aria-checked'), 'false');
  noUdpSw.click();
  assert.equal(noUdpSw.getAttribute('aria-checked'), 'true');
  assert.equal(noUdpSw.classList.contains('is-on'), true);

  // Save policy -> verify payload & rendered policy card with display_name + route chips!
  h.byId.get('vpn-transit-save').click();
  await flushMicrotasks();
  assert.equal(transitUpsertCalls.length, 1);
  assert.equal(transitUpsertCalls[0].mode, 'pin_chain');
  assert.deepEqual(Array.from(transitUpsertCalls[0].pinned_entry_node_ids), ['en-hk']);
  assert.deepEqual(Array.from(transitUpsertCalls[0].protocol_order), ['vless_reality', 'hysteria2']);
  assert.equal(transitUpsertCalls[0].forbid_direct_udp, true);
  const policyText = collectText(h.byId.get('vpn-admin-transit-list'));
  assert.ok(policyText.includes('1 PO0(HK)'), 'Saved policy must show numbered pinned chain with display_name, got: ' + policyText);
  assert.ok(policyText.includes('VLESS-REALITY · Hysteria2'), 'Saved policy must show protocol priority chip');
  assert.ok(policyText.includes('No Direct UDP'), 'Saved policy must show No Direct UDP chip');

  // identityReset clears drawer, search, filter, and drafts cleanly!
  h.bumpAuthEpoch();
  h.setMode('guest');
  for (const fn of h.storeListeners.identityReset) fn();
  assert.equal(h.api.getState().adminGrantDrawerUserId, null);
  assert.equal(h.api.getState().adminGrantsSearch, '');
  assert.equal(h.api.getState().adminGrantsFilter, 'all');
  assert.equal(h.byId.get('vpn-grant-drawer').hidden, true);
  assert.equal(h.clock.activeCount(), 0);
}

async function checkV72DesktopCodexAuditFixes() {
  // ── Pure helper sanity for P1 #4 Desktop (`nonNegativeIntOrNull`) ────
  assert.equal(vpnMod.nonNegativeIntOrNull('0'), 0);
  assert.equal(vpnMod.nonNegativeIntOrNull(0), 0);
  assert.equal(vpnMod.nonNegativeIntOrNull(' 0 '), 0);
  assert.equal(vpnMod.nonNegativeIntOrNull('512'), 512);
  assert.equal(vpnMod.nonNegativeIntOrNull(''), null);
  assert.equal(vpnMod.nonNegativeIntOrNull('   '), null);
  assert.equal(vpnMod.nonNegativeIntOrNull(null), null);
  assert.equal(vpnMod.nonNegativeIntOrNull(undefined), null);
  assert.equal(vpnMod.nonNegativeIntOrNull('-1'), null);
  assert.equal(vpnMod.nonNegativeIntOrNull('abc'), null);

  let grantUpdateCalls = [];
  let transitUpsertCalls = [];
  let deferNextGrantsFetch = false;
  let resolveDeferredGrantsFetch = null;

  const adminNodes = [
    { node_id: 'ex-tyo', name: 'vps-tyo-01', display_name: 'V.PS(TYO)', vpn_role: 'exit', vpn_region: 'JP', online: true },
    { node_id: 'en-hk', name: 'po0-hk-01', display_name: 'PO0(HK)', vpn_role: 'both', vpn_region: 'HK', online: true },
    { node_id: 'en-hou', name: 'houston-01', display_name: 'Houston', vpn_role: 'entry', vpn_region: 'US', online: true },
  ];
  const initialChains = [
    {
      name: 'GZ-HK-Chain',
      hop_node_ids: ['en-hou', 'en-hk'],
      client_regions: ['CN'],
      priority: 10,
    },
  ];
  let policiesState = [
    {
      id: 'pol-multihop',
      target_exit_node_id: 'ex-tyo',
      target_user_id: null,
      mode: 'auto',
      pinned_entry_node_ids: ['en-hk'],
      protocol_order: ['vless_reality'],
      forbid_direct_udp: false,
      transit_chains: initialChains,
      fallback_to_auto: false,
    },
  ];
  let membersState = [
    {
      user_id: 'u-zero',
      username: 'unlimited_user',
      display_name: 'Zero Unlimited',
      email: 'zero@example.com',
      is_admin: false,
      allowed_exit_node_ids: ['ex-tyo'],
      allowed_entry_node_ids: ['en-hk'],
      allow_direct_exit: true,
      credential_rev: 1,
      traffic_used_bytes: 0,
      traffic_quota_bytes: null,
      traffic_reset_day: 1,
      max_concurrent_flows: 0,
      suspended: false,
    },
    {
      user_id: 'u-bob',
      username: 'bob',
      display_name: 'Bob Member',
      email: 'bob@example.com',
      is_admin: false,
      allowed_exit_node_ids: ['ex-tyo'],
      allowed_entry_node_ids: ['en-hk'],
      allow_direct_exit: false,
      credential_rev: 1,
      traffic_used_bytes: 0,
      traffic_quota_bytes: null,
      traffic_reset_day: 1,
      max_concurrent_flows: 256,
      suspended: false,
    },
  ];

  const h = createHarness({
    initialView: 'vpn',
    invoke: async (cmd, args) => {
      if (cmd === 'cmd_vpn_status') {
        return {
          running: true,
          enabled: true,
          gateway_mode: 'proxy',
          route_mode: 'rule',
          listen_addr: '127.0.0.1:7890',
          template_preset: 'none',
          group_selections: {},
          custom_rules: [],
          apply_state: 'applied',
        };
      }
      if (cmd === 'cmd_vpn_topology') return defaultTopology({ is_admin: true });
      if (cmd === 'cmd_vpn_admin_nodes') return { nodes: adminNodes };
      if (cmd === 'cmd_vpn_admin_grants') {
        if (deferNextGrantsFetch) {
          deferNextGrantsFetch = false;
          await new Promise((resolve) => {
            resolveDeferredGrantsFetch = resolve;
          });
        }
        return { members: membersState.map((m) => Object.assign({}, m)) };
      }
      if (cmd === 'cmd_vpn_admin_transit_list') return { policies: policiesState };
      if (cmd === 'cmd_vpn_admin_grant_update') {
        grantUpdateCalls.push(args);
        membersState = membersState.map((m) =>
          m.user_id === args.userId
            ? Object.assign({}, m, args.update, { credential_rev: (m.credential_rev || 0) + 1 })
            : m,
        );
        return membersState.find((m) => m.user_id === args.userId);
      }
      if (cmd === 'cmd_vpn_admin_transit_upsert') {
        transitUpsertCalls.push(args.policy);
        if (args.policy.delete) {
          policiesState = policiesState.filter((p) => p.id !== args.policy.id);
        } else {
          policiesState = [Object.assign({ id: 'pol-multihop' }, args.policy)];
        }
        return { policies: policiesState };
      }
      if (cmd === 'cmd_vpn_templates') return { templates: [] };
      return {};
    },
  });

  await h.api.refreshLive(true);
  await flushMicrotasks();
  h.api.switchTab('admin');
  await flushMicrotasks();

  // ── 1. P1 #1: Edit & save transit policy preserves transit_chains & fallback_to_auto ──
  h.api.switchAdminSubTab('transit');
  await flushMicrotasks();

  assert.deepEqual(Array.from(h.api.getState().transitFormDraft.transit_chains), []);
  assert.equal(h.api.getState().transitFormDraft.fallback_to_auto, true);

  const transitList = h.byId.get('vpn-admin-transit-list');
  const editBtn = findElements(transitList, (el) => el.tagName === 'BUTTON' && el.textContent === 'Edit')[0];
  assert.ok(editBtn, 'P1 #1: existing multi-hop transit policy card must render an Edit button');
  editBtn.click();

  const loadedDraft = h.api.getState().transitFormDraft;
  assert.equal(loadedDraft.fallback_to_auto, false, 'P1 #1: Edit must load fallback_to_auto=false');
  assert.deepEqual(
    JSON.parse(JSON.stringify(loadedDraft.transit_chains)),
    initialChains,
    'P1 #1: Edit must clone and preserve transit_chains',
  );
  assert.notEqual(loadedDraft.transit_chains, initialChains, 'P1 #1: transit_chains in draft must be cloned');

  // Toggle an unrelated field (forbid_direct_udp) and save -> must preserve both fields!
  h.byId.get('vpn-transit-no-udp').click();
  h.byId.get('vpn-transit-save').click();
  await flushMicrotasks();

  assert.equal(transitUpsertCalls.length, 1);
  assert.equal(transitUpsertCalls[0].forbid_direct_udp, true);
  assert.equal(transitUpsertCalls[0].fallback_to_auto, false, 'P1 #1: save payload must preserve fallback_to_auto=false');
  assert.deepEqual(
    JSON.parse(JSON.stringify(transitUpsertCalls[0].transit_chains)),
    initialChains,
    'P1 #1: save payload must preserve multi-hop transit_chains',
  );

  // After clean save, draft resets to fresh defaults (transit_chains: [], fallback_to_auto: true).
  assert.deepEqual(Array.from(h.api.getState().transitFormDraft.transit_chains), []);
  assert.equal(h.api.getState().transitFormDraft.fallback_to_auto, true);

  // ── 2. P2 #1: direct_only disables entry chips & Clear while preserving selections ──
  const entryChips = () => findElements(h.byId.get('vpn-transit-entries-box'), (el) => el.classList.contains('vpn-pick-chip'));
  const entriesClearBtn = h.byId.get('vpn-transit-entries-clear');
  const entriesGroup = h.byId.get('vpn-transit-entries-group');

  h.transitModeSegBtns.find((b) => b.dataset.vpnTransitMode === 'pin_chain').click();
  findElements(h.byId.get('vpn-transit-entries-box'), (el) => el.dataset.transitEntryId === 'en-hou')[0].click();
  findElements(h.byId.get('vpn-transit-entries-box'), (el) => el.dataset.transitEntryId === 'en-hk')[0].click();
  assert.deepEqual(Array.from(h.api.getState().transitFormDraft.pinned_entry_node_ids), ['en-hou', 'en-hk']);
  assert.equal(entriesClearBtn.disabled, false);
  assert.equal(entriesClearBtn.getAttribute('aria-disabled'), 'false');
  assert.ok(entryChips().every((b) => b.disabled === false && b.getAttribute('aria-disabled') === 'false'));

  // Switch to direct_only -> chips & Clear genuinely disabled; clicks are no-ops; draft selections retained!
  h.transitModeSegBtns.find((b) => b.dataset.vpnTransitMode === 'direct_only').click();
  assert.equal(entriesGroup.classList.contains('is-muted-section'), true);
  assert.equal(entriesClearBtn.disabled, true, 'P2 #1: Clear button must be disabled in direct_only');
  assert.equal(entriesClearBtn.getAttribute('aria-disabled'), 'true');
  assert.ok(
    entryChips().length >= 2 && entryChips().every((b) => b.disabled === true && b.getAttribute('aria-disabled') === 'true'),
    'P2 #1: All entry chips must be disabled with aria-disabled=true in direct_only',
  );

  // Attempt clicks on disabled entry chip & Clear button -> strict no-op, draft preserved!
  const revBeforeDisabledClicks = h.api.getState().transitFormDraft.editRev;
  entryChips()[0].click();
  entriesClearBtn.click();
  assert.deepEqual(
    Array.from(h.api.getState().transitFormDraft.pinned_entry_node_ids),
    ['en-hou', 'en-hk'],
    'P2 #1: Clicking disabled entry chip or Clear in direct_only must be a no-op',
  );
  assert.equal(h.api.getState().transitFormDraft.editRev, revBeforeDisabledClicks);

  // Switch back to pin_chain -> selections restored & controls re-enabled!
  h.transitModeSegBtns.find((b) => b.dataset.vpnTransitMode === 'pin_chain').click();
  assert.equal(entriesGroup.classList.contains('is-muted-section'), false);
  assert.deepEqual(
    Array.from(h.api.getState().transitFormDraft.pinned_entry_node_ids),
    ['en-hou', 'en-hk'],
    'P2 #1: Switching back from direct_only to pin_chain must retain pinned_entry_node_ids',
  );
  assert.equal(entriesClearBtn.disabled, false);
  assert.equal(entriesClearBtn.getAttribute('aria-disabled'), 'false');
  assert.ok(entryChips().every((b) => b.disabled === false && b.getAttribute('aria-disabled') === 'false'));

  // Clicking an entry chip works again once re-enabled.
  findElements(h.byId.get('vpn-transit-entries-box'), (el) => el.dataset.transitEntryId === 'en-hou')[0].click();
  assert.deepEqual(Array.from(h.api.getState().transitFormDraft.pinned_entry_node_ids), ['en-hk']);

  // ── 3. P1 #4 Desktop: max_concurrent_flows preserves 0 (unlimited) vs null (blank/default) ──
  h.api.switchAdminSubTab('grants');
  await flushMicrotasks();

  const grantsList = h.byId.get('vpn-admin-grants-list');
  const drawerBody = h.byId.get('vpn-grant-drawer-body');
  const getGrantField = (name) => findElements(drawerBody, (el) => el.dataset.vpnGrantField === name)[0];

  // Member with server max_concurrent_flows === 0: input shows '0' and untouched save sends 0!
  findElements(grantsList, (el) => el.dataset.vpnGrantManage === 'u-zero')[0].click();
  assert.equal(getGrantField('max_concurrent_flows').value, '0', 'P1 #4: server max_concurrent_flows=0 must render as "0"');
  const zeroSpeed = getGrantField('speed_limit_mbps');
  zeroSpeed.value = '100';
  zeroSpeed.dispatchEvent('input');
  h.byId.get('vpn-grant-drawer-save').click();
  await flushMicrotasks();

  assert.equal(grantUpdateCalls.length, 1);
  assert.strictEqual(grantUpdateCalls[0].update.max_concurrent_flows, 0, 'P1 #4: untouched max_concurrent_flows=0 must stay 0');

  // Member u-bob (256): explicitly enter '0' -> MUST send 0 (NOT null)!
  findElements(grantsList, (el) => el.dataset.vpnGrantManage === 'u-bob')[0].click();
  assert.equal(getGrantField('max_concurrent_flows').value, '256');
  const bobMaxFlows = getGrantField('max_concurrent_flows');
  bobMaxFlows.value = '0';
  bobMaxFlows.dispatchEvent('input');
  h.byId.get('vpn-grant-drawer-save').click();
  await flushMicrotasks();

  assert.equal(grantUpdateCalls.length, 2);
  assert.strictEqual(grantUpdateCalls[1].update.max_concurrent_flows, 0, 'P1 #4: entering "0" must send 0 (explicit unlimited), NOT null');

  // Reopen u-bob (now 0 on server) -> explicitly clear to blank '' -> MUST send null!
  findElements(grantsList, (el) => el.dataset.vpnGrantManage === 'u-bob')[0].click();
  assert.equal(getGrantField('max_concurrent_flows').value, '0');
  const bobMaxFlowsClear = getGrantField('max_concurrent_flows');
  bobMaxFlowsClear.value = '';
  bobMaxFlowsClear.dispatchEvent('input');
  h.byId.get('vpn-grant-drawer-save').click();
  await flushMicrotasks();

  assert.equal(grantUpdateCalls.length, 3);
  assert.strictEqual(grantUpdateCalls[2].update.max_concurrent_flows, null, 'P1 #4: blank input must send null (server default cap)');

  // ── 4. P2 #2: Edit during pending fetchAdminData() keeps grant drawer open & preserves draft ──
  findElements(grantsList, (el) => el.dataset.vpnGrantManage === 'u-bob')[0].click();
  assert.equal(h.byId.get('vpn-grant-drawer').hidden, false);
  const bobSpeed1 = getGrantField('speed_limit_mbps');
  bobSpeed1.value = '300';
  bobSpeed1.dispatchEvent('input');

  deferNextGrantsFetch = true;
  h.byId.get('vpn-grant-drawer-save').click();
  await flushMicrotasks();

  // cmd_vpn_admin_grant_update has resolved, and fetchAdminData() is now suspended on cmd_vpn_admin_grants!
  assert.equal(grantUpdateCalls.length, 4);
  assert.equal(grantUpdateCalls[3].update.speed_limit_mbps, 300);
  assert.ok(resolveDeferredGrantsFetch, 'P2 #2: fetchAdminData() must be awaiting deferred cmd_vpn_admin_grants');
  assert.equal(h.byId.get('vpn-grant-drawer').hidden, false, 'P2 #2: drawer is still open while fetchAdminData() is pending');

  // User makes a newer edit while fetchAdminData() is in flight!
  const bobSpeed2 = getGrantField('speed_limit_mbps');
  bobSpeed2.value = '777';
  bobSpeed2.dispatchEvent('input');
  assert.equal(h.api.getState().adminGrantDrafts['u-bob'].dirty, true);
  assert.equal(h.api.getState().adminGrantDrafts['u-bob'].speed_limit_mbps, '777');

  // Now finish fetchAdminData() -> drawer MUST stay open and preserve '777'!
  const doneFetch = resolveDeferredGrantsFetch;
  resolveDeferredGrantsFetch = null;
  doneFetch();
  await flushMicrotasks();

  assert.equal(
    h.byId.get('vpn-grant-drawer').hidden,
    false,
    'P2 #2: editing grant drawer during pending fetchAdminData() must keep drawer open',
  );
  assert.equal(h.api.getState().adminGrantDrawerUserId, 'u-bob');
  assert.equal(
    h.api.getState().adminGrantDrafts['u-bob'].speed_limit_mbps,
    '777',
    'P2 #2: newer unsaved draft edit made during fetchAdminData() must be preserved',
  );
  assert.equal(h.api.getState().adminGrantDrafts['u-bob'].dirty, true);
  assert.equal(getGrantField('speed_limit_mbps').value, '777');
  assert.equal(h.byId.get('vpn-grant-drawer-save').disabled, false);

  // Subsequent clean save pushes '777' and closes the drawer normally!
  h.byId.get('vpn-grant-drawer-save').click();
  await flushMicrotasks();
  assert.equal(grantUpdateCalls.length, 5);
  assert.equal(grantUpdateCalls[4].update.speed_limit_mbps, 777);
  assert.equal(h.byId.get('vpn-grant-drawer').hidden, true, 'P2 #2: clean follow-up save must close drawer');
  assert.equal(h.api.getState().adminGrantDrawerUserId, null);

  h.setView('overview');
  assert.equal(h.clock.activeCount(), 0);
}

async function checkDesktopSubscriptionsAndProfilesManager() {
  // Pure URL validation & subscription summary extraction
  assert.equal(
    vpnMod.validateSubscriptionProfileUrl('https://sub.example.com/clash?token=xyz'),
    'https://sub.example.com/clash?token=xyz',
  );
  assert.equal(vpnMod.validateSubscriptionProfileUrl('ftp://bad.example.com/sub'), null);
  assert.equal(vpnMod.validateSubscriptionProfileUrl('https://bad.example.com/has space'), null);

  const nowMs = 1_798_000_000_000;
  const activeSum = vpnMod.extractSubscriptionSummary({
    cells: [{ id: 'c1', enabled: true }, { id: 'c2', enabled: false }],
    subscription: {
      suspended: false,
      traffic_used_bytes: 25 * vpnMod.BYTES_PER_GB,
      traffic_quota_bytes: 100 * vpnMod.BYTES_PER_GB,
      traffic_reset_day: 10,
      expires_at_ms: nowMs + 86400_000,
      sub_urls: {
        clash: 'https://sub.mesh.test/u1?format=clash',
        shadowrocket: 'https://sub.mesh.test/u1?format=shadowrocket',
        v2ray: 'https://sub.mesh.test/u1?format=v2ray',
        singbox: 'https://sub.mesh.test/u1?format=singbox',
      },
    },
  }, nowMs);
  assert.equal(activeSum.status, 'active');
  assert.equal(activeSum.cellCount, 1);
  assert.equal(activeSum.quotaPct, 25);
  assert.equal(activeSum.resetDay, 10);
  assert.equal(activeSum.subUrls.clash, 'https://sub.mesh.test/u1?format=clash');

  assert.equal(
    vpnMod.extractSubscriptionSummary({ subscription: { suspended: true, sub_urls: {} } }, nowMs).status,
    'suspended',
  );
  assert.equal(
    vpnMod.extractSubscriptionSummary({ subscription: { expires_at_ms: nowMs - 1000, sub_urls: {} } }, nowMs).status,
    'expired',
  );

  // Runtime test with dedicated Clash Verge Rev Profiles tab (daemon IPC + multi-format link copy)
  let syncCalls = [];
  let daemonSubs = {
    active_subscription_id: 'auto',
    applied_profile_name: 'MeshHarbor · Automatically Assigned',
    applied_revision: 3,
    auto_profile: {
      subscription_id: 'auto',
      label: 'MeshHarbor · Automatically Assigned',
      revision: 3,
      allowed: true,
      node_count: 2,
      userinfo: {
        upload: 10 * vpnMod.BYTES_PER_GB,
        download: 30 * vpnMod.BYTES_PER_GB,
        total: 100 * vpnMod.BYTES_PER_GB,
        expire: Math.floor((nowMs + 10 * 86400_000) / 1000),
      },
      last_synced_ms: nowMs,
    },
    custom_subscriptions: [],
    last_sync_error: null,
  };
  const h = createHarness({
    startMs: nowMs,
    loadVpnModules: true,
    invoke: async (cmd, payload) => {
      if (cmd === 'cmd_vpn_topology') {
        return defaultTopology({
          cells: [
            { id: 'cell-1', line_id: 'l1', exit_id: 'e1', enabled: true },
            { id: 'cell-2', line_id: 'l1', exit_id: 'e2', enabled: true },
          ],
          subscription: {
            user_id: 'u1',
            suspended: false,
            traffic_used_bytes: 40 * vpnMod.BYTES_PER_GB,
            traffic_quota_bytes: 100 * vpnMod.BYTES_PER_GB,
            traffic_reset_day: 12,
            expires_at_ms: nowMs + 10 * 86400_000,
            sub_urls: {
              clash: 'https://sub.mesh.test/tok?format=clash',
              shadowrocket: 'https://sub.mesh.test/tok?format=shadowrocket',
              v2ray: 'https://sub.mesh.test/tok?format=v2ray',
              singbox: 'https://sub.mesh.test/tok?format=singbox',
            },
          },
        });
      }
      if (cmd === 'cmd_vpn_status') {
        return { running: true, gateway_mode: 'proxy', route_mode: 'rule', listen_addr: '127.0.0.1:7890', active_paths: [] };
      }
      if (cmd === 'cmd_vpn_subscriptions_list') {
        return JSON.parse(JSON.stringify(daemonSubs));
      }
      if (cmd === 'cmd_vpn_subscription_sync') {
        syncCalls.push(payload.profileId);
        daemonSubs.auto_profile.last_synced_ms = h.clock.now();
        for (const p of daemonSubs.custom_subscriptions) {
          if (p.id === payload.profileId) p.last_synced_ms = h.clock.now();
        }
        return JSON.parse(JSON.stringify(daemonSubs));
      }
      if (cmd === 'cmd_vpn_subscription_upsert') {
        const id = payload.id || ('ext-' + (daemonSubs.custom_subscriptions.length + 1));
        const idx = daemonSubs.custom_subscriptions.findIndex((p) => p.id === id);
        const entry = {
          id,
          name: payload.name,
          url: payload.url || '',
          enabled: payload.enabled !== false,
          update_interval_hours: Math.max(0, Math.round((payload.autoUpdateIntervalSecs || 0) / 3600)),
          node_count: 12,
          last_synced_ms: h.clock.now(),
        };
        if (idx >= 0) daemonSubs.custom_subscriptions[idx] = entry;
        else daemonSubs.custom_subscriptions.push(entry);
        if (!entry.enabled && daemonSubs.active_subscription_id === id) {
          daemonSubs.active_subscription_id = 'auto';
          daemonSubs.applied_profile_name = 'MeshHarbor · Automatically Assigned';
        }
        return JSON.parse(JSON.stringify(daemonSubs));
      }
      if (cmd === 'cmd_vpn_subscription_select') {
        daemonSubs.active_subscription_id = payload.profileId;
        const found = daemonSubs.custom_subscriptions.find((p) => p.id === payload.profileId);
        daemonSubs.applied_profile_name = found ? found.name : 'MeshHarbor · Automatically Assigned';
        daemonSubs.applied_revision += 1;
        return JSON.parse(JSON.stringify(daemonSubs));
      }
      if (cmd === 'cmd_vpn_subscription_remove') {
        daemonSubs.custom_subscriptions = daemonSubs.custom_subscriptions.filter((p) => p.id !== payload.profileId);
        if (daemonSubs.active_subscription_id === payload.profileId) {
          daemonSubs.active_subscription_id = 'auto';
        }
        return JSON.parse(JSON.stringify(daemonSubs));
      }
      if (cmd === 'cmd_vpn_templates') return { templates: [] };
      if (cmd === 'cmd_vpn_template_get') return sampleServerXboardTemplate();
      return {};
    },
  });

  h.setView('vpn');
  await flushMicrotasks();

  // Home renders compact Active Profile strip linking directly to dedicated Profiles tab.
  assert.ok(h.byId.get('vpn-home-profile-name').textContent.includes('MeshHarbor'));
  h.byId.get('vpn-btn-go-profiles').click();
  await flushMicrotasks();
  assert.equal(h.api.getState().tab, 'profiles');

  // Verify Auto-Synced Admin Subscription renders quota, reset day, nodes, and copy buttons
  assert.equal(h.byId.get('vpn-profiles-auto-status').textContent, 'Active');
  assert.ok(h.byId.get('vpn-profiles-auto-nodes').textContent.includes('2'));
  assert.ok(h.byId.get('vpn-profiles-auto-quota').textContent.includes('40.0 GB / 100.0 GB'));
  assert.equal(h.byId.get('vpn-profiles-auto-quota-track').hidden, false);
  assert.equal(h.byId.get('vpn-profiles-auto-reset').textContent, 'Resets day 12');
  assert.equal(h.byId.get('vpn-btn-sub-copy-clash').disabled, false);

  // Copy Clash & sing-box subscription URLs
  h.byId.get('vpn-btn-sub-copy-clash').click();
  await flushMicrotasks();
  assert.equal(h.copiedTexts[h.copiedTexts.length - 1], 'https://sub.mesh.test/tok?format=clash');
  assert.equal(h.byId.get('vpn-btn-sub-copy-clash').textContent, 'Copied');
  assert.equal(h.api.hasActiveTimer(), true);
  h.clock.advance(2000);
  assert.equal(h.byId.get('vpn-btn-sub-copy-clash').textContent, 'Clash');

  h.byId.get('vpn-btn-sub-copy-singbox').click();
  await flushMicrotasks();
  assert.equal(h.copiedTexts[h.copiedTexts.length - 1], 'https://sub.mesh.test/tok?format=singbox');

  // Refresh Auto hits real daemon `cmd_vpn_subscription_sync`
  h.byId.get('vpn-btn-profiles-sync-auto').click();
  await flushMicrotasks();
  assert.deepEqual(syncCalls, ['auto']);

  // Add custom external subscription (reject invalid URL first, then accept valid HTTPS URL via daemon upsert)
  h.byId.get('vpn-btn-profiles-import-url').click();
  assert.equal(h.byId.get('vpn-profiles-import-url-bar').hidden, false);
  h.byId.get('vpn-profiles-url-name').value = 'Airport Backup';
  h.byId.get('vpn-profiles-url-input').value = 'ftp://not-allowed';
  h.byId.get('vpn-profiles-url-confirm').click();
  await flushMicrotasks();
  assert.equal(daemonSubs.custom_subscriptions.length, 0);

  h.byId.get('vpn-profiles-url-input').value = 'https://airport.example.com/sub?token=abc';
  h.byId.get('vpn-profiles-url-confirm').click();
  await flushMicrotasks();
  assert.equal(daemonSubs.custom_subscriptions.length, 1);
  assert.equal(h.byId.get('vpn-profiles-import-url-bar').hidden, true);
  assert.equal(h.byId.get('vpn-profiles-custom-count').textContent, '1');
  assert.equal(h.byId.get('vpn-profiles-custom-empty').hidden, true);

  // Verify custom profile row uses styled role="switch" (zero raw checkbox inputs) and redacts token
  const customList = h.byId.get('vpn-profiles-custom-list');
  const rawCheckboxes = findElements(customList, (el) => el.tagName === 'INPUT' && el.type === 'checkbox');
  assert.equal(rawCheckboxes.length, 0, 'Custom subscription rows must render zero raw checkboxes');
  assert.ok(!collectText(customList).includes('token=abc'), 'Subscription token must be redacted in UI');
  const switchBtn = findElements(customList, (el) => el.getAttribute('role') === 'switch')[0];
  assert.ok(switchBtn, 'Custom subscription row must include a role="switch" toggle');
  assert.equal(switchBtn.getAttribute('aria-checked'), 'true');

  // Switch active profile to custom external subscription via daemon IPC
  const useBtn = findElements(customList, (el) => Boolean(el.dataset.vpnProfileActivate))[0];
  useBtn.click();
  await flushMicrotasks();
  assert.equal(daemonSubs.active_subscription_id, 'ext-1');
  assert.equal(h.byId.get('vpn-profiles-active-chip').textContent, 'Airport Backup');
  assert.equal(h.byId.get('vpn-btn-profiles-use-auto').disabled, false);

  // Refresh custom profile calls daemon `cmd_vpn_subscription_sync`
  const refBtn = findElements(h.byId.get('vpn-profiles-custom-list'), (el) => Boolean(el.dataset.vpnProfileRefresh))[0];
  h.clock.advance(5000);
  refBtn.click();
  await flushMicrotasks();
  assert.deepEqual(syncCalls, ['auto', 'ext-1']);

  // Disabling the currently active custom profile cleanly reverts active profile to 'auto'
  const switchBtn2 = findElements(h.byId.get('vpn-profiles-custom-list'), (el) => el.getAttribute('role') === 'switch')[0];
  switchBtn2.click();
  await flushMicrotasks();
  assert.equal(daemonSubs.custom_subscriptions[0].enabled, false);
  assert.equal(daemonSubs.active_subscription_id, 'auto');
  assert.ok(h.byId.get('vpn-profiles-active-chip').textContent.includes('MeshHarbor'));

  // Remove custom profile via daemon IPC
  const delBtn = findElements(h.byId.get('vpn-profiles-custom-list'), (el) => Boolean(el.dataset.vpnProfileRemove))[0];
  delBtn.click();
  await flushMicrotasks();
  assert.equal(daemonSubs.custom_subscriptions.length, 0);
  assert.equal(h.byId.get('vpn-profiles-custom-empty').hidden, false);

  // Leaving view cleans up all timers cleanly
  h.setView('overview');
  assert.equal(h.clock.activeCount(), 0);
}

async function checkClashVerge1to1ProvenanceGlobalModeAndMaintenance() {
  // 1. Pure provenance + Draft-vs-Live selection + empty rules array fidelity
  const legacyTopo = {
    is_admin: false,
    exits: [
      { node_id: 'legacy-1', name: 'legacy-hk', region: 'HK', online: true },
      { node_id: 'legacy-2', name: 'legacy-jp', region: 'JP', online: true },
    ],
  };

  // groups_source === 'unavailable' MUST return [] and NEVER fall back to stale legacy topology.exits!
  const unavailGroups = vpnMod.buildVisibleTemplateGroups(
    legacyTopo,
    'xboard',
    {},
    { groups_source: 'unavailable', groups: { groups: [] } },
  );
  assert.deepEqual(unavailGroups, [], 'groups_source=unavailable must return [] without falling back to legacy exits');

  // groups_source === 'mihomo' uses live daemon selection unless that specific group is dirty/pending!
  const liveMihomoStatus = {
    groups_source: 'mihomo',
    groups_stale: false,
    groups: {
      groups: [
        { name: '🚀 节点选择', type: 'select', selected: 'JP-Sub-01', members: [{ name: 'HK-Sub-01' }, { name: 'JP-Sub-01' }] },
        { name: 'GLOBAL', type: 'select', selected: 'HK-Sub-01', members: [{ name: 'HK-Sub-01' }, { name: 'JP-Sub-01' }, { name: 'DIRECT' }] },
      ],
      outbounds: [
        { name: 'HK-Sub-01', type: 'vless' },
        { name: 'JP-Sub-01', type: 'hysteria2' },
      ],
    },
  };
  const liveGroupsClean = vpnMod.buildVisibleTemplateGroups(
    legacyTopo,
    'xboard',
    { '🚀 节点选择': 'HK-Sub-01', GLOBAL: 'JP-Sub-01' },
    liveMihomoStatus,
    { dirtyGroups: {}, pendingGroups: {} },
  );
  assert.equal(liveGroupsClean.find((g) => g.name === '🚀 节点选择').selected, 'JP-Sub-01', 'Clean draft must NOT override live Tray/daemon selection');
  assert.equal(liveGroupsClean.find((g) => g.name === 'GLOBAL').selected, 'HK-Sub-01', 'Clean draft must NOT override live GLOBAL selection');

  // Active in-flight/dirty group DOES override live selection optimistically
  const liveGroupsPending = vpnMod.buildVisibleTemplateGroups(
    legacyTopo,
    'xboard',
    { '🚀 节点选择': 'HK-Sub-01', GLOBAL: 'JP-Sub-01' },
    liveMihomoStatus,
    { dirtyGroups: {}, pendingGroups: { '🚀 节点选择': 3 } },
  );
  assert.equal(liveGroupsPending.find((g) => g.name === '🚀 节点选择').selected, 'HK-Sub-01', 'In-flight pending group must reflect optimistic choice');
  assert.equal(liveGroupsPending.find((g) => g.name === 'GLOBAL').selected, 'HK-Sub-01', 'Non-pending group must still follow live selection');

  // groups_source === 'subscription_preview' uses daemon-compiled preview groups cleanly
  const previewGroups = vpnMod.buildVisibleTemplateGroups(
    legacyTopo,
    'xboard',
    {},
    Object.assign({}, liveMihomoStatus, { groups_source: 'subscription_preview' }),
    { dirtyGroups: {}, pendingGroups: {} },
  );
  assert.ok(previewGroups.some((g) => g.name === '🚀 节点选择' && g.options.includes('HK-Sub-01')));
  assert.ok(!previewGroups.some((g) => g.options.includes('📍 legacy-hk')), 'Authoritative subscription preview must not mix legacy exits');

  // resolveTemplateRulesForDisplay must preserve intentionally empty template rules array (NO active_rules shadowing!)
  const emptyTplRules = vpnMod.resolveTemplateRulesForDisplay(
    { id: 'custom', rules: [] },
    { active_rules: ['DOMAIN,stale.example.com,DIRECT', 'MATCH,🐟 漏网之鱼'] },
    'xboard',
  );
  assert.deepEqual(emptyTplRules, [], 'Intentionally empty template rules array must not be shadowed by stale active_rules');

  // primaryGroupNameForMode & filterGroupsForRouteMode
  assert.equal(vpnMod.primaryGroupNameForMode('global', liveGroupsClean), 'GLOBAL');
  assert.equal(vpnMod.primaryGroupNameForMode('global', [{ name: '🚀 节点选择' }]), '🚀 节点选择');
  assert.equal(vpnMod.primaryGroupNameForMode('direct', liveGroupsClean), 'DIRECT');
  assert.equal(vpnMod.primaryGroupNameForMode('rule', liveGroupsClean), '🚀 节点选择');
  assert.equal(vpnMod.filterGroupsForRouteMode(liveGroupsClean, 'global')[0].name, 'GLOBAL');
  assert.ok(vpnMod.filterGroupsForRouteMode(liveGroupsClean, 'rule').every((g) => g.name !== 'GLOBAL'));

  // 2. End-to-end harness: GLOBAL mode pinning, Direct banner, Stale chip, Test All exclusion,
  //    GeoData / Flush Fake-IP / Restart Core / Keep Core / System Proxy Guard / Custom DNS!
  let geoMode = 'updated';
  let geoCalls = 0;
  let syncCoreCalls = 0;
  let flushCalls = 0;
  let restartCalls = 0;
  let evalReqs = [];
  let probeTargetsSeen = [];
  let applyReqs = [];
  let curStatus = {
    running: true,
    gateway_mode: 'proxy',
    route_mode: 'rule',
    listen_addr: '127.0.0.1:7890',
    system_proxy_enabled: true,
    keep_core_running: true,
    system_proxy_guard: false,
    system_proxy_guard_interval_secs: 30,
    dns_nameservers: null,
    dns_fallback: null,
    dns_fake_ip_filter: null,
    apply_state: 'applied',
    groups_source: 'mihomo',
    groups_stale: true,
    groups: liveMihomoStatus.groups,
  };

  const h = createHarness({
    i18n: i18nMod,
    initialView: 'vpn',
    invoke: async (cmd, args) => {
      if (cmd === 'cmd_vpn_topology') {
        return {
          is_admin: false,
          exits: legacyTopo.exits,
          entries: [],
          profile: { route_mode: curStatus.route_mode, template_preset: 'xboard', group_selections: { '🚀 节点选择': 'HK-Sub-01' }, custom_rules: [] },
        };
      }
      if (cmd === 'cmd_vpn_status') return Object.assign({}, curStatus);
      if (cmd === 'cmd_vpn_template_get') return { id: 'xboard', sha256: 'sha1', groups: [], rules: ['MATCH,🐟 漏网之鱼'] };
      if (cmd === 'cmd_vpn_set_mode') {
        curStatus.route_mode = args.mode;
        return { ok: true, mode: args.mode, applied: true };
      }
      if (cmd === 'cmd_vpn_probe_group') {
        throw new Error('Command cmd_vpn_probe_group not found');
      }
      if (cmd === 'cmd_vpn_probe') {
        if (args.proxy) probeTargetsSeen.push(args.proxy);
        return [{ target: args.proxy || 'HK-Sub-01', ok: true, rtt_ms: 42 }];
      }
      if (cmd === 'cmd_vpn_eval_rule') {
        evalReqs.push(args.req);
        if (args.req.route_mode === 'direct') {
          return { query: args.req.query, action: 'DIRECT', target: 'DIRECT', matched_rule: null, rule_source: 'route_mode' };
        }
        if (args.req.route_mode === 'global') {
          return { query: args.req.query, action: 'TARGET', target: args.req.active_group, matched_rule: null, rule_source: 'route_mode' };
        }
        return { query: args.req.query, action: 'TARGET', target: '🐟 漏网之鱼', matched_rule: 'MATCH,🐟 漏网之鱼', rule_source: 'template' };
      }
      if (cmd === 'cmd_vpn_sync_core') {
        syncCoreCalls += 1;
        return Object.assign({}, curStatus);
      }
      if (cmd === 'cmd_vpn_update_geodata') {
        geoCalls += 1;
        if (geoMode === 'already_current') return { ok: true, status: 'already_current', detail: null, core_restarted: false };
        if (geoMode === 'unsupported') return { ok: false, status: 'unsupported', detail: 'Not supported', core_restarted: false };
        return { ok: true, status: 'updated', detail: null, core_restarted: false };
      }
      if (cmd === 'cmd_vpn_flush_fakeip') {
        flushCalls += 1;
        return { ok: true, status: 'flushed', detail: null, core_restarted: false };
      }
      if (cmd === 'cmd_vpn_restart_core') {
        restartCalls += 1;
        return { ok: true, status: 'restarted', detail: null, core_restarted: true };
      }
      if (cmd === 'cmd_vpn_apply') {
        applyReqs.push(args.req);
        if (args.req.keep_core_running !== undefined) curStatus.keep_core_running = args.req.keep_core_running;
        if (args.req.system_proxy_guard !== undefined) curStatus.system_proxy_guard = args.req.system_proxy_guard;
        if (args.req.system_proxy_guard_interval_secs !== undefined) curStatus.system_proxy_guard_interval_secs = args.req.system_proxy_guard_interval_secs;
        const applyDnsField = (val) => (
          Array.isArray(val) && val.length === 1 && val[0] === '__inherit__' ? null : val
        );
        if (args.req.dns_nameservers !== undefined) curStatus.dns_nameservers = applyDnsField(args.req.dns_nameservers);
        if (args.req.dns_fallback !== undefined) curStatus.dns_fallback = applyDnsField(args.req.dns_fallback);
        if (args.req.dns_fake_ip_filter !== undefined) curStatus.dns_fake_ip_filter = applyDnsField(args.req.dns_fake_ip_filter);
        return Object.assign({}, curStatus);
      }
      return {};
    },
  });

  await h.api.refreshLive(true);
  await flushMicrotasks();

  // Proxies tab in Rule mode: GLOBAL hidden, stale indicator visible!
  h.api.switchTab('proxies');
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-proxies-stale-chip').hidden, false, 'groups_stale=true must show reconnecting indicator');
  assert.equal(h.byId.get('vpn-proxies-direct-banner').hidden, true, 'Rule mode must hide Direct banner');
  const ruleCards = findElements(h.byId.get('vpn-groups-grid'), (el) => el.classList.contains('clash-group-card'));
  assert.ok(ruleCards.every((el) => el.dataset.vpnGroupName !== 'GLOBAL'), 'Rule mode must hide GLOBAL group');

  // Test All must NOT inject unrelated legacy topology exits when authoritative subscription groups are active!
  probeTargetsSeen = [];
  const probeP = h.api.runProbe();
  for (let i = 0; i < 6; i++) {
    h.clock.advance(100);
    await flushMicrotasks();
  }
  await probeP;
  assert.ok(!probeTargetsSeen.some((t) => t.includes('legacy-hk') || t.includes('legacy-jp')), 'Test All must NOT append unrelated legacy exits');
  assert.ok(probeTargetsSeen.includes('HK-Sub-01') && probeTargetsSeen.includes('JP-Sub-01'));

  // Switch to GLOBAL mode -> GLOBAL pinned at index 0 & expanded by default!
  await h.api.applyRouteModeFast('global');
  await flushMicrotasks();
  const globalCards = findElements(h.byId.get('vpn-groups-grid'), (el) => el.classList.contains('clash-group-card'));
  assert.equal(globalCards[0].dataset.vpnGroupName, 'GLOBAL', 'GLOBAL mode must pin GLOBAL at very top');
  assert.equal(globalCards[0].classList.contains('is-open'), true, 'GLOBAL must be expanded by default in GLOBAL mode');

  // Home tab in GLOBAL mode selects GLOBAL!
  h.api.switchTab('home');
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-home-quick-group').value, 'GLOBAL', 'Home quick group must default to GLOBAL in Global mode');
  assert.equal(h.byId.get('vpn-home-quick-node').value, 'HK-Sub-01');

  // Rules tester in GLOBAL mode passes GLOBAL & displays resolved outbound + Local Preview badge!
  h.api.switchTab('rules');
  const ruleTestEl = h.byId.get('vpn-rule-test-input');
  ruleTestEl.value = 'claude.ai';
  ruleTestEl.dispatchEvent('input');
  h.clock.advance(200);
  await flushMicrotasks();
  assert.equal(evalReqs[evalReqs.length - 1].route_mode, 'global');
  assert.equal(evalReqs[evalReqs.length - 1].active_group, 'GLOBAL');
  const globalBannerText = collectText(h.byId.get('vpn-rule-test-result'));
  assert.ok(globalBannerText.includes('GLOBAL → HK-Sub-01'), 'Global rule tester must show GLOBAL and its selected outbound: ' + globalBannerText);
  assert.ok(globalBannerText.includes('Local Preview'), 'Rule tester must label itself as Local Preview');

  // Switch to DIRECT mode -> Direct banner in Proxies, DIRECT in Home & Rule tester!
  await h.api.applyRouteModeFast('direct');
  await flushMicrotasks();
  h.api.switchTab('proxies');
  assert.equal(h.byId.get('vpn-proxies-direct-banner').hidden, false, 'Direct mode must show Direct info banner');
  h.api.switchTab('home');
  assert.equal(h.byId.get('vpn-home-quick-group').value, 'DIRECT');
  assert.equal(h.byId.get('vpn-home-quick-node').disabled, true);
  h.api.switchTab('rules');
  await h.api.runRuleTestEval();
  assert.ok(collectText(h.byId.get('vpn-rule-test-result')).includes('DIRECT'));

  // Maintenance & Settings 1:1 checks
  h.api.switchTab('settings');
  geoMode = 'updated';
  await h.api.updateVpnGeoData();
  assert.equal(geoCalls, 1);
  assert.equal(syncCoreCalls, 0, 'updateVpnGeoData must NEVER call cmd_vpn_sync_core');
  assert.ok(h.byId.get('vpn-notice-msg').textContent.includes('GeoIP'));

  geoMode = 'already_current';
  await h.api.updateVpnGeoData();
  assert.ok(h.byId.get('vpn-notice-msg').textContent.toLowerCase().includes('up to date'));

  geoMode = 'unsupported';
  await h.api.updateVpnGeoData();
  assert.equal(h.byId.get('vpn-error').hidden, false);

  await h.api.flushVpnFakeIp();
  assert.equal(flushCalls, 1, 'Flush Fake-IP must invoke cmd_vpn_flush_fakeip');
  assert.ok(h.byId.get('vpn-notice-msg').textContent.includes('Fake-IP'));

  await h.api.restartVpnCore();
  assert.equal(restartCalls, 1, 'Restart Core must invoke cmd_vpn_restart_core');

  // Keep Core Running toggle + System Proxy Guard + Guard Interval + 3-state Custom DNS (inherit / custom / disabled)
  assert.equal(h.byId.get('vpn-dns-fallback-mode').value, 'inherit', 'status.dns_fallback == null must hydrate as inherit');
  assert.equal(h.byId.get('vpn-dns-fallback').disabled, true, 'inherit fallback mode must disable custom fallback textarea');

  const keepEl = h.byId.get('vpn-keep-core-running');
  keepEl.checked = false;
  keepEl.dispatchEvent('change');
  await flushMicrotasks();
  assert.equal(applyReqs[applyReqs.length - 1].keep_core_running, false);
  assert.equal(applyReqs[applyReqs.length - 1].dns_nameservers, undefined);
  assert.equal(applyReqs[applyReqs.length - 1].dns_fallback, undefined);
  assert.equal(applyReqs[applyReqs.length - 1].dns_fake_ip_filter, undefined);

  const guardEl = h.byId.get('vpn-system-proxy-guard');
  guardEl.checked = true;
  guardEl.dispatchEvent('change');
  await flushMicrotasks();
  assert.equal(applyReqs[applyReqs.length - 1].system_proxy_guard, true);

  const guardIntEl = h.byId.get('vpn-system-proxy-guard-interval');
  guardIntEl.value = '45';
  guardIntEl.dispatchEvent('blur');
  await flushMicrotasks();
  assert.equal(applyReqs[applyReqs.length - 1].system_proxy_guard_interval_secs, 45);

  // Unrelated full Settings save (`saveLocalSettings`) MUST NEVER send Custom DNS fields!
  await h.api.saveLocalSettings();
  await flushMicrotasks();
  const unrelatedSaveReq = applyReqs[applyReqs.length - 1];
  assert.equal(unrelatedSaveReq.dns_nameservers, undefined, 'saveLocalSettings must NEVER send dns_nameservers');
  assert.equal(unrelatedSaveReq.dns_fallback, undefined, 'saveLocalSettings must NEVER send dns_fallback');
  assert.equal(unrelatedSaveReq.dns_fake_ip_filter, undefined, 'saveLocalSettings must NEVER send dns_fake_ip_filter');

  // Switch Fallback DNS to custom: enables textarea; empty custom Apply is rejected cleanly (never disables!).
  const fbModeEl = h.byId.get('vpn-dns-fallback-mode');
  fbModeEl.value = 'custom';
  fbModeEl.dispatchEvent('change');
  assert.equal(h.byId.get('vpn-dns-fallback').disabled, false, 'custom fallback mode must enable fallback textarea');
  const applyCountBeforeEmptyCustom = applyReqs.length;
  h.byId.get('vpn-dns-fallback').value = '';
  h.byId.get('vpn-btn-dns-custom-apply').click();
  await flushMicrotasks();
  assert.equal(applyReqs.length, applyCountBeforeEmptyCustom, 'Empty custom fallback DNS must not call cmd_vpn_apply');
  assert.equal(h.byId.get('vpn-error').hidden, false, 'Empty custom fallback DNS must surface validation error');

  // Apply custom servers for all 3 DNS fields
  h.byId.get('vpn-dns-nameservers').value = 'https://dns.alidns.com/dns-query, 223.5.5.5';
  h.byId.get('vpn-dns-fallback').value = 'https://1.1.1.1/dns-query\ntls://8.8.8.8:853';
  h.byId.get('vpn-dns-fake-ip-filter').value = '*.lan, time.*.com';
  h.byId.get('vpn-btn-dns-custom-apply').click();
  await flushMicrotasks();
  const dnsApply = applyReqs[applyReqs.length - 1];
  assert.deepEqual(Array.from(dnsApply.dns_nameservers), ['https://dns.alidns.com/dns-query', '223.5.5.5']);
  assert.deepEqual(Array.from(dnsApply.dns_fallback), ['https://1.1.1.1/dns-query', 'tls://8.8.8.8:853']);
  assert.deepEqual(Array.from(dnsApply.dns_fake_ip_filter), ['*.lan', 'time.*.com']);
  assert.equal(h.byId.get('vpn-dns-fallback-mode').value, 'custom');
  assert.equal(h.byId.get('vpn-dns-fallback').disabled, false);

  // Switch Fallback DNS to disabled -> sends `dns_fallback: []` and hydrates back as disabled
  fbModeEl.value = 'disabled';
  fbModeEl.dispatchEvent('change');
  assert.equal(h.byId.get('vpn-dns-fallback').disabled, true, 'disabled fallback mode must disable textarea');
  h.byId.get('vpn-btn-dns-custom-apply').click();
  await flushMicrotasks();
  const dnsDisableApply = applyReqs[applyReqs.length - 1];
  assert.deepEqual(Array.from(dnsDisableApply.dns_fallback), [], 'disabled fallback mode must send empty array []');
  assert.equal(h.byId.get('vpn-dns-fallback-mode').value, 'disabled', 'status.dns_fallback=[] must hydrate as disabled');
  assert.equal(h.byId.get('vpn-dns-fallback').disabled, true);

  // Switch Fallback DNS back to inherit & clear nameservers/fake-ip-filter -> sends ["__inherit__"] for all 3!
  fbModeEl.value = 'inherit';
  fbModeEl.dispatchEvent('change');
  h.byId.get('vpn-dns-nameservers').value = '';
  h.byId.get('vpn-dns-fake-ip-filter').value = '';
  h.byId.get('vpn-btn-dns-custom-apply').click();
  await flushMicrotasks();
  const dnsInheritApply = applyReqs[applyReqs.length - 1];
  assert.deepEqual(Array.from(dnsInheritApply.dns_nameservers), ['__inherit__'], 'empty nameservers must send ["__inherit__"]');
  assert.deepEqual(Array.from(dnsInheritApply.dns_fallback), ['__inherit__'], 'inherit fallback mode must send ["__inherit__"]');
  assert.deepEqual(Array.from(dnsInheritApply.dns_fake_ip_filter), ['__inherit__'], 'empty fake-ip filter must send ["__inherit__"]');
  assert.equal(curStatus.dns_nameservers, null);
  assert.equal(curStatus.dns_fallback, null);
  assert.equal(curStatus.dns_fake_ip_filter, null);
  assert.equal(h.byId.get('vpn-dns-fallback-mode').value, 'inherit', 'status.dns_fallback=null must hydrate back as inherit');
  assert.equal(h.byId.get('vpn-dns-fallback').disabled, true);

  h.setView('overview');
  assert.equal(h.clock.activeCount(), 0);
}

async function main() {
  checkStaticContracts();
  checkPureHelpers();
  await checkPrematureSaveGatingAndPerFieldDirtyTracking();
  await checkEnableGatewayCouplingTunAndStrictPortValidation();
  await checkFailureSurfacingCoalescingAndPollRaceGuards();
  await checkTemplateSyncCatalogShaDedupeAndRuleTesterIpc();
  await checkPerformanceActiveTabOnlyTransitPreservationAdminGrantsAndAuthReset();
  await checkHomeBentoSparklineCopyEnvAndConnectionsBreakdown();
  await checkLocalStatusFallbackWhenTopologyRejects();
  await checkCodexP1P2FixesAndMihomoLiveConnections();
  await checkTemplateSyncVsPresetSwitchUnifiedSeq();
  await checkPlanAAdminCarrierQuotaEntryCardsCoreLabelAndHardExhausted();
  await checkClashVergeV26HomeProxiesSettingsAndZoneEntryIsolation();
  await checkClashVergeAsyncDelayStreamingAndImmediateGroupSelect();
  await checkSerializedProfileSyncConflictRebaseAndPerTargetProbeGenerations();
  await checkYacdMetaRedesignStreamingRulesProvidersAndMasterDetailAdmin();
  await checkHttpsDefaultLatencyUrlMigrationAndTabSwitchDomReuse();
  await checkDelayTestingNotStuckAcrossTabSwitchWhenRttUnchanged();
  await checkNonAdminDeviceExitScopesInSettings();
  await checkDeviceExitScopeGrantFilterStaleRemovalAndFailedInherit();
  await checkAdminGrantsAndTransitAppleNativeRedesign();
  await checkV72DesktopCodexAuditFixes();
  await checkDesktopSubscriptionsAndProfilesManager();
  await checkClashVerge1to1ProvenanceGlobalModeAndMaintenance();
  console.log('vpn-view.cjs: all assertions passed');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
