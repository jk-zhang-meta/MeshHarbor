// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//
// Headless regression tests for Desktop `#/vpn` (Smart Mesh VPN & Proxy):
//  1) Zero innerHTML / outerHTML / insertAdjacentHTML & zero setInterval in vpn.js.
//  2) Sidebar placement IMMEDIATELY after `data-view="gpu"`, `#view-vpn` right
//     after `#view-gpu`, `<script src="vpn.js">` right after `gpu.js`, and full
//     app.js registration (`VIEWS`, `PROTECTED_VIEWS`, `visibleByMode.signedIn`).
//  3) Strictly isolated per-target draft state between Local PC (`local`) and
//     remote router gateways (`gateway:home-router`).
//  4) Admin tabs strictly hidden for non-admin accounts and revealed for admins;
//     template policy groups strictly scoped to visible granted Exits/Regions.
//  5) Strict ZERO idle timer invariant: zero active timers while document is hidden,
//     when navigating away from `#/vpn`, or after `identityReset`; chained 5s timer
//     active ONLY while `#/vpn` is active and visible.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const desktopDir = path.join(__dirname, '..');
const frontDir = path.join(desktopDir, 'src/front');
const vpnSrc = fs.readFileSync(path.join(frontDir, 'vpn.js'), 'utf8');
const htmlSrc = fs.readFileSync(path.join(frontDir, 'index.html'), 'utf8');
const appSrc = fs.readFileSync(path.join(frontDir, 'app.js'), 'utf8');
const mainRs = fs.readFileSync(path.join(desktopDir, 'src/main.rs'), 'utf8');
const vpnMod = require(path.join(frontDir, 'vpn.js'));

function checkStaticContracts() {
  // 1. Zero unsafe HTML injection & zero setInterval in vpn.js.
  assert.doesNotMatch(vpnSrc, /\.innerHTML\b/, 'vpn.js must never use innerHTML');
  assert.doesNotMatch(vpnSrc, /\.outerHTML\b/, 'vpn.js must never use outerHTML');
  assert.doesNotMatch(vpnSrc, /insertAdjacentHTML/, 'vpn.js must never use insertAdjacentHTML');
  assert.doesNotMatch(vpnSrc, /\bsetInterval\s*\(/, 'vpn.js must never use setInterval');

  // 2. Sidebar placement immediately below GPU Servers (`data-view="gpu"`).
  const gpuLinkIdx = htmlSrc.indexOf('data-view="gpu"');
  const vpnLinkIdx = htmlSrc.indexOf('data-view="vpn"');
  const accountLinkIdx = htmlSrc.indexOf('data-view="account"');
  assert.ok(gpuLinkIdx > 0, 'index.html must contain data-view="gpu"');
  assert.ok(vpnLinkIdx > gpuLinkIdx, 'data-view="vpn" must appear after data-view="gpu"');
  assert.ok(vpnLinkIdx < accountLinkIdx, 'data-view="vpn" must appear immediately after gpu and before account');
  assert.ok(htmlSrc.includes('<a href="#/vpn" data-view="vpn" hidden>'), 'nav link must be hidden by default until signedIn');

  // Section & script ordering.
  const gpuSecIdx = htmlSrc.indexOf('id="view-gpu"');
  const vpnSecIdx = htmlSrc.indexOf('id="view-vpn"');
  const tunnelsSecIdx = htmlSrc.indexOf('id="view-tunnels"');
  assert.ok(vpnSecIdx > gpuSecIdx && vpnSecIdx < tunnelsSecIdx, '#view-vpn must sit right after #view-gpu');
  assert.equal(htmlSrc.split('id="view-vpn"').length - 1, 1, 'index.html must contain exactly one #view-vpn');

  const gpuScriptIdx = htmlSrc.indexOf('<script src="gpu.js"></script>');
  const vpnScriptIdx = htmlSrc.indexOf('<script src="vpn.js"></script>');
  assert.ok(vpnScriptIdx > gpuScriptIdx, 'vpn.js must load right after gpu.js');

  // app.js registration.
  assert.match(appSrc, /VIEWS\s*=\s*\[[^\]]*'gpu',\s*'vpn'/, 'app.js VIEWS must include vpn right after gpu');
  assert.match(appSrc, /PROTECTED_VIEWS\s*=\s*new Set\(\[[^\]]*'vpn'/, 'app.js PROTECTED_VIEWS must include vpn');
  assert.match(appSrc, /signedIn:\s*new Set\(\[[^\]]*'gpu',\s*'vpn'/, 'visibleByMode.signedIn must include vpn');

  // main.rs command registration.
  for (const cmd of [
    'cmd_vpn_status',
    'cmd_vpn_apply',
    'cmd_vpn_select_group',
    'cmd_vpn_probe',
    'cmd_vpn_topology',
    'cmd_vpn_profile_save',
    'cmd_vpn_gateway_get',
    'cmd_vpn_gateway_put',
    'cmd_vpn_gateway_probe',
    'cmd_vpn_admin_nodes',
    'cmd_vpn_admin_node_update',
    'cmd_vpn_admin_grants',
    'cmd_vpn_admin_grant_update',
    'cmd_vpn_admin_grant_reset_traffic',
    'cmd_vpn_admin_transit_list',
    'cmd_vpn_admin_transit_upsert',
  ]) {
    assert.ok(mainRs.includes('commands::' + cmd), 'main.rs must register commands::' + cmd);
  }
}

function checkPureHelpers() {
  // Target draft isolation.
  const store = vpnMod.createTargetDraftStore();
  store.patch('local', {
    route_mode: 'global',
    gateway_mode: 'proxy',
    template_preset: 'essential',
    custom_rules: ['DOMAIN-SUFFIX,local.dev,DIRECT'],
  });
  store.patch('gateway:home-router', {
    route_mode: 'rule',
    gateway_mode: 'router_mix',
    lan_fail_policy: 'availability_first',
    template_preset: 'full',
    custom_rules: ['DOMAIN-SUFFIX,router.lan,DIRECT'],
  });
  store.setGroupSelection('local', 'Anthropic · Claude', '🇯🇵 日本');
  store.setGroupSelection('gateway:home-router', 'Anthropic · Claude', '🇸🇬 新加坡');

  assert.equal(store.get('local').route_mode, 'global');
  assert.equal(store.get('gateway:home-router').route_mode, 'rule');
  assert.equal(store.get('local').group_selections['Anthropic · Claude'], '🇯🇵 日本');
  assert.equal(store.get('gateway:home-router').group_selections['Anthropic · Claude'], '🇸🇬 新加坡');
  assert.deepEqual(store.get('local').custom_rules, ['DOMAIN-SUFFIX,local.dev,DIRECT']);
  assert.deepEqual(store.get('gateway:home-router').custom_rules, ['DOMAIN-SUFFIX,router.lan,DIRECT']);

  // Non-admin RBAC exit visibility isolation.
  const groups = vpnMod.buildVisibleTemplateGroups(
    {
      exits: [{ node_id: 'e1', name: 'jp-01', region: 'JP', region_label: '🇯🇵 日本' }],
      regions: [{ region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['e1'], online_count: 1 }],
    },
    'full',
    { 'OpenAI · ChatGPT': '📍 secret-us' },
  );
  assert.ok(groups.length >= 40, 'Full preset must provide 40+ groups');
  const openai = groups.find((g) => g.name === 'OpenAI · ChatGPT');
  assert.equal(openai.selected, vpnMod.GROUP_NODE_SELECT, 'Ungranted exit selection must fall back safely');
  assert.ok(!openai.options.includes('📍 secret-us'), 'Ungranted exit must never appear in group options');
  assert.ok(openai.options.includes('📍 jp-01'), 'Granted exit must appear in group options');

  // Xboard quota & traffic multiplier formatting helpers.
  assert.equal(vpnMod.formatTrafficBytes(18.4 * vpnMod.BYTES_PER_GB), '18.4 GB');
  assert.equal(vpnMod.formatMultiplierBadge(1.0), null);
  assert.equal(vpnMod.formatMultiplierBadge(3.0), '3.0x');
  assert.equal(vpnMod.formatMultiplierBadge(0.5), '0.5x');

  // Bug #9 fallback: when topology is null (e.g. CLI-enrolled daemon without desktop user JWT),
  // buildVisibleTemplateGroups falls back to localStatus.groups.mesh_exit_nodes & groups.
  const localStatusFallback = {
    topology_loaded: true,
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
          name: 'Hong Kong',
          type: 'select',
          selected: '📍 hyonix-hk-e2e',
          members: [{ name: '📍 hyonix-hk-e2e', rtt_ms: 88, error: null }],
        },
        {
          name: 'Tokyo Japan',
          type: 'select',
          selected: '📍 hyonix-tokyo-e2e',
          members: [{ name: '📍 hyonix-tokyo-e2e', rtt_ms: 52, error: null }],
        },
      ],
    },
  };
  const fallbackGroups = vpnMod.buildVisibleTemplateGroups(null, 'full', {}, localStatusFallback);
  const fbMain = fallbackGroups.find((g) => g.name === vpnMod.GROUP_NODE_SELECT);
  const fbAuto = fallbackGroups.find((g) => g.name === vpnMod.GROUP_AUTO_SELECT);
  assert.ok(fbMain.options.includes('📍 hyonix-hk-e2e'), 'Fallback main group must include HK exit');
  assert.ok(fbMain.options.includes('📍 hyonix-tokyo-e2e'), 'Fallback main group must include Tokyo exit');
  assert.ok(fbMain.options.includes('Hong Kong'), 'Fallback main group must include daemon region group');
  assert.equal(fbMain.selected, '📍 hyonix-tokyo-e2e', 'Fallback must preserve daemon selected target');
  assert.deepEqual(fbAuto.options, ['📍 hyonix-hk-e2e', '📍 hyonix-tokyo-e2e'], 'Fallback auto group must list exits');

  // Groups-only fallback (no mesh_exit_nodes array, only compiled groups).
  const groupsOnlyStatus = {
    groups: {
      groups: [
        {
          name: '🚀 节点选择',
          type: 'select',
          selected: 'Custom-Relay',
          members: [{ name: 'Custom-Relay' }, { name: 'DIRECT' }],
        },
        {
          name: '♻️ 自动选择',
          type: 'url-test',
          selected: 'Custom-Relay',
          members: [{ name: 'Custom-Relay' }],
        },
      ],
    },
  };
  const directFallback = vpnMod.buildVisibleTemplateGroups(null, 'full', {}, groupsOnlyStatus);
  assert.equal(directFallback.length, 2);
  assert.equal(directFallback[0].selected, 'Custom-Relay');
  assert.equal(directFallback[1].kind, 'url_test');
  assert.deepEqual(directFallback[1].options, ['Custom-Relay']);

  // Authoritative server empty topology MUST NOT be overridden by localStatus (RBAC strictness).
  const emptyServerGroups = vpnMod.buildVisibleTemplateGroups(
    { exits: [], regions: [], is_admin: false },
    'full',
    {},
    localStatusFallback,
  );
  const emptyAuto = emptyServerGroups.find((g) => g.name === vpnMod.GROUP_AUTO_SELECT);
  assert.deepEqual(emptyAuto.options, [], 'Explicit empty server topology must remain empty for RBAC');
}

function makeFakeClock(startMs = 1_700_000_000_000) {
  let now = startMs;
  let nextId = 1;
  const timers = new Map();
  return {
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

function makeEl(tag = 'div', id = '') {
  const listeners = new Map();
  const classes = new Set();
  const attrs = new Map();
  const el = {
    tagName: tag.toUpperCase(),
    id,
    hidden: false,
    disabled: false,
    checked: false,
    value: '',
    textContent: '',
    title: '',
    dataset: {},
    children: [],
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
    setAttribute(k, v) { attrs.set(k, String(v)); },
    getAttribute(k) { return attrs.get(k) ?? null; },
    appendChild(child) { this.children.push(child); return child; },
    append(...kids) { kids.forEach((k) => this.children.push(k)); },
    replaceChildren(...kids) { this.children = [...kids]; },
    addEventListener(ev, fn) {
      (listeners.get(ev) || listeners.set(ev, []).get(ev)).push(fn);
    },
    click() {
      for (const fn of listeners.get('click') || []) fn({ preventDefault() {} });
    },
  };
  return el;
}

async function flushMicrotasks(n = 16) {
  for (let i = 0; i < n; i++) await Promise.resolve();
}

async function checkRuntimeIsolationAdminGateAndZeroIdleTimers() {
  const clock = makeFakeClock();
  const docListeners = new Map();
  const byId = new Map();
  const adminTabs = [
    Object.assign(makeEl('button'), { hidden: true, dataset: { vpnTab: 'admin-nodes', vpnAdminTab: '1' } }),
    Object.assign(makeEl('button'), { hidden: true, dataset: { vpnTab: 'admin-transit', vpnAdminTab: '1' } }),
    Object.assign(makeEl('button'), { hidden: true, dataset: { vpnTab: 'admin-grants', vpnAdminTab: '1' } }),
  ];
  const routingTab = Object.assign(makeEl('button'), { dataset: { vpnTab: 'routing' } });

  for (const id of [
    'vpn-head-actions', 'vpn-invited-gate', 'vpn-content', 'vpn-error', 'vpn-error-msg',
    'vpn-notice', 'vpn-notice-msg', 'vpn-target-switcher', 'vpn-target-meta',
    'vpn-convergence-chip', 'vpn-quota-bar', 'vpn-quota-text', 'vpn-quota-badges',
    'vpn-quota-multipliers', 'vpn-quota-progress', 'vpn-quota-fill',
    'vpn-stat-exit', 'vpn-stat-path', 'vpn-stat-traffic',
    'vpn-stat-flows', 'vpn-controls-title', 'vpn-local-controls', 'vpn-gateway-controls',
    'vpn-enabled', 'vpn-listen-port', 'vpn-ipv6-policy', 'vpn-system-proxy', 'vpn-allow-lan',
    'vpn-cn-bypass', 'vpn-adblock', 'vpn-gw-fail-policy', 'vpn-gw-dns-port', 'vpn-gw-cn-bypass',
    'vpn-gw-ipv6-redir', 'vpn-gw-adblock', 'vpn-gw-allow-lan', 'vpn-gw-fw-pill',
    'vpn-groups-grid', 'vpn-groups-sub', 'vpn-probe-results', 'vpn-rules-list',
    'vpn-rules-empty', 'vpn-rules-count', 'vpn-rule-input', 'vpn-rule-add',
    'vpn-panel-routing', 'vpn-panel-admin-nodes', 'vpn-panel-admin-transit', 'vpn-panel-admin-grants',
    'vpn-admin-nodes-list', 'vpn-admin-transit-list', 'vpn-admin-grants-list',
    'vpn-btn-refresh', 'vpn-btn-save', 'vpn-btn-probe', 'vpn-btn-signin-own',
  ]) {
    byId.set(id, makeEl('div', id));
  }

  let activeView = 'overview';
  let isAdminResp = false;
  let authEpoch = 1;
  let personalReady = true;
  const storeListeners = { identityReset: [], auth: [], status: [], deviceView: [] };
  const invoked = [];

  const doc = {
    readyState: 'complete',
    hidden: false,
    visibilityState: 'visible',
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => makeEl(tag),
    querySelectorAll: (sel) => {
      if (sel === '[data-vpn-admin-tab="1"]') return adminTabs;
      if (sel === '#vpn-subtabs .vpn-subtab') return [routingTab, ...adminTabs];
      return [];
    },
    addEventListener(ev, fn) {
      (docListeners.get(ev) || docListeners.set(ev, []).get(ev)).push(fn);
    },
    dispatch(ev, detail) {
      for (const fn of docListeners.get(ev) || []) fn({ type: ev, detail });
    },
  };

  const realm = {
    document: doc,
    console,
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
    setInterval: () => { throw new Error('vpn.js must never call setInterval'); },
    clearInterval: () => {},
    window: {
      MeshHarbor: {
        $: (id) => byId.get(id) || null,
        show: (el) => { if (el) el.hidden = false; },
        hide: (el) => { if (el) el.hidden = true; },
        on: (k, fn) => { (storeListeners[k] || (storeListeners[k] = [])).push(fn); },
        get: (k) => (k === 'authEpoch' ? authEpoch : null),
        navigate: () => {},
        currentView: () => activeView,
        isPersonalAuthorized: () => personalReady,
        getAppMode: () => (personalReady ? 'signedIn' : 'idle'),
        fmtBytes: (n) => `${n || 0} B`,
        invoke: async (cmd, payload) => {
          invoked.push({ cmd, payload });
          if (cmd === 'cmd_vpn_topology') {
            return {
              tenant_id: '65f000000000000000000001',
              user_id: 'u1',
              is_admin: isAdminResp,
              allow_direct_exit: isAdminResp,
              exits: [{ node_id: 'e1', name: 'jp-01', overlay_ip: '100.64.0.10', role: 'exit', region: 'JP', region_label: '🇯🇵 日本', online: true, traffic_multiplier: 3.0, endpoints: [] }],
              entries: [{ node_id: 'en1', name: 'po0-gz', overlay_ip: '100.64.0.20', role: 'entry', online: true, traffic_multiplier: 1.0, endpoints: [] }],
              regions: [{ region: 'JP', label: '🇯🇵 日本', exit_node_ids: ['e1'], online_count: 1 }],
              transit_policies: [],
              credential_rev: 2,
              usage: {
                speed_limit_mbps: 200,
                traffic_quota_bytes: 100 * vpnMod.BYTES_PER_GB,
                traffic_used_bytes: 18.4 * vpnMod.BYTES_PER_GB,
                traffic_reset_day: 1,
                next_reset_at_ms: 1_900_000_000_000,
                device_limit: 3,
                active_devices: 2,
                suspended: false,
                quota_exceeded: false,
              },
              profile: { route_mode: 'rule', template_preset: 'essential', group_selections: {}, custom_rules: [], adblock_enabled: false, cn_bypass: true, ipv6_policy: 'prefer_ipv4', revision: 1 },
              manageable_gateways: [{ agent_id: '65f0000000000000000000aa', name: 'home-router', online: true, enabled: true, gateway_mode: 'router_mix', desired_rev: 3, applied_rev: 3, apply_state: 'applied' }],
            };
          }
          if (cmd === 'cmd_vpn_status') {
            return {
              running: true,
              gateway_mode: 'proxy',
              route_mode: 'rule',
              listen_addr: '127.0.0.1:7890',
              system_proxy_enabled: true,
              allow_lan: false,
              template_preset: 'essential',
              active_flows_tcp: 4,
              active_flows_udp: 2,
              bytes_tx: 1024,
              bytes_rx: 2048,
              applied_rev: 1,
              apply_state: 'applied',
              active_paths: [{ group: '🚀 节点选择', target: 'jp-01', exit_node_id: 'e1', entry_node_id: 'en1', entry_name: 'po0-gz', transport: 'vless_reality', rtt_ms: 42, healthy: true }],
              topology_loaded: true,
            };
          }
          if (cmd === 'cmd_vpn_gateway_get') {
            return {
              tenant_id: '65f000000000000000000001',
              agent_id: '65f0000000000000000000aa',
              agent_name: 'home-router',
              online: true,
              desired_rev: 3,
              applied_rev: 3,
              apply_state: 'applied',
              enabled: true,
              gateway_mode: 'router_mix',
              route_mode: 'rule',
              template_preset: 'full',
              group_selections: {},
              custom_rules: [],
              lan_fail_policy: 'availability_first',
              cn_bypass: true,
              ipv6_redir: false,
              adblock_enabled: true,
              dns_port: 5353,
              allow_lan_proxy: true,
              entitlement_user_id: 'u1',
              active_paths: [],
            };
          }
          if (cmd === 'cmd_vpn_admin_nodes') return { nodes: [] };
          if (cmd === 'cmd_vpn_admin_grants') return { members: [] };
          if (cmd === 'cmd_vpn_admin_transit_list') return { policies: [] };
          return {};
        },
      },
    },
  };
  realm.window.document = doc;
  realm.globalThis = realm;

  const ctx = vm.createContext(realm);
  vm.runInContext(vpnSrc, ctx);

  // While on overview (not vpn): ZERO timers armed, ZERO VPN IPC!
  assert.equal(clock.activeCount(), 0, 'Must arm ZERO timers when view is overview');
  assert.equal(invoked.length, 0, 'Must run ZERO VPN RPCs while inactive');

  // Enter #/vpn as NON-ADMIN: loads data, hides admin tabs, arms exactly 1 chained 5s timer.
  activeView = 'vpn';
  doc.dispatch('meshharbor:view', 'vpn');
  await flushMicrotasks();
  assert.equal(clock.activeCount(), 1, 'Active visible #/vpn should arm 1 chained poll timer');
  assert.ok(adminTabs.every((b) => b.hidden === true), 'Admin tabs MUST remain hidden for non-admin');
  assert.ok(byId.get('vpn-stat-path').textContent.includes('po0-gz'), 'Summary path must render entry transit info');
  assert.ok(byId.get('vpn-quota-text').textContent.includes('18.4 GB'), 'Quota bar must render traffic usage');
  assert.ok(byId.get('vpn-quota-text').textContent.includes('200 Mbps'), 'Quota bar must render speed limit');
  assert.ok(byId.get('vpn-quota-text').textContent.includes('2/3'), 'Quota bar must render online device limit');
  assert.equal(byId.get('vpn-quota-multipliers').children.length, 1, 'Multiplier badge must render for 3.0x exit only');
  assert.ok(byId.get('vpn-quota-multipliers').children[0].textContent.includes('3.0x'), 'Multiplier chip must show 3.0x');

  // Switch to remote gateway target & confirm isolated draft state vs local.
  realm.window.MeshHarborVpn.getDraft('local').route_mode = 'direct';
  realm.window.MeshHarborVpn.selectTarget('gateway:65f0000000000000000000aa');
  await flushMicrotasks();
  assert.equal(realm.window.MeshHarborVpn.getDraft('gateway:65f0000000000000000000aa').route_mode, 'rule', 'Gateway draft must stay isolated from local edit');
  assert.equal(realm.window.MeshHarborVpn.getDraft('local').route_mode, 'direct', 'Local edit must remain preserved');

  // Hide document -> ZERO active timers and ZERO polls during 60s hidden!
  doc.hidden = true;
  doc.visibilityState = 'hidden';
  doc.dispatch('visibilitychange');
  assert.equal(clock.activeCount(), 0, 'Document hidden MUST immediately clear poll timer');
  const callsWhileHiddenBefore = invoked.length;
  clock.advance(60_000);
  await flushMicrotasks();
  assert.equal(invoked.length, callsWhileHiddenBefore, 'Hidden document must run ZERO VPN polls over 60s');

  // Unhide as ADMIN -> admin tabs become visible and timer resumes!
  isAdminResp = true;
  doc.hidden = false;
  doc.visibilityState = 'visible';
  doc.dispatch('visibilitychange');
  await flushMicrotasks();
  assert.ok(adminTabs.every((b) => b.hidden === false), 'Admin tabs MUST become visible when topology.is_admin === true');
  assert.equal(clock.activeCount(), 1, 'Visible active #/vpn should resume single chained timer');

  // Leave #/vpn -> ZERO active timers!
  activeView = 'devices';
  doc.dispatch('meshharbor:view', 'devices');
  assert.equal(clock.activeCount(), 0, 'Leaving #/vpn MUST clear poll timer immediately');

  // Return to #/vpn then trigger identityReset -> clears state and ZERO timers!
  activeView = 'vpn';
  doc.dispatch('meshharbor:view', 'vpn');
  await flushMicrotasks();
  assert.equal(clock.activeCount(), 1);
  authEpoch += 1;
  personalReady = false;
  for (const fn of storeListeners.identityReset) fn();
  assert.equal(clock.activeCount(), 0, 'identityReset MUST clear poll timer');
  assert.ok(adminTabs.every((b) => b.hidden === true), 'identityReset MUST re-hide admin tabs');
}

async function checkLocalStatusFallbackWhenTopologyRejects() {
  const clock = makeFakeClock();
  const docListeners = new Map();
  const byId = new Map();
  const adminTabs = [
    Object.assign(makeEl('button'), { hidden: true, dataset: { vpnTab: 'admin-nodes', vpnAdminTab: '1' } }),
    Object.assign(makeEl('button'), { hidden: true, dataset: { vpnTab: 'admin-transit', vpnAdminTab: '1' } }),
    Object.assign(makeEl('button'), { hidden: true, dataset: { vpnTab: 'admin-grants', vpnAdminTab: '1' } }),
  ];
  const routingTab = Object.assign(makeEl('button'), { dataset: { vpnTab: 'routing' } });

  for (const id of [
    'vpn-head-actions', 'vpn-invited-gate', 'vpn-content', 'vpn-error', 'vpn-error-msg',
    'vpn-notice', 'vpn-notice-msg', 'vpn-target-switcher', 'vpn-target-meta',
    'vpn-convergence-chip', 'vpn-quota-bar', 'vpn-quota-text', 'vpn-quota-badges',
    'vpn-quota-multipliers', 'vpn-quota-progress', 'vpn-quota-fill',
    'vpn-stat-exit', 'vpn-stat-path', 'vpn-stat-traffic',
    'vpn-stat-flows', 'vpn-controls-title', 'vpn-local-controls', 'vpn-gateway-controls',
    'vpn-enabled', 'vpn-listen-port', 'vpn-ipv6-policy', 'vpn-system-proxy', 'vpn-allow-lan',
    'vpn-cn-bypass', 'vpn-adblock', 'vpn-gw-fail-policy', 'vpn-gw-dns-port', 'vpn-gw-cn-bypass',
    'vpn-gw-ipv6-redir', 'vpn-gw-adblock', 'vpn-gw-allow-lan', 'vpn-gw-fw-pill',
    'vpn-groups-grid', 'vpn-groups-sub', 'vpn-probe-results', 'vpn-rules-list',
    'vpn-rules-empty', 'vpn-rules-count', 'vpn-rule-input', 'vpn-rule-add',
    'vpn-panel-routing', 'vpn-panel-admin-nodes', 'vpn-panel-admin-transit', 'vpn-panel-admin-grants',
    'vpn-admin-nodes-list', 'vpn-admin-transit-list', 'vpn-admin-grants-list',
    'vpn-btn-refresh', 'vpn-btn-save', 'vpn-btn-probe', 'vpn-btn-signin-own',
  ]) {
    byId.set(id, makeEl('div', id));
  }

  let activeView = 'vpn';
  const doc = {
    readyState: 'complete',
    hidden: false,
    visibilityState: 'visible',
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => makeEl(tag),
    querySelectorAll: (sel) => {
      if (sel === '[data-vpn-admin-tab="1"]') return adminTabs;
      if (sel === '#vpn-subtabs .vpn-subtab') return [routingTab, ...adminTabs];
      return [];
    },
    addEventListener(ev, fn) {
      (docListeners.get(ev) || docListeners.set(ev, []).get(ev)).push(fn);
    },
    dispatch(ev, detail) {
      for (const fn of docListeners.get(ev) || []) fn({ type: ev, detail });
    },
  };

  const realm = {
    document: doc,
    console,
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
    setInterval: () => { throw new Error('vpn.js must never call setInterval'); },
    clearInterval: () => {},
    window: {
      MeshHarbor: {
        $: (id) => byId.get(id) || null,
        show: (el) => { if (el) el.hidden = false; },
        hide: (el) => { if (el) el.hidden = true; },
        on: () => {},
        get: (k) => (k === 'authEpoch' ? 1 : null),
        navigate: () => {},
        currentView: () => activeView,
        isPersonalAuthorized: () => true,
        getAppMode: () => 'signedIn',
        fmtBytes: (n) => `${n || 0} B`,
        invoke: async (cmd) => {
          if (cmd === 'cmd_vpn_topology') {
            throw new Error('no desktop user JWT for target server');
          }
          if (cmd === 'cmd_vpn_status') {
            return {
              running: true,
              gateway_mode: 'proxy',
              route_mode: 'rule',
              listen_addr: '127.0.0.1:7890',
              system_proxy_enabled: false,
              allow_lan: false,
              template_preset: 'full',
              active_flows_tcp: 1,
              active_flows_udp: 0,
              bytes_tx: 512,
              bytes_rx: 1024,
              applied_rev: 0,
              apply_state: 'applied',
              active_paths: [],
              topology_loaded: true,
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
            };
          }
          return {};
        },
      },
    },
  };
  realm.window.document = doc;
  realm.globalThis = realm;

  const ctx = vm.createContext(realm);
  vm.runInContext(vpnSrc, ctx);
  doc.dispatch('meshharbor:view', 'vpn');
  await flushMicrotasks();

  assert.equal(byId.get('vpn-error').hidden, true, 'Fallback status load must not display error banner');
  assert.ok(adminTabs.every((b) => b.hidden === true), 'Admin tabs must remain hidden under local fallback');
  const grid = byId.get('vpn-groups-grid');
  assert.ok(grid.children.length > 0, 'Groups grid must render fallback groups');
  function collectText(node) {
    let txt = node.textContent || '';
    for (const c of node.children || []) txt += ' ' + collectText(c);
    return txt;
  }
  const allText = collectText(grid);
  assert.ok(allText.includes('📍 hyonix-hk-e2e'), 'Grid must render HK exit from localStatus');
  assert.ok(allText.includes('📍 hyonix-tokyo-e2e'), 'Grid must render Tokyo exit from localStatus');
  assert.ok(!allText.includes('No visible exits granted for this account.'), 'Grid must NOT show empty-exits message when localStatus has exits');

  // Clean up timer.
  activeView = 'devices';
  doc.dispatch('meshharbor:view', 'devices');
  assert.equal(clock.activeCount(), 0);
}

async function main() {
  checkStaticContracts();
  checkPureHelpers();
  await checkRuntimeIsolationAdminGateAndZeroIdleTimers();
  await checkLocalStatusFallbackWhenTopologyRejects();
  console.log('vpn-view.cjs: all assertions passed');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
