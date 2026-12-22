// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//
// Headless unit + DOM integration tests for merging cross-tenant received
// shared devices (`device_share_grants`) into MeshHarbor Desktop's Devices view:
//  1) Static contracts (index.html shared pill, styles.css semantic tokens,
//     main.rs command registration, zero innerHTML/setInterval).
//  2) Pure helpers: normalizeSharedDevices (revoked/expired/deleted/invalid
//     exclusion, best-grant tie-breaking), dedupeSharedAgainstOrg,
//     filteredSharedRows, hasActionableSharePermissions, sharedTooltip.
//  3) Live DOM + Grid columns integration: merge on page 1, sorting, facet/total
//     counts without double-counting, Connect invoking cmd_open_shared_remote vs
//     cmd_open_remote, hiding Connect on zero-permission shares, .chip-shared +
//     .badge-shared rendering & EN/zh-CN switching, access=shared/owned/invited,
//     search/OS/role/presence filtering, secondary org isolation, resilient
//     failure handling, and identityReset / authEpoch leak prevention.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const desktopRoot = path.join(__dirname, '..');
const frontDir = path.join(desktopRoot, 'src', 'front');
const devicesSrc = fs.readFileSync(path.join(frontDir, 'devices.js'), 'utf8');
const htmlSrc = fs.readFileSync(path.join(frontDir, 'index.html'), 'utf8');
const cssSrc = fs.readFileSync(path.join(frontDir, 'styles.css'), 'utf8');
const mainRsSrc = fs.readFileSync(path.join(desktopRoot, 'src', 'main.rs'), 'utf8');
const i18nMod = require(path.join(frontDir, 'i18n.js'));

const ID_SELF = 'aaaa00000000000000000001';
const ID_ORG_DEV = 'aaaa00000000000000000002';
const ID_HOUSTON_ZHIDA = 'bbbb00000000000000000001';
const ID_HOUSTON_HOST = 'bbbb00000000000000000002';
const ID_TCP_ONLY = 'bbbb00000000000000000003';
const ID_SSH_ONLY = 'bbbb00000000000000000007';
const ID_DELETED = 'bbbb00000000000000000004';
const ID_REVOKED = 'bbbb00000000000000000005';
const ID_EXPIRED = 'bbbb00000000000000000006';

const SHARE_ZHIDA_SSH = '111100000000000000000001';
const SHARE_ZHIDA_CTRL = '111100000000000000000002';
const SHARE_HOST = '111100000000000000000003';
const SHARE_ORG_DUP = '111100000000000000000004';
const SHARE_TCP_ONLY = '111100000000000000000005';
const SHARE_SSH_ONLY = '111100000000000000000009';
const SHARE_DELETED = '111100000000000000000006';
const SHARE_REVOKED = '111100000000000000000007';
const SHARE_EXPIRED = '111100000000000000000008';

function makeEl(tag = 'div', id = '') {
  const listeners = new Map();
  const classes = new Set();
  const attrs = new Map();
  const el = {
    tagName: tag.toUpperCase(),
    id,
    type: '',
    hidden: false,
    disabled: false,
    value: '',
    textContent: '',
    title: '',
    dataset: {},
    style: {},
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
    setAttribute(k, v) {
      if (k === 'class') this.className = v;
      attrs.set(k, String(v));
    },
    getAttribute(k) {
      if (k === 'class') return this.className;
      return attrs.get(k) ?? null;
    },
    removeAttribute(k) { attrs.delete(k); },
    appendChild(c) { this.children.push(c); return c; },
    append(...kids) { kids.forEach((k) => this.children.push(k)); },
    replaceChildren(...kids) { this.children = [...kids]; },
    addEventListener(ev, fn) {
      (listeners.get(ev) || listeners.set(ev, []).get(ev)).push(fn);
    },
    dispatch(ev, extra) {
      for (const fn of listeners.get(ev) || []) {
        fn(Object.assign({ type: ev, preventDefault() {}, stopPropagation() {} }, extra));
      }
    },
    click() { this.dispatch('click'); },
    querySelectorAll(sel) {
      if (sel === '.dv-pill') return this.children.filter((c) => c.classList && c.classList.contains('dv-pill'));
      return [];
    },
    querySelector() { return null; },
  };
  return el;
}

async function flushMicrotasks(n = 30) {
  for (let i = 0; i < n; i++) await Promise.resolve();
}

function checkStaticContracts() {
  assert.doesNotMatch(devicesSrc, /\.innerHTML\b/, 'devices.js must never use innerHTML');
  assert.doesNotMatch(devicesSrc, /\bsetInterval\s*\(/, 'devices.js must never use setInterval');
  assert.ok(htmlSrc.includes('data-dv-pill="shared"'), 'index.html missing shared filter pill');
  assert.ok(htmlSrc.includes('data-i18n="dv.filters.shared"'), 'index.html shared pill missing data-i18n');

  const chipSharedRule = cssSrc.match(/\.chip-shared\s*\{[^}]+\}/);
  assert.ok(chipSharedRule, 'styles.css missing .chip-shared rule');
  assert.doesNotMatch(chipSharedRule[0], /#[0-9a-fA-F]{3,8}\b|rgba?\(/, '.chip-shared must use semantic CSS vars only');
  assert.match(chipSharedRule[0], /var\(--/, '.chip-shared must reference CSS custom properties');

  const badgeSharedRule = cssSrc.match(/\.badge-shared\s*\{[^}]+\}/);
  assert.ok(badgeSharedRule, 'styles.css missing .badge-shared rule');
  assert.doesNotMatch(badgeSharedRule[0], /#[0-9a-fA-F]{3,8}\b|rgba?\(/, '.badge-shared must use semantic CSS vars only');

  assert.ok(mainRsSrc.includes('commands::cmd_received_device_shares'), 'main.rs must register cmd_received_device_shares');
  assert.ok(mainRsSrc.includes('commands::cmd_open_shared_remote'), 'main.rs must register cmd_open_shared_remote');
}

function createHarness(invokeHandler, opts = {}) {
  const byId = new Map();
  for (const id of [
    'devices-unavailable', 'devices-invited-gate', 'dv-btn-signin-own', 'devices-content',
    'dv-org', 'dv-grid', 'dv-search', 'dv-page-size', 'dv-prev', 'dv-next',
    'dv-refresh', 'dv-cols-btn', 'dv-cols-dialog', 'dv-total', 'dv-pager-range',
    'dv-grid-status', 'dv-grid-error', 'dv-globe-error', 'dv-map-status',
    'dv-mesh-wrap', 'dv-mesh', 'dv-mesh-tip', 'dv-mesh-legend', 'dv-mesh-controls',
    'dv-mesh-note', 'dv-mesh-body', 'dv-mesh-meta', 'dv-viz-globe', 'dv-viz-mesh',
    'dv-viz-switch', 'dv-globe-card', 'dv-panel-globe', 'dv-panel-mesh', 'dv-viz-title',
    'dv-filters', 'dv-filter-pills', 'dv-filter-os', 'dv-filter-link', 'dv-filter-role', 'dv-filter-reset',
  ]) {
    const tag = id.startsWith('dv-filter-') && id !== 'dv-filter-pills' && id !== 'dv-filter-reset'
      ? 'select'
      : id === 'dv-filter-reset'
        ? 'button'
        : 'div';
    byId.set(id, makeEl(tag, id));
  }
  byId.get('dv-filter-reset').hidden = true;

  const pillsRoot = byId.get('dv-filter-pills');
  const pillMap = {};
  for (const kind of ['all', 'online', 'offline', 'owned', 'invited', 'shared']) {
    const btn = makeEl('button');
    btn.className = 'dv-pill' + (kind === 'all' ? ' is-active' : '');
    btn.dataset.dvPill = kind;
    pillsRoot.appendChild(btn);
    pillMap[kind] = btn;
  }

  const docListeners = new Map();
  const storeListeners = Object.create(null);
  const renderedSnapshots = [];
  let gridCfg = null;
  let renderedRowCells = new Map();
  let authEpoch = 1;
  let personalReady = true;

  let dvState = opts.dvState || {
    available: true,
    status: {
      node_id: ID_SELF,
      name: 'macbook-pro',
      connected: true,
      orgs: [
        { label: 'primary', primary: true, enabled: true, connected: true },
        { label: 'work', primary: false, enabled: true, connected: true },
      ],
    },
    peers: [
      {
        node_id: 'n-org-dev',
        agent_id: ID_ORG_DEV,
        name: 'studio-linux',
        overlay_ip: '100.64.0.2',
        online: true,
        connection: 'direct',
        rtt_ms: 14,
      },
    ],
  };

  const doc = {
    hidden: false,
    visibilityState: 'visible',
    activeElement: null,
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => makeEl(tag),
    createElementNS: (_ns, tag) => makeEl(tag),
    createTextNode: (txt) => ({ nodeType: 3, data: String(txt), textContent: String(txt) }),
    addEventListener(ev, fn) {
      (docListeners.get(ev) || docListeners.set(ev, []).get(ev)).push(fn);
    },
    dispatch(ev, detail) {
      for (const fn of docListeners.get(ev) || []) fn({ type: ev, detail });
    },
  };

  const timers = new Map();
  let nextTimerId = 1;
  const realm = {
    document: doc,
    console,
    Date,
    setTimeout(fn, delay) {
      const id = nextTimerId++;
      timers.set(id, { fn, delay });
      return id;
    },
    clearTimeout(id) { timers.delete(id); },
    setInterval() { throw new Error('devices.js must never call setInterval'); },
    clearInterval() {},
    window: {
      document: doc,
      MeshHarborI18n: i18nMod,
      MeshHarbor: {
        $: (id) => byId.get(id) || null,
        show: (el) => { if (el) el.hidden = false; },
        hide: (el) => { if (el) el.hidden = true; },
        fmtRelative: () => '2 min ago',
        on: (k, fn) => { (storeListeners[k] || (storeListeners[k] = [])).push(fn); },
        get: (k) => (k === 'deviceView' ? dvState : k === 'authEpoch' ? authEpoch : null),
        isPersonalSignedIn: () => personalReady,
        isInvitedOnly: () => false,
        navigate: () => {},
        currentView: () => 'devices',
        Grid: {
          create: (cfg) => {
            gridCfg = cfg;
            const rowStateMap = new Map();
            const updateRows = (rows) => {
              renderedSnapshots.push(rows.slice());
              const nextMap = new Map();
              const ctx = cfg.context();
              for (const row of rows) {
                const key = cfg.keyOf(row);
                let cells = rowStateMap.get(key);
                if (!cells) {
                  cells = {};
                  for (const col of cfg.catalog) {
                    const td = makeEl('td');
                    cells[col.key] = { td, state: col.build(td) };
                  }
                }
                for (const col of cfg.catalog) {
                  col.update(cells[col.key].state, row, ctx);
                }
                nextMap.set(key, cells);
              }
              rowStateMap.clear();
              for (const [k, v] of nextMap) rowStateMap.set(k, v);
              renderedRowCells = new Map(rowStateMap);
            };
            return {
              render: updateRows,
              patchLive: () => {
                const last = renderedSnapshots[renderedSnapshots.length - 1] || [];
                updateRows(last);
              },
              relayout: () => {},
              setSort: () => {},
              setStorageKey: () => {},
              customized: () => false,
              openChooser: () => {},
            };
          },
        },
        Mesh: { create: () => ({ render: () => {}, rerender: () => {} }) },
        invoke: invokeHandler,
      },
    },
  };
  realm.window.localStorage = { getItem: () => null, setItem: () => {} };
  realm.globalThis = realm;

  vm.runInContext(devicesSrc, vm.createContext(realm));
  doc.dispatch('DOMContentLoaded');

  return {
    byId,
    pillMap,
    doc,
    storeListeners,
    renderedSnapshots,
    getRowCells: (key) => renderedRowCells.get(key),
    api: realm.window.MeshHarborDevices,
    setAuthEpoch: (n) => { authEpoch = n; },
    setPersonalReady: (b) => { personalReady = b; },
    setDvState: (s) => { dvState = s; },
    getGridCfg: () => gridCfg,
    flushSearchTimers: () => {
      for (const [id, t] of Array.from(timers.entries())) {
        if (t.delay === 300) {
          timers.delete(id);
          t.fn();
        }
      }
    },
  };
}

function futureMs(offsetMs = 3600_000) {
  return Date.now() + offsetMs;
}

function sampleShares() {
  return [
    // Multiple live grants for the same device: desktop_control must win over ssh-only!
    {
      id: SHARE_ZHIDA_SSH,
      device_id: ID_HOUSTON_ZHIDA,
      device_name: 'houston-zhida',
      device_display_name: 'Houston(zhida)',
      device_os: 'linux',
      device_version: '7.0.0',
      device_presence: 'online',
      device_last_seen_at: '2026-12-16T15:50:00Z',
      owner_username: 'zhida_admin',
      permissions: { ssh: true, desktop_view: false, desktop_control: false, files_read: false, files_write: false },
      ssh_account: 'zhida',
      gpu_server: true,
      expires_at_ms: futureMs(7200_000),
      revoked_at_ms: null,
    },
    {
      id: SHARE_ZHIDA_CTRL,
      device_id: ID_HOUSTON_ZHIDA,
      device_name: 'houston-zhida',
      device_display_name: 'Houston(zhida)',
      device_os: 'linux',
      device_version: '7.0.0',
      device_presence: 'online',
      device_last_seen_at: '2026-12-16T15:50:00Z',
      owner_username: 'zhida_admin',
      permissions: { ssh: true, desktop_view: true, desktop_control: true, files_read: true, files_write: true },
      ssh_account: 'zhida',
      gpu_server: true,
      expires_at_ms: futureMs(3600_000),
      revoked_at_ms: null,
    },
    // Offline shared machine
    {
      id: SHARE_HOST,
      device_id: ID_HOUSTON_HOST,
      device_name: 'houston-host',
      device_display_name: 'Houston(Host)',
      device_os: 'windows',
      device_version: '7.0.0',
      device_presence: 'offline',
      device_last_seen_at: '2026-12-16T12:00:00Z',
      owner_username: 'ops_owner',
      permissions: { ssh: false, desktop_view: true, desktop_control: false, files_read: false, files_write: false },
      expires_at_ms: futureMs(3600_000),
      revoked_at_ms: null,
    },
    // Duplicate of a device already in the user's org -> must be deduped!
    {
      id: SHARE_ORG_DUP,
      device_id: ID_ORG_DEV,
      device_name: 'studio-linux',
      device_os: 'linux',
      device_presence: 'online',
      owner_username: 'teammate',
      permissions: { desktop_view: true, desktop_control: true },
      expires_at_ms: futureMs(3600_000),
      revoked_at_ms: null,
    },
    // Zero actionable web permissions (e.g. TCP port only) -> row shows, Connect hidden!
    {
      id: SHARE_TCP_ONLY,
      device_id: ID_TCP_ONLY,
      device_name: 'tcp-only-box',
      device_os: 'linux',
      device_presence: 'online',
      owner_username: 'net_owner',
      permissions: { ssh: false, desktop_view: false, desktop_control: false, files_read: false, files_write: false },
      tcp_ports: [5432],
      expires_at_ms: futureMs(3600_000),
      revoked_at_ms: null,
    },
    // P2 #9: SSH/Files-only without desktop_view -> row shows, Connect MUST stay hidden!
    {
      id: SHARE_SSH_ONLY,
      device_id: ID_SSH_ONLY,
      device_name: 'ssh-only-box',
      device_os: 'linux',
      device_presence: 'online',
      owner_username: 'cli_owner',
      permissions: { ssh: true, desktop_view: false, desktop_control: false, files_read: true, files_write: true },
      ssh_account: 'ops',
      expires_at_ms: futureMs(3600_000),
      revoked_at_ms: null,
    },
    // Soft-deleted device -> must be excluded!
    {
      id: SHARE_DELETED,
      device_id: ID_DELETED,
      device_name: 'deleted-box',
      device_deleted: true,
      permissions: { desktop_view: true },
      expires_at_ms: futureMs(3600_000),
      revoked_at_ms: null,
    },
    // Revoked grant -> must be excluded!
    {
      id: SHARE_REVOKED,
      device_id: ID_REVOKED,
      device_name: 'revoked-box',
      permissions: { desktop_view: true },
      expires_at_ms: futureMs(3600_000),
      revoked_at_ms: Date.now() - 1000,
    },
    // Expired grant -> must be excluded!
    {
      id: SHARE_EXPIRED,
      device_id: ID_EXPIRED,
      device_name: 'expired-box',
      permissions: { desktop_view: true },
      expires_at_ms: Date.now() - 5000,
      revoked_at_ms: null,
    },
    // Invalid non-hex IDs -> must be excluded!
    {
      id: 'not-a-hex-id',
      device_id: ID_HOUSTON_HOST,
      device_name: 'bad-id-box',
      permissions: { desktop_view: true },
      expires_at_ms: futureMs(3600_000),
      revoked_at_ms: null,
    },
  ];
}

async function runTests() {
  checkStaticContracts();
  i18nMod.setLang('en', { syncNative: false });

  const invoked = [];
  const orgItems = [
    { kind: 'agent', id: ID_SELF, name: 'macbook-pro', display_name: 'MacBook Pro', os: 'macos', presence: 'online', is_online: true, is_self: true, overlay_ip: '100.64.0.1' },
    { kind: 'agent', id: ID_ORG_DEV, name: 'studio-linux', os: 'linux', presence: 'online', is_online: true, overlay_node_id: 'n-org-dev', overlay_ip: '100.64.0.2' },
  ];
  let sharesReply = { items: sampleShares(), total: 9, page: 1 };
  let sharesShouldThrow = false;
  let customOrgItems = null;

  const h = createHarness(async (cmd, payload) => {
    invoked.push({ cmd, payload });
    if (cmd === 'cmd_devices') {
      const items = customOrgItems != null ? customOrgItems : orgItems;
      return {
        org: payload.org || 'primary',
        items,
        total: items.length,
        page: 1,
        per_page: 25,
        total_pages: 1,
        overlay: 'ok',
        acl_mode: 'off',
        facets: { total: items.length, online: items.filter((r) => r.presence === 'online').length, stale: 0, offline: 0, owned: items.length, invited: 0, ephemeral: 0 },
      };
    }
    if (cmd === 'cmd_received_device_shares') {
      if (sharesShouldThrow) throw new Error('network timeout');
      return sharesReply;
    }
    if (cmd === 'cmd_mesh') return { enabled: false };
    if (cmd === 'cmd_open_shared_remote') return 'window';
    if (cmd === 'cmd_open_remote') return 'window';
    return {};
  });

  // 1) Pure helper assertions
  const normalized = h.api.normalizeSharedDevices(sampleShares(), Date.now());
  assert.equal(normalized.length, 4 + 1, 'Expected 5 live unique devices (zhida, host, org_dup, tcp_only, ssh_only); revoked/expired/deleted/invalid excluded');
  const zhidaNorm = normalized.find((r) => r.id === ID_HOUSTON_ZHIDA);
  assert.ok(zhidaNorm, 'Houston(zhida) must be present');
  assert.equal(zhidaNorm.share_id, SHARE_ZHIDA_CTRL, 'Grant with desktop_control must win over ssh-only grant');
  assert.equal(typeof zhidaNorm.share_expires_at_ms, 'number', 'P2 #8: share_expires_at_ms must be preserved');
  assert.ok(zhidaNorm.share_expires_at_ms > Date.now(), 'P2 #8: share_expires_at_ms must be a future timestamp');
  assert.equal(zhidaNorm.display_name, 'Houston(zhida)');
  assert.equal(zhidaNorm.gpu_server, true);
  assert.equal(zhidaNorm.is_online, true);
  assert.equal(zhidaNorm.shared, true);
  assert.equal(h.api.hasActionableSharePermissions(zhidaNorm), true);
  assert.equal(h.api.hasActionableSharePermissions({ desktop_view: true }), true);
  assert.equal(h.api.hasActionableSharePermissions({ ssh: true, files_read: true, files_write: true, desktop_view: false }), false, 'P2 #9: SSH/Files-only without desktop_view is not remote-viewer actionable');
  const tcpOnlyNorm = normalized.find((r) => r.id === ID_TCP_ONLY);
  assert.equal(h.api.hasActionableSharePermissions(tcpOnlyNorm), false);
  const sshOnlyNorm = normalized.find((r) => r.id === ID_SSH_ONLY);
  assert.equal(h.api.hasActionableSharePermissions(sshOnlyNorm), false, 'P2 #9: SSH/Files-only shared row must not expose desktop Connect');
  const deduped = h.api.dedupeSharedAgainstOrg(normalized, orgItems);
  assert.equal(deduped.some((r) => r.id === ID_ORG_DEV), false, 'Org device must be deduplicated from shared rows');

  // 2) Initial load on Devices view merges shared devices alongside org devices
  h.doc.dispatch('meshharbor:view', 'devices');
  await flushMicrotasks();

  const lastRows = h.renderedSnapshots[h.renderedSnapshots.length - 1];
  const ids = lastRows.map((r) => r.id);
  // 2 org devices + 4 non-duplicate shared devices (zhida, host, tcp-only, ssh-only) = 6 total
  assert.equal(lastRows.length, 6, 'Expected 6 merged rows (2 org + 4 deduped live shares)');
  assert.equal(ids.filter((id) => id === ID_ORG_DEV).length, 1, 'Org device must never be duplicated');
  // Online devices sort before offline (Houston(Host) is offline -> last)
  assert.equal(lastRows[lastRows.length - 1].id, ID_HOUSTON_HOST, 'Offline shared machine must sort after online devices');
  assert.ok(h.byId.get('dv-total').textContent.includes('6'), 'Displayed total must include merged shared devices');

  const pillText = (btn) => btn.children.map((c) => c.textContent || c.data || '').join(' ');
  assert.ok(pillText(h.pillMap.all).includes('6'), 'All pill count must be 6 (2 org + 4 shared)');
  assert.ok(pillText(h.pillMap.online).includes('5'), 'Online pill count must be 5 (2 org + 3 online shared)');
  assert.ok(pillText(h.pillMap.offline).includes('1'), 'Offline pill count must be 1 (Houston(Host))');
  assert.ok(pillText(h.pillMap.shared).includes('4'), 'Shared pill count must be 4');

  // 3) Connect button routing & hiding on zero-permission share
  const zhidaCells = h.getRowCells('agent:' + ID_HOUSTON_ZHIDA);
  assert.ok(zhidaCells, 'Houston(zhida) row cells must be built');
  assert.equal(zhidaCells.actions.state.btn.hidden, false, 'Connect button must show for desktop_control shared device');

  invoked.length = 0;
  zhidaCells.actions.state.btn.click();
  await flushMicrotasks();
  assert.equal(invoked.length, 1);
  assert.equal(invoked[0].cmd, 'cmd_open_shared_remote', 'Clicking Connect on shared row must invoke cmd_open_shared_remote');
  assert.deepEqual(Object.assign({}, invoked[0].payload), { shareId: SHARE_ZHIDA_CTRL });

  const orgCells = h.getRowCells('agent:' + ID_ORG_DEV);
  invoked.length = 0;
  orgCells.actions.state.btn.click();
  await flushMicrotasks();
  assert.equal(invoked.length, 1);
  assert.equal(invoked[0].cmd, 'cmd_open_remote', 'Clicking Connect on org row must still invoke cmd_open_remote');

  const tcpCells = h.getRowCells('agent:' + ID_TCP_ONLY);
  assert.equal(tcpCells.actions.state.btn.hidden, true, 'Connect button must be hidden when share has zero actionable web permissions');

  const sshOnlyCells = h.getRowCells('agent:' + ID_SSH_ONLY);
  assert.equal(sshOnlyCells.actions.state.btn.hidden, true, 'P2 #9: Connect button must be hidden when share lacks desktop_view (SSH/Files only)');

  // 4) Name .chip-shared & Connection .badge-shared rendering + i18n switch
  const zhidaChips = zhidaCells.name.state.chips.children;
  const sharedChip = zhidaChips.find((c) => c.classList && c.classList.contains('chip-shared'));
  assert.ok(sharedChip, 'Shared device must render .chip-shared');
  assert.equal(sharedChip.textContent, 'Shared');
  assert.ok(sharedChip.title.includes('zhida_admin'), 'Shared chip tooltip must include owner username');
  assert.ok(sharedChip.title.includes('Desktop') && sharedChip.title.includes('SSH') && sharedChip.title.includes('Files'));

  assert.equal(zhidaCells.connection.state.badge.hidden, false);
  assert.ok(zhidaCells.connection.state.badge.classList.contains('badge-shared'), 'Online shared device must show .badge-shared');
  assert.equal(zhidaCells.connection.state.badge.textContent, 'Shared');

  const hostCells = h.getRowCells('agent:' + ID_HOUSTON_HOST);
  assert.ok(hostCells.connection.state.badge.classList.contains('badge-offline'), 'Offline shared device must show .badge-offline');
  assert.equal(hostCells.connection.state.badge.textContent, 'Offline');

  // Switch language to zh-CN and verify chip & connection badge re-render in Chinese
  i18nMod.setLang('zh-CN', { syncNative: false });
  h.doc.dispatch('meshharbor:lang', 'zh-CN');
  const zhChipZh = h.getRowCells('agent:' + ID_HOUSTON_ZHIDA).name.state.chips.children.find((c) => c.classList && c.classList.contains('chip-shared'));
  assert.equal(zhChipZh.textContent, '共享');
  assert.ok(zhChipZh.title.includes('zhida_admin') && zhChipZh.title.includes('桌面'));
  assert.equal(h.getRowCells('agent:' + ID_HOUSTON_ZHIDA).connection.state.badge.textContent, '共享');
  i18nMod.setLang('en', { syncNative: false });
  h.doc.dispatch('meshharbor:lang', 'en');

  // 5) Filtering: access='shared', access='owned', access='invited', role='gpu', search='zhida'
  invoked.length = 0;
  h.pillMap.shared.click();
  await flushMicrotasks();
  const sharedDevReq = invoked.find((x) => x.cmd === 'cmd_devices');
  assert.equal(sharedDevReq.payload.access, null, 'access=shared must NOT be forwarded as unknown access param to cmd_devices');
  const onlySharedRows = h.renderedSnapshots[h.renderedSnapshots.length - 1];
  assert.deepEqual(Array.from(onlySharedRows, (r) => r.id), [ID_HOUSTON_ZHIDA, ID_SSH_ONLY, ID_TCP_ONLY, ID_HOUSTON_HOST]);

  // Role=gpu narrows shared rows to GPU shared host only
  h.byId.get('dv-filter-role').value = 'gpu';
  h.byId.get('dv-filter-role').dispatch('change');
  await flushMicrotasks();
  assert.deepEqual(Array.from(h.renderedSnapshots[h.renderedSnapshots.length - 1], (r) => r.id), [ID_HOUSTON_ZHIDA]);

  // Reset filters -> back to all 6
  h.byId.get('dv-filter-reset').click();
  await flushMicrotasks();
  assert.equal(h.renderedSnapshots[h.renderedSnapshots.length - 1].length, 6);

  // Owned pill excludes shared devices
  h.pillMap.owned.click();
  await flushMicrotasks();
  assert.equal(
    h.renderedSnapshots[h.renderedSnapshots.length - 1].some((r) => r.shared),
    false,
    'access=owned must exclude shared devices',
  );

  // Invited pill excludes shared devices
  h.pillMap.invited.click();
  await flushMicrotasks();
  assert.equal(
    h.renderedSnapshots[h.renderedSnapshots.length - 1].some((r) => r.shared),
    false,
    'access=invited must exclude shared devices',
  );

  // Reset back to All, then test searching a shared-only device when server org returns 0 items
  h.byId.get('dv-filter-reset').click();
  await flushMicrotasks();
  customOrgItems = [];
  h.byId.get('dv-search').value = 'zhida';
  h.byId.get('dv-search').dispatch('input');
  h.flushSearchTimers();
  await flushMicrotasks();
  assert.deepEqual(
    Array.from(h.renderedSnapshots[h.renderedSnapshots.length - 1], (r) => r.id),
    [ID_HOUSTON_ZHIDA],
    'Search matching shared device must still render when org returns 0 rows',
  );
  assert.equal(h.byId.get('dv-grid-status').hidden, true, 'Must not show "No devices match" when shared rows match');
  // Clear search back to empty
  customOrgItems = null;
  h.byId.get('dv-search').value = '';
  h.byId.get('dv-search').dispatch('input');
  h.flushSearchTimers();
  await flushMicrotasks();

  const byOwner = h.api.filteredSharedRows(normalized, [], { q: 'zhida_admin', org: 'primary' }, () => null);
  assert.deepEqual(Array.from(byOwner, (r) => r.id), [ID_HOUSTON_ZHIDA]);

  // 6) Secondary org switch clears sharedRows and does NOT call cmd_received_device_shares
  invoked.length = 0;
  h.byId.get('dv-org').value = 'work';
  h.byId.get('dv-org').dispatch('change');
  await flushMicrotasks();
  assert.equal(
    invoked.some((x) => x.cmd === 'cmd_received_device_shares'),
    false,
    'Secondary org must NOT fetch primary received device shares',
  );
  assert.equal(
    h.renderedSnapshots[h.renderedSnapshots.length - 1].some((r) => r.shared),
    false,
    'Secondary org must NOT display primary shared devices',
  );

  // Switch back to primary, load shares cleanly first, then simulate share-fetch error ->
  // P2 #8: failed cmd_received_device_shares() MUST clear stale st.sharedRows (never retain them silently!)
  sharesShouldThrow = false;
  h.byId.get('dv-org').value = 'primary';
  h.byId.get('dv-org').dispatch('change');
  await flushMicrotasks();
  assert.equal(h.renderedSnapshots[h.renderedSnapshots.length - 1].length, 6, 'Primary org reloaded with 6 rows');

  sharesShouldThrow = true;
  h.byId.get('dv-refresh').click();
  await flushMicrotasks();
  const afterShareErrRows = h.renderedSnapshots[h.renderedSnapshots.length - 1];
  assert.equal(afterShareErrRows.length, 2, 'P2 #8: failed share refresh must clear stale sharedRows while keeping org devices');
  assert.equal(afterShareErrRows.some((r) => r.shared), false, 'P2 #8: zero stale shared rows may remain after failed share fetch');
  sharesShouldThrow = false;

  // 7) P2 #8: dynamic expiry filtering during paint() / filteredSharedRows() between refreshes
  const nearExpiry = Date.now() + 20;
  const expiringRow = h.api.normalizeSharedDevices([
    {
      id: SHARE_HOST,
      device_id: ID_HOUSTON_HOST,
      device_name: 'short-lived-host',
      device_os: 'linux',
      device_presence: 'online',
      permissions: { desktop_view: true },
      expires_at_ms: nearExpiry,
      revoked_at_ms: null,
    },
  ], nearExpiry - 10);
  assert.equal(expiringRow.length, 1);
  assert.equal(expiringRow[0].share_expires_at_ms, nearExpiry);
  assert.equal(h.api.filteredSharedRows(expiringRow, [], { org: 'primary' }, () => null, nearExpiry - 1).length, 1);
  assert.equal(h.api.filteredSharedRows(expiringRow, [], { org: 'primary' }, () => null, nearExpiry + 1).length, 0, 'P2 #8: expired share must immediately disappear from filteredSharedRows');

  // Verify live DOM paint drops an expired share on deviceView tick between server refreshes!
  let expiringNow = Date.now();
  const hExp = createHarness(async (cmd) => {
    if (cmd === 'cmd_devices') {
      return { items: orgItems, total: orgItems.length, page: 1, per_page: 25, total_pages: 1, overlay: 'ok' };
    }
    if (cmd === 'cmd_received_device_shares') {
      return {
        items: [
          {
            id: SHARE_HOST,
            device_id: ID_HOUSTON_HOST,
            device_name: 'expiring-box',
            device_os: 'linux',
            device_presence: 'online',
            permissions: { desktop_view: true },
            expires_at_ms: expiringNow + 40,
            revoked_at_ms: null,
          },
        ],
        total: 1,
      };
    }
    if (cmd === 'cmd_mesh') return { enabled: false };
    return {};
  });
  hExp.doc.dispatch('meshharbor:view', 'devices');
  await flushMicrotasks();
  assert.equal(hExp.renderedSnapshots[hExp.renderedSnapshots.length - 1].some((r) => r.id === ID_HOUSTON_HOST), true);
  await new Promise((r) => setTimeout(r, 60));
  for (const fn of hExp.storeListeners.deviceView || []) {
    fn({ available: true, status: { node_id: ID_SELF, name: 'macbook-pro', connected: true, orgs: [{ label: 'primary', primary: true, enabled: true, connected: true }] }, peers: [] });
  }
  await flushMicrotasks();
  assert.equal(
    hExp.renderedSnapshots[hExp.renderedSnapshots.length - 1].some((r) => r.id === ID_HOUSTON_HOST),
    false,
    'P2 #8: share that expires between refreshes must immediately vanish on live paint',
  );

  // 8) P2 #7: multi-page org + multi-page shared merged pagination & cross-page deduplication
  const mkHex = (prefix, n) => prefix + String(n).padStart(20, '0');
  const multiOrgAll = Array.from({ length: 12 }, (_, i) => ({
    kind: 'agent',
    id: mkHex('aaaa', i + 1),
    name: `org-dev-${String(i + 1).padStart(2, '0')}`,
    os: 'linux',
    presence: 'online',
    is_online: true,
    is_self: i === 0,
  }));
  const multiSharesRaw = [
    // Duplicate of org device #1 (on page 1) -> must stay deduped on page 2 and page 3!
    {
      id: mkHex('2222', 0),
      device_id: multiOrgAll[0].id,
      device_name: multiOrgAll[0].name,
      device_os: 'linux',
      device_presence: 'online',
      permissions: { desktop_view: true },
      expires_at_ms: futureMs(3600_000),
      revoked_at_ms: null,
    },
    ...Array.from({ length: 11 }, (_, i) => ({
      id: mkHex('3333', i + 1),
      device_id: mkHex('cccc', i + 1),
      device_name: `shared-dev-${String(i + 1).padStart(2, '0')}`,
      device_os: 'linux',
      device_presence: 'online',
      permissions: { desktop_view: true },
      expires_at_ms: futureMs(3600_000),
      revoked_at_ms: null,
    })),
  ];

  const hMulti = createHarness(async (cmd, payload) => {
    if (cmd === 'cmd_devices') {
      const perPage = Number(payload.perPage) || 10;
      const page = Number(payload.page) || 1;
      const start = (page - 1) * perPage;
      return {
        org: 'primary',
        items: multiOrgAll.slice(start, start + perPage),
        total: multiOrgAll.length,
        page,
        per_page: perPage,
        total_pages: Math.ceil(multiOrgAll.length / perPage),
        overlay: 'ok',
      };
    }
    if (cmd === 'cmd_received_device_shares') {
      return { items: multiSharesRaw, total: multiSharesRaw.length };
    }
    if (cmd === 'cmd_mesh') return { enabled: false };
    return {};
  });
  hMulti.doc.dispatch('meshharbor:view', 'devices');
  await flushMicrotasks();

  // Set page size to 10 -> 12 org + 11 unique shared = 23 total across 3 pages (10 + 10 + 3)
  hMulti.byId.get('dv-page-size').value = '10';
  hMulti.byId.get('dv-page-size').dispatch('change');
  await flushMicrotasks();

  const p1Rows = hMulti.renderedSnapshots[hMulti.renderedSnapshots.length - 1];
  assert.equal(p1Rows.length, 10, 'P2 #7: page 1 must never exceed perPage (10)');
  assert.ok(hMulti.byId.get('dv-pager-range').textContent.includes('1–10') && hMulti.byId.get('dv-pager-range').textContent.includes('23'), 'P2 #7: page 1 range must be 1–10 of 23');
  assert.equal(hMulti.byId.get('dv-next').disabled, false, 'P2 #7: Next must be enabled on page 1');

  // Go to page 2 -> 2 remaining org rows + first 8 shared rows = 10 rows (11–20 of 23)
  hMulti.byId.get('dv-next').click();
  await flushMicrotasks();
  const p2Rows = hMulti.renderedSnapshots[hMulti.renderedSnapshots.length - 1];
  assert.equal(p2Rows.length, 10, 'P2 #7: page 2 must have 2 org + 8 shared = 10 rows');
  assert.ok(hMulti.byId.get('dv-pager-range').textContent.includes('11–20') && hMulti.byId.get('dv-pager-range').textContent.includes('23'), 'P2 #7: page 2 range must be 11–20 of 23');
  assert.equal(hMulti.byId.get('dv-next').disabled, false, 'P2 #7: Next must be enabled on page 2 for trailing shared page');

  // Go to page 3 -> final 3 trailing shared rows (21–23 of 23)
  hMulti.byId.get('dv-next').click();
  await flushMicrotasks();
  const p3Rows = hMulti.renderedSnapshots[hMulti.renderedSnapshots.length - 1];
  assert.equal(p3Rows.length, 3, 'P2 #7: page 3 must show the remaining 3 shared rows');
  assert.ok(hMulti.byId.get('dv-pager-range').textContent.includes('21–23') && hMulti.byId.get('dv-pager-range').textContent.includes('23'), 'P2 #7: page 3 range must be 21–23 of 23');
  assert.equal(hMulti.byId.get('dv-next').disabled, true, 'P2 #7: Next must be disabled on final page 3');

  // Across all 3 pages: 23 strictly unique IDs, ZERO overlap, ZERO duplicates!
  const allSeenAcrossPages = [...p1Rows, ...p2Rows, ...p3Rows].map((r) => r.id);
  assert.equal(allSeenAcrossPages.length, 23);
  assert.equal(new Set(allSeenAcrossPages).size, 23, 'P2 #7: all 23 rows across pages 1–3 must be unique with zero overlap');

  // access='shared' strictly paginates the 11 unique shared rows across 2 pages (10 + 1)
  hMulti.pillMap.shared.click();
  await flushMicrotasks();
  const sp1 = hMulti.renderedSnapshots[hMulti.renderedSnapshots.length - 1];
  assert.equal(sp1.length, 10, 'P2 #7: access=shared page 1 must have 10 rows');
  assert.ok(hMulti.byId.get('dv-pager-range').textContent.includes('1–10') && hMulti.byId.get('dv-pager-range').textContent.includes('11'));
  hMulti.byId.get('dv-next').click();
  await flushMicrotasks();
  const sp2 = hMulti.renderedSnapshots[hMulti.renderedSnapshots.length - 1];
  assert.equal(sp2.length, 1, 'P2 #7: access=shared page 2 must have remaining 1 row');
  assert.ok(hMulti.byId.get('dv-pager-range').textContent.includes('11–11') && hMulti.byId.get('dv-pager-range').textContent.includes('11'));

  // 9) identityReset clears sharedRows immediately & late response across authEpoch never leaks!
  let resolveLateShares = null;
  const hLeak = createHarness(async (cmd) => {
    if (cmd === 'cmd_devices') {
      return { items: orgItems, total: orgItems.length, page: 1, per_page: 25, total_pages: 1, overlay: 'ok' };
    }
    if (cmd === 'cmd_received_device_shares') {
      return new Promise((r) => { resolveLateShares = r; });
    }
    if (cmd === 'cmd_mesh') return { enabled: false };
    return {};
  });
  hLeak.doc.dispatch('meshharbor:view', 'devices');
  await flushMicrotasks();
  assert.ok(resolveLateShares, 'cmd_received_device_shares should be in flight');

  // Account switches (authEpoch advances + identityReset fires)
  hLeak.setAuthEpoch(2);
  for (const fn of hLeak.storeListeners.identityReset || []) fn();
  resolveLateShares({ items: sampleShares(), total: 9, page: 1 });
  await flushMicrotasks();
  const afterResetRows = hLeak.renderedSnapshots[hLeak.renderedSnapshots.length - 1] || [];
  assert.equal(afterResetRows.some((r) => r.shared), false, 'Late cmd_received_device_shares from old authEpoch must NEVER leak');

  // 10) v7.20.0: When /api/agent/self/devices returns unified is_shared=true rows +
  //     facets.shared, Desktop enriches them from cmd_received_device_shares with ZERO
  //     duplicates, accurate pill counts, and native access=shared filtering!
  const sampleSharedItems = sampleShares();
  const sharedServerRow = {
    kind: 'agent',
    id: sampleSharedItems[0].device_id,
    name: sampleSharedItems[0].device_name,
    display_name: sampleSharedItems[0].device_display_name || null,
    os: sampleSharedItems[0].device_os,
    version: sampleSharedItems[0].device_version,
    presence: sampleSharedItems[0].device_presence,
    is_online: true,
    is_self: false,
    is_shared: true,
    share_id: sampleSharedItems[0].id,
    share_owner: sampleSharedItems[0].owner_username,
    share_ssh: Boolean(sampleSharedItems[0].permissions.ssh),
    share_account: sampleSharedItems[0].ssh_account || null,
  };
  const unifiedAccessCalls = [];
  const hUnified = createHarness(async (cmd, args) => {
    if (cmd === 'cmd_devices') {
      unifiedAccessCalls.push(args && args.access ? args.access : null);
      const allItems = orgItems.concat([sharedServerRow]);
      const filtered = args && args.access === 'shared' ? [sharedServerRow] : allItems;
      return {
        items: filtered,
        total: filtered.length,
        page: 1,
        per_page: 25,
        total_pages: 1,
        overlay: 'ok',
        facets: {
          total: allItems.length,
          online: allItems.length,
          stale: 0,
          offline: 0,
          owned: orgItems.length,
          invited: 0,
          shared: 1,
        },
      };
    }
    if (cmd === 'cmd_received_device_shares') {
      return { items: [sampleSharedItems[0]], total: 1, page: 1 };
    }
    if (cmd === 'cmd_mesh') return { enabled: false };
    return {};
  });
  hUnified.doc.dispatch('meshharbor:view', 'devices');
  await flushMicrotasks();
  const unifiedDefaultRows = hUnified.renderedSnapshots[hUnified.renderedSnapshots.length - 1] || [];
  const matchingInDefault = unifiedDefaultRows.filter((r) => r.id === sharedServerRow.id);
  assert.equal(matchingInDefault.length, 1, 'v7.20.0: shared row from cmd_devices must NOT duplicate cmd_received_device_shares');
  assert.equal(matchingInDefault[0].shared, true, 'v7.20.0: unified row must carry shared=true');
  assert.equal(matchingInDefault[0].share_permissions.desktop_view, Boolean(sampleSharedItems[0].permissions.desktop_view), 'v7.20.0: unified row must retain enriched desktop_view permission');
  assert.ok(
    pillText(hUnified.pillMap.shared).includes('1'),
    `v7.20.0: Shared pill count must show 1 (not 0), got: ${pillText(hUnified.pillMap.shared)}`,
  );
  assert.ok(
    pillText(hUnified.pillMap.all).includes(String(orgItems.length + 1)),
    `v7.20.0: All pill count must not double-count shared row, got: ${pillText(hUnified.pillMap.all)}`,
  );

  // Unconditionally click the real Shared pill!
  hUnified.pillMap.shared.click();
  await flushMicrotasks();
  assert.ok(
    unifiedAccessCalls.includes('shared'),
    `v7.20.0: clicking Shared pill against unified server must send access=shared, got ${JSON.stringify(unifiedAccessCalls)}`,
  );
  const unifiedSharedOnly = hUnified.renderedSnapshots[hUnified.renderedSnapshots.length - 1] || [];
  assert.equal(unifiedSharedOnly.length, 1, 'v7.20.0: access=shared filter must show exactly 1 shared row');
  assert.equal(unifiedSharedOnly[0].id, sharedServerRow.id);

  // 11) v7.20.0 multi-page pagination: 10 owned + 1 shared at per_page=10 must NOT
  //     double-count or duplicate the shared device across pages 1 and 2!
  const tenOwned = Array.from({ length: 10 }, (_, idx) => ({
    kind: 'agent',
    id: `65f0000000000000000000${String(10 + idx)}`,
    name: `owned-${idx}`,
    os: 'linux',
    version: '7.20.0',
    presence: 'online',
    is_online: true,
    is_self: idx === 0,
  }));
  const hUnifiedMulti = createHarness(async (cmd, args) => {
    if (cmd === 'cmd_devices') {
      const p = (args && args.page) || 1;
      const items = p === 1 ? tenOwned : [sharedServerRow];
      return {
        items,
        total: 11,
        page: p,
        per_page: 10,
        total_pages: 2,
        overlay: 'ok',
        facets: { total: 11, online: 11, stale: 0, offline: 0, owned: 10, invited: 0, shared: 1 },
      };
    }
    if (cmd === 'cmd_received_device_shares') {
      return { items: [sampleSharedItems[0]], total: 1, page: 1 };
    }
    if (cmd === 'cmd_mesh') return { enabled: false };
    return {};
  });
  hUnifiedMulti.doc.dispatch('meshharbor:view', 'devices');
  await flushMicrotasks();
  const up1 = hUnifiedMulti.renderedSnapshots[hUnifiedMulti.renderedSnapshots.length - 1] || [];
  assert.equal(up1.length, 10, 'v7.20.0 multi-page: page 1 must render 10 rows');
  assert.ok(hUnifiedMulti.byId.get('dv-pager-range').textContent.includes('1–10') && hUnifiedMulti.byId.get('dv-pager-range').textContent.includes('11'));
  assert.ok(pillText(hUnifiedMulti.pillMap.all).includes('11'), `v7.20.0 multi-page: All pill must be 11 (not 12), got: ${pillText(hUnifiedMulti.pillMap.all)}`);
  hUnifiedMulti.byId.get('dv-next').click();
  await flushMicrotasks();
  const up2 = hUnifiedMulti.renderedSnapshots[hUnifiedMulti.renderedSnapshots.length - 1] || [];
  assert.equal(up2.length, 1, 'v7.20.0 multi-page: page 2 must render 1 shared row (not 2)');
  assert.equal(up2[0].id, sharedServerRow.id);
  assert.ok(hUnifiedMulti.byId.get('dv-pager-range').textContent.includes('11–11') && hUnifiedMulti.byId.get('dv-pager-range').textContent.includes('11'));

  // 12) v7.20.0 failed enrichment: if cmd_received_device_shares fails, server-provided
  //     is_shared rows still appear in both default and Shared filter with conservative perms!
  const hEnrichFail = createHarness(async (cmd, args) => {
    if (cmd === 'cmd_devices') {
      const allItems = orgItems.concat([sharedServerRow]);
      const filtered = args && args.access === 'shared' ? [sharedServerRow] : allItems;
      return {
        items: filtered,
        total: filtered.length,
        page: 1,
        per_page: 25,
        total_pages: 1,
        overlay: 'ok',
        facets: { total: allItems.length, online: allItems.length, stale: 0, offline: 0, owned: orgItems.length, invited: 0, shared: 1 },
      };
    }
    if (cmd === 'cmd_received_device_shares') {
      throw new Error('temporary enrichment outage');
    }
    if (cmd === 'cmd_mesh') return { enabled: false };
    return {};
  });
  hEnrichFail.doc.dispatch('meshharbor:view', 'devices');
  await flushMicrotasks();
  hEnrichFail.pillMap.shared.click();
  await flushMicrotasks();
  const enrichFailShared = hEnrichFail.renderedSnapshots[hEnrichFail.renderedSnapshots.length - 1] || [];
  assert.equal(enrichFailShared.length, 1, 'v7.20.0: Shared filter must preserve server shared row when enrichment fails');
  assert.equal(enrichFailShared[0].id, sharedServerRow.id);
  assert.equal(enrichFailShared[0].share_permissions.desktop_view, false, 'v7.20.0: unavailable permissions must fail conservative');
  assert.equal(enrichFailShared[0].share_permissions.ssh, Boolean(sharedServerRow.share_ssh));

  console.log('devices-shared.cjs: all assertions passed');
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
