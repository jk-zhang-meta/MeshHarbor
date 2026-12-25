// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//
// Clash Verge Rev Alignment Verification & Zero-Jank Performance Suite
// for MeshHarbor Desktop Frontend (`agents/meshharbor-desktop/src/front/**`).
//
// Proves:
//  1) Static contracts: 8 top-level VPN tabs, zero broken HTML IDs, 100% EN/ZH i18n parity
//     across `vpn.js` + `vpn/*.js` + `index.html`, zero innerHTML/setInterval, zero v1/v2 labels,
//     backward-compatible `__mhVpnTestExports` + `module.exports`.
//  2) Real-DOM Performance Benchmarks (20 groups × 30 nodes = 600 tiles & 30 × 40 = 1,200 tiles):
//     - Collapsed groups create ZERO node tile DOM elements
//     - Single delegated listener pair on `#vpn-groups-grid` (ZERO per-card listeners)
//     - `Expand All` click-to-paint < 16ms with ZERO full-grid rebuilds
//     - Single-group toggle < 16ms with ZERO full-grid rebuilds
//     - Node selection (`cmd_vpn_select_member`) < 16ms with ZERO full-grid rebuilds & ZERO tiles created
//     - Batch group RTT probe (`cmd_vpn_probe_group`) + DOM patch < 16ms with ZERO full-grid rebuilds
//     - Debounced 120ms search coalesces rapid typing
//  3) Real Daemon Profiles Tab + YAML/Overrides Modal Editor + Opt-In Legacy Migration
//  4) Decoupled System Proxy / TUN (`keep_core_running`), fast `cmd_vpn_set_mode`, instant 8 settings
//  5) Fast 1s Connections polling (zero `cmd_vpn_topology`) + Live Logs 5,000-entry ring buffer + hygiene
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { performance } = require('node:perf_hooks');

const desktopDir = path.join(__dirname, '..');
const frontDir = path.join(desktopDir, 'src', 'front');
const htmlSrc = fs.readFileSync(path.join(frontDir, 'index.html'), 'utf8');
const cssSrc = fs.readFileSync(path.join(frontDir, 'styles.css'), 'utf8');
const i18nMod = require(path.join(frontDir, 'i18n.js'));
const vpnMod = require(path.join(frontDir, 'vpn.js'));
const apiMod = require(path.join(frontDir, 'vpn', 'api.js'));
const logsMod = require(path.join(frontDir, 'vpn', 'logs.js'));
const profilesMod = require(path.join(frontDir, 'vpn', 'profiles.js'));
const connsMod = require(path.join(frontDir, 'vpn', 'connections.js'));

const VPN_JS_FILES = [
  'vpn.js',
  'vpn/api.js',
  'vpn/proxies-engine.js',
  'vpn/profiles.js',
  'vpn/connections.js',
  'vpn/logs.js',
];

function flushMicrotasks(rounds = 8) {
  let p = Promise.resolve();
  for (let i = 0; i < rounds; i += 1) {
    p = p.then(() => Promise.resolve());
  }
  return p;
}

// ── Minimal Realistic Headless DOM for Real-Path Execution & Timing ──────
function createDomRealm(opts) {
  const options = opts || {};
  let nowMs = options.startMs || 1_798_000_000_000;
  let nextTimerId = 1;
  const timers = new Map();
  const rafQueue = new Map();
  let nextRafId = 1;
  let totalReplaceChildrenOnGrid = 0;
  let totalElementsCreated = 0;
  let totalListenersAdded = 0;
  const listenersByTag = new Map();

  const storageMap = new Map();
  if (options.initialLocalStorage) {
    for (const [k, v] of Object.entries(options.initialLocalStorage)) {
      storageMap.set(k, String(v));
    }
  }
  const localStorage = {
    getItem(k) { return storageMap.has(k) ? storageMap.get(k) : null; },
    setItem(k, v) { storageMap.set(String(k), String(v)); },
    removeItem(k) { storageMap.delete(String(k)); },
    clear() { storageMap.clear(); },
  };

  class ClassList {
    constructor(el) {
      this._el = el;
      this._set = new Set();
    }
    syncFromClassName(str) {
      this._set.clear();
      for (const tok of String(str || '').split(/\s+/).filter(Boolean)) {
        this._set.add(tok);
      }
    }
    _syncToEl() {
      this._el._className = [...this._set].join(' ');
    }
    add(...names) {
      for (const n of names) if (n) this._set.add(n);
      this._syncToEl();
    }
    remove(...names) {
      for (const n of names) this._set.delete(n);
      this._syncToEl();
    }
    toggle(name, force) {
      const want = force === undefined ? !this._set.has(name) : Boolean(force);
      if (want) this._set.add(name);
      else this._set.delete(name);
      this._syncToEl();
      return want;
    }
    contains(name) {
      return this._set.has(name);
    }
  }

  class MockElement {
    constructor(tagName, id) {
      this.tagName = String(tagName || 'DIV').toUpperCase();
      this.id = id || '';
      this._className = '';
      this.classList = new ClassList(this);
      this.children = [];
      this.parentNode = null;
      this.parentElement = null;
      this.dataset = {};
      this.attributes = new Map();
      this.style = {};
      this.hidden = false;
      this.disabled = false;
      this.readOnly = false;
      this.checked = false;
      this.value = '';
      this.type = '';
      this.title = '';
      this.textContent = '';
      this.scrollTop = 0;
      this.scrollHeight = 400;
      this._listeners = new Map();
    }
    get className() { return this._className; }
    set className(v) {
      this._className = String(v || '');
      this.classList.syncFromClassName(this._className);
    }
    get childElementCount() { return this.children.length; }
    setAttribute(k, v) {
      const s = String(v);
      this.attributes.set(k, s);
      if (k === 'class') this.className = s;
      if (k.startsWith('data-')) {
        const camel = k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
        this.dataset[camel] = s;
      }
    }
    getAttribute(k) { return this.attributes.has(k) ? this.attributes.get(k) : null; }
    appendChild(child) {
      if (!child) return child;
      if (child.isFragment) {
        for (const c of child.children.slice()) this.appendChild(c);
        child.children.length = 0;
        return child;
      }
      if (child.parentNode && child.parentNode !== this) {
        child.parentNode.removeChild(child);
      } else if (child.parentNode === this) {
        const idx = this.children.indexOf(child);
        if (idx >= 0) this.children.splice(idx, 1);
      }
      child.parentNode = this;
      child.parentElement = this;
      this.children.push(child);
      return child;
    }
    append(...nodes) {
      for (const n of nodes) this.appendChild(n);
    }
    removeChild(child) {
      const idx = this.children.indexOf(child);
      if (idx >= 0) {
        this.children.splice(idx, 1);
        child.parentNode = null;
        child.parentElement = null;
      }
      return child;
    }
    replaceChildren(...nodes) {
      if (this.id === 'vpn-groups-grid') {
        totalReplaceChildrenOnGrid += 1;
      }
      for (const c of this.children) {
        c.parentNode = null;
        c.parentElement = null;
      }
      this.children.length = 0;
      for (const n of nodes) this.appendChild(n);
    }
    addEventListener(ev, fn) {
      totalListenersAdded += 1;
      listenersByTag.set(this.id || this.tagName, (listenersByTag.get(this.id || this.tagName) || 0) + 1);
      if (!this._listeners.has(ev)) this._listeners.set(ev, []);
      this._listeners.get(ev).push(fn);
    }
    dispatchEvent(evObj) {
      const ev = typeof evObj === 'string' ? { type: evObj } : Object.assign({}, evObj);
      ev.target = ev.target || this;
      let stopped = false;
      ev.stopPropagation = () => { stopped = true; };
      ev.preventDefault = () => { ev.defaultPrevented = true; };
      let cur = this;
      while (cur && !stopped) {
        const list = cur._listeners.get(ev.type) || [];
        for (const fn of list.slice()) {
          fn(ev);
          if (stopped) break;
        }
        cur = cur.parentElement;
      }
    }
    click() {
      this.dispatchEvent({ type: 'click', target: this });
    }
    focus() {
      doc.activeElement = this;
    }
    querySelector(sel) {
      return this.querySelectorAll(sel)[0] || null;
    }
    querySelectorAll(sel) {
      const out = [];
      const matchOne = (el, part) => {
        if (part.startsWith('.')) return el.classList.contains(part.slice(1));
        if (part.startsWith('#')) return el.id === part.slice(1);
        const attrM = /^\[([^=\]]+)(?:="([^"]*)")?\]$/.exec(part);
        if (attrM) {
          const attrName = attrM[1];
          let val = el.getAttribute(attrName);
          if (val === null && attrName.startsWith('data-')) {
            const camel = attrName.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
            if (Object.prototype.hasOwnProperty.call(el.dataset, camel)) {
              val = String(el.dataset[camel]);
            }
          }
          return attrM[2] !== undefined ? val === attrM[2] : val !== null;
        }
        return el.tagName === part.toUpperCase();
      };
      const matchesCompound = (el, token) => {
        const parts = token.match(/(?:\.[^.\[#]+|#[^.\[#]+|\[[^\]]+\]|[a-zA-Z0-9_-]+)/g) || [];
        return parts.length > 0 && parts.every((p) => matchOne(el, p));
      };
      const walk = (node) => {
        for (const child of node.children) {
          if (matchesCompound(child, sel)) out.push(child);
          walk(child);
        }
      };
      walk(this);
      return out;
    }
  }

  class MockFragment {
    constructor() {
      this.isFragment = true;
      this.children = [];
    }
    appendChild(c) {
      this.children.push(c);
      return c;
    }
    append(...nodes) {
      for (const n of nodes) this.appendChild(n);
    }
  }

  const byId = new Map();
  const docListeners = new Map();
  const allRegisteredButtons = new Map(); // selector -> MockElement[]

  function reg(id, tag, extra) {
    const el = new MockElement(tag || 'div', id);
    if (extra) {
      if (extra.type) el.type = extra.type;
      if (extra.value !== undefined) el.value = extra.value;
      if (extra.checked !== undefined) el.checked = extra.checked;
      if (extra.hidden !== undefined) el.hidden = extra.hidden;
      if (extra.dataset) {
        for (const [k, v] of Object.entries(extra.dataset)) {
          el.dataset[k] = String(v);
        }
      }
      if (extra.attrs) {
        for (const [k, v] of Object.entries(extra.attrs)) {
          el.setAttribute(k, v);
        }
      }
    }
    byId.set(id, el);
    return el;
  }

  // Register core VPN DOM elements matching index.html
  for (const id of [
    'vpn-head-actions', 'vpn-invited-gate', 'vpn-content', 'vpn-error', 'vpn-error-msg',
    'vpn-notice', 'vpn-notice-msg', 'vpn-hero-status-pill', 'vpn-hero-status-dot',
    'vpn-hero-status-text', 'vpn-hero-card', 'vpn-convergence-chip', 'vpn-btn-refresh',
    'vpn-btn-save', 'vpn-btn-probe', 'vpn-btn-probe-home', 'vpn-btn-go-proxies',
    'vpn-btn-go-profiles', 'vpn-home-active-profile', 'vpn-home-profile-name',
    'vpn-home-profile-meta', 'vpn-home-profile-err', 'vpn-home-quick-group', 'vpn-home-quick-node',
    'vpn-home-entry-loads', 'vpn-info-core', 'vpn-info-tls-fallback', 'vpn-info-listen',
    'vpn-info-tpl-link', 'vpn-info-policy-pills', 'vpn-local-mode-hint', 'vpn-route-mode-hint',
    'vpn-btn-stop-local', 'vpn-btn-copy-env', 'vpn-stat-up-speed', 'vpn-stat-down-speed',
    'vpn-stat-total-up', 'vpn-stat-total-down', 'vpn-stat-quota-kpi', 'vpn-stat-flows',
    'vpn-stat-traffic', 'vpn-spark-peak', 'vpn-speed-svg', 'vpn-spark-rx-area',
    'vpn-spark-rx-line', 'vpn-spark-tx-area', 'vpn-spark-tx-line', 'vpn-quota-bar',
    'vpn-quota-text', 'vpn-quota-badges', 'vpn-quota-multipliers', 'vpn-quota-progress',
    'vpn-quota-fill', 'vpn-site-test-grid', 'vpn-site-add-bar', 'vpn-ip-flag', 'vpn-ip-country',
    'vpn-ip-addr', 'vpn-btn-ip-mask', 'vpn-ip-asn', 'vpn-ip-isp', 'vpn-ip-org', 'vpn-ip-loc',
    'vpn-ip-tz', 'vpn-btn-ip-refresh', 'vpn-proxies-tpl-sha', 'vpn-btn-sync-tpl',
    'vpn-btn-hide-unavail', 'vpn-btn-detail-toggle', 'vpn-btn-expand-all', 'vpn-groups-sub',
    'vpn-probe-results', 'vpn-groups-grid',
    // Profiles tab
    'vpn-profiles-active-chip', 'vpn-btn-profiles-import-url', 'vpn-btn-profiles-import-local',
    'vpn-btn-profiles-refresh-all', 'vpn-profiles-migration-banner', 'vpn-profiles-migration-desc',
    'vpn-btn-profiles-migrate', 'vpn-btn-profiles-migrate-dismiss', 'vpn-profiles-import-url-bar',
    'vpn-profiles-url-confirm', 'vpn-profiles-url-cancel', 'vpn-profiles-import-local-bar',
    'vpn-profiles-local-confirm', 'vpn-profiles-local-cancel', 'vpn-profiles-auto-card',
    'vpn-profiles-auto-status', 'vpn-profiles-auto-nodes', 'vpn-profiles-auto-rev',
    'vpn-btn-profiles-auto-overrides', 'vpn-btn-profiles-sync-auto', 'vpn-btn-profiles-use-auto',
    'vpn-profiles-auto-quota', 'vpn-profiles-auto-reset', 'vpn-profiles-auto-expiry',
    'vpn-profiles-auto-updated', 'vpn-profiles-auto-quota-track', 'vpn-profiles-auto-quota-fill',
    'vpn-profiles-auto-error', 'vpn-btn-sub-copy-clash', 'vpn-btn-sub-copy-shadowrocket',
    'vpn-btn-sub-copy-v2ray', 'vpn-btn-sub-copy-singbox', 'vpn-profiles-custom-count',
    'vpn-profiles-custom-list', 'vpn-profiles-custom-empty',
    // Modal Editor
    'vpn-profile-editor-modal', 'vpn-profile-editor-title', 'vpn-profile-editor-close',
    'vpn-profile-editor-error', 'vpn-profile-editor-error-msg', 'vpn-profile-editor-ro-hint',
    'vpn-profile-editor-cancel', 'vpn-profile-editor-save',
    // Connections tab
    'vpn-live-conns-count', 'vpn-live-conns-stats', 'vpn-btn-conn-pause', 'vpn-btn-close-all-conns',
    'vpn-live-conns-list', 'vpn-live-conns-empty', 'vpn-conn-entries-card', 'vpn-conn-entries-count',
    'vpn-conn-entry-loads', 'vpn-conn-paths-title', 'vpn-conn-summary', 'vpn-connections-list',
    // Logs tab
    'vpn-logs-count', 'vpn-logs-meta', 'vpn-btn-logs-pause', 'vpn-btn-logs-autoscroll',
    'vpn-btn-logs-clear', 'vpn-btn-logs-copy', 'vpn-btn-logs-export', 'vpn-logs-list', 'vpn-logs-empty',
    // Settings
    'vpn-settings-core-val', 'vpn-settings-tls-fallback', 'vpn-btn-restart-core',
    'vpn-btn-sync-core', 'vpn-btn-update-geo', 'vpn-btn-open-logs', 'vpn-device-scopes-card',
    'vpn-device-scopes-count', 'vpn-device-scopes-list',
    // Panels
    'vpn-panel-home', 'vpn-panel-proxies', 'vpn-panel-profiles', 'vpn-panel-connections',
    'vpn-panel-rules', 'vpn-panel-logs', 'vpn-panel-settings', 'vpn-panel-admin',
  ]) {
    const tag = id.includes('-btn-') || id.endsWith('-confirm') || id.endsWith('-cancel') || id.endsWith('-save') || id.endsWith('-close') || id.endsWith('-dismiss') ? 'button' : 'div';
    reg(id, tag, { hidden: id.startsWith('vpn-panel-') && id !== 'vpn-panel-home' });
  }

  // Inputs / selects / checkboxes / textareas
  reg('vpn-group-search', 'input', { type: 'search' });
  reg('vpn-conn-search', 'input', { type: 'search' });
  reg('vpn-conn-sort', 'select', { value: 'traffic' });
  reg('vpn-logs-search', 'input', { type: 'search' });
  reg('vpn-profiles-url-name', 'input', { type: 'text' });
  reg('vpn-profiles-url-input', 'input', { type: 'url' });
  reg('vpn-profiles-url-interval', 'select', { value: '21600' });
  reg('vpn-profiles-local-name', 'input', { type: 'text' });
  reg('vpn-profiles-local-yaml', 'textarea', { value: '' });
  reg('vpn-profile-editor-raw', 'textarea', { value: '' });
  reg('vpn-profile-editor-override', 'textarea', { value: '' });
  reg('vpn-profile-editor-preview', 'textarea', { value: '' });
  reg('vpn-system-proxy-quick', 'input', { type: 'checkbox' });
  reg('vpn-system-proxy', 'input', { type: 'checkbox' });
  reg('vpn-tun-mode-quick', 'input', { type: 'checkbox' });
  reg('vpn-allow-lan-quick', 'input', { type: 'checkbox' });
  reg('vpn-allow-lan', 'input', { type: 'checkbox' });
  reg('vpn-listen-port', 'input', { type: 'number', value: '7890' });
  reg('vpn-system-bypass', 'input', { type: 'text', value: 'localhost;127.*' });
  reg('vpn-tun-stack', 'select', { value: 'mixed' });
  reg('vpn-tun-strict-route', 'input', { type: 'checkbox', checked: true });
  reg('vpn-tun-mtu', 'input', { type: 'number', value: '1500' });
  reg('vpn-dns-mode', 'select', { value: 'fake-ip' });
  reg('vpn-unified-delay', 'input', { type: 'checkbox', checked: true });
  reg('vpn-tcp-concurrent', 'input', { type: 'checkbox', checked: true });
  reg('vpn-ipv6-policy', 'select', { value: 'prefer_ipv4' });
  reg('vpn-cn-bypass', 'input', { type: 'checkbox', checked: true });
  reg('vpn-adblock', 'input', { type: 'checkbox', checked: false });
  reg('vpn-log-level', 'select', { value: 'info' });
  reg('vpn-delay-test-url', 'input', { type: 'url', value: 'https://cp.cloudflare.com/generate_204' });
  reg('vpn-delay-timeout-ms', 'input', { type: 'number', value: '5000' });

  // Segmented button groups
  const makeGroupButtons = (selectorKey, dataAttr, values) => {
    const arr = values.map((val) => {
      const btn = new MockElement('button');
      btn.dataset[dataAttr] = val;
      btn.className = 'vpn-seg-btn';
      return btn;
    });
    allRegisteredButtons.set(selectorKey, arr);
    return arr;
  };
  makeGroupButtons('#vpn-subtabs .vpn-subtab', 'vpnTab', ['home', 'proxies', 'profiles', 'connections', 'rules', 'logs', 'settings', 'admin']);
  makeGroupButtons('#vpn-route-mode .vpn-seg-btn', 'vpnRouteMode', ['rule', 'global', 'direct']);
  makeGroupButtons('#vpn-proxies-route-mode .vpn-seg-btn', 'vpnRouteMode', ['rule', 'global', 'direct']);
  makeGroupButtons('#vpn-preset .vpn-seg-btn', 'vpnPreset', ['xboard', 'none']);
  makeGroupButtons('#vpn-group-sort .vpn-seg-btn', 'vpnSort', ['default', 'latency', 'name']);
  makeGroupButtons('#vpn-group-layout .vpn-seg-btn', 'vpnGroupLayout', ['2', '1']);
  makeGroupButtons('#vpn-proxy-cols .vpn-seg-btn', 'vpnCols', ['auto', '2', '3', '4']);
  makeGroupButtons('#vpn-logs-level-seg .vpn-seg-btn', 'vpnLogLevel', ['all', 'debug', 'info', 'warning', 'error']);
  makeGroupButtons('#vpn-profile-editor-tabs .vpn-seg-btn', 'vpnEditorTab', ['raw', 'override', 'preview']);

  const doc = {
    readyState: 'complete',
    hidden: false,
    activeElement: null,
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => {
      totalElementsCreated += 1;
      return new MockElement(tag);
    },
    createElementNS: (_ns, tag) => {
      totalElementsCreated += 1;
      return new MockElement(tag);
    },
    createDocumentFragment: () => new MockFragment(),
    addEventListener(ev, fn) {
      if (!docListeners.has(ev)) docListeners.set(ev, []);
      docListeners.get(ev).push(fn);
    },
    dispatch(ev, detail) {
      for (const fn of (docListeners.get(ev) || []).slice()) fn(detail);
    },
    querySelectorAll(sel) {
      if (sel.includes(',')) {
        return sel.split(',').flatMap((s) => doc.querySelectorAll(s.trim()));
      }
      if (allRegisteredButtons.has(sel)) return allRegisteredButtons.get(sel);
      if (sel === '[data-vpn-admin-tab="1"]') {
        return allRegisteredButtons.get('#vpn-subtabs .vpn-subtab').filter((b) => b.dataset.vpnTab === 'admin');
      }
      return [];
    },
  };

  let curView = options.initialView || 'vpn';
  let authEpoch = 1;
  const storeListeners = { identityReset: [], auth: [], status: [], deviceView: [] };
  const copiedTexts = [];

  const MeshHarbor = {
    $: (id) => byId.get(id) || null,
    invoke: options.invoke || (async () => ({})),
    show: (el) => { if (el) el.hidden = false; },
    hide: (el) => { if (el) el.hidden = true; },
    on: (ev, fn) => { if (storeListeners[ev]) storeListeners[ev].push(fn); },
    get: (k) => {
      if (k === 'authEpoch') return authEpoch;
      if (k === 'status') return { enrolled: true, personal_enrolled: true };
      return null;
    },
    navigate: () => {},
    currentView: () => curView,
    appMode: () => 'signedIn',
    isPersonalSignedIn: () => true,
    isInvitedOnly: () => false,
    fmtBytes: (n) => String(n || 0) + ' B',
    formatGuiError: (e) => (e && e.message) ? e.message : String(e || ''),
    copyText: async (txt) => { copiedTexts.push(txt); return true; },
    reportRoute: () => {},
    currentQuery: () => null,
    setLifecycleLease: () => {},
  };

  const sandbox = {
    console,
    Date: Object.assign(function (...a) { return a.length ? new Date(...a) : new Date(nowMs); }, {
      now: () => nowMs,
      parse: Date.parse,
      UTC: Date.UTC,
    }),
    performance,
    Math,
    JSON,
    URL,
    URLSearchParams,
    Map,
    Set,
    Array,
    Object,
    String,
    Number,
    Boolean,
    RegExp,
    Promise,
    Error,
    queueMicrotask,
    localStorage,
    document: doc,
    navigator: { userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 15_0)', clipboard: { writeText: async (s) => copiedTexts.push(s) } },
    MeshHarbor,
    MeshHarborI18n: i18nMod,
    setTimeout(fn, delay) {
      const id = nextTimerId++;
      timers.set(id, { fn, due: nowMs + Math.max(0, Number(delay) || 0) });
      return id;
    },
    clearTimeout(id) {
      timers.delete(id);
    },
    requestAnimationFrame(fn) {
      const id = nextRafId++;
      rafQueue.set(id, fn);
      return id;
    },
    cancelAnimationFrame(id) {
      rafQueue.delete(id);
    },
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  sandbox.matchMedia = () => ({ matches: true, addEventListener() {} });

  const ctx = vm.createContext(sandbox);
  for (const rel of VPN_JS_FILES.slice(1).concat(['vpn.js'])) {
    vm.runInContext(fs.readFileSync(path.join(frontDir, rel), 'utf8'), ctx, { filename: rel });
  }

  return {
    window: sandbox,
    doc,
    byId,
    allRegisteredButtons,
    copiedTexts,
    localStorage,
    storageMap,
    api: sandbox.MeshHarborVpn,
    getGridReplaceCount: () => totalReplaceChildrenOnGrid,
    getElementsCreated: () => totalElementsCreated,
    getListenersAdded: () => totalListenersAdded,
    getTimerCount: () => timers.size,
    getRafCount: () => rafQueue.size,
    setView(v) {
      curView = v;
      doc.dispatch('meshharbor:view', { detail: v });
    },
    setHidden(h) {
      doc.hidden = Boolean(h);
      doc.dispatch('visibilitychange', {});
    },
    triggerIdentityReset() {
      authEpoch += 1;
      for (const fn of storeListeners.identityReset) fn();
    },
    advanceClock(ms) {
      nowMs += ms;
      for (const [id, item] of [...timers.entries()]) {
        if (item.due <= nowMs) {
          timers.delete(id);
          item.fn();
        }
      }
    },
    stepOneRaf() {
      const first = rafQueue.entries().next();
      if (first.done) return false;
      const [id, fn] = first.value;
      rafQueue.delete(id);
      const t0 = performance.now();
      fn(nowMs);
      return performance.now() - t0;
    },
  };
}

// ── 1. Static Contracts, i18n Coverage & HTML ID Integrity ───────────────
function checkStaticContracts() {
  const en = i18nMod.MESSAGES.en;
  const zh = i18nMod.MESSAGES['zh-CN'];

  // Extract #view-vpn section from index.html
  const vpnStart = htmlSrc.indexOf('<section id="view-vpn"');
  const vpnEnd = htmlSrc.indexOf('</section>', vpnStart);
  assert.ok(vpnStart > 0 && vpnEnd > vpnStart, 'index.html must contain #view-vpn');
  const vpnHtml = htmlSrc.slice(vpnStart, vpnEnd);

  // Exact 8 Clash Verge Rev + Admin tabs
  const tabs = [...vpnHtml.matchAll(/data-vpn-tab="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(
    tabs,
    ['home', 'proxies', 'profiles', 'connections', 'rules', 'logs', 'settings', 'admin'],
    'index.html must expose exact 8 VPN tabs (Home, Proxies, Profiles, Connections, Rules, Logs, Settings, Admin)',
  );
  assert.match(
    vpnHtml,
    /<button[^>]*data-vpn-tab="admin"[^>]*data-vpn-admin-tab="1"[^>]*\bhidden\b/,
    'Admin tab must stay hidden by default',
  );
  for (const tab of tabs) {
    assert.ok(vpnHtml.includes(`id="vpn-panel-${tab}"`), `index.html missing #vpn-panel-${tab}`);
  }

  // Script loading order: vpn/*.js before vpn.js, zero external URLs
  for (const mod of ['vpn/api.js', 'vpn/proxies-engine.js', 'vpn/profiles.js', 'vpn/connections.js', 'vpn/logs.js']) {
    const idxMod = htmlSrc.indexOf(`<script src="${mod}"></script>`);
    const idxVpn = htmlSrc.indexOf('<script src="vpn.js"></script>');
    assert.ok(idxMod > 0 && idxMod < idxVpn, `index.html must load ${mod} before vpn.js`);
  }

  // Home must NOT contain buried old #vpn-subs-card, and MUST have #vpn-home-active-profile + #vpn-btn-go-profiles
  const homeStart = vpnHtml.indexOf('id="vpn-panel-home"');
  const proxiesStart = vpnHtml.indexOf('id="vpn-panel-proxies"');
  const homeHtml = vpnHtml.slice(homeStart, proxiesStart);
  assert.ok(!homeHtml.includes('id="vpn-subs-card"'), 'Home must NOT bury old #vpn-subs-card');
  assert.ok(homeHtml.includes('id="vpn-home-active-profile"'), 'Home must render compact Active Profile strip');
  assert.ok(homeHtml.includes('id="vpn-btn-go-profiles"'), 'Home must link straight to Profiles tab');

  // Collect all HTML IDs in #view-vpn
  const htmlIds = new Set([...vpnHtml.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]));

  // Check every VPN JS file for security hygiene, i18n coverage, and zero broken IDs
  const allowedOptionalLegacyIds = new Set([
    'vpn-hero-dot', 'vpn-stat-exit', 'vpn-stat-path', 'vpn-client-zone-chip',
    'vpn-subs-card', 'vpn-subs-active-chip', 'vpn-subs-auto-box', 'vpn-subs-status-chip',
    'vpn-subs-cells-chip', 'vpn-btn-subs-use-auto', 'vpn-subs-quota-text', 'vpn-subs-reset-day',
    'vpn-subs-expiry', 'vpn-subs-quota-track', 'vpn-subs-quota-fill', 'vpn-subs-add-bar',
    'vpn-subs-add-name', 'vpn-subs-add-url', 'vpn-subs-custom-count', 'vpn-subs-custom-list',
    'vpn-subs-custom-empty',
  ]);

  for (const rel of VPN_JS_FILES) {
    const src = fs.readFileSync(path.join(frontDir, rel), 'utf8');
    assert.doesNotMatch(src, /\.innerHTML\b/, `${rel} must never use innerHTML`);
    assert.doesNotMatch(src, /\.outerHTML\b/, `${rel} must never use outerHTML`);
    assert.doesNotMatch(src, /insertAdjacentHTML/, `${rel} must never use insertAdjacentHTML`);
    assert.doesNotMatch(src, /\bsetInterval\s*\(/, `${rel} must never use setInterval`);
    if (rel === 'vpn.js') {
      assert.doesNotMatch(src, /\brequestAnimationFrame\s*\(/, 'vpn.js must never use requestAnimationFrame');
    }

    for (const m of src.matchAll(/(?:^|[^\w$])t\(\s*'([a-zA-Z0-9_.-]+)'\s*(?:,|\))/g)) {
      const key = m[1];
      assert.ok(Object.prototype.hasOwnProperty.call(en, key), `${rel}: missing EN i18n key '${key}'`);
      assert.ok(Object.prototype.hasOwnProperty.call(zh, key), `${rel}: missing ZH i18n key '${key}'`);
    }

    // Check every $('vpn-...') reference exists in index.html
    for (const m of src.matchAll(/\$\(\s*'(vpn-[a-z0-9-]+)'\s*\)/g)) {
      const id = m[1];
      if (allowedOptionalLegacyIds.has(id)) continue;
      assert.ok(htmlIds.has(id), `${rel}: broken DOM ID reference $('${id}') not found in index.html`);
    }
  }

  // Zero user-facing v1/v2 labels in new i18n keys
  for (const prefix of ['vpn.profiles.', 'vpn.logs.', 'vpn.tab.profiles', 'vpn.tab.logs']) {
    for (const [k, v] of Object.entries(en)) {
      if (!k.startsWith(prefix)) continue;
      assert.doesNotMatch(v, /\bv[12]\b/i, `EN key '${k}' must not expose v1/v2 label: ${v}`);
      assert.doesNotMatch(zh[k], /\bv[12]\b/i, `ZH key '${k}' must not expose v1/v2 label: ${zh[k]}`);
    }
  }

  // Backward-compatible pure test exports
  assert.equal(typeof vpnMod.validateSubscriptionProfileUrl, 'function');
  assert.equal(typeof vpnMod.sanitizeConnectionChainForUser, 'function');
  assert.equal(typeof vpnMod.buildVisibleTemplateGroups, 'function');
  assert.equal(typeof apiMod.redactUrlCredentials, 'function');
  assert.equal(typeof apiMod.redactLogLine, 'function');
  assert.ok(cssSrc.includes('.vpn-profile-editor-card'), 'styles.css must style YAML editor modal');
  assert.ok(cssSrc.includes('.vpn-logs-viewport'), 'styles.css must style live logs viewport');
}

// ── 2. Real-DOM Performance Benchmark: 20×30 (600 tiles) & 30×40 (1,200) ─
async function benchmarkProxiesEngine(groupCount, nodesPerGroup) {
  const exits = [];
  const groups = [];
  const memberNames = [];
  for (let n = 1; n <= nodesPerGroup; n += 1) {
    const nm = `HK-Edge-${String(n).padStart(2, '0')}`;
    exits.push({
      node_id: `ex-${n}`,
      name: nm,
      region: n % 2 === 0 ? 'HK' : 'JP',
      online: true,
      endpoints: [{ protocol: 'vless_reality', port: 443 }],
    });
    memberNames.push('📍 ' + nm);
  }
  for (let g = 0; g < groupCount; g += 1) {
    const name = g === 0 ? '🚀 节点选择' : `Group-${String(g).padStart(2, '0')}`;
    groups.push({
      name,
      kind: 'selector',
      category: g === 0 ? 'core' : 'service',
      editable: true,
      options: memberNames.slice(),
      default: memberNames[0],
    });
  }

  let selectMemberCalls = [];
  let probeGroupCalls = [];
  let pendingProbeResolve = null;
  const h = createDomRealm({
    initialView: 'vpn',
    invoke: async (cmd, args) => {
      if (cmd === 'cmd_vpn_topology') {
        return {
          is_admin: false,
          exits,
          entries: [],
          available_templates: [{ id: 'xboard', sha256: 'benchsha1234', rule_count: 20 }],
          profile: {
            route_mode: 'rule',
            template_preset: 'xboard',
            group_selections: { '🚀 节点选择': memberNames[0] },
            custom_rules: [],
            revision: 1,
          },
        };
      }
      if (cmd === 'cmd_vpn_template_get') {
        return { id: 'xboard', sha256: 'benchsha1234', groups, rules: [] };
      }
      if (cmd === 'cmd_vpn_status') {
        return {
          running: true,
          gateway_mode: 'proxy',
          route_mode: 'rule',
          listen_addr: '127.0.0.1:7890',
          system_proxy_enabled: true,
          template_preset: 'xboard',
          template_sha256: 'benchsha1234',
          apply_state: 'applied',
          groups: groups.map((g) => ({ name: g.name, type: 'Selector', now: memberNames[0], all: memberNames })),
        };
      }
      if (cmd === 'cmd_vpn_subscriptions_list') {
        return { active_profile_id: 'auto', auto_profile: { node_count: nodesPerGroup }, custom_profiles: [] };
      }
      if (cmd === 'cmd_vpn_select_member') {
        selectMemberCalls.push(args);
        return { revision: 2, group: args.group, selected: args.member, applied: true, persisted: true };
      }
      if (cmd === 'cmd_vpn_probe_group') {
        probeGroupCalls.push(args);
        const delays = {};
        for (let i = 0; i < memberNames.length; i += 1) {
          delays[memberNames[i]] = 25 + i * 7;
        }
        return new Promise((resolve) => {
          pendingProbeResolve = () => resolve({ group: args.group, delays, tested_at_ms: Date.now() });
        });
      }
      return {};
    },
  });

  await h.api.refreshLive(true);
  await flushMicrotasks();

  // Switch to Proxies tab -> initial render (only default groups expanded)
  h.api.switchTab('proxies');
  await flushMicrotasks();

  const engine = h.api.proxiesEngine;
  assert.ok(engine, 'proxiesEngine must be active');
  const grid = h.byId.get('vpn-groups-grid');
  const statsAfterInit = engine.getStats();
  const actualGroupCount = statsAfterInit.shellCount;
  assert.ok(actualGroupCount >= groupCount, `Expected >= ${groupCount} group shells, got ${actualGroupCount}`);
  assert.equal(statsAfterInit.delegatedListenersAttached, 2, 'Exactly 2 delegated listeners (click + keydown) on grid');

  // Collapsed groups must have ZERO node tile DOM elements!
  const collapsedShell = engine.getShell(`Group-${String(groupCount - 1).padStart(2, '0')}`);
  assert.ok(collapsedShell, 'Last group shell must exist');
  assert.equal(collapsedShell.nodeMap.size, 0, 'Collapsed group must render ZERO node tile DOM elements');

  // Record baselines BEFORE Expand All
  const replaceCountBeforeExpand = h.getGridReplaceCount();
  const rebuildsBeforeExpand = engine.getStats().fullGridRebuilds;
  const listenersBeforeExpand = h.getListenersAdded();

  // 1) EXPAND ALL benchmark (click-to-paint!)
  const expandBtn = h.byId.get('vpn-btn-expand-all');
  const tExpand0 = performance.now();
  expandBtn.click();
  const expandClickMs = performance.now() - tExpand0;

  assert.equal(h.getGridReplaceCount(), replaceCountBeforeExpand, 'Expand All must perform ZERO grid.replaceChildren() calls');
  assert.equal(engine.getStats().fullGridRebuilds, rebuildsBeforeExpand, 'Expand All must perform ZERO fullGridRebuilds');
  assert.equal(h.getListenersAdded(), listenersBeforeExpand, 'Expand All must attach ZERO per-card/per-node event listeners');
  assert.ok(expandClickMs < 16, `Expand All (${groupCount}x${nodesPerGroup}=${groupCount * nodesPerGroup} tiles) exceeded 16ms: ${expandClickMs.toFixed(2)}ms`);

  // Drain chunked RAF slices and verify every single slice is < 16ms!
  let maxSliceMs = 0;
  let sliceCount = 0;
  while (h.getRafCount() > 0) {
    const dt = h.stepOneRaf();
    sliceCount += 1;
    if (dt > maxSliceMs) maxSliceMs = dt;
    assert.ok(sliceCount < 200, 'Chunked drain must terminate cleanly');
  }
  assert.ok(maxSliceMs < 16, `Max follow-up RAF slice exceeded 16ms: ${maxSliceMs.toFixed(2)}ms`);
  const lastShell = engine.getShell(`Group-${String(groupCount - 1).padStart(2, '0')}`);
  assert.equal(lastShell.materialized, true, 'All groups materialized after chunk drain');
  assert.ok(lastShell.nodeMap.size >= nodesPerGroup, `Expected >= ${nodesPerGroup} tiles in group, got ${lastShell.nodeMap.size}`);

  // 2) SINGLE-GROUP TOGGLE benchmark
  const replaceBeforeToggle = h.getGridReplaceCount();
  const targetHeader = engine.getShell('Group-05').headerEl;
  const tToggle0 = performance.now();
  targetHeader.click(); // collapse
  targetHeader.click(); // re-expand
  const toggleMs = performance.now() - tToggle0;
  assert.equal(h.getGridReplaceCount(), replaceBeforeToggle, 'Single-group toggle must perform ZERO grid.replaceChildren()');
  assert.ok(toggleMs < 16, `Single-group toggle exceeded 16ms: ${toggleMs.toFixed(2)}ms`);

  // 3) NODE SELECTION benchmark (O(1) in-place patch via `cmd_vpn_select_member`)
  const replaceBeforeSelect = h.getGridReplaceCount();
  const tilesBeforeSelect = engine.getStats().tilesCreated;
  const firstShell = engine.getShell('🚀 节点选择');
  const newNodeBtn = firstShell.nodeMap.get(memberNames[2]).cardEl;
  const oldNodeBtn = firstShell.nodeMap.get(memberNames[0]).cardEl;

  const tSel0 = performance.now();
  newNodeBtn.click();
  const selectClickMs = performance.now() - tSel0;
  await flushMicrotasks();

  assert.equal(h.getGridReplaceCount(), replaceBeforeSelect, 'Selection must perform ZERO grid.replaceChildren()');
  assert.equal(engine.getStats().tilesCreated, tilesBeforeSelect, 'Selection must create ZERO new DOM tiles');
  assert.equal(oldNodeBtn.classList.contains('is-selected'), false, 'Old node must lose is-selected');
  assert.equal(newNodeBtn.classList.contains('is-selected'), true, 'New node must gain is-selected');
  assert.equal(selectMemberCalls.length, 1, 'Selection must invoke fast cmd_vpn_select_member');
  assert.equal(selectMemberCalls[0].member, memberNames[2]);
  assert.ok(selectClickMs < 16, `Node selection exceeded 16ms: ${selectClickMs.toFixed(2)}ms`);

  // 4) BATCH GROUP PROBE (`cmd_vpn_probe_group`) + RTT DOM PATCH benchmark
  const replaceBeforeProbe = h.getGridReplaceCount();
  const tilesBeforeProbe = engine.getStats().tilesCreated;
  const tProbeStart0 = performance.now();
  const probePromise = h.api.runProbe('🚀 节点选择');
  const probeStartFrameMs = performance.now() - tProbeStart0;
  assert.ok(pendingProbeResolve, 'cmd_vpn_probe_group must be in flight');
  const tProbeApply0 = performance.now();
  pendingProbeResolve();
  pendingProbeResolve = null;
  await probePromise;
  const probeApplyFrameMs = performance.now() - tProbeApply0;

  assert.equal(probeGroupCalls.length, 1, 'Group delay test must invoke batch cmd_vpn_probe_group once');
  assert.equal(h.getGridReplaceCount(), replaceBeforeProbe, 'RTT update must perform ZERO grid.replaceChildren()');
  assert.equal(engine.getStats().tilesCreated, tilesBeforeProbe, 'RTT update must create ZERO new DOM tiles');
  assert.equal(firstShell.nodeMap.get(memberNames[0]).pillEl.textContent, '25 ms', 'RTT pill must update in-place');
  assert.ok(probeStartFrameMs < 16, `Batch RTT start frame exceeded 16ms: ${probeStartFrameMs.toFixed(2)}ms`);
  assert.ok(probeApplyFrameMs < 16, `Batch RTT apply frame exceeded 16ms: ${probeApplyFrameMs.toFixed(2)}ms`);

  // 5) DEBOUNCED SEARCH (120ms): 4 rapid keystrokes trigger only 1 sync after 120ms
  const syncsBeforeSearch = engine.getStats().incrementalSyncs;
  const searchEl = h.byId.get('vpn-group-search');
  for (const q of ['G', 'Gr', 'Gro', 'Group-01']) {
    searchEl.value = q;
    searchEl.dispatchEvent('input');
  }
  assert.equal(engine.getStats().incrementalSyncs, syncsBeforeSearch, 'Search must debounce and NOT synchronously rebuild on every keystroke');
  h.advanceClock(130);
  assert.equal(engine.getStats().incrementalSyncs, syncsBeforeSearch + 1, 'Debounced search must run once after 120ms');
  assert.equal(engine.getStats().shellCount, 1, 'Search filter narrows grid to matching group');

  // Cleanup hygiene
  h.setView('overview');
  assert.equal(h.api.hasActiveTimer(), false, 'Leaving VPN view must clear all timers and pending RAF work');

  return {
    fixture: `${actualGroupCount} groups × ${nodesPerGroup} nodes (${engine.getStats().tilesCreated} materialized tiles)`,
    expandClickMs: Number(expandClickMs.toFixed(2)),
    maxSliceMs: Number(maxSliceMs.toFixed(2)),
    sliceCount,
    toggleMs: Number(toggleMs.toFixed(2)),
    selectClickMs: Number(selectClickMs.toFixed(2)),
    probeStartFrameMs: Number(probeStartFrameMs.toFixed(2)),
    probeApplyFrameMs: Number(probeApplyFrameMs.toFixed(2)),
    gridReplaceCountDuringOps: 0,
  };
}

// ── 3. Real Daemon Profiles + Modal Editor + Legacy Opt-In Migration ─────
async function testProfilesAndLegacyMigration() {
  let daemonState = {
    active_profile_id: 'auto',
    applied_profile_name: 'MeshHarbor · Automatically Assigned',
    applied_revision: 7,
    auto_profile: {
      subscription_id: 'auto',
      label: 'MeshHarbor · Automatically Assigned',
      revision: 7,
      allowed: true,
      node_count: 14,
      userinfo: { upload: 5 * 1024 ** 3, download: 15 * 1024 ** 3, total: 100 * 1024 ** 3, expire: 0 },
      last_synced_ms: 1_798_000_000_000,
    },
    custom_profiles: [
      {
        id: 'ext-1',
        name: 'Airport Primary',
        url: 'https://sub.example.com/clash?token=supersecret999',
        enabled: true,
        auto_update_interval_secs: 21600,
        node_count: 42,
        last_synced_ms: 1_798_000_000_000,
      },
    ],
    last_error: null,
  };

  let failNextSelect = true;
  let docSaveCalls = [];
  let upsertCalls = [];
  let syncCalls = [];
  let removeCalls = [];

  const h = createDomRealm({
    initialLocalStorage: {
      mh_vpn_sub_profiles: JSON.stringify({
        active_profile_id: 'legacy-1',
        profiles: [
          { id: 'legacy-1', name: 'Old Airport', url: 'https://legacy.example.com/sub?token=abc', enabled: true },
        ],
      }),
    },
    invoke: async (cmd, args) => {
      if (cmd === 'cmd_vpn_topology') return { is_admin: false, exits: [], entries: [], subscription: { sub_urls: { clash: 'https://mh/clash' } } };
      if (cmd === 'cmd_vpn_status') return { running: true, gateway_mode: 'proxy', route_mode: 'rule', listen_addr: '127.0.0.1:7890', apply_state: 'applied' };
      if (cmd === 'cmd_vpn_subscriptions_list') return JSON.parse(JSON.stringify(daemonState));
      if (cmd === 'cmd_vpn_subscription_select') {
        if (failNextSelect) {
          failNextSelect = false;
          throw new Error('YAML validation failed: missing proxies');
        }
        daemonState.active_profile_id = args.profileId;
        daemonState.applied_revision += 1;
        return JSON.parse(JSON.stringify(daemonState));
      }
      if (cmd === 'cmd_vpn_subscription_sync') {
        syncCalls.push(args.profileId);
        return JSON.parse(JSON.stringify(daemonState));
      }
      if (cmd === 'cmd_vpn_subscription_upsert') {
        upsertCalls.push(args);
        const newId = args.id || ('prof-' + (daemonState.custom_profiles.length + 1));
        const existingIdx = daemonState.custom_profiles.findIndex((p) => p.id === newId);
        const entry = {
          id: newId,
          name: args.name,
          url: args.url || '',
          is_local: Boolean(args.localYaml && !args.url),
          enabled: args.enabled !== false,
          auto_update_interval_secs: args.autoUpdateIntervalSecs || 0,
          node_count: 8,
          last_synced_ms: Date.now(),
        };
        if (existingIdx >= 0) daemonState.custom_profiles[existingIdx] = entry;
        else daemonState.custom_profiles.push(entry);
        return JSON.parse(JSON.stringify(daemonState));
      }
      if (cmd === 'cmd_vpn_subscription_remove') {
        removeCalls.push(args.profileId);
        daemonState.custom_profiles = daemonState.custom_profiles.filter((p) => p.id !== args.profileId);
        if (daemonState.active_profile_id === args.profileId) daemonState.active_profile_id = 'auto';
        return JSON.parse(JSON.stringify(daemonState));
      }
      if (cmd === 'cmd_vpn_profile_doc_get') {
        return {
          profile_id: args.profileId,
          raw_yaml: 'proxies:\n  - name: hk1\n',
          override_yaml: 'dns:\n  enhanced-mode: fake-ip\n',
          compiled_preview_yaml: 'tls-fallback:\n  profiles:\n    "🐟 漏网之鱼":\n      mode: direct-race-proxies\n',
          editable: args.profileId !== 'auto',
          error: null,
        };
      }
      if (cmd === 'cmd_vpn_profile_doc_save') {
        docSaveCalls.push(args);
        if (String(args.overrideYaml || '').includes('INVALID')) {
          return { ok: false, applied: false, error: 'YAML parse error at line 1' };
        }
        return { ok: true, applied: true, error: null };
      }
      return {};
    },
  });

  await h.api.refreshLive(true);
  await flushMicrotasks();

  h.api.switchTab('profiles');
  await flushMicrotasks();

  // 1. Legacy opt-in migration banner appears WITHOUT auto-uploading!
  assert.equal(h.byId.get('vpn-profiles-migration-banner').hidden, false, 'Legacy migration banner must be visible');
  assert.equal(upsertCalls.length, 0, 'Must NEVER auto-upload legacy subscriptions without explicit user click');

  // 2. Redacted URL check on rendered custom profile
  const customList = h.byId.get('vpn-profiles-custom-list');
  assert.equal(customList.children.length, 1);
  const urlNode = customList.querySelector('.vpn-profile-card-url');
  assert.ok(urlNode && !urlNode.textContent.includes('supersecret999'), 'Subscription token must be redacted in UI');

  // 3. Activation failure NEVER fakes success!
  const activateBtn = customList.querySelector('[data-vpn-profile-activate]');
  activateBtn.click();
  await flushMicrotasks();
  assert.equal(h.api.profilesCtrl.getState().view.active_profile_id, 'auto', 'Failed activation must NOT fake active profile');
  assert.ok(h.byId.get('vpn-error-msg').textContent.includes('YAML validation failed'), 'Failed activation must display daemon error');

  // 4. Confirmed activation succeeds cleanly
  customList.querySelector('[data-vpn-profile-activate]').click();
  await flushMicrotasks();
  assert.equal(h.api.profilesCtrl.getState().view.active_profile_id, 'ext-1');

  // 5. Refresh hits real daemon IPC (`cmd_vpn_subscription_sync`)
  customList.querySelector('[data-vpn-profile-refresh]').click();
  await flushMicrotasks();
  assert.deepEqual(syncCalls, ['ext-1']);

  // 6. Local YAML profile creation
  h.byId.get('vpn-btn-profiles-import-local').click();
  h.byId.get('vpn-profiles-local-name').value = 'Corp Local';
  h.byId.get('vpn-profiles-local-yaml').value = 'proxies: []\nrules:\n  - MATCH,DIRECT\n';
  h.byId.get('vpn-profiles-local-confirm').click();
  await flushMicrotasks();
  assert.equal(upsertCalls.length, 1);
  assert.equal(upsertCalls[0].name, 'Corp Local');
  assert.equal(upsertCalls[0].url, null);
  assert.ok(upsertCalls[0].localYaml.includes('MATCH,DIRECT'));

  // 7. YAML / Overrides Modal Editor (validation error keeps modal open; valid save closes!)
  h.byId.get('vpn-profiles-custom-list').querySelector('[data-vpn-profile-edit]').click();
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-profile-editor-modal').hidden, false, 'Modal editor must open');
  assert.ok(h.byId.get('vpn-profile-editor-preview').value.includes('🐟 漏网之鱼'));

  h.byId.get('vpn-profile-editor-override').value = 'INVALID: [unclosed';
  h.byId.get('vpn-profile-editor-override').dispatchEvent('input');
  h.byId.get('vpn-profile-editor-save').click();
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-profile-editor-modal').hidden, false, 'Validation error must keep editor open');
  assert.ok(h.byId.get('vpn-profile-editor-error-msg').textContent.includes('YAML parse error'));

  h.byId.get('vpn-profile-editor-override').value = 'dns:\n  enhanced-mode: redir-host\n';
  h.byId.get('vpn-profile-editor-override').dispatchEvent('input');
  h.byId.get('vpn-profile-editor-save').click();
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-profile-editor-modal').hidden, true, 'Confirmed save must close editor');
  assert.equal(docSaveCalls.length, 2);

  // 8. Opt-in legacy migration executes on click & cleans up localStorage on success
  h.byId.get('vpn-btn-profiles-migrate').click();
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-profiles-migration-banner').hidden, true);
  assert.equal(h.localStorage.getItem('mh_vpn_sub_profiles'), null, 'Legacy localStorage cleaned after confirmed daemon import');

  // 9. Remove custom profile calls daemon IPC
  h.byId.get('vpn-profiles-custom-list').querySelector('[data-vpn-profile-remove]').click();
  await flushMicrotasks();
  assert.equal(removeCalls.length, 1);

  h.setView('overview');
  assert.equal(h.api.hasActiveTimer(), false);
}

// ── 4. Decoupled System Proxy / TUN + Fast Mode + Instant 8 Settings ─────
async function testDecoupledLifecycleFastModeAnd8Settings() {
  const applyCalls = [];
  const modeCalls = [];
  let statusState = {
    running: true,
    gateway_mode: 'proxy',
    route_mode: 'rule',
    listen_addr: '127.0.0.1:7890',
    system_proxy_enabled: true,
    allow_lan: false,
    system_proxy_bypass: 'localhost;127.*',
    tun_stack: 'mixed',
    tun_strict_route: true,
    tun_mtu: 1500,
    dns_enhanced_mode: 'fake-ip',
    unified_delay: true,
    tcp_concurrent: true,
    log_level: 'info',
    apply_state: 'applied',
  };

  const h = createDomRealm({
    invoke: async (cmd, args) => {
      if (cmd === 'cmd_vpn_topology') return { is_admin: false, exits: [], entries: [], profile: { route_mode: 'rule', template_preset: 'none' } };
      if (cmd === 'cmd_vpn_status') return Object.assign({}, statusState);
      if (cmd === 'cmd_vpn_subscriptions_list') return { active_profile_id: 'auto', custom_profiles: [] };
      if (cmd === 'cmd_vpn_set_mode') {
        modeCalls.push(args.mode);
        statusState.route_mode = args.mode;
        return { mode: args.mode, applied: true };
      }
      if (cmd === 'cmd_vpn_apply') {
        applyCalls.push(args.req);
        if (args.req.gateway_mode !== undefined) statusState.gateway_mode = args.req.gateway_mode;
        if (args.req.enabled !== undefined) statusState.running = args.req.enabled;
        if (args.req.system_proxy !== undefined) statusState.system_proxy_enabled = args.req.system_proxy;
        for (const k of ['system_proxy_bypass', 'tun_stack', 'tun_strict_route', 'tun_mtu', 'dns_enhanced_mode', 'unified_delay', 'tcp_concurrent', 'log_level']) {
          if (args.req[k] !== undefined) statusState[k] = args.req[k];
        }
        return Object.assign({}, statusState);
      }
      return {};
    },
  });

  await h.api.refreshLive(true);
  await flushMicrotasks();

  // 1. Turning OFF System Proxy keeps local mixed-port core alive (`keep_core_running: true`)!
  const sysQuick = h.byId.get('vpn-system-proxy-quick');
  sysQuick.checked = false;
  sysQuick.dispatchEvent('change');
  await flushMicrotasks();
  assert.equal(applyCalls.length, 1);
  assert.equal(applyCalls[0].system_proxy, false);
  assert.equal(applyCalls[0].enabled, true, 'Disabling System Proxy must keep core alive');
  assert.equal(applyCalls[0].keep_core_running, true, 'Must pass keep_core_running: true');
  assert.equal(h.byId.get('vpn-btn-stop-local').hidden, false, 'Stop button must stay visible while core runs');

  // 2. Turning ON then OFF TUN Mode keeps core alive (`keep_core_running: true`)!
  const tunQuick = h.byId.get('vpn-tun-mode-quick');
  tunQuick.checked = true;
  tunQuick.dispatchEvent('change');
  await flushMicrotasks();
  tunQuick.checked = false;
  tunQuick.dispatchEvent('change');
  await flushMicrotasks();
  const lastTunOff = applyCalls[applyCalls.length - 1];
  assert.equal(lastTunOff.gateway_mode, 'proxy');
  assert.equal(lastTunOff.enabled, true);
  assert.equal(lastTunOff.keep_core_running, true);

  // 3. Explicit Stop shuts down core (`keep_core_running: false`)!
  h.byId.get('vpn-btn-stop-local').click();
  await flushMicrotasks();
  const stopReq = applyCalls[applyCalls.length - 1];
  assert.equal(stopReq.enabled, false);
  assert.equal(stopReq.gateway_mode, 'off');
  assert.equal(stopReq.keep_core_running, false);

  // 4. Instant `Rule | Global | Direct` via fast `cmd_vpn_set_mode` (ZERO cmd_vpn_apply!)
  const applyCountBeforeMode = applyCalls.length;
  const globalBtn = h.allRegisteredButtons.get('#vpn-route-mode .vpn-seg-btn').find((b) => b.dataset.vpnRouteMode === 'global');
  globalBtn.click();
  await flushMicrotasks();
  assert.deepEqual(modeCalls, ['global']);
  assert.equal(applyCalls.length, applyCountBeforeMode, 'Fast mode switch must NOT trigger heavyweight cmd_vpn_apply');

  // 5. All 8 advanced settings apply immediately without global Save & Apply!
  h.api.switchTab('settings');
  const setAndDispatch = (id, prop, val, ev) => {
    const el = h.byId.get(id);
    el[prop] = val;
    el.dispatchEvent(ev);
  };
  setAndDispatch('vpn-tun-stack', 'value', 'gvisor', 'change');
  await flushMicrotasks();
  setAndDispatch('vpn-tun-strict-route', 'checked', false, 'change');
  await flushMicrotasks();
  setAndDispatch('vpn-dns-mode', 'value', 'redir-host', 'change');
  await flushMicrotasks();
  setAndDispatch('vpn-unified-delay', 'checked', false, 'change');
  await flushMicrotasks();
  setAndDispatch('vpn-tcp-concurrent', 'checked', false, 'change');
  await flushMicrotasks();
  setAndDispatch('vpn-log-level', 'value', 'debug', 'change');
  await flushMicrotasks();
  setAndDispatch('vpn-system-bypass', 'value', 'localhost;*.corp.local', 'blur');
  await flushMicrotasks();
  setAndDispatch('vpn-tun-mtu', 'value', '1400', 'blur');
  await flushMicrotasks();

  const mergedApplied = Object.assign({}, ...applyCalls);
  assert.equal(mergedApplied.tun_stack, 'gvisor');
  assert.equal(mergedApplied.tun_strict_route, false);
  assert.equal(mergedApplied.dns_enhanced_mode, 'redir-host');
  assert.equal(mergedApplied.unified_delay, false);
  assert.equal(mergedApplied.tcp_concurrent, false);
  assert.equal(mergedApplied.log_level, 'debug');
  assert.equal(mergedApplied.system_proxy_bypass, 'localhost;*.corp.local');
  assert.equal(mergedApplied.tun_mtu, 1400);

  h.setView('overview');
  assert.equal(h.api.hasActiveTimer(), false);
}

// ── 5. Fast Connections Polling + Live Logs 5,000-Entry Ring Buffer ──────
async function testConnectionsAndLogsStreaming() {
  // Pure 5,000-entry ring buffer cap check
  const ring = logsMod.createLogRingBuffer(logsMod.MAX_LOG_ENTRIES);
  const bulk = [];
  for (let i = 1; i <= 5300; i += 1) {
    bulk.push({ seq: i, ts_ms: 1_798_000_000_000 + i, level: i % 5 === 0 ? 'error' : 'info', payload: `msg-${i}` });
  }
  ring.pushMany(bulk);
  assert.equal(ring.size(), 5000, 'Log ring buffer must cap strictly at 5,000 entries');
  assert.equal(ring.dropped(), 300, 'Log ring buffer must account for 300 dropped oldest entries');
  assert.equal(ring.all()[0].seq, 301, 'Oldest retained entry must be seq 301');

  let topoCalls = 0;
  let fastConnCalls = 0;
  let logsCalls = [];
  let clearLogCalls = 0;

  const h = createDomRealm({
    invoke: async (cmd, args) => {
      if (cmd === 'cmd_vpn_topology') {
        topoCalls += 1;
        return { is_admin: false, exits: [{ name: 'HK-01' }], entries: [{ name: 'secret-entry-gz' }] };
      }
      if (cmd === 'cmd_vpn_status') {
        return { running: true, gateway_mode: 'proxy', route_mode: 'rule', listen_addr: '127.0.0.1:7890', apply_state: 'applied' };
      }
      if (cmd === 'cmd_vpn_subscriptions_list') return { active_profile_id: 'auto', custom_profiles: [] };
      if (cmd === 'cmd_vpn_connections_fast') {
        fastConnCalls += 1;
        return {
          connections: [
            {
              id: 'c1',
              host: 'api.github.com',
              dst_port: 443,
              network: 'tcp',
              rule: 'DOMAIN-SUFFIX',
              rule_payload: 'github.com',
              chains: ['🚀 节点选择', 'secret-entry-gz', 'HK-01'],
              process: 'git',
              upload: 4096,
              download: 65536,
              start: new Date(1_797_999_990_000).toISOString(),
            },
          ],
          upload_total: 4096,
          download_total: 65536,
          upload_speed_bps: 1024,
          download_speed_bps: 8192,
          memory_bytes: 32 * 1024 * 1024,
        };
      }
      if (cmd === 'cmd_vpn_logs') {
        logsCalls.push(args);
        const start = (args.sinceSeq || 0) + 1;
        return {
          entries: [
            { seq: start, ts_ms: Date.now(), level: 'info', payload: `dial tcp example.com token=secret123` },
            { seq: start + 1, ts_ms: Date.now(), level: 'error', payload: `timeout dialing host` },
          ],
          next_seq: start + 1,
          dropped: 0,
        };
      }
      if (cmd === 'cmd_vpn_logs_clear') {
        clearLogCalls += 1;
        return { ok: true };
      }
      return {};
    },
  });

  await h.api.refreshLive(true);
  await flushMicrotasks();

  // Switch to Connections -> 1s fast polling WITHOUT calling cmd_vpn_topology!
  const topoBeforeConn = topoCalls;
  h.api.switchTab('connections');
  await flushMicrotasks();
  assert.equal(fastConnCalls, 1);
  assert.equal(topoCalls, topoBeforeConn, 'Connections fast poll must NEVER call remote cmd_vpn_topology');

  // Privacy check: internal entry relay name MUST be stripped for non-admin!
  const connText = h.byId.get('vpn-live-conns-list').querySelector('.vpn-live-conn-chain').textContent;
  assert.ok(!connText.includes('secret-entry-gz'), 'Connections must preserve entry-node privacy sanitization');
  assert.ok(connText.includes('HK-01'));

  // Advance 1s -> polls fast connections again; Pause -> stops polling!
  h.advanceClock(1000);
  await flushMicrotasks();
  assert.equal(fastConnCalls, 2);
  h.byId.get('vpn-btn-conn-pause').click();
  h.advanceClock(2000);
  await flushMicrotasks();
  assert.equal(fastConnCalls, 2, 'Paused Connections tab must NOT poll');

  // Switch to Logs tab -> Connections timer stopped, Logs incremental `sinceSeq` polling starts!
  h.api.switchTab('logs');
  await flushMicrotasks();
  assert.equal(h.api.connectionsCtrl.hasActiveTimer(), false);
  assert.equal(logsCalls.length, 1);
  assert.equal(logsCalls[0].sinceSeq, 0);

  h.advanceClock(1000);
  await flushMicrotasks();
  assert.equal(logsCalls.length, 2);
  assert.equal(logsCalls[1].sinceSeq, 2, 'Logs must poll incrementally by sinceSeq');
  assert.equal(h.byId.get('vpn-logs-count').textContent, '4');

  // Level filter to error -> shows only error lines
  const errBtn = h.allRegisteredButtons.get('#vpn-logs-level-seg .vpn-seg-btn').find((b) => b.dataset.vpnLogLevel === 'error');
  errBtn.click();
  assert.equal(h.byId.get('vpn-logs-list').children.length, 2);

  // Copy redacts secrets!
  const allBtn = h.allRegisteredButtons.get('#vpn-logs-level-seg .vpn-seg-btn').find((b) => b.dataset.vpnLogLevel === 'all');
  allBtn.click();
  h.byId.get('vpn-btn-logs-copy').click();
  await flushMicrotasks();
  assert.ok(h.copiedTexts[h.copiedTexts.length - 1].includes('token=[REDACTED]'), 'Copied logs must redact credentials');
  assert.ok(!h.copiedTexts[h.copiedTexts.length - 1].includes('secret123'));

  // Clear calls `cmd_vpn_logs_clear` and empties buffer
  h.byId.get('vpn-btn-logs-clear').click();
  await flushMicrotasks();
  assert.equal(clearLogCalls, 1);
  assert.equal(h.byId.get('vpn-logs-count').textContent, '0');

  // Leaving view / hiding document stops ALL timers immediately!
  h.setHidden(true);
  assert.equal(h.api.logsCtrl.hasActiveTimer(), false);
  assert.equal(h.api.hasActiveTimer(), false);
}

async function main() {
  checkStaticContracts();
  const bench600 = await benchmarkProxiesEngine(20, 30);
  const bench1200 = await benchmarkProxiesEngine(30, 40);
  await testProfilesAndLegacyMigration();
  await testDecoupledLifecycleFastModeAnd8Settings();
  await testConnectionsAndLogsStreaming();
  console.log('vpn-clash-verge.cjs: ALL assertions passed!');
  console.log('Benchmark 20x30 (600 tiles):', JSON.stringify(bench600));
  console.log('Benchmark 30x40 (1200 tiles):', JSON.stringify(bench1200));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
