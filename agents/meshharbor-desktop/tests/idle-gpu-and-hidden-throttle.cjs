// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//
// Regression test for desktop hidden-in-tray CPU/GPU burn:
//  1) No infinite non-composited box-shadow animation (`mh-breathe`) in desktop or web CSS,
//     and CSS pauses all animations under `html.mh-doc-hidden`.
//  2) Rust hides/shows the embedded WebView (ICoreWebView2Controller::SetIsVisible) alongside
//     OS window hide/show/startup/minimize so WebView2 flips document.visibilityState='hidden'.
//  3) Frontend background intervals (app.js, consent.js) do zero IPC while hidden and refresh
//     immediately when becoming visible again.
//  4) NetworkMap skips WebGL source updates while hidden/inactive and deduplicates unchanged
//     2s liveContext ticks so MapLibre does not re-tile/redraw the GPU on every poll.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const desktopDir = path.join(__dirname, '..');
const frontDir = path.join(desktopDir, 'src/front');
const repoRoot = path.join(desktopDir, '../..');

function makeFakeClock(startMs = 1_700_000_000_000) {
  let now = startMs;
  let nextId = 1;
  const timers = new Map();
  function setTimeoutFake(fn, delay) {
    const id = nextId++;
    timers.set(id, { id, fn, at: now + Math.max(0, Number(delay) || 0), interval: null });
    return id;
  }
  function setIntervalFake(fn, delay) {
    const id = nextId++;
    const step = Math.max(1, Number(delay) || 1);
    timers.set(id, { id, fn, at: now + step, interval: step });
    return id;
  }
  function clearTimerFake(id) {
    timers.delete(id);
  }
  function advance(ms) {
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
      if (earliest.interval != null) {
        earliest.at = now + earliest.interval;
      } else {
        timers.delete(earliest.id);
      }
      earliest.fn();
    }
    now = target;
  }
  return {
    now: () => now,
    setTimeout: setTimeoutFake,
    clearTimeout: clearTimerFake,
    setInterval: setIntervalFake,
    clearInterval: clearTimerFake,
    advance,
  };
}

async function flushMicrotasks(n = 12) {
  for (let i = 0; i < n; i++) await Promise.resolve();
}

function checkCssAndRustContracts() {
  const desktopCss = fs.readFileSync(path.join(frontDir, 'styles.css'), 'utf8');
  assert.doesNotMatch(desktopCss, /@keyframes\s+mh-breathe/, 'styles.css must not define infinite box-shadow mh-breathe');
  assert.doesNotMatch(desktopCss, /animation:\s*mh-breathe/, 'styles.css must not animate .dot-on with mh-breathe');
  assert.match(desktopCss, /html\.mh-doc-hidden\s+\*[\s\S]*animation-play-state:\s*paused/, 'styles.css must pause animations when document is hidden');

  const webCss = fs.readFileSync(path.join(repoRoot, 'ui/src/styles/theme.css'), 'utf8');
  assert.doesNotMatch(webCss, /@keyframes\s+mh-breathe/, 'web theme.css must not define infinite box-shadow mh-breathe');
  assert.doesNotMatch(webCss, /animation:\s*mh-breathe/, 'web theme.css must not animate online dots with mh-breathe');

  const mainRs = fs.readFileSync(path.join(desktopDir, 'src/main.rs'), 'utf8');
  assert.match(mainRs, /pub\(crate\)\s+fn\s+hide_webview_window/, 'main.rs must define hide_webview_window');
  assert.match(mainRs, /pub\(crate\)\s+fn\s+show_webview_window/, 'main.rs must define show_webview_window');
  assert.match(mainRs, /AsRef::<tauri::Webview>::as_ref\(&window\)\.hide\(\)/, 'main.rs setup must hide webview on hidden tray startup');
  assert.match(mainRs, /for\s+wv\s+in\s+window\.webviews\(\)/, 'main.rs CloseRequested/minimize must hide attached webviews');
  assert.match(mainRs, /HIDDEN_WEBVIEW_LABELS/, 'main.rs must track per-window hidden webviews across all windows');
  assert.match(mainRs, /SetMemoryUsageTargetLevel/, 'main.rs must set WebView2 low-memory target on hide');
  assert.match(mainRs, /TrySuspend/, 'main.rs must suspend hidden WebView2 after grace period');
  assert.match(mainRs, /FindFirstChangeNotificationW/, 'main.rs must use event-driven OS directory watch for Windows exit sentinels');
  assert.match(mainRs, /consent_watch_wake\(\)\.notified\(\)\.await/, 'main.rs consent_watch_loop must park on Notify when gated off');

  const panelsRs = fs.readFileSync(path.join(desktopDir, 'src/panels.rs'), 'utf8');
  assert.match(panelsRs, /crate::hide_webview_window\(&w\)/, 'panels::hide must hide webview too');
  assert.match(panelsRs, /crate::hide_webview_window\(&win\)/, 'panels reveal_watch hide must hide webview too');
  assert.match(panelsRs, /crate::show_embedded_webview\(win\)/, 'panels::present must reveal embedded webview');
  assert.match(panelsRs, /Condvar/, 'panels.rs reveal_watch must park on Condvar when banner is inactive');
  assert.doesNotMatch(panelsRs, /std::thread::sleep\(TICK\)/, 'panels.rs reveal_watch must not spin with unconditional 120ms sleep');

  const commandsRs = fs.readFileSync(path.join(desktopDir, 'src/commands.rs'), 'utf8');
  assert.match(commandsRs, /SERVICE_PROBE_CACHE/, 'commands.rs must cache service-state probes');
  assert.match(commandsRs, /SERVER_ORIGIN_CACHE/, 'commands.rs must cache server_origin lookups');
  assert.match(commandsRs, /service_kind_from_node_status/, 'commands.rs must derive service flavor from live LocalAPI NodeStatus');

  const pmtilesRs = fs.readFileSync(path.join(desktopDir, 'src/pmtiles_proxy.rs'), 'utf8');
  assert.match(pmtilesRs, /cached_server_origin\(\)/, 'pmtiles_proxy.rs must read cached server_origin per tile range');

  const trayRs = fs.readFileSync(path.join(desktopDir, 'src/tray.rs'), 'utf8');
  assert.match(trayRs, /localapi_pool::with_client/, 'tray.rs watchers must reuse pooled persistent LocalAPI connections');

  const gpuJs = fs.readFileSync(path.join(frontDir, 'gpu.js'), 'utf8');
  assert.match(gpuJs, /if\s*\(document\.hidden\)\s*\{\s*clearTimer\(\);\s*stopTickTimer\(\);/, 'gpu.js must stop tickTimer when document is hidden');

  const recJs = fs.readFileSync(path.join(frontDir, 'recordings.js'), 'utf8');
  assert.doesNotMatch(recJs, /setInterval\(\s*tick\s*,\s*1000\s*\)/, 'recordings.js must not arm an unconditional global 1s interval at boot');

  const accountWinRs = fs.readFileSync(path.join(desktopDir, 'src/account_window.rs'), 'utf8');
  assert.match(accountWinRs, /crate::show_webview_window\(&window\)/, 'account_window reuse must unminimize and reveal webview');
}

async function testHiddenPollingThrottle() {
  const clock = makeFakeClock();
  const docListeners = new Map();
  const classSet = new Set();
  const docEl = {
    classList: {
      toggle(name, force) {
        const on = force === undefined ? !classSet.has(name) : Boolean(force);
        if (on) classSet.add(name);
        else classSet.delete(name);
        return on;
      },
      contains: (name) => classSet.has(name),
    },
    dataset: {},
  };
  const doc = {
    hidden: true,
    visibilityState: 'hidden',
    documentElement: docEl,
    body: { dataset: {}, classList: docEl.classList },
    getElementById: () => null,
    querySelectorAll: () => [],
    querySelector: () => null,
    addEventListener(ev, fn) {
      (docListeners.get(ev) || docListeners.set(ev, []).get(ev)).push(fn);
    },
    dispatchEvent(ev) {
      if (ev && ev.type) this.dispatch(ev.type, ev);
    },
    dispatch(ev, detail) {
      for (const fn of docListeners.get(ev) || []) fn(detail || {});
    },
  };

  const calls = [];
  const realm = {
    document: doc,
    console,
    CustomEvent: class CustomEvent { constructor(type, init) { this.type = type; this.detail = init && init.detail; } },
    Event: class Event { constructor(type) { this.type = type; } },
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
    setInterval: clock.setInterval,
    clearInterval: clock.clearInterval,
    window: {
      location: { hash: '#/overview' },
      addEventListener() {},
      matchMedia: () => ({ matches: false, addEventListener() {} }),
      __TAURI__: {
        core: {
          invoke: async (cmd) => {
            calls.push(cmd);
            if (cmd === 'cmd_account_state') {
              return {
                signed_in: true,
                invited_only: false,
                state: 'signed_in',
                auth_epoch: 1,
                status: { enrolled: true, personal_enrolled: true, daemon_running: true, connected: true },
              };
            }
            if (cmd === 'cmd_status') {
              return { enrolled: true, personal_enrolled: true, daemon_running: true, connected: true };
            }
            if (cmd === 'cmd_device_view') {
              return { available: true, status: { connected: true }, peers: [], orgs: [] };
            }
            if (cmd === 'cmd_get_pending_consents') return [];
            if (cmd === 'cmd_ui_appearance_get') return 'system';
            return {};
          },
        },
        event: { listen: async () => () => {} },
      },
    },
  };
  realm.window.document = doc;
  realm.globalThis = realm;

  const ctx = vm.createContext(realm);
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'app.js'), 'utf8'), ctx);
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'consent.js'), 'utf8'), ctx);

  doc.dispatch('DOMContentLoaded');
  await flushMicrotasks(20);
  // Let any one-shot startup timeout finish, then verify 60s of hidden idle runs ZERO polls.
  clock.advance(500);
  await flushMicrotasks(20);

  // Hidden on boot: mh-doc-hidden is active, and 60s of hidden idle triggers ZERO interval polls!
  assert.equal(classSet.has('mh-doc-hidden'), true, 'html.mh-doc-hidden must be set while hidden');
  const bootCallCount = calls.length;
  clock.advance(60_000);
  await flushMicrotasks(20);
  assert.equal(calls.length, bootCallCount, 'Hidden tray window must not poll cmd_status/cmd_device_view/cmd_get_pending_consents');

  // Un-hiding immediately clears mh-doc-hidden and triggers fresh polls!
  doc.hidden = false;
  doc.visibilityState = 'visible';
  doc.dispatch('visibilitychange');
  await flushMicrotasks();
  assert.equal(classSet.has('mh-doc-hidden'), false, 'html.mh-doc-hidden must clear when visible');
  const afterShow = calls.slice(bootCallCount);
  assert.ok(afterShow.includes('cmd_status'), 'visibilitychange->visible must refresh cmd_status');
  assert.ok(afterShow.includes('cmd_device_view'), 'visibilitychange->visible must refresh cmd_device_view');
  assert.ok(afterShow.includes('cmd_get_pending_consents'), 'visibilitychange->visible must poll consents');
}

async function testNetworkMapDedupeAndHiddenSkip() {
  let markerSetDataCount = 0;
  let linkSetDataCount = 0;
  const docListeners = new Map();
  const doc = {
    hidden: false,
    visibilityState: 'visible',
    documentElement: { classList: { contains: () => false }, dataset: {} },
    body: { dataset: {} },
    createElement: (tag) => ({
      tagName: tag.toUpperCase(),
      width: 0,
      height: 0,
      style: {},
      classList: { toggle() {}, add() {}, remove() {} },
      setAttribute() {},
      appendChild() {},
      getContext: (kind) =>
        kind === 'webgl2'
          ? { getExtension: () => ({ loseContext() {} }) }
          : new Proxy(
              { getImageData: () => ({ width: 1, height: 1, data: new Uint8ClampedArray(4) }) },
              { get: (t, p) => (p in t ? t[p] : () => {}) },
            ),
    }),
    createElementNS: () => ({ setAttribute() {}, append() {}, appendChild() {}, style: {} }),
    addEventListener(ev, fn) {
      (docListeners.get(ev) || docListeners.set(ev, []).get(ev)).push(fn);
    },
    removeEventListener(ev, fn) {
      const arr = docListeners.get(ev);
      if (arr) {
        const i = arr.indexOf(fn);
        if (i >= 0) arr.splice(i, 1);
      }
    },
    dispatch(ev) {
      for (const fn of docListeners.get(ev) || []) fn({});
    },
  };

  let loadCb = null;
  let paintPropCalls = 0;
  let layoutPropCalls = 0;
  class MockMap {
    constructor() {
      this._imgs = new Set();
      this._sources = {
        'mh-markers': { setData: () => { markerSetDataCount += 1; } },
        'mh-links': { setData: () => { linkSetDataCount += 1; } },
      };
    }
    on(ev, fn) { if (ev === 'load') loadCb = fn; }
    getCanvas() { return { addEventListener() {}, style: {} }; }
    getSource(id) { return this._sources[id]; }
    isStyleLoaded() { return true; }
    getLayer() { return true; }
    setPaintProperty() { paintPropCalls += 1; }
    setLayoutProperty() { layoutPropCalls += 1; }
    hasImage(id) { return this._imgs.has(id); }
    addImage(id) { this._imgs.add(id); }
    getCenter() { return { lng: 114, lat: 22 }; }
    getZoom() { return 2; }
    jumpTo() {}
    resize() {}
    remove() {}
  }

  const realm = {
    document: doc,
    console,
    WebGL2RenderingContext: function WebGL2RenderingContext() {},
    setTimeout,
    clearTimeout,
    window: {
      devicePixelRatio: 1,
      matchMedia: () => ({ matches: false, addEventListener() {} }),
      MeshHarbor: {},
      maplibregl: { Map: MockMap, addProtocol() {}, setWorkerUrl() {} },
      pmtiles: { Protocol: class { constructor() { this.tile = () => {}; } add() {} }, PMTiles: class {} },
    },
  };
  realm.window.document = doc;
  realm.globalThis = realm;
  const ctx = vm.createContext(realm);
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'network-map.js'), 'utf8'), ctx);

  const stage = { clientWidth: 640, clientHeight: 400, classList: { toggle() {} }, hidden: false };
  const ctrl = realm.window.MeshHarbor.NetworkMap.create({
    stage,
    canvas: { addEventListener() {} },
    invoke: async () => ({}),
  });

  const rows = [
    { id: 'a1', name: 'host-a', presence: 'online', lat: 22.5, lon: 114.0, geo_level: 'city', is_self: true, overlay_node_id: 'n1' },
    { id: 'a2', name: 'host-b', presence: 'online', lat: 39.9, lon: 116.4, geo_level: 'city', is_self: false, overlay_node_id: 'n2' },
  ];
  const livePeers = [{ node_id: 'n2', agent_id: 'a2', online: true, connection: 'direct', rtt_ms: 35 }];
  const liveCtx = { selfConnected: true, peerFor: (r) => (r.id === 'a2' ? livePeers[0] : null) };

  ctrl.setDevices(rows);
  ctrl.setLiveContext(liveCtx, livePeers);
  ctrl.setActive(true);
  assert.ok(loadCb, 'MockMap load handler must register');
  // Theme and language changed before MapLibre 'load' completes must still apply on load!
  ctrl.setTheme('dark');
  ctrl.setLang('zh-CN');
  loadCb();
  assert.ok(paintPropCalls > 0, 'Theme changed before load must apply on load');
  assert.ok(layoutPropCalls > 0, 'Language changed before load must apply on load');

  assert.equal(markerSetDataCount, 1);
  assert.equal(linkSetDataCount, 1);

  // 10 identical 2s deviceView ticks AND 10 RTT-only jitter ticks -> ZERO redundant WebGL setData calls!
  for (let i = 0; i < 10; i++) {
    ctrl.setLiveContext(liveCtx, livePeers);
  }
  for (let i = 0; i < 10; i++) {
    const jitterPeers = [{ node_id: 'n2', agent_id: 'a2', online: true, connection: 'direct', rtt_ms: 20 + i }];
    ctrl.setLiveContext({ selfConnected: true, peerFor: (r) => (r.id === 'a2' ? jitterPeers[0] : null) }, jitterPeers);
  }
  assert.equal(markerSetDataCount, 1, 'Unchanged markers must not re-upload GeoJSON to MapLibre');
  assert.equal(linkSetDataCount, 1, 'RTT-only jitter must not re-upload link GeoJSON to MapLibre');

  // Topology changes while hidden -> ZERO setData calls while hidden; flushes once on visible!
  doc.hidden = true;
  doc.visibilityState = 'hidden';
  const updatedPeers = [{ node_id: 'n2', agent_id: 'a2', online: false, connection: 'offline', rtt_ms: null }];
  ctrl.setLiveContext({ selfConnected: true, peerFor: (r) => (r.id === 'a2' ? updatedPeers[0] : null) }, updatedPeers);
  assert.equal(markerSetDataCount, 1, 'Hidden document must defer marker setData');
  assert.equal(linkSetDataCount, 1, 'Hidden document must defer link setData');

  doc.hidden = false;
  doc.visibilityState = 'visible';
  doc.dispatch('visibilitychange');
  assert.equal(markerSetDataCount, 2, 'Becoming visible must flush deferred marker update');
  assert.equal(linkSetDataCount, 2, 'Becoming visible must flush deferred link update');

  ctrl.destroy();
}

async function main() {
  checkCssAndRustContracts();
  await testHiddenPollingThrottle();
  await testNetworkMapDedupeAndHiddenSkip();
  console.log('idle-gpu-and-hidden-throttle: ok');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
