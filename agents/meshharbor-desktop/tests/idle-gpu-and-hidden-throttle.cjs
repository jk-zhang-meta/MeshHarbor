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

  const tauriConf = JSON.parse(fs.readFileSync(path.join(desktopDir, 'tauri.conf.json'), 'utf8'));
  assert.deepEqual(tauriConf.app.windows, [], 'tauri.conf.json must declare empty windows[] for Tier 0 silent boot');

  const mainRs = fs.readFileSync(path.join(desktopDir, 'src/main.rs'), 'utf8');
  assert.match(mainRs, /mod\s+window_mgr;/, 'main.rs must wire window_mgr lifecycle coordinator');
  assert.match(mainRs, /pub\(crate\)\s+fn\s+hide_webview_window/, 'main.rs must define hide_webview_window');
  assert.match(mainRs, /pub\(crate\)\s+fn\s+show_webview_window/, 'main.rs must define show_webview_window');
  assert.match(mainRs, /window_mgr::is_main_window_hidden\(\)/, 'main.rs is_main_window_hidden must delegate atomically to window_mgr');
  assert.match(mainRs, /for\s+wv\s+in\s+window\.webviews\(\)/, 'main.rs CloseRequested/minimize must hide attached webviews');
  assert.match(mainRs, /HIDDEN_WEBVIEW_LABELS/, 'main.rs must track per-window hidden webviews across all windows');
  assert.match(mainRs, /SetMemoryUsageTargetLevel/, 'main.rs must set WebView2 low-memory target on hide');
  assert.doesNotMatch(mainRs, /TrySuspendCompletedHandler|\.TrySuspend\(/, 'main.rs must NOT call WebView2 TrySuspend (CodexDesign-3 P1)');
  assert.doesNotMatch(mainRs, /WEBVIEW_VIS_GEN/, 'main.rs must NOT keep legacy resettable WEBVIEW_VIS_GEN map');
  assert.match(mainRs, /RunEvent::ExitRequested\s*\{[\s\S]*!companion_hello::is_explicit_quit\(\)[\s\S]*api\.prevent_exit\(\)/, 'main.rs must prevent implicit exit on window destroy');
  assert.match(mainRs, /FindFirstChangeNotificationW/, 'main.rs must use event-driven OS directory watch for Windows exit sentinels');
  assert.match(mainRs, /consent_watch_wake\(\)\.notified\(\)\.await/, 'main.rs consent_watch_loop must park on Notify when gated off');
  assert.match(mainRs, /confirmed_presented/, 'main.rs consent_watch_loop must track confirmed_presented separately from pending');

  const companionHelloRs = fs.readFileSync(path.join(desktopDir, 'src/companion_hello.rs'), 'utf8');
  assert.match(companionHelloRs, /static\s+EXPLICIT_QUIT:\s*AtomicBool/, 'companion_hello.rs must centralize EXPLICIT_QUIT');

  const windowMgrRs = fs.readFileSync(path.join(desktopDir, 'src/window_mgr.rs'), 'utf8');
  assert.match(windowMgrRs, /MESHHARBOR_DESKTOP_MAIN_EVICT/, 'window_mgr.rs must honor MESHHARBOR_DESKTOP_MAIN_EVICT');
  assert.match(windowMgrRs, /DESTROY_COOLDOWN:\s*Duration\s*=\s*Duration::from_millis\(180\)/, 'window_mgr.rs must enforce >=150ms post-Destroyed cooldown');
  assert.match(windowMgrRs, /pub\s+enum\s+LeaseKind/, 'window_mgr.rs must define serialized LeaseKind');
  for (const kind of [
    'NativeDialog',
    'EditorDirty',
    'EditorSaving',
    'ExportActive',
    'LoginInteractive',
    'AccountTransition',
    'FirstRunInteractive',
    'ConsentFallback',
  ]) {
    assert.match(windowMgrRs, new RegExp(`\\b${kind}\\b`), `window_mgr.rs LeaseKind missing ${kind}`);
  }
  assert.match(windowMgrRs, /pub\s+async\s+fn\s+cmd_window_ready/, 'window_mgr.rs must expose cmd_window_ready');
  assert.match(windowMgrRs, /WebviewUrl::App\(url_str\.into\(\)\)/, 'window_mgr.rs must launch index.html#<route>');

  for (const rel of ['src/main.rs', 'src/tray.rs', 'src/panels.rs', 'src/commands.rs', 'src/editor.rs']) {
    const src = fs.readFileSync(path.join(desktopDir, rel), 'utf8');
    assert.doesNotMatch(
      src,
      /\.get_webview_window\(\s*"main"\s*\)/,
      `${rel} must route all "main" accesses through window_mgr instead of direct get_webview_window("main")`,
    );
  }

  const panelsRs = fs.readFileSync(path.join(desktopDir, 'src/panels.rs'), 'utf8');
  assert.match(panelsRs, /crate::hide_webview_window\(&w\)/, 'panels::hide must hide webview too');
  assert.match(panelsRs, /crate::hide_webview_window\(&win\)/, 'panels reveal_watch hide must hide webview too');
  assert.match(panelsRs, /crate::show_embedded_webview\(win\)/, 'panels::present must reveal embedded webview');
  assert.match(panelsRs, /Condvar/, 'panels.rs reveal_watch must park on Condvar when banner is inactive');
  assert.doesNotMatch(panelsRs, /std::thread::sleep\(TICK\)/, 'panels.rs reveal_watch must not spin with unconditional 120ms sleep');
  assert.match(panelsRs, /PANEL_EVICT_DELAY:\s*Duration\s*=\s*Duration::from_secs\(30\)/, 'panels.rs must evict idle panels 30s after logical end');
  assert.match(panelsRs, /OpenIntent::consent_fallback\(\)/, 'panels.rs must trigger cold-main consent fallback when panel creation fails');

  const webProxyRs = fs.readFileSync(path.join(desktopDir, 'src/web_proxy.rs'), 'utf8');
  assert.match(webProxyRs, /pub\s+fn\s+before_any_webview\(\)/, 'web_proxy.rs must preserve Windows before_any_webview');
  assert.match(webProxyRs, /pub\s+fn\s+apply_to_webview_window/, 'web_proxy.rs must decouple Linux WebKitGTK proxy init from eager main');

  const commandsRs = fs.readFileSync(path.join(desktopDir, 'src/commands.rs'), 'utf8');
  assert.match(commandsRs, /SERVICE_PROBE_CACHE/, 'commands.rs must cache service-state probes');
  assert.match(commandsRs, /SERVER_ORIGIN_CACHE/, 'commands.rs must cache server_origin lookups');
  assert.match(commandsRs, /service_kind_from_node_status/, 'commands.rs must derive service flavor from live LocalAPI NodeStatus');
  assert.match(commandsRs, /LeaseKind::NativeDialog/, 'commands.rs file pickers must hold RAII NativeDialog lease');

  const editorRs = fs.readFileSync(path.join(desktopDir, 'src/editor.rs'), 'utf8');
  assert.match(editorRs, /LeaseKind::NativeDialog/, 'editor.rs music picker must hold RAII NativeDialog lease');
  assert.match(editorRs, /LeaseKind::ExportActive/, 'editor.rs export engine must hold RAII ExportActive lease');

  const pmtilesRs = fs.readFileSync(path.join(desktopDir, 'src/pmtiles_proxy.rs'), 'utf8');
  assert.match(pmtilesRs, /cached_server_origin\(\)/, 'pmtiles_proxy.rs must read cached server_origin per tile range');

  const trayRs = fs.readFileSync(path.join(desktopDir, 'src/tray.rs'), 'utf8');
  assert.match(trayRs, /localapi_pool::with_client/, 'tray.rs watchers must reuse pooled persistent LocalAPI connections');
  assert.match(trayRs, /TASKBAR_DARK_CACHE/, 'tray.rs must cache Windows taskbar_dark() with 60s TTL');
  assert.match(trayRs, /const\s+MENU_INSERT_POS:\s*usize\s*=\s*7/, 'tray.rs must preserve GPU MENU_INSERT_POS = 7');
  assert.match(trayRs, /&sep,\s*&vpn_status,\s*&vpn_toggle,\s*&vpn_mode_sub,\s*&vpn_sysproxy,\s*&vpn_group_sub/, 'tray.rs must insert VPN block after sep');
  assert.equal((trayRs.match(/\.set_menu\(/g) || []).length, 1, 'tray.rs must NEVER call TrayIcon::set_menu() after install()');
  assert.match(trayRs, /tray_vpn_grp:/, 'tray.rs must use opaque generation-bound VPN group member menu IDs');
  assert.match(trayRs, /restore_vpn_checkmarks/, 'tray.rs must protect against native OS CheckMenuItem auto-toggle');

  const gpuJs = fs.readFileSync(path.join(frontDir, 'gpu.js'), 'utf8');
  assert.match(gpuJs, /if\s*\(document\.hidden\)\s*\{\s*clearTimer\(\);\s*stopTickTimer\(\);/, 'gpu.js must stop tickTimer when document is hidden');

  const recJs = fs.readFileSync(path.join(frontDir, 'recordings.js'), 'utf8');
  assert.doesNotMatch(recJs, /setInterval\(\s*tick\s*,\s*1000\s*\)/, 'recordings.js must not arm an unconditional global 1s interval at boot');

  const vpnJs = fs.readFileSync(path.join(frontDir, 'vpn.js'), 'utf8');
  assert.doesNotMatch(vpnJs, /\brequestAnimationFrame\s*\(/, 'vpn.js Home sparkline must NEVER run a requestAnimationFrame loop');
  assert.doesNotMatch(vpnJs, /\bsetInterval\s*\(/, 'vpn.js Home sparkline must NEVER arm a setInterval loop');
  assert.match(vpnJs, /if\s*\(\s*!document\.hidden\s*&&\s*currentView\(\)\s*===\s*'vpn'\s*&&\s*st\.tab\s*===\s*'home'\s*\)/, 'vpn.js must only sample sparkline while visible on Home');
  assert.match(vpnJs, /clearCopyFeedbackTimer\(\)/, 'vpn.js must clear copy feedback timer on hide/leave/reset');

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

async function testOnboardingAndSettingsHiddenTimerCleanup() {
  // 1) settings.js: logTimer suspends on visibilitychange->hidden WITHOUT clearing
  //    #log-follow.checked, and resumes automatically on visibilitychange->visible.
  {
    const clock = makeFakeClock();
    const docListeners = new Map();
    const elListeners = new Map();
    const makeEl = (id) => ({
      id,
      value: 'agent',
      checked: false,
      hidden: false,
      textContent: '',
      scrollHeight: 100,
      scrollTop: 0,
      clientHeight: 100,
      dataset: {},
      classList: { toggle() {}, add() {}, remove() {} },
      setAttribute() {},
      replaceChildren() {},
      querySelectorAll: () => [],
      querySelector: () => null,
      addEventListener(ev, fn) {
        const key = id + ':' + ev;
        (elListeners.get(key) || elListeners.set(key, []).get(key)).push(fn);
      },
    });
    const elems = {
      'log-follow': makeEl('log-follow'),
      'log-source': makeEl('log-source'),
      'log-view': makeEl('log-view'),
      'log-filter': makeEl('log-filter'),
      'log-path': makeEl('log-path'),
    };
    const doc = {
      hidden: false,
      visibilityState: 'visible',
      documentElement: { dataset: {}, classList: { toggle() {} } },
      body: { dataset: {} },
      getElementById: (id) => elems[id] || null,
      querySelectorAll: () => [],
      querySelector: () => null,
      createElement: () => makeEl('dyn'),
      addEventListener(ev, fn) {
        (docListeners.get(ev) || docListeners.set(ev, []).get(ev)).push(fn);
      },
      dispatch(ev, detail) {
        for (const fn of docListeners.get(ev) || []) fn(detail || {});
      },
    };
    let tailCalls = 0;
    const realm = {
      document: doc,
      console,
      setTimeout: clock.setTimeout,
      clearTimeout: clock.clearTimeout,
      setInterval: clock.setInterval,
      clearInterval: clock.clearInterval,
      window: {
        MeshHarbor: {
          $: (id) => elems[id] || null,
          invoke: async (cmd) => {
            if (cmd === 'cmd_tail_log') {
              tailCalls += 1;
              return { path: '/tmp/agent.log', size: 10, content: 'line1' };
            }
            return {};
          },
          show() {},
          hide() {},
          setText() {},
          on() {},
          get: (k) => (k === 'authEpoch' ? 1 : k === 'status' ? { enrolled: true, personal_enrolled: true } : null),
          isPersonalSignedIn: () => true,
          currentView: () => 'settings',
          navigate() {},
          refreshStatus() {},
        },
      },
    };
    realm.window.document = doc;
    realm.globalThis = realm;
    const ctx = vm.createContext(realm);
    vm.runInContext(fs.readFileSync(path.join(frontDir, 'settings.js'), 'utf8'), ctx);
    doc.dispatch('DOMContentLoaded');
    await flushMicrotasks();

    // Enable log follow -> arms 3s timer.
    elems['log-follow'].checked = true;
    for (const fn of elListeners.get('log-follow:change') || []) fn({ target: elems['log-follow'] });
    await flushMicrotasks();
    const afterEnable = tailCalls;
    clock.advance(6000);
    await flushMicrotasks();
    assert.ok(tailCalls > afterEnable, 'visible settings log follow must poll');

    // Hide window -> suspends logTimer while keeping checkbox checked!
    doc.hidden = true;
    doc.visibilityState = 'hidden';
    doc.dispatch('visibilitychange');
    const whileHiddenStart = tailCalls;
    clock.advance(60_000);
    await flushMicrotasks();
    assert.equal(tailCalls, whileHiddenStart, 'hidden settings window must suspend logTimer with 0 polls');
    assert.equal(elems['log-follow'].checked, true, 'hiding must preserve user log-follow checkbox preference');

    // Show window -> resumes logTimer automatically!
    doc.hidden = false;
    doc.visibilityState = 'visible';
    doc.dispatch('visibilitychange');
    await flushMicrotasks();
    const afterResume = tailCalls;
    assert.ok(afterResume > whileHiddenStart, 'visible settings window must refresh immediately on resume');
    clock.advance(6000);
    await flushMicrotasks();
    assert.ok(tailCalls > afterResume, 'visible settings window must resume 3s logTimer');
  }

  // 2) onboarding.js: 60s countdown setInterval is stored and cleared on hide / route leave.
  {
    const obSrc = fs.readFileSync(path.join(frontDir, 'onboarding.js'), 'utf8');
    assert.doesNotMatch(obSrc, /^\s*setInterval\(/m, 'onboarding.js must not leak anonymous unstored setInterval');
    assert.match(obSrc, /stopInvCountdownTimer\(\)/, 'onboarding.js must clear invCountdownTimer on hide/route exit');
  }
}

async function testDevicesMapLibreDestroyAndReconstruct() {
  let createCount = 0;
  let destroyCount = 0;
  let activeCalls = [];
  const docListeners = new Map();
  let curView = 'devices';
  const makeStubEl = (id) => ({
    id,
    hidden: false,
    value: '',
    textContent: '',
    dataset: {},
    style: {},
    classList: { toggle() {}, add() {}, remove() {} },
    setAttribute() {},
    removeAttribute() {},
    addEventListener() {},
    querySelector: () => null,
    querySelectorAll: () => [],
    replaceChildren() {},
    appendChild() {},
    focus() {},
  });
  const byId = Object.create(null);
  const getEl = (id) => byId[id] || (byId[id] = makeStubEl(id));
  const doc = {
    hidden: false,
    visibilityState: 'visible',
    activeElement: null,
    documentElement: { dataset: {}, classList: { toggle() {}, contains: () => false } },
    body: { dataset: {} },
    getElementById: getEl,
    querySelector: () => null,
    querySelectorAll: () => [],
    createElement: () => makeStubEl('dyn'),
    addEventListener(ev, fn) {
      (docListeners.get(ev) || docListeners.set(ev, []).get(ev)).push(fn);
    },
    dispatch(ev, detail) {
      for (const fn of docListeners.get(ev) || []) fn(detail || {});
    },
  };
  const dvState = { available: true, status: { connected: true, orgs: [{ label: 'primary', primary: true }] }, peers: [] };
  const listeners = {};
  const realm = {
    document: doc,
    console,
    CustomEvent: class CustomEvent { constructor(t, i) { this.type = t; this.detail = i && i.detail; } },
    setTimeout,
    clearTimeout,
    requestAnimationFrame: (fn) => fn(),
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    MeshHarbor: {
      $: getEl,
      show: (el) => { if (el) el.hidden = false; },
      hide: (el) => { if (el) el.hidden = true; },
      setText: (el, txt) => { if (el) el.textContent = txt; },
      invoke: async (cmd) => {
        if (cmd === 'cmd_devices') return { items: [], total: 0, page: 1, per_page: 25 };
        if (cmd === 'cmd_mesh') return { enabled: true, nodes: [], edges: [] };
        return {};
      },
      on: (k, fn) => { (listeners[k] = listeners[k] || []).push(fn); },
      get: (k) => (k === 'deviceView' ? dvState : k === 'authEpoch' ? 1 : k === 'status' ? { enrolled: true, personal_enrolled: true } : null),
      isPersonalSignedIn: () => true,
      isInvitedOnly: () => false,
      appMode: () => 'signedIn',
      currentView: () => curView,
      navigate() {},
      Grid: { create: () => ({ render() {}, patchLive() {}, relayout() {}, setStorageKey() {}, openMenu() {}, reset() {}, customized: () => false, visibleCount: () => 5, totalCount: () => 5 }) },
      Mesh: { create: () => ({ render() {}, rerender() {} }) },
      NetworkMap: {
        create: () => {
          createCount += 1;
          return {
            setActive: (v) => activeCalls.push(v),
            setDevices() {},
            setLiveContext() {},
            setMesh() {},
            setLang() {},
            resetOrg() {},
            destroy: () => { destroyCount += 1; },
          };
        },
      },
    },
  };
  realm.window = realm;
  realm.globalThis = realm;
  const ctx = vm.createContext(realm);
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'devices.js'), 'utf8'), ctx);
  doc.dispatch('DOMContentLoaded');
  assert.equal(createCount, 0, 'devices.js must not eagerly instantiate MapLibre before entering visible Devices');

  doc.dispatch('meshharbor:view', { detail: 'devices' });
  await flushMicrotasks();
  assert.equal(createCount, 1, 'entering visible Devices in Globe mode must construct MapLibre');

  // Hide document -> destroys MapLibre completely!
  doc.hidden = true;
  doc.visibilityState = 'hidden';
  doc.dispatch('visibilitychange');
  assert.equal(destroyCount, 1, 'visibilitychange->hidden must destroy MapLibre');

  // Return to visible -> cleanly reconstructs MapLibre!
  doc.hidden = false;
  doc.visibilityState = 'visible';
  doc.dispatch('visibilitychange');
  assert.equal(createCount, 2, 'visibilitychange->visible on Devices Globe must reconstruct MapLibre');

  // Leave Devices view -> destroys MapLibre!
  curView = 'overview';
  doc.dispatch('meshharbor:view', { detail: 'overview' });
  assert.equal(destroyCount, 2, 'leaving Devices view must destroy MapLibre');
}

async function testEditorDirtyLeaseTracking() {
  const clock = makeFakeClock();
  const leaseEvents = [];
  let resolveSave = null;
  const makeEl = (id) => ({
    id,
    hidden: false,
    disabled: false,
    value: '2',
    textContent: '',
    checked: false,
    paused: true,
    currentTime: 5,
    dataset: {},
    style: {},
    classList: { toggle() {} },
    addEventListener() {},
    removeAttribute() {},
    getAttribute: () => null,
    querySelectorAll: () => [],
    insertBefore() {},
    pause() {},
  });
  const elems = Object.create(null);
  const getEl = (id) => (elems[id] || (elems[id] = makeEl(id)));
  const doc = {
    readyState: 'complete',
    hidden: false,
    getElementById: getEl,
    createElement: () => makeEl('btn'),
    addEventListener() {},
    dispatchEvent() {},
  };
  const realm = {
    document: doc,
    console,
    CustomEvent: class CustomEvent { constructor(t) { this.type = t; } },
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
    window: {
      MeshHarbor: {
        $: getEl,
        show: (el) => { if (el) el.hidden = false; },
        hide: (el) => { if (el) el.hidden = true; },
        setText: (id, txt) => { getEl(id).textContent = txt; },
        fmtBytes: () => '1 MiB',
        setLifecycleLease: (kind, active) => leaseEvents.push({ kind, active }),
        invoke: (cmd) => {
          if (cmd === 'cmd_media_probe') return Promise.resolve({ ev: 'probe', editable: true, duration_ms: 10000, audio: true });
          if (cmd === 'cmd_edit_load') return Promise.resolve(null);
          if (cmd === 'cmd_export_status') return Promise.resolve({ running: false });
          if (cmd === 'cmd_edit_save') {
            return new Promise((res) => { resolveSave = res; });
          }
          return Promise.resolve(null);
        },
      },
    },
  };
  realm.window.document = doc;
  realm.globalThis = realm;
  const ctx = vm.createContext(realm);
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'editor.js'), 'utf8'), ctx);

  await realm.window.MeshHarborEditor.open('demo.mp4');
  assert.equal(realm.window.MeshHarborEditor.isDirty(), false);

  // Trigger an edit via #ed-cut -> marks editor_dirty immediately!
  const listeners = new Map();
  getEl('ed-cut').addEventListener = (ev, fn) => listeners.set(ev, fn);
  // Re-wire by triggering volume input? Even simpler: inspect button listener from boot!
  // Let's re-run with tracked listeners on #ed-cut.
  const cutListeners = [];
  elems['ed-cut'] = Object.assign(makeEl('ed-cut'), {
    addEventListener: (ev, fn) => { if (ev === 'click') cutListeners.push(fn); },
  });
  const ctx2 = vm.createContext(realm);
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'editor.js'), 'utf8'), ctx2);
  leaseEvents.length = 0;
  await realm.window.MeshHarborEditor.open('demo.mp4');
  cutListeners[0]();
  assert.equal(realm.window.MeshHarborEditor.isDirty(), true, 'unsaved edit must set isDirty=true');
  assert.ok(
    leaseEvents.some((e) => e.kind === 'editor_dirty' && e.active === true),
    'unsaved edit must acquire editor_dirty lease',
  );

  // Advance debounce (400ms) -> enters cmd_edit_save (editor_saving=true).
  clock.advance(450);
  await flushMicrotasks();
  assert.ok(
    leaseEvents.some((e) => e.kind === 'editor_saving' && e.active === true),
    'in-flight save must acquire editor_saving lease',
  );
  assert.ok(resolveSave, 'cmd_edit_save should be in flight');

  // Complete save -> clears editor_dirty and editor_saving!
  resolveSave();
  await flushMicrotasks();
  assert.equal(realm.window.MeshHarborEditor.isDirty(), false, 'completed save must clear isDirty');
  const lastDirty = [...leaseEvents].reverse().find((e) => e.kind === 'editor_dirty');
  const lastSaving = [...leaseEvents].reverse().find((e) => e.kind === 'editor_saving');
  assert.equal(lastDirty && lastDirty.active, false, 'editor_dirty lease must clear after save');
  assert.equal(lastSaving && lastSaving.active, false, 'editor_saving lease must clear after save');
}

async function main() {
  checkCssAndRustContracts();
  await testHiddenPollingThrottle();
  await testNetworkMapDedupeAndHiddenSkip();
  await testOnboardingAndSettingsHiddenTimerCleanup();
  await testDevicesMapLibreDestroyAndReconstruct();
  await testEditorDirtyLeaseTracking();
  console.log('idle-gpu-and-hidden-throttle: ok');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
