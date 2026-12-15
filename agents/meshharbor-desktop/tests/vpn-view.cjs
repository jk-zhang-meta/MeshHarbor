// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//
// Headless regression tests for Desktop `#/vpn` (Clash Verge 5-Tab Smart Mesh VPN):
//  1) Zero innerHTML / outerHTML / insertAdjacentHTML & zero setInterval in vpn.js.
//  2) Real index.html parsing of all 5 module tabs, admin subtabs, IPv6 options,
//     app.js shell exports (`appMode`, `isPersonalSignedIn`, `isInvitedOnly`),
//     main.rs command registration (`cmd_vpn_eval_rule`, zero dead gateway commands),
//     and WCAG / overflow / focus-ring CSS contracts.
//  3) Pure helpers: 10 built-in `none` rules, IPv6 policy alias parity, strict port
//     validation, per-field dirty tracking + monotonic draft version, daemon group
//     metadata preference (`url_test` region groups), active_rules subtraction (no ghosting),
//     and custom rule validation.
//  4) Runtime tests:
//     - Premature save gating during initial hydration + per-field dirty preservation
//     - Enable toggle <-> `gateway_mode` coupling, TUN disabling `system_proxy`, strict port validation
//     - Non-swallowed `cmd_vpn_profile_save` partial failure, `expected_revision`,
//       `cmd_vpn_select_group` coalescing/rollback, pollSeq mutation bump, `unsupported` runtime
//     - Template sync pushing `template_payload_json` + `force_template_sync: true`,
//       catalog SHA cache avoiding 5s re-downloads, in-flight fetch dedupe
//     - Native Rule Tester IPC (`cmd_vpn_eval_rule`) with debounce/generation guard
//     - Active-tab-only 5s poll rendering (zero hidden DOM rebuilds), Collapse All filter scope,
//       timestamped latency reconciliation, Transit checkbox preservation, exact Admin Grants
//       `traffic_quota_bytes` & `expires_at_ms` preservation, `is_admin` transition fetch,
//       and `authEpoch` / `identityReset` / `guest` full state+DOM+ARIA cleanup + zero idle timers.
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
const vpnMod = require(path.join(frontDir, 'vpn.js'));

function parseHtmlVpnMeta() {
  const vpnSecStart = htmlSrc.indexOf('<section id="view-vpn"');
  const vpnSecEnd = htmlSrc.indexOf('</section>', vpnSecStart);
  assert.ok(vpnSecStart > 0 && vpnSecEnd > vpnSecStart, 'index.html must contain #view-vpn section');
  const sec = htmlSrc.slice(vpnSecStart, vpnSecEnd);

  const tabs = [...sec.matchAll(/data-vpn-tab="([^"]+)"/g)].map((m) => m[1]);
  const adminSubs = [...sec.matchAll(/data-vpn-admin-sub="([^"]+)"/g)].map((m) => m[1]);
  const routeModes = [...sec.matchAll(/data-vpn-route-mode="([^"]+)"/g)].map((m) => m[1]);
  const localModes = [...sec.matchAll(/data-vpn-local-mode="([^"]+)"/g)].map((m) => m[1]);
  const sortModes = [...sec.matchAll(/data-vpn-sort="([^"]+)"/g)].map((m) => m[1]);
  const ipv6Block = sec.match(/<select[^>]*id="vpn-ipv6-policy"[^>]*>([\s\S]*?)<\/select>/);
  assert.ok(ipv6Block, 'index.html must contain #vpn-ipv6-policy select');
  const ipv6Options = [...ipv6Block[1].matchAll(/<option[^>]*value="([^"]+)"/g)].map((m) => m[1]);
  const allIds = [...sec.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]);
  return { sec, tabs, adminSubs, routeModes, localModes, sortModes, ipv6Options, allIds };
}

function checkStaticContracts() {
  // 1. Zero unsafe HTML injection & zero setInterval in vpn.js.
  assert.doesNotMatch(vpnSrc, /\.innerHTML\b/, 'vpn.js must never use innerHTML');
  assert.doesNotMatch(vpnSrc, /\.outerHTML\b/, 'vpn.js must never use outerHTML');
  assert.doesNotMatch(vpnSrc, /insertAdjacentHTML/, 'vpn.js must never use insertAdjacentHTML');
  assert.doesNotMatch(vpnSrc, /\bsetInterval\s*\(/, 'vpn.js must never use setInterval');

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

  // 4. Parse real index.html tab structure, admin subtabs, and IPv6 options.
  const meta = parseHtmlVpnMeta();
  assert.ok(!htmlSrc.includes('id="vpn-target-switcher"'), 'Desktop VPN header must be single-device only');
  assert.deepEqual(meta.tabs, ['home', 'proxies', 'connections', 'rules', 'settings']);
  assert.deepEqual(meta.adminSubs, ['nodes', 'transit', 'grants']);
  assert.deepEqual(meta.routeModes, ['rule', 'global', 'direct']);
  assert.deepEqual(meta.localModes, ['off', 'proxy', 'tun']);
  assert.deepEqual(meta.ipv6Options, ['prefer_ipv4', 'dual_stack', 'disable']);
  for (const t of meta.tabs) {
    assert.ok(meta.allIds.includes('vpn-panel-' + t), `index.html missing #vpn-panel-${t}`);
  }

  // 5. Rust commands registration (including cmd_vpn_eval_rule; dead commands removed).
  for (const cmd of [
    'cmd_vpn_status',
    'cmd_vpn_apply',
    'cmd_vpn_select_group',
    'cmd_vpn_probe',
    'cmd_vpn_eval_rule',
    'cmd_vpn_topology',
    'cmd_vpn_templates',
    'cmd_vpn_template_get',
    'cmd_vpn_profile_save',
    'cmd_vpn_admin_nodes',
    'cmd_vpn_admin_node_update',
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

  // 6. CSS accessibility, overflow, focus ring, and dead-selector cleanup.
  assert.match(cssSrc, /\.clash-rtt-good\s*\{\s*color:\s*var\(--ok\);/);
  assert.match(cssSrc, /\.clash-rtt-warn\s*\{\s*color:\s*var\(--warn\);/);
  assert.match(cssSrc, /\.clash-rtt-bad\s*\{\s*color:\s*var\(--error\);/);
  assert.match(cssSrc, /\.vpn-rules-payload\s*\{[^}]*min-width:\s*0;[^}]*overflow-wrap:\s*anywhere;/);
  assert.match(cssSrc, /\.clash-group-header:focus-visible\s*\{[^}]*outline-offset:\s*-2px;/);
  assert.ok(!cssSrc.includes('.vpn-target-bar'), 'dead .vpn-target-bar CSS must be removed');
  assert.ok(!cssSrc.includes('.vpn-summary-grid'), 'dead .vpn-summary-grid CSS must be removed');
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
  assert.deepEqual(sharedAuth.options, [vpnMod.GROUP_NODE_SELECT, 'DIRECT']);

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

  // Fallback Rule Tester + formatting helpers.
  assert.equal(vpnMod.evaluateVpnRuleMatch('claude.ai', [], xboardTpl.rules).target, 'Anthropic · Claude');
  assert.equal(vpnMod.evaluateVpnRuleMatch('claude.ai', ['DOMAIN,claude.ai,DIRECT'], xboardTpl.rules).target, 'DIRECT');
  assert.equal(vpnMod.evaluateVpnRuleMatch('127.0.0.1', [], xboardTpl.rules, { route_mode: 'global' }).target, 'DIRECT');
  assert.equal(vpnMod.formatTrafficBytes(18.4 * vpnMod.BYTES_PER_GB), '18.4 GB');
  assert.equal(vpnMod.formatMultiplierBadge(1.0), null);
  assert.equal(vpnMod.formatMultiplierBadge(3.0), '3.0x');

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
    replaceChildren(...kids) {
      this.replaceCount += 1;
      this.children = [...kids];
    },
    addEventListener(ev, fn) {
      (listeners.get(ev) || listeners.set(ev, []).get(ev)).push(fn);
    },
    dispatchEvent(ev, payload) {
      for (const fn of listeners.get(ev) || []) fn(payload || { preventDefault() {} });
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
    if (id.includes('btn') || id === 'vpn-rule-add' || id === 'vpn-transit-save' || id === 'vpn-conn-refresh') tag = 'button';
    else if (id === 'vpn-ipv6-policy' || id === 'vpn-transit-exit' || id === 'vpn-transit-user' || id === 'vpn-transit-mode') tag = 'select';
    else if (id === 'vpn-enabled' || id === 'vpn-system-proxy' || id === 'vpn-system-proxy-quick' || id === 'vpn-allow-lan' || id === 'vpn-cn-bypass' || id === 'vpn-adblock' || id === 'vpn-transit-no-udp') tag = 'input';
    else if (id === 'vpn-listen-port' || id === 'vpn-group-search' || id === 'vpn-rule-search' || id === 'vpn-rule-test-input' || id === 'vpn-rule-input') tag = 'input';
    const el = makeEl(tag, id);
    if (['vpn-enabled', 'vpn-system-proxy', 'vpn-system-proxy-quick', 'vpn-allow-lan', 'vpn-cn-bypass', 'vpn-adblock', 'vpn-transit-no-udp'].includes(id)) {
      el.type = 'checkbox';
    }
    if (id === 'vpn-listen-port') el.value = '7890';
    if (id === 'vpn-ipv6-policy') el.value = 'prefer_ipv4';
    if (id === 'vpn-transit-mode') el.value = 'auto';
    if (id.startsWith('vpn-panel-') && id !== 'vpn-panel-home' && id !== 'vpn-panel-admin-nodes') {
      el.hidden = true;
    }
    if (id === 'vpn-settings-admin-section' || id === 'vpn-error' || id === 'vpn-notice' || id === 'vpn-invited-gate') {
      el.hidden = true;
    }
    byId.set(id, el);
  }

  const subtabs = meta.tabs.map((tab, i) => {
    const b = makeEl('button');
    b.className = 'vpn-subtab' + (i === 0 ? ' active' : '');
    b.dataset.vpnTab = tab;
    b.setAttribute('aria-selected', i === 0 ? 'true' : 'false');
    return b;
  });
  const adminSubtabs = meta.adminSubs.map((sub, i) => {
    const b = makeEl('button');
    b.className = 'vpn-seg-btn' + (i === 0 ? ' active' : '');
    b.hidden = true;
    b.dataset.vpnAdminSub = sub;
    b.dataset.vpnAdminTab = '1';
    b.setAttribute('aria-selected', i === 0 ? 'true' : 'false');
    return b;
  });
  const routeModeBtns = meta.routeModes.map((m) => Object.assign(makeEl('button'), { dataset: { vpnRouteMode: m } }));
  const localModeBtns = meta.localModes.map((m) => Object.assign(makeEl('button'), { dataset: { vpnLocalMode: m } }));
  const homePresetBtns = ['xboard', 'none'].map((p) => Object.assign(makeEl('button'), { dataset: { vpnPreset: p } }));
  const proxyPresetBtns = ['xboard', 'none'].map((p) => Object.assign(makeEl('button'), { dataset: { vpnPreset: p } }));
  const sortBtns = meta.sortModes.map((s) => Object.assign(makeEl('button'), { dataset: { vpnSort: s } }));

  let activeView = opts.initialView || 'overview';
  let mode = opts.initialAppMode || 'signedIn';
  let authEpoch = 1;
  const storeListeners = { identityReset: [], auth: [], status: [], deviceView: [] };
  const invoked = [];

  const doc = {
    readyState: 'complete',
    hidden: false,
    visibilityState: 'visible',
    activeElement: null,
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => makeEl(tag),
    querySelectorAll: (sel) => {
      if (sel === '#vpn-subtabs .vpn-subtab') return subtabs;
      if (sel === '[data-vpn-admin-tab="1"]') return adminSubtabs;
      if (sel === '#vpn-admin-subtabs .vpn-seg-btn') return adminSubtabs;
      if (sel === '#vpn-route-mode .vpn-seg-btn') return routeModeBtns;
      if (sel === '#vpn-local-mode .vpn-seg-btn') return localModeBtns;
      if (sel === '#vpn-home-preset .vpn-seg-btn') return homePresetBtns;
      if (sel === '#vpn-preset .vpn-seg-btn') return proxyPresetBtns;
      if (sel === '#vpn-preset .vpn-seg-btn, #vpn-home-preset .vpn-seg-btn') return [...proxyPresetBtns, ...homePresetBtns];
      if (sel === '#vpn-group-sort .vpn-seg-btn') return sortBtns;
      return [];
    },
    addEventListener(ev, fn) {
      (docListeners.get(ev) || docListeners.set(ev, []).get(ev)).push(fn);
    },
    dispatch(ev, detail) {
      for (const fn of docListeners.get(ev) || []) fn({ type: ev, detail });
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
        appMode: () => mode,
        isPersonalSignedIn: () => mode === 'signedIn',
        isInvitedOnly: () => mode === 'guest',
        fmtBytes: (n) => `${n || 0} B`,
        invoke: async (cmd, payload) => {
          invoked.push({ cmd, payload });
          if (opts.invoke) return opts.invoke(cmd, payload);
          return {};
        },
      },
    },
  };
  realm.window.document = doc;
  realm.globalThis = realm;

  const ctx = vm.createContext(realm);
  vm.runInContext(vpnSrc, ctx);

  return {
    clock,
    doc,
    byId,
    subtabs,
    adminSubtabs,
    routeModeBtns,
    localModeBtns,
    homePresetBtns,
    proxyPresetBtns,
    sortBtns,
    storeListeners,
    invoked,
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
  assert.equal(h.byId.get('vpn-enabled').disabled, true, 'Enable toggle must be disabled during initial hydration');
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
  assert.equal(h.byId.get('vpn-enabled').checked, true);

  // Edit `route_mode` to global -> background 5s poll merges untouched `allow_lan: true` without clobbering `route_mode`!
  h.routeModeBtns.find((b) => b.dataset.vpnRouteMode === 'global').click();
  assert.equal(h.api.getDraft().route_mode, 'global');
  assert.equal(h.api.getDraft().dirty, true);

  h.clock.advance(5000);
  await flushMicrotasks();
  assert.equal(h.api.getDraft().route_mode, 'global', 'Dirty route_mode must not be overwritten by poll');
  assert.equal(h.api.getDraft().allow_lan, true, 'Untouched allow_lan must merge from poll');

  // Start Save (passes expected_revision: 7); edit `adblock_enabled` while save is in flight!
  const savePromise = h.api.saveLocalSettings();
  await flushMicrotasks();
  const profCall = h.invoked.find((x) => x.cmd === 'cmd_vpn_profile_save');
  assert.equal(profCall.payload.profile.expected_revision, 7, 'Must send expected_revision when profile.revision is known');

  // Edit adblock while Save is still in flight -> monotonic draft version > saveVersion!
  const adEl = h.byId.get('vpn-adblock');
  adEl.checked = true;
  adEl.dispatchEvent('change');

  saveProfDef.resolve(Object.assign(defaultTopology().profile, { route_mode: 'global', revision: 8 }));
  saveApplyDef.resolve(defaultStatus({ route_mode: 'global', allow_lan: true }));
  await savePromise;
  await flushMicrotasks();

  const dAfter = h.api.getDraft();
  assert.equal(dAfter.dirtyFields.route_mode, undefined, 'Saved route_mode dirty flag must clear');
  assert.ok(dAfter.dirtyFields.adblock_enabled > 0, 'In-flight edit to adblock_enabled must remain dirty');
  assert.equal(dAfter.dirty, true);

  h.setView('overview');
  assert.equal(h.clock.activeCount(), 0);
}

async function checkEnableGatewayCouplingTunAndStrictPortValidation() {
  const applyReqs = [];
  let nextApplyStatus = null;
  const h = createHarness({
    invoke: async (cmd, payload) => {
      if (cmd === 'cmd_vpn_topology') return defaultTopology();
      if (cmd === 'cmd_vpn_status') return defaultStatus({ running: false, gateway_mode: 'off', system_proxy_enabled: false, ipv6_policy: 'block_on_v4_only' });
      if (cmd === 'cmd_vpn_template_get') return sampleServerXboardTemplate();
      if (cmd === 'cmd_vpn_profile_save') return payload.profile;
      if (cmd === 'cmd_vpn_apply') {
        applyReqs.push(payload.req);
        return nextApplyStatus || defaultStatus({
          running: payload.req.enabled,
          gateway_mode: payload.req.gateway_mode,
          system_proxy_enabled: payload.req.system_proxy,
          ipv6_policy: payload.req.ipv6_policy,
        });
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

  // Checking Enable when gateway_mode === 'off' automatically switches to 'proxy'.
  const enEl = h.byId.get('vpn-enabled');
  enEl.checked = true;
  enEl.dispatchEvent('change');
  assert.equal(h.api.getDraft().enabled, true);
  assert.equal(h.api.getDraft().gateway_mode, 'proxy');

  // Selecting 'tun' keeps enabled=true and disables & unchecks system_proxy.
  h.localModeBtns.find((b) => b.dataset.vpnLocalMode === 'tun').click();
  assert.equal(h.api.getDraft().gateway_mode, 'tun');
  assert.equal(h.api.getDraft().enabled, true);
  assert.equal(h.api.getDraft().system_proxy, false);
  assert.equal(h.byId.get('vpn-system-proxy-quick').disabled, true, 'system_proxy quick toggle must be disabled in TUN mode');
  assert.equal(h.byId.get('vpn-system-proxy').disabled, true, 'system_proxy settings toggle must be disabled in TUN mode');

  // Unchecking Enable switches gateway_mode to 'off' and remembers 'tun'; re-checking restores 'tun'.
  enEl.checked = false;
  enEl.dispatchEvent('change');
  assert.equal(h.api.getDraft().gateway_mode, 'off');
  enEl.checked = true;
  enEl.dispatchEvent('change');
  assert.equal(h.api.getDraft().gateway_mode, 'tun');

  // Selecting 'off' unchecks Enable.
  h.localModeBtns.find((b) => b.dataset.vpnLocalMode === 'off').click();
  assert.equal(h.api.getDraft().enabled, false);
  assert.equal(h.byId.get('vpn-enabled').checked, false);

  // Switch back to proxy + set invalid port BEFORE save -> ZERO IPC sent!
  h.localModeBtns.find((b) => b.dataset.vpnLocalMode === 'proxy').click();
  const portEl = h.byId.get('vpn-listen-port');
  for (const badPort of ['0', '65536', '7890.5', 'abc', '']) {
    portEl.value = badPort;
    portEl.dispatchEvent('input');
    const beforeCount = h.invoked.length;
    await h.api.saveLocalSettings();
    assert.equal(h.invoked.length, beforeCount, `Invalid port "${badPort}" must block IPC`);
    assert.equal(h.byId.get('vpn-error').hidden, false);
  }

  // Valid port + IPv6 dual_stack -> Save succeeds and reconciles legacy daemon 'proxy' -> 'dual_stack'.
  portEl.value = '8890';
  portEl.dispatchEvent('input');
  const ipv6El = h.byId.get('vpn-ipv6-policy');
  ipv6El.value = 'dual_stack';
  ipv6El.dispatchEvent('change');
  nextApplyStatus = defaultStatus({ running: true, gateway_mode: 'proxy', listen_addr: '127.0.0.1:8890', ipv6_policy: 'proxy' });
  await h.api.saveLocalSettings();
  assert.equal(applyReqs.length, 1);
  assert.equal(applyReqs[0].listen_port, 8890);
  assert.equal(applyReqs[0].ipv6_policy, 'dual_stack');
  assert.equal(h.api.getDraft().ipv6_policy, 'dual_stack', 'Daemon legacy "proxy" must round-trip cleanly to dual_stack');
  assert.equal(h.api.getDraft().dirty, false);

  h.setView('overview');
}

async function checkFailureSurfacingCoalescingAndPollRaceGuards() {
  const selectDefs = [];
  let failProfileSave = true;
  let failNextSelect = false;
  let statusOverride = defaultStatus();

  const h = createHarness({
    invoke: async (cmd, payload) => {
      if (cmd === 'cmd_vpn_topology') return defaultTopology();
      if (cmd === 'cmd_vpn_status') return statusOverride;
      if (cmd === 'cmd_vpn_template_get') return sampleServerXboardTemplate();
      if (cmd === 'cmd_vpn_profile_save') {
        if (failProfileSave) throw new Error('409 revision conflict');
        return payload.profile;
      }
      if (cmd === 'cmd_vpn_apply') return statusOverride;
      if (cmd === 'cmd_vpn_select_group') {
        if (failNextSelect) throw new Error('exit offline');
        const d = makeDeferred();
        selectDefs.push({ d, payload });
        return d.promise;
      }
      return {};
    },
  });

  h.setView('vpn');
  await flushMicrotasks();

  // 1. Partial save failure: cmd_vpn_profile_save fails, cmd_vpn_apply succeeds -> NEVER swallowed, draft stays dirty!
  h.routeModeBtns.find((b) => b.dataset.vpnRouteMode === 'global').click();
  await h.api.saveLocalSettings();
  assert.equal(h.byId.get('vpn-error').hidden, false, 'Partial profile save failure must be surfaced');
  assert.ok(h.byId.get('vpn-error-msg').textContent.includes('409 revision conflict'));
  assert.equal(h.api.getDraft().dirty, true, 'Draft must stay dirty after partial save failure');

  // Background 5s poll must NOT wipe actionError!
  h.clock.advance(5000);
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-error').hidden, false, 'Background poll must not wipe actionError');

  // 2. Coalesced per-group select clicks + rollback on failure.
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
  assert.equal(selectDefs[0].payload.member, '📍 hk-01');
  // Resolve stale first response -> dropped, immediately dispatches coalesced 'DIRECT'.
  selectDefs[0].d.resolve(defaultStatus({ groups: { groups: [{ name: '🚀 节点选择', type: 'select', selected: '📍 hk-01', members: [] }] } }));
  await flushMicrotasks();
  assert.equal(selectDefs.length, 2);
  assert.equal(selectDefs[1].payload.member, 'DIRECT');
  selectDefs[1].d.resolve(defaultStatus({ groups: { groups: [{ name: '🚀 节点选择', type: 'select', selected: 'DIRECT', members: [] }] } }));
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
  assert.ok(h.byId.get('vpn-stat-path').textContent.includes('po0-gz'));
  assert.ok(h.byId.get('vpn-quota-text').textContent.includes('18.4 GB'));

  // 5s poll on Home MUST NOT rebuild hidden Proxies or Rules tabs!
  h.clock.advance(5000);
  await flushMicrotasks();
  assert.equal(h.byId.get('vpn-groups-grid').replaceCount, 0, '5s poll on Home must NOT rebuild hidden Proxies tab');
  assert.equal(h.byId.get('vpn-rules-list').replaceCount, 0, '5s poll on Home must NOT rebuild hidden Rules tab');

  // Test all 5 tabs switch + ARIA state.
  for (const tab of ['proxies', 'connections', 'rules', 'settings', 'home']) {
    h.api.switchTab(tab);
    for (const b of h.subtabs) {
      assert.equal(b.getAttribute('aria-selected'), b.dataset.vpnTab === tab ? 'true' : 'false');
    }
    for (const p of ['home', 'proxies', 'connections', 'rules', 'settings']) {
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

  // Collapse All respects search filter scope & empty-search shows localized state.
  const gSearch = h.byId.get('vpn-group-search');
  gSearch.value = 'Anthropic';
  gSearch.dispatchEvent('input');
  h.byId.get('vpn-btn-expand-all').click(); // expands ONLY Anthropic
  assert.equal(h.api.getState().expandedGroups['Anthropic · Claude'], true);
  assert.notEqual(h.api.getState().expandedGroups['OpenAI · ChatGPT'], true, 'Expand All must respect search filter');
  gSearch.value = 'no-such-group-xyz';
  gSearch.dispatchEvent('input');
  assert.ok(collectText(h.byId.get('vpn-groups-grid')).includes('no-such-group-xyz'));
  assert.equal(h.byId.get('vpn-btn-expand-all').disabled, true);
  gSearch.value = '';
  gSearch.dispatchEvent('input');

  // Settings tab: when `is_admin` transitions false -> true while on Settings, triggers fetchAdminData automatically!
  h.api.switchTab('settings');
  assert.equal(adminFetchCount, 0);
  isAdminResp = true;
  h.clock.advance(5000);
  await flushMicrotasks();
  assert.equal(adminFetchCount, 1, 'is_admin transition to true on Settings tab must auto-fetch admin data');
  assert.equal(h.byId.get('vpn-settings-admin-section').hidden, false);
  assert.ok(h.adminSubtabs.every((b) => b.hidden === false));

  // Transit Policy form checkboxes MUST survive re-renders / refreshes!
  h.api.switchAdminSubTab('transit');
  const entryCb = findElements(h.byId.get('vpn-transit-entries-box'), (el) => el.tagName === 'INPUT')[0];
  entryCb.checked = true;
  entryCb.dispatchEvent('change');
  const protoCb = findElements(h.byId.get('vpn-transit-protos-box'), (el) => el.tagName === 'INPUT')[0];
  protoCb.checked = true;
  protoCb.dispatchEvent('change');
  // Trigger a refresh + re-render of Transit subtab.
  h.clock.advance(5000);
  await flushMicrotasks();
  h.api.switchAdminSubTab('transit');
  const entryCbAfter = findElements(h.byId.get('vpn-transit-entries-box'), (el) => el.tagName === 'INPUT')[0];
  const protoCbAfter = findElements(h.byId.get('vpn-transit-protos-box'), (el) => el.tagName === 'INPUT')[0];
  assert.equal(entryCbAfter.checked, true, 'Transit entry checkbox must survive re-render');
  assert.equal(protoCbAfter.checked, true, 'Transit protocol checkbox must survive re-render');

  // Admin Grants: toggling allow_direct_exit and saving MUST preserve exact `traffic_quota_bytes` & `expires_at_ms`!
  h.api.switchAdminSubTab('grants');
  const grantCbs = findElements(h.byId.get('vpn-admin-grants-list'), (el) => el.tagName === 'INPUT');
  const directCb = grantCbs[grantCbs.length - 1];
  directCb.checked = true;
  directCb.dispatchEvent('change');
  await h.api.saveAdminGrant('u2');
  await flushMicrotasks();
  assert.ok(grantUpdatePayload, 'cmd_vpn_admin_grant_update must be called');
  assert.equal(grantUpdatePayload.update.allow_direct_exit, true);
  assert.equal(grantUpdatePayload.update.traffic_quota_bytes, 500_000_000, 'Exact traffic_quota_bytes must be preserved without lossy GB rounding');
  assert.equal(grantUpdatePayload.update.expires_at_ms, 1_790_000_123_456, 'Exact expires_at_ms must be preserved without dateInputToMs rewrite');
  assert.equal(grantUpdatePayload.update.traffic_reset_day, 15);
  assert.equal(grantUpdatePayload.update.speed_limit_mbps, 150);

  // Guest / identityReset MUST clear timers, account DOM, admin visibility, and reset tab ARIA to Home!
  h.bumpAuthEpoch();
  h.setMode('guest');
  for (const fn of h.storeListeners.identityReset) fn();
  for (const fn of h.storeListeners.auth) fn();
  assert.equal(h.clock.activeCount(), 0, 'identityReset must clear all timers');
  assert.equal(h.byId.get('vpn-invited-gate').hidden, false, 'guest mode via appMode() must show invited gate');
  assert.equal(h.byId.get('vpn-content').hidden, true);
  assert.ok(h.adminSubtabs.every((b) => b.hidden === true));
  assert.equal(h.byId.get('vpn-groups-grid').children.length, 0);
  assert.equal(h.byId.get('vpn-admin-grants-list').children.length, 0);
  assert.equal(h.subtabs[0].getAttribute('aria-selected'), 'true', 'Auth reset must restore Home tab ARIA');
  assert.equal(h.byId.get('vpn-panel-home').hidden, false);
  assert.equal(h.byId.get('vpn-panel-settings').hidden, true);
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

async function main() {
  checkStaticContracts();
  checkPureHelpers();
  await checkPrematureSaveGatingAndPerFieldDirtyTracking();
  await checkEnableGatewayCouplingTunAndStrictPortValidation();
  await checkFailureSurfacingCoalescingAndPollRaceGuards();
  await checkTemplateSyncCatalogShaDedupeAndRuleTesterIpc();
  await checkPerformanceActiveTabOnlyTransitPreservationAdminGrantsAndAuthReset();
  await checkLocalStatusFallbackWhenTopologyRejects();
  console.log('vpn-view.cjs: all assertions passed');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
