// Headless unit test for meshharbor-desktop location deduplication & logical zone badge formatting.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

const realm = {
  window: {
    MeshHarbor: {
      $: () => null,
      invoke: async () => ({}),
      show() {},
      hide() {},
      fmtRelative: () => '',
      on() {},
      get: () => null,
      currentView: () => 'overview',
    },
    addEventListener() {},
  },
  document: {
    addEventListener() {},
    querySelectorAll: () => [],
    visibilityState: 'hidden',
  },
  navigator: {},
  setTimeout,
  clearTimeout,
};

const source = fs.readFileSync(path.join(__dirname, '../src/front/devices.js'), 'utf8');
vm.runInNewContext(source, realm);

const { dedupeLocationParts, deviceCopyName, formatDeviceLocation, formatDeviceZone } =
  realm.window.MeshHarborDevices;

assert.equal(dedupeLocationParts(['中国', '广东省', '深圳市']).join(' · '), '中国 · 广东省 · 深圳市');
assert.equal(dedupeLocationParts(['新加坡', '新加坡', '新加坡']).join(' · '), '新加坡');
assert.equal(dedupeLocationParts(['中国香港', '香港', '香港']).join(' · '), '中国香港');
assert.equal(dedupeLocationParts(['中国', '北京', '北京市']).join(' · '), '中国 · 北京市');
assert.equal(dedupeLocationParts(['中国', '吉林省', '吉林市']).join(' · '), '中国 · 吉林省 · 吉林市');

const sz = formatDeviceLocation({
  public_ip: '203.0.113.45',
  country_code: 'cn',
  country: '中国',
  region: '广东省',
  city: '深圳市',
});
assert.deepEqual(JSON.parse(JSON.stringify(sz)), {
  locationText: '中国 · 广东省 · 深圳市',
  countryCode: 'CN',
  publicIp: '203.0.113.45',
  physicalIp: '',
  physicalSeenAt: '',
  defaultRouteVpn: false,
  hasAny: true,
});

const vpnPhysical = formatDeviceLocation({
  public_ip: '198.51.100.20',
  physical_public_ip: '203.0.113.45',
  physical_seen_at: '2026-11-24T12:00:00Z',
  default_route_vpn: true,
  country_code: 'CN',
  country: '中国',
  region: '广东省',
  city: '深圳市',
});
assert.deepEqual(JSON.parse(JSON.stringify(vpnPhysical)), {
  locationText: '中国 · 广东省 · 深圳市',
  countryCode: 'CN',
  publicIp: '198.51.100.20',
  physicalIp: '203.0.113.45',
  physicalSeenAt: '2026-11-24T12:00:00Z',
  defaultRouteVpn: true,
  hasAny: true,
});

const empty = formatDeviceLocation({ public_ip: null, country: null });
assert.deepEqual(JSON.parse(JSON.stringify(empty)), {
  locationText: '',
  countryCode: '',
  publicIp: '',
  physicalIp: '',
  physicalSeenAt: '',
  defaultRouteVpn: false,
  hasAny: false,
});

const autoZone = formatDeviceZone({
  pinned_zone_id: null,
  effective_zone_id: 'non-cn',
  effective_zone_name: '非 CN 区',
});
assert.deepEqual(JSON.parse(JSON.stringify(autoZone)), {
  zoneId: 'non-cn',
  zoneLabel: '非 CN 区',
  badgeText: '非 CN 区',
  pinned: false,
  hasZone: true,
  zoneSource: '',
});

const vpnHeldZone = formatDeviceZone({
  pinned_zone_id: null,
  effective_zone_id: 'cn',
  effective_zone_name: 'CN 区',
  zone_source: 'auto_vpn_held',
});
assert.deepEqual(JSON.parse(JSON.stringify(vpnHeldZone)), {
  zoneId: 'cn',
  zoneLabel: 'CN 区',
  badgeText: 'CN 区',
  pinned: false,
  hasZone: true,
  zoneSource: 'auto_vpn_held',
});

const pinnedZone = formatDeviceZone({
  pinned_zone_id: 'cn',
  effective_zone_id: 'cn',
  effective_zone_name: 'CN 区',
});
assert.deepEqual(JSON.parse(JSON.stringify(pinnedZone)), {
  zoneId: 'cn',
  zoneLabel: 'CN 区',
  badgeText: 'CN 区',
  pinned: true,
  hasZone: true,
  zoneSource: '',
});

const noZone = formatDeviceZone({
  pinned_zone_id: null,
  effective_zone_id: null,
  effective_zone_name: null,
});
assert.deepEqual(JSON.parse(JSON.stringify(noZone)), {
  zoneId: '',
  zoneLabel: '',
  badgeText: '',
  pinned: false,
  hasZone: false,
  zoneSource: '',
});

assert.equal(deviceCopyName({ name: 'houston-host', display_name: 'Houston GPU', id: '6af75e8652bb8c8c18ba347f' }), 'houston-host');
assert.equal(deviceCopyName({ name: '', display_name: 'Lab Box', id: '6af75e8652bb8c8c18ba347f' }), 'Lab Box');
assert.equal(deviceCopyName({ name: 'this device', legacy: true, is_self: true, id: 'self' }), '');
assert.equal(deviceCopyName({ name: 'this device', legacy: true, is_self: true, id: '6af75e8652bb8c8c18ba347f' }), '');
assert.equal(deviceCopyName({ name: '', display_name: '', id: '6af75e8652bb8c8c18ba347f' }), '');
assert.equal(deviceCopyName({ name: '', display_name: '', id: '' }), '');

// Exercise the real Name column copy button: build -> update -> click -> 2s live repaint -> recycled row reset.
(async () => {
  function fakeNode(tag) {
    const attrs = new Map();
    const classes = new Set();
    const listeners = new Map();
    return {
      tagName: String(tag).toUpperCase(),
      children: [],
      dataset: {},
      style: {},
      hidden: false,
      title: '',
      textContent: '',
      get className() { return [...classes].join(' '); },
      set className(v) { classes.clear(); String(v || '').split(/\s+/).filter(Boolean).forEach((c) => classes.add(c)); },
      classList: {
        add(c) { classes.add(c); },
        remove(c) { classes.delete(c); },
        contains(c) { return classes.has(c); },
        toggle(c, on) { if (on) classes.add(c); else classes.delete(c); },
      },
      setAttribute(k, v) { attrs.set(k, String(v)); if (k === 'class') this.className = v; },
      removeAttribute(k) { attrs.delete(k); },
      getAttribute(k) { return attrs.has(k) ? attrs.get(k) : (k === 'class' ? this.className : null); },
      append(...nodes) { this.children.push(...nodes); },
      appendChild(n) { this.children.push(n); return n; },
      replaceChildren(...nodes) { this.children = [...nodes]; },
      addEventListener(ev, fn) { listeners.set(ev, fn); },
      click() { const fn = listeners.get('click'); if (fn) fn({ stopPropagation() {} }); },
    };
  }
  const copied = [];
  const domRealm = {
    window: {
      MeshHarbor: { $: () => null, invoke: async () => ({}), show() {}, hide() {}, fmtRelative: () => '', on() {}, get: () => null, currentView: () => 'devices' },
      addEventListener() {},
    },
    document: {
      addEventListener() {},
      querySelectorAll: () => [],
      visibilityState: 'visible',
      createElement: (tag) => fakeNode(tag),
      createElementNS: (_ns, tag) => fakeNode(tag),
      createTextNode: (t) => ({ data: String(t) }),
    },
    navigator: { clipboard: { writeText: async (text) => { copied.push(text); } } },
    setTimeout,
    clearTimeout,
  };
  assert(source.includes('  const COLUMNS = ['));
  vm.runInNewContext(
    source.replace('  const COLUMNS = [', '  const COLUMNS = window.__COLUMNS = ['),
    domRealm,
  );
  const nameCol = domRealm.window.__COLUMNS.find((c) => c.key === 'name');
  const td = fakeNode('td');
  const cellState = nameCol.build(td);
  const ctx = { peerFor: () => null, selfConnected: true };
  const rowA = { id: '6af75e8652bb8c8c18ba347f', name: 'houston-host', display_name: 'Houston GPU', presence: 'online' };
  nameCol.update(cellState, rowA, ctx);
  assert.equal(cellState.title.textContent, 'Houston GPU');
  assert.equal(cellState.title.title, 'Houston GPU (houston-host)');
  assert.equal(cellState.sub, undefined);
  assert.equal(td.children.length, 1);
  assert.equal(cellState.copyBtn.hidden, false);
  assert.match(cellState.copyBtn.title, /houston-host/);

  cellState.copyBtn.click();
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(copied, ['houston-host']);
  assert.equal(cellState.copyBtn.classList.contains('is-copied'), true);
  assert.equal(cellState.copyIcon.getAttribute('hidden'), '');
  assert.equal(cellState.copyIcon.style.display, 'none');
  assert.equal(cellState.checkIcon.getAttribute('hidden'), null);
  assert.equal(cellState.checkIcon.style.display, '');

  // A 2s live repaint on the same device must keep the copied checkmark active.
  nameCol.update(cellState, rowA, ctx);
  assert.equal(cellState.copyBtn.classList.contains('is-copied'), true);
  assert.equal(cellState.copyBtn.title, 'Copied');

  // Recycling the row for a different device clears the copied state immediately.
  nameCol.update(cellState, { id: '6af75e8652bb8c8c18ba347e', name: 'siat45', presence: 'online' }, ctx);
  assert.equal(cellState.title.title, '');
  assert.equal(cellState.copyBtn.classList.contains('is-copied'), false);
  assert.equal(cellState.copyIcon.getAttribute('hidden'), null);
  assert.equal(cellState.copyIcon.style.display, '');
  assert.equal(cellState.checkIcon.getAttribute('hidden'), '');
  assert.equal(cellState.checkIcon.style.display, 'none');
  assert.match(cellState.copyBtn.title, /siat45/);
  clearTimeout(cellState.copyTimer);

  console.log('desktop devices-geo checks passed');
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
