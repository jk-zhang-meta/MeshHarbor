// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * Devices view (FR-84 D5c): the devices THIS device's private network lets it
 * see — itself included — as the org's server lists them, and how this device
 * reaches each of them right now.
 *
 * Two sources, merged:
 *   - the SERVER's list (`cmd_devices` → LocalAPI `Devices` → the daemon asks
 *     `/api/agent/self/devices` with the org's agent token): display names,
 *     OS, version, presence, MagicDNS, tags. Searched, sorted and paged on the
 *     server — the grid only renders a page. Asked every 30 s, and only while
 *     this view is on screen and the window is visible; at once on entering
 *     the view and on every search / sort / page / size / org change and after
 *     a Ping; after a failure the next ask backs off 30 → 60 → 120 s.
 *   - THIS node's live peer view (`cmd_device_view`, polled every 2 s by
 *     app.js): only the connection / RTT / online-dot / IPv6 cells are patched
 *     from it (a device's overlay node id ↔ PeerInfo.node_id, else its agent
 *     id ↔ PeerInfo.agent_id).
 *
 * Failure is a STATE, never an empty list:
 *   - a failed refresh keeps the last good page and says "showing data from
 *     N min ago — reason" (stale-while-error), with a sequence guard so a slow
 *     answer never overwrites a newer one;
 *   - a service older than the list (`unsupported_daemon`) or a server older
 *     than the route (`unsupported_server`) falls back to the pre-FR-84 table
 *     — the peers this device reaches directly — with a one-line "update the
 *     service/server" note, and keeps asking at the slowest cadence so the
 *     page upgrades itself once the service or server does;
 *   - any other failure with no page yet shows those same peers, plus the
 *     reason.
 *
 * The mesh graph (mesh.js) is fed from `cmd_mesh` on its own 60 s cadence.
 *
 * Every string here came from another device or the server: textContent
 * only, never innerHTML.
 */
(function () {
  'use strict';
  const R = window.MeshHarbor;
  const { $, invoke, show, hide, fmtRelative, on, get, isPersonalSignedIn, isInvitedOnly, navigate, currentView, formatGuiError } = R;
  const t = (key, params, fallback) =>
    window.MeshHarborI18n ? window.MeshHarborI18n.t(key, params) : fallback;

  function epochNow() {
    return typeof get === 'function' ? (get('authEpoch') || 0) : 0;
  }

  function formatErr(err, op) {
    if (typeof formatGuiError === 'function') return formatGuiError(err, op || 'devices');
    return err && typeof err === 'object' && 'message' in err ? String(err.message) : String(err);
  }

  function prefersReducedMotion() {
    try {
      return !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
    } catch (_) {
      return false;
    }
  }

  function patchReducedMotionMapAnimations() {
    const mgl = window.maplibregl;
    const proto = mgl && mgl.Map && mgl.Map.prototype;
    if (!proto || proto.__mhReducedMotionPatched) return;
    proto.__mhReducedMotionPatched = true;
    for (const method of ['flyTo', 'easeTo']) {
      const orig = proto[method];
      if (typeof orig !== 'function') continue;
      proto[method] = function patchedMapMotion(options, eventData) {
        if (prefersReducedMotion() && options && typeof options === 'object') {
          options = Object.assign({}, options, { duration: 0, animate: false });
        }
        return orig.call(this, options, eventData);
      };
    }
  }

  // ConnectionType (snake_case) → label; the badge class is `badge-<key>`.
  const CONN = {
    direct: 'Direct',
    relay: 'Relay',
    tunnel: 'Tunnel',
    blocked: 'Blocked',
    offline: 'Offline',
  };
  function connLabel(key) {
    return CONN[key] ? t('dv.conn.' + key, null, CONN[key]) : key;
  }
  function presenceLabel(pres) {
    if (pres === 'online') return t('dv.presence.online', null, 'online');
    if (pres === 'stale') return t('dv.presence.stale', null, 'stale');
    if (pres === 'offline') return t('dv.presence.offline', null, 'offline');
    return pres || '—';
  }
  function legacyWhat(code) {
    if (code === 'unsupported_daemon') return t('dv.legacy.daemon', null, 'device service');
    if (code === 'unsupported_server') return t('dv.legacy.server', null, 'server');
    return LEGACY[code] || code;
  }
  const PAGE_SIZES = [10, 25, 50, 100];
  const REFRESH_MS = 30000;
  const BACKOFF_MS = [30000, 60000, 120000];
  const MESH_MS = 60000;
  const SEARCH_DEBOUNCE_MS = 300;
  const CONN_PROBE_CONCURRENCY = 2;
  const CONN_PROBE_TIMEOUT_MS = 2500;
  // Shorter than the daemon's 15 s RTT prober cycle so manual Refresh / Ping
  // shows immediately and then hands back seamlessly to fresh daemon rtt_ms.
  const CONN_RTT_TTL_MS = 10000;
  const PING_RESULT_TTL_MS = 8000;
  const PRIMARY = 'primary';
  const PREF_PAGE_SIZE = 'meshharbor-desktop:devices-per-page';
  const PREF_VIZ_MODE = 'meshharbor-desktop:devices-viz-mode';
  // The two causes that mean "this cannot work until something is updated":
  // fall back to the peers table and name what to update.
  const LEGACY = { unsupported_daemon: 'device service', unsupported_server: 'server' };

  function normalizeVizMode(mode) {
    return mode === 'mesh' ? 'mesh' : 'globe';
  }

  const st = {
    org: null, // the enrollment label on screen
    page: 1,
    perPage: 25,
    q: '',
    sort: null, // a server sort key, or null = online first, then name
    dir: 'asc',
    presence: '', // '' | 'online' | 'offline' | 'stale' | 'unhealthy'
    access: '', // '' | 'owned' | 'invited' | 'ephemeral' | 'shared'
    os: '', // '' | 'linux' | 'windows' | 'macos' | 'android' | 'ios'
    role: '', // '' | 'vpn' | 'gpu' | 'relay'
    link: '', // '' | 'direct' | 'relay' | 'tunnel' | 'blocked' (local peer link filter)
    mode: 'server', // 'server' | 'legacy'
    vizMode: 'globe', // 'globe' | 'mesh'
    lastPage: null, // the last GOOD page for this org + query
    sharedRows: [], // cross-tenant received shared devices (primary org only)
    seenOrgIds: new Set(), // org device IDs seen across pages for current query
    lastGoodAt: 0,
    lastAskAt: 0,
    error: null, // {code, message, status} of the last failed ask
    failures: 0,
    seq: 0,
    applied: 0,
    inFlight: 0,
    nextAt: 0,
    timer: null,
    viewerNote: null, // why the last Connect landed in a browser tab, if it did
  };

  function hasActiveFilters(stateObj) {
    const s = stateObj || st;
    return Boolean(s.presence || s.access || s.os || s.role || s.link);
  }

  function serverHasUnifiedShared(page) {
    return Boolean(
      page &&
        ((page.facets && typeof page.facets.shared === 'number') ||
          (Array.isArray(page.items) && page.items.some((r) => r && r.is_shared))),
    );
  }

  function buildDevicesQueryPayload(stateObj, org) {
    const s = stateObj || st;
    const unified = serverHasUnifiedShared(s.lastPage);
    // v7.20+ servers support `access=shared` natively on `/api/agent/self/devices`.
    // For legacy v7.19 servers (no `facets.shared`), keep `access=shared` client-side.
    const access = s.access && (s.access !== 'shared' || unified) ? s.access : null;
    return {
      org: org === undefined ? orgArg() : org,
      page: s.access === 'shared' && !unified ? 1 : s.page,
      perPage: s.perPage,
      q: s.q || null,
      sort: s.sort,
      dir: s.sort ? s.dir : null,
      presence: s.presence || null,
      access,
      os: s.os || null,
      role: s.role || null,
      tag: null,
    };
  }

  function rowMatchesLinkFilter(row, linkFilter, peerForFn) {
    if (!linkFilter) return true;
    if (!row || row.is_self) return false;
    const p = typeof peerForFn === 'function' ? peerForFn(row) : null;
    if (!p) return false;
    const raw = String(p.connection || p.connection_type || 'offline').toLowerCase();
    const effective = p.stalled && (raw === 'direct' || raw === 'relay') ? 'blocked' : raw;
    return effective === String(linkFilter).toLowerCase();
  }

  function rowMatchesServerFilters(row, filters) {
    const f = filters || st;
    if (f.presence) {
      const pres = String(row.presence || '').toLowerCase();
      if (f.presence === 'unhealthy') {
        if (pres !== 'stale' && pres !== 'offline') return false;
      } else if (pres !== f.presence) {
        return false;
      }
    }
    if (f.access) {
      const invited = Boolean(row.invite);
      const ephemeral = Boolean(row.ephemeral);
      const shared = Boolean(row.shared);
      if (f.access === 'shared' && !shared) return false;
      if (f.access === 'owned' && (invited || ephemeral || shared)) return false;
      if (f.access === 'invited' && (!invited || shared)) return false;
      if (f.access === 'ephemeral' && (!ephemeral || shared)) return false;
    }
    if (f.os && String(row.os || '').toLowerCase() !== String(f.os).toLowerCase()) {
      return false;
    }
    if (f.role) {
      const vpnRole = row.vpn_role ? String(row.vpn_role).toLowerCase() : '';
      if (f.role === 'vpn' && !vpnRole) return false;
      if (f.role === 'vpn_exit' && vpnRole !== 'exit' && vpnRole !== 'both') return false;
      if (f.role === 'vpn_entry' && vpnRole !== 'entry' && vpnRole !== 'both') return false;
      if (f.role === 'gpu' && !row.gpu_server) return false;
      if (f.role === 'relay' && !row.is_relay) return false;
    }
    return true;
  }

  function hasActionableSharePermissions(rowOrPerms) {
    const p =
      rowOrPerms && typeof rowOrPerms === 'object'
        ? rowOrPerms.share_permissions && typeof rowOrPerms.share_permissions === 'object'
          ? rowOrPerms.share_permissions
          : rowOrPerms
        : {};
    // Remote viewer launch (`native_session.rs::verify_share_remote_target`) strictly requires DesktopView.
    return Boolean(p && p.desktop_view);
  }

  function isLiveSharedRow(row, nowMs) {
    if (!row || typeof row !== 'object') return false;
    const now = typeof nowMs === 'number' && Number.isFinite(nowMs) ? nowMs : Date.now();
    const exp = Number(row.share_expires_at_ms);
    return Number.isFinite(exp) && exp > now;
  }

  function liveSharedRows(rows, nowMs) {
    return (Array.isArray(rows) ? rows : []).filter((r) => isLiveSharedRow(r, nowMs));
  }

  function shareGrantRank(item) {
    const p = (item && item.permissions) || {};
    return (
      (p.desktop_control ? 16 : 0) +
      (p.desktop_view ? 8 : 0) +
      (p.ssh ? 4 : 0) +
      (p.files_write ? 2 : 0) +
      (p.files_read ? 1 : 0)
    );
  }

  function normalizeSharedDevices(items, nowMs) {
    const now = typeof nowMs === 'number' && Number.isFinite(nowMs) ? nowMs : Date.now();
    const bestByDevice = new Map();
    for (const item of Array.isArray(items) ? items : []) {
      if (!item || typeof item !== 'object') continue;
      if (item.revoked_at_ms != null) continue;
      const expiresAt = Number(item.expires_at_ms);
      if (!Number.isFinite(expiresAt) || expiresAt <= now) continue;
      if (item.device_deleted) continue;
      if (!isHex24(item.id) || !isHex24(item.device_id)) continue;
      const devId = String(item.device_id).toLowerCase();
      const prev = bestByDevice.get(devId);
      if (!prev) {
        bestByDevice.set(devId, item);
        continue;
      }
      const rankDiff = shareGrantRank(item) - shareGrantRank(prev);
      const expDiff = expiresAt - Number(prev.expires_at_ms);
      if (rankDiff > 0 || (rankDiff === 0 && (expDiff > 0 || (expDiff === 0 && String(item.id) < String(prev.id))))) {
        bestByDevice.set(devId, item);
      }
    }
    const out = [];
    for (const [devId, item] of bestByDevice) {
      const rawPres = String(item.device_presence || '').toLowerCase();
      const presence = rawPres === 'online' || rawPres === 'stale' || rawPres === 'offline' ? rawPres : 'offline';
      const perms = item.permissions && typeof item.permissions === 'object' ? item.permissions : {};
      out.push({
        kind: 'agent',
        id: devId,
        name: item.device_name || shortId(devId),
        display_name: item.device_display_name || null,
        os: item.device_os || '',
        version: item.device_version || '',
        presence,
        is_online: presence === 'online',
        last_seen_at: item.device_last_seen_at || '',
        tags: [],
        reachable: presence === 'online',
        is_self: false,
        shared: true,
        share_id: String(item.id).toLowerCase(),
        share_expires_at_ms: Number(item.expires_at_ms),
        share_owner: item.owner_username || null,
        share_permissions: {
          desktop_view: Boolean(perms.desktop_view),
          desktop_control: Boolean(perms.desktop_control),
          ssh: Boolean(perms.ssh),
          files_read: Boolean(perms.files_read),
          files_write: Boolean(perms.files_write),
        },
        share_ssh_account: item.ssh_account || null,
        gpu_server: Boolean(item.gpu_server),
      });
    }
    return out;
  }

  function mergeServerPageSharedRows(rawItems, sharedRows, nowMs) {
    const live = liveSharedRows(sharedRows, nowMs);
    const byId = new Map();
    for (const sr of live) {
      if (sr && sr.id) byId.set(String(sr.id).toLowerCase(), sr);
    }
    return (Array.isArray(rawItems) ? rawItems : []).map((item) => {
      if (!item || !item.is_shared) return item;
      const key = item.id ? String(item.id).toLowerCase() : '';
      if (key && byId.has(key)) {
        return byId.get(key);
      }
      return Object.assign({}, item, {
        shared: true,
        share_permissions: {
          desktop_view: false,
          desktop_control: false,
          ssh: Boolean(item.share_ssh),
          files_read: false,
          files_write: false,
        },
        share_ssh_account: item.share_account || null,
      });
    });
  }

  function dedupeSharedAgainstOrg(sharedRows, orgItems, seenOrgIds) {
    const orgIds = new Set();
    for (const r of Array.isArray(orgItems) ? orgItems : []) {
      if (r && r.id) orgIds.add(String(r.id).toLowerCase());
    }
    if (seenOrgIds) {
      for (const id of seenOrgIds) {
        if (id) orgIds.add(String(id).toLowerCase());
      }
    }
    return (Array.isArray(sharedRows) ? sharedRows : []).filter(
      (r) => r && r.id && !orgIds.has(String(r.id).toLowerCase()),
    );
  }

  function sharedRowMatchesQuery(row, rawQ) {
    const q = String(rawQ || '').trim().toLowerCase();
    if (!q) return true;
    const hay = [row.display_name, row.name, row.id, row.os, row.share_owner, row.version]
      .filter(Boolean)
      .map((v) => String(v).toLowerCase());
    return hay.some((v) => v.includes(q));
  }

  function filteredSharedRows(sharedRows, orgItems, filters, peerForFn, nowMs, seenOrgIds) {
    const f = filters || st;
    const org = f.org !== undefined ? f.org : st.org;
    if (!isPrimary(org)) return [];
    if (f.access && f.access !== 'shared') return [];
    const live = liveSharedRows(sharedRows, nowMs);
    const deduped = dedupeSharedAgainstOrg(live, orgItems, seenOrgIds);
    return deduped.filter((row) => {
      if (!sharedRowMatchesQuery(row, f.q)) return false;
      if (!rowMatchesServerFilters(row, f)) return false;
      if (f.link && !rowMatchesLinkFilter(row, f.link, peerForFn)) return false;
      return true;
    });
  }

  function sharedTooltip(row) {
    const p = (row && row.share_permissions) || {};
    const caps = [];
    if (p.desktop_control || p.desktop_view) caps.push(t('dv.share.capDesktop', null, 'Desktop'));
    if (p.ssh) caps.push(t('dv.share.capSsh', null, 'SSH'));
    if (p.files_read || p.files_write) caps.push(t('dv.share.capFiles', null, 'Files'));
    const capsText = caps.length ? caps.join(' · ') : t('dv.share.capNone', null, 'Limited');
    if (row && row.share_owner) {
      return t('dv.chip.sharedTip', { owner: row.share_owner, caps: capsText }, 'Shared by ' + row.share_owner + ' · ' + capsText);
    }
    return t('dv.chip.sharedTipNoOwner', { caps: capsText }, 'Shared device · ' + capsText);
  }

  function filterRowsLocally(rows, filters, peerForFn, includeServerDims) {
    const list = Array.isArray(rows) ? rows : [];
    const f = filters || st;
    return list.filter((row) => {
      if (includeServerDims && !rowMatchesServerFilters(row, f)) return false;
      if (f.link && !rowMatchesLinkFilter(row, f.link, peerForFn)) return false;
      return true;
    });
  }

  /**
   * What `cmd_open_remote` answered. The remote screen opens in a window of
   * its own; on macOS and Linux that window is an installed Chrome, Edge,
   * Chromium or Brave, and a machine with none of them gets a browser tab.
   */
  function viewerNoteFor(where) {
    return where === 'browser_tab'
      ? t(
          'dv.viewerNoteBrowserTab',
          null,
          'The remote screen opened in a tab of your default browser. Install Chrome, Edge, ' +
            'Chromium or Brave and it opens in a window of its own.',
        )
      : null;
  }
  const mesh = {
    view: null,
    error: null,
    failures: 0,
    lastGoodAt: 0,
    lastAskAt: 0,
    seq: 0,
    applied: 0,
    inFlight: 0,
    timer: null,
    renderDirty: false,
  };
  const mapFeed = {
    rows: null,
    lastAskAt: 0,
    seq: 0,
    applied: 0,
    inFlight: 0,
  };
  // Last Ping outcome per target (auto-clears after PING_RESULT_TTL_MS).
  const pingResults = new Map();
  // Connection-column manual-refresh / Ping RTT override (`overlay_ip -> { rttMs, at, probing, prevDaemonRtt }`).
  // Periodic automatic RTT refresh is owned solely by the daemon's `spawn_rtt_prober`
  // (surfaced via `PeerInfo.rtt_ms` over the 2 s deviceView poll, respecting OVERLAY_ON_DEMAND).
  const connRtt = new Map();
  const connProbe = {
    gen: 0,
    activeWorkers: 0,
    queue: [],
    queued: new Set(),
    inFlight: new Set(),
    attemptedAt: new Map(),
  };
  let orgGen = 0;
  // null = unseen, false = daemon was unavailable (timers cancelled), true = available
  let wasDvAvailable = null;

  let grid = null;
  let graph = null;
  let networkMap = null;
  let networkMapGen = 0;
  let searchTimer = null;

  /* ── small helpers ──────────────────────────────────────────────── */

  function setText(el, text) {
    if (el && el.textContent !== text) el.textContent = text;
  }
  function setClass(el, cls) {
    if (el && el.getAttribute('class') !== cls) el.setAttribute('class', cls);
  }
  function storageGet(key) {
    try {
      return window.localStorage.getItem(key);
    } catch (_) {
      return null;
    }
  }
  function storageSet(key, value) {
    try {
      window.localStorage.setItem(key, value);
    } catch (_) {
      /* blocked storage: the setting lasts for this run only */
    }
  }
  function shortId(id) {
    const s = String(id || '');
    return s.length > 10 ? s.slice(0, 8) + '…' : s;
  }
  function isHex24(s) {
    return /^[0-9a-f]{24}$/i.test(String(s || ''));
  }
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }

  function deviceCopyName(row) {
    const r = row || {};
    const technical = typeof r.name === 'string' ? r.name.trim() : '';
    if (technical && !(r.legacy && r.is_self && technical === 'this device')) return technical;
    const display = typeof r.display_name === 'string' ? r.display_name.trim() : '';
    return display;
  }

  function setSvgHidden(svg, isHidden) {
    if (!svg) return;
    if (isHidden) {
      svg.setAttribute('hidden', '');
      if (svg.style) svg.style.display = 'none';
    } else {
      svg.removeAttribute('hidden');
      if (svg.style) svg.style.display = '';
    }
  }

  function makeCopySvg(isCheck) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 16 16');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('class', 'dv-copy-icon');
    if (isCheck) {
      const path = document.createElementNS(ns, 'path');
      path.setAttribute('d', 'M3.5 8.5 6.5 11.5 12.5 4.5');
      path.setAttribute('fill', 'none');
      path.setAttribute('stroke', 'currentColor');
      path.setAttribute('stroke-width', '1.8');
      path.setAttribute('stroke-linecap', 'round');
      path.setAttribute('stroke-linejoin', 'round');
      svg.appendChild(path);
    } else {
      const rect = document.createElementNS(ns, 'rect');
      rect.setAttribute('x', '5.5');
      rect.setAttribute('y', '5.5');
      rect.setAttribute('width', '8');
      rect.setAttribute('height', '8');
      rect.setAttribute('rx', '1.5');
      rect.setAttribute('fill', 'none');
      rect.setAttribute('stroke', 'currentColor');
      rect.setAttribute('stroke-width', '1.4');
      const back = document.createElementNS(ns, 'path');
      back.setAttribute('d', 'M3.5 10.5H3a1.5 1.5 0 0 1-1.5-1.5V3A1.5 1.5 0 0 1 3 1.5h6A1.5 1.5 0 0 1 10.5 3v.5');
      back.setAttribute('fill', 'none');
      back.setAttribute('stroke', 'currentColor');
      back.setAttribute('stroke-width', '1.4');
      back.setAttribute('stroke-linecap', 'round');
      svg.append(rect, back);
    }
    return svg;
  }

  function fallbackCopyText(text) {
    if (typeof document === 'undefined' || !document.body || typeof document.execCommand !== 'function') {
      return false;
    }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    ta.style.pointerEvents = 'none';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = Boolean(document.execCommand('copy'));
    } catch (_) {
      ok = false;
    }
    ta.remove();
    return ok;
  }

  function copyText(text) {
    if (!text) return Promise.resolve(false);
    if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      return navigator.clipboard.writeText(text).then(
        () => true,
        () => fallbackCopyText(text),
      );
    }
    return Promise.resolve(fallbackCopyText(text));
  }

  function sarStem(s) {
    return String(s || '')
      .replace(/特别行政区$/u, '')
      .replace(/特別行政區$/u, '')
      .replace(/\s+s\.?a\.?r\.?$/iu, '')
      .trim();
  }

  /** Deduplicate `[country, region, city]` identically to Web UI's
   *  `ui/src/utils/deviceLocation.ts` (`新加坡 · 新加坡` → `新加坡`,
   *  `中国香港 · 香港` → `中国香港`, `中国 · 北京 · 北京市` → `中国 · 北京市`,
   *  while keeping `中国 · 吉林省 · 吉林市` intact). */
  function dedupeLocationParts(parts) {
    const kept = [];
    for (const raw of parts || []) {
      const seg = typeof raw === 'string' ? raw.trim() : '';
      if (!seg || seg === '-' || seg === '—') continue;
      const prev = kept[kept.length - 1];
      if (!prev) {
        kept.push(seg);
        continue;
      }
      const pStem = sarStem(prev);
      const sStem = sarStem(seg);
      if (
        prev.toLowerCase() === seg.toLowerCase() ||
        (sStem.length > 0 && pStem.toLowerCase() === sStem.toLowerCase())
      ) {
        continue;
      }
      if (sStem.length >= 2 && (pStem === '中国' + sStem || pStem === '中國' + sStem)) {
        continue;
      }
      if (seg === prev + '市') {
        kept[kept.length - 1] = seg;
        continue;
      }
      if (prev === seg + '市') {
        continue;
      }
      kept.push(seg);
    }
    return kept;
  }

  function cleanField(v) {
    const s = typeof v === 'string' ? v.trim() : '';
    return s && s !== '-' && s !== '—' ? s : '';
  }

  const KNOWN_ZONE_SOURCES = new Set([
    'pinned',
    'auto_physical',
    'auto_vpn_held',
    'auto_egress_ip',
    'auto_egress_fallback',
  ]);

  function formatDeviceLocation(row) {
    const r = row || {};
    const country = cleanField(r.country);
    const region = cleanField(r.region);
    const city = cleanField(r.city);
    const rawCode = cleanField(r.country_code).toUpperCase();
    const countryCode = /^[A-Z]{2}$/.test(rawCode) ? rawCode : '';
    const publicIp = cleanField(r.public_ip);
    const physicalIp = cleanField(r.physical_public_ip);
    const physicalSeenAt = cleanField(r.physical_seen_at);
    const defaultRouteVpn = Boolean(r.default_route_vpn);
    const locationText = dedupeLocationParts([country, region, city]).join(' · ');
    return {
      locationText,
      countryCode,
      publicIp,
      physicalIp,
      physicalSeenAt,
      defaultRouteVpn,
      hasAny: Boolean(locationText || countryCode || publicIp || physicalIp),
    };
  }

  /** A length in whole units: `3 d 4 h`, `5 h 12 min`, `7 min` — never
   *  `0 min` while time is left. */
  function formatInviteSpan(ms) {
    const s = Math.max(0, Math.floor(ms / 1000));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d >= 1) return t('dv.invite.dh', { d, h }, d + ' d ' + h + ' h');
    if (h >= 1) return t('dv.invite.hm', { h, m }, h + ' h ' + m + ' min');
    const mm = Math.max(m, s > 0 ? 1 : 0);
    return t('dv.invite.m', { m: mm }, mm + ' min');
  }

  /** An invited device's access window (`invite` on the row: the union of its
   *  live invitations — the earliest join, the latest deadline) → what its
   *  badge says, counted at `now`; null for a window that cannot be read. */
  function inviteFacts(win, now) {
    if (!win) return null;
    const joined = Date.parse(win.joined_at);
    const until = Date.parse(win.access_until);
    if (!Number.isFinite(joined) || !Number.isFinite(until)) return null;
    const fmt = (ms) =>
      typeof R.fmtLocaleDateTime === 'function' ? R.fmtLocaleDateTime(ms) : new Date(ms).toLocaleString();
    const left = until - now;
    return {
      joined: fmt(joined),
      ends: fmt(until),
      total: formatInviteSpan(until - joined),
      remaining: left > 0 ? formatInviteSpan(left) : t('dv.invite.ended', null, 'ended'),
      expired: left <= 0,
      endingSoon: left > 0 && left <= 3600000,
    };
  }

  /** The badge's hover text: four lines under a heading. */
  function inviteTooltip(win, now) {
    const f = inviteFacts(win, now);
    if (!f) return '';
    return [
      t('dv.invite.title', null, 'Invited device'),
      t('dv.invite.joined', { when: f.joined }, 'Joined: ' + f.joined),
      t('dv.invite.ends', { when: f.ends }, 'Ends: ' + f.ends),
      t('dv.invite.total', { span: f.total }, 'Total: ' + f.total),
      t('dv.invite.remaining', { span: f.remaining }, 'Remaining: ' + f.remaining),
    ].join('\n');
  }

  function formatDeviceZone(row) {
    const r = row || {};
    const pinnedId = cleanField(r.pinned_zone_id);
    const effectiveId = cleanField(r.effective_zone_id);
    const effectiveName = cleanField(r.effective_zone_name);
    const pinned = Boolean(pinnedId);
    const zoneId = effectiveId || pinnedId;
    const zoneLabel = effectiveName || effectiveId || pinnedId;
    const hasZone = Boolean(zoneLabel);
    const rawSource = cleanField(r.zone_source);
    const zoneSource = KNOWN_ZONE_SOURCES.has(rawSource) ? rawSource : '';
    return {
      zoneId,
      zoneLabel,
      badgeText: hasZone ? zoneLabel : '',
      pinned,
      hasZone,
      zoneSource,
    };
  }
  /** "less than a minute ago" / "N min ago" / "N h ago" — how old the data
   *  on screen is. */
  function agoText(epochMs) {
    const s = Math.max(0, (Date.now() - epochMs) / 1000);
    if (s < 60) return t('time.lessThanMinAgo', null, 'less than a minute ago');
    const m = Math.round(s / 60);
    if (m < 60) return t('time.minAgo', { n: m }, m + ' min ago');
    const h = Math.round(m / 60);
    return t('time.hourAgo', { n: h }, h + ' h ago');
  }

  function invitedOnly() {
    if (isInvitedOnly) return Boolean(isInvitedOnly());
    const s = get('status');
    return Boolean(s && s.enrolled && s.personal_enrolled === false);
  }

  /** Fail closed until auth/status resolves and confirms personal enrollment. */
  function isPersonalReady() {
    if (typeof isPersonalSignedIn === 'function') return Boolean(isPersonalSignedIn());
    const s = get ? get('status') : null;
    if (!s || invitedOnly()) return false;
    if (typeof s.personal_enrolled === 'boolean') return s.personal_enrolled;
    return Boolean(s.enrolled);
  }

  function isAuthResolved() {
    const a = get ? get('auth') : null;
    if (a !== null && a !== undefined) return a.phase !== 'checking';
    const s = get ? get('status') : null;
    return s !== null && s !== undefined;
  }

  /** On screen: the Devices view is current, visible, and confirmed personal. */
  function active() {
    return currentView() === 'devices' && document.visibilityState === 'visible' && isPersonalReady();
  }

  const COMPAT_CODES = new Set([
    'unsupported_daemon',
    'unsupported_server',
    'not_enrolled',
    'daemon_unreachable',
  ]);

  /** A rejected cmd_devices / cmd_mesh carries `{code, message, status?}`. */
  function parseFailure(err) {
    let rawObj = null;
    if (err && typeof err === 'object' && typeof err.code === 'string') {
      rawObj = err;
    } else {
      const text = err && typeof err === 'object' && 'message' in err ? String(err.message) : String(err || '');
      try {
        const parsed = JSON.parse(text);
        if (parsed && typeof parsed === 'object' && typeof parsed.code === 'string') {
          rawObj = parsed;
        }
      } catch (_) {
        /* not JSON — a bridge-level rejection */
      }
    }
    if (rawObj) {
      const lowCode = String(rawObj.code).trim().toLowerCase();
      if (COMPAT_CODES.has(lowCode) || (rawObj.code === lowCode && 'message' in rawObj)) {
        const nestedMsg = rawObj.message != null ? String(rawObj.message) : lowCode;
        return {
          code: lowCode,
          message: formatErr(nestedMsg, 'devices'),
          status: rawObj.status,
        };
      }
    }
    const parsedGui = R.parseGuiError ? R.parseGuiError(err) : null;
    if (parsedGui) {
      return { code: parsedGui.code || 'error', message: formatErr(err, 'devices') };
    }
    return { code: 'error', message: formatErr(err, 'devices') };
  }

  /* ── orgs ───────────────────────────────────────────────────────── */

  function orgRows(dv) {
    const view = dv !== undefined ? dv : get('deviceView');
    const all = (view && view.status && view.status.orgs) || [];
    return all.filter((o) => !o.temporary);
  }
  function primaryLabel() {
    const p = orgRows().find((o) => o.primary);
    return (p && p.label) || PRIMARY;
  }
  function isPrimary(label) {
    return !label || label === PRIMARY || label === primaryLabel();
  }
  /** What the commands get: nothing for the primary, else the label. */
  function orgArg() {
    return isPrimary(st.org) ? null : st.org;
  }
  function prefKey() {
    return 'meshharbor-desktop:grid-cols:' + (st.org || PRIMARY) + ':devices';
  }

  /** This device's live peers for the org on screen. A single-org daemon
   *  stamps no org on its peers — those are the primary's. Peers belonging to
   *  temporary invitation orgs are always excluded. */
  function orgPeers(dv) {
    const peers = (dv && dv.peers) || [];
    const tempOrgs = new Set(
      ((dv && dv.status && dv.status.orgs) || [])
        .filter((o) => o.temporary)
        .map((o) => o.label),
    );
    const primary = isPrimary(st.org);
    return peers.filter((p) => {
      if (p.org && tempOrgs.has(p.org)) return false;
      return p.org ? p.org === st.org : primary;
    });
  }

  /* ── the live merge ─────────────────────────────────────────────── */

  function liveContext() {
    const dv = get('deviceView');
    const byNode = new Map();
    const byAgent = new Map();
    for (const p of orgPeers(dv)) {
      if (p.node_id) byNode.set(p.node_id, p);
      if (p.agent_id) byAgent.set(p.agent_id, p);
    }
    const orgRow = orgRows().find((o) => o.label === st.org);
    const connected = orgRow
      ? !!orgRow.connected
      : !!(dv && dv.status && dv.status.connected);
    return {
      peerFor(row) {
        if (row.is_self) return null;
        return (
          (row.overlay_node_id && byNode.get(row.overlay_node_id)) ||
          (row.kind === 'agent' && row.id && byAgent.get(row.id)) ||
          null
        );
      },
      selfConnected: connected,
    };
  }

  /* ── columns ────────────────────────────────────────────────────── */
  // Mirrors the web grid's catalog (ui/src/components/admin/AgentsSection.vue)
  // with the same server sort keys (crates/api/src/routes/device.rs
  // SORT_KEYS), plus the two columns only this device can fill: its live
  // Connection (+RTT) and a Ping. Actions stay leftmost, as on the web, so
  // they never fall off the right edge of a narrow window.

  function textCol(key, title, sort, value, cls) {
    return {
      key,
      title,
      sort,
      cls,
      build(td) {
        return { td };
      },
      update(s, row) {
        setText(s.td, value(row) || '—');
      },
    };
  }

  const COLUMNS = [
    {
      key: 'actions',
      title: '',
      chooserTitle: () => t('dv.col.actions', null, 'Actions'),
      cls: 'dv-col-actions',
      build(td) {
        const s = {
          agentId: null,
          shareId: null,
          shareExpiresAtMs: null,
        };

        const btn = el('button', 'sm', t('dv.action.connect', null, 'Connect'));
        btn.type = 'button';
        btn.title = t('dv.action.connectTip', null, 'Remote control (does not lock the remote screen)');
        btn.addEventListener('click', async () => {
          if ((!s.agentId && !s.shareId) || !isPersonalReady()) return;
          if (s.shareId && !(Number.isFinite(s.shareExpiresAtMs) && s.shareExpiresAtMs > Date.now())) {
            paint();
            return;
          }
          const epoch = epochNow();
          btn.disabled = true;
          try {
            const where = s.shareId
              ? await invoke('cmd_open_shared_remote', { shareId: s.shareId })
              : await invoke('cmd_open_remote', { agentId: s.agentId, org: orgArg() });
            if (!isPersonalReady() || epoch !== epochNow()) return;
            btn.classList.remove('is-error');
            st.viewerNote = viewerNoteFor(where);
            // Say it now; the next paint keeps it (paintNotes).
            const noteEl = $('dv-grid-status');
            if (st.viewerNote && noteEl) {
              setText(noteEl, st.viewerNote);
              noteEl.hidden = false;
            }
          } catch (err) {
            if (!isPersonalReady() || epoch !== epochNow()) return;
            btn.title = formatErr(err, s.shareId ? 'open_shared_remote' : 'open_remote');
            btn.classList.add('is-error');
            st.viewerNote = null;
          } finally {
            btn.disabled = false;
          }
        });

        td.appendChild(btn);
        s.btn = btn;
        return s;
      },
      update(s, row) {
        const prevAgent = s.agentId;
        const prevShare = s.shareId;
        // Agents only (a tunnel client has no screen), never this device.
        if (row.shared) {
          const ok =
            row.kind === 'agent' &&
            !row.is_self &&
            isHex24(row.share_id) &&
            isLiveSharedRow(row) &&
            hasActionableSharePermissions(row);
          s.shareId = ok ? row.share_id : null;
          s.shareExpiresAtMs = ok ? Number(row.share_expires_at_ms) : null;
          s.agentId = ok && isHex24(row.id) ? row.id : null;
          s.btn.hidden = !ok;
        } else {
          const ok = row.kind === 'agent' && !row.is_self && isHex24(row.id);
          s.shareId = null;
          s.shareExpiresAtMs = null;
          s.agentId = ok ? row.id : null;
          s.btn.hidden = !ok;
        }
        if (s.agentId !== prevAgent || s.shareId !== prevShare) {
          s.btn.classList.remove('is-error');
          s.btn.title = t('dv.action.connectTip', null, 'Remote control (does not lock the remote screen)');
        }
      },
    },
    {
      key: 'name',
      title: () => t('dv.col.name', null, 'Name'),
      sort: 'name',
      live: true,
      cls: 'dv-col-name',
      build(td) {
        const line = el('div', 'dv-name-line');
        const dot = el('span', 'dot dot-off');
        const title = el('span', 'dv-name-title');
        const copyBtn = el('button', 'dv-copy-btn');
        copyBtn.type = 'button';
        copyBtn.hidden = true;
        const copyIcon = makeCopySvg(false);
        const checkIcon = makeCopySvg(true);
        setSvgHidden(checkIcon, true);
        copyBtn.append(copyIcon, checkIcon);
        const chips = el('span', 'dv-chips');
        line.append(dot, title, copyBtn, chips);
        const sub = el('div', 'muted small dv-sub');
        sub.hidden = true;
        td.append(line, sub);
        const stCell = {
          dot,
          title,
          copyBtn,
          copyIcon,
          checkIcon,
          chips,
          sub,
          chipKey: null,
          copyName: '',
          copied: false,
          copyTimer: null,
        };
        copyBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          const value = stCell.copyName;
          if (!value) return;
          copyText(value).then((ok) => {
            if (!ok || stCell.copyName !== value) return;
            stCell.copied = true;
            copyBtn.classList.add('is-copied');
            setSvgHidden(copyIcon, true);
            setSvgHidden(checkIcon, false);
            copyBtn.title = t('dv.copied', null, 'Copied');
            clearTimeout(stCell.copyTimer);
            stCell.copyTimer = setTimeout(() => {
              stCell.copied = false;
              copyBtn.classList.remove('is-copied');
              setSvgHidden(copyIcon, false);
              setSvgHidden(checkIcon, true);
              copyBtn.title = stCell.copyName
                ? t('dv.copyNameTip', { name: stCell.copyName }, 'Copy name for SSH (' + stCell.copyName + ')')
                : '';
            }, 1600);
          });
        });
        return stCell;
      },
      update(s, row, ctx) {
        // The dot is THIS node's live view when it has the peer; otherwise
        // the server's presence (stale = amber).
        const peer = ctx.peerFor(row);
        let cls;
        let tip;
        if (row.is_self) {
          cls = ctx.selfConnected ? 'dot dot-on' : 'dot dot-warn';
          tip = ctx.selfConnected
            ? t('dv.dot.selfConnected', null, 'connected to the server')
            : t('dv.dot.selfDisconnected', null, 'not connected to the server');
        } else if (peer) {
          cls = peer.online ? 'dot dot-on' : 'dot dot-off';
          tip = peer.online
            ? t('dv.dot.peerOnline', null, 'reachable on the private network')
            : t('dv.dot.peerOffline', null, 'not reachable right now');
        } else {
          cls =
            row.presence === 'online' ? 'dot dot-on' : row.presence === 'stale' ? 'dot dot-warn' : 'dot dot-off';
          tip = row.presence
            ? t('dv.dot.serverPresence', { presence: presenceLabel(row.presence) }, 'server: ' + row.presence)
            : '';
        }
        setClass(s.dot, cls);
        if (s.dot.title !== tip) s.dot.title = tip;
        setText(s.title, row.display_name || row.name || shortId(row.id));
        const copyName = deviceCopyName(row);
        if (copyName !== s.copyName) {
          s.copyName = copyName;
          if (s.copied) {
            clearTimeout(s.copyTimer);
            s.copied = false;
            s.copyBtn.classList.remove('is-copied');
            setSvgHidden(s.copyIcon, false);
            setSvgHidden(s.checkIcon, true);
          }
        }
        s.copyBtn.hidden = !copyName;
        if (copyName) {
          const copyTip = t('dv.copyNameTip', { name: copyName }, 'Copy name for SSH (' + copyName + ')');
          if (s.copyBtn.getAttribute('aria-label') !== copyTip) s.copyBtn.setAttribute('aria-label', copyTip);
          const wantedTitle = s.copied ? t('dv.copied', null, 'Copied') : copyTip;
          if (s.copyBtn.title !== wantedTitle) s.copyBtn.title = wantedTitle;
        }
        // The machine's own name, muted, when an admin label replaces it.
        const showSub = !!(row.display_name && row.name && row.display_name !== row.name);
        setText(s.sub, showSub ? row.name : '');
        s.sub.hidden = !showSub;
        const zone = formatDeviceZone(row);
        const lang = window.MeshHarborI18n ? window.MeshHarborI18n.getLang() : 'en';
        const sp = row.shared && row.share_permissions ? row.share_permissions : null;
        const shareKey = row.shared
          ? 'sh:' +
            (row.share_id || '') +
            ':' +
            (row.share_owner || '') +
            ':' +
            (sp
              ? (sp.desktop_view ? 'v' : '') +
                (sp.desktop_control ? 'c' : '') +
                (sp.ssh ? 's' : '') +
                (sp.files_read ? 'r' : '') +
                (sp.files_write ? 'w' : '')
              : '') +
            '|'
          : '';
        const chipKey =
          lang +
          '|' +
          (row.is_self ? 's' : '') +
          (row.ephemeral ? 'e' : '') +
          shareKey +
          (row.invite ? 'i:' + row.invite.joined_at + '/' + row.invite.access_until + '|' : '') +
          (zone.hasZone ? (zone.pinned ? 'zp:' : 'za:') + zone.zoneLabel : '');
        if (chipKey !== s.chipKey) {
          const chips = [];
          if (row.is_self) chips.push(el('span', 'chip chip-self', t('dv.chip.thisDevice', null, 'this device')));
          if (row.shared) {
            const c = el('span', 'chip chip-shared', t('dv.chip.shared', null, 'Shared'));
            c.title = sharedTooltip(row);
            chips.push(c);
          }
          if (row.ephemeral) {
            const c = el('span', 'chip chip-warn', t('dv.chip.ephemeral', null, 'ephemeral'));
            c.title = t('dv.chip.ephemeralTip', null, 'Removes itself after inactivity or on a clean shutdown; removal is final');
            chips.push(c);
          }
          const invite = row.invite;
          const facts = inviteFacts(invite, Date.now());
          if (facts) {
            const soon = facts.expired || facts.endingSoon;
            const c = el('span', 'chip ' + (soon ? 'chip-warn' : 'chip-guest'), t('dv.chip.invited', null, 'invited'));
            c.title = inviteTooltip(invite, Date.now());
            // "Remaining" is counted when the pointer arrives, not when the
            // row was drawn: the chip is rebuilt only when the window changes.
            c.addEventListener('mouseenter', () => {
              c.title = inviteTooltip(invite, Date.now());
            });
            chips.push(c);
          }
          if (zone.hasZone) {
            const cls = 'chip dv-chip-zone' + (zone.pinned ? ' is-pinned' : '');
            const c = el('span', cls);
            if (zone.pinned) {
              const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
              svg.setAttribute('viewBox', '0 0 16 16');
              svg.setAttribute('aria-hidden', 'true');
              svg.setAttribute('class', 'dv-pin-icon');
              const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
              path.setAttribute(
                'd',
                'M9.8 1.7a1 1 0 0 1 1.4 0l3.1 3.1a1 1 0 0 1-.2 1.6l-2.3 1.2-.8 2.9a1 1 0 0 1-1.7.4L6.7 8.3 2.9 12.1l-.9.2.2-.9 3.8-3.8-2.6-2.6a1 1 0 0 1 .4-1.7l2.9-.8 1.2-2.3a1 1 0 0 1 1.9-.5Z',
              );
              path.setAttribute('fill', 'currentColor');
              svg.appendChild(path);
              c.appendChild(svg);
            }
            c.appendChild(document.createTextNode(zone.badgeText));
            c.dataset.zoneId = zone.zoneId;
            c.dataset.pinned = zone.pinned ? '1' : '0';
            c.title = zone.pinned
              ? t(
                  'dv.chip.zonePinned',
                  { zone: zone.zoneLabel },
                  'Logical network zone: ' + zone.zoneLabel + ' (pinned — locked regardless of GeoIP)',
                )
              : t(
                  'dv.chip.zoneAuto',
                  { zone: zone.zoneLabel },
                  'Logical network zone: ' + zone.zoneLabel + ' (auto-matched by public IP location)',
                );
            chips.push(c);
          }
          s.chips.replaceChildren(...chips);
          s.chipKey = chipKey;
        }
      },
    },
    {
      key: 'connection',
      title: () => t('dv.col.connection', null, 'Connection'),
      live: true,
      cls: 'dv-col-conn',
      build(td) {
        const badge = el('span', 'badge badge-offline');
        const rtt = el('span', 'muted small');
        const note = el('span', 'muted small');
        td.append(badge, rtt, note);
        return { badge, rtt, note };
      },
      update(s, row, ctx) {
        if (row.is_self) {
          s.badge.hidden = true;
          setText(s.rtt, '');
          setText(s.note, t('dv.chip.thisDevice', null, 'this device'));
          return;
        }
        if (row.shared) {
          s.badge.hidden = false;
          setText(s.rtt, '');
          if (s.rtt && s.rtt.classList) s.rtt.classList.remove('is-probing');
          if (row.presence === 'online') {
            setClass(s.badge, 'badge badge-shared');
            setText(s.badge, t('dv.conn.shared', null, 'Shared'));
            s.badge.title = t('dv.conn.sharedOnlineTip', null, 'Reachable via shared remote session');
          } else if (row.presence === 'stale') {
            setClass(s.badge, 'badge badge-tunnel');
            setText(s.badge, presenceLabel('stale'));
            s.badge.title = t('dv.conn.sharedOfflineTip', null, 'Shared device is not currently reachable');
          } else {
            setClass(s.badge, 'badge badge-offline');
            setText(s.badge, connLabel('offline'));
            s.badge.title = t('dv.conn.sharedOfflineTip', null, 'Shared device is not currently reachable');
          }
          setText(s.note, '');
          s.note.title = '';
          return;
        }
        const p = ctx.peerFor(row);
        if (!p) {
          s.badge.hidden = true;
          setText(s.rtt, '');
          setText(s.note, '—');
          s.note.title = t('dv.peerNotInList', null, 'Not in this device’s live peer list');
          return;
        }
        const key = String(p.connection || 'offline').toLowerCase();
        const stalled = p.stalled && (key === 'direct' || key === 'relay');
        s.badge.hidden = false;
        setClass(s.badge, 'badge badge-' + (stalled ? 'blocked' : key));
        setText(s.badge, stalled ? t('dv.conn.stalled', null, 'Stalled') : connLabel(key));
        // For a relayed peer, which relay and both endpoints (same-vs-cross
        // worker triage), as the CLI's CONN column says it.
        const kind = p.relay_kind ? p.relay_kind + (p.relay_transport ? '/' + p.relay_transport : '') : '';
        const tip =
          p.relay_local || p.relay_dst
            ? 'relay' + (kind ? ' ' + kind : '') + ' ' + (p.relay_local || '?') + ' → ' + (p.relay_dst || '?')
            : kind;
        if (s.badge.title !== tip) s.badge.title = tip;
        const ip = (p && p.overlay_ip) || row.overlay_ip || null;
        let probed = ip ? connRtt.get(ip) : null;
        if (
          probed &&
          !probed.probing &&
          p.rtt_ms != null &&
          probed.prevDaemonRtt !== undefined &&
          p.rtt_ms !== probed.prevDaemonRtt
        ) {
          connRtt.delete(ip);
          probed = null;
        }
        const freshProbed = probed && probed.rttMs != null && Date.now() - probed.at < CONN_RTT_TTL_MS;
        let rttText = '';
        if (probed && probed.probing) {
          rttText = ' · …';
        } else if (freshProbed) {
          rttText = ' · ' + probed.rttMs + ' ms';
        } else if (p.rtt_ms != null) {
          rttText = ' · ' + p.rtt_ms + ' ms';
        }
        setText(s.rtt, rttText);
        if (s.rtt && s.rtt.classList) s.rtt.classList.toggle('is-probing', !!(probed && probed.probing));
        setText(s.note, '');
      },
    },
    {
      key: 'ping',
      title: () => t('dv.col.ping', null, 'Ping'),
      live: true,
      cls: 'ping-cell',
      build(td) {
        const btn = el('button', 'sm', t('dv.col.ping', null, 'Ping'));
        btn.type = 'button';
        const out = el('span', 'ping-result');
        const s = { btn, out, target: null, busy: false };
        btn.addEventListener('click', () => void runPing(s));
        td.append(btn, document.createTextNode(' '), out);
        return s;
      },
      update(s, row, ctx) {
        const p = ctx.peerFor(row);
        s.target = row.is_self ? null : (p && p.overlay_ip) || row.overlay_ip || null;
        s.btn.hidden = !!row.is_self;
        if (s.busy) return;
        s.btn.disabled = !s.target;
        s.btn.title = s.target
          ? t('dv.ping.tip', { ip: s.target }, 'Ping ' + s.target + ' over the private network')
          : t('dv.ping.noIp', null, 'No overlay address to ping');
        paintPing(s.out, s.target ? pingResults.get(s.target) : null);
      },
    },
    {
      key: 'status',
      title: () => t('dv.col.status', null, 'Status'),
      sort: 'status',
      build(td) {
        const chip = el('span', 'chip chip-muted');
        td.appendChild(chip);
        return { chip };
      },
      update(s, row) {
        const pres = row.presence || '';
        const cls = pres === 'online' ? 'chip chip-ok' : pres === 'stale' ? 'chip chip-warn' : 'chip chip-muted';
        setClass(s.chip, cls);
        setText(s.chip, presenceLabel(pres));
      },
    },
    textCol('os', () => t('dv.col.os', null, 'OS'), 'os', (r) => r.os),
    textCol('version', () => t('dv.col.version', null, 'Version'), 'version', (r) => {
      if (!r.version) return '';
      const d = typeof R.formatDisplayVersion === 'function' ? R.formatDisplayVersion(r.version) : String(r.version);
      return /^[1-9]\d*(\.[1-9]\d*)?$/.test(d) ? 'v' + d : d;
    }, 'mono'),
    {
      key: 'location',
      title: () => t('dv.col.location', null, 'Public IP & Location'),
      cls: 'dv-col-location',
      build(td) {
        const empty = el('span', 'muted small', '—');
        const box = el('div', 'dv-loc-cell');
        box.hidden = true;
        const primary = el('div', 'dv-loc-primary');
        const code = el('span', 'geo-code-pill');
        code.hidden = true;
        const locText = el('span', 'dv-loc-text');
        primary.append(code, locText);
        const secondary = el('div', 'dv-loc-ip muted small mono');
        const ip = el('span', 'dv-loc-ip-val');
        const copyMark = el('span', 'dv-loc-copied');
        copyMark.hidden = true;
        secondary.append(ip, copyMark);
        box.append(primary, secondary);
        td.append(empty, box);
        const stCell = { empty, box, code, locText, secondary, ip, copyMark, currentIp: '', timer: null };
        secondary.addEventListener('click', () => {
          if (!stCell.currentIp || !navigator.clipboard || !navigator.clipboard.writeText) return;
          navigator.clipboard.writeText(stCell.currentIp).then(
            () => {
              setText(stCell.copyMark, ' ✓');
              stCell.copyMark.hidden = false;
              clearTimeout(stCell.timer);
              stCell.timer = setTimeout(() => {
                stCell.copyMark.hidden = true;
              }, 1600);
            },
            () => {},
          );
        });
        return stCell;
      },
      update(s, row) {
        const loc = formatDeviceLocation(row);
        if (!loc.hasAny) {
          s.box.hidden = true;
          s.empty.hidden = false;
          s.currentIp = '';
          return;
        }
        s.empty.hidden = true;
        s.box.hidden = false;
        setText(s.code, loc.countryCode);
        s.code.hidden = !loc.countryCode;
        setText(s.locText, loc.locationText || '—');
        setText(s.ip, loc.publicIp || '—');
        s.currentIp = loc.publicIp;
        s.secondary.classList.toggle('is-copyable', Boolean(loc.publicIp));
        const tip = loc.publicIp
          ? t('dv.copyIpTip', { ip: loc.publicIp }, 'Click to copy public IP (' + loc.publicIp + ')')
          : '';
        if (s.secondary.title !== tip) s.secondary.title = tip;
      },
    },
    {
      key: 'overlay_ip',
      title: () => t('dv.col.overlayIp', null, 'Overlay IP'),
      sort: 'overlay_ip',
      live: true,
      cls: 'mono',
      build(td) {
        const v4 = document.createTextNode('');
        const v6 = el('div', 'muted small mono');
        v6.hidden = true;
        td.append(v4, v6);
        return { v4, v6 };
      },
      update(s, row, ctx) {
        const text = row.overlay_ip || '—';
        if (s.v4.data !== text) s.v4.data = text;
        const p = ctx.peerFor(row);
        const six = (p && p.overlay_ip6) || '';
        setText(s.v6, six);
        s.v6.hidden = !six;
      },
    },
    textCol('magic_dns', () => t('dv.col.magicDns', null, 'MagicDNS'), 'magic_dns', (r) => r.magic_dns_fqdn || r.magic_dns_name, 'mono small'),
    {
      key: 'tags',
      title: () => t('dv.col.tags', null, 'Tags'),
      build(td) {
        return { td, sig: null };
      },
      update(s, row) {
        const tags = Array.isArray(row.tags) ? row.tags : [];
        const sig = tags.join('\u0000');
        if (sig === s.sig) return;
        s.sig = sig;
        if (!tags.length) {
          s.td.replaceChildren(document.createTextNode('—'));
          return;
        }
        s.td.replaceChildren(...tags.map((tag) => el('span', 'tag-chip', tag)));
      },
    },
    textCol('kind', () => t('dv.col.kind', null, 'Kind'), 'kind', (r) =>
      r.kind === 'tunnel_client'
        ? t('dv.kind.tunnel', null, 'tunnel')
        : r.kind
          ? t('dv.kind.device', null, 'device')
          : '',
    ),
    {
      key: 'last_seen_at',
      title: () => t('dv.col.lastSeen', null, 'Last seen'),
      sort: 'last_seen_at',
      cls: 'small',
      build(td) {
        return { td };
      },
      update(s, row) {
        const ts = row.last_seen_at ? Date.parse(row.last_seen_at) : NaN;
        setText(s.td, Number.isFinite(ts) ? fmtRelative(ts) : '—');
        const title = Number.isFinite(ts)
          ? (typeof R.fmtLocaleDateTime === 'function' ? R.fmtLocaleDateTime(ts) : new Date(ts).toLocaleString())
          : '';
        if (s.td.title !== title) s.td.title = title;
      },
    },
  ];

  function rowKey(row) {
    return row.legacy ? 'peer:' + (row.overlay_node_id || row.id) : (row.kind || 'agent') + ':' + row.id;
  }

  /* ── Ping & manual Refresh RTT probing ──────────────────────────── */

  function patchRowsForIp(ip) {
    if (!grid) return;
    if (typeof grid.patchLiveKey !== 'function') {
      grid.patchLive();
      return;
    }
    const dv = get('deviceView');
    if (!dv || !dv.available) return;
    const ctx = liveContext();
    const rows = currentRows(dv).rows || [];
    for (const row of rows) {
      if (!row || row.is_self) continue;
      const p = ctx.peerFor(row);
      const rowIp = (p && p.overlay_ip) || row.overlay_ip || null;
      if (rowIp === ip) grid.patchLiveKey(rowKey(row));
    }
  }

  function daemonRttForIp(ip) {
    const dv = get('deviceView');
    if (!dv || !dv.available) return null;
    for (const p of orgPeers(dv)) {
      if (p && p.overlay_ip === ip) return p.rtt_ms != null ? p.rtt_ms : null;
    }
    return null;
  }

  function clearPingResult(target, expectedOrgGen) {
    if (expectedOrgGen != null && expectedOrgGen !== orgGen) return;
    const prev = pingResults.get(target);
    if (!prev) return;
    if (prev.timer) clearTimeout(prev.timer);
    pingResults.delete(target);
    patchRowsForIp(target);
  }

  function clearAllPingResults() {
    for (const entry of pingResults.values()) {
      if (entry && entry.timer) clearTimeout(entry.timer);
    }
    pingResults.clear();
  }

  function setPingResult(target, result, expectedOrgGen) {
    if (expectedOrgGen != null && expectedOrgGen !== orgGen) return;
    const prev = pingResults.get(target);
    if (prev && prev.timer) clearTimeout(prev.timer);
    const myOrgGen = expectedOrgGen != null ? expectedOrgGen : orgGen;
    const entry = Object.assign({}, result, {
      timer: setTimeout(() => clearPingResult(target, myOrgGen), PING_RESULT_TTL_MS),
    });
    pingResults.set(target, entry);
  }

  function stopConnProbe(clearCache) {
    connProbe.gen += 1;
    connProbe.queue.length = 0;
    connProbe.queued.clear();
    connProbe.inFlight.clear();
    if (clearCache) {
      connRtt.clear();
      connProbe.attemptedAt.clear();
    } else {
      let clearedProbing = false;
      for (const [ip, entry] of connRtt) {
        if (entry && entry.probing) {
          connRtt.set(ip, { rttMs: entry.rttMs, at: entry.at, probing: false, prevDaemonRtt: entry.prevDaemonRtt });
          clearedProbing = true;
        }
      }
      if (clearedProbing && grid) grid.patchLive();
    }
  }

  function visibleProbeTargets() {
    const dv = get('deviceView');
    if (!dv || !dv.available) return [];
    const ctx = liveContext();
    const rows = currentRows(dv).rows || [];
    const seen = new Set();
    const out = [];
    for (const row of rows) {
      if (!row || row.is_self) continue;
      const p = ctx.peerFor(row);
      if (!p || !p.overlay_ip) continue;
      const key = String(p.connection || 'offline').toLowerCase();
      if (key !== 'direct' && key !== 'relay' && key !== 'tunnel') continue;
      if (seen.has(p.overlay_ip)) continue;
      seen.add(p.overlay_ip);
      out.push(p.overlay_ip);
    }
    return out;
  }

  function probeConnections(targets) {
    if (!active() || !grid) return;
    const list = Array.isArray(targets) ? targets : visibleProbeTargets();
    if (!list.length) return;
    let enqueuedAny = false;
    for (const ip of list) {
      if (!ip || connProbe.queued.has(ip)) continue;
      connProbe.queued.add(ip);
      connProbe.queue.push(ip);
      const prev = connRtt.get(ip);
      connRtt.set(ip, {
        rttMs: prev ? prev.rttMs : null,
        at: prev ? prev.at : 0,
        probing: true,
        prevDaemonRtt: prev ? prev.prevDaemonRtt : undefined,
      });
      patchRowsForIp(ip);
      enqueuedAny = true;
    }
    if (!enqueuedAny) return;
    const myGen = connProbe.gen;
    const epoch = epochNow();
    const myOrgGen = orgGen;
    const toSpawn = Math.min(CONN_PROBE_CONCURRENCY - connProbe.activeWorkers, connProbe.queue.length);
    for (let i = 0; i < toSpawn; i++) {
      connProbe.activeWorkers += 1;
      void (async () => {
        try {
          while (connProbe.queue.length > 0) {
            if (myGen !== connProbe.gen || !active() || epochNow() !== epoch || myOrgGen !== orgGen) return;
            const ip = connProbe.queue.shift();
            connProbe.queued.delete(ip);
            connProbe.inFlight.add(ip);
            try {
              const r = await invoke('cmd_ping', { target: ip, timeoutMs: CONN_PROBE_TIMEOUT_MS });
              if (myGen !== connProbe.gen || !isPersonalReady() || epochNow() !== epoch || myOrgGen !== orgGen) return;
              const now = Date.now();
              connProbe.attemptedAt.set(ip, now);
              const rttMs = Math.round(Number(r && r.rtt_ms));
              if (Number.isFinite(rttMs) && rttMs >= 0) {
                connRtt.set(ip, { rttMs, at: now, probing: false, prevDaemonRtt: daemonRttForIp(ip) });
              } else {
                connRtt.delete(ip);
              }
            } catch (_) {
              if (myGen !== connProbe.gen || !isPersonalReady() || epochNow() !== epoch || myOrgGen !== orgGen) return;
              connProbe.attemptedAt.set(ip, Date.now());
              connRtt.delete(ip);
            } finally {
              connProbe.inFlight.delete(ip);
            }
            patchRowsForIp(ip);
          }
        } finally {
          connProbe.activeWorkers = Math.max(0, connProbe.activeWorkers - 1);
        }
      })();
    }
  }

  function paintPing(out, result) {
    setClass(out, 'ping-result' + (result ? (result.ok ? ' ok' : ' err') : ''));
    setText(out, result ? result.text : '');
    if (result && result.title) {
      if (out.title !== result.title) out.title = result.title;
    } else if (out.title) {
      out.removeAttribute('title');
    }
  }

  async function runPing(s) {
    const target = s.target;
    if (!target || s.busy) return;
    const epoch = epochNow();
    const myOrgGen = orgGen;
    clearPingResult(target, myOrgGen);
    s.busy = true;
    s.btn.disabled = true;
    const label = s.btn.textContent;
    s.btn.textContent = '…';
    paintPing(s.out, null);
    try {
      const r = await invoke('cmd_ping', { target });
      if (!isPersonalReady() || epochNow() !== epoch || myOrgGen !== orgGen) return;
      const ms = Number(r.rtt_ms);
      setPingResult(target, { ok: true, text: ms.toFixed(1) + ' ms' }, myOrgGen);
      if (Number.isFinite(ms) && ms >= 0) {
        connRtt.set(target, {
          rttMs: Math.round(ms),
          at: Date.now(),
          probing: false,
          prevDaemonRtt: daemonRttForIp(target),
        });
      }
    } catch (err) {
      if (!isPersonalReady() || epochNow() !== epoch || myOrgGen !== orgGen) return;
      // A short reason inline, the whole of it on hover.
      const msg = formatErr(err, 'ping');
      const short = msg.length > 60 ? msg.slice(0, 57) + '…' : msg;
      setPingResult(
        target,
        { ok: false, text: t('dv.ping.failed', { msg: short }, 'failed — ' + short), title: msg },
        myOrgGen,
      );
    } finally {
      s.busy = false;
      s.btn.textContent = label;
      s.btn.disabled = !s.target;
      paintPing(s.out, s.target ? pingResults.get(s.target) : null);
      if (myOrgGen === orgGen && isPersonalReady() && epochNow() === epoch) {
        patchRowsForIp(target);
        // A ping is a person asking "is it there?" — ask the server too.
        void refresh({ force: true });
      }
    }
  }

  /* ── the list: ask, apply, schedule ─────────────────────────────── */

  async function refresh(opts) {
    if (!active() || !st.org || !grid) return;
    const force = !!(opts && opts.force);
    // A poll tick never stacks behind a slow ask; a person's change does.
    if (st.inFlight > 0 && !force) return;
    clearTimeout(st.timer);
    st.timer = null;
    const org = st.org;
    const isPrimaryOrg = isPrimary(org);
    const mine = ++st.seq;
    const epoch = get ? get('authEpoch') : 0;
    st.inFlight += 1;
    if (opts && opts.loading) $('dv-grid').classList.add('is-loading');
    const devicesPromise = invoke('cmd_devices', buildDevicesQueryPayload(st, orgArg())).then(
      (res) => ({ ok: true, res }),
      (err) => ({ ok: false, err }),
    );
    const sharesPromise =
      isPersonalReady() && isPrimaryOrg
        ? invoke('cmd_received_device_shares').then(
            (res) => ({ ok: true, res }),
            () => ({ ok: false, res: null }),
          )
        : Promise.resolve({ ok: false, res: null });
    let devOutcome = null;
    let sharesOutcome = null;
    try {
      [devOutcome, sharesOutcome] = await Promise.all([devicesPromise, sharesPromise]);
    } finally {
      st.inFlight -= 1;
      if (st.inFlight === 0) $('dv-grid').classList.remove('is-loading');
    }
    // Fail closed if we left personal mode, switched account/org, or a newer ask already answered.
    if (!isPersonalReady() || (get && get('authEpoch') !== epoch) || org !== st.org || mine < st.applied) return;
    st.applied = mine;
    st.lastAskAt = Date.now();
    if (!isPrimaryOrg) {
      st.sharedRows = [];
    } else if (sharesOutcome && sharesOutcome.ok) {
      const shareItems = sharesOutcome.res && Array.isArray(sharesOutcome.res.items) ? sharesOutcome.res.items : [];
      st.sharedRows = normalizeSharedDevices(shareItems);
    } else {
      // Never retain stale/possibly revoked/expired shared rows across failed refreshes.
      st.sharedRows = [];
    }
    const page = devOutcome && devOutcome.ok ? devOutcome.res : null;
    const failure = devOutcome && !devOutcome.ok ? parseFailure(devOutcome.err) : null;
    if (page) {
      const pagePerPage = Number(page.per_page) || st.perPage;
      const pageTotal = Number(page.total) || 0;
      const unifiedShared = serverHasUnifiedShared(page);
      if (pageTotal <= pagePerPage && (Number(page.page) || 1) === 1) {
        st.seenOrgIds.clear();
      }
      for (const item of page.items || []) {
        if (item && item.id && !item.is_shared) st.seenOrgIds.add(String(item.id).toLowerCase());
      }
      const extraSharedCount =
        !unifiedShared && !st.access && isPrimaryOrg
          ? filteredSharedRows(
              st.sharedRows,
              page.items || [],
              st,
              liveContext().peerFor,
              undefined,
              st.seenOrgIds,
            ).length
          : 0;
      const effectiveTotal = pageTotal + extraSharedCount;
      const effectiveTotalPages = Math.max(1, Math.ceil(effectiveTotal / pagePerPage));
      // The list shrank under a later page (a search, a removal): step back,
      // while still allowing trailing shared-only pages on legacy servers.
      if ((unifiedShared || st.access !== 'shared') && effectiveTotal > 0 && st.page > effectiveTotalPages && st.page > 1) {
        st.page = effectiveTotalPages;
        void refresh({ force: true });
        return;
      }
      st.mode = 'server';
      st.lastPage = page;
      st.lastGoodAt = Date.now();
      st.error = null;
      st.failures = 0;
    } else {
      st.error = failure;
      st.failures += 1;
      if (failure && LEGACY[failure.code]) {
        st.mode = 'legacy';
        st.lastPage = null;
      }
    }
    schedule();
    paint();
  }

  function schedule() {
    clearTimeout(st.timer);
    if (!active()) return;
    let delay = REFRESH_MS;
    if (st.mode === 'legacy') delay = BACKOFF_MS[BACKOFF_MS.length - 1];
    else if (st.error) delay = BACKOFF_MS[Math.min(st.failures, BACKOFF_MS.length - 1)];
    st.nextAt = Date.now() + delay;
    st.timer = setTimeout(() => void refresh(), delay);
  }

  /* ── the list: what to show ─────────────────────────────────────── */

  /** The pre-FR-84 table as rows: this device, then the peers it reaches
   *  directly — the fallback when the server list is not available. */
  function legacyRows(dv) {
    const s = (dv && dv.status) || {};
    const orgRow = orgRows().find((o) => o.label === st.org);
    const out = [
      {
        legacy: true,
        kind: 'agent',
        id: (orgRow && orgRow.agent_id) || s.node_id || 'self',
        name: s.name || 'this device',
        display_name: null,
        os: '',
        version: s.version || '',
        presence: (orgRow ? orgRow.connected : s.connected) ? 'online' : 'offline',
        overlay_ip: isPrimary(st.org) ? s.overlay_ip || null : null,
        overlay_node_id: null,
        tags: [],
        is_self: true,
      },
    ];
    for (const p of orgPeers(dv)) {
      out.push({
        legacy: true,
        kind: p.agent_id ? 'agent' : 'tunnel_client',
        id: p.agent_id || p.node_id,
        name: p.name || '',
        display_name: null,
        os: '',
        version: '',
        presence: p.online ? 'online' : 'offline',
        last_seen_at: p.last_seen_ms ? new Date(p.last_seen_ms).toISOString() : '',
        overlay_ip: p.overlay_ip || null,
        overlay_node_id: p.node_id,
        magic_dns_name: null,
        tags: [],
        is_self: false,
      });
    }
    return out;
  }

  const PRESENCE_RANK = { online: 0, stale: 1, offline: 2 };

  function ipKey(ip) {
    const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip || '');
    return m ? ((+m[1] * 256 + +m[2]) * 256 + +m[3]) * 256 + +m[4] : null;
  }

  function localCompare(a, b, key) {
    const name = (r) => String(r.display_name || r.name || '').toLowerCase();
    switch (key) {
      case 'status':
        return (PRESENCE_RANK[a.presence] ?? 3) - (PRESENCE_RANK[b.presence] ?? 3);
      case 'overlay_ip': {
        const x = ipKey(a.overlay_ip);
        const y = ipKey(b.overlay_ip);
        if (x === y) return 0;
        if (x === null) return 1; // no address sorts last, as on the server
        if (y === null) return -1;
        return x - y;
      }
      case 'magic_dns':
        return String(a.magic_dns_fqdn || a.magic_dns_name || '').localeCompare(
          String(b.magic_dns_fqdn || b.magic_dns_name || ''),
        );
      case 'kind':
      case 'os':
      case 'version':
      case 'last_seen_at':
        return String(a[key] || '').localeCompare(String(b[key] || ''));
      default:
        return name(a).localeCompare(name(b));
    }
  }

  function sortDeviceRows(rows, sortKey, dir) {
    const out = rows.slice();
    out.sort((a, b) => {
      let o;
      if (!sortKey) {
        o = (PRESENCE_RANK[a.presence] ?? 3) - (PRESENCE_RANK[b.presence] ?? 3) || localCompare(a, b, 'name');
      } else {
        o = localCompare(a, b, sortKey);
        if (dir === 'desc') o = -o;
      }
      return o || String(a.id).localeCompare(String(b.id));
    });
    return out;
  }

  /** Search + sort + page the fallback rows here, by the server's rules. */
  function localQuery(rows) {
    const q = st.q.trim().toLowerCase();
    const hay = (r) =>
      [
        r.name,
        r.display_name,
        r.id,
        r.share_owner,
        r.os,
        r.version,
        r.overlay_ip,
        r.public_ip,
        r.country_code,
        r.country,
        r.region,
        r.city,
        r.effective_zone_name,
        r.effective_zone_id,
        r.pinned_zone_id,
        r.magic_dns_name,
        r.magic_dns_fqdn,
      ]
        .concat(r.tags || [])
        .filter(Boolean)
        .map((v) => String(v).toLowerCase());
    const out = filterRowsLocally(
      q ? rows.filter((r) => hay(r).some((v) => v.includes(q))) : rows.slice(),
      st,
      liveContext().peerFor,
      true,
    );
    return sortDeviceRows(out, st.sort, st.dir);
  }

  function currentRows(dv) {
    if (st.mode === 'server' && st.lastPage) {
      const p = st.lastPage;
      const pageItems = p.items || [];
      const unifiedShared = serverHasUnifiedShared(p);
      const rawRows = mergeServerPageSharedRows(pageItems, st.sharedRows);
      const rawOrgOnly = pageItems.filter((item) => item && !item.is_shared);
      const ctx = liveContext();
      if (st.access === 'shared') {
        if (unifiedShared) {
          const serverShared = rawRows.filter((r) => r && (r.is_shared || r.shared));
          // While waiting for the `access=shared` server round-trip after a pill
          // click, `p` may still contain mixed org+shared rows; fall back cleanly
          // to server-filtered rows once the server answers with shared-only rows.
          const isServerFilteredShared = rawOrgOnly.length === 0;
          if (isServerFilteredShared) {
            const perPage = Number(p.per_page) || st.perPage;
            const total = Number(p.total) || serverShared.length;
            const totalPages = Math.max(1, Number(p.total_pages) || Math.ceil(total / perPage) || 1);
            return {
              rows: st.link ? filterRowsLocally(serverShared, st, ctx.peerFor, false) : serverShared,
              total,
              page: Number(p.page) || st.page,
              totalPages,
              perPage,
              source: 'server',
              envelope: p,
              filteredLocally: Boolean(st.link),
              sharedOnly: true,
            };
          }
          const transientRows =
            serverShared.length > 0
              ? serverShared
              : filteredSharedRows(st.sharedRows, rawOrgOnly, st, ctx.peerFor, undefined, st.seenOrgIds);
          const sortedTransient = sortDeviceRows(transientRows, st.sort, st.dir);
          const totalPages = Math.max(1, Math.ceil(sortedTransient.length / st.perPage));
          const page = Math.min(Math.max(1, st.page), totalPages);
          const start = (page - 1) * st.perPage;
          return {
            rows: sortedTransient.slice(start, start + st.perPage),
            total: sortedTransient.length,
            page,
            totalPages,
            perPage: st.perPage,
            source: 'server',
            envelope: p,
            filteredLocally: true,
            sharedOnly: true,
          };
        }
        const sharedOnlyRows = filteredSharedRows(st.sharedRows, rawOrgOnly, st, ctx.peerFor, undefined, st.seenOrgIds);
        const sortedShared = sortDeviceRows(sharedOnlyRows, st.sort, st.dir);
        const totalPages = Math.max(1, Math.ceil(sortedShared.length / st.perPage));
        const page = Math.min(Math.max(1, st.page), totalPages);
        st.page = page;
        const start = (page - 1) * st.perPage;
        return {
          rows: sortedShared.slice(start, start + st.perPage),
          total: sortedShared.length,
          page,
          totalPages,
          perPage: st.perPage,
          source: 'server',
          envelope: p,
          filteredLocally: true,
          sharedOnly: true,
        };
      }
      const extraShared = unifiedShared
        ? []
        : filteredSharedRows(st.sharedRows, rawRows, st, ctx.peerFor, undefined, st.seenOrgIds);
      if (st.link) {
        const filtered = filterRowsLocally(rawRows, st, ctx.peerFor, false);
        const totalPages = Math.max(1, Number(p.total_pages) || 1);
        return {
          rows: filtered,
          total: totalPages <= 1 ? filtered.length : Number(p.total) || filtered.length,
          page: Number(p.page) || st.page,
          totalPages,
          perPage: Number(p.per_page) || st.perPage,
          source: 'server',
          envelope: p,
          filteredLocally: true,
        };
      }
      const baseTotal = Number(p.total) || 0;
      const perPage = Number(p.per_page) || st.perPage;
      const orgTotalPages = baseTotal > 0 ? Math.max(1, Math.ceil(baseTotal / perPage)) : 0;
      if (!st.access && extraShared.length > 0) {
        const sortedShared = sortDeviceRows(extraShared, st.sort, st.dir);
        const mergedTotal = baseTotal + sortedShared.length;
        const mergedTotalPages = Math.max(1, Math.ceil(mergedTotal / perPage));
        const pageNum = Math.min(Math.max(1, st.page), mergedTotalPages);
        st.page = pageNum;
        let mergedRows;
        if (baseTotal === 0) {
          const start = (pageNum - 1) * perPage;
          mergedRows = sortedShared.slice(start, start + perPage);
        } else if (orgTotalPages === 1 && rawRows.length + sortedShared.length <= perPage) {
          mergedRows = sortDeviceRows(rawRows.concat(sortedShared), st.sort, st.dir);
        } else if (pageNum < orgTotalPages) {
          mergedRows = rawRows;
        } else if (pageNum === orgTotalPages) {
          const remainingSlots = Math.max(0, perPage - rawRows.length);
          mergedRows = remainingSlots > 0 ? rawRows.concat(sortedShared.slice(0, remainingSlots)) : rawRows;
        } else {
          const orgLastPageLen = baseTotal - (orgTotalPages - 1) * perPage;
          const sharedOnOrgLastPage = Math.max(0, perPage - orgLastPageLen);
          const sharedStart = sharedOnOrgLastPage + (pageNum - orgTotalPages - 1) * perPage;
          mergedRows = sortedShared.slice(sharedStart, sharedStart + perPage);
        }
        return {
          rows: mergedRows,
          total: mergedTotal,
          page: pageNum,
          totalPages: mergedTotalPages,
          perPage,
          source: 'server',
          envelope: p,
        };
      }
      const pageNum = Number(p.page) || st.page;
      return {
        rows: rawRows,
        total: baseTotal,
        page: pageNum,
        totalPages: Math.max(1, Number(p.total_pages) || 1),
        perPage,
        source: 'server',
        envelope: p,
      };
    }
    // Before the first answer (and while it has not failed), show nothing
    // rather than a list that is about to be replaced.
    if (st.mode === 'server' && !st.error) {
      return { rows: [], total: 0, page: 1, totalPages: 1, perPage: st.perPage, source: 'loading' };
    }
    const baseLegacy = legacyRows(dv);
    const activeSharedLegacy = liveSharedRows(st.sharedRows);
    const mergedLegacy =
      isPrimary(st.org) && activeSharedLegacy.length > 0
        ? baseLegacy.concat(dedupeSharedAgainstOrg(activeSharedLegacy, baseLegacy))
        : baseLegacy;
    const all = localQuery(mergedLegacy);
    const totalPages = Math.max(1, Math.ceil(all.length / st.perPage));
    const page = Math.min(Math.max(1, st.page), totalPages);
    st.page = page; // a search that shrank the list must not strand the pager
    const start = (page - 1) * st.perPage;
    return {
      rows: all.slice(start, start + st.perPage),
      total: all.length,
      page,
      totalPages,
      perPage: st.perPage,
      source: 'peers',
    };
  }

  /** Why a server list is short, from its envelope. */
  function overlayNote(p, searched, effectiveTotal) {
    const total = effectiveTotal != null ? effectiveTotal : Number(p.total) || 0;
    switch (p.overlay) {
      case 'no_node':
        return t(
          'dv.note.noNode',
          null,
          'This device isn’t on your private network, so it lists only itself. Turn the private network on (Settings → overlay_enabled) to see the devices it can reach.',
        );
      case 'no_network':
        return t('dv.note.noNetwork', null, 'Your organization has no private network yet, so only this device is listed.');
      case 'unavailable':
        return t('dv.note.unavailable', null, 'This server has no private-network module, so only this device is listed.');
      default:
        if (searched) {
          return total === 0
            ? t('dv.note.noSearchMatch', { q: st.q.trim() }, 'No devices match “' + st.q.trim() + '”.')
            : null;
        }
        if (hasActiveFilters()) {
          return total === 0
            ? t('dv.note.noFilterMatch', null, 'No devices match the active filters.')
            : null;
        }
        if (total > 1) return null;
        return p.acl_mode === 'enforce'
          ? t('dv.note.aclEmpty', null, 'Your organization’s access rules (ACL enforce) let this device see no other device.')
          : t('dv.note.noOthers', null, 'No other devices are on your private network yet.');
    }
  }

  /** Why the mesh graph has nothing to draw (the envelope's `overlay`). */
  function emptyMeshNote(overlay) {
    switch (overlay) {
      case 'no_node':
        return t('dv.mesh.emptyNoNode', null, 'This device isn’t on your private network, so there is no mesh to draw.');
      case 'no_network':
        return t('dv.mesh.emptyNoNetwork', null, 'Your organization has no private network yet, so there is no mesh to draw.');
      case 'unavailable':
        return t('dv.mesh.emptyUnavailable', null, 'This server has no private-network module, so there is no mesh to draw.');
      default:
        return t('dv.mesh.emptyDefault', null, 'No devices on your private network yet.');
    }
  }

  function paintNotes(v) {
    const status = $('dv-grid-status');
    const error = $('dv-grid-error');
    let note = null;
    let warn = null;
    const searched = !!st.q.trim();
    if (v.source === 'loading') {
      note = t('dv.note.loading', null, 'Loading the device list…');
    } else if (st.mode === 'legacy' && st.error) {
      note = t(
        'dv.note.legacy',
        { what: legacyWhat(st.error.code) },
        'Showing only the devices this one reaches directly — update the ' +
          LEGACY[st.error.code] +
          ' to see every device your private network lets it see.',
      );
    } else if (v.source === 'server') {
      if (v.sharedOnly) {
        note =
          v.rows.length === 0
            ? searched
              ? t('dv.note.noSearchMatch', { q: st.q.trim() }, 'No devices match “' + st.q.trim() + '”.')
              : t('dv.note.noFilterMatch', null, 'No devices match the active filters.')
            : null;
      } else {
        note =
          v.filteredLocally && v.rows.length === 0
            ? t('dv.note.noFilterMatch', null, 'No devices match the active filters.')
            : overlayNote(v.envelope, searched, v.total);
      }
      if (st.error) {
        warn = t(
          'dv.note.stale',
          { ago: agoText(st.lastGoodAt), msg: st.error.message, retry: retryText() },
          'Showing data from ' + agoText(st.lastGoodAt) + ' — ' + st.error.message + retryText(),
        );
      }
    } else if (st.error) {
      warn = t(
        'dv.note.failedFallback',
        { msg: st.error.message, retry: retryText() },
        'Couldn’t get the device list — ' +
          st.error.message +
          '. Showing the devices this one reaches directly' +
          retryText(),
      );
    }
    if (st.viewerNote) note = note ? st.viewerNote + ' ' + note : st.viewerNote;
    setText(status, note || '');
    status.hidden = !note;
    setText(error, warn || '');
    error.hidden = !warn;
  }

  function retryText() {
    if (!st.nextAt) return '.';
    const secs = Math.max(0, Math.round((st.nextAt - Date.now()) / 1000));
    return secs > 0 ? t('dv.note.retryingIn', { secs }, ' (retrying in ' + secs + ' s).') : '.';
  }

  function paintPager(v) {
    const from = v.total === 0 || !v.rows.length ? 0 : (v.page - 1) * v.perPage + 1;
    const to = from === 0 ? 0 : from + v.rows.length - 1;
    setText(
      $('dv-pager-range'),
      v.source === 'loading'
        ? ''
        : t('dv.pager.range', { from, to, total: v.total }, from + '–' + to + ' of ' + v.total),
    );
    $('dv-prev').disabled = v.page <= 1;
    $('dv-next').disabled = v.page >= v.totalPages;
    const totalText =
      v.total === 1
        ? t('dv.pager.totalOne', { n: v.total }, v.total + ' device')
        : t('dv.pager.totalMany', { n: v.total }, v.total + ' devices');
    setText($('dv-total'), v.source === 'loading' ? '' : totalText);
  }

  function paintOrgs(dv) {
    const rows = orgRows(dv);
    const labels = rows.map((o) => o.label);
    // The first time, and when the org on screen went away: the primary.
    if (!st.org || (labels.length && !labels.includes(st.org))) {
      setOrg(primaryLabel());
    }
    const sel = $('dv-org');
    if (rows.length <= 1) {
      hide(sel);
      return;
    }
    show(sel);
    const lang = window.MeshHarborI18n ? window.MeshHarborI18n.getLang() : 'en';
    const sig = lang + '|' + rows.map((o) => o.label + (o.enabled ? '' : '~')).join('|');
    // Never rebuild a dropdown someone has open.
    if (sel.dataset.sig !== sig && document.activeElement !== sel) {
      sel.replaceChildren(
        ...rows.map((o) => {
          const opt = document.createElement('option');
          opt.value = o.label;
          opt.textContent =
            o.label +
            (o.primary && o.label !== PRIMARY ? t('dv.org.primarySuffix', null, ' (primary)') : '') +
            (o.enabled ? '' : t('dv.org.disabledSuffix', null, ' — disabled'));
          return opt;
        }),
      );
      sel.dataset.sig = sig;
    }
    if (document.activeElement !== sel && sel.value !== st.org) sel.value = st.org;
  }

  async function refreshMapDevices(opts) {
    if (!active() || !st.org || !networkMap) return;
    const force = !!(opts && opts.force);
    if (mapFeed.inFlight > 0 && !force) return;
    const org = st.org;
    const mine = ++mapFeed.seq;
    const epoch = get ? get('authEpoch') : 0;
    // P1-9: capture live map instance & generation BEFORE awaiting pagination
    // so teardown or reconstruction never causes null derefs or stale writes.
    const targetMap = networkMap;
    const targetMapGen = networkMapGen;
    mapFeed.inFlight += 1;
    let page = null;
    try {
      page = await invoke('cmd_devices', {
        org: orgArg(),
        page: 1,
        perPage: 100,
        q: null,
        sort: null,
        dir: null,
      });
    } catch (_) {
      /* map falls back to table page / legacy peers */
    } finally {
      mapFeed.inFlight -= 1;
    }
    if (
      !isPersonalReady() ||
      (get && get('authEpoch') !== epoch) ||
      org !== st.org ||
      mine < mapFeed.applied ||
      !networkMap ||
      networkMap !== targetMap ||
      networkMapGen !== targetMapGen
    ) {
      return;
    }
    mapFeed.applied = mine;
    if (page && Array.isArray(page.items)) {
      mapFeed.rows = page.items;
      mapFeed.lastAskAt = Date.now();
      targetMap.setDevices(mapFeed.rows);
    }
  }

  function ensureNetworkMap() {
    if (networkMap) return networkMap;
    if (!R.NetworkMap || !$('dv-map-stage')) return null;
    patchReducedMotionMapAnimations();
    networkMapGen += 1;
    networkMap = R.NetworkMap.create({
      stage: $('dv-map-stage'),
      canvas: $('dv-map-canvas'),
      fresnel: $('dv-map-fresnel'),
      fallback: $('dv-map-fallback'),
      summary: $('dv-map-summary'),
      unlocated: $('dv-map-unlocated'),
      foot: $('dv-map-foot'),
      status: $('dv-map-status'),
      tooltip: $('dv-map-tooltip'),
      zoomIn: $('dv-map-zoom-in'),
      zoomOut: $('dv-map-zoom-out'),
      reset: $('dv-map-reset'),
      reducedMotion: prefersReducedMotion(),
      invoke,
    });
    if (networkMap && typeof networkMap.setLang === 'function') {
      networkMap.setLang(window.MeshHarborI18n ? window.MeshHarborI18n.getLang() : 'en');
    }
    if (networkMap && mesh.view && mesh.view.enabled && typeof networkMap.setMesh === 'function') {
      networkMap.setMesh(mesh.view);
    }
    return networkMap;
  }

  function destroyNetworkMap() {
    if (!networkMap) return;
    const inst = networkMap;
    networkMap = null;
    networkMapGen += 1;
    mapFeed.applied = ++mapFeed.seq;
    if (typeof inst.setActive === 'function') inst.setActive(false);
    if (typeof inst.destroy === 'function') inst.destroy();
  }

  function isDocHidden() {
    return (
      typeof document !== 'undefined' &&
      (document.hidden === true || document.visibilityState === 'hidden')
    );
  }

  function syncMapDevices(dv) {
    if (!networkMap) return;
    networkMap.setLiveContext(liveContext(), orgPeers(dv));
    if (st.mode === 'server' && st.lastPage) {
      const items = st.lastPage.items || [];
      const total = Number(st.lastPage.total || 0);
      if (!st.q.trim() && !hasActiveFilters() && items.length >= total) {
        mapFeed.rows = items;
        mapFeed.lastAskAt = st.lastGoodAt || Date.now();
        networkMap.setDevices(items);
      } else if (mapFeed.rows) {
        networkMap.setDevices(mapFeed.rows);
        if (Date.now() - mapFeed.lastAskAt >= REFRESH_MS) void refreshMapDevices();
      } else {
        networkMap.setDevices(items);
        void refreshMapDevices({ force: true });
      }
    } else if (st.mode === 'legacy' || st.error) {
      networkMap.setDevices(legacyRows(dv));
    }
  }

  function clearFetchesAndCaches() {
    clearTimeout(st.timer);
    st.timer = null;
    clearTimeout(mesh.timer);
    mesh.timer = null;
    clearTimeout(searchTimer);
    searchTimer = null;
    orgGen += 1;
    wasDvAvailable = null;
    stopConnProbe(true);
    clearAllPingResults();
    st.applied = ++st.seq;
    mesh.applied = ++mesh.seq;
    mapFeed.applied = ++mapFeed.seq;
    st.lastPage = null;
    st.sharedRows = [];
    st.seenOrgIds.clear();
    st.lastGoodAt = 0;
    st.lastAskAt = 0;
    st.error = null;
    st.failures = 0;
    st.mode = 'server';
    st.org = PRIMARY;
    st.page = 1;
    st.q = '';
    st.presence = '';
    st.access = '';
    st.os = '';
    st.role = '';
    st.link = '';
    st.nextAt = 0;
    st.viewerNote = null;
    paintFilterControls();
    mesh.view = null;
    mesh.error = null;
    mesh.failures = 0;
    mesh.lastGoodAt = 0;
    mesh.lastAskAt = 0;
    mapFeed.rows = [];
    mapFeed.lastAskAt = 0;
    if (grid) grid.render([]);
    const search = $('dv-search');
    if (search) search.value = '';
    setText($('dv-total'), '');
    setText($('dv-pager-range'), '');
    const statusNote = $('dv-grid-status');
    if (statusNote) { setText(statusNote, ''); statusNote.hidden = true; }
    const errBanner = $('dv-grid-error');
    if (errBanner) { setText(errBanner, ''); errBanner.hidden = true; }
    const globeErr = $('dv-globe-error');
    if (globeErr) { setText(globeErr, ''); globeErr.hidden = true; }
    const mapStatus = $('dv-map-status');
    if (mapStatus) { setText(mapStatus, ''); mapStatus.hidden = true; }
    const orgSel = $('dv-org');
    if (orgSel) {
      orgSel.dataset.sig = '';
      hide(orgSel);
    }
    hide($('dv-mesh-body'));
    const meshMeta = $('dv-mesh-meta');
    if (meshMeta) { setText(meshMeta, ''); meshMeta.hidden = true; }
    const meshNote = $('dv-mesh-note');
    if (meshNote) setText(meshNote, '');
    if (networkMap) {
      if (typeof networkMap.setDevices === 'function') networkMap.setDevices([]);
      if (typeof networkMap.setMesh === 'function') networkMap.setMesh(null);
      if (typeof networkMap.resetOrg === 'function') networkMap.resetOrg();
      destroyNetworkMap();
    }
  }

  function paintGateCopy() {
    const gate = $('devices-invited-gate');
    if (!gate) return;
    const p = gate.querySelector ? gate.querySelector('p') : null;
    if (p) {
      p.textContent = invitedOnly()
        ? t(
            'dv.invitedGate.body',
            null,
            'This device is currently connected through temporary invitation access only. Sign in with your own MeshHarbor account to browse and reach your devices — your existing invitations stay active.',
          )
        : t(
            'dv.signedOutGate.body',
            null,
            'Sign in with your MeshHarbor account to browse and reach devices in your private network.',
          );
    }
  }

  function paint() {
    if (invitedOnly()) {
      clearFetchesAndCaches();
      paintGateCopy();
      show($('devices-invited-gate'));
      hide($('devices-unavailable'));
      hide($('devices-content'));
      return;
    }
    if (!isPersonalReady()) {
      clearFetchesAndCaches();
      if (isAuthResolved()) {
        paintGateCopy();
        show($('devices-invited-gate'));
      } else {
        hide($('devices-invited-gate'));
      }
      hide($('devices-unavailable'));
      hide($('devices-content'));
      return;
    }
    hide($('devices-invited-gate'));
    const dv = get('deviceView');
    if (!dv) return;
    if (!dv.available) {
      // The service is not running: stop polling timers and hide stale content.
      wasDvAvailable = false;
      clearTimeout(st.timer);
      st.timer = null;
      clearTimeout(mesh.timer);
      mesh.timer = null;
      stopConnProbe(false);
      show($('devices-unavailable'));
      hide($('devices-content'));
      destroyNetworkMap();
      return;
    }
    hide($('devices-unavailable'));
    show($('devices-content'));
    if (st.sharedRows.length > 0) {
      st.sharedRows = liveSharedRows(st.sharedRows);
    }
    paintOrgs(dv);
    paintFilterControls();
    const v = currentRows(dv);
    grid.render(v.rows);
    paintPager(v);
    paintNotes(v);
    const showGlobe = currentView() === 'devices' && st.vizMode === 'globe' && !isDocHidden();
    if (showGlobe) {
      const nm = ensureNetworkMap();
      if (nm) {
        nm.setActive(true);
        syncMapDevices(dv);
      }
    } else if (networkMap) {
      destroyNetworkMap();
    }
  }

  /* ── unified globe / 2D mesh view switcher ──────────────────────── */

  function applyVizMode(opts) {
    const mode = normalizeVizMode(st.vizMode);
    st.vizMode = mode;
    const isGlobe = mode === 'globe';
    const card = $('dv-globe-card');
    if (card) card.dataset.viz = mode;
    const globePanel = $('dv-panel-globe');
    const meshPanel = $('dv-panel-mesh');
    if (globePanel) globePanel.hidden = !isGlobe;
    if (meshPanel) meshPanel.hidden = isGlobe;
    const titleEl = $('dv-viz-title');
    if (titleEl) {
      const key = isGlobe ? 'dv.globe.title' : 'dv.mesh.title';
      titleEl.setAttribute('data-i18n', key);
      setText(titleEl, t(key, null, isGlobe ? 'Network map' : 'Mesh'));
    }
    const btnGlobe = $('dv-viz-globe');
    const btnMesh = $('dv-viz-mesh');
    if (btnGlobe) {
      btnGlobe.classList.toggle('is-active', isGlobe);
      btnGlobe.setAttribute('aria-pressed', isGlobe ? 'true' : 'false');
    }
    if (btnMesh) {
      btnMesh.classList.toggle('is-active', !isGlobe);
      btnMesh.setAttribute('aria-pressed', !isGlobe ? 'true' : 'false');
    }
    if (opts && opts.domOnly) return;
    if (!isPersonalReady()) return;
    const dv = get('deviceView');
    if (isGlobe) {
      const shouldShow = !!(dv && dv.available && currentView() === 'devices' && !isDocHidden());
      if (shouldShow) {
        const nm = ensureNetworkMap();
        if (nm) {
          nm.setActive(true);
          syncMapDevices(dv);
        }
      } else if (networkMap) {
        destroyNetworkMap();
      }
    } else {
      destroyNetworkMap();
      if (mesh.view && graph) {
        const drawNow = () => {
          if (st.vizMode !== 'mesh' || !mesh.view) return;
          if (mesh.renderDirty && typeof graph.render === 'function') {
            mesh.renderDirty = false;
            graph.render(mesh.view);
          } else if (typeof graph.rerender === 'function') {
            graph.rerender();
          }
        };
        if (typeof requestAnimationFrame === 'function') {
          requestAnimationFrame(drawNow);
        } else {
          drawNow();
        }
      } else if (active() && st.org && !mesh.inFlight) {
        void refreshMesh({ force: true });
      }
    }
  }

  function setVizMode(next, persist) {
    const mode = normalizeVizMode(next);
    st.vizMode = mode;
    if (persist) storageSet(PREF_VIZ_MODE, mode);
    applyVizMode();
  }

  /* ── the mesh ───────────────────────────────────────────────────── */

  async function refreshMesh(opts) {
    if (!active() || !st.org || !graph) return;
    const force = !!(opts && opts.force);
    if (mesh.inFlight > 0 && !force) return;
    clearTimeout(mesh.timer);
    mesh.timer = null;
    const org = st.org;
    const mine = ++mesh.seq;
    const epoch = get ? get('authEpoch') : 0;
    mesh.inFlight += 1;
    let view = null;
    let failure = null;
    try {
      view = await invoke('cmd_mesh', { org: orgArg() });
    } catch (err) {
      failure = parseFailure(err);
    } finally {
      mesh.inFlight -= 1;
    }
    if (!isPersonalReady() || (get && get('authEpoch') !== epoch) || org !== st.org || mine < mesh.applied) return;
    mesh.applied = mine;
    mesh.lastAskAt = Date.now();
    if (view) {
      mesh.view = view;
      mesh.error = null;
      mesh.failures = 0;
      mesh.lastGoodAt = Date.now();
    } else {
      mesh.error = failure;
      mesh.failures += 1;
    }
    scheduleMesh();
    paintMesh();
  }

  function scheduleMesh() {
    clearTimeout(mesh.timer);
    if (!active()) return;
    const delay = mesh.error ? Math.max(MESH_MS, BACKOFF_MS[Math.min(mesh.failures, BACKOFF_MS.length - 1)]) : MESH_MS;
    mesh.timer = setTimeout(() => void refreshMesh(), delay);
  }

  function paintMesh() {
    const note = $('dv-mesh-note');
    const body = $('dv-mesh-body');
    if (!isPersonalReady()) {
      hide(body);
      return;
    }
    const v = mesh.view;
    const e = mesh.error;
    let text = null;
    let draw = false;
    if (e && LEGACY[e.code]) {
      text = t('dv.mesh.needsNewer', { what: legacyWhat(e.code) }, 'The mesh graph needs a newer ' + LEGACY[e.code] + '.');
    } else if (v && !v.enabled) {
      // Statistics off on the server: data, not a failure.
      text = t('dv.mesh.statsOff', null, 'This server has usage statistics turned off, so there is no mesh graph to show.');
    } else if (v && !(v.nodes || []).length) {
      text = emptyMeshNote(v.overlay);
    } else if (v) {
      draw = true;
      if (e) {
        text = t(
          'dv.mesh.stale',
          { ago: agoText(mesh.lastGoodAt), msg: e.message },
          'Showing the graph from ' + agoText(mesh.lastGoodAt) + ' — ' + e.message,
        );
      }
    } else if (e) {
      text = t('dv.mesh.loadFailed', { msg: e.message }, 'Couldn’t load the mesh graph — ' + e.message);
    } else {
      text = t('dv.mesh.loading', null, 'Loading the mesh graph…');
    }
    if (draw) {
      show(body);
      if (st.vizMode === 'mesh' && active()) {
        mesh.renderDirty = false;
        graph.render(v);
      } else {
        mesh.renderDirty = true;
      }
    } else {
      mesh.renderDirty = false;
      hide(body);
    }
    setText(note, text || '');
    note.hidden = !text;
    const meta = v && v.enabled && v.acl_mode ? 'ACL ' + v.acl_mode : '';
    const metaEl = $('dv-mesh-meta');
    if (metaEl) {
      setText(metaEl, meta);
      metaEl.hidden = !meta;
    }
    if (networkMap) networkMap.setMesh(v && v.enabled ? v : null);
  }

  /* ── controls ───────────────────────────────────────────────────── */

  function setOrg(label) {
    if (label === st.org) return;
    orgGen += 1;
    st.org = label;
    st.page = 1;
    st.lastPage = null;
    st.sharedRows = [];
    st.seenOrgIds.clear();
    st.error = null;
    st.failures = 0;
    st.mode = 'server';
    st.nextAt = 0;
    mapFeed.rows = null;
    mapFeed.lastAskAt = 0;
    mesh.view = null;
    mesh.error = null;
    mesh.failures = 0;
    stopConnProbe(true);
    clearAllPingResults();
    if (grid) {
      grid.render([]);
      grid.setStorageKey(prefKey());
    }
    if (networkMap) networkMap.resetOrg();
    void refresh({ force: true, loading: true });
    void refreshMesh({ force: true });
  }

  /** A person changed the question: page 1 (unless paging), ask at once. */
  function requery(resetPage) {
    if (resetPage) {
      st.page = 1;
      st.seenOrgIds.clear();
    }
    grid.setSort(st.sort, st.dir);
    paint(); // the fallback rows re-query locally; a server page stays until the answer
    void refresh({ force: true, loading: true });
  }

  function paintFilterControls() {
    const facets = st.lastPage && st.lastPage.facets ? st.lastPage.facets : null;
    const unifiedShared = serverHasUnifiedShared(st.lastPage);
    const pageOrgOnly = ((st.lastPage && st.lastPage.items) || []).filter((r) => r && !r.is_shared);
    const dedupedShared =
      !unifiedShared && isPrimary(st.org)
        ? dedupeSharedAgainstOrg(liveSharedRows(st.sharedRows), pageOrgOnly, st.seenOrgIds).filter(
            (r) => sharedRowMatchesQuery(r, st.q),
          )
        : [];
    const sharedTotal = unifiedShared
      ? facets && typeof facets.shared === 'number'
        ? facets.shared
        : ((st.lastPage && st.lastPage.items) || []).filter((r) => r && r.is_shared).length
      : dedupedShared.length;
    const sharedOnline = unifiedShared ? 0 : dedupedShared.filter((r) => r.presence === 'online').length;
    const sharedOffline = unifiedShared ? 0 : dedupedShared.filter((r) => r.presence === 'offline').length;
    const pillLabels = {
      all: {
        key: 'dv.filters.all',
        fallback: 'All',
        count: facets
          ? unifiedShared
            ? facets.total
            : facets.total + sharedTotal
          : sharedTotal > 0
            ? sharedTotal
            : null,
      },
      online: {
        key: 'dv.filters.online',
        fallback: 'Online',
        count: facets
          ? unifiedShared
            ? facets.online
            : facets.online + sharedOnline
          : sharedTotal > 0
            ? sharedOnline
            : null,
      },
      offline: {
        key: 'dv.filters.offline',
        fallback: 'Offline',
        count: facets
          ? unifiedShared
            ? facets.offline
            : facets.offline + sharedOffline
          : sharedTotal > 0
            ? sharedOffline
            : null,
      },
      owned: { key: 'dv.filters.owned', fallback: 'Owned', count: facets ? facets.owned : null },
      invited: { key: 'dv.filters.invited', fallback: 'Invited', count: facets ? facets.invited : null },
      shared: {
        key: 'dv.filters.shared',
        fallback: 'Shared',
        count: facets || sharedTotal > 0 ? sharedTotal : null,
      },
    };
    const isAllPill = !st.presence && !st.access;
    const pillsRoot = $('dv-filter-pills');
    const pills = pillsRoot && typeof pillsRoot.querySelectorAll === 'function'
      ? pillsRoot.querySelectorAll('.dv-pill')
      : [];
    for (const btn of pills) {
      const kind = btn.dataset && btn.dataset.dvPill;
      if (!kind || !pillLabels[kind]) continue;
      const isActive =
        (kind === 'all' && isAllPill) ||
        (kind === 'online' && st.presence === 'online') ||
        (kind === 'offline' && st.presence === 'offline') ||
        (kind === 'owned' && st.access === 'owned') ||
        (kind === 'invited' && st.access === 'invited') ||
        (kind === 'shared' && st.access === 'shared');
      if (btn.classList) btn.classList.toggle('is-active', isActive);
      btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
      const spec = pillLabels[kind];
      const lbl = t(spec.key, null, spec.fallback);
      if (spec.count != null) {
        const span = el('span', 'dv-pill-count', String(spec.count));
        btn.replaceChildren(document.createTextNode(lbl), span);
      } else {
        setText(btn, lbl);
      }
    }
    const osSel = $('dv-filter-os');
    if (osSel) {
      if (osSel.value !== st.os) osSel.value = st.os;
      if (osSel.classList) osSel.classList.toggle('is-active', Boolean(st.os));
    }
    const linkSel = $('dv-filter-link');
    if (linkSel) {
      if (linkSel.value !== st.link) linkSel.value = st.link;
      if (linkSel.classList) linkSel.classList.toggle('is-active', Boolean(st.link));
    }
    const roleSel = $('dv-filter-role');
    if (roleSel) {
      if (roleSel.value !== st.role) roleSel.value = st.role;
      if (roleSel.classList) roleSel.classList.toggle('is-active', Boolean(st.role));
    }
    const resetBtn = $('dv-filter-reset');
    if (resetBtn) {
      resetBtn.hidden = !hasActiveFilters();
    }
  }

  function resetFilters() {
    const serverChanged = Boolean(st.presence || st.access || st.os || st.role);
    const localChanged = Boolean(st.link);
    st.presence = '';
    st.access = '';
    st.os = '';
    st.role = '';
    st.link = '';
    paintFilterControls();
    if (serverChanged) {
      requery(true);
    } else if (localChanged) {
      paint();
    }
  }

  function wireControls() {
    const search = $('dv-search');
    search.addEventListener('input', () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        const q = search.value.trim();
        if (q === st.q) return;
        st.q = q;
        requery(true);
      }, SEARCH_DEBOUNCE_MS);
    });

    const pillsRoot = $('dv-filter-pills');
    const pills = pillsRoot && typeof pillsRoot.querySelectorAll === 'function'
      ? pillsRoot.querySelectorAll('.dv-pill')
      : [];
    for (const btn of pills) {
      btn.addEventListener('click', () => {
        const kind = btn.dataset && btn.dataset.dvPill;
        if (kind === 'all') {
          st.presence = '';
          st.access = '';
        } else if (kind === 'online' || kind === 'offline') {
          st.presence = st.presence === kind ? '' : kind;
        } else if (kind === 'owned' || kind === 'invited' || kind === 'shared') {
          st.access = st.access === kind ? '' : kind;
        }
        paintFilterControls();
        requery(true);
      });
    }

    const osSel = $('dv-filter-os');
    if (osSel) {
      osSel.addEventListener('change', () => {
        st.os = osSel.value || '';
        paintFilterControls();
        requery(true);
      });
    }
    const linkSel = $('dv-filter-link');
    if (linkSel) {
      linkSel.addEventListener('change', () => {
        st.link = linkSel.value || '';
        paintFilterControls();
        paint();
      });
    }
    const roleSel = $('dv-filter-role');
    if (roleSel) {
      roleSel.addEventListener('change', () => {
        st.role = roleSel.value || '';
        paintFilterControls();
        requery(true);
      });
    }
    const resetBtn = $('dv-filter-reset');
    if (resetBtn) {
      resetBtn.addEventListener('click', () => resetFilters());
    }

    const size = $('dv-page-size');
    size.value = String(st.perPage);
    size.addEventListener('change', () => {
      const n = parseInt(size.value, 10);
      if (!PAGE_SIZES.includes(n)) return;
      st.perPage = n;
      storageSet(PREF_PAGE_SIZE, String(n));
      requery(true);
    });

    $('dv-org').addEventListener('change', () => setOrg($('dv-org').value));

    $('dv-prev').addEventListener('click', () => {
      if (st.page <= 1) return;
      st.page -= 1;
      requery(false);
    });
    $('dv-next').addEventListener('click', () => {
      st.page += 1;
      requery(false);
    });

    $('dv-refresh').addEventListener('click', () => {
      const clickedAt = Date.now();
      const myOrgGen = orgGen;
      const epoch = epochNow();
      const refreshP = refresh({ force: true, loading: true });
      const dvP =
        typeof R.refreshDeviceView === 'function' ? Promise.resolve(R.refreshDeviceView()) : Promise.resolve();
      probeConnections(visibleProbeTargets());
      void refreshMesh({ force: true });
      if (st.q.trim() || (st.lastPage && Number(st.lastPage.total || 0) > (st.lastPage.items || []).length)) {
        void refreshMapDevices({ force: true });
      }
      // After both the server page and the live peer snapshot land, queue any newly
      // visible/reachable peers that were not already attempted by this Refresh click.
      void Promise.allSettled([refreshP, dvP]).then(() => {
        if (!active() || myOrgGen !== orgGen || epochNow() !== epoch) return;
        const missing = visibleProbeTargets().filter(
          (ip) =>
            !connProbe.queued.has(ip) &&
            !connProbe.inFlight.has(ip) &&
            (connProbe.attemptedAt.get(ip) || 0) < clickedAt,
        );
        if (missing.length) probeConnections(missing);
      });
    });

    const dialog = $('dv-cols-dialog');
    $('dv-cols-btn').addEventListener('click', () => grid.openChooser(dialog));

    const btnGlobe = $('dv-viz-globe');
    const btnMesh = $('dv-viz-mesh');
    if (btnGlobe) btnGlobe.addEventListener('click', () => setVizMode('globe', true));
    if (btnMesh) btnMesh.addEventListener('click', () => setVizMode('mesh', true));
    const vizSwitch = $('dv-viz-switch');
    if (vizSwitch) {
      vizSwitch.addEventListener('keydown', (ev) => {
        if (ev.key !== 'ArrowLeft' && ev.key !== 'ArrowRight') return;
        ev.preventDefault();
        const next = st.vizMode === 'globe' ? 'mesh' : 'globe';
        setVizMode(next, true);
        const target = next === 'globe' ? btnGlobe : btnMesh;
        if (target && typeof target.focus === 'function') target.focus();
      });
    }
  }

  /** The Columns button says when this org's columns are customised. */
  function paintColsButton() {
    if (grid) $('dv-cols-btn').classList.toggle('is-custom', grid.customized());
  }

  function onSort(next) {
    st.sort = next.key;
    st.dir = next.dir;
    requery(true);
  }

  /* ── boot ───────────────────────────────────────────────────────── */

  document.addEventListener('DOMContentLoaded', () => {
    const saved = parseInt(storageGet(PREF_PAGE_SIZE) || '', 10);
    if (PAGE_SIZES.includes(saved)) st.perPage = saved;
    st.vizMode = normalizeVizMode(storageGet(PREF_VIZ_MODE));

    grid = R.Grid.create({
      table: $('dv-grid'),
      catalog: COLUMNS,
      storageKey: prefKey(),
      keyOf: rowKey,
      context: liveContext,
      onSort,
      onPrefs: paintColsButton,
    });
    graph = R.Mesh.create({
      wrap: $('dv-mesh-wrap'),
      svg: $('dv-mesh'),
      tip: $('dv-mesh-tip'),
      legend: $('dv-mesh-legend'),
      controls: $('dv-mesh-controls'),
    });
    wireControls();
    applyVizMode({ domOnly: true });
    paintColsButton();

    const signInOwnBtn = $('dv-btn-signin-own');
    if (signInOwnBtn) signInOwnBtn.addEventListener('click', () => navigate('onboarding'));

    let wasPersonalReady = isPersonalReady();
    let seenAuthEpoch = get ? get('authEpoch') : 0;
    on('identityReset', () => {
      clearFetchesAndCaches();
      wasPersonalReady = false;
    });
    const handleAuthOrStatus = () => {
      const nowReady = isPersonalReady();
      const curEpoch = get ? get('authEpoch') : 0;
      const epochAdvanced = curEpoch !== seenAuthEpoch;
      seenAuthEpoch = curEpoch;
      if (!nowReady) {
        paint();
      } else if (!wasPersonalReady || epochAdvanced) {
        const prevSeq = st.seq;
        const prevMeshSeq = mesh.seq;
        paint();
        if (active()) {
          if (st.seq === prevSeq) void refresh({ force: true });
          if (mesh.seq === prevMeshSeq) void refreshMesh({ force: true });
        }
      }
      wasPersonalReady = nowReady;
    };
    on('auth', handleAuthOrStatus);
    on('status', handleAuthOrStatus);

    // The 2 s peer poll: patch the live cells in place; the fallback rows ARE
    // the peers, so those re-derive. Recover timers cleanly if the daemon
    // transitioned from unavailable back to available.
    on('deviceView', (dv) => {
      if (!dv) return;
      if (!isPersonalReady()) {
        wasDvAvailable = null;
        paint();
        return;
      }
      const recovered = !!dv.available && wasDvAvailable === false;
      wasDvAvailable = !!dv.available;
      // Keep the org dropdown synchronized (cheap, O(orgs)), but skip expensive
      // grid patching, note formatting, and map projection while Devices is off-route
      // or hidden; navigating back to Devices runs paint() immediately.
      if (!active()) {
        if (dv.available) paintOrgs(dv);
        return;
      }
      const content = $('devices-content');
      if (!dv.available || st.mode === 'legacy' || !st.lastPage || (content && content.hidden)) {
        paint();
        if (recovered && active()) {
          if (!st.inFlight && !st.timer) void refresh({ force: true });
          if (!mesh.inFlight && !mesh.timer) void refreshMesh({ force: true });
        }
        return;
      }
      paintOrgs(dv);
      if (st.sharedRows.some((r) => !isLiveSharedRow(r))) {
        paint();
      } else if (st.link) {
        const v = currentRows(dv);
        grid.render(v.rows);
        paintPager(v);
        paintNotes(v);
      } else {
        grid.patchLive();
        paintNotes(currentRows(dv)); // keeps "N min ago" / "retrying in" current
      }
      if (networkMap) networkMap.setLiveContext(liveContext(), orgPeers(dv));
      if (recovered && active()) {
        if (!st.inFlight && !st.timer) void refresh({ force: true });
        if (!mesh.inFlight && !mesh.timer) void refreshMesh({ force: true });
      }
    });

    document.addEventListener('meshharbor:view', (ev) => {
      if (ev.detail === 'devices') {
        paint();
        void refresh({ force: true });
        void refreshMesh({ force: true });
      } else {
        clearTimeout(st.timer);
        clearTimeout(mesh.timer);
        stopConnProbe(false);
        destroyNetworkMap();
      }
    });

    document.addEventListener('meshharbor:lang', () => {
      if (grid && grid.relayout) grid.relayout();
      paint();
      paintMesh();
      applyVizMode({ domOnly: true });
      if (graph && graph.rerender) graph.rerender();
      if (networkMap) {
        networkMap.setLang(window.MeshHarborI18n ? window.MeshHarborI18n.getLang() : 'en');
      }
    });

    document.addEventListener('visibilitychange', () => {
      if (!active()) {
        clearTimeout(st.timer);
        clearTimeout(mesh.timer);
        stopConnProbe(false);
        if (isDocHidden() || currentView() !== 'devices') {
          destroyNetworkMap();
        }
        return;
      }
      // Back on screen: reconstruct MapLibre if Globe mode is active and replay state.
      const dv = get('deviceView');
      if (st.vizMode === 'globe' && dv && dv.available) {
        const nm = ensureNetworkMap();
        if (nm) {
          nm.setActive(true);
          syncMapDevices(dv);
        }
      }
      // Back on screen: ask again if the last answer is older than a cycle.
      if (Date.now() - st.lastAskAt >= REFRESH_MS) void refresh({ force: true });
      else schedule();
      if (Date.now() - mesh.lastAskAt >= MESH_MS) void refreshMesh({ force: true });
      else scheduleMesh();
    });
  });

  window.MeshHarborDevices = {
    dedupeLocationParts,
    deviceCopyName,
    formatDeviceLocation,
    formatDeviceZone,
    inviteFacts,
    inviteTooltip,
    viewerNoteFor,
    normalizeVizMode,
    hasActiveFilters,
    buildDevicesQueryPayload,
    rowMatchesLinkFilter,
    filterRowsLocally,
    normalizeSharedDevices,
    isLiveSharedRow,
    dedupeSharedAgainstOrg,
    filteredSharedRows,
    hasActionableSharePermissions,
    sharedTooltip,
    resetFilters,
    getFilterState: () => ({
      presence: st.presence,
      access: st.access,
      os: st.os,
      role: st.role,
      link: st.link,
    }),
    PREF_VIZ_MODE,
    CONN_PROBE_CONCURRENCY,
    PING_RESULT_TTL_MS,
  };
})();
