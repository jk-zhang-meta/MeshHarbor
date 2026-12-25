// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * Fast Live Connections Controller for MeshHarbor Desktop VPN.
 *
 * Polls `cmd_vpn_connections_fast()` every 1000ms ONLY while the Connections tab
 * is active, visible, and unpaused. NEVER calls remote `cmd_vpn_topology`!
 * Preserves connection-chain privacy sanitization for non-admin users, tracks
 * observed closed connections in a 200-entry ring strictly across continuous
 * non-truncated same-generation snapshots, and renders a Connection Detail modal.
 */
(function (root) {
  'use strict';

  const FAST_POLL_MS = 1000;
  const MAX_RENDERED_CONNECTIONS = 250;
  const MAX_CLOSED_CONNECTIONS = 200;

  function parseStartMs(raw) {
    if (!raw) return 0;
    if (typeof raw === 'number' && Number.isFinite(raw)) return raw;
    const parsed = Date.parse(String(raw));
    return Number.isFinite(parsed) ? parsed : 0;
  }

  function formatDurationMs(startRaw, endMs) {
    const start = parseStartMs(startRaw);
    if (!start) return '—';
    const diffSec = Math.max(0, Math.floor(((endMs || Date.now()) - start) / 1000));
    if (diffSec < 60) return diffSec + 's';
    const mins = Math.floor(diffSec / 60);
    const secs = diffSec % 60;
    if (mins < 60) return mins + 'm ' + secs + 's';
    const hrs = Math.floor(mins / 60);
    return hrs + 'h ' + (mins % 60) + 'm';
  }

  function formatTimestampShort(raw) {
    const ms = parseStartMs(raw);
    if (!ms) return '—';
    try {
      return new Date(ms).toISOString().slice(0, 19).replace('T', ' ');
    } catch (_) {
      return '—';
    }
  }

  function formatEndpoint(ip, port) {
    const host = String(ip || '').trim();
    const p = port !== undefined && port !== null && String(port).trim() !== '' && String(port).trim() !== '0'
      ? String(port).trim()
      : '';
    if (!host && !p) return '—';
    if (!host) return ':' + p;
    if (!p) return host;
    return host.includes(':') && !host.startsWith('[') ? '[' + host + ']:' + p : host + ':' + p;
  }

  function sortLiveConnections(list, sortMode) {
    const mode = sortMode || 'traffic';
    const copy = list.slice();
    if (mode === 'speed') {
      copy.sort((a, b) => ((b.speedBps || 0) - (a.speedBps || 0)) || ((b.upload + b.download) - (a.upload + a.download)));
    } else if (mode === 'time') {
      copy.sort((a, b) => {
        const ta = a.closedAtMs || parseStartMs(a.start);
        const tb = b.closedAtMs || parseStartMs(b.start);
        return tb - ta;
      });
    } else if (mode === 'host') {
      copy.sort((a, b) => a.hostPort.localeCompare(b.hostPort));
    } else {
      copy.sort((a, b) => (b.upload + b.download) - (a.upload + a.download));
    }
    return copy;
  }

  function createConnectionsController(deps) {
    const $ = deps.$;
    const t = deps.t;
    const api = deps.api;
    const st = deps.st;
    const currentView = deps.currentView;
    const isPersonalReady = deps.isPersonalReady;
    const isSessionStillValid = deps.isSessionStillValid;
    const currentAuthEpoch = deps.currentAuthEpoch;
    const isHydratedForSave = deps.isHydratedForSave;
    const isUnsupportedRuntime = deps.isUnsupportedRuntime;
    const normalizeGatewayMode = deps.normalizeGatewayMode;
    const normalizeLiveConnections = deps.normalizeLiveConnections;
    const filterLiveConnections = deps.filterLiveConnections;
    const buildLiveConnectionPrivacyContext = deps.buildLiveConnectionPrivacyContext;
    const formatTrafficBytes = deps.formatTrafficBytes;
    const formatSpeedBps = deps.formatSpeedBps;
    const closeVpnConnections = deps.closeVpnConnections;
    const copyText = deps.copyText;
    const setNotice = deps.setNotice;
    const setActionError = deps.setActionError;

    const cState = {
      viewMode: 'active', // 'active' | 'closed'
      paused: false,
      sortMode: 'traffic', // 'traffic' | 'speed' | 'time' | 'host'
      timer: null,
      seq: 0,
      snapshot: null,
      prevContinuousSnap: null,
      closedHistory: [],
      renderedRows: [],
      detail: null, // { conn, isClosed }
      prevBytesById: new Map(),
      lastSampleMs: 0,
      delegatedBound: false,
    };

    function clearTimer() {
      if (cState.timer !== null) {
        clearTimeout(cState.timer);
        cState.timer = null;
      }
    }

    function breakContinuity() {
      cState.prevContinuousSnap = null;
    }

    function isVisibleAndActive() {
      return (
        currentView() === 'vpn' &&
        st.tab === 'connections' &&
        !document.hidden &&
        !cState.paused &&
        isPersonalReady()
      );
    }

    function scheduleNext() {
      clearTimer();
      if (!isVisibleAndActive()) return;
      const epoch = currentAuthEpoch();
      cState.timer = setTimeout(() => {
        cState.timer = null;
        if (!isVisibleAndActive() || !isSessionStillValid(epoch)) return;
        void pollOnce();
      }, FAST_POLL_MS);
    }

    async function pollOnce() {
      if (!isVisibleAndActive()) return null;
      const seq = ++cState.seq;
      const epoch = currentAuthEpoch();
      cState.inFlight = true;
      try {
        const snap = await api.connectionsFast();
        if (seq !== cState.seq || !isSessionStillValid(epoch)) return null;
        const now = Date.now();
        const dtSec = cState.lastSampleMs > 0 ? Math.max(0.2, (now - cState.lastSampleMs) / 1000) : 1;
        const nextBytesById = new Map();
        for (const raw of snap.connections || []) {
          if (!raw || !raw.id) continue;
          const id = String(raw.id);
          const up = Math.max(0, Number(raw.upload ?? raw.upload_bytes ?? raw.bytes_tx ?? 0) || 0);
          const dn = Math.max(0, Number(raw.download ?? raw.download_bytes ?? raw.bytes_rx ?? 0) || 0);
          const total = up + dn;
          const prev = cState.prevBytesById.has(id) ? cState.prevBytesById.get(id) : total;
          raw._speedBps = Math.max(0, (total - prev) / dtSec);
          nextBytesById.set(id, total);
        }
        cState.prevBytesById = nextBytesById;
        cState.lastSampleMs = now;
        cState.snapshot = snap;

        // Track observed closed connections ONLY when two consecutive polls are both
        // non-truncated, from fast API, same runtime_generation, and uninterrupted.
        const privacyCtx = buildLiveConnectionPrivacyContext();
        const curNormalized = normalizeLiveConnections({ live_connections: snap.connections || [] }, privacyCtx);
        const speedById = new Map();
        for (const r of snap.connections || []) {
          if (r && r.id && typeof r._speedBps === 'number') speedById.set(String(r.id), r._speedBps);
        }
        const curById = new Map();
        for (const c of curNormalized) {
          c.speedBps = speedById.get(c.id) || 0;
          if (c.id) curById.set(c.id, c);
        }

        const curTruncated = Boolean(snap.truncated);
        const curGen = typeof snap.runtime_generation === 'number' && Number.isFinite(snap.runtime_generation)
          ? Math.max(0, Math.floor(snap.runtime_generation))
          : 0;
        const curValidForContinuity = Boolean(snap.from_fast_api) && !curTruncated && curGen > 0;
        const prev = cState.prevContinuousSnap;
        if (
          curValidForContinuity &&
          prev &&
          prev.from_fast_api &&
          !prev.truncated &&
          prev.runtime_generation > 0 &&
          prev.runtime_generation === curGen
        ) {
          const newlyClosed = [];
          for (const [id, prevConn] of prev.byId.entries()) {
            if (!curById.has(id)) {
              newlyClosed.push(Object.assign({}, prevConn, {
                isClosed: true,
                closedAtMs: now,
                speedBps: 0,
              }));
            }
          }
          if (newlyClosed.length) {
            cState.closedHistory = newlyClosed.concat(cState.closedHistory).slice(0, MAX_CLOSED_CONNECTIONS);
            if (cState.detail && !cState.detail.isClosed && cState.detail.conn && cState.detail.conn.id) {
              const hitClosed = newlyClosed.find((c) => c.id === cState.detail.conn.id);
              if (hitClosed) {
                cState.detail = { conn: hitClosed, isClosed: true };
              }
            }
          }
        }
        if (curValidForContinuity) {
          cState.prevContinuousSnap = {
            from_fast_api: true,
            truncated: false,
            runtime_generation: curGen,
            byId: curById,
          };
        } else {
          breakContinuity();
        }

        if (cState.detail && !cState.detail.isClosed && cState.detail.conn && cState.detail.conn.id) {
          const updated = curById.get(cState.detail.conn.id);
          if (updated) cState.detail.conn = updated;
        }

        // Update live speed/traffic totals on st without touching topology.
        if (snap.from_fast_api) {
          st.currentSpeedTx = snap.upload_speed_bps;
          st.currentSpeedRx = snap.download_speed_bps;
        }
        if (st.tab === 'connections' && currentView() === 'vpn' && !document.hidden) {
          renderLiveConnections();
          if (cState.detail) renderDetailModal();
        }
        return snap;
      } catch (_) {
        breakContinuity();
        return null;
      } finally {
        if (seq === cState.seq) {
          cState.inFlight = false;
          if (isSessionStillValid(epoch)) {
            scheduleNext();
          }
        }
      }
    }

    function startPolling() {
      if (!isVisibleAndActive()) return;
      clearTimer();
      void pollOnce();
    }

    function stopPolling() {
      cState.seq += 1;
      cState.inFlight = false;
      clearTimer();
      breakContinuity();
    }

    function setViewMode(mode) {
      cState.viewMode = mode === 'closed' ? 'closed' : 'active';
      renderToolbarState();
      renderLiveConnections();
    }

    function clearClosed() {
      cState.closedHistory = [];
      if (cState.detail && cState.detail.isClosed) {
        closeDetail();
      }
      renderLiveConnections();
    }

    function setPaused(nextPaused) {
      cState.paused = Boolean(nextPaused);
      if (cState.paused) {
        stopPolling();
      } else {
        breakContinuity();
        startPolling();
      }
      renderToolbarState();
    }

    function setSortMode(mode) {
      cState.sortMode = ['traffic', 'speed', 'time', 'host'].includes(mode) ? mode : 'traffic';
      renderToolbarState();
      renderLiveConnections();
    }

    async function copyString(txt, okKey, okFallback) {
      const value = String(txt || '').trim();
      if (!value) return false;
      let ok = false;
      try {
        if (typeof copyText === 'function') {
          ok = Boolean(await copyText(value));
        } else if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          await navigator.clipboard.writeText(value);
          ok = true;
        }
      } catch (_) {
        ok = false;
      }
      if (ok) {
        if (typeof setNotice === 'function') setNotice(t(okKey, null, okFallback));
      } else if (typeof setActionError === 'function') {
        setActionError(t('vpn.home.copyFailed', null, 'Copy failed'));
      }
      return ok;
    }

    function openDetail(conn, isClosed) {
      if (!conn || typeof conn !== 'object') return;
      cState.detail = { conn, isClosed: Boolean(isClosed || conn.isClosed) };
      renderDetailModal();
    }

    function closeDetail() {
      cState.detail = null;
      const modal = $('vpn-conn-detail-modal');
      if (modal) modal.hidden = true;
    }

    function renderDetailModal() {
      const modal = $('vpn-conn-detail-modal');
      if (!modal) return;
      if (!cState.detail || !cState.detail.conn) {
        modal.hidden = true;
        return;
      }
      modal.hidden = false;
      const { conn, isClosed } = cState.detail;
      const locked = !isHydratedForSave() || isUnsupportedRuntime();

      const statusChip = $('vpn-conn-detail-status');
      if (statusChip) {
        statusChip.className = 'chip vpn-compact-chip ' + (isClosed ? 'chip-muted' : 'chip-ok');
        statusChip.textContent = isClosed
          ? t('vpn.connections.tabClosed', null, 'Closed')
          : t('vpn.connections.tabActive', null, 'Active');
      }

      const body = $('vpn-conn-detail-body');
      if (body) {
        body.replaceChildren();
        const now = Date.now();
        const durEnd = isClosed && conn.closedAtMs ? conn.closedAtMs : now;
        const dur = formatDurationMs(conn.start, durEnd);
        const startStr = formatTimestampShort(conn.start);
        const startDisplay = startStr !== '—' && dur !== '—' ? startStr + ' (' + dur + ')' : (startStr !== '—' ? startStr : dur);
        const netTypeParts = [];
        if (conn.network) netTypeParts.push(conn.network);
        if (conn.conn_type) netTypeParts.push(conn.conn_type);
        const trafficStr =
          '↑ ' + formatTrafficBytes(conn.upload) + ' / ↓ ' + formatTrafficBytes(conn.download) +
          (!isClosed && conn.speedBps > 0 ? ' (' + formatSpeedBps(conn.speedBps) + ')' : '');

        const rows = [
          [t('vpn.connections.detailHost', null, 'Host'), conn.host || conn.hostPort || '—', true],
          [t('vpn.connections.detailSniffHost', null, 'Sniff Host'), conn.sniff_host || '—', true],
          [t('vpn.connections.detailSource', null, 'Source'), formatEndpoint(conn.source_ip, conn.source_port), true],
          [t('vpn.connections.detailDestination', null, 'Destination'), formatEndpoint(conn.dst_ip || conn.host, conn.dst_port || conn.port), true],
          [t('vpn.connections.detailNetwork', null, 'Network / Type'), netTypeParts.join(' · ') || '—', true],
          [t('vpn.connections.detailProcess', null, 'Process'), conn.process || '—', true],
          [t('vpn.connections.detailProcessPath', null, 'Process Path'), conn.process_path || '—', true],
          [t('vpn.connections.detailRule', null, 'Rule'), conn.ruleText || '—', true],
          [t('vpn.connections.detailChain', null, 'Chain'), conn.chainText || '—', false],
          [t('vpn.connections.detailStart', null, 'Start / Duration'), startDisplay, true],
        ];
        if (isClosed && conn.closedAtMs) {
          rows.push([t('vpn.connections.detailClosedAt', null, 'Closed At'), formatTimestampShort(conn.closedAtMs), true]);
        }
        rows.push([t('vpn.connections.detailTraffic', null, 'Traffic / Speed'), trafficStr, true]);

        for (const [label, value, isMono] of rows) {
          const item = document.createElement('div');
          item.className = 'vpn-conn-detail-row';
          const kEl = document.createElement('span');
          kEl.className = 'vpn-conn-detail-key';
          kEl.textContent = label;
          const vEl = document.createElement('span');
          vEl.className = 'vpn-conn-detail-val' + (isMono ? ' mono' : '');
          vEl.textContent = value;
          vEl.title = value;
          item.append(kEl, vEl);
          body.appendChild(item);
        }
      }

      const closeConnBtn = $('vpn-conn-detail-close-conn');
      if (closeConnBtn) {
        closeConnBtn.hidden = isClosed || !conn.id;
        closeConnBtn.disabled = locked || !conn.id || st.closingConns;
      }

      const copyHostBtn = $('vpn-conn-detail-copy-host');
      if (copyHostBtn) {
        copyHostBtn.disabled = !(conn.host || conn.hostPort);
      }

      const copyRuleBtn = $('vpn-conn-detail-copy-rule');
      if (copyRuleBtn) {
        copyRuleBtn.disabled = !(conn.rule || conn.rulePayload);
      }
    }

    function renderToolbarState() {
      document.querySelectorAll('#vpn-conn-view-seg .vpn-seg-btn').forEach((btn) => {
        const active = btn.dataset.vpnConnView === cState.viewMode;
        btn.classList.toggle('active', active);
        btn.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      const pauseBtn = $('vpn-btn-conn-pause');
      if (pauseBtn) {
        pauseBtn.setAttribute('aria-pressed', cState.paused ? 'true' : 'false');
        pauseBtn.classList.toggle('is-active', cState.paused);
        pauseBtn.textContent = cState.paused
          ? t('vpn.connections.resume', null, 'Resume')
          : t('vpn.connections.pause', null, 'Pause');
      }
      const sortEl = $('vpn-conn-sort');
      if (sortEl && sortEl.value !== cState.sortMode) {
        sortEl.value = cState.sortMode;
      }
    }

    function renderLiveConnections() {
      const list = $('vpn-live-conns-list');
      const emptyEl = $('vpn-live-conns-empty');
      const countEl = $('vpn-live-conns-count');
      const closedCountEl = $('vpn-closed-conns-count');
      const statsEl = $('vpn-live-conns-stats');
      const closeAllBtn = $('vpn-btn-close-all-conns');
      const clearClosedBtn = $('vpn-btn-clear-closed-conns');

      const ls = st.localStatus;
      const snap = cState.snapshot;
      const active = Boolean(ls && ls.running && normalizeGatewayMode(ls.gateway_mode) !== 'off');
      const sourceObj = snap && snap.connections
        ? { live_connections: snap.connections }
        : ls;

      const privacyCtx = buildLiveConnectionPrivacyContext();
      const rawNormalized = active ? normalizeLiveConnections(sourceObj, privacyCtx) : [];
      // Attach per-connection live speed computed from consecutive snapshots.
      const rawSpeedById = new Map();
      if (snap && Array.isArray(snap.connections)) {
        for (const r of snap.connections) {
          if (r && r.id && typeof r._speedBps === 'number') {
            rawSpeedById.set(String(r.id), r._speedBps);
          }
        }
      }
      for (const c of rawNormalized) {
        c.speedBps = rawSpeedById.get(c.id) || 0;
      }

      const isClosedView = cState.viewMode === 'closed';
      const activePool = isClosedView ? cState.closedHistory : rawNormalized;
      const filtered = filterLiveConnections(activePool, st.connSearch);
      const sorted = sortLiveConnections(filtered, cState.sortMode);
      const locked = !isHydratedForSave() || isUnsupportedRuntime();

      if (countEl) countEl.textContent = String(rawNormalized.length);
      if (closedCountEl) closedCountEl.textContent = String(cState.closedHistory.length);
      if (statsEl) {
        if (active && snap) {
          const parts = [
            '↑ ' + formatSpeedBps(snap.upload_speed_bps),
            '↓ ' + formatSpeedBps(snap.download_speed_bps),
            t('vpn.connections.totalLabel', {
              up: formatTrafficBytes(snap.upload_total),
              down: formatTrafficBytes(snap.download_total),
            }, 'Total ↑ ' + formatTrafficBytes(snap.upload_total) + ' / ↓ ' + formatTrafficBytes(snap.download_total)),
          ];
          if (snap.memory_bytes > 0) {
            parts.push(t('vpn.connections.memLabel', { mem: formatTrafficBytes(snap.memory_bytes) }, 'RAM ' + formatTrafficBytes(snap.memory_bytes)));
          }
          statsEl.hidden = false;
          statsEl.textContent = parts.join(' · ');
        } else {
          statsEl.hidden = true;
          statsEl.textContent = '';
        }
      }

      if (closeAllBtn) {
        closeAllBtn.hidden = isClosedView;
        closeAllBtn.disabled = locked || !active || rawNormalized.length === 0 || st.closingConns;
      }
      if (clearClosedBtn) {
        clearClosedBtn.hidden = !isClosedView;
        clearClosedBtn.disabled = cState.closedHistory.length === 0;
      }
      if (emptyEl) {
        emptyEl.hidden = sorted.length > 0;
        if (isClosedView) {
          if ((st.connSearch || '').trim()) {
            emptyEl.textContent = t(
              'vpn.connections.liveSearchEmpty',
              { query: st.connSearch.trim() },
              'No connections match “' + st.connSearch.trim() + '”.',
            );
          } else {
            emptyEl.textContent = t('vpn.connections.closedEmpty', null, 'No closed connections observed in this session yet.');
          }
        } else if (!active) {
          emptyEl.textContent = t('vpn.connections.liveEmptyStopped', null, 'VPN is stopped — no active connections.');
        } else if ((st.connSearch || '').trim()) {
          emptyEl.textContent = t(
            'vpn.connections.liveSearchEmpty',
            { query: st.connSearch.trim() },
            'No connections match “' + st.connSearch.trim() + '”.',
          );
        } else {
          emptyEl.textContent = t('vpn.connections.liveEmpty', null, 'No active connections.');
        }
      }

      renderToolbarState();
      if (!list) return;

      // Delegated close & detail-open click handler bound once.
      if (!cState.delegatedBound) {
        cState.delegatedBound = true;
        list.addEventListener('click', (ev) => {
          let el = ev && ev.target;
          while (el && el !== list) {
            if (el.dataset && el.dataset.vpnCloseConnId) {
              if (!el.disabled) void closeVpnConnections(el.dataset.vpnCloseConnId);
              return;
            }
            if (el.dataset && el.dataset.vpnConnRowIdx !== undefined) {
              const idx = Number(el.dataset.vpnConnRowIdx);
              const entry = Number.isInteger(idx) ? cState.renderedRows[idx] : null;
              if (entry) openDetail(entry.conn, entry.isClosed);
              return;
            }
            el = el.parentElement || el.parentNode || null;
          }
        });
        list.addEventListener('keydown', (ev) => {
          if (!ev || (ev.key !== 'Enter' && ev.key !== ' ')) return;
          let el = ev.target;
          while (el && el !== list) {
            if (el.dataset && el.dataset.vpnCloseConnId) return;
            if (el.dataset && el.dataset.vpnConnRowIdx !== undefined) {
              if (typeof ev.preventDefault === 'function') ev.preventDefault();
              const idx = Number(el.dataset.vpnConnRowIdx);
              const entry = Number.isInteger(idx) ? cState.renderedRows[idx] : null;
              if (entry) openDetail(entry.conn, entry.isClosed);
              return;
            }
            el = el.parentElement || el.parentNode || null;
          }
        });
      }

      cState.renderedRows = [];
      list.replaceChildren();
      if (!sorted.length) return;

      const frag = typeof document.createDocumentFragment === 'function' ? document.createDocumentFragment() : null;
      const head = document.createElement('div');
      head.className = 'vpn-live-conn-row is-head';
      for (const [k, fb] of [
        ['vpn.connections.colHost', 'Host'],
        ['vpn.connections.colRule', 'Rule'],
        ['vpn.connections.colChain', 'Chain'],
        ['vpn.connections.colProcess', 'Process'],
        ['vpn.connections.colTraffic', 'Traffic'],
      ]) {
        const hCell = document.createElement('span');
        hCell.textContent = t(k, null, fb);
        head.appendChild(hCell);
      }
      head.appendChild(document.createElement('span'));
      if (frag) frag.appendChild(head);
      else list.appendChild(head);

      const now = Date.now();
      const shown = sorted.slice(0, MAX_RENDERED_CONNECTIONS);
      for (let idx = 0; idx < shown.length; idx += 1) {
        const conn = shown[idx];
        cState.renderedRows.push({ conn, isClosed: isClosedView });

        const row = document.createElement('div');
        row.className = 'vpn-live-conn-row is-clickable' + (isClosedView ? ' is-closed' : '');
        row.dataset.vpnConnRowIdx = String(idx);
        if (conn.id) row.dataset.vpnConnId = conn.id;
        row.setAttribute('tabindex', '0');

        const hostCell = document.createElement('div');
        hostCell.className = 'vpn-live-conn-host';
        if (conn.network) {
          const netChip = document.createElement('span');
          netChip.className = 'vpn-tc-badge ' + (conn.network === 'UDP' ? 'is-udp' : 'is-interactive');
          netChip.textContent = conn.network;
          hostCell.appendChild(netChip);
        }
        const hostTxt = document.createElement('span');
        hostTxt.className = 'mono vpn-live-conn-host-text';
        hostTxt.textContent = conn.hostPort;
        hostTxt.title = conn.hostPort;
        hostCell.appendChild(hostTxt);

        const ruleCell = document.createElement('span');
        ruleCell.className = 'mono vpn-live-conn-rule';
        ruleCell.textContent = conn.ruleText;
        ruleCell.title = conn.ruleText;

        const chainCell = document.createElement('span');
        chainCell.className = 'vpn-live-conn-chain';
        chainCell.textContent = conn.chainText;
        chainCell.title = conn.chainText;

        const procCell = document.createElement('span');
        procCell.className = 'mono muted vpn-live-conn-proc';
        const durEnd = isClosedView && conn.closedAtMs ? conn.closedAtMs : now;
        const dur = formatDurationMs(conn.start, durEnd);
        procCell.textContent = conn.process ? (dur !== '—' ? conn.process + ' · ' + dur : conn.process) : dur;
        procCell.title = conn.process || '';

        const trafficCell = document.createElement('span');
        trafficCell.className = 'mono vpn-live-conn-traffic';
        const speedSuffix = !isClosedView && conn.speedBps > 0 ? ' (' + formatSpeedBps(conn.speedBps) + ')' : '';
        trafficCell.textContent =
          '↑ ' + formatTrafficBytes(conn.upload) + ' / ↓ ' + formatTrafficBytes(conn.download) + speedSuffix;

        let trailingCell;
        if (isClosedView) {
          const badge = document.createElement('span');
          badge.className = 'muted small mono';
          badge.textContent = '›';
          badge.setAttribute('aria-hidden', 'true');
          trailingCell = badge;
        } else {
          const closeBtn = document.createElement('button');
          closeBtn.type = 'button';
          closeBtn.className = 'ghost sm vpn-conn-close-btn';
          const closeLabel = t('vpn.connections.close', null, 'Close');
          closeBtn.textContent = '×';
          closeBtn.title = closeLabel;
          closeBtn.setAttribute('aria-label', closeLabel);
          closeBtn.disabled = locked || !conn.id || st.closingConns;
          if (conn.id) closeBtn.dataset.vpnCloseConnId = conn.id;
          trailingCell = closeBtn;
        }

        row.append(hostCell, ruleCell, chainCell, procCell, trafficCell, trailingCell);
        if (frag) frag.appendChild(row);
        else list.appendChild(row);
      }

      if (sorted.length > MAX_RENDERED_CONNECTIONS) {
        const foot = document.createElement('div');
        foot.className = 'muted small vpn-rules-footer';
        foot.textContent = t(
          'vpn.connections.truncated',
          { shown: shown.length, total: sorted.length },
          'Showing ' + shown.length + ' of ' + sorted.length + ' connections — filter to narrow.',
        );
        if (frag) frag.appendChild(foot);
        else list.appendChild(foot);
      }

      if (frag) list.appendChild(frag);
    }

    function wire() {
      document.querySelectorAll('#vpn-conn-view-seg .vpn-seg-btn').forEach((btn) => {
        btn.addEventListener('click', () => setViewMode(btn.dataset.vpnConnView));
      });
      const clearClosedBtn = $('vpn-btn-clear-closed-conns');
      if (clearClosedBtn) {
        clearClosedBtn.addEventListener('click', () => clearClosed());
      }
      const pauseBtn = $('vpn-btn-conn-pause');
      if (pauseBtn) {
        pauseBtn.addEventListener('click', () => setPaused(!cState.paused));
      }
      const sortEl = $('vpn-conn-sort');
      if (sortEl) {
        sortEl.addEventListener('change', () => setSortMode(sortEl.value));
      }

      // Connection Detail Modal wiring
      const modal = $('vpn-conn-detail-modal');
      if (modal) {
        modal.addEventListener('click', (e) => {
          if (e && e.target === modal) closeDetail();
        });
      }
      const closeX = $('vpn-conn-detail-close');
      if (closeX) closeX.addEventListener('click', () => closeDetail());
      const doneBtn = $('vpn-conn-detail-done');
      if (doneBtn) doneBtn.addEventListener('click', () => closeDetail());
      const copyHostBtn = $('vpn-conn-detail-copy-host');
      if (copyHostBtn) {
        copyHostBtn.addEventListener('click', () => {
          if (!cState.detail || !cState.detail.conn) return;
          const c = cState.detail.conn;
          void copyString(c.host || c.hostPort, 'vpn.connections.copiedHost', 'Host copied to clipboard.');
        });
      }
      const copyRuleBtn = $('vpn-conn-detail-copy-rule');
      if (copyRuleBtn) {
        copyRuleBtn.addEventListener('click', () => {
          if (!cState.detail || !cState.detail.conn) return;
          const c = cState.detail.conn;
          const ruleVal = c.rule ? (c.rulePayload ? c.rule + ',' + c.rulePayload : c.rule) : (c.ruleText || '');
          void copyString(ruleVal, 'vpn.connections.copiedRule', 'Rule copied to clipboard.');
        });
      }
      const closeConnBtn = $('vpn-conn-detail-close-conn');
      if (closeConnBtn) {
        closeConnBtn.addEventListener('click', () => {
          if (!cState.detail || cState.detail.isClosed || !cState.detail.conn || !cState.detail.conn.id) return;
          const cid = cState.detail.conn.id;
          closeDetail();
          void closeVpnConnections(cid);
        });
      }
    }

    function reset() {
      stopPolling();
      cState.viewMode = 'active';
      cState.paused = false;
      cState.snapshot = null;
      cState.prevContinuousSnap = null;
      cState.closedHistory = [];
      cState.renderedRows = [];
      cState.prevBytesById.clear();
      cState.lastSampleMs = 0;
      closeDetail();
    }

    return {
      getState: () => cState,
      getClosedHistory: () => cState.closedHistory.slice(),
      wire,
      startPolling,
      stopPolling,
      pollOnce,
      setViewMode,
      clearClosed,
      setPaused,
      setSortMode,
      openDetail,
      closeDetail,
      isDetailOpen: () => Boolean(cState.detail),
      renderLiveConnections,
      reset,
      hasActiveTimer: () => cState.timer !== null || Boolean(cState.inFlight),
    };
  }

  const exported = {
    FAST_POLL_MS,
    MAX_RENDERED_CONNECTIONS,
    MAX_CLOSED_CONNECTIONS,
    formatDurationMs,
    sortLiveConnections,
    createConnectionsController,
  };

  if (root && typeof root === 'object') {
    root.MeshHarborVpnModules = root.MeshHarborVpnModules || {};
    root.MeshHarborVpnModules.connections = exported;
  }
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exported;
  }
})(typeof window !== 'undefined' ? window : globalThis);
