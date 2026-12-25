// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * Fast Live Connections Controller for MeshHarbor Desktop VPN.
 *
 * Polls `cmd_vpn_connections_fast()` every 1000ms ONLY while the Connections tab
 * is active, visible, and unpaused. NEVER calls remote `cmd_vpn_topology`!
 * Preserves connection-chain privacy sanitization for non-admin users.
 */
(function (root) {
  'use strict';

  const FAST_POLL_MS = 1000;
  const MAX_RENDERED_CONNECTIONS = 250;

  function parseStartMs(raw) {
    if (!raw) return 0;
    if (typeof raw === 'number' && Number.isFinite(raw)) return raw;
    const parsed = Date.parse(String(raw));
    return Number.isFinite(parsed) ? parsed : 0;
  }

  function formatDurationMs(startRaw, nowMs) {
    const start = parseStartMs(startRaw);
    if (!start) return '—';
    const diffSec = Math.max(0, Math.floor(((nowMs || Date.now()) - start) / 1000));
    if (diffSec < 60) return diffSec + 's';
    const mins = Math.floor(diffSec / 60);
    const secs = diffSec % 60;
    if (mins < 60) return mins + 'm ' + secs + 's';
    const hrs = Math.floor(mins / 60);
    return hrs + 'h ' + (mins % 60) + 'm';
  }

  function sortLiveConnections(list, sortMode) {
    const mode = sortMode || 'traffic';
    const copy = list.slice();
    if (mode === 'speed') {
      copy.sort((a, b) => ((b.speedBps || 0) - (a.speedBps || 0)) || ((b.upload + b.download) - (a.upload + a.download)));
    } else if (mode === 'time') {
      copy.sort((a, b) => parseStartMs(b.start) - parseStartMs(a.start));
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

    const cState = {
      paused: false,
      sortMode: 'traffic', // 'traffic' | 'speed' | 'time' | 'host'
      timer: null,
      seq: 0,
      snapshot: null,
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
        // Update live speed/traffic totals on st without touching topology.
        if (snap.from_fast_api) {
          st.currentSpeedTx = snap.upload_speed_bps;
          st.currentSpeedRx = snap.download_speed_bps;
        }
        if (st.tab === 'connections' && currentView() === 'vpn' && !document.hidden) {
          renderLiveConnections();
        }
        return snap;
      } catch (_) {
        return null;
      } finally {
        if (seq === cState.seq && isSessionStillValid(epoch)) {
          scheduleNext();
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
      clearTimer();
    }

    function setPaused(nextPaused) {
      cState.paused = Boolean(nextPaused);
      if (cState.paused) {
        stopPolling();
      } else {
        startPolling();
      }
      renderToolbarState();
    }

    function setSortMode(mode) {
      cState.sortMode = ['traffic', 'speed', 'time', 'host'].includes(mode) ? mode : 'traffic';
      renderToolbarState();
      renderLiveConnections();
    }

    function renderToolbarState() {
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
      const statsEl = $('vpn-live-conns-stats');
      const closeAllBtn = $('vpn-btn-close-all-conns');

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

      const filtered = filterLiveConnections(rawNormalized, st.connSearch);
      const sorted = sortLiveConnections(filtered, cState.sortMode);
      const locked = !isHydratedForSave() || isUnsupportedRuntime();

      if (countEl) countEl.textContent = String(rawNormalized.length);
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
        closeAllBtn.disabled = locked || !active || rawNormalized.length === 0 || st.closingConns;
      }
      if (emptyEl) {
        emptyEl.hidden = sorted.length > 0;
        if (!active) {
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

      // Delegated close click handler bound once.
      if (!cState.delegatedBound) {
        cState.delegatedBound = true;
        list.addEventListener('click', (ev) => {
          let el = ev && ev.target;
          while (el && el !== list) {
            if (el.dataset && el.dataset.vpnCloseConnId) {
              if (!el.disabled) void closeVpnConnections(el.dataset.vpnCloseConnId);
              return;
            }
            el = el.parentElement || el.parentNode || null;
          }
        });
      }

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
      for (const conn of shown) {
        const row = document.createElement('div');
        row.className = 'vpn-live-conn-row';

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
        const dur = formatDurationMs(conn.start, now);
        procCell.textContent = conn.process ? (dur !== '—' ? conn.process + ' · ' + dur : conn.process) : dur;
        procCell.title = conn.process || '';

        const trafficCell = document.createElement('span');
        trafficCell.className = 'mono vpn-live-conn-traffic';
        const speedSuffix = conn.speedBps > 0 ? ' (' + formatSpeedBps(conn.speedBps) + ')' : '';
        trafficCell.textContent =
          '↑ ' + formatTrafficBytes(conn.upload) + ' / ↓ ' + formatTrafficBytes(conn.download) + speedSuffix;

        const closeBtn = document.createElement('button');
        closeBtn.type = 'button';
        closeBtn.className = 'ghost sm vpn-conn-close-btn';
        const closeLabel = t('vpn.connections.close', null, 'Close');
        closeBtn.textContent = '×';
        closeBtn.title = closeLabel;
        closeBtn.setAttribute('aria-label', closeLabel);
        closeBtn.disabled = locked || !conn.id || st.closingConns;
        if (conn.id) closeBtn.dataset.vpnCloseConnId = conn.id;

        row.append(hostCell, ruleCell, chainCell, procCell, trafficCell, closeBtn);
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
      const pauseBtn = $('vpn-btn-conn-pause');
      if (pauseBtn) {
        pauseBtn.addEventListener('click', () => setPaused(!cState.paused));
      }
      const sortEl = $('vpn-conn-sort');
      if (sortEl) {
        sortEl.addEventListener('change', () => setSortMode(sortEl.value));
      }
    }

    function reset() {
      stopPolling();
      cState.paused = false;
      cState.snapshot = null;
      cState.prevBytesById.clear();
      cState.lastSampleMs = 0;
    }

    return {
      getState: () => cState,
      wire,
      startPolling,
      stopPolling,
      pollOnce,
      setPaused,
      setSortMode,
      renderLiveConnections,
      reset,
      hasActiveTimer: () => cState.timer !== null,
    };
  }

  const exported = {
    FAST_POLL_MS,
    MAX_RENDERED_CONNECTIONS,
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
