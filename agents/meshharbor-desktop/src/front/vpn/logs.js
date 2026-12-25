// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * Live Mihomo Logs Controller for MeshHarbor Desktop VPN.
 *
 * Polls `cmd_vpn_logs({ level, sinceSeq, limit })` incrementally ONLY while the
 * Logs tab is visible and unpaused. Maintains a bounded 5,000-entry ring buffer,
 * redacts credentials on Copy/Export, and caps DOM output for smooth 60fps scrolling.
 */
(function (root) {
  'use strict';

  const LOGS_POLL_MS = 1000;
  const MAX_LOG_ENTRIES = 5000;
  const MAX_VISIBLE_LOG_ROWS = 400;
  const LOG_LEVELS = ['all', 'debug', 'info', 'warning', 'error'];

  function normalizeLogLevelBadge(raw) {
    const s = String(raw || 'info').trim().toLowerCase();
    if (s === 'warn' || s === 'warning') return 'warning';
    if (s === 'err' || s === 'error' || s === 'fatal') return 'error';
    if (s === 'debug' || s === 'trace') return 'debug';
    return 'info';
  }

  function formatLogTime(tsMs) {
    if (!tsMs || !Number.isFinite(Number(tsMs))) return '--:--:--';
    try {
      return new Date(Number(tsMs)).toISOString().slice(11, 19);
    } catch (_) {
      return '--:--:--';
    }
  }

  function createLogRingBuffer(maxEntries) {
    const cap = Math.max(10, Number(maxEntries) || MAX_LOG_ENTRIES);
    const items = [];
    let droppedLocal = 0;

    return {
      pushMany(entries) {
        if (!Array.isArray(entries) || !entries.length) return 0;
        let added = 0;
        for (const e of entries) {
          if (!e || typeof e !== 'object') continue;
          items.push({
            seq: Math.max(0, Number(e.seq || 0) || 0),
            ts_ms: typeof e.ts_ms === 'number' && Number.isFinite(e.ts_ms) ? e.ts_ms : Date.now(),
            level: normalizeLogLevelBadge(e.level),
            payload: String(e.payload || ''),
          });
          added += 1;
        }
        if (items.length > cap) {
          const excess = items.length - cap;
          items.splice(0, excess);
          droppedLocal += excess;
        }
        return added;
      },
      clear() {
        items.length = 0;
        droppedLocal = 0;
      },
      size() {
        return items.length;
      },
      dropped() {
        return droppedLocal;
      },
      filter(level, query) {
        const lvl = level && level !== 'all' ? normalizeLogLevelBadge(level) : 'all';
        const q = String(query || '').trim().toLowerCase();
        if (lvl === 'all' && !q) return items.slice();
        return items.filter((entry) => {
          if (lvl !== 'all' && entry.level !== lvl) return false;
          if (q && !entry.payload.toLowerCase().includes(q) && !entry.level.includes(q)) return false;
          return true;
        });
      },
      all() {
        return items.slice();
      },
    };
  }

  function createLogsController(deps) {
    const $ = deps.$;
    const t = deps.t;
    const api = deps.api;
    const st = deps.st;
    const redactLogLine = deps.redactLogLine;
    const currentView = deps.currentView;
    const isPersonalReady = deps.isPersonalReady;
    const isSessionStillValid = deps.isSessionStillValid;
    const currentAuthEpoch = deps.currentAuthEpoch;
    const copyText = deps.copyText;
    const setNotice = deps.setNotice;
    const setActionError = deps.setActionError;
    const parseErr = deps.parseErr;

    const ring = createLogRingBuffer(MAX_LOG_ENTRIES);
    const lState = {
      level: 'all',
      search: '',
      paused: false,
      autoScroll: true,
      sinceSeq: 0,
      daemonDropped: 0,
      unsupported: false,
      timer: null,
      seq: 0,
    };

    function clearTimer() {
      if (lState.timer !== null) {
        clearTimeout(lState.timer);
        lState.timer = null;
      }
    }

    function isVisibleAndActive() {
      return (
        currentView() === 'vpn' &&
        st.tab === 'logs' &&
        !document.hidden &&
        !lState.paused &&
        isPersonalReady()
      );
    }

    function scheduleNext() {
      clearTimer();
      if (!isVisibleAndActive() || lState.unsupported) return;
      const epoch = currentAuthEpoch();
      lState.timer = setTimeout(() => {
        lState.timer = null;
        if (!isVisibleAndActive() || !isSessionStillValid(epoch)) return;
        void pollOnce();
      }, LOGS_POLL_MS);
    }

    async function pollOnce() {
      if (!isVisibleAndActive()) return null;
      const seq = ++lState.seq;
      const epoch = currentAuthEpoch();
      try {
        const res = await api.logsFetch({
          level: 'all',
          sinceSeq: lState.sinceSeq,
          limit: 250,
        });
        if (seq !== lState.seq || !isSessionStillValid(epoch)) return null;
        lState.unsupported = Boolean(res.unsupported);
        lState.sinceSeq = Math.max(lState.sinceSeq, Number(res.next_seq || 0) || 0);
        if (res.dropped > 0) lState.daemonDropped += res.dropped;
        const added = ring.pushMany(res.entries);
        if (st.tab === 'logs' && currentView() === 'vpn' && !document.hidden) {
          if (added > 0 || lState.unsupported || ring.size() === 0) {
            render();
          } else {
            renderMeta();
          }
        }
        return res;
      } catch (_) {
        return null;
      } finally {
        if (seq === lState.seq && isSessionStillValid(epoch)) {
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
      lState.seq += 1;
      clearTimer();
    }

    function setLevel(nextLevel) {
      lState.level = LOG_LEVELS.includes(nextLevel) ? nextLevel : 'all';
      render();
    }

    function setSearch(q) {
      lState.search = String(q || '');
      render();
    }

    function setPaused(paused) {
      lState.paused = Boolean(paused);
      if (lState.paused) {
        stopPolling();
      } else {
        startPolling();
      }
      renderControls();
    }

    function setAutoScroll(enabled) {
      lState.autoScroll = Boolean(enabled);
      renderControls();
    }

    async function clearLogs() {
      ring.clear();
      lState.daemonDropped = 0;
      const epoch = currentAuthEpoch();
      try {
        await api.logsClear();
        if (!isSessionStillValid(epoch)) return;
        lState.sinceSeq = 0;
      } catch (err) {
        if (!isSessionStillValid(epoch)) return;
        setActionError(t('vpn.logs.clearErr', { err: parseErr(err) }, 'Failed to clear logs: ' + parseErr(err)));
      }
      render();
    }

    function buildExportText() {
      const matched = ring.filter(lState.level, lState.search);
      return matched
        .map((e) => '[' + formatLogTime(e.ts_ms) + '] [' + e.level.toUpperCase() + '] ' + redactLogLine(e.payload))
        .join('\n');
    }

    async function copyLogs() {
      const txt = buildExportText();
      if (!txt) {
        setNotice(t('vpn.logs.emptyCopy', null, 'No matching log lines to copy.'));
        return false;
      }
      let ok = false;
      try {
        if (typeof copyText === 'function') {
          ok = Boolean(await copyText(txt));
        } else if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          await navigator.clipboard.writeText(txt);
          ok = true;
        }
      } catch (_) {
        ok = false;
      }
      if (ok) {
        setNotice(t('vpn.logs.copiedNotice', null, 'Redacted logs copied to clipboard.'));
      } else {
        setActionError(t('vpn.home.copyFailed', null, 'Copy failed'));
      }
      return ok;
    }

    function exportLogs() {
      const txt = buildExportText();
      if (!txt) {
        setNotice(t('vpn.logs.emptyCopy', null, 'No matching log lines to export.'));
        return false;
      }
      try {
        if (typeof Blob === 'function' && typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function') {
          const blob = new Blob([txt + '\n'], { type: 'text/plain;charset=utf-8' });
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = 'meshharbor-vpn-logs-' + new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-') + '.log';
          if (typeof a.click === 'function') a.click();
          setTimeout(() => {
            try { URL.revokeObjectURL(url); } catch (_) { /* ignore */ }
          }, 1000);
          setNotice(t('vpn.logs.exportedNotice', null, 'Exported redacted logs.'));
          return true;
        }
      } catch (_) {
        /* fallback to copy */
      }
      void copyLogs();
      return true;
    }

    function renderControls() {
      document.querySelectorAll('#vpn-logs-level-seg .vpn-seg-btn').forEach((btn) => {
        const active = btn.dataset.vpnLogLevel === lState.level;
        btn.classList.toggle('active', active);
        btn.setAttribute('aria-pressed', active ? 'true' : 'false');
      });
      const pauseBtn = $('vpn-btn-logs-pause');
      if (pauseBtn) {
        pauseBtn.setAttribute('aria-pressed', lState.paused ? 'true' : 'false');
        pauseBtn.classList.toggle('is-active', lState.paused);
        pauseBtn.textContent = lState.paused
          ? t('vpn.connections.resume', null, 'Resume')
          : t('vpn.connections.pause', null, 'Pause');
      }
      const scrollBtn = $('vpn-btn-logs-autoscroll');
      if (scrollBtn) {
        scrollBtn.setAttribute('aria-pressed', lState.autoScroll ? 'true' : 'false');
        scrollBtn.classList.toggle('is-active', lState.autoScroll);
      }
    }

    function renderMeta() {
      const countEl = $('vpn-logs-count');
      if (countEl) countEl.textContent = String(ring.size());
      const metaEl = $('vpn-logs-meta');
      if (metaEl) {
        const totalDropped = ring.dropped() + lState.daemonDropped;
        metaEl.textContent = totalDropped > 0
          ? t('vpn.logs.bufferMetaDropped', { count: ring.size(), max: MAX_LOG_ENTRIES, dropped: totalDropped }, ring.size() + ' / ' + MAX_LOG_ENTRIES + ' · ' + totalDropped + ' dropped')
          : t('vpn.logs.bufferMeta', { count: ring.size(), max: MAX_LOG_ENTRIES }, ring.size() + ' / ' + MAX_LOG_ENTRIES);
      }
    }

    function render() {
      renderControls();
      renderMeta();

      const listEl = $('vpn-logs-list');
      const emptyEl = $('vpn-logs-empty');
      const matched = ring.filter(lState.level, lState.search);

      if (emptyEl) {
        emptyEl.hidden = matched.length > 0;
        if (lState.unsupported) {
          emptyEl.textContent = t('vpn.logs.unsupported', null, 'Live core log streaming is unavailable on this daemon version.');
        } else if (ring.size() === 0) {
          emptyEl.textContent = t('vpn.logs.empty', null, 'Waiting for Mihomo runtime logs…');
        } else {
          emptyEl.textContent = t('vpn.logs.filterEmpty', null, 'No log lines match the current filter.');
        }
      }

      if (!listEl) return;
      listEl.replaceChildren();
      if (!matched.length) return;

      const startIdx = Math.max(0, matched.length - MAX_VISIBLE_LOG_ROWS);
      const visible = matched.slice(startIdx);
      const frag = typeof document.createDocumentFragment === 'function' ? document.createDocumentFragment() : null;

      if (startIdx > 0) {
        const capHint = document.createElement('div');
        capHint.className = 'vpn-log-cap-hint muted small mono';
        capHint.textContent = t(
          'vpn.logs.showingLatest',
          { shown: visible.length, total: matched.length },
          'Showing latest ' + visible.length + ' of ' + matched.length + ' matching entries (export to view all).',
        );
        if (frag) frag.appendChild(capHint);
        else listEl.appendChild(capHint);
      }

      for (const entry of visible) {
        const row = document.createElement('div');
        row.className = 'vpn-log-line is-' + entry.level;

        const ts = document.createElement('span');
        ts.className = 'vpn-log-ts mono';
        ts.textContent = formatLogTime(entry.ts_ms);

        const lvl = document.createElement('span');
        lvl.className = 'vpn-log-lvl is-' + entry.level + ' mono';
        lvl.textContent = entry.level.toUpperCase();

        const msg = document.createElement('span');
        msg.className = 'vpn-log-msg mono';
        msg.textContent = entry.payload;

        row.append(ts, lvl, msg);
        if (frag) frag.appendChild(row);
        else listEl.appendChild(row);
      }

      if (frag) listEl.appendChild(frag);
      if (lState.autoScroll && typeof listEl.scrollTop === 'number' && typeof listEl.scrollHeight === 'number') {
        listEl.scrollTop = listEl.scrollHeight;
      }
    }

    function wire() {
      document.querySelectorAll('#vpn-logs-level-seg .vpn-seg-btn').forEach((btn) => {
        btn.addEventListener('click', () => setLevel(btn.dataset.vpnLogLevel));
      });
      const searchEl = $('vpn-logs-search');
      if (searchEl) {
        searchEl.addEventListener('input', () => setSearch(searchEl.value));
      }
      const pauseBtn = $('vpn-btn-logs-pause');
      if (pauseBtn) pauseBtn.addEventListener('click', () => setPaused(!lState.paused));

      const scrollBtn = $('vpn-btn-logs-autoscroll');
      if (scrollBtn) scrollBtn.addEventListener('click', () => setAutoScroll(!lState.autoScroll));

      const clearBtn = $('vpn-btn-logs-clear');
      if (clearBtn) clearBtn.addEventListener('click', () => void clearLogs());

      const copyBtn = $('vpn-btn-logs-copy');
      if (copyBtn) copyBtn.addEventListener('click', () => void copyLogs());

      const exportBtn = $('vpn-btn-logs-export');
      if (exportBtn) exportBtn.addEventListener('click', () => exportLogs());
    }

    function reset() {
      stopPolling();
      ring.clear();
      lState.sinceSeq = 0;
      lState.daemonDropped = 0;
      lState.paused = false;
      lState.unsupported = false;
      lState.search = '';
      lState.level = 'all';
    }

    return {
      getState: () => lState,
      getBuffer: () => ring,
      wire,
      startPolling,
      stopPolling,
      pollOnce,
      setLevel,
      setSearch,
      setPaused,
      setAutoScroll,
      clearLogs,
      copyLogs,
      exportLogs,
      render,
      reset,
      hasActiveTimer: () => lState.timer !== null,
    };
  }

  const exported = {
    LOGS_POLL_MS,
    MAX_LOG_ENTRIES,
    MAX_VISIBLE_LOG_ROWS,
    LOG_LEVELS,
    createLogRingBuffer,
    createLogsController,
  };

  if (root && typeof root === 'object') {
    root.MeshHarborVpnModules = root.MeshHarborVpnModules || {};
    root.MeshHarborVpnModules.logs = exported;
  }
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exported;
  }
})(typeof window !== 'undefined' ? window : globalThis);
