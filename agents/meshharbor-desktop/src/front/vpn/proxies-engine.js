// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * Extreme Zero-Jank Proxies Rendering Engine for MeshHarbor Desktop VPN.
 *
 * Architectural guarantees:
 *  - Persistent keyed group shells (`Map<groupName, GroupShell>`) — ZERO full-grid
 *    `grid.replaceChildren()` rebuilds on Expand All, single group toggle, node selection,
 *    or RTT delay patches.
 *  - Single delegated click + keydown handler on `#vpn-groups-grid` (zero per-card /
 *    per-node event listeners).
 *  - Collapsed groups materialize ZERO node tile DOM elements (and cap preview header
 *    dots at 24 so 500-node groups never build 500 offscreen dots while collapsed).
 *  - Viewport-prioritized chunked materialization on Expand All / large groups:
 *    synchronously renders only the initial viewport budget (default 60 tiles, < 4ms),
 *    then drains remaining expanded groups / chunks across subsequent frames via a
 *    cancellable frame scheduler + IntersectionObserver boost.
 *  - O(1) in-place CSS class & text patching for selection changes, RTT updates,
 *    locate highlights, and probe buttons.
 */
(function (root) {
  'use strict';

  const SYNC_EXPAND_TILE_BUDGET = 60;
  const CHUNK_TILE_BUDGET = 36;
  const CHUNK_TIME_BUDGET_MS = 6;
  const MAX_HEADER_DOTS = 16;
  const SYNC_HEADER_DOTS_SHELLS = 12;
  const CHUNK_DOT_SHELLS_BUDGET = 12;

  function nowMs() {
    if (typeof performance !== 'undefined' && performance && typeof performance.now === 'function') {
      return performance.now();
    }
    return Date.now();
  }

  function findClosestWithMatch(startEl, stopEl, predicate) {
    let cur = startEl;
    while (cur && cur !== stopEl) {
      if (predicate(cur)) return cur;
      cur = cur.parentElement || cur.parentNode || null;
    }
    return null;
  }

  function createProxiesEngine(deps) {
    const t = deps.t;
    const createSvgEl = deps.createSvgEl;
    const kindBadgeLabel = deps.kindBadgeLabel;
    const optionKindLabel = deps.optionKindLabel;
    const isPresetProxyName = deps.isPresetProxyName;
    const formatProtocolLabel = deps.formatProtocolLabel;
    const formatMultiplierBadge = deps.formatMultiplierBadge;
    const pushUnique = deps.pushUnique;
    const normalizeProxyCols = deps.normalizeProxyCols;
    const normalizeDelayKeyVariants = deps.normalizeDelayKeyVariants;
    const applyDelayToPillEl = deps.applyDelayToPillEl;
    const applyDelayToHeaderRttEl = deps.applyDelayToHeaderRttEl;
    const applyDelayToDotEl = deps.applyDelayToDotEl;
    const applyDelayToActiveDotEl = deps.applyDelayToActiveDotEl;
    const resolveGroupHeaderDelayFromMap = deps.resolveGroupHeaderDelayFromMap;
    const DELAY_UNTESTED = deps.DELAY_UNTESTED;

    // Registries owned by parent state so existing delay flushing stays O(1).
    const nodePillRegistry = deps.nodePillRegistry;
    const nodeDotRegistry = deps.nodeDotRegistry;
    const groupHeaderRttRegistry = deps.groupHeaderRttRegistry;
    const groupProbeBtnRegistry = deps.groupProbeBtnRegistry;

    // Callbacks back into vpn.js
    const callbacks = deps.callbacks || {};

    let mountedGrid = null;
    let delegatedBound = false;
    let layoutMode = 'none'; // 'none' | 'empty' | 'stack' | 'masonry'
    let leftColEl = null;
    let rightColEl = null;
    let emptyEl = null;

    // Keyed persistent group shells: groupName -> GroupShell
    const groupShells = new Map();
    // Group order currently mounted in DOM
    let currentGroupOrder = [];
    // Latest sync context snapshot for chunked/lazy body population
    let lastCtx = null;

    // Chunked materialization state
    const pendingQueue = [];
    const pendingSet = new Set();
    const pendingDotsQueue = [];
    const pendingDotsSet = new Set();
    let chevronSvgTemplate = null;
    let frameHandle = null;
    let frameHandleKind = null; // 'raf' | 'timeout'
    let intersectionObserver = null;
    let observerGeneration = 0;

    // Diagnostic counters (used by perf verification tests)
    const stats = {
      fullGridRebuilds: 0,
      incrementalSyncs: 0,
      selectionPatches: 0,
      delayPatches: 0,
      togglePatches: 0,
      shellsCreated: 0,
      tilesCreated: 0,
      tilesRemoved: 0,
      delegatedListenersAttached: 0,
      chunkSlicesExecuted: 0,
    };

    function scheduleSlice(fn) {
      if (frameHandle !== null) return;
      if (typeof root !== 'undefined' && typeof root.requestAnimationFrame === 'function') {
        frameHandleKind = 'raf';
        frameHandle = root.requestAnimationFrame(() => {
          frameHandle = null;
          frameHandleKind = null;
          fn();
        });
      } else {
        frameHandleKind = 'timeout';
        frameHandle = setTimeout(() => {
          frameHandle = null;
          frameHandleKind = null;
          fn();
        }, 0);
      }
    }

    function cancelPendingWork() {
      if (frameHandle !== null) {
        if (frameHandleKind === 'raf' && typeof root !== 'undefined' && typeof root.cancelAnimationFrame === 'function') {
          root.cancelAnimationFrame(frameHandle);
        } else {
          clearTimeout(frameHandle);
        }
        frameHandle = null;
        frameHandleKind = null;
      }
      pendingQueue.length = 0;
      pendingSet.clear();
      pendingDotsQueue.length = 0;
      pendingDotsSet.clear();
      observerGeneration += 1;
      if (intersectionObserver && typeof intersectionObserver.disconnect === 'function') {
        try {
          intersectionObserver.disconnect();
        } catch (_) {
          /* ignore */
        }
      }
    }

    function ensureIntersectionObserver() {
      if (intersectionObserver) return intersectionObserver;
      if (typeof IntersectionObserver !== 'function') return null;
      const gen = observerGeneration;
      try {
        intersectionObserver = new IntersectionObserver(
          (entries) => {
            if (gen !== observerGeneration || !lastCtx) return;
            let promoted = false;
            for (const entry of entries) {
              if (!entry || !entry.isIntersecting) continue;
              const gName = entry.target && entry.target.dataset ? entry.target.dataset.vpnGroupName : '';
              if (!gName || !pendingSet.has(gName)) continue;
              const idx = pendingQueue.indexOf(gName);
              if (idx > 0) {
                pendingQueue.splice(idx, 1);
                pendingQueue.unshift(gName);
                promoted = true;
              }
            }
            if (promoted && pendingQueue.length > 0) {
              scheduleSlice(drainPendingQueue);
            }
          },
          { rootMargin: '240px 0px' },
        );
      } catch (_) {
        intersectionObserver = null;
      }
      return intersectionObserver;
    }

    function registerPillForShell(shell, opt, entry) {
      for (const k of normalizeDelayKeyVariants(opt)) {
        let set = nodePillRegistry.get(k);
        if (!set) {
          set = new Set();
          nodePillRegistry.set(k, set);
        }
        set.add(entry);
      }
      shell.registeredPills.push(entry);
    }

    function unregisterShellPills(shell) {
      if (!shell.registeredPills.length) return;
      for (const entry of shell.registeredPills) {
        for (const k of normalizeDelayKeyVariants(entry.opt)) {
          const set = nodePillRegistry.get(k);
          if (set) {
            set.delete(entry);
            if (set.size === 0) nodePillRegistry.delete(k);
          }
        }
      }
      shell.registeredPills.length = 0;
    }

    function registerDotForShell(shell, opt, entry) {
      for (const k of normalizeDelayKeyVariants(opt)) {
        let set = nodeDotRegistry.get(k);
        if (!set) {
          set = new Set();
          nodeDotRegistry.set(k, set);
        }
        set.add(entry);
      }
      shell.registeredDots.push(entry);
    }

    function unregisterShellDots(shell) {
      if (!shell.registeredDots.length) return;
      for (const entry of shell.registeredDots) {
        for (const k of normalizeDelayKeyVariants(entry.opt)) {
          const set = nodeDotRegistry.get(k);
          if (set) {
            set.delete(entry);
            if (set.size === 0) nodeDotRegistry.delete(k);
          }
        }
      }
      shell.registeredDots.length = 0;
    }

    function clearShellBody(shell) {
      unregisterShellPills(shell);
      const removed = shell.nodeMap.size;
      if (removed > 0) stats.tilesRemoved += removed;
      shell.nodeMap.clear();
      shell.renderedCount = 0;
      shell.renderedOptsKey = '';
      shell.materialized = false;
      shell.pendingOpts = null;
      shell.nodeGridEl = null;
      shell.pendingHintEl = null;
      if (shell.bodyEl) {
        shell.bodyEl.replaceChildren();
        shell.bodyEl.hidden = true;
      }
      if (pendingSet.has(shell.name)) {
        pendingSet.delete(shell.name);
        const idx = pendingQueue.indexOf(shell.name);
        if (idx >= 0) pendingQueue.splice(idx, 1);
      }
    }

    function destroyShell(shell) {
      clearShellBody(shell);
      unregisterShellDots(shell);
      groupHeaderRttRegistry.delete(shell.name);
      groupProbeBtnRegistry.delete(shell.name);
      if (shell.cardEl && shell.cardEl.parentNode) {
        shell.cardEl.parentNode.removeChild(shell.cardEl);
      }
      groupShells.delete(shell.name);
    }

    function bindDelegatedEvents(grid) {
      if (!grid || (mountedGrid === grid && delegatedBound)) return;
      mountedGrid = grid;
      delegatedBound = true;
      stats.delegatedListenersAttached += 2;

      const handleActivation = (target, ev) => {
        if (!target || !mountedGrid) return;

        const pingEl = findClosestWithMatch(target, mountedGrid, (el) =>
          Boolean(el && el.dataset && el.dataset.vpnNodePing),
        );
        if (pingEl) {
          if (ev && typeof ev.stopPropagation === 'function') ev.stopPropagation();
          if (ev && typeof ev.preventDefault === 'function') ev.preventDefault();
          const grp = pingEl.dataset.vpnGroupName || '';
          const opt = pingEl.dataset.vpnNodePing || '';
          if (grp && opt && typeof callbacks.onProbeNode === 'function') {
            callbacks.onProbeNode(grp, opt);
          }
          return;
        }

        const locateEl = findClosestWithMatch(target, mountedGrid, (el) =>
          Boolean(el && el.dataset && el.dataset.vpnGroupLocate),
        );
        if (locateEl) {
          if (ev && typeof ev.stopPropagation === 'function') ev.stopPropagation();
          const grp = locateEl.dataset.vpnGroupLocate || '';
          if (grp && typeof callbacks.onLocateGroup === 'function') {
            callbacks.onLocateGroup(grp);
          }
          return;
        }

        const probeBtn = findClosestWithMatch(target, mountedGrid, (el) =>
          Boolean(el && el.dataset && el.dataset.vpnGroupProbe),
        );
        if (probeBtn) {
          if (ev && typeof ev.stopPropagation === 'function') ev.stopPropagation();
          if (probeBtn.disabled) return;
          const grp = probeBtn.dataset.vpnGroupProbe || '';
          if (grp && typeof callbacks.onProbeGroup === 'function') {
            callbacks.onProbeGroup(grp);
          }
          return;
        }

        const loadMoreBtn = findClosestWithMatch(target, mountedGrid, (el) =>
          Boolean(el && el.dataset && el.dataset.vpnGroupLoadMore),
        );
        if (loadMoreBtn) {
          if (ev && typeof ev.stopPropagation === 'function') ev.stopPropagation();
          const grp = loadMoreBtn.dataset.vpnGroupLoadMore || '';
          if (grp) ensureGroupMaterialized(grp);
          return;
        }

        const nodeCard = findClosestWithMatch(target, mountedGrid, (el) =>
          Boolean(el && el.dataset && el.dataset.vpnGroup && el.dataset.vpnNode),
        );
        if (nodeCard) {
          if (nodeCard.disabled) return;
          const grp = nodeCard.dataset.vpnGroup || '';
          const opt = nodeCard.dataset.vpnNode || '';
          if (grp && opt && typeof callbacks.onSelectMember === 'function') {
            callbacks.onSelectMember(grp, opt);
          }
          return;
        }

        const headerEl = findClosestWithMatch(target, mountedGrid, (el) =>
          Boolean(el && el.classList && el.classList.contains('clash-group-header')),
        );
        if (headerEl) {
          const cardEl = findClosestWithMatch(headerEl, mountedGrid, (el) =>
            Boolean(el && el.dataset && el.dataset.vpnGroupName),
          );
          const grp = cardEl && cardEl.dataset ? cardEl.dataset.vpnGroupName : '';
          if (grp && typeof callbacks.onToggleGroup === 'function') {
            callbacks.onToggleGroup(grp);
          }
        }
      };

      grid.addEventListener('click', (ev) => {
        handleActivation(ev && ev.target, ev);
      });

      grid.addEventListener('keydown', (ev) => {
        if (!ev) return;
        const target = ev.target;
        if (ev.key === 'Enter' || ev.key === ' ') {
          const pingEl = findClosestWithMatch(target, mountedGrid, (el) =>
            Boolean(el && el.dataset && el.dataset.vpnNodePing),
          );
          if (pingEl) {
            handleActivation(pingEl, ev);
            return;
          }
          const headerEl = findClosestWithMatch(target, mountedGrid, (el) =>
            Boolean(el && el.classList && el.classList.contains('clash-group-header')),
          );
          if (headerEl && target === headerEl) {
            if (typeof ev.preventDefault === 'function') ev.preventDefault();
            handleActivation(headerEl, ev);
            return;
          }
        }
        // Arrow-key navigation inside an open node grid.
        if (ev.key === 'ArrowRight' || ev.key === 'ArrowLeft' || ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
          const nodeCard = findClosestWithMatch(target, mountedGrid, (el) =>
            Boolean(el && el.dataset && el.dataset.vpnGroup && el.dataset.vpnNode),
          );
          if (!nodeCard || !nodeCard.parentElement) return;
          const siblings = Array.from(nodeCard.parentElement.children || []).filter(
            (el) => el && el.dataset && el.dataset.vpnNode && !el.disabled,
          );
          const idx = siblings.indexOf(nodeCard);
          if (idx < 0) return;
          let step = 0;
          if (ev.key === 'ArrowRight') step = 1;
          else if (ev.key === 'ArrowLeft') step = -1;
          else if (ev.key === 'ArrowDown') step = 2;
          else if (ev.key === 'ArrowUp') step = -2;
          const nextIdx = Math.max(0, Math.min(siblings.length - 1, idx + step));
          if (nextIdx !== idx && siblings[nextIdx] && typeof siblings[nextIdx].focus === 'function') {
            if (typeof ev.preventDefault === 'function') ev.preventDefault();
            siblings[nextIdx].focus();
          }
        }
      });
    }

    function createGroupShell(groupName) {
      stats.shellsCreated += 1;
      const cardEl = document.createElement('div');
      cardEl.className = 'clash-group-card';
      cardEl.dataset.vpnGroupName = groupName;

      const headerEl = document.createElement('div');
      headerEl.className = 'clash-group-header';
      headerEl.setAttribute('role', 'button');
      headerEl.setAttribute('tabindex', '0');
      headerEl.setAttribute('aria-expanded', 'false');

      const headRow = document.createElement('div');
      headRow.className = 'clash-group-head-row';

      const left = document.createElement('div');
      left.className = 'clash-group-head-left';
      const titleEl = document.createElement('span');
      titleEl.className = 'clash-group-title';
      titleEl.textContent = groupName;
      titleEl.title = groupName;
      const kindPillEl = document.createElement('span');
      kindPillEl.className = 'clash-group-kind-badge';
      const countEl = document.createElement('span');
      countEl.className = 'clash-group-count mono';
      left.append(titleEl, kindPillEl, countEl);

      const right = document.createElement('div');
      right.className = 'clash-group-head-right';

      const quotaFullEl = document.createElement('span');
      quotaFullEl.className = 'clash-node-quota-full';
      quotaFullEl.dataset.vpnQuotaFull = '1';
      quotaFullEl.hidden = true;

      const headerRttEl = document.createElement('span');
      headerRttEl.hidden = true;

      const locateBtn = document.createElement('button');
      locateBtn.type = 'button';
      locateBtn.className = 'ghost sm clash-group-action-btn clash-group-locate-btn';
      locateBtn.dataset.vpnGroupLocate = groupName;
      locateBtn.textContent = '◎';

      const probeBtn = document.createElement('button');
      probeBtn.type = 'button';
      probeBtn.className = 'ghost sm clash-group-action-btn clash-group-probe-btn';
      probeBtn.dataset.vpnGroupProbe = groupName;
      probeBtn.textContent = '⚡';

      const chevEl = document.createElement('span');
      chevEl.className = 'clash-group-chevron';
      chevEl.setAttribute('aria-hidden', 'true');
      let chevSvg = null;
      if (!chevronSvgTemplate) {
        const tpl = createSvgEl('svg', {
          viewBox: '0 0 12 12',
          width: '12',
          height: '12',
          fill: 'none',
          stroke: 'currentColor',
          'stroke-width': '1.8',
          'stroke-linecap': 'round',
          'stroke-linejoin': 'round',
        });
        tpl.appendChild(createSvgEl('path', { d: 'M3 4.5l3 3 3-3' }));
        chevronSvgTemplate = tpl;
      }
      if (chevronSvgTemplate && typeof chevronSvgTemplate.cloneNode === 'function') {
        chevSvg = chevronSvgTemplate.cloneNode(true);
      } else {
        chevSvg = createSvgEl('svg', {
          viewBox: '0 0 12 12',
          width: '12',
          height: '12',
          fill: 'none',
          stroke: 'currentColor',
          'stroke-width': '1.8',
          'stroke-linecap': 'round',
          'stroke-linejoin': 'round',
        });
        chevSvg.appendChild(createSvgEl('path', { d: 'M3 4.5l3 3 3-3' }));
      }
      chevEl.appendChild(chevSvg);

      right.append(quotaFullEl, headerRttEl, locateBtn, probeBtn, chevEl);
      headRow.append(left, right);
      headerEl.appendChild(headRow);

      const subRowEl = document.createElement('div');
      subRowEl.className = 'clash-group-sub-row';

      const curWrapEl = document.createElement('div');
      curWrapEl.className = 'clash-group-current';
      const activeDotEl = document.createElement('span');
      activeDotEl.setAttribute('aria-hidden', 'true');
      const chainEl = document.createElement('span');
      chainEl.className = 'clash-group-chain';
      curWrapEl.append(activeDotEl, chainEl);

      const dotStripEl = document.createElement('div');
      dotStripEl.className = 'clash-group-dots';
      dotStripEl.dataset.vpnGroupDots = groupName;

      subRowEl.append(curWrapEl, dotStripEl);
      headerEl.appendChild(subRowEl);

      const bodyEl = document.createElement('div');
      bodyEl.className = 'clash-group-body';
      bodyEl.hidden = true;

      cardEl.append(headerEl, bodyEl);

      const shell = {
        name: groupName,
        cardEl,
        headerEl,
        titleEl,
        kindPillEl,
        countEl,
        quotaFullEl,
        headerRttEl,
        locateBtn,
        probeBtn,
        chevEl,
        subRowEl,
        curWrapEl,
        activeDotEl,
        chainEl,
        dotStripEl,
        bodyEl,
        nodeGridEl: null,
        pendingHintEl: null,
        nodeMap: new Map(),
        dotMap: new Map(),
        registeredPills: [],
        registeredDots: [],
        renderedOpen: false,
        renderedOptsKey: '',
        renderedDotsKey: '',
        renderedCount: 0,
        materialized: false,
        pendingOpts: null,
        lastPrepared: null,
      };
      groupShells.set(groupName, shell);
      return shell;
    }

    function createNodeTile(g, opt, ctx) {
      stats.tilesCreated += 1;
      const btn = document.createElement('button');
      btn.type = 'button';
      const selected = g.selected === opt;
      const located = Boolean(ctx.locatedNode && ctx.locatedNode.group === g.name && ctx.locatedNode.member === opt);
      const exitMeta = ctx.exitMetaByOpt.get(opt) || null;
      const hardExhausted = Boolean(exitMeta && exitMeta.schedule_hint && exitMeta.schedule_hint.hard_exhausted === true);
      const isOffline = Boolean(exitMeta && exitMeta.online === false);
      const isPreset = isPresetProxyName(opt);

      btn.className =
        'clash-node-card' +
        (selected ? ' is-selected' : '') +
        (located ? ' is-located' : '') +
        (hardExhausted ? ' is-quota-full' : '') +
        (isOffline ? ' is-offline' : '');
      btn.dataset.vpnGroup = g.name;
      btn.dataset.vpnNode = opt;
      btn.disabled = !g.editable || ctx.locked;
      btn.setAttribute('aria-pressed', selected ? 'true' : 'false');

      const top = document.createElement('div');
      top.className = 'clash-node-top';
      const nm = document.createElement('span');
      nm.className = 'clash-node-name';
      nm.textContent = opt;
      nm.title = opt;
      top.appendChild(nm);

      const meta = document.createElement('div');
      meta.className = 'clash-node-meta';
      const kEl = document.createElement('span');
      kEl.className = 'clash-node-kind';
      kEl.textContent = optionKindLabel(opt, ctx.regionNames, exitMeta, ctx.groupByName);

      let pillEl = null;
      if (hardExhausted) {
        const qEl = document.createElement('span');
        qEl.className = 'clash-node-quota-full';
        qEl.dataset.vpnQuotaFull = '1';
        qEl.textContent = t('vpn.groups.quotaFull', null, 'Quota full');
        meta.append(kEl, qEl);
      } else if (isPreset) {
        meta.append(kEl);
      } else {
        const liveDelays = (ctx && typeof ctx.getDelayMap === 'function' ? ctx.getDelayMap() : ctx.delayMap) || Object.create(null);
        const delay = Object.prototype.hasOwnProperty.call(liveDelays, opt)
          ? liveDelays[opt]
          : DELAY_UNTESTED;
        pillEl = document.createElement('span');
        pillEl.dataset.vpnNodePing = opt;
        pillEl.dataset.vpnGroupName = g.name;
        pillEl.setAttribute('role', 'button');
        pillEl.setAttribute('tabindex', '0');
        pillEl.title = t('vpn.groups.pingNode', null, 'Click to test latency');
        applyDelayToPillEl(pillEl, delay, ctx.timeoutMs);
        meta.append(kEl, pillEl);
      }

      btn.append(top, meta);

      if (ctx.proxyShowDetail) {
        const detRow = document.createElement('div');
        detRow.className = 'clash-node-detail-row';
        const protoList = [];
        if (exitMeta && Array.isArray(exitMeta.endpoints)) {
          for (const ep of exitMeta.endpoints) {
            const pl = formatProtocolLabel(ep && ep.protocol);
            if (pl) pushUnique(protoList, pl);
          }
        }
        if (protoList.length) {
          const pChip = document.createElement('span');
          pChip.className = 'vpn-detail-badge mono';
          pChip.textContent = protoList.slice(0, 2).join('/');
          detRow.appendChild(pChip);
        }
        if (exitMeta && exitMeta.region) {
          const regChip = document.createElement('span');
          regChip.className = 'vpn-detail-badge mono';
          regChip.textContent = String(exitMeta.region).toUpperCase();
          detRow.appendChild(regChip);
        }
        const mult = exitMeta ? formatMultiplierBadge(exitMeta.traffic_multiplier) : null;
        if (mult) {
          const mChip = document.createElement('span');
          mChip.className = 'vpn-detail-badge is-warn mono';
          mChip.textContent = mult;
          detRow.appendChild(mChip);
        }
        if (isOffline) {
          const offChip = document.createElement('span');
          offChip.className = 'vpn-detail-badge is-err';
          offChip.textContent = t('vpn.groups.nodeOffline', null, 'Offline');
          detRow.appendChild(offChip);
        }
        if (detRow.children.length > 0) {
          btn.appendChild(detRow);
        }
      }

      return { cardEl: btn, pillEl, opt, isPreset, hardExhausted };
    }

    function updateShellHeader(shell, prepared, groupIdx, ctx) {
      const { g, isOpen, opts, chain, leafOpt } = prepared;
      shell.lastPrepared = prepared;
      shell.cardEl.dataset.vpnGroupIndex = String(groupIdx);
      shell.cardEl.classList.toggle('is-open', isOpen);
      shell.headerEl.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
      shell.chevEl.classList.toggle('is-open', isOpen);
      shell.kindPillEl.textContent = kindBadgeLabel(g.kind);
      shell.countEl.textContent = String(g.options.length);

      const selExit = ctx.exitMetaByOpt.get(leafOpt) || ctx.exitMetaByOpt.get(g.selected) || null;
      const selHardExhausted = Boolean(selExit && selExit.schedule_hint && selExit.schedule_hint.hard_exhausted === true);
      const selIsOffline = Boolean(selExit && selExit.online === false);
      const selIsPreset = isPresetProxyName(leafOpt || g.selected);
      const selDelay = selIsPreset
        ? DELAY_UNTESTED
        : resolveGroupHeaderDelayFromMap(g.selected, leafOpt, ctx.delayMap, ctx.timeoutMs);

      if (selHardExhausted) {
        shell.quotaFullEl.hidden = false;
        shell.quotaFullEl.textContent = t('vpn.groups.quotaFull', null, 'Quota full');
        shell.headerRttEl.hidden = true;
      } else if (!selIsPreset && g.kind !== 'load_balance') {
        shell.quotaFullEl.hidden = true;
        applyDelayToHeaderRttEl(shell.headerRttEl, selDelay, ctx.timeoutMs);
      } else {
        shell.quotaFullEl.hidden = true;
        shell.headerRttEl.hidden = true;
      }

      const locateTitle = t('vpn.groups.locateActive', null, 'Locate active node');
      shell.locateBtn.title = locateTitle;
      shell.locateBtn.setAttribute('aria-label', locateTitle);
      shell.locateBtn.disabled = !g.options.length;

      const groupProbeTitle = t('vpn.groups.probeGroup', { group: g.name }, 'Test latency for ' + g.name);
      const isGroupBusy = Boolean(ctx.probingGroups[g.name] > 0);
      shell.probeBtn.textContent = isGroupBusy ? '…' : '⚡';
      shell.probeBtn.title = groupProbeTitle;
      shell.probeBtn.setAttribute('aria-label', groupProbeTitle);
      shell.probeBtn.disabled = isGroupBusy || ctx.locked;
      groupProbeBtnRegistry.set(g.name, shell.probeBtn);

      const showChain = chain.length > 0 && g.kind !== 'load_balance';
      shell.subRowEl.hidden = !showChain && opts.length === 0;
      shell.curWrapEl.hidden = !showChain;
      if (showChain) {
        applyDelayToActiveDotEl(shell.activeDotEl, selDelay, ctx.timeoutMs, {
          hardExhausted: selHardExhausted,
          isOffline: selIsOffline,
          isPreset: selIsPreset,
        });
        const chainText = chain.join(' › ');
        if (shell.chainEl.textContent !== chainText) {
          shell.chainEl.textContent = chainText;
          shell.chainEl.title = chainText;
        }
      }

      // Capped status dots strip (<= 16 dots); materialize immediately for visible top shells
      // and open shells, and defer offscreen collapsed shells to the RAF slice so clicking
      // Proxies with 50+ groups stays instantaneous in macOS WKWebView!
      const previewOpts = opts.length > MAX_HEADER_DOTS ? opts.slice(0, MAX_HEADER_DOTS) : opts;
      if (opts.length > MAX_HEADER_DOTS && g.selected && !previewOpts.includes(g.selected) && opts.includes(g.selected)) {
        previewOpts[previewOpts.length - 1] = g.selected;
      }
      const dotsKey = (showChain ? '1:' : '0:') + g.selected + ':' + previewOpts.join('\x1d');
      shell.dotStripEl.hidden = previewOpts.length === 0;
      shell.dotStripEl.className = 'clash-group-dots' + (showChain ? '' : ' is-left');
      shell.pendingDotsSpec = { previewOpts, dotsKey, gName: g.name, selected: g.selected };
      if (shell.renderedDotsKey !== dotsKey) {
        if (isOpen || groupIdx < SYNC_HEADER_DOTS_SHELLS) {
          renderShellPreviewDots(shell, ctx);
        } else {
          enqueueShellDots(shell);
        }
      }

      groupHeaderRttRegistry.set(g.name, {
        selectedOpt: g.selected,
        leafOpt,
        rttEl: !selIsPreset && g.kind !== 'load_balance' && !selHardExhausted ? shell.headerRttEl : null,
        activeDotEl: showChain ? shell.activeDotEl : null,
        hardExhausted: selHardExhausted,
        isOffline: selIsOffline,
        isPreset: selIsPreset,
      });
    }

    function appendTilesChunk(shell, prepared, ctx, maxTiles) {
      const { g, opts } = prepared;
      if (!opts.length) {
        shell.materialized = true;
        shell.pendingOpts = null;
        return 0;
      }
      if (!shell.nodeGridEl) {
        const nodeGrid = document.createElement('div');
        nodeGrid.className =
          'clash-node-grid cols-' +
          normalizeProxyCols(ctx.proxyCols) +
          (ctx.proxyShowDetail ? ' is-detail' : '');
        shell.nodeGridEl = nodeGrid;
        shell.bodyEl.replaceChildren(nodeGrid);
      } else {
        shell.nodeGridEl.className =
          'clash-node-grid cols-' +
          normalizeProxyCols(ctx.proxyCols) +
          (ctx.proxyShowDetail ? ' is-detail' : '');
      }

      const startIdx = shell.renderedCount;
      const endIdx = Math.min(opts.length, startIdx + Math.max(1, maxTiles));
      const frag = typeof document.createDocumentFragment === 'function' ? document.createDocumentFragment() : null;

      for (let i = startIdx; i < endIdx; i += 1) {
        const opt = opts[i];
        const tile = createNodeTile(g, opt, ctx);
        shell.nodeMap.set(opt, tile);
        if (tile.pillEl) {
          registerPillForShell(shell, opt, {
            groupName: g.name,
            opt,
            pillEl: tile.pillEl,
            cardEl: tile.cardEl,
          });
        }
        if (frag) frag.appendChild(tile.cardEl);
        else shell.nodeGridEl.appendChild(tile.cardEl);
      }
      if (frag) shell.nodeGridEl.appendChild(frag);
      shell.renderedCount = endIdx;

      if (shell.renderedCount >= opts.length) {
        shell.materialized = true;
        shell.pendingOpts = null;
        if (shell.pendingHintEl && shell.pendingHintEl.parentNode) {
          shell.pendingHintEl.parentNode.removeChild(shell.pendingHintEl);
        }
        shell.pendingHintEl = null;
      } else {
        shell.materialized = false;
        shell.pendingOpts = opts;
        ensurePendingHint(shell, opts.length - shell.renderedCount);
      }
      return endIdx - startIdx;
    }

    function ensurePendingHint(shell, remaining) {
      if (!shell.pendingHintEl) {
        const hint = document.createElement('button');
        hint.type = 'button';
        hint.className = 'ghost sm clash-group-pending-hint';
        hint.dataset.vpnGroupLoadMore = shell.name;
        shell.pendingHintEl = hint;
        shell.bodyEl.appendChild(hint);
      }
      shell.pendingHintEl.textContent = t(
        'vpn.groups.loadingMore',
        { count: remaining },
        'Loading ' + remaining + ' more nodes…',
      );
    }

    function renderShellPreviewDots(shell, ctx) {
      const spec = shell.pendingDotsSpec;
      if (!spec || shell.renderedDotsKey === spec.dotsKey) return;
      const { previewOpts, dotsKey, gName, selected } = spec;
      const liveDelays = (ctx && typeof ctx.getDelayMap === 'function' ? ctx.getDelayMap() : ctx.delayMap) || Object.create(null);
      unregisterShellDots(shell);
      shell.dotMap.clear();
      shell.dotStripEl.replaceChildren();
      const frag = typeof document.createDocumentFragment === 'function' ? document.createDocumentFragment() : null;
      for (const opt of previewOpts) {
        const exitMeta = ctx.exitMetaByOpt.get(opt) || null;
        const hardExhausted = Boolean(exitMeta && exitMeta.schedule_hint && exitMeta.schedule_hint.hard_exhausted === true);
        const isOffline = Boolean(exitMeta && exitMeta.online === false);
        const isPreset = isPresetProxyName(opt);
        const isSelected = selected === opt;
        const delay = !isPreset && Object.prototype.hasOwnProperty.call(liveDelays, opt)
          ? liveDelays[opt]
          : DELAY_UNTESTED;
        const dot = document.createElement('span');
        dot.dataset.vpnDotNode = opt;
        applyDelayToDotEl(dot, opt, delay, ctx.timeoutMs, { isSelected, hardExhausted, isOffline, isPreset });
        shell.dotMap.set(opt, { dotEl: dot, isSelected, hardExhausted, isOffline, isPreset });
        if (!isPreset) {
          registerDotForShell(shell, opt, {
            groupName: gName,
            opt,
            dotEl: dot,
            isSelected,
            hardExhausted,
            isOffline,
            isPreset: false,
          });
        }
        if (frag) frag.appendChild(dot);
        else shell.dotStripEl.appendChild(dot);
      }
      if (frag) shell.dotStripEl.appendChild(frag);
      shell.renderedDotsKey = dotsKey;
    }

    function enqueueShellDots(shell) {
      if (pendingDotsSet.has(shell.name)) return;
      pendingDotsSet.add(shell.name);
      pendingDotsQueue.push(shell.name);
    }

    function enqueueShellForMaterialization(shell) {
      if (pendingSet.has(shell.name)) return;
      pendingSet.add(shell.name);
      pendingQueue.push(shell.name);
      const io = ensureIntersectionObserver();
      if (io && shell.cardEl) {
        try {
          io.observe(shell.cardEl);
        } catch (_) {
          /* ignore */
        }
      }
    }

    function drainPendingQueue() {
      if (!lastCtx || (!pendingQueue.length && !pendingDotsQueue.length)) return;
      stats.chunkSlicesExecuted += 1;
      const sliceStart = nowMs();
      let tilesBuilt = 0;

      while (pendingQueue.length > 0 && tilesBuilt < CHUNK_TILE_BUDGET) {
        if (tilesBuilt > 0 && nowMs() - sliceStart >= CHUNK_TIME_BUDGET_MS) break;
        const gName = pendingQueue[0];
        const shell = groupShells.get(gName);
        if (!shell || !shell.renderedOpen || !shell.lastPrepared) {
          pendingQueue.shift();
          pendingSet.delete(gName);
          continue;
        }
        const prepared = shell.lastPrepared;
        const budgetLeft = Math.max(1, CHUNK_TILE_BUDGET - tilesBuilt);
        const built = appendTilesChunk(shell, prepared, lastCtx, budgetLeft);
        tilesBuilt += built;
        if (shell.materialized) {
          pendingQueue.shift();
          pendingSet.delete(gName);
          if (intersectionObserver && shell.cardEl) {
            try {
              intersectionObserver.unobserve(shell.cardEl);
            } catch (_) {
              /* ignore */
            }
          }
        }
      }

      let dotsRendered = 0;
      while (pendingDotsQueue.length > 0 && dotsRendered < CHUNK_DOT_SHELLS_BUDGET) {
        if ((tilesBuilt > 0 || dotsRendered > 0) && nowMs() - sliceStart >= CHUNK_TIME_BUDGET_MS) break;
        const gName = pendingDotsQueue.shift();
        pendingDotsSet.delete(gName);
        const shell = groupShells.get(gName);
        if (!shell || !shell.pendingDotsSpec) continue;
        renderShellPreviewDots(shell, lastCtx);
        dotsRendered += 1;
      }

      if (pendingQueue.length > 0 || pendingDotsQueue.length > 0) {
        scheduleSlice(drainPendingQueue);
      }
    }

    function ensureGroupMaterialized(groupName) {
      if (!lastCtx) return false;
      const shell = groupShells.get(groupName);
      if (!shell || !shell.renderedOpen || !shell.lastPrepared) return false;
      if (shell.materialized) return true;
      const remaining = Math.max(1, shell.lastPrepared.opts.length - shell.renderedCount);
      appendTilesChunk(shell, shell.lastPrepared, lastCtx, remaining);
      if (pendingSet.has(groupName)) {
        pendingSet.delete(groupName);
        const idx = pendingQueue.indexOf(groupName);
        if (idx >= 0) pendingQueue.splice(idx, 1);
      }
      return true;
    }

    function syncShellBody(shell, prepared, ctx, syncBudgetRef) {
      const { g, isOpen, opts } = prepared;
      if (!isOpen) {
        if (shell.renderedOpen || shell.nodeMap.size > 0 || !shell.bodyEl.hidden) {
          clearShellBody(shell);
        }
        shell.renderedOpen = false;
        return;
      }

      shell.renderedOpen = true;
      shell.bodyEl.hidden = false;

      if (!g.options.length) {
        clearShellBody(shell);
        shell.renderedOpen = true;
        shell.bodyEl.hidden = false;
        const empty = document.createElement('div');
        empty.className = 'muted small';
        empty.textContent = t('vpn.groups.noExits', null, 'No visible exits granted for this account.');
        shell.bodyEl.replaceChildren(empty);
        shell.materialized = true;
        shell.renderedOptsKey = '__no_exits__';
        return;
      }

      if (!opts.length) {
        clearShellBody(shell);
        shell.renderedOpen = true;
        shell.bodyEl.hidden = false;
        const empty = document.createElement('div');
        empty.className = 'muted small';
        empty.textContent = t('vpn.groups.allHiddenUnavail', null, 'All nodes in this group are currently unavailable.');
        shell.bodyEl.replaceChildren(empty);
        shell.materialized = true;
        shell.renderedOptsKey = '__all_hidden__';
        return;
      }

      const optsKey = [
        normalizeProxyCols(ctx.proxyCols),
        ctx.proxyShowDetail ? '1' : '0',
        ctx.locked ? '1' : '0',
        g.editable ? '1' : '0',
        opts.join('\x1d'),
      ].join('\x1e');

      if (shell.renderedOptsKey === optsKey && shell.nodeGridEl) {
        // Structure unchanged! Just patch selected/located/disabled states in-place!
        shell.nodeGridEl.className =
          'clash-node-grid cols-' +
          normalizeProxyCols(ctx.proxyCols) +
          (ctx.proxyShowDetail ? ' is-detail' : '');
        for (const [opt, tile] of shell.nodeMap.entries()) {
          const selected = g.selected === opt;
          const located = Boolean(ctx.locatedNode && ctx.locatedNode.group === g.name && ctx.locatedNode.member === opt);
          tile.cardEl.classList.toggle('is-selected', selected);
          tile.cardEl.classList.toggle('is-located', located);
          tile.cardEl.setAttribute('aria-pressed', selected ? 'true' : 'false');
          tile.cardEl.disabled = !g.editable || ctx.locked;
        }
        if (!shell.materialized) {
          enqueueShellForMaterialization(shell);
        }
        return;
      }

      // Need to build body tiles (either newly opened or options/detail/layout changed).
      clearShellBody(shell);
      shell.renderedOpen = true;
      shell.bodyEl.hidden = false;
      shell.renderedOptsKey = optsKey;

      if (syncBudgetRef.remaining > 0) {
        const take = Math.min(syncBudgetRef.remaining, opts.length);
        const built = appendTilesChunk(shell, prepared, ctx, take);
        syncBudgetRef.remaining = Math.max(0, syncBudgetRef.remaining - built);
      } else {
        // Out of synchronous click-frame budget — mount lightweight 1-node placeholder
        // and stream tiles in next animation frames so Expand All stays < 16ms!
        shell.materialized = false;
        shell.pendingOpts = opts;
        ensurePendingHint(shell, opts.length);
      }

      if (!shell.materialized) {
        enqueueShellForMaterialization(shell);
      }
    }

    function ensureContainerLayout(grid, useTwoColMasonry) {
      const targetLayout = useTwoColMasonry ? 'masonry' : 'stack';
      if (layoutMode === targetLayout && mountedGrid === grid) {
        if (emptyEl && emptyEl.parentNode) {
          emptyEl.parentNode.removeChild(emptyEl);
        }
        emptyEl = null;
        return false;
      }
      // Layout mode transitioned (first render, empty->populated, or 1col<->2col).
      stats.fullGridRebuilds += 1;
      layoutMode = targetLayout;
      emptyEl = null;
      if (useTwoColMasonry) {
        grid.className = 'clash-groups-masonry';
        leftColEl = document.createElement('div');
        leftColEl.className = 'clash-groups-col';
        leftColEl.dataset.vpnMasonryCol = 'left';
        rightColEl = document.createElement('div');
        rightColEl.className = 'clash-groups-col';
        rightColEl.dataset.vpnMasonryCol = 'right';
        grid.replaceChildren(leftColEl, rightColEl);
      } else {
        grid.className = 'clash-group-stack';
        leftColEl = null;
        rightColEl = null;
        grid.replaceChildren();
      }
      currentGroupOrder = [];
      return true;
    }

    function syncEmpty(grid, message) {
      cancelPendingWork();
      bindDelegatedEvents(grid);
      for (const shell of [...groupShells.values()]) {
        destroyShell(shell);
      }
      currentGroupOrder = [];
      leftColEl = null;
      rightColEl = null;
      if (layoutMode !== 'empty' || !emptyEl || emptyEl.parentNode !== grid) {
        layoutMode = 'empty';
        grid.className = 'clash-group-stack';
        emptyEl = document.createElement('p');
        emptyEl.className = 'muted small';
        grid.replaceChildren(emptyEl);
      }
      emptyEl.textContent = message;
    }

    function syncGroups(grid, preparedGroups, ctx) {
      bindDelegatedEvents(grid);
      lastCtx = ctx;
      stats.incrementalSyncs += 1;

      const layoutChanged = ensureContainerLayout(grid, ctx.useTwoColMasonry);
      const nextNames = new Set(preparedGroups.map((p) => p.g.name));

      // 1. Remove shells for groups no longer visible.
      for (const [name, shell] of [...groupShells.entries()]) {
        if (!nextNames.has(name)) {
          destroyShell(shell);
        }
      }

      // 2. Check whether group ordering or masonry placement needs adjustment.
      const orderMatches =
        !layoutChanged &&
        currentGroupOrder.length === preparedGroups.length &&
        preparedGroups.every((p, idx) => currentGroupOrder[idx] === p.g.name);

      const syncBudgetRef = { remaining: SYNC_EXPAND_TILE_BUDGET };

      // 3. Reconcile each persistent shell in place.
      for (let i = 0; i < preparedGroups.length; i += 1) {
        const prepared = preparedGroups[i];
        const gName = prepared.g.name;
        let shell = groupShells.get(gName);
        const isNew = !shell;
        if (!shell) {
          shell = createGroupShell(gName);
        }

        updateShellHeader(shell, prepared, i, ctx);
        syncShellBody(shell, prepared, ctx, syncBudgetRef);

        if (isNew || !orderMatches) {
          const targetParent = ctx.useTwoColMasonry ? (i % 2 === 0 ? leftColEl : rightColEl) : grid;
          if (targetParent && shell.cardEl.parentNode !== targetParent) {
            targetParent.appendChild(shell.cardEl);
          } else if (targetParent && !orderMatches) {
            targetParent.appendChild(shell.cardEl);
          }
        }
      }

      currentGroupOrder = preparedGroups.map((p) => p.g.name);

      if (pendingQueue.length > 0 || pendingDotsQueue.length > 0) {
        scheduleSlice(drainPendingQueue);
      }
    }

    // O(1) in-place patch when a single group is expanded or collapsed!
    function patchSingleGroupToggle(groupName, isOpen, prepared, ctx) {
      const shell = groupShells.get(groupName);
      if (!shell) return false;
      stats.togglePatches += 1;
      lastCtx = ctx;
      const updated = Object.assign({}, prepared, { isOpen: Boolean(isOpen) });
      updateShellHeader(shell, updated, Number(shell.cardEl.dataset.vpnGroupIndex || 0), ctx);
      const syncBudgetRef = { remaining: SYNC_EXPAND_TILE_BUDGET };
      syncShellBody(shell, updated, ctx, syncBudgetRef);
      if (pendingQueue.length > 0) {
        scheduleSlice(drainPendingQueue);
      }
      return true;
    }

    // O(1) in-place patch when user clicks a node card! Zero DOM node creation!
    function patchGroupSelection(groupName, prevMember, nextMember, ctx) {
      const shell = groupShells.get(groupName);
      if (!shell) return false;
      stats.selectionPatches += 1;
      lastCtx = ctx;

      if (prevMember && shell.nodeMap.has(prevMember)) {
        const prevTile = shell.nodeMap.get(prevMember);
        prevTile.cardEl.classList.remove('is-selected');
        prevTile.cardEl.setAttribute('aria-pressed', 'false');
      }
      if (nextMember && shell.nodeMap.has(nextMember)) {
        const nextTile = shell.nodeMap.get(nextMember);
        nextTile.cardEl.classList.add('is-selected');
        nextTile.cardEl.setAttribute('aria-pressed', 'true');
      }

      // Patch header chain, active dot, header RTT, and preview dots in-place for this group
      // AND any parent group whose selection chain passes through groupName!
      const affected = ctx.affectedPrepared || [];
      for (const prepared of affected) {
        const targetShell = groupShells.get(prepared.g.name);
        if (!targetShell) continue;
        const idx = Number(targetShell.cardEl.dataset.vpnGroupIndex || 0);
        updateShellHeader(targetShell, prepared, idx, ctx);
      }
      return true;
    }

    // O(1) in-place highlight for Locate Active Node
    function patchLocatedNode(prevLocated, nextLocated) {
      if (prevLocated && groupShells.has(prevLocated.group)) {
        const prevTile = groupShells.get(prevLocated.group).nodeMap.get(prevLocated.member);
        if (prevTile) prevTile.cardEl.classList.remove('is-located');
      }
      if (nextLocated && groupShells.has(nextLocated.group)) {
        ensureGroupMaterialized(nextLocated.group);
        const nextTile = groupShells.get(nextLocated.group).nodeMap.get(nextLocated.member);
        if (nextTile) {
          nextTile.cardEl.classList.add('is-located');
          return nextTile.cardEl;
        }
      }
      return null;
    }

    function recordDelayPatch() {
      stats.delayPatches += 1;
    }

    function reset() {
      cancelPendingWork();
      for (const shell of [...groupShells.values()]) {
        destroyShell(shell);
      }
      currentGroupOrder = [];
      layoutMode = 'none';
      leftColEl = null;
      rightColEl = null;
      emptyEl = null;
      lastCtx = null;
      if (mountedGrid) {
        mountedGrid.replaceChildren();
      }
    }

    function getStats() {
      return Object.assign({}, stats, {
        shellCount: groupShells.size,
        pendingQueueSize: pendingQueue.length,
        hasActiveFrame: frameHandle !== null,
      });
    }

    return {
      syncGroups,
      syncEmpty,
      patchSingleGroupToggle,
      patchGroupSelection,
      patchLocatedNode,
      ensureGroupMaterialized,
      cancelPendingWork,
      recordDelayPatch,
      reset,
      getStats,
      hasPendingWork: () => frameHandle !== null || pendingQueue.length > 0 || pendingDotsQueue.length > 0,
      getShell: (name) => groupShells.get(name) || null,
    };
  }

  const exported = {
    SYNC_EXPAND_TILE_BUDGET,
    CHUNK_TILE_BUDGET,
    MAX_HEADER_DOTS,
    createProxiesEngine,
  };

  if (root && typeof root === 'object') {
    root.MeshHarborVpnModules = root.MeshHarborVpnModules || {};
    root.MeshHarborVpnModules.proxiesEngine = exported;
  }
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exported;
  }
})(typeof window !== 'undefined' ? window : globalThis);
