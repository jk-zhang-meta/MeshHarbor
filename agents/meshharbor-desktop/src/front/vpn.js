// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * Single-Device Clash Verge Rev + Apple Native VPN & Proxy view (`#/vpn`).
 *
 * Exact 5 top module tabs:
 *   1) home        — Power ON/OFF, Rule/Global/Direct mode, Transport, Smart Route chain badge, Quota, Active Server Template
 *   2) proxies     — Collapsible Policy Group cards with clickable 2–4 column Node Cards + latency probe
 *   3) connections — Live active Smart Route paths, TX/RX, TCP/UDP flows
 *   4) rules       — Searchable rules table (custom + downloaded server template) + Native Rust RuleEngine Tester (`cmd_vpn_eval_rule`)
 *   5) settings    — Local proxy/TUN/port/IPv6/CN/AdBlock, Server-Hosted Templates sync, Admin sub-section (hidden for non-admins)
 *
 * Invariants:
 *   - ZERO hardcoded 40-group XBoard table in Desktop JS (templates downloaded from server via `cmd_vpn_templates` / `cmd_vpn_template_get`).
 *   - 100% `document.createElement` + `textContent` (zero raw HTML string injection).
 *   - On-demand chained `setTimeout` (5 s) ONLY while `currentView() === 'vpn' && !document.hidden && isPersonalReady()`;
 *     immediately cleared on view leave, `document.hidden`, or `identityReset`.
 *   - Active-tab-only DOM rendering on background 5 s polls; per-field dirty tracking with monotonic draft revisions.
 */
(function (root) {
  'use strict';

  const POLL_MS = 5000;
  const RULE_TEST_DEBOUNCE_MS = 120;
  const BYTES_PER_GB = 1024 * 1024 * 1024;
  const DEFAULT_TEMPLATE_PRESET = 'xboard';
  const NONE_TEMPLATE_PRESET = 'none';
  const GROUP_NODE_SELECT = '🚀 节点选择';
  const GROUP_AUTO_SELECT = '♻️ 自动选择';
  const GROUP_FAILOVER = '🔄 故障转移';
  const GROUP_LOAD_BALANCE = '⚖️ 负载均衡';
  const GROUP_DOMESTIC = '🧭 国内优先';
  const GROUP_ADBLOCK = '🛡 广告拦截';
  const GROUP_FINAL = '🐟 漏网之鱼';
  const GROUP_SHARED_AUTH = '🔐 共享认证';

  const DRAFT_FIELDS = [
    'enabled',
    'gateway_mode',
    'route_mode',
    'listen_port',
    'listen_port_input',
    'system_proxy',
    'allow_lan',
    'ipv6_policy',
    'cn_bypass',
    'adblock_enabled',
    'template_preset',
    'custom_rules',
  ];

  const LOCAL_ONLY_DRAFT_FIELDS = [
    'enabled',
    'gateway_mode',
    'listen_port',
    'listen_port_input',
    'allow_lan',
    'system_proxy',
  ];

  const SUPPORTED_RULE_TYPES = new Set([
    'DOMAIN',
    'DOMAIN-SUFFIX',
    'DOMAIN-KEYWORD',
    'DOMAIN-GLOB',
    'DOMAIN-REGEX',
    'IP-CIDR',
    'IP-CIDR6',
    'GEOIP',
    'GEOSITE',
    'MATCH',
    'FINAL',
  ]);

  const VPN_PROTOCOLS = [
    { id: 'wireguard', label: 'WireGuard', defaultPort: 51820 },
    { id: 'vless_reality', label: 'VLESS-REALITY', defaultPort: 443 },
    { id: 'hysteria2', label: 'Hysteria2', defaultPort: 8443 },
    { id: 'ss2022', label: 'Shadowsocks 2022', defaultPort: 8388 },
  ];

  const REGION_PRESETS = [
    { code: 'HK', label: '🇭🇰 香港' },
    { code: 'TW', label: '🇹🇼 台湾' },
    { code: 'JP', label: '🇯🇵 日本' },
    { code: 'SG', label: '🇸🇬 新加坡' },
    { code: 'US', label: '🇺🇸 美国' },
    { code: 'KR', label: '🇰🇷 韩国' },
    { code: 'GB', label: '🇬🇧 英国' },
    { code: 'DE', label: '🇩🇪 德国' },
    { code: 'FR', label: '🇫🇷 法国' },
    { code: 'NL', label: '🇳🇱 荷兰' },
    { code: 'AU', label: '🇦🇺 澳大利亚' },
    { code: 'CA', label: '🇨🇦 加拿大' },
    { code: 'IN', label: '🇮🇳 印度' },
    { code: 'MY', label: '🇲🇾 马来西亚' },
    { code: 'TH', label: '🇹🇭 泰国' },
    { code: 'VN', label: '🇻🇳 越南' },
    { code: 'PH', label: '🇵🇭 菲律宾' },
    { code: 'ID', label: '🇮🇩 印尼' },
    { code: 'TR', label: '🇹🇷 土耳其' },
    { code: 'RU', label: '🇷🇺 俄罗斯' },
    { code: 'IT', label: '🇮🇹 意大利' },
    { code: 'ES', label: '🇪🇸 西班牙' },
    { code: 'CH', label: '🇨🇭 瑞士' },
    { code: 'SE', label: '🇸🇪 瑞典' },
    { code: 'NO', label: '🇳🇴 挪威' },
    { code: 'FI', label: '🇫🇮 芬兰' },
    { code: 'PL', label: '🇵🇱 波兰' },
    { code: 'BR', label: '🇧🇷 巴西' },
    { code: 'AR', label: '🇦🇷 阿根廷' },
    { code: 'AE', label: '🇦🇪 阿联酋' },
    { code: 'ZA', label: '🇿🇦 南非' },
  ];

  // Matches all 10 built-in rules from `meshharbor_vpn_core::templates::builtin_none_template()`.
  const BUILTIN_NONE_TEMPLATE = {
    id: NONE_TEMPLATE_PRESET,
    name: 'No Groups',
    description: 'No service groups: Core + dynamic Regions + CN Direct + Final.',
    sha256: 'builtin-none',
    updated_at: '',
    is_default: false,
    groups: [
      {
        name: GROUP_DOMESTIC,
        category: 'base',
        default_target: 'DIRECT',
        preferred_candidates: ['DIRECT', GROUP_NODE_SELECT],
        offer_direct: true,
        offer_reject: false,
        manual_only: false,
      },
      {
        name: GROUP_FINAL,
        category: 'base',
        default_target: GROUP_NODE_SELECT,
        preferred_candidates: [GROUP_NODE_SELECT, 'DIRECT'],
        offer_direct: true,
        offer_reject: false,
        manual_only: false,
      },
    ],
    rules: [
      'GEOSITE,private,DIRECT',
      'GEOIP,PRIVATE,DIRECT,no-resolve',
      'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve',
      'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
      'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
      'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve',
      'IP-CIDR,100.64.0.0/10,DIRECT,no-resolve',
      'GEOSITE,cn,' + GROUP_DOMESTIC,
      'GEOIP,CN,' + GROUP_DOMESTIC + ',no-resolve',
      'MATCH,' + GROUP_FINAL,
    ],
  };

  function normalizeTemplatePreset(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (!s || s === 'xboard' || s === 'full' || s === 'essential') return DEFAULT_TEMPLATE_PRESET;
    if (s === 'none' || s === 'minimal') return NONE_TEMPLATE_PRESET;
    return s;
  }

  function normalizeIpv6Policy(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (s === 'prefer_ipv4' || s === 'allow_direct' || s === 'direct') return 'prefer_ipv4';
    if (s === 'dual_stack' || s === 'proxy') return 'dual_stack';
    if (s === 'disable' || s === 'block_on_v4_only' || s === 'block') return 'disable';
    return 'prefer_ipv4';
  }

  function normalizeGatewayMode(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (s === 'proxy' || s === 'tun' || s === 'off') return s;
    return 'off';
  }

  function parseStrictPort(raw) {
    if (typeof raw === 'number') {
      return Number.isInteger(raw) && raw >= 1 && raw <= 65535 ? raw : null;
    }
    const s = String(raw == null ? '' : raw).trim();
    if (!/^\d+$/.test(s)) return null;
    const n = Number(s);
    return Number.isSafeInteger(n) && n >= 1 && n <= 65535 ? n : null;
  }

  function t(key, params, fallback) {
    if (!root || !root.MeshHarborI18n) return fallback || key;
    const val = root.MeshHarborI18n.t(key, params);
    return val === key && fallback ? fallback : val;
  }

  function regionLabelForCode(code, explicitLabel) {
    const lbl = String(explicitLabel || '').trim();
    if (lbl) return lbl;
    const upper = String(code || '').trim().toUpperCase();
    const hit = REGION_PRESETS.find((r) => r.code === upper);
    if (hit) return hit.label;
    if (upper === 'UK') return '🇬🇧 英国';
    return upper ? '🌍 ' + upper : t('vpn.region.other', null, '🌍 Other');
  }

  function pushUnique(arr, value) {
    if (value && !arr.includes(value)) arr.push(value);
  }

  const META_GROUP_NAMES = new Set([
    GROUP_NODE_SELECT,
    GROUP_AUTO_SELECT,
    GROUP_FAILOVER,
    GROUP_LOAD_BALANCE,
  ]);

  const BASE_GROUP_NAMES = new Set([GROUP_DOMESTIC, GROUP_ADBLOCK, GROUP_FINAL]);

  function extractMemberName(member) {
    if (typeof member === 'string') return member;
    if (member && typeof member === 'object' && typeof member.name === 'string') return member.name;
    return '';
  }

  function extractLocalCompiledGroups(localStatus) {
    if (!localStatus || typeof localStatus !== 'object') return [];
    if (Array.isArray(localStatus.groups)) return localStatus.groups;
    if (localStatus.groups && Array.isArray(localStatus.groups.groups)) return localStatus.groups.groups;
    return [];
  }

  function extractLocalMeshExitNodes(localStatus) {
    if (!localStatus || typeof localStatus !== 'object') return [];
    if (Array.isArray(localStatus.mesh_exit_nodes)) return localStatus.mesh_exit_nodes;
    if (localStatus.groups && Array.isArray(localStatus.groups.mesh_exit_nodes)) {
      return localStatus.groups.mesh_exit_nodes;
    }
    return [];
  }

  function extractLocalGroupSelections(localStatus) {
    const out = {};
    for (const g of extractLocalCompiledGroups(localStatus)) {
      if (!g || typeof g.name !== 'string' || !g.name) continue;
      if (typeof g.selected === 'string' && g.selected) out[g.name] = g.selected;
    }
    return out;
  }

  function extractLocalMemberLatencies(localStatus) {
    const out = Object.create(null);
    for (const g of extractLocalCompiledGroups(localStatus)) {
      const members = Array.isArray(g && g.members) ? g.members : [];
      for (const m of members) {
        if (m && typeof m === 'object' && typeof m.name === 'string' && typeof m.rtt_ms === 'number' && Number.isFinite(m.rtt_ms)) {
          out[m.name] = m.rtt_ms;
          if (m.name.startsWith('📍 ')) {
            out[m.name.slice('📍 '.length).trim()] = m.rtt_ms;
          }
        }
      }
    }
    return out;
  }

  function normalizeGroupKind(raw) {
    const s = String(raw || 'select').toLowerCase().replace(/-/g, '_');
    if (s === 'url_test' || s === 'fallback' || s === 'load_balance') return s;
    return 'select';
  }

  function deriveFallbackTopologyFromStatus(localStatus) {
    if (!localStatus || typeof localStatus !== 'object') return null;
    const rawExits = extractLocalMeshExitNodes(localStatus);
    const rawGroups = extractLocalCompiledGroups(localStatus);

    const exits = [];
    const exitByDisplay = new Map();
    const seenExit = new Set();
    for (const e of rawExits) {
      if (!e) continue;
      const name = typeof e === 'string' ? e.trim() : String(e.name || '').trim();
      if (!name) continue;
      const nodeId = (typeof e === 'object' && e.node_id) ? String(e.node_id) : name;
      if (seenExit.has(nodeId) || seenExit.has(name)) continue;
      seenExit.add(nodeId);
      seenExit.add(name);
      const item = {
        node_id: nodeId,
        name,
        region: typeof e === 'object' && e.region ? String(e.region) : '',
        region_label: typeof e === 'object' && e.region_label ? String(e.region_label) : '',
        online: typeof e === 'object' && typeof e.online === 'boolean' ? e.online : true,
      };
      exits.push(item);
      exitByDisplay.set('📍 ' + name, item);
    }

    if (!exits.length && rawGroups.length) {
      for (const g of rawGroups) {
        const members = Array.isArray(g && g.members) ? g.members : [];
        for (const m of members) {
          const mName = extractMemberName(m);
          if (!mName.startsWith('📍 ')) continue;
          const bare = mName.slice('📍 '.length).trim();
          if (!bare || seenExit.has(bare)) continue;
          seenExit.add(bare);
          const item = { node_id: bare, name: bare, region: '', region_label: '', online: true };
          exits.push(item);
          exitByDisplay.set(mName, item);
        }
      }
    }

    if (!exits.length) return null;

    const regions = [];
    for (const g of rawGroups) {
      if (!g || typeof g.name !== 'string' || !g.name) continue;
      if (META_GROUP_NAMES.has(g.name) || BASE_GROUP_NAMES.has(g.name)) continue;
      const members = Array.isArray(g.members) ? g.members.map(extractMemberName).filter(Boolean) : [];
      const exitIds = [];
      let hasNonExit = false;
      for (const m of members) {
        const hit = exitByDisplay.get(m);
        if (hit) {
          pushUnique(exitIds, hit.node_id);
          if (!hit.region_label) hit.region_label = g.name;
        } else {
          hasNonExit = true;
        }
      }
      if (exitIds.length && !hasNonExit) {
        regions.push({
          region: g.name,
          label: g.name,
          exit_node_ids: exitIds,
          online_count: exitIds.length,
        });
      }
    }

    return { exits, regions };
  }

  function buildGroupsFromLocalStatus(localStatus, selections) {
    const rawGroups = extractLocalCompiledGroups(localStatus);
    if (!rawGroups.length) return [];
    const selMap = selections && typeof selections === 'object' ? selections : {};
    const out = [];
    for (const g of rawGroups) {
      if (!g || typeof g.name !== 'string' || !g.name) continue;
      const kind = normalizeGroupKind(g.type || g.kind);
      const opts = [];
      for (const m of Array.isArray(g.members) ? g.members : []) {
        pushUnique(opts, extractMemberName(m));
      }
      const chosen = selMap[g.name] || g.selected || '';
      const selected = chosen && opts.includes(chosen) ? chosen : (opts[0] || chosen || 'DIRECT');
      let category = 'service';
      if (META_GROUP_NAMES.has(g.name)) category = 'meta';
      else if (BASE_GROUP_NAMES.has(g.name)) category = 'base';
      else if (opts.length > 0 && opts.every((o) => o.startsWith('📍 '))) category = 'region';
      out.push({
        name: g.name,
        category,
        kind,
        editable: kind === 'select' && opts.length > 0,
        manualOnly: g.name === GROUP_SHARED_AUTH,
        options: opts,
        selected,
      });
    }
    return out;
  }

  function indexLocalCompiledGroups(localStatus) {
    const map = new Map();
    for (const g of extractLocalCompiledGroups(localStatus)) {
      if (!g || typeof g.name !== 'string' || !g.name) continue;
      const members = Array.isArray(g.members) ? g.members.map(extractMemberName).filter(Boolean) : [];
      map.set(g.name, {
        kind: normalizeGroupKind(g.type || g.kind),
        selected: typeof g.selected === 'string' && g.selected ? g.selected : null,
        members,
      });
    }
    return map;
  }

  function buildVisibleTemplateGroups(topology, templateOrPreset, selections, localStatus) {
    const isPayload = Boolean(templateOrPreset && typeof templateOrPreset === 'object' && Array.isArray(templateOrPreset.groups));
    const normPreset = isPayload ? normalizeTemplatePreset(templateOrPreset.id) : normalizeTemplatePreset(templateOrPreset);
    let selMap = selections && typeof selections === 'object' ? selections : {};
    let effectiveTopo = topology;
    const localGroupByName = indexLocalCompiledGroups(localStatus);

    if (!effectiveTopo && localStatus) {
      const localCompiled = buildGroupsFromLocalStatus(localStatus, selMap);
      if (!isPayload && normPreset !== NONE_TEMPLATE_PRESET && localCompiled.length > 0) {
        const derived = deriveFallbackTopologyFromStatus(localStatus);
        if (!derived || derived.exits.length === 0) {
          return localCompiled;
        }
        effectiveTopo = derived;
        selMap = Object.assign({}, extractLocalGroupSelections(localStatus), selMap);
      } else {
        const derived = deriveFallbackTopologyFromStatus(localStatus);
        if (derived && derived.exits.length > 0) {
          effectiveTopo = derived;
          selMap = Object.assign({}, extractLocalGroupSelections(localStatus), selMap);
        } else if (localCompiled.length > 0) {
          return localCompiled;
        }
      }
    }

    const activeTemplate = isPayload ? templateOrPreset : BUILTIN_NONE_TEMPLATE;
    const exits = (effectiveTopo && Array.isArray(effectiveTopo.exits)) ? effectiveTopo.exits : [];
    const exitDisplayNames = exits.map((e) => '📍 ' + e.name);
    const exitById = new Map(exits.map((e) => [e.node_id, '📍 ' + e.name]));

    const regionBuckets = new Map();
    const regions = (effectiveTopo && Array.isArray(effectiveTopo.regions)) ? effectiveTopo.regions : [];
    for (const r of regions) {
      const label = regionLabelForCode(r.region, r.label);
      const members = (r.exit_node_ids || []).map((id) => exitById.get(id)).filter(Boolean);
      if (members.length) regionBuckets.set(label, members);
    }
    for (const e of exits) {
      const label = regionLabelForCode(e.region, e.region_label);
      const list = regionBuckets.get(label) || [];
      pushUnique(list, '📍 ' + e.name);
      regionBuckets.set(label, list);
    }

    const canonicalOrder = new Map(REGION_PRESETS.map((r, i) => [r.label, i]));
    const regionNames = [...regionBuckets.keys()].sort((a, b) => {
      const ia = canonicalOrder.has(a) ? canonicalOrder.get(a) : 999;
      const ib = canonicalOrder.has(b) ? canonicalOrder.get(b) : 999;
      return ia !== ib ? ia - ib : a.localeCompare(b);
    });
    const visibleRegionSet = new Set(regionNames);
    const visibleExitSet = new Set(exitDisplayNames);

    const groups = [];

    // 1. Meta groups (prefer daemon-compiled kind & selected when valid in authorized options)
    const mainOpts = [];
    for (const m of [GROUP_AUTO_SELECT, GROUP_FAILOVER, GROUP_LOAD_BALANCE]) pushUnique(mainOpts, m);
    for (const r of regionNames) pushUnique(mainOpts, r);
    for (const e of exitDisplayNames) pushUnique(mainOpts, e);
    pushUnique(mainOpts, 'DIRECT');

    const mainMeta = localGroupByName.get(GROUP_NODE_SELECT);
    const mainKind = mainMeta ? mainMeta.kind : 'select';
    const mainSel = selMap[GROUP_NODE_SELECT] || (mainMeta && mainMeta.selected) || '';
    groups.push({
      name: GROUP_NODE_SELECT,
      category: 'meta',
      kind: mainKind,
      editable: mainKind === 'select' && mainOpts.length > 0,
      manualOnly: false,
      options: mainOpts,
      selected: mainSel && mainOpts.includes(mainSel) ? mainSel : (mainOpts[0] || 'DIRECT'),
    });

    for (const [metaName, defaultKind] of [
      [GROUP_AUTO_SELECT, 'url_test'],
      [GROUP_FAILOVER, 'fallback'],
      [GROUP_LOAD_BALANCE, 'load_balance'],
    ]) {
      const metaLocal = localGroupByName.get(metaName);
      const kind = metaLocal ? metaLocal.kind : defaultKind;
      const localSel = metaLocal && metaLocal.selected && exitDisplayNames.includes(metaLocal.selected)
        ? metaLocal.selected
        : null;
      groups.push({
        name: metaName,
        category: 'meta',
        kind,
        editable: kind === 'select' && exitDisplayNames.length > 0,
        manualOnly: false,
        options: exitDisplayNames,
        selected: localSel || exitDisplayNames[0] || 'DIRECT',
      });
    }

    // 2. Dynamic visible regions: match Rust `compile_dynamic_template` (`PolicyGroupKind::UrlTest`)
    //    and prefer daemon-compiled metadata when available.
    for (const regionName of regionNames) {
      const members = regionBuckets.get(regionName) || [];
      const regMeta = localGroupByName.get(regionName);
      const kind = regMeta ? regMeta.kind : 'url_test';
      const chosen = selMap[regionName] || (regMeta && regMeta.selected) || '';
      groups.push({
        name: regionName,
        category: 'region',
        kind,
        editable: kind === 'select' && members.length > 1,
        manualOnly: false,
        options: members,
        selected: chosen && members.includes(chosen) ? chosen : (members[0] || 'DIRECT'),
      });
    }

    // 3. Dynamic groups from server template payload (or BUILTIN_NONE_TEMPLATE)
    const knownDynamic = new Set((activeTemplate.groups || []).map((g) => g.name));
    const isCandOk = (cand, manualOnly) => {
      if (!cand) return false;
      if (cand === 'DIRECT' || cand === 'REJECT' || cand === GROUP_NODE_SELECT) return true;
      if (cand === GROUP_AUTO_SELECT || cand === GROUP_FAILOVER || cand === GROUP_LOAD_BALANCE) {
        return !manualOnly;
      }
      return visibleRegionSet.has(cand) || visibleExitSet.has(cand) || knownDynamic.has(cand);
    };

    for (const def of activeTemplate.groups || []) {
      if (!def || !def.name || META_GROUP_NAMES.has(def.name) || visibleRegionSet.has(def.name)) continue;
      const manualOnly = def.manual_only === true || def.name === GROUP_SHARED_AUTH;
      const opts = [];

      if (manualOnly) {
        // Strictly match Rust `compile_dynamic_template`: honor only `preferred_candidates`;
        // fall back to Node Select / DIRECT only if `opts` is empty.
        for (const c of def.preferred_candidates || []) {
          if (c !== def.name && isCandOk(c, true)) pushUnique(opts, c);
        }
        if (!opts.length) {
          pushUnique(opts, GROUP_NODE_SELECT);
          if (def.offer_direct !== false) pushUnique(opts, 'DIRECT');
          if (def.offer_reject) pushUnique(opts, 'REJECT');
        }
      } else if (def.name === GROUP_ADBLOCK) {
        pushUnique(opts, 'REJECT');
        pushUnique(opts, 'DIRECT');
      } else if (def.name === GROUP_DOMESTIC) {
        for (const c of def.preferred_candidates || []) {
          if (c !== def.name && isCandOk(c, false)) pushUnique(opts, c);
        }
        pushUnique(opts, 'DIRECT');
        pushUnique(opts, GROUP_NODE_SELECT);
        for (const r of regionNames) pushUnique(opts, r);
      } else {
        for (const c of def.preferred_candidates || []) {
          if (c !== def.name && isCandOk(c, false)) pushUnique(opts, c);
        }
        if (!opts.length && def.default_target && def.default_target !== def.name && isCandOk(def.default_target, false)) {
          pushUnique(opts, def.default_target);
        }
        pushUnique(opts, GROUP_NODE_SELECT);
        pushUnique(opts, GROUP_AUTO_SELECT);
        pushUnique(opts, GROUP_FAILOVER);
        pushUnique(opts, GROUP_LOAD_BALANCE);
        for (const r of regionNames) pushUnique(opts, r);
        for (const e of exitDisplayNames) pushUnique(opts, e);
        if (def.offer_direct !== false) pushUnique(opts, 'DIRECT');
        if (def.offer_reject) pushUnique(opts, 'REJECT');
      }

      const grpMeta = localGroupByName.get(def.name);
      const kind = grpMeta ? grpMeta.kind : 'select';
      const chosen = selMap[def.name] || (grpMeta && grpMeta.selected) || '';
      let resolved = opts[0] || GROUP_NODE_SELECT;
      if (chosen && opts.includes(chosen)) {
        resolved = chosen;
      } else if (def.default_target && opts.includes(def.default_target)) {
        resolved = def.default_target;
      }

      groups.push({
        name: def.name,
        category: def.category || 'base',
        kind,
        editable: kind === 'select' && opts.length > 0,
        manualOnly,
        options: opts,
        selected: resolved,
      });
    }

    return groups;
  }

  function filterVisibleGroups(allGroups, rawQuery) {
    const q = String(rawQuery || '').trim().toLowerCase();
    if (!q) return allGroups;
    return allGroups.filter((g) => (
      g.name.toLowerCase().includes(q) ||
      g.selected.toLowerCase().includes(q) ||
      g.options.some((o) => o.toLowerCase().includes(q))
    ));
  }

  function parseVpnRuleLine(rawLine, source) {
    const raw = String(rawLine || '').trim();
    if (!raw || raw.startsWith('#')) return null;
    const parts = raw.split(',').map((p) => p.trim());
    if (parts.length < 2) return null;
    const type = parts[0].toUpperCase();
    if (type === 'MATCH' || type === 'FINAL') {
      if (!parts[1]) return null;
      return { type: 'MATCH', payload: '*', target: parts[1], raw, source: source || 'template' };
    }
    if (parts.length < 3 || !parts[1] || !parts[2]) return null;
    return { type, payload: parts[1], target: parts[2], raw, source: source || 'template' };
  }

  function validateCustomRuleLine(rawLine) {
    const parsed = parseVpnRuleLine(rawLine, 'custom');
    if (!parsed) return { ok: false, parsed: null };
    if (!SUPPORTED_RULE_TYPES.has(parsed.type)) return { ok: false, parsed: null };
    if (parsed.type === 'IP-CIDR') {
      const [net, prefixStr] = parsed.payload.split('/');
      const prefix = Number(prefixStr);
      if (parseIpv4ToUint(net || '') === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
        return { ok: false, parsed: null };
      }
    } else if (parsed.type === 'IP-CIDR6') {
      const [net, prefixStr] = parsed.payload.split('/');
      const prefix = Number(prefixStr);
      if (!net || !net.includes(':') || !Number.isInteger(prefix) || prefix < 0 || prefix > 128) {
        return { ok: false, parsed: null };
      }
    }
    return { ok: true, parsed };
  }

  function resolveTemplateRulesForDisplay(tplPayload, localStatus, templatePreset) {
    if (tplPayload && Array.isArray(tplPayload.rules)) {
      return tplPayload.rules.slice();
    }
    if (normalizeTemplatePreset(templatePreset) === NONE_TEMPLATE_PRESET) {
      return BUILTIN_NONE_TEMPLATE.rules.slice();
    }
    if (localStatus && Array.isArray(localStatus.active_rules)) {
      // Subtract daemon's own saved `custom_rules` from `active_rules` so draft custom rule edits
      // or deletions never ghost duplicate/deleted entries under Template.
      const subtractCounts = new Map();
      const statusCustom = Array.isArray(localStatus.custom_rules) ? localStatus.custom_rules : [];
      for (const cr of statusCustom) {
        const key = String(cr || '').trim();
        if (!key) continue;
        subtractCounts.set(key, (subtractCounts.get(key) || 0) + 1);
      }
      const out = [];
      for (const r of localStatus.active_rules) {
        const key = String(r || '').trim();
        const cnt = subtractCounts.get(key) || 0;
        if (cnt > 0) {
          subtractCounts.set(key, cnt - 1);
          continue;
        }
        out.push(r);
      }
      return out;
    }
    return [];
  }

  function matchSimpleGlob(host, pattern) {
    const h = host.toLowerCase();
    const p = pattern.toLowerCase();
    if (p.startsWith('+.')) {
      const rest = p.slice(2);
      if (matchSimpleGlob(h, rest)) return true;
      for (let i = 0; i < h.length; i++) {
        if (h[i] === '.' && i + 1 < h.length && matchSimpleGlob(h.slice(i + 1), rest)) {
          return true;
        }
      }
      return false;
    }
    let ti = 0;
    let pi = 0;
    let starPi = -1;
    let starTi = 0;
    while (ti < h.length) {
      if (pi < p.length && (p[pi] === h[ti] || (p[pi] === '?' && h[ti] !== '.'))) {
        ti += 1;
        pi += 1;
      } else if (pi < p.length && p[pi] === '*') {
        starPi = pi;
        starTi = ti;
        pi += 1;
      } else if (starPi >= 0) {
        pi = starPi + 1;
        starTi += 1;
        ti = starTi;
      } else {
        return false;
      }
    }
    while (pi < p.length && p[pi] === '*') pi += 1;
    return pi === p.length;
  }

  function parseIpv4ToUint(ip) {
    const parts = String(ip || '').split('.');
    if (parts.length !== 4) return null;
    let out = 0;
    for (const part of parts) {
      if (!/^\d{1,3}$/.test(part)) return null;
      const n = Number(part);
      if (n < 0 || n > 255) return null;
      out = (out << 8) | n;
    }
    return out >>> 0;
  }

  function matchIpv4Cidr(ip, cidr) {
    const [net, prefixStr] = String(cidr || '').split('/');
    const ipNum = parseIpv4ToUint(ip);
    const netNum = parseIpv4ToUint(net || '');
    const prefix = Number(prefixStr);
    if (ipNum === null || netNum === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
      return false;
    }
    if (prefix === 0) return true;
    const mask = (~0 << (32 - prefix)) >>> 0;
    return (ipNum & mask) === (netNum & mask);
  }

  function normalizeEvalQueryJs(rawQuery) {
    let q = String(rawQuery || '').trim();
    if (!q) return '';
    q = q.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0];
    const at = q.lastIndexOf('@');
    if (at >= 0) q = q.slice(at + 1);
    if (q.startsWith('[')) {
      q = q.slice(1).split(']')[0];
    } else if (q.includes(':') && !q.includes('::')) {
      const idx = q.lastIndexOf(':');
      const host = q.slice(0, idx);
      const port = q.slice(idx + 1);
      if (!host.includes(':') && /^\d+$/.test(port)) q = host;
    }
    return q.replace(/\.+$/, '').toLowerCase();
  }

  function isPrivateIpv4(q) {
    return (
      matchIpv4Cidr(q, '127.0.0.0/8') ||
      matchIpv4Cidr(q, '10.0.0.0/8') ||
      matchIpv4Cidr(q, '172.16.0.0/12') ||
      matchIpv4Cidr(q, '192.168.0.0/16') ||
      matchIpv4Cidr(q, '169.254.0.0/16') ||
      matchIpv4Cidr(q, '100.64.0.0/10')
    );
  }

  function isPrivateIpv6(q) {
    return q === '::1' || q.startsWith('fe80:') || q.startsWith('fc') || q.startsWith('fd');
  }

  function actionFromTarget(target) {
    const up = String(target || '').trim().toUpperCase();
    if (up === 'DIRECT') return 'DIRECT';
    if (up === 'REJECT' || up === 'REJECT-DROP') return 'REJECT';
    return 'TARGET';
  }

  // Fallback JS rule matcher (used ONLY in headless unit mocks when `cmd_vpn_eval_rule`
  // is not implemented by the mock invoke handler). Production uses Rust `cmd_vpn_eval_rule`.
  function evaluateVpnRuleMatch(rawQuery, customRules, templateRules, opts) {
    const q = normalizeEvalQueryJs(rawQuery);
    if (!q) return null;

    const options = opts && typeof opts === 'object' ? opts : {};
    const routeMode = String(options.route_mode || 'rule').toLowerCase();
    const activeGroup = options.active_group || GROUP_NODE_SELECT;
    const isIpv4 = parseIpv4ToUint(q) !== null;
    const isIpv6 = !isIpv4 && q.includes(':');
    const isIp = isIpv4 || isIpv6;

    if ((isIpv4 && (matchIpv4Cidr(q, '127.0.0.0/8') || matchIpv4Cidr(q, '169.254.0.0/16') || matchIpv4Cidr(q, '100.64.0.0/10'))) || q === '::1' || q.startsWith('fe80:')) {
      return { query: q, matched: true, action: 'DIRECT', target: 'DIRECT', rule: null, matched_rule: null, rule_source: 'safety_bypass', reason: 'safety_bypass' };
    }
    if ((isIpv4 && isPrivateIpv4(q)) || (isIpv6 && isPrivateIpv6(q))) {
      return { query: q, matched: true, action: 'DIRECT', target: 'DIRECT', rule: null, matched_rule: null, rule_source: 'private_ip', reason: 'private_ip' };
    }
    if (routeMode === 'direct') {
      return { query: q, matched: true, action: 'DIRECT', target: 'DIRECT', rule: null, matched_rule: null, rule_source: 'route_mode', reason: 'route_mode_direct' };
    }
    if (routeMode === 'global') {
      return { query: q, matched: true, action: 'TARGET', target: activeGroup, rule: null, matched_rule: null, rule_source: 'route_mode', reason: 'route_mode_global' };
    }

    const rows = [];
    for (const r of customRules || []) {
      const parsed = parseVpnRuleLine(r, 'custom');
      if (parsed) rows.push(parsed);
    }
    for (const r of templateRules || []) {
      const parsed = parseVpnRuleLine(r, 'template');
      if (parsed) rows.push(parsed);
    }

    for (const row of rows) {
      const pat = row.payload.toLowerCase();
      let hit = false;
      if (row.type === 'DOMAIN' && !isIp && q === pat) hit = true;
      else if (row.type === 'DOMAIN-SUFFIX' && !isIp && (q === pat || q.endsWith('.' + pat))) hit = true;
      else if (row.type === 'DOMAIN-KEYWORD' && !isIp && pat && q.includes(pat)) hit = true;
      else if (row.type === 'DOMAIN-GLOB' && !isIp && matchSimpleGlob(q, pat)) hit = true;
      else if (row.type === 'IP-CIDR' && isIpv4 && matchIpv4Cidr(q, pat)) hit = true;
      else if (row.type === 'GEOIP' && isIp && pat === 'private' && ((isIpv4 && isPrivateIpv4(q)) || (isIpv6 && isPrivateIpv6(q)))) hit = true;
      else if (row.type === 'GEOSITE' && !isIp && pat === 'private' && (q === 'localhost' || q.endsWith('.local') || q.endsWith('.lan') || q.endsWith('.internal'))) hit = true;
      else if (row.type === 'GEOSITE' && !isIp && pat === 'cn' && q.endsWith('.cn')) hit = true;
      else if (row.type === 'MATCH') hit = true;

      if (hit) {
        return {
          query: q,
          matched: true,
          action: actionFromTarget(row.target),
          target: row.target,
          rule: row,
          matched_rule: row.raw,
          rule_source: row.source,
          reason: 'rule_match',
        };
      }
    }
    return {
      query: q,
      matched: false,
      action: actionFromTarget(GROUP_FINAL),
      target: GROUP_FINAL,
      rule: null,
      matched_rule: null,
      rule_source: 'default',
      reason: 'fallback',
    };
  }

  function defaultLocalDraft() {
    return {
      kind: 'local',
      enabled: false,
      gateway_mode: 'off',
      route_mode: 'rule',
      listen_port: 7890,
      listen_port_input: '7890',
      system_proxy: false,
      allow_lan: false,
      ipv6_policy: 'prefer_ipv4',
      cn_bypass: true,
      adblock_enabled: true,
      template_preset: DEFAULT_TEMPLATE_PRESET,
      group_selections: {},
      custom_rules: [],
      version: 0,
      dirtyFields: Object.create(null),
      dirtyGroups: Object.create(null),
      dirty: false,
    };
  }

  function recomputeDraftDirty(draft) {
    draft.dirty =
      Object.keys(draft.dirtyFields).length > 0 ||
      Object.keys(draft.dirtyGroups).length > 0;
    return draft.dirty;
  }

  function createTargetDraftStore(onChange) {
    const map = Object.create(null);
    const notify = () => {
      if (typeof onChange === 'function') onChange();
    };
    return {
      get(key) {
        const k = key || 'local';
        if (!map[k]) map[k] = defaultLocalDraft();
        return map[k];
      },
      edit(key, partial) {
        const k = key || 'local';
        const cur = this.get(k);
        const nextVersion = cur.version + 1;
        const dirtyFields = Object.assign(Object.create(null), cur.dirtyFields);
        const dirtyGroups = Object.assign(Object.create(null), cur.dirtyGroups);
        const next = Object.assign({}, cur, {
          version: nextVersion,
          dirtyFields,
          dirtyGroups,
          group_selections: Object.assign({}, cur.group_selections),
          custom_rules: cur.custom_rules.slice(),
        });
        for (const [f, val] of Object.entries(partial || {})) {
          if (f === 'dirty' || f === 'dirtyFields' || f === 'dirtyGroups' || f === 'version' || f === 'kind') continue;
          if (f === 'group_selections' && val && typeof val === 'object') {
            next.group_selections = Object.assign({}, val);
            for (const g of Object.keys(val)) dirtyGroups[g] = nextVersion;
          } else if (f === 'custom_rules' && Array.isArray(val)) {
            next.custom_rules = val.slice();
            dirtyFields.custom_rules = nextVersion;
          } else {
            next[f] = val;
            dirtyFields[f] = nextVersion;
          }
        }
        recomputeDraftDirty(next);
        map[k] = next;
        notify();
        return next;
      },
      patch(key, partial) {
        const k = key || 'local';
        if (partial && partial.dirty === true) {
          return this.edit(k, partial);
        }
        const cur = this.get(k);
        const dirtyFields = Object.assign(Object.create(null), cur.dirtyFields);
        const dirtyGroups = Object.assign(Object.create(null), cur.dirtyGroups);
        if (partial && partial.dirty === false) {
          for (const f of Object.keys(dirtyFields)) delete dirtyFields[f];
          for (const g of Object.keys(dirtyGroups)) delete dirtyGroups[g];
        }
        const next = Object.assign({}, cur, partial, {
          dirtyFields,
          dirtyGroups,
        });
        if (partial && partial.group_selections) {
          next.group_selections = Object.assign({}, partial.group_selections);
        }
        if (partial && Array.isArray(partial.custom_rules)) {
          next.custom_rules = partial.custom_rules.slice();
        }
        recomputeDraftDirty(next);
        map[k] = next;
        notify();
        return next;
      },
      hydrate(key, serverFields, force) {
        const k = key || 'local';
        const cur = this.get(k);
        const dirtyFields = force ? Object.create(null) : Object.assign(Object.create(null), cur.dirtyFields);
        const dirtyGroups = force ? Object.create(null) : Object.assign(Object.create(null), cur.dirtyGroups);
        const next = Object.assign({}, cur, {
          dirtyFields,
          dirtyGroups,
          group_selections: Object.assign({}, cur.group_selections),
          custom_rules: cur.custom_rules.slice(),
        });
        const src = serverFields && typeof serverFields === 'object' ? serverFields : {};
        for (const f of DRAFT_FIELDS) {
          if (!Object.prototype.hasOwnProperty.call(src, f)) continue;
          if (!force && dirtyFields[f]) continue;
          next[f] = Array.isArray(src[f]) ? src[f].slice() : src[f];
        }
        if (src.group_selections && typeof src.group_selections === 'object') {
          const merged = Object.assign({}, src.group_selections);
          if (!force) {
            for (const g of Object.keys(dirtyGroups)) {
              if (Object.prototype.hasOwnProperty.call(cur.group_selections, g)) {
                merged[g] = cur.group_selections[g];
              }
            }
          }
          next.group_selections = merged;
        }
        recomputeDraftDirty(next);
        map[k] = next;
        notify();
        return next;
      },
      setGroupSelection(key, group, member) {
        const k = key || 'local';
        const cur = this.get(k);
        const nextVersion = cur.version + 1;
        const dirtyFields = Object.assign(Object.create(null), cur.dirtyFields);
        const dirtyGroups = Object.assign(Object.create(null), cur.dirtyGroups, { [group]: nextVersion });
        const nextSel = Object.assign({}, cur.group_selections, { [group]: member });
        const next = Object.assign({}, cur, {
          version: nextVersion,
          group_selections: nextSel,
          dirtyFields,
          dirtyGroups,
        });
        recomputeDraftDirty(next);
        map[k] = next;
        notify();
        return next;
      },
      confirmGroupSelection(key, group, confirmedMember, savedVersion) {
        const k = key || 'local';
        const cur = this.get(k);
        if (cur.dirtyGroups[group] && cur.dirtyGroups[group] > savedVersion) {
          return cur;
        }
        const dirtyFields = Object.assign(Object.create(null), cur.dirtyFields);
        const dirtyGroups = Object.assign(Object.create(null), cur.dirtyGroups);
        delete dirtyGroups[group];
        const nextSel = Object.assign({}, cur.group_selections);
        if (confirmedMember) nextSel[group] = confirmedMember;
        const next = Object.assign({}, cur, {
          group_selections: nextSel,
          dirtyFields,
          dirtyGroups,
        });
        recomputeDraftDirty(next);
        map[k] = next;
        notify();
        return next;
      },
      rollbackGroupSelection(key, group, prevMember) {
        const k = key || 'local';
        const cur = this.get(k);
        const dirtyFields = Object.assign(Object.create(null), cur.dirtyFields);
        const dirtyGroups = Object.assign(Object.create(null), cur.dirtyGroups);
        delete dirtyGroups[group];
        const nextSel = Object.assign({}, cur.group_selections);
        if (prevMember) nextSel[group] = prevMember;
        else delete nextSel[group];
        const next = Object.assign({}, cur, {
          group_selections: nextSel,
          dirtyFields,
          dirtyGroups,
        });
        recomputeDraftDirty(next);
        map[k] = next;
        notify();
        return next;
      },
      markSaved(key, savedVersion, fieldSubset) {
        const k = key || 'local';
        const cur = this.get(k);
        const dirtyFields = Object.assign(Object.create(null), cur.dirtyFields);
        const dirtyGroups = Object.assign(Object.create(null), cur.dirtyGroups);
        const allowSet = Array.isArray(fieldSubset) ? new Set(fieldSubset) : null;
        for (const f of Object.keys(dirtyFields)) {
          if ((!allowSet || allowSet.has(f)) && dirtyFields[f] <= savedVersion) {
            delete dirtyFields[f];
          }
        }
        if (!allowSet || allowSet.has('group_selections')) {
          for (const g of Object.keys(dirtyGroups)) {
            if (dirtyGroups[g] <= savedVersion) {
              delete dirtyGroups[g];
            }
          }
        }
        const next = Object.assign({}, cur, { dirtyFields, dirtyGroups });
        recomputeDraftDirty(next);
        map[k] = next;
        notify();
        return next;
      },
      resetAll() {
        for (const k of Object.keys(map)) delete map[k];
        notify();
      },
      keys() {
        return Object.keys(map);
      },
    };
  }

  function isAdminTopology(topology) {
    return Boolean(topology && topology.is_admin === true);
  }

  function formatProtocolLabel(protocol) {
    const raw = String(protocol || '').trim();
    if (!raw) return '';
    const key = raw.toLowerCase().replace(/-/g, '_');
    if (key === 'hysteria2' || key === 'hy2') return 'Hy2';
    if (key === 'vless_reality' || key === 'vless') return 'VLESS-REALITY';
    if (key === 'ss2022' || key === 'shadowsocks2022') return 'SS2022';
    if (key === 'wireguard' || key === 'wg') return 'WG';
    if (key === 'mhvf1' || key === 'mhvf') return 'MHVF';
    return raw;
  }

  function formatRttMs(rttMs) {
    if (rttMs == null || typeof rttMs !== 'number' || !Number.isFinite(rttMs) || rttMs < 0) {
      return '—';
    }
    return String(Math.round(rttMs)) + ' ms';
  }

  function rttTierClass(rttMs) {
    if (rttMs == null || typeof rttMs !== 'number' || !Number.isFinite(rttMs) || rttMs < 0) {
      return 'clash-rtt-none';
    }
    if (rttMs < 120) return 'clash-rtt-good';
    if (rttMs <= 260) return 'clash-rtt-warn';
    return 'clash-rtt-bad';
  }

  function sortTransitChains(chains) {
    if (!Array.isArray(chains) || !chains.length) return [];
    return chains
      .map((chain, idx) => ({ chain, idx }))
      .sort((a, b) => {
        const pa = typeof a.chain.priority === 'number' && Number.isFinite(a.chain.priority)
          ? a.chain.priority
          : Number.MAX_SAFE_INTEGER;
        const pb = typeof b.chain.priority === 'number' && Number.isFinite(b.chain.priority)
          ? b.chain.priority
          : Number.MAX_SAFE_INTEGER;
        return pa !== pb ? pa - pb : a.idx - b.idx;
      })
      .map((item) => item.chain);
  }

  function formatActivePath(pathObj, entries) {
    if (!pathObj) return '—';
    const parts = [];
    const chainName = typeof pathObj.chain_name === 'string' ? pathObj.chain_name.trim() : '';
    if (chainName) parts.push(chainName);

    const hopNames = Array.isArray(pathObj.hop_names)
      ? pathObj.hop_names.map((h) => String(h || '').trim()).filter(Boolean)
      : [];
    const entryId = pathObj.entry_id || pathObj.entry_node_id || null;
    const entryName = typeof pathObj.entry_name === 'string' ? pathObj.entry_name.trim() : '';

    if (hopNames.length > 0) {
      parts.push(t('vpn.stat.viaEntry', { entry: hopNames.join(' → ') }, 'via ' + hopNames.join(' → ')));
    } else if (entryName) {
      parts.push(t('vpn.stat.viaEntry', { entry: entryName }, 'via ' + entryName));
    } else if (entryId) {
      const hit = (entries || []).find((e) => e.node_id === entryId);
      const name = hit ? hit.name : entryId;
      parts.push(t('vpn.stat.viaEntry', { entry: name }, 'via ' + name));
    } else {
      parts.push(t('vpn.stat.direct', null, 'Direct'));
    }

    const proto = formatProtocolLabel(pathObj.transport || pathObj.protocol);
    if (proto) parts.push(proto);

    parts.push(formatRttMs(pathObj.rtt_ms));
    return parts.join(' · ');
  }

  function parseListenPort(listenAddr) {
    if (typeof listenAddr !== 'string') return 7890;
    const m = /:(\d+)$/.exec(listenAddr.trim());
    if (!m) return 7890;
    const p = parseStrictPort(m[1]);
    return p !== null ? p : 7890;
  }

  function formatTrafficBytes(bytes) {
    const v = Number(bytes || 0);
    if (!Number.isFinite(v) || v <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let val = v;
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx += 1;
    }
    return (idx === 0 ? String(Math.round(val)) : val.toFixed(1)) + ' ' + units[idx];
  }

  function formatMultiplierBadge(mult) {
    if (mult == null || !Number.isFinite(Number(mult))) return null;
    const n = Number(mult);
    if (Math.abs(n - 1.0) < 0.005) return null;
    return n.toFixed(1) + 'x';
  }

  function msToDateInput(ms) {
    if (!ms || Number(ms) <= 0) return '';
    try {
      return new Date(Number(ms)).toISOString().slice(0, 10);
    } catch (_) {
      return '';
    }
  }

  function dateInputToMs(raw) {
    const trimmed = String(raw || '').trim();
    if (!trimmed) return null;
    const ms = Date.parse(trimmed + 'T23:59:59Z');
    return Number.isFinite(ms) && ms > 0 ? ms : null;
  }

  function positiveIntOrNull(raw) {
    if (raw === '' || raw === null || raw === undefined) return null;
    const n = Math.floor(Number(raw));
    return Number.isFinite(n) && n > 0 ? n : null;
  }

  function defaultTransitFormDraft() {
    return {
      target_exit_node_id: '',
      target_user_id: '',
      mode: 'auto',
      pinned_entry_node_ids: [],
      protocol_order: [],
      forbid_direct_udp: false,
    };
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      POLL_MS,
      BYTES_PER_GB,
      DEFAULT_TEMPLATE_PRESET,
      NONE_TEMPLATE_PRESET,
      BUILTIN_NONE_TEMPLATE,
      VPN_PROTOCOLS,
      REGION_PRESETS,
      GROUP_NODE_SELECT,
      GROUP_AUTO_SELECT,
      GROUP_FAILOVER,
      GROUP_LOAD_BALANCE,
      GROUP_DOMESTIC,
      GROUP_ADBLOCK,
      GROUP_FINAL,
      GROUP_SHARED_AUTH,
      normalizeTemplatePreset,
      normalizeIpv6Policy,
      normalizeGatewayMode,
      parseStrictPort,
      regionLabelForCode,
      extractLocalGroupSelections,
      deriveFallbackTopologyFromStatus,
      buildVisibleTemplateGroups,
      filterVisibleGroups,
      parseVpnRuleLine,
      validateCustomRuleLine,
      resolveTemplateRulesForDisplay,
      evaluateVpnRuleMatch,
      createTargetDraftStore,
      isAdminTopology,
      formatProtocolLabel,
      formatRttMs,
      sortTransitChains,
      formatActivePath,
      parseListenPort,
      formatTrafficBytes,
      formatMultiplierBadge,
    };
  }

  if (typeof document === 'undefined' || !root || !root.MeshHarbor) {
    return;
  }

  const R = root.MeshHarbor;
  const { $, invoke, show, hide, on, get, navigate, currentView, fmtBytes, formatGuiError } = R;

  const drafts = createTargetDraftStore(() => syncVpnDraftLease());

  function isTransitDraftDirty(tf) {
    if (!tf) return false;
    return (
      Boolean(tf.target_exit_node_id) ||
      Boolean(tf.target_user_id) ||
      (tf.mode && tf.mode !== 'auto') ||
      (Array.isArray(tf.pinned_entry_node_ids) && tf.pinned_entry_node_ids.length > 0) ||
      (Array.isArray(tf.protocol_order) && tf.protocol_order.length > 0) ||
      Boolean(tf.forbid_direct_udp)
    );
  }

  function hasDirtyVpnDrafts() {
    if (typeof st === 'undefined') return false;
    if (st.saving) return true;
    const local = drafts.get('local');
    if (local && local.dirty) return true;
    if (isTransitDraftDirty(st.transitFormDraft)) return true;
    for (const nd of Object.values(st.adminNodeDrafts || {})) {
      if (nd && nd.dirty) return true;
    }
    for (const gd of Object.values(st.adminGrantDrafts || {})) {
      if (gd && gd.dirty) return true;
    }
    return false;
  }

  // P0-1: independently owned dirty-form eviction lease for VPN drafts.
  function syncVpnDraftLease() {
    if (R && typeof R.setLifecycleLease === 'function') {
      R.setLifecycleLease('vpn_draft_dirty', hasDirtyVpnDrafts());
    }
  }

  const st = {
    tab: 'home',
    adminSubTab: 'nodes',
    groupSearch: '',
    groupSort: 'default',
    expandedGroups: { [GROUP_NODE_SELECT]: true },
    ruleSearch: '',
    ruleTestQuery: '',
    ruleTestResult: null,
    ruleTestLoading: false,
    ruleEvalSeq: 0,
    ruleEvalTimer: null,
    topology: null,
    localStatus: null,
    hasStatus: false,
    hasTopology: false,
    initialLoadSettled: false,
    hydrating: false,
    statusUpdatedAt: 0,
    topologyUpdatedAt: 0,
    lastNonOffGatewayMode: 'proxy',
    templates: [],
    templatesById: Object.assign(Object.create(null), { [NONE_TEMPLATE_PRESET]: BUILTIN_NONE_TEMPLATE }),
    templateInFlight: Object.create(null),
    templateSyncSeq: 0,
    templateSwitchSeq: 0,
    probes: [],
    probeUpdatedAt: 0,
    adminNodes: [],
    adminGrants: [],
    adminTransit: [],
    adminNodeDrafts: Object.create(null),
    adminGrantDrafts: Object.create(null),
    transitFormDraft: defaultTransitFormDraft(),
    adminFetchSeq: 0,
    adminLoaded: false,
    wasAdmin: false,
    groupSelectSeq: Object.create(null),
    groupSelectPending: Object.create(null),
    groupSelectBusy: Object.create(null),
    groupSelectRollback: Object.create(null),
    timer: null,
    pollSeq: 0,
    saving: false,
    probing: false,
    statusLoadError: null,
    topologyLoadError: null,
    actionError: null,
    runtimeError: null,
    error: null,
    notice: null,
    lastAccessReady: false,
  };

  function currentAuthEpoch() {
    return get ? get('authEpoch') : 0;
  }

  function isPersonalReady() {
    if (typeof R.appMode === 'function') {
      const m = R.appMode();
      if (m === 'signedIn') return true;
      if (m === 'guest' || m === 'idle' || m === 'reauthRequired') return false;
    }
    if (typeof R.isPersonalSignedIn === 'function') return Boolean(R.isPersonalSignedIn());
    const s = get ? get('status') : null;
    return Boolean(s && s.enrolled && s.personal_enrolled !== false);
  }

  function isAccessBlocked() {
    if (typeof R.isInvitedOnly === 'function' && R.isInvitedOnly()) return true;
    if (typeof R.appMode === 'function') {
      const m = R.appMode();
      return m === 'guest' || m === 'idle' || m === 'reauthRequired';
    }
    return false;
  }

  function isSessionStillValid(epoch) {
    return isPersonalReady() && currentAuthEpoch() === epoch;
  }

  function isUnsupportedRuntime() {
    return Boolean(
      st.localStatus &&
      String(st.localStatus.apply_state || '').toLowerCase() === 'unsupported',
    );
  }

  function isHydratedForSave() {
    return st.initialLoadSettled && (st.hasStatus || st.hasTopology);
  }

  function parseErr(err) {
    if (formatGuiError) return formatGuiError(err);
    return err instanceof Error
      ? err.message
      : String(err || t('vpn.err.unknown', null, 'Unknown error'));
  }

  function clearPollTimer() {
    if (st.timer !== null) {
      clearTimeout(st.timer);
      st.timer = null;
    }
  }

  function clearRuleEvalTimer() {
    if (st.ruleEvalTimer !== null) {
      clearTimeout(st.ruleEvalTimer);
      st.ruleEvalTimer = null;
    }
  }

  function scheduleNextPoll() {
    clearPollTimer();
    if (currentView() !== 'vpn' || document.hidden || !isPersonalReady()) return;
    const epoch = currentAuthEpoch();
    st.timer = setTimeout(() => {
      st.timer = null;
      if (currentView() !== 'vpn' || document.hidden || !isSessionStillValid(epoch)) return;
      void refreshLive(false);
    }, POLL_MS);
  }

  function updateRuntimeErrorFromStatus() {
    const ls = st.localStatus;
    if (!ls) {
      st.runtimeError = null;
      return;
    }
    const stateStr = String(ls.apply_state || '').toLowerCase();
    if (stateStr === 'unsupported') {
      st.runtimeError = ls.last_error || ls.apply_error || t('vpn.err.unsupported', null, 'Smart Mesh VPN is not supported by this daemon build.');
    } else if (stateStr === 'failed' || ls.apply_error) {
      st.runtimeError = ls.apply_error || ls.last_error || t('vpn.state.failed', null, 'Failed');
    } else if (ls.last_error) {
      st.runtimeError = ls.last_error;
    } else {
      st.runtimeError = null;
    }
  }

  function renderErrorBanner() {
    let msg = st.actionError || st.runtimeError || st.statusLoadError || null;
    if (!msg && st.topologyLoadError && !(st.localStatus && st.localStatus.topology_loaded)) {
      msg = st.topologyLoadError;
    }
    st.error = msg;
    const box = $('vpn-error');
    const txt = $('vpn-error-msg');
    if (txt) txt.textContent = st.error || '';
    if (box) box.hidden = !st.error;
  }

  function setActionError(msg) {
    st.actionError = msg || null;
    renderErrorBanner();
  }

  function setNotice(msg) {
    st.notice = msg || null;
    const box = $('vpn-notice');
    const txt = $('vpn-notice-msg');
    if (txt) txt.textContent = st.notice || '';
    if (box) box.hidden = !st.notice;
  }

  function activeTemplatePayload() {
    const draft = drafts.get('local');
    const norm = normalizeTemplatePreset(draft.template_preset);
    if (norm === NONE_TEMPLATE_PRESET) return BUILTIN_NONE_TEMPLATE;
    return st.templatesById[norm] || null;
  }

  function expectedTemplateSha(templateId) {
    const norm = normalizeTemplatePreset(templateId);
    if (norm === NONE_TEMPLATE_PRESET) return BUILTIN_NONE_TEMPLATE.sha256;
    const cat = (st.templates || []).find((x) => x && normalizeTemplatePreset(x.id) === norm);
    if (cat && cat.sha256) return String(cat.sha256);
    if (st.topology && st.topology.template_sha256) {
      const topoPreset = normalizeTemplatePreset(
        (st.topology.profile && st.topology.profile.template_preset) || DEFAULT_TEMPLATE_PRESET,
      );
      if (topoPreset === norm) return String(st.topology.template_sha256);
    }
    return '';
  }

  function deriveStatusDraftFields(ls, prof) {
    const fields = {};
    if (ls) {
      const rawMode = normalizeGatewayMode(ls.gateway_mode);
      if (rawMode === 'proxy' || rawMode === 'tun') {
        st.lastNonOffGatewayMode = rawMode;
      }
      const mode = rawMode !== 'off' ? rawMode : (ls.running ? (st.lastNonOffGatewayMode || 'proxy') : 'off');
      const enabled = Boolean(ls.running) && mode !== 'off';
      const port = ls.listen_addr ? parseListenPort(ls.listen_addr) : null;
      fields.enabled = enabled;
      fields.gateway_mode = mode;
      if (port !== null) {
        fields.listen_port = port;
        fields.listen_port_input = String(port);
      }
      fields.system_proxy = mode === 'tun' ? false : Boolean(ls.system_proxy_enabled);
      fields.allow_lan = Boolean(ls.allow_lan);
    }
    if (prof || ls) {
      fields.route_mode = (ls && ls.route_mode) || (prof && prof.route_mode) || 'rule';
      fields.ipv6_policy = normalizeIpv6Policy(
        (ls && ls.ipv6_policy) || (prof && prof.ipv6_policy) || 'prefer_ipv4',
      );
      fields.cn_bypass = ls && typeof ls.cn_bypass === 'boolean'
        ? ls.cn_bypass
        : (prof ? prof.cn_bypass !== false : true);
      fields.adblock_enabled = ls && typeof ls.adblock_enabled === 'boolean'
        ? ls.adblock_enabled
        : (prof ? Boolean(prof.adblock_enabled) : true);
      fields.template_preset = normalizeTemplatePreset(
        (ls && ls.template_preset) || (prof && prof.template_preset) || DEFAULT_TEMPLATE_PRESET,
      );
      const profSel = (prof && prof.group_selections && typeof prof.group_selections === 'object')
        ? prof.group_selections
        : {};
      const localSel = ls ? extractLocalGroupSelections(ls) : {};
      // Live daemon selections take precedence over stale cloud defaults for compiled groups.
      fields.group_selections = Object.assign({}, profSel, localSel);
      fields.custom_rules = (ls && Array.isArray(ls.custom_rules) && ls.custom_rules.length > 0)
        ? ls.custom_rules.slice()
        : ((prof && Array.isArray(prof.custom_rules))
          ? prof.custom_rules.slice()
          : (ls && Array.isArray(ls.custom_rules) ? ls.custom_rules.slice() : []));
    }
    return fields;
  }

  function hydrateLocalDraft(force) {
    const ls = st.localStatus;
    const prof = st.topology && st.topology.profile ? st.topology.profile : null;
    if (!ls && !prof) return;
    const serverFields = deriveStatusDraftFields(ls, prof);
    drafts.hydrate('local', serverFields, Boolean(force));
  }

  function reconcileFromReturnedStatus(status, savedVersion) {
    if (!status || typeof status !== 'object') return;
    st.localStatus = status;
    st.hasStatus = true;
    st.statusUpdatedAt = Date.now();
    updateRuntimeErrorFromStatus();
    const rawMode = normalizeGatewayMode(status.gateway_mode);
    if (rawMode === 'proxy' || rawMode === 'tun') {
      st.lastNonOffGatewayMode = rawMode;
    }
    const mode = rawMode !== 'off' ? rawMode : (status.running ? (st.lastNonOffGatewayMode || 'proxy') : 'off');
    const port = status.listen_addr ? parseListenPort(status.listen_addr) : null;
    const fields = {
      enabled: Boolean(status.running) && mode !== 'off',
      gateway_mode: mode,
      system_proxy: mode === 'tun' ? false : Boolean(status.system_proxy_enabled),
      allow_lan: Boolean(status.allow_lan),
    };
    if (port !== null) {
      fields.listen_port = port;
      fields.listen_port_input = String(port);
    }
    if (status.route_mode) fields.route_mode = status.route_mode;
    if (status.ipv6_policy) fields.ipv6_policy = normalizeIpv6Policy(status.ipv6_policy);
    if (typeof status.cn_bypass === 'boolean') fields.cn_bypass = status.cn_bypass;
    if (typeof status.adblock_enabled === 'boolean') fields.adblock_enabled = status.adblock_enabled;
    if (status.template_preset) fields.template_preset = normalizeTemplatePreset(status.template_preset);
    const localSel = extractLocalGroupSelections(status);
    if (Object.keys(localSel).length > 0) {
      fields.group_selections = Object.assign({}, drafts.get('local').group_selections, localSel);
    }
    // Only merge into fields that were not re-edited after savedVersion.
    const cur = drafts.get('local');
    const filtered = {};
    for (const [k, v] of Object.entries(fields)) {
      if (k === 'group_selections') {
        const merged = Object.assign({}, v);
        for (const g of Object.keys(cur.dirtyGroups)) {
          if (cur.dirtyGroups[g] > savedVersion) {
            merged[g] = cur.group_selections[g];
          }
        }
        filtered.group_selections = merged;
      } else if (!cur.dirtyFields[k] || cur.dirtyFields[k] <= savedVersion) {
        filtered[k] = v;
      }
    }
    drafts.patch('local', filtered);
  }

  function renderAdminTabVisibility() {
    const admin = isAdminTopology(st.topology);
    const sec = $('vpn-settings-admin-section');
    if (sec) sec.hidden = !admin;
    document.querySelectorAll('[data-vpn-admin-tab="1"]').forEach((btn) => {
      btn.hidden = !admin;
    });
  }

  function isValidTemplatePayload(tpl) {
    return Boolean(
      tpl &&
      typeof tpl === 'object' &&
      typeof tpl.id === 'string' &&
      tpl.id &&
      typeof tpl.sha256 === 'string' &&
      Array.isArray(tpl.groups),
    );
  }

  function renderSaveButtonState() {
    const locked = !isHydratedForSave() || isUnsupportedRuntime();
    const saveBtn = $('vpn-btn-save');
    if (saveBtn) {
      saveBtn.disabled = st.saving || locked;
    }
    const probeBtn = $('vpn-btn-probe');
    if (probeBtn) {
      probeBtn.disabled = st.probing || locked;
    }
    const addRuleBtn = $('vpn-rule-add');
    if (addRuleBtn) {
      addRuleBtn.disabled = locked;
    }
  }

  function renderConvergenceChip() {
    const chip = $('vpn-convergence-chip');
    if (!chip) return;
    if (!st.initialLoadSettled && st.hydrating) {
      chip.hidden = false;
      chip.className = 'chip chip-muted';
      chip.textContent = t('vpn.state.loading', null, 'Loading…');
      return;
    }
    const ls = st.localStatus;
    if (!ls) {
      chip.hidden = true;
      return;
    }
    chip.hidden = false;
    const lState = String(ls.apply_state || (ls.running ? 'applied' : 'saved')).toLowerCase();
    const draft = drafts.get('local');
    if (lState === 'unsupported') {
      chip.className = 'chip chip-warn';
      chip.textContent = t('vpn.state.unsupported', null, 'Unsupported');
    } else if (lState === 'failed' || ls.apply_error) {
      chip.className = 'chip chip-warn';
      chip.textContent = t('vpn.state.failed', null, 'Failed');
    } else if (lState === 'pending' || draft.dirty) {
      chip.className = 'chip chip-warn';
      chip.textContent = t('vpn.state.pending', null, 'Pending');
    } else if (ls.running || lState === 'applied') {
      chip.className = 'chip chip-ok';
      chip.textContent = t('vpn.state.applied', null, 'Applied');
    } else {
      chip.className = 'chip chip-muted';
      chip.textContent = t('vpn.state.saved', null, 'Saved');
    }
  }

  function renderHeaderChrome() {
    renderAdminTabVisibility();
    renderConvergenceChip();
    renderSaveButtonState();
    renderErrorBanner();
  }

  function renderQuotaBar() {
    const bar = $('vpn-quota-bar');
    const textEl = $('vpn-quota-text');
    const badgesEl = $('vpn-quota-badges');
    const multEl = $('vpn-quota-multipliers');
    const progEl = $('vpn-quota-progress');
    const fillEl = $('vpn-quota-fill');
    if (!bar) return;

    const topo = st.topology;
    if (!topo) {
      bar.hidden = true;
      return;
    }
    bar.hidden = false;

    const u = topo.usage || null;
    if (textEl) {
      if (topo.is_admin && (!u || (!u.traffic_quota_bytes && !u.speed_limit_mbps && !u.device_limit))) {
        textEl.textContent = t('vpn.quota.unlimitedAdmin', null, 'Unlimited speed · Unlimited traffic (Admin)');
      } else if (!u) {
        textEl.textContent = t('vpn.quota.unlimited', null, 'Unlimited speed · Unlimited traffic');
      } else {
        const parts = [];
        if (u.traffic_quota_bytes && u.traffic_quota_bytes > 0) {
          parts.push(
            t(
              'vpn.quota.usedOf',
              { used: formatTrafficBytes(u.traffic_used_bytes), quota: formatTrafficBytes(u.traffic_quota_bytes) },
              'Used ' + formatTrafficBytes(u.traffic_used_bytes) + ' / ' + formatTrafficBytes(u.traffic_quota_bytes),
            ),
          );
        } else {
          parts.push(
            t(
              'vpn.quota.usedUnlimited',
              { used: formatTrafficBytes(u.traffic_used_bytes) },
              'Used ' + formatTrafficBytes(u.traffic_used_bytes) + ' (Unlimited)',
            ),
          );
        }
        if (u.speed_limit_mbps && u.speed_limit_mbps > 0) {
          parts.push(t('vpn.quota.speedLimit', { mbps: u.speed_limit_mbps }, 'Speed ' + u.speed_limit_mbps + ' Mbps'));
        } else {
          parts.push(t('vpn.quota.speedUnlimited', null, 'Unlimited speed'));
        }
        if (u.device_limit && u.device_limit > 0) {
          parts.push(
            t(
              'vpn.quota.devicesOf',
              { active: u.active_devices || 0, limit: u.device_limit },
              'Devices ' + (u.active_devices || 0) + '/' + u.device_limit,
            ),
          );
        } else {
          parts.push(t('vpn.quota.devicesActive', { active: u.active_devices || 0 }, 'Devices ' + (u.active_devices || 0)));
        }
        if (u.traffic_reset_day >= 1 && u.traffic_reset_day <= 28) {
          parts.push(t('vpn.quota.resetDay', { day: u.traffic_reset_day }, 'Resets day ' + u.traffic_reset_day));
        }
        textEl.textContent = parts.join(' · ');
      }
    }

    if (badgesEl) {
      badgesEl.replaceChildren();
      if (u && u.suspended) {
        const c = document.createElement('span');
        c.className = 'chip chip-warn';
        c.textContent = t('vpn.quota.suspended', null, 'Suspended');
        badgesEl.appendChild(c);
      }
      if (u && u.quota_exceeded) {
        const c = document.createElement('span');
        c.className = 'chip chip-warn';
        c.textContent = t('vpn.quota.exceeded', null, 'Quota exceeded');
        badgesEl.appendChild(c);
      }
      if (u && u.expires_at_ms && u.expires_at_ms > 0) {
        const c = document.createElement('span');
        c.className = 'chip chip-muted mono';
        c.textContent = t('vpn.quota.expires', { date: msToDateInput(u.expires_at_ms) }, 'Expires ' + msToDateInput(u.expires_at_ms));
        badgesEl.appendChild(c);
      }
    }

    if (multEl) {
      multEl.replaceChildren();
      const seen = new Set();
      const nodes = [].concat(topo.exits || [], topo.entries || []);
      for (const n of nodes) {
        if (!n || seen.has(n.node_id)) continue;
        seen.add(n.node_id);
        const badge = formatMultiplierBadge(n.traffic_multiplier);
        if (!badge) continue;
        const c = document.createElement('span');
        c.className = 'chip chip-warn mono';
        c.textContent = n.name + ' · ' + badge;
        multEl.appendChild(c);
      }
    }

    if (progEl && fillEl) {
      if (u && u.traffic_quota_bytes && u.traffic_quota_bytes > 0) {
        const pct = Math.min(100, Math.round(((u.traffic_used_bytes || 0) / u.traffic_quota_bytes) * 100));
        progEl.hidden = false;
        if (fillEl.style) fillEl.style.width = pct + '%';
        fillEl.className = 'vpn-quota-fill' + (u.quota_exceeded || u.suspended ? ' is-err' : (pct >= 85 ? ' is-warn' : ''));
      } else {
        progEl.hidden = true;
      }
    }
  }

  function renderSummaryAndHomeTemplate() {
    const exitEl = $('vpn-stat-exit');
    const pathEl = $('vpn-stat-path');
    const trafficEl = $('vpn-stat-traffic');
    const flowsEl = $('vpn-stat-flows');
    const entries = (st.topology && st.topology.entries) || [];
    const ls = st.localStatus;

    const firstPath = ls && Array.isArray(ls.active_paths) && ls.active_paths[0]
      ? ls.active_paths[0]
      : (ls && ls.active_path ? ls.active_path : null);
    if (exitEl) exitEl.textContent = firstPath ? (firstPath.target || firstPath.exit_id || firstPath.exit_node_id || '—') : '—';
    if (pathEl) {
      const formatted = formatActivePath(firstPath, entries);
      pathEl.textContent = formatted;
      pathEl.title = formatted;
    }
    if (trafficEl) {
      trafficEl.textContent = ls && fmtBytes
        ? fmtBytes(ls.bytes_tx) + ' / ' + fmtBytes(ls.bytes_rx)
        : '—';
    }
    if (flowsEl) {
      flowsEl.textContent = ls
        ? t('vpn.stat.flowsFmt', { tcp: ls.active_flows_tcp || 0, udp: ls.active_flows_udp || 0 }, 'TCP ' + (ls.active_flows_tcp || 0) + ' · UDP ' + (ls.active_flows_udp || 0))
        : '—';
    }

    const draft = drafts.get('local');
    const norm = normalizeTemplatePreset(draft.template_preset);
    const tpl = activeTemplatePayload();
    const summaryMeta = st.templates.find((x) => x && normalizeTemplatePreset(x.id) === norm);
    const tplNameEl = $('vpn-home-tpl-name');
    const tplShaEl = $('vpn-home-tpl-sha');
    const tplDescEl = $('vpn-home-tpl-desc');
    const tplStatsEl = $('vpn-home-tpl-stats');

    if (tplNameEl) {
      tplNameEl.textContent = norm === NONE_TEMPLATE_PRESET
        ? t('vpn.preset.none', null, 'No Groups')
        : ((summaryMeta && summaryMeta.name) || (tpl && tpl.name) || t('vpn.preset.xboard', null, 'XBoard Full Groups'));
    }
    const sha = (tpl && tpl.sha256) || (summaryMeta && summaryMeta.sha256) || (ls && ls.template_sha256) || '';
    if (tplShaEl) {
      const cleanSha = sha && sha !== 'builtin-none' ? sha.slice(0, 8) : '';
      tplShaEl.hidden = !cleanSha;
      tplShaEl.textContent = cleanSha ? '#' + cleanSha : '';
    }
    if (tplDescEl) {
      tplDescEl.textContent = norm === NONE_TEMPLATE_PRESET
        ? t('vpn.preset.noneDesc', null, BUILTIN_NONE_TEMPLATE.description)
        : ((summaryMeta && summaryMeta.description) || (tpl && tpl.description) || '');
    }
    if (tplStatsEl) {
      const gCount = (tpl && tpl.groups ? tpl.groups.length : 0) || (summaryMeta ? summaryMeta.group_count : 0);
      const rCount = (tpl && tpl.rules ? tpl.rules.length : 0) || (summaryMeta ? summaryMeta.rule_count : 0);
      tplStatsEl.textContent = t('vpn.templates.stats', { groups: gCount, rules: rCount }, gCount + ' groups · ' + rCount + ' rules');
    }
    const locked = !isHydratedForSave() || isUnsupportedRuntime();
    document.querySelectorAll('#vpn-home-preset .vpn-seg-btn').forEach((btn) => {
      const active = btn.dataset.vpnPreset === norm;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
      btn.disabled = locked;
    });
  }

  function renderControls() {
    const draft = drafts.get('local');
    const locked = !isHydratedForSave() || isUnsupportedRuntime();
    const isTun = (draft.gateway_mode || 'off') === 'tun';

    const enabledEl = $('vpn-enabled');
    if (enabledEl) {
      enabledEl.checked = Boolean(draft.enabled);
      enabledEl.disabled = locked;
    }

    document.querySelectorAll('#vpn-route-mode .vpn-seg-btn').forEach((btn) => {
      const active = btn.dataset.vpnRouteMode === (draft.route_mode || 'rule');
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
      btn.disabled = locked;
    });

    document.querySelectorAll('#vpn-local-mode .vpn-seg-btn').forEach((btn) => {
      const active = btn.dataset.vpnLocalMode === (draft.gateway_mode || 'off');
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
      btn.disabled = locked;
    });

    const portEl = $('vpn-listen-port');
    if (portEl) {
      const activeEl = typeof document !== 'undefined' ? document.activeElement : null;
      if (activeEl !== portEl) {
        portEl.value = draft.listen_port_input != null ? String(draft.listen_port_input) : String(draft.listen_port || 7890);
      }
      portEl.disabled = locked;
    }

    const ipv6El = $('vpn-ipv6-policy');
    if (ipv6El) {
      ipv6El.value = normalizeIpv6Policy(draft.ipv6_policy || 'prefer_ipv4');
      ipv6El.disabled = locked;
    }

    const sysEl = $('vpn-system-proxy');
    if (sysEl) {
      sysEl.checked = isTun ? false : Boolean(draft.system_proxy);
      sysEl.disabled = locked || isTun;
    }
    const sysQuickEl = $('vpn-system-proxy-quick');
    if (sysQuickEl) {
      sysQuickEl.checked = isTun ? false : Boolean(draft.system_proxy);
      sysQuickEl.disabled = locked || isTun;
    }

    const lanEl = $('vpn-allow-lan');
    if (lanEl) {
      lanEl.checked = Boolean(draft.allow_lan);
      lanEl.disabled = locked;
    }
    const cnEl = $('vpn-cn-bypass');
    if (cnEl) {
      cnEl.checked = draft.cn_bypass !== false;
      cnEl.disabled = locked;
    }
    const adEl = $('vpn-adblock');
    if (adEl) {
      adEl.checked = Boolean(draft.adblock_enabled);
      adEl.disabled = locked;
    }
  }

  function buildLatencyMap() {
    const map = Object.create(null);
    const applyProbes = () => {
      for (const item of st.probes || []) {
        if (item && item.ok && typeof item.rtt_ms === 'number' && Number.isFinite(item.rtt_ms)) {
          const nm = item.target || item.target_id;
          if (nm) {
            map[nm] = item.rtt_ms;
            map['📍 ' + nm] = item.rtt_ms;
          }
        }
      }
    };
    const applyStatusRtt = () => {
      const localMap = extractLocalMemberLatencies(st.localStatus);
      for (const [k, v] of Object.entries(localMap)) map[k] = v;
      const paths = (st.localStatus && Array.isArray(st.localStatus.active_paths)) ? st.localStatus.active_paths : [];
      for (const p of paths) {
        if (p && typeof p.rtt_ms === 'number' && Number.isFinite(p.rtt_ms) && p.target) {
          map[p.target] = p.rtt_ms;
          map['📍 ' + p.target] = p.rtt_ms;
        }
      }
    };
    // Reconcile timestamped probe samples vs fresher daemon status RTT.
    if (st.statusUpdatedAt > st.probeUpdatedAt) {
      applyProbes();
      applyStatusRtt();
    } else {
      applyStatusRtt();
      applyProbes();
    }
    return map;
  }

  function renderProbeResults() {
    const strip = $('vpn-probe-results');
    if (!strip) return;
    const samples = st.probes;
    if (!Array.isArray(samples) || !samples.length) {
      strip.hidden = true;
      strip.replaceChildren();
      return;
    }
    strip.hidden = false;
    strip.replaceChildren();
    for (const item of samples) {
      const chip = document.createElement('span');
      chip.className = 'chip mono ' + (item.ok ? 'chip-ok' : 'chip-warn');
      const name = item.target || item.target_id || '—';
      if (item.ok) {
        chip.textContent = item.rtt_ms != null && typeof item.rtt_ms === 'number' && Number.isFinite(item.rtt_ms) && item.rtt_ms >= 0
          ? t('vpn.probe.ok', { target: name, ms: Math.round(item.rtt_ms) }, name + ': ' + Math.round(item.rtt_ms) + ' ms')
          : t('vpn.probe.unmeasured', { target: name }, name + ': —');
      } else {
        chip.textContent = t('vpn.probe.err', { target: name, err: item.error || t('vpn.state.failed', null, 'Failed') }, name + ': ' + (item.error || 'Failed'));
      }
      strip.appendChild(chip);
    }
  }

  function kindLabel(kind) {
    if (kind === 'url_test') return t('vpn.kind.urlTest', null, 'Auto');
    if (kind === 'fallback') return t('vpn.kind.fallback', null, 'Fallback');
    if (kind === 'load_balance') return t('vpn.kind.loadBalance', null, 'Balance');
    return t('vpn.kind.select', null, 'Select');
  }

  function optionKindLabel(opt, regionNames) {
    if (opt === 'DIRECT') return t('vpn.optKind.direct', null, 'Direct');
    if (opt === 'REJECT') return t('vpn.optKind.reject', null, 'Reject');
    if (opt === GROUP_AUTO_SELECT) return t('vpn.kind.urlTest', null, 'Auto');
    if (opt === GROUP_FAILOVER) return t('vpn.kind.fallback', null, 'Fallback');
    if (opt === GROUP_LOAD_BALANCE) return t('vpn.kind.loadBalance', null, 'Balance');
    if (opt === GROUP_NODE_SELECT) return t('vpn.kind.select', null, 'Select');
    if (regionNames.has(opt)) return t('vpn.cat.region', null, 'Region');
    if (opt.startsWith('📍 ')) return t('vpn.optKind.exit', null, 'Exit Node');
    return t('vpn.optKind.policy', null, 'Policy');
  }

  async function drainGroupSelect(group, epoch) {
    if (st.groupSelectBusy[group]) return;
    st.groupSelectBusy[group] = true;
    try {
      while (st.groupSelectPending[group]) {
        const job = st.groupSelectPending[group];
        st.groupSelectPending[group] = null;
        st.pollSeq += 1;
        clearPollTimer();
        try {
          const nextStatus = await invoke('cmd_vpn_select_group', { group, member: job.member });
          if (!isSessionStillValid(epoch)) return;
          if (st.groupSelectSeq[group] !== job.seq) continue;
          st.localStatus = nextStatus;
          st.hasStatus = true;
          st.statusUpdatedAt = Date.now();
          updateRuntimeErrorFromStatus();
          delete st.groupSelectRollback[group];
          const confirmed = extractLocalGroupSelections(nextStatus)[group];
          drafts.confirmGroupSelection('local', group, confirmed || job.member, job.version);
          setActionError(null);
          renderActiveTab();
        } catch (err) {
          if (!isSessionStillValid(epoch)) return;
          if (st.groupSelectPending[group]) continue;
          const prev = st.groupSelectRollback[group];
          delete st.groupSelectRollback[group];
          drafts.rollbackGroupSelection('local', group, prev);
          setActionError(
            t('vpn.err.selectGroup', { group, err: parseErr(err) }, 'Failed to switch ' + group + ': ' + parseErr(err)),
          );
          renderActiveTab();
        }
      }
    } finally {
      st.groupSelectBusy[group] = false;
      if (isSessionStillValid(epoch)) scheduleNextPoll();
    }
  }

  function handleGroupMemberClick(groupName, opt, currentSelected) {
    if (!isHydratedForSave() || isUnsupportedRuntime()) return;
    const epoch = currentAuthEpoch();
    if (!Object.prototype.hasOwnProperty.call(st.groupSelectRollback, groupName)) {
      st.groupSelectRollback[groupName] = currentSelected;
    }
    st.pollSeq += 1;
    const reqSeq = (st.groupSelectSeq[groupName] || 0) + 1;
    st.groupSelectSeq[groupName] = reqSeq;

    const updated = drafts.setGroupSelection('local', groupName, opt);
    renderGroupsGrid();
    renderHeaderChrome();

    if (st.localStatus && st.localStatus.running) {
      st.groupSelectPending[groupName] = { member: opt, seq: reqSeq, version: updated.version };
      void drainGroupSelect(groupName, epoch);
    } else {
      delete st.groupSelectRollback[groupName];
    }
  }

  function renderGroupsGrid() {
    const draft = drafts.get('local');
    const grid = $('vpn-groups-grid');
    const sub = $('vpn-groups-sub');
    if (!grid) return;

    const norm = normalizeTemplatePreset(draft.template_preset);
    const locked = !isHydratedForSave() || isUnsupportedRuntime();
    document.querySelectorAll('#vpn-preset .vpn-seg-btn').forEach((btn) => {
      const active = btn.dataset.vpnPreset === norm;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
      btn.disabled = locked;
    });
    document.querySelectorAll('#vpn-group-sort .vpn-seg-btn').forEach((btn) => {
      const active = btn.dataset.vpnSort === st.groupSort;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });

    const tpl = activeTemplatePayload();
    const allGroups = buildVisibleTemplateGroups(
      st.topology,
      tpl || norm,
      draft.group_selections || {},
      st.localStatus,
    );
    if (sub) {
      sub.textContent = t(
        'vpn.groups.sub',
        { count: allGroups.length },
        allGroups.length + ' policy groups scoped strictly to your authorized Exits & Regions.',
      );
    }

    const regionNames = new Set(allGroups.filter((g) => g.category === 'region').map((g) => g.name));
    const latMap = buildLatencyMap();
    const visible = filterVisibleGroups(allGroups, st.groupSearch);

    const expandAllBtn = $('vpn-btn-expand-all');
    const allOpen = visible.length > 0 && visible.every((g) => st.expandedGroups[g.name] === true);
    if (expandAllBtn) {
      expandAllBtn.disabled = visible.length === 0;
      expandAllBtn.textContent = allOpen
        ? t('vpn.groups.collapseAll', null, 'Collapse All')
        : t('vpn.groups.expandAll', null, 'Expand All');
    }

    grid.replaceChildren();
    if (!visible.length) {
      const empty = document.createElement('p');
      empty.className = 'muted small';
      const trimmedSearch = (st.groupSearch || '').trim();
      empty.textContent = trimmedSearch
        ? t('vpn.groups.searchEmpty', { query: trimmedSearch }, 'No policy groups or nodes match “' + trimmedSearch + '”.')
        : t('vpn.groups.empty', null, 'No policy groups loaded yet.');
      grid.appendChild(empty);
      return;
    }

    for (const g of visible) {
      const isOpen = st.expandedGroups[g.name] === true;
      const card = document.createElement('div');
      card.className = 'clash-group-card' + (isOpen ? ' is-open' : '');

      const header = document.createElement('button');
      header.type = 'button';
      header.className = 'clash-group-header';
      header.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
      header.addEventListener('click', () => {
        st.expandedGroups[g.name] = !st.expandedGroups[g.name];
        renderGroupsGrid();
      });

      const left = document.createElement('div');
      left.className = 'clash-group-head-left';
      const chev = document.createElement('span');
      chev.className = 'muted small';
      chev.textContent = isOpen ? '▾' : '▸';
      const title = document.createElement('span');
      title.className = 'clash-group-title';
      title.textContent = g.name;
      title.title = g.name;
      const kindPill = document.createElement('span');
      kindPill.className = 'chip chip-muted';
      kindPill.textContent = kindLabel(g.kind);
      const countEl = document.createElement('span');
      countEl.className = 'muted small mono';
      countEl.textContent = String(g.options.length);
      left.append(chev, title, kindPill, countEl);

      const right = document.createElement('div');
      right.className = 'clash-group-head-right';
      const selPill = document.createElement('span');
      selPill.className = 'chip chip-muted clash-selected-chip';
      selPill.textContent = g.selected;
      selPill.title = g.selected;
      right.appendChild(selPill);

      const selRtt = latMap[g.selected];
      if (typeof selRtt === 'number' && Number.isFinite(selRtt)) {
        const rttEl = document.createElement('span');
        rttEl.className = 'clash-rtt ' + rttTierClass(selRtt);
        rttEl.textContent = formatRttMs(selRtt);
        right.appendChild(rttEl);
      }

      header.append(left, right);
      card.appendChild(header);

      if (isOpen) {
        const body = document.createElement('div');
        body.className = 'clash-group-body';

        if (!g.options.length) {
          const empty = document.createElement('div');
          empty.className = 'muted small';
          empty.textContent = t('vpn.groups.noExits', null, 'No visible exits granted for this account.');
          body.appendChild(empty);
        } else {
          const nodeGrid = document.createElement('div');
          nodeGrid.className = 'clash-node-grid';
          const opts = st.groupSort === 'latency'
            ? g.options.slice().sort((a, b) => {
                const la = typeof latMap[a] === 'number' ? latMap[a] : Number.MAX_SAFE_INTEGER;
                const lb = typeof latMap[b] === 'number' ? latMap[b] : Number.MAX_SAFE_INTEGER;
                return la - lb;
              })
            : g.options;

          for (const opt of opts) {
            const btn = document.createElement('button');
            btn.type = 'button';
            const selected = g.selected === opt;
            btn.className = 'clash-node-card' + (selected ? ' is-selected' : '');
            btn.disabled = !g.editable || locked;
            btn.setAttribute('aria-pressed', selected ? 'true' : 'false');

            const top = document.createElement('div');
            top.className = 'clash-node-top';
            const nm = document.createElement('span');
            nm.className = 'clash-node-name';
            nm.textContent = opt;
            nm.title = opt;
            top.appendChild(nm);
            if (selected) {
              const chk = document.createElement('span');
              chk.className = 'small';
              chk.textContent = '✓';
              top.appendChild(chk);
            }

            const meta = document.createElement('div');
            meta.className = 'clash-node-meta';
            const kEl = document.createElement('span');
            kEl.className = 'clash-node-kind';
            kEl.textContent = optionKindLabel(opt, regionNames);
            const rtt = typeof latMap[opt] === 'number' ? latMap[opt] : null;
            const rEl = document.createElement('span');
            rEl.className = 'clash-rtt ' + rttTierClass(rtt);
            rEl.textContent = formatRttMs(rtt);
            meta.append(kEl, rEl);

            btn.append(top, meta);
            if (g.editable) {
              btn.addEventListener('click', () => handleGroupMemberClick(g.name, opt, g.selected));
            }
            nodeGrid.appendChild(btn);
          }
          body.appendChild(nodeGrid);
        }
        card.appendChild(body);
      }
      grid.appendChild(card);
    }
  }

  function renderConnections() {
    const list = $('vpn-connections-list');
    const summaryEl = $('vpn-conn-summary');
    if (!list) return;
    const ls = st.localStatus;
    const entries = (st.topology && st.topology.entries) || [];
    if (summaryEl) {
      const flowsText = ls
        ? t('vpn.stat.flowsFmt', { tcp: ls.active_flows_tcp || 0, udp: ls.active_flows_udp || 0 }, 'TCP ' + (ls.active_flows_tcp || 0) + ' · UDP ' + (ls.active_flows_udp || 0))
        : '';
      summaryEl.textContent = ls
        ? (fmtBytes ? fmtBytes(ls.bytes_tx) + ' ↑ / ' + fmtBytes(ls.bytes_rx) + ' ↓ · ' : '') + flowsText
        : '—';
    }
    list.replaceChildren();
    const paths = (ls && Array.isArray(ls.active_paths)) ? ls.active_paths : [];
    if (!paths.length) {
      const empty = document.createElement('p');
      empty.className = 'muted small';
      empty.textContent = t('vpn.connections.empty', null, 'No active data-plane paths reported yet.');
      list.appendChild(empty);
      return;
    }
    for (const p of paths) {
      const row = document.createElement('div');
      row.className = 'vpn-admin-row';
      const head = document.createElement('div');
      head.className = 'vpn-admin-row-head';
      const left = document.createElement('div');
      left.className = 'vpn-head-actions';
      const grp = document.createElement('strong');
      grp.textContent = (p.group || GROUP_NODE_SELECT) + ' → ' + (p.target || '—');
      left.appendChild(grp);
      if (p.chain_name) {
        const ch = document.createElement('span');
        ch.className = 'chip chip-ok';
        ch.textContent = p.chain_name;
        left.appendChild(ch);
      }
      const right = document.createElement('div');
      right.className = 'vpn-head-actions';
      const rtt = document.createElement('span');
      rtt.className = 'clash-rtt ' + rttTierClass(p.rtt_ms);
      rtt.textContent = formatRttMs(p.rtt_ms);
      const health = document.createElement('span');
      health.className = 'chip ' + (p.healthy ? 'chip-ok' : 'chip-warn');
      health.textContent = p.healthy
        ? t('vpn.conn.healthy', null, 'Healthy')
        : t('vpn.conn.degraded', null, 'Degraded');
      right.append(rtt, health);
      head.append(left, right);
      const detail = document.createElement('div');
      detail.className = 'muted small mono';
      detail.textContent = formatActivePath(p, entries);
      row.append(head, detail);
      list.appendChild(row);
    }
  }

  function ruleSourceLabel(src) {
    if (src === 'custom') return t('vpn.rules.sourceCustom', null, 'Custom');
    if (src === 'template') return t('vpn.rules.sourceTemplate', null, 'Template');
    if (src === 'safety_bypass') return t('vpn.rules.sourceSafety', null, 'Safety Bypass');
    if (src === 'private_ip') return t('vpn.rules.sourcePrivate', null, 'Private IP');
    if (src === 'adblock') return t('vpn.rules.sourceAdblock', null, 'AdBlock');
    if (src === 'route_mode') return t('vpn.rules.sourceRouteMode', null, 'Route Mode');
    return t('vpn.rules.sourceDefault', null, 'Default');
  }

  function renderRuleTestBanner() {
    const testEl = $('vpn-rule-test-result');
    if (!testEl) return;
    const rawQuery = (st.ruleTestQuery || '').trim();
    if (!rawQuery) {
      testEl.hidden = true;
      testEl.replaceChildren();
      return;
    }
    testEl.hidden = false;
    testEl.replaceChildren();
    if (st.ruleTestLoading && !st.ruleTestResult) {
      const loading = document.createElement('span');
      loading.className = 'muted small';
      loading.textContent = t('vpn.rules.testing', null, 'Evaluating…');
      testEl.appendChild(loading);
      return;
    }
    const res = st.ruleTestResult;
    if (!res) {
      testEl.hidden = true;
      return;
    }
    const qSpan = document.createElement('strong');
    qSpan.className = 'mono';
    qSpan.textContent = res.query || rawQuery;
    const arr = document.createElement('span');
    arr.className = 'muted';
    arr.textContent = '→';
    const tgt = document.createElement('span');
    tgt.className = 'chip ' + (res.action === 'REJECT' ? 'chip-warn' : 'chip-ok');
    tgt.textContent = res.target || res.action || GROUP_FINAL;
    testEl.append(qSpan, arr, tgt);

    const srcChip = document.createElement('span');
    srcChip.className = 'chip chip-muted mono';
    const srcName = ruleSourceLabel(res.rule_source || (res.rule && res.rule.source) || 'default');
    srcChip.textContent = res.matched_rule ? (srcName + ' · ' + res.matched_rule) : srcName;
    testEl.appendChild(srcChip);
  }

  async function runRuleTestEval() {
    const rawQuery = (st.ruleTestQuery || '').trim();
    const evalSeq = ++st.ruleEvalSeq;
    const epoch = currentAuthEpoch();
    if (!rawQuery) {
      st.ruleTestResult = null;
      st.ruleTestLoading = false;
      renderRuleTestBanner();
      return;
    }

    const draft = drafts.get('local');
    const customRules = Array.isArray(draft.custom_rules) ? draft.custom_rules.slice() : [];
    const tpl = activeTemplatePayload();
    const tplRules = resolveTemplateRulesForDisplay(tpl, st.localStatus, draft.template_preset);
    const normPreset = normalizeTemplatePreset(draft.template_preset);

    const transportBypassIps = [];
    if (st.topology) {
      for (const n of [].concat(st.topology.entries || [], st.topology.exits || [])) {
        for (const ep of (n && Array.isArray(n.endpoints)) ? n.endpoints : []) {
          if (ep && ep.host) pushUnique(transportBypassIps, String(ep.host));
        }
      }
    }

    st.ruleTestLoading = true;
    renderRuleTestBanner();

    let evalObj = null;
    try {
      const resp = await invoke('cmd_vpn_eval_rule', {
        req: {
          query: rawQuery,
          route_mode: draft.route_mode || 'rule',
          active_group: GROUP_NODE_SELECT,
          adblock_enabled: Boolean(draft.adblock_enabled),
          template_preset: normPreset,
          template_rules: tplRules,
          custom_rules: customRules,
          control_plane_hosts: [],
          transport_bypass_ips: transportBypassIps,
        },
      });
      if (evalSeq !== st.ruleEvalSeq || !isSessionStillValid(epoch) || currentView() !== 'vpn' || document.hidden) {
        return;
      }
      if (resp && typeof resp === 'object' && typeof resp.target === 'string' && typeof resp.action === 'string') {
        evalObj = resp;
      }
    } catch (_) {
      if (evalSeq !== st.ruleEvalSeq || !isSessionStillValid(epoch) || currentView() !== 'vpn' || document.hidden) {
        return;
      }
    }

    if (!evalObj) {
      evalObj = evaluateVpnRuleMatch(rawQuery, customRules, tplRules, {
        route_mode: draft.route_mode || 'rule',
        active_group: GROUP_NODE_SELECT,
        adblock_enabled: Boolean(draft.adblock_enabled),
      });
    }

    st.ruleTestLoading = false;
    st.ruleTestResult = evalObj;
    if (st.tab === 'rules') renderRuleTestBanner();
  }

  function scheduleRuleTestEval(delayMs) {
    clearRuleEvalTimer();
    const rawQuery = (st.ruleTestQuery || '').trim();
    if (!rawQuery) {
      st.ruleEvalSeq += 1;
      st.ruleTestResult = null;
      st.ruleTestLoading = false;
      renderRuleTestBanner();
      return;
    }
    if (currentView() !== 'vpn' || document.hidden || !isPersonalReady()) return;
    const epoch = currentAuthEpoch();
    const wait = typeof delayMs === 'number' ? delayMs : RULE_TEST_DEBOUNCE_MS;
    if (wait <= 0) {
      void runRuleTestEval();
      return;
    }
    st.ruleEvalTimer = setTimeout(() => {
      st.ruleEvalTimer = null;
      if (currentView() !== 'vpn' || document.hidden || !isSessionStillValid(epoch)) return;
      void runRuleTestEval();
    }, wait);
  }

  function renderRules() {
    const draft = drafts.get('local');
    const customRules = Array.isArray(draft.custom_rules) ? draft.custom_rules : [];
    const tpl = activeTemplatePayload();
    const tplRules = resolveTemplateRulesForDisplay(tpl, st.localStatus, draft.template_preset);

    renderRuleTestBanner();

    const allRows = [];
    for (let idx = 0; idx < customRules.length; idx++) {
      const parsed = parseVpnRuleLine(customRules[idx], 'custom');
      if (parsed) {
        parsed.rawIndex = idx;
        allRows.push(parsed);
      }
    }
    for (const r of tplRules) {
      const parsed = parseVpnRuleLine(r, 'template');
      if (parsed) allRows.push(parsed);
    }

    const q = (st.ruleSearch || '').trim().toLowerCase();
    const filtered = q
      ? allRows.filter((r) =>
          r.type.toLowerCase().includes(q) ||
          r.payload.toLowerCase().includes(q) ||
          r.target.toLowerCase().includes(q))
      : allRows;

    const list = $('vpn-rules-list');
    const empty = $('vpn-rules-empty');
    const count = $('vpn-rules-count');
    if (count) count.textContent = String(allRows.length);
    if (empty) empty.hidden = filtered.length > 0;
    if (!list) return;
    list.replaceChildren();

    const maxShow = 180;
    const shown = filtered.slice(0, maxShow);
    for (const row of shown) {
      const tr = document.createElement('div');
      tr.className = 'vpn-rules-row';
      const srcEl = document.createElement('span');
      srcEl.className = 'chip ' + (row.source === 'custom' ? 'chip-ok' : 'chip-muted');
      srcEl.textContent = row.source === 'custom'
        ? t('vpn.rules.sourceCustom', null, 'Custom')
        : t('vpn.rules.sourceTemplate', null, 'Template');
      const typeEl = document.createElement('span');
      typeEl.className = 'mono';
      typeEl.textContent = row.type;
      const payEl = document.createElement('span');
      payEl.className = 'mono vpn-rules-payload';
      payEl.textContent = row.payload;
      payEl.title = row.payload;
      const tgtEl = document.createElement('span');
      tgtEl.className = 'chip chip-muted vpn-rules-target';
      tgtEl.textContent = row.target;
      tgtEl.title = row.target;
      const actEl = document.createElement('span');
      if (row.source === 'custom' && typeof row.rawIndex === 'number') {
        const del = document.createElement('button');
        del.type = 'button';
        del.className = 'vpn-rule-del';
        del.setAttribute('aria-label', t('vpn.rules.remove', null, 'Remove'));
        del.textContent = '×';
        const deleteIndex = row.rawIndex;
        del.addEventListener('click', () => {
          const cur = drafts.get('local');
          const next = Array.isArray(cur.custom_rules) ? cur.custom_rules.slice() : [];
          if (deleteIndex >= 0 && deleteIndex < next.length) {
            next.splice(deleteIndex, 1);
            drafts.edit('local', { custom_rules: next });
            renderRules();
            renderHeaderChrome();
            if ((st.ruleTestQuery || '').trim()) scheduleRuleTestEval(0);
          }
        });
        actEl.appendChild(del);
      }
      tr.append(srcEl, typeEl, payEl, tgtEl, actEl);
      list.appendChild(tr);
    }

    if (filtered.length > maxShow) {
      const foot = document.createElement('div');
      foot.className = 'muted small vpn-rules-footer';
      foot.textContent = t(
        'vpn.rules.truncated',
        { shown: shown.length, total: filtered.length },
        'Showing ' + shown.length + ' of ' + filtered.length + ' rules — refine search to narrow.',
      );
      list.appendChild(foot);
    }
  }

  function renderTemplatesList() {
    const box = $('vpn-templates-list');
    if (!box) return;
    const draft = drafts.get('local');
    const activeId = normalizeTemplatePreset(draft.template_preset);
    const locked = !isHydratedForSave() || isUnsupportedRuntime();

    const byId = new Map();
    for (const item of st.templates || []) {
      if (item && item.id) byId.set(normalizeTemplatePreset(item.id), item);
    }
    if (!byId.has(DEFAULT_TEMPLATE_PRESET)) {
      const c = st.templatesById[DEFAULT_TEMPLATE_PRESET];
      byId.set(DEFAULT_TEMPLATE_PRESET, {
        id: DEFAULT_TEMPLATE_PRESET,
        name: (c && c.name) || t('vpn.preset.xboard', null, 'XBoard Full Groups'),
        description: (c && c.description) || '',
        group_count: (c && c.groups ? c.groups.length : 0),
        rule_count: (c && c.rules ? c.rules.length : 0),
        sha256: (c && c.sha256) || '',
      });
    }
    if (!byId.has(NONE_TEMPLATE_PRESET)) {
      byId.set(NONE_TEMPLATE_PRESET, {
        id: NONE_TEMPLATE_PRESET,
        name: t('vpn.preset.none', null, 'No Groups'),
        description: t('vpn.preset.noneDesc', null, BUILTIN_NONE_TEMPLATE.description),
        group_count: BUILTIN_NONE_TEMPLATE.groups.length,
        rule_count: BUILTIN_NONE_TEMPLATE.rules.length,
        sha256: BUILTIN_NONE_TEMPLATE.sha256,
      });
    }

    box.replaceChildren();
    for (const tpl of byId.values()) {
      const id = normalizeTemplatePreset(tpl.id);
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'vpn-template-card' + (activeId === id ? ' is-active' : '');
      btn.disabled = locked;
      const top = document.createElement('div');
      top.className = 'clash-node-top';
      const nm = document.createElement('strong');
      nm.textContent = id === NONE_TEMPLATE_PRESET ? t('vpn.preset.none', null, 'No Groups') : (tpl.name || id);
      top.appendChild(nm);
      if (activeId === id) {
        const chk = document.createElement('span');
        chk.textContent = '✓';
        top.appendChild(chk);
      }
      const desc = document.createElement('div');
      desc.className = 'muted small';
      desc.textContent = id === NONE_TEMPLATE_PRESET
        ? t('vpn.preset.noneDesc', null, BUILTIN_NONE_TEMPLATE.description)
        : (tpl.description || '');
      const meta = document.createElement('div');
      meta.className = 'muted small mono';
      const shaTag = tpl.sha256 && tpl.sha256 !== 'builtin-none' ? ' · #' + tpl.sha256.slice(0, 8) : '';
      meta.textContent = t('vpn.templates.stats', { groups: tpl.group_count || 0, rules: tpl.rule_count || 0 }, (tpl.group_count || 0) + ' groups · ' + (tpl.rule_count || 0) + ' rules') + shaTag;
      btn.append(top, desc, meta);
      btn.addEventListener('click', () => void onTemplatePresetSelected(id));
      box.appendChild(btn);
    }
  }

  function makeAdminNodeDraftFromServer(node) {
    return {
      vpn_role: node.vpn_role || 'none',
      vpn_region: node.vpn_region || '',
      vpn_region_label: node.vpn_region_label || '',
      vpn_public_host: node.vpn_public_host || '',
      vpn_flow_port: node.vpn_flow_port || '',
      vpn_traffic_multiplier:
        typeof node.vpn_traffic_multiplier === 'number' && Number.isFinite(node.vpn_traffic_multiplier)
          ? node.vpn_traffic_multiplier
          : 1.0,
      enabled_protocols: (node.enabled_protocols || []).slice(),
      vpn_endpoints: (node.vpn_endpoints || []).map((ep) => Object.assign({}, ep)),
      dirty: false,
    };
  }

  function makeAdminGrantDraftFromServer(m) {
    const rawQuota = m.traffic_quota_bytes != null && Number.isFinite(Number(m.traffic_quota_bytes))
      ? Number(m.traffic_quota_bytes)
      : null;
    const rawExpires = m.expires_at_ms != null && Number.isFinite(Number(m.expires_at_ms))
      ? Number(m.expires_at_ms)
      : null;
    const rawSpeed = m.speed_limit_mbps != null ? Number(m.speed_limit_mbps) : null;
    const rawResetDay = m.traffic_reset_day ? Math.max(1, Math.min(28, Math.floor(Number(m.traffic_reset_day)))) : 1;
    const rawDeviceLimit = m.device_limit != null ? Number(m.device_limit) : null;
    const rawMaxFlows = m.max_concurrent_flows != null ? Number(m.max_concurrent_flows) : null;
    return {
      allowed_exit_node_ids: (m.allowed_exit_node_ids || []).slice(),
      allowed_entry_node_ids: (m.allowed_entry_node_ids || []).slice(),
      allow_direct_exit: Boolean(m.allow_direct_exit),
      raw_speed_limit_mbps: rawSpeed,
      speed_limit_mbps: rawSpeed != null ? String(rawSpeed) : '',
      speed_limit_edited: false,
      raw_traffic_quota_bytes: rawQuota,
      traffic_quota_gb:
        rawQuota && rawQuota > 0
          ? String(Math.round((rawQuota / BYTES_PER_GB) * 10) / 10)
          : '',
      traffic_quota_edited: false,
      raw_traffic_reset_day: rawResetDay,
      traffic_reset_day: String(rawResetDay),
      traffic_reset_day_edited: false,
      raw_device_limit: rawDeviceLimit,
      device_limit: rawDeviceLimit != null ? String(rawDeviceLimit) : '',
      device_limit_edited: false,
      raw_max_concurrent_flows: rawMaxFlows,
      max_concurrent_flows: rawMaxFlows != null ? String(rawMaxFlows) : '',
      max_flows_edited: false,
      raw_expires_at_ms: rawExpires,
      expires_at_date: msToDateInput(rawExpires),
      expires_at_edited: false,
      suspended: Boolean(m.suspended),
      dirty: false,
    };
  }

  function renderAdminNodes() {
    const list = $('vpn-admin-nodes-list');
    if (!list) return;
    list.replaceChildren();
    if (!st.adminNodes.length) {
      const empty = document.createElement('p');
      empty.className = 'muted small';
      empty.textContent = t('vpn.admin.nodesEmpty', null, 'No permanent nodes available.');
      list.appendChild(empty);
      return;
    }

    for (const node of st.adminNodes) {
      if (!st.adminNodeDrafts[node.node_id]) {
        st.adminNodeDrafts[node.node_id] = makeAdminNodeDraftFromServer(node);
      }
      const nd = st.adminNodeDrafts[node.node_id];
      const row = document.createElement('div');
      row.className = 'vpn-admin-row';

      const head = document.createElement('div');
      head.className = 'vpn-admin-row-head';
      const left = document.createElement('div');
      left.className = 'vpn-head-actions';
      const dot = document.createElement('span');
      dot.className = 'dot ' + (node.online ? 'dot-on' : 'dot-off');
      const nm = document.createElement('strong');
      nm.textContent = node.name;
      const ip = document.createElement('span');
      ip.className = 'muted small mono';
      ip.textContent = node.overlay_ip || '';
      left.append(dot, nm, ip);
      const multBadge = formatMultiplierBadge(nd.vpn_traffic_multiplier);
      if (multBadge) {
        const mChip = document.createElement('span');
        mChip.className = 'chip chip-warn mono';
        mChip.textContent = multBadge;
        left.appendChild(mChip);
      }

      const saveBtn = document.createElement('button');
      saveBtn.type = 'button';
      saveBtn.className = 'primary sm';
      saveBtn.textContent = t('common.save', null, 'Save');
      saveBtn.addEventListener('click', () => void saveAdminNode(node.node_id));
      head.append(left, saveBtn);
      row.appendChild(head);

      const ctrl = document.createElement('div');
      ctrl.className = 'vpn-control-row';

      const roleWrap = document.createElement('div');
      roleWrap.className = 'vpn-field';
      const roleLbl = document.createElement('span');
      roleLbl.className = 'vpn-field-label';
      roleLbl.textContent = t('vpn.admin.role', null, 'Role');
      const roleSel = document.createElement('select');
      for (const rVal of ['none', 'exit', 'entry', 'both']) {
        const o = document.createElement('option');
        o.value = rVal;
        o.textContent = t('vpn.role.' + rVal, null, rVal);
        if (nd.vpn_role === rVal) o.selected = true;
        roleSel.appendChild(o);
      }
      roleSel.addEventListener('change', () => { nd.vpn_role = roleSel.value; nd.dirty = true; syncVpnDraftLease(); });
      roleWrap.append(roleLbl, roleSel);

      const regWrap = document.createElement('div');
      regWrap.className = 'vpn-field vpn-field-sm';
      const regLbl = document.createElement('span');
      regLbl.className = 'vpn-field-label';
      regLbl.textContent = t('vpn.admin.region', null, 'Region');
      const regSel = document.createElement('select');
      const emptyOpt = document.createElement('option');
      emptyOpt.value = '';
      emptyOpt.textContent = '—';
      regSel.appendChild(emptyOpt);
      for (const p of REGION_PRESETS) {
        const o = document.createElement('option');
        o.value = p.code;
        o.textContent = p.code + ' · ' + p.label;
        if (nd.vpn_region === p.code) o.selected = true;
        regSel.appendChild(o);
      }
      regWrap.append(regLbl, regSel);

      const regLblWrap = document.createElement('div');
      regLblWrap.className = 'vpn-field';
      const regLblTitle = document.createElement('span');
      regLblTitle.className = 'vpn-field-label';
      regLblTitle.textContent = t('vpn.admin.regionLabel', null, 'Region label');
      const regLblInput = document.createElement('input');
      regLblInput.type = 'text';
      regLblInput.value = nd.vpn_region_label || '';
      regLblInput.placeholder = '🇯🇵 日本';
      regLblInput.addEventListener('input', () => { nd.vpn_region_label = regLblInput.value; nd.dirty = true; syncVpnDraftLease(); });
      regSel.addEventListener('change', () => {
        nd.vpn_region = regSel.value;
        nd.dirty = true;
        const found = REGION_PRESETS.find((r) => r.code === regSel.value);
        if (found) {
          nd.vpn_region_label = found.label;
          regLblInput.value = found.label;
        }
        syncVpnDraftLease();
      });
      regLblWrap.append(regLblTitle, regLblInput);

      const hostWrap = document.createElement('div');
      hostWrap.className = 'vpn-field';
      const hostLbl = document.createElement('span');
      hostLbl.className = 'vpn-field-label';
      hostLbl.textContent = t('vpn.admin.publicHost', null, 'Public host');
      const hostInput = document.createElement('input');
      hostInput.type = 'text';
      hostInput.value = nd.vpn_public_host || '';
      hostInput.placeholder = 'jp1.example.com';
      hostInput.addEventListener('input', () => { nd.vpn_public_host = hostInput.value; nd.dirty = true; syncVpnDraftLease(); });
      hostWrap.append(hostLbl, hostInput);

      const portWrap = document.createElement('div');
      portWrap.className = 'vpn-field vpn-field-sm';
      const portLbl = document.createElement('span');
      portLbl.className = 'vpn-field-label';
      portLbl.textContent = t('vpn.admin.flowPort', null, 'Flow port');
      const portInput = document.createElement('input');
      portInput.type = 'number';
      portInput.min = '1';
      portInput.max = '65535';
      portInput.value = nd.vpn_flow_port ? String(nd.vpn_flow_port) : '';
      portInput.placeholder = '18443';
      portInput.addEventListener('input', () => { nd.vpn_flow_port = portInput.value; nd.dirty = true; syncVpnDraftLease(); });
      portWrap.append(portLbl, portInput);

      const multWrap = document.createElement('div');
      multWrap.className = 'vpn-field vpn-field-sm';
      const multLbl = document.createElement('span');
      multLbl.className = 'vpn-field-label';
      multLbl.textContent = t('vpn.admin.trafficMultiplier', null, 'Multiplier');
      const multInput = document.createElement('input');
      multInput.type = 'number';
      multInput.min = '0';
      multInput.max = '100';
      multInput.step = '0.1';
      multInput.value = String(nd.vpn_traffic_multiplier ?? 1.0);
      multInput.placeholder = '1.0';
      multInput.addEventListener('input', () => { nd.vpn_traffic_multiplier = multInput.value; nd.dirty = true; syncVpnDraftLease(); });
      multWrap.append(multLbl, multInput);

      ctrl.append(roleWrap, regWrap, regLblWrap, hostWrap, portWrap, multWrap);
      row.appendChild(ctrl);

      const protoRow = document.createElement('div');
      protoRow.className = 'vpn-checks-row';
      const protoTitle = document.createElement('span');
      protoTitle.className = 'vpn-field-label';
      protoTitle.textContent = t('vpn.admin.protocols', null, 'Protocols') + ':';
      protoRow.appendChild(protoTitle);
      for (const proto of VPN_PROTOCOLS) {
        const lbl = document.createElement('label');
        lbl.className = 'vpn-check';
        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.checked = nd.enabled_protocols.includes(proto.id);
        cb.addEventListener('change', () => {
          nd.dirty = true;
          if (cb.checked) {
            if (!nd.enabled_protocols.includes(proto.id)) nd.enabled_protocols.push(proto.id);
            if (!nd.vpn_endpoints.some((e) => e.protocol === proto.id)) {
              nd.vpn_endpoints.push({ protocol: proto.id, port: proto.defaultPort });
            }
          } else {
            nd.enabled_protocols = nd.enabled_protocols.filter((p) => p !== proto.id);
            nd.vpn_endpoints = nd.vpn_endpoints.filter((e) => e.protocol !== proto.id);
          }
          syncVpnDraftLease();
        });
        const span = document.createElement('span');
        span.textContent = proto.label;
        lbl.append(cb, span);
        protoRow.appendChild(lbl);
      }
      row.appendChild(protoRow);
      list.appendChild(row);
    }
  }

  function renderAdminTransit() {
    const exitSel = $('vpn-transit-exit');
    const userSel = $('vpn-transit-user');
    const modeSel = $('vpn-transit-mode');
    const noUdpEl = $('vpn-transit-no-udp');
    const entriesBox = $('vpn-transit-entries-box');
    const protosBox = $('vpn-transit-protos-box');
    const list = $('vpn-admin-transit-list');
    const tf = st.transitFormDraft;

    const exitNodes = st.adminNodes.filter((n) => n.vpn_role === 'exit' || n.vpn_role === 'both');
    const entryNodes = st.adminNodes.filter((n) => n.vpn_role === 'entry' || n.vpn_role === 'both');

    if (exitSel) {
      exitSel.replaceChildren();
      const anyOpt = document.createElement('option');
      anyOpt.value = '';
      anyOpt.textContent = t('vpn.transit.anyExit', null, 'All exits (default)');
      exitSel.appendChild(anyOpt);
      for (const n of exitNodes) {
        const o = document.createElement('option');
        o.value = n.node_id;
        o.textContent = n.name;
        if (n.node_id === tf.target_exit_node_id) o.selected = true;
        exitSel.appendChild(o);
      }
      exitSel.value = exitNodes.some((n) => n.node_id === tf.target_exit_node_id) ? tf.target_exit_node_id : '';
    }

    if (userSel) {
      userSel.replaceChildren();
      const allOpt = document.createElement('option');
      allOpt.value = '';
      allOpt.textContent = t('vpn.transit.allUsers', null, 'All accounts (default)');
      userSel.appendChild(allOpt);
      for (const m of st.adminGrants) {
        const o = document.createElement('option');
        o.value = m.user_id;
        o.textContent = m.display_name || m.username || m.email || m.user_id;
        if (m.user_id === tf.target_user_id) o.selected = true;
        userSel.appendChild(o);
      }
      userSel.value = st.adminGrants.some((m) => m.user_id === tf.target_user_id) ? tf.target_user_id : '';
    }

    if (modeSel) modeSel.value = tf.mode || 'auto';
    if (noUdpEl) noUdpEl.checked = Boolean(tf.forbid_direct_udp);

    if (entriesBox) {
      entriesBox.replaceChildren();
      for (const n of entryNodes) {
        const lbl = document.createElement('label');
        lbl.className = 'vpn-check';
        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.dataset.transitEntryId = n.node_id;
        cb.checked = tf.pinned_entry_node_ids.includes(n.node_id);
        cb.addEventListener('change', () => {
          if (cb.checked) {
            pushUnique(tf.pinned_entry_node_ids, n.node_id);
          } else {
            tf.pinned_entry_node_ids = tf.pinned_entry_node_ids.filter((id) => id !== n.node_id);
          }
          syncVpnDraftLease();
        });
        const sp = document.createElement('span');
        sp.textContent = n.name;
        lbl.append(cb, sp);
        entriesBox.appendChild(lbl);
      }
    }

    if (protosBox) {
      protosBox.replaceChildren();
      for (const p of VPN_PROTOCOLS) {
        const lbl = document.createElement('label');
        lbl.className = 'vpn-check';
        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.dataset.transitProto = p.id;
        cb.checked = tf.protocol_order.includes(p.id);
        cb.addEventListener('change', () => {
          if (cb.checked) {
            pushUnique(tf.protocol_order, p.id);
          } else {
            tf.protocol_order = tf.protocol_order.filter((id) => id !== p.id);
          }
          syncVpnDraftLease();
        });
        const sp = document.createElement('span');
        sp.textContent = p.label;
        lbl.append(cb, sp);
        protosBox.appendChild(lbl);
      }
    }

    if (!list) return;
    list.replaceChildren();
    if (!st.adminTransit.length) {
      const empty = document.createElement('p');
      empty.className = 'muted small';
      empty.textContent = t('vpn.admin.transitEmpty', null, 'No custom transit policies configured (smart auto selection active).');
      list.appendChild(empty);
      return;
    }

    const nodeName = (id) => {
      const hit = st.adminNodes.find((n) => n.node_id === id);
      return hit ? hit.name : id;
    };
    const userName = (id) => {
      const hit = st.adminGrants.find((m) => m.user_id === id);
      return hit ? (hit.display_name || hit.username || hit.email || id) : id;
    };

    for (const pol of st.adminTransit) {
      const row = document.createElement('div');
      row.className = 'vpn-admin-row';
      const head = document.createElement('div');
      head.className = 'vpn-admin-row-head';

      const info = document.createElement('div');
      info.className = 'vpn-head-actions';
      const modeChip = document.createElement('span');
      modeChip.className = 'chip chip-muted';
      modeChip.textContent = pol.mode === 'pin_chain'
        ? t('vpn.transit.modePin', null, 'Pin Chain')
        : pol.mode === 'direct_only'
          ? t('vpn.transit.modeDirect', null, 'Direct Only')
          : t('vpn.transit.modeAuto', null, 'Auto');
      const scope = document.createElement('strong');
      const exTxt = pol.target_exit_node_id ? nodeName(pol.target_exit_node_id) : t('vpn.transit.anyExit', null, 'All exits (default)');
      const usTxt = pol.target_user_id ? userName(pol.target_user_id) : t('vpn.transit.allUsers', null, 'All accounts (default)');
      scope.textContent = exTxt + ' · ' + usTxt;
      info.append(modeChip, scope);

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'danger sm';
      delBtn.textContent = t('vpn.transit.delete', null, 'Delete');
      delBtn.addEventListener('click', () => void deleteTransitPolicy(pol));
      head.append(info, delBtn);
      row.appendChild(head);
      list.appendChild(row);
    }
  }

  function renderAdminGrants() {
    const list = $('vpn-admin-grants-list');
    if (!list) return;
    list.replaceChildren();
    if (!st.adminGrants.length) {
      const empty = document.createElement('p');
      empty.className = 'muted small';
      empty.textContent = t('vpn.admin.grantsEmpty', null, 'No organization members found.');
      list.appendChild(empty);
      return;
    }

    const exitNodes = st.adminNodes.filter((n) => n.vpn_role === 'exit' || n.vpn_role === 'both');
    const entryNodes = st.adminNodes.filter((n) => n.vpn_role === 'entry' || n.vpn_role === 'both');

    for (const m of st.adminGrants) {
      if (!st.adminGrantDrafts[m.user_id]) {
        st.adminGrantDrafts[m.user_id] = makeAdminGrantDraftFromServer(m);
      }
      const gd = st.adminGrantDrafts[m.user_id];
      const row = document.createElement('div');
      row.className = 'vpn-admin-row';

      const head = document.createElement('div');
      head.className = 'vpn-admin-row-head';
      const who = document.createElement('div');
      who.className = 'vpn-head-actions';
      const name = document.createElement('strong');
      name.textContent = m.display_name || m.username || m.email || m.user_id;
      who.appendChild(name);
      if (m.email) {
        const email = document.createElement('span');
        email.className = 'muted small';
        email.textContent = m.email;
        who.appendChild(email);
      }
      if (m.is_admin) {
        const badge = document.createElement('span');
        badge.className = 'chip chip-ok';
        badge.textContent = t('vpn.grants.adminBadge', null, 'All Devices & Nodes');
        who.appendChild(badge);
      }
      const revChip = document.createElement('span');
      revChip.className = 'chip chip-muted mono';
      revChip.textContent = t('vpn.grants.rev', { rev: m.credential_rev || 0 }, 'rev ' + (m.credential_rev || 0));
      who.appendChild(revChip);
      head.appendChild(who);

      const rowBtns = document.createElement('div');
      rowBtns.className = 'vpn-head-actions';
      const resetBtn = document.createElement('button');
      resetBtn.type = 'button';
      resetBtn.className = 'secondary sm';
      resetBtn.textContent = t('vpn.grants.resetTraffic', null, 'Reset Traffic');
      resetBtn.addEventListener('click', () => void resetAdminGrantTraffic(m.user_id));
      rowBtns.appendChild(resetBtn);

      if (!m.is_admin) {
        const saveBtn = document.createElement('button');
        saveBtn.type = 'button';
        saveBtn.className = 'primary sm';
        saveBtn.textContent = t('vpn.grants.save', null, 'Save & Revoke');
        saveBtn.addEventListener('click', () => void saveAdminGrant(m.user_id));
        rowBtns.appendChild(saveBtn);
      }
      head.appendChild(rowBtns);
      row.appendChild(head);

      if (!m.is_admin) {
        const body = document.createElement('div');
        body.className = 'vpn-control-row';

        const exWrap = document.createElement('div');
        exWrap.className = 'vpn-field';
        const exLbl = document.createElement('span');
        exLbl.className = 'vpn-field-label';
        exLbl.textContent = t('vpn.grants.allowedExits', null, 'Allowed Exits');
        const exBox = document.createElement('div');
        exBox.className = 'vpn-check-grid';
        for (const n of exitNodes) {
          const lbl = document.createElement('label');
          lbl.className = 'vpn-check';
          const cb = document.createElement('input');
          cb.type = 'checkbox';
          cb.checked = gd.allowed_exit_node_ids.includes(n.node_id);
          cb.addEventListener('change', () => {
            gd.dirty = true;
            if (cb.checked) {
              if (!gd.allowed_exit_node_ids.includes(n.node_id)) gd.allowed_exit_node_ids.push(n.node_id);
            } else {
              gd.allowed_exit_node_ids = gd.allowed_exit_node_ids.filter((x) => x !== n.node_id);
            }
            syncVpnDraftLease();
          });
          const sp = document.createElement('span');
          sp.textContent = n.name;
          lbl.append(cb, sp);
          exBox.appendChild(lbl);
        }
        exWrap.append(exLbl, exBox);

        const enWrap = document.createElement('div');
        enWrap.className = 'vpn-field';
        const enLbl = document.createElement('span');
        enLbl.className = 'vpn-field-label';
        enLbl.textContent = t('vpn.grants.allowedEntries', null, 'Allowed Entries');
        const enBox = document.createElement('div');
        enBox.className = 'vpn-check-grid';
        for (const n of entryNodes) {
          const lbl = document.createElement('label');
          lbl.className = 'vpn-check';
          const cb = document.createElement('input');
          cb.type = 'checkbox';
          cb.checked = gd.allowed_entry_node_ids.includes(n.node_id);
          cb.addEventListener('change', () => {
            gd.dirty = true;
            if (cb.checked) {
              if (!gd.allowed_entry_node_ids.includes(n.node_id)) gd.allowed_entry_node_ids.push(n.node_id);
            } else {
              gd.allowed_entry_node_ids = gd.allowed_entry_node_ids.filter((x) => x !== n.node_id);
            }
            syncVpnDraftLease();
          });
          const sp = document.createElement('span');
          sp.textContent = n.name;
          lbl.append(cb, sp);
          enBox.appendChild(lbl);
        }
        enWrap.append(enLbl, enBox);

        const dirWrap = document.createElement('label');
        dirWrap.className = 'vpn-check';
        const dirCb = document.createElement('input');
        dirCb.type = 'checkbox';
        dirCb.checked = Boolean(gd.allow_direct_exit);
        dirCb.addEventListener('change', () => { gd.allow_direct_exit = dirCb.checked; gd.dirty = true; syncVpnDraftLease(); });
        const dirSp = document.createElement('span');
        dirSp.textContent = t('vpn.grants.allowDirect', null, 'Allow Direct Exit');
        dirWrap.append(dirCb, dirSp);

        body.append(exWrap, enWrap, dirWrap);
        row.appendChild(body);
      }

      list.appendChild(row);
    }
  }

  function renderActiveAdminSubTab() {
    if (!isAdminTopology(st.topology) || st.tab !== 'settings') return;
    if (st.adminSubTab === 'nodes') renderAdminNodes();
    else if (st.adminSubTab === 'transit') renderAdminTransit();
    else if (st.adminSubTab === 'grants') renderAdminGrants();
  }

  // Render ONLY the currently active tab + always-visible header chrome.
  // Never rebuild hidden tabs (Proxies / Rules / Connections / Settings) during 5 s polls.
  function renderActiveTab(includeAdmin) {
    renderHeaderChrome();
    if (st.tab === 'home') {
      renderQuotaBar();
      renderSummaryAndHomeTemplate();
      renderControls();
    } else if (st.tab === 'proxies') {
      renderProbeResults();
      renderGroupsGrid();
    } else if (st.tab === 'connections') {
      renderConnections();
    } else if (st.tab === 'rules') {
      renderRules();
    } else if (st.tab === 'settings') {
      renderControls();
      renderTemplatesList();
      if (includeAdmin) renderActiveAdminSubTab();
    }
  }

  const VPN_SUBTAB_STORAGE_KEY = 'meshharbor-desktop:vpn:active-tab';

  function persistVpnSubtab() {
    const route =
      '/vpn' +
      (st.tab !== 'home'
        ? '?tab=' +
          st.tab +
          (st.tab === 'settings' && st.adminSubTab !== 'nodes' ? '&admin=' + st.adminSubTab : '')
        : '');
    if (R && typeof R.reportRoute === 'function' && currentView && currentView() === 'vpn') {
      R.reportRoute(route);
    }
    try {
      if (typeof localStorage !== 'undefined' && localStorage) {
        localStorage.setItem(VPN_SUBTAB_STORAGE_KEY, JSON.stringify({ tab: st.tab, adminSubTab: st.adminSubTab }));
      }
    } catch (_) {
      /* ignore */
    }
  }

  function restoreVpnSubtabFromRouteOrStorage() {
    const allowed = ['home', 'proxies', 'connections', 'rules', 'settings'];
    const adminAllowed = ['nodes', 'transit', 'grants'];
    let tab = null;
    let adminSub = null;
    try {
      const q = R && typeof R.currentQuery === 'function' ? R.currentQuery() : null;
      if (q) {
        const qt = q.get('tab');
        if (qt && allowed.includes(qt)) tab = qt;
        const qa = q.get('admin');
        if (qa && adminAllowed.includes(qa)) adminSub = qa;
      }
    } catch (_) {
      /* ignore */
    }
    if (!tab) {
      try {
        if (typeof localStorage !== 'undefined' && localStorage) {
          const raw = localStorage.getItem(VPN_SUBTAB_STORAGE_KEY);
          if (raw) {
            const parsed = JSON.parse(raw);
            if (parsed && allowed.includes(parsed.tab)) tab = parsed.tab;
            if (parsed && adminAllowed.includes(parsed.adminSubTab)) adminSub = parsed.adminSubTab;
          }
        }
      } catch (_) {
        /* ignore */
      }
    }
    if (adminSub && adminSub !== st.adminSubTab) {
      switchAdminSubTab(adminSub, { skipPersist: true });
    }
    if (tab && tab !== st.tab) {
      switchTab(tab, { skipPersist: true });
    }
  }

  function switchTab(next, opts) {
    const allowed = ['home', 'proxies', 'connections', 'rules', 'settings'];
    const tab = allowed.includes(next) ? next : 'home';
    st.tab = tab;
    document.querySelectorAll('#vpn-subtabs .vpn-subtab').forEach((btn) => {
      const active = btn.dataset.vpnTab === tab;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    for (const id of allowed) {
      const panel = $('vpn-panel-' + id);
      if (panel) panel.hidden = id !== tab;
    }
    if (!(opts && opts.skipPersist)) {
      persistVpnSubtab();
    }
    renderActiveTab(true);
    if (tab === 'rules' && (st.ruleTestQuery || '').trim()) {
      scheduleRuleTestEval(0);
    }
    if (tab === 'settings' && isPersonalReady() && isAdminTopology(st.topology)) {
      void fetchAdminData();
    }
  }

  function switchAdminSubTab(next, opts) {
    const allowed = ['nodes', 'transit', 'grants'];
    const sub = allowed.includes(next) ? next : 'nodes';
    st.adminSubTab = sub;
    document.querySelectorAll('#vpn-admin-subtabs .vpn-seg-btn').forEach((btn) => {
      const active = btn.dataset.vpnAdminSub === sub;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    for (const id of allowed) {
      const panel = $('vpn-panel-admin-' + id);
      if (panel) panel.hidden = id !== sub;
    }
    if (!(opts && opts.skipPersist)) {
      persistVpnSubtab();
    }
    if (isPersonalReady() && isAdminTopology(st.topology)) {
      renderActiveAdminSubTab();
    }
  }

  async function ensureTemplateLoaded(templateId, force) {
    const norm = normalizeTemplatePreset(templateId);
    if (norm === NONE_TEMPLATE_PRESET && !force) return BUILTIN_NONE_TEMPLATE;
    const epoch = currentAuthEpoch();
    const expectedSha = expectedTemplateSha(norm);
    const cached = st.templatesById[norm];
    if (!force && cached && (!expectedSha || cached.sha256 === expectedSha)) {
      return cached;
    }
    const existing = st.templateInFlight[norm];
    if (existing && existing.epoch === epoch && (!force || existing.force)) {
      return existing.promise;
    }
    const p = (async () => {
      try {
        const tpl = await invoke('cmd_vpn_template_get', { templateId: norm });
        if (!isSessionStillValid(epoch)) return null;
        if (tpl && Array.isArray(tpl.groups)) {
          st.templatesById[norm] = tpl;
          if (tpl.id) st.templatesById[normalizeTemplatePreset(tpl.id)] = tpl;
          return tpl;
        }
      } catch (_) {
        /* fallback cleanly to daemon groups or builtin none */
      }
      return isSessionStillValid(epoch) ? (st.templatesById[norm] || null) : null;
    })();
    st.templateInFlight[norm] = { promise: p, force: Boolean(force), epoch };
    try {
      return await p;
    } finally {
      if (st.templateInFlight[norm] && st.templateInFlight[norm].promise === p) {
        delete st.templateInFlight[norm];
      }
    }
  }

  async function onTemplatePresetSelected(nextId) {
    if (!isHydratedForSave() || isUnsupportedRuntime()) return;
    const norm = normalizeTemplatePreset(nextId);
    const epoch = currentAuthEpoch();
    const switchSeq = ++st.templateSwitchSeq;
    st.pollSeq += 1;
    clearPollTimer();

    drafts.edit('local', { template_preset: norm });
    renderActiveTab(false);

    let tpl = null;
    if (norm !== NONE_TEMPLATE_PRESET) {
      tpl = await ensureTemplateLoaded(norm, false);
      if (switchSeq !== st.templateSwitchSeq || !isSessionStillValid(epoch)) return;
    }

    if (st.hasStatus && !isUnsupportedRuntime()) {
      const pushReq = {
        template_preset: norm,
        force_template_sync: true,
      };
      if (norm !== NONE_TEMPLATE_PRESET && isValidTemplatePayload(tpl)) {
        pushReq.template_payload_json = tpl;
      }
      try {
        const nextStatus = await invoke('cmd_vpn_apply', { req: pushReq });
        if (switchSeq !== st.templateSwitchSeq || !isSessionStillValid(epoch)) return;
        st.localStatus = nextStatus;
        st.statusUpdatedAt = Date.now();
        updateRuntimeErrorFromStatus();
        setActionError(null);
      } catch (err) {
        if (switchSeq !== st.templateSwitchSeq || !isSessionStillValid(epoch)) return;
        setActionError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
      }
    }

    if (currentView() === 'vpn' && !document.hidden) {
      renderActiveTab(false);
      if (st.tab === 'rules' && (st.ruleTestQuery || '').trim()) scheduleRuleTestEval(0);
      scheduleNextPoll();
    }
  }

  async function syncServerTemplates() {
    if (!isPersonalReady()) return;
    const epoch = currentAuthEpoch();
    const syncSeq = ++st.templateSyncSeq;
    st.pollSeq += 1;
    clearPollTimer();
    setActionError(null);

    const draft = drafts.get('local');
    const norm = normalizeTemplatePreset(draft.template_preset);
    try {
      const res = await invoke('cmd_vpn_templates');
      if (syncSeq !== st.templateSyncSeq || !isSessionStillValid(epoch)) return;
      if (res && Array.isArray(res.templates)) {
        st.templates = res.templates;
      }
    } catch (err) {
      if (syncSeq !== st.templateSyncSeq || !isSessionStillValid(epoch)) return;
      setActionError(t('vpn.err.load', { err: parseErr(err) }, 'VPN load error: ' + parseErr(err)));
    }

    let tpl = null;
    if (norm !== NONE_TEMPLATE_PRESET) {
      tpl = await ensureTemplateLoaded(norm, true);
      if (syncSeq !== st.templateSyncSeq || !isSessionStillValid(epoch)) return;
    }

    if (st.hasStatus && !isUnsupportedRuntime()) {
      const pushReq = {
        template_preset: norm,
        force_template_sync: true,
      };
      if (norm !== NONE_TEMPLATE_PRESET && isValidTemplatePayload(tpl)) {
        pushReq.template_payload_json = tpl;
      }
      try {
        const nextStatus = await invoke('cmd_vpn_apply', { req: pushReq });
        if (syncSeq !== st.templateSyncSeq || !isSessionStillValid(epoch)) return;
        st.localStatus = nextStatus;
        st.statusUpdatedAt = Date.now();
        updateRuntimeErrorFromStatus();
        setNotice(t('vpn.notice.templateSynced', null, 'Routing template synced and applied.'));
      } catch (err) {
        if (syncSeq !== st.templateSyncSeq || !isSessionStillValid(epoch)) return;
        setActionError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
      }
    }

    if (currentView() === 'vpn' && !document.hidden) {
      renderActiveTab(false);
      if (st.tab === 'rules' && (st.ruleTestQuery || '').trim()) scheduleRuleTestEval(0);
      scheduleNextPoll();
    }
  }

  async function fetchAdminData() {
    if (!isPersonalReady() || !isAdminTopology(st.topology)) return;
    const fetchSeq = ++st.adminFetchSeq;
    const epoch = currentAuthEpoch();
    try {
      const [nodesRes, grantsRes, transitRes] = await Promise.all([
        invoke('cmd_vpn_admin_nodes'),
        invoke('cmd_vpn_admin_grants'),
        invoke('cmd_vpn_admin_transit_list'),
      ]);
      if (fetchSeq !== st.adminFetchSeq || !isSessionStillValid(epoch) || !isAdminTopology(st.topology)) {
        return;
      }
      st.adminNodes = (nodesRes && nodesRes.nodes) || [];
      st.adminGrants = (grantsRes && grantsRes.members) || [];
      st.adminTransit = (transitRes && transitRes.policies) || [];
      st.adminLoaded = true;

      // Preserve dirty admin drafts by ID across refreshes; refresh clean drafts cleanly.
      const nextNodeDrafts = Object.create(null);
      for (const node of st.adminNodes) {
        const existing = st.adminNodeDrafts[node.node_id];
        nextNodeDrafts[node.node_id] = existing && existing.dirty
          ? existing
          : makeAdminNodeDraftFromServer(node);
      }
      st.adminNodeDrafts = nextNodeDrafts;

      const nextGrantDrafts = Object.create(null);
      for (const m of st.adminGrants) {
        const existing = st.adminGrantDrafts[m.user_id];
        nextGrantDrafts[m.user_id] = existing && existing.dirty
          ? existing
          : makeAdminGrantDraftFromServer(m);
      }
      st.adminGrantDrafts = nextGrantDrafts;
      syncVpnDraftLease();

      if (st.tab === 'settings') renderActiveAdminSubTab();
    } catch (err) {
      if (fetchSeq !== st.adminFetchSeq || !isSessionStillValid(epoch)) return;
      setActionError(t('vpn.err.load', { err: parseErr(err) }, 'VPN load error: ' + parseErr(err)));
    }
  }

  async function refreshLive(forceHydrate) {
    if (!isPersonalReady()) return;
    const seq = ++st.pollSeq;
    const epoch = currentAuthEpoch();
    if (!st.initialLoadSettled) {
      st.hydrating = true;
      renderHeaderChrome();
    }
    if (forceHydrate) {
      st.actionError = null;
    }
    try {
      const [topoRes, statusRes] = await Promise.allSettled([
        invoke('cmd_vpn_topology'),
        invoke('cmd_vpn_status'),
      ]);
      if (seq !== st.pollSeq || !isSessionStillValid(epoch)) return;

      const now = Date.now();
      let adminTransitionedTrue = false;
      if (topoRes.status === 'fulfilled' && topoRes.value) {
        st.topology = topoRes.value;
        st.hasTopology = true;
        st.topologyUpdatedAt = now;
        st.topologyLoadError = null;
        if (Array.isArray(topoRes.value.available_templates)) {
          st.templates = topoRes.value.available_templates;
        }
        const nowAdmin = isAdminTopology(st.topology);
        adminTransitionedTrue = nowAdmin && !st.wasAdmin;
        st.wasAdmin = nowAdmin;
        if (!nowAdmin) {
          st.adminFetchSeq += 1;
          st.adminNodes = [];
          st.adminGrants = [];
          st.adminTransit = [];
          st.adminNodeDrafts = Object.create(null);
          st.adminGrantDrafts = Object.create(null);
          st.adminLoaded = false;
          syncVpnDraftLease();
        }
      } else if (topoRes.status === 'rejected') {
        st.topologyLoadError = t('vpn.err.load', { err: parseErr(topoRes.reason) }, 'VPN load error: ' + parseErr(topoRes.reason));
      }

      if (statusRes.status === 'fulfilled' && statusRes.value) {
        st.localStatus = statusRes.value;
        st.hasStatus = true;
        st.statusUpdatedAt = now;
        st.statusLoadError = null;
        updateRuntimeErrorFromStatus();
      } else if (statusRes.status === 'rejected') {
        st.statusLoadError = t('vpn.err.load', { err: parseErr(statusRes.reason) }, 'VPN load error: ' + parseErr(statusRes.reason));
      }

      st.initialLoadSettled = true;
      st.hydrating = false;

      hydrateLocalDraft(Boolean(forceHydrate));

      const draft = drafts.get('local');
      const wantedId = normalizeTemplatePreset(draft.template_preset);
      const wantedSha = expectedTemplateSha(wantedId);
      const cached = st.templatesById[wantedId];
      if (
        wantedId !== NONE_TEMPLATE_PRESET &&
        st.topology &&
        (!cached || (wantedSha && cached.sha256 !== wantedSha))
      ) {
        await ensureTemplateLoaded(wantedId, Boolean(wantedSha && cached && cached.sha256 !== wantedSha));
        if (seq !== st.pollSeq || !isSessionStillValid(epoch) || currentView() !== 'vpn' || document.hidden) {
          return;
        }
      }

      renderActiveTab(false);

      if (
        st.tab === 'settings' &&
        isAdminTopology(st.topology) &&
        (adminTransitionedTrue || !st.adminLoaded)
      ) {
        void fetchAdminData();
      }
    } finally {
      if (seq === st.pollSeq) {
        st.hydrating = false;
        if (isSessionStillValid(epoch)) {
          scheduleNextPoll();
        }
      }
    }
  }

  async function saveLocalSettings() {
    if (!isPersonalReady() || st.saving || !isHydratedForSave() || isUnsupportedRuntime()) return;

    const draft = drafts.get('local');
    const portSource = draft.listen_port_input != null ? draft.listen_port_input : draft.listen_port;
    const validPort = parseStrictPort(portSource);
    if (validPort === null) {
      setActionError(t('vpn.err.invalidPort', null, 'Proxy port must be an integer between 1 and 65535.'));
      return;
    }

    st.saving = true;
    syncVpnDraftLease();
    st.pollSeq += 1;
    clearPollTimer();
    setActionError(null);
    setNotice(null);
    renderSaveButtonState();

    const epoch = currentAuthEpoch();
    const saveVersion = draft.version;
    const normPreset = normalizeTemplatePreset(draft.template_preset);
    const effectiveMode = draft.enabled
      ? (draft.gateway_mode === 'off' ? (st.lastNonOffGatewayMode || 'proxy') : draft.gateway_mode)
      : 'off';
    const effectiveEnabled = effectiveMode !== 'off';
    const effectiveSysProxy = effectiveMode === 'tun' ? false : Boolean(draft.system_proxy);
    const effectiveIpv6 = normalizeIpv6Policy(draft.ipv6_policy || 'prefer_ipv4');

    try {
      let tplPayload = null;
      if (normPreset !== NONE_TEMPLATE_PRESET) {
        tplPayload = await ensureTemplateLoaded(normPreset, false);
        if (!isSessionStillValid(epoch)) return;
      }

      const profilePayload = {
        route_mode: draft.route_mode || 'rule',
        template_preset: normPreset,
        group_selections: Object.assign({}, draft.group_selections || {}),
        custom_rules: (draft.custom_rules || []).slice(),
        adblock_enabled: Boolean(draft.adblock_enabled),
        cn_bypass: draft.cn_bypass !== false,
        ipv6_policy: effectiveIpv6,
      };
      if (st.topology && st.topology.profile && typeof st.topology.profile.revision === 'number') {
        profilePayload.expected_revision = st.topology.profile.revision;
      }

      let profileErr = null;
      let savedProfile = null;
      try {
        savedProfile = await invoke('cmd_vpn_profile_save', { profile: profilePayload });
        if (!isSessionStillValid(epoch)) return;
        if (savedProfile && st.topology) {
          st.topology = Object.assign({}, st.topology, { profile: savedProfile });
        }
      } catch (err) {
        if (!isSessionStillValid(epoch)) return;
        profileErr = err;
      }

      const daemonPreset = normalizeTemplatePreset(st.localStatus && st.localStatus.template_preset);
      const daemonSha = (st.localStatus && st.localStatus.template_sha256) || '';
      const needTplSync = Boolean(
        draft.dirtyFields.template_preset ||
        daemonPreset !== normPreset ||
        (tplPayload && tplPayload.sha256 && daemonSha !== tplPayload.sha256),
      );
      const applyReq = {
        enabled: effectiveEnabled,
        gateway_mode: effectiveMode,
        route_mode: draft.route_mode || 'rule',
        listen_port: validPort,
        allow_lan: Boolean(draft.allow_lan),
        system_proxy: effectiveSysProxy,
        template_preset: normPreset,
        group_selections: Object.assign({}, draft.group_selections || {}),
        custom_rules: (draft.custom_rules || []).slice(),
        cn_bypass: draft.cn_bypass !== false,
        adblock_enabled: Boolean(draft.adblock_enabled),
        ipv6_policy: effectiveIpv6,
      };
      if (needTplSync) applyReq.force_template_sync = true;
      if (normPreset !== NONE_TEMPLATE_PRESET && isValidTemplatePayload(tplPayload)) {
        applyReq.template_payload_json = tplPayload;
      }

      let applyErr = null;
      let status = null;
      try {
        status = await invoke('cmd_vpn_apply', { req: applyReq });
        if (!isSessionStillValid(epoch)) return;
      } catch (err) {
        if (!isSessionStillValid(epoch)) return;
        applyErr = err;
      }

      if (!profileErr && !applyErr) {
        reconcileFromReturnedStatus(status, saveVersion);
        drafts.markSaved('local', saveVersion);
        setActionError(null);
        setNotice(t('vpn.notice.localSaved', null, 'Local VPN settings saved and applied.'));
      } else if (!applyErr && profileErr) {
        reconcileFromReturnedStatus(status, saveVersion);
        drafts.markSaved('local', saveVersion, LOCAL_ONLY_DRAFT_FIELDS);
        // Ensure draft stays marked dirty if no cloud fields were individually edited yet.
        const after = drafts.get('local');
        if (!after.dirty) {
          drafts.edit('local', { route_mode: after.route_mode });
        }
        setActionError(
          t('vpn.err.savePartialProfile', { err: parseErr(profileErr) }, 'Applied locally, but cloud profile sync failed: ' + parseErr(profileErr)),
        );
      } else if (applyErr && !profileErr) {
        setActionError(
          t('vpn.err.savePartialApply', { err: parseErr(applyErr) }, 'Cloud profile saved, but local daemon apply failed: ' + parseErr(applyErr)),
        );
      } else {
        setActionError(t('vpn.err.save', { err: parseErr(applyErr || profileErr) }, 'VPN save error: ' + parseErr(applyErr || profileErr)));
      }

      renderActiveTab(false);
    } finally {
      st.saving = false;
      syncVpnDraftLease();
      renderSaveButtonState();
      if (isSessionStillValid(epoch)) scheduleNextPoll();
    }
  }

  async function runProbe() {
    if (!isPersonalReady() || st.probing || !isHydratedForSave() || isUnsupportedRuntime()) return;
    st.probing = true;
    st.pollSeq += 1;
    clearPollTimer();
    const epoch = currentAuthEpoch();
    setActionError(null);
    const btn = $('vpn-btn-probe');
    if (btn) {
      btn.disabled = true;
      btn.textContent = t('vpn.btn.probing', null, 'Probing…');
    }
    try {
      const items = await invoke('cmd_vpn_probe', { group: GROUP_NODE_SELECT });
      if (!isSessionStillValid(epoch)) return;
      st.probes = Array.isArray(items) ? items : [];
      st.probeUpdatedAt = Date.now();
      if (st.tab === 'proxies') {
        renderProbeResults();
        renderGroupsGrid();
      }
    } catch (err) {
      if (!isSessionStillValid(epoch)) return;
      setActionError(t('vpn.err.probe', { err: parseErr(err) }, 'VPN probe error: ' + parseErr(err)));
    } finally {
      st.probing = false;
      if (btn) {
        btn.disabled = !isHydratedForSave() || isUnsupportedRuntime();
        btn.textContent = t('vpn.btn.probeAll', null, '⚡ Test All');
      }
      if (isSessionStillValid(epoch)) scheduleNextPoll();
    }
  }

  async function saveAdminNode(nodeId) {
    const nd = st.adminNodeDrafts[nodeId];
    if (!nd) return;
    const epoch = currentAuthEpoch();
    st.pollSeq += 1;
    setActionError(null);
    setNotice(null);
    try {
      const flowPort = parseStrictPort(nd.vpn_flow_port);
      const rawMult = Number(nd.vpn_traffic_multiplier);
      const mult = Number.isFinite(rawMult) ? Math.max(0, Math.min(100, rawMult)) : 1.0;
      const update = {
        vpn_role: nd.vpn_role || 'none',
        vpn_region: String(nd.vpn_region || '').trim() || null,
        vpn_region_label: String(nd.vpn_region_label || '').trim() || null,
        vpn_public_host: String(nd.vpn_public_host || '').trim() || null,
        vpn_flow_port: flowPort,
        vpn_traffic_multiplier: mult,
        enabled_protocols: (nd.enabled_protocols || []).slice(),
        vpn_endpoints: (nd.vpn_endpoints || []).map((ep) => ({
          protocol: ep.protocol,
          port: parseStrictPort(ep.port) || 443,
        })),
      };
      await invoke('cmd_vpn_admin_node_update', { nodeId, update });
      if (!isSessionStillValid(epoch)) return;
      nd.dirty = false;
      syncVpnDraftLease();
      setNotice(t('vpn.notice.nodeSaved', null, 'Node VPN configuration saved.'));
      await fetchAdminData();
      if (!isSessionStillValid(epoch)) return;
      await refreshLive(false);
    } catch (err) {
      if (!isSessionStillValid(epoch)) return;
      setActionError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
    }
  }

  async function saveTransitPolicy() {
    const epoch = currentAuthEpoch();
    st.pollSeq += 1;
    setActionError(null);
    setNotice(null);
    try {
      const tf = st.transitFormDraft;
      const mode = tf.mode || 'auto';
      const policy = {
        target_exit_node_id: tf.target_exit_node_id ? tf.target_exit_node_id : null,
        target_user_id: tf.target_user_id ? tf.target_user_id : null,
        mode,
        pinned_entry_node_ids: mode === 'direct_only' ? [] : tf.pinned_entry_node_ids.slice(),
        protocol_order: tf.protocol_order.slice(),
        forbid_direct_udp: Boolean(tf.forbid_direct_udp),
        delete: false,
      };
      const res = await invoke('cmd_vpn_admin_transit_upsert', { policy });
      if (!isSessionStillValid(epoch)) return;
      st.adminTransit = (res && res.policies) || [];
      st.transitFormDraft = defaultTransitFormDraft();
      syncVpnDraftLease();
      setNotice(t('vpn.notice.transitSaved', null, 'Transit policy updated.'));
      renderAdminTransit();
    } catch (err) {
      if (!isSessionStillValid(epoch)) return;
      setActionError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
    }
  }

  async function deleteTransitPolicy(pol) {
    const epoch = currentAuthEpoch();
    st.pollSeq += 1;
    setActionError(null);
    setNotice(null);
    try {
      const res = await invoke('cmd_vpn_admin_transit_upsert', {
        policy: {
          id: pol.id,
          target_exit_node_id: pol.target_exit_node_id || null,
          target_user_id: pol.target_user_id || null,
          mode: pol.mode || 'auto',
          pinned_entry_node_ids: [],
          protocol_order: [],
          forbid_direct_udp: false,
          delete: true,
        },
      });
      if (!isSessionStillValid(epoch)) return;
      st.adminTransit = (res && res.policies) || [];
      setNotice(t('vpn.notice.transitSaved', null, 'Transit policy updated.'));
      renderAdminTransit();
    } catch (err) {
      if (!isSessionStillValid(epoch)) return;
      setActionError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
    }
  }

  async function saveAdminGrant(userId) {
    const gd = st.adminGrantDrafts[userId];
    if (!gd) return;
    const epoch = currentAuthEpoch();
    st.pollSeq += 1;
    setActionError(null);
    setNotice(null);
    try {
      // Preserve exact server `traffic_quota_bytes` & `expires_at_ms` unless explicitly edited.
      let quotaBytes;
      if (!gd.traffic_quota_edited) {
        quotaBytes = gd.raw_traffic_quota_bytes;
      } else {
        const qGb = Number(gd.traffic_quota_gb);
        quotaBytes =
          String(gd.traffic_quota_gb || '').trim() !== '' && Number.isFinite(qGb) && qGb > 0
            ? Math.round(qGb * BYTES_PER_GB)
            : null;
      }
      const expiresAtMs = gd.expires_at_edited
        ? dateInputToMs(gd.expires_at_date)
        : gd.raw_expires_at_ms;
      const speedLimit = gd.speed_limit_edited
        ? positiveIntOrNull(gd.speed_limit_mbps)
        : gd.raw_speed_limit_mbps;
      const resetDay = gd.traffic_reset_day_edited
        ? Math.max(1, Math.min(28, Math.floor(Number(gd.traffic_reset_day) || 1)))
        : gd.raw_traffic_reset_day;
      const deviceLimit = gd.device_limit_edited
        ? positiveIntOrNull(gd.device_limit)
        : gd.raw_device_limit;
      const maxFlows = gd.max_flows_edited
        ? positiveIntOrNull(gd.max_concurrent_flows)
        : gd.raw_max_concurrent_flows;

      const updated = await invoke('cmd_vpn_admin_grant_update', {
        userId,
        update: {
          allowed_exit_node_ids: (gd.allowed_exit_node_ids || []).slice(),
          allowed_entry_node_ids: (gd.allowed_entry_node_ids || []).slice(),
          allow_direct_exit: Boolean(gd.allow_direct_exit),
          speed_limit_mbps: speedLimit,
          traffic_quota_bytes: quotaBytes,
          traffic_reset_day: resetDay,
          device_limit: deviceLimit,
          max_concurrent_flows: maxFlows,
          expires_at_ms: expiresAtMs,
          suspended: Boolean(gd.suspended),
        },
      });
      if (!isSessionStillValid(epoch)) return;
      gd.dirty = false;
      syncVpnDraftLease();
      setNotice(t('vpn.notice.grantSaved', { rev: updated.credential_rev || 0 }, 'Account grant saved (rev ' + (updated.credential_rev || 0) + ').'));
      await fetchAdminData();
    } catch (err) {
      if (!isSessionStillValid(epoch)) return;
      setActionError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
    }
  }

  async function resetAdminGrantTraffic(userId) {
    const epoch = currentAuthEpoch();
    st.pollSeq += 1;
    setActionError(null);
    setNotice(null);
    try {
      await invoke('cmd_vpn_admin_grant_reset_traffic', { userId });
      if (!isSessionStillValid(epoch)) return;
      setNotice(t('vpn.grants.trafficResetDone', null, 'Traffic counter reset to 0.'));
      await fetchAdminData();
      if (!isSessionStillValid(epoch)) return;
      await refreshLive(false);
    } catch (err) {
      if (!isSessionStillValid(epoch)) return;
      setActionError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
    }
  }

  function stopPollingAndClear() {
    st.pollSeq += 1;
    st.adminFetchSeq += 1;
    st.ruleEvalSeq += 1;
    st.templateSyncSeq += 1;
    st.templateSwitchSeq += 1;
    clearPollTimer();
    clearRuleEvalTimer();

    st.topology = null;
    st.localStatus = null;
    st.hasStatus = false;
    st.hasTopology = false;
    st.initialLoadSettled = false;
    st.hydrating = false;
    st.statusUpdatedAt = 0;
    st.topologyUpdatedAt = 0;
    st.lastNonOffGatewayMode = 'proxy';
    st.templates = [];
    st.templatesById = Object.assign(Object.create(null), { [NONE_TEMPLATE_PRESET]: BUILTIN_NONE_TEMPLATE });
    st.templateInFlight = Object.create(null);
    st.probes = [];
    st.probeUpdatedAt = 0;
    st.adminNodes = [];
    st.adminGrants = [];
    st.adminTransit = [];
    st.adminNodeDrafts = Object.create(null);
    st.adminGrantDrafts = Object.create(null);
    st.transitFormDraft = defaultTransitFormDraft();
    st.adminLoaded = false;
    st.wasAdmin = false;
    st.groupSelectSeq = Object.create(null);
    st.groupSelectPending = Object.create(null);
    st.groupSelectBusy = Object.create(null);
    st.groupSelectRollback = Object.create(null);
    st.expandedGroups = { [GROUP_NODE_SELECT]: true };
    st.groupSearch = '';
    st.ruleSearch = '';
    st.ruleTestQuery = '';
    st.ruleTestResult = null;
    st.ruleTestLoading = false;
    st.statusLoadError = null;
    st.topologyLoadError = null;
    st.actionError = null;
    st.runtimeError = null;
    drafts.resetAll();
    syncVpnDraftLease();
    setNotice(null);
    renderErrorBanner();

    // Clear all account-scoped DOM containers and inputs.
    for (const id of [
      'vpn-groups-grid',
      'vpn-probe-results',
      'vpn-connections-list',
      'vpn-rules-list',
      'vpn-rule-test-result',
      'vpn-templates-list',
      'vpn-admin-nodes-list',
      'vpn-admin-transit-list',
      'vpn-admin-grants-list',
      'vpn-quota-badges',
      'vpn-quota-multipliers',
    ]) {
      const el = $(id);
      if (el) el.replaceChildren();
    }
    for (const id of ['vpn-probe-results', 'vpn-rule-test-result', 'vpn-quota-bar', 'vpn-convergence-chip']) {
      const el = $(id);
      if (el) el.hidden = true;
    }
    for (const id of ['vpn-stat-exit', 'vpn-stat-path', 'vpn-stat-traffic', 'vpn-stat-flows', 'vpn-conn-summary']) {
      const el = $(id);
      if (el) el.textContent = '—';
    }
    const quotaTxt = $('vpn-quota-text');
    if (quotaTxt) quotaTxt.textContent = '';
    const rulesCount = $('vpn-rules-count');
    if (rulesCount) rulesCount.textContent = '0';
    for (const id of ['vpn-group-search', 'vpn-rule-search', 'vpn-rule-test-input', 'vpn-rule-input']) {
      const el = $(id);
      if (el) el.value = '';
    }

    // Re-sync tab visibility & ARIA state back to Home + Admin Nodes.
    try {
      if (typeof localStorage !== 'undefined' && localStorage) {
        localStorage.removeItem(VPN_SUBTAB_STORAGE_KEY);
      }
    } catch (_) {
      /* ignore */
    }
    switchTab('home', { skipPersist: true });
    switchAdminSubTab('nodes', { skipPersist: true });
    renderHeaderChrome();
  }

  function syncAccessGate(kick) {
    const blocked = isAccessBlocked();
    const ready = isPersonalReady();
    const gate = $('vpn-invited-gate');
    const content = $('vpn-content');
    const actions = $('vpn-head-actions');
    if (blocked) {
      st.lastAccessReady = false;
      stopPollingAndClear();
      show(gate);
      hide(content);
      hide(actions);
      return false;
    }
    hide(gate);
    if (!ready) {
      st.lastAccessReady = false;
      stopPollingAndClear();
      hide(content);
      hide(actions);
      return false;
    }
    show(content);
    show(actions);
    const becameReady = !st.lastAccessReady;
    st.lastAccessReady = true;
    renderSaveButtonState();
    if (kick && becameReady && currentView() === 'vpn' && !document.hidden) {
      void refreshLive(true);
    }
    return true;
  }

  function wire() {
    const refreshBtn = $('vpn-btn-refresh');
    if (refreshBtn) refreshBtn.addEventListener('click', () => void refreshLive(true));

    const connRefreshBtn = $('vpn-conn-refresh');
    if (connRefreshBtn) connRefreshBtn.addEventListener('click', () => void refreshLive(false));

    const saveBtn = $('vpn-btn-save');
    if (saveBtn) saveBtn.addEventListener('click', () => void saveLocalSettings());

    const probeBtn = $('vpn-btn-probe');
    if (probeBtn) probeBtn.addEventListener('click', () => void runProbe());

    const syncTplBtn = $('vpn-btn-sync-tpl');
    if (syncTplBtn) syncTplBtn.addEventListener('click', () => void syncServerTemplates());

    const syncTplSetBtn = $('vpn-btn-sync-tpl-settings');
    if (syncTplSetBtn) syncTplSetBtn.addEventListener('click', () => void syncServerTemplates());

    const signInBtn = $('vpn-btn-signin-own');
    if (signInBtn) signInBtn.addEventListener('click', () => navigate('onboarding'));

    document.querySelectorAll('#vpn-subtabs .vpn-subtab').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.vpnTab));
    });

    document.querySelectorAll('#vpn-admin-subtabs .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchAdminSubTab(btn.dataset.vpnAdminSub));
    });

    const enabledEl = $('vpn-enabled');
    if (enabledEl) {
      enabledEl.addEventListener('change', () => {
        if (!isHydratedForSave() || isUnsupportedRuntime()) {
          renderControls();
          return;
        }
        const cur = drafts.get('local');
        if (enabledEl.checked) {
          const nextMode = cur.gateway_mode === 'off' ? (st.lastNonOffGatewayMode || 'proxy') : cur.gateway_mode;
          st.lastNonOffGatewayMode = nextMode;
          const patch = { enabled: true, gateway_mode: nextMode };
          if (nextMode === 'tun') patch.system_proxy = false;
          drafts.edit('local', patch);
        } else {
          if (cur.gateway_mode === 'proxy' || cur.gateway_mode === 'tun') {
            st.lastNonOffGatewayMode = cur.gateway_mode;
          }
          drafts.edit('local', { enabled: false, gateway_mode: 'off' });
        }
        renderControls();
        renderHeaderChrome();
      });
    }

    document.querySelectorAll('#vpn-route-mode .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (!isHydratedForSave() || isUnsupportedRuntime()) return;
        drafts.edit('local', { route_mode: btn.dataset.vpnRouteMode || 'rule' });
        renderControls();
        renderHeaderChrome();
        if ((st.ruleTestQuery || '').trim()) scheduleRuleTestEval(0);
      });
    });

    document.querySelectorAll('#vpn-local-mode .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (!isHydratedForSave() || isUnsupportedRuntime()) return;
        const nextMode = normalizeGatewayMode(btn.dataset.vpnLocalMode || 'off');
        if (nextMode === 'off') {
          drafts.edit('local', { gateway_mode: 'off', enabled: false });
        } else {
          st.lastNonOffGatewayMode = nextMode;
          const patch = { gateway_mode: nextMode, enabled: true };
          if (nextMode === 'tun') patch.system_proxy = false;
          drafts.edit('local', patch);
        }
        renderControls();
        renderHeaderChrome();
      });
    });

    const portEl = $('vpn-listen-port');
    if (portEl) {
      portEl.addEventListener('input', () => {
        if (!isHydratedForSave() || isUnsupportedRuntime()) return;
        const raw = portEl.value;
        const parsed = parseStrictPort(raw);
        const patch = { listen_port_input: raw };
        if (parsed !== null) {
          patch.listen_port = parsed;
          setActionError(null);
        }
        drafts.edit('local', patch);
        renderHeaderChrome();
      });
    }

    const bindInput = (id, field, parser, onChanged) => {
      const el = $(id);
      if (!el) return;
      el.addEventListener(el.type === 'checkbox' || el.tagName === 'SELECT' ? 'change' : 'input', () => {
        if (!isHydratedForSave() || isUnsupportedRuntime()) {
          renderControls();
          return;
        }
        const val = el.type === 'checkbox' ? el.checked : (parser ? parser(el.value) : el.value);
        drafts.edit('local', { [field]: val });
        renderControls();
        renderHeaderChrome();
        if (onChanged) onChanged();
      });
    };

    bindInput('vpn-ipv6-policy', 'ipv6_policy', normalizeIpv6Policy);
    bindInput('vpn-system-proxy', 'system_proxy', null);
    bindInput('vpn-system-proxy-quick', 'system_proxy', null);
    bindInput('vpn-allow-lan', 'allow_lan', null);
    bindInput('vpn-cn-bypass', 'cn_bypass', null);
    bindInput('vpn-adblock', 'adblock_enabled', null, () => {
      if ((st.ruleTestQuery || '').trim()) scheduleRuleTestEval(0);
    });

    document.querySelectorAll('#vpn-preset .vpn-seg-btn, #vpn-home-preset .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        void onTemplatePresetSelected(btn.dataset.vpnPreset || DEFAULT_TEMPLATE_PRESET);
      });
    });

    document.querySelectorAll('#vpn-group-sort .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        st.groupSort = btn.dataset.vpnSort === 'latency' ? 'latency' : 'default';
        renderGroupsGrid();
      });
    });

    const expandAllBtn = $('vpn-btn-expand-all');
    if (expandAllBtn) {
      expandAllBtn.addEventListener('click', () => {
        const draft = drafts.get('local');
        const allGroups = buildVisibleTemplateGroups(
          st.topology,
          activeTemplatePayload() || normalizeTemplatePreset(draft.template_preset),
          draft.group_selections || {},
          st.localStatus,
        );
        const visible = filterVisibleGroups(allGroups, st.groupSearch);
        const allOpen = visible.length > 0 && visible.every((g) => st.expandedGroups[g.name] === true);
        for (const g of visible) st.expandedGroups[g.name] = !allOpen;
        renderGroupsGrid();
      });
    }

    const searchEl = $('vpn-group-search');
    if (searchEl) {
      searchEl.addEventListener('input', () => {
        st.groupSearch = searchEl.value || '';
        renderGroupsGrid();
      });
    }

    const ruleSearchEl = $('vpn-rule-search');
    if (ruleSearchEl) {
      ruleSearchEl.addEventListener('input', () => {
        st.ruleSearch = ruleSearchEl.value || '';
        renderRules();
      });
    }

    const ruleTestEl = $('vpn-rule-test-input');
    if (ruleTestEl) {
      ruleTestEl.addEventListener('input', () => {
        st.ruleTestQuery = ruleTestEl.value || '';
        scheduleRuleTestEval(RULE_TEST_DEBOUNCE_MS);
      });
    }

    const addRuleBtn = $('vpn-rule-add');
    const ruleInput = $('vpn-rule-input');
    const addRuleAction = () => {
      if (!ruleInput || !isHydratedForSave() || isUnsupportedRuntime()) return;
      const val = (ruleInput.value || '').trim();
      if (!val) return;
      const check = validateCustomRuleLine(val);
      if (!check.ok) {
        setActionError(t('vpn.rules.invalid', { rule: val }, 'Invalid rule syntax: ' + val));
        return;
      }
      setActionError(null);
      const cur = drafts.get('local');
      const list = Array.isArray(cur.custom_rules) ? cur.custom_rules.slice() : [];
      if (!list.includes(val)) list.unshift(val);
      drafts.edit('local', { custom_rules: list });
      ruleInput.value = '';
      renderRules();
      renderHeaderChrome();
      if ((st.ruleTestQuery || '').trim()) scheduleRuleTestEval(0);
    };
    if (addRuleBtn) addRuleBtn.addEventListener('click', addRuleAction);
    if (ruleInput) {
      ruleInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          addRuleAction();
        }
      });
    }

    const transitExitEl = $('vpn-transit-exit');
    if (transitExitEl) {
      transitExitEl.addEventListener('change', () => {
        st.transitFormDraft.target_exit_node_id = transitExitEl.value || '';
        syncVpnDraftLease();
      });
    }
    const transitUserEl = $('vpn-transit-user');
    if (transitUserEl) {
      transitUserEl.addEventListener('change', () => {
        st.transitFormDraft.target_user_id = transitUserEl.value || '';
        syncVpnDraftLease();
      });
    }
    const transitModeEl = $('vpn-transit-mode');
    if (transitModeEl) {
      transitModeEl.addEventListener('change', () => {
        st.transitFormDraft.mode = transitModeEl.value || 'auto';
        syncVpnDraftLease();
      });
    }
    const transitNoUdpEl = $('vpn-transit-no-udp');
    if (transitNoUdpEl) {
      transitNoUdpEl.addEventListener('change', () => {
        st.transitFormDraft.forbid_direct_udp = Boolean(transitNoUdpEl.checked);
        syncVpnDraftLease();
      });
    }

    const transitSaveBtn = $('vpn-transit-save');
    if (transitSaveBtn) transitSaveBtn.addEventListener('click', () => void saveTransitPolicy());

    if (on) {
      on('identityReset', () => {
        st.lastAccessReady = false;
        stopPollingAndClear();
      });
      on('auth', () => syncAccessGate(true));
      on('status', () => syncAccessGate(true));
      on('deviceView', () => syncAccessGate(true));
    }

    syncAccessGate(false);
    if (currentView && currentView() === 'vpn') {
      restoreVpnSubtabFromRouteOrStorage();
    }

    document.addEventListener('meshharbor:view', (ev) => {
      if (ev.detail === 'vpn') {
        if (!syncAccessGate(false) || document.hidden) return;
        restoreVpnSubtabFromRouteOrStorage();
        renderActiveTab(false);
        void refreshLive(false);
      } else {
        st.pollSeq += 1;
        st.ruleEvalSeq += 1;
        clearPollTimer();
        clearRuleEvalTimer();
      }
    });

    document.addEventListener('meshharbor:daemon-events', (ev) => {
      const detail = ev && ev.detail;
      if (!detail || (!detail.vpn && !detail.config && !detail.reconnected)) return;
      if (currentView() === 'vpn' && !document.hidden && isPersonalReady()) {
        void refreshLive(false);
      }
    });

    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        st.pollSeq += 1;
        st.ruleEvalSeq += 1;
        clearPollTimer();
        clearRuleEvalTimer();
      } else if (currentView() === 'vpn' && syncAccessGate(false)) {
        renderActiveTab(false);
        void refreshLive(false);
      }
    });

    document.addEventListener('meshharbor:lang', () => {
      if (currentView() === 'vpn') renderActiveTab(true);
    });

    root.MeshHarborVpn = {
      getState: () => st,
      getDraft: (key) => drafts.get(key || 'local'),
      switchTab,
      switchAdminSubTab,
      refreshLive,
      saveLocalSettings,
      syncServerTemplates,
      runRuleTestEval,
      saveAdminGrant,
      renderActiveTab,
      hasDirtyDrafts: hasDirtyVpnDrafts,
      hasActiveTimer: () => st.timer !== null || st.ruleEvalTimer !== null,
    };
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', wire);
  } else {
    wire();
  }
})(typeof window !== 'undefined' ? window : globalThis);
