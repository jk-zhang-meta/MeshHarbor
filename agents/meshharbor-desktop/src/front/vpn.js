// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * Smart Mesh VPN & Proxy view for the MeshHarbor Desktop Client (`#/vpn`).
 *
 * Supports BOTH:
 *   - Local device (`local`) via LocalAPI (`cmd_vpn_status`, `cmd_vpn_apply`,
 *     `cmd_vpn_select_group`, `cmd_vpn_probe`) + user profile sync (`cmd_vpn_profile_save`)
 *   - Manageable remote router gateways (`gateway:<agent_id>`) via server API
 *     (`cmd_vpn_gateway_get`, `cmd_vpn_gateway_put`, `cmd_vpn_gateway_probe`)
 *   - Admin management tabs (strictly hidden unless `topology.is_admin === true`):
 *     Node Roles & Multi-Protocol Ingress, Transit Policies, and Dual-Dimension Account Grants.
 *
 * Invariants:
 *   - 100% `document.createElement` + `textContent` (zero raw HTML string injection).
 *   - On-demand chained `setTimeout` (5 s) ONLY while
 *     `currentView() === 'vpn' && !document.hidden && isPersonalReady()`;
 *     immediately cleared on view leave, `document.hidden`, or `identityReset`.
 *   - Strictly isolated per-target draft state so edits never leak between local PC and routers.
 */
(function (root) {
  'use strict';

  const POLL_MS = 5000;
  const BYTES_PER_GB = 1024 * 1024 * 1024;
  const GROUP_NODE_SELECT = '🚀 节点选择';
  const GROUP_AUTO_SELECT = '♻️ 自动选择';
  const GROUP_FAILOVER = '🔄 故障转移';
  const GROUP_LOAD_BALANCE = '⚖️ 负载均衡';
  const GROUP_DOMESTIC = '🧭 国内优先';
  const GROUP_ADBLOCK = '🛡 广告拦截';
  const GROUP_FINAL = '🐟 漏网之鱼';

  const VPN_PROTOCOLS = [
    { id: 'wireguard', label: 'WireGuard', defaultPort: 51820 },
    { id: 'vless_reality', label: 'VLESS-REALITY', defaultPort: 443 },
    { id: 'hysteria2', label: 'Hysteria2', defaultPort: 8443 },
    { id: 'ss2022', label: 'Shadowsocks 2022', defaultPort: 8388 },
  ];

  const REGION_PRESETS = [
    { code: 'JP', label: '🇯🇵 日本' },
    { code: 'US', label: '🇺🇸 美国' },
    { code: 'SG', label: '🇸🇬 新加坡' },
    { code: 'HK', label: '🇭🇰 香港' },
    { code: 'DE', label: '🇩🇪 德国' },
    { code: 'AU', label: '🇦🇺 澳大利亚' },
    { code: 'GB', label: '🇬🇧 英国' },
    { code: 'TW', label: '🇹🇼 台湾' },
    { code: 'KR', label: '🇰🇷 韩国' },
    { code: 'CA', label: '🇨🇦 加拿大' },
    { code: 'NL', label: '🇳🇱 荷兰' },
    { code: 'FR', label: '🇫🇷 法国' },
    { code: 'CH', label: '🇨🇭 瑞士' },
    { code: 'SE', label: '🇸🇪 瑞典' },
    { code: 'IN', label: '🇮🇳 印度' },
    { code: 'MY', label: '🇲🇾 马来西亚' },
    { code: 'TR', label: '🇹🇷 土耳其' },
  ];

  const SERVICE_TEMPLATE_CATALOG = [
    { name: GROUP_ADBLOCK, category: 'base', essential: true, minimal: true, defaultTarget: 'REJECT', offerDirect: true, offerReject: true },
    { name: 'OpenAI · ChatGPT', category: 'ai', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: 'Anthropic · Claude', category: 'ai', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: 'Google · Gemini', category: 'ai', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: 'xAI · Grok', category: 'ai', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: 'Cursor', category: 'ai', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: 'Perplexity', category: 'ai', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: 'Microsoft · Copilot', category: 'ai', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: 'Meta · AI', category: 'ai', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '🤖 其它 AI', category: 'ai', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '🐱 GitHub', category: 'dev_prod', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '🎓 学术检索', category: 'dev_prod', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '📝 Notion', category: 'dev_prod', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '📹 Zoom', category: 'dev_prod', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '🔐 共享认证', category: 'dev_prod', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '📺 YouTube', category: 'media_social', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '🎬 Netflix', category: 'media_social', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '🐭 Disney+', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '🍿 HBO', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '🎬 Prime Video', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '🎵 Spotify', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '📱 TikTok', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '📲 Telegram', category: 'media_social', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '🐦 Twitter', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '📸 Instagram', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '💬 Facebook', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '💬 Discord', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '💬 WhatsApp', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '👽 Reddit', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '🎮 Twitch', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '📺 Bilibili', category: 'media_social', essential: false, defaultTarget: GROUP_DOMESTIC, offerDirect: true, offerReject: false },
    { name: '🎮 Bahamut', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '🍎 Apple', category: 'tech_commerce_gaming', essential: true, defaultTarget: GROUP_DOMESTIC, offerDirect: true, offerReject: false },
    { name: 'Ⓜ️ Microsoft', category: 'tech_commerce_gaming', essential: true, defaultTarget: GROUP_DOMESTIC, offerDirect: true, offerReject: false },
    { name: '🌐 Google 服务', category: 'tech_commerce_gaming', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '🛒 Amazon', category: 'tech_commerce_gaming', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '💰 PayPal', category: 'tech_commerce_gaming', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '🪙 加密货币', category: 'tech_commerce_gaming', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '📰 国际媒体', category: 'tech_commerce_gaming', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: '🎮 Steam', category: 'tech_commerce_gaming', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
    { name: GROUP_DOMESTIC, category: 'base', essential: true, minimal: true, defaultTarget: 'DIRECT', offerDirect: true, offerReject: false },
    { name: GROUP_FINAL, category: 'base', essential: true, minimal: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  ];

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
    return upper ? '🌍 ' + upper : '🌍 其它地区';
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

  const SERVICE_CATEGORY_BY_NAME = new Map(
    SERVICE_TEMPLATE_CATALOG.map((item) => [item.name, item.category]),
  );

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
      };
      exits.push(item);
      exitByDisplay.set('📍 ' + name, item);
    }

    // If mesh_exit_nodes wasn't populated, infer exits from '📍 <name>' members in compiled groups.
    if (!exits.length && rawGroups.length) {
      for (const g of rawGroups) {
        const members = Array.isArray(g && g.members) ? g.members : [];
        for (const m of members) {
          const mName = extractMemberName(m);
          if (!mName.startsWith('📍 ')) continue;
          const bare = mName.slice('📍 '.length).trim();
          if (!bare || seenExit.has(bare)) continue;
          seenExit.add(bare);
          const item = { node_id: bare, name: bare, region: '', region_label: '' };
          exits.push(item);
          exitByDisplay.set(mName, item);
        }
      }
    }

    if (!exits.length) return null;

    // Pair exits with region groups already compiled by the daemon (e.g. "Hong Kong", "🇯🇵 日本").
    const regions = [];
    for (const g of rawGroups) {
      if (!g || typeof g.name !== 'string' || !g.name) continue;
      if (META_GROUP_NAMES.has(g.name) || SERVICE_CATEGORY_BY_NAME.has(g.name)) continue;
      const members = Array.isArray(g.members) ? g.members.map(extractMemberName).filter(Boolean) : [];
      const exitIds = [];
      for (const m of members) {
        const hit = exitByDisplay.get(m);
        if (hit) {
          pushUnique(exitIds, hit.node_id);
          if (!hit.region_label) hit.region_label = g.name;
        }
      }
      if (exitIds.length) {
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
      let category = 'region';
      if (META_GROUP_NAMES.has(g.name)) {
        category = 'meta';
      } else if (SERVICE_CATEGORY_BY_NAME.has(g.name)) {
        category = SERVICE_CATEGORY_BY_NAME.get(g.name);
      }
      out.push({
        name: g.name,
        category,
        kind,
        editable: kind === 'select' && opts.length > 0,
        options: opts,
        selected,
      });
    }
    return out;
  }

  function buildVisibleTemplateGroups(topology, preset, selections, localStatus) {
    const normPreset = String(preset || 'full').toLowerCase();
    let selMap = selections && typeof selections === 'object' ? selections : {};
    let effectiveTopo = topology;
    if (!effectiveTopo && localStatus) {
      const derived = deriveFallbackTopologyFromStatus(localStatus);
      if (derived && derived.exits.length > 0) {
        effectiveTopo = derived;
        selMap = Object.assign({}, extractLocalGroupSelections(localStatus), selMap);
      } else {
        const localGroups = buildGroupsFromLocalStatus(localStatus, selMap);
        if (localGroups.length > 0) return localGroups;
      }
    }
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
    const regionNames = [...regionBuckets.keys()];
    const groups = [];

    const mainOpts = [];
    for (const m of [GROUP_AUTO_SELECT, GROUP_FAILOVER, GROUP_LOAD_BALANCE]) pushUnique(mainOpts, m);
    for (const r of regionNames) pushUnique(mainOpts, r);
    for (const e of exitDisplayNames) pushUnique(mainOpts, e);
    pushUnique(mainOpts, 'DIRECT');

    const mainSel = selMap[GROUP_NODE_SELECT];
    groups.push({
      name: GROUP_NODE_SELECT,
      category: 'meta',
      kind: 'select',
      editable: true,
      options: mainOpts,
      selected: mainSel && mainOpts.includes(mainSel) ? mainSel : (mainOpts[0] || 'DIRECT'),
    });
    groups.push({
      name: GROUP_AUTO_SELECT,
      category: 'meta',
      kind: 'url_test',
      editable: false,
      options: exitDisplayNames,
      selected: exitDisplayNames[0] || 'DIRECT',
    });
    groups.push({
      name: GROUP_FAILOVER,
      category: 'meta',
      kind: 'fallback',
      editable: false,
      options: exitDisplayNames,
      selected: exitDisplayNames[0] || 'DIRECT',
    });
    groups.push({
      name: GROUP_LOAD_BALANCE,
      category: 'meta',
      kind: 'load_balance',
      editable: false,
      options: exitDisplayNames,
      selected: exitDisplayNames[0] || 'DIRECT',
    });

    for (const [regionName, members] of regionBuckets.entries()) {
      const chosen = selMap[regionName];
      groups.push({
        name: regionName,
        category: 'region',
        kind: 'select',
        editable: members.length > 1,
        options: members,
        selected: chosen && members.includes(chosen) ? chosen : (members[0] || 'DIRECT'),
      });
    }

    for (const def of SERVICE_TEMPLATE_CATALOG) {
      if (normPreset === 'minimal' && !def.minimal) continue;
      if (normPreset === 'essential' && !def.essential) continue;
      const opts = [];
      if (def.name === GROUP_ADBLOCK) {
        pushUnique(opts, 'REJECT');
        pushUnique(opts, 'DIRECT');
      } else if (def.name === GROUP_DOMESTIC) {
        pushUnique(opts, 'DIRECT');
        pushUnique(opts, GROUP_NODE_SELECT);
        for (const r of regionNames) pushUnique(opts, r);
      } else {
        pushUnique(opts, def.defaultTarget);
        pushUnique(opts, GROUP_NODE_SELECT);
        pushUnique(opts, GROUP_AUTO_SELECT);
        pushUnique(opts, GROUP_FAILOVER);
        pushUnique(opts, GROUP_LOAD_BALANCE);
        for (const r of regionNames) pushUnique(opts, r);
        for (const e of exitDisplayNames) pushUnique(opts, e);
        if (def.offerDirect) pushUnique(opts, 'DIRECT');
        if (def.offerReject) pushUnique(opts, 'REJECT');
      }
      const chosen = selMap[def.name];
      groups.push({
        name: def.name,
        category: def.category,
        kind: 'select',
        editable: true,
        options: opts,
        selected: chosen && opts.includes(chosen) ? chosen : def.defaultTarget,
      });
    }

    return groups;
  }

  function defaultLocalDraft() {
    return {
      kind: 'local',
      enabled: false,
      gateway_mode: 'off',
      route_mode: 'rule',
      listen_port: 7890,
      system_proxy: false,
      allow_lan: false,
      ipv6_policy: 'prefer_ipv4',
      cn_bypass: true,
      adblock_enabled: false,
      template_preset: 'full',
      group_selections: {},
      custom_rules: [],
      dirty: false,
    };
  }

  function defaultGatewayDraft(agentId) {
    return {
      kind: 'gateway',
      agent_id: agentId,
      enabled: false,
      gateway_mode: 'router_mix',
      route_mode: 'rule',
      lan_fail_policy: 'availability_first',
      dns_port: 5353,
      cn_bypass: true,
      ipv6_redir: false,
      adblock_enabled: false,
      allow_lan_proxy: false,
      entitlement_user_id: '',
      template_preset: 'full',
      group_selections: {},
      custom_rules: [],
      dirty: false,
    };
  }

  function createTargetDraftStore() {
    const map = Object.create(null);
    return {
      get(key) {
        if (!map[key]) {
          map[key] = key === 'local'
            ? defaultLocalDraft()
            : defaultGatewayDraft(key.replace(/^gateway:/, ''));
        }
        return map[key];
      },
      patch(key, partial) {
        const cur = this.get(key);
        const next = Object.assign({}, cur, partial);
        if (partial && partial.group_selections) {
          next.group_selections = Object.assign({}, partial.group_selections);
        }
        if (partial && Array.isArray(partial.custom_rules)) {
          next.custom_rules = partial.custom_rules.slice();
        }
        map[key] = next;
        return next;
      },
      setGroupSelection(key, group, member) {
        const cur = this.get(key);
        const nextSel = Object.assign({}, cur.group_selections, { [group]: member });
        return this.patch(key, { group_selections: nextSel, dirty: true });
      },
      resetAll() {
        for (const k of Object.keys(map)) delete map[k];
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
    const p = Number(m[1]);
    return Number.isInteger(p) && p >= 1 && p <= 65535 ? p : 7890;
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

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      POLL_MS,
      BYTES_PER_GB,
      VPN_PROTOCOLS,
      REGION_PRESETS,
      SERVICE_TEMPLATE_CATALOG,
      GROUP_NODE_SELECT,
      GROUP_AUTO_SELECT,
      GROUP_FAILOVER,
      GROUP_LOAD_BALANCE,
      GROUP_DOMESTIC,
      GROUP_ADBLOCK,
      GROUP_FINAL,
      regionLabelForCode,
      extractLocalGroupSelections,
      deriveFallbackTopologyFromStatus,
      buildVisibleTemplateGroups,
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

  const drafts = createTargetDraftStore();

  const st = {
    targetKey: 'local',
    tab: 'routing',
    groupSearch: '',
    groupCat: 'all',
    topology: null,
    localStatus: null,
    gatewaysById: Object.create(null),
    probesByTarget: Object.create(null),
    adminNodes: [],
    adminGrants: [],
    adminTransit: [],
    adminNodeDrafts: Object.create(null),
    adminGrantDrafts: Object.create(null),
    timer: null,
    pollSeq: 0,
    saving: false,
    probing: false,
    error: null,
    notice: null,
    lastAccessReady: false,
  };

  function isPersonalReady() {
    if (R.isPersonalAuthorized) return R.isPersonalAuthorized();
    const s = get ? get('status') : null;
    return Boolean(s && s.enrolled && s.personal_enrolled !== false);
  }

  function isAccessBlocked() {
    if (R.getAppMode) {
      const m = R.getAppMode();
      return m === 'guest' || m === 'idle' || m === 'reauthRequired';
    }
    return false;
  }

  function parseErr(err) {
    if (formatGuiError) return formatGuiError(err);
    return err instanceof Error ? err.message : String(err || 'unknown error');
  }

  function clearPollTimer() {
    if (st.timer !== null) {
      clearTimeout(st.timer);
      st.timer = null;
    }
  }

  function scheduleNextPoll() {
    clearPollTimer();
    if (currentView() !== 'vpn' || document.hidden || !isPersonalReady()) return;
    const epoch = get ? get('authEpoch') : 0;
    st.timer = setTimeout(() => {
      st.timer = null;
      if (currentView() !== 'vpn' || document.hidden || !isPersonalReady()) return;
      if (get && get('authEpoch') !== epoch) return;
      void refreshLive(false);
    }, POLL_MS);
  }

  function activeGatewayId() {
    return st.targetKey.startsWith('gateway:') ? st.targetKey.slice('gateway:'.length) : null;
  }

  function setError(msg) {
    st.error = msg || null;
    const box = $('vpn-error');
    const txt = $('vpn-error-msg');
    if (txt) txt.textContent = st.error || '';
    if (box) box.hidden = !st.error;
  }

  function setNotice(msg) {
    st.notice = msg || null;
    const box = $('vpn-notice');
    const txt = $('vpn-notice-msg');
    if (txt) txt.textContent = st.notice || '';
    if (box) box.hidden = !st.notice;
  }

  function hydrateLocalDraft(force) {
    const cur = drafts.get('local');
    if (cur.dirty && !force) return;
    const ls = st.localStatus;
    const prof = st.topology && st.topology.profile ? st.topology.profile : null;
    drafts.patch('local', {
      enabled: ls ? Boolean(ls.running) : cur.enabled,
      gateway_mode: (ls && ls.gateway_mode) ? ls.gateway_mode : (cur.gateway_mode || 'off'),
      route_mode: (prof && prof.route_mode) || (ls && ls.route_mode) || 'rule',
      listen_port: ls && ls.listen_addr ? parseListenPort(ls.listen_addr) : (cur.listen_port || 7890),
      system_proxy: ls ? Boolean(ls.system_proxy_enabled) : cur.system_proxy,
      allow_lan: ls ? Boolean(ls.allow_lan) : cur.allow_lan,
      ipv6_policy: (prof && prof.ipv6_policy) || 'prefer_ipv4',
      cn_bypass: prof ? prof.cn_bypass !== false : true,
      adblock_enabled: prof ? Boolean(prof.adblock_enabled) : false,
      template_preset: (prof && prof.template_preset) || (ls && ls.template_preset) || 'full',
      group_selections: (prof && prof.group_selections)
        ? Object.assign({}, prof.group_selections)
        : extractLocalGroupSelections(ls),
      custom_rules: (prof && Array.isArray(prof.custom_rules)) ? prof.custom_rules.slice() : [],
      dirty: false,
    });
  }

  function hydrateGatewayDraft(gw, force) {
    if (!gw || !gw.agent_id) return;
    const key = 'gateway:' + gw.agent_id;
    const cur = drafts.get(key);
    if (cur.dirty && !force) return;
    drafts.patch(key, {
      enabled: Boolean(gw.enabled),
      gateway_mode: gw.gateway_mode || 'off',
      route_mode: gw.route_mode || 'rule',
      lan_fail_policy: gw.lan_fail_policy || 'availability_first',
      dns_port: gw.dns_port || 5353,
      cn_bypass: gw.cn_bypass !== false,
      ipv6_redir: Boolean(gw.ipv6_redir),
      adblock_enabled: Boolean(gw.adblock_enabled),
      allow_lan_proxy: Boolean(gw.allow_lan_proxy),
      entitlement_user_id: gw.entitlement_user_id || '',
      template_preset: gw.template_preset || 'full',
      group_selections: Object.assign({}, gw.group_selections || {}),
      custom_rules: Array.isArray(gw.custom_rules) ? gw.custom_rules.slice() : [],
      dirty: false,
    });
  }

  function renderAdminTabVisibility() {
    const admin = isAdminTopology(st.topology);
    document.querySelectorAll('[data-vpn-admin-tab="1"]').forEach((btn) => {
      btn.hidden = !admin;
    });
    if (!admin && st.tab.startsWith('admin-')) {
      switchTab('routing');
    }
  }

  function renderTargetSwitcher() {
    const box = $('vpn-target-switcher');
    const meta = $('vpn-target-meta');
    if (!box) return;
    const gws = (st.topology && Array.isArray(st.topology.manageable_gateways))
      ? st.topology.manageable_gateways
      : [];
    const gwIds = new Set(gws.map((g) => 'gateway:' + g.agent_id));
    if (st.targetKey !== 'local' && !gwIds.has(st.targetKey)) {
      st.targetKey = 'local';
    }

    box.replaceChildren();
    const localBtn = document.createElement('button');
    localBtn.type = 'button';
    localBtn.className = 'vpn-seg-btn' + (st.targetKey === 'local' ? ' active' : '');
    localBtn.dataset.vpnTarget = 'local';
    localBtn.setAttribute('role', 'tab');
    localBtn.setAttribute('aria-selected', st.targetKey === 'local' ? 'true' : 'false');
    localBtn.textContent = t('vpn.target.local', null, 'This Device');
    localBtn.addEventListener('click', () => selectTarget('local'));
    box.appendChild(localBtn);

    for (const gw of gws) {
      const key = 'gateway:' + gw.agent_id;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'vpn-seg-btn' + (st.targetKey === key ? ' active' : '');
      btn.dataset.vpnTarget = key;
      btn.setAttribute('role', 'tab');
      btn.setAttribute('aria-selected', st.targetKey === key ? 'true' : 'false');
      const dot = document.createElement('span');
      dot.className = 'dot ' + (gw.online ? 'dot-on' : 'dot-off');
      const lbl = document.createElement('span');
      lbl.textContent = gw.name + (gw.online ? '' : ' (' + t('vpn.target.offline', null, 'Offline') + ')');
      btn.append(dot, lbl);
      btn.addEventListener('click', () => selectTarget(key));
      box.appendChild(btn);
    }

    if (meta) {
      const rev = st.topology ? st.topology.credential_rev : null;
      meta.textContent = rev != null ? 'cred rev ' + rev : '';
    }
  }

  function renderConvergenceChip() {
    const chip = $('vpn-convergence-chip');
    if (!chip) return;
    const draft = drafts.get(st.targetKey);
    const gwId = activeGatewayId();
    if (gwId) {
      const gw = st.gatewaysById[gwId];
      if (!gw) {
        chip.hidden = true;
        return;
      }
      chip.hidden = false;
      const state = gw.apply_state || 'pending';
      let label;
      let cls = 'chip ';
      if (state === 'failed') {
        label = t('vpn.state.failed', null, 'Failed');
        cls += 'chip-warn';
      } else if (state === 'applied' && gw.applied_rev >= gw.desired_rev) {
        label = draft.dirty
          ? t('vpn.state.saved', null, 'Saved') + ' *'
          : t('vpn.state.applied', null, 'Applied');
        cls += 'chip-ok';
      } else {
        label = t('vpn.state.pending', null, 'Pending');
        cls += 'chip-warn';
      }
      chip.className = cls;
      chip.textContent = label + ' · ' + t('vpn.state.rev', { applied: gw.applied_rev || 0, desired: gw.desired_rev || 0 }, 'rev ' + (gw.applied_rev || 0) + '/' + (gw.desired_rev || 0));
      return;
    }

    const ls = st.localStatus;
    if (!ls) {
      chip.hidden = true;
      return;
    }
    chip.hidden = false;
    const lState = String(ls.apply_state || (ls.running ? 'applied' : 'saved')).toLowerCase();
    if (lState === 'failed' || ls.apply_error) {
      chip.className = 'chip chip-warn';
      chip.textContent = t('vpn.state.failed', null, 'Failed');
    } else if (lState === 'pending') {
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

  function renderSummaryBar() {
    const exitEl = $('vpn-stat-exit');
    const pathEl = $('vpn-stat-path');
    const trafficEl = $('vpn-stat-traffic');
    const flowsEl = $('vpn-stat-flows');
    const entries = (st.topology && st.topology.entries) || [];
    const gwId = activeGatewayId();

    if (gwId) {
      const gw = st.gatewaysById[gwId];
      const firstPath = gw && Array.isArray(gw.active_paths) && gw.active_paths[0]
        ? gw.active_paths[0]
        : (gw && gw.active_path ? gw.active_path : null);
      if (exitEl) exitEl.textContent = firstPath ? (firstPath.target || firstPath.exit_id || firstPath.exit_node_id || '—') : '—';
      if (pathEl) {
        const formatted = formatActivePath(firstPath, entries);
        pathEl.textContent = formatted;
        pathEl.title = formatted;
      }
      if (trafficEl) trafficEl.textContent = gw && gw.online ? t('vpn.target.gatewayTag', null, 'Router') : t('vpn.target.offline', null, 'Offline');
      if (flowsEl) flowsEl.textContent = gw ? String((gw.active_paths || []).length) : '—';
      return;
    }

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
  }

  function renderControls() {
    const draft = drafts.get(st.targetKey);
    const gwId = activeGatewayId();
    const titleEl = $('vpn-controls-title');
    const localBlock = $('vpn-local-controls');
    const gwBlock = $('vpn-gateway-controls');

    if (gwId) {
      const gw = st.gatewaysById[gwId];
      const gName = gw ? gw.agent_name : gwId;
      if (titleEl) titleEl.textContent = t('vpn.controls.titleGateway', { name: gName }, 'Remote Router Gateway — ' + gName);
      if (localBlock) localBlock.hidden = true;
      if (gwBlock) gwBlock.hidden = false;
    } else {
      if (titleEl) titleEl.textContent = t('vpn.controls.title', null, 'Connection & Routing');
      if (localBlock) localBlock.hidden = false;
      if (gwBlock) gwBlock.hidden = true;
    }

    const enabledEl = $('vpn-enabled');
    if (enabledEl) enabledEl.checked = Boolean(draft.enabled);

    document.querySelectorAll('#vpn-route-mode .vpn-seg-btn').forEach((btn) => {
      const active = btn.dataset.vpnRouteMode === (draft.route_mode || 'rule');
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });

    if (!gwId) {
      document.querySelectorAll('#vpn-local-mode .vpn-seg-btn').forEach((btn) => {
        const active = btn.dataset.vpnLocalMode === (draft.gateway_mode || 'off');
        btn.classList.toggle('active', active);
        btn.setAttribute('aria-pressed', active ? 'true' : 'false');
      });
      const portEl = $('vpn-listen-port');
      if (portEl) portEl.value = String(draft.listen_port || 7890);
      const ipv6El = $('vpn-ipv6-policy');
      if (ipv6El) ipv6El.value = draft.ipv6_policy || 'prefer_ipv4';
      const sysEl = $('vpn-system-proxy');
      if (sysEl) sysEl.checked = Boolean(draft.system_proxy);
      const lanEl = $('vpn-allow-lan');
      if (lanEl) lanEl.checked = Boolean(draft.allow_lan);
      const cnEl = $('vpn-cn-bypass');
      if (cnEl) cnEl.checked = draft.cn_bypass !== false;
      const adEl = $('vpn-adblock');
      if (adEl) adEl.checked = Boolean(draft.adblock_enabled);
    } else {
      document.querySelectorAll('#vpn-gw-mode .vpn-seg-btn').forEach((btn) => {
        const active = btn.dataset.vpnGwMode === (draft.gateway_mode || 'off');
        btn.classList.toggle('active', active);
        btn.setAttribute('aria-pressed', active ? 'true' : 'false');
      });
      const failEl = $('vpn-gw-fail-policy');
      if (failEl) failEl.value = draft.lan_fail_policy || 'availability_first';
      const dnsEl = $('vpn-gw-dns-port');
      if (dnsEl) dnsEl.value = String(draft.dns_port || 5353);
      const cnEl = $('vpn-gw-cn-bypass');
      if (cnEl) cnEl.checked = draft.cn_bypass !== false;
      const v6El = $('vpn-gw-ipv6-redir');
      if (v6El) v6El.checked = Boolean(draft.ipv6_redir);
      const adEl = $('vpn-gw-adblock');
      if (adEl) adEl.checked = Boolean(draft.adblock_enabled);
      const lanEl = $('vpn-gw-allow-lan');
      if (lanEl) lanEl.checked = Boolean(draft.allow_lan_proxy);
      const fwPill = $('vpn-gw-fw-pill');
      const gw = st.gatewaysById[gwId];
      const fw = gw && gw.live_caps && gw.live_caps.firewall_backend ? gw.live_caps.firewall_backend : null;
      if (fwPill) {
        fwPill.hidden = !fw;
        fwPill.textContent = fw ? t('vpn.gw.fwBackend', { backend: fw }, 'Firewall: ' + fw) : '';
      }
    }
  }

  function renderProbeResults() {
    const strip = $('vpn-probe-results');
    if (!strip) return;
    const samples = st.probesByTarget[st.targetKey];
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

  function renderGroupsGrid() {
    const draft = drafts.get(st.targetKey);
    const grid = $('vpn-groups-grid');
    const sub = $('vpn-groups-sub');
    if (!grid) return;

    document.querySelectorAll('#vpn-preset .vpn-seg-btn').forEach((btn) => {
      const active = btn.dataset.vpnPreset === (draft.template_preset || 'full');
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });

    const allGroups = buildVisibleTemplateGroups(
      st.topology,
      draft.template_preset || 'full',
      draft.group_selections || {},
      st.localStatus,
    );
    if (sub) {
      sub.textContent = t(
        'vpn.groups.sub',
        { count: allGroups.length },
        allGroups.length + ' zero-subscription groups limited to your authorized Exits & Regions.',
      );
    }

    const q = (st.groupSearch || '').trim().toLowerCase();
    const visible = allGroups.filter((g) => {
      if (st.groupCat !== 'all' && g.category !== st.groupCat) return false;
      if (!q) return true;
      return g.name.toLowerCase().includes(q) || g.selected.toLowerCase().includes(q);
    });

    grid.replaceChildren();
    for (const g of visible) {
      const card = document.createElement('div');
      card.className = 'vpn-group-card' + (g.editable ? '' : ' is-readonly');

      const head = document.createElement('div');
      head.className = 'vpn-group-head';
      const nameEl = document.createElement('span');
      nameEl.className = 'vpn-group-name';
      nameEl.textContent = g.name;
      nameEl.title = g.name;
      const badge = document.createElement('span');
      badge.className = 'chip chip-muted';
      badge.textContent = kindLabel(g.kind);
      head.append(nameEl, badge);
      card.appendChild(head);

      if (g.editable) {
        const sel = document.createElement('select');
        sel.setAttribute('aria-label', g.name);
        for (const opt of g.options) {
          const o = document.createElement('option');
          o.value = opt;
          o.textContent = opt;
          if (opt === g.selected) o.selected = true;
          sel.appendChild(o);
        }
        sel.addEventListener('change', () => {
          const chosen = sel.value;
          drafts.setGroupSelection(st.targetKey, g.name, chosen);
          renderConvergenceChip();
          if (st.targetKey === 'local' && st.localStatus && st.localStatus.running) {
            void invoke('cmd_vpn_select_group', { group: g.name, member: chosen })
              .then((nextStatus) => {
                st.localStatus = nextStatus;
                renderSummaryBar();
              })
              .catch(() => {});
          }
        });
        card.appendChild(sel);
      } else {
        const info = document.createElement('div');
        info.className = 'muted small';
        info.textContent = g.options.length
          ? g.options.join(' · ')
          : t('vpn.groups.noExits', null, 'No visible exits granted for this account.');
        card.appendChild(info);
      }
      grid.appendChild(card);
    }
  }

  function renderRules() {
    const draft = drafts.get(st.targetKey);
    const rules = Array.isArray(draft.custom_rules) ? draft.custom_rules : [];
    const list = $('vpn-rules-list');
    const empty = $('vpn-rules-empty');
    const count = $('vpn-rules-count');
    if (count) count.textContent = String(rules.length);
    if (empty) empty.hidden = rules.length > 0;
    if (!list) return;
    list.replaceChildren();
    rules.forEach((rule, idx) => {
      const pill = document.createElement('span');
      pill.className = 'vpn-rule-pill mono';
      const txt = document.createElement('span');
      txt.textContent = rule;
      const del = document.createElement('button');
      del.type = 'button';
      del.className = 'vpn-rule-del';
      del.setAttribute('aria-label', t('vpn.rules.remove', null, 'Remove'));
      del.textContent = '×';
      del.addEventListener('click', () => {
        const next = rules.filter((_, i) => i !== idx);
        drafts.patch(st.targetKey, { custom_rules: next, dirty: true });
        renderRules();
        renderConvergenceChip();
      });
      pill.append(txt, del);
      list.appendChild(pill);
    });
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
        st.adminNodeDrafts[node.node_id] = {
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
        };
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

      // Role select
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
      roleSel.addEventListener('change', () => { nd.vpn_role = roleSel.value; });
      roleWrap.append(roleLbl, roleSel);

      // Region code select/input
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

      // Region label
      const regLblWrap = document.createElement('div');
      regLblWrap.className = 'vpn-field';
      const regLblTitle = document.createElement('span');
      regLblTitle.className = 'vpn-field-label';
      regLblTitle.textContent = t('vpn.admin.regionLabel', null, 'Region label');
      const regLblInput = document.createElement('input');
      regLblInput.type = 'text';
      regLblInput.value = nd.vpn_region_label || '';
      regLblInput.placeholder = '🇯🇵 日本';
      regLblInput.addEventListener('input', () => { nd.vpn_region_label = regLblInput.value; });
      regSel.addEventListener('change', () => {
        nd.vpn_region = regSel.value;
        const found = REGION_PRESETS.find((r) => r.code === regSel.value);
        if (found) {
          nd.vpn_region_label = found.label;
          regLblInput.value = found.label;
        }
      });
      regLblWrap.append(regLblTitle, regLblInput);

      // Public host
      const hostWrap = document.createElement('div');
      hostWrap.className = 'vpn-field';
      const hostLbl = document.createElement('span');
      hostLbl.className = 'vpn-field-label';
      hostLbl.textContent = t('vpn.admin.publicHost', null, 'Public host');
      const hostInput = document.createElement('input');
      hostInput.type = 'text';
      hostInput.value = nd.vpn_public_host || '';
      hostInput.placeholder = 'jp1.example.com';
      hostInput.addEventListener('input', () => { nd.vpn_public_host = hostInput.value; });
      hostWrap.append(hostLbl, hostInput);

      // Flow port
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
      portInput.addEventListener('input', () => { nd.vpn_flow_port = portInput.value; });
      portWrap.append(portLbl, portInput);

      // Traffic multiplier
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
      multInput.addEventListener('input', () => { nd.vpn_traffic_multiplier = multInput.value; });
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
          if (cb.checked) {
            if (!nd.enabled_protocols.includes(proto.id)) nd.enabled_protocols.push(proto.id);
            if (!nd.vpn_endpoints.some((e) => e.protocol === proto.id)) {
              nd.vpn_endpoints.push({ protocol: proto.id, port: proto.defaultPort });
            }
          } else {
            nd.enabled_protocols = nd.enabled_protocols.filter((p) => p !== proto.id);
            nd.vpn_endpoints = nd.vpn_endpoints.filter((e) => e.protocol !== proto.id);
          }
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
    const entriesBox = $('vpn-transit-entries-box');
    const protosBox = $('vpn-transit-protos-box');
    const list = $('vpn-admin-transit-list');

    const exitNodes = st.adminNodes.filter((n) => n.vpn_role === 'exit' || n.vpn_role === 'both');
    const entryNodes = st.adminNodes.filter((n) => n.vpn_role === 'entry' || n.vpn_role === 'both');

    if (exitSel) {
      const prev = exitSel.value;
      exitSel.replaceChildren();
      const anyOpt = document.createElement('option');
      anyOpt.value = '';
      anyOpt.textContent = t('vpn.transit.anyExit', null, 'All exits (default)');
      exitSel.appendChild(anyOpt);
      for (const n of exitNodes) {
        const o = document.createElement('option');
        o.value = n.node_id;
        o.textContent = n.name;
        if (n.node_id === prev) o.selected = true;
        exitSel.appendChild(o);
      }
    }

    if (userSel) {
      const prev = userSel.value;
      userSel.replaceChildren();
      const allOpt = document.createElement('option');
      allOpt.value = '';
      allOpt.textContent = t('vpn.transit.allUsers', null, 'All accounts (default)');
      userSel.appendChild(allOpt);
      for (const m of st.adminGrants) {
        const o = document.createElement('option');
        o.value = m.user_id;
        o.textContent = m.display_name || m.username || m.email || m.user_id;
        if (m.user_id === prev) o.selected = true;
        userSel.appendChild(o);
      }
    }

    if (entriesBox) {
      entriesBox.replaceChildren();
      for (const n of entryNodes) {
        const lbl = document.createElement('label');
        lbl.className = 'vpn-check';
        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.dataset.transitEntryId = n.node_id;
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

      const chains = sortTransitChains(pol.transit_chains);
      if (chains.length) {
        const fbChip = document.createElement('span');
        fbChip.className = 'chip ' + (pol.fallback_to_auto === true ? 'chip-warn' : 'chip-muted');
        fbChip.textContent = pol.fallback_to_auto === true
          ? t('vpn.transit.autoFallback', null, 'Auto Fallback')
          : t('vpn.transit.strictFailClosed', null, 'Strict Fail-Closed');
        info.appendChild(fbChip);
      }

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'danger sm';
      delBtn.textContent = t('vpn.transit.delete', null, 'Delete');
      delBtn.addEventListener('click', () => void deleteTransitPolicy(pol));
      head.append(info, delBtn);
      row.appendChild(head);

      if (chains.length) {
        const exitLabel = pol.target_exit_node_id
          ? nodeName(pol.target_exit_node_id)
          : t('vpn.transit.exitSuffix', null, 'Exit');
        const chainStack = document.createElement('div');
        chainStack.className = 'vpn-admin-stack';
        chains.forEach((chain, cIdx) => {
          const cRow = document.createElement('div');
          cRow.className = 'vpn-head-actions';
          const prioChip = document.createElement('span');
          prioChip.className = 'chip ' + (cIdx === 0 ? 'chip-ok' : 'chip-muted');
          prioChip.textContent = cIdx === 0
            ? t('vpn.transit.primaryBadge', { index: 1 }, '#1 Primary')
            : t('vpn.transit.backupBadge', { index: cIdx + 1 }, '#' + (cIdx + 1) + ' Backup');
          const cName = document.createElement('strong');
          cName.textContent = (chain.name && String(chain.name).trim())
            || t('vpn.transit.defaultChainName', { index: cIdx + 1 }, 'Chain #' + (cIdx + 1));
          const regChip = document.createElement('span');
          regChip.className = 'chip chip-muted mono';
          regChip.textContent = Array.isArray(chain.client_regions) && chain.client_regions.length
            ? chain.client_regions.join(',')
            : t('vpn.transit.allRegions', null, 'ALL');
          const hopText = document.createElement('span');
          hopText.className = 'muted small mono';
          const hops = Array.isArray(chain.hop_node_ids) ? chain.hop_node_ids.map(nodeName) : [];
          hopText.textContent = hops.concat([exitLabel]).join(' → ');
          cRow.append(prioChip, cName, regChip, hopText);
          chainStack.appendChild(cRow);
        });
        row.appendChild(chainStack);
      }

      const detail = document.createElement('div');
      detail.className = 'muted small mono';
      const parts = [];
      if (pol.pinned_entry_node_ids && pol.pinned_entry_node_ids.length) {
        parts.push(pol.pinned_entry_node_ids.map(nodeName).join(' > '));
      }
      if (pol.protocol_order && pol.protocol_order.length) {
        parts.push(pol.protocol_order.join(' > '));
      }
      if (pol.forbid_direct_udp) {
        parts.push(t('vpn.transit.forbidUdp', null, 'Forbid direct UDP'));
      }
      if (parts.length || !chains.length) {
        detail.textContent = parts.join(' | ') || '—';
        row.appendChild(detail);
      }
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
        st.adminGrantDrafts[m.user_id] = {
          allowed_exit_node_ids: (m.allowed_exit_node_ids || []).slice(),
          allowed_entry_node_ids: (m.allowed_entry_node_ids || []).slice(),
          allow_direct_exit: Boolean(m.allow_direct_exit),
          speed_limit_mbps: m.speed_limit_mbps != null ? String(m.speed_limit_mbps) : '',
          traffic_quota_gb:
            m.traffic_quota_bytes && m.traffic_quota_bytes > 0
              ? String(Math.round((m.traffic_quota_bytes / BYTES_PER_GB) * 10) / 10)
              : '',
          traffic_reset_day: String(m.traffic_reset_day ? Math.max(1, Math.min(28, m.traffic_reset_day)) : 1),
          device_limit: m.device_limit != null ? String(m.device_limit) : '',
          max_concurrent_flows: m.max_concurrent_flows != null ? String(m.max_concurrent_flows) : '',
          expires_at_date: msToDateInput(m.expires_at_ms),
          suspended: Boolean(m.suspended),
        };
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
      revChip.textContent = 'rev ' + (m.credential_rev || 0);
      who.appendChild(revChip);

      const usedChip = document.createElement('span');
      usedChip.className = 'chip chip-muted mono';
      usedChip.textContent = m.traffic_quota_bytes && m.traffic_quota_bytes > 0
        ? formatTrafficBytes(m.traffic_used_bytes) + ' / ' + formatTrafficBytes(m.traffic_quota_bytes)
        : formatTrafficBytes(m.traffic_used_bytes);
      who.appendChild(usedChip);

      const devChip = document.createElement('span');
      devChip.className = 'chip chip-muted mono';
      devChip.textContent = m.device_limit && m.device_limit > 0
        ? t('vpn.quota.devicesOf', { active: m.active_devices || 0, limit: m.device_limit }, 'Devices ' + (m.active_devices || 0) + '/' + m.device_limit)
        : t('vpn.quota.devicesActive', { active: m.active_devices || 0 }, 'Devices ' + (m.active_devices || 0));
      who.appendChild(devChip);

      if (m.quota_exceeded) {
        const exChip = document.createElement('span');
        exChip.className = 'chip chip-warn';
        exChip.textContent = t('vpn.quota.exceeded', null, 'Quota exceeded');
        who.appendChild(exChip);
      }
      if (m.suspended) {
        const susChip = document.createElement('span');
        susChip.className = 'chip chip-warn';
        susChip.textContent = t('vpn.quota.suspended', null, 'Suspended');
        who.appendChild(susChip);
      }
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

      if (m.is_admin) {
        const note = document.createElement('p');
        note.className = 'muted small';
        note.textContent = t('vpn.grants.adminNote', null, 'Admins automatically access all Exits, Entries, and direct egress.');
        row.appendChild(note);
      } else {
        const body = document.createElement('div');
        body.className = 'vpn-control-row';

        // Allowed Exits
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
            if (cb.checked) {
              if (!gd.allowed_exit_node_ids.includes(n.node_id)) gd.allowed_exit_node_ids.push(n.node_id);
            } else {
              gd.allowed_exit_node_ids = gd.allowed_exit_node_ids.filter((x) => x !== n.node_id);
            }
          });
          const sp = document.createElement('span');
          sp.textContent = n.name;
          lbl.append(cb, sp);
          exBox.appendChild(lbl);
        }
        exWrap.append(exLbl, exBox);

        // Allowed Entries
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
            if (cb.checked) {
              if (!gd.allowed_entry_node_ids.includes(n.node_id)) gd.allowed_entry_node_ids.push(n.node_id);
            } else {
              gd.allowed_entry_node_ids = gd.allowed_entry_node_ids.filter((x) => x !== n.node_id);
            }
          });
          const sp = document.createElement('span');
          sp.textContent = n.name;
          lbl.append(cb, sp);
          enBox.appendChild(lbl);
        }
        enWrap.append(enLbl, enBox);

        // Allow Direct Exit
        const dirWrap = document.createElement('label');
        dirWrap.className = 'vpn-check';
        const dirCb = document.createElement('input');
        dirCb.type = 'checkbox';
        dirCb.checked = Boolean(gd.allow_direct_exit);
        dirCb.addEventListener('change', () => { gd.allow_direct_exit = dirCb.checked; });
        const dirSp = document.createElement('span');
        dirSp.textContent = t('vpn.grants.allowDirect', null, 'Allow Direct Exit');
        dirWrap.append(dirCb, dirSp);

        body.append(exWrap, enWrap, dirWrap);
        row.appendChild(body);

        // Xboard quota / speed / device / expiry / suspend controls
        const qRow = document.createElement('div');
        qRow.className = 'vpn-control-row';
        const mkNumField = (labelKey, fallback, fieldKey, placeholder, min, max) => {
          const w = document.createElement('div');
          w.className = 'vpn-field vpn-field-sm';
          const l = document.createElement('span');
          l.className = 'vpn-field-label';
          l.textContent = t(labelKey, null, fallback);
          const inp = document.createElement('input');
          inp.type = 'number';
          if (min != null) inp.min = String(min);
          if (max != null) inp.max = String(max);
          inp.placeholder = placeholder;
          inp.value = gd[fieldKey] || '';
          inp.addEventListener('input', () => { gd[fieldKey] = inp.value; });
          w.append(l, inp);
          return w;
        };
        const unl = t('vpn.quota.unlimitedShort', null, 'Unlimited');
        qRow.appendChild(mkNumField('vpn.grants.speedLimitMbps', 'Speed (Mbps)', 'speed_limit_mbps', unl, 0, null));
        qRow.appendChild(mkNumField('vpn.grants.trafficQuotaGb', 'Quota (GB)', 'traffic_quota_gb', unl, 0, null));
        qRow.appendChild(mkNumField('vpn.grants.resetDay', 'Reset day', 'traffic_reset_day', '1', 1, 28));
        qRow.appendChild(mkNumField('vpn.grants.deviceLimit', 'Device limit', 'device_limit', unl, 0, null));
        qRow.appendChild(mkNumField('vpn.grants.maxFlows', 'Max flows', 'max_concurrent_flows', '256', 0, null));

        const expWrap = document.createElement('div');
        expWrap.className = 'vpn-field';
        const expLbl = document.createElement('span');
        expLbl.className = 'vpn-field-label';
        expLbl.textContent = t('vpn.grants.expiresAt', null, 'Expires on');
        const expInp = document.createElement('input');
        expInp.type = 'date';
        expInp.value = gd.expires_at_date || '';
        expInp.addEventListener('change', () => { gd.expires_at_date = expInp.value; });
        expWrap.append(expLbl, expInp);
        qRow.appendChild(expWrap);

        const susLbl = document.createElement('label');
        susLbl.className = 'vpn-check';
        const susCb = document.createElement('input');
        susCb.type = 'checkbox';
        susCb.checked = Boolean(gd.suspended);
        susCb.addEventListener('change', () => { gd.suspended = susCb.checked; });
        const susSp = document.createElement('span');
        susSp.textContent = t('vpn.grants.suspended', null, 'Suspend access');
        susLbl.append(susCb, susSp);
        qRow.appendChild(susLbl);

        row.appendChild(qRow);
      }

      list.appendChild(row);
    }
  }

  function renderAll() {
    renderTargetSwitcher();
    renderAdminTabVisibility();
    renderConvergenceChip();
    renderQuotaBar();
    renderSummaryBar();
    renderControls();
    renderProbeResults();
    renderGroupsGrid();
    renderRules();
    if (isAdminTopology(st.topology)) {
      if (st.tab === 'admin-nodes') renderAdminNodes();
      if (st.tab === 'admin-transit') renderAdminTransit();
      if (st.tab === 'admin-grants') renderAdminGrants();
    }
  }

  function switchTab(next) {
    const allowed = ['routing', 'admin-nodes', 'admin-transit', 'admin-grants'];
    let tab = allowed.includes(next) ? next : 'routing';
    if (tab.startsWith('admin-') && !isAdminTopology(st.topology)) {
      tab = 'routing';
    }
    st.tab = tab;
    document.querySelectorAll('#vpn-subtabs .vpn-subtab').forEach((btn) => {
      const active = btn.dataset.vpnTab === tab;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    for (const id of ['routing', 'admin-nodes', 'admin-transit', 'admin-grants']) {
      const panel = $('vpn-panel-' + id);
      if (panel) panel.hidden = id !== tab;
    }
    if (tab.startsWith('admin-') && isPersonalReady() && isAdminTopology(st.topology)) {
      void fetchAdminData();
    }
  }

  function selectTarget(key) {
    if (st.targetKey === key) return;
    st.targetKey = key;
    setNotice(null);
    setError(null);
    renderAll();
    const gwId = activeGatewayId();
    if (gwId && isPersonalReady()) {
      void fetchGateway(gwId, !st.gatewaysById[gwId]);
    }
  }

  async function fetchGateway(agentId, forceHydrate) {
    const epoch = get ? get('authEpoch') : 0;
    try {
      const gw = await invoke('cmd_vpn_gateway_get', { agentId });
      if (!isPersonalReady() || (get && get('authEpoch') !== epoch)) return;
      st.gatewaysById[agentId] = gw;
      hydrateGatewayDraft(gw, forceHydrate);
      if (activeGatewayId() === agentId) {
        renderConvergenceChip();
        renderSummaryBar();
        renderControls();
        renderGroupsGrid();
        renderRules();
      }
    } catch (err) {
      if (!isPersonalReady() || (get && get('authEpoch') !== epoch)) return;
      setError(t('vpn.err.load', { err: parseErr(err) }, 'VPN load error: ' + parseErr(err)));
    }
  }

  async function fetchAdminData() {
    if (!isPersonalReady() || !isAdminTopology(st.topology)) return;
    const epoch = get ? get('authEpoch') : 0;
    try {
      const [nodesRes, grantsRes, transitRes] = await Promise.all([
        invoke('cmd_vpn_admin_nodes'),
        invoke('cmd_vpn_admin_grants'),
        invoke('cmd_vpn_admin_transit_list'),
      ]);
      if (!isPersonalReady() || (get && get('authEpoch') !== epoch)) return;
      st.adminNodes = (nodesRes && nodesRes.nodes) || [];
      st.adminGrants = (grantsRes && grantsRes.members) || [];
      st.adminTransit = (transitRes && transitRes.policies) || [];
      st.adminNodeDrafts = Object.create(null);
      st.adminGrantDrafts = Object.create(null);
      renderAdminNodes();
      renderAdminTransit();
      renderAdminGrants();
    } catch (err) {
      if (!isPersonalReady() || (get && get('authEpoch') !== epoch)) return;
      setError(t('vpn.err.load', { err: parseErr(err) }, 'VPN load error: ' + parseErr(err)));
    }
  }

  async function refreshLive(forceHydrate) {
    if (!isPersonalReady()) return;
    const seq = ++st.pollSeq;
    const epoch = get ? get('authEpoch') : 0;
    try {
      const [topoRes, statusRes] = await Promise.allSettled([
        invoke('cmd_vpn_topology'),
        invoke('cmd_vpn_status'),
      ]);
      if (seq !== st.pollSeq || !isPersonalReady() || (get && get('authEpoch') !== epoch)) return;

      if (topoRes.status === 'fulfilled' && topoRes.value) {
        st.topology = topoRes.value;
      }
      if (statusRes.status === 'fulfilled' && statusRes.value) {
        st.localStatus = statusRes.value;
      }
      if (topoRes.status === 'rejected' && statusRes.status === 'rejected') {
        setError(t('vpn.err.load', { err: parseErr(topoRes.reason) }, 'VPN load error: ' + parseErr(topoRes.reason)));
      } else {
        setError(null);
      }

      hydrateLocalDraft(Boolean(forceHydrate));
      const gwId = activeGatewayId();
      if (gwId) {
        await fetchGateway(gwId, Boolean(forceHydrate));
      }
      renderAll();
    } finally {
      if (seq === st.pollSeq && (!get || get('authEpoch') === epoch)) {
        scheduleNextPoll();
      }
    }
  }

  async function saveActiveTarget() {
    if (!isPersonalReady() || st.saving) return;
    st.saving = true;
    setError(null);
    setNotice(null);
    const saveBtn = $('vpn-btn-save');
    if (saveBtn) saveBtn.disabled = true;
    try {
      const draft = drafts.get(st.targetKey);
      const gwId = activeGatewayId();
      if (!gwId) {
        const profilePayload = {
          route_mode: draft.route_mode || 'rule',
          template_preset: draft.template_preset || 'full',
          group_selections: Object.assign({}, draft.group_selections || {}),
          custom_rules: (draft.custom_rules || []).slice(),
          adblock_enabled: Boolean(draft.adblock_enabled),
          cn_bypass: draft.cn_bypass !== false,
          ipv6_policy: draft.ipv6_policy || 'prefer_ipv4',
        };
        const savedProfile = await invoke('cmd_vpn_profile_save', { profile: profilePayload }).catch(() => null);
        if (savedProfile && st.topology) {
          st.topology = Object.assign({}, st.topology, { profile: savedProfile });
        }
        const applyReq = {
          enabled: Boolean(draft.enabled),
          gateway_mode: draft.gateway_mode || 'off',
          route_mode: draft.route_mode || 'rule',
          listen_port: Math.max(1, Math.min(65535, Number(draft.listen_port) || 7890)),
          allow_lan: Boolean(draft.allow_lan),
          system_proxy: Boolean(draft.system_proxy),
          template_preset: draft.template_preset || 'full',
          group_selections: Object.assign({}, draft.group_selections || {}),
          custom_rules: (draft.custom_rules || []).slice(),
          cn_bypass: draft.cn_bypass !== false,
          adblock_enabled: Boolean(draft.adblock_enabled),
          ipv6_policy: draft.ipv6_policy || 'prefer_ipv4',
        };
        const status = await invoke('cmd_vpn_apply', { req: applyReq });
        st.localStatus = status;
        drafts.patch('local', { dirty: false });
        setNotice(t('vpn.notice.localSaved', null, 'Local VPN settings saved and applied.'));
      } else {
        const curGw = st.gatewaysById[gwId];
        const gwConfig = {
          expected_desired_rev: curGw ? curGw.desired_rev : null,
          enabled: Boolean(draft.enabled),
          gateway_mode: draft.gateway_mode || 'off',
          route_mode: draft.route_mode || 'rule',
          template_preset: draft.template_preset || 'full',
          group_selections: Object.assign({}, draft.group_selections || {}),
          custom_rules: (draft.custom_rules || []).slice(),
          lan_fail_policy: draft.lan_fail_policy || 'availability_first',
          cn_bypass: draft.cn_bypass !== false,
          ipv6_redir: Boolean(draft.ipv6_redir),
          adblock_enabled: Boolean(draft.adblock_enabled),
          dns_port: Math.max(1, Math.min(65535, Number(draft.dns_port) || 5353)),
          allow_lan_proxy: Boolean(draft.allow_lan_proxy),
          entitlement_user_id: draft.entitlement_user_id || null,
        };
        const savedGw = await invoke('cmd_vpn_gateway_put', { agentId: gwId, config: gwConfig });
        st.gatewaysById[gwId] = savedGw;
        hydrateGatewayDraft(savedGw, true);
        setNotice(t('vpn.notice.gatewaySaved', { rev: savedGw.desired_rev }, 'Gateway config rev ' + savedGw.desired_rev + ' saved and pushed.'));
      }
      renderAll();
    } catch (err) {
      setError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
    } finally {
      st.saving = false;
      if (saveBtn) saveBtn.disabled = false;
    }
  }

  async function runProbe() {
    if (!isPersonalReady() || st.probing) return;
    st.probing = true;
    setError(null);
    const btn = $('vpn-btn-probe');
    if (btn) {
      btn.disabled = true;
      btn.textContent = t('vpn.btn.probing', null, 'Probing…');
    }
    try {
      const gwId = activeGatewayId();
      if (!gwId) {
        const items = await invoke('cmd_vpn_probe', { group: GROUP_NODE_SELECT });
        st.probesByTarget.local = Array.isArray(items) ? items : [];
      } else {
        const ans = await invoke('cmd_vpn_gateway_probe', {
          agentId: gwId,
          req: { group_or_exits: [], timeout_ms: 5000 },
        });
        st.probesByTarget[st.targetKey] = (ans && Array.isArray(ans.results)) ? ans.results : [];
      }
      renderProbeResults();
    } catch (err) {
      setError(t('vpn.err.probe', { err: parseErr(err) }, 'VPN probe error: ' + parseErr(err)));
    } finally {
      st.probing = false;
      if (btn) {
        btn.disabled = false;
        btn.textContent = t('vpn.btn.probe', null, 'Probe');
      }
    }
  }

  async function saveAdminNode(nodeId) {
    const nd = st.adminNodeDrafts[nodeId];
    if (!nd) return;
    setError(null);
    setNotice(null);
    try {
      const flowPort = Number(nd.vpn_flow_port);
      const rawMult = Number(nd.vpn_traffic_multiplier);
      const mult = Number.isFinite(rawMult) ? Math.max(0, Math.min(100, rawMult)) : 1.0;
      const update = {
        vpn_role: nd.vpn_role || 'none',
        vpn_region: String(nd.vpn_region || '').trim() || null,
        vpn_region_label: String(nd.vpn_region_label || '').trim() || null,
        vpn_public_host: String(nd.vpn_public_host || '').trim() || null,
        vpn_flow_port: Number.isInteger(flowPort) && flowPort >= 1 && flowPort <= 65535 ? flowPort : null,
        vpn_traffic_multiplier: mult,
        enabled_protocols: (nd.enabled_protocols || []).slice(),
        vpn_endpoints: (nd.vpn_endpoints || []).map((ep) => ({
          protocol: ep.protocol,
          port: Math.max(1, Math.min(65535, Number(ep.port) || 443)),
        })),
      };
      await invoke('cmd_vpn_admin_node_update', { nodeId, update });
      setNotice(t('vpn.notice.nodeSaved', null, 'Node VPN configuration saved.'));
      await fetchAdminData();
      await refreshLive(false);
    } catch (err) {
      setError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
    }
  }

  async function saveTransitPolicy() {
    setError(null);
    setNotice(null);
    try {
      const exitSel = $('vpn-transit-exit');
      const userSel = $('vpn-transit-user');
      const modeSel = $('vpn-transit-mode');
      const noUdpEl = $('vpn-transit-no-udp');
      const pinned = [];
      document.querySelectorAll('#vpn-transit-entries-box input[type="checkbox"]:checked').forEach((cb) => {
        if (cb.dataset.transitEntryId) pinned.push(cb.dataset.transitEntryId);
      });
      const protos = [];
      document.querySelectorAll('#vpn-transit-protos-box input[type="checkbox"]:checked').forEach((cb) => {
        if (cb.dataset.transitProto) protos.push(cb.dataset.transitProto);
      });
      const mode = modeSel ? modeSel.value : 'auto';
      const policy = {
        target_exit_node_id: exitSel && exitSel.value ? exitSel.value : null,
        target_user_id: userSel && userSel.value ? userSel.value : null,
        mode,
        pinned_entry_node_ids: mode === 'direct_only' ? [] : pinned,
        protocol_order: protos,
        forbid_direct_udp: Boolean(noUdpEl && noUdpEl.checked),
        delete: false,
      };
      const res = await invoke('cmd_vpn_admin_transit_upsert', { policy });
      st.adminTransit = (res && res.policies) || [];
      setNotice(t('vpn.notice.transitSaved', null, 'Transit policy updated.'));
      renderAdminTransit();
    } catch (err) {
      setError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
    }
  }

  async function deleteTransitPolicy(pol) {
    setError(null);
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
      st.adminTransit = (res && res.policies) || [];
      setNotice(t('vpn.notice.transitSaved', null, 'Transit policy updated.'));
      renderAdminTransit();
    } catch (err) {
      setError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
    }
  }

  async function saveAdminGrant(userId) {
    const gd = st.adminGrantDrafts[userId];
    if (!gd) return;
    setError(null);
    setNotice(null);
    try {
      const qGb = Number(gd.traffic_quota_gb);
      const quotaBytes =
        String(gd.traffic_quota_gb || '').trim() !== '' && Number.isFinite(qGb) && qGb > 0
          ? Math.round(qGb * BYTES_PER_GB)
          : null;
      const resetDay = Math.max(1, Math.min(28, Math.floor(Number(gd.traffic_reset_day) || 1)));
      const updated = await invoke('cmd_vpn_admin_grant_update', {
        userId,
        update: {
          allowed_exit_node_ids: (gd.allowed_exit_node_ids || []).slice(),
          allowed_entry_node_ids: (gd.allowed_entry_node_ids || []).slice(),
          allow_direct_exit: Boolean(gd.allow_direct_exit),
          speed_limit_mbps: positiveIntOrNull(gd.speed_limit_mbps),
          traffic_quota_bytes: quotaBytes,
          traffic_reset_day: resetDay,
          device_limit: positiveIntOrNull(gd.device_limit),
          max_concurrent_flows: positiveIntOrNull(gd.max_concurrent_flows),
          expires_at_ms: dateInputToMs(gd.expires_at_date),
          suspended: Boolean(gd.suspended),
        },
      });
      setNotice(t('vpn.notice.grantSaved', { rev: updated.credential_rev || 0 }, 'Account grant saved (rev ' + (updated.credential_rev || 0) + ').'));
      await fetchAdminData();
    } catch (err) {
      setError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
    }
  }

  async function resetAdminGrantTraffic(userId) {
    setError(null);
    setNotice(null);
    try {
      await invoke('cmd_vpn_admin_grant_reset_traffic', { userId });
      setNotice(t('vpn.grants.trafficResetDone', null, 'Traffic counter reset to 0.'));
      await fetchAdminData();
      await refreshLive(false);
    } catch (err) {
      setError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
    }
  }

  function stopPollingAndClear() {
    st.pollSeq += 1;
    clearPollTimer();
    st.topology = null;
    st.localStatus = null;
    st.gatewaysById = Object.create(null);
    st.probesByTarget = Object.create(null);
    st.adminNodes = [];
    st.adminGrants = [];
    st.adminTransit = [];
    st.adminNodeDrafts = Object.create(null);
    st.adminGrantDrafts = Object.create(null);
    st.targetKey = 'local';
    st.tab = 'routing';
    drafts.resetAll();
    setError(null);
    setNotice(null);
    renderAdminTabVisibility();
    const grid = $('vpn-groups-grid');
    if (grid) grid.replaceChildren();
    const rulesList = $('vpn-rules-list');
    if (rulesList) rulesList.replaceChildren();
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
    if (kick && becameReady && currentView() === 'vpn' && !document.hidden) {
      void refreshLive(true);
    }
    return true;
  }

  function wire() {
    const refreshBtn = $('vpn-btn-refresh');
    if (refreshBtn) refreshBtn.addEventListener('click', () => void refreshLive(true));

    const saveBtn = $('vpn-btn-save');
    if (saveBtn) saveBtn.addEventListener('click', () => void saveActiveTarget());

    const probeBtn = $('vpn-btn-probe');
    if (probeBtn) probeBtn.addEventListener('click', () => void runProbe());

    const signInBtn = $('vpn-btn-signin-own');
    if (signInBtn) signInBtn.addEventListener('click', () => navigate('onboarding'));

    document.querySelectorAll('#vpn-subtabs .vpn-subtab').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.vpnTab));
    });

    const enabledEl = $('vpn-enabled');
    if (enabledEl) {
      enabledEl.addEventListener('change', () => {
        drafts.patch(st.targetKey, { enabled: enabledEl.checked, dirty: true });
        renderConvergenceChip();
      });
    }

    document.querySelectorAll('#vpn-route-mode .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        drafts.patch(st.targetKey, { route_mode: btn.dataset.vpnRouteMode || 'rule', dirty: true });
        renderControls();
        renderConvergenceChip();
      });
    });

    document.querySelectorAll('#vpn-local-mode .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        drafts.patch('local', { gateway_mode: btn.dataset.vpnLocalMode || 'off', dirty: true });
        renderControls();
        renderConvergenceChip();
      });
    });

    document.querySelectorAll('#vpn-gw-mode .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (!activeGatewayId()) return;
        drafts.patch(st.targetKey, { gateway_mode: btn.dataset.vpnGwMode || 'off', dirty: true });
        renderControls();
        renderConvergenceChip();
      });
    });

    const bindInput = (id, field, parser, localOnly) => {
      const el = $(id);
      if (!el) return;
      el.addEventListener(el.type === 'checkbox' || el.tagName === 'SELECT' ? 'change' : 'input', () => {
        const key = localOnly ? 'local' : st.targetKey;
        const val = el.type === 'checkbox' ? el.checked : (parser ? parser(el.value) : el.value);
        drafts.patch(key, { [field]: val, dirty: true });
        renderConvergenceChip();
      });
    };

    bindInput('vpn-listen-port', 'listen_port', (v) => Number(v) || 7890, true);
    bindInput('vpn-ipv6-policy', 'ipv6_policy', null, true);
    bindInput('vpn-system-proxy', 'system_proxy', null, true);
    bindInput('vpn-allow-lan', 'allow_lan', null, true);
    bindInput('vpn-cn-bypass', 'cn_bypass', null, true);
    bindInput('vpn-adblock', 'adblock_enabled', null, true);

    bindInput('vpn-gw-fail-policy', 'lan_fail_policy', null, false);
    bindInput('vpn-gw-dns-port', 'dns_port', (v) => Number(v) || 5353, false);
    bindInput('vpn-gw-cn-bypass', 'cn_bypass', null, false);
    bindInput('vpn-gw-ipv6-redir', 'ipv6_redir', null, false);
    bindInput('vpn-gw-adblock', 'adblock_enabled', null, false);
    bindInput('vpn-gw-allow-lan', 'allow_lan_proxy', null, false);

    document.querySelectorAll('#vpn-preset .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        drafts.patch(st.targetKey, { template_preset: btn.dataset.vpnPreset || 'full', dirty: true });
        renderGroupsGrid();
        renderConvergenceChip();
      });
    });

    const searchEl = $('vpn-group-search');
    if (searchEl) {
      searchEl.addEventListener('input', () => {
        st.groupSearch = searchEl.value || '';
        renderGroupsGrid();
      });
    }

    document.querySelectorAll('#vpn-group-cats .vpn-cat-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        st.groupCat = btn.dataset.vpnCat || 'all';
        document.querySelectorAll('#vpn-group-cats .vpn-cat-btn').forEach((b) => {
          b.classList.toggle('active', b === btn);
        });
        renderGroupsGrid();
      });
    });

    const addRuleBtn = $('vpn-rule-add');
    const ruleInput = $('vpn-rule-input');
    const addRuleAction = () => {
      if (!ruleInput) return;
      const val = (ruleInput.value || '').trim();
      if (!val) return;
      const cur = drafts.get(st.targetKey);
      const list = Array.isArray(cur.custom_rules) ? cur.custom_rules.slice() : [];
      if (!list.includes(val)) list.push(val);
      drafts.patch(st.targetKey, { custom_rules: list, dirty: true });
      ruleInput.value = '';
      renderRules();
      renderConvergenceChip();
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

    document.addEventListener('meshharbor:view', (ev) => {
      if (ev.detail === 'vpn') {
        if (!syncAccessGate(false) || document.hidden) return;
        void refreshLive(false);
      } else {
        st.pollSeq += 1;
        clearPollTimer();
      }
    });

    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        st.pollSeq += 1;
        clearPollTimer();
      } else if (currentView() === 'vpn' && syncAccessGate(false)) {
        void refreshLive(false);
      }
    });

    document.addEventListener('meshharbor:lang', () => {
      renderAll();
    });

    root.MeshHarborVpn = {
      getState: () => st,
      getDraft: (key) => drafts.get(key || st.targetKey),
      selectTarget,
      switchTab,
      refreshLive,
      hasActiveTimer: () => st.timer !== null,
    };
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', wire);
  } else {
    wire();
  }
})(typeof window !== 'undefined' ? window : globalThis);
