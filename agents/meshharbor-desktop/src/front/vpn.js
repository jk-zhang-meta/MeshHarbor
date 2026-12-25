// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * Apple Native Experience × Clash Verge Rev VPN & Proxy view (`#/vpn`).
 *
 * 5 clean user tabs + 6th Admin-only tab:
 *   1) home        — 2×2 Bento Dashboard: Proxy & Mode Control + Copy Proxy Env,
 *                    Real-Time Traffic & SVG Sparkline (zero RAF / zero setInterval),
 *                    Smart Route & Multi-Entry Load Balancer, Network Info & Quota
 *   2) proxies     — Unique home of Routing Template (Smart Groups / Single + Sync) +
 *                    Collapsible Policy Group cards with clickable Node Cards + latency probe
 *   3) connections — Clash Verge Live Connections (+ Close / Close All) + Multi-Entry Load Balancing + Active Smart Route Paths
 *   4) rules       — Searchable rules table (custom + downloaded server template) + Native Rust RuleEngine Tester (`cmd_vpn_eval_rule`)
 *   5) settings    — 100% Pure Local Client Settings (port, IPv6, system proxy, LAN, CN bypass, AdBlock)
 *   6) admin       — Strictly VPN Admins Only (`hidden` for non-admins): Node Roles & Protocols, Transit Policies, Account Grants, Templates
 *
 * Invariants:
 *   - ZERO hardcoded 40-group XBoard table in Desktop JS (templates downloaded from server via `cmd_vpn_templates` / `cmd_vpn_template_get`).
 *   - 100% `document.createElement` + `textContent` (zero raw HTML string injection).
 *   - ZERO `requestAnimationFrame` loops, ZERO `setInterval` timers; sparkline updates ONLY on LocalAPI status snapshots while visible on Home.
 *   - On-demand chained `setTimeout` (5 s) ONLY while `currentView() === 'vpn' && !document.hidden && isPersonalReady()`;
 *     immediately cleared on view leave, `document.hidden`, or `identityReset`.
 *   - Active-tab-only DOM rendering on background 5 s polls; per-field dirty tracking with monotonic draft revisions.
 */
(function (root) {
  'use strict';

  const POLL_MS = 5000;
  const RULE_TEST_DEBOUNCE_MS = 120;
  const COPY_FEEDBACK_MS = 1800;
  const LOCATE_HIGHLIGHT_MS = 1600;
  const MAX_SPARKLINE_SAMPLES = 30;
  const BYTES_PER_GB = 1024 * 1024 * 1024;
  const DEFAULT_VPN_NODE_PRIORITY = 50;
  const DEFAULT_VPN_NODE_SOFT_LIMIT_PCT = 80;
  const DEFAULT_VPN_NODE_HARD_LIMIT_PCT = 95;
  const MIN_VPN_NODE_MONTHLY_QUOTA_BYTES = 1048576;
  const DEFAULT_SYSTEM_PROXY_BYPASS = 'localhost;127.*;10.*;192.168.*;*.local;*.itachi.fans';
  const DEFAULT_SYSTEM_PROXY_GUARD_INTERVAL_SECS = 30;
  const DEFAULT_TUN_STACK = 'mixed';
  const DEFAULT_TUN_MTU = 1500;
  const DEFAULT_DNS_MODE = 'fake-ip';
  const DEFAULT_LOG_LEVEL = 'info';
  const LEGACY_DEFAULT_LATENCY_TEST_URL = 'http://cp.cloudflare.com/generate_204';
  const DEFAULT_LATENCY_TEST_URL = 'https://cp.cloudflare.com/generate_204';
  const DEFAULT_DELAY_TIMEOUT_MS = 5000;
  const DELAY_TESTING = -2;
  const DELAY_UNTESTED = -1;
  const DELAY_IMPLAUSIBLE = 1e5;
  const DELAY_ERROR = 1e6;
  const DELAY_CACHE_TTL_MS = 30 * 60 * 1000;
  const DELAY_PROBE_CONCURRENCY = 8;
  const DELAY_PROBE_JITTER_MS = 100;
  const PRESET_PROXY_NAMES = new Set([
    'DIRECT',
    'REJECT',
    'REJECT-DROP',
    'PASS',
    'COMPATIBLE',
  ]);
  const SITE_TEST_STORAGE_KEY = 'mh_vpn_test_sites';
  const PROXY_PREFS_STORAGE_KEY = 'mh_vpn_proxy_prefs';
  const CLIENT_PREFS_STORAGE_KEY = 'mh_vpn_client_prefs';
  const ADMIN_NODES_VIEW_STORAGE_KEY = 'mh_vpn_admin_nodes_view';
  const SUB_PROFILES_STORAGE_KEY = 'mh_vpn_sub_profiles';
  const SUB_FORMAT_KEYS = ['clash', 'shadowrocket', 'v2ray', 'singbox'];
  const DEFAULT_SITE_TEST_ITEMS = [
    { id: 'apple', name: 'Apple', url: 'https://www.apple.com', icon: 'apple', builtin: true },
    { id: 'github', name: 'GitHub', url: 'https://github.com', icon: 'github', builtin: true },
    { id: 'google', name: 'Google', url: 'https://www.google.com', icon: 'google', builtin: true },
    { id: 'youtube', name: 'YouTube', url: 'https://www.youtube.com', icon: 'youtube', builtin: true },
    { id: 'claude', name: 'Claude', url: 'https://claude.ai', icon: 'claude', builtin: true },
  ];
  const CARRIER_TRAFFIC_POLICIES = [
    'all',
    'interactive_only',
    'bulk_preferred',
  ];
  const CARRIER_BILLING_MODES = [
    'bidirectional_2x',
    'egress_only',
    'ingress_only',
    'max_direction',
    'single_leg_egress',
    'single_leg_bidirectional',
  ];
  const DEFAULT_TEMPLATE_PRESET = 'xboard';
  const NONE_TEMPLATE_PRESET = 'none';
  const GROUP_GLOBAL = 'GLOBAL';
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
    'system_proxy_guard',
    'system_proxy_guard_interval_secs',
    'system_proxy_guard_interval_input',
    'system_proxy_bypass',
    'allow_lan',
    'tun_stack',
    'tun_strict_route',
    'tun_mtu',
    'tun_mtu_input',
    'dns_enhanced_mode',
    'dns_nameservers',
    'dns_fallback_mode',
    'dns_fallback',
    'dns_fake_ip_filter',
    'unified_delay',
    'tcp_concurrent',
    'ipv6_policy',
    'cn_bypass',
    'adblock_enabled',
    'log_level',
    'keep_core_running',
    'latency_test_url',
    'latency_timeout_ms',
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
    'system_proxy_guard',
    'system_proxy_guard_interval_secs',
    'system_proxy_guard_interval_input',
    'system_proxy_bypass',
    'tun_stack',
    'tun_strict_route',
    'tun_mtu',
    'tun_mtu_input',
    'dns_enhanced_mode',
    'dns_nameservers',
    'dns_fallback_mode',
    'dns_fallback',
    'dns_fake_ip_filter',
    'unified_delay',
    'tcp_concurrent',
    'log_level',
    'keep_core_running',
    'latency_test_url',
    'latency_timeout_ms',
  ];

  const SUPPORTED_RULE_TYPES = new Set([
    'DOMAIN',
    'DOMAIN-SUFFIX',
    'DOMAIN-KEYWORD',
    'DOMAIN-GLOB',
    'DOMAIN-REGEX',
    'RULE-SET',
    'IP-CIDR',
    'IP-CIDR6',
    'GEOIP',
    'GEOSITE',
    'PROCESS-NAME',
    'PROCESS-PATH',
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
    name: 'Single',
    description: 'Single mode: core selection, dynamic regions, CN direct, and fallback only.',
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

  function normalizeRouteMode(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (s === 'global' || s === 'direct') return s;
    return 'rule';
  }

  function primaryGroupNameForMode(routeMode, groups) {
    const mode = normalizeRouteMode(routeMode);
    if (mode === 'direct') return 'DIRECT';
    const list = Array.isArray(groups) ? groups : [];
    if (mode === 'global') {
      if (list.some((g) => g && g.name === GROUP_GLOBAL)) return GROUP_GLOBAL;
      return GROUP_NODE_SELECT;
    }
    return GROUP_NODE_SELECT;
  }

  function filterGroupsForRouteMode(groups, routeMode) {
    const list = Array.isArray(groups) ? groups : [];
    const mode = normalizeRouteMode(routeMode);
    if (mode === 'global') {
      const globalIdx = list.findIndex((g) => g && g.name === GROUP_GLOBAL);
      if (globalIdx > 0) {
        const copy = list.slice();
        const [globalGrp] = copy.splice(globalIdx, 1);
        copy.unshift(globalGrp);
        return copy;
      }
      return list.slice();
    }
    return list.filter((g) => g && g.name !== GROUP_GLOBAL);
  }

  function parseStrictGuardInterval(raw) {
    if (typeof raw === 'number') {
      return Number.isInteger(raw) && raw >= 10 && raw <= 300 ? raw : null;
    }
    const s = String(raw == null ? '' : raw).trim();
    if (!/^\d+$/.test(s)) return null;
    const n = Number(s);
    return Number.isSafeInteger(n) && n >= 10 && n <= 300 ? n : null;
  }

  const DNS_INHERIT_SENTINEL = '__inherit__';

  function isDnsInheritSentinelList(raw) {
    return (
      Array.isArray(raw) &&
      raw.length === 1 &&
      String(raw[0] == null ? '' : raw[0]).trim() === DNS_INHERIT_SENTINEL
    );
  }

  function normalizeDnsFallbackMode(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (s === 'custom' || s === 'disabled') return s;
    return 'inherit';
  }

  function dnsFallbackModeFromStatusValue(val) {
    if (val == null || isDnsInheritSentinelList(val)) return 'inherit';
    if (Array.isArray(val)) {
      return parseDnsListInput(val).length > 0 ? 'custom' : 'disabled';
    }
    return 'inherit';
  }

  function parseDnsListInput(raw) {
    if (Array.isArray(raw)) {
      const out = [];
      for (const item of raw) {
        const s = String(item == null ? '' : item).trim();
        if (s && s !== DNS_INHERIT_SENTINEL && !out.includes(s)) out.push(s);
      }
      return out;
    }
    const out = [];
    for (const part of String(raw == null ? '' : raw).split(/[,;\n\r]+/)) {
      const s = part.trim();
      if (s && s !== DNS_INHERIT_SENTINEL && !out.includes(s)) out.push(s);
    }
    return out;
  }

  function formatDnsListValue(list) {
    return Array.isArray(list) ? list.filter(Boolean).join('\n') : '';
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

  function parseStrictMtu(raw) {
    if (typeof raw === 'number') {
      return Number.isInteger(raw) && raw >= 576 && raw <= 9000 ? raw : null;
    }
    const s = String(raw == null ? '' : raw).trim();
    if (!/^\d+$/.test(s)) return null;
    const n = Number(s);
    return Number.isSafeInteger(n) && n >= 576 && n <= 9000 ? n : null;
  }

  function normalizeTunStack(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (s === 'system' || s === 'gvisor' || s === 'mixed') return s;
    return DEFAULT_TUN_STACK;
  }

  function normalizeDnsMode(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (s === 'redir-host' || s === 'fake-ip') return s;
    return DEFAULT_DNS_MODE;
  }

  function normalizeLogLevel(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (s === 'info' || s === 'warning' || s === 'error' || s === 'silent' || s === 'debug') return s;
    return DEFAULT_LOG_LEVEL;
  }

  function normalizeProxyCols(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (s === '2' || s === '3' || s === '4' || s === 'auto') return s;
    return 'auto';
  }

  function normalizeGroupLayout(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (s === '1' || s === 'single') return '1';
    return '2';
  }

  const DEFAULT_EXPANDED_GROUP_LIMIT = 1;

  function computeDefaultExpandedGroups(groups, routeMode) {
    const out = Object.create(null);
    const list = Array.isArray(groups) ? groups : [];
    const mode = normalizeRouteMode(routeMode);
    let count = 0;
    if (mode === 'global' && list.some((g) => g && g.name === GROUP_GLOBAL) && count < DEFAULT_EXPANDED_GROUP_LIMIT) {
      out[GROUP_GLOBAL] = true;
      count += 1;
    }
    if (list.some((g) => g && g.name === GROUP_NODE_SELECT) && count < DEFAULT_EXPANDED_GROUP_LIMIT) {
      out[GROUP_NODE_SELECT] = true;
      count += 1;
    }
    for (const g of list) {
      if (!g || !g.name || out[g.name]) continue;
      const rank = routerGroupCategoryRank(g);
      if ((rank === 0 || rank === 1) && count < DEFAULT_EXPANDED_GROUP_LIMIT) {
        out[g.name] = true;
        count += 1;
      }
    }
    if (count === 0 && list.length > 0 && list[0] && list[0].name) {
      out[list[0].name] = true;
    }
    return out;
  }

  function resolveGroupSelectionChain(group, groupByName) {
    if (!group || !group.selected) return [];
    const chain = [];
    const seen = new Set([group.name]);
    let cur = group.selected;
    while (cur && chain.length < 6) {
      chain.push(cur);
      if (seen.has(cur)) break;
      seen.add(cur);
      const nextGrp = groupByName instanceof Map ? groupByName.get(cur) : null;
      if (!nextGrp || !nextGrp.selected || nextGrp.selected === cur) break;
      cur = nextGrp.selected;
    }
    return chain;
  }

  function distributeMasonryColumns(items, columnCount) {
    const list = Array.isArray(items) ? items : [];
    const count = columnCount === 1 ? 1 : 2;
    if (count === 1 || list.length <= 1) {
      return [list.slice()];
    }
    const left = [];
    const right = [];
    for (let i = 0; i < list.length; i += 1) {
      if (i % 2 === 0) left.push(list[i]);
      else right.push(list[i]);
    }
    return [left, right];
  }

  function compactProtocolLabel(protocol) {
    const raw = String(protocol || '').trim();
    if (!raw) return '';
    const key = raw.toLowerCase().replace(/-/g, '_');
    if (key === 'hysteria2' || key === 'hy2') return 'HY2';
    if (key === 'vless_reality' || key === 'vless') return 'VLESS';
    if (key === 'ss2022' || key === 'shadowsocks2022' || key === 'shadowsocks' || key === 'ss') return 'SS';
    if (key === 'wireguard' || key === 'wg') return 'WG';
    if (key === 'mhvf1' || key === 'mhvf') return 'MHVF';
    return raw.toUpperCase();
  }

  function utf8ByteLength(str) {
    const s = String(str || '');
    if (typeof TextEncoder === 'function') {
      return new TextEncoder().encode(s).length;
    }
    try {
      return encodeURIComponent(s).replace(/%[0-9A-F]{2}/gi, 'x').length;
    } catch (_) {
      return s.length;
    }
  }

  function validateSiteTestUrl(raw) {
    const s = String(raw == null ? '' : raw).trim();
    if (!s || utf8ByteLength(s) > 256) return null;
    if (/[\s\x00-\x1f\x7f]/.test(s)) return null;
    if (!s.startsWith('https://') && !s.startsWith('http://')) return null;
    try {
      const u = new URL(s);
      if ((u.protocol !== 'https:' && u.protocol !== 'http:') || !u.hostname) return null;
      return s;
    } catch (_) {
      return null;
    }
  }

  function countryCodeToFlagEmoji(code) {
    const cc = String(code || '').trim().toUpperCase();
    if (!/^[A-Z]{2}$/.test(cc)) return '🌐';
    return String.fromCodePoint(0x1f1e6 + cc.charCodeAt(0) - 65, 0x1f1e6 + cc.charCodeAt(1) - 65);
  }

  function maskIpAddress(ip) {
    const s = String(ip || '').trim();
    if (!s) return '•••.•••.•••.•••';
    if (s.includes(':')) return '••••:••••:••••:••••';
    return '•••.•••.•••.•••';
  }

  function stripLeadingEmojiForSort(name) {
    const s = String(name || '').trim();
    return s.replace(/^[^\p{L}\p{N}]+/u, '').trim() || s;
  }

  function isFlagPrefixedRegionName(name) {
    const s = String(name || '').trim();
    if (!s || s.length < 4) return false;
    const cp0 = s.codePointAt(0);
    if (cp0 < 0x1f1e6 || cp0 > 0x1f1ff) return false;
    const cp1 = s.codePointAt(2);
    return cp1 >= 0x1f1e6 && cp1 <= 0x1f1ff;
  }

  const TRAD_TO_SIMP_SORT_MAP = {
    '臺': '台',
    '灣': '湾',
    '韓': '韩',
    '國': '国',
    '門': '门',
  };

  // Cached ICU collators avoid per-comparison collator instantiation in macOS WKWebView
  // when sorting 50+ Chinese/English Clash policy groups and node lists.
  const ZH_PINYIN_COLLATOR =
    typeof Intl !== 'undefined' && typeof Intl.Collator === 'function'
      ? new Intl.Collator('zh-Hans-CN-u-co-pinyin', { sensitivity: 'base' })
      : null;
  const EN_NUMERIC_COLLATOR =
    typeof Intl !== 'undefined' && typeof Intl.Collator === 'function'
      ? new Intl.Collator('en', { numeric: true, sensitivity: 'base' })
      : null;
  const XBOARD_SORT_KEY_CACHE = new Map();

  function getXboardNodeSortKey(str) {
    const s = String(str || '').trim();
    const cached = XBOARD_SORT_KEY_CACHE.get(s);
    if (cached) return cached;
    const clean = stripLeadingEmojiForSort(s);
    let key;
    if (/^[a-zA-Z]/.test(clean)) {
      key = [0, clean.toLowerCase()];
    } else if (/^[\u4e00-\u9fa5]/.test(clean)) {
      const norm = clean.replace(/[臺灣韓國門]/g, (ch) => TRAD_TO_SIMP_SORT_MAP[ch] || ch);
      key = [1, norm];
    } else {
      key = [2, clean.toLowerCase()];
    }
    if (XBOARD_SORT_KEY_CACHE.size >= 4096) {
      XBOARD_SORT_KEY_CACHE.clear();
    }
    XBOARD_SORT_KEY_CACHE.set(s, key);
    return key;
  }

  // Exact client-side port of XBoard `ClashMeta::compareNodeNames`:
  // English A-Z first, Chinese Pinyin A-Z second, numbers/symbols third, DIRECT last.
  function compareNodeNamesXboard(a, b) {
    const sa = String(a || '').trim();
    const sb = String(b || '').trim();
    if (sa === 'DIRECT' || sb === 'DIRECT') {
      if (sa === sb) return 0;
      return sa === 'DIRECT' ? 1 : -1;
    }
    const ka = getXboardNodeSortKey(sa);
    const kb = getXboardNodeSortKey(sb);
    if (ka[0] !== kb[0]) return ka[0] - kb[0];
    if (ka[0] === 1) {
      const cmpZh = ZH_PINYIN_COLLATOR
        ? ZH_PINYIN_COLLATOR.compare(ka[1], kb[1])
        : ka[1].localeCompare(kb[1], 'zh-Hans-CN-u-co-pinyin', { sensitivity: 'base' });
      return cmpZh !== 0 ? cmpZh : (sa < sb ? -1 : sa > sb ? 1 : 0);
    }
    const cmp = EN_NUMERIC_COLLATOR
      ? EN_NUMERIC_COLLATOR.compare(ka[1], kb[1])
      : ka[1].localeCompare(kb[1], 'en', { numeric: true, sensitivity: 'base' });
    return cmp !== 0 ? cmp : (sa < sb ? -1 : sa > sb ? 1 : 0);
  }

  const META_MEMBER_RANK_ORDER = new Map([
    [GROUP_LOAD_BALANCE, 0],
    [GROUP_FAILOVER, 1],
    [GROUP_NODE_SELECT, 2],
    [GROUP_AUTO_SELECT, 3],
  ]);

  // Exact XBoard `$choiceRank` order:
  // 0: individual proxy leaves -> 1: 📍 city/exit groups -> 2: country/region groups
  // -> 3: other policy groups -> 4: REJECT/PASS/COMPATIBLE -> 5: DIRECT always last!
  function xboardChoiceRank(name, ctx) {
    const s = String(name || '').trim();
    if (!s) return 99;
    if (s === 'DIRECT') return 5;
    if (s === 'REJECT' || s === 'REJECT-DROP' || s === 'PASS' || s === 'COMPATIBLE') return 4;
    if (s.startsWith('📍 ')) return 1;
    const regionNames = ctx && ctx.regionNames instanceof Set ? ctx.regionNames : null;
    const otherGroupNames = ctx && ctx.otherGroupNames instanceof Set ? ctx.otherGroupNames : null;
    if ((regionNames && regionNames.has(s)) || isFlagPrefixedRegionName(s)) return 2;
    if (META_GROUP_NAMES.has(s) || BASE_GROUP_NAMES.has(s) || (otherGroupNames && otherGroupNames.has(s))) {
      return 3;
    }
    return 0;
  }

  function sortGroupMembersXboardOrder(members, ctx) {
    const list = Array.isArray(members) ? members.slice() : [];
    if (list.length <= 1) return list;
    return list
      .map((name, idx) => ({ name, idx, rank: xboardChoiceRank(name, ctx) }))
      .sort((a, b) => {
        if (a.rank !== b.rank) return a.rank - b.rank;
        if (a.rank === 3) {
          const ma = META_MEMBER_RANK_ORDER.has(a.name) ? META_MEMBER_RANK_ORDER.get(a.name) : 99;
          const mb = META_MEMBER_RANK_ORDER.has(b.name) ? META_MEMBER_RANK_ORDER.get(b.name) : 99;
          if (ma !== mb) return ma - mb;
          return compareNodeNamesXboard(a.name, b.name);
        }
        if (a.rank === 4) {
          if (a.name === 'REJECT' && b.name !== 'REJECT') return -1;
          if (b.name === 'REJECT' && a.name !== 'REJECT') return 1;
          return a.idx - b.idx;
        }
        return compareNodeNamesXboard(a.name, b.name);
      })
      .map((item) => item.name);
  }

  const META_GROUP_ORDER = new Map([
    [GROUP_NODE_SELECT, 0],
    [GROUP_AUTO_SELECT, 1],
    [GROUP_FAILOVER, 2],
    [GROUP_LOAD_BALANCE, 3],
  ]);

  const CATCHALL_GROUP_ORDER = new Map([
    [GROUP_DOMESTIC, 0],
    [GROUP_FINAL, 1],
    [GROUP_ADBLOCK, 2],
  ]);

  // Exact router / XBoard group ordering:
  // 0: Meta -> 1: Country/Region -> 2: 📍 City/Exit -> 3: Business/Service -> 4: Catch-all/Fixed
  function routerGroupCategoryRank(group) {
    const name = String((group && group.name) || '').trim();
    if (META_GROUP_ORDER.has(name)) return 0;
    if (CATCHALL_GROUP_ORDER.has(name)) return 4;
    if (name.startsWith('📍 ')) return 2;
    if ((group && group.category === 'region') || isFlagPrefixedRegionName(name)) return 1;
    return 3;
  }

  function sortGroupsRouterOrder(groups) {
    const list = Array.isArray(groups) ? groups.slice() : [];
    const regionOrder = new Map(REGION_PRESETS.map((r, idx) => [r.label, idx]));
    return list
      .map((g, idx) => ({ g, idx, rank: routerGroupCategoryRank(g) }))
      .sort((a, b) => {
        if (a.rank !== b.rank) return a.rank - b.rank;
        if (a.rank === 0) {
          return (META_GROUP_ORDER.get(a.g.name) ?? 99) - (META_GROUP_ORDER.get(b.g.name) ?? 99);
        }
        if (a.rank === 1) {
          const ra = regionOrder.has(a.g.name) ? regionOrder.get(a.g.name) : 999;
          const rb = regionOrder.has(b.g.name) ? regionOrder.get(b.g.name) : 999;
          return ra !== rb ? ra - rb : compareNodeNamesXboard(a.g.name, b.g.name);
        }
        if (a.rank === 2) {
          return compareNodeNamesXboard(a.g.name, b.g.name);
        }
        if (a.rank === 4) {
          return (CATCHALL_GROUP_ORDER.get(a.g.name) ?? 99) - (CATCHALL_GROUP_ORDER.get(b.g.name) ?? 99);
        }
        return a.idx - b.idx;
      })
      .map((item) => item.g);
  }

  function compareProxyMemberNames(a, b) {
    const sa = stripLeadingEmojiForSort(a);
    const sb = stripLeadingEmojiForSort(b);
    const cmp = sa.localeCompare(sb, undefined, { numeric: true, sensitivity: 'base' });
    return cmp !== 0 ? cmp : String(a || '').localeCompare(String(b || ''));
  }

  function isPresetProxyName(name) {
    const s = String(name || '').trim();
    return Boolean(s && PRESET_PROXY_NAMES.has(s));
  }

  function canonicalDelayKey(name) {
    const s = String(name || '').trim();
    if (!s) return '';
    return s.startsWith('📍 ') ? s.slice('📍 '.length).trim() : s;
  }

  function normalizeDelayKeyVariants(name) {
    const s = String(name || '').trim();
    if (!s) return [];
    const bare = s.startsWith('📍 ') ? s.slice('📍 '.length).trim() : s;
    const out = [s];
    if (bare && bare !== s) out.push(bare);
    const pref = '📍 ' + bare;
    if (bare && pref !== s) out.push(pref);
    return out;
  }

  function classifyDelay(delay, timeoutMs) {
    const timeout = typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0
      ? timeoutMs
      : DEFAULT_DELAY_TIMEOUT_MS;
    if (delay == null || typeof delay !== 'number' || !Number.isFinite(delay)) return 'untested';
    if (delay === DELAY_TESTING) return 'testing';
    if (delay < 0) return 'untested';
    if (delay > DELAY_IMPLAUSIBLE) return 'error';
    if (delay === 0 || delay >= timeout) return 'timeout';
    return 'measured';
  }

  function delayStateRank(state) {
    if (state === 'measured') return 0;
    if (state === 'timeout') return 1;
    if (state === 'error') return 2;
    if (state === 'testing') return 3;
    return 4;
  }

  function compareByDelay(a, b, timeoutMs) {
    const aState = classifyDelay(a, timeoutMs);
    const bState = classifyDelay(b, timeoutMs);
    const diff = delayStateRank(aState) - delayStateRank(bState);
    if (diff !== 0) return diff;
    if (aState !== 'measured') return 0;
    return a - b;
  }

  function probeItemToDelay(item, timeoutMs) {
    const timeout = typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0
      ? timeoutMs
      : DEFAULT_DELAY_TIMEOUT_MS;
    if (!item || typeof item !== 'object') return DELAY_ERROR;
    if (item.ok === true && typeof item.rtt_ms === 'number' && Number.isFinite(item.rtt_ms)) {
      const rounded = Math.round(item.rtt_ms);
      if (rounded > 0 && rounded < timeout) return rounded;
      return 0;
    }
    if (item.ok === false) {
      const err = String(item.error || '').trim();
      if (!err || /timeout|timed\s*out|deadline/i.test(err)) return 0;
      return DELAY_ERROR;
    }
    if (typeof item.delay === 'number' && Number.isFinite(item.delay)) {
      return item.delay;
    }
    return 0;
  }

  function filterAndSortProxyMembers(options, opts) {
    const list = Array.isArray(options) ? options.slice() : [];
    const cfg = opts && typeof opts === 'object' ? opts : {};
    const latMap = cfg.latMap || Object.create(null);
    const delayMap = cfg.delayMap || null;
    const timeoutMs = typeof cfg.timeoutMs === 'number' && Number.isFinite(cfg.timeoutMs) && cfg.timeoutMs > 0
      ? cfg.timeoutMs
      : DEFAULT_DELAY_TIMEOUT_MS;
    const failedSet = cfg.failedProbeSet instanceof Set ? cfg.failedProbeSet : new Set();
    const exitMetaByOpt = cfg.exitMetaByOpt instanceof Map ? cfg.exitMetaByOpt : new Map();
    const hideUnavailable = Boolean(cfg.hideUnavailable);

    const resolveMemberDelay = (opt) => {
      if (isPresetProxyName(opt)) return DELAY_UNTESTED;
      if (delayMap && typeof delayMap[opt] === 'number' && Number.isFinite(delayMap[opt])) {
        return delayMap[opt];
      }
      if (typeof latMap[opt] === 'number' && Number.isFinite(latMap[opt])) {
        return latMap[opt];
      }
      if (failedSet.has(opt)) return 0;
      return DELAY_UNTESTED;
    };

    const filtered = hideUnavailable
      ? list.filter((opt) => {
          const ex = exitMetaByOpt.get(opt) || null;
          if (ex && ex.online === false) return false;
          if (ex && ex.schedule_hint && ex.schedule_hint.hard_exhausted === true) return false;
          const dState = classifyDelay(resolveMemberDelay(opt), timeoutMs);
          if (dState === 'timeout' || dState === 'error') return false;
          if (failedSet.has(opt) && typeof latMap[opt] !== 'number') return false;
          return true;
        })
      : list;

    if (cfg.sort === 'latency') {
      return filtered.slice().sort((a, b) => {
        const cmp = compareByDelay(resolveMemberDelay(a), resolveMemberDelay(b), timeoutMs);
        return cmp !== 0 ? cmp : compareProxyMemberNames(a, b);
      });
    }
    if (cfg.sort === 'name') {
      return filtered.slice().sort(compareProxyMemberNames);
    }
    return filtered;
  }

  function readStorageJson(key) {
    try {
      if (typeof localStorage === 'undefined' || !localStorage) return null;
      const raw = localStorage.getItem(key);
      if (!raw) return null;
      return JSON.parse(raw);
    } catch (_) {
      return null;
    }
  }

  function writeStorageJson(key, value) {
    try {
      if (typeof localStorage === 'undefined' || !localStorage) return;
      localStorage.setItem(key, JSON.stringify(value));
    } catch (_) {
      /* ignore */
    }
  }

  function normalizeLatencyTestUrl(raw) {
    const valid = validateSiteTestUrl(raw);
    if (!valid || valid === LEGACY_DEFAULT_LATENCY_TEST_URL) {
      return DEFAULT_LATENCY_TEST_URL;
    }
    return valid;
  }

  function loadStoredClientPrefs() {
    const saved = readStorageJson(CLIENT_PREFS_STORAGE_KEY);
    const s = saved && typeof saved === 'object' ? saved : {};
    const mtu = parseStrictMtu(s.tun_mtu) || DEFAULT_TUN_MTU;
    const rawTimeout = s.latency_timeout_ms != null ? Number(s.latency_timeout_ms) : NaN;
    const latencyTimeout = Number.isFinite(rawTimeout) && rawTimeout >= 500 && rawTimeout <= 60000
      ? Math.round(rawTimeout)
      : DEFAULT_DELAY_TIMEOUT_MS;
    const validatedUrl = validateSiteTestUrl(s.latency_test_url);
    const latencyTestUrl = normalizeLatencyTestUrl(validatedUrl);
    if (validatedUrl === LEGACY_DEFAULT_LATENCY_TEST_URL) {
      writeStorageJson(CLIENT_PREFS_STORAGE_KEY, Object.assign({}, s, { latency_test_url: DEFAULT_LATENCY_TEST_URL }));
    }
    const guardInterval = parseStrictGuardInterval(s.system_proxy_guard_interval_secs) || DEFAULT_SYSTEM_PROXY_GUARD_INTERVAL_SECS;
    return {
      system_proxy_bypass: typeof s.system_proxy_bypass === 'string' ? s.system_proxy_bypass : DEFAULT_SYSTEM_PROXY_BYPASS,
      system_proxy_guard: Boolean(s.system_proxy_guard),
      system_proxy_guard_interval_secs: guardInterval,
      system_proxy_guard_interval_input: String(guardInterval),
      tun_stack: normalizeTunStack(s.tun_stack),
      tun_strict_route: typeof s.tun_strict_route === 'boolean' ? s.tun_strict_route : true,
      tun_mtu: mtu,
      tun_mtu_input: String(mtu),
      dns_enhanced_mode: normalizeDnsMode(s.dns_enhanced_mode),
      dns_nameservers: parseDnsListInput(s.dns_nameservers),
      dns_fallback_mode: typeof s.dns_fallback_mode === 'string'
        ? normalizeDnsFallbackMode(s.dns_fallback_mode)
        : (parseDnsListInput(s.dns_fallback).length > 0 ? 'custom' : 'inherit'),
      dns_fallback: parseDnsListInput(s.dns_fallback),
      dns_fake_ip_filter: parseDnsListInput(s.dns_fake_ip_filter),
      unified_delay: typeof s.unified_delay === 'boolean' ? s.unified_delay : true,
      tcp_concurrent: typeof s.tcp_concurrent === 'boolean' ? s.tcp_concurrent : true,
      log_level: normalizeLogLevel(s.log_level),
      keep_core_running: typeof s.keep_core_running === 'boolean' ? s.keep_core_running : true,
      latency_test_url: latencyTestUrl,
      latency_timeout_ms: latencyTimeout,
    };
  }

  function saveStoredClientPrefs(draft) {
    if (!draft || typeof draft !== 'object') return;
    const mtu = parseStrictMtu(draft.tun_mtu) || DEFAULT_TUN_MTU;
    const guardInterval = parseStrictGuardInterval(draft.system_proxy_guard_interval_secs) || DEFAULT_SYSTEM_PROXY_GUARD_INTERVAL_SECS;
    const rawTimeout = draft.latency_timeout_ms != null ? Number(draft.latency_timeout_ms) : NaN;
    const latencyTimeout = Number.isFinite(rawTimeout) && rawTimeout >= 500 && rawTimeout <= 60000
      ? Math.round(rawTimeout)
      : DEFAULT_DELAY_TIMEOUT_MS;
    writeStorageJson(CLIENT_PREFS_STORAGE_KEY, {
      system_proxy_bypass: typeof draft.system_proxy_bypass === 'string' ? draft.system_proxy_bypass : DEFAULT_SYSTEM_PROXY_BYPASS,
      system_proxy_guard: Boolean(draft.system_proxy_guard),
      system_proxy_guard_interval_secs: guardInterval,
      tun_stack: normalizeTunStack(draft.tun_stack),
      tun_strict_route: Boolean(draft.tun_strict_route),
      tun_mtu: mtu,
      dns_enhanced_mode: normalizeDnsMode(draft.dns_enhanced_mode),
      dns_nameservers: parseDnsListInput(draft.dns_nameservers),
      dns_fallback_mode: normalizeDnsFallbackMode(draft.dns_fallback_mode),
      dns_fallback: parseDnsListInput(draft.dns_fallback),
      dns_fake_ip_filter: parseDnsListInput(draft.dns_fake_ip_filter),
      unified_delay: Boolean(draft.unified_delay),
      tcp_concurrent: Boolean(draft.tcp_concurrent),
      log_level: normalizeLogLevel(draft.log_level),
      keep_core_running: draft.keep_core_running !== false,
      latency_test_url: normalizeLatencyTestUrl(draft.latency_test_url),
      latency_timeout_ms: latencyTimeout,
    });
  }

  function loadStoredProxyPrefs() {
    const saved = readStorageJson(PROXY_PREFS_STORAGE_KEY);
    const s = saved && typeof saved === 'object' ? saved : {};
    return {
      hideUnavailable: Boolean(s.hideUnavailable),
      proxyCols: normalizeProxyCols(s.proxyCols),
      groupLayout: normalizeGroupLayout(s.groupLayout),
      proxyShowDetail: Boolean(s.proxyShowDetail),
    };
  }

  function saveStoredProxyPrefs(prefs) {
    if (!prefs || typeof prefs !== 'object') return;
    writeStorageJson(PROXY_PREFS_STORAGE_KEY, {
      hideUnavailable: Boolean(prefs.hideUnavailable),
      proxyCols: normalizeProxyCols(prefs.proxyCols),
      groupLayout: normalizeGroupLayout(prefs.groupLayout),
      proxyShowDetail: Boolean(prefs.proxyShowDetail),
    });
  }

  function loadStoredAdminNodesView() {
    const saved = readStorageJson(ADMIN_NODES_VIEW_STORAGE_KEY);
    return saved === 'list' ? 'list' : 'cards';
  }

  function saveStoredAdminNodesView(view) {
    writeStorageJson(ADMIN_NODES_VIEW_STORAGE_KEY, view === 'list' ? 'list' : 'cards');
  }

  function validateSubscriptionProfileUrl(raw) {
    const s = String(raw == null ? '' : raw).trim();
    if (!s || utf8ByteLength(s) > 2048) return null;
    if (/[\s\x00-\x1f\x7f]/.test(s)) return null;
    if (!s.startsWith('https://') && !s.startsWith('http://')) return null;
    try {
      const u = new URL(s);
      if ((u.protocol !== 'https:' && u.protocol !== 'http:') || !u.hostname) return null;
      return s;
    } catch (_) {
      return null;
    }
  }

  function normalizeStoredSubscriptionProfiles(rawList) {
    if (!Array.isArray(rawList)) return [];
    const out = [];
    const seenIds = new Set();
    for (const item of rawList) {
      if (!item || typeof item !== 'object') continue;
      const validUrl = validateSubscriptionProfileUrl(item.url);
      if (!validUrl) continue;
      const id = String(item.id || '').trim() || ('sub-' + (out.length + 1));
      if (seenIds.has(id)) continue;
      seenIds.add(id);
      let name = String(item.name || '').trim();
      if (!name) {
        try { name = new URL(validUrl).hostname; } catch (_) { name = 'External'; }
      }
      out.push({
        id,
        name: name.slice(0, 64),
        url: validUrl,
        updated_at_ms: typeof item.updated_at_ms === 'number' && Number.isFinite(item.updated_at_ms) ? item.updated_at_ms : null,
        enabled: item.enabled !== false,
      });
      if (out.length >= 32) break;
    }
    return out;
  }

  function loadStoredSubscriptionState() {
    const saved = readStorageJson(SUB_PROFILES_STORAGE_KEY);
    const s = saved && typeof saved === 'object' ? saved : {};
    const profiles = normalizeStoredSubscriptionProfiles(s.profiles);
    const rawActive = String(s.active_profile_id || 'auto').trim() || 'auto';
    const validActive = rawActive === 'auto' || profiles.some((p) => p.id === rawActive && p.enabled)
      ? rawActive
      : 'auto';
    return {
      activeProfileId: validActive,
      profiles,
    };
  }

  function saveStoredSubscriptionState(activeProfileId, profiles) {
    const cleanProfiles = normalizeStoredSubscriptionProfiles(profiles);
    const nextActive = activeProfileId === 'auto' || cleanProfiles.some((p) => p.id === activeProfileId && p.enabled)
      ? activeProfileId
      : 'auto';
    writeStorageJson(SUB_PROFILES_STORAGE_KEY, {
      active_profile_id: nextActive,
      profiles: cleanProfiles,
    });
    return { activeProfileId: nextActive, profiles: cleanProfiles };
  }

  function extractSubscriptionSummary(topology, nowMs) {
    const now = typeof nowMs === 'number' && Number.isFinite(nowMs) ? nowMs : Date.now();
    const topo = topology && typeof topology === 'object' ? topology : null;
    const sub = topo && topo.subscription && typeof topo.subscription === 'object' ? topo.subscription : null;
    const usage = topo && topo.usage && typeof topo.usage === 'object' ? topo.usage : null;
    const rawUrls = (sub && sub.sub_urls) || (topo && topo.sub_urls) || {};
    const cleanUrl = (v) => {
      const s = String(v == null ? '' : v).trim();
      return s || null;
    };
    const subUrls = {
      clash: cleanUrl(rawUrls.clash),
      shadowrocket: cleanUrl(rawUrls.shadowrocket),
      v2ray: cleanUrl(rawUrls.v2ray),
      singbox: cleanUrl(rawUrls.singbox),
    };
    const usedBytes = Math.max(0, Number(sub ? sub.traffic_used_bytes : (usage ? usage.traffic_used_bytes : 0)) || 0);
    const rawQuota = sub ? sub.traffic_quota_bytes : (usage ? usage.traffic_quota_bytes : null);
    const quotaBytes = typeof rawQuota === 'number' && Number.isFinite(rawQuota) && rawQuota > 0 ? rawQuota : null;
    const quotaPct = quotaBytes !== null ? Math.max(0, Math.min(100, Math.round((usedBytes / quotaBytes) * 100))) : null;
    const rawReset = sub ? sub.traffic_reset_day : (usage ? usage.traffic_reset_day : 1);
    const resetDay = typeof rawReset === 'number' && Number.isFinite(rawReset) && rawReset >= 1 && rawReset <= 28
      ? Math.floor(rawReset)
      : 1;
    const rawExp = sub && sub.expires_at_ms != null
      ? sub.expires_at_ms
      : (usage && usage.expires_at_ms != null ? usage.expires_at_ms : (topo ? topo.expires_at_ms : null));
    const expiresAtMs = typeof rawExp === 'number' && Number.isFinite(rawExp) && rawExp > 0 ? rawExp : null;
    const suspended = Boolean(sub ? sub.suspended : (usage && usage.suspended));
    const expired = expiresAtMs !== null && expiresAtMs < now;
    const quotaExceeded = Boolean(
      (usage && usage.quota_exceeded) ||
      (quotaBytes !== null && usedBytes >= quotaBytes),
    );
    const status = suspended
      ? 'suspended'
      : expired
        ? 'expired'
        : quotaExceeded
          ? 'quota_exceeded'
          : 'active';
    const cellsArr = topo && Array.isArray(topo.cells) ? topo.cells.filter((c) => c && c.enabled !== false) : null;
    const cellCount = cellsArr !== null
      ? cellsArr.length
      : (topo && Array.isArray(topo.exits) ? topo.exits.length : 0);
    return {
      status,
      cellCount,
      usedBytes,
      quotaBytes,
      quotaPct,
      resetDay,
      expiresAtMs,
      subUrls,
    };
  }

  function loadStoredCustomSites() {
    const saved = readStorageJson(SITE_TEST_STORAGE_KEY);
    if (!Array.isArray(saved)) return [];
    const out = [];
    const seen = new Set(DEFAULT_SITE_TEST_ITEMS.map((x) => x.url.toLowerCase()));
    for (const item of saved) {
      if (!item || typeof item !== 'object') continue;
      const validUrl = validateSiteTestUrl(item.url);
      if (!validUrl) continue;
      const key = validUrl.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      const name = String(item.name || '').trim().slice(0, 40) || new URL(validUrl).hostname;
      out.push({
        id: String(item.id || ('custom-' + out.length + '-' + Date.now())),
        name,
        url: validUrl,
        icon: 'custom',
        builtin: false,
      });
    }
    return out;
  }

  function saveStoredCustomSites(sites) {
    const customOnly = (Array.isArray(sites) ? sites : [])
      .filter((s) => s && !s.builtin && validateSiteTestUrl(s.url))
      .map((s) => ({ id: s.id, name: s.name, url: s.url }));
    writeStorageJson(SITE_TEST_STORAGE_KEY, customOnly);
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

  function extractLocalCompiledOutbounds(localStatus) {
    if (!localStatus || typeof localStatus !== 'object') return [];
    if (localStatus.groups && Array.isArray(localStatus.groups.outbounds)) {
      return localStatus.groups.outbounds;
    }
    return [];
  }

  function normalizeGroupsSource(localStatus) {
    if (!localStatus || typeof localStatus !== 'object') return '';
    const raw = typeof localStatus.groups_source === 'string' ? localStatus.groups_source.trim().toLowerCase() : '';
    if (raw === 'mihomo' || raw === 'subscription_preview' || raw === 'legacy' || raw === 'unavailable') {
      return raw;
    }
    return '';
  }

  // Explicit daemon provenance check (`groups_source`):
  //   - `'unavailable'` => never fall back to stale legacy `topology.exits`
  //   - `'mihomo' | 'subscription_preview'` => authoritative daemon groups unless user has an
  //     unsaved pending `template_preset` draft change
  //   - absent (older daemon) => backward-compatible fallback on `groups.outbounds` or custom sub ID
  function hasAuthoritativeSubscriptionGroups(localStatus, opts) {
    if (!localStatus || typeof localStatus !== 'object') return false;
    const hasPendingPresetDraft = Boolean(opts && opts.hasPendingTemplatePresetDraft);
    const src = normalizeGroupsSource(localStatus);
    if (src === 'unavailable' || src === 'legacy') return false;
    if (src === 'mihomo' || src === 'subscription_preview') {
      if (hasPendingPresetDraft) return false;
      return extractLocalCompiledGroups(localStatus).length > 0;
    }
    const rawGroups = extractLocalCompiledGroups(localStatus);
    if (!rawGroups.length) return false;
    if (extractLocalCompiledOutbounds(localStatus).length > 0) return true;
    const activeSubId = String(localStatus.active_subscription_id || '').trim();
    return Boolean(activeSubId && activeSubId !== 'auto');
  }

  function extractLocalGroupSelections(localStatus) {
    const out = {};
    for (const g of extractLocalCompiledGroups(localStatus)) {
      if (!g || typeof g.name !== 'string' || !g.name) continue;
      const sel = typeof g.selected === 'string' && g.selected
        ? g.selected
        : (typeof g.now === 'string' && g.now ? g.now : '');
      if (sel) out[g.name] = sel;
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

  function buildGroupsFromLocalStatus(localStatus, selections, opts) {
    const rawGroups = extractLocalCompiledGroups(localStatus);
    if (!rawGroups.length) return [];
    const selMap = selections && typeof selections === 'object' ? selections : {};
    const dirtyMap = opts && opts.dirtyGroups && typeof opts.dirtyGroups === 'object' ? opts.dirtyGroups : null;
    const pendingMap = opts && opts.pendingGroups && typeof opts.pendingGroups === 'object' ? opts.pendingGroups : null;
    const enforceDirtyOrPending = Boolean(dirtyMap || pendingMap);
    const allGroupNames = new Set(rawGroups.map((g) => (g && typeof g.name === 'string' ? g.name : '')).filter(Boolean));
    const regionNames = new Set();
    for (const g of rawGroups) {
      if (!g || typeof g.name !== 'string' || !g.name) continue;
      if (g.name === GROUP_GLOBAL || META_GROUP_NAMES.has(g.name) || BASE_GROUP_NAMES.has(g.name) || g.name.startsWith('📍 ')) continue;
      const rawMembers = Array.isArray(g.members) ? g.members : (Array.isArray(g.all) ? g.all : []);
      const mNames = rawMembers.map(extractMemberName).filter(Boolean);
      if (isFlagPrefixedRegionName(g.name) || (mNames.length > 0 && mNames.every((o) => o.startsWith('📍 ')))) {
        regionNames.add(g.name);
      }
    }
    const sortCtx = { regionNames, otherGroupNames: allGroupNames };
    const out = [];
    for (const g of rawGroups) {
      if (!g || typeof g.name !== 'string' || !g.name) continue;
      const kind = normalizeGroupKind(g.type || g.kind);
      const rawMembers = Array.isArray(g.members) ? g.members : (Array.isArray(g.all) ? g.all : []);
      const rawOpts = [];
      for (const m of rawMembers) {
        pushUnique(rawOpts, extractMemberName(m));
      }
      const allowDraftOverride = !enforceDirtyOrPending || Boolean((dirtyMap && dirtyMap[g.name]) || (pendingMap && pendingMap[g.name]));
      const draftChoice = allowDraftOverride && typeof selMap[g.name] === 'string' ? selMap[g.name] : '';
      const liveChoice = typeof g.selected === 'string' && g.selected
        ? g.selected
        : (typeof g.now === 'string' && g.now ? g.now : '');
      const defaultSelected =
        (draftChoice && rawOpts.includes(draftChoice))
          ? draftChoice
          : (liveChoice && rawOpts.includes(liveChoice))
            ? liveChoice
            : (rawOpts[0] || liveChoice || draftChoice || 'DIRECT');
      const optsSorted = sortGroupMembersXboardOrder(rawOpts, sortCtx);
      let category = 'service';
      if (g.name === GROUP_GLOBAL || META_GROUP_NAMES.has(g.name)) category = 'meta';
      else if (BASE_GROUP_NAMES.has(g.name)) category = 'base';
      else if (g.name.startsWith('📍 ')) category = 'city';
      else if (regionNames.has(g.name)) category = 'region';
      out.push({
        name: g.name,
        category,
        kind,
        editable: kind === 'select' && optsSorted.length > 0,
        manualOnly: g.name === GROUP_SHARED_AUTH,
        options: optsSorted,
        selected: defaultSelected,
      });
    }
    return sortGroupsRouterOrder(out);
  }

  function indexLocalCompiledGroups(localStatus) {
    const map = new Map();
    for (const g of extractLocalCompiledGroups(localStatus)) {
      if (!g || typeof g.name !== 'string' || !g.name) continue;
      const rawMembers = Array.isArray(g.members) ? g.members : (Array.isArray(g.all) ? g.all : []);
      const members = rawMembers.map(extractMemberName).filter(Boolean);
      const sel = typeof g.selected === 'string' && g.selected
        ? g.selected
        : (typeof g.now === 'string' && g.now ? g.now : null);
      map.set(g.name, {
        kind: normalizeGroupKind(g.type || g.kind),
        selected: sel,
        members,
      });
    }
    return map;
  }

  function buildVisibleTemplateGroups(topology, templateOrPreset, selections, localStatus, opts) {
    const isPayload = Boolean(templateOrPreset && typeof templateOrPreset === 'object' && Array.isArray(templateOrPreset.groups));
    const normPreset = isPayload ? normalizeTemplatePreset(templateOrPreset.id) : normalizeTemplatePreset(templateOrPreset);
    let selMap = selections && typeof selections === 'object' ? selections : {};
    if (normalizeGroupsSource(localStatus) === 'unavailable') {
      return [];
    }
    if (hasAuthoritativeSubscriptionGroups(localStatus, opts)) {
      return buildGroupsFromLocalStatus(localStatus, selMap, opts);
    }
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
      return ia !== ib ? ia - ib : compareNodeNamesXboard(a, b);
    });
    const visibleRegionSet = new Set(regionNames);
    const visibleExitSet = new Set(exitDisplayNames);
    const visibleExitBareLower = new Set(exits.map((e) => String(e.name || '').trim().toLowerCase()).filter(Boolean));

    // Include daemon-compiled 📍 city/exit groups ONLY if at least one compiled member
    // matches an authorized visible exit (strict RBAC, supports e.g. `📍 Tokyo` from `Hyonix(TYO)`).
    const cityGroups = [];
    const visibleCityGroupNames = new Set();
    if (exits.length > 0) {
      for (const [gName, gMeta] of localGroupByName.entries()) {
        if (!gName.startsWith('📍 ')) continue;
        const rawMembers = Array.isArray(gMeta.members) ? gMeta.members : [];
        const authorizedMembers = rawMembers.filter((m) => {
          const canon = canonicalDelayKey(m).toLowerCase();
          return visibleExitSet.has(m) || (canon && visibleExitBareLower.has(canon));
        });
        if (!authorizedMembers.length) continue;
        const cityMembers = sortGroupMembersXboardOrder(authorizedMembers, { regionNames: visibleRegionSet });
        visibleCityGroupNames.add(gName);
        const chosen = selMap[gName] || gMeta.selected || '';
        const selected = chosen && cityMembers.includes(chosen) ? chosen : (cityMembers[0] || chosen || 'DIRECT');
        cityGroups.push({
          name: gName,
          category: 'city',
          kind: gMeta.kind || 'url_test',
          editable: gMeta.kind === 'select' && cityMembers.length > 1,
          manualOnly: false,
          options: cityMembers,
          selected,
        });
      }
    }

    const knownDynamic = new Set((activeTemplate.groups || []).map((g) => g.name));
    const memberSortCtx = { regionNames: visibleRegionSet, otherGroupNames: knownDynamic };

    const groups = [];

    const matchOptionName = (candidate, options) => {
      if (!candidate || !Array.isArray(options) || !options.length) return null;
      if (options.includes(candidate)) return candidate;
      const canon = canonicalDelayKey(candidate);
      if (!canon) return null;
      return options.find((opt) => canonicalDelayKey(opt) === canon) || null;
    };

    // 1. Meta groups (prefer daemon-compiled kind & selected when valid in authorized options)
    const rawMainOpts = [];
    for (const m of [GROUP_AUTO_SELECT, GROUP_FAILOVER, GROUP_LOAD_BALANCE]) pushUnique(rawMainOpts, m);
    for (const r of regionNames) pushUnique(rawMainOpts, r);
    for (const c of visibleCityGroupNames) pushUnique(rawMainOpts, c);
    for (const e of exitDisplayNames) pushUnique(rawMainOpts, e);
    pushUnique(rawMainOpts, 'DIRECT');

    const mainMeta = localGroupByName.get(GROUP_NODE_SELECT);
    const mainKind = mainMeta ? mainMeta.kind : 'select';
    const mainSel = selMap[GROUP_NODE_SELECT] || (mainMeta && mainMeta.selected) || '';
    const mainResolved = matchOptionName(mainSel, rawMainOpts);
    const mainDefault = mainResolved || rawMainOpts[0] || 'DIRECT';
    const mainOpts = sortGroupMembersXboardOrder(rawMainOpts, memberSortCtx);
    groups.push({
      name: GROUP_NODE_SELECT,
      category: 'meta',
      kind: mainKind,
      editable: mainKind === 'select' && mainOpts.length > 0,
      manualOnly: false,
      options: mainOpts,
      selected: mainDefault,
    });

    const sortedExitDisplayNames = sortGroupMembersXboardOrder(exitDisplayNames, memberSortCtx);
    for (const [metaName, defaultKind] of [
      [GROUP_AUTO_SELECT, 'url_test'],
      [GROUP_FAILOVER, 'fallback'],
      [GROUP_LOAD_BALANCE, 'load_balance'],
    ]) {
      const metaLocal = localGroupByName.get(metaName);
      const kind = metaLocal ? metaLocal.kind : defaultKind;
      const localSel = matchOptionName(metaLocal && metaLocal.selected, sortedExitDisplayNames);
      groups.push({
        name: metaName,
        category: 'meta',
        kind,
        editable: kind === 'select' && sortedExitDisplayNames.length > 0,
        manualOnly: false,
        options: sortedExitDisplayNames,
        selected: localSel || sortedExitDisplayNames[0] || 'DIRECT',
      });
    }

    // 2. Dynamic visible regions: match Rust `compile_dynamic_template` (`PolicyGroupKind::UrlTest`)
    //    and prefer daemon-compiled metadata when available.
    for (const regionName of regionNames) {
      const members = sortGroupMembersXboardOrder(regionBuckets.get(regionName) || [], memberSortCtx);
      const regMeta = localGroupByName.get(regionName);
      const kind = regMeta ? regMeta.kind : 'url_test';
      const chosen = selMap[regionName] || (regMeta && regMeta.selected) || '';
      const regResolved = matchOptionName(chosen, members);
      groups.push({
        name: regionName,
        category: 'region',
        kind,
        editable: kind === 'select' && members.length > 1,
        manualOnly: false,
        options: members,
        selected: regResolved || members[0] || 'DIRECT',
      });
    }

    // 2b. Daemon-compiled 📍 city/exit groups (Rank 2 between Country and Business)
    for (const cg of cityGroups) {
      groups.push(cg);
    }

    // 3. Dynamic groups from server template payload (or BUILTIN_NONE_TEMPLATE)
    const isCandOk = (cand, manualOnly) => {
      if (!cand) return false;
      if (cand === 'DIRECT' || cand === 'REJECT') return true;
      if (cand === GROUP_NODE_SELECT || cand === GROUP_AUTO_SELECT || cand === GROUP_FAILOVER || cand === GROUP_LOAD_BALANCE) {
        return !manualOnly;
      }
      if (manualOnly && (visibleRegionSet.has(cand) || visibleCityGroupNames.has(cand))) {
        return false;
      }
      return visibleRegionSet.has(cand) || visibleExitSet.has(cand) || visibleCityGroupNames.has(cand) || knownDynamic.has(cand);
    };

    for (const def of activeTemplate.groups || []) {
      if (!def || !def.name || META_GROUP_NAMES.has(def.name) || visibleRegionSet.has(def.name) || visibleCityGroupNames.has(def.name)) continue;
      const manualOnly = def.manual_only === true || def.name === GROUP_SHARED_AUTH;
      const grpMeta = localGroupByName.get(def.name);
      const rawOpts = [];

      if (manualOnly) {
        // Strictly match Rust `compile_dynamic_template` & `mihomo_config`:
        // concrete fixed exits + non-auto preferred candidates + optional DIRECT/REJECT;
        // NEVER inject auto-switching groups (`🚀 节点选择`, `♻️ 自动选择`, regions, cities).
        for (const c of def.preferred_candidates || []) {
          if (c !== def.name && isCandOk(c, true)) pushUnique(rawOpts, c);
        }
        for (const e of exitDisplayNames) pushUnique(rawOpts, e);
        if (def.offer_direct !== false || !rawOpts.length) pushUnique(rawOpts, 'DIRECT');
        if (def.offer_reject) pushUnique(rawOpts, 'REJECT');
      } else if (def.name === GROUP_ADBLOCK) {
        pushUnique(rawOpts, 'REJECT');
        pushUnique(rawOpts, 'DIRECT');
      } else if (def.name === GROUP_DOMESTIC) {
        for (const c of def.preferred_candidates || []) {
          if (c !== def.name && isCandOk(c, false)) pushUnique(rawOpts, c);
        }
        pushUnique(rawOpts, 'DIRECT');
        pushUnique(rawOpts, GROUP_NODE_SELECT);
      } else {
        for (const c of def.preferred_candidates || []) {
          if (c !== def.name && isCandOk(c, false)) pushUnique(rawOpts, c);
        }
        if (!rawOpts.length && def.default_target && def.default_target !== def.name && isCandOk(def.default_target, false)) {
          pushUnique(rawOpts, def.default_target);
        }
        pushUnique(rawOpts, GROUP_NODE_SELECT);
        pushUnique(rawOpts, GROUP_AUTO_SELECT);
        for (const r of regionNames) pushUnique(rawOpts, r);
        for (const c of visibleCityGroupNames) pushUnique(rawOpts, c);
        for (const e of exitDisplayNames) pushUnique(rawOpts, e);
        if (def.offer_direct !== false) pushUnique(rawOpts, 'DIRECT');
        if (def.offer_reject) pushUnique(rawOpts, 'REJECT');
      }
      // Merge any additional authorized members already compiled by the live daemon (e.g.
      // declared failover/load-balance candidates) while enforcing strict RBAC & manualOnly.
      if (grpMeta && Array.isArray(grpMeta.members)) {
        for (const m of grpMeta.members) {
          if (m !== def.name && isCandOk(m, manualOnly)) pushUnique(rawOpts, m);
        }
      }

      const kind = grpMeta ? grpMeta.kind : 'select';
      const chosen = selMap[def.name] || (grpMeta && grpMeta.selected) || '';
      const matchedChosen = matchOptionName(chosen, rawOpts);
      const matchedDefault = matchOptionName(def.default_target, rawOpts);
      let resolved = rawOpts[0] || GROUP_NODE_SELECT;
      if (matchedChosen) {
        resolved = matchedChosen;
      } else if (matchedDefault) {
        resolved = matchedDefault;
      }
      const opts = sortGroupMembersXboardOrder(rawOpts, memberSortCtx);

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

    return sortGroupsRouterOrder(groups);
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

  function ruleTypeClass(type) {
    const up = String(type || '').trim().toUpperCase();
    if (up === 'RULE-SET') return 'is-ruleset';
    if (up === 'DOMAIN' || up === 'DOMAIN-SUFFIX' || up === 'DOMAIN-KEYWORD' || up === 'DOMAIN-GLOB' || up === 'DOMAIN-REGEX') {
      return 'is-domain';
    }
    if (up === 'IP-CIDR' || up === 'IP-CIDR6' || up === 'SRC-IP-CIDR') return 'is-ip';
    if (up === 'GEOIP' || up === 'GEOSITE') return 'is-geo';
    if (up === 'MATCH' || up === 'FINAL') return 'is-match';
    return 'is-other';
  }

  function formatProviderUpdatedAt(raw) {
    if (raw === null || raw === undefined || raw === '') return '';
    if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) {
      const ms = raw < 1e12 ? raw * 1000 : raw;
      const d = new Date(ms);
      if (Number.isNaN(d.getTime()) || d.getUTCFullYear() <= 1970) return '';
      return d.toISOString().slice(0, 16).replace('T', ' ');
    }
    const s = String(raw).trim();
    if (!s || s.startsWith('0001-01-01')) return '';
    const ms = Date.parse(s);
    if (!Number.isFinite(ms) || ms <= 0) return s;
    const d = new Date(ms);
    if (d.getUTCFullYear() <= 1970) return '';
    return d.toISOString().slice(0, 16).replace('T', ' ');
  }

  function normalizeProviderVehicle(raw) {
    const s = String(raw || '').trim();
    if (!s) return 'HTTP';
    const low = s.toLowerCase();
    if (low === 'http' || low === 'https') return 'HTTP';
    if (low === 'file') return 'File';
    if (low === 'inline') return 'Inline';
    return s;
  }

  function normalizeProviderBehavior(raw) {
    const low = String(raw || '').trim().toLowerCase();
    if (low === 'domain' || low === 'ipcidr' || low === 'classical') return low;
    return low || 'domain';
  }

  function extractRuleProviders(localStatus, tplPayload, activeRules) {
    const byName = new Map();

    const mergeEntry = (name, src, isLive) => {
      const cleanName = String(name || '').trim();
      if (!cleanName) return;
      const existing = byName.get(cleanName) || {
        name: cleanName,
        behavior: 'domain',
        vehicleType: 'HTTP',
        format: '',
        ruleCount: null,
        updatedAt: '',
        url: '',
        path: '',
        interval: null,
        live: false,
      };
      if (src && typeof src === 'object') {
        if (src.behavior) existing.behavior = normalizeProviderBehavior(src.behavior);
        const veh = src.vehicleType || src.vehicle_type || src.type;
        if (veh) existing.vehicleType = normalizeProviderVehicle(veh);
        if (src.format) existing.format = String(src.format).trim().toLowerCase();
        const rawCount = src.ruleCount ?? src.rule_count;
        const rawUpd = src.updatedAt ?? src.updated_at;
        const formattedUpd = formatProviderUpdatedAt(rawUpd);
        if (formattedUpd) existing.updatedAt = formattedUpd;
        if (typeof rawCount === 'number' && Number.isFinite(rawCount) && rawCount >= 0) {
          if (isLive || rawCount > 0 || formattedUpd) {
            existing.ruleCount = Math.floor(rawCount);
          }
        }
        if (src.url) existing.url = String(src.url).trim();
        if (src.path) existing.path = String(src.path).trim();
        if (typeof src.interval === 'number' && Number.isFinite(src.interval) && src.interval > 0) {
          existing.interval = Math.floor(src.interval);
        }
      }
      if (isLive) existing.live = true;
      byName.set(cleanName, existing);
    };

    const ingestContainer = (container, isLive) => {
      if (!container) return;
      const target = (container.providers && typeof container.providers === 'object' && !Array.isArray(container.providers))
        ? container.providers
        : container;
      if (Array.isArray(target)) {
        for (const item of target) {
          if (item && typeof item === 'object' && item.name) {
            mergeEntry(item.name, item, isLive);
          }
        }
      } else if (target && typeof target === 'object') {
        for (const [k, v] of Object.entries(target)) {
          if (v && typeof v === 'object') {
            mergeEntry(v.name || k, v, isLive);
          }
        }
      }
    };

    if (tplPayload && tplPayload.rule_providers) {
      ingestContainer(tplPayload.rule_providers, false);
    }
    if (localStatus && localStatus.rule_providers) {
      const engine = String(localStatus.core_engine || '').trim().toLowerCase();
      const isNonMihomoEngine = Boolean(engine && !engine.includes('mihomo'));
      const statusIsLive = !isNonMihomoEngine && (
        localStatus.running === undefined
          ? true
          : Boolean(localStatus.running && normalizeGatewayMode(localStatus.gateway_mode) !== 'off')
      );
      ingestContainer(localStatus.rule_providers, statusIsLive);
    }

    // Fallback: discover RULE-SET names from active rules if not yet in template/status map.
    for (const rawLine of Array.isArray(activeRules) ? activeRules : []) {
      const parsed = typeof rawLine === 'string' ? parseVpnRuleLine(rawLine, 'template') : rawLine;
      if (!parsed || parsed.type !== 'RULE-SET' || !parsed.payload) continue;
      if (!byName.has(parsed.payload)) {
        mergeEntry(parsed.payload, { behavior: 'domain', vehicleType: 'HTTP' }, false);
      }
    }

    return [...byName.values()].sort((a, b) => a.name.localeCompare(b.name, 'en', { sensitivity: 'base' }));
  }

  function adminNodeDisplayName(node) {
    if (!node || typeof node !== 'object') return '—';
    const disp = typeof node.display_name === 'string' ? node.display_name.trim() : '';
    const raw = typeof node.name === 'string' ? node.name.trim() : '';
    return disp || raw || String(node.node_id || '—');
  }

  function adminNodeFlagPrefix(node, label) {
    if (!node || typeof node !== 'object') return '';
    const display = label || adminNodeDisplayName(node);
    if (isFlagPrefixedRegionName(display)) return '';
    const rawReg = String(node.vpn_region || node.region || '').trim().toUpperCase();
    const cc = /^[A-Z]{2}$/.test(rawReg)
      ? rawReg
      : /^[A-Z]{2}[-_]/.test(rawReg)
        ? rawReg.slice(0, 2)
        : '';
    return cc ? countryCodeToFlagEmoji(cc) : '';
  }

  function formatAdminNodePillLabel(node) {
    const label = adminNodeDisplayName(node);
    const flag = adminNodeFlagPrefix(node, label);
    return flag ? flag + ' ' + label : label;
  }

  function adminNodeTooltip(node) {
    if (!node || typeof node !== 'object') return '';
    const disp = adminNodeDisplayName(node);
    const raw = typeof node.name === 'string' ? node.name.trim() : '';
    if (raw && raw !== disp) return disp + ' (' + raw + ')';
    return disp;
  }

  function grantMonogramInitial(member) {
    if (!member || typeof member !== 'object') return '?';
    const src = String(member.display_name || member.username || member.email || member.user_id || '?').trim();
    if (!src) return '?';
    const first = Array.from(src)[0] || '?';
    return first.toUpperCase();
  }

  function isAdminGrantConfigured(member, draft) {
    if (!member || typeof member !== 'object') return false;
    if (member.is_admin) return true;
    const exits = draft && Array.isArray(draft.allowed_exit_node_ids)
      ? draft.allowed_exit_node_ids
      : Array.isArray(member.allowed_exit_node_ids)
        ? member.allowed_exit_node_ids
        : [];
    const entries = draft && Array.isArray(draft.allowed_entry_node_ids)
      ? draft.allowed_entry_node_ids
      : Array.isArray(member.allowed_entry_node_ids)
        ? member.allowed_entry_node_ids
        : [];
    return exits.length > 0 || entries.length > 0 || Number(member.credential_rev || 0) > 0;
  }

  function filterAdminGrants(grants, draftsMap, rawQuery, filterMode) {
    const list = Array.isArray(grants) ? grants : [];
    const q = String(rawQuery || '').trim().toLowerCase();
    const mode = String(filterMode || 'all').trim().toLowerCase();
    return list.filter((m) => {
      if (!m) return false;
      const gd = draftsMap && draftsMap[m.user_id] ? draftsMap[m.user_id] : null;
      if (mode === 'configured' && !isAdminGrantConfigured(m, gd)) return false;
      if (mode === 'unconfigured' && isAdminGrantConfigured(m, gd)) return false;
      if (!q) return true;
      const hay = [m.display_name, m.username, m.email, m.user_id]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }

  function filterAdminNodes(nodes, draftsMap, rawQuery, roleFilter) {
    const list = Array.isArray(nodes) ? nodes : [];
    const q = String(rawQuery || '').trim().toLowerCase();
    const role = String(roleFilter || 'all').trim().toLowerCase();
    return list.filter((node) => {
      if (!node) return false;
      const nd = draftsMap && draftsMap[node.node_id] ? draftsMap[node.node_id] : null;
      const effRole = String((nd && nd.vpn_role) || node.vpn_role || 'none').trim().toLowerCase();
      if (role && role !== 'all' && effRole !== role) return false;
      if (!q) return true;
      const hay = [
        node.display_name,
        node.name,
        node.overlay_ip,
        (nd && nd.vpn_public_host) || node.vpn_public_host,
        (nd && nd.vpn_region) || node.vpn_region,
        (nd && nd.vpn_region_label) || node.vpn_region_label,
        node.zone,
        node.vpn_zone,
        effRole,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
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
    const prefs = loadStoredClientPrefs();
    return {
      kind: 'local',
      enabled: false,
      gateway_mode: 'off',
      route_mode: 'rule',
      listen_port: 7890,
      listen_port_input: '7890',
      system_proxy: false,
      system_proxy_guard: prefs.system_proxy_guard,
      system_proxy_guard_interval_secs: prefs.system_proxy_guard_interval_secs,
      system_proxy_guard_interval_input: prefs.system_proxy_guard_interval_input,
      system_proxy_bypass: prefs.system_proxy_bypass,
      allow_lan: false,
      tun_stack: prefs.tun_stack,
      tun_strict_route: prefs.tun_strict_route,
      tun_mtu: prefs.tun_mtu,
      tun_mtu_input: prefs.tun_mtu_input,
      dns_enhanced_mode: prefs.dns_enhanced_mode,
      dns_nameservers: prefs.dns_nameservers,
      dns_fallback_mode: prefs.dns_fallback_mode,
      dns_fallback: prefs.dns_fallback,
      dns_fake_ip_filter: prefs.dns_fake_ip_filter,
      unified_delay: prefs.unified_delay,
      tcp_concurrent: prefs.tcp_concurrent,
      ipv6_policy: 'prefer_ipv4',
      cn_bypass: true,
      adblock_enabled: true,
      log_level: prefs.log_level,
      keep_core_running: prefs.keep_core_running,
      latency_test_url: prefs.latency_test_url,
      latency_timeout_ms: prefs.latency_timeout_ms,
      template_preset: DEFAULT_TEMPLATE_PRESET,
      group_selections: {},
      custom_rules: [],
      version: 0,
      dirtyFields: Object.create(null),
      dirtyGroups: Object.create(null),
      pendingGroups: Object.create(null),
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
        const pendingGroups = Object.assign(Object.create(null), cur.pendingGroups);
        const next = Object.assign({}, cur, {
          version: nextVersion,
          dirtyFields,
          dirtyGroups,
          pendingGroups,
          group_selections: Object.assign({}, cur.group_selections),
          custom_rules: cur.custom_rules.slice(),
        });
        for (const [f, val] of Object.entries(partial || {})) {
          if (f === 'dirty' || f === 'dirtyFields' || f === 'dirtyGroups' || f === 'pendingGroups' || f === 'version' || f === 'kind') continue;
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
        const pendingGroups = Object.assign(Object.create(null), cur.pendingGroups);
        if (partial && partial.dirty === false) {
          for (const f of Object.keys(dirtyFields)) delete dirtyFields[f];
          for (const g of Object.keys(dirtyGroups)) delete dirtyGroups[g];
        }
        const next = Object.assign({}, cur, partial, {
          dirtyFields,
          dirtyGroups,
          pendingGroups,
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
        const pendingGroups = force ? Object.create(null) : Object.assign(Object.create(null), cur.pendingGroups);
        const next = Object.assign({}, cur, {
          dirtyFields,
          dirtyGroups,
          pendingGroups,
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
            for (const g of Object.keys(pendingGroups)) {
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
      // Immediate Clash Verge Rev group selection: optimistically updates selection and
      // guards against stale background polls via pendingGroups WITHOUT dirtying draft.dirty!
      setGroupSelection(key, group, member) {
        const k = key || 'local';
        const cur = this.get(k);
        const nextVersion = cur.version + 1;
        const dirtyFields = Object.assign(Object.create(null), cur.dirtyFields);
        const dirtyGroups = Object.assign(Object.create(null), cur.dirtyGroups);
        delete dirtyGroups[group];
        const pendingGroups = Object.assign(Object.create(null), cur.pendingGroups, { [group]: nextVersion });
        const nextSel = Object.assign({}, cur.group_selections, { [group]: member });
        const next = Object.assign({}, cur, {
          version: nextVersion,
          group_selections: nextSel,
          dirtyFields,
          dirtyGroups,
          pendingGroups,
        });
        recomputeDraftDirty(next);
        map[k] = next;
        notify();
        return next;
      },
      confirmGroupSelection(key, group, confirmedMember, savedVersion) {
        const k = key || 'local';
        const cur = this.get(k);
        const latestVer = Math.max(cur.pendingGroups[group] || 0, cur.dirtyGroups[group] || 0);
        if (latestVer > savedVersion) {
          return cur;
        }
        const dirtyFields = Object.assign(Object.create(null), cur.dirtyFields);
        const dirtyGroups = Object.assign(Object.create(null), cur.dirtyGroups);
        const pendingGroups = Object.assign(Object.create(null), cur.pendingGroups);
        delete dirtyGroups[group];
        delete pendingGroups[group];
        const nextSel = Object.assign({}, cur.group_selections);
        if (confirmedMember) nextSel[group] = confirmedMember;
        const next = Object.assign({}, cur, {
          group_selections: nextSel,
          dirtyFields,
          dirtyGroups,
          pendingGroups,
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
        const pendingGroups = Object.assign(Object.create(null), cur.pendingGroups);
        delete dirtyGroups[group];
        delete pendingGroups[group];
        const nextSel = Object.assign({}, cur.group_selections);
        if (prevMember) nextSel[group] = prevMember;
        else delete nextSel[group];
        const next = Object.assign({}, cur, {
          group_selections: nextSel,
          dirtyFields,
          dirtyGroups,
          pendingGroups,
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
        const pendingGroups = Object.assign(Object.create(null), cur.pendingGroups);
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
        const next = Object.assign({}, cur, { dirtyFields, dirtyGroups, pendingGroups });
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

  function canManageAdminTopology(topology) {
    return Boolean(
      isAdminTopology(topology) &&
      topology.can_manage_admin !== false &&
      !st.adminManagementGrantRequired,
    );
  }

  function isManagementGrantError(err) {
    if (!err) return false;
    if (R && typeof R.parseGuiError === 'function') {
      const parsed = R.parseGuiError(err);
      if (parsed && parsed.code === 'MANAGEMENT_GRANT_REQUIRED') return true;
    }
    const raw =
      typeof err === 'object' && 'message' in err
        ? String(err.message || '')
        : String(err || '');
    const low = raw.toLowerCase();
    return (
      low.includes('management_grant_required') ||
      low.includes('management grant') ||
      low.includes('paired browser')
    );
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

  function formatRttMs(rttMs, timeoutMs) {
    const state = classifyDelay(rttMs, timeoutMs);
    if (state === 'testing') return '…';
    if (state === 'untested') return '—';
    if (state === 'error') return t('vpn.groups.nodeError', null, 'Error');
    if (state === 'timeout') return t('vpn.groups.nodeTimeout', null, 'Timeout');
    return String(Math.round(rttMs)) + ' ms';
  }

  function rttTierClass(rttMs, timeoutMs) {
    const state = classifyDelay(rttMs, timeoutMs);
    if (state === 'testing' || state === 'untested') return 'clash-rtt-none';
    if (state === 'timeout' || state === 'error') return 'clash-rtt-bad';
    if (rttMs < 250) return 'clash-rtt-good';
    if (rttMs < 400) return 'clash-rtt-mid';
    return 'clash-rtt-warn';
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

  function formatActivePath(pathObj, entries, opts) {
    if (!pathObj) return '—';
    const hideEntryInfra = Boolean(opts && opts.hideEntryInfra);
    const parts = [];
    const chainName = typeof pathObj.chain_name === 'string' ? pathObj.chain_name.trim() : '';
    if (!hideEntryInfra && chainName) parts.push(chainName);

    const hopNames = Array.isArray(pathObj.hop_names)
      ? pathObj.hop_names.map((h) => String(h || '').trim()).filter(Boolean)
      : [];
    const entryId = pathObj.entry_id || pathObj.entry_node_id || null;
    const entryName = typeof pathObj.entry_name === 'string' ? pathObj.entry_name.trim() : '';

    if (hideEntryInfra) {
      if (hopNames.length > 0 || entryName || entryId) {
        parts.push(t('vpn.stat.smartRoute', null, 'Smart Route'));
      } else {
        parts.push(t('vpn.stat.direct', null, 'Direct'));
      }
    } else if (hopNames.length > 0) {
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

  function formatSpeedBps(bps) {
    const v = Number(bps || 0);
    if (!Number.isFinite(v) || v <= 0) return '0 B/s';
    if (v >= 1024 * 1024 * 1024) return (v / (1024 * 1024 * 1024)).toFixed(2) + ' GB/s';
    if (v >= 1024 * 1024) {
      const mb = v / (1024 * 1024);
      return (mb >= 10 ? mb.toFixed(1) : mb.toFixed(2)) + ' MB/s';
    }
    if (v >= 1024) return (v / 1024).toFixed(1) + ' KB/s';
    return Math.round(v) + ' B/s';
  }

  function detectWindowsPlatform() {
    try {
      if (typeof navigator === 'undefined' || !navigator) return false;
      const plat = String((navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '');
      const ua = String(navigator.userAgent || '');
      return /win/i.test(plat) || /windows/i.test(ua);
    } catch (_) {
      return false;
    }
  }

  function buildProxyEnvCommand(port, isWindows) {
    const p = parseStrictPort(port) || 7890;
    const win = typeof isWindows === 'boolean' ? isWindows : detectWindowsPlatform();
    if (win) {
      return (
        '$env:HTTP_PROXY="http://127.0.0.1:' + p + '"; ' +
        '$env:HTTPS_PROXY="http://127.0.0.1:' + p + '"; ' +
        '$env:ALL_PROXY="socks5://127.0.0.1:' + p + '"'
      );
    }
    return (
      'export http_proxy=http://127.0.0.1:' + p +
      ' https_proxy=http://127.0.0.1:' + p +
      ' all_proxy=socks5://127.0.0.1:' + p
    );
  }

  function buildSmoothSvgSeries(values, width, height, padY, peak) {
    const n = values.length;
    if (n === 0) return { line: '', area: '' };
    const usableH = Math.max(4, height - padY * 2);
    const yOf = (val) => {
      const ratio = peak > 0 ? Math.max(0, Math.min(1, (Number(val) || 0) / peak)) : 0;
      return Number((height - padY - ratio * usableH).toFixed(2));
    };
    if (n === 1) {
      const y = yOf(values[0]);
      return {
        line: 'M 0 ' + y + ' L ' + width + ' ' + y,
        area: 'M 0 ' + y + ' L ' + width + ' ' + y + ' L ' + width + ' ' + height + ' L 0 ' + height + ' Z',
      };
    }
    const pts = [];
    for (let i = 0; i < n; i++) {
      const x = Number(((i / (n - 1)) * width).toFixed(2));
      pts.push({ x, y: yOf(values[i]) });
    }
    let line = 'M ' + pts[0].x + ' ' + pts[0].y;
    for (let i = 1; i < pts.length - 1; i++) {
      const midX = Number(((pts[i].x + pts[i + 1].x) / 2).toFixed(2));
      const midY = Number(((pts[i].y + pts[i + 1].y) / 2).toFixed(2));
      line += ' Q ' + pts[i].x + ' ' + pts[i].y + ' ' + midX + ' ' + midY;
    }
    const last = pts[pts.length - 1];
    line += ' L ' + last.x + ' ' + last.y;
    const area = line + ' L ' + last.x + ' ' + height + ' L ' + pts[0].x + ' ' + height + ' Z';
    return { line, area };
  }

  function buildSparklinePaths(samples, width, height, padY) {
    const w = typeof width === 'number' && width > 0 ? width : 300;
    const h = typeof height === 'number' && height > 0 ? height : 68;
    const py = typeof padY === 'number' && padY >= 0 ? padY : 6;
    if (!Array.isArray(samples) || samples.length === 0) {
      return { rxLine: '', rxArea: '', txLine: '', txArea: '', peakBps: 0 };
    }
    const rxVals = [];
    const txVals = [];
    let maxVal = 0;
    for (const s of samples) {
      const rx = Math.max(0, Number((s && s.rx) || 0) || 0);
      const tx = Math.max(0, Number((s && s.tx) || 0) || 0);
      rxVals.push(rx);
      txVals.push(tx);
      if (rx > maxVal) maxVal = rx;
      if (tx > maxVal) maxVal = tx;
    }
    const scalePeak = maxVal > 0 ? maxVal : 1024;
    const rxSvg = buildSmoothSvgSeries(rxVals, w, h, py, scalePeak);
    const txSvg = buildSmoothSvgSeries(txVals, w, h, py, scalePeak);
    return {
      rxLine: rxSvg.line,
      rxArea: rxSvg.area,
      txLine: txSvg.line,
      txArea: txSvg.area,
      peakBps: maxVal,
    };
  }

  function normalizeTrafficClass(raw) {
    const s = String(raw || '').trim().toLowerCase().replace(/-/g, '_');
    if (!s) return '';
    if (s === 'interactive' || s === 'realtime' || s === 'low_latency') return 'interactive';
    if (s === 'bulk' || s === 'throughput' || s === 'download' || s === 'stream') return 'bulk';
    if (s === 'udp' || s === 'realtime_udp' || s === 'datagram' || s === 'quic') return 'udp';
    return s;
  }

  function normalizeEntryLoads(localStatus, topology, adminNodes) {
    const clientZone = String(
      (localStatus && (localStatus.client_region || localStatus.client_region_code)) ||
      (topology && (topology.client_region_code || topology.client_region)) ||
      '',
    ).trim().toUpperCase();

    const rawLoads = localStatus && Array.isArray(localStatus.entry_loads)
      ? localStatus.entry_loads.filter((x) => x && typeof x === 'object')
      : [];

    const topoEntries = topology && Array.isArray(topology.entries) ? topology.entries : [];
    const topoById = new Map();
    for (const e of topoEntries) {
      if (e && e.node_id) topoById.set(String(e.node_id), e);
    }
    const adminById = new Map();
    if (Array.isArray(adminNodes)) {
      for (const n of adminNodes) {
        if (n && n.node_id) adminById.set(String(n.node_id), n);
      }
    }

    const items = [];
    let isLive = false;
    if (rawLoads.length > 0) {
      isLive = true;
      for (const item of rawLoads) {
        const nodeId = String(item.entry_node_id || item.node_id || item.entry_id || item.entry_name || item.name || '');
        const topoHit = topoById.get(nodeId) || null;
        const adminHit = adminById.get(nodeId) || null;
        const rawName = String(item.entry_name || item.name || (topoHit && topoHit.name) || (adminHit && adminHit.name) || nodeId || '—');
        const dispName = String(
          (item.display_name || (topoHit && topoHit.display_name) || (adminHit && adminHit.display_name) || ''),
        ).trim();
        const name = dispName || rawName;
        const region = String(item.zone || item.region || item.region_code || (topoHit && (topoHit.zone || topoHit.region || topoHit.region_code)) || '').trim().toUpperCase();
        const hasClassFields = (
          item.active_interactive !== undefined ||
          item.interactive_flows !== undefined ||
          item.interactive !== undefined ||
          item.flows_interactive !== undefined ||
          item.active_bulk !== undefined ||
          item.bulk_flows !== undefined ||
          item.bulk !== undefined ||
          item.flows_bulk !== undefined ||
          item.active_udp !== undefined ||
          item.udp_flows !== undefined ||
          item.udp !== undefined ||
          item.flows_udp !== undefined
        );
        const interactive = Math.max(0, Number(item.active_interactive ?? item.interactive_flows ?? item.interactive ?? item.flows_interactive ?? 0) || 0);
        const bulk = Math.max(0, Number(item.active_bulk ?? item.bulk_flows ?? item.bulk ?? item.flows_bulk ?? 0) || 0);
        const udp = Math.max(0, Number(item.active_udp ?? item.udp_flows ?? item.udp ?? item.flows_udp ?? 0) || 0);
        const activeSum = interactive + bulk + udp;
        const explicitActive = Math.max(0, Number(item.active_flows ?? 0) || 0);
        const cumulativeTotal = Math.max(0, Number(item.total_flows ?? 0) || 0);
        // P1-1: Never fall back to cumulative `total_flows` for active load bars!
        const total = hasClassFields ? activeSum : explicitActive;
        const healthy = item.healthy !== undefined
          ? Boolean(item.healthy)
          : (item.online !== undefined ? Boolean(item.online) : (topoHit ? topoHit.online !== false : true));
        const rtt = typeof item.rtt_ms === 'number' && Number.isFinite(item.rtt_ms) ? item.rtt_ms : null;
        const proto = String(item.transport || item.protocol || item.primary_protocol || '');
        const sameZone = item.same_zone === true || Boolean(clientZone && region && region === clientZone);
        items.push({
          node_id: nodeId,
          name,
          raw_name: rawName,
          region,
          protocol: proto,
          rtt_ms: rtt,
          healthy,
          interactive,
          bulk,
          udp,
          total,
          cumulativeTotal,
          live: true,
          same_zone: sameZone,
        });
      }
    } else if (topoEntries.length > 0) {
      const pathByEntry = new Map();
      const paths = localStatus && Array.isArray(localStatus.active_paths) ? localStatus.active_paths : [];
      for (const p of paths) {
        if (!p) continue;
        const eid = p.entry_node_id || p.entry_id;
        if (eid && !pathByEntry.has(String(eid))) pathByEntry.set(String(eid), p);
      }
      for (const e of topoEntries) {
        if (!e) continue;
        const nodeId = String(e.node_id || e.name || '');
        const adminHit = adminById.get(nodeId) || null;
        const rawName = String(e.name || (adminHit && adminHit.name) || nodeId || '—');
        const dispName = String((e.display_name || (adminHit && adminHit.display_name) || '')).trim();
        const region = String(e.zone || e.region || e.region_code || '').trim().toUpperCase();
        const sameZone = Boolean(clientZone && region && region === clientZone);
        const pHit = pathByEntry.get(nodeId) || null;
        const epProto = Array.isArray(e.endpoints) && e.endpoints[0] && e.endpoints[0].protocol
          ? String(e.endpoints[0].protocol)
          : '';
        items.push({
          node_id: nodeId,
          name: dispName || rawName,
          raw_name: rawName,
          region,
          protocol: (pHit && (pHit.transport || pHit.protocol)) || epProto || '',
          rtt_ms: pHit && typeof pHit.rtt_ms === 'number' && Number.isFinite(pHit.rtt_ms) ? pHit.rtt_ms : null,
          healthy: e.online !== false,
          interactive: 0,
          bulk: 0,
          udp: 0,
          total: 0,
          cumulativeTotal: 0,
          live: false,
          same_zone: sameZone,
        });
      }
      items.sort((a, b) => {
        if (a.same_zone !== b.same_zone) return a.same_zone ? -1 : 1;
        if (a.healthy !== b.healthy) return a.healthy ? -1 : 1;
        return a.name.localeCompare(b.name);
      });
    }

    let totalFlows = 0;
    let maxFlows = 0;
    for (const it of items) {
      totalFlows += it.total;
      if (it.total > maxFlows) maxFlows = it.total;
    }
    return { items, totalFlows, maxFlows, isLive, clientZone };
  }

  function groupEntryLoadsByZone(entryData) {
    const items = entryData && Array.isArray(entryData.items) ? entryData.items : [];
    const clientZone = String((entryData && entryData.clientZone) || '').trim().toUpperCase();
    const byZone = new Map();
    for (const item of items) {
      const zoneKey = String((item && (item.zone || item.region)) || '').trim().toUpperCase();
      let bucket = byZone.get(zoneKey);
      if (!bucket) {
        bucket = {
          zone: zoneKey,
          isClientZone: Boolean(clientZone && zoneKey && zoneKey === clientZone),
          items: [],
          totalFlows: 0,
        };
        byZone.set(zoneKey, bucket);
      }
      bucket.items.push(item);
      bucket.totalFlows += Math.max(0, Number(item.total || 0) || 0);
    }
    const groups = [...byZone.values()];
    // Strictly neutral alphabetical ordering across ALL zones (unassigned last).
    // Never hardcode any single region (e.g. CN) as the global default.
    groups.sort((a, b) => {
      if (!a.zone && b.zone) return 1;
      if (a.zone && !b.zone) return -1;
      return a.zone.localeCompare(b.zone);
    });
    for (const g of groups) {
      g.items.sort((a, b) => {
        if (a.healthy !== b.healthy) return a.healthy ? -1 : 1;
        if (a.total !== b.total) return b.total - a.total;
        return String(a.name || '').localeCompare(String(b.name || ''));
      });
    }
    return groups;
  }

  function formatCoreEngineLabel(localStatus, opts) {
    const ls = localStatus && typeof localStatus === 'object' ? localStatus : null;
    const verbose = Boolean(opts && opts.verbose);
    const rawEngine = String((ls && ls.core_engine) || '').trim();
    const rawVer = String((ls && ls.core_version) || '').trim();
    const installed = ls && typeof ls.core_installed === 'boolean' ? ls.core_installed : null;
    const lowerEngine = rawEngine.toLowerCase();
    const isMihomo = !rawEngine || lowerEngine.startsWith('mihomo') || /mihomo/i.test(rawVer);
    const isItachi = lowerEngine === 'mihomo-itachi' || /itachi|tls-fallback/i.test(rawVer);

    if (rawVer) {
      if (isMihomo) {
        if (!verbose) {
          // Compact display for Home info row: strip prerelease/build tags
          // (e.g. `-agg-v3-discovery-dns`, `linux amd64 with go1.24...`) and keep crisp edition tag.
          const semverMatch = /\bv?(\d+\.\d+\.\d+)(?:[-+][a-zA-Z0-9._-]+)?\b/.exec(rawVer);
          const shortVer = semverMatch ? 'v' + semverMatch[1] : '';
          const suffix = isItachi ? ' · itachi' : '';
          return shortVer ? 'Mihomo ' + shortVer + suffix : 'Mihomo' + suffix;
        }
        // Verbose display (Home tooltip & Settings tab): preserve full prerelease tag & edition
        // while trimming OS/Go build banners.
        const hasVerboseBuild = /\b(?:linux|darwin|windows|amd64|arm64|with\s+go\d)/i.test(rawVer);
        if (hasVerboseBuild) {
          const fullVerMatch = /\bv?(\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9._-]+)?)\b/.exec(rawVer);
          const verTok = fullVerMatch ? 'v' + fullVerMatch[1] : '';
          const suffix = isItachi ? ' (itachi-tls-fallback)' : '';
          return verTok ? 'Mihomo ' + verTok + suffix : 'Mihomo' + suffix;
        }
        if (/mihomo/i.test(rawVer)) {
          const suffix = lowerEngine === 'mihomo-itachi' && !/itachi|tls/i.test(rawVer)
            ? ' (itachi-tls-fallback)'
            : '';
          return rawVer + suffix;
        }
        const suffix = lowerEngine === 'mihomo-itachi' && !/itachi|tls/i.test(rawVer)
          ? ' (itachi-tls-fallback)'
          : '';
        return 'Mihomo ' + rawVer + suffix;
      }
      if (lowerEngine === 'rust-builtin') {
        return rawVer.toLowerCase().includes('rust') ? rawVer : 'Rust Built-in ' + rawVer;
      }
      return rawVer.toLowerCase().startsWith(lowerEngine) ? rawVer : rawEngine + ' ' + rawVer;
    }
    if (installed === false) {
      return t('vpn.core.downloadOnStart', null, 'Mihomo (download on start)');
    }
    if (lowerEngine === 'mihomo-itachi') {
      return verbose ? 'Mihomo · itachi-tls-fallback' : 'Mihomo · itachi';
    }
    if (lowerEngine === 'mihomo') {
      return installed === true
        ? 'Mihomo'
        : t('vpn.core.downloadOnStart', null, 'Mihomo (download on start)');
    }
    if (lowerEngine === 'rust-builtin') {
      return 'Rust Built-in';
    }
    if (rawEngine) return rawEngine;
    return t('vpn.core.downloadOnStart', null, 'Mihomo (download on start)');
  }

  function bytesToDisplayGbStr(bytes) {
    if (bytes == null || !Number.isFinite(Number(bytes)) || Number(bytes) <= 0) return '';
    const gb = Number(bytes) / BYTES_PER_GB;
    const rounded = Math.round(gb * 100) / 100;
    if (rounded > 0) return String(rounded);
    const fine = Math.round(gb * 10000) / 10000;
    return fine > 0 ? String(fine) : '';
  }

  function parseStrictInt(raw) {
    if (raw === null || raw === undefined) return null;
    const s = String(raw).trim();
    if (!s) return null;
    const n = Number(s);
    if (!Number.isFinite(n) || !Number.isInteger(n)) return null;
    return n;
  }

  function validateAndBuildCarrierConfig(ccDraft) {
    const cc = ccDraft && typeof ccDraft === 'object' ? ccDraft : {};
    const isBlank = (v) => v === null || v === undefined || String(v).trim() === '';

    const priorityRaw = isBlank(cc.priority) ? DEFAULT_VPN_NODE_PRIORITY : parseStrictInt(cc.priority);
    if (priorityRaw === null || priorityRaw < 0 || priorityRaw > 100) {
      return {
        ok: false,
        error: t('vpn.admin.cap.errPriority', null, 'Priority must be an integer between 0 and 100.'),
      };
    }

    let cpuCores = null;
    if (!isBlank(cc.cpu_cores)) {
      const parsed = parseStrictInt(cc.cpu_cores);
      if (parsed === null || parsed < 1 || parsed > 512) {
        return {
          ok: false,
          error: t('vpn.admin.cap.errCpu', null, 'CPU cores must be between 1 and 512 (or blank for auto).'),
        };
      }
      cpuCores = parsed;
    }

    let memoryMb = null;
    if (!isBlank(cc.memory_mb)) {
      const parsed = parseStrictInt(cc.memory_mb);
      if (parsed === null || parsed < 128 || parsed > 4194304) {
        return {
          ok: false,
          error: t('vpn.admin.cap.errMem', null, 'RAM must be between 128 and 4194304 MB (or blank for auto).'),
        };
      }
      memoryMb = parsed;
    }

    let maxBandwidthMbps = null;
    if (!isBlank(cc.max_bandwidth_mbps)) {
      const parsed = parseStrictInt(cc.max_bandwidth_mbps);
      if (parsed === null || parsed < 1 || parsed > 100000) {
        return {
          ok: false,
          error: t('vpn.admin.cap.errBw', null, 'Max bandwidth must be between 1 and 100000 Mbps (or blank for unlimited).'),
        };
      }
      maxBandwidthMbps = parsed;
    }

    let monthlyQuotaBytes = null;
    if (cc.monthly_quota_edited === false && cc.raw_monthly_quota_bytes !== undefined) {
      monthlyQuotaBytes = cc.raw_monthly_quota_bytes != null && Number(cc.raw_monthly_quota_bytes) > 0
        ? Math.floor(Number(cc.raw_monthly_quota_bytes))
        : null;
    } else if (!isBlank(cc.monthly_quota_gb)) {
      const gb = Number(String(cc.monthly_quota_gb).trim());
      if (!Number.isFinite(gb) || gb < 0) {
        return {
          ok: false,
          error: t('vpn.admin.cap.errQuota', null, 'Monthly quota must be at least 0.001 GB (1 MiB), or blank / 0 for unlimited.'),
        };
      }
      if (gb > 0) {
        const bytes = Math.round(gb * BYTES_PER_GB);
        if (!Number.isSafeInteger(bytes) || bytes < MIN_VPN_NODE_MONTHLY_QUOTA_BYTES) {
          return {
            ok: false,
            error: t('vpn.admin.cap.errQuota', null, 'Monthly quota must be at least 0.001 GB (1 MiB), or blank / 0 for unlimited.'),
          };
        }
        monthlyQuotaBytes = bytes;
      }
    }

    const resetDay = isBlank(cc.quota_reset_day) ? 1 : parseStrictInt(cc.quota_reset_day);
    if (resetDay === null || resetDay < 1 || resetDay > 28) {
      return {
        ok: false,
        error: t('vpn.admin.cap.errResetDay', null, 'Reset day must be an integer between 1 and 28.'),
      };
    }

    const softPct = isBlank(cc.soft_limit_pct) ? DEFAULT_VPN_NODE_SOFT_LIMIT_PCT : parseStrictInt(cc.soft_limit_pct);
    const hardPct = isBlank(cc.hard_limit_pct) ? DEFAULT_VPN_NODE_HARD_LIMIT_PCT : parseStrictInt(cc.hard_limit_pct);
    if (
      softPct === null ||
      hardPct === null ||
      softPct < 1 ||
      softPct > 99 ||
      hardPct <= softPct ||
      hardPct > 100
    ) {
      return {
        ok: false,
        error: t('vpn.admin.cap.errSoftHard', null, 'Soft limit must be 1–99% and strictly lower than Hard limit (≤100%).'),
      };
    }

    const billingMode = CARRIER_BILLING_MODES.includes(cc.billing_mode)
      ? cc.billing_mode
      : 'bidirectional_2x';
    const trafficPolicy = CARRIER_TRAFFIC_POLICIES.includes(cc.traffic_policy)
      ? cc.traffic_policy
      : 'all';

    return {
      ok: true,
      value: {
        priority: priorityRaw,
        cpu_cores: cpuCores,
        memory_mb: memoryMb,
        max_bandwidth_mbps: maxBandwidthMbps,
        billing_mode: billingMode,
        monthly_quota_bytes: monthlyQuotaBytes,
        quota_reset_day: resetDay,
        soft_limit_pct: softPct,
        hard_limit_pct: hardPct,
        traffic_policy: trafficPolicy,
      },
    };
  }

  function normalizeLiveConnection(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const meta = raw.metadata && typeof raw.metadata === 'object' ? raw.metadata : {};
    const id = String(raw.id || '').trim();
    const dstIp = String(raw.dst_ip || raw.destination_ip || meta.destinationIP || '').trim();
    const host = String(
      raw.host ||
      meta.host ||
      dstIp ||
      meta.remoteDestination ||
      '',
    ).trim();
    const portRaw = raw.dst_port ?? raw.port ?? raw.destination_port ?? meta.destinationPort ?? '';
    const port = portRaw !== '' && portRaw !== null && portRaw !== undefined && Number(portRaw) !== 0
      ? String(portRaw).trim()
      : '';
    const hostPort = host
      ? (port ? (host.includes(':') && !host.startsWith('[') ? '[' + host + ']:' + port : host + ':' + port) : host)
      : (port ? ':' + port : '—');
    const network = String(raw.network || meta.network || '').trim().toUpperCase();
    const connType = String(raw.conn_type || raw.type || meta.type || '').trim();
    const sniffHost = String(raw.sniff_host || raw.sniffHost || meta.sniffHost || '').trim();
    const sourceIp = String(raw.source_ip || raw.sourceIP || meta.sourceIP || '').trim();
    const sourcePortRaw = raw.source_port ?? raw.sourcePort ?? meta.sourcePort ?? '';
    const sourcePort = sourcePortRaw !== '' && sourcePortRaw !== null && sourcePortRaw !== undefined && Number(sourcePortRaw) !== 0
      ? String(sourcePortRaw).trim()
      : '';
    const processPath = String(raw.process_path || raw.processPath || meta.processPath || '').trim();
    const rule = String(raw.rule || '').trim();
    const rulePayload = String(raw.rule_payload ?? raw.rulePayload ?? '').trim();
    let chains = [];
    if (Array.isArray(raw.chains)) {
      chains = raw.chains.map((c) => String(c || '').trim()).filter(Boolean);
    } else if (typeof raw.chain === 'string' && raw.chain.trim()) {
      chains = [raw.chain.trim()];
    }
    const chainText = chains.length ? chains.join(' → ') : '—';
    const process = String(raw.process || raw.process_name || meta.process || '').trim();
    const upload = Math.max(0, Number(raw.upload ?? raw.upload_bytes ?? raw.bytes_tx ?? 0) || 0);
    const download = Math.max(0, Number(raw.download ?? raw.download_bytes ?? raw.bytes_rx ?? 0) || 0);
    const start = String(raw.start || raw.started_at || '').trim();
    return {
      id,
      host,
      dst_ip: dstIp,
      dst_port: port,
      port,
      hostPort,
      network,
      conn_type: connType,
      sniff_host: sniffHost,
      source_ip: sourceIp,
      source_port: sourcePort,
      process_path: processPath,
      rule,
      rulePayload,
      ruleText: rule ? (rulePayload ? rule + ' · ' + rulePayload : rule) : (rulePayload || '—'),
      chains,
      chainText,
      process,
      upload,
      download,
      start,
    };
  }

  const INTERNAL_TRANSIT_HOP_RE = /^(?:via\s+|entry[:_-]|relay[:_-]|transit[:_-]|hop[:_-]|chain[:_-]|mh-(?:entry|relay|transit|chain)-)/i;
  const USER_ACTION_HOPS = new Set(['DIRECT', 'REJECT', 'REJECT-DROP']);

  function sanitizeConnectionChainForUser(conn, isAdmin, knownEntryNamesOrOpts) {
    const rawChains = Array.isArray(conn && conn.chains)
      ? conn.chains.map((c) => String(c || '').trim()).filter(Boolean)
      : (typeof (conn && conn.chain) === 'string' && conn.chain.trim() ? [conn.chain.trim()] : []);
    if (isAdmin) {
      return {
        chains: rawChains,
        chainText: rawChains.length ? rawChains.join(' → ') : '—',
      };
    }

    let knownEntries = new Set();
    let allowedLabels = null;
    if (knownEntryNamesOrOpts instanceof Set || Array.isArray(knownEntryNamesOrOpts)) {
      for (const n of knownEntryNamesOrOpts) {
        const s = String(n || '').trim().toLowerCase();
        if (s) knownEntries.add(s);
      }
    } else if (knownEntryNamesOrOpts && typeof knownEntryNamesOrOpts === 'object') {
      const srcEntries = knownEntryNamesOrOpts.knownEntryNames;
      if (srcEntries instanceof Set || Array.isArray(srcEntries)) {
        for (const n of srcEntries) {
          const s = String(n || '').trim().toLowerCase();
          if (s) knownEntries.add(s);
        }
      }
      const srcAllowed = knownEntryNamesOrOpts.allowedLabels;
      if (srcAllowed instanceof Set || Array.isArray(srcAllowed)) {
        const set = new Set();
        for (const lbl of srcAllowed) {
          const s = String(lbl || '').trim().toLowerCase();
          if (s) set.add(s);
        }
        if (set.size > 0) allowedLabels = set;
      }
    }

    const matchesKnownEntry = (seg) => {
      if (!knownEntries.size) return false;
      const low = seg.toLowerCase();
      const bare = seg.startsWith('📍 ') ? seg.slice('📍 '.length).trim().toLowerCase() : low;
      if (knownEntries.has(low) || knownEntries.has(bare)) return true;
      if (allowedLabels && (allowedLabels.has(low) || allowedLabels.has(bare))) return false;
      for (const entryName of knownEntries) {
        if (entryName.length >= 3 && (low.includes(entryName) || bare.includes(entryName))) {
          return true;
        }
      }
      return false;
    };

    const sanitized = [];
    for (const hop of rawChains) {
      const parts = hop.split(/\s*(?:→|->)\s*/).map((p) => p.trim()).filter(Boolean);
      for (const seg of parts) {
        if (INTERNAL_TRANSIT_HOP_RE.test(seg)) continue;
        if (matchesKnownEntry(seg)) continue;
        const up = seg.toUpperCase();
        const isBuiltinAction = USER_ACTION_HOPS.has(up);
        const isAllowed =
          isBuiltinAction ||
          (allowedLabels
            ? (allowedLabels.has(seg.toLowerCase()) ||
                (seg.startsWith('📍 ') && allowedLabels.has(seg.slice('📍 '.length).trim().toLowerCase())))
            : true);
        if (!isAllowed) continue;
        if (sanitized.length === 0 || sanitized[sanitized.length - 1] !== seg) {
          sanitized.push(seg);
        }
      }
    }

    if (!sanitized.length && rawChains.length > 0) {
      const fallback = t('vpn.stat.smartRoute', null, 'Smart Route');
      return { chains: [fallback], chainText: fallback };
    }
    return {
      chains: sanitized,
      chainText: sanitized.length ? sanitized.join(' → ') : '—',
    };
  }

  function normalizeLiveConnections(localStatus, opts) {
    const rawList = localStatus && Array.isArray(localStatus.live_connections)
      ? localStatus.live_connections
      : [];
    const hasPrivacyOpts = Boolean(opts && typeof opts === 'object' && typeof opts.isAdmin === 'boolean');
    const out = [];
    for (const item of rawList) {
      const norm = normalizeLiveConnection(item);
      if (!norm) continue;
      if (hasPrivacyOpts) {
        const clean = sanitizeConnectionChainForUser(norm, opts.isAdmin, opts);
        norm.chains = clean.chains;
        norm.chainText = clean.chainText;
      }
      out.push(norm);
    }
    return out;
  }

  function filterLiveConnections(list, rawQuery) {
    const q = String(rawQuery || '').trim().toLowerCase();
    if (!q) return list;
    return list.filter((c) => (
      c.hostPort.toLowerCase().includes(q) ||
      c.ruleText.toLowerCase().includes(q) ||
      c.chainText.toLowerCase().includes(q) ||
      c.process.toLowerCase().includes(q) ||
      c.network.toLowerCase().includes(q) ||
      c.id.toLowerCase().includes(q)
    ));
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

  function nonNegativeIntOrNull(raw) {
    if (raw === null || raw === undefined) return null;
    const trimmed = String(raw).trim();
    if (trimmed === '') return null;
    const n = Math.floor(Number(trimmed));
    return Number.isFinite(n) && n >= 0 ? n : null;
  }

  function cloneTransitChains(chains) {
    if (!Array.isArray(chains) || !chains.length) return [];
    return chains.map((c) => {
      if (!c || typeof c !== 'object') return c;
      const copy = Object.assign({}, c);
      if (Array.isArray(c.hop_node_ids)) copy.hop_node_ids = c.hop_node_ids.slice();
      if (Array.isArray(c.client_regions)) copy.client_regions = c.client_regions.slice();
      return copy;
    });
  }

  function defaultTransitFormDraft() {
    return {
      target_exit_node_id: '',
      target_user_id: '',
      mode: 'auto',
      pinned_entry_node_ids: [],
      protocol_order: [],
      forbid_direct_udp: false,
      transit_chains: [],
      fallback_to_auto: true,
      editRev: 0,
    };
  }

  const PURE_TEST_EXPORTS = {
      POLL_MS,
      BYTES_PER_GB,
      DEFAULT_TEMPLATE_PRESET,
      NONE_TEMPLATE_PRESET,
      BUILTIN_NONE_TEMPLATE,
      DEFAULT_SYSTEM_PROXY_BYPASS,
      DEFAULT_LATENCY_TEST_URL,
      DEFAULT_DELAY_TIMEOUT_MS,
      DELAY_TESTING,
      DELAY_UNTESTED,
      DELAY_IMPLAUSIBLE,
      DELAY_ERROR,
      PRESET_PROXY_NAMES,
      DEFAULT_SITE_TEST_ITEMS,
      SITE_TEST_STORAGE_KEY,
      SUB_PROFILES_STORAGE_KEY,
      SUB_FORMAT_KEYS,
      VPN_PROTOCOLS,
      REGION_PRESETS,
      CARRIER_TRAFFIC_POLICIES,
      CARRIER_BILLING_MODES,
      GROUP_GLOBAL,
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
      normalizeRouteMode,
      primaryGroupNameForMode,
      filterGroupsForRouteMode,
      parseStrictPort,
      parseStrictMtu,
      parseStrictGuardInterval,
      DNS_INHERIT_SENTINEL,
      normalizeDnsFallbackMode,
      dnsFallbackModeFromStatusValue,
      parseDnsListInput,
      formatDnsListValue,
      normalizeTunStack,
      normalizeDnsMode,
      normalizeLogLevel,
      normalizeProxyCols,
      normalizeGroupLayout,
      DEFAULT_EXPANDED_GROUP_LIMIT,
      computeDefaultExpandedGroups,
      resolveGroupSelectionChain,
      distributeMasonryColumns,
      compactProtocolLabel,
      validateSiteTestUrl,
      validateSubscriptionProfileUrl,
      extractSubscriptionSummary,
      loadStoredSubscriptionState,
      saveStoredSubscriptionState,
      countryCodeToFlagEmoji,
      maskIpAddress,
      compareProxyMemberNames,
      compareNodeNamesXboard,
      xboardChoiceRank,
      sortGroupMembersXboardOrder,
      routerGroupCategoryRank,
      sortGroupsRouterOrder,
      filterAndSortProxyMembers,
      regionLabelForCode,
      normalizeGroupsSource,
      hasAuthoritativeSubscriptionGroups,
      extractLocalGroupSelections,
      deriveFallbackTopologyFromStatus,
      buildGroupsFromLocalStatus,
      buildVisibleTemplateGroups,
      filterVisibleGroups,
      ruleTypeClass,
      formatProviderUpdatedAt,
      extractRuleProviders,
      adminNodeDisplayName,
      adminNodeFlagPrefix,
      grantMonogramInitial,
      isAdminGrantConfigured,
      filterAdminGrants,
      filterAdminNodes,
      parseVpnRuleLine,
      validateCustomRuleLine,
      resolveTemplateRulesForDisplay,
      evaluateVpnRuleMatch,
      createTargetDraftStore,
      isAdminTopology,
      formatProtocolLabel,
      formatRttMs,
      rttTierClass,
      isPresetProxyName,
      classifyDelay,
      compareByDelay,
      probeItemToDelay,
      sortTransitChains,
      formatActivePath,
      parseListenPort,
      formatTrafficBytes,
      formatSpeedBps,
      formatMultiplierBadge,
      buildProxyEnvCommand,
      buildSparklinePaths,
      normalizeTrafficClass,
      normalizeEntryLoads,
      groupEntryLoadsByZone,
      formatCoreEngineLabel,
      validateAndBuildCarrierConfig,
      normalizeLiveConnection,
      normalizeLiveConnections,
      sanitizeConnectionChainForUser,
      filterLiveConnections,
      nonNegativeIntOrNull,
  };

  if (root && typeof root === 'object') {
    root.__mhVpnTestExports = PURE_TEST_EXPORTS;
  }
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = PURE_TEST_EXPORTS;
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
      Boolean(tf.forbid_direct_udp) ||
      (Array.isArray(tf.transit_chains) && tf.transit_chains.length > 0) ||
      tf.fallback_to_auto === false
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
    for (const dd of Object.values(st.deviceScopeDrafts || {})) {
      if (dd && dd.dirty) return true;
    }
    return false;
  }

  // P0-1: independently owned dirty-form eviction lease for VPN drafts.
  function syncVpnDraftLease() {
    if (R && typeof R.setLifecycleLease === 'function') {
      R.setLifecycleLease('vpn_draft_dirty', hasDirtyVpnDrafts());
    }
  }

  const initialProxyPrefs = loadStoredProxyPrefs();
  const vpnMods = (root && root.MeshHarborVpnModules) || {};
  const GROUP_SEARCH_DEBOUNCE_MS = 120;

  const st = {
    tab: 'home',
    adminSubTab: 'nodes',
    homeQuickGroup: GROUP_NODE_SELECT,
    homeQuickGroupMode: 'rule',
    subActiveProfileId: 'auto',
    subCustomProfiles: [],
    subAddOpen: false,
    subCopiedFmt: null,
    subCopyTimer: null,
    groupSearch: '',
    groupSearchTimer: null,
    groupSort: 'default',
    hideUnavailable: initialProxyPrefs.hideUnavailable,
    proxyCols: initialProxyPrefs.proxyCols,
    groupLayout: initialProxyPrefs.groupLayout,
    proxyShowDetail: initialProxyPrefs.proxyShowDetail,
    locatedNode: null,
    locateHighlightTimer: null,
    expandedGroups: { [GROUP_NODE_SELECT]: true },
    userTouchedExpandedGroups: false,
    connSearch: '',
    rulesSubTab: 'rules',
    ruleSearch: '',
    ruleAddOpen: false,
    rulesShowAll: false,
    refreshingRuleProviders: Object.create(null),
    refreshingAllProviders: false,
    providerRefreshSeq: 0,
    ruleTestQuery: '',
    ruleTestResult: null,
    ruleTestLoading: false,
    ruleEvalSeq: 0,
    ruleEvalTimer: null,
    siteTests: DEFAULT_SITE_TEST_ITEMS.concat(loadStoredCustomSites()),
    siteTestResults: Object.create(null),
    siteTestAllRunning: false,
    siteTestSeq: 0,
    siteAddOpen: false,
    ipInfo: null,
    ipInfoLoading: false,
    ipInfoError: null,
    ipInfoFetchedOnce: false,
    ipInfoExitKey: null,
    ipInfoSeq: 0,
    ipMasked: true,
    topology: null,
    localStatus: null,
    hasStatus: false,
    hasTopology: false,
    initialLoadSettled: false,
    hydrating: false,
    customDnsDirty: false,
    statusUpdatedAt: 0,
    topologyUpdatedAt: 0,
    lastNonOffGatewayMode: 'proxy',
    templates: [],
    templatesById: Object.assign(Object.create(null), { [NONE_TEMPLATE_PRESET]: BUILTIN_NONE_TEMPLATE }),
    templateInFlight: Object.create(null),
    templateOpSeq: 0,
    probes: [],
    probeUpdatedAt: 0,
    probingGroup: null,
    probingNodeKey: null,
    delayMap: Object.create(null),
    delayUpdatedAt: Object.create(null),
    activeProbeBatches: 0,
    probingAll: false,
    probingGroups: Object.create(null),
    inFlightNodeProbes: Object.create(null),
    probeTargetSeq: Object.create(null),
    probeTimers: new Set(),
    probeSessionSeq: 0,
    probeJitterMaxMs: DELAY_PROBE_JITTER_MS,
    frozenSortOrder: Object.create(null),
    nodePillRegistry: new Map(),
    nodeDotRegistry: new Map(),
    groupHeaderRttRegistry: new Map(),
    groupProbeBtnRegistry: new Map(),
    pendingDelayFlushKeys: new Set(),
    delayFlushScheduled: false,
    _lastGroupsRenderKey: '',
    _lastGroupsDelaySnapshot: Object.create(null),
    _visibleGroupsCache: null,
    adminNodes: [],
    adminGrants: [],
    adminTransit: [],
    adminNodesSearch: '',
    adminNodesRoleFilter: 'all',
    adminNodesView: loadStoredAdminNodesView(),
    adminDrawerNodeId: null,
    adminDrawerConfirmDiscard: false,
    adminDrawerPendingSwitchId: null,
    adminNodeDrafts: Object.create(null),
    adminNodeCalibrateGb: Object.create(null),
    adminGrantDrafts: Object.create(null),
    adminGrantsSearch: '',
    adminGrantsFilter: 'all',
    adminGrantDrawerUserId: null,
    adminGrantSavingUserId: null,
    deviceScopeExpanded: Object.create(null),
    deviceScopeDrafts: Object.create(null),
    deviceScopeSaving: Object.create(null),
    transitFormDraft: defaultTransitFormDraft(),
    adminFetchSeq: 0,
    adminLoaded: false,
    adminManagementGrantRequired: false,
    wasAdmin: false,
    groupSelectSeq: Object.create(null),
    groupSelectPending: Object.create(null),
    groupSelectBusy: Object.create(null),
    groupSelectRollback: Object.create(null),
    confirmedGroupSelections: Object.create(null),
    confirmedGroupVersion: Object.create(null),
    profileSyncRunning: false,
    profileSyncPending: null,
    profileSyncPromise: null,
    quickApplyRunning: false,
    quickApplyPending: null,
    quickApplyPromise: null,
    quickApplySeq: 0,
    routeModeSeq: 0,
    timer: null,
    pollSeq: 0,
    copyFeedbackTimer: null,
    speedHistory: [],
    sparklineNeedsClear: false,
    lastTrafficSample: null,
    currentSpeedTx: 0,
    currentSpeedRx: 0,
    saving: false,
    probing: false,
    syncingCore: false,
    updatingGeo: false,
    flushingFakeIp: false,
    restartingCore: false,
    closingConns: false,
    statusLoadError: null,
    topologyLoadError: null,
    actionError: null,
    runtimeError: null,
    error: null,
    notice: null,
    lastAccessReady: false,
  };

  function createFallbackApi() {
    return {
      async subscriptionsList() { return invoke('cmd_vpn_subscriptions_list'); },
      async subscriptionSync(profileId) { return invoke('cmd_vpn_subscription_sync', { profileId }); },
      async subscriptionSelect(profileId) { return invoke('cmd_vpn_subscription_select', { profileId }); },
      async subscriptionUpsert(input) { return invoke('cmd_vpn_subscription_upsert', input); },
      async subscriptionRemove(profileId) { return invoke('cmd_vpn_subscription_remove', { profileId }); },
      async profileDocGet(profileId) { return invoke('cmd_vpn_profile_doc_get', { profileId }); },
      async profileDocSave(input) { return invoke('cmd_vpn_profile_doc_save', input); },
      async setMode(mode) {
        try {
          const res = await invoke('cmd_vpn_set_mode', { mode });
          return { mode, result: res, fastPath: true };
        } catch (err) {
          const status = await invoke('cmd_vpn_apply', { req: { route_mode: mode } });
          return { mode, status, result: status, fastPath: false };
        }
      },
      async selectMember(group, member) {
        try {
          const res = await invoke('cmd_vpn_select_member', { group, member });
          return { result: res, fastPath: true };
        } catch (_) {
          const status = await invoke('cmd_vpn_select_group', { group, member });
          return { status, result: status, fastPath: false };
        }
      },
      async probeGroup(group, url, timeoutMs) {
        try {
          const res = await invoke('cmd_vpn_probe_group', { group, url, timeoutMs });
          return { result: res, fastPath: true };
        } catch (_) {
          const items = await invoke('cmd_vpn_probe', { group, url, timeoutMs });
          return { items, result: items, fastPath: false };
        }
      },
      async connectionsFast() {
        const status = await invoke('cmd_vpn_status');
        const conns = (status && status.live_connections) || [];
        return {
          connections: conns,
          upload_total: (status && status.bytes_tx) || 0,
          download_total: (status && status.bytes_rx) || 0,
          upload_speed_bps: (status && status.tx_bps) || 0,
          download_speed_bps: (status && status.rx_bps) || 0,
          memory_bytes: 0,
          truncated: true,
          total_active: conns.length,
          runtime_generation: 0,
          from_fast_api: false,
          fallbackStatus: status,
        };
      },
      async logsFetch() {
        return {
          entries: [],
          next_seq: 0,
          dropped: 0,
          dropped_before_seq: 0,
          stream_generation: 0,
          connected: false,
          stream_error: null,
          unsupported: true,
        };
      },
      async logsClear() { return { ok: true, unsupported: true }; },
      async flushFakeIp() {
        try {
          const res = await invoke('cmd_vpn_flush_fakeip');
          const status = res && typeof res.status === 'string' ? res.status.toLowerCase() : 'flushed';
          return {
            ok: res ? res.ok !== false && status !== 'failed' && status !== 'unsupported' : true,
            status,
            detail: res && res.detail ? String(res.detail) : null,
            core_restarted: Boolean(res && res.core_restarted),
            unsupported: status === 'unsupported',
            unknownCommand: false,
          };
        } catch (err) {
          const msg = String((err && err.message) || err || '').toLowerCase();
          if ((msg.includes('command') && msg.includes('not found')) || msg.includes('unknown command') || msg.includes('unknown variant')) {
            return { ok: false, status: 'unsupported', detail: String((err && err.message) || err || ''), core_restarted: false, unsupported: true, unknownCommand: true };
          }
          throw err;
        }
      },
      async updateGeodata() {
        try {
          const res = await invoke('cmd_vpn_update_geodata');
          const status = res && typeof res.status === 'string' ? res.status.toLowerCase() : 'updated';
          return {
            ok: res ? res.ok !== false && status !== 'failed' && status !== 'unsupported' : true,
            status,
            detail: res && res.detail ? String(res.detail) : null,
            core_restarted: Boolean(res && res.core_restarted),
            unsupported: status === 'unsupported',
            unknownCommand: false,
          };
        } catch (err) {
          const msg = String((err && err.message) || err || '').toLowerCase();
          if ((msg.includes('command') && msg.includes('not found')) || msg.includes('unknown command') || msg.includes('unknown variant')) {
            return { ok: false, status: 'unsupported', detail: String((err && err.message) || err || ''), core_restarted: false, unsupported: true, unknownCommand: true };
          }
          throw err;
        }
      },
      async restartCore() {
        try {
          const res = await invoke('cmd_vpn_restart_core');
          const status = res && typeof res.status === 'string' ? res.status.toLowerCase() : 'restarted';
          return {
            ok: res ? res.ok !== false && status !== 'failed' && status !== 'unsupported' : true,
            status,
            detail: res && res.detail ? String(res.detail) : null,
            core_restarted: Boolean(res && res.core_restarted),
            unsupported: status === 'unsupported',
            unknownCommand: false,
          };
        } catch (err) {
          const msg = String((err && err.message) || err || '').toLowerCase();
          if ((msg.includes('command') && msg.includes('not found')) || msg.includes('unknown command') || msg.includes('unknown variant')) {
            return { ok: false, status: 'unsupported', detail: String((err && err.message) || err || ''), core_restarted: false, unsupported: true, unknownCommand: true };
          }
          throw err;
        }
      },
    };
  }

  const vpnApi = (vpnMods.api && typeof vpnMods.api.createVpnApi === 'function')
    ? vpnMods.api.createVpnApi(invoke)
    : createFallbackApi();

  let proxiesEngine = null;
  let profilesCtrl = null;
  let connectionsCtrl = null;
  let logsCtrl = null;

  function clearGroupSearchTimer() {
    if (st.groupSearchTimer !== null) {
      clearTimeout(st.groupSearchTimer);
      st.groupSearchTimer = null;
    }
  }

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

  function clearCopyFeedbackTimer() {
    if (st.copyFeedbackTimer !== null) {
      clearTimeout(st.copyFeedbackTimer);
      st.copyFeedbackTimer = null;
    }
    const copyBtn = $('vpn-btn-copy-env');
    if (copyBtn) {
      copyBtn.classList.remove('is-copied');
      copyBtn.textContent = t('vpn.home.copyEnv', null, 'Copy Proxy Env');
    }
  }

  function clearLocateHighlightTimer() {
    if (st.locateHighlightTimer !== null) {
      clearTimeout(st.locateHighlightTimer);
      st.locateHighlightTimer = null;
    }
    st.locatedNode = null;
  }

  function clearSubCopyTimer() {
    if (st.subCopyTimer !== null) {
      clearTimeout(st.subCopyTimer);
      st.subCopyTimer = null;
    }
    st.subCopiedFmt = null;
  }

  function createSvgEl(tag, attrs) {
    const el = typeof document.createElementNS === 'function'
      ? document.createElementNS('http://www.w3.org/2000/svg', tag)
      : document.createElement(tag);
    if (attrs && typeof attrs === 'object') {
      for (const [k, v] of Object.entries(attrs)) {
        el.setAttribute(k, String(v));
      }
    }
    return el;
  }

  function createSiteIconSvg(kind) {
    const svg = createSvgEl('svg', {
      viewBox: '0 0 24 24',
      width: '18',
      height: '18',
      fill: 'none',
      stroke: 'currentColor',
      'stroke-width': '1.8',
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round',
      'aria-hidden': 'true',
      class: 'vpn-site-svg',
    });
    if (kind === 'apple') {
      svg.appendChild(createSvgEl('path', { d: 'M12 7c1.6-2 4-2 5.2-.5 1.3 1.5 1.4 4.2.5 6.8-.9 2.6-2.4 4.7-3.9 4.7-.8 0-1.3-.4-1.8-.4s-1 .4-1.8.4c-1.5 0-3-2.1-3.9-4.7-.9-2.6-.8-5.3.5-6.8C8 5 10.4 5 12 7Z' }));
      svg.appendChild(createSvgEl('path', { d: 'M12 6.5c.2-1.8 1.3-3.2 2.9-3.7' }));
    } else if (kind === 'github') {
      svg.appendChild(createSvgEl('path', { d: 'M9 19c-4 1.3-4-2-6-2.5' }));
      svg.appendChild(createSvgEl('path', { d: 'M15 21v-3.5a3 3 0 0 0-.9-2.3c3-.3 6.2-1.5 6.2-6.7a5.2 5.2 0 0 0-1.4-3.6 4.8 4.8 0 0 0-.1-3.5s-1.1-.4-3.6 1.3a12.4 12.4 0 0 0-6.4 0C6.3 1 5.2 1.4 5.2 1.4a4.8 4.8 0 0 0-.1 3.5A5.2 5.2 0 0 0 3.7 8.5c0 5.2 3.2 6.4 6.2 6.7a3 3 0 0 0-.9 2.3V21' }));
    } else if (kind === 'google') {
      svg.appendChild(createSvgEl('path', { d: 'M20 12.2c0-.6-.1-1.2-.2-1.7H12v3.3h4.5a3.9 3.9 0 0 1-1.7 2.5v2.1h2.7c1.6-1.5 2.5-3.7 2.5-6.2Z' }));
      svg.appendChild(createSvgEl('path', { d: 'M12 20a8 8 0 1 1 5.4-13.9' }));
      svg.appendChild(createSvgEl('path', { d: 'M12 20a8 8 0 0 0 5.5-2.1' }));
    } else if (kind === 'youtube') {
      svg.appendChild(createSvgEl('rect', { x: '2.5', y: '5.5', width: '19', height: '13', rx: '4' }));
      svg.appendChild(createSvgEl('polygon', { points: '10,9.2 15.5,12 10,14.8', fill: 'currentColor', stroke: 'none' }));
    } else if (kind === 'claude') {
      svg.appendChild(createSvgEl('path', { d: 'M12 3v18' }));
      svg.appendChild(createSvgEl('path', { d: 'M4.2 7.5l15.6 9' }));
      svg.appendChild(createSvgEl('path', { d: 'M19.8 7.5l-15.6 9' }));
      svg.appendChild(createSvgEl('circle', { cx: '12', cy: '12', r: '2.2', fill: 'currentColor', stroke: 'none' }));
    } else {
      svg.appendChild(createSvgEl('circle', { cx: '12', cy: '12', r: '9' }));
      svg.appendChild(createSvgEl('path', { d: 'M3 12h18' }));
      svg.appendChild(createSvgEl('path', { d: 'M12 3a13.5 13.5 0 0 1 0 18' }));
      svg.appendChild(createSvgEl('path', { d: 'M12 3a13.5 13.5 0 0 0 0 18' }));
    }
    return svg;
  }

  function createEyeIconSvg(masked) {
    const svg = createSvgEl('svg', {
      viewBox: '0 0 24 24',
      width: '15',
      height: '15',
      fill: 'none',
      stroke: 'currentColor',
      'stroke-width': '1.9',
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round',
      'aria-hidden': 'true',
      class: 'vpn-eye-svg',
    });
    if (masked) {
      svg.appendChild(createSvgEl('path', { d: 'M2 12s3.8-6.5 10-6.5S22 12 22 12s-3.8 6.5-10 6.5S2 12 2 12Z' }));
      svg.appendChild(createSvgEl('circle', { cx: '12', cy: '12', r: '2.8' }));
    } else {
      svg.appendChild(createSvgEl('path', { d: 'M3 3l18 18' }));
      svg.appendChild(createSvgEl('path', { d: 'M10.6 6.2A10.7 10.7 0 0 1 12 5.5c6.2 0 10 6.5 10 6.5a16.8 16.8 0 0 1-3.3 4' }));
      svg.appendChild(createSvgEl('path', { d: 'M6.5 7.4A16.5 16.5 0 0 0 2 12s3.8 6.5 10 6.5a9.7 9.7 0 0 0 4.2-.9' }));
    }
    return svg;
  }

  // Record a real-time throughput sample ONLY on incoming LocalAPI status snapshots.
  // ZERO requestAnimationFrame loops, ZERO setInterval timers.
  function recordTrafficSample(ls, nowMs) {
    const active = Boolean(ls && ls.running && normalizeGatewayMode(ls.gateway_mode) !== 'off');
    if (!active) {
      st.speedHistory = [];
      st.lastTrafficSample = null;
      st.currentSpeedTx = 0;
      st.currentSpeedRx = 0;
      return;
    }
    const now = typeof nowMs === 'number' && Number.isFinite(nowMs) ? nowMs : Date.now();
    const bytesTx = Math.max(0, Number(ls.bytes_tx ?? ls.tx_bytes ?? 0) || 0);
    const bytesRx = Math.max(0, Number(ls.bytes_rx ?? ls.rx_bytes ?? 0) || 0);

    let txBps = 0;
    let rxBps = 0;
    const hasExplicitTx = typeof ls.tx_bps === 'number' && Number.isFinite(ls.tx_bps) && ls.tx_bps >= 0;
    const hasExplicitRx = typeof ls.rx_bps === 'number' && Number.isFinite(ls.rx_bps) && ls.rx_bps >= 0;

    if (hasExplicitTx) {
      txBps = ls.tx_bps;
    } else if (st.lastTrafficSample && now > st.lastTrafficSample.ts) {
      const dtSec = Math.max(0.2, (now - st.lastTrafficSample.ts) / 1000);
      txBps = Math.max(0, bytesTx - st.lastTrafficSample.bytesTx) / dtSec;
    }

    if (hasExplicitRx) {
      rxBps = ls.rx_bps;
    } else if (st.lastTrafficSample && now > st.lastTrafficSample.ts) {
      const dtSec = Math.max(0.2, (now - st.lastTrafficSample.ts) / 1000);
      rxBps = Math.max(0, bytesRx - st.lastTrafficSample.bytesRx) / dtSec;
    }

    st.lastTrafficSample = { ts: now, bytesTx, bytesRx };
    st.currentSpeedTx = txBps;
    st.currentSpeedRx = rxBps;

    if (!document.hidden && currentView() === 'vpn' && st.tab === 'home') {
      st.speedHistory.push({ tx: txBps, rx: rxBps });
      if (st.speedHistory.length > MAX_SPARKLINE_SAMPLES) {
        st.speedHistory.splice(0, st.speedHistory.length - MAX_SPARKLINE_SAMPLES);
      }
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
    } else if (ls.system_proxy_error) {
      st.runtimeError = ls.system_proxy_error;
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
      // Authoritative daemon readback for all 8 advanced settings when provided.
      if (Array.isArray(ls.system_proxy_bypass) && ls.system_proxy_bypass.length > 0) {
        fields.system_proxy_bypass = ls.system_proxy_bypass.filter(Boolean).join(';');
      } else if (typeof ls.system_proxy_bypass === 'string') {
        fields.system_proxy_bypass = ls.system_proxy_bypass;
      }
      if (typeof ls.tun_stack === 'string' && ls.tun_stack.trim()) {
        fields.tun_stack = normalizeTunStack(ls.tun_stack);
      }
      if (typeof ls.tun_strict_route === 'boolean') {
        fields.tun_strict_route = ls.tun_strict_route;
      }
      if (ls.tun_mtu != null) {
        const parsedMtu = parseStrictMtu(ls.tun_mtu);
        if (parsedMtu !== null) {
          fields.tun_mtu = parsedMtu;
          fields.tun_mtu_input = String(parsedMtu);
        }
      }
      if (typeof ls.dns_enhanced_mode === 'string' && ls.dns_enhanced_mode.trim()) {
        fields.dns_enhanced_mode = normalizeDnsMode(ls.dns_enhanced_mode);
      }
      if (typeof ls.unified_delay === 'boolean') {
        fields.unified_delay = ls.unified_delay;
      }
      if (typeof ls.tcp_concurrent === 'boolean') {
        fields.tcp_concurrent = ls.tcp_concurrent;
      }
      if (typeof ls.log_level === 'string' && ls.log_level.trim()) {
        fields.log_level = normalizeLogLevel(ls.log_level);
      }
      if (typeof ls.keep_core_running === 'boolean') {
        fields.keep_core_running = ls.keep_core_running;
      }
      if (typeof ls.system_proxy_guard === 'boolean') {
        fields.system_proxy_guard = ls.system_proxy_guard;
      }
      if (ls.system_proxy_guard_interval_secs != null) {
        const parsedGuard = parseStrictGuardInterval(ls.system_proxy_guard_interval_secs);
        if (parsedGuard !== null) {
          fields.system_proxy_guard_interval_secs = parsedGuard;
          fields.system_proxy_guard_interval_input = String(parsedGuard);
        }
      }
      if (ls.dns_nameservers == null || isDnsInheritSentinelList(ls.dns_nameservers)) {
        fields.dns_nameservers = [];
      } else if (Array.isArray(ls.dns_nameservers)) {
        fields.dns_nameservers = parseDnsListInput(ls.dns_nameservers);
      }
      if (ls.dns_fallback == null || isDnsInheritSentinelList(ls.dns_fallback)) {
        fields.dns_fallback_mode = 'inherit';
        fields.dns_fallback = [];
      } else if (Array.isArray(ls.dns_fallback)) {
        const parsedFb = parseDnsListInput(ls.dns_fallback);
        fields.dns_fallback_mode = parsedFb.length > 0 ? 'custom' : 'disabled';
        fields.dns_fallback = parsedFb;
      }
      if (ls.dns_fake_ip_filter == null || isDnsInheritSentinelList(ls.dns_fake_ip_filter)) {
        fields.dns_fake_ip_filter = [];
      } else if (Array.isArray(ls.dns_fake_ip_filter)) {
        fields.dns_fake_ip_filter = parseDnsListInput(ls.dns_fake_ip_filter);
      }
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
    if (force) {
      st.customDnsDirty = false;
    } else if (st.customDnsDirty) {
      delete serverFields.dns_nameservers;
      delete serverFields.dns_fallback_mode;
      delete serverFields.dns_fallback;
      delete serverFields.dns_fake_ip_filter;
    }
    drafts.hydrate('local', serverFields, Boolean(force));
  }

  function reconcileFromReturnedStatus(status, savedVersion) {
    if (!status || typeof status !== 'object') return;
    st.localStatus = status;
    st.hasStatus = true;
    st.statusUpdatedAt = Date.now();
    recordTrafficSample(status, st.statusUpdatedAt);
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
    if (Array.isArray(status.system_proxy_bypass) && status.system_proxy_bypass.length > 0) {
      fields.system_proxy_bypass = status.system_proxy_bypass.filter(Boolean).join(';');
    } else if (typeof status.system_proxy_bypass === 'string') {
      fields.system_proxy_bypass = status.system_proxy_bypass;
    }
    if (typeof status.tun_stack === 'string' && status.tun_stack.trim()) {
      fields.tun_stack = normalizeTunStack(status.tun_stack);
    }
    if (typeof status.tun_strict_route === 'boolean') {
      fields.tun_strict_route = status.tun_strict_route;
    }
    if (status.tun_mtu != null) {
      const parsedMtu = parseStrictMtu(status.tun_mtu);
      if (parsedMtu !== null) {
        fields.tun_mtu = parsedMtu;
        fields.tun_mtu_input = String(parsedMtu);
      }
    }
    if (typeof status.dns_enhanced_mode === 'string' && status.dns_enhanced_mode.trim()) {
      fields.dns_enhanced_mode = normalizeDnsMode(status.dns_enhanced_mode);
    }
    if (typeof status.unified_delay === 'boolean') {
      fields.unified_delay = status.unified_delay;
    }
    if (typeof status.tcp_concurrent === 'boolean') {
      fields.tcp_concurrent = status.tcp_concurrent;
    }
    if (typeof status.log_level === 'string' && status.log_level.trim()) {
      fields.log_level = normalizeLogLevel(status.log_level);
    }
    if (typeof status.keep_core_running === 'boolean') {
      fields.keep_core_running = status.keep_core_running;
    }
    if (typeof status.system_proxy_guard === 'boolean') {
      fields.system_proxy_guard = status.system_proxy_guard;
    }
    if (status.system_proxy_guard_interval_secs != null) {
      const parsedGuard = parseStrictGuardInterval(status.system_proxy_guard_interval_secs);
      if (parsedGuard !== null) {
        fields.system_proxy_guard_interval_secs = parsedGuard;
        fields.system_proxy_guard_interval_input = String(parsedGuard);
      }
    }
    if (!st.customDnsDirty) {
      if (status.dns_nameservers == null || isDnsInheritSentinelList(status.dns_nameservers)) {
        fields.dns_nameservers = [];
      } else if (Array.isArray(status.dns_nameservers)) {
        fields.dns_nameservers = parseDnsListInput(status.dns_nameservers);
      }
      if (status.dns_fallback == null || isDnsInheritSentinelList(status.dns_fallback)) {
        fields.dns_fallback_mode = 'inherit';
        fields.dns_fallback = [];
      } else if (Array.isArray(status.dns_fallback)) {
        const parsedFb = parseDnsListInput(status.dns_fallback);
        fields.dns_fallback_mode = parsedFb.length > 0 ? 'custom' : 'disabled';
        fields.dns_fallback = parsedFb;
      }
      if (status.dns_fake_ip_filter == null || isDnsInheritSentinelList(status.dns_fake_ip_filter)) {
        fields.dns_fake_ip_filter = [];
      } else if (Array.isArray(status.dns_fake_ip_filter)) {
        fields.dns_fake_ip_filter = parseDnsListInput(status.dns_fake_ip_filter);
      }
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
        for (const g of Object.keys(cur.pendingGroups || {})) {
          if (cur.pendingGroups[g] > savedVersion) {
            merged[g] = cur.group_selections[g];
          }
        }
        for (const g of Object.keys(st.confirmedGroupVersion || {})) {
          if (
            st.confirmedGroupVersion[g] > savedVersion &&
            typeof st.confirmedGroupSelections[g] === 'string' &&
            st.confirmedGroupSelections[g]
          ) {
            merged[g] = st.confirmedGroupSelections[g];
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
    document.querySelectorAll('[data-vpn-admin-tab="1"]').forEach((btn) => {
      btn.hidden = !admin;
    });
    // Home never renders Multi-Entry Load Balancing to ordinary users (or clutters Home).
    const homeEntriesEl = $('vpn-home-entry-loads');
    if (homeEntriesEl) {
      homeEntriesEl.hidden = true;
      homeEntriesEl.replaceChildren();
    }
    // Connections Multi-Entry Load Balancing card is strictly Admin-only.
    const connEntriesCard = $('vpn-conn-entries-card');
    if (connEntriesCard) {
      connEntriesCard.hidden = !admin;
    }
    if (!admin) {
      const connEntriesList = $('vpn-conn-entry-loads');
      if (connEntriesList) connEntriesList.replaceChildren();
      const adminEntriesList = $('vpn-admin-entry-loads');
      if (adminEntriesList) adminEntriesList.replaceChildren();
    }
    const adminPanel = $('vpn-panel-admin');
    if (!admin && adminPanel) {
      adminPanel.hidden = true;
    }
    if (!admin && st.tab === 'admin' && st.initialLoadSettled) {
      switchTab('home');
    }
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
    const draft = drafts.get('local');
    const isDirty = Boolean(draft && draft.dirty && !locked);
    const saveBtn = $('vpn-btn-save');
    if (saveBtn) {
      saveBtn.disabled = st.saving || locked;
      saveBtn.hidden = !isDirty && !st.saving;
      saveBtn.classList.toggle('primary', isDirty);
      saveBtn.classList.toggle('secondary', !isDirty);
      saveBtn.classList.toggle('is-dirty', isDirty);
    }
    const probeBtn = $('vpn-btn-probe');
    if (probeBtn) {
      probeBtn.disabled = st.probingAll || locked;
    }
    const probeHomeBtn = $('vpn-btn-probe-home');
    if (probeHomeBtn) {
      probeHomeBtn.disabled = st.probingAll || locked;
    }
    const syncTplBtn = $('vpn-btn-sync-tpl');
    if (syncTplBtn) {
      syncTplBtn.disabled = !isPersonalReady() || isUnsupportedRuntime();
    }
    const syncTplAdminBtn = $('vpn-btn-sync-tpl-admin');
    if (syncTplAdminBtn) {
      syncTplAdminBtn.disabled = !isPersonalReady() || isUnsupportedRuntime();
    }
    const addRuleBtn = $('vpn-rule-add');
    if (addRuleBtn) {
      addRuleBtn.disabled = locked;
    }
    const syncCoreBtn = $('vpn-btn-sync-core');
    if (syncCoreBtn) {
      syncCoreBtn.disabled = st.syncingCore || st.updatingGeo || st.flushingFakeIp || st.restartingCore || locked;
    }
    const updateGeoBtn = $('vpn-btn-update-geo');
    if (updateGeoBtn) {
      updateGeoBtn.disabled = st.updatingGeo || st.syncingCore || st.flushingFakeIp || st.restartingCore || locked;
    }
    const flushFakeIpBtn = $('vpn-btn-flush-fakeip');
    if (flushFakeIpBtn) {
      flushFakeIpBtn.disabled = st.flushingFakeIp || st.syncingCore || st.updatingGeo || st.restartingCore || locked;
    }
  }

  function renderHeroPresence() {
    const pill = $('vpn-hero-status-pill');
    const pillDot = $('vpn-hero-status-dot');
    const pillText = $('vpn-hero-status-text');
    const heroDot = $('vpn-hero-dot');
    const heroCard = $('vpn-hero-card');
    const ls = st.localStatus;
    const mode = ls ? normalizeGatewayMode(ls.gateway_mode) : 'off';
    const lState = ls ? String(ls.apply_state || '').toLowerCase() : '';
    const isWarn = lState === 'unsupported' || lState === 'failed' || Boolean(ls && ls.apply_error);
    const isConnected = !isWarn && Boolean(ls && ls.running && mode !== 'off');

    let pillCls = 'chip chip-muted vpn-presence-pill';
    let dotCls = 'dot dot-off';
    let label = t('vpn.hero.standby', null, 'Standby');
    if (isWarn) {
      pillCls = 'chip chip-warn vpn-presence-pill';
      dotCls = 'dot dot-warn';
      label = lState === 'unsupported'
        ? t('vpn.state.unsupported', null, 'Unsupported')
        : t('vpn.state.failed', null, 'Failed');
    } else if (isConnected) {
      pillCls = 'chip chip-ok vpn-presence-pill';
      dotCls = 'dot dot-on';
      if (mode === 'tun') {
        label = t('vpn.hero.connectedTun', null, 'Connected · TUN');
      } else if (ls && ls.system_proxy_enabled) {
        label = t('vpn.hero.connectedSysProxy', null, 'Connected · System Proxy');
      } else {
        label = t('vpn.hero.connectedLocalProxy', null, 'Connected · Local Proxy');
      }
    }

    if (pill) pill.className = pillCls;
    if (pillDot) pillDot.className = dotCls;
    if (pillText) pillText.textContent = label;
    if (heroDot) heroDot.className = dotCls + ' vpn-hero-dot';
    if (heroCard) {
      heroCard.classList.toggle('is-connected', isConnected);
      heroCard.classList.toggle('is-warn', isWarn);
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
    renderHeroPresence();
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
    const quotaKpiEl = $('vpn-stat-quota-kpi');
    if (!bar && !quotaKpiEl) return;

    const topo = st.topology;
    if (!topo) {
      if (bar) bar.hidden = true;
      if (quotaKpiEl) quotaKpiEl.textContent = '—';
      return;
    }
    if (bar) bar.hidden = false;

    const u = topo.usage || null;
    if (quotaKpiEl) {
      if (u && u.traffic_quota_bytes && u.traffic_quota_bytes > 0) {
        quotaKpiEl.textContent = formatTrafficBytes(u.traffic_used_bytes) + ' / ' + formatTrafficBytes(u.traffic_quota_bytes);
      } else if (u && u.traffic_used_bytes && u.traffic_used_bytes > 0) {
        quotaKpiEl.textContent = formatTrafficBytes(u.traffic_used_bytes);
      } else {
        quotaKpiEl.textContent = t('vpn.home.quotaUnlimitedShort', null, 'Unlimited');
      }
    }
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
      // Ordinary users must never see internal entry relay node names.
      const nodes = isAdminTopology(topo)
        ? [].concat(topo.exits || [], topo.entries || [])
        : (topo.exits || []).slice();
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

  function trafficClassDisplayLabel(tc) {
    const norm = normalizeTrafficClass(tc);
    if (norm === 'interactive') return t('vpn.tc.interactive', null, 'Interactive');
    if (norm === 'bulk') return t('vpn.tc.bulk', null, 'Bulk');
    if (norm === 'udp') return t('vpn.tc.udp', null, 'UDP');
    return tc ? String(tc) : '';
  }

  function buildEntryLoadCardElement(item, totalFlowsRef, compact) {
    const card = document.createElement('div');
    card.className =
      'vpn-entry-load-item' +
      (compact ? '' : ' is-card') +
      (item.healthy ? ' is-healthy' : ' is-degraded');

    const head = document.createElement('div');
    head.className = 'vpn-entry-load-head';

    const left = document.createElement('div');
    left.className = 'vpn-entry-load-left';
    const nm = document.createElement('span');
    nm.className = 'vpn-entry-load-name';
    nm.textContent = item.name;
    nm.title = item.raw_name && item.raw_name !== item.name
      ? item.name + ' (' + item.raw_name + ')'
      : item.name;
    left.appendChild(nm);

    const protoLbl = formatProtocolLabel(item.protocol);
    if (protoLbl) {
      const pTxt = document.createElement('span');
      pTxt.className = 'vpn-entry-proto mono';
      pTxt.textContent = protoLbl;
      left.appendChild(pTxt);
    }
    if (item.same_zone && !item.live) {
      const zTag = document.createElement('span');
      zTag.className = 'vpn-entry-zone-tag';
      zTag.textContent = t('vpn.home.entrySameZone', null, 'Same Zone');
      left.appendChild(zTag);
    }

    const right = document.createElement('div');
    right.className = 'vpn-entry-load-right';
    if (typeof item.rtt_ms === 'number' && Number.isFinite(item.rtt_ms)) {
      const rttEl = document.createElement('span');
      rttEl.className = 'clash-rtt ' + rttTierClass(item.rtt_ms);
      rttEl.textContent = formatRttMs(item.rtt_ms);
      right.appendChild(rttEl);
    }

    const statsEl = document.createElement('span');
    statsEl.className = 'vpn-entry-load-stats mono';
    let statsText = '';
    if ((item.live || item.total > 0) && item.total > 0) {
      const classSum = item.interactive + item.bulk + item.udp;
      statsText = classSum > 0
        ? t(
            'vpn.home.entryActiveStats',
            { active: item.total, i: item.interactive, b: item.bulk, u: item.udp },
            item.total + ' active · I:' + item.interactive + ' B:' + item.bulk + ' U:' + item.udp,
          )
        : t('vpn.home.entryActiveCountOnly', { active: item.total }, item.total + ' active');
    } else {
      statsText = item.healthy
        ? t('vpn.home.entryReady', null, 'Ready')
        : t('vpn.conn.degraded', null, 'Degraded');
    }
    if (!compact && item.cumulativeTotal > 0) {
      statsText += ' · ' + t(
        'vpn.connections.cumulativeFlows',
        { count: item.cumulativeTotal },
        item.cumulativeTotal + ' total',
      );
    }
    statsEl.textContent = statsText;
    statsEl.title = statsText;

    if (compact) {
      right.appendChild(statsEl);
      head.append(left, right);
      card.appendChild(head);
    } else {
      head.append(left, right);
      const subRow = document.createElement('div');
      subRow.className = 'vpn-entry-load-sub';
      subRow.appendChild(statsEl);
      card.append(head, subRow);
    }

    const track = document.createElement('div');
    track.className = 'vpn-load-track';
    const fill = document.createElement('div');
    fill.className = 'vpn-load-fill';
    const pct = totalFlowsRef > 0 && item.total > 0
      ? Math.max(6, Math.min(100, Math.round((item.total / totalFlowsRef) * 100)))
      : 0;
    if (fill.style) fill.style.width = pct + '%';
    if (pct > 0) {
      const classSum = item.interactive + item.bulk + item.udp;
      if (classSum > 0) {
        for (const [cls, cnt] of [
          ['interactive', item.interactive],
          ['bulk', item.bulk],
          ['udp', item.udp],
        ]) {
          if (cnt > 0) {
            const seg = document.createElement('span');
            seg.className = 'vpn-load-seg is-' + cls;
            if (seg.style) seg.style.flexGrow = String(cnt);
            fill.appendChild(seg);
          }
        }
      } else {
        const seg = document.createElement('span');
        seg.className = 'vpn-load-seg is-interactive';
        if (seg.style) seg.style.flexGrow = '1';
        fill.appendChild(seg);
      }
    }
    track.appendChild(fill);
    card.appendChild(track);
    return card;
  }

  function renderEntryLoadsByZoneInto(container, entryData) {
    if (!container) return;
    container.replaceChildren();
    const zoneGroups = groupEntryLoadsByZone(entryData);
    if (!zoneGroups.length) {
      const empty = document.createElement('p');
      empty.className = 'muted small vpn-empty-inline';
      empty.textContent = t('vpn.home.noEntries', null, 'Direct exit mode (no entry relays assigned).');
      container.appendChild(empty);
      return;
    }

    for (const zg of zoneGroups) {
      const section = document.createElement('div');
      section.className = 'vpn-entry-zone-group';
      section.dataset.vpnEntryZone = zg.zone || 'UNASSIGNED';

      const zHead = document.createElement('div');
      zHead.className = 'vpn-entry-zone-head';
      const zLeft = document.createElement('div');
      zLeft.className = 'vpn-head-actions';
      const zTitle = document.createElement('span');
      zTitle.className = 'vpn-entry-zone-title';
      zTitle.textContent = zg.zone
        ? t('vpn.connections.zoneHeader', { zone: zg.zone }, 'Zone ' + zg.zone)
        : t('vpn.connections.zoneUnassigned', null, 'Unassigned Zone');
      zLeft.appendChild(zTitle);
      if (zg.isClientZone) {
        const curChip = document.createElement('span');
        curChip.className = 'chip chip-ok vpn-compact-chip';
        curChip.textContent = t('vpn.home.entrySameZone', null, 'Same Zone');
        zLeft.appendChild(curChip);
      }
      const zMeta = document.createElement('span');
      zMeta.className = 'muted small mono';
      zMeta.textContent = t(
        'vpn.connections.zoneSummary',
        { entries: zg.items.length, active: zg.totalFlows },
        zg.items.length + ' entries · ' + zg.totalFlows + ' active',
      );
      zHead.append(zLeft, zMeta);

      const grid = document.createElement('div');
      grid.className = 'vpn-entry-loads-grid';
      const flowDenom = zg.totalFlows > 0 ? zg.totalFlows : (entryData.totalFlows || 0);
      for (const item of zg.items) {
        grid.appendChild(buildEntryLoadCardElement(item, flowDenom, false));
      }

      section.append(zHead, grid);
      container.appendChild(section);
    }
  }

  function clearSparklineSvg() {
    for (const id of ['vpn-spark-rx-area', 'vpn-spark-rx-line', 'vpn-spark-tx-area', 'vpn-spark-tx-line']) {
      const el = $(id);
      if (el) el.setAttribute('d', '');
    }
  }

  function renderTrafficCard() {
    const ls = st.localStatus;
    const active = Boolean(ls && ls.running && normalizeGatewayMode(ls.gateway_mode) !== 'off');

    const upEl = $('vpn-stat-up-speed');
    if (upEl) upEl.textContent = active ? formatSpeedBps(st.currentSpeedTx) : '0 B/s';

    const downEl = $('vpn-stat-down-speed');
    if (downEl) downEl.textContent = active ? formatSpeedBps(st.currentSpeedRx) : '0 B/s';

    const totalUpEl = $('vpn-stat-total-up');
    if (totalUpEl) {
      totalUpEl.textContent = ls && fmtBytes ? fmtBytes(ls.bytes_tx) : '—';
    }

    const totalDownEl = $('vpn-stat-total-down');
    if (totalDownEl) {
      totalDownEl.textContent = ls && fmtBytes ? fmtBytes(ls.bytes_rx) : '—';
    }

    const trafficEl = $('vpn-stat-traffic');
    if (trafficEl) {
      trafficEl.textContent = ls && fmtBytes
        ? '↑ ' + fmtBytes(ls.bytes_tx) + ' · ↓ ' + fmtBytes(ls.bytes_rx)
        : '—';
    }

    const flowsEl = $('vpn-stat-flows');
    if (flowsEl) {
      flowsEl.textContent = ls
        ? t(
            'vpn.stat.flowsFmt',
            { tcp: ls.active_flows_tcp || 0, udp: ls.active_flows_udp || 0 },
            'TCP ' + (ls.active_flows_tcp || 0) + ' · UDP ' + (ls.active_flows_udp || 0),
          )
        : '—';
    }

    const peakEl = $('vpn-spark-peak');
    // P2-11: Only touch SVG DOM attributes while Home is genuinely visible (never mutate hidden SVG on teardown).
    if (!document.hidden && currentView() === 'vpn' && st.tab === 'home' && isPersonalReady()) {
      if (!active || st.speedHistory.length === 0) {
        clearSparklineSvg();
        st.sparklineNeedsClear = false;
        if (peakEl) {
          peakEl.textContent = active
            ? t('vpn.home.sparkIdle', null, 'Waiting for live traffic…')
            : t('vpn.home.sparkOff', null, 'VPN is off');
        }
      } else {
        const paths = buildSparklinePaths(st.speedHistory, 600, 96, 8);
        const rxArea = $('vpn-spark-rx-area');
        const rxLine = $('vpn-spark-rx-line');
        const txArea = $('vpn-spark-tx-area');
        const txLine = $('vpn-spark-tx-line');
        if (rxArea) rxArea.setAttribute('d', paths.rxArea);
        if (rxLine) rxLine.setAttribute('d', paths.rxLine);
        if (txArea) txArea.setAttribute('d', paths.txArea);
        if (txLine) txLine.setAttribute('d', paths.txLine);
        st.sparklineNeedsClear = false;
        if (peakEl) {
          peakEl.textContent = paths.peakBps > 0
            ? t('vpn.home.sparkPeak', { speed: formatSpeedBps(paths.peakBps) }, 'Peak ' + formatSpeedBps(paths.peakBps))
            : t('vpn.home.sparkIdle', null, 'Waiting for live traffic…');
        }
      }
    }
  }

  function buildLocalGroupResolutionOpts(draft) {
    const d = draft || drafts.get('local');
    return {
      dirtyGroups: (d && d.dirtyGroups) || {},
      pendingGroups: (d && d.pendingGroups) || {},
      hasPendingTemplatePresetDraft: Boolean(d && d.dirtyFields && d.dirtyFields.template_preset),
    };
  }

  function renderHomeQuickSelectors() {
    const groupSel = $('vpn-home-quick-group');
    const nodeSel = $('vpn-home-quick-node');
    if (!groupSel && !nodeSel) return;

    const draft = drafts.get('local');
    const routeMode = normalizeRouteMode(draft.route_mode);
    const norm = normalizeTemplatePreset(draft.template_preset);
    const tpl = activeTemplatePayload();
    const rawGroups = buildVisibleTemplateGroups(
      st.topology,
      tpl || norm,
      draft.group_selections || {},
      st.localStatus,
      buildLocalGroupResolutionOpts(draft),
    );
    const locked = !isHydratedForSave() || isUnsupportedRuntime();

    if (routeMode === 'direct') {
      st.homeQuickGroupMode = 'direct';
      if (groupSel) {
        groupSel.replaceChildren();
        const o = document.createElement('option');
        o.value = 'DIRECT';
        o.textContent = 'DIRECT';
        o.selected = true;
        groupSel.appendChild(o);
        groupSel.value = 'DIRECT';
        groupSel.disabled = true;
      }
      if (nodeSel) {
        nodeSel.replaceChildren();
        const o = document.createElement('option');
        o.value = 'DIRECT';
        o.textContent = 'DIRECT';
        o.selected = true;
        nodeSel.appendChild(o);
        nodeSel.value = 'DIRECT';
        nodeSel.disabled = true;
      }
      return;
    }

    const modeGroups = filterGroupsForRouteMode(rawGroups, routeMode);
    const editableGroups = modeGroups.filter((g) => g.editable && g.options.length > 0);
    const pool = editableGroups.length ? editableGroups : modeGroups;
    const primaryName = primaryGroupNameForMode(routeMode, pool);

    if (st.homeQuickGroupMode !== routeMode) {
      st.homeQuickGroupMode = routeMode;
      st.homeQuickGroup = primaryName;
    }

    let chosenGroup = pool.find((g) => g.name === st.homeQuickGroup) || null;
    if (!chosenGroup) {
      chosenGroup = pool.find((g) => g.name === primaryName) || pool[0] || null;
    }
    if (chosenGroup) st.homeQuickGroup = chosenGroup.name;

    if (groupSel) {
      groupSel.replaceChildren();
      if (!pool.length) {
        const o = document.createElement('option');
        o.value = '';
        o.textContent = '—';
        groupSel.appendChild(o);
        groupSel.value = '';
        groupSel.disabled = true;
      } else {
        for (const g of pool) {
          const o = document.createElement('option');
          o.value = g.name;
          o.textContent = g.name;
          if (chosenGroup && g.name === chosenGroup.name) o.selected = true;
          groupSel.appendChild(o);
        }
        groupSel.value = chosenGroup ? chosenGroup.name : pool[0].name;
        groupSel.disabled = locked;
      }
    }

    if (nodeSel) {
      nodeSel.replaceChildren();
      if (!chosenGroup || !chosenGroup.options.length) {
        const o = document.createElement('option');
        o.value = '';
        o.textContent = '—';
        nodeSel.appendChild(o);
        nodeSel.value = '';
        nodeSel.disabled = true;
      } else {
        const latMap = buildLatencyMap();
        for (const opt of chosenGroup.options) {
          const o = document.createElement('option');
          o.value = opt;
          const rtt = !isPresetProxyName(opt) && typeof latMap[opt] === 'number' ? latMap[opt] : null;
          o.textContent = rtt !== null ? opt + ' · ' + formatRttMs(rtt) : opt;
          if (opt === chosenGroup.selected) o.selected = true;
          nodeSel.appendChild(o);
        }
        nodeSel.value = chosenGroup.selected;
        nodeSel.disabled = locked || !chosenGroup.editable;
      }
    }
  }

  function renderSmartRouteAndEntries() {
    const exitEl = $('vpn-stat-exit');
    const pathEl = $('vpn-stat-path');
    const zoneEl = $('vpn-client-zone-chip');
    const entryBox = $('vpn-home-entry-loads');
    const isAdmin = isAdminTopology(st.topology);
    const entries = isAdmin ? ((st.topology && st.topology.entries) || []) : [];
    const ls = st.localStatus;
    const routeMode = normalizeRouteMode((ls && ls.route_mode) || drafts.get('local').route_mode);

    const firstPath = ls && Array.isArray(ls.active_paths) && ls.active_paths[0]
      ? ls.active_paths[0]
      : (ls && ls.active_path ? ls.active_path : null);
    if (exitEl) {
      const active = Boolean(ls && ls.running && normalizeGatewayMode(ls.gateway_mode) !== 'off');
      if (active && routeMode === 'direct') {
        exitEl.textContent = 'DIRECT';
      } else if (active && routeMode === 'global') {
        const localSel = extractLocalGroupSelections(ls);
        const primary = primaryGroupNameForMode('global', extractLocalCompiledGroups(ls));
        exitEl.textContent = localSel[primary] || localSel[GROUP_NODE_SELECT] || (firstPath && (firstPath.target || firstPath.exit_id)) || '—';
      } else if (firstPath) {
        exitEl.textContent = firstPath.target || firstPath.exit_id || firstPath.exit_node_id || '—';
      } else if (active) {
        const localSel = extractLocalGroupSelections(ls);
        exitEl.textContent = localSel[GROUP_NODE_SELECT] || '—';
      } else {
        exitEl.textContent = t('vpn.hero.exitStandby', null, 'Not connected');
      }
    }
    if (pathEl) {
      // Ordinary users never see internal entry relay infrastructure names.
      const formatted = formatActivePath(firstPath, entries, { hideEntryInfra: !isAdmin });
      pathEl.textContent = formatted;
      pathEl.title = formatted;
    }

    const entryData = normalizeEntryLoads(ls, st.topology, st.adminNodes);
    if (zoneEl) {
      if (entryData.clientZone) {
        zoneEl.hidden = false;
        zoneEl.textContent = t('vpn.home.clientZone', { zone: entryData.clientZone }, 'Zone ' + entryData.clientZone);
      } else {
        zoneEl.hidden = true;
        zoneEl.textContent = '';
      }
    }
    // Keep Home pure Clash Verge Rev (Multi-Entry Load Balancing lives strictly in Admin / admin-only Connections).
    if (entryBox) {
      entryBox.hidden = true;
      entryBox.replaceChildren();
    }
    renderHomeQuickSelectors();
  }

  function resolveDiagnosticProxyPort() {
    const ls = st.localStatus;
    if (!ls || !ls.running || normalizeGatewayMode(ls.gateway_mode) === 'off') return null;
    if (typeof ls.listen_addr === 'string' && ls.listen_addr.trim()) {
      const m = /:(\d+)$/.exec(ls.listen_addr.trim());
      const livePort = m ? parseStrictPort(m[1]) : null;
      if (livePort !== null) return livePort;
    }
    if (normalizeGatewayMode(ls.gateway_mode) === 'proxy') {
      return resolveActiveProxyPort();
    }
    return null;
  }

  function renderSiteTestCard() {
    const grid = $('vpn-site-test-grid');
    const addBar = $('vpn-site-add-bar');
    const testAllBtn = $('vpn-btn-site-test-all');
    if (addBar) addBar.hidden = !st.siteAddOpen;
    if (testAllBtn) {
      testAllBtn.disabled = st.siteTestAllRunning || !st.siteTests.length;
      testAllBtn.textContent = st.siteTestAllRunning
        ? t('vpn.home.siteTesting', null, 'Testing…')
        : t('vpn.home.siteTestAll', null, 'Test All');
    }
    if (!grid) return;
    grid.replaceChildren();

    for (const site of st.siteTests) {
      const wrap = document.createElement('div');
      wrap.className = 'vpn-site-item';

      const tile = document.createElement('button');
      tile.type = 'button';
      tile.className = 'vpn-site-tile';
      tile.dataset.vpnSiteId = site.id;
      tile.title = site.url;

      const res = st.siteTestResults[site.id] || null;
      if (res && res.loading) tile.classList.add('is-testing');

      const iconWrap = document.createElement('span');
      iconWrap.className = 'vpn-site-icon';
      iconWrap.appendChild(createSiteIconSvg(site.icon || 'custom'));

      const nameEl = document.createElement('span');
      nameEl.className = 'vpn-site-name';
      nameEl.textContent = site.name;

      const latEl = document.createElement('span');
      if (res && res.loading) {
        latEl.className = 'vpn-site-lat mono clash-rtt-none';
        latEl.textContent = '…';
      } else if (res && res.ok && typeof res.latency_ms === 'number') {
        latEl.className = 'vpn-site-lat mono ' + rttTierClass(res.latency_ms);
        latEl.textContent = formatRttMs(res.latency_ms);
      } else if (res && res.ok === false) {
        latEl.className = 'vpn-site-lat mono clash-rtt-bad';
        latEl.textContent = t('vpn.home.siteTimeout', null, 'Timeout');
        if (res.error) tile.title = site.url + ' — ' + res.error;
      } else {
        latEl.className = 'vpn-site-lat mono clash-rtt-none';
        latEl.textContent = '—';
      }

      tile.append(iconWrap, nameEl, latEl);
      const siteId = site.id;
      tile.addEventListener('click', () => void runSiteTest(siteId));
      wrap.appendChild(tile);

      if (!site.builtin) {
        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'vpn-site-remove';
        delBtn.dataset.vpnSiteRemove = siteId;
        delBtn.textContent = '×';
        delBtn.title = t('vpn.home.siteRemove', null, 'Remove site');
        delBtn.setAttribute('aria-label', t('vpn.home.siteRemove', null, 'Remove site'));
        delBtn.addEventListener('click', (e) => {
          if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
          removeCustomSiteTest(siteId);
        });
        wrap.appendChild(delBtn);
      }

      grid.appendChild(wrap);
    }
  }

  async function runSiteTest(siteId) {
    if (!isPersonalReady()) return null;
    const site = st.siteTests.find((s) => s.id === siteId);
    if (!site) return null;
    const seq = st.siteTestSeq;
    const epoch = currentAuthEpoch();
    const proxyPort = resolveDiagnosticProxyPort();
    st.siteTestResults[siteId] = { loading: true };
    if (st.tab === 'home') renderSiteTestCard();
    try {
      const res = await invoke('cmd_vpn_site_test', { url: site.url, proxyPort });
      if (seq !== st.siteTestSeq || !isSessionStillValid(epoch)) return null;
      if (res && res.ok && typeof res.latency_ms === 'number' && Number.isFinite(res.latency_ms)) {
        st.siteTestResults[siteId] = {
          loading: false,
          ok: true,
          latency_ms: res.latency_ms,
          status: res.status || 200,
        };
      } else {
        st.siteTestResults[siteId] = {
          loading: false,
          ok: false,
          latency_ms: null,
          error: (res && res.error) ? String(res.error) : t('vpn.home.siteTimeout', null, 'Timeout'),
        };
      }
    } catch (err) {
      if (seq !== st.siteTestSeq || !isSessionStillValid(epoch)) return null;
      st.siteTestResults[siteId] = {
        loading: false,
        ok: false,
        latency_ms: null,
        error: parseErr(err),
      };
    }
    if (st.tab === 'home') renderSiteTestCard();
    return st.siteTestResults[siteId] || null;
  }

  async function runAllSiteTests() {
    if (!isPersonalReady() || st.siteTestAllRunning || !st.siteTests.length) return;
    st.siteTestAllRunning = true;
    const seq = st.siteTestSeq;
    const epoch = currentAuthEpoch();
    if (st.tab === 'home') renderSiteTestCard();
    try {
      const ids = st.siteTests.map((s) => s.id);
      await Promise.allSettled(ids.map((id) => runSiteTest(id)));
    } finally {
      if (seq === st.siteTestSeq) {
        st.siteTestAllRunning = false;
        if (isSessionStillValid(epoch) && st.tab === 'home') renderSiteTestCard();
      }
    }
  }

  function addCustomSiteTest() {
    const nameEl = $('vpn-site-add-name');
    const urlEl = $('vpn-site-add-url');
    const rawUrl = urlEl ? String(urlEl.value || '').trim() : '';
    const validUrl = validateSiteTestUrl(rawUrl);
    if (!validUrl) {
      setActionError(t('vpn.home.siteInvalidUrl', null, 'Enter a valid http:// or https:// URL (max 256 chars).'));
      return false;
    }
    const rawName = nameEl ? String(nameEl.value || '').trim() : '';
    let hostFallback = validUrl;
    try {
      hostFallback = new URL(validUrl).hostname.replace(/^www\./, '');
    } catch (_) {
      /* ignore */
    }
    const name = (rawName || hostFallback).slice(0, 40);
    if (!st.siteTests.some((s) => s.url.toLowerCase() === validUrl.toLowerCase())) {
      st.siteTests = st.siteTests.concat([
        {
          id: 'custom-' + Date.now() + '-' + Math.floor(Math.random() * 1000),
          name,
          url: validUrl,
          icon: 'custom',
          builtin: false,
        },
      ]);
      saveStoredCustomSites(st.siteTests);
    }
    if (nameEl) nameEl.value = '';
    if (urlEl) urlEl.value = '';
    st.siteAddOpen = false;
    setActionError(null);
    renderSiteTestCard();
    return true;
  }

  function removeCustomSiteTest(siteId) {
    const target = st.siteTests.find((s) => s.id === siteId && !s.builtin);
    if (!target) return;
    st.siteTests = st.siteTests.filter((s) => s.id !== siteId);
    delete st.siteTestResults[siteId];
    saveStoredCustomSites(st.siteTests);
    renderSiteTestCard();
  }

  function subFormatLabel(fmt) {
    if (fmt === 'shadowrocket') return t('vpn.subs.fmtShadowrocket', null, 'Shadowrocket');
    if (fmt === 'v2ray') return t('vpn.subs.fmtV2ray', null, 'V2Ray');
    if (fmt === 'singbox') return t('vpn.subs.fmtSingbox', null, 'sing-box');
    return t('vpn.subs.fmtClash', null, 'Clash');
  }

  function renderSubscriptionsCard() {
    if (profilesCtrl) {
      profilesCtrl.renderHomeActiveProfileStrip();
      if (st.tab === 'profiles') profilesCtrl.render();
    }
  }

  async function selectSubscriptionProfile(profileId) {
    if (profilesCtrl) return profilesCtrl.selectProfile(profileId);
    const res = await vpnApi.subscriptionSelect(profileId);
    return Boolean(res);
  }

  async function addCustomSubscriptionProfile(explicitName, explicitUrl, explicitIntervalSecs) {
    if (profilesCtrl) return profilesCtrl.importUrlProfile(explicitName, explicitUrl, explicitIntervalSecs);
    return false;
  }

  async function toggleCustomSubscriptionProfile(profileId) {
    if (profilesCtrl) return profilesCtrl.toggleCustomProfileEnabled(profileId);
    return false;
  }

  async function refreshSubscriptionProfile(profileId) {
    if (profilesCtrl) return profilesCtrl.syncProfile(profileId);
    await refreshLive(false);
    return true;
  }

  async function removeCustomSubscriptionProfile(profileId) {
    if (profilesCtrl) return profilesCtrl.removeCustomProfile(profileId);
    return false;
  }

  async function copySubscriptionUrl(fmt) {
    const summary = extractSubscriptionSummary(st.topology);
    const url = summary.subUrls[fmt];
    if (!url) {
      setActionError(t('vpn.subs.copyUnavailable', null, 'Subscription link not available yet.'));
      return false;
    }
    let ok = false;
    try {
      if (R && typeof R.copyText === 'function') {
        ok = Boolean(await R.copyText(url));
      } else if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(url);
        ok = true;
      }
    } catch (_) {
      ok = false;
    }
    if (!ok) {
      setActionError(t('vpn.home.copyFailed', null, 'Copy failed'));
      return false;
    }
    setActionError(null);
    clearSubCopyTimer();
    st.subCopiedFmt = fmt;
    if (st.tab === 'profiles' && profilesCtrl) profilesCtrl.render();
    st.subCopyTimer = setTimeout(() => {
      st.subCopyTimer = null;
      st.subCopiedFmt = null;
      if (st.tab === 'profiles' && profilesCtrl) profilesCtrl.render();
    }, COPY_FEEDBACK_MS);
    return true;
  }

  function renderIpInfoCard() {
    const flagEl = $('vpn-ip-flag');
    const countryEl = $('vpn-ip-country');
    const addrEl = $('vpn-ip-addr');
    const maskBtn = $('vpn-btn-ip-mask');
    const asnEl = $('vpn-ip-asn');
    const ispEl = $('vpn-ip-isp');
    const orgEl = $('vpn-ip-org');
    const locEl = $('vpn-ip-loc');
    const tzEl = $('vpn-ip-tz');
    const refreshBtn = $('vpn-btn-ip-refresh');

    if (refreshBtn) {
      refreshBtn.disabled = st.ipInfoLoading;
    }

    const info = st.ipInfo;
    if (flagEl) {
      flagEl.textContent = info && info.country_code ? countryCodeToFlagEmoji(info.country_code) : '🌐';
    }
    if (countryEl) {
      if (st.ipInfoLoading && !info) {
        countryEl.textContent = t('vpn.home.ipLoading', null, 'Detecting…');
      } else if (info && info.country) {
        countryEl.textContent = info.country;
      } else if (st.ipInfoError) {
        countryEl.textContent = t('vpn.home.ipFailed', null, 'Lookup failed');
      } else {
        countryEl.textContent = t('vpn.home.ipUnknown', null, 'Not detected');
      }
    }
    if (addrEl) {
      const ipStr = info && info.ip ? String(info.ip) : '';
      addrEl.textContent = ipStr ? (st.ipMasked ? maskIpAddress(ipStr) : ipStr) : '•••.•••.•••.•••';
    }
    if (maskBtn) {
      const revealLabel = st.ipMasked
        ? t('vpn.home.ipReveal', null, 'Show IP address')
        : t('vpn.home.ipHide', null, 'Hide IP address');
      maskBtn.setAttribute('aria-pressed', st.ipMasked ? 'false' : 'true');
      maskBtn.setAttribute('aria-label', revealLabel);
      maskBtn.title = revealLabel;
      maskBtn.replaceChildren(createEyeIconSvg(st.ipMasked));
    }
    if (asnEl) {
      const asnStr = info && info.asn ? String(info.asn) : '';
      asnEl.hidden = !asnStr;
      asnEl.textContent = asnStr;
    }
    if (ispEl) ispEl.textContent = (info && info.isp) ? String(info.isp) : '—';
    if (orgEl) orgEl.textContent = (info && info.org) ? String(info.org) : '—';
    if (locEl) {
      const locParts = [];
      if (info && info.city) locParts.push(String(info.city));
      if (info && info.region && info.region !== info.city) locParts.push(String(info.region));
      locEl.textContent = locParts.length ? locParts.join(', ') : ((info && info.country) ? String(info.country) : '—');
    }
    if (tzEl) tzEl.textContent = (info && info.timezone) ? String(info.timezone) : '—';
  }

  function currentExitKeyForIpInfo() {
    const ls = st.localStatus;
    if (!ls || !ls.running) return null;
    const mode = normalizeGatewayMode(ls.gateway_mode);
    if (mode === 'off') return null;
    const routeMode = normalizeRouteMode(ls.route_mode);
    const firstPath = Array.isArray(ls.active_paths) && ls.active_paths[0]
      ? ls.active_paths[0]
      : (ls.active_path || null);
    const pathTarget = firstPath ? String(firstPath.target || firstPath.exit_id || firstPath.exit_node_id || '') : '';
    const localSel = extractLocalGroupSelections(ls);
    const draftSel = drafts.get('local').group_selections || {};
    let mainSel = '';
    if (routeMode === 'direct') {
      mainSel = 'DIRECT';
    } else {
      const primaryName = primaryGroupNameForMode(routeMode, extractLocalCompiledGroups(ls));
      mainSel = String(localSel[primaryName] || draftSel[primaryName] || localSel[GROUP_NODE_SELECT] || draftSel[GROUP_NODE_SELECT] || '');
    }
    return mode + '|' + routeMode + '|' + pathTarget + '|' + mainSel;
  }

  async function fetchIpInfo(manual, exitKey) {
    if (!isPersonalReady()) return null;
    const resolvedKey = exitKey !== undefined ? exitKey : currentExitKeyForIpInfo();
    if (st.ipInfoLoading && !manual && resolvedKey === st.ipInfoExitKey) return null;
    st.ipInfoLoading = true;
    if (manual) st.ipInfoError = null;
    st.ipInfoFetchedOnce = true;
    st.ipInfoExitKey = resolvedKey;
    const seq = ++st.ipInfoSeq;
    const epoch = currentAuthEpoch();
    if (st.tab === 'home') renderIpInfoCard();
    try {
      const res = await invoke('cmd_vpn_ip_info', { proxyPort: resolveDiagnosticProxyPort() });
      if (seq !== st.ipInfoSeq || !isSessionStillValid(epoch)) return null;
      if (res && typeof res === 'object' && typeof res.ip === 'string' && res.ip.trim()) {
        st.ipInfo = res;
        st.ipInfoError = null;
      } else if (manual) {
        st.ipInfoError = t('vpn.home.ipFailed', null, 'Lookup failed');
      }
    } catch (err) {
      if (seq !== st.ipInfoSeq || !isSessionStillValid(epoch)) return null;
      st.ipInfoError = parseErr(err);
    } finally {
      if (seq === st.ipInfoSeq) {
        st.ipInfoLoading = false;
        if (isSessionStillValid(epoch) && st.tab === 'home') renderIpInfoCard();
      }
    }
    return st.ipInfo;
  }

  function maybeLazyFetchIpInfo() {
    if (currentView() !== 'vpn' || document.hidden || st.tab !== 'home' || !isPersonalReady()) return;
    const exitKey = currentExitKeyForIpInfo();
    if (!exitKey) return;
    if (st.ipInfoFetchedOnce && st.ipInfoExitKey === exitKey) return;
    if (st.ipInfoLoading && st.ipInfoExitKey === exitKey) return;
    void fetchIpInfo(false, exitKey);
  }

  function renderNetworkInfoCard() {
    const draft = drafts.get('local');
    const ls = st.localStatus;
    const mode = normalizeGatewayMode(draft.gateway_mode);
    const port = parseStrictPort(draft.listen_port) || 7890;
    const norm = normalizeTemplatePreset(draft.template_preset);

    const coreEl = $('vpn-info-core');
    if (coreEl) {
      const compactLabel = formatCoreEngineLabel(ls);
      const verboseLabel = formatCoreEngineLabel(ls, { verbose: true });
      coreEl.textContent = compactLabel;
      coreEl.title = verboseLabel;
    }

    const tlsFallbackEl = $('vpn-info-tls-fallback');
    if (tlsFallbackEl) {
      const tlsActive = norm !== NONE_TEMPLATE_PRESET || Boolean(ls && ls.tls_fallback_enabled);
      tlsFallbackEl.hidden = !tlsActive;
      tlsFallbackEl.textContent = t('vpn.home.tlsFallbackPill', null, 'TLS · 🐟 漏网之鱼');
    }

    const listenEl = $('vpn-info-listen');
    if (listenEl) {
      if (!draft.enabled || mode === 'off') {
        listenEl.textContent = t('vpn.home.listenOff', null, 'Stopped');
      } else if (mode === 'tun') {
        listenEl.textContent = t('vpn.home.listenTun', null, 'TUN Interface');
      } else {
        listenEl.textContent = (ls && ls.listen_addr) || ((draft.allow_lan ? '0.0.0.0:' : '127.0.0.1:') + port);
      }
    }

    const tplLink = $('vpn-info-tpl-link');
    if (tplLink) {
      const tpl = activeTemplatePayload();
      const summaryMeta = st.templates.find((x) => x && normalizeTemplatePreset(x.id) === norm);
      const tplLabel = norm === NONE_TEMPLATE_PRESET
        ? t('vpn.preset.none', null, 'Single')
        : t('vpn.preset.xboard', null, 'Smart Groups');
      const tplRules = resolveTemplateRulesForDisplay(tpl, ls, draft.template_preset);
      const customCount = Array.isArray(draft.custom_rules) ? draft.custom_rules.length : 0;
      const ruleCount = (tplRules.length || (summaryMeta ? summaryMeta.rule_count : 0) || 0) + customCount;
      tplLink.textContent = t(
        'vpn.home.tplRulesPill',
        { name: tplLabel, rules: ruleCount },
        tplLabel + ' · ' + ruleCount + ' rules →',
      );
    }

    const pillsBox = $('vpn-info-policy-pills');
    if (pillsBox) {
      pillsBox.replaceChildren();
      const ipv6 = normalizeIpv6Policy(draft.ipv6_policy || 'prefer_ipv4');
      const ipv6Chip = document.createElement('span');
      ipv6Chip.className = 'chip chip-muted vpn-compact-chip';
      ipv6Chip.textContent = ipv6 === 'dual_stack'
        ? t('vpn.home.policyIpv6Dual', null, 'IPv6: Dual-Stack')
        : ipv6 === 'disable'
          ? t('vpn.home.policyIpv6Block', null, 'IPv6: Block')
          : t('vpn.home.policyIpv6Prefer4', null, 'IPv6: Direct');
      pillsBox.appendChild(ipv6Chip);

      const cnOn = draft.cn_bypass !== false;
      const cnChip = document.createElement('span');
      cnChip.className = 'chip vpn-compact-chip ' + (cnOn ? 'chip-ok' : 'chip-muted');
      const cnName = t('vpn.controls.cnBypass', null, 'CN direct bypass');
      cnChip.textContent = cnOn
        ? t('vpn.home.policyOn', { name: cnName }, cnName + ': ON')
        : t('vpn.home.policyOff', { name: cnName }, cnName + ': OFF');
      pillsBox.appendChild(cnChip);

      const adOn = Boolean(draft.adblock_enabled);
      const adChip = document.createElement('span');
      adChip.className = 'chip vpn-compact-chip ' + (adOn ? 'chip-ok' : 'chip-muted');
      const adName = t('vpn.controls.adblock', null, 'AdBlock');
      adChip.textContent = adOn
        ? t('vpn.home.policyOn', { name: adName }, adName + ': ON')
        : t('vpn.home.policyOff', { name: adName }, adName + ': OFF');
      pillsBox.appendChild(adChip);
    }
  }

  function renderControls() {
    const draft = drafts.get('local');
    const locked = !isHydratedForSave() || isUnsupportedRuntime();
    const quickLocked = locked || st.saving;
    const activeLocalMode = draft.enabled ? normalizeGatewayMode(draft.gateway_mode) : 'off';
    const isTun = activeLocalMode === 'tun';
    const isSysProxy = activeLocalMode === 'proxy' && Boolean(draft.system_proxy);
    const isLocalOnlyProxy = activeLocalMode === 'proxy' && !draft.system_proxy;

    const tunQuickEl = $('vpn-tun-mode-quick');
    if (tunQuickEl) {
      tunQuickEl.checked = isTun;
      tunQuickEl.disabled = quickLocked;
    }

    const stopLocalBtn = $('vpn-btn-stop-local');
    if (stopLocalBtn) {
      stopLocalBtn.hidden = activeLocalMode === 'off';
      stopLocalBtn.disabled = quickLocked;
    }

    document.querySelectorAll('#vpn-route-mode .vpn-seg-btn, #vpn-proxies-route-mode .vpn-seg-btn').forEach((btn) => {
      const active = btn.dataset.vpnRouteMode === (draft.route_mode || 'rule');
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
      btn.disabled = quickLocked;
    });

    const displayPort = parseStrictPort(draft.listen_port) || 7890;
    const activeRouteMode = draft.route_mode || 'rule';

    const localHintEl = $('vpn-local-mode-hint');
    if (localHintEl) {
      if (isTun) {
        localHintEl.textContent = t('vpn.home.hintLocalTun', null, 'Virtual TUN interface intercepts all device TCP/UDP traffic.');
      } else if (isSysProxy) {
        localHintEl.textContent = t(
          'vpn.home.hintLocalSysProxy',
          { port: displayPort },
          'System proxy active · HTTP & SOCKS5 mixed proxy listening on port ' + displayPort + '.',
        );
      } else if (isLocalOnlyProxy) {
        localHintEl.textContent = t(
          'vpn.home.hintLocalProxy',
          { port: displayPort },
          'Local HTTP & SOCKS5 mixed proxy listening on port ' + displayPort + ' (system proxy off).',
        );
      } else {
        localHintEl.textContent = t('vpn.home.hintLocalOff', null, 'Turn on System Proxy or TUN Mode to start Smart Mesh VPN.');
      }
    }

    const routeHintEl = $('vpn-route-mode-hint');
    if (routeHintEl) {
      if (activeRouteMode === 'global') {
        routeHintEl.textContent = t('vpn.home.hintRouteGlobal', null, 'Send all outbound traffic through the selected proxy node.');
      } else if (activeRouteMode === 'direct') {
        routeHintEl.textContent = t('vpn.home.hintRouteDirect', null, 'Send all traffic directly without going through any proxy.');
      } else {
        routeHintEl.textContent = t('vpn.home.hintRouteRule', null, 'Route automatically using active split-routing rules and policy groups.');
      }
    }

    const portEl = $('vpn-listen-port');
    if (portEl) {
      const activeEl = typeof document !== 'undefined' ? document.activeElement : null;
      if (activeEl !== portEl) {
        portEl.value = draft.listen_port_input != null ? String(draft.listen_port_input) : String(draft.listen_port || 7890);
      }
      portEl.disabled = locked;
    }

    const bypassEl = $('vpn-system-bypass');
    if (bypassEl) {
      const activeEl = typeof document !== 'undefined' ? document.activeElement : null;
      if (activeEl !== bypassEl) {
        bypassEl.value = typeof draft.system_proxy_bypass === 'string'
          ? draft.system_proxy_bypass
          : DEFAULT_SYSTEM_PROXY_BYPASS;
      }
      bypassEl.disabled = locked;
    }

    const guardEl = $('vpn-system-proxy-guard');
    if (guardEl) {
      guardEl.checked = Boolean(draft.system_proxy_guard);
      guardEl.disabled = locked;
    }

    const guardIntervalEl = $('vpn-system-proxy-guard-interval');
    if (guardIntervalEl) {
      const activeEl = typeof document !== 'undefined' ? document.activeElement : null;
      if (activeEl !== guardIntervalEl) {
        guardIntervalEl.value = draft.system_proxy_guard_interval_input != null
          ? String(draft.system_proxy_guard_interval_input)
          : String(draft.system_proxy_guard_interval_secs || DEFAULT_SYSTEM_PROXY_GUARD_INTERVAL_SECS);
      }
      guardIntervalEl.disabled = locked || !draft.system_proxy_guard;
    }

    const keepCoreEl = $('vpn-keep-core-running');
    if (keepCoreEl) {
      keepCoreEl.checked = draft.keep_core_running !== false;
      keepCoreEl.disabled = locked;
    }

    const dnsNsEl = $('vpn-dns-nameservers');
    if (dnsNsEl) {
      const activeEl = typeof document !== 'undefined' ? document.activeElement : null;
      if (activeEl !== dnsNsEl) {
        dnsNsEl.value = formatDnsListValue(draft.dns_nameservers);
      }
      dnsNsEl.disabled = locked;
    }

    const dnsFbMode = normalizeDnsFallbackMode(draft.dns_fallback_mode);
    const dnsFbModeEl = $('vpn-dns-fallback-mode');
    if (dnsFbModeEl) {
      dnsFbModeEl.value = dnsFbMode;
      dnsFbModeEl.disabled = locked;
    }

    const dnsFbEl = $('vpn-dns-fallback');
    if (dnsFbEl) {
      const activeEl = typeof document !== 'undefined' ? document.activeElement : null;
      if (activeEl !== dnsFbEl) {
        dnsFbEl.value = dnsFbMode === 'custom' ? formatDnsListValue(draft.dns_fallback) : '';
      }
      dnsFbEl.disabled = locked || dnsFbMode !== 'custom';
      if (dnsFbMode === 'inherit') {
        dnsFbEl.placeholder = t(
          'vpn.settings.dnsFallbackInheritPlaceholder',
          null,
          'Inheriting profile / daemon default fallback DNS servers',
        );
      } else if (dnsFbMode === 'disabled') {
        dnsFbEl.placeholder = t(
          'vpn.settings.dnsFallbackDisabledPlaceholder',
          null,
          'Fallback DNS disabled (no fallback resolvers)',
        );
      } else {
        dnsFbEl.placeholder = t(
          'vpn.settings.dnsFallbackPlaceholder',
          null,
          'https://1.1.1.1/dns-query, tls://8.8.8.8:853',
        );
      }
    }

    const dnsFipEl = $('vpn-dns-fake-ip-filter');
    if (dnsFipEl) {
      const activeEl = typeof document !== 'undefined' ? document.activeElement : null;
      if (activeEl !== dnsFipEl) {
        dnsFipEl.value = formatDnsListValue(draft.dns_fake_ip_filter);
      }
      dnsFipEl.disabled = locked;
    }

    const dnsApplyBtn = $('vpn-btn-dns-custom-apply');
    if (dnsApplyBtn) {
      dnsApplyBtn.disabled = locked || st.saving;
    }

    const tunStackEl = $('vpn-tun-stack');
    if (tunStackEl) {
      tunStackEl.value = normalizeTunStack(draft.tun_stack);
      tunStackEl.disabled = locked;
    }

    const tunStrictEl = $('vpn-tun-strict-route');
    if (tunStrictEl) {
      tunStrictEl.checked = draft.tun_strict_route !== false;
      tunStrictEl.disabled = locked;
    }

    const tunMtuEl = $('vpn-tun-mtu');
    if (tunMtuEl) {
      const activeEl = typeof document !== 'undefined' ? document.activeElement : null;
      if (activeEl !== tunMtuEl) {
        tunMtuEl.value = draft.tun_mtu_input != null ? String(draft.tun_mtu_input) : String(draft.tun_mtu || DEFAULT_TUN_MTU);
      }
      tunMtuEl.disabled = locked;
    }

    const dnsModeEl = $('vpn-dns-mode');
    if (dnsModeEl) {
      dnsModeEl.value = normalizeDnsMode(draft.dns_enhanced_mode);
      dnsModeEl.disabled = locked;
    }

    const unifiedDelayEl = $('vpn-unified-delay');
    if (unifiedDelayEl) {
      unifiedDelayEl.checked = draft.unified_delay !== false;
      unifiedDelayEl.disabled = locked;
    }

    const tcpConcEl = $('vpn-tcp-concurrent');
    if (tcpConcEl) {
      tcpConcEl.checked = draft.tcp_concurrent !== false;
      tcpConcEl.disabled = locked;
    }

    const logLevelEl = $('vpn-log-level');
    if (logLevelEl) {
      logLevelEl.value = normalizeLogLevel(draft.log_level);
      logLevelEl.disabled = locked;
    }

    const ipv6El = $('vpn-ipv6-policy');
    if (ipv6El) {
      ipv6El.value = normalizeIpv6Policy(draft.ipv6_policy || 'prefer_ipv4');
      ipv6El.disabled = locked;
    }

    const sysEl = $('vpn-system-proxy');
    if (sysEl) {
      sysEl.checked = isSysProxy;
      sysEl.disabled = quickLocked;
    }
    const sysQuickEl = $('vpn-system-proxy-quick');
    if (sysQuickEl) {
      sysQuickEl.checked = isSysProxy;
      sysQuickEl.disabled = quickLocked;
    }

    const lanEl = $('vpn-allow-lan');
    if (lanEl) {
      lanEl.checked = Boolean(draft.allow_lan);
      lanEl.disabled = quickLocked;
    }
    const lanQuickEl = $('vpn-allow-lan-quick');
    if (lanQuickEl) {
      lanQuickEl.checked = Boolean(draft.allow_lan);
      lanQuickEl.disabled = quickLocked;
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

    const settingsCoreVal = $('vpn-settings-core-val');
    if (settingsCoreVal) {
      const verboseLabel = formatCoreEngineLabel(st.localStatus, { verbose: true });
      settingsCoreVal.textContent = verboseLabel;
      settingsCoreVal.title = verboseLabel;
    }
    const syncCoreBtn = $('vpn-btn-sync-core');
    if (syncCoreBtn) {
      syncCoreBtn.disabled = st.syncingCore || st.updatingGeo || st.flushingFakeIp || st.restartingCore || locked;
      syncCoreBtn.textContent = st.syncingCore
        ? t('vpn.settings.syncingCore', null, 'Updating Core…')
        : t('vpn.settings.syncCore', null, 'Check / Update Core');
    }
    const updateGeoBtn = $('vpn-btn-update-geo');
    if (updateGeoBtn) {
      updateGeoBtn.disabled = st.updatingGeo || st.syncingCore || st.flushingFakeIp || st.restartingCore || locked;
      updateGeoBtn.textContent = st.updatingGeo
        ? t('vpn.settings.updatingGeo', null, 'Updating GeoData…')
        : t('vpn.settings.updateGeo', null, 'Update GeoData');
    }
    const flushFakeIpBtn = $('vpn-btn-flush-fakeip');
    if (flushFakeIpBtn) {
      flushFakeIpBtn.disabled = st.flushingFakeIp || st.restartingCore || st.syncingCore || st.updatingGeo || locked;
      flushFakeIpBtn.textContent = st.flushingFakeIp
        ? t('vpn.settings.flushingFakeIp', null, 'Flushing…')
        : t('vpn.settings.flushFakeIp', null, 'Flush Fake-IP Cache');
    }
    const restartCoreBtn = $('vpn-btn-restart-core');
    if (restartCoreBtn) {
      restartCoreBtn.disabled = st.restartingCore || st.flushingFakeIp || st.syncingCore || st.updatingGeo || locked;
      restartCoreBtn.textContent = st.restartingCore
        ? t('vpn.settings.restartingCore', null, 'Restarting…')
        : t('vpn.settings.restartCore', null, 'Restart Core');
    }
    const tlsFallbackSettingEl = $('vpn-settings-tls-fallback');
    if (tlsFallbackSettingEl) {
      const normPreset = normalizeTemplatePreset(draft.template_preset);
      const tlsActive = normPreset !== NONE_TEMPLATE_PRESET || Boolean(st.localStatus && st.localStatus.tls_fallback_enabled);
      tlsFallbackSettingEl.className = 'chip vpn-compact-chip ' + (tlsActive ? 'chip-ok' : 'chip-muted');
      tlsFallbackSettingEl.textContent = t('vpn.home.tlsFallbackPill', null, 'TLS · 🐟 漏网之鱼');
    }
    const delayUrlEl = $('vpn-delay-test-url');
    if (delayUrlEl) {
      const activeEl = typeof document !== 'undefined' ? document.activeElement : null;
      if (activeEl !== delayUrlEl) {
        delayUrlEl.value = normalizeLatencyTestUrl(draft.latency_test_url);
      }
      delayUrlEl.disabled = locked;
    }
    const delayTimeoutEl = $('vpn-delay-timeout-ms');
    if (delayTimeoutEl) {
      const activeEl = typeof document !== 'undefined' ? document.activeElement : null;
      if (activeEl !== delayTimeoutEl) {
        delayTimeoutEl.value = String(resolveLatencyTestConfig().timeoutMs);
      }
      delayTimeoutEl.disabled = locked;
    }
  }

  function normalizeExitScopeIds(raw) {
    if (!Array.isArray(raw)) return [];
    const out = [];
    for (const item of raw) {
      const s = String(item == null ? '' : item).trim();
      if (s && !out.includes(s)) out.push(s);
    }
    return out;
  }

  function sameExitScopeSet(a, b) {
    if (a.length !== b.length) return false;
    const setB = new Set(b);
    for (const id of a) {
      if (!setB.has(id)) return false;
    }
    return true;
  }

  function shortExitScopeId(id) {
    const s = String(id == null ? '' : id).trim();
    return s.length > 10 ? s.slice(0, 8) + '…' : s;
  }

  function renderDeviceExitScopes() {
    const card = $('vpn-device-scopes-card');
    const list = $('vpn-device-scopes-list');
    const countEl = $('vpn-device-scopes-count');
    if (!card || !list) return;

    const gateways = Array.isArray(st.topology && st.topology.manageable_gateways)
      ? st.topology.manageable_gateways
      : [];
    if (!gateways.length) {
      card.hidden = true;
      list.replaceChildren();
      if (countEl) countEl.textContent = '0';
      return;
    }

    card.hidden = false;
    if (countEl) countEl.textContent = String(gateways.length);

    const activeAgentIds = new Set(gateways.map((g) => g && g.agent_id).filter(Boolean));
    for (const key of Object.keys(st.deviceScopeDrafts)) {
      if (!activeAgentIds.has(key) && !st.deviceScopeSaving[key]) {
        delete st.deviceScopeDrafts[key];
      }
    }
    for (const key of Object.keys(st.deviceScopeExpanded)) {
      if (!activeAgentIds.has(key)) {
        delete st.deviceScopeExpanded[key];
      }
    }

    const exits = Array.isArray(st.topology && st.topology.exits) ? st.topology.exits : [];
    list.replaceChildren();

    for (const gw of gateways) {
      if (!gw || !gw.agent_id) continue;
      const agentId = gw.agent_id;
      const serverAllowed = normalizeExitScopeIds(gw.allowed_exit_node_ids);
      const prevDraft = st.deviceScopeDrafts[agentId];
      if (!prevDraft || (!prevDraft.dirty && !st.deviceScopeSaving[agentId])) {
        st.deviceScopeDrafts[agentId] = {
          allowed_exit_node_ids: serverAllowed.slice(),
          dirty: false,
          editRev: prevDraft ? (prevDraft.editRev || 0) : 0,
        };
      }
      const draft = st.deviceScopeDrafts[agentId];
      const isExpanded = Boolean(st.deviceScopeExpanded[agentId]);
      const isSaving = Boolean(st.deviceScopeSaving[agentId]);

      const item = document.createElement('div');
      item.className = 'vpn-device-scope-item';
      item.dataset.vpnDeviceScopeId = agentId;

      const row = document.createElement('div');
      row.className = 'vpn-device-scope-row';

      const meta = document.createElement('div');
      meta.className = 'vpn-device-scope-meta';

      const dot = document.createElement('span');
      dot.className = 'dot ' + (gw.online ? 'dot-on' : 'dot-off');
      dot.setAttribute('aria-hidden', 'true');
      meta.appendChild(dot);

      const nameEl = document.createElement('span');
      nameEl.className = 'vpn-device-scope-name';
      nameEl.textContent = gw.name || agentId;
      meta.appendChild(nameEl);

      const scopeIds = draft.allowed_exit_node_ids;
      const pill = document.createElement('span');
      pill.className =
        'chip ' + (scopeIds.length === 0 ? 'chip-muted' : 'chip-ok') + ' vpn-device-scope-pill';
      pill.dataset.vpnDeviceScopePill = agentId;
      pill.textContent =
        scopeIds.length === 0
          ? t('vpn.deviceScopes.allExits', null, 'All Exits (Inherit)')
          : t('vpn.deviceScopes.nExits', { count: scopeIds.length }, scopeIds.length + ' Exits');
      meta.appendChild(pill);

      if (draft.dirty) {
        const unsaved = document.createElement('span');
        unsaved.className = 'chip chip-warn vpn-device-scope-dirty';
        unsaved.textContent = t('vpn.deviceScopes.unsaved', null, 'Unsaved');
        meta.appendChild(unsaved);
      }

      const actions = document.createElement('div');
      actions.className = 'vpn-device-scope-actions';
      const toggleBtn = document.createElement('button');
      toggleBtn.type = 'button';
      toggleBtn.className = 'secondary sm vpn-device-scope-toggle';
      toggleBtn.dataset.vpnDeviceToggle = agentId;
      toggleBtn.setAttribute('aria-expanded', isExpanded ? 'true' : 'false');
      toggleBtn.textContent = isExpanded
        ? t('vpn.deviceScopes.collapse', null, 'Collapse')
        : t('vpn.deviceScopes.edit', null, 'Edit');
      toggleBtn.addEventListener('click', () => {
        st.deviceScopeExpanded[agentId] = !st.deviceScopeExpanded[agentId];
        renderDeviceExitScopes();
      });
      actions.appendChild(toggleBtn);

      row.append(meta, actions);
      item.appendChild(row);

      if (isExpanded) {
        const editor = document.createElement('div');
        editor.className = 'vpn-device-scope-editor';
        editor.dataset.vpnDeviceEditor = agentId;

        const hint = document.createElement('p');
        hint.className = 'vpn-setting-desc vpn-device-scope-hint';
        hint.textContent = t(
          'vpn.deviceScopes.hint',
          null,
          'Select specific exit nodes below, or leave none selected to inherit all exits authorized for your account.',
        );
        editor.appendChild(hint);

        const grantExitIds = normalizeExitScopeIds(gw.grant_exit_node_ids);
        const grantExitSet = grantExitIds.length > 0 ? new Set(grantExitIds) : null;
        const selectableExits = grantExitSet
          ? exits.filter((ex) => ex && ex.node_id && grantExitSet.has(ex.node_id))
          : exits.filter((ex) => ex && ex.node_id);
        const selectableExitIdSet = new Set(selectableExits.map((ex) => ex.node_id));
        const staleDraftIds = draft.allowed_exit_node_ids.filter((id) => !selectableExitIdSet.has(id));

        const chipsWrap = document.createElement('div');
        chipsWrap.className = 'vpn-device-scope-chips';
        if (!selectableExits.length && !staleDraftIds.length) {
          const emptyEx = document.createElement('span');
          emptyEx.className = 'vpn-setting-desc';
          emptyEx.textContent = t('vpn.deviceScopes.noExits', null, 'No authorized exit nodes available.');
          chipsWrap.appendChild(emptyEx);
        } else {
          for (const ex of selectableExits) {
            const selected = draft.allowed_exit_node_ids.includes(ex.node_id);
            const chipBtn = document.createElement('button');
            chipBtn.type = 'button';
            chipBtn.className = 'vpn-exit-chip' + (selected ? ' is-selected' : '');
            chipBtn.dataset.vpnDeviceChipAgent = agentId;
            chipBtn.dataset.vpnExitId = ex.node_id;
            chipBtn.setAttribute('aria-pressed', selected ? 'true' : 'false');
            chipBtn.disabled = isSaving;

            const exDot = document.createElement('span');
            exDot.className = 'dot ' + (ex.online ? 'dot-on' : 'dot-off');
            exDot.setAttribute('aria-hidden', 'true');
            chipBtn.appendChild(exDot);

            const exName = document.createElement('span');
            exName.className = 'vpn-exit-chip-name';
            exName.textContent = ex.name || ex.node_id;
            chipBtn.appendChild(exName);

            const regText =
              (ex.region_label && String(ex.region_label).trim()) ||
              (ex.region ? regionLabelForCode(ex.region, ex.region_label) : '');
            if (regText) {
              const exReg = document.createElement('span');
              exReg.className = 'vpn-exit-chip-region';
              exReg.textContent = regText;
              chipBtn.appendChild(exReg);
            }

            chipBtn.addEventListener('click', () => {
              if (st.deviceScopeSaving[agentId]) return;
              const cur = st.deviceScopeDrafts[agentId];
              if (!cur) return;
              const has = cur.allowed_exit_node_ids.includes(ex.node_id);
              if (has) {
                cur.allowed_exit_node_ids = cur.allowed_exit_node_ids.filter((id) => id !== ex.node_id);
              } else {
                cur.allowed_exit_node_ids = cur.allowed_exit_node_ids.concat(ex.node_id);
              }
              cur.dirty = !sameExitScopeSet(cur.allowed_exit_node_ids, serverAllowed);
              cur.editRev = (cur.editRev || 0) + 1;
              syncVpnDraftLease();
              renderDeviceExitScopes();
            });
            chipsWrap.appendChild(chipBtn);
          }

          for (const staleId of staleDraftIds) {
            const shortStale = shortExitScopeId(staleId);
            const chipBtn = document.createElement('button');
            chipBtn.type = 'button';
            chipBtn.className = 'vpn-exit-chip is-selected is-stale';
            chipBtn.dataset.vpnDeviceChipAgent = agentId;
            chipBtn.dataset.vpnExitId = staleId;
            chipBtn.dataset.vpnExitStale = '1';
            chipBtn.setAttribute('aria-pressed', 'true');
            chipBtn.title = t(
              'vpn.deviceScopes.unavailableTip',
              { id: staleId },
              'Click to remove unavailable exit node (' + staleId + ')',
            );
            chipBtn.disabled = isSaving;

            const exDot = document.createElement('span');
            exDot.className = 'dot dot-off';
            exDot.setAttribute('aria-hidden', 'true');
            chipBtn.appendChild(exDot);

            const exName = document.createElement('span');
            exName.className = 'vpn-exit-chip-name';
            exName.textContent = t(
              'vpn.deviceScopes.unavailable',
              { id: shortStale },
              'Unavailable (' + shortStale + ')',
            );
            chipBtn.appendChild(exName);

            const rmMark = document.createElement('span');
            rmMark.className = 'vpn-exit-chip-remove';
            rmMark.setAttribute('aria-hidden', 'true');
            rmMark.textContent = '×';
            chipBtn.appendChild(rmMark);

            chipBtn.addEventListener('click', () => {
              if (st.deviceScopeSaving[agentId]) return;
              const cur = st.deviceScopeDrafts[agentId];
              if (!cur) return;
              cur.allowed_exit_node_ids = cur.allowed_exit_node_ids.filter((id) => id !== staleId);
              cur.dirty = !sameExitScopeSet(cur.allowed_exit_node_ids, serverAllowed);
              cur.editRev = (cur.editRev || 0) + 1;
              syncVpnDraftLease();
              renderDeviceExitScopes();
            });
            chipsWrap.appendChild(chipBtn);
          }
        }
        editor.appendChild(chipsWrap);

        const foot = document.createElement('div');
        foot.className = 'vpn-device-scope-foot';

        const inheritBtn = document.createElement('button');
        inheritBtn.type = 'button';
        inheritBtn.className = 'secondary sm';
        inheritBtn.dataset.vpnDeviceInherit = agentId;
        inheritBtn.disabled = isSaving;
        inheritBtn.textContent = t('vpn.deviceScopes.inheritAll', null, 'Inherit All (Default)');
        inheritBtn.addEventListener('click', () => {
          void saveDeviceExitScope(agentId, []);
        });

        const saveBtn = document.createElement('button');
        saveBtn.type = 'button';
        saveBtn.className = 'primary sm';
        saveBtn.dataset.vpnDeviceSave = agentId;
        saveBtn.disabled = isSaving;
        saveBtn.textContent = isSaving
          ? t('vpn.deviceScopes.saving', null, 'Saving…')
          : t('vpn.deviceScopes.savePush', null, 'Save & Push');
        saveBtn.addEventListener('click', () => {
          const cur = st.deviceScopeDrafts[agentId];
          const ids = cur ? cur.allowed_exit_node_ids.slice() : serverAllowed.slice();
          void saveDeviceExitScope(agentId, ids);
        });

        foot.append(inheritBtn, saveBtn);
        editor.appendChild(foot);
        item.appendChild(editor);
      }

      list.appendChild(item);
    }
  }

  function resolveLatencyTestConfig() {
    const draft = drafts.get('local');
    const rawUrl = draft && typeof draft.latency_test_url === 'string' ? draft.latency_test_url.trim() : '';
    const url = normalizeLatencyTestUrl(rawUrl);
    const rawTimeout = draft && draft.latency_timeout_ms != null ? Number(draft.latency_timeout_ms) : NaN;
    const timeoutMs = Number.isFinite(rawTimeout) && rawTimeout >= 500 && rawTimeout <= 60000
      ? Math.round(rawTimeout)
      : DEFAULT_DELAY_TIMEOUT_MS;
    return { url, timeoutMs };
  }

  function clearAllProbeTimers() {
    for (const handle of [...st.probeTimers]) {
      st.probeTimers.delete(handle);
      if (handle && handle.id != null) clearTimeout(handle.id);
      if (handle && typeof handle.cancel === 'function') handle.cancel();
    }
  }

  function isProbeSessionValid(epoch, probeSession) {
    return isSessionStillValid(epoch) && st.probeSessionSeq === probeSession;
  }

  function sleepProbeTimer(ms, epoch, probeSession) {
    if (!isProbeSessionValid(epoch, probeSession)) return Promise.resolve(false);
    if (ms <= 0) return Promise.resolve(true);
    return new Promise((resolve) => {
      let settled = false;
      const handle = {
        id: null,
        cancel() {
          if (settled) return;
          settled = true;
          resolve(false);
        },
      };
      handle.id = setTimeout(() => {
        if (settled) return;
        settled = true;
        st.probeTimers.delete(handle);
        resolve(isProbeSessionValid(epoch, probeSession));
      }, ms);
      st.probeTimers.add(handle);
    });
  }

  function invokeProbeWithTimeout(payload, timeoutMs, epoch, probeSession) {
    let settled = false;
    let handle = null;
    const timeoutPromise = new Promise((resolve) => {
      handle = {
        id: null,
        cancel() {
          if (settled) return;
          settled = true;
          resolve(null);
        },
      };
      handle.id = setTimeout(() => {
        if (settled) return;
        settled = true;
        st.probeTimers.delete(handle);
        resolve(
          payload && payload.proxy
            ? [{ target: payload.proxy, ok: false, rtt_ms: null, error: 'timeout' }]
            : [],
        );
      }, timeoutMs);
      st.probeTimers.add(handle);
    });

    const cleanup = () => {
      if (handle) {
        st.probeTimers.delete(handle);
        if (handle.id != null) clearTimeout(handle.id);
        handle = null;
      }
    };

    const callPromise = Promise.resolve()
      .then(() => invoke('cmd_vpn_probe', payload))
      .then((res) => {
        if (!settled) {
          settled = true;
          cleanup();
        }
        return isProbeSessionValid(epoch, probeSession) ? res : null;
      })
      .catch((err) => {
        if (!settled) {
          settled = true;
          cleanup();
        }
        throw err;
      });

    return Promise.race([callPromise, timeoutPromise]).finally(cleanup);
  }

  function extractStatusRttMap() {
    const map = Object.create(null);
    const localMap = extractLocalMemberLatencies(st.localStatus);
    for (const [k, v] of Object.entries(localMap)) map[k] = v;
    const paths = (st.localStatus && Array.isArray(st.localStatus.active_paths)) ? st.localStatus.active_paths : [];
    for (const p of paths) {
      if (p && typeof p.rtt_ms === 'number' && Number.isFinite(p.rtt_ms) && p.target) {
        map[p.target] = p.rtt_ms;
        map['📍 ' + p.target] = p.rtt_ms;
      }
    }
    return map;
  }

  function getCachedDelayEntry(name, nowMs) {
    if (!name || isPresetProxyName(name)) return null;
    const now = typeof nowMs === 'number' ? nowMs : Date.now();
    const variants = normalizeDelayKeyVariants(name);
    for (const k of variants) {
      if (!Object.prototype.hasOwnProperty.call(st.delayMap, k)) continue;
      const val = st.delayMap[k];
      if (val === DELAY_TESTING) {
        return { delay: DELAY_TESTING, updatedAt: st.delayUpdatedAt[k] || now };
      }
      const ts = st.delayUpdatedAt[k] || 0;
      if (ts > 0 && now - ts > DELAY_CACHE_TTL_MS) {
        delete st.delayMap[k];
        delete st.delayUpdatedAt[k];
        continue;
      }
      return { delay: val, updatedAt: ts };
    }
    return null;
  }

  function getEffectiveDelayForMember(memberName, statusRttMap, timeoutMs, nowMs) {
    if (!memberName || isPresetProxyName(memberName)) return DELAY_UNTESTED;
    const now = typeof nowMs === 'number' ? nowMs : Date.now();
    const cached = getCachedDelayEntry(memberName, now);
    if (cached && cached.delay === DELAY_TESTING) {
      return DELAY_TESTING;
    }
    const sMap = statusRttMap || extractStatusRttMap();
    const hasStatusRtt = typeof sMap[memberName] === 'number' && Number.isFinite(sMap[memberName]);
    if (cached) {
      if (hasStatusRtt && st.statusUpdatedAt > cached.updatedAt) {
        return sMap[memberName];
      }
      return cached.delay;
    }
    if (hasStatusRtt) {
      return sMap[memberName];
    }
    return DELAY_UNTESTED;
  }

  function buildEffectiveDelayMap(timeoutMs) {
    const now = Date.now();
    const tMs = typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0
      ? timeoutMs
      : resolveLatencyTestConfig().timeoutMs;
    const statusRttMap = extractStatusRttMap();
    const out = Object.create(null);

    for (const [k, v] of Object.entries(statusRttMap)) {
      if (!isPresetProxyName(k)) out[k] = v;
    }

    for (const k of Object.keys(st.delayMap)) {
      if (isPresetProxyName(k)) continue;
      const val = st.delayMap[k];
      if (val === DELAY_TESTING) {
        out[k] = DELAY_TESTING;
        continue;
      }
      const ts = st.delayUpdatedAt[k] || 0;
      if (ts > 0 && now - ts > DELAY_CACHE_TTL_MS) {
        delete st.delayMap[k];
        delete st.delayUpdatedAt[k];
        continue;
      }
      const hasStatus = typeof statusRttMap[k] === 'number' && Number.isFinite(statusRttMap[k]);
      if (!hasStatus || ts >= st.statusUpdatedAt) {
        out[k] = val;
      }
    }

    // Legacy compatibility if probes were populated externally without delayMap.
    for (const item of st.probes || []) {
      if (!item) continue;
      const nm = item.target || item.target_id;
      if (!nm || isPresetProxyName(nm)) continue;
      const d = probeItemToDelay(item, tMs);
      for (const v of normalizeDelayKeyVariants(nm)) {
        if (out[v] === DELAY_TESTING) continue;
        if (Object.prototype.hasOwnProperty.call(st.delayMap, v)) continue;
        const hasStatus = typeof statusRttMap[v] === 'number' && Number.isFinite(statusRttMap[v]);
        if (!hasStatus || st.probeUpdatedAt >= st.statusUpdatedAt) {
          out[v] = d;
        }
      }
    }

    return out;
  }

  function buildFailedProbeSet(latMap, existingDelayMap, existingTimeoutMs) {
    const failed = new Set();
    const timeoutMs = typeof existingTimeoutMs === 'number' && existingTimeoutMs > 0
      ? existingTimeoutMs
      : resolveLatencyTestConfig().timeoutMs;
    const delayMap = existingDelayMap || buildEffectiveDelayMap(timeoutMs);
    for (const [k, d] of Object.entries(delayMap)) {
      const state = classifyDelay(d, timeoutMs);
      if (state !== 'timeout' && state !== 'error') continue;
      if (latMap && typeof latMap[k] === 'number') continue;
      for (const v of normalizeDelayKeyVariants(k)) failed.add(v);
    }
    return failed;
  }

  function buildLatencyMap(existingDelayMap, existingTimeoutMs) {
    const timeoutMs = typeof existingTimeoutMs === 'number' && existingTimeoutMs > 0
      ? existingTimeoutMs
      : resolveLatencyTestConfig().timeoutMs;
    const delayMap = existingDelayMap || buildEffectiveDelayMap(timeoutMs);
    const map = Object.create(null);
    for (const [k, d] of Object.entries(delayMap)) {
      if (classifyDelay(d, timeoutMs) === 'measured') {
        map[k] = d;
      }
    }
    return map;
  }

  function applyDelayToPillEl(pillEl, delay, timeoutMs) {
    if (!pillEl) return;
    const state = classifyDelay(delay, timeoutMs);
    const tier = rttTierClass(delay, timeoutMs);
    const nextClass =
      'clash-rtt clash-rtt-pill ' +
      tier +
      (state === 'testing' ? ' is-testing' : '') +
      (state === 'untested' ? ' is-untested' : '');
    if (pillEl.className !== nextClass) pillEl.className = nextClass;
    pillEl.dataset.delayState = state;
    if (state === 'testing') {
      pillEl.setAttribute('aria-busy', 'true');
      pillEl.setAttribute('aria-label', t('vpn.groups.testingDelay', null, 'Testing…'));
      if (pillEl.children && pillEl.children.length === 1 && pillEl.children[0].className === 'clash-rtt-spinner') {
        return;
      }
      pillEl.textContent = '';
      const spinner = document.createElement('span');
      spinner.className = 'clash-rtt-spinner';
      spinner.setAttribute('aria-hidden', 'true');
      pillEl.replaceChildren(spinner);
    } else if (state === 'untested') {
      pillEl.setAttribute('aria-busy', 'false');
      pillEl.setAttribute('aria-label', t('vpn.groups.pingNode', null, 'Click to test latency'));
      pillEl.textContent = '';
      const dash = document.createElement('span');
      dash.className = 'clash-rtt-dash';
      dash.textContent = '—';
      const chk = document.createElement('span');
      chk.className = 'clash-rtt-check';
      chk.textContent = t('vpn.groups.checkDelay', null, 'Check');
      pillEl.replaceChildren(dash, chk);
    } else {
      pillEl.setAttribute('aria-busy', 'false');
      const txt = formatRttMs(delay, timeoutMs);
      pillEl.setAttribute('aria-label', txt);
      if (pillEl.children && pillEl.children.length > 0) {
        pillEl.replaceChildren();
      }
      if (pillEl.textContent !== txt) pillEl.textContent = txt;
    }
  }

  function applyDelayToHeaderRttEl(rttEl, delay, timeoutMs) {
    if (!rttEl) return;
    const state = classifyDelay(delay, timeoutMs);
    rttEl.dataset.delayState = state;
    if (state === 'untested') {
      rttEl.hidden = true;
      rttEl.replaceChildren();
      rttEl.textContent = '';
      return;
    }
    rttEl.hidden = false;
    if (state === 'testing') {
      rttEl.className = 'clash-rtt clash-rtt-none is-testing';
      rttEl.textContent = '';
      const spinner = document.createElement('span');
      spinner.className = 'clash-rtt-spinner';
      spinner.setAttribute('aria-hidden', 'true');
      rttEl.replaceChildren(spinner);
      return;
    }
    rttEl.className = 'clash-rtt ' + rttTierClass(delay, timeoutMs);
    rttEl.replaceChildren();
    rttEl.textContent = formatRttMs(delay, timeoutMs);
  }

  function dotTierClass(delay, timeoutMs, opts) {
    if (opts && (opts.hardExhausted || opts.isOffline)) return 'clash-dot-bad';
    if (opts && opts.isPreset) return 'clash-dot-none';
    const state = classifyDelay(delay, timeoutMs);
    if (state === 'testing') return 'clash-dot-testing';
    if (state === 'untested') return 'clash-dot-none';
    if (state === 'timeout' || state === 'error') return 'clash-dot-bad';
    if (delay < 250) return 'clash-dot-good';
    if (delay < 400) return 'clash-dot-mid';
    return 'clash-dot-warn';
  }

  function applyDelayToDotEl(dotEl, memberName, delay, timeoutMs, opts) {
    if (!dotEl) return;
    const isSelected = Boolean(opts && opts.isSelected);
    const hardExhausted = Boolean(opts && opts.hardExhausted);
    const isOffline = Boolean(opts && opts.isOffline);
    const isPreset = Boolean(opts && opts.isPreset);
    const tier = dotTierClass(delay, timeoutMs, { hardExhausted, isOffline, isPreset });
    const nextCls = 'clash-status-dot ' + tier + (isSelected ? ' is-selected' : '');
    if (dotEl.className !== nextCls) dotEl.className = nextCls;
    const state = isPreset ? 'preset' : (hardExhausted ? 'quota_full' : classifyDelay(delay, timeoutMs));
    dotEl.dataset.delayState = state;
    const labelSuffix = hardExhausted
      ? t('vpn.groups.quotaFull', null, 'Quota full')
      : isOffline
        ? t('vpn.groups.nodeOffline', null, 'Offline')
        : isPreset
          ? memberName
          : formatRttMs(delay, timeoutMs);
    const nextTitle = isPreset ? memberName : (memberName + ' · ' + labelSuffix);
    if (dotEl.title !== nextTitle) dotEl.title = nextTitle;
  }

  function applyDelayToActiveDotEl(dotEl, delay, timeoutMs, opts) {
    if (!dotEl) return;
    const hardExhausted = Boolean(opts && opts.hardExhausted);
    const isOffline = Boolean(opts && opts.isOffline);
    const isPreset = Boolean(opts && opts.isPreset);
    const tier = dotTierClass(delay, timeoutMs, { hardExhausted, isOffline, isPreset });
    dotEl.className = 'clash-group-active-dot ' + tier;
  }

  function resolveGroupHeaderDelayFromMap(selectedOpt, leafOpt, delayMap, timeoutMs) {
    if (leafOpt && leafOpt !== selectedOpt && !isPresetProxyName(leafOpt) && Object.prototype.hasOwnProperty.call(delayMap, leafOpt)) {
      const ld = delayMap[leafOpt];
      if (classifyDelay(ld, timeoutMs) !== 'untested') return ld;
    }
    if (selectedOpt && !isPresetProxyName(selectedOpt) && Object.prototype.hasOwnProperty.call(delayMap, selectedOpt)) {
      return delayMap[selectedOpt];
    }
    return DELAY_UNTESTED;
  }

  function resolveGroupHeaderLiveDelay(selectedOpt, leafOpt, statusRttMap, timeoutMs, now) {
    if (leafOpt && leafOpt !== selectedOpt && !isPresetProxyName(leafOpt)) {
      const ld = getEffectiveDelayForMember(leafOpt, statusRttMap, timeoutMs, now);
      if (classifyDelay(ld, timeoutMs) !== 'untested') return ld;
    }
    if (selectedOpt && !isPresetProxyName(selectedOpt)) {
      return getEffectiveDelayForMember(selectedOpt, statusRttMap, timeoutMs, now);
    }
    return DELAY_UNTESTED;
  }

  function registerNodeDot(opt, entry) {
    for (const k of normalizeDelayKeyVariants(opt)) {
      let set = st.nodeDotRegistry.get(k);
      if (!set) {
        set = new Set();
        st.nodeDotRegistry.set(k, set);
      }
      set.add(entry);
    }
  }

  function flushPendingDelayDom(flushOpts) {
    if (!st.pendingDelayFlushKeys.size) return;
    const onlyGroup = flushOpts && typeof flushOpts.onlyGroup === 'string' && flushOpts.onlyGroup ? flushOpts.onlyGroup : null;
    const keys = [...st.pendingDelayFlushKeys];
    st.pendingDelayFlushKeys.clear();
    if (st.tab === 'home') {
      const nodeSel = $('vpn-home-quick-node');
      if (nodeSel && nodeSel.children && nodeSel.children.length) {
        const { timeoutMs } = resolveLatencyTestConfig();
        const statusRttMap = extractStatusRttMap();
        const now = Date.now();
        for (const optEl of nodeSel.children) {
          if (!optEl || !optEl.value || isPresetProxyName(optEl.value)) continue;
          const d = getEffectiveDelayForMember(optEl.value, statusRttMap, timeoutMs, now);
          const dState = classifyDelay(d, timeoutMs);
          if (dState === 'measured') {
            optEl.textContent = optEl.value + ' · ' + formatRttMs(d, timeoutMs);
          } else if (dState === 'testing') {
            optEl.textContent = optEl.value + ' · …';
          } else if (dState === 'timeout' || dState === 'error') {
            optEl.textContent = optEl.value + ' · ' + formatRttMs(d, timeoutMs);
          } else {
            optEl.textContent = optEl.value;
          }
        }
      }
      return;
    }
    if (st.tab !== 'proxies') return;
    const { timeoutMs } = resolveLatencyTestConfig();
    const statusRttMap = extractStatusRttMap();
    const now = Date.now();
    const updatedPills = new Set();
    const updatedDots = new Set();
    if (!st._lastGroupsDelaySnapshot || typeof st._lastGroupsDelaySnapshot !== 'object') {
      st._lastGroupsDelaySnapshot = Object.create(null);
    }
    const recordRenderedDelay = (optName, delay) => {
      if (!optName || isPresetProxyName(optName)) return;
      for (const v of normalizeDelayKeyVariants(optName)) {
        if (delay === DELAY_UNTESTED) {
          delete st._lastGroupsDelaySnapshot[v];
        } else {
          st._lastGroupsDelaySnapshot[v] = delay;
        }
      }
    };

    const testingLabel = t('vpn.groups.testingDelay', null, 'Testing…');
    const pingLabel = t('vpn.groups.pingNode', null, 'Click to test latency');
    const checkLabel = t('vpn.groups.checkDelay', null, 'Check');
    const quotaFullLabel = t('vpn.groups.quotaFull', null, 'Quota full');
    const offlineLabel = t('vpn.groups.nodeOffline', null, 'Offline');

    const optRenderCache = new Map();
    const resolveOptRenderMeta = (optName) => {
      if (optRenderCache.has(optName)) return optRenderCache.get(optName);
      const delay = getEffectiveDelayForMember(optName, statusRttMap, timeoutMs, now);
      recordRenderedDelay(optName, delay);
      const state = classifyDelay(delay, timeoutMs);
      const tier = rttTierClass(delay, timeoutMs);
      const pillClass =
        'clash-rtt clash-rtt-pill ' +
        tier +
        (state === 'testing' ? ' is-testing' : '') +
        (state === 'untested' ? ' is-untested' : '');
      const formatted = state === 'testing' || state === 'untested' ? '' : formatRttMs(delay, timeoutMs);
      const dotTier = dotTierClass(delay, timeoutMs, { hardExhausted: false, isOffline: false, isPreset: false });
      const meta = { delay, state, tier, pillClass, formatted, dotTier };
      optRenderCache.set(optName, meta);
      return meta;
    };

    const seenCanonical = new Set();
    for (const key of keys) {
      const ck = canonicalDelayKey(key);
      if (ck && seenCanonical.has(ck)) continue;
      if (ck) seenCanonical.add(ck);
      const entries = st.nodePillRegistry.get(key);
      if (entries) {
        for (const entry of entries) {
          if (!entry || !entry.pillEl || updatedPills.has(entry.pillEl)) continue;
          if (onlyGroup && entry.groupName !== onlyGroup) continue;
          updatedPills.add(entry.pillEl);
          const pillEl = entry.pillEl;
          const m = resolveOptRenderMeta(entry.opt);
          if (pillEl.className !== m.pillClass) pillEl.className = m.pillClass;
          if (pillEl.dataset.delayState !== m.state) pillEl.dataset.delayState = m.state;
          if (m.state === 'testing') {
            if (pillEl.getAttribute('aria-busy') !== 'true') pillEl.setAttribute('aria-busy', 'true');
            if (pillEl.getAttribute('aria-label') !== testingLabel) pillEl.setAttribute('aria-label', testingLabel);
            if (!(pillEl.children && pillEl.children.length === 1 && pillEl.children[0].className === 'clash-rtt-spinner')) {
              pillEl.textContent = '';
              if (!entry.spinnerEl) {
                const spinner = document.createElement('span');
                spinner.className = 'clash-rtt-spinner';
                spinner.setAttribute('aria-hidden', 'true');
                entry.spinnerEl = spinner;
              }
              pillEl.replaceChildren(entry.spinnerEl);
            }
          } else if (m.state === 'untested') {
            if (pillEl.getAttribute('aria-busy') !== 'false') pillEl.setAttribute('aria-busy', 'false');
            if (pillEl.getAttribute('aria-label') !== pingLabel) pillEl.setAttribute('aria-label', pingLabel);
            pillEl.textContent = '';
            const dash = document.createElement('span');
            dash.className = 'clash-rtt-dash';
            dash.textContent = '—';
            const chk = document.createElement('span');
            chk.className = 'clash-rtt-check';
            chk.textContent = checkLabel;
            pillEl.replaceChildren(dash, chk);
          } else {
            if (pillEl.getAttribute('aria-busy') !== 'false') pillEl.setAttribute('aria-busy', 'false');
            if (pillEl.getAttribute('aria-label') !== m.formatted) pillEl.setAttribute('aria-label', m.formatted);
            if (pillEl.children && pillEl.children.length > 0) pillEl.replaceChildren();
            if (pillEl.textContent !== m.formatted) pillEl.textContent = m.formatted;
          }
        }
      }
      const dotEntries = st.nodeDotRegistry.get(key);
      if (dotEntries) {
        for (const entry of dotEntries) {
          if (!entry || !entry.dotEl || updatedDots.has(entry.dotEl)) continue;
          if (onlyGroup && entry.groupName !== onlyGroup) continue;
          updatedDots.add(entry.dotEl);
          const dotEl = entry.dotEl;
          const m = resolveOptRenderMeta(entry.opt);
          const tier = entry.hardExhausted || entry.isOffline ? 'clash-dot-bad' : (entry.isPreset ? 'clash-dot-none' : m.dotTier);
          const nextCls = 'clash-status-dot ' + tier + (entry.isSelected ? ' is-selected' : '');
          if (dotEl.className !== nextCls) dotEl.className = nextCls;
          const nextState = entry.isPreset ? 'preset' : (entry.hardExhausted ? 'quota_full' : m.state);
          if (dotEl.dataset.delayState !== nextState) dotEl.dataset.delayState = nextState;
          const suffix = entry.hardExhausted ? quotaFullLabel : (entry.isOffline ? offlineLabel : (entry.isPreset ? entry.opt : m.formatted));
          const nextTitle = entry.isPreset ? entry.opt : (entry.opt + ' · ' + suffix);
          if (dotEl.title !== nextTitle) dotEl.title = nextTitle;
        }
      }
    }

    const keySet = new Set(keys);
    for (const hdr of st.groupHeaderRttRegistry.values()) {
      if (!hdr || !hdr.selectedOpt) continue;
      const targets = [hdr.selectedOpt];
      if (hdr.leafOpt && hdr.leafOpt !== hdr.selectedOpt) targets.push(hdr.leafOpt);
      const matched = targets.some(
        (tName) => !isPresetProxyName(tName) && normalizeDelayKeyVariants(tName).some((v) => keySet.has(v)),
      );
      if (!matched) continue;
      const delay = resolveGroupHeaderLiveDelay(hdr.selectedOpt, hdr.leafOpt, statusRttMap, timeoutMs, now);
      if (hdr.rttEl && !hdr.hardExhausted && !isPresetProxyName(hdr.leafOpt || hdr.selectedOpt)) {
        applyDelayToHeaderRttEl(hdr.rttEl, delay, timeoutMs);
        recordRenderedDelay(hdr.leafOpt || hdr.selectedOpt, delay);
      }
      if (hdr.activeDotEl) {
        applyDelayToActiveDotEl(hdr.activeDotEl, delay, timeoutMs, {
          hardExhausted: hdr.hardExhausted,
          isOffline: hdr.isOffline,
          isPreset: hdr.isPreset,
        });
      }
    }
    if (proxiesEngine && (updatedPills.size > 0 || updatedDots.size > 0 || keys.length > 0)) {
      proxiesEngine.recordDelayPatch();
    }
  }

  function scheduleDelayDomFlush() {
    if (st.delayFlushScheduled) return;
    st.delayFlushScheduled = true;
    const run = () => {
      st.delayFlushScheduled = false;
      flushPendingDelayDom();
    };
    if (typeof queueMicrotask === 'function') {
      queueMicrotask(run);
    } else {
      Promise.resolve().then(run);
    }
  }

  function setNodeDelay(targetName, delay, nowMs, opts) {
    if (!targetName || isPresetProxyName(targetName)) return;
    const now = typeof nowMs === 'number' ? nowMs : Date.now();
    const variants = normalizeDelayKeyVariants(targetName);
    for (const k of variants) {
      st.delayMap[k] = delay;
      st.delayUpdatedAt[k] = now;
      st.pendingDelayFlushKeys.add(k);
    }
    if (opts && opts.immediate) {
      flushPendingDelayDom();
    } else if (!(opts && opts.deferred)) {
      scheduleDelayDomFlush();
    }
  }

  function registerNodePill(opt, entry) {
    for (const k of normalizeDelayKeyVariants(opt)) {
      let set = st.nodePillRegistry.get(k);
      if (!set) {
        set = new Set();
        st.nodePillRegistry.set(k, set);
      }
      set.add(entry);
    }
  }

  function updateProbeButtonsDom() {
    const locked = !isHydratedForSave() || isUnsupportedRuntime();
    const mainProbeBtn = $('vpn-btn-probe');
    if (mainProbeBtn) {
      mainProbeBtn.disabled = st.probingAll || locked;
      mainProbeBtn.textContent = st.probingAll
        ? t('vpn.btn.probing', null, 'Probing…')
        : t('vpn.btn.probeAll', null, '⚡ Test All');
    }
    const homeProbeBtn = $('vpn-btn-probe-home');
    if (homeProbeBtn) {
      homeProbeBtn.disabled = st.probingAll || locked;
      homeProbeBtn.textContent = st.probingAll
        ? t('vpn.btn.probing', null, 'Probing…')
        : t('vpn.home.quickProbeShort', null, '⚡ Test');
    }
    for (const [gName, btn] of st.groupProbeBtnRegistry.entries()) {
      if (!btn) continue;
      const busy = Boolean(st.probingGroups[gName] > 0);
      btn.disabled = busy || locked;
      btn.textContent = busy ? '…' : '⚡';
    }
  }

  function renderProbeResults() {
    const strip = $('vpn-probe-results');
    if (!strip) return;
    // Clash Verge Rev parity: every node card displays its live delay inline;
    // keep the legacy chip strip collapsed so the Proxies header stays clean.
    strip.hidden = true;
    strip.replaceChildren();
  }

  function kindBadgeLabel(kind) {
    if (kind === 'url_test') return 'URLTest';
    if (kind === 'fallback') return 'Fallback';
    if (kind === 'load_balance') return 'LoadBalance';
    return 'Selector';
  }

  function optionKindLabel(opt, regionNames, exitMeta, groupByName) {
    if (opt === 'DIRECT') return 'Direct';
    if (opt === 'REJECT' || opt === 'REJECT-DROP') return 'Reject';
    if (opt === GROUP_AUTO_SELECT) return 'URLTest';
    if (opt === GROUP_FAILOVER) return 'Fallback';
    if (opt === GROUP_LOAD_BALANCE) return 'LoadBalance';
    if (opt === GROUP_NODE_SELECT) return 'Selector';
    if (groupByName instanceof Map && groupByName.has(opt)) {
      return kindBadgeLabel(groupByName.get(opt).kind);
    }
    if (regionNames && regionNames.has(opt)) return 'URLTest';
    if (exitMeta && Array.isArray(exitMeta.endpoints) && exitMeta.endpoints.length > 0) {
      const pLbl = compactProtocolLabel(exitMeta.endpoints[0] && exitMeta.endpoints[0].protocol);
      if (pLbl) return pLbl;
    }
    if (opt.startsWith('📍 ')) return 'MHVF';
    return t('vpn.optKind.policy', null, 'Policy');
  }

  function isProfileRevisionConflictError(err) {
    if (R && typeof R.parseGuiError === 'function') {
      const parsed = R.parseGuiError(err);
      if (parsed && parsed.code === 'PROFILE_STALE') return true;
    }
    const msg = parseErr(err).toLowerCase();
    return msg.includes('409') || msg.includes('conflict') || msg.includes('revision') || msg.includes('profile_stale');
  }

  function collectConfirmedGroupSelections(baseProfileSelections, options) {
    const opts = options || {};
    const excludeInFlight = Boolean(opts.excludeInFlight);
    const includeDirtyGroups = Boolean(opts.includeDirtyGroups);
    const merged = Object.assign(
      {},
      (baseProfileSelections && typeof baseProfileSelections === 'object') ? baseProfileSelections : {},
    );
    const localSel = extractLocalGroupSelections(st.localStatus);
    for (const [g, val] of Object.entries(localSel)) {
      if (typeof val !== 'string' || !val) continue;
      if (!merged[g] || canonicalDelayKey(merged[g]) !== canonicalDelayKey(val)) {
        merged[g] = val;
      }
    }
    for (const [g, val] of Object.entries(st.confirmedGroupSelections || {})) {
      if (typeof val === 'string' && val) merged[g] = val;
    }
    const curDraft = drafts.get('local');
    const pendingGroups = (curDraft && curDraft.pendingGroups) || {};
    const dirtyGroups = (curDraft && curDraft.dirtyGroups) || {};
    const draftSel = (curDraft && curDraft.group_selections && typeof curDraft.group_selections === 'object')
      ? curDraft.group_selections
      : {};
    if (includeDirtyGroups) {
      for (const [g, ver] of Object.entries(dirtyGroups)) {
        if (!ver) continue;
        if (pendingGroups[g] || st.groupSelectBusy[g] || st.groupSelectPending[g]) continue;
        if ((st.confirmedGroupVersion[g] || 0) > ver) continue;
        const val = draftSel[g];
        if (typeof val === 'string' && val) merged[g] = val;
      }
    }
    if (excludeInFlight) {
      for (const g of Object.keys(merged)) {
        if (pendingGroups[g] || st.groupSelectBusy[g] || st.groupSelectPending[g]) {
          delete merged[g];
        }
      }
    }
    return merged;
  }

  async function saveProfileWithConflictRetry(epoch, buildPayloadFn) {
    const payload = buildPayloadFn(st.topology && st.topology.profile);
    if (!payload) return null;
    try {
      const saved = await invoke('cmd_vpn_profile_save', { profile: payload });
      if (!isSessionStillValid(epoch)) return null;
      if (saved && typeof saved === 'object' && st.topology) {
        st.topology = Object.assign({}, st.topology, { profile: saved });
      }
      return saved;
    } catch (err) {
      if (!isSessionStillValid(epoch)) return null;
      if (!isProfileRevisionConflictError(err)) throw err;
      let freshTopo = null;
      try {
        freshTopo = await invoke('cmd_vpn_topology');
      } catch (_) {
        throw err;
      }
      if (!isSessionStillValid(epoch)) return null;
      if (freshTopo && typeof freshTopo === 'object') {
        st.topology = freshTopo;
        st.hasTopology = true;
        st.topologyUpdatedAt = Date.now();
      }
      const retryPayload = buildPayloadFn(st.topology && st.topology.profile);
      if (!retryPayload) throw err;
      const retried = await invoke('cmd_vpn_profile_save', { profile: retryPayload });
      if (!isSessionStillValid(epoch)) return null;
      if (retried && typeof retried === 'object' && st.topology) {
        st.topology = Object.assign({}, st.topology, { profile: retried });
      }
      return retried;
    }
  }

  function drainProfileSyncQueue() {
    if (st.profileSyncRunning) return st.profileSyncPromise || Promise.resolve();
    st.profileSyncRunning = true;
    const run = (async () => {
      try {
        while (st.profileSyncPending) {
          const job = st.profileSyncPending;
          st.profileSyncPending = null;
          if (!isSessionStillValid(job.epoch) || !st.topology || !st.topology.profile) {
            continue;
          }
          const confirmedVersSnapshot = Object.assign(Object.create(null), st.confirmedGroupVersion);
          try {
            const savedProfile = await saveProfileWithConflictRetry(job.epoch, (prof) => {
              if (!prof || typeof prof !== 'object') return null;
              const mergedSel = collectConfirmedGroupSelections(prof.group_selections, {
                excludeInFlight: false,
                includeDirtyGroups: false,
              });
              const nextPreset = job.template_preset
                ? normalizeTemplatePreset(job.template_preset)
                : normalizeTemplatePreset(prof.template_preset || (st.localStatus && st.localStatus.template_preset) || DEFAULT_TEMPLATE_PRESET);
              const profilePayload = {
                route_mode: job.route_mode || prof.route_mode || 'rule',
                template_preset: nextPreset,
                group_selections: mergedSel,
                custom_rules: Array.isArray(prof.custom_rules) ? prof.custom_rules.slice() : [],
                adblock_enabled: typeof job.adblock_enabled === 'boolean' ? job.adblock_enabled : Boolean(prof.adblock_enabled),
                cn_bypass: typeof job.cn_bypass === 'boolean' ? job.cn_bypass : prof.cn_bypass !== false,
                ipv6_policy: normalizeIpv6Policy(job.ipv6_policy || prof.ipv6_policy || 'prefer_ipv4'),
              };
              if (typeof prof.revision === 'number') {
                profilePayload.expected_revision = prof.revision;
              }
              return profilePayload;
            });
            if (savedProfile && isSessionStillValid(job.epoch)) {
              for (const [g, ver] of Object.entries(confirmedVersSnapshot)) {
                if (st.confirmedGroupVersion[g] === ver) {
                  delete st.confirmedGroupSelections[g];
                }
              }
            }
          } catch (_) {
            /* best-effort background sync; local daemon already persisted the switch */
          }
        }
      } finally {
        st.profileSyncRunning = false;
        st.profileSyncPromise = null;
        if (st.profileSyncPending && isSessionStillValid(st.profileSyncPending.epoch)) {
          void drainProfileSyncQueue();
        }
      }
    })();
    st.profileSyncPromise = run;
    return run;
  }

  // Serialized, single-flight background cloud profile sync after an immediate group or
  // template switch. Never dirties draft.dirty, never leaks unconfirmed selections from
  // other in-flight groups, and rebases once on revision conflicts.
  function syncProfileSelectionsInBackground(epoch, overrides) {
    if (!isSessionStillValid(epoch) || !st.topology || !st.topology.profile) return Promise.resolve();
    const pending = st.profileSyncPending || {
      epoch,
      template_preset: null,
      route_mode: null,
      ipv6_policy: null,
      cn_bypass: null,
      adblock_enabled: null,
    };
    pending.epoch = epoch;
    if (overrides && overrides.template_preset) {
      pending.template_preset = normalizeTemplatePreset(overrides.template_preset);
    }
    if (overrides && overrides.route_mode) {
      pending.route_mode = overrides.route_mode;
    }
    if (overrides && typeof overrides.ipv6_policy === 'string' && overrides.ipv6_policy) {
      pending.ipv6_policy = normalizeIpv6Policy(overrides.ipv6_policy);
    }
    if (overrides && typeof overrides.cn_bypass === 'boolean') {
      pending.cn_bypass = overrides.cn_bypass;
    }
    if (overrides && typeof overrides.adblock_enabled === 'boolean') {
      pending.adblock_enabled = overrides.adblock_enabled;
    }
    st.profileSyncPending = pending;
    if (st.profileSyncRunning && st.profileSyncPromise) {
      return st.profileSyncPromise;
    }
    return drainProfileSyncQueue();
  }

  // Serialized, instant-apply queue for Clash Verge Rev quick controls (System Proxy,
  // TUN Mode, Proxy Mode, Allow LAN). Never dirties Settings `Save & Apply`, coalesces
  // rapid toggles to the latest intent, and rolls back cleanly on daemon errors.
  function applyQuickVpnPatch(draftPatch, reqPatch, options) {
    if (!isHydratedForSave() || isUnsupportedRuntime() || st.saving) {
      renderControls();
      return Promise.resolve();
    }
    const epoch = currentAuthEpoch();
    const cur = drafts.get('local');
    const rollbackFields = {};
    for (const k of Object.keys(draftPatch || {})) {
      rollbackFields[k] = cur[k];
    }
    drafts.patch('local', draftPatch);
    st.pollSeq += 1;
    clearPollTimer();
    renderControls();
    if (st.tab === 'home') renderNetworkInfoCard();
    renderHeaderChrome();

    const seq = ++st.quickApplySeq;
    const nextReq = Object.assign({}, reqPatch);
    if (nextReq.enabled === true && (!st.localStatus || !st.localStatus.template_sha256)) {
      const normPreset = normalizeTemplatePreset(cur.template_preset);
      const cachedTpl = activeTemplatePayload();
      if (normPreset !== NONE_TEMPLATE_PRESET && isValidTemplatePayload(cachedTpl)) {
        nextReq.template_preset = normPreset;
        nextReq.template_payload_json = cachedTpl;
      }
    }
    const syncProfile = options && options.syncProfile ? Object.assign({}, options.syncProfile) : null;
    if (st.quickApplyPending) {
      st.quickApplyPending.epoch = epoch;
      st.quickApplyPending.seq = seq;
      Object.assign(st.quickApplyPending.reqPatch, nextReq);
      if (syncProfile) {
        st.quickApplyPending.syncProfile = Object.assign(st.quickApplyPending.syncProfile || {}, syncProfile);
      }
      for (const [k, v] of Object.entries(rollbackFields)) {
        if (!Object.prototype.hasOwnProperty.call(st.quickApplyPending.rollbackFields, k)) {
          st.quickApplyPending.rollbackFields[k] = v;
        }
      }
    } else {
      st.quickApplyPending = {
        epoch,
        seq,
        reqPatch: nextReq,
        syncProfile,
        rollbackFields,
      };
    }
    return drainQuickApplyQueue();
  }

  function drainQuickApplyQueue() {
    if (st.quickApplyRunning) return st.quickApplyPromise || Promise.resolve();
    st.quickApplyRunning = true;
    const run = (async () => {
      try {
        while (st.quickApplyPending) {
          const job = st.quickApplyPending;
          st.quickApplyPending = null;
          if (!isSessionStillValid(job.epoch)) continue;
          st.pollSeq += 1;
          clearPollTimer();
          const prevExitKey = currentExitKeyForIpInfo();
          try {
            const nextStatus = await invoke('cmd_vpn_apply', { req: job.reqPatch });
            if (!isSessionStillValid(job.epoch)) return;
            st.localStatus = nextStatus;
            st.hasStatus = true;
            st.statusUpdatedAt = Date.now();
            recordTrafficSample(nextStatus, st.statusUpdatedAt);
            updateRuntimeErrorFromStatus();
            setActionError(null);
            if (!st.quickApplyPending && job.seq === st.quickApplySeq) {
              reconcileFromReturnedStatus(nextStatus, 0);
              if (job.syncProfile) {
                void syncProfileSelectionsInBackground(job.epoch, job.syncProfile);
              }
              if (currentView() === 'vpn' && !document.hidden) {
                renderActiveTab(false);
                if (st.tab === 'home' && currentExitKeyForIpInfo() !== prevExitKey) {
                  st.ipInfoFetchedOnce = false;
                  maybeLazyFetchIpInfo();
                }
              }
            }
          } catch (err) {
            if (!isSessionStillValid(job.epoch)) return;
            setActionError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
            if (!st.quickApplyPending) {
              if (st.localStatus) {
                reconcileFromReturnedStatus(st.localStatus, 0);
              } else {
                drafts.patch('local', job.rollbackFields);
              }
              if (currentView() === 'vpn' && !document.hidden) {
                renderActiveTab(false);
              }
            }
          }
        }
      } finally {
        st.quickApplyRunning = false;
        st.quickApplyPromise = null;
        if (st.quickApplyPending && isSessionStillValid(st.quickApplyPending.epoch)) {
          void drainQuickApplyQueue();
        } else if (currentView() === 'vpn' && !document.hidden && isPersonalReady()) {
          scheduleNextPoll();
        }
      }
    })();
    st.quickApplyPromise = run;
    return run;
  }

  // Fast-path routing mode toggle (`cmd_vpn_set_mode` with automatic fallback to `cmd_vpn_apply`).
  // Zero config reload on Clash Verge Rev `Rule | Global | Direct` switches!
  async function applyRouteModeFast(nextRouteMode) {
    if (!isHydratedForSave() || isUnsupportedRuntime() || st.saving) {
      renderControls();
      return false;
    }
    const mode = ['rule', 'global', 'direct'].includes(nextRouteMode) ? nextRouteMode : 'rule';
    const cur = drafts.get('local');
    const prevMode = cur.route_mode || 'rule';
    if (prevMode === mode && !st.quickApplyPending) return true;

    const epoch = currentAuthEpoch();
    const seq = ++st.routeModeSeq;
    st.pollSeq += 1;
    clearPollTimer();
    drafts.patch('local', { route_mode: mode });
    if (mode === 'global') {
      st.expandedGroups[GROUP_GLOBAL] = true;
    }
    renderControls();
    renderHeaderChrome();
    if (st.tab === 'proxies') renderGroupsGrid();
    else if (st.tab === 'home') renderSmartRouteAndEntries();

    try {
      const res = await vpnApi.setMode(mode);
      if (!isSessionStillValid(epoch) || seq !== st.routeModeSeq) return false;
      if (res && res.result && res.result.ok === false && res.result.error) {
        throw new Error(String(res.result.error));
      }
      if (res && res.status && typeof res.status === 'object' && Object.prototype.hasOwnProperty.call(res.status, 'running')) {
        reconcileFromReturnedStatus(res.status, 0);
      } else if (st.localStatus && typeof st.localStatus === 'object') {
        const confirmedMode = (res && res.result && typeof res.result.mode === 'string' && res.result.mode) || mode;
        st.localStatus = Object.assign({}, st.localStatus, { route_mode: confirmedMode });
        drafts.patch('local', { route_mode: confirmedMode });
      }
      setActionError(null);
      renderControls();
      renderHeaderChrome();
      if (st.tab === 'proxies') renderGroupsGrid();
      else if (st.tab === 'home') renderSmartRouteAndEntries();
      void syncProfileSelectionsInBackground(epoch, { route_mode: mode });
      return true;
    } catch (err) {
      if (!isSessionStillValid(epoch) || seq !== st.routeModeSeq) return false;
      drafts.patch('local', { route_mode: prevMode });
      setActionError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
      renderControls();
      renderHeaderChrome();
      if (st.tab === 'proxies') renderGroupsGrid();
      else if (st.tab === 'home') renderSmartRouteAndEntries();
      return false;
    } finally {
      if (seq === st.routeModeSeq && isSessionStillValid(epoch)) {
        scheduleNextPoll();
      }
    }
  }

  async function restartVpnCore() {
    if (!isPersonalReady() || !isHydratedForSave() || isUnsupportedRuntime() || st.restartingCore || st.flushingFakeIp || st.syncingCore || st.updatingGeo) {
      return false;
    }
    st.restartingCore = true;
    st.pollSeq += 1;
    clearPollTimer();
    const epoch = currentAuthEpoch();
    setActionError(null);
    setNotice(null);
    renderControls();
    try {
      const res = await vpnApi.restartCore();
      if (!isSessionStillValid(epoch)) return false;
      if (res && res.unknownCommand) {
        // Older bridge/daemon fallback: force reload via cmd_vpn_apply.
        const draft = drafts.get('local');
        const normPreset = normalizeTemplatePreset(draft.template_preset);
        const req = {
          enabled: true,
          gateway_mode: draft.gateway_mode === 'tun' ? 'tun' : 'proxy',
          route_mode: draft.route_mode || 'rule',
          listen_port: parseStrictPort(draft.listen_port) || 7890,
          allow_lan: Boolean(draft.allow_lan),
          system_proxy: draft.gateway_mode === 'tun' ? false : Boolean(draft.system_proxy),
          system_proxy_bypass: typeof draft.system_proxy_bypass === 'string' ? draft.system_proxy_bypass : DEFAULT_SYSTEM_PROXY_BYPASS,
          tun_stack: normalizeTunStack(draft.tun_stack),
          tun_strict_route: draft.tun_strict_route !== false,
          tun_mtu: parseStrictMtu(draft.tun_mtu) || DEFAULT_TUN_MTU,
          dns_enhanced_mode: normalizeDnsMode(draft.dns_enhanced_mode),
          unified_delay: draft.unified_delay !== false,
          tcp_concurrent: draft.tcp_concurrent !== false,
          log_level: normalizeLogLevel(draft.log_level),
          keep_core_running: draft.keep_core_running !== false,
          template_preset: normPreset,
          force_template_sync: true,
        };
        const status = await invoke('cmd_vpn_apply', { req });
        if (!isSessionStillValid(epoch)) return false;
        reconcileFromReturnedStatus(status, 0);
        setNotice(t('vpn.notice.coreRestarted', null, 'Mihomo core reloaded cleanly.'));
        renderActiveTab(false);
        return true;
      }
      if (res && res.status === 'unsupported') {
        setActionError(
          res.detail || t('vpn.err.restartCoreUnsupported', null, 'Restarting core is not supported by this daemon version.'),
        );
        return false;
      }
      if (!res || !res.ok || res.status === 'failed') {
        const detail = (res && res.detail) || t('vpn.err.unknown', null, 'Unknown error');
        setActionError(t('vpn.err.restartCoreFailed', { err: detail }, 'Core restart failed: ' + detail));
        return false;
      }
      setNotice(t('vpn.notice.coreRestarted', null, 'Mihomo core reloaded cleanly.'));
      void refreshLive(false);
      return true;
    } catch (err) {
      if (!isSessionStillValid(epoch)) return false;
      setActionError(t('vpn.err.restartCoreFailed', { err: parseErr(err) }, 'Core restart failed: ' + parseErr(err)));
      return false;
    } finally {
      st.restartingCore = false;
      renderControls();
      if (isSessionStillValid(epoch)) scheduleNextPoll();
    }
  }

  async function flushVpnFakeIp() {
    if (!isPersonalReady() || !isHydratedForSave() || isUnsupportedRuntime() || st.flushingFakeIp || st.restartingCore || st.syncingCore || st.updatingGeo) {
      return false;
    }
    st.flushingFakeIp = true;
    const epoch = currentAuthEpoch();
    setActionError(null);
    setNotice(null);
    renderControls();
    try {
      const res = await vpnApi.flushFakeIp();
      if (!isSessionStillValid(epoch)) return false;
      if (res && (res.status === 'unsupported' || res.unsupported)) {
        setActionError(
          res.detail && !res.unknownCommand
            ? res.detail
            : t('vpn.err.flushFakeIpUnsupported', null, 'Flushing Fake-IP cache is not supported by this daemon version.'),
        );
        return false;
      }
      if (!res || !res.ok || res.status === 'failed') {
        const detail = (res && res.detail) || t('vpn.err.unknown', null, 'Unknown error');
        setActionError(t('vpn.err.flushFakeIpFailed', { err: detail }, 'Failed to flush Fake-IP cache: ' + detail));
        return false;
      }
      setNotice(t('vpn.notice.fakeIpFlushed', null, 'Fake-IP DNS cache flushed.'));
      return true;
    } catch (err) {
      if (!isSessionStillValid(epoch)) return false;
      setActionError(t('vpn.err.flushFakeIpFailed', { err: parseErr(err) }, 'Failed to flush Fake-IP cache: ' + parseErr(err)));
      return false;
    } finally {
      st.flushingFakeIp = false;
      renderControls();
    }
  }

  function applyLocalGroupSelectionMutation(group, member) {
    if (!st.localStatus || typeof st.localStatus !== 'object') return;
    const rawGroups = st.localStatus.groups;
    if (Array.isArray(rawGroups)) {
      st.localStatus = Object.assign({}, st.localStatus, {
        groups: rawGroups.map((item) =>
          item && item.name === group ? Object.assign({}, item, { selected: member, now: member }) : item,
        ),
      });
    } else if (rawGroups && typeof rawGroups === 'object') {
      const nextGroups = Object.assign({}, rawGroups);
      if (Array.isArray(rawGroups.groups)) {
        nextGroups.groups = rawGroups.groups.map((item) =>
          item && item.name === group ? Object.assign({}, item, { selected: member, now: member }) : item,
        );
      } else if (nextGroups[group] && typeof nextGroups[group] === 'object') {
        nextGroups[group] = Object.assign({}, nextGroups[group], { selected: member, now: member });
      } else {
        nextGroups[group] = member;
      }
      st.localStatus = Object.assign({}, st.localStatus, { groups: nextGroups });
    }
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
          const res = await vpnApi.selectMember(group, job.member);
          if (!isSessionStillValid(epoch)) return;
          const nextStatus = res && res.status && typeof res.status === 'object' && Object.prototype.hasOwnProperty.call(res.status, 'running')
            ? res.status
            : (res && res.result && typeof res.result === 'object' && Object.prototype.hasOwnProperty.call(res.result, 'running')
              ? res.result
              : null);
          let confirmedMember = job.member;
          if (nextStatus) {
            const confirmed = extractLocalGroupSelections(nextStatus)[group];
            confirmedMember = (confirmed && canonicalDelayKey(confirmed) === canonicalDelayKey(job.member))
              ? job.member
              : (confirmed || job.member);
          } else {
            const selectedFromFast = res && res.result && typeof res.result.selected === 'string' && res.result.selected
              ? res.result.selected
              : job.member;
            confirmedMember = canonicalDelayKey(selectedFromFast) === canonicalDelayKey(job.member)
              ? job.member
              : selectedFromFast;
          }
          // Always advance confirmed rollback baseline when daemon accepted this switch,
          // even if a newer click is already queued (prevents A->B->C failure rolling back to A!).
          st.confirmedGroupSelections[group] = confirmedMember;
          st.confirmedGroupVersion[group] = job.version;
          if (st.groupSelectSeq[group] !== job.seq) {
            st.groupSelectRollback[group] = confirmedMember;
            continue;
          }
          if (nextStatus) {
            st.localStatus = nextStatus;
            st.hasStatus = true;
            st.statusUpdatedAt = Date.now();
            recordTrafficSample(nextStatus, st.statusUpdatedAt);
            updateRuntimeErrorFromStatus();
          } else {
            applyLocalGroupSelectionMutation(group, confirmedMember);
            st.statusUpdatedAt = Date.now();
          }
          delete st.groupSelectRollback[group];
          drafts.confirmGroupSelection('local', group, confirmedMember, job.version);
          setActionError(null);
          if (st.tab === 'proxies' && proxiesEngine && confirmedMember === job.member) {
            renderHeaderChrome();
          } else if (st.tab === 'proxies' && proxiesEngine) {
            patchProxiesGroupSelectionInPlace(group, job.member, confirmedMember);
            renderHeaderChrome();
          } else {
            renderActiveTab();
          }
          void syncProfileSelectionsInBackground(epoch);
        } catch (err) {
          if (!isSessionStillValid(epoch)) return;
          if (st.groupSelectPending[group]) continue;
          const prev = st.groupSelectRollback[group];
          delete st.groupSelectRollback[group];
          drafts.rollbackGroupSelection('local', group, prev);
          setActionError(
            t('vpn.err.selectGroup', { group, err: parseErr(err) }, 'Failed to switch ' + group + ': ' + parseErr(err)),
          );
          if (st.tab === 'proxies' && proxiesEngine) {
            patchProxiesGroupSelectionInPlace(group, job.member, prev);
            renderHeaderChrome();
          } else {
            renderActiveTab();
          }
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
    const curSel = currentSelected !== undefined
      ? currentSelected
      : ((drafts.get('local').group_selections || {})[groupName] || '');
    if (!Object.prototype.hasOwnProperty.call(st.groupSelectRollback, groupName)) {
      st.groupSelectRollback[groupName] = curSel;
    }
    st.pollSeq += 1;
    const reqSeq = (st.groupSelectSeq[groupName] || 0) + 1;
    st.groupSelectSeq[groupName] = reqSeq;

    const updated = drafts.setGroupSelection('local', groupName, opt);
    if (st.tab === 'proxies') {
      if (!patchProxiesGroupSelectionInPlace(groupName, curSel, opt)) {
        renderGroupsGrid();
      }
    } else if (st.tab === 'home') {
      renderSmartRouteAndEntries();
    }
    renderHeaderChrome();

    // Clash Verge Rev parity: ALWAYS switch & persist immediately via fast path!
    st.groupSelectPending[groupName] = { member: opt, seq: reqSeq, version: updated.version };
    void drainGroupSelect(groupName, epoch);
  }

  function buildProxyExitMetaMap() {
    const exitMetaByOpt = new Map();
    for (const ex of (st.topology && Array.isArray(st.topology.exits)) ? st.topology.exits : []) {
      if (!ex || !ex.name) continue;
      exitMetaByOpt.set('📍 ' + ex.name, ex);
      exitMetaByOpt.set(ex.name, ex);
    }
    for (const ob of extractLocalCompiledOutbounds(st.localStatus)) {
      if (!ob || typeof ob.name !== 'string' || !ob.name) continue;
      if (!exitMetaByOpt.has(ob.name)) {
        const meta = {
          name: ob.name,
          endpoints: ob.type ? [{ protocol: String(ob.type) }] : [],
        };
        if (typeof ob.online === 'boolean') {
          meta.online = ob.online;
        }
        exitMetaByOpt.set(ob.name, meta);
      }
    }
    return exitMetaByOpt;
  }

  function locateActiveNodeInGroup(groupName, selectedMember) {
    const prevLocated = st.locatedNode;
    // If active node is filtered out by hideUnavailable or group search, clear the conflicting filter so Locate always reveals it!
    let filterCleared = false;
    if (st.hideUnavailable && selectedMember) {
      const latMap = buildLatencyMap();
      const failedProbeSet = buildFailedProbeSet(latMap);
      const exitMetaByOpt = buildProxyExitMetaMap();
      const kept = filterAndSortProxyMembers([selectedMember], {
        hideUnavailable: true,
        latMap,
        failedProbeSet,
        exitMetaByOpt,
      });
      if (!kept.length) {
        st.hideUnavailable = false;
        saveStoredProxyPrefs(st);
        filterCleared = true;
      }
    }
    if ((st.groupSearch || '').trim()) {
      const draft = drafts.get('local');
      const allGroups = filterGroupsForRouteMode(
        getCachedVisibleTemplateGroups(
          st.topology,
          activeTemplatePayload() || normalizeTemplatePreset(draft.template_preset),
          draft.group_selections || {},
          st.localStatus,
          buildLocalGroupResolutionOpts(draft),
        ),
        draft.route_mode,
      );
      const visible = filterVisibleGroups(allGroups, st.groupSearch);
      if (!visible.some((g) => g.name === groupName)) {
        st.groupSearch = '';
        const searchEl = $('vpn-group-search');
        if (searchEl) searchEl.value = '';
        filterCleared = true;
      }
    }
    const wasOpen = st.expandedGroups[groupName] === true;
    st.userTouchedExpandedGroups = true;
    st.expandedGroups[groupName] = true;
    clearLocateHighlightTimer();
    st.locatedNode = { group: groupName, member: selectedMember };

    let hit = null;
    if (proxiesEngine && !filterCleared) {
      if (!wasOpen) {
        toggleSingleGroup(groupName, true);
      }
      hit = proxiesEngine.patchLocatedNode(prevLocated, st.locatedNode);
    } else {
      renderGroupsGrid();
      if (proxiesEngine) {
        hit = proxiesEngine.patchLocatedNode(null, st.locatedNode);
      } else {
        const grid = $('vpn-groups-grid');
        if (grid && typeof grid.querySelector === 'function') {
          hit = grid.querySelector('.clash-node-card.is-located');
        }
      }
    }
    if (hit && typeof hit.scrollIntoView === 'function') {
      try {
        hit.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      } catch (_) {
        /* ignore */
      }
    }
    const epoch = currentAuthEpoch();
    st.locateHighlightTimer = setTimeout(() => {
      st.locateHighlightTimer = null;
      const oldLoc = st.locatedNode;
      st.locatedNode = null;
      if (isSessionStillValid(epoch) && currentView() === 'vpn' && !document.hidden && st.tab === 'proxies') {
        if (proxiesEngine) {
          proxiesEngine.patchLocatedNode(oldLoc, null);
        } else {
          renderGroupsGrid();
        }
      }
    }, LOCATE_HIGHLIGHT_MS);
  }

  function computeLocalStatusGroupsSignature(localStatus) {
    if (!localStatus || typeof localStatus !== 'object') return 'none';
    const src = normalizeGroupsSource(localStatus);
    const activeSub = typeof localStatus.active_subscription_id === 'string' ? localStatus.active_subscription_id : '';
    const subRev = localStatus.subscription_revision != null ? String(localStatus.subscription_revision) : '';
    const grpRev = localStatus.groups_revision != null ? String(localStatus.groups_revision) : '';
    const coreGen = localStatus.mihomo_core_gen != null ? String(localStatus.mihomo_core_gen) : '';
    const rawGroups = extractLocalCompiledGroups(localStatus);
    if (!rawGroups.length) {
      return `${src}|${activeSub}|${subRev}|${grpRev}|${coreGen}|0`;
    }
    const parts = [src, activeSub, subRev, grpRev, coreGen, String(rawGroups.length)];
    for (let i = 0; i < rawGroups.length; i += 1) {
      const g = rawGroups[i];
      if (!g || typeof g !== 'object') continue;
      const name = typeof g.name === 'string' ? g.name : '';
      const kind = typeof g.kind === 'string' ? g.kind : (typeof g.type === 'string' ? g.type : '');
      const opts = Array.isArray(g.all)
        ? g.all
        : Array.isArray(g.options)
          ? g.options
          : Array.isArray(g.proxies)
            ? g.proxies
            : Array.isArray(g.members)
              ? g.members
              : [];
      const first = opts[0] && typeof opts[0] === 'object' ? (opts[0].name || '') : (opts[0] || '');
      const lastItem = opts[opts.length - 1];
      const last = lastItem && typeof lastItem === 'object' ? (lastItem.name || '') : (lastItem || '');
      parts.push(name + '\x1f' + kind + '\x1f' + opts.length + '\x1f' + first + '\x1f' + last);
    }
    return parts.join('\x1e');
  }

  function getCachedVisibleTemplateGroups(topo, tplOrNorm, groupSelections, localStatus, opts) {
    const resOpts = opts || buildLocalGroupResolutionOpts();
    const hasPendingPreset = Boolean(resOpts && resOpts.hasPendingTemplatePresetDraft);
    const dirtyMap = (resOpts && resOpts.dirtyGroups) || {};
    const pendingMap = (resOpts && resOpts.pendingGroups) || {};
    const authoritative = hasAuthoritativeSubscriptionGroups(localStatus, resOpts);
    const statusSig = computeLocalStatusGroupsSignature(localStatus);
    const c = st._visibleGroupsCache;
    if (
      c &&
      c.topo === topo &&
      c.tplOrNorm === tplOrNorm &&
      c.statusSig === statusSig &&
      c.hasPendingPreset === hasPendingPreset &&
      c.authoritative === authoritative
    ) {
      const selMap = groupSelections && typeof groupSelections === 'object' ? groupSelections : {};
      const liveSel = authoritative ? extractLocalGroupSelections(localStatus) : null;
      let changed = false;
      const patched = c.groups.map((g) => {
        const allowDraft = !authoritative || Boolean(dirtyMap[g.name] || pendingMap[g.name]);
        const want = allowDraft && typeof selMap[g.name] === 'string' && selMap[g.name]
          ? selMap[g.name]
          : (liveSel && typeof liveSel[g.name] === 'string' && liveSel[g.name] ? liveSel[g.name] : g.selected);
        if (want && want !== g.selected && g.options.includes(want)) {
          changed = true;
          return Object.assign({}, g, { selected: want });
        }
        return g;
      });
      const finalGroups = changed ? patched : c.groups;
      st._visibleGroupsCache = {
        topo,
        tplOrNorm,
        groupSelections,
        localStatus,
        statusSig,
        hasPendingPreset,
        authoritative,
        groups: finalGroups,
      };
      return finalGroups;
    }
    const groups = buildVisibleTemplateGroups(topo, tplOrNorm, groupSelections, localStatus, resOpts);
    st._visibleGroupsCache = {
      topo,
      tplOrNorm,
      groupSelections,
      localStatus,
      statusSig,
      hasPendingPreset,
      authoritative,
      groups,
    };
    return groups;
  }

  function buildProxiesViewData(opts) {
    const options = opts || {};
    const skipPrepareAll = Boolean(options.skipPrepareAll);
    const draft = drafts.get('local');
    const routeMode = normalizeRouteMode(draft.route_mode);
    const norm = normalizeTemplatePreset(draft.template_preset);
    const locked = !isHydratedForSave() || isUnsupportedRuntime();
    const tpl = activeTemplatePayload();
    const rawAllGroups = getCachedVisibleTemplateGroups(
      st.topology,
      tpl || norm,
      draft.group_selections || {},
      st.localStatus,
      buildLocalGroupResolutionOpts(draft),
    );
    const allGroups = filterGroupsForRouteMode(rawAllGroups, routeMode);
    if (routeMode === 'global' && allGroups.some((g) => g && g.name === GROUP_GLOBAL) && !Object.prototype.hasOwnProperty.call(st.expandedGroups, GROUP_GLOBAL)) {
      st.expandedGroups[GROUP_GLOBAL] = true;
    }
    if (!st.userTouchedExpandedGroups && allGroups.length > 0) {
      const defaults = computeDefaultExpandedGroups(allGroups, routeMode);
      for (const g of allGroups) {
        if (!g || !g.name) continue;
        if (Object.prototype.hasOwnProperty.call(st.expandedGroups, g.name)) continue;
        if (defaults[g.name] === true) {
          st.expandedGroups[g.name] = true;
        }
      }
    }
    const groupByName = new Map(allGroups.map((g) => [g.name, g]));
    const regionNames = new Set(allGroups.filter((g) => g.category === 'region').map((g) => g.name));
    const exitMetaByOpt = buildProxyExitMetaMap();
    const { timeoutMs } = resolveLatencyTestConfig();
    const delayMap = buildEffectiveDelayMap(timeoutMs);
    const latMap = buildLatencyMap(delayMap, timeoutMs);
    const failedProbeSet = buildFailedProbeSet(latMap, delayMap, timeoutMs);
    const visible = filterVisibleGroups(allGroups, st.groupSearch);
    const sortingFrozen = st.activeProbeBatches > 0 && st.groupSort === 'latency';

    const prepareOne = (g) => {
      const isOpen = st.expandedGroups[g.name] === true;
      let memberOpts = [];
      if (g.options.length > 0) {
        if (!isOpen && st.groupSort === 'default' && !st.hideUnavailable) {
          // Collapsed groups never render node tiles; avoid full sort/filter work on default order!
          memberOpts = g.options;
        } else {
          const frozenOrder = sortingFrozen ? st.frozenSortOrder[g.name] : null;
          if (Array.isArray(frozenOrder) && frozenOrder.length) {
            const rankByName = new Map(frozenOrder.map((nm, idx) => [nm, idx]));
            memberOpts = filterAndSortProxyMembers(g.options, {
              sort: 'default',
              hideUnavailable: st.hideUnavailable,
              latMap,
              delayMap,
              timeoutMs,
              failedProbeSet,
              exitMetaByOpt,
            }).sort((a, b) => {
              const ra = rankByName.has(a) ? rankByName.get(a) : Number.MAX_SAFE_INTEGER;
              const rb = rankByName.has(b) ? rankByName.get(b) : Number.MAX_SAFE_INTEGER;
              return ra - rb;
            });
          } else {
            memberOpts = filterAndSortProxyMembers(g.options, {
              sort: st.groupSort,
              hideUnavailable: st.hideUnavailable,
              latMap,
              delayMap,
              timeoutMs,
              failedProbeSet,
              exitMetaByOpt,
            });
          }
        }
      }
      const chain = resolveGroupSelectionChain(g, groupByName);
      const leafOpt = chain.length > 0 ? chain[chain.length - 1] : g.selected;
      return { g, isOpen, opts: memberOpts, chain, leafOpt };
    };

    const preparedGroups = skipPrepareAll ? [] : visible.map(prepareOne);
    return {
      draft,
      norm,
      locked,
      tpl,
      allGroups,
      visible,
      preparedGroups,
      groupByName,
      regionNames,
      exitMetaByOpt,
      timeoutMs,
      delayMap,
      sortingFrozen,
      prepareOne,
    };
  }

  function updateExpandAllButton(visible) {
    const expandAllBtn = $('vpn-btn-expand-all');
    if (!expandAllBtn) return;
    const allOpen = visible.length > 0 && visible.every((g) => st.expandedGroups[g.name] === true);
    expandAllBtn.disabled = visible.length === 0;
    expandAllBtn.textContent = allOpen
      ? t('vpn.groups.collapseAll', null, 'Collapse All')
      : t('vpn.groups.expandAll', null, 'Expand All');
  }

  function toggleSingleGroup(groupName, explicitOpen) {
    st.userTouchedExpandedGroups = true;
    const nextOpen = explicitOpen !== undefined ? Boolean(explicitOpen) : !st.expandedGroups[groupName];
    st.expandedGroups[groupName] = nextOpen;
    if (!proxiesEngine) {
      renderGroupsGrid();
      return;
    }
    const vd = buildProxiesViewData({ skipPrepareAll: true });
    const g = vd.groupByName.get(groupName);
    if (!g) {
      renderGroupsGrid();
      return;
    }
    updateExpandAllButton(vd.visible);
    const prepared = vd.prepareOne(g);
    const ok = proxiesEngine.patchSingleGroupToggle(groupName, nextOpen, prepared, {
      locked: vd.locked,
      proxyCols: st.proxyCols,
      proxyShowDetail: st.proxyShowDetail,
      locatedNode: st.locatedNode,
      delayMap: vd.delayMap,
      getDelayMap: () => (st.delayMap || Object.create(null)),
      timeoutMs: vd.timeoutMs,
      exitMetaByOpt: vd.exitMetaByOpt,
      regionNames: vd.regionNames,
      groupByName: vd.groupByName,
      probingGroups: st.probingGroups,
    });
    st._lastGroupsRenderKey = '';
    if (!ok) renderGroupsGrid();
  }

  function patchProxiesGroupSelectionInPlace(groupName, prevMember, nextMember) {
    if (!proxiesEngine) return false;
    const vd = buildProxiesViewData({ skipPrepareAll: true });
    const affectedPrepared = [];
    for (const g of vd.visible) {
      const chain = resolveGroupSelectionChain(g, vd.groupByName);
      if (g.name === groupName || g.selected === groupName || chain.includes(groupName)) {
        const existingShell = proxiesEngine.getShell(g.name);
        const existingOpts = existingShell && existingShell.lastPrepared ? existingShell.lastPrepared.opts : g.options;
        const leafOpt = chain.length > 0 ? chain[chain.length - 1] : g.selected;
        affectedPrepared.push({
          g,
          isOpen: st.expandedGroups[g.name] === true,
          opts: existingOpts,
          chain,
          leafOpt,
        });
      }
    }
    const patched = proxiesEngine.patchGroupSelection(groupName, prevMember, nextMember, {
      locked: vd.locked,
      proxyCols: st.proxyCols,
      proxyShowDetail: st.proxyShowDetail,
      locatedNode: st.locatedNode,
      delayMap: vd.delayMap,
      getDelayMap: () => (st.delayMap || Object.create(null)),
      timeoutMs: vd.timeoutMs,
      exitMetaByOpt: vd.exitMetaByOpt,
      regionNames: vd.regionNames,
      groupByName: vd.groupByName,
      probingGroups: st.probingGroups,
      affectedPrepared,
    });
    if (patched) st._lastGroupsRenderKey = '';
    return patched;
  }

  function renderGroupsGrid(forceRebuild) {
    const draft = drafts.get('local');
    const grid = $('vpn-groups-grid');
    const sub = $('vpn-groups-sub');
    if (!grid) return;

    const norm = normalizeTemplatePreset(draft.template_preset);
    const locked = !isHydratedForSave() || isUnsupportedRuntime();
    document.querySelectorAll('#vpn-proxies-route-mode .vpn-seg-btn').forEach((btn) => {
      const active = btn.dataset.vpnRouteMode === (draft.route_mode || 'rule');
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
      btn.disabled = locked || st.saving;
    });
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
    document.querySelectorAll('#vpn-group-layout .vpn-seg-btn').forEach((btn) => {
      const active = btn.dataset.vpnGroupLayout === st.groupLayout;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
    document.querySelectorAll('#vpn-proxy-cols .vpn-seg-btn').forEach((btn) => {
      const active = btn.dataset.vpnCols === st.proxyCols;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });

    const hideBtn = $('vpn-btn-hide-unavail');
    if (hideBtn) {
      hideBtn.classList.toggle('is-active', st.hideUnavailable);
      hideBtn.setAttribute('aria-pressed', st.hideUnavailable ? 'true' : 'false');
      hideBtn.textContent = st.hideUnavailable
        ? t('vpn.groups.showAllNodes', null, 'Available Only')
        : t('vpn.groups.hideUnavail', null, 'Hide Unavailable');
    }

    const detailBtn = $('vpn-btn-detail-toggle');
    if (detailBtn) {
      detailBtn.classList.toggle('is-active', st.proxyShowDetail);
      detailBtn.setAttribute('aria-pressed', st.proxyShowDetail ? 'true' : 'false');
      detailBtn.textContent = st.proxyShowDetail
        ? t('vpn.groups.detailFull', null, 'Detail')
        : t('vpn.groups.detailBasic', null, 'Basic');
    }

    const vd = buildProxiesViewData();
    const { tpl, allGroups, visible, preparedGroups, groupByName, regionNames, exitMetaByOpt, timeoutMs, delayMap, sortingFrozen } = vd;
    const routeMode = normalizeRouteMode(draft.route_mode);
    const summaryMeta = st.templates.find((x) => x && normalizeTemplatePreset(x.id) === norm);
    const shaEl = $('vpn-proxies-tpl-sha');
    const sha = norm === NONE_TEMPLATE_PRESET
      ? ''
      : ((tpl && tpl.sha256) || (summaryMeta && summaryMeta.sha256) || (st.localStatus && st.localStatus.template_sha256) || '');
    const cleanSha = sha && sha !== 'builtin-none' ? sha.slice(0, 8) : '';
    if (shaEl) {
      shaEl.hidden = !cleanSha;
      shaEl.textContent = cleanSha ? '#' + cleanSha : '';
    }
    const staleChip = $('vpn-proxies-stale-chip');
    if (staleChip) {
      staleChip.hidden = !(st.localStatus && st.localStatus.groups_stale === true);
    }
    const directBanner = $('vpn-proxies-direct-banner');
    if (directBanner) {
      directBanner.hidden = routeMode !== 'direct';
    }
    if (sub) {
      sub.textContent = t(
        'vpn.groups.sub',
        { count: allGroups.length },
        allGroups.length + ' policy groups scoped strictly to your authorized Exits & Regions.',
      );
    }

    updateExpandAllButton(visible);

    if (!visible.length) {
      st._lastGroupsRenderKey = '';
      st._lastGroupsDelaySnapshot = Object.create(null);
      const trimmedSearch = (st.groupSearch || '').trim();
      const groupsUnavailable = normalizeGroupsSource(st.localStatus) === 'unavailable';
      const emptyMsg = trimmedSearch
        ? t('vpn.groups.searchEmpty', { query: trimmedSearch }, 'No policy groups or nodes match “' + trimmedSearch + '”.')
        : groupsUnavailable
          ? t('vpn.groups.unavailable', null, 'Policy groups are temporarily unavailable — waiting for core sync…')
          : t('vpn.groups.empty', null, 'No policy groups loaded yet.');
      if (proxiesEngine) {
        proxiesEngine.syncEmpty(grid, emptyMsg);
      } else {
        st.nodePillRegistry.clear();
        st.nodeDotRegistry.clear();
        st.groupHeaderRttRegistry.clear();
        st.groupProbeBtnRegistry.clear();
        grid.replaceChildren();
        grid.className = 'clash-group-stack';
        const empty = document.createElement('p');
        empty.className = 'muted small';
        empty.textContent = emptyMsg;
        grid.appendChild(empty);
      }
      return;
    }

    let wideViewport = true;
    if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
      try {
        if (!st._masonryMediaQuery) {
          st._masonryMediaQuery = window.matchMedia('(min-width: 820px)');
          if (typeof st._masonryMediaQuery.addEventListener === 'function') {
            st._masonryMediaQuery.addEventListener('change', () => {
              if (currentView() === 'vpn' && st.tab === 'proxies' && !document.hidden) {
                renderGroupsGrid();
              }
            });
          }
        }
        wideViewport = Boolean(st._masonryMediaQuery.matches);
      } catch (_) {
        wideViewport = true;
      }
    }
    const normGroupLayout = normalizeGroupLayout(st.groupLayout);
    const normProxyCols = normalizeProxyCols(st.proxyCols);
    const useTwoColMasonry = normGroupLayout === '2' && wideViewport && visible.length > 1;
    const locatedNodeKey = st.locatedNode ? (st.locatedNode.group + '\x1f' + st.locatedNode.member) : '';

    // Incremental keyed Proxies Engine fast path (ZERO grid.replaceChildren on Expand All / toggles / selections!)
    if (proxiesEngine) {
      const renderKey = [
        norm,
        routeMode,
        cleanSha,
        locked ? '1' : '0',
        (st.groupSearch || '').trim(),
        st.groupSort,
        normGroupLayout,
        normProxyCols,
        st.hideUnavailable ? '1' : '0',
        st.proxyShowDetail ? '1' : '0',
        wideViewport ? '1' : '0',
        sortingFrozen ? '1' : '0',
        String(timeoutMs),
        locatedNodeKey,
        preparedGroups.map((p) => (
          p.g.name +
          ':' + (p.isOpen ? '1' : '0') +
          ':' + (p.g.selected || '') +
          ':' + p.opts.length +
          (p.isOpen && (st.groupSort !== 'default' || st.hideUnavailable) ? ':' + p.opts.join('\x1d') : '')
        )).join('\x1c'),
      ].join('\x1f');

      if (!forceRebuild && st._lastGroupsRenderKey === renderKey && proxiesEngine.getStats().shellCount > 0) {
        const prevDelays = st._lastGroupsDelaySnapshot || Object.create(null);
        for (const k of Object.keys(delayMap)) {
          if (prevDelays[k] !== delayMap[k]) {
            for (const v of normalizeDelayKeyVariants(k)) st.pendingDelayFlushKeys.add(v);
          }
        }
        for (const k of Object.keys(prevDelays)) {
          if (!Object.prototype.hasOwnProperty.call(delayMap, k)) {
            for (const v of normalizeDelayKeyVariants(k)) st.pendingDelayFlushKeys.add(v);
          }
        }
        st._lastGroupsDelaySnapshot = Object.assign(Object.create(null), delayMap);
        flushPendingDelayDom();
        updateProbeButtonsDom();
        return;
      }

      st._lastGroupsRenderKey = renderKey;
      st._lastGroupsDelaySnapshot = Object.assign(Object.create(null), delayMap);
      proxiesEngine.syncGroups(grid, preparedGroups, {
        locked,
        proxyCols: normProxyCols,
        proxyShowDetail: st.proxyShowDetail,
        useTwoColMasonry,
        locatedNode: st.locatedNode,
        delayMap,
        getDelayMap: () => (st.delayMap || Object.create(null)),
        timeoutMs,
        exitMetaByOpt,
        regionNames,
        groupByName,
        probingGroups: st.probingGroups,
      });
      return;
    }

    // Standalone fallback when `vpn/proxies-engine.js` is not loaded (e.g. minimal vm test harness).
    const groupKeyParts = preparedGroups.map(({ g, isOpen, opts, chain }) => [
      g.name,
      g.kind || '',
      g.editable ? '1' : '0',
      g.selected || '',
      isOpen ? '1' : '0',
      chain.join('\x1d'),
      String(g.options.length),
      opts.join('\x1d'),
    ].join('\x1e'));
    const topologyExits = (st.topology && Array.isArray(st.topology.exits)) ? st.topology.exits : [];
    const exitSummaryParts = [];
    for (let i = 0; i < topologyExits.length; i += 1) {
      const ex = topologyExits[i];
      if (!ex || !ex.name) continue;
      const hardEx = Boolean(ex.schedule_hint && ex.schedule_hint.hard_exhausted === true);
      const primaryProto = Array.isArray(ex.endpoints) && ex.endpoints[0] ? (ex.endpoints[0].protocol || '') : '';
      let detailSig = primaryProto;
      if (st.proxyShowDetail) {
        const protos = Array.isArray(ex.endpoints)
          ? ex.endpoints.map((ep) => (ep && ep.protocol) || '').join(',')
          : '';
        detailSig = protos + ':' + (ex.region || '') + ':' + (ex.traffic_multiplier == null ? '' : String(ex.traffic_multiplier));
      }
      exitSummaryParts.push(
        ex.name + ':' + (ex.online === false ? '0' : '1') + ':' + (hardEx ? '1' : '0') + ':' + detailSig,
      );
    }

    const renderKey = [
      norm,
      routeMode,
      cleanSha,
      locked ? '1' : '0',
      (st.groupSearch || '').trim(),
      st.groupSort,
      normGroupLayout,
      normProxyCols,
      st.hideUnavailable ? '1' : '0',
      st.proxyShowDetail ? '1' : '0',
      wideViewport ? '1' : '0',
      sortingFrozen ? '1' : '0',
      String(timeoutMs),
      locatedNodeKey,
      exitSummaryParts.join('\x1e'),
      groupKeyParts.join('\x1c'),
    ].join('\x1f');

    const gridChildCount = typeof grid.childElementCount === 'number'
      ? grid.childElementCount
      : (grid.children ? grid.children.length : 0);
    if (!forceRebuild && gridChildCount > 0 && st._lastGroupsRenderKey === renderKey) {
      const prevDelays = st._lastGroupsDelaySnapshot || Object.create(null);
      for (const k of Object.keys(delayMap)) {
        if (prevDelays[k] !== delayMap[k]) {
          for (const v of normalizeDelayKeyVariants(k)) st.pendingDelayFlushKeys.add(v);
        }
      }
      for (const k of Object.keys(prevDelays)) {
        if (!Object.prototype.hasOwnProperty.call(delayMap, k)) {
          for (const v of normalizeDelayKeyVariants(k)) st.pendingDelayFlushKeys.add(v);
        }
      }
      st._lastGroupsDelaySnapshot = Object.assign(Object.create(null), delayMap);
      flushPendingDelayDom();
      updateProbeButtonsDom();
      return;
    }

    st._lastGroupsRenderKey = renderKey;
    st._lastGroupsDelaySnapshot = Object.assign(Object.create(null), delayMap);
    st.nodePillRegistry.clear();
    st.nodeDotRegistry.clear();
    st.groupHeaderRttRegistry.clear();
    st.groupProbeBtnRegistry.clear();
    grid.replaceChildren();

    let leftCol = null;
    let rightCol = null;
    if (useTwoColMasonry) {
      grid.className = 'clash-groups-masonry';
      leftCol = document.createElement('div');
      leftCol.className = 'clash-groups-col';
      leftCol.dataset.vpnMasonryCol = 'left';
      rightCol = document.createElement('div');
      rightCol.className = 'clash-groups-col';
      rightCol.dataset.vpnMasonryCol = 'right';
      grid.append(leftCol, rightCol);
    } else {
      grid.className = 'clash-group-stack';
    }

    for (let groupIdx = 0; groupIdx < preparedGroups.length; groupIdx += 1) {
      const { g, isOpen, opts, chain, leafOpt } = preparedGroups[groupIdx];
      const card = document.createElement('div');
      card.className = 'clash-group-card' + (isOpen ? ' is-open' : '');
      card.dataset.vpnGroupName = g.name;
      card.dataset.vpnGroupIndex = String(groupIdx);

      const selExit = exitMetaByOpt.get(leafOpt) || exitMetaByOpt.get(g.selected) || null;
      const selHardExhausted = Boolean(selExit && selExit.schedule_hint && selExit.schedule_hint.hard_exhausted === true);
      const selIsOffline = Boolean(selExit && selExit.online === false);
      const selIsPreset = isPresetProxyName(leafOpt || g.selected);
      const selDelay = selIsPreset
        ? DELAY_UNTESTED
        : resolveGroupHeaderDelayFromMap(g.selected, leafOpt, delayMap, timeoutMs);

      const header = document.createElement('div');
      header.className = 'clash-group-header';
      header.setAttribute('role', 'button');
      header.setAttribute('tabindex', '0');
      header.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
      const toggleOpen = () => {
        st.userTouchedExpandedGroups = true;
        st.expandedGroups[g.name] = !st.expandedGroups[g.name];
        renderGroupsGrid();
      };
      header.addEventListener('click', toggleOpen);
      header.addEventListener('keydown', (e) => {
        if (e && (e.key === 'Enter' || e.key === ' ')) {
          if (typeof e.preventDefault === 'function') e.preventDefault();
          toggleOpen();
        }
      });

      // Row 1: Group Name + Type Badge left; Active Latency + ◎ + ⚡ + Chevron right
      const headRow = document.createElement('div');
      headRow.className = 'clash-group-head-row';

      const left = document.createElement('div');
      left.className = 'clash-group-head-left';
      const title = document.createElement('span');
      title.className = 'clash-group-title';
      title.textContent = g.name;
      title.title = g.name;
      const kindPill = document.createElement('span');
      kindPill.className = 'clash-group-kind-badge';
      kindPill.textContent = kindBadgeLabel(g.kind);
      left.append(title, kindPill);

      const right = document.createElement('div');
      right.className = 'clash-group-head-right';

      let headerRttEl = null;
      if (selHardExhausted) {
        const qEl = document.createElement('span');
        qEl.className = 'clash-node-quota-full';
        qEl.dataset.vpnQuotaFull = '1';
        qEl.textContent = t('vpn.groups.quotaFull', null, 'Quota full');
        right.appendChild(qEl);
      } else if (!selIsPreset && g.kind !== 'load_balance') {
        headerRttEl = document.createElement('span');
        applyDelayToHeaderRttEl(headerRttEl, selDelay, timeoutMs);
        right.appendChild(headerRttEl);
      }

      const locateBtn = document.createElement('button');
      locateBtn.type = 'button';
      locateBtn.className = 'ghost sm clash-group-action-btn clash-group-locate-btn';
      locateBtn.dataset.vpnGroupLocate = g.name;
      const locateTitle = t('vpn.groups.locateActive', null, 'Locate active node');
      locateBtn.textContent = '◎';
      locateBtn.title = locateTitle;
      locateBtn.setAttribute('aria-label', locateTitle);
      locateBtn.disabled = !g.options.length;
      locateBtn.addEventListener('click', (e) => {
        if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
        locateActiveNodeInGroup(g.name, g.selected);
      });
      right.appendChild(locateBtn);

      const groupProbeBtn = document.createElement('button');
      groupProbeBtn.type = 'button';
      groupProbeBtn.className = 'ghost sm clash-group-action-btn clash-group-probe-btn';
      groupProbeBtn.dataset.vpnGroupProbe = g.name;
      const groupProbeTitle = t('vpn.groups.probeGroup', { group: g.name }, 'Test latency for ' + g.name);
      const isGroupBusy = Boolean(st.probingGroups[g.name] > 0);
      groupProbeBtn.textContent = isGroupBusy ? '…' : '⚡';
      groupProbeBtn.title = groupProbeTitle;
      groupProbeBtn.setAttribute('aria-label', groupProbeTitle);
      groupProbeBtn.disabled = isGroupBusy || locked;
      groupProbeBtn.addEventListener('click', (e) => {
        if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
        void runProbe(g.name);
      });
      st.groupProbeBtnRegistry.set(g.name, groupProbeBtn);
      right.appendChild(groupProbeBtn);

      const chev = document.createElement('span');
      chev.className = 'clash-group-chevron' + (isOpen ? ' is-open' : '');
      chev.setAttribute('aria-hidden', 'true');
      const chevSvg = createSvgEl('svg', {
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
      chev.appendChild(chevSvg);
      right.appendChild(chev);

      headRow.append(left, right);
      header.appendChild(headRow);

      // Row 2 (ALWAYS visible in both expanded AND collapsed states!):
      // Left: Status dot + selection chain (`♻️ 自动选择 › Tokyo(Home)`)
      // Right: Always-visible crisp colored status dot strip (active node = hollow ring ○)
      const showChain = chain.length > 0 && g.kind !== 'load_balance';
      let activeDotEl = null;
      if (showChain || opts.length > 0) {
        const subRow = document.createElement('div');
        subRow.className = 'clash-group-sub-row';

        if (showChain) {
          const curWrap = document.createElement('div');
          curWrap.className = 'clash-group-current';
          activeDotEl = document.createElement('span');
          activeDotEl.setAttribute('aria-hidden', 'true');
          applyDelayToActiveDotEl(activeDotEl, selDelay, timeoutMs, {
            hardExhausted: selHardExhausted,
            isOffline: selIsOffline,
            isPreset: selIsPreset,
          });
          const chainEl = document.createElement('span');
          chainEl.className = 'clash-group-chain';
          const chainText = chain.join(' › ');
          chainEl.textContent = chainText;
          chainEl.title = chainText;
          curWrap.append(activeDotEl, chainEl);
          subRow.appendChild(curWrap);
        }

        if (opts.length > 0) {
          const dotStrip = document.createElement('div');
          dotStrip.className = 'clash-group-dots' + (showChain ? '' : ' is-left');
          dotStrip.dataset.vpnGroupDots = g.name;
          for (const opt of opts) {
            const exitMeta = exitMetaByOpt.get(opt) || null;
            const hardExhausted = Boolean(exitMeta && exitMeta.schedule_hint && exitMeta.schedule_hint.hard_exhausted === true);
            const isOffline = Boolean(exitMeta && exitMeta.online === false);
            const isPreset = isPresetProxyName(opt);
            const isSelected = g.selected === opt;
            const delay = !isPreset && Object.prototype.hasOwnProperty.call(delayMap, opt)
              ? delayMap[opt]
              : DELAY_UNTESTED;
            const dot = document.createElement('span');
            dot.dataset.vpnDotNode = opt;
            applyDelayToDotEl(dot, opt, delay, timeoutMs, { isSelected, hardExhausted, isOffline, isPreset });
            if (!isPreset) {
              registerNodeDot(opt, {
                groupName: g.name,
                opt,
                dotEl: dot,
                isSelected,
                hardExhausted,
                isOffline,
                isPreset: false,
              });
            }
            dotStrip.appendChild(dot);
          }
          if (dotStrip.children.length > 0) {
            subRow.appendChild(dotStrip);
          }
        }
        header.appendChild(subRow);
      }

      if (headerRttEl || activeDotEl) {
        st.groupHeaderRttRegistry.set(g.name, {
          selectedOpt: g.selected,
          leafOpt,
          rttEl: headerRttEl,
          activeDotEl,
          hardExhausted: selHardExhausted,
          isOffline: selIsOffline,
          isPreset: selIsPreset,
        });
      }

      card.appendChild(header);

      if (isOpen) {
        const body = document.createElement('div');
        body.className = 'clash-group-body';

        if (!g.options.length) {
          const empty = document.createElement('div');
          empty.className = 'muted small';
          empty.textContent = t('vpn.groups.noExits', null, 'No visible exits granted for this account.');
          body.appendChild(empty);
        } else if (!opts.length) {
          const empty = document.createElement('div');
          empty.className = 'muted small';
          empty.textContent = t('vpn.groups.allHiddenUnavail', null, 'All nodes in this group are currently unavailable.');
          body.appendChild(empty);
        } else {
          const nodeGrid = document.createElement('div');
          nodeGrid.className =
            'clash-node-grid cols-' +
            normalizeProxyCols(st.proxyCols) +
            (st.proxyShowDetail ? ' is-detail' : '');

          for (const opt of opts) {
            const btn = document.createElement('button');
            btn.type = 'button';
            const selected = g.selected === opt;
            const located = Boolean(st.locatedNode && st.locatedNode.group === g.name && st.locatedNode.member === opt);
            const exitMeta = exitMetaByOpt.get(opt) || null;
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
            btn.disabled = !g.editable || locked;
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
            kEl.textContent = optionKindLabel(opt, regionNames, exitMeta, groupByName);
            if (hardExhausted) {
              const qEl = document.createElement('span');
              qEl.className = 'clash-node-quota-full';
              qEl.dataset.vpnQuotaFull = '1';
              qEl.textContent = t('vpn.groups.quotaFull', null, 'Quota full');
              meta.append(kEl, qEl);
            } else if (isPreset) {
              // Clash Verge Rev parity: preset proxies (DIRECT/REJECT/PASS/COMPATIBLE)
              // never probe latency and never display misleading latency badges.
              meta.append(kEl);
            } else {
              const delay = Object.prototype.hasOwnProperty.call(delayMap, opt)
                ? delayMap[opt]
                : DELAY_UNTESTED;
              const rEl = document.createElement('span');
              rEl.dataset.vpnNodePing = opt;
              rEl.dataset.vpnGroupName = g.name;
              rEl.setAttribute('role', 'button');
              rEl.setAttribute('tabindex', '0');
              rEl.title = t('vpn.groups.pingNode', null, 'Click to test latency');
              applyDelayToPillEl(rEl, delay, timeoutMs);
              registerNodePill(opt, { groupName: g.name, opt, pillEl: rEl, cardEl: btn });
              const pingNode = (e) => {
                if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
                if (e && typeof e.preventDefault === 'function') e.preventDefault();
                void runSingleNodeProbe(g.name, opt);
              };
              rEl.addEventListener('click', pingNode);
              rEl.addEventListener('keydown', (e) => {
                if (e && (e.key === 'Enter' || e.key === ' ')) pingNode(e);
              });
              meta.append(kEl, rEl);
            }

            btn.append(top, meta);

            if (st.proxyShowDetail) {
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

            if (g.editable) {
              btn.addEventListener('click', () => handleGroupMemberClick(g.name, opt, g.selected));
            }
            nodeGrid.appendChild(btn);
          }
          body.appendChild(nodeGrid);
        }
        card.appendChild(body);
      }

      if (useTwoColMasonry) {
        if (groupIdx % 2 === 0) leftCol.appendChild(card);
        else rightCol.appendChild(card);
      } else {
        grid.appendChild(card);
      }
    }
  }

  async function closeVpnConnections(connectionId) {
    if (!isPersonalReady() || !isHydratedForSave() || isUnsupportedRuntime() || st.closingConns) return;
    const epoch = currentAuthEpoch();
    st.closingConns = true;
    st.pollSeq += 1;
    clearPollTimer();
    setActionError(null);
    if (st.tab === 'connections') renderLiveConnections();
    try {
      const idParam = connectionId ? String(connectionId) : null;
      const nextStatus = await invoke('cmd_vpn_close_connections', { connectionId: idParam });
      if (!isSessionStillValid(epoch)) return;
      if (nextStatus && typeof nextStatus === 'object' && Object.prototype.hasOwnProperty.call(nextStatus, 'running')) {
        st.localStatus = nextStatus;
        st.hasStatus = true;
        st.statusUpdatedAt = Date.now();
        recordTrafficSample(nextStatus, st.statusUpdatedAt);
        updateRuntimeErrorFromStatus();
      } else if (st.localStatus && Array.isArray(st.localStatus.live_connections)) {
        st.localStatus = Object.assign({}, st.localStatus, {
          live_connections: idParam
            ? st.localStatus.live_connections.filter((c) => c && String(c.id || '') !== idParam)
            : [],
        });
      }
      setNotice(
        idParam
          ? t('vpn.notice.connClosed', null, 'Connection closed.')
          : t('vpn.notice.allConnsClosed', null, 'All active connections closed.'),
      );
      if (st.tab === 'connections') renderConnections();
      else renderActiveTab(false);
    } catch (err) {
      if (!isSessionStillValid(epoch)) return;
      setActionError(t('vpn.err.closeConn', { err: parseErr(err) }, 'Failed to close connection: ' + parseErr(err)));
    } finally {
      st.closingConns = false;
      if (isSessionStillValid(epoch)) {
        if (st.tab === 'connections') renderLiveConnections();
        scheduleNextPoll();
      }
    }
  }

  async function syncVpnCore() {
    if (!isPersonalReady() || st.syncingCore || st.updatingGeo || !isHydratedForSave() || isUnsupportedRuntime()) return;
    st.syncingCore = true;
    st.pollSeq += 1;
    clearPollTimer();
    const epoch = currentAuthEpoch();
    setActionError(null);
    setNotice(null);
    const btn = $('vpn-btn-sync-core');
    if (btn) {
      btn.disabled = true;
      btn.textContent = t('vpn.settings.syncingCore', null, 'Updating Core…');
    }
    try {
      const nextStatus = await invoke('cmd_vpn_sync_core');
      if (!isSessionStillValid(epoch)) return;
      if (nextStatus && typeof nextStatus === 'object' && Object.prototype.hasOwnProperty.call(nextStatus, 'running')) {
        st.localStatus = nextStatus;
        st.hasStatus = true;
        st.statusUpdatedAt = Date.now();
        recordTrafficSample(nextStatus, st.statusUpdatedAt);
        updateRuntimeErrorFromStatus();
      }
      setNotice(
        t(
          'vpn.notice.coreSynced',
          { core: formatCoreEngineLabel(st.localStatus) },
          'Core engine ready: ' + formatCoreEngineLabel(st.localStatus),
        ),
      );
      renderActiveTab(false);
    } catch (err) {
      if (!isSessionStillValid(epoch)) return;
      setActionError(t('vpn.err.syncCore', { err: parseErr(err) }, 'Core update failed: ' + parseErr(err)));
    } finally {
      st.syncingCore = false;
      if (btn) {
        btn.textContent = t('vpn.settings.syncCore', null, 'Check / Update Core');
      }
      renderSaveButtonState();
      if (isSessionStillValid(epoch)) scheduleNextPoll();
    }
  }

  async function updateVpnGeoData() {
    if (!isPersonalReady() || st.updatingGeo || st.syncingCore || st.flushingFakeIp || st.restartingCore || !isHydratedForSave() || isUnsupportedRuntime()) return false;
    st.updatingGeo = true;
    st.pollSeq += 1;
    clearPollTimer();
    const epoch = currentAuthEpoch();
    setActionError(null);
    setNotice(null);
    const btn = $('vpn-btn-update-geo');
    if (btn) {
      btn.disabled = true;
      btn.textContent = t('vpn.settings.updatingGeo', null, 'Updating GeoData…');
    }
    try {
      const res = await vpnApi.updateGeodata();
      if (!isSessionStillValid(epoch)) return false;
      if (res && (res.status === 'unsupported' || res.unsupported)) {
        setActionError(
          res.detail && !res.unknownCommand
            ? res.detail
            : t('vpn.err.geoUnsupported', null, 'GeoData updates are not supported by this daemon version.'),
        );
        return false;
      }
      if (!res || !res.ok || res.status === 'failed') {
        const detail = (res && res.detail) || t('vpn.err.unknown', null, 'Unknown error');
        setActionError(t('vpn.err.geoFailed', { err: detail }, 'GeoData update failed: ' + detail));
        return false;
      }
      if (res.status === 'already_current') {
        setNotice(t('vpn.notice.geoAlreadyCurrent', null, 'GeoIP & GeoSite databases are already up to date.'));
      } else {
        setNotice(t('vpn.notice.geoUpdated', null, 'GeoIP & GeoSite databases refreshed.'));
      }
      if (res.core_restarted || res.status === 'updated') {
        void refreshLive(false);
      }
      return true;
    } catch (err) {
      if (!isSessionStillValid(epoch)) return false;
      setActionError(t('vpn.err.geoFailed', { err: parseErr(err) }, 'GeoData update failed: ' + parseErr(err)));
      return false;
    } finally {
      st.updatingGeo = false;
      if (btn) {
        btn.textContent = t('vpn.settings.updateGeo', null, 'Update GeoData');
      }
      renderSaveButtonState();
      renderControls();
      if (isSessionStillValid(epoch)) scheduleNextPoll();
    }
  }

  function buildLiveConnectionPrivacyContext() {
    const isAdmin = isAdminTopology(st.topology);
    if (isAdmin) return { isAdmin: true };
    const knownEntryNames = new Set();
    const allowedLabels = new Set(['direct', 'reject', 'reject-drop']);

    const ls = st.localStatus;
    const topo = st.topology;
    for (const e of (topo && Array.isArray(topo.entries)) ? topo.entries : []) {
      if (e && e.name) knownEntryNames.add(String(e.name).trim().toLowerCase());
      if (e && e.node_id) knownEntryNames.add(String(e.node_id).trim().toLowerCase());
    }
    for (const el of (ls && Array.isArray(ls.entry_loads)) ? ls.entry_loads : []) {
      if (!el) continue;
      for (const k of ['entry_name', 'name', 'entry_id', 'entry_node_id']) {
        if (el[k]) knownEntryNames.add(String(el[k]).trim().toLowerCase());
      }
    }
    for (const p of (ls && Array.isArray(ls.active_paths)) ? ls.active_paths : []) {
      if (!p) continue;
      if (p.entry_name) knownEntryNames.add(String(p.entry_name).trim().toLowerCase());
      if (p.entry_node_id) knownEntryNames.add(String(p.entry_node_id).trim().toLowerCase());
      if (p.entry_id) knownEntryNames.add(String(p.entry_id).trim().toLowerCase());
      if (p.chain_name) knownEntryNames.add(String(p.chain_name).trim().toLowerCase());
      for (const h of Array.isArray(p.hop_names) ? p.hop_names : []) {
        if (h) knownEntryNames.add(String(h).trim().toLowerCase());
      }
      if (p.group) allowedLabels.add(String(p.group).trim().toLowerCase());
      if (p.target) {
        const tgt = String(p.target).trim();
        allowedLabels.add(tgt.toLowerCase());
        allowedLabels.add(('📍 ' + tgt).toLowerCase());
      }
    }

    const draft = drafts.get('local');
    const visibleGroups = buildVisibleTemplateGroups(
      topo,
      activeTemplatePayload() || normalizeTemplatePreset(draft.template_preset),
      draft.group_selections || {},
      ls,
      buildLocalGroupResolutionOpts(draft),
    );
    for (const g of visibleGroups) {
      if (g && g.name) allowedLabels.add(String(g.name).trim().toLowerCase());
      for (const opt of (g && Array.isArray(g.options)) ? g.options : []) {
        if (opt) allowedLabels.add(String(opt).trim().toLowerCase());
      }
    }
    for (const ex of (topo && Array.isArray(topo.exits)) ? topo.exits : []) {
      if (!ex || !ex.name) continue;
      const nm = String(ex.name).trim();
      allowedLabels.add(nm.toLowerCase());
      allowedLabels.add(('📍 ' + nm).toLowerCase());
    }
    for (const ex of extractLocalMeshExitNodes(ls)) {
      const nm = typeof ex === 'string' ? ex.trim() : String((ex && ex.name) || '').trim();
      if (!nm) continue;
      allowedLabels.add(nm.toLowerCase());
      allowedLabels.add(('📍 ' + nm).toLowerCase());
    }
    return { isAdmin: false, knownEntryNames, allowedLabels };
  }

  function renderLiveConnections() {
    if (connectionsCtrl) {
      connectionsCtrl.renderLiveConnections();
      return;
    }
    const list = $('vpn-live-conns-list');
    const emptyEl = $('vpn-live-conns-empty');
    const countEl = $('vpn-live-conns-count');
    const closeAllBtn = $('vpn-btn-close-all-conns');
    const ls = st.localStatus;
    const active = Boolean(ls && ls.running && normalizeGatewayMode(ls.gateway_mode) !== 'off');
    const privacyCtx = buildLiveConnectionPrivacyContext();
    const allConns = active ? normalizeLiveConnections(ls, privacyCtx) : [];
    const filtered = filterLiveConnections(allConns, st.connSearch);
    const locked = !isHydratedForSave() || isUnsupportedRuntime();

    if (countEl) countEl.textContent = String(allConns.length);
    if (closeAllBtn) {
      closeAllBtn.disabled = locked || !active || allConns.length === 0 || st.closingConns;
    }
    if (emptyEl) {
      emptyEl.hidden = filtered.length > 0;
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
    if (!list) return;
    list.replaceChildren();
    if (!filtered.length) return;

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
    list.appendChild(head);

    const maxShow = 200;
    const shown = filtered.slice(0, maxShow);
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
      procCell.textContent = conn.process || '—';
      procCell.title = conn.process || '';

      const trafficCell = document.createElement('span');
      trafficCell.className = 'mono vpn-live-conn-traffic';
      trafficCell.textContent = '↑ ' + formatTrafficBytes(conn.upload) + ' / ↓ ' + formatTrafficBytes(conn.download);

      const closeBtn = document.createElement('button');
      closeBtn.type = 'button';
      closeBtn.className = 'ghost sm vpn-conn-close-btn';
      const closeLabel = t('vpn.connections.close', null, 'Close');
      closeBtn.textContent = '×';
      closeBtn.title = closeLabel;
      closeBtn.setAttribute('aria-label', closeLabel);
      closeBtn.disabled = locked || !conn.id || st.closingConns;
      const cid = conn.id;
      closeBtn.addEventListener('click', () => void closeVpnConnections(cid));

      row.append(hostCell, ruleCell, chainCell, procCell, trafficCell, closeBtn);
      list.appendChild(row);
    }

    if (filtered.length > maxShow) {
      const foot = document.createElement('div');
      foot.className = 'muted small vpn-rules-footer';
      foot.textContent = t(
        'vpn.connections.truncated',
        { shown: shown.length, total: filtered.length },
        'Showing ' + shown.length + ' of ' + filtered.length + ' connections — filter to narrow.',
      );
      list.appendChild(foot);
    }
  }

  function renderConnections() {
    renderLiveConnections();
    const list = $('vpn-connections-list');
    const summaryEl = $('vpn-conn-summary');
    const entriesCard = $('vpn-conn-entries-card');
    const entriesBox = $('vpn-conn-entry-loads');
    const entriesCountEl = $('vpn-conn-entries-count');
    const pathsTitleEl = $('vpn-conn-paths-title');
    const ls = st.localStatus;
    const isAdmin = isAdminTopology(st.topology);
    const entries = isAdmin ? ((st.topology && st.topology.entries) || []) : [];

    // Strictly hide Multi-Entry Load Balancing from ordinary users; render zone-grouped for Admins.
    if (entriesCard) entriesCard.hidden = !isAdmin;
    if (isAdmin) {
      const entryData = normalizeEntryLoads(ls, st.topology, st.adminNodes);
      if (entriesCountEl) {
        entriesCountEl.textContent = t(
          'vpn.connections.entriesCount',
          { count: entryData.items.length },
          entryData.items.length + ' entries',
        );
      }
      renderEntryLoadsByZoneInto(entriesBox, entryData);
    } else {
      if (entriesCountEl) entriesCountEl.textContent = '0';
      if (entriesBox) entriesBox.replaceChildren();
    }

    if (pathsTitleEl) {
      pathsTitleEl.textContent = isAdmin
        ? t('vpn.connections.title', null, 'Active Smart Route Paths')
        : t('vpn.connections.exitPathsTitle', null, 'Active Exit Paths');
    }

    if (!list) return;
    if (summaryEl) {
      const flowsText = ls
        ? t('vpn.stat.flowsFmt', { tcp: ls.active_flows_tcp || 0, udp: ls.active_flows_udp || 0 }, 'TCP ' + (ls.active_flows_tcp || 0) + ' · UDP ' + (ls.active_flows_udp || 0))
        : '';
      const active = Boolean(ls && ls.running && normalizeGatewayMode(ls.gateway_mode) !== 'off');
      const speedText = active && (st.currentSpeedTx > 0 || st.currentSpeedRx > 0)
        ? '↑ ' + formatSpeedBps(st.currentSpeedTx) + ' · ↓ ' + formatSpeedBps(st.currentSpeedRx) + ' · '
        : '';
      summaryEl.textContent = ls
        ? speedText + (fmtBytes ? fmtBytes(ls.bytes_tx) + ' ↑ / ' + fmtBytes(ls.bytes_rx) + ' ↓ · ' : '') + flowsText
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
      row.className = 'vpn-path-row ' + (p.healthy ? 'is-healthy' : 'is-degraded');
      const head = document.createElement('div');
      head.className = 'vpn-path-row-head';
      const left = document.createElement('div');
      left.className = 'vpn-path-row-left';
      const grp = document.createElement('strong');
      grp.className = 'vpn-path-title';
      grp.textContent = (p.group || GROUP_NODE_SELECT) + ' → ' + (p.target || '—');
      left.appendChild(grp);
      if (isAdmin && p.chain_name) {
        const ch = document.createElement('span');
        ch.className = 'vpn-path-meta muted small';
        ch.textContent = p.chain_name;
        left.appendChild(ch);
      }
      const tcNorm = normalizeTrafficClass(p.traffic_class);
      if (tcNorm) {
        const tcEl = document.createElement('span');
        tcEl.className = 'vpn-tc-badge' + (['interactive', 'bulk', 'udp'].includes(tcNorm) ? ' is-' + tcNorm : '');
        tcEl.textContent = trafficClassDisplayLabel(tcNorm);
        left.appendChild(tcEl);
      }
      const flowCount = p.active_flows != null ? Number(p.active_flows) : null;
      if (flowCount != null && Number.isFinite(flowCount) && flowCount > 0) {
        const flEl = document.createElement('span');
        flEl.className = 'vpn-path-meta muted small mono';
        flEl.textContent = t('vpn.connections.activeFlows', { count: flowCount }, flowCount + ' flows');
        left.appendChild(flEl);
      }
      const right = document.createElement('div');
      right.className = 'vpn-path-row-right';
      const rtt = document.createElement('span');
      rtt.className = 'clash-rtt ' + rttTierClass(p.rtt_ms);
      rtt.textContent = formatRttMs(p.rtt_ms);
      const health = document.createElement('span');
      health.className = 'vpn-path-health ' + (p.healthy ? 'is-ok' : 'is-warn');
      const hDot = document.createElement('span');
      hDot.className = 'dot ' + (p.healthy ? 'dot-on' : 'dot-warn');
      const hTxt = document.createElement('span');
      hTxt.textContent = p.healthy
        ? t('vpn.conn.healthy', null, 'Healthy')
        : t('vpn.conn.degraded', null, 'Degraded');
      health.append(hDot, hTxt);
      right.append(rtt, health);
      head.append(left, right);
      const detail = document.createElement('div');
      detail.className = 'muted small mono vpn-path-detail';
      detail.textContent = formatActivePath(p, entries, { hideEntryInfra: !isAdmin });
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
    const targetBase = res.target || res.action || GROUP_FINAL;
    tgt.textContent = res.resolved_outbound && res.resolved_outbound !== targetBase
      ? targetBase + ' → ' + res.resolved_outbound
      : targetBase;
    testEl.append(qSpan, arr, tgt);

    const srcChip = document.createElement('span');
    srcChip.className = 'chip chip-muted mono';
    const srcName = ruleSourceLabel(res.rule_source || (res.rule && res.rule.source) || 'default');
    srcChip.textContent = res.matched_rule ? (srcName + ' · ' + res.matched_rule) : srcName;
    testEl.appendChild(srcChip);

    const previewChip = document.createElement('span');
    previewChip.className = 'chip chip-muted vpn-compact-chip';
    previewChip.textContent = t('vpn.rules.localPreviewBadge', null, 'Local Preview');
    testEl.appendChild(previewChip);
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
    const routeMode = normalizeRouteMode(draft.route_mode);
    const customRules = Array.isArray(draft.custom_rules) ? draft.custom_rules.slice() : [];
    const tpl = activeTemplatePayload();
    const tplRules = resolveTemplateRulesForDisplay(tpl, st.localStatus, draft.template_preset);
    const normPreset = normalizeTemplatePreset(draft.template_preset);
    const allGroups = getCachedVisibleTemplateGroups(
      st.topology,
      tpl || normPreset,
      draft.group_selections || {},
      st.localStatus,
      buildLocalGroupResolutionOpts(draft),
    );
    const primaryGroupName = primaryGroupNameForMode(routeMode, allGroups);
    const primaryGroupObj = allGroups.find((g) => g && g.name === primaryGroupName) || null;
    const resolvedGlobalOutbound = routeMode === 'global' && primaryGroupObj && primaryGroupObj.selected
      ? primaryGroupObj.selected
      : null;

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
          route_mode: routeMode,
          active_group: primaryGroupName,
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
        route_mode: routeMode,
        active_group: primaryGroupName,
        adblock_enabled: Boolean(draft.adblock_enabled),
      });
    }
    if (evalObj && routeMode === 'global' && resolvedGlobalOutbound && evalObj.action !== 'DIRECT' && evalObj.action !== 'REJECT') {
      evalObj = Object.assign({}, evalObj, { resolved_outbound: resolvedGlobalOutbound });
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

  function isMihomoRunning(status) {
    const ls = status !== undefined ? status : st.localStatus;
    if (!ls || !ls.running || normalizeGatewayMode(ls.gateway_mode) === 'off') return false;
    const engine = String(ls.core_engine || '').trim().toLowerCase();
    if (engine && !engine.includes('mihomo')) return false;
    return true;
  }

  function switchRulesSubTab(next, opts) {
    const sub = next === 'providers' ? 'providers' : 'rules';
    st.rulesSubTab = sub;
    document.querySelectorAll('#vpn-rules-subtabs .vpn-seg-btn').forEach((btn) => {
      const active = btn.dataset.vpnRulesSub === sub;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    const rulesPanel = $('vpn-rules-subpanel-rules');
    const provPanel = $('vpn-rules-subpanel-providers');
    if (rulesPanel) rulesPanel.hidden = sub !== 'rules';
    if (provPanel) provPanel.hidden = sub !== 'providers';
    const addToggleBtn = $('vpn-btn-rule-add-toggle');
    if (addToggleBtn) addToggleBtn.hidden = sub !== 'rules';
    const updAllBtn = $('vpn-btn-providers-update-all');
    if (updAllBtn) updAllBtn.hidden = sub !== 'providers';
    const testInput = $('vpn-rule-test-input');
    if (testInput) testInput.hidden = sub !== 'rules';
    const tools = $('vpn-rules-tools');
    if (tools) tools.classList.toggle('is-providers', sub === 'providers');
    const searchEl = $('vpn-rule-search');
    if (searchEl) {
      searchEl.placeholder = sub === 'providers'
        ? t('vpn.rules.providersSearchPlaceholder', null, 'Search rule providers (name, behavior, vehicle)…')
        : t('vpn.rules.searchPlaceholder', null, 'Search rules (domain, IP, policy)…');
    }
    if (!(opts && opts.skipRender)) {
      renderRules();
    }
  }

  function isUnsupportedCommandError(err) {
    const msg = parseErr(err).toLowerCase();
    return (
      msg.includes('not found') ||
      msg.includes('unknown command') ||
      msg.includes('not implemented') ||
      msg.includes('unrecognized') ||
      msg.includes('unsupported')
    );
  }

  async function refreshRuleProvider(providerName, opts) {
    const name = String(providerName || '').trim();
    if (!name || !isPersonalReady() || !isHydratedForSave() || isUnsupportedRuntime()) return { ok: false, unsupported: false };
    if (!isMihomoRunning()) {
      setNotice(t('vpn.rules.providersStoppedHint', null, 'Mihomo core is stopped. Start VPN to inspect live rule counts and update providers.'));
      return { ok: false, unsupported: false };
    }
    if (st.refreshingRuleProviders[name]) return { ok: false, unsupported: false };
    const epoch = currentAuthEpoch();
    const seq = st.providerRefreshSeq;
    st.refreshingRuleProviders[name] = true;
    if (st.tab === 'rules' && st.rulesSubTab === 'providers') renderRuleProviders();
    try {
      await invoke('cmd_vpn_refresh_rule_provider', { name });
      if (!isSessionStillValid(epoch) || seq !== st.providerRefreshSeq) return { ok: false, unsupported: false };
      if (!(opts && opts.silent)) {
        setActionError(null);
        setNotice(t('vpn.rules.providerUpdatedNotice', { name }, 'Rule provider “' + name + '” updated.'));
        await refreshLive(false);
      }
      return { ok: true, unsupported: false };
    } catch (err) {
      if (!isSessionStillValid(epoch) || seq !== st.providerRefreshSeq) return { ok: false, unsupported: false, error: '' };
      if (isUnsupportedCommandError(err)) {
        if (!(opts && opts.silent)) {
          setNotice(t('vpn.rules.providerRefreshUnsupported', null, 'Rule provider refresh is not supported by this local daemon version.'));
        }
        return { ok: false, unsupported: true, error: '' };
      }
      const errMsg = parseErr(err);
      if (!(opts && opts.silent)) {
        setActionError(errMsg);
      }
      return { ok: false, unsupported: false, error: errMsg };
    } finally {
      delete st.refreshingRuleProviders[name];
      if (isSessionStillValid(epoch) && st.tab === 'rules' && st.rulesSubTab === 'providers') {
        renderRuleProviders();
      }
    }
  }

  async function refreshAllRuleProviders() {
    if (!isPersonalReady() || !isHydratedForSave() || isUnsupportedRuntime() || st.refreshingAllProviders) return;
    if (!isMihomoRunning()) {
      setNotice(t('vpn.rules.providersStoppedHint', null, 'Mihomo core is stopped. Start VPN to inspect live rule counts and update providers.'));
      return;
    }
    const draft = drafts.get('local');
    const tpl = activeTemplatePayload();
    const tplRules = resolveTemplateRulesForDisplay(tpl, st.localStatus, draft.template_preset);
    const providers = extractRuleProviders(st.localStatus, tpl, (draft.custom_rules || []).concat(tplRules));
    if (!providers.length) return;

    const epoch = currentAuthEpoch();
    const seq = ++st.providerRefreshSeq;
    st.refreshingAllProviders = true;
    setActionError(null);
    if (st.tab === 'rules' && st.rulesSubTab === 'providers') renderRuleProviders();

    let updatedCount = 0;
    let failedCount = 0;
    let firstError = '';
    let sawUnsupported = false;
    try {
      const queue = providers.map((p) => p.name);
      const concurrency = Math.min(4, queue.length);
      let cursor = 0;
      const runWorker = async () => {
        while (cursor < queue.length && !sawUnsupported) {
          if (!isSessionStillValid(epoch) || seq !== st.providerRefreshSeq) return;
          const nm = queue[cursor++];
          const res = await refreshRuleProvider(nm, { silent: true });
          if (res.unsupported) {
            sawUnsupported = true;
            return;
          }
          if (res.ok) {
            updatedCount += 1;
          } else {
            failedCount += 1;
            if (!firstError && res.error) firstError = res.error;
          }
        }
      };
      const workers = [];
      for (let i = 0; i < concurrency; i++) workers.push(runWorker());
      await Promise.all(workers);
      if (!isSessionStillValid(epoch) || seq !== st.providerRefreshSeq) return;
      if (sawUnsupported) {
        setNotice(t('vpn.rules.providerRefreshUnsupported', null, 'Rule provider refresh is not supported by this local daemon version.'));
      } else if (updatedCount > 0 && failedCount === 0) {
        setNotice(t('vpn.rules.providersAllUpdatedNotice', { count: updatedCount }, 'Updated ' + updatedCount + ' rule providers.'));
        await refreshLive(false);
      } else if (updatedCount > 0 && failedCount > 0) {
        setNotice(t('vpn.rules.providersAllUpdatedNotice', { count: updatedCount }, 'Updated ' + updatedCount + ' rule providers.'));
        setActionError(
          firstError
            ? `${failedCount} rule providers failed to refresh (${firstError})`
            : `${failedCount} rule providers failed to refresh.`,
        );
        await refreshLive(false);
      } else if (failedCount > 0) {
        setActionError(
          firstError || t('vpn.rules.providersRefreshFailed', null, 'Failed to refresh rule providers.'),
        );
      }
    } finally {
      if (seq === st.providerRefreshSeq) {
        st.refreshingAllProviders = false;
        if (isSessionStillValid(epoch) && st.tab === 'rules' && st.rulesSubTab === 'providers') {
          renderRuleProviders();
        }
      }
    }
  }

  function renderRuleProviders(precomputedProviders) {
    const draft = drafts.get('local');
    const tpl = activeTemplatePayload();
    const tplRules = resolveTemplateRulesForDisplay(tpl, st.localStatus, draft.template_preset);
    const allRuleLines = (Array.isArray(draft.custom_rules) ? draft.custom_rules : []).concat(tplRules);
    const allProviders = Array.isArray(precomputedProviders)
      ? precomputedProviders
      : extractRuleProviders(st.localStatus, tpl, allRuleLines);

    const provCountEl = $('vpn-rule-providers-count');
    if (provCountEl) provCountEl.textContent = String(allProviders.length);

    const running = isMihomoRunning();
    const locked = !isHydratedForSave() || isUnsupportedRuntime();
    const updAllBtn = $('vpn-btn-providers-update-all');
    if (updAllBtn) {
      updAllBtn.disabled = locked || !running || !allProviders.length || st.refreshingAllProviders;
      updAllBtn.textContent = st.refreshingAllProviders
        ? t('vpn.rules.providerUpdating', null, 'Updating…')
        : t('vpn.rules.providersUpdateAll', null, 'Update All');
    }

    const statusBar = $('vpn-rule-providers-status');
    if (statusBar) {
      statusBar.hidden = running || !allProviders.length;
      if (!running && allProviders.length) {
        statusBar.textContent = t(
          'vpn.rules.providersStoppedHint',
          null,
          'Mihomo core is stopped. Start VPN to inspect live rule counts and update providers.',
        );
      }
    }

    const q = (st.ruleSearch || '').trim().toLowerCase();
    const filtered = q
      ? allProviders.filter((p) =>
          p.name.toLowerCase().includes(q) ||
          p.behavior.toLowerCase().includes(q) ||
          p.vehicleType.toLowerCase().includes(q) ||
          (p.format && p.format.toLowerCase().includes(q)) ||
          (p.url && p.url.toLowerCase().includes(q)))
      : allProviders;

    const list = $('vpn-rule-providers-list');
    const empty = $('vpn-rule-providers-empty');
    if (empty) {
      empty.hidden = filtered.length > 0;
      if (!filtered.length) {
        empty.textContent = q
          ? t('vpn.rules.providersSearchEmpty', { query: st.ruleSearch.trim() }, 'No rule providers match “' + st.ruleSearch.trim() + '”.')
          : t('vpn.rules.providersEmpty', null, 'No rule providers configured for the active template.');
      }
    }
    if (!list) return;
    list.replaceChildren();

    for (const p of filtered) {
      const card = document.createElement('div');
      card.className = 'vpn-provider-card';
      card.dataset.vpnRuleProvider = p.name;

      const head = document.createElement('div');
      head.className = 'vpn-provider-head';
      const nm = document.createElement('span');
      nm.className = 'vpn-provider-name mono';
      nm.textContent = p.name;
      nm.title = p.url || p.path || p.name;

      const updBtn = document.createElement('button');
      updBtn.type = 'button';
      updBtn.className = 'secondary sm';
      updBtn.dataset.vpnProviderRefresh = p.name;
      const busy = Boolean(st.refreshingRuleProviders[p.name]) || st.refreshingAllProviders;
      updBtn.disabled = locked || !running || busy;
      updBtn.textContent = busy
        ? t('vpn.rules.providerUpdating', null, 'Updating…')
        : t('vpn.rules.providerUpdate', null, 'Update');
      const pName = p.name;
      updBtn.addEventListener('click', () => void refreshRuleProvider(pName));
      head.append(nm, updBtn);

      const badges = document.createElement('div');
      badges.className = 'vpn-provider-badges';
      const behChip = document.createElement('span');
      const behCls = p.behavior === 'ipcidr' ? 'is-ip' : (p.behavior === 'classical' ? 'is-geo' : 'is-domain');
      behChip.className = 'vpn-rule-type-pill mono ' + behCls;
      behChip.textContent = p.behavior;
      const vehChip = document.createElement('span');
      vehChip.className = 'vpn-rule-type-pill mono is-other';
      vehChip.textContent = p.vehicleType;
      badges.append(behChip, vehChip);
      if (p.format) {
        const fmtChip = document.createElement('span');
        fmtChip.className = 'vpn-rule-type-pill mono is-ruleset';
        fmtChip.textContent = p.format;
        badges.appendChild(fmtChip);
      }

      const foot = document.createElement('div');
      foot.className = 'vpn-provider-foot mono';
      const cntEl = document.createElement('span');
      cntEl.textContent = p.ruleCount !== null
        ? t('vpn.rules.providerCountFmt', { count: p.ruleCount }, p.ruleCount + ' rules')
        : t('vpn.rules.providerNotLoaded', null, 'Pending start');
      const updEl = document.createElement('span');
      updEl.textContent = p.updatedAt
        ? t('vpn.rules.providerUpdatedFmt', { time: p.updatedAt }, 'Updated ' + p.updatedAt)
        : '—';
      foot.append(cntEl, updEl);

      card.append(head, badges, foot);
      list.appendChild(card);
    }
  }

  function renderRules() {
    const draft = drafts.get('local');
    const customRules = Array.isArray(draft.custom_rules) ? draft.custom_rules : [];
    const tpl = activeTemplatePayload();
    const tplRules = resolveTemplateRulesForDisplay(tpl, st.localStatus, draft.template_preset);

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

    const providers = extractRuleProviders(st.localStatus, tpl, customRules.concat(tplRules));
    const count = $('vpn-rules-count');
    if (count) count.textContent = String(allRows.length);
    const provCount = $('vpn-rule-providers-count');
    if (provCount) provCount.textContent = String(providers.length);

    if (st.rulesSubTab === 'providers') {
      renderRuleProviders(providers);
      return;
    }

    renderRuleTestBanner();

    const addBar = $('vpn-rule-add-bar');
    if (addBar) addBar.hidden = !st.ruleAddOpen;

    const q = (st.ruleSearch || '').trim().toLowerCase();
    const filtered = q
      ? allRows.filter((r) =>
          r.type.toLowerCase().includes(q) ||
          r.payload.toLowerCase().includes(q) ||
          r.target.toLowerCase().includes(q))
      : allRows;

    const list = $('vpn-rules-list');
    const empty = $('vpn-rules-empty');
    if (empty) empty.hidden = filtered.length > 0;
    if (!list) return;
    list.replaceChildren();
    if (!filtered.length) return;

    const head = document.createElement('div');
    head.className = 'vpn-rules-row is-head';
    for (const [k, fb] of [
      ['vpn.rules.colIndex', '#'],
      ['vpn.rules.colType', 'Type'],
      ['vpn.rules.colPayload', 'Payload'],
      ['vpn.rules.colPolicy', 'Policy Group'],
    ]) {
      const hc = document.createElement('span');
      hc.textContent = t(k, null, fb);
      head.appendChild(hc);
    }
    head.appendChild(document.createElement('span'));
    list.appendChild(head);

    const maxShow = st.rulesShowAll ? filtered.length : 250;
    const shown = filtered.slice(0, maxShow);
    for (let i = 0; i < shown.length; i++) {
      const row = shown[i];
      const tr = document.createElement('div');
      tr.className = 'vpn-rules-row' + (row.source === 'custom' ? ' is-custom' : '');

      const idxEl = document.createElement('span');
      idxEl.className = 'vpn-rule-index mono';
      idxEl.textContent = String(i + 1);

      const typeCell = document.createElement('span');
      typeCell.className = 'vpn-rule-type-cell';
      if (row.source === 'custom') {
        const cDot = document.createElement('span');
        cDot.className = 'vpn-rule-custom-dot';
        cDot.title = t('vpn.rules.sourceCustom', null, 'Custom');
        typeCell.appendChild(cDot);
      }
      const typePill = document.createElement('span');
      typePill.className = 'vpn-rule-type-pill mono ' + ruleTypeClass(row.type);
      typePill.textContent = row.type;
      typeCell.appendChild(typePill);

      const payEl = document.createElement('span');
      payEl.className = 'mono vpn-rules-payload';
      payEl.textContent = row.payload;
      payEl.title = row.payload + ' — ' + t('vpn.rules.copyHint', null, 'Click to copy');
      const copyVal = row.payload;
      payEl.addEventListener('click', () => {
        if (!copyVal || copyVal === '*') return;
        const doCopy = () => {
          if (R && typeof R.copyText === 'function') return R.copyText(copyVal);
          if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
            return navigator.clipboard.writeText(copyVal).then(() => true).catch(() => false);
          }
          return Promise.resolve(false);
        };
        void Promise.resolve(doCopy()).then((ok) => {
          if (ok) {
            payEl.classList.add('is-copied');
            setNotice(t('vpn.rules.copied', null, 'Copied') + ': ' + copyVal);
          }
        });
      });

      const tgtEl = document.createElement('span');
      const tgtUpper = String(row.target || '').toUpperCase();
      const tgtCls = tgtUpper === 'DIRECT'
        ? 'chip-ok'
        : (tgtUpper === 'REJECT' || tgtUpper === 'REJECT-DROP' ? 'chip-err' : 'chip-muted');
      tgtEl.className = 'chip ' + tgtCls + ' vpn-rules-target';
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
      tr.append(idxEl, typeCell, payEl, tgtEl, actEl);
      list.appendChild(tr);
    }

    if (filtered.length > shown.length) {
      const foot = document.createElement('div');
      foot.className = 'muted small vpn-rules-footer';
      const txt = document.createElement('span');
      txt.textContent = t(
        'vpn.rules.truncated',
        { shown: shown.length, total: filtered.length },
        'Showing ' + shown.length + ' of ' + filtered.length + ' rules — refine search to narrow.',
      );
      const showAllBtn = document.createElement('button');
      showAllBtn.type = 'button';
      showAllBtn.className = 'ghost sm';
      showAllBtn.textContent = t('vpn.rules.showAll', { total: filtered.length }, 'Show all ' + filtered.length + ' rules');
      showAllBtn.addEventListener('click', () => {
        st.rulesShowAll = true;
        renderRules();
      });
      foot.append(txt, showAllBtn);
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
        name: (c && c.name) || t('vpn.preset.xboard', null, 'Smart Groups'),
        description: (c && c.description) || '',
        group_count: (c && c.groups ? c.groups.length : 0),
        rule_count: (c && c.rules ? c.rules.length : 0),
        sha256: (c && c.sha256) || '',
      });
    }
    if (!byId.has(NONE_TEMPLATE_PRESET)) {
      byId.set(NONE_TEMPLATE_PRESET, {
        id: NONE_TEMPLATE_PRESET,
        name: t('vpn.preset.none', null, 'Single'),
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
      nm.textContent = id === NONE_TEMPLATE_PRESET ? t('vpn.preset.none', null, 'Single') : (tpl.name || id);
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

  function markAdminDraftDirty(draftObj) {
    if (!draftObj) return;
    draftObj.dirty = true;
    draftObj.editRev = (draftObj.editRev || 0) + 1;
    syncVpnDraftLease();
  }

  function makeAdminNodeDraftFromServer(node) {
    const cc = node && node.carrier_config && typeof node.carrier_config === 'object'
      ? node.carrier_config
      : null;
    const rawQuotaBytes = cc && cc.monthly_quota_bytes != null && Number.isFinite(Number(cc.monthly_quota_bytes))
      ? Number(cc.monthly_quota_bytes)
      : null;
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
      carrier_config: {
        priority: cc && typeof cc.priority === 'number' && Number.isFinite(cc.priority)
          ? String(cc.priority)
          : String(DEFAULT_VPN_NODE_PRIORITY),
        cpu_cores: cc && cc.cpu_cores != null ? String(cc.cpu_cores) : '',
        memory_mb: cc && cc.memory_mb != null ? String(cc.memory_mb) : '',
        max_bandwidth_mbps: cc && cc.max_bandwidth_mbps != null ? String(cc.max_bandwidth_mbps) : '',
        billing_mode: (cc && CARRIER_BILLING_MODES.includes(cc.billing_mode))
          ? cc.billing_mode
          : 'bidirectional_2x',
        monthly_quota_gb: bytesToDisplayGbStr(rawQuotaBytes),
        raw_monthly_quota_bytes: rawQuotaBytes,
        monthly_quota_edited: false,
        quota_reset_day: cc && typeof cc.quota_reset_day === 'number' && Number.isFinite(cc.quota_reset_day)
          ? String(cc.quota_reset_day)
          : '1',
        soft_limit_pct: cc && typeof cc.soft_limit_pct === 'number' && Number.isFinite(cc.soft_limit_pct)
          ? String(cc.soft_limit_pct)
          : String(DEFAULT_VPN_NODE_SOFT_LIMIT_PCT),
        hard_limit_pct: cc && typeof cc.hard_limit_pct === 'number' && Number.isFinite(cc.hard_limit_pct)
          ? String(cc.hard_limit_pct)
          : String(DEFAULT_VPN_NODE_HARD_LIMIT_PCT),
        traffic_policy: (cc && CARRIER_TRAFFIC_POLICIES.includes(cc.traffic_policy))
          ? cc.traffic_policy
          : 'all',
      },
      dirty: false,
      editRev: 0,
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
    const rawMaxFlows =
      m.max_concurrent_flows !== null &&
      m.max_concurrent_flows !== undefined &&
      m.max_concurrent_flows !== '' &&
      Number.isFinite(Number(m.max_concurrent_flows))
        ? Math.max(0, Math.floor(Number(m.max_concurrent_flows)))
        : null;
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
      editRev: 0,
    };
  }

  function ensureAdminNodeDraft(node) {
    if (!st.adminNodeDrafts[node.node_id]) {
      st.adminNodeDrafts[node.node_id] = makeAdminNodeDraftFromServer(node);
    }
    const nd = st.adminNodeDrafts[node.node_id];
    if (!nd.carrier_config || typeof nd.carrier_config !== 'object') {
      nd.carrier_config = makeAdminNodeDraftFromServer(node).carrier_config;
    }
    return nd;
  }

  function closeAdminNodeDrawer(force) {
    const curId = st.adminDrawerNodeId;
    if (!curId) return true;
    const nd = st.adminNodeDrafts[curId];
    if (!force && nd && nd.dirty) {
      st.adminDrawerConfirmDiscard = true;
      st.adminDrawerPendingSwitchId = null;
      const bar = $('vpn-admin-drawer-discard-bar');
      if (bar) bar.hidden = false;
      return false;
    }
    st.adminDrawerNodeId = null;
    st.adminDrawerConfirmDiscard = false;
    st.adminDrawerPendingSwitchId = null;
    const drawer = $('vpn-admin-node-drawer');
    if (drawer) drawer.hidden = true;
    const body = $('vpn-admin-drawer-body');
    if (body) body.replaceChildren();
    const bar = $('vpn-admin-drawer-discard-bar');
    if (bar) bar.hidden = true;
    if (st.tab === 'admin' && st.adminSubTab === 'nodes') {
      renderAdminNodes();
    }
    return true;
  }

  function openAdminNodeDrawer(nodeId) {
    const target = st.adminNodes.find((n) => n && n.node_id === nodeId);
    if (!target) return false;
    if (st.adminDrawerNodeId && st.adminDrawerNodeId !== nodeId) {
      const curNd = st.adminNodeDrafts[st.adminDrawerNodeId];
      if (curNd && curNd.dirty) {
        st.adminDrawerConfirmDiscard = true;
        st.adminDrawerPendingSwitchId = nodeId;
        const bar = $('vpn-admin-drawer-discard-bar');
        if (bar) bar.hidden = false;
        return false;
      }
    }
    st.adminDrawerNodeId = nodeId;
    st.adminDrawerConfirmDiscard = false;
    st.adminDrawerPendingSwitchId = null;
    renderAdminNodes();
    return true;
  }

  function resetAdminNodeDraft(nodeId) {
    const target = st.adminNodes.find((n) => n && n.node_id === nodeId);
    if (!target) return;
    st.adminNodeDrafts[nodeId] = makeAdminNodeDraftFromServer(target);
    st.adminDrawerConfirmDiscard = false;
    syncVpnDraftLease();
    renderAdminNodes();
  }

  function discardAdminDrawerChangesAndProceed() {
    const curId = st.adminDrawerNodeId;
    const pendingNext = st.adminDrawerPendingSwitchId;
    if (curId) {
      const target = st.adminNodes.find((n) => n && n.node_id === curId);
      if (target) {
        st.adminNodeDrafts[curId] = makeAdminNodeDraftFromServer(target);
      } else {
        delete st.adminNodeDrafts[curId];
      }
      syncVpnDraftLease();
    }
    st.adminDrawerConfirmDiscard = false;
    st.adminDrawerPendingSwitchId = null;
    if (pendingNext && st.adminNodes.some((n) => n && n.node_id === pendingNext)) {
      st.adminDrawerNodeId = pendingNext;
      renderAdminNodes();
    } else {
      closeAdminNodeDrawer(true);
    }
  }

  function renderAdminNodeDrawer() {
    const drawer = $('vpn-admin-node-drawer');
    const body = $('vpn-admin-drawer-body');
    if (!drawer || !body) return;

    const node = st.adminDrawerNodeId
      ? st.adminNodes.find((n) => n && n.node_id === st.adminDrawerNodeId) || null
      : null;
    if (!node) {
      st.adminDrawerNodeId = null;
      st.adminDrawerConfirmDiscard = false;
      st.adminDrawerPendingSwitchId = null;
      drawer.hidden = true;
      body.replaceChildren();
      return;
    }

    const nd = ensureAdminNodeDraft(node);
    const cc = nd.carrier_config;
    const usage = node.carrier_usage && typeof node.carrier_usage === 'object' ? node.carrier_usage : null;
    const softLimitPct =
      node.carrier_config && typeof node.carrier_config.soft_limit_pct === 'number'
        ? node.carrier_config.soft_limit_pct
        : DEFAULT_VPN_NODE_SOFT_LIMIT_PCT;
    const hardLimitPct =
      node.carrier_config && typeof node.carrier_config.hard_limit_pct === 'number'
        ? node.carrier_config.hard_limit_pct
        : DEFAULT_VPN_NODE_HARD_LIMIT_PCT;

    drawer.hidden = false;
    drawer.dataset.vpnAdminNodeId = node.node_id;

    const dotEl = $('vpn-admin-drawer-dot');
    if (dotEl) dotEl.className = 'dot ' + (node.online ? 'dot-on' : 'dot-off');

    const titleEl = $('vpn-admin-drawer-title');
    const displayName = adminNodeDisplayName(node);
    if (titleEl) titleEl.textContent = displayName;

    const subEl = $('vpn-admin-drawer-sub');
    if (subEl) {
      const subParts = [];
      if (node.name && node.name !== displayName) subParts.push(node.name);
      if (node.overlay_ip) subParts.push(node.overlay_ip);
      subEl.textContent = subParts.join(' · ');
    }

    const headStatusChip = $('vpn-admin-drawer-status-chip');
    if (headStatusChip) {
      headStatusChip.hidden = false;
      if (usage && usage.hard_exhausted) {
        headStatusChip.className = 'chip chip-err mono';
        headStatusChip.textContent = t('vpn.admin.cap.statusHard', { pct: hardLimitPct }, 'Hard ≥' + hardLimitPct + '%');
      } else if (usage && usage.soft_throttled) {
        headStatusChip.className = 'chip chip-warn mono';
        headStatusChip.textContent = t('vpn.admin.cap.statusSoft', { pct: softLimitPct }, 'Soft ≥' + softLimitPct + '%');
      } else {
        headStatusChip.className = 'chip chip-ok mono';
        headStatusChip.textContent = t('vpn.admin.cap.statusNormal', null, 'Normal');
      }
    }

    const discardBar = $('vpn-admin-drawer-discard-bar');
    if (discardBar) discardBar.hidden = !st.adminDrawerConfirmDiscard;

    const resetDraftBtn = $('vpn-admin-drawer-reset');
    if (resetDraftBtn) resetDraftBtn.disabled = !nd.dirty;

    body.replaceChildren();

    // Section 1: Role, Region & Network
    const idSec = document.createElement('div');
    idSec.className = 'vpn-drawer-section';
    const idTitle = document.createElement('span');
    idTitle.className = 'vpn-drawer-section-title';
    idTitle.textContent = t('vpn.admin.drawerSectionIdentity', null, 'Role & Network');
    idSec.appendChild(idTitle);

    const idGrid = document.createElement('div');
    idGrid.className = 'vpn-drawer-grid';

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
    roleSel.value = nd.vpn_role;
    roleSel.addEventListener('change', () => {
      nd.vpn_role = roleSel.value;
      markAdminDraftDirty(nd);
      if (resetDraftBtn) resetDraftBtn.disabled = false;
    });
    roleWrap.append(roleLbl, roleSel);

    const regWrap = document.createElement('div');
    regWrap.className = 'vpn-field';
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
    regSel.value = nd.vpn_region || '';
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
    regLblInput.addEventListener('input', () => {
      nd.vpn_region_label = regLblInput.value;
      markAdminDraftDirty(nd);
      if (resetDraftBtn) resetDraftBtn.disabled = false;
    });
    regSel.addEventListener('change', () => {
      nd.vpn_region = regSel.value;
      const found = REGION_PRESETS.find((r) => r.code === regSel.value);
      if (found) {
        nd.vpn_region_label = found.label;
        regLblInput.value = found.label;
      }
      markAdminDraftDirty(nd);
      if (resetDraftBtn) resetDraftBtn.disabled = false;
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
    hostInput.addEventListener('input', () => {
      nd.vpn_public_host = hostInput.value;
      markAdminDraftDirty(nd);
      if (resetDraftBtn) resetDraftBtn.disabled = false;
    });
    hostWrap.append(hostLbl, hostInput);

    const portWrap = document.createElement('div');
    portWrap.className = 'vpn-field';
    const portLbl = document.createElement('span');
    portLbl.className = 'vpn-field-label';
    portLbl.textContent = t('vpn.admin.flowPort', null, 'Flow port');
    const portInput = document.createElement('input');
    portInput.type = 'number';
    portInput.min = '1';
    portInput.max = '65535';
    portInput.value = nd.vpn_flow_port ? String(nd.vpn_flow_port) : '';
    portInput.placeholder = '18443';
    portInput.addEventListener('input', () => {
      nd.vpn_flow_port = portInput.value;
      markAdminDraftDirty(nd);
      if (resetDraftBtn) resetDraftBtn.disabled = false;
    });
    portWrap.append(portLbl, portInput);

    const multWrap = document.createElement('div');
    multWrap.className = 'vpn-field';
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
    multInput.addEventListener('input', () => {
      nd.vpn_traffic_multiplier = multInput.value;
      markAdminDraftDirty(nd);
      if (resetDraftBtn) resetDraftBtn.disabled = false;
    });
    multWrap.append(multLbl, multInput);

    idGrid.append(roleWrap, regWrap, regLblWrap, hostWrap, portWrap, multWrap);
    idSec.appendChild(idGrid);
    body.appendChild(idSec);

    // Section 2: Multi-Protocol Ingress Listeners
    const protoSec = document.createElement('div');
    protoSec.className = 'vpn-drawer-section';
    const protoTitle = document.createElement('span');
    protoTitle.className = 'vpn-drawer-section-title';
    protoTitle.textContent = t('vpn.admin.drawerSectionProtocols', null, 'Ingress Protocols');
    const protoRow = document.createElement('div');
    protoRow.className = 'vpn-pick-grid';
    for (const proto of VPN_PROTOCOLS) {
      const selected = nd.enabled_protocols.includes(proto.id);
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = 'vpn-pick-chip' + (selected ? ' is-selected' : '');
      chip.setAttribute('role', 'checkbox');
      chip.setAttribute('aria-checked', selected ? 'true' : 'false');
      const span = document.createElement('span');
      span.className = 'vpn-pick-label';
      span.textContent = proto.label;
      chip.appendChild(span);
      if (selected) chip.appendChild(createCheckmarkSvg());
      chip.addEventListener('click', () => {
        const nowOn = !nd.enabled_protocols.includes(proto.id);
        if (nowOn) {
          nd.enabled_protocols.push(proto.id);
          if (!nd.vpn_endpoints.some((e) => e.protocol === proto.id)) {
            nd.vpn_endpoints.push({ protocol: proto.id, port: proto.defaultPort });
          }
        } else {
          nd.enabled_protocols = nd.enabled_protocols.filter((p) => p !== proto.id);
          nd.vpn_endpoints = nd.vpn_endpoints.filter((e) => e.protocol !== proto.id);
        }
        chip.className = 'vpn-pick-chip' + (nowOn ? ' is-selected' : '');
        chip.setAttribute('aria-checked', nowOn ? 'true' : 'false');
        chip.replaceChildren(span);
        if (nowOn) chip.appendChild(createCheckmarkSvg());
        markAdminDraftDirty(nd);
        if (resetDraftBtn) resetDraftBtn.disabled = false;
      });
      protoRow.appendChild(chip);
    }
    protoSec.append(protoTitle, protoRow);
    body.appendChild(protoSec);

    // Section 3: Capacity & Carrier Quota
    const capSec = document.createElement('div');
    capSec.className = 'vpn-admin-cap-section vpn-drawer-section';

    const capHead = document.createElement('div');
    capHead.className = 'vpn-admin-cap-head';
    const capTitle = document.createElement('span');
    capTitle.className = 'vpn-admin-cap-title';
    capTitle.textContent = t('vpn.admin.cap.title', null, 'Capacity & Carrier Quota');
    capHead.appendChild(capTitle);

    const statusChip = document.createElement('span');
    if (usage && usage.hard_exhausted) {
      statusChip.className = 'chip chip-err mono';
      statusChip.textContent = t('vpn.admin.cap.statusHard', { pct: hardLimitPct }, 'Hard ≥' + hardLimitPct + '%');
    } else if (usage && usage.soft_throttled) {
      statusChip.className = 'chip chip-warn mono';
      statusChip.textContent = t('vpn.admin.cap.statusSoft', { pct: softLimitPct }, 'Soft ≥' + softLimitPct + '%');
    } else {
      statusChip.className = 'chip chip-ok mono';
      statusChip.textContent = t('vpn.admin.cap.statusNormal', null, 'Normal');
    }
    capHead.appendChild(statusChip);
    capSec.appendChild(capHead);

    const usageBox = document.createElement('div');
    usageBox.className = 'vpn-admin-cap-usage';

    const usageRow = document.createElement('div');
    usageRow.className = 'vpn-admin-cap-usage-row';
    const usageMain = document.createElement('span');
    usageMain.className = 'vpn-admin-cap-usage-main mono';
    const billedBytes = usage ? Number(usage.used_bytes_billed || 0) : 0;
    const quotaBytes = usage && usage.monthly_quota_bytes && usage.monthly_quota_bytes > 0
      ? Number(usage.monthly_quota_bytes)
      : (node.carrier_config && node.carrier_config.monthly_quota_bytes > 0
          ? Number(node.carrier_config.monthly_quota_bytes)
          : 0);
    const rawPct = usage && typeof usage.used_pct === 'number' && Number.isFinite(usage.used_pct)
      ? Math.max(0, usage.used_pct)
      : (quotaBytes > 0 ? Math.max(0, (billedBytes / quotaBytes) * 100) : null);
    if (quotaBytes > 0 && rawPct !== null) {
      const pctStr = rawPct.toFixed(1).replace(/\.0$/, '');
      usageMain.textContent = t(
        'vpn.admin.cap.usageOf',
        { used: formatTrafficBytes(billedBytes), quota: formatTrafficBytes(quotaBytes), pct: pctStr },
        formatTrafficBytes(billedBytes) + ' / ' + formatTrafficBytes(quotaBytes) + ' (' + pctStr + '%)',
      );
    } else {
      usageMain.textContent = t(
        'vpn.admin.cap.usageUnlimited',
        { used: formatTrafficBytes(billedBytes) },
        formatTrafficBytes(billedBytes) + ' billed (Unlimited)',
      );
    }
    usageRow.appendChild(usageMain);

    if (usage) {
      const usageMeta = document.createElement('span');
      usageMeta.className = 'muted small mono';
      usageMeta.textContent = t(
        'vpn.admin.cap.txRxDays',
        {
          tx: formatTrafficBytes(usage.used_tx_bytes || 0),
          rx: formatTrafficBytes(usage.used_rx_bytes || 0),
          days: usage.days_remaining != null ? usage.days_remaining : 0,
        },
        'TX ' + formatTrafficBytes(usage.used_tx_bytes || 0) + ' · RX ' + formatTrafficBytes(usage.used_rx_bytes || 0) + ' · ' + (usage.days_remaining != null ? usage.days_remaining : 0) + 'd left',
      );
      usageRow.appendChild(usageMeta);
    }
    usageBox.appendChild(usageRow);

    if (quotaBytes > 0 && rawPct !== null) {
      const barTrack = document.createElement('div');
      barTrack.className = 'vpn-quota-track';
      const barFill = document.createElement('div');
      barFill.className =
        'vpn-quota-fill' +
        (usage && usage.hard_exhausted
          ? ' is-err'
          : ((usage && usage.soft_throttled) || rawPct >= softLimitPct ? ' is-warn' : ''));
      if (barFill.style) barFill.style.width = Math.min(100, Math.max(0, Math.round(rawPct))) + '%';
      barTrack.appendChild(barFill);
      usageBox.appendChild(barTrack);
    }

    const calRow = document.createElement('div');
    calRow.className = 'vpn-admin-cap-cal-row';
    const calLbl = document.createElement('span');
    calLbl.className = 'vpn-field-label';
    calLbl.textContent = t('vpn.admin.cap.calibrateGb', null, 'Calibrate (GB)');
    const calInput = document.createElement('input');
    calInput.type = 'number';
    calInput.min = '0';
    calInput.step = '0.1';
    calInput.className = 'vpn-admin-cal-input';
    calInput.dataset.vpnCapCalInput = node.node_id;
    calInput.placeholder = t('vpn.admin.cap.calibratePlaceholder', null, 'e.g. 120.5');
    calInput.value = st.adminNodeCalibrateGb[node.node_id] || '';
    calInput.addEventListener('input', () => {
      st.adminNodeCalibrateGb[node.node_id] = calInput.value;
    });
    const calBtn = document.createElement('button');
    calBtn.type = 'button';
    calBtn.className = 'secondary sm';
    calBtn.dataset.vpnCapCalApply = node.node_id;
    calBtn.textContent = t('vpn.admin.cap.calibrateBtn', null, 'Calibrate');
    calBtn.addEventListener('click', () => void calibrateAdminNodeQuota(node.node_id, { usedGb: calInput.value }));
    const resetCalBtn = document.createElement('button');
    resetCalBtn.type = 'button';
    resetCalBtn.className = 'secondary sm';
    resetCalBtn.dataset.vpnCapCalReset = node.node_id;
    resetCalBtn.textContent = t('vpn.admin.cap.resetBtn', null, 'Reset');
    resetCalBtn.addEventListener('click', () => void calibrateAdminNodeQuota(node.node_id, { reset: true }));
    calRow.append(calLbl, calInput, calBtn, resetCalBtn);
    usageBox.appendChild(calRow);
    capSec.appendChild(usageBox);

    const mkCapNumberField = (fieldKey, labelKey, fallbackLabel, opts) => {
      const wrap = document.createElement('div');
      wrap.className = 'vpn-field';
      const lbl = document.createElement('span');
      lbl.className = 'vpn-field-label';
      lbl.textContent = t(labelKey, null, fallbackLabel);
      const inp = document.createElement('input');
      inp.type = 'number';
      inp.dataset.vpnCapField = fieldKey;
      if (opts.min !== undefined) inp.min = String(opts.min);
      if (opts.max !== undefined) inp.max = String(opts.max);
      if (opts.step !== undefined) inp.step = String(opts.step);
      if (opts.placeholder !== undefined) inp.placeholder = opts.placeholder;
      inp.value = cc[fieldKey] != null ? String(cc[fieldKey]) : '';
      inp.addEventListener('input', () => {
        cc[fieldKey] = inp.value;
        if (fieldKey === 'monthly_quota_gb') cc.monthly_quota_edited = true;
        markAdminDraftDirty(nd);
        if (resetDraftBtn) resetDraftBtn.disabled = false;
      });
      wrap.append(lbl, inp);
      return wrap;
    };

    const capGrid = document.createElement('div');
    capGrid.className = 'vpn-drawer-grid';

    const autoPh = t('vpn.admin.cap.autoPlaceholder', null, 'Auto');
    const unlimPh = t('vpn.admin.cap.unlimitedPlaceholder', null, 'Unlimited');

    const prioWrap = mkCapNumberField('priority', 'vpn.admin.cap.priority', 'Priority (0–100)', {
      min: 0,
      max: 100,
      step: 1,
      placeholder: String(DEFAULT_VPN_NODE_PRIORITY),
    });

    const polWrap = document.createElement('div');
    polWrap.className = 'vpn-field';
    const polLbl = document.createElement('span');
    polLbl.className = 'vpn-field-label';
    polLbl.textContent = t('vpn.admin.cap.trafficPolicy', null, 'Traffic Policy');
    const polSel = document.createElement('select');
    polSel.dataset.vpnCapField = 'traffic_policy';
    for (const pVal of CARRIER_TRAFFIC_POLICIES) {
      const o = document.createElement('option');
      o.value = pVal;
      o.textContent = t('vpn.admin.cap.policy.' + pVal, null, pVal);
      if (cc.traffic_policy === pVal) o.selected = true;
      polSel.appendChild(o);
    }
    polSel.value = cc.traffic_policy;
    polSel.addEventListener('change', () => {
      cc.traffic_policy = polSel.value;
      markAdminDraftDirty(nd);
      if (resetDraftBtn) resetDraftBtn.disabled = false;
    });
    polWrap.append(polLbl, polSel);

    const quotaWrap = mkCapNumberField('monthly_quota_gb', 'vpn.admin.cap.monthlyQuotaGb', 'Monthly Quota (GB)', {
      min: 0,
      step: 0.1,
      placeholder: unlimPh,
    });

    const billWrap = document.createElement('div');
    billWrap.className = 'vpn-field';
    const billLbl = document.createElement('span');
    billLbl.className = 'vpn-field-label';
    billLbl.textContent = t('vpn.admin.cap.billingMode', null, 'Billing Mode');
    const billSel = document.createElement('select');
    billSel.dataset.vpnCapField = 'billing_mode';
    for (const bVal of CARRIER_BILLING_MODES) {
      const o = document.createElement('option');
      o.value = bVal;
      o.textContent = t('vpn.admin.cap.billing.' + bVal, null, bVal);
      if (cc.billing_mode === bVal) o.selected = true;
      billSel.appendChild(o);
    }
    billSel.value = cc.billing_mode;
    billSel.addEventListener('change', () => {
      cc.billing_mode = billSel.value;
      markAdminDraftDirty(nd);
      if (resetDraftBtn) resetDraftBtn.disabled = false;
    });
    billWrap.append(billLbl, billSel);

    const resetDayWrap = mkCapNumberField('quota_reset_day', 'vpn.admin.cap.resetDay', 'Reset Day (1–28)', {
      min: 1,
      max: 28,
      step: 1,
      placeholder: '1',
    });
    const softWrap = mkCapNumberField('soft_limit_pct', 'vpn.admin.cap.softLimitPct', 'Soft Limit (%)', {
      min: 1,
      max: 99,
      step: 1,
      placeholder: String(DEFAULT_VPN_NODE_SOFT_LIMIT_PCT),
    });
    const hardWrap = mkCapNumberField('hard_limit_pct', 'vpn.admin.cap.hardLimitPct', 'Hard Limit (%)', {
      min: 2,
      max: 100,
      step: 1,
      placeholder: String(DEFAULT_VPN_NODE_HARD_LIMIT_PCT),
    });
    const cpuWrap = mkCapNumberField('cpu_cores', 'vpn.admin.cap.cpuCores', 'CPU Cores', {
      min: 1,
      max: 512,
      step: 1,
      placeholder: autoPh,
    });
    const memWrap = mkCapNumberField('memory_mb', 'vpn.admin.cap.memoryMb', 'RAM (MB)', {
      min: 128,
      max: 4194304,
      step: 128,
      placeholder: autoPh,
    });
    const bwWrap = mkCapNumberField('max_bandwidth_mbps', 'vpn.admin.cap.maxBandwidthMbps', 'Max Bandwidth (Mbps)', {
      min: 1,
      max: 100000,
      step: 1,
      placeholder: unlimPh,
    });

    capGrid.append(
      prioWrap,
      polWrap,
      quotaWrap,
      billWrap,
      resetDayWrap,
      softWrap,
      hardWrap,
      cpuWrap,
      memWrap,
      bwWrap,
    );
    capSec.appendChild(capGrid);
    body.appendChild(capSec);
  }

  function renderAdminNodes() {
    const list = $('vpn-admin-nodes-list');
    if (!list) return;

    // Sync toolbar controls
    document.querySelectorAll('#vpn-admin-nodes-role-filter .vpn-seg-btn').forEach((btn) => {
      const active = btn.dataset.vpnAdminRole === st.adminNodesRoleFilter;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
    document.querySelectorAll('#vpn-admin-nodes-view-toggle .vpn-seg-btn').forEach((btn) => {
      const active = btn.dataset.vpnAdminNodesView === st.adminNodesView;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
    list.className = 'vpn-admin-nodes-master ' + (st.adminNodesView === 'list' ? 'is-list' : 'is-cards');

    list.replaceChildren();
    if (!st.adminNodes.length) {
      const empty = document.createElement('p');
      empty.className = 'muted small';
      empty.textContent = t('vpn.admin.nodesEmpty', null, 'No permanent nodes available.');
      list.appendChild(empty);
      renderAdminNodeDrawer();
      return;
    }

    for (const node of st.adminNodes) {
      ensureAdminNodeDraft(node);
    }

    const filtered = filterAdminNodes(
      st.adminNodes,
      st.adminNodeDrafts,
      st.adminNodesSearch,
      st.adminNodesRoleFilter,
    );
    if (!filtered.length) {
      const empty = document.createElement('p');
      empty.className = 'muted small';
      empty.textContent = t('vpn.admin.nodesSearchEmpty', null, 'No servers match the current filter.');
      list.appendChild(empty);
      renderAdminNodeDrawer();
      return;
    }

    for (const node of filtered) {
      const nd = ensureAdminNodeDraft(node);
      const cc = nd.carrier_config;
      const usage = node.carrier_usage && typeof node.carrier_usage === 'object' ? node.carrier_usage : null;
      const softLimitPct =
        node.carrier_config && typeof node.carrier_config.soft_limit_pct === 'number'
          ? node.carrier_config.soft_limit_pct
          : DEFAULT_VPN_NODE_SOFT_LIMIT_PCT;
      const hardLimitPct =
        node.carrier_config && typeof node.carrier_config.hard_limit_pct === 'number'
          ? node.carrier_config.hard_limit_pct
          : DEFAULT_VPN_NODE_HARD_LIMIT_PCT;
      const roleVal = nd.vpn_role || 'none';
      const displayName = adminNodeDisplayName(node);

      const item = document.createElement('button');
      item.type = 'button';
      item.className = 'vpn-admin-node-item' + (st.adminDrawerNodeId === node.node_id ? ' is-active' : '');
      item.dataset.vpnAdminNodeId = node.node_id;
      const nodeId = node.node_id;
      item.addEventListener('click', () => openAdminNodeDrawer(nodeId));

      // Top line: Online dot + Server Name + Role badge + Region/Zone pill + Chevron
      const top = document.createElement('div');
      top.className = 'vpn-admin-node-top';

      const ident = document.createElement('div');
      ident.className = 'vpn-admin-node-ident';
      const dot = document.createElement('span');
      dot.className = 'dot ' + (node.online ? 'dot-on' : 'dot-off');
      const nm = document.createElement('span');
      nm.className = 'vpn-admin-node-name';
      nm.textContent = displayName;
      const titleMeta = [];
      if (node.name && node.name !== displayName) titleMeta.push(node.name);
      if (node.overlay_ip) titleMeta.push(node.overlay_ip);
      nm.title = titleMeta.length ? displayName + ' (' + titleMeta.join(' · ') + ')' : displayName;
      ident.append(dot, nm);
      if (nd.dirty) {
        const dirtyTag = document.createElement('span');
        dirtyTag.className = 'chip chip-warn vpn-compact-chip';
        dirtyTag.textContent = t('vpn.admin.unsavedTag', null, 'Unsaved');
        ident.appendChild(dirtyTag);
      }

      const badges = document.createElement('div');
      badges.className = 'vpn-admin-node-badges';
      const roleBadge = document.createElement('span');
      roleBadge.className = 'vpn-role-badge is-' + roleVal;
      roleBadge.textContent = t('vpn.admin.roleShort.' + roleVal, null, roleVal);
      badges.appendChild(roleBadge);

      const regionCode = String(nd.vpn_region || node.vpn_region || node.zone || node.vpn_zone || '').trim().toUpperCase();
      if (regionCode) {
        const regPill = document.createElement('span');
        regPill.className = 'chip chip-muted mono vpn-compact-chip';
        const flag = /^[A-Z]{2}$/.test(regionCode) ? countryCodeToFlagEmoji(regionCode) + ' ' : '';
        regPill.textContent = flag + regionCode;
        badges.appendChild(regPill);
      }
      const chev = document.createElement('span');
      chev.className = 'vpn-admin-node-chev';
      chev.setAttribute('aria-hidden', 'true');
      chev.textContent = '›';
      badges.appendChild(chev);

      top.append(ident, badges);

      // Bottom line: Compact monthly quota bar & text + Status chip / Multiplier + Priority pill
      const bot = document.createElement('div');
      bot.className = 'vpn-admin-node-bot';

      const quotaWrap = document.createElement('div');
      quotaWrap.className = 'vpn-admin-node-quota-wrap';
      const billedBytes = usage ? Number(usage.used_bytes_billed || 0) : 0;
      const quotaBytes = usage && usage.monthly_quota_bytes && usage.monthly_quota_bytes > 0
        ? Number(usage.monthly_quota_bytes)
        : (node.carrier_config && node.carrier_config.monthly_quota_bytes > 0
            ? Number(node.carrier_config.monthly_quota_bytes)
            : 0);
      const rawPct = usage && typeof usage.used_pct === 'number' && Number.isFinite(usage.used_pct)
        ? Math.max(0, usage.used_pct)
        : (quotaBytes > 0 ? Math.max(0, (billedBytes / quotaBytes) * 100) : null);

      if (quotaBytes > 0 && rawPct !== null) {
        const track = document.createElement('div');
        track.className = 'vpn-admin-node-quota-track';
        const fill = document.createElement('div');
        fill.className =
          'vpn-quota-fill' +
          (usage && usage.hard_exhausted
            ? ' is-err'
            : ((usage && usage.soft_throttled) || rawPct >= softLimitPct ? ' is-warn' : ''));
        if (fill.style) fill.style.width = Math.min(100, Math.max(0, Math.round(rawPct))) + '%';
        track.appendChild(fill);
        quotaWrap.appendChild(track);
      }

      const quotaTxt = document.createElement('span');
      quotaTxt.className = 'vpn-admin-node-quota-text mono';
      quotaTxt.textContent = quotaBytes > 0
        ? formatTrafficBytes(billedBytes) + ' / ' + formatTrafficBytes(quotaBytes)
        : (billedBytes > 0
            ? formatTrafficBytes(billedBytes) + ' · ' + t('vpn.admin.quotaUnlimitedShort', null, 'Unlimited')
            : t('vpn.admin.quotaUnlimitedShort', null, 'Unlimited'));
      quotaWrap.appendChild(quotaTxt);

      const botRight = document.createElement('div');
      botRight.className = 'vpn-admin-node-bot-right';
      if (usage && usage.hard_exhausted) {
        const hChip = document.createElement('span');
        hChip.className = 'chip chip-err mono vpn-compact-chip';
        hChip.textContent = t('vpn.admin.cap.statusHard', { pct: hardLimitPct }, 'Hard ≥' + hardLimitPct + '%');
        botRight.appendChild(hChip);
      } else if (usage && usage.soft_throttled) {
        const sChip = document.createElement('span');
        sChip.className = 'chip chip-warn mono vpn-compact-chip';
        sChip.textContent = t('vpn.admin.cap.statusSoft', { pct: softLimitPct }, 'Soft ≥' + softLimitPct + '%');
        botRight.appendChild(sChip);
      }
      const multBadge = formatMultiplierBadge(nd.vpn_traffic_multiplier);
      if (multBadge) {
        const mChip = document.createElement('span');
        mChip.className = 'chip chip-warn mono vpn-compact-chip';
        mChip.textContent = multBadge;
        botRight.appendChild(mChip);
      }
      const prioVal = parseStrictInt(cc && cc.priority);
      const prioChip = document.createElement('span');
      prioChip.className = 'chip chip-muted mono vpn-compact-chip';
      prioChip.textContent = t(
        'vpn.admin.priorityShort',
        { priority: prioVal !== null ? prioVal : DEFAULT_VPN_NODE_PRIORITY },
        'P' + (prioVal !== null ? prioVal : DEFAULT_VPN_NODE_PRIORITY),
      );
      botRight.appendChild(prioChip);

      bot.append(quotaWrap, botRight);
      item.append(top, bot);
      list.appendChild(item);
    }

    renderAdminNodeDrawer();
  }

  function createCheckmarkSvg() {
    const svg = createSvgEl('svg', {
      viewBox: '0 0 16 16',
      width: '13',
      height: '13',
      fill: 'none',
      stroke: 'currentColor',
      'stroke-width': '2.2',
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round',
      'aria-hidden': 'true',
      class: 'vpn-pick-check',
    });
    svg.appendChild(createSvgEl('polyline', { points: '3.5 8.5 6.5 11.5 12.5 5' }));
    return svg;
  }

  function formatGrantNodesSummary(ids, nodeById, countKey, countFallback, emptyKey, emptyFallback) {
    const list = Array.isArray(ids) ? ids : [];
    if (!list.length) {
      return {
        empty: true,
        text: t(emptyKey, null, emptyFallback),
        tooltip: t(emptyKey, null, emptyFallback),
      };
    }
    const labels = list.map((id) => {
      const n = nodeById.get(id);
      return n ? adminNodeDisplayName(n) : id;
    });
    const countText = t(countKey, { count: list.length }, countFallback.replace('{count}', String(list.length)));
    const head = labels.slice(0, 2).join(', ');
    const overflow = labels.length > 2 ? ' +' + (labels.length - 2) : '';
    return {
      empty: false,
      text: countText + ' · ' + head + overflow,
      tooltip: countText + ': ' + labels.join(', '),
    };
  }

  function formatGrantTrafficPill(member, draft) {
    const used = formatTrafficBytes(member && member.traffic_used_bytes ? Number(member.traffic_used_bytes) : 0);
    let quotaBytes = member && member.traffic_quota_bytes > 0 ? Number(member.traffic_quota_bytes) : null;
    if (draft && draft.traffic_quota_edited) {
      const qGb = Number(draft.traffic_quota_gb);
      quotaBytes = String(draft.traffic_quota_gb || '').trim() !== '' && Number.isFinite(qGb) && qGb > 0
        ? Math.round(qGb * BYTES_PER_GB)
        : null;
    }
    if (quotaBytes && quotaBytes > 0) {
      return used + ' / ' + formatTrafficBytes(quotaBytes);
    }
    return used + ' / ' + t('vpn.admin.quotaUnlimitedShort', null, 'Unlimited');
  }

  function syncTransitModeControls() {
    const tf = st.transitFormDraft;
    const mode = (tf && tf.mode) || 'auto';
    const isDirectOnly = mode === 'direct_only';
    const modeSel = $('vpn-transit-mode');
    if (modeSel) modeSel.value = mode;
    document.querySelectorAll('#vpn-transit-mode-seg .vpn-seg-btn').forEach((btn) => {
      const active = btn.dataset.vpnTransitMode === mode;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
    const entriesGroup = $('vpn-transit-entries-group');
    if (entriesGroup) entriesGroup.classList.toggle('is-muted-section', isDirectOnly);
    const entriesClearBtn = $('vpn-transit-entries-clear');
    if (entriesClearBtn) {
      const hasPinned = Boolean(tf && Array.isArray(tf.pinned_entry_node_ids) && tf.pinned_entry_node_ids.length > 0);
      const clearDisabled = isDirectOnly || !hasPinned;
      entriesClearBtn.disabled = clearDisabled;
      entriesClearBtn.setAttribute('aria-disabled', clearDisabled ? 'true' : 'false');
    }
    const entriesBox = $('vpn-transit-entries-box');
    if (entriesBox) {
      for (const child of Array.from(entriesBox.children || [])) {
        if (child && child.classList && child.classList.contains('vpn-pick-chip')) {
          child.disabled = isDirectOnly;
          child.setAttribute('aria-disabled', isDirectOnly ? 'true' : 'false');
        }
      }
    }
  }

  function syncTransitNoUdpSwitch() {
    const noUdpEl = $('vpn-transit-no-udp');
    if (!noUdpEl) return;
    const on = Boolean(st.transitFormDraft && st.transitFormDraft.forbid_direct_udp);
    noUdpEl.classList.toggle('is-on', on);
    noUdpEl.setAttribute('aria-checked', on ? 'true' : 'false');
  }

  function renderAdminTransit() {
    const adminEntryBox = $('vpn-admin-entry-loads');
    const adminEntryCountEl = $('vpn-admin-entries-count');
    if (adminEntryBox || adminEntryCountEl) {
      const entryData = normalizeEntryLoads(st.localStatus, st.topology, st.adminNodes);
      if (adminEntryCountEl) {
        adminEntryCountEl.textContent = t(
          'vpn.connections.entriesCount',
          { count: entryData.items.length },
          entryData.items.length + ' entries',
        );
      }
      if (adminEntryBox) renderEntryLoadsByZoneInto(adminEntryBox, entryData);
    }

    const exitSel = $('vpn-transit-exit');
    const userSel = $('vpn-transit-user');
    const entriesBox = $('vpn-transit-entries-box');
    const protosBox = $('vpn-transit-protos-box');
    const protosClearBtn = $('vpn-transit-protos-clear');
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
        o.textContent = formatAdminNodePillLabel(n);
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

    syncTransitModeControls();
    syncTransitNoUdpSwitch();
    const isDirectOnly = (tf.mode || 'auto') === 'direct_only';
    if (protosClearBtn) protosClearBtn.disabled = !tf.protocol_order.length;

    if (entriesBox) {
      entriesBox.replaceChildren();
      if (!entryNodes.length) {
        const empty = document.createElement('span');
        empty.className = 'muted small';
        empty.textContent = t('vpn.transit.noEntriesAvail', null, 'No entry nodes configured yet.');
        entriesBox.appendChild(empty);
      } else {
        for (const n of entryNodes) {
          const idx = tf.pinned_entry_node_ids.indexOf(n.node_id);
          const selected = idx >= 0;
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'vpn-pick-chip vpn-pick-chip-ordered' + (selected ? ' is-selected' : '');
          btn.setAttribute('role', 'checkbox');
          btn.setAttribute('aria-checked', selected ? 'true' : 'false');
          btn.disabled = isDirectOnly;
          btn.setAttribute('aria-disabled', isDirectOnly ? 'true' : 'false');
          btn.dataset.transitEntryId = n.node_id;
          btn.title = adminNodeTooltip(n);
          if (selected) {
            const ord = document.createElement('span');
            ord.className = 'vpn-pick-order mono';
            ord.textContent = String(idx + 1);
            btn.appendChild(ord);
          } else {
            const dot = document.createElement('span');
            dot.className = 'vpn-pick-dot ' + (n.online !== false ? 'is-online' : 'is-offline');
            dot.setAttribute('aria-hidden', 'true');
            btn.appendChild(dot);
          }
          const lbl = document.createElement('span');
          lbl.className = 'vpn-pick-label';
          lbl.textContent = formatAdminNodePillLabel(n);
          btn.appendChild(lbl);
          btn.addEventListener('click', () => {
            if (
              btn.disabled ||
              tf.mode === 'direct_only' ||
              (st.transitFormDraft && st.transitFormDraft.mode === 'direct_only')
            ) {
              return;
            }
            if (tf.pinned_entry_node_ids.includes(n.node_id)) {
              tf.pinned_entry_node_ids = tf.pinned_entry_node_ids.filter((id) => id !== n.node_id);
            } else {
              pushUnique(tf.pinned_entry_node_ids, n.node_id);
            }
            tf.editRev = (tf.editRev || 0) + 1;
            syncVpnDraftLease();
            renderAdminTransit();
          });
          entriesBox.appendChild(btn);
        }
      }
    }

    if (protosBox) {
      protosBox.replaceChildren();
      for (const p of VPN_PROTOCOLS) {
        const idx = tf.protocol_order.indexOf(p.id);
        const selected = idx >= 0;
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'vpn-pick-chip vpn-pick-chip-ordered' + (selected ? ' is-selected' : '');
        btn.setAttribute('role', 'checkbox');
        btn.setAttribute('aria-checked', selected ? 'true' : 'false');
        btn.dataset.transitProto = p.id;
        if (selected) {
          const ord = document.createElement('span');
          ord.className = 'vpn-pick-order mono';
          ord.textContent = String(idx + 1);
          btn.appendChild(ord);
        }
        const lbl = document.createElement('span');
        lbl.className = 'vpn-pick-label';
        lbl.textContent = p.label;
        btn.appendChild(lbl);
        btn.addEventListener('click', () => {
          if (tf.protocol_order.includes(p.id)) {
            tf.protocol_order = tf.protocol_order.filter((id) => id !== p.id);
          } else {
            pushUnique(tf.protocol_order, p.id);
          }
          tf.editRev = (tf.editRev || 0) + 1;
          syncVpnDraftLease();
          renderAdminTransit();
        });
        protosBox.appendChild(btn);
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
      return hit ? adminNodeDisplayName(hit) : id;
    };
    const userName = (id) => {
      const hit = st.adminGrants.find((m) => m.user_id === id);
      return hit ? (hit.display_name || hit.username || hit.email || id) : id;
    };
    const protoLabel = (id) => {
      const hit = VPN_PROTOCOLS.find((p) => p.id === id);
      return hit ? hit.label : formatProtocolLabel(id) || id;
    };

    for (const pol of st.adminTransit) {
      const row = document.createElement('div');
      row.className = 'vpn-transit-policy-card';

      const head = document.createElement('div');
      head.className = 'vpn-transit-policy-head';

      const info = document.createElement('div');
      info.className = 'vpn-transit-policy-scope';
      const modeChip = document.createElement('span');
      modeChip.className = 'vpn-transit-mode-chip is-' + (pol.mode || 'auto');
      modeChip.textContent = pol.mode === 'pin_chain'
        ? t('vpn.transit.modePin', null, 'Pin Chain')
        : pol.mode === 'direct_only'
          ? t('vpn.transit.modeDirect', null, 'Direct Only')
          : t('vpn.transit.modeAuto', null, 'Auto');
      const scope = document.createElement('strong');
      scope.className = 'vpn-transit-policy-title';
      const exTxt = pol.target_exit_node_id ? nodeName(pol.target_exit_node_id) : t('vpn.transit.anyExit', null, 'All exits (default)');
      const usTxt = pol.target_user_id ? userName(pol.target_user_id) : t('vpn.transit.allUsers', null, 'All accounts (default)');
      scope.textContent = exTxt + ' · ' + usTxt;
      info.append(modeChip, scope);

      const acts = document.createElement('div');
      acts.className = 'vpn-transit-policy-actions';
      const editBtn = document.createElement('button');
      editBtn.type = 'button';
      editBtn.className = 'secondary sm';
      editBtn.textContent = t('vpn.transit.edit', null, 'Edit');
      editBtn.addEventListener('click', () => {
        const clonedChains = cloneTransitChains(pol.transit_chains);
        const fallbackToAuto =
          typeof pol.fallback_to_auto === 'boolean'
            ? pol.fallback_to_auto
            : clonedChains.length === 0;
        st.transitFormDraft = {
          target_exit_node_id: pol.target_exit_node_id || '',
          target_user_id: pol.target_user_id || '',
          mode: pol.mode || 'auto',
          pinned_entry_node_ids: Array.isArray(pol.pinned_entry_node_ids) ? pol.pinned_entry_node_ids.slice() : [],
          protocol_order: Array.isArray(pol.protocol_order) ? pol.protocol_order.slice() : [],
          forbid_direct_udp: Boolean(pol.forbid_direct_udp),
          transit_chains: clonedChains,
          fallback_to_auto: fallbackToAuto,
          editRev: ((st.transitFormDraft && st.transitFormDraft.editRev) || 0) + 1,
        };
        syncVpnDraftLease();
        renderAdminTransit();
      });
      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'danger sm';
      delBtn.textContent = t('vpn.transit.delete', null, 'Delete');
      delBtn.addEventListener('click', () => void deleteTransitPolicy(pol));
      acts.append(editBtn, delBtn);

      head.append(info, acts);
      row.appendChild(head);

      const pinned = Array.isArray(pol.pinned_entry_node_ids) ? pol.pinned_entry_node_ids : [];
      const protos = Array.isArray(pol.protocol_order) ? pol.protocol_order : [];
      if (pinned.length || protos.length || pol.forbid_direct_udp) {
        const metaRow = document.createElement('div');
        metaRow.className = 'vpn-transit-policy-meta';
        if (pinned.length) {
          const chainPill = document.createElement('span');
          chainPill.className = 'vpn-grant-summary-chip is-active';
          chainPill.textContent = pinned.map((id, i) => (i + 1) + ' ' + nodeName(id)).join(' → ');
          metaRow.appendChild(chainPill);
        }
        if (protos.length) {
          const protoPill = document.createElement('span');
          protoPill.className = 'vpn-grant-summary-chip mono';
          protoPill.textContent = protos.map((id) => protoLabel(id)).join(' · ');
          metaRow.appendChild(protoPill);
        }
        if (pol.forbid_direct_udp) {
          const udpPill = document.createElement('span');
          udpPill.className = 'chip chip-warn vpn-compact-chip';
          udpPill.textContent = t('vpn.transit.noDirectUdpPill', null, 'No Direct UDP');
          metaRow.appendChild(udpPill);
        }
        row.appendChild(metaRow);
      }

      list.appendChild(row);
    }
  }

  function closeAdminGrantDrawer() {
    const hadOpen = Boolean(st.adminGrantDrawerUserId);
    st.adminGrantDrawerUserId = null;
    const drawer = $('vpn-grant-drawer');
    if (drawer) drawer.hidden = true;
    const body = $('vpn-grant-drawer-body');
    if (body) body.replaceChildren();
    if (hadOpen && st.tab === 'admin' && st.adminSubTab === 'grants') {
      renderAdminGrants();
    }
    return true;
  }

  function openAdminGrantDrawer(userId) {
    const target = st.adminGrants.find((m) => m && m.user_id === userId);
    if (!target || target.is_admin) return false;
    if (!st.adminGrantDrafts[userId]) {
      st.adminGrantDrafts[userId] = makeAdminGrantDraftFromServer(target);
    }
    st.adminGrantDrawerUserId = userId;
    renderAdminGrants();
    return true;
  }

  function renderAdminGrantDrawer() {
    const drawer = $('vpn-grant-drawer');
    const body = $('vpn-grant-drawer-body');
    if (!drawer || !body) return;

    const member = st.adminGrantDrawerUserId
      ? st.adminGrants.find((m) => m && m.user_id === st.adminGrantDrawerUserId && !m.is_admin) || null
      : null;
    if (!member) {
      st.adminGrantDrawerUserId = null;
      drawer.hidden = true;
      body.replaceChildren();
      return;
    }

    if (!st.adminGrantDrafts[member.user_id]) {
      st.adminGrantDrafts[member.user_id] = makeAdminGrantDraftFromServer(member);
    }
    const gd = st.adminGrantDrafts[member.user_id];
    const exitNodes = st.adminNodes.filter((n) => n.vpn_role === 'exit' || n.vpn_role === 'both');
    const entryNodes = st.adminNodes.filter((n) => n.vpn_role === 'entry' || n.vpn_role === 'both');

    drawer.hidden = false;
    drawer.dataset.vpnGrantUserId = member.user_id;

    const avatarEl = $('vpn-grant-drawer-avatar');
    if (avatarEl) avatarEl.textContent = grantMonogramInitial(member);

    const titleEl = $('vpn-grant-drawer-title');
    if (titleEl) titleEl.textContent = member.display_name || member.username || member.email || member.user_id;

    const subEl = $('vpn-grant-drawer-sub');
    if (subEl) subEl.textContent = member.email || (member.username && member.username !== member.display_name ? member.username : '');

    const revEl = $('vpn-grant-drawer-rev');
    if (revEl) {
      revEl.textContent = t('vpn.grants.rev', { rev: member.credential_rev || 0 }, 'rev ' + (member.credential_rev || 0));
    }

    const saveBtn = $('vpn-grant-drawer-save');
    const isSaving = st.adminGrantSavingUserId === member.user_id;
    if (saveBtn) {
      saveBtn.disabled = isSaving;
      saveBtn.classList.toggle('is-loading', isSaving);
      saveBtn.textContent = isSaving
        ? t('vpn.grants.saving', null, 'Saving…')
        : t('vpn.grants.savePush', null, 'Save & Push');
    }

    const resetBtn = $('vpn-grant-drawer-reset-traffic');
    if (resetBtn) resetBtn.disabled = isSaving;

    body.replaceChildren();

    // Section 1: Allowed Exit Nodes
    const exSec = document.createElement('div');
    exSec.className = 'vpn-drawer-section';
    const exHead = document.createElement('div');
    exHead.className = 'vpn-pick-sec-head';
    const exTitleWrap = document.createElement('div');
    exTitleWrap.className = 'vpn-pick-sec-title-wrap';
    const exTitle = document.createElement('span');
    exTitle.className = 'vpn-drawer-section-title';
    exTitle.textContent = t('vpn.grants.allowedExits', null, 'Allowed Exits');
    const exCount = document.createElement('span');
    exCount.className = 'chip chip-muted mono vpn-compact-chip';
    exCount.dataset.vpnGrantExitsCount = '1';
    const exSelectedCount = exitNodes.filter((n) => gd.allowed_exit_node_ids.includes(n.node_id)).length;
    exCount.textContent = exSelectedCount + ' / ' + exitNodes.length;
    exTitleWrap.append(exTitle, exCount);

    const exBulk = document.createElement('div');
    exBulk.className = 'vpn-pick-sec-actions';
    const exAllBtn = document.createElement('button');
    exAllBtn.type = 'button';
    exAllBtn.className = 'ghost sm vpn-pick-action-btn';
    exAllBtn.dataset.vpnGrantExitsAll = '1';
    exAllBtn.textContent = t('vpn.grants.selectAll', null, 'Select All');
    exAllBtn.disabled = !exitNodes.length || exSelectedCount === exitNodes.length;
    exAllBtn.addEventListener('click', () => {
      gd.allowed_exit_node_ids = exitNodes.map((n) => n.node_id);
      markAdminDraftDirty(gd);
      renderAdminGrants();
    });
    const exClearBtn = document.createElement('button');
    exClearBtn.type = 'button';
    exClearBtn.className = 'ghost sm vpn-pick-action-btn';
    exClearBtn.dataset.vpnGrantExitsClear = '1';
    exClearBtn.textContent = t('vpn.grants.clear', null, 'Clear');
    exClearBtn.disabled = !gd.allowed_exit_node_ids.length;
    exClearBtn.addEventListener('click', () => {
      gd.allowed_exit_node_ids = [];
      markAdminDraftDirty(gd);
      renderAdminGrants();
    });
    exBulk.append(exAllBtn, exClearBtn);
    exHead.append(exTitleWrap, exBulk);
    exSec.appendChild(exHead);

    const exGrid = document.createElement('div');
    exGrid.className = 'vpn-pick-grid';
    if (!exitNodes.length) {
      const none = document.createElement('span');
      none.className = 'muted small';
      none.textContent = t('vpn.grants.noExitsAvail', null, 'No exit nodes configured yet.');
      exGrid.appendChild(none);
    } else {
      for (const n of exitNodes) {
        const selected = gd.allowed_exit_node_ids.includes(n.node_id);
        const chip = document.createElement('button');
        chip.type = 'button';
        chip.className = 'vpn-pick-chip' + (selected ? ' is-selected' : '');
        chip.setAttribute('role', 'checkbox');
        chip.setAttribute('aria-checked', selected ? 'true' : 'false');
        chip.dataset.vpnGrantExitId = n.node_id;
        chip.title = adminNodeTooltip(n);
        const dot = document.createElement('span');
        dot.className = 'vpn-pick-dot ' + (n.online !== false ? 'is-online' : 'is-offline');
        dot.setAttribute('aria-hidden', 'true');
        const lbl = document.createElement('span');
        lbl.className = 'vpn-pick-label';
        lbl.textContent = formatAdminNodePillLabel(n);
        chip.append(dot, lbl);
        if (selected) chip.appendChild(createCheckmarkSvg());
        chip.addEventListener('click', () => {
          if (gd.allowed_exit_node_ids.includes(n.node_id)) {
            gd.allowed_exit_node_ids = gd.allowed_exit_node_ids.filter((x) => x !== n.node_id);
          } else {
            gd.allowed_exit_node_ids.push(n.node_id);
          }
          markAdminDraftDirty(gd);
          renderAdminGrants();
        });
        exGrid.appendChild(chip);
      }
    }
    exSec.appendChild(exGrid);
    body.appendChild(exSec);

    // Section 2: Allowed Entry Nodes + Allow Direct Exit Switch
    const enSec = document.createElement('div');
    enSec.className = 'vpn-drawer-section';
    const enHead = document.createElement('div');
    enHead.className = 'vpn-pick-sec-head';
    const enTitleWrap = document.createElement('div');
    enTitleWrap.className = 'vpn-pick-sec-title-wrap';
    const enTitle = document.createElement('span');
    enTitle.className = 'vpn-drawer-section-title';
    enTitle.textContent = t('vpn.grants.allowedEntries', null, 'Allowed Entries');
    const enCount = document.createElement('span');
    enCount.className = 'chip chip-muted mono vpn-compact-chip';
    enCount.dataset.vpnGrantEntriesCount = '1';
    const enSelectedCount = entryNodes.filter((n) => gd.allowed_entry_node_ids.includes(n.node_id)).length;
    enCount.textContent = enSelectedCount + ' / ' + entryNodes.length;
    enTitleWrap.append(enTitle, enCount);

    const enBulk = document.createElement('div');
    enBulk.className = 'vpn-pick-sec-actions';
    const enAllBtn = document.createElement('button');
    enAllBtn.type = 'button';
    enAllBtn.className = 'ghost sm vpn-pick-action-btn';
    enAllBtn.dataset.vpnGrantEntriesAll = '1';
    enAllBtn.textContent = t('vpn.grants.selectAll', null, 'Select All');
    enAllBtn.disabled = !entryNodes.length || enSelectedCount === entryNodes.length;
    enAllBtn.addEventListener('click', () => {
      gd.allowed_entry_node_ids = entryNodes.map((n) => n.node_id);
      markAdminDraftDirty(gd);
      renderAdminGrants();
    });
    const enClearBtn = document.createElement('button');
    enClearBtn.type = 'button';
    enClearBtn.className = 'ghost sm vpn-pick-action-btn';
    enClearBtn.dataset.vpnGrantEntriesClear = '1';
    enClearBtn.textContent = t('vpn.grants.clear', null, 'Clear');
    enClearBtn.disabled = !gd.allowed_entry_node_ids.length;
    enClearBtn.addEventListener('click', () => {
      gd.allowed_entry_node_ids = [];
      markAdminDraftDirty(gd);
      renderAdminGrants();
    });
    enBulk.append(enAllBtn, enClearBtn);
    enHead.append(enTitleWrap, enBulk);
    enSec.appendChild(enHead);

    const enGrid = document.createElement('div');
    enGrid.className = 'vpn-pick-grid';
    if (!entryNodes.length) {
      const none = document.createElement('span');
      none.className = 'muted small';
      none.textContent = t('vpn.grants.noEntriesAvail', null, 'No entry nodes configured yet.');
      enGrid.appendChild(none);
    } else {
      for (const n of entryNodes) {
        const selected = gd.allowed_entry_node_ids.includes(n.node_id);
        const chip = document.createElement('button');
        chip.type = 'button';
        chip.className = 'vpn-pick-chip' + (selected ? ' is-selected' : '');
        chip.setAttribute('role', 'checkbox');
        chip.setAttribute('aria-checked', selected ? 'true' : 'false');
        chip.dataset.vpnGrantEntryId = n.node_id;
        chip.title = adminNodeTooltip(n);
        const dot = document.createElement('span');
        dot.className = 'vpn-pick-dot ' + (n.online !== false ? 'is-online' : 'is-offline');
        dot.setAttribute('aria-hidden', 'true');
        const lbl = document.createElement('span');
        lbl.className = 'vpn-pick-label';
        lbl.textContent = formatAdminNodePillLabel(n);
        chip.append(dot, lbl);
        if (selected) chip.appendChild(createCheckmarkSvg());
        chip.addEventListener('click', () => {
          if (gd.allowed_entry_node_ids.includes(n.node_id)) {
            gd.allowed_entry_node_ids = gd.allowed_entry_node_ids.filter((x) => x !== n.node_id);
          } else {
            gd.allowed_entry_node_ids.push(n.node_id);
          }
          markAdminDraftDirty(gd);
          renderAdminGrants();
        });
        enGrid.appendChild(chip);
      }
    }
    enSec.appendChild(enGrid);

    const directRow = document.createElement('div');
    directRow.className = 'vpn-switch-row vpn-switch-row-divided';
    const directCopy = document.createElement('div');
    directCopy.className = 'vpn-switch-copy';
    const directTitle = document.createElement('span');
    directTitle.className = 'vpn-switch-title';
    directTitle.textContent = t('vpn.grants.allowDirect', null, 'Allow Direct Exit');
    const directDesc = document.createElement('span');
    directDesc.className = 'vpn-switch-desc';
    directDesc.textContent = t(
      'vpn.grants.allowDirectDesc',
      null,
      'Allow devices to connect directly to exit nodes without an entry relay.',
    );
    directCopy.append(directTitle, directDesc);

    const directSw = document.createElement('button');
    directSw.type = 'button';
    directSw.className = 'vpn-ios-switch' + (gd.allow_direct_exit ? ' is-on' : '');
    directSw.setAttribute('role', 'switch');
    directSw.setAttribute('aria-checked', gd.allow_direct_exit ? 'true' : 'false');
    directSw.setAttribute('aria-label', t('vpn.grants.allowDirect', null, 'Allow Direct Exit'));
    directSw.dataset.vpnGrantDirectSwitch = '1';
    const directThumb = document.createElement('span');
    directThumb.className = 'vpn-ios-switch-thumb';
    directThumb.setAttribute('aria-hidden', 'true');
    directSw.appendChild(directThumb);
    directSw.addEventListener('click', () => {
      gd.allow_direct_exit = !gd.allow_direct_exit;
      markAdminDraftDirty(gd);
      renderAdminGrants();
    });
    directRow.append(directCopy, directSw);
    enSec.appendChild(directRow);
    body.appendChild(enSec);

    // Section 3: Quota & Limits
    const quotaSec = document.createElement('div');
    quotaSec.className = 'vpn-drawer-section';
    const quotaTitle = document.createElement('span');
    quotaTitle.className = 'vpn-drawer-section-title';
    quotaTitle.textContent = t('vpn.grants.quotaSection', null, 'Quota & Limits');
    quotaSec.appendChild(quotaTitle);

    const quotaGrid = document.createElement('div');
    quotaGrid.className = 'vpn-drawer-grid';
    const unlimitedPh = t('vpn.admin.quotaUnlimitedShort', null, 'Unlimited');

    const makeNumField = (labelKey, fallbackLbl, value, placeholder, opts, onEdit) => {
      const wrap = document.createElement('div');
      wrap.className = 'vpn-field';
      const lbl = document.createElement('span');
      lbl.className = 'vpn-field-label';
      lbl.textContent = t(labelKey, null, fallbackLbl);
      const inp = document.createElement('input');
      inp.type = opts && opts.type ? opts.type : 'number';
      if (opts && opts.min !== undefined) inp.min = String(opts.min);
      if (opts && opts.max !== undefined) inp.max = String(opts.max);
      if (opts && opts.step !== undefined) inp.step = String(opts.step);
      if (placeholder) inp.placeholder = placeholder;
      if (opts && opts.dataField) inp.dataset.vpnGrantField = opts.dataField;
      inp.value = value !== undefined && value !== null ? String(value) : '';
      const evName = inp.type === 'date' ? 'change' : 'input';
      inp.addEventListener(evName, () => {
        onEdit(inp.value);
        markAdminDraftDirty(gd);
      });
      wrap.append(lbl, inp);
      return wrap;
    };

    quotaGrid.append(
      makeNumField(
        'vpn.grants.speedLimitMbps',
        'Speed Limit (Mbps)',
        gd.speed_limit_mbps,
        unlimitedPh,
        { min: 0, dataField: 'speed_limit_mbps' },
        (val) => {
          gd.speed_limit_mbps = val;
          gd.speed_limit_edited = true;
        },
      ),
      makeNumField(
        'vpn.grants.trafficQuotaGb',
        'Monthly Quota (GB)',
        gd.traffic_quota_gb,
        unlimitedPh,
        { min: 0, step: '0.1', dataField: 'traffic_quota_gb' },
        (val) => {
          gd.traffic_quota_gb = val;
          gd.traffic_quota_edited = true;
        },
      ),
      makeNumField(
        'vpn.grants.deviceLimit',
        'Device Limit',
        gd.device_limit,
        unlimitedPh,
        { min: 0, dataField: 'device_limit' },
        (val) => {
          gd.device_limit = val;
          gd.device_limit_edited = true;
        },
      ),
      makeNumField(
        'vpn.grants.resetDay',
        'Reset Day (1–28)',
        gd.traffic_reset_day,
        '1',
        { min: 1, max: 28, dataField: 'traffic_reset_day' },
        (val) => {
          gd.traffic_reset_day = val;
          gd.traffic_reset_day_edited = true;
        },
      ),
      makeNumField(
        'vpn.grants.maxFlows',
        'Max Flows',
        gd.max_concurrent_flows,
        '256 (0 = ' + unlimitedPh + ')',
        { min: 0, dataField: 'max_concurrent_flows' },
        (val) => {
          gd.max_concurrent_flows = val;
          gd.max_flows_edited = true;
        },
      ),
      makeNumField(
        'vpn.grants.expiresAt',
        'Expires On',
        gd.expires_at_date,
        '',
        { type: 'date', dataField: 'expires_at_date' },
        (val) => {
          gd.expires_at_date = val;
          gd.expires_at_edited = true;
        },
      ),
    );
    quotaSec.appendChild(quotaGrid);

    const suspRow = document.createElement('div');
    suspRow.className = 'vpn-switch-row vpn-switch-row-divided';
    const suspCopy = document.createElement('div');
    suspCopy.className = 'vpn-switch-copy';
    const suspTitle = document.createElement('span');
    suspTitle.className = 'vpn-switch-title';
    suspTitle.textContent = t('vpn.grants.suspended', null, 'Suspend VPN Access');
    const suspDesc = document.createElement('span');
    suspDesc.className = 'vpn-switch-desc';
    suspDesc.textContent = t(
      'vpn.grants.suspendedDesc',
      null,
      'Immediately block this account from connecting to VPN nodes.',
    );
    suspCopy.append(suspTitle, suspDesc);

    const suspSw = document.createElement('button');
    suspSw.type = 'button';
    suspSw.className = 'vpn-ios-switch is-danger' + (gd.suspended ? ' is-on' : '');
    suspSw.setAttribute('role', 'switch');
    suspSw.setAttribute('aria-checked', gd.suspended ? 'true' : 'false');
    suspSw.setAttribute('aria-label', t('vpn.grants.suspended', null, 'Suspend VPN Access'));
    suspSw.dataset.vpnGrantSuspendSwitch = '1';
    const suspThumb = document.createElement('span');
    suspThumb.className = 'vpn-ios-switch-thumb';
    suspThumb.setAttribute('aria-hidden', 'true');
    suspSw.appendChild(suspThumb);
    suspSw.addEventListener('click', () => {
      gd.suspended = !gd.suspended;
      markAdminDraftDirty(gd);
      renderAdminGrants();
    });
    suspRow.append(suspCopy, suspSw);
    quotaSec.appendChild(suspRow);
    body.appendChild(quotaSec);
  }

  function renderAdminGrants() {
    const list = $('vpn-admin-grants-list');
    if (!list) return;

    for (const m of st.adminGrants) {
      if (m && !st.adminGrantDrafts[m.user_id]) {
        st.adminGrantDrafts[m.user_id] = makeAdminGrantDraftFromServer(m);
      }
    }

    const totalCount = st.adminGrants.length;
    const configuredCount = st.adminGrants.filter((m) => isAdminGrantConfigured(m, st.adminGrantDrafts[m.user_id])).length;
    const unconfiguredCount = Math.max(0, totalCount - configuredCount);
    const cAll = $('vpn-grants-count-all');
    if (cAll) cAll.textContent = String(totalCount);
    const cConf = $('vpn-grants-count-configured');
    if (cConf) cConf.textContent = String(configuredCount);
    const cUnconf = $('vpn-grants-count-unconfigured');
    if (cUnconf) cUnconf.textContent = String(unconfiguredCount);

    document.querySelectorAll('#vpn-admin-grants-filter .vpn-seg-btn').forEach((btn) => {
      const active = btn.dataset.vpnGrantsFilter === st.adminGrantsFilter;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });

    list.replaceChildren();
    if (!st.adminGrants.length) {
      const empty = document.createElement('p');
      empty.className = 'muted small';
      empty.textContent = t('vpn.admin.grantsEmpty', null, 'No organization members found.');
      list.appendChild(empty);
      renderAdminGrantDrawer();
      return;
    }

    const filtered = filterAdminGrants(
      st.adminGrants,
      st.adminGrantDrafts,
      st.adminGrantsSearch,
      st.adminGrantsFilter,
    );
    if (!filtered.length) {
      const empty = document.createElement('p');
      empty.className = 'muted small';
      empty.textContent = t('vpn.grants.searchEmpty', null, 'No accounts match the current filter.');
      list.appendChild(empty);
      renderAdminGrantDrawer();
      return;
    }

    const nodeById = new Map();
    for (const n of st.adminNodes) {
      if (n && n.node_id) nodeById.set(n.node_id, n);
    }

    for (const m of filtered) {
      const gd = st.adminGrantDrafts[m.user_id] || makeAdminGrantDraftFromServer(m);
      const isSelected = st.adminGrantDrawerUserId === m.user_id;
      const card = document.createElement('div');
      card.className =
        'vpn-grant-card' +
        (m.is_admin ? ' is-admin' : ' is-clickable') +
        (isSelected ? ' is-active' : '') +
        (gd.dirty ? ' is-dirty' : '') +
        (gd.suspended ? ' is-suspended' : '');
      card.dataset.vpnGrantUserId = m.user_id;
      if (!m.is_admin) {
        card.addEventListener('click', () => openAdminGrantDrawer(m.user_id));
      }

      // Left: Circular monogram avatar + Display Name + muted email + Role/Status pills
      const left = document.createElement('div');
      left.className = 'vpn-grant-left';
      const avatar = document.createElement('span');
      avatar.className = 'vpn-grant-avatar' + (m.is_admin ? ' is-admin' : '');
      avatar.setAttribute('aria-hidden', 'true');
      avatar.textContent = grantMonogramInitial(m);

      const ident = document.createElement('div');
      ident.className = 'vpn-grant-ident';
      const nameRow = document.createElement('div');
      nameRow.className = 'vpn-grant-name-row';
      const nameEl = document.createElement('strong');
      nameEl.className = 'vpn-grant-name';
      nameEl.textContent = m.display_name || m.username || m.email || m.user_id;
      nameRow.appendChild(nameEl);

      if (m.is_admin) {
        const badge = document.createElement('span');
        badge.className = 'chip chip-ok vpn-compact-chip';
        badge.textContent = t('vpn.grants.adminBadge', null, 'All Devices & Nodes');
        nameRow.appendChild(badge);
      }
      const revChip = document.createElement('span');
      revChip.className = 'chip chip-muted mono vpn-compact-chip';
      revChip.textContent = t('vpn.grants.rev', { rev: m.credential_rev || 0 }, 'rev ' + (m.credential_rev || 0));
      nameRow.appendChild(revChip);

      if (gd.suspended) {
        const suspChip = document.createElement('span');
        suspChip.className = 'chip chip-warn vpn-compact-chip';
        suspChip.textContent = t('vpn.quota.suspended', null, 'Suspended');
        nameRow.appendChild(suspChip);
      }
      if (m.quota_exceeded) {
        const exChip = document.createElement('span');
        exChip.className = 'chip chip-err vpn-compact-chip';
        exChip.textContent = t('vpn.quota.exceeded', null, 'Quota exceeded');
        nameRow.appendChild(exChip);
      }
      if (!m.is_admin && gd.dirty) {
        const dirtyDot = document.createElement('span');
        dirtyDot.className = 'vpn-grant-dirty-dot';
        dirtyDot.title = t('vpn.admin.unsavedTag', null, 'Unsaved');
        dirtyDot.setAttribute('aria-label', t('vpn.admin.unsavedTag', null, 'Unsaved'));
        nameRow.appendChild(dirtyDot);
      }
      ident.appendChild(nameRow);

      const subText = m.email || (m.username && m.username !== m.display_name ? m.username : '');
      if (subText) {
        const emailEl = document.createElement('span');
        emailEl.className = 'vpn-grant-email muted small';
        emailEl.textContent = subText;
        ident.appendChild(emailEl);
      }
      left.append(avatar, ident);

      // Middle: Clean scannable summary chips (ZERO checkboxes)
      const mid = document.createElement('div');
      mid.className = 'vpn-grant-summary';
      if (m.is_admin) {
        const note = document.createElement('span');
        note.className = 'vpn-grant-admin-note muted small';
        note.textContent = t('vpn.grants.adminNote', null, 'Unrestricted access to all devices & nodes');
        mid.appendChild(note);
      } else {
        const exSum = formatGrantNodesSummary(
          gd.allowed_exit_node_ids,
          nodeById,
          'vpn.grants.exitsCount',
          '{count} Exits',
          'vpn.grants.noExits',
          'No Exits',
        );
        const exChip = document.createElement('span');
        exChip.className = 'vpn-grant-summary-chip' + (exSum.empty ? ' is-empty' : ' is-active');
        exChip.textContent = exSum.text;
        exChip.title = exSum.tooltip;
        mid.appendChild(exChip);

        const enSum = formatGrantNodesSummary(
          gd.allowed_entry_node_ids,
          nodeById,
          'vpn.grants.entriesCount',
          '{count} Entries',
          'vpn.grants.noEntries',
          'No Entries',
        );
        const enChip = document.createElement('span');
        enChip.className = 'vpn-grant-summary-chip' + (enSum.empty ? ' is-empty' : ' is-active');
        enChip.textContent = enSum.text;
        enChip.title = enSum.tooltip;
        mid.appendChild(enChip);

        if (gd.allow_direct_exit) {
          const dirChip = document.createElement('span');
          dirChip.className = 'vpn-grant-summary-chip is-direct';
          dirChip.textContent = t('vpn.grants.directExitPill', null, 'Direct Exit');
          mid.appendChild(dirChip);
        }

        const quotaChip = document.createElement('span');
        quotaChip.className = 'vpn-grant-summary-chip mono';
        quotaChip.textContent = formatGrantTrafficPill(m, gd);
        mid.appendChild(quotaChip);
      }

      // Right: Reset Traffic (admin) or Manage button (member)
      const right = document.createElement('div');
      right.className = 'vpn-grant-actions';
      if (m.is_admin) {
        const resetBtn = document.createElement('button');
        resetBtn.type = 'button';
        resetBtn.className = 'secondary sm';
        resetBtn.dataset.vpnGrantReset = m.user_id;
        resetBtn.textContent = t('vpn.grants.resetTraffic', null, 'Reset Traffic');
        resetBtn.addEventListener('click', (e) => {
          if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
          void resetAdminGrantTraffic(m.user_id);
        });
        right.appendChild(resetBtn);
      } else {
        const manageBtn = document.createElement('button');
        manageBtn.type = 'button';
        manageBtn.className = 'secondary sm vpn-grant-manage-btn';
        manageBtn.dataset.vpnGrantManage = m.user_id;
        manageBtn.textContent = t('vpn.grants.manage', null, 'Manage');
        manageBtn.addEventListener('click', (e) => {
          if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
          openAdminGrantDrawer(m.user_id);
        });
        right.appendChild(manageBtn);
      }

      card.append(left, mid, right);
      list.appendChild(card);
    }

    renderAdminGrantDrawer();
  }

  function clearAdminCachedState() {
    st.adminFetchSeq += 1;
    st.adminNodes = [];
    st.adminGrants = [];
    st.adminTransit = [];
    st.adminNodeDrafts = Object.create(null);
    st.adminNodeCalibrateGb = Object.create(null);
    st.adminGrantDrafts = Object.create(null);
    st.adminDrawerNodeId = null;
    st.adminDrawerConfirmDiscard = false;
    st.adminDrawerPendingSwitchId = null;
    st.adminGrantDrawerUserId = null;
    st.adminGrantSavingUserId = null;
    st.adminGrantsSearch = '';
    st.adminGrantsFilter = 'all';
    const drawerEl = $('vpn-admin-node-drawer');
    if (drawerEl) drawerEl.hidden = true;
    const drawerBody = $('vpn-admin-drawer-body');
    if (drawerBody) drawerBody.replaceChildren();
    const grantDrawerEl = $('vpn-grant-drawer');
    if (grantDrawerEl) grantDrawerEl.hidden = true;
    const grantDrawerBody = $('vpn-grant-drawer-body');
    if (grantDrawerBody) grantDrawerBody.replaceChildren();
    for (const listId of ['vpn-admin-nodes-list', 'vpn-admin-transit-list', 'vpn-admin-grants-list']) {
      const listEl = $(listId);
      if (listEl) listEl.replaceChildren();
    }
    // P2-1: Clear transitFormDraft on admin revoke so dirty lease cannot leak.
    st.transitFormDraft = defaultTransitFormDraft();
    st.adminLoaded = false;
    syncVpnDraftLease();
  }

  function syncAdminGrantGateDom() {
    const gate = $('vpn-admin-grant-gate');
    const isAdmin = isAdminTopology(st.topology);
    const needsGate = isAdmin && !canManageAdminTopology(st.topology) && st.adminSubTab !== 'templates';
    if (gate) gate.hidden = !needsGate;
    for (const id of ['nodes', 'transit', 'grants', 'templates']) {
      const panel = $('vpn-panel-admin-' + id);
      if (!panel) continue;
      if (needsGate && id !== 'templates') {
        panel.hidden = true;
      } else {
        panel.hidden = id !== st.adminSubTab;
      }
    }
  }

  function renderActiveAdminSubTab() {
    if (!isAdminTopology(st.topology) || st.tab !== 'admin') return;
    syncAdminGrantGateDom();
    if (!canManageAdminTopology(st.topology) && st.adminSubTab !== 'templates') return;
    if (st.adminSubTab === 'nodes') renderAdminNodes();
    else if (st.adminSubTab === 'transit') renderAdminTransit();
    else if (st.adminSubTab === 'grants') renderAdminGrants();
    else if (st.adminSubTab === 'templates') renderTemplatesList();
  }

  // Render ONLY the currently active tab + always-visible header chrome.
  // Never rebuild hidden tabs during background polls.
  function renderActiveTab(includeAdmin) {
    renderHeaderChrome();
    if (st.tab === 'home') {
      renderControls();
      renderTrafficCard();
      renderSmartRouteAndEntries();
      renderNetworkInfoCard();
      renderQuotaBar();
      renderSiteTestCard();
      renderIpInfoCard();
      renderSubscriptionsCard();
      maybeLazyFetchIpInfo();
    } else if (st.tab === 'proxies') {
      renderProbeResults();
      renderGroupsGrid();
    } else if (st.tab === 'profiles') {
      if (profilesCtrl) profilesCtrl.render();
    } else if (st.tab === 'connections') {
      renderConnections();
    } else if (st.tab === 'rules') {
      renderRules();
    } else if (st.tab === 'logs') {
      if (logsCtrl) logsCtrl.render();
    } else if (st.tab === 'settings') {
      renderControls();
      renderDeviceExitScopes();
    } else if (st.tab === 'admin') {
      if (isAdminTopology(st.topology)) {
        syncAdminGrantGateDom();
        if (includeAdmin || st.adminSubTab === 'templates' || !canManageAdminTopology(st.topology)) {
          renderActiveAdminSubTab();
        }
      }
    }
  }

  const VPN_SUBTAB_STORAGE_KEY = 'meshharbor-desktop:vpn:active-tab';
  const VPN_ALLOWED_TABS = ['home', 'proxies', 'profiles', 'connections', 'rules', 'logs', 'settings', 'admin'];

  function persistVpnSubtab() {
    const route =
      '/vpn' +
      (st.tab !== 'home'
        ? '?tab=' +
          st.tab +
          (st.tab === 'admin' && st.adminSubTab !== 'nodes' ? '&admin=' + st.adminSubTab : '')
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
    const allowed = VPN_ALLOWED_TABS;
    const adminAllowed = ['nodes', 'transit', 'grants', 'templates'];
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
      switchTab(tab, { skipPersist: true, allowPendingAdmin: !st.initialLoadSettled });
    }
  }

  function switchTab(next, opts) {
    const allowed = VPN_ALLOWED_TABS;
    let tab = allowed.includes(next) ? next : 'home';
    const isAdmin = isAdminTopology(st.topology);
    if (tab === 'admin' && !isAdmin && !(opts && opts.allowPendingAdmin && !st.initialLoadSettled)) {
      tab = 'home';
    }
    const prevTab = st.tab;
    st.tab = tab;
    if (prevTab === 'proxies' && tab !== 'proxies') {
      clearGroupSearchTimer();
      if (proxiesEngine) {
        if (proxiesEngine.hasPendingWork()) {
          st._lastGroupsRenderKey = '';
        }
        proxiesEngine.cancelPendingWork();
      }
    }
    if (prevTab === 'connections' && tab !== 'connections' && connectionsCtrl) {
      connectionsCtrl.stopPolling();
    }
    if (prevTab === 'logs' && tab !== 'logs' && logsCtrl) {
      logsCtrl.stopPolling();
    }
    if (prevTab === 'profiles' && tab !== 'profiles' && profilesCtrl && profilesCtrl.isEditorOpen()) {
      profilesCtrl.closeEditor();
    }
    if (prevTab === 'admin' && tab !== 'admin' && st.actionError) {
      setActionError(null);
    }
    if (tab !== 'admin' && st.adminDrawerNodeId) {
      closeAdminNodeDrawer(true);
    }
    if (tab !== 'admin' && st.adminGrantDrawerUserId) {
      closeAdminGrantDrawer();
    }
    document.querySelectorAll('#vpn-subtabs .vpn-subtab').forEach((btn) => {
      const active = btn.dataset.vpnTab === tab;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    for (const id of allowed) {
      const panel = $('vpn-panel-' + id);
      if (panel) panel.hidden = id !== tab || (id === 'admin' && !isAdmin);
    }
    if (!(opts && opts.skipPersist)) {
      persistVpnSubtab();
    }
    if (!(opts && opts.skipRender)) {
      renderActiveTab(true);
      if (tab === 'profiles' && isPersonalReady() && profilesCtrl) {
        void profilesCtrl.loadList({ silent: false });
      }
      if (tab === 'connections' && isPersonalReady() && connectionsCtrl) {
        connectionsCtrl.startPolling();
      }
      if (tab === 'logs' && isPersonalReady() && logsCtrl) {
        logsCtrl.startPolling();
      }
      if (tab === 'rules' && (st.ruleTestQuery || '').trim()) {
        scheduleRuleTestEval(0);
      }
      if (tab === 'admin' && isPersonalReady() && canManageAdminTopology(st.topology)) {
        void fetchAdminData();
      }
    }
  }

  function switchAdminSubTab(next, opts) {
    const allowed = ['nodes', 'transit', 'grants', 'templates'];
    const sub = allowed.includes(next) ? next : 'nodes';
    st.adminSubTab = sub;
    if (sub !== 'nodes' && st.adminDrawerNodeId) {
      closeAdminNodeDrawer(true);
    }
    if (sub !== 'grants' && st.adminGrantDrawerUserId) {
      closeAdminGrantDrawer();
    }
    document.querySelectorAll('#vpn-admin-subtabs .vpn-seg-btn').forEach((btn) => {
      const active = btn.dataset.vpnAdminSub === sub;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    for (const id of allowed) {
      const panel = $('vpn-panel-admin-' + id);
      if (panel) panel.hidden = id !== sub;
    }
    syncAdminGrantGateDom();
    if (!(opts && opts.skipPersist)) {
      persistVpnSubtab();
    }
    if (!(opts && opts.skipRender) && isPersonalReady() && isAdminTopology(st.topology)) {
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
    // P1-7: Single monotonic templateOpSeq shared with syncServerTemplates().
    const opSeq = ++st.templateOpSeq;
    st.pollSeq += 1;
    clearPollTimer();

    // Instant apply on Proxies tab: patch without dirtying draft.dirty so Save & Apply stays quiet.
    drafts.patch('local', { template_preset: norm });
    renderActiveTab(false);

    let tpl = null;
    if (norm !== NONE_TEMPLATE_PRESET) {
      tpl = await ensureTemplateLoaded(norm, false);
      if (opSeq !== st.templateOpSeq || !isSessionStillValid(epoch)) return;
    }

    if (st.hasStatus && !isUnsupportedRuntime()) {
      const currentPreset = normalizeTemplatePreset(drafts.get('local').template_preset);
      if (opSeq !== st.templateOpSeq || currentPreset !== norm || !isSessionStillValid(epoch)) return;
      const pushReq = {
        template_preset: norm,
        force_template_sync: true,
      };
      if (norm !== NONE_TEMPLATE_PRESET && isValidTemplatePayload(tpl)) {
        pushReq.template_payload_json = tpl;
      }
      try {
        const nextStatus = await invoke('cmd_vpn_apply', { req: pushReq });
        if (opSeq !== st.templateOpSeq || !isSessionStillValid(epoch)) return;
        st.localStatus = nextStatus;
        st.statusUpdatedAt = Date.now();
        recordTrafficSample(nextStatus, st.statusUpdatedAt);
        updateRuntimeErrorFromStatus();
        setActionError(null);
        void syncProfileSelectionsInBackground(epoch, { template_preset: norm });
      } catch (err) {
        if (opSeq !== st.templateOpSeq || !isSessionStillValid(epoch)) return;
        setActionError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
      }
    }

    if (opSeq !== st.templateOpSeq || !isSessionStillValid(epoch)) return;
    if (currentView() === 'vpn' && !document.hidden) {
      renderActiveTab(false);
      if (st.tab === 'rules' && (st.ruleTestQuery || '').trim()) scheduleRuleTestEval(0);
      scheduleNextPoll();
    }
  }

  async function syncServerTemplates() {
    if (!isPersonalReady()) return;
    const epoch = currentAuthEpoch();
    // P1-7: Single monotonic templateOpSeq prevents stale sync from overwriting a newer preset switch.
    const opSeq = ++st.templateOpSeq;
    st.pollSeq += 1;
    clearPollTimer();
    setActionError(null);

    const draft = drafts.get('local');
    const norm = normalizeTemplatePreset(draft.template_preset);
    try {
      const res = await invoke('cmd_vpn_templates');
      if (opSeq !== st.templateOpSeq || !isSessionStillValid(epoch)) return;
      if (res && Array.isArray(res.templates)) {
        st.templates = res.templates;
      }
    } catch (err) {
      if (opSeq !== st.templateOpSeq || !isSessionStillValid(epoch)) return;
      setActionError(t('vpn.err.load', { err: parseErr(err) }, 'VPN load error: ' + parseErr(err)));
    }

    let tpl = null;
    if (norm !== NONE_TEMPLATE_PRESET) {
      tpl = await ensureTemplateLoaded(norm, true);
      if (opSeq !== st.templateOpSeq || !isSessionStillValid(epoch)) return;
    }

    if (st.hasStatus && !isUnsupportedRuntime()) {
      const currentPreset = normalizeTemplatePreset(drafts.get('local').template_preset);
      if (opSeq !== st.templateOpSeq || currentPreset !== norm || !isSessionStillValid(epoch)) return;
      const pushReq = {
        template_preset: norm,
        force_template_sync: true,
      };
      if (norm !== NONE_TEMPLATE_PRESET && isValidTemplatePayload(tpl)) {
        pushReq.template_payload_json = tpl;
      }
      try {
        const nextStatus = await invoke('cmd_vpn_apply', { req: pushReq });
        if (opSeq !== st.templateOpSeq || !isSessionStillValid(epoch)) return;
        st.localStatus = nextStatus;
        st.statusUpdatedAt = Date.now();
        recordTrafficSample(nextStatus, st.statusUpdatedAt);
        updateRuntimeErrorFromStatus();
        setNotice(t('vpn.notice.templateSynced', null, 'Routing template synced and applied.'));
      } catch (err) {
        if (opSeq !== st.templateOpSeq || !isSessionStillValid(epoch)) return;
        setActionError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
      }
    }

    if (opSeq !== st.templateOpSeq || !isSessionStillValid(epoch)) return;
    if (currentView() === 'vpn' && !document.hidden) {
      renderActiveTab(false);
      if (st.tab === 'rules' && (st.ruleTestQuery || '').trim()) scheduleRuleTestEval(0);
      scheduleNextPoll();
    }
  }

  async function fetchAdminData(opts) {
    const allowRecheck = Boolean(opts && opts.allowRecheck);
    if (!isPersonalReady() || !isAdminTopology(st.topology)) {
      clearAdminCachedState();
      syncAdminGrantGateDom();
      return;
    }
    if (
      !canManageAdminTopology(st.topology) &&
      !(allowRecheck && st.topology && st.topology.can_manage_admin === undefined)
    ) {
      clearAdminCachedState();
      syncAdminGrantGateDom();
      return;
    }
    const fetchSeq = ++st.adminFetchSeq;
    const epoch = currentAuthEpoch();
    try {
      const [nodesRes, grantsRes, transitRes] = await Promise.all([
        invoke('cmd_vpn_admin_nodes'),
        invoke('cmd_vpn_admin_grants'),
        invoke('cmd_vpn_admin_transit_list'),
      ]);
      if (
        fetchSeq !== st.adminFetchSeq ||
        !isSessionStillValid(epoch) ||
        !isAdminTopology(st.topology) ||
        (st.topology && st.topology.can_manage_admin === false)
      ) {
        return;
      }
      st.adminManagementGrantRequired = false;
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

      if (st.tab === 'admin') renderActiveAdminSubTab();
    } catch (err) {
      if (fetchSeq !== st.adminFetchSeq || !isSessionStillValid(epoch)) return;
      if (isManagementGrantError(err)) {
        st.adminManagementGrantRequired = true;
        clearAdminCachedState();
        setActionError(null);
        if (st.tab === 'admin') syncAdminGrantGateDom();
        return;
      }
      setActionError(t('vpn.err.load', { err: parseErr(err) }, 'VPN load error: ' + parseErr(err)));
    }
  }

  async function refreshLive(forceHydrate, opts) {
    if (!isPersonalReady()) return;
    const recheckAdminGrant = Boolean(opts && opts.recheckAdminGrant);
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
      const skipRemoteTopology = Boolean(
        !forceHydrate &&
        st.hasTopology &&
        (st.tab === 'connections' || st.tab === 'logs'),
      );
      const [topoRes, statusRes] = await Promise.allSettled([
        skipRemoteTopology ? Promise.resolve(st.topology) : invoke('cmd_vpn_topology'),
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
          st.adminManagementGrantRequired = false;
          clearAdminCachedState();
        } else if (st.topology.can_manage_admin === false) {
          st.adminManagementGrantRequired = true;
          clearAdminCachedState();
        } else if (st.topology.can_manage_admin === true) {
          st.adminManagementGrantRequired = false;
        }
      } else if (topoRes.status === 'rejected') {
        st.topologyLoadError = t('vpn.err.load', { err: parseErr(topoRes.reason) }, 'VPN load error: ' + parseErr(topoRes.reason));
      }

      if (statusRes.status === 'fulfilled' && statusRes.value) {
        const prevSubId = st.localStatus && typeof st.localStatus.active_subscription_id === 'string'
          ? st.localStatus.active_subscription_id
          : null;
        const nextSubId = typeof statusRes.value.active_subscription_id === 'string'
          ? statusRes.value.active_subscription_id
          : null;
        if (prevSubId && nextSubId && prevSubId !== nextSubId) {
          // Active profile changed: invalidate old profile's latency cache & in-flight probes!
          st.probeSessionSeq += 1;
          st.delayMap = Object.create(null);
          st.delayUpdatedAt = Object.create(null);
          st.probes = [];
          st.probeUpdatedAt = 0;
          st._lastGroupsRenderKey = '';
        }
        st.localStatus = statusRes.value;
        st.hasStatus = true;
        st.statusUpdatedAt = now;
        st.statusLoadError = null;
        recordTrafficSample(statusRes.value, now);
        updateRuntimeErrorFromStatus();
      } else if (statusRes.status === 'rejected') {
        st.statusLoadError = t('vpn.err.load', { err: parseErr(statusRes.reason) }, 'VPN load error: ' + parseErr(statusRes.reason));
      }

      st.initialLoadSettled = true;
      st.hydrating = false;

      // Auto-switch cleanly back to Home if non-admin or admin flipped false while on Admin tab.
      if (st.tab === 'admin' && !isAdminTopology(st.topology)) {
        switchTab('home');
      } else if (st.tab === 'admin' && isAdminTopology(st.topology)) {
        const adminPanel = $('vpn-panel-admin');
        if (adminPanel) adminPanel.hidden = false;
      }

      if (!st.quickApplyRunning) {
        hydrateLocalDraft(Boolean(forceHydrate));
      }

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

      if (profilesCtrl && (st.tab === 'profiles' || (st.tab === 'home' && !profilesCtrl.getState().loaded))) {
        void profilesCtrl.loadList({ silent: true });
      }
      if (st.tab === 'connections' && connectionsCtrl && !connectionsCtrl.hasActiveTimer() && !connectionsCtrl.getState().paused) {
        connectionsCtrl.startPolling();
      }
      if (st.tab === 'logs' && logsCtrl && !logsCtrl.hasActiveTimer() && !logsCtrl.getState().paused) {
        logsCtrl.startPolling();
      }

      if (
        st.tab === 'admin' &&
        topoRes.status === 'fulfilled' &&
        isAdminTopology(st.topology)
      ) {
        if (
          canManageAdminTopology(st.topology) &&
          (adminTransitionedTrue || !st.adminLoaded || Boolean(forceHydrate))
        ) {
          void fetchAdminData();
        } else if (recheckAdminGrant && st.topology && st.topology.can_manage_admin === undefined) {
          void fetchAdminData({ allowRecheck: true });
        }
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

    let draft = drafts.get('local');
    const portSource = draft.listen_port_input != null ? draft.listen_port_input : draft.listen_port;
    const validPort = parseStrictPort(portSource);
    if (validPort === null) {
      setActionError(t('vpn.err.invalidPort', null, 'Proxy port must be an integer between 1 and 65535.'));
      return;
    }
    const mtuSource = draft.tun_mtu_input != null ? draft.tun_mtu_input : draft.tun_mtu;
    const validMtu = parseStrictMtu(mtuSource);
    if (validMtu === null) {
      setActionError(t('vpn.err.invalidMtu', null, 'TUN MTU must be an integer between 576 and 9000.'));
      return;
    }
    const guardSource = draft.system_proxy_guard_interval_input != null
      ? draft.system_proxy_guard_interval_input
      : draft.system_proxy_guard_interval_secs;
    const validGuardInterval = parseStrictGuardInterval(guardSource);
    if (validGuardInterval === null) {
      setActionError(t('vpn.err.invalidGuardInterval', null, 'Guard interval must be an integer between 10 and 300 seconds.'));
      return;
    }

    st.saving = true;
    syncVpnDraftLease();
    st.pollSeq += 1;
    clearPollTimer();
    setActionError(null);
    setNotice(null);
    renderSaveButtonState();
    renderControls();

    const epoch = currentAuthEpoch();
    try {
      while (st.quickApplyRunning && st.quickApplyPromise) {
        await st.quickApplyPromise;
        if (!isSessionStillValid(epoch)) return;
      }
      draft = drafts.get('local');
      const saveVersion = draft.version;
      const normPreset = normalizeTemplatePreset(draft.template_preset);
      const effectiveMode = draft.enabled
        ? (draft.gateway_mode === 'off' ? 'proxy' : draft.gateway_mode)
        : 'off';
      const effectiveEnabled = effectiveMode !== 'off';
      const effectiveSysProxy = effectiveMode === 'proxy' ? Boolean(draft.system_proxy) : false;
      const effectiveIpv6 = normalizeIpv6Policy(draft.ipv6_policy || 'prefer_ipv4');
      let tplPayload = null;
      if (normPreset !== NONE_TEMPLATE_PRESET) {
        tplPayload = await ensureTemplateLoaded(normPreset, false);
        if (!isSessionStillValid(epoch)) return;
      }

      // Wait for any active background profile sync so Save & Apply never races on a stale
      // revision, then hold the serialized profile-save lock while persisting.
      while (st.profileSyncRunning && st.profileSyncPromise) {
        await st.profileSyncPromise;
        if (!isSessionStillValid(epoch)) return;
      }

      st.profileSyncPending = null;
      st.profileSyncRunning = true;
      let releaseProfileSync = null;
      st.profileSyncPromise = new Promise((res) => { releaseProfileSync = res; });

      let profileErr = null;
      let savedProfile = null;
      try {
        const latestProf = st.topology && st.topology.profile;
        const confirmedVersSnapshot = Object.assign(Object.create(null), st.confirmedGroupVersion);
        const liveProfileSelections = collectConfirmedGroupSelections(
          latestProf && latestProf.group_selections,
          { excludeInFlight: false, includeDirtyGroups: true },
        );
        const profilePayload = {
          route_mode: draft.route_mode || 'rule',
          template_preset: normPreset,
          group_selections: liveProfileSelections,
          custom_rules: (draft.custom_rules || []).slice(),
          adblock_enabled: Boolean(draft.adblock_enabled),
          cn_bypass: draft.cn_bypass !== false,
          ipv6_policy: effectiveIpv6,
        };
        if (latestProf && typeof latestProf.revision === 'number') {
          profilePayload.expected_revision = latestProf.revision;
        }
        savedProfile = await invoke('cmd_vpn_profile_save', { profile: profilePayload });
        if (!isSessionStillValid(epoch)) return;
        if (savedProfile && st.topology) {
          st.topology = Object.assign({}, st.topology, { profile: savedProfile });
        }
        for (const [g, ver] of Object.entries(confirmedVersSnapshot)) {
          if (st.confirmedGroupVersion[g] === ver) {
            delete st.confirmedGroupSelections[g];
          }
        }
      } catch (err) {
        if (!isSessionStillValid(epoch)) return;
        profileErr = err;
      } finally {
        st.profileSyncRunning = false;
        st.profileSyncPromise = null;
        if (releaseProfileSync) releaseProfileSync();
        if (st.profileSyncPending && isSessionStillValid(st.profileSyncPending.epoch)) {
          void drainProfileSyncQueue();
        }
      }

      const daemonPreset = normalizeTemplatePreset(st.localStatus && st.localStatus.template_preset);
      const daemonSha = (st.localStatus && st.localStatus.template_sha256) || '';
      const needTplSync = Boolean(
        draft.dirtyFields.template_preset ||
        daemonPreset !== normPreset ||
        (tplPayload && tplPayload.sha256 && daemonSha !== tplPayload.sha256),
      );
      // Re-sample live confirmed group selections RIGHT before cmd_vpn_apply and omit any
      // group with an in-flight switch so Save & Apply never restores a superseded selection.
      const applySelections = collectConfirmedGroupSelections(
        st.topology && st.topology.profile && st.topology.profile.group_selections,
        { excludeInFlight: true, includeDirtyGroups: true },
      );
      const applyReq = {
        enabled: effectiveEnabled,
        gateway_mode: effectiveMode,
        route_mode: draft.route_mode || 'rule',
        listen_port: validPort,
        allow_lan: Boolean(draft.allow_lan),
        system_proxy: effectiveSysProxy,
        system_proxy_guard: Boolean(draft.system_proxy_guard),
        system_proxy_guard_interval_secs: validGuardInterval,
        system_proxy_bypass: typeof draft.system_proxy_bypass === 'string' ? draft.system_proxy_bypass : DEFAULT_SYSTEM_PROXY_BYPASS,
        tun_stack: normalizeTunStack(draft.tun_stack),
        tun_strict_route: draft.tun_strict_route !== false,
        tun_mtu: validMtu,
        dns_enhanced_mode: normalizeDnsMode(draft.dns_enhanced_mode),
        unified_delay: draft.unified_delay !== false,
        tcp_concurrent: draft.tcp_concurrent !== false,
        log_level: normalizeLogLevel(draft.log_level),
        keep_core_running: effectiveEnabled ? (draft.keep_core_running !== false) : false,
        template_preset: normPreset,
        group_selections: applySelections,
        custom_rules: (draft.custom_rules || []).slice(),
        cn_bypass: draft.cn_bypass !== false,
        adblock_enabled: Boolean(draft.adblock_enabled),
        ipv6_policy: effectiveIpv6,
      };
      // Unrelated Settings saves must NEVER send Custom DNS (`dns_nameservers`,
      // `dns_fallback`, `dns_fake_ip_filter`); those are committed exclusively via
      // Apply DNS Settings with explicit inherit/custom/disabled semantics.
      saveStoredClientPrefs(Object.assign({}, draft, { tun_mtu: validMtu, system_proxy_guard_interval_secs: validGuardInterval }));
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
      renderControls();
      if (isSessionStillValid(epoch)) scheduleNextPoll();
    }
  }

  function mergeProbeSamples(existing, incoming) {
    const byTarget = new Map();
    for (const item of Array.isArray(existing) ? existing : []) {
      const k = item && (item.target || item.target_id);
      if (k) byTarget.set(String(k), item);
    }
    for (const item of Array.isArray(incoming) ? incoming : []) {
      const k = item && (item.target || item.target_id);
      if (k) byTarget.set(String(k), item);
    }
    return [...byTarget.values()];
  }

  function snapshotFrozenGroupSortOrder(allGroups, delayMap, latMap, failedProbeSet, exitMetaByOpt, timeoutMs) {
    const snap = Object.create(null);
    for (const g of allGroups || []) {
      if (!g || !Array.isArray(g.options)) continue;
      snap[g.name] = filterAndSortProxyMembers(g.options, {
        sort: st.groupSort,
        hideUnavailable: false,
        latMap,
        delayMap,
        timeoutMs,
        failedProbeSet,
        exitMetaByOpt,
      });
    }
    st.frozenSortOrder = snap;
  }

  function collectProbeTargets(targetGroup) {
    const draft = drafts.get('local');
    const groupOpts = buildLocalGroupResolutionOpts(draft);
    const rawAllGroups = getCachedVisibleTemplateGroups(
      st.topology,
      activeTemplatePayload() || normalizeTemplatePreset(draft.template_preset),
      draft.group_selections || {},
      st.localStatus,
      groupOpts,
    );
    const allGroups = filterGroupsForRouteMode(rawAllGroups, draft.route_mode);
    const byName = new Map(allGroups.map((g) => [g.name, g]));
    const targets = [];
    const seen = new Set();

    const addGroupMembers = (g) => {
      if (!g || !Array.isArray(g.options)) return;
      for (const opt of g.options) {
        if (!opt || isPresetProxyName(opt)) continue;
        const key = canonicalDelayKey(opt);
        if (!key || seen.has(key)) continue;
        seen.add(key);
        targets.push({ group: g.name, member: opt });
      }
    };

    if (typeof targetGroup === 'string' && targetGroup.trim()) {
      const grpName = targetGroup.trim();
      const g = byName.get(grpName);
      if (g) {
        addGroupMembers(g);
      }
      if (!targets.length) {
        targets.push({ group: grpName, member: null });
      }
      return { targets, allGroups };
    }

    // Test All: start with primary group for active route_mode and ♻️ 自动选择, then ALL visible groups.
    const primaryName = primaryGroupNameForMode(draft.route_mode, allGroups);
    const primary = byName.get(primaryName) || byName.get(GROUP_NODE_SELECT) || null;
    if (primary) {
      addGroupMembers(primary);
      for (const opt of primary.options || []) {
        const sub = byName.get(opt);
        if (sub) addGroupMembers(sub);
      }
    }
    const autoGrp = byName.get(GROUP_AUTO_SELECT) || null;
    if (autoGrp) addGroupMembers(autoGrp);
    const visible = filterVisibleGroups(allGroups, st.groupSearch);
    for (const g of visible) {
      if (st.expandedGroups[g.name] === true) {
        addGroupMembers(g);
      }
    }
    for (const g of visible) {
      addGroupMembers(g);
    }
    // Include authorized legacy exits ONLY when daemon groups are NOT authoritative subscription groups
    // (and NOT unavailable). Never inject unrelated legacy topology exits into subscription-driven Test All!
    const authoritativeGroups = hasAuthoritativeSubscriptionGroups(st.localStatus, groupOpts);
    const unavailableGroups = normalizeGroupsSource(st.localStatus) === 'unavailable';
    if (!authoritativeGroups && !unavailableGroups) {
      for (const ex of (st.topology && Array.isArray(st.topology.exits)) ? st.topology.exits : []) {
        if (!ex || !ex.name) continue;
        const opt = '📍 ' + ex.name;
        const key = canonicalDelayKey(opt);
        if (!key || seen.has(key)) continue;
        seen.add(key);
        targets.push({ group: GROUP_NODE_SELECT, member: opt });
      }
    }
    if (!targets.length) {
      for (const g of allGroups) addGroupMembers(g);
    }
    if (!targets.length && !unavailableGroups) {
      targets.push({ group: primaryName !== 'DIRECT' ? primaryName : GROUP_NODE_SELECT, member: null });
    }
    return { targets, allGroups };
  }

  function findMatchingProbeItem(items, memberName) {
    if (!memberName || !Array.isArray(items)) return null;
    const wanted = new Set(normalizeDelayKeyVariants(memberName));
    for (const item of items) {
      if (!item || typeof item !== 'object') continue;
      const nm = item.target || item.target_id;
      if (!nm) continue;
      const itemVars = normalizeDelayKeyVariants(nm);
      if (itemVars.some((v) => wanted.has(v))) return item;
    }
    return null;
  }

  function nextProbeTargetSeq(targetName) {
    const ck = canonicalDelayKey(targetName);
    if (!ck) return 0;
    const next = (st.probeTargetSeq[ck] || 0) + 1;
    st.probeTargetSeq[ck] = next;
    return next;
  }

  function isProbeTargetCurrent(targetName, targetSeq) {
    if (typeof targetSeq !== 'number' || targetSeq <= 0) return true;
    const ck = canonicalDelayKey(targetName);
    if (!ck) return true;
    return st.probeTargetSeq[ck] === targetSeq;
  }

  async function measureSingleTarget(groupName, memberName, opts) {
    const epoch = opts.epoch;
    const probeSession = opts.probeSession;
    const url = opts.url;
    const timeoutMs = opts.timeoutMs;
    const onRetry = typeof opts.onRetry === 'function' ? opts.onRetry : null;
    const coveredInBatch = opts.coveredInBatch instanceof Set ? opts.coveredInBatch : null;
    const prevDelay = typeof opts.prevDelay === 'number' ? opts.prevDelay : DELAY_UNTESTED;
    const targetSeq = typeof opts.targetSeq === 'number' ? opts.targetSeq : null;
    const targetSeqByKey = opts.targetSeqByKey instanceof Map ? opts.targetSeqByKey : null;
    const memberCanonical = memberName ? canonicalDelayKey(memberName) : '';
    const startSeqSnapshot = Object.assign(Object.create(null), st.probeTargetSeq);

    const isSelfCurrent = () => (
      targetSeq === null || !memberCanonical || st.probeTargetSeq[memberCanonical] === targetSeq
    );

    if (memberCanonical && coveredInBatch && coveredInBatch.has(memberCanonical)) {
      return;
    }
    if (!isSelfCurrent()) {
      return;
    }

    const payload = {
      group: groupName || GROUP_NODE_SELECT,
      url,
      timeoutMs,
    };
    if (memberName) payload.proxy = memberName;

    const ingestExtraItems = (items, matchedItem) => {
      if (!Array.isArray(items) || !items.length) return;
      const now = Date.now();
      const accepted = [];
      for (const item of items) {
        if (!item || item === matchedItem) continue;
        const nm = item.target || item.target_id;
        if (!nm || isPresetProxyName(nm)) continue;
        const ck = canonicalDelayKey(nm);
        if (coveredInBatch && coveredInBatch.has(ck)) continue;
        const expectedSeq = targetSeqByKey && targetSeqByKey.has(ck)
          ? targetSeqByKey.get(ck)
          : (startSeqSnapshot[ck] || 0);
        if ((st.probeTargetSeq[ck] || 0) !== expectedSeq) continue;
        if ((!targetSeqByKey || !targetSeqByKey.has(ck)) && st.inFlightNodeProbes[ck]) continue;
        const d = probeItemToDelay(item, timeoutMs);
        setNodeDelay(nm, d, now, { immediate: true });
        accepted.push(item);
        if (coveredInBatch) coveredInBatch.add(ck);
      }
      if (accepted.length) {
        st.probes = mergeProbeSamples(st.probes, accepted);
        st.probeUpdatedAt = now;
      }
    };

    const attempt = async () => invokeProbeWithTimeout(payload, timeoutMs, epoch, probeSession);

    try {
      let items = await attempt();
      if (!isProbeSessionValid(epoch, probeSession) || items === null) return;
      items = Array.isArray(items) ? items : [];

      if (!memberName) {
        // Group-only fallback when no member list is known.
        ingestExtraItems(items, null);
        return;
      }

      let matched = findMatchingProbeItem(items, memberName);
      ingestExtraItems(items, matched);

      if (!isSelfCurrent()) return;

      // Backward compatibility: mocked or legacy daemon returned other targets without memberName.
      if (!matched && items.length > 0) {
        const curDelay = getCachedDelayEntry(memberName, Date.now());
        if (curDelay && curDelay.delay === DELAY_TESTING) {
          setNodeDelay(memberName, prevDelay, Date.now(), { immediate: true });
        }
        return;
      }

      let delay = matched ? probeItemToDelay(matched, timeoutMs) : 0;

      // Exact Clash Verge Rev pattern: 1 silent retry on transient timeout,
      // freeing this worker slot via onRetry() so dead nodes never stall fast nodes!
      if (classifyDelay(delay, timeoutMs) === 'timeout') {
        if (onRetry) onRetry();
        if (!isSelfCurrent()) return;
        let retryItems = await attempt();
        if (!isProbeSessionValid(epoch, probeSession) || retryItems === null) return;
        retryItems = Array.isArray(retryItems) ? retryItems : [];
        const retryMatched = findMatchingProbeItem(retryItems, memberName);
        ingestExtraItems(retryItems, retryMatched);
        if (!isSelfCurrent()) return;
        if (retryMatched) {
          matched = retryMatched;
          delay = probeItemToDelay(retryMatched, timeoutMs);
        } else if (retryItems.length === 0) {
          delay = 0;
        }
      }

      if (!isSelfCurrent()) return;
      const now = Date.now();
      setNodeDelay(memberName, delay, now, { immediate: true });
      if (matched) {
        st.probes = mergeProbeSamples(st.probes, [matched]);
        st.probeUpdatedAt = now;
      } else {
        st.probes = mergeProbeSamples(st.probes, [
          { target: memberName, ok: false, rtt_ms: null, error: 'timeout' },
        ]);
        st.probeUpdatedAt = now;
      }
      if (coveredInBatch && memberCanonical) coveredInBatch.add(memberCanonical);
    } catch (_) {
      if (!isProbeSessionValid(epoch, probeSession) || !isSelfCurrent()) return;
      if (memberName) {
        const now = Date.now();
        setNodeDelay(memberName, DELAY_ERROR, now, { immediate: true });
        st.probes = mergeProbeSamples(st.probes, [
          { target: memberName, ok: false, rtt_ms: null, error: 'error' },
        ]);
        st.probeUpdatedAt = now;
        if (coveredInBatch && memberCanonical) coveredInBatch.add(memberCanonical);
      }
    }
  }

  async function runSingleNodeProbe(groupName, memberName) {
    const grp = typeof groupName === 'string' && groupName.trim() ? groupName.trim() : GROUP_NODE_SELECT;
    const mem = typeof memberName === 'string' ? memberName.trim() : '';
    if (!isPersonalReady() || !isHydratedForSave() || isUnsupportedRuntime() || !mem || isPresetProxyName(mem)) {
      return;
    }
    const lockKey = canonicalDelayKey(mem);
    if (!lockKey) return;
    if (st.inFlightNodeProbes[lockKey]) return st.inFlightNodeProbes[lockKey];

    const epoch = currentAuthEpoch();
    const probeSession = st.probeSessionSeq;
    const targetSeq = nextProbeTargetSeq(mem);
    const { url, timeoutMs } = resolveLatencyTestConfig();
    const prevEntry = getCachedDelayEntry(mem, Date.now());
    const prevDelay = prevEntry && prevEntry.delay !== DELAY_TESTING ? prevEntry.delay : DELAY_UNTESTED;

    setActionError(null);
    // Immediately mark ONLY this single node as testing (-2) and update its card pill in-place!
    setNodeDelay(mem, DELAY_TESTING, Date.now(), { immediate: true });

    const job = (async () => {
      try {
        await measureSingleTarget(grp, mem, {
          epoch,
          probeSession,
          targetSeq,
          url,
          timeoutMs,
          prevDelay,
          coveredInBatch: null,
        });
      } finally {
        if (st.inFlightNodeProbes[lockKey] === job) {
          delete st.inFlightNodeProbes[lockKey];
        }
        if (isProbeSessionValid(epoch, probeSession)) {
          flushPendingDelayDom();
          if (st.tab === 'proxies' && st.activeProbeBatches === 0) {
            if (st.groupSort === 'latency' || st.hideUnavailable) {
              renderGroupsGrid();
            }
          } else if (st.tab === 'home') {
            renderHomeQuickSelectors();
          }
        }
      }
    })();

    st.inFlightNodeProbes[lockKey] = job;
    return job;
  }

  async function runProbe(targetGroup, singleMember) {
    if (typeof singleMember === 'string' && singleMember.trim()) {
      return runSingleNodeProbe(targetGroup, singleMember.trim());
    }
    if (!isPersonalReady() || !isHydratedForSave() || isUnsupportedRuntime()) return;

    const isSingleGroup = typeof targetGroup === 'string' && targetGroup.trim().length > 0;
    const groupName = isSingleGroup ? targetGroup.trim() : null;
    if (isSingleGroup && st.probingGroups[groupName] > 0) return;
    if (!isSingleGroup && st.probingAll) return;

    const { targets, allGroups } = collectProbeTargets(groupName);
    if (!targets.length) return;

    const epoch = currentAuthEpoch();
    const probeSession = st.probeSessionSeq;
    const { url, timeoutMs } = resolveLatencyTestConfig();

    setActionError(null);

    // Freeze latency sort order ONLY when latency sorting is active!
    if (st.activeProbeBatches === 0 && st.groupSort === 'latency') {
      const curDelayMap = buildEffectiveDelayMap(timeoutMs);
      const curLatMap = buildLatencyMap(curDelayMap, timeoutMs);
      const curFailed = buildFailedProbeSet(curLatMap, curDelayMap, timeoutMs);
      const exitMetaByOpt = buildProxyExitMetaMap();
      snapshotFrozenGroupSortOrder(allGroups, curDelayMap, curLatMap, curFailed, exitMetaByOpt, timeoutMs);
    }

    st.activeProbeBatches += 1;
    st.probing = true;
    if (isSingleGroup) {
      st.probingGroups[groupName] = (st.probingGroups[groupName] || 0) + 1;
      st.probingGroup = groupName;
    } else {
      st.probingAll = true;
      st.probingGroup = GROUP_NODE_SELECT;
    }

    const nowStart = Date.now();
    const prevDelayByKey = new Map();
    const targetSeqByKey = new Map();
    for (const entry of targets) {
      if (!entry.member) continue;
      const ck = canonicalDelayKey(entry.member);
      const prevEntry = getCachedDelayEntry(entry.member, nowStart);
      prevDelayByKey.set(
        ck,
        prevEntry && prevEntry.delay !== DELAY_TESTING ? prevEntry.delay : DELAY_UNTESTED,
      );
      targetSeqByKey.set(ck, nextProbeTargetSeq(entry.member));
      setNodeDelay(entry.member, DELAY_TESTING, nowStart, { deferred: true });
    }
    // Render spinners immediately on the target group (in-place, zero grid flicker!).
    flushPendingDelayDom(isSingleGroup ? { onlyGroup: groupName } : null);
    updateProbeButtonsDom();

    const groupByName = new Map(allGroups.map((g) => [g.name, g]));

    const resolveNestedGroupDelay = (nestedName, visited) => {
      const sub = groupByName.get(nestedName);
      if (!sub) return DELAY_UNTESTED;
      const seenSet = visited || new Set();
      if (seenSet.has(nestedName)) return DELAY_UNTESTED;
      seenSet.add(nestedName);

      // First follow the group's selected chain to its active leaf proxy.
      const chain = resolveGroupSelectionChain(sub, groupByName);
      const leaf = chain.length > 0 ? chain[chain.length - 1] : sub.selected;
      if (leaf && !isPresetProxyName(leaf) && !groupByName.has(leaf)) {
        const entry = getCachedDelayEntry(leaf, Date.now());
        if (entry && classifyDelay(entry.delay, timeoutMs) !== 'untested' && entry.delay !== DELAY_TESTING) {
          return entry.delay;
        }
      }
      if (leaf && isPresetProxyName(leaf)) {
        return DELAY_UNTESTED;
      }

      // For automatic/region groups where selected leaf wasn't measured yet, surface the
      // best positive leaf RTT among measured child members (never fake Timeout!).
      let bestPositive = null;
      let anyMeasuredFailure = false;
      for (const opt of sub.options || []) {
        if (!opt || isPresetProxyName(opt)) continue;
        let d = DELAY_UNTESTED;
        if (groupByName.has(opt)) {
          d = resolveNestedGroupDelay(opt, seenSet);
        } else {
          const entry = getCachedDelayEntry(opt, Date.now());
          if (entry && entry.delay !== DELAY_TESTING) d = entry.delay;
        }
        const cls = classifyDelay(d, timeoutMs);
        if (cls === 'measured') {
          if (bestPositive === null || d < bestPositive) bestPositive = d;
        } else if (cls === 'timeout' || cls === 'error') {
          anyMeasuredFailure = true;
        }
      }
      if (bestPositive !== null) return bestPositive;
      return anyMeasuredFailure ? 0 : DELAY_UNTESTED;
    };

    const propagateNestedGroupDelays = (nestedEntries, testedAt) => {
      if (!nestedEntries || !nestedEntries.length) return;
      for (const entry of nestedEntries) {
        if (!entry || !entry.member || !groupByName.has(entry.member)) continue;
        const ck = canonicalDelayKey(entry.member);
        const expectedSeq = targetSeqByKey.get(ck);
        if (expectedSeq && !isProbeTargetCurrent(entry.member, expectedSeq)) continue;
        const derived = resolveNestedGroupDelay(entry.member, new Set());
        if (derived !== DELAY_UNTESTED) {
          setNodeDelay(entry.member, derived, testedAt, { deferred: true });
        } else {
          const prev = prevDelayByKey.has(ck) ? prevDelayByKey.get(ck) : DELAY_UNTESTED;
          setNodeDelay(entry.member, prev, testedAt, { deferred: true });
        }
      }
      flushPendingDelayDom();
    };

    // Fast path: use daemon batch group delay test (`cmd_vpn_probe_group`) so an entire
    // group tests in ONE LocalAPI request instead of N individual frontend worker calls!
    const applyBatchDelaysMap = (batchRes, batchTargets) => {
      if (!batchRes || !batchRes.fastPath || !batchRes.result) return false;
      const res = batchRes.result;
      const testedAt = typeof res.tested_at_ms === 'number' && Number.isFinite(res.tested_at_ms)
        ? res.tested_at_ms
        : Date.now();
      const delaysObj = res.delays && typeof res.delays === 'object' ? res.delays : null;
      if (!delaysObj) return false;

      const sampleItems = [];
      const covered = new Set();
      for (const [rawName, rawDelay] of Object.entries(delaysObj)) {
        if (!rawName || isPresetProxyName(rawName)) continue;
        const ck = canonicalDelayKey(rawName);
        const expectedSeq = targetSeqByKey.get(ck);
        if (expectedSeq && !isProbeTargetCurrent(rawName, expectedSeq)) continue;
        const dNum = typeof rawDelay === 'number' && Number.isFinite(rawDelay) ? Math.round(rawDelay) : 0;
        const delayVal = dNum > 0 && dNum < timeoutMs ? dNum : 0;
        setNodeDelay(rawName, delayVal, testedAt, { deferred: true });
        covered.add(ck);
        sampleItems.push({
          target: rawName,
          ok: delayVal > 0,
          rtt_ms: delayVal > 0 ? delayVal : null,
          error: delayVal > 0 ? null : 'timeout',
        });
      }
      // Mark concrete leaf proxies missing from the batch map as timed out (0).
      // Nested policy groups are NOT returned directly by Mihomo `/group/{name}/delay`;
      // derive their displayed RTT from their resolved leaf proxy instead of overwriting with Timeout!
      const nestedToPropagate = [];
      for (const entry of batchTargets || []) {
        if (!entry.member) continue;
        const ck = canonicalDelayKey(entry.member);
        if (covered.has(ck)) continue;
        const expectedSeq = targetSeqByKey.get(ck);
        if (expectedSeq && !isProbeTargetCurrent(entry.member, expectedSeq)) continue;
        if (groupByName.has(entry.member)) {
          nestedToPropagate.push(entry);
          continue;
        }
        setNodeDelay(entry.member, 0, testedAt, { deferred: true });
        sampleItems.push({ target: entry.member, ok: false, rtt_ms: null, error: 'timeout' });
      }
      if (sampleItems.length) {
        st.probes = mergeProbeSamples(st.probes, sampleItems);
        st.probeUpdatedAt = testedAt;
      }
      if (nestedToPropagate.length) {
        propagateNestedGroupDelays(nestedToPropagate, testedAt);
      } else {
        flushPendingDelayDom();
      }
      return true;
    };

    let handledByFastBatch = false;
    try {
      if (isSingleGroup) {
        try {
          const batchRes = await vpnApi.probeGroup(groupName, url, timeoutMs);
          if (!isProbeSessionValid(epoch, probeSession)) {
            handledByFastBatch = true;
          } else if (applyBatchDelaysMap(batchRes, targets)) {
            handledByFastBatch = true;
          }
        } catch (err) {
          if (vpnMods.api && typeof vpnMods.api.isUnknownCommandError === 'function' && !vpnMods.api.isUnknownCommandError(err)) {
            if (isProbeSessionValid(epoch, probeSession)) {
              const nowFail = Date.now();
              for (const entry of targets) {
                if (entry.member) setNodeDelay(entry.member, DELAY_ERROR, nowFail);
              }
              flushPendingDelayDom();
              setActionError(t('vpn.err.probe', { err: parseErr(err) }, 'VPN probe error: ' + parseErr(err)));
            }
            handledByFastBatch = true;
          }
        }
      } else {
        // Test All: batch-probe only groups that actually introduce concrete leaf proxies
        // (avoid duplicate group probes triggered solely by nested policy group references).
        const targetsByGroup = new Map();
        const nestedTargets = [];
        for (const entry of targets) {
          if (entry.member && groupByName.has(entry.member)) {
            nestedTargets.push(entry);
            continue;
          }
          const g = entry.group || GROUP_NODE_SELECT;
          if (!targetsByGroup.has(g)) targetsByGroup.set(g, []);
          targetsByGroup.get(g).push(entry);
        }
        if (targetsByGroup.size === 0 && nestedTargets.length > 0) {
          const fallbackGroup = nestedTargets[0].group || GROUP_NODE_SELECT;
          targetsByGroup.set(fallbackGroup, nestedTargets.slice());
        }
        const groupList = [...targetsByGroup.keys()];
        if (groupList.length > 0) {
          let firstFastRes = null;
          let firstFastErr = null;
          try {
            firstFastRes = await vpnApi.probeGroup(groupList[0], url, timeoutMs);
          } catch (err) {
            firstFastErr = err;
            firstFastRes = null;
          }
          if (!isProbeSessionValid(epoch, probeSession)) {
            handledByFastBatch = true;
          } else {
            const firstUnknownCmd =
              firstFastErr &&
              vpnMods.api &&
              typeof vpnMods.api.isUnknownCommandError === 'function' &&
              vpnMods.api.isUnknownCommandError(firstFastErr);
            const firstApplied =
              !firstFastErr &&
              Boolean(firstFastRes && firstFastRes.fastPath && applyBatchDelaysMap(firstFastRes, targetsByGroup.get(groupList[0])));
            if ((!firstUnknownCmd && firstFastErr) || firstApplied) {
              handledByFastBatch = true;
              if (firstFastErr) {
                const nowFail = Date.now();
                for (const entry of targetsByGroup.get(groupList[0]) || []) {
                  if (!entry.member) continue;
                  const ck = canonicalDelayKey(entry.member);
                  const expectedSeq = targetSeqByKey.get(ck);
                  if (expectedSeq && !isProbeTargetCurrent(entry.member, expectedSeq)) continue;
                  setNodeDelay(entry.member, DELAY_ERROR, nowFail, { deferred: true });
                }
                flushPendingDelayDom();
                setActionError(
                  t('vpn.err.probe', { err: parseErr(firstFastErr) }, 'VPN probe error: ' + parseErr(firstFastErr)),
                );
              }
              const remainingGroups = groupList.slice(1);
              let gIdx = 0;
              const batchWorker = async () => {
                while (gIdx < remainingGroups.length && isProbeSessionValid(epoch, probeSession)) {
                  const curGroup = remainingGroups[gIdx++];
                  try {
                    const res = await vpnApi.probeGroup(curGroup, url, timeoutMs);
                    if (isProbeSessionValid(epoch, probeSession)) {
                      applyBatchDelaysMap(res, targetsByGroup.get(curGroup));
                    }
                  } catch (_) {
                    if (isProbeSessionValid(epoch, probeSession)) {
                      const nowFail = Date.now();
                      for (const entry of targetsByGroup.get(curGroup) || []) {
                        if (!entry.member) continue;
                        const ck = canonicalDelayKey(entry.member);
                        const expectedSeq = targetSeqByKey.get(ck);
                        if (expectedSeq && !isProbeTargetCurrent(entry.member, expectedSeq)) continue;
                        setNodeDelay(entry.member, DELAY_ERROR, nowFail, { deferred: true });
                      }
                      flushPendingDelayDom();
                    }
                  }
                }
              };
              const batchPool = [];
              for (let i = 0; i < Math.min(4, remainingGroups.length); i += 1) {
                batchPool.push(batchWorker());
              }
              await Promise.all(batchPool);
              if (isProbeSessionValid(epoch, probeSession) && nestedTargets.length) {
                propagateNestedGroupDelays(nestedTargets, Date.now());
              }
            }
          }
        }
      }

      if (!handledByFastBatch && isProbeSessionValid(epoch, probeSession)) {
        const actualConcurrency = Math.min(DELAY_PROBE_CONCURRENCY, targets.length);
        const coveredInBatch = new Set();
        let index = 0;
        let detached = 0;

        const worker = async () => {
          if (!isProbeSessionValid(epoch, probeSession)) return;
          const myIdx = index++;
          const entry = targets[myIdx];
          if (!entry) return;
          let next = null;
          const ck = entry.member ? canonicalDelayKey(entry.member) : '';
          const targetSeq = ck && targetSeqByKey.has(ck) ? targetSeqByKey.get(ck) : null;

          try {
            if (myIdx > 0 && st.probeJitterMaxMs > 0) {
              const jitterMs = Math.floor(Math.random() * st.probeJitterMaxMs);
              if (jitterMs > 0) {
                const ok = await sleepProbeTimer(jitterMs, epoch, probeSession);
                if (!ok) return;
              }
            }
            if (!isProbeSessionValid(epoch, probeSession)) return;
            const targetStillCurrent = !entry.member || isProbeTargetCurrent(entry.member, targetSeq);

            if (targetStillCurrent && (!ck || !coveredInBatch.has(ck))) {
              await measureSingleTarget(entry.group, entry.member, {
                epoch,
                probeSession,
                targetSeq,
                targetSeqByKey,
                url,
                timeoutMs,
                coveredInBatch,
                prevDelay: prevDelayByKey.has(ck) ? prevDelayByKey.get(ck) : DELAY_UNTESTED,
                onRetry: () => {
                  if (detached >= actualConcurrency) return;
                  if (!isProbeSessionValid(epoch, probeSession)) return;
                  detached += 1;
                  next = worker();
                },
              });
            }
          } catch (_) {
            if (
              isProbeSessionValid(epoch, probeSession) &&
              entry.member &&
              isProbeTargetCurrent(entry.member, targetSeq)
            ) {
              setNodeDelay(entry.member, DELAY_ERROR, Date.now(), { immediate: true });
            }
          }

          if (next) {
            detached -= 1;
            return next;
          }
          return worker();
        };

        const pool = [];
        for (let i = 0; i < actualConcurrency; i++) {
          pool.push(worker());
        }
        await Promise.all(pool);
      }
    } finally {
      st.activeProbeBatches = Math.max(0, st.activeProbeBatches - 1);
      st.probing = st.activeProbeBatches > 0;
      if (isSingleGroup) {
        const rem = (st.probingGroups[groupName] || 1) - 1;
        if (rem > 0) st.probingGroups[groupName] = rem;
        else delete st.probingGroups[groupName];
      } else {
        st.probingAll = false;
      }
      if (st.activeProbeBatches === 0) {
        st.probingGroup = null;
        st.frozenSortOrder = Object.create(null);
      }
      updateProbeButtonsDom();
      if (isProbeSessionValid(epoch, probeSession)) {
        flushPendingDelayDom();
        if (st.activeProbeBatches === 0) {
          if (st.tab === 'proxies') {
            renderProbeResults();
            if (!proxiesEngine || st.groupSort === 'latency' || st.hideUnavailable) {
              renderGroupsGrid();
            }
          } else if (st.tab === 'home') {
            renderSmartRouteAndEntries();
          }
        }
      }
    }
  }

  async function saveAdminNode(nodeId) {
    const nd = st.adminNodeDrafts[nodeId];
    if (!nd) return;
    const capRes = validateAndBuildCarrierConfig(nd.carrier_config);
    if (!capRes.ok) {
      setActionError(capRes.error);
      return;
    }
    const epoch = currentAuthEpoch();
    const savedRev = nd.editRev || 0;
    st.pollSeq += 1;
    clearPollTimer();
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
        carrier_config: capRes.value,
      };
      await invoke('cmd_vpn_admin_node_update', { nodeId, update });
      if (!isSessionStillValid(epoch)) return;
      // P2-3: Only clear dirty if no concurrent edit advanced editRev during save.
      if (st.adminNodeDrafts[nodeId] === nd && (nd.editRev || 0) === savedRev) {
        nd.dirty = false;
      }
      syncVpnDraftLease();
      setNotice(t('vpn.notice.nodeSaved', null, 'Node VPN configuration saved.'));
      await fetchAdminData();
      if (!isSessionStillValid(epoch)) return;
      await refreshLive(false);
    } catch (err) {
      if (!isSessionStillValid(epoch)) return;
      setActionError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
    } finally {
      if (isSessionStillValid(epoch)) scheduleNextPoll();
    }
  }

  async function calibrateAdminNodeQuota(nodeId, opts) {
    if (!nodeId) return;
    const isReset = Boolean(opts && opts.reset === true);
    let usedBytesBilled = null;
    if (!isReset) {
      if (opts && typeof opts.usedBytesBilled === 'number') {
        if (!Number.isSafeInteger(opts.usedBytesBilled) || opts.usedBytesBilled < 0) {
          setActionError(t('vpn.admin.cap.errCalibrate', null, 'Enter a valid non-negative GB value to calibrate.'));
          return;
        }
        usedBytesBilled = opts.usedBytesBilled;
      } else {
        const raw = String(
          opts && opts.usedGb !== undefined && opts.usedGb !== null
            ? opts.usedGb
            : (st.adminNodeCalibrateGb[nodeId] || ''),
        ).trim();
        const gb = Number(raw);
        if (!raw || !Number.isFinite(gb) || gb < 0) {
          setActionError(t('vpn.admin.cap.errCalibrate', null, 'Enter a valid non-negative GB value to calibrate.'));
          return;
        }
        const bytes = Math.round(gb * BYTES_PER_GB);
        if (!Number.isSafeInteger(bytes) || bytes < 0) {
          setActionError(t('vpn.admin.cap.errCalibrate', null, 'Enter a valid non-negative GB value to calibrate.'));
          return;
        }
        usedBytesBilled = bytes;
      }
    }

    const epoch = currentAuthEpoch();
    st.pollSeq += 1;
    clearPollTimer();
    setActionError(null);
    setNotice(null);
    try {
      const updated = await invoke('cmd_vpn_admin_node_calibrate_quota', {
        nodeId,
        usedBytesBilled: isReset ? null : usedBytesBilled,
        reset: isReset ? true : null,
      });
      if (!isSessionStillValid(epoch)) return;
      st.adminNodeCalibrateGb[nodeId] = '';
      if (updated && typeof updated === 'object' && updated.node_id) {
        const idx = st.adminNodes.findIndex((n) => n.node_id === updated.node_id);
        if (idx >= 0) st.adminNodes.splice(idx, 1, updated);
      }
      setNotice(
        isReset
          ? t('vpn.notice.nodeQuotaReset', null, 'Node carrier usage reset to 0.')
          : t('vpn.notice.nodeQuotaCalibrated', null, 'Node carrier usage calibrated.'),
      );
      await fetchAdminData();
      if (!isSessionStillValid(epoch)) return;
      await refreshLive(false);
    } catch (err) {
      if (!isSessionStillValid(epoch)) return;
      setActionError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
    } finally {
      if (isSessionStillValid(epoch)) scheduleNextPoll();
    }
  }

  async function saveTransitPolicy() {
    const epoch = currentAuthEpoch();
    const tf = st.transitFormDraft;
    const savedRev = (tf && tf.editRev) || 0;
    st.pollSeq += 1;
    clearPollTimer();
    setActionError(null);
    setNotice(null);
    try {
      const mode = tf.mode || 'auto';
      const chains = mode === 'direct_only' ? [] : cloneTransitChains(tf.transit_chains);
      const fallbackToAuto =
        mode === 'direct_only'
          ? true
          : typeof tf.fallback_to_auto === 'boolean'
            ? tf.fallback_to_auto
            : chains.length === 0;
      const policy = {
        target_exit_node_id: tf.target_exit_node_id ? tf.target_exit_node_id : null,
        target_user_id: tf.target_user_id ? tf.target_user_id : null,
        mode,
        pinned_entry_node_ids: mode === 'direct_only' ? [] : tf.pinned_entry_node_ids.slice(),
        protocol_order: tf.protocol_order.slice(),
        forbid_direct_udp: Boolean(tf.forbid_direct_udp),
        transit_chains: chains,
        fallback_to_auto: fallbackToAuto,
        delete: false,
      };
      const res = await invoke('cmd_vpn_admin_transit_upsert', { policy });
      if (!isSessionStillValid(epoch)) return;
      st.adminTransit = (res && res.policies) || [];
      // P2-3: Only reset transitFormDraft if no concurrent edit advanced editRev during save.
      if (st.transitFormDraft === tf && (tf.editRev || 0) === savedRev) {
        st.transitFormDraft = defaultTransitFormDraft();
      }
      syncVpnDraftLease();
      setNotice(t('vpn.notice.transitSaved', null, 'Transit policy updated.'));
      renderAdminTransit();
    } catch (err) {
      if (!isSessionStillValid(epoch)) return;
      setActionError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
    } finally {
      // P2-2: Always resume live polling after mutating admin transit policies.
      if (isSessionStillValid(epoch)) scheduleNextPoll();
    }
  }

  async function deleteTransitPolicy(pol) {
    const epoch = currentAuthEpoch();
    st.pollSeq += 1;
    clearPollTimer();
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
    } finally {
      // P2-2: Always resume live polling after deleting a transit policy.
      if (isSessionStillValid(epoch)) scheduleNextPoll();
    }
  }

  async function saveAdminGrant(userId) {
    const gd = st.adminGrantDrafts[userId];
    if (!gd) return false;
    const epoch = currentAuthEpoch();
    const savedRev = gd.editRev || 0;
    st.adminGrantSavingUserId = userId;
    st.pollSeq += 1;
    clearPollTimer();
    setActionError(null);
    setNotice(null);
    if (st.adminGrantDrawerUserId === userId) renderAdminGrantDrawer();
    let ok = false;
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
        ? nonNegativeIntOrNull(gd.max_concurrent_flows)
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
      if (!isSessionStillValid(epoch)) return false;
      // P2-3: Only clear dirty if no concurrent edit advanced editRev during save.
      const hadConcurrentEdit = !(st.adminGrantDrafts[userId] === gd && (gd.editRev || 0) === savedRev);
      if (!hadConcurrentEdit) {
        gd.dirty = false;
      }
      ok = true;
      syncVpnDraftLease();
      setNotice(t('vpn.notice.grantSaved', { rev: updated.credential_rev || 0 }, 'Account grant saved (rev ' + (updated.credential_rev || 0) + ').'));
      st.adminGrantSavingUserId = null;
      await fetchAdminData();
      if (!isSessionStillValid(epoch)) return ok;
      const curDraft = st.adminGrantDrafts[userId];
      const hasUnsavedEdit =
        hadConcurrentEdit ||
        Boolean(curDraft && curDraft.dirty) ||
        (curDraft === gd && (curDraft.editRev || 0) !== savedRev);
      if (!hasUnsavedEdit && st.adminGrantDrawerUserId === userId) {
        closeAdminGrantDrawer();
      }
    } catch (err) {
      if (!isSessionStillValid(epoch)) return false;
      setActionError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
    } finally {
      if (st.adminGrantSavingUserId === userId) st.adminGrantSavingUserId = null;
      // P2-2: Always resume live polling after saving an admin grant.
      if (isSessionStillValid(epoch)) {
        if (st.adminGrantDrawerUserId === userId) renderAdminGrantDrawer();
        scheduleNextPoll();
      }
    }
    return ok;
  }

  async function saveDeviceExitScope(agentId, explicitIds) {
    if (!isPersonalReady() || !agentId || st.deviceScopeSaving[agentId]) return;
    const epoch = currentAuthEpoch();
    const prevDraft = st.deviceScopeDrafts[agentId];
    const nextIds = normalizeExitScopeIds(
      explicitIds !== undefined
        ? explicitIds
        : prevDraft
          ? prevDraft.allowed_exit_node_ids
          : [],
    );
    const savedRev = prevDraft ? (prevDraft.editRev || 0) : 0;
    st.deviceScopeSaving[agentId] = true;
    st.pollSeq += 1;
    clearPollTimer();
    setActionError(null);
    setNotice(null);
    if (st.tab === 'settings') renderDeviceExitScopes();

    try {
      const updated = await invoke('cmd_vpn_device_exit_scope_save', {
        agentId,
        allowedExitNodeIds: nextIds,
      });
      if (!isSessionStillValid(epoch)) return;
      const savedIds =
        updated && Array.isArray(updated.allowed_exit_node_ids)
          ? normalizeExitScopeIds(updated.allowed_exit_node_ids)
          : nextIds;

      if (st.topology && Array.isArray(st.topology.manageable_gateways)) {
        st.topology = Object.assign({}, st.topology, {
          manageable_gateways: st.topology.manageable_gateways.map((item) =>
            item && item.agent_id === agentId
              ? Object.assign({}, item, {
                  allowed_exit_node_ids: savedIds.slice(),
                  grant_exit_node_ids: Array.isArray(updated && updated.grant_exit_node_ids)
                    ? normalizeExitScopeIds(updated.grant_exit_node_ids)
                    : item.grant_exit_node_ids,
                  online: typeof (updated && updated.online) === 'boolean' ? updated.online : item.online,
                  enabled: typeof (updated && updated.enabled) === 'boolean' ? updated.enabled : item.enabled,
                  gateway_mode: (updated && updated.gateway_mode) || item.gateway_mode,
                  desired_rev:
                    typeof (updated && updated.desired_rev) === 'number'
                      ? updated.desired_rev
                      : item.desired_rev,
                  applied_rev:
                    typeof (updated && updated.applied_rev) === 'number'
                      ? updated.applied_rev
                      : item.applied_rev,
                  apply_state: (updated && updated.apply_state) || item.apply_state,
                })
              : item,
          ),
        });
      }

      const latestDraft = st.deviceScopeDrafts[agentId];
      if (!latestDraft || (latestDraft.editRev || 0) === savedRev) {
        st.deviceScopeDrafts[agentId] = {
          allowed_exit_node_ids: savedIds.slice(),
          dirty: false,
          editRev: savedRev,
        };
      }
      syncVpnDraftLease();

      const gwEntry =
        st.topology && Array.isArray(st.topology.manageable_gateways)
          ? st.topology.manageable_gateways.find((g) => g && g.agent_id === agentId)
          : null;
      const devName = (updated && updated.agent_name) || (gwEntry && gwEntry.name) || agentId;
      setNotice(
        savedIds.length === 0
          ? t(
              'vpn.deviceScopes.savedInheritNotice',
              { name: devName },
              devName + ' now inherits all account exit nodes. Routing template auto-adapted.',
            )
          : t(
              'vpn.deviceScopes.savedCountNotice',
              { name: devName, count: savedIds.length },
              devName + ' scoped to ' + savedIds.length + ' exit node(s). Routing template auto-adapted.',
            ),
      );
      if (st.tab === 'settings') renderDeviceExitScopes();
      await refreshLive(false);
    } catch (err) {
      if (!isSessionStillValid(epoch)) return;
      setActionError(t('vpn.err.save', { err: parseErr(err) }, 'VPN save error: ' + parseErr(err)));
    } finally {
      delete st.deviceScopeSaving[agentId];
      if (isSessionStillValid(epoch)) {
        if (st.tab === 'settings') renderDeviceExitScopes();
        scheduleNextPoll();
      }
    }
  }

  async function resetAdminGrantTraffic(userId) {
    const epoch = currentAuthEpoch();
    st.pollSeq += 1;
    clearPollTimer();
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
    } finally {
      if (isSessionStillValid(epoch)) scheduleNextPoll();
    }
  }

  function cancelInFlightProbes(clearMeasured) {
    st.probeSessionSeq += 1;
    clearAllProbeTimers();
    st.activeProbeBatches = 0;
    st.probing = false;
    st.probingAll = false;
    st.probingGroup = null;
    st.probingNodeKey = null;
    st.probingGroups = Object.create(null);
    st.inFlightNodeProbes = Object.create(null);
    st.probeTargetSeq = Object.create(null);
    st.frozenSortOrder = Object.create(null);
    st.pendingDelayFlushKeys.clear();
    st.delayFlushScheduled = false;
    if (clearMeasured) {
      st.delayMap = Object.create(null);
      st.delayUpdatedAt = Object.create(null);
      st.nodePillRegistry.clear();
      st.nodeDotRegistry.clear();
      st.groupHeaderRttRegistry.clear();
      st.groupProbeBtnRegistry.clear();
    } else {
      for (const k of Object.keys(st.delayMap)) {
        if (st.delayMap[k] === DELAY_TESTING) {
          delete st.delayMap[k];
          delete st.delayUpdatedAt[k];
        }
      }
    }
  }

  function stopPollingAndClear() {
    st.pollSeq += 1;
    st.adminFetchSeq += 1;
    st.ruleEvalSeq += 1;
    st.templateOpSeq += 1;
    st.siteTestSeq += 1;
    st.ipInfoSeq += 1;
    cancelInFlightProbes(true);
    clearPollTimer();
    clearRuleEvalTimer();
    clearGroupSearchTimer();
    clearCopyFeedbackTimer();
    clearLocateHighlightTimer();
    clearSubCopyTimer();
    if (proxiesEngine) proxiesEngine.reset();
    if (profilesCtrl) profilesCtrl.reset();
    if (connectionsCtrl) connectionsCtrl.reset();
    if (logsCtrl) logsCtrl.reset();
    st.subAddOpen = false;
    st.restartingCore = false;

    st.topology = null;
    st.localStatus = null;
    st.hasStatus = false;
    st.hasTopology = false;
    st.initialLoadSettled = false;
    st.hydrating = false;
    st.customDnsDirty = false;
    st.statusUpdatedAt = 0;
    st.topologyUpdatedAt = 0;
    st.lastNonOffGatewayMode = 'proxy';
    st.homeQuickGroup = GROUP_NODE_SELECT;
    st.speedHistory = [];
    // P2-11: Defer SVG path clearing until the next visible Home render (avoid hidden DOM writes on teardown).
    st.sparklineNeedsClear = true;
    st.lastTrafficSample = null;
    st.currentSpeedTx = 0;
    st.currentSpeedRx = 0;
    st.syncingCore = false;
    st.updatingGeo = false;
    st.closingConns = false;
    st.probingGroup = null;
    st.probingNodeKey = null;
    st.siteTestResults = Object.create(null);
    st.siteTestAllRunning = false;
    st.siteAddOpen = false;
    st.ipInfo = null;
    st.ipInfoLoading = false;
    st.ipInfoError = null;
    st.ipInfoFetchedOnce = false;
    st.ipInfoExitKey = null;
    st.ipMasked = true;
    st.templates = [];
    st.templatesById = Object.assign(Object.create(null), { [NONE_TEMPLATE_PRESET]: BUILTIN_NONE_TEMPLATE });
    st.templateInFlight = Object.create(null);
    st.probes = [];
    st.probeUpdatedAt = 0;
    st.adminNodes = [];
    st.adminGrants = [];
    st.adminTransit = [];
    st.adminNodesSearch = '';
    st.adminNodesRoleFilter = 'all';
    st.adminDrawerNodeId = null;
    st.adminDrawerConfirmDiscard = false;
    st.adminDrawerPendingSwitchId = null;
    st.adminNodeDrafts = Object.create(null);
    st.adminNodeCalibrateGb = Object.create(null);
    st.adminGrantDrafts = Object.create(null);
    st.adminGrantsSearch = '';
    st.adminGrantsFilter = 'all';
    st.adminGrantDrawerUserId = null;
    st.adminGrantSavingUserId = null;
    st.deviceScopeExpanded = Object.create(null);
    st.deviceScopeDrafts = Object.create(null);
    st.deviceScopeSaving = Object.create(null);
    st.transitFormDraft = defaultTransitFormDraft();
    st.adminLoaded = false;
    st.adminManagementGrantRequired = false;
    st.wasAdmin = false;
    st.groupSelectSeq = Object.create(null);
    st.groupSelectPending = Object.create(null);
    st.groupSelectBusy = Object.create(null);
    st.groupSelectRollback = Object.create(null);
    st.confirmedGroupSelections = Object.create(null);
    st.confirmedGroupVersion = Object.create(null);
    st.profileSyncRunning = false;
    st.profileSyncPending = null;
    st.profileSyncPromise = null;
    st.quickApplyRunning = false;
    st.quickApplyPending = null;
    st.quickApplyPromise = null;
    st.quickApplySeq += 1;
    st.expandedGroups = { [GROUP_NODE_SELECT]: true };
    st.userTouchedExpandedGroups = false;
    st._lastGroupsRenderKey = '';
    st._lastGroupsDelaySnapshot = Object.create(null);
    st._visibleGroupsCache = null;
    st.groupSearch = '';
    st.connSearch = '';
    st.rulesSubTab = 'rules';
    st.ruleSearch = '';
    st.ruleAddOpen = false;
    st.rulesShowAll = false;
    st.refreshingRuleProviders = Object.create(null);
    st.refreshingAllProviders = false;
    st.providerRefreshSeq += 1;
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
      'vpn-live-conns-list',
      'vpn-connections-list',
      'vpn-conn-entry-loads',
      'vpn-admin-entry-loads',
      'vpn-home-entry-loads',
      'vpn-home-quick-group',
      'vpn-home-quick-node',
      'vpn-site-test-grid',
      'vpn-subs-custom-list',
      'vpn-profiles-custom-list',
      'vpn-logs-list',
      'vpn-info-policy-pills',
      'vpn-rules-list',
      'vpn-rule-providers-list',
      'vpn-rule-test-result',
      'vpn-templates-list',
      'vpn-admin-nodes-list',
      'vpn-admin-drawer-body',
      'vpn-admin-transit-list',
      'vpn-admin-grants-list',
      'vpn-grant-drawer-body',
      'vpn-device-scopes-list',
      'vpn-quota-badges',
      'vpn-quota-multipliers',
    ]) {
      const el = $(id);
      if (el) el.replaceChildren();
    }
    for (const id of [
      'vpn-probe-results',
      'vpn-rule-test-result',
      'vpn-rule-add-bar',
      'vpn-rule-providers-status',
      'vpn-admin-node-drawer',
      'vpn-admin-drawer-discard-bar',
      'vpn-grant-drawer',
      'vpn-quota-bar',
      'vpn-convergence-chip',
      'vpn-client-zone-chip',
      'vpn-proxies-tpl-sha',
      'vpn-info-tls-fallback',
      'vpn-site-add-bar',
      'vpn-subs-add-bar',
      'vpn-subs-quota-track',
      'vpn-profiles-import-url-bar',
      'vpn-profiles-import-local-bar',
      'vpn-profiles-migration-banner',
      'vpn-profile-editor-modal',
      'vpn-ip-asn',
      'vpn-conn-entries-card',
      'vpn-home-entry-loads',
      'vpn-device-scopes-card',
    ]) {
      const el = $(id);
      if (el) el.hidden = true;
    }
    for (const id of [
      'vpn-stat-exit',
      'vpn-stat-path',
      'vpn-stat-traffic',
      'vpn-stat-total-up',
      'vpn-stat-total-down',
      'vpn-stat-quota-kpi',
      'vpn-stat-flows',
      'vpn-spark-peak',
      'vpn-info-core',
      'vpn-settings-core-val',
      'vpn-info-listen',
      'vpn-info-tpl-link',
      'vpn-conn-summary',
      'vpn-ip-isp',
      'vpn-ip-org',
      'vpn-ip-loc',
      'vpn-ip-tz',
    ]) {
      const el = $(id);
      if (el) el.textContent = '—';
    }
    const ipFlag = $('vpn-ip-flag');
    if (ipFlag) ipFlag.textContent = '🌐';
    const ipCountry = $('vpn-ip-country');
    if (ipCountry) ipCountry.textContent = t('vpn.home.ipUnknown', null, 'Not detected');
    const ipAddr = $('vpn-ip-addr');
    if (ipAddr) ipAddr.textContent = '•••.•••.•••.•••';
    for (const id of ['vpn-stat-up-speed', 'vpn-stat-down-speed']) {
      const el = $(id);
      if (el) el.textContent = '0 B/s';
    }
    const connEntriesCount = $('vpn-conn-entries-count');
    if (connEntriesCount) connEntriesCount.textContent = '0';
    const adminEntriesCount = $('vpn-admin-entries-count');
    if (adminEntriesCount) adminEntriesCount.textContent = '0';
    const liveConnsCount = $('vpn-live-conns-count');
    if (liveConnsCount) liveConnsCount.textContent = '0';
    const closeAllConnsBtn = $('vpn-btn-close-all-conns');
    if (closeAllConnsBtn) closeAllConnsBtn.disabled = true;
    const liveConnsEmpty = $('vpn-live-conns-empty');
    if (liveConnsEmpty) liveConnsEmpty.hidden = false;
    const quotaTxt = $('vpn-quota-text');
    if (quotaTxt) quotaTxt.textContent = '';
    const rulesCount = $('vpn-rules-count');
    if (rulesCount) rulesCount.textContent = '0';
    const provCount = $('vpn-rule-providers-count');
    if (provCount) provCount.textContent = '0';
    const devScopesCount = $('vpn-device-scopes-count');
    if (devScopesCount) devScopesCount.textContent = '0';
    for (const id of ['vpn-group-search', 'vpn-conn-search', 'vpn-rule-search', 'vpn-rule-test-input', 'vpn-rule-input', 'vpn-site-add-name', 'vpn-site-add-url', 'vpn-admin-nodes-search', 'vpn-admin-grants-search']) {
      const el = $(id);
      if (el) el.value = '';
    }

    // Re-sync tab visibility & ARIA state back to Home + Admin Nodes + Rules.
    try {
      if (typeof localStorage !== 'undefined' && localStorage) {
        localStorage.removeItem(VPN_SUBTAB_STORAGE_KEY);
      }
    } catch (_) {
      /* ignore */
    }
    switchRulesSubTab('rules', { skipRender: true });
    switchTab('home', { skipPersist: true, skipRender: true });
    switchAdminSubTab('nodes', { skipPersist: true, skipRender: true });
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

  // P2-4: Prefer the LIVE active listen_addr port when VPN is running, falling back
  // to saved/draft port only when stopped or unbound (e.g. TUN mode).
  function resolveActiveProxyPort() {
    const ls = st.localStatus;
    if (ls && ls.running && typeof ls.listen_addr === 'string' && ls.listen_addr.trim()) {
      const m = /:(\d+)$/.exec(ls.listen_addr.trim());
      const livePort = m ? parseStrictPort(m[1]) : null;
      if (livePort !== null) return livePort;
    }
    const draft = drafts.get('local');
    const draftPort = parseStrictPort(draft && draft.listen_port);
    if (draftPort !== null) return draftPort;
    if (ls && ls.listen_addr) return parseListenPort(ls.listen_addr);
    return 7890;
  }

  async function copyProxyEnv() {
    const port = resolveActiveProxyPort();
    const cmd = buildProxyEnvCommand(port);
    let ok = false;
    try {
      if (R && typeof R.copyText === 'function') {
        ok = Boolean(await R.copyText(cmd));
      } else if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(cmd);
        ok = true;
      }
    } catch (_) {
      ok = false;
    }
    const btn = $('vpn-btn-copy-env');
    if (btn) {
      clearCopyFeedbackTimer();
      btn.classList.toggle('is-copied', ok);
      btn.textContent = ok
        ? t('vpn.home.copiedEnv', null, 'Copied!')
        : t('vpn.home.copyFailed', null, 'Copy failed');
      st.copyFeedbackTimer = setTimeout(() => {
        st.copyFeedbackTimer = null;
        btn.classList.remove('is-copied');
        btn.textContent = t('vpn.home.copyEnv', null, 'Copy Proxy Env');
      }, COPY_FEEDBACK_MS);
    }
    return ok;
  }

  function wire() {
    // Initialize modular Clash Verge Rev controllers when loaded via index.html.
    if (vpnMods.proxiesEngine && typeof vpnMods.proxiesEngine.createProxiesEngine === 'function') {
      proxiesEngine = vpnMods.proxiesEngine.createProxiesEngine({
        t,
        createSvgEl,
        kindBadgeLabel,
        optionKindLabel,
        isPresetProxyName,
        formatProtocolLabel,
        formatMultiplierBadge,
        pushUnique,
        normalizeProxyCols,
        normalizeDelayKeyVariants,
        applyDelayToPillEl,
        applyDelayToHeaderRttEl,
        applyDelayToDotEl,
        applyDelayToActiveDotEl,
        resolveGroupHeaderDelayFromMap,
        DELAY_UNTESTED,
        nodePillRegistry: st.nodePillRegistry,
        nodeDotRegistry: st.nodeDotRegistry,
        groupHeaderRttRegistry: st.groupHeaderRttRegistry,
        groupProbeBtnRegistry: st.groupProbeBtnRegistry,
        callbacks: {
          onToggleGroup: (gName) => toggleSingleGroup(gName),
          onSelectMember: (gName, opt) => handleGroupMemberClick(gName, opt),
          onProbeNode: (gName, opt) => void runSingleNodeProbe(gName, opt),
          onProbeGroup: (gName) => void runProbe(gName),
          onLocateGroup: (gName) => {
            const draft = drafts.get('local');
            const allGroups = filterGroupsForRouteMode(
              getCachedVisibleTemplateGroups(
                st.topology,
                activeTemplatePayload() || normalizeTemplatePreset(draft.template_preset),
                draft.group_selections || {},
                st.localStatus,
                buildLocalGroupResolutionOpts(draft),
              ),
              draft.route_mode,
            );
            const g = allGroups.find((x) => x && x.name === gName);
            if (g) locateActiveNodeInGroup(g.name, g.selected);
          },
        },
      });
    }

    if (vpnMods.profiles && typeof vpnMods.profiles.createProfilesController === 'function') {
      profilesCtrl = vpnMods.profiles.createProfilesController({
        $,
        t,
        api: vpnApi,
        st,
        parseErr,
        formatTrafficBytes,
        validateSubscriptionProfileUrl,
        extractSubscriptionSummary,
        isPersonalReady,
        isSessionStillValid,
        currentAuthEpoch,
        setActionError,
        setNotice,
        copySubscriptionUrl,
        onProfilesChanged: () => refreshLive(false),
        onSwitchTab: (tab) => switchTab(tab),
      });
      profilesCtrl.wire();
    }

    if (vpnMods.connections && typeof vpnMods.connections.createConnectionsController === 'function') {
      connectionsCtrl = vpnMods.connections.createConnectionsController({
        $,
        t,
        api: vpnApi,
        st,
        currentView,
        isPersonalReady,
        isSessionStillValid,
        currentAuthEpoch,
        isHydratedForSave,
        isUnsupportedRuntime,
        normalizeGatewayMode,
        normalizeLiveConnections,
        filterLiveConnections,
        buildLiveConnectionPrivacyContext,
        formatTrafficBytes,
        formatSpeedBps,
        closeVpnConnections,
        copyText: R && typeof R.copyText === 'function' ? R.copyText : null,
        setNotice,
        setActionError,
      });
      connectionsCtrl.wire();
    }

    if (vpnMods.logs && typeof vpnMods.logs.createLogsController === 'function') {
      const redactFn = (vpnMods.api && vpnMods.api.redactLogLine) || ((s) => String(s || ''));
      logsCtrl = vpnMods.logs.createLogsController({
        $,
        t,
        api: vpnApi,
        st,
        redactLogLine: redactFn,
        currentView,
        isPersonalReady,
        isSessionStillValid,
        currentAuthEpoch,
        copyText: R && typeof R.copyText === 'function' ? R.copyText : null,
        setNotice,
        setActionError,
        parseErr,
      });
      logsCtrl.wire();
    }

    // P2-10: Header Refresh must preserve unsaved local form drafts (`refreshLive(false)`).
    const refreshBtn = $('vpn-btn-refresh');
    if (refreshBtn) {
      refreshBtn.addEventListener('click', () => {
        st.actionError = null;
        void refreshLive(false);
        if (st.tab === 'profiles' && profilesCtrl) void profilesCtrl.loadList({ silent: false });
      });
    }

    const connRefreshBtn = $('vpn-conn-refresh');
    if (connRefreshBtn) connRefreshBtn.addEventListener('click', () => void refreshLive(false));

    const closeAllConnsBtn = $('vpn-btn-close-all-conns');
    if (closeAllConnsBtn) closeAllConnsBtn.addEventListener('click', () => void closeVpnConnections(null));

    const flushFakeIpBtn = $('vpn-btn-flush-fakeip');
    if (flushFakeIpBtn) flushFakeIpBtn.addEventListener('click', () => void flushVpnFakeIp());

    const restartCoreBtn = $('vpn-btn-restart-core');
    if (restartCoreBtn) restartCoreBtn.addEventListener('click', () => void restartVpnCore());

    const openLogsBtn = $('vpn-btn-open-logs');
    if (openLogsBtn) openLogsBtn.addEventListener('click', () => switchTab('logs'));

    const syncCoreBtn = $('vpn-btn-sync-core');
    if (syncCoreBtn) syncCoreBtn.addEventListener('click', () => void syncVpnCore());

    const updateGeoBtn = $('vpn-btn-update-geo');
    if (updateGeoBtn) updateGeoBtn.addEventListener('click', () => void updateVpnGeoData());

    const saveBtn = $('vpn-btn-save');
    if (saveBtn) saveBtn.addEventListener('click', () => void saveLocalSettings());

    const probeBtn = $('vpn-btn-probe');
    if (probeBtn) probeBtn.addEventListener('click', () => void runProbe());

    const probeHomeBtn = $('vpn-btn-probe-home');
    if (probeHomeBtn) probeHomeBtn.addEventListener('click', () => void runProbe());

    const quickGroupSel = $('vpn-home-quick-group');
    if (quickGroupSel) {
      quickGroupSel.addEventListener('change', () => {
        st.homeQuickGroup = quickGroupSel.value || GROUP_NODE_SELECT;
        renderHomeQuickSelectors();
      });
    }

    const quickNodeSel = $('vpn-home-quick-node');
    if (quickNodeSel) {
      quickNodeSel.addEventListener('change', () => {
        const nextMember = quickNodeSel.value || '';
        const groupName = st.homeQuickGroup || GROUP_NODE_SELECT;
        if (!nextMember) return;
        const draft = drafts.get('local');
        const prevSelected = (draft.group_selections && draft.group_selections[groupName]) || '';
        handleGroupMemberClick(groupName, nextMember, prevSelected);
      });
    }

    const siteTestAllBtn = $('vpn-btn-site-test-all');
    if (siteTestAllBtn) siteTestAllBtn.addEventListener('click', () => void runAllSiteTests());

    const siteAddBtn = $('vpn-btn-site-add');
    if (siteAddBtn) {
      siteAddBtn.addEventListener('click', () => {
        st.siteAddOpen = !st.siteAddOpen;
        renderSiteTestCard();
      });
    }

    const siteAddConfirmBtn = $('vpn-site-add-confirm');
    if (siteAddConfirmBtn) siteAddConfirmBtn.addEventListener('click', () => addCustomSiteTest());

    const siteAddCancelBtn = $('vpn-site-add-cancel');
    if (siteAddCancelBtn) {
      siteAddCancelBtn.addEventListener('click', () => {
        st.siteAddOpen = false;
        renderSiteTestCard();
      });
    }

    const siteAddUrlEl = $('vpn-site-add-url');
    if (siteAddUrlEl) {
      siteAddUrlEl.addEventListener('keydown', (e) => {
        if (e && e.key === 'Enter') {
          if (typeof e.preventDefault === 'function') e.preventDefault();
          addCustomSiteTest();
        }
      });
    }

    if (!profilesCtrl) {
      for (const [fmt, btnId] of [
        ['clash', 'vpn-btn-sub-copy-clash'],
        ['shadowrocket', 'vpn-btn-sub-copy-shadowrocket'],
        ['v2ray', 'vpn-btn-sub-copy-v2ray'],
        ['singbox', 'vpn-btn-sub-copy-singbox'],
      ]) {
        const btn = $(btnId);
        if (btn) btn.addEventListener('click', () => void copySubscriptionUrl(fmt));
      }
    }

    const ipRefreshBtn = $('vpn-btn-ip-refresh');
    if (ipRefreshBtn) ipRefreshBtn.addEventListener('click', () => void fetchIpInfo(true));

    const ipMaskBtn = $('vpn-btn-ip-mask');
    if (ipMaskBtn) {
      ipMaskBtn.addEventListener('click', () => {
        st.ipMasked = !st.ipMasked;
        renderIpInfoCard();
      });
    }

    const goProxiesBtn = $('vpn-btn-go-proxies');
    if (goProxiesBtn) goProxiesBtn.addEventListener('click', () => switchTab('proxies'));

    const infoTplLink = $('vpn-info-tpl-link');
    if (infoTplLink) infoTplLink.addEventListener('click', () => switchTab('proxies'));

    const copyEnvBtn = $('vpn-btn-copy-env');
    if (copyEnvBtn) copyEnvBtn.addEventListener('click', () => void copyProxyEnv());

    const syncTplBtn = $('vpn-btn-sync-tpl');
    if (syncTplBtn) syncTplBtn.addEventListener('click', () => void syncServerTemplates());

    const syncTplAdminBtn = $('vpn-btn-sync-tpl-admin');
    if (syncTplAdminBtn) syncTplAdminBtn.addEventListener('click', () => void syncServerTemplates());

    const signInBtn = $('vpn-btn-signin-own');
    if (signInBtn) signInBtn.addEventListener('click', () => navigate('onboarding'));

    document.querySelectorAll('#vpn-subtabs .vpn-subtab').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.vpnTab));
    });

    document.querySelectorAll('#vpn-admin-subtabs .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchAdminSubTab(btn.dataset.vpnAdminSub));
    });

    const openAdminWebBtn = $('vpn-btn-open-admin-web');
    if (openAdminWebBtn) {
      openAdminWebBtn.addEventListener('click', () => {
        void invoke('cmd_open_vpn_web', { tab: 'admin' }).catch((err) => {
          setActionError(t('vpn.err.load', { err: parseErr(err) }, 'VPN load error: ' + parseErr(err)));
        });
      });
    }

    const retryAdminGrantBtn = $('vpn-btn-admin-grant-retry');
    if (retryAdminGrantBtn) {
      retryAdminGrantBtn.addEventListener('click', () => {
        st.adminLoaded = false;
        setActionError(null);
        // Keep gate closed until topology/admin recheck confirms authorization!
        void refreshLive(true, { recheckAdminGrant: true });
      });
    }

    const proxiesOptionsMenu = $('vpn-proxies-options-menu');
    if (proxiesOptionsMenu && typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
      document.addEventListener('click', (ev) => {
        if (!proxiesOptionsMenu.open) return;
        const tEl = ev && ev.target;
        if (tEl && typeof proxiesOptionsMenu.contains === 'function' && proxiesOptionsMenu.contains(tEl)) return;
        proxiesOptionsMenu.open = false;
      });
    }

    // Decoupled System Proxy & TUN toggles honoring `keep_core_running`:
    // when `keep_core_running` is ON (default), turning off System Proxy or TUN keeps the
    // local mixed-port core alive unless user clicks Stop!
    const toggleSystemProxy = (nextOn) => {
      const keepCore = drafts.get('local').keep_core_running !== false;
      if (nextOn) {
        st.lastNonOffGatewayMode = 'proxy';
        void applyQuickVpnPatch(
          { enabled: true, gateway_mode: 'proxy', system_proxy: true },
          { enabled: true, gateway_mode: 'proxy', system_proxy: true, keep_core_running: keepCore },
        );
      } else if (keepCore) {
        st.lastNonOffGatewayMode = 'proxy';
        void applyQuickVpnPatch(
          { enabled: true, gateway_mode: 'proxy', system_proxy: false },
          { enabled: true, gateway_mode: 'proxy', system_proxy: false, keep_core_running: true },
        );
      } else {
        void applyQuickVpnPatch(
          { enabled: false, gateway_mode: 'off', system_proxy: false },
          { enabled: false, gateway_mode: 'off', system_proxy: false, keep_core_running: false },
        );
      }
    };

    const toggleTunMode = (nextOn) => {
      const keepCore = drafts.get('local').keep_core_running !== false;
      if (nextOn) {
        st.lastNonOffGatewayMode = 'tun';
        void applyQuickVpnPatch(
          { enabled: true, gateway_mode: 'tun', system_proxy: false },
          { enabled: true, gateway_mode: 'tun', system_proxy: false, keep_core_running: keepCore },
        );
      } else if (keepCore) {
        st.lastNonOffGatewayMode = 'proxy';
        void applyQuickVpnPatch(
          { enabled: true, gateway_mode: 'proxy', system_proxy: false },
          { enabled: true, gateway_mode: 'proxy', system_proxy: false, keep_core_running: true },
        );
      } else {
        void applyQuickVpnPatch(
          { enabled: false, gateway_mode: 'off', system_proxy: false },
          { enabled: false, gateway_mode: 'off', system_proxy: false, keep_core_running: false },
        );
      }
    };

    const toggleAllowLan = (nextOn) => {
      void applyQuickVpnPatch(
        { allow_lan: Boolean(nextOn) },
        { allow_lan: Boolean(nextOn) },
      );
    };

    const bindQuickSwitch = (id, handler) => {
      const el = $(id);
      if (!el) return;
      el.addEventListener('change', () => {
        if (!isHydratedForSave() || isUnsupportedRuntime() || st.saving) {
          renderControls();
          return;
        }
        handler(Boolean(el.checked));
      });
    };

    bindQuickSwitch('vpn-system-proxy-quick', toggleSystemProxy);
    bindQuickSwitch('vpn-system-proxy', toggleSystemProxy);
    bindQuickSwitch('vpn-tun-mode-quick', toggleTunMode);
    bindQuickSwitch('vpn-allow-lan-quick', toggleAllowLan);
    bindQuickSwitch('vpn-allow-lan', toggleAllowLan);

    const stopLocalBtn = $('vpn-btn-stop-local');
    if (stopLocalBtn) {
      stopLocalBtn.addEventListener('click', () => {
        void applyQuickVpnPatch(
          { enabled: false, gateway_mode: 'off', system_proxy: false },
          { enabled: false, gateway_mode: 'off', system_proxy: false, keep_core_running: false },
        );
      });
    }

    document.querySelectorAll('#vpn-route-mode .vpn-seg-btn, #vpn-proxies-route-mode .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (!isHydratedForSave() || isUnsupportedRuntime() || st.saving) return;
        const nextRouteMode = btn.dataset.vpnRouteMode || 'rule';
        void applyRouteModeFast(nextRouteMode);
        if ((st.ruleTestQuery || '').trim()) scheduleRuleTestEval(0);
      });
    });

    // Validated commit-on-Enter/blur helper for numeric & text settings (zero global Save & Apply barrier!).
    const bindValidatedCommit = (el, onCommit) => {
      if (!el) return;
      el.addEventListener('blur', () => onCommit());
      el.addEventListener('keydown', (e) => {
        if (e && e.key === 'Enter') {
          if (typeof e.preventDefault === 'function') e.preventDefault();
          onCommit();
        }
      });
    };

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
        drafts.patch('local', patch);
      });
      bindValidatedCommit(portEl, () => {
        if (!isHydratedForSave() || isUnsupportedRuntime()) return;
        const parsed = parseStrictPort(portEl.value);
        if (parsed === null) {
          setActionError(t('vpn.err.invalidPort', null, 'Proxy port must be an integer between 1 and 65535.'));
          return;
        }
        setActionError(null);
        void applyQuickVpnPatch(
          { listen_port: parsed, listen_port_input: String(parsed) },
          { listen_port: parsed },
        );
      });
    }

    // Instant-apply settings switches & selects (zero Save & Apply required!).
    const bindInstantSetting = (id, field, parser, opts) => {
      const el = $(id);
      if (!el) return;
      el.addEventListener('change', () => {
        if (!isHydratedForSave() || isUnsupportedRuntime() || st.saving) {
          renderControls();
          return;
        }
        const val = el.type === 'checkbox' ? Boolean(el.checked) : (parser ? parser(el.value) : el.value);
        const patch = { [field]: val };
        if (opts && opts.persistClientPrefs) {
          saveStoredClientPrefs(Object.assign({}, drafts.get('local'), patch));
        }
        void applyQuickVpnPatch(patch, patch, opts && opts.syncProfile ? { syncProfile: patch } : undefined);
        if (opts && typeof opts.onChanged === 'function') opts.onChanged(val);
      });
    };

    bindInstantSetting('vpn-ipv6-policy', 'ipv6_policy', normalizeIpv6Policy, { syncProfile: true });
    bindInstantSetting('vpn-cn-bypass', 'cn_bypass', null, { syncProfile: true });
    bindInstantSetting('vpn-adblock', 'adblock_enabled', null, {
      syncProfile: true,
      onChanged: () => {
        if ((st.ruleTestQuery || '').trim()) scheduleRuleTestEval(0);
      },
    });
    bindInstantSetting('vpn-tun-stack', 'tun_stack', normalizeTunStack, { persistClientPrefs: true });
    bindInstantSetting('vpn-tun-strict-route', 'tun_strict_route', null, { persistClientPrefs: true });
    bindInstantSetting('vpn-dns-mode', 'dns_enhanced_mode', normalizeDnsMode, { persistClientPrefs: true });
    bindInstantSetting('vpn-unified-delay', 'unified_delay', null, { persistClientPrefs: true });
    bindInstantSetting('vpn-tcp-concurrent', 'tcp_concurrent', null, { persistClientPrefs: true });
    bindInstantSetting('vpn-log-level', 'log_level', normalizeLogLevel, { persistClientPrefs: true });
    bindInstantSetting('vpn-keep-core-running', 'keep_core_running', null, { persistClientPrefs: true });
    bindInstantSetting('vpn-system-proxy-guard', 'system_proxy_guard', null, {
      persistClientPrefs: true,
      onChanged: () => renderControls(),
    });

    const guardIntervalEl = $('vpn-system-proxy-guard-interval');
    if (guardIntervalEl) {
      guardIntervalEl.addEventListener('input', () => {
        if (!isHydratedForSave() || isUnsupportedRuntime()) return;
        const raw = guardIntervalEl.value;
        const parsed = parseStrictGuardInterval(raw);
        const patch = { system_proxy_guard_interval_input: raw };
        if (parsed !== null) {
          patch.system_proxy_guard_interval_secs = parsed;
          setActionError(null);
        }
        drafts.patch('local', patch);
      });
      bindValidatedCommit(guardIntervalEl, () => {
        if (!isHydratedForSave() || isUnsupportedRuntime()) return;
        const parsed = parseStrictGuardInterval(guardIntervalEl.value);
        if (parsed === null) {
          setActionError(t('vpn.err.invalidGuardInterval', null, 'Guard interval must be an integer between 10 and 300 seconds.'));
          return;
        }
        setActionError(null);
        saveStoredClientPrefs(Object.assign({}, drafts.get('local'), { system_proxy_guard_interval_secs: parsed }));
        void applyQuickVpnPatch(
          { system_proxy_guard_interval_secs: parsed, system_proxy_guard_interval_input: String(parsed) },
          { system_proxy_guard_interval_secs: parsed },
        );
      });
    }

    const dnsFbModeEl = $('vpn-dns-fallback-mode');
    if (dnsFbModeEl) {
      dnsFbModeEl.addEventListener('change', () => {
        if (!isHydratedForSave() || isUnsupportedRuntime()) return;
        const mode = normalizeDnsFallbackMode(dnsFbModeEl.value);
        st.customDnsDirty = true;
        setActionError(null);
        const patch = mode === 'custom'
          ? { dns_fallback_mode: 'custom' }
          : { dns_fallback_mode: mode, dns_fallback: [] };
        drafts.patch('local', patch);
        renderControls();
      });
    }

    for (const [id, field] of [
      ['vpn-dns-nameservers', 'dns_nameservers'],
      ['vpn-dns-fallback', 'dns_fallback'],
      ['vpn-dns-fake-ip-filter', 'dns_fake_ip_filter'],
    ]) {
      const el = $(id);
      if (!el) continue;
      el.addEventListener('input', () => {
        if (!isHydratedForSave() || isUnsupportedRuntime()) return;
        st.customDnsDirty = true;
        drafts.patch('local', { [field]: parseDnsListInput(el.value) });
      });
    }

    const customDnsApplyBtn = $('vpn-btn-dns-custom-apply');
    if (customDnsApplyBtn) {
      customDnsApplyBtn.addEventListener('click', () => {
        if (!isHydratedForSave() || isUnsupportedRuntime() || st.saving) return;
        const curDraft = drafts.get('local');
        const nsEl = $('vpn-dns-nameservers');
        const fbModeEl = $('vpn-dns-fallback-mode');
        const fbEl = $('vpn-dns-fallback');
        const fipEl = $('vpn-dns-fake-ip-filter');
        const nsList = parseDnsListInput(nsEl ? nsEl.value : curDraft.dns_nameservers);
        const fbMode = normalizeDnsFallbackMode(fbModeEl ? fbModeEl.value : curDraft.dns_fallback_mode);
        const fbList = parseDnsListInput(fbEl ? fbEl.value : curDraft.dns_fallback);
        const fipList = parseDnsListInput(fipEl ? fipEl.value : curDraft.dns_fake_ip_filter);

        if (fbMode === 'custom' && fbList.length === 0) {
          setActionError(
            t(
              'vpn.err.emptyCustomFallbackDns',
              null,
              'Enter at least one fallback DNS server, or select Inherit Default / Disabled.',
            ),
          );
          return;
        }

        const draftPatch = {
          dns_nameservers: nsList,
          dns_fallback_mode: fbMode,
          dns_fallback: fbMode === 'custom' ? fbList : [],
          dns_fake_ip_filter: fipList,
        };
        const reqPatch = {
          dns_nameservers: nsList.length > 0 ? nsList : [DNS_INHERIT_SENTINEL],
          dns_fallback:
            fbMode === 'inherit'
              ? [DNS_INHERIT_SENTINEL]
              : (fbMode === 'disabled' ? [] : fbList),
          dns_fake_ip_filter: fipList.length > 0 ? fipList : [DNS_INHERIT_SENTINEL],
        };
        st.customDnsDirty = false;
        setActionError(null);
        saveStoredClientPrefs(Object.assign({}, curDraft, draftPatch));
        void applyQuickVpnPatch(draftPatch, reqPatch);
      });
    }

    const bypassEl = $('vpn-system-bypass');
    if (bypassEl) {
      bypassEl.addEventListener('input', () => {
        if (!isHydratedForSave() || isUnsupportedRuntime()) return;
        const val = String(bypassEl.value || '');
        drafts.patch('local', { system_proxy_bypass: val });
      });
      bindValidatedCommit(bypassEl, () => {
        if (!isHydratedForSave() || isUnsupportedRuntime()) return;
        const val = String(bypassEl.value || '').trim();
        const nextVal = val || DEFAULT_SYSTEM_PROXY_BYPASS;
        saveStoredClientPrefs(Object.assign({}, drafts.get('local'), { system_proxy_bypass: nextVal }));
        void applyQuickVpnPatch(
          { system_proxy_bypass: nextVal },
          { system_proxy_bypass: nextVal },
        );
      });
    }

    const tunMtuEl = $('vpn-tun-mtu');
    if (tunMtuEl) {
      tunMtuEl.addEventListener('input', () => {
        if (!isHydratedForSave() || isUnsupportedRuntime()) return;
        const raw = tunMtuEl.value;
        const parsed = parseStrictMtu(raw);
        const patch = { tun_mtu_input: raw };
        if (parsed !== null) {
          patch.tun_mtu = parsed;
          setActionError(null);
        }
        drafts.patch('local', patch);
      });
      bindValidatedCommit(tunMtuEl, () => {
        if (!isHydratedForSave() || isUnsupportedRuntime()) return;
        const parsed = parseStrictMtu(tunMtuEl.value);
        if (parsed === null) {
          setActionError(t('vpn.err.invalidMtu', null, 'TUN MTU must be an integer between 576 and 9000.'));
          return;
        }
        setActionError(null);
        saveStoredClientPrefs(Object.assign({}, drafts.get('local'), { tun_mtu: parsed }));
        void applyQuickVpnPatch(
          { tun_mtu: parsed, tun_mtu_input: String(parsed) },
          { tun_mtu: parsed },
        );
      });
    }

    const delayUrlEl = $('vpn-delay-test-url');
    if (delayUrlEl) {
      bindValidatedCommit(delayUrlEl, () => {
        if (!isHydratedForSave() || isUnsupportedRuntime()) return;
        const raw = String(delayUrlEl.value || '').trim();
        const valid = raw ? validateSubscriptionProfileUrl(raw) : DEFAULT_LATENCY_TEST_URL;
        if (!valid) {
          setActionError(t('vpn.err.invalidDelayUrl', null, 'Delay test URL must be a valid HTTP or HTTPS URL.'));
          return;
        }
        setActionError(null);
        const updated = drafts.patch('local', { latency_test_url: valid });
        saveStoredClientPrefs(updated);
      });
    }

    const delayTimeoutEl = $('vpn-delay-timeout-ms');
    if (delayTimeoutEl) {
      bindValidatedCommit(delayTimeoutEl, () => {
        if (!isHydratedForSave() || isUnsupportedRuntime()) return;
        const n = parseStrictInt(delayTimeoutEl.value);
        if (n === null || n < 500 || n > 60000) {
          setActionError(t('vpn.err.invalidDelayTimeout', null, 'Delay timeout must be an integer between 500 and 60000 ms.'));
          return;
        }
        setActionError(null);
        const updated = drafts.patch('local', { latency_timeout_ms: n });
        saveStoredClientPrefs(updated);
      });
    }

    document.querySelectorAll('#vpn-preset .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        void onTemplatePresetSelected(btn.dataset.vpnPreset || DEFAULT_TEMPLATE_PRESET);
      });
    });

    document.querySelectorAll('#vpn-group-sort .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = btn.dataset.vpnSort;
        st.groupSort = (s === 'latency' || s === 'name') ? s : 'default';
        renderGroupsGrid();
      });
    });

    const hideUnavailBtn = $('vpn-btn-hide-unavail');
    if (hideUnavailBtn) {
      hideUnavailBtn.addEventListener('click', () => {
        st.hideUnavailable = !st.hideUnavailable;
        saveStoredProxyPrefs(st);
        renderGroupsGrid();
      });
    }

    const detailToggleBtn = $('vpn-btn-detail-toggle');
    if (detailToggleBtn) {
      detailToggleBtn.addEventListener('click', () => {
        st.proxyShowDetail = !st.proxyShowDetail;
        saveStoredProxyPrefs(st);
        renderGroupsGrid();
      });
    }

    document.querySelectorAll('#vpn-group-layout .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        st.groupLayout = normalizeGroupLayout(btn.dataset.vpnGroupLayout);
        saveStoredProxyPrefs(st);
        renderGroupsGrid();
      });
    });

    document.querySelectorAll('#vpn-proxy-cols .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        st.proxyCols = normalizeProxyCols(btn.dataset.vpnCols);
        saveStoredProxyPrefs(st);
        renderGroupsGrid();
      });
    });

    const expandAllBtn = $('vpn-btn-expand-all');
    if (expandAllBtn) {
      expandAllBtn.addEventListener('click', () => {
        const draft = drafts.get('local');
        const allGroups = filterGroupsForRouteMode(
          getCachedVisibleTemplateGroups(
            st.topology,
            activeTemplatePayload() || normalizeTemplatePreset(draft.template_preset),
            draft.group_selections || {},
            st.localStatus,
            buildLocalGroupResolutionOpts(draft),
          ),
          draft.route_mode,
        );
        const visible = filterVisibleGroups(allGroups, st.groupSearch);
        st.userTouchedExpandedGroups = true;
        const allOpen = visible.length > 0 && visible.every((g) => st.expandedGroups[g.name] === true);
        if (allOpen && proxiesEngine) {
          if (proxiesEngine.hasPendingWork()) st._lastGroupsRenderKey = '';
          proxiesEngine.cancelPendingWork();
        }
        for (const g of visible) st.expandedGroups[g.name] = !allOpen;
        renderGroupsGrid();
      });
    }

    const searchEl = $('vpn-group-search');
    if (searchEl) {
      searchEl.addEventListener('input', () => {
        st.groupSearch = searchEl.value || '';
        clearGroupSearchTimer();
        const epoch = currentAuthEpoch();
        st.groupSearchTimer = setTimeout(() => {
          st.groupSearchTimer = null;
          if (isSessionStillValid(epoch) && currentView() === 'vpn' && !document.hidden && st.tab === 'proxies') {
            renderGroupsGrid();
          }
        }, GROUP_SEARCH_DEBOUNCE_MS);
      });
    }

    const connSearchEl = $('vpn-conn-search');
    if (connSearchEl) {
      connSearchEl.addEventListener('input', () => {
        st.connSearch = connSearchEl.value || '';
        renderLiveConnections();
      });
    }

    document.querySelectorAll('#vpn-rules-subtabs .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchRulesSubTab(btn.dataset.vpnRulesSub));
    });

    const ruleAddToggleBtn = $('vpn-btn-rule-add-toggle');
    if (ruleAddToggleBtn) {
      ruleAddToggleBtn.addEventListener('click', () => {
        st.ruleAddOpen = !st.ruleAddOpen;
        renderRules();
        if (st.ruleAddOpen) {
          const inp = $('vpn-rule-input');
          if (inp && typeof inp.focus === 'function') inp.focus();
        }
      });
    }

    const ruleAddCancelBtn = $('vpn-rule-add-cancel');
    if (ruleAddCancelBtn) {
      ruleAddCancelBtn.addEventListener('click', () => {
        st.ruleAddOpen = false;
        renderRules();
      });
    }

    const providersUpdateAllBtn = $('vpn-btn-providers-update-all');
    if (providersUpdateAllBtn) {
      providersUpdateAllBtn.addEventListener('click', () => void refreshAllRuleProviders());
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

    // Admin Nodes Master-Detail Toolbar + Slide-Over Drawer wiring
    const adminNodesSearchEl = $('vpn-admin-nodes-search');
    if (adminNodesSearchEl) {
      adminNodesSearchEl.addEventListener('input', () => {
        st.adminNodesSearch = adminNodesSearchEl.value || '';
        renderAdminNodes();
      });
    }

    document.querySelectorAll('#vpn-admin-nodes-role-filter .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const nextRole = btn.dataset.vpnAdminRole || 'all';
        st.adminNodesRoleFilter = ['all', 'entry', 'exit', 'both', 'none'].includes(nextRole) ? nextRole : 'all';
        renderAdminNodes();
      });
    });

    document.querySelectorAll('#vpn-admin-nodes-view-toggle .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const nextView = btn.dataset.vpnAdminNodesView === 'list' ? 'list' : 'cards';
        st.adminNodesView = nextView;
        saveStoredAdminNodesView(nextView);
        renderAdminNodes();
      });
    });

    const drawerBackdrop = $('vpn-admin-node-drawer');
    if (drawerBackdrop) {
      drawerBackdrop.addEventListener('click', (e) => {
        if (e && e.target === drawerBackdrop) {
          closeAdminNodeDrawer(false);
        }
      });
    }
    const drawerCloseBtn = $('vpn-admin-drawer-close');
    if (drawerCloseBtn) drawerCloseBtn.addEventListener('click', () => closeAdminNodeDrawer(false));
    const drawerCancelBtn = $('vpn-admin-drawer-cancel');
    if (drawerCancelBtn) drawerCancelBtn.addEventListener('click', () => closeAdminNodeDrawer(false));
    const drawerSaveBtn = $('vpn-admin-drawer-save');
    if (drawerSaveBtn) {
      drawerSaveBtn.addEventListener('click', () => {
        if (st.adminDrawerNodeId) void saveAdminNode(st.adminDrawerNodeId);
      });
    }
    const drawerResetBtn = $('vpn-admin-drawer-reset');
    if (drawerResetBtn) {
      drawerResetBtn.addEventListener('click', () => {
        if (st.adminDrawerNodeId) resetAdminNodeDraft(st.adminDrawerNodeId);
      });
    }
    const drawerKeepBtn = $('vpn-admin-drawer-keep');
    if (drawerKeepBtn) {
      drawerKeepBtn.addEventListener('click', () => {
        st.adminDrawerConfirmDiscard = false;
        st.adminDrawerPendingSwitchId = null;
        const bar = $('vpn-admin-drawer-discard-bar');
        if (bar) bar.hidden = true;
      });
    }
    const drawerDiscardBtn = $('vpn-admin-drawer-discard');
    if (drawerDiscardBtn) {
      drawerDiscardBtn.addEventListener('click', () => discardAdminDrawerChangesAndProceed());
    }

    document.addEventListener('keydown', (e) => {
      if (!e || e.key !== 'Escape' || currentView() !== 'vpn') return;
      if (st.tab === 'profiles' && profilesCtrl && profilesCtrl.isEditorOpen()) {
        if (typeof e.preventDefault === 'function') e.preventDefault();
        profilesCtrl.closeEditor();
        return;
      }
      if (st.tab === 'connections' && connectionsCtrl && connectionsCtrl.isDetailOpen()) {
        if (typeof e.preventDefault === 'function') e.preventDefault();
        connectionsCtrl.closeDetail();
        return;
      }
      if (st.tab !== 'admin') return;
      if (st.adminDrawerNodeId && st.adminSubTab === 'nodes') {
        if (typeof e.preventDefault === 'function') e.preventDefault();
        closeAdminNodeDrawer(false);
      } else if (st.adminGrantDrawerUserId && st.adminSubTab === 'grants') {
        if (typeof e.preventDefault === 'function') e.preventDefault();
        closeAdminGrantDrawer();
      }
    });

    // Account Grants Master-Detail Toolbar + Slide-Over Drawer wiring
    const grantsSearchEl = $('vpn-admin-grants-search');
    if (grantsSearchEl) {
      grantsSearchEl.addEventListener('input', () => {
        st.adminGrantsSearch = grantsSearchEl.value || '';
        renderAdminGrants();
      });
    }
    document.querySelectorAll('#vpn-admin-grants-filter .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const nextFilter = btn.dataset.vpnGrantsFilter || 'all';
        st.adminGrantsFilter = ['all', 'configured', 'unconfigured'].includes(nextFilter) ? nextFilter : 'all';
        renderAdminGrants();
      });
    });
    const grantDrawerBackdrop = $('vpn-grant-drawer');
    if (grantDrawerBackdrop) {
      grantDrawerBackdrop.addEventListener('click', (e) => {
        if (e && e.target === grantDrawerBackdrop) {
          closeAdminGrantDrawer();
        }
      });
    }
    const grantDrawerCloseBtn = $('vpn-grant-drawer-close');
    if (grantDrawerCloseBtn) grantDrawerCloseBtn.addEventListener('click', () => closeAdminGrantDrawer());
    const grantDrawerCancelBtn = $('vpn-grant-drawer-cancel');
    if (grantDrawerCancelBtn) grantDrawerCancelBtn.addEventListener('click', () => closeAdminGrantDrawer());
    const grantDrawerSaveBtn = $('vpn-grant-drawer-save');
    if (grantDrawerSaveBtn) {
      grantDrawerSaveBtn.addEventListener('click', () => {
        if (st.adminGrantDrawerUserId) void saveAdminGrant(st.adminGrantDrawerUserId);
      });
    }
    const grantDrawerResetBtn = $('vpn-grant-drawer-reset-traffic');
    if (grantDrawerResetBtn) {
      grantDrawerResetBtn.addEventListener('click', () => {
        if (st.adminGrantDrawerUserId) void resetAdminGrantTraffic(st.adminGrantDrawerUserId);
      });
    }

    const transitExitEl = $('vpn-transit-exit');
    if (transitExitEl) {
      transitExitEl.addEventListener('change', () => {
        st.transitFormDraft.target_exit_node_id = transitExitEl.value || '';
        st.transitFormDraft.editRev = (st.transitFormDraft.editRev || 0) + 1;
        syncVpnDraftLease();
      });
    }
    const transitUserEl = $('vpn-transit-user');
    if (transitUserEl) {
      transitUserEl.addEventListener('change', () => {
        st.transitFormDraft.target_user_id = transitUserEl.value || '';
        st.transitFormDraft.editRev = (st.transitFormDraft.editRev || 0) + 1;
        syncVpnDraftLease();
      });
    }
    const transitModeEl = $('vpn-transit-mode');
    if (transitModeEl) {
      transitModeEl.addEventListener('change', () => {
        st.transitFormDraft.mode = transitModeEl.value || 'auto';
        st.transitFormDraft.editRev = (st.transitFormDraft.editRev || 0) + 1;
        syncVpnDraftLease();
        syncTransitModeControls();
      });
    }
    document.querySelectorAll('#vpn-transit-mode-seg .vpn-seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const nextMode = btn.dataset.vpnTransitMode || 'auto';
        st.transitFormDraft.mode = ['auto', 'pin_chain', 'direct_only'].includes(nextMode) ? nextMode : 'auto';
        st.transitFormDraft.editRev = (st.transitFormDraft.editRev || 0) + 1;
        syncVpnDraftLease();
        syncTransitModeControls();
      });
    });
    const transitEntriesClearBtn = $('vpn-transit-entries-clear');
    if (transitEntriesClearBtn) {
      transitEntriesClearBtn.addEventListener('click', () => {
        if (
          transitEntriesClearBtn.disabled ||
          (st.transitFormDraft && st.transitFormDraft.mode === 'direct_only') ||
          !st.transitFormDraft.pinned_entry_node_ids.length
        ) {
          return;
        }
        st.transitFormDraft.pinned_entry_node_ids = [];
        st.transitFormDraft.editRev = (st.transitFormDraft.editRev || 0) + 1;
        syncVpnDraftLease();
        renderAdminTransit();
      });
    }
    const transitProtosClearBtn = $('vpn-transit-protos-clear');
    if (transitProtosClearBtn) {
      transitProtosClearBtn.addEventListener('click', () => {
        if (!st.transitFormDraft.protocol_order.length) return;
        st.transitFormDraft.protocol_order = [];
        st.transitFormDraft.editRev = (st.transitFormDraft.editRev || 0) + 1;
        syncVpnDraftLease();
        renderAdminTransit();
      });
    }
    const transitNoUdpEl = $('vpn-transit-no-udp');
    if (transitNoUdpEl) {
      transitNoUdpEl.addEventListener('click', () => {
        st.transitFormDraft.forbid_direct_udp = !st.transitFormDraft.forbid_direct_udp;
        st.transitFormDraft.editRev = (st.transitFormDraft.editRev || 0) + 1;
        syncVpnDraftLease();
        syncTransitNoUdpSwitch();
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
        if (st.tab === 'profiles' && profilesCtrl) void profilesCtrl.loadList({ silent: false });
        if (st.tab === 'connections' && connectionsCtrl) connectionsCtrl.startPolling();
        if (st.tab === 'logs' && logsCtrl) logsCtrl.startPolling();
      } else {
        st.pollSeq += 1;
        st.ruleEvalSeq += 1;
        st.lastTrafficSample = null;
        cancelInFlightProbes(false);
        clearPollTimer();
        clearRuleEvalTimer();
        clearGroupSearchTimer();
        clearCopyFeedbackTimer();
        clearLocateHighlightTimer();
        clearSubCopyTimer();
        if (proxiesEngine) {
          if (proxiesEngine.hasPendingWork()) st._lastGroupsRenderKey = '';
          proxiesEngine.cancelPendingWork();
        }
        if (connectionsCtrl) connectionsCtrl.stopPolling();
        if (logsCtrl) logsCtrl.stopPolling();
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
        st.lastTrafficSample = null;
        clearPollTimer();
        clearRuleEvalTimer();
        clearGroupSearchTimer();
        clearCopyFeedbackTimer();
        clearLocateHighlightTimer();
        clearSubCopyTimer();
        if (proxiesEngine) {
          if (proxiesEngine.hasPendingWork()) st._lastGroupsRenderKey = '';
          proxiesEngine.cancelPendingWork();
        }
        if (connectionsCtrl) connectionsCtrl.stopPolling();
        if (logsCtrl) logsCtrl.stopPolling();
      } else if (currentView() === 'vpn' && syncAccessGate(false)) {
        renderActiveTab(false);
        void refreshLive(false);
        if (st.tab === 'connections' && connectionsCtrl) connectionsCtrl.startPolling();
        if (st.tab === 'logs' && logsCtrl) logsCtrl.startPolling();
      }
    });

    document.addEventListener('meshharbor:lang', () => {
      clearCopyFeedbackTimer();
      clearSubCopyTimer();
      st._lastGroupsRenderKey = '';
      if (currentView() === 'vpn') renderActiveTab(true);
    });

    root.MeshHarborVpn = {
      getState: () => st,
      getDraft: (key) => drafts.get(key || 'local'),
      api: vpnApi,
      proxiesEngine,
      profilesCtrl,
      connectionsCtrl,
      logsCtrl,
      switchTab,
      switchAdminSubTab,
      switchRulesSubTab,
      refreshRuleProvider,
      refreshAllRuleProviders,
      openAdminNodeDrawer,
      closeAdminNodeDrawer,
      resetAdminNodeDraft,
      openAdminGrantDrawer,
      closeAdminGrantDrawer,
      refreshLive,
      saveLocalSettings,
      applyRouteModeFast,
      restartVpnCore,
      flushVpnFakeIp,
      syncServerTemplates,
      onTemplatePresetSelected,
      copyProxyEnv,
      runRuleTestEval,
      closeVpnConnections,
      syncVpnCore,
      updateVpnGeoData,
      runProbe,
      runSingleNodeProbe,
      runSiteTest,
      runAllSiteTests,
      addCustomSiteTest,
      removeCustomSiteTest,
      selectSubscriptionProfile,
      addCustomSubscriptionProfile,
      toggleCustomSubscriptionProfile,
      refreshSubscriptionProfile,
      removeCustomSubscriptionProfile,
      copySubscriptionUrl,
      fetchIpInfo,
      saveAdminNode,
      calibrateAdminNodeQuota,
      saveTransitPolicy,
      deleteTransitPolicy,
      saveAdminGrant,
      saveDeviceExitScope,
      renderActiveTab,
      hasDirtyDrafts: hasDirtyVpnDrafts,
      hasActiveTimer: () =>
        st.timer !== null ||
        st.ruleEvalTimer !== null ||
        st.groupSearchTimer !== null ||
        st.copyFeedbackTimer !== null ||
        st.locateHighlightTimer !== null ||
        st.subCopyTimer !== null ||
        st.probeTimers.size > 0 ||
        Boolean(connectionsCtrl && connectionsCtrl.hasActiveTimer()) ||
        Boolean(logsCtrl && logsCtrl.hasActiveTimer()) ||
        Boolean(proxiesEngine && proxiesEngine.hasPendingWork()),
    };
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', wire);
  } else {
    wire();
  }
})(typeof window !== 'undefined' ? window : globalThis);
