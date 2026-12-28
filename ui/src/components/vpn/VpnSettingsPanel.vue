<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="vsp-shell" data-testid="mcw-panel-settings">
    <div class="vsp-top">
      <div>
        <h3 class="text-subtitle-1 font-weight-semibold mb-0">
          {{ isZh ? 'VPN 网络与内核设置' : 'VPN Network & Routing Settings' }}
        </h3>
        <div class="text-caption text-medium-emphasis">
          {{ isZh ? '配置本机代理监听端口、TUN 虚拟网卡、DNS 与分流策略，保存后即时生效。' : 'Configure local proxy port, TUN stack, DNS, and routing policies on this device.' }}
        </div>
      </div>
      <div class="d-flex align-center ga-2">
        <v-chip v-if="isDirty" size="x-small" color="warning" variant="tonal">
          {{ isZh ? '有未保存更改' : 'Unsaved changes' }}
        </v-chip>
        <v-btn
          size="small"
          variant="outlined"
          :disabled="!isDirty || saving"
          @click="resetDraft"
        >
          {{ isZh ? '还原' : 'Reset' }}
        </v-btn>
        <v-btn
          size="small"
          color="primary"
          variant="flat"
          prepend-icon="mdi-content-save-outline"
          :loading="saving"
          :disabled="!isDirty"
          data-testid="mcw-settings-save-btn"
          @click="saveSettings"
        >
          {{ isZh ? '保存并应用' : 'Save & Apply' }}
        </v-btn>
      </div>
    </div>

    <!-- Group 1: Proxy Entry & System Proxy -->
    <section class="vsp-group-block">
      <div class="vsp-group-label">{{ isZh ? '本地代理与系统代理' : 'Local Proxy & System Proxy' }}</div>
      <div class="vsp-group">
        <div class="vsp-row">
          <div class="vsp-copy">
            <div class="vsp-title">{{ isZh ? '混合监听端口 (HTTP / SOCKS5)' : 'Mixed Listen Port (HTTP / SOCKS5)' }}</div>
            <div class="vsp-desc">{{ isZh ? '本机代理监听端口，默认 7890。' : 'Local mixed HTTP/SOCKS5 proxy port (default 7890).' }}</div>
          </div>
          <v-text-field
            v-model.number="draft.listen_port"
            type="number"
            min="1024"
            max="65535"
            density="compact"
            variant="outlined"
            hide-details
            class="vsp-control-sm mh-mono"
            data-testid="mcw-setting-listen-port"
          />
        </div>

        <div class="vsp-row">
          <div class="vsp-copy">
            <div class="vsp-title">{{ isZh ? '允许局域网设备连接 (Allow LAN)' : 'Allow LAN Connections' }}</div>
            <div class="vsp-desc">{{ isZh ? '允许同一局域网内的手机或其他设备通过本机端口代理上网。' : 'Accept proxy connections from other devices on your local network.' }}</div>
          </div>
          <v-switch v-model="draft.allow_lan" color="primary" density="compact" hide-details data-testid="mcw-setting-allow-lan" />
        </div>

        <div class="vsp-row">
          <div class="vsp-copy">
            <div class="vsp-title">{{ isZh ? '系统代理守护 (System Proxy Guard)' : 'System Proxy Guard' }}</div>
            <div class="vsp-desc">{{ isZh ? '定期校验系统代理设置，防止被第三方软件静默覆盖。' : 'Periodically restore OS system proxy if overwritten by another app.' }}</div>
          </div>
          <div class="d-flex align-center ga-2">
            <v-text-field
              v-if="draft.system_proxy_guard"
              v-model.number="draft.system_proxy_guard_interval_secs"
              type="number"
              min="5"
              max="300"
              density="compact"
              variant="outlined"
              hide-details
              suffix="s"
              style="width: 96px"
              class="mh-mono"
            />
            <v-switch v-model="draft.system_proxy_guard" color="primary" density="compact" hide-details />
          </div>
        </div>

        <div class="vsp-row vsp-row--stack">
          <div class="vsp-copy">
            <div class="vsp-title">{{ isZh ? '系统代理绕过列表 (Bypass)' : 'System Proxy Bypass List' }}</div>
            <div class="vsp-desc">{{ isZh ? '逗号或分号分隔的直连域名/网段（如 localhost, 127.0.0.1, 10.0.0.0/8, *.local）。' : 'Comma-separated hosts or CIDRs that bypass the OS system proxy.' }}</div>
          </div>
          <v-textarea
            v-model="draft.system_proxy_bypass_text"
            rows="2"
            density="compact"
            variant="outlined"
            hide-details
            class="mh-mono mt-2"
          />
        </div>
      </div>
    </section>

    <!-- Group 2: TUN Virtual Interface -->
    <section class="vsp-group-block">
      <div class="vsp-group-label">{{ isZh ? 'TUN 虚拟网卡' : 'TUN Virtual Interface' }}</div>
      <div class="vsp-group">
        <div class="vsp-row">
          <div class="vsp-copy">
            <div class="vsp-title">{{ isZh ? 'TUN 协议栈 (Stack)' : 'TUN Network Stack' }}</div>
            <div class="vsp-desc">{{ isZh ? '推荐 mixed（TCP 走系统栈、UDP 走用户态，兼顾吞吐与兼容）。' : 'Recommended: mixed (system TCP + gVisor UDP for optimal throughput).' }}</div>
          </div>
          <v-select
            v-model="draft.tun_stack"
            :items="['mixed', 'system', 'gvisor']"
            density="compact"
            variant="outlined"
            hide-details
            class="vsp-control-md mh-mono"
            data-testid="mcw-setting-tun-stack"
          />
        </div>

        <div class="vsp-row">
          <div class="vsp-copy">
            <div class="vsp-title">{{ isZh ? '严格路由 (Strict Route)' : 'Strict Route' }}</div>
            <div class="vsp-desc">{{ isZh ? '接管全部默认路由，防止应用绕过 TUN 泄漏流量。' : 'Prevent applications from bypassing the TUN interface.' }}</div>
          </div>
          <v-switch v-model="draft.tun_strict_route" color="primary" density="compact" hide-details />
        </div>

        <div class="vsp-row">
          <div class="vsp-copy">
            <div class="vsp-title">TUN MTU</div>
            <div class="vsp-desc">{{ isZh ? '默认 1500，在 PPPoE 或高丢包链路上可调低至 1400。' : 'Default 1500; lower to 1400 on PPPoE or constrained links.' }}</div>
          </div>
          <v-text-field
            v-model.number="draft.tun_mtu"
            type="number"
            min="1280"
            max="9000"
            density="compact"
            variant="outlined"
            hide-details
            class="vsp-control-sm mh-mono"
          />
        </div>
      </div>
    </section>

    <!-- Group 3: Routing & Protection -->
    <section class="vsp-group-block">
      <div class="vsp-group-label">{{ isZh ? '路由模板与连接优化' : 'Routing & Protection' }}</div>
      <div class="vsp-group">
        <div class="vsp-row">
          <div class="vsp-copy">
            <div class="vsp-title">{{ isZh ? '路由模板预设' : 'Routing Template Preset' }}</div>
            <div class="vsp-desc">{{ isZh ? '控制默认策略组结构与分流规则集（如完整分流 xboard、精简 single 或无模板）。' : 'Select policy group structure and rule set preset.' }}</div>
          </div>
          <v-select
            v-model="draft.template_preset"
            :items="templateItems"
            item-title="title"
            item-value="value"
            density="compact"
            variant="outlined"
            hide-details
            class="vsp-control-md"
            data-testid="mcw-setting-template-preset"
          />
        </div>

        <div class="vsp-row">
          <div class="vsp-copy">
            <div class="vsp-title">{{ isZh ? '国内直连分流 (CN Bypass)' : 'Direct Domestic Bypass (CN)' }}</div>
            <div class="vsp-desc">{{ isZh ? '中国大陆域名与 IP 段自动走直连，降低延迟并节省代理流量。' : 'Route mainland CN domains and IPs directly without proxy.' }}</div>
          </div>
          <v-switch v-model="draft.cn_bypass" color="primary" density="compact" hide-details />
        </div>

        <div class="vsp-row">
          <div class="vsp-copy">
            <div class="vsp-title">{{ isZh ? '广告与跟踪拦截 (AdBlock)' : 'Ad & Tracker Blocking' }}</div>
            <div class="vsp-desc">{{ isZh ? '启用内置广告过滤规则集，拦截常见广告与统计域名。' : 'Block known advertising and tracking domains.' }}</div>
          </div>
          <v-switch v-model="draft.adblock_enabled" color="primary" density="compact" hide-details />
        </div>

        <div class="vsp-row">
          <div class="vsp-copy">
            <div class="vsp-title">{{ isZh ? 'IPv6 策略' : 'IPv6 Policy' }}</div>
            <div class="vsp-desc">{{ isZh ? '推荐优先 IPv4，避免无 IPv6 出口时连接超时。' : 'Prefer IPv4 to avoid stalls on IPv4-only exits.' }}</div>
          </div>
          <v-select
            v-model="draft.ipv6_policy"
            :items="ipv6Items"
            item-title="title"
            item-value="value"
            density="compact"
            variant="outlined"
            hide-details
            class="vsp-control-md"
          />
        </div>

        <div class="vsp-row">
          <div class="vsp-copy">
            <div class="vsp-title">{{ isZh ? '统一延迟测速 (Unified Delay)' : 'Unified Delay' }}</div>
            <div class="vsp-desc">{{ isZh ? '消除握手差异，使不同协议节点的测速结果更具可比性。' : 'Normalize handshake overhead across proxy protocols during latency probes.' }}</div>
          </div>
          <v-switch v-model="draft.unified_delay" color="primary" density="compact" hide-details />
        </div>

        <div class="vsp-row">
          <div class="vsp-copy">
            <div class="vsp-title">{{ isZh ? 'TCP 并发连接 (TCP Concurrent)' : 'TCP Concurrent Dial' }}</div>
            <div class="vsp-desc">{{ isZh ? '并发尝试全部解析 IP，优先采用最快建连路径。' : 'Race all resolved IPs and use the fastest TCP connection.' }}</div>
          </div>
          <v-switch v-model="draft.tcp_concurrent" color="primary" density="compact" hide-details />
        </div>
      </div>
    </section>

    <!-- Group 4: DNS -->
    <section class="vsp-group-block">
      <div class="vsp-group-label">{{ isZh ? 'DNS 解析设置' : 'DNS Settings' }}</div>
      <div class="vsp-group">
        <div class="vsp-row">
          <div class="vsp-copy">
            <div class="vsp-title">{{ isZh ? 'DNS 增强模式' : 'DNS Enhanced Mode' }}</div>
            <div class="vsp-desc">{{ isZh ? 'Fake-IP 响应最快且彻底防 DNS 泄漏；Redir-Host 返回真实 IP。' : 'Fake-IP minimizes DNS latency and leaks; Redir-Host returns real IPs.' }}</div>
          </div>
          <v-select
            v-model="draft.dns_enhanced_mode"
            :items="['fake-ip', 'redir-host']"
            density="compact"
            variant="outlined"
            hide-details
            class="vsp-control-md mh-mono"
          />
        </div>

        <div class="vsp-row vsp-row--stack">
          <div class="vsp-copy">
            <div class="vsp-title">{{ isZh ? 'Fake-IP 过滤域名 (跳过 Fake-IP)' : 'Fake-IP Filter Domains' }}</div>
            <div class="vsp-desc">{{ isZh ? '每行或逗号分隔，匹配的域名返回真实 IP（适用于 STUN、NTP、局域网服务）。' : 'Domains returning real IPs instead of Fake-IPs (STUN, NTP, LAN hosts).' }}</div>
          </div>
          <v-textarea
            v-model="draft.dns_fake_ip_filter_text"
            rows="2"
            density="compact"
            variant="outlined"
            hide-details
            class="mh-mono mt-2"
            placeholder="*.lan, stun.*.*"
          />
        </div>
      </div>
    </section>

    <!-- Group 5: Runtime Behavior -->
    <section class="vsp-group-block">
      <div class="vsp-group-label">{{ isZh ? '运行行为与诊断' : 'Runtime & Diagnostics' }}</div>
      <div class="vsp-group">
        <div class="vsp-row">
          <div class="vsp-copy">
            <div class="vsp-title">{{ isZh ? '日志级别' : 'Log Level' }}</div>
            <div class="vsp-desc">{{ isZh ? '日常建议 warning 或 info；排障时可临时切为 debug。' : 'Use warning/info daily; switch to debug when troubleshooting.' }}</div>
          </div>
          <v-select
            v-model="draft.log_level"
            :items="['debug', 'info', 'warning', 'error', 'silent']"
            density="compact"
            variant="outlined"
            hide-details
            class="vsp-control-md mh-mono"
          />
        </div>

        <div class="vsp-row">
          <div class="vsp-copy">
            <div class="vsp-title">{{ isZh ? '关闭代理开关时保持核心待命' : 'Keep Core Standby' }}</div>
            <div class="vsp-desc">{{ isZh ? '关闭系统代理/TUN 时仍保留本地端口待命，再次开启毫秒级生效。' : 'Keep local proxy engine warm on standby for instant re-enable.' }}</div>
          </div>
          <v-switch v-model="draft.keep_core_running" color="primary" density="compact" hide-details />
        </div>
      </div>
    </section>
  </div>
</template>

<script setup lang="ts">
import { computed, reactive, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { LocalVpnApplyPatch, LocalVpnSnapshot, LocalVpnTemplateItem } from '@/platform'

const props = withDefaults(
  defineProps<{
    snapshot: LocalVpnSnapshot
    templates: LocalVpnTemplateItem[]
    saving?: boolean
  }>(),
  {
    saving: false,
  },
)

const emit = defineEmits<{
  (e: 'apply', patch: LocalVpnApplyPatch): void
}>()

const { locale } = useI18n()
const isZh = computed(() => String(locale.value).startsWith('zh'))

const draft = reactive({
  listen_port: 7890,
  allow_lan: false,
  system_proxy_guard: false,
  system_proxy_guard_interval_secs: 30,
  system_proxy_bypass_text: '',
  tun_stack: 'mixed',
  tun_strict_route: true,
  tun_mtu: 1500,
  template_preset: 'xboard',
  cn_bypass: true,
  adblock_enabled: false,
  ipv6_policy: 'prefer_ipv4',
  unified_delay: true,
  tcp_concurrent: true,
  dns_enhanced_mode: 'fake-ip',
  dns_fake_ip_filter_text: '',
  log_level: 'warning',
  keep_core_running: false,
})

function normalizeIpv6Policy(raw?: string | null): 'prefer_ipv4' | 'dual_stack' | 'disable' {
  const s = String(raw ?? '').trim().toLowerCase()
  if (s === 'disable' || s === 'disabled' || s === 'off') return 'disable'
  if (s === 'dual_stack' || s === 'prefer_ipv6' || s === 'dual') return 'dual_stack'
  return 'prefer_ipv4'
}

function buildBaseline(s: LocalVpnSnapshot) {
  return {
    listen_port: s.mixed_port ?? 7890,
    allow_lan: Boolean(s.allow_lan),
    system_proxy_guard: Boolean(s.system_proxy_guard),
    system_proxy_guard_interval_secs: s.system_proxy_guard_interval_secs ?? 30,
    system_proxy_bypass_text: (s.system_proxy_bypass ?? []).join(', '),
    tun_stack: s.tun_stack || 'mixed',
    tun_strict_route: s.tun_strict_route !== false,
    tun_mtu: s.tun_mtu ?? 1500,
    template_preset: s.template_preset || 'xboard',
    cn_bypass: s.cn_bypass !== false,
    adblock_enabled: Boolean(s.adblock_enabled),
    ipv6_policy: normalizeIpv6Policy(s.ipv6_policy),
    unified_delay: s.unified_delay !== false,
    tcp_concurrent: s.tcp_concurrent !== false,
    dns_enhanced_mode: s.dns_enhanced_mode || 'fake-ip',
    dns_fake_ip_filter_text: (s.dns_fake_ip_filter ?? []).join(', '),
    log_level: s.log_level || 'warning',
    keep_core_running: Boolean(s.keep_core_running),
  }
}

function resetDraft() {
  Object.assign(draft, buildBaseline(props.snapshot))
}

watch(
  () => props.snapshot,
  (s, prev) => {
    if (!prev || JSON.stringify(draft) === JSON.stringify(buildBaseline(prev))) {
      Object.assign(draft, buildBaseline(s))
    }
  },
  { immediate: true },
)

const isDirty = computed(() => JSON.stringify(draft) !== JSON.stringify(buildBaseline(props.snapshot)))

const templateItems = computed(() => {
  const seen = new Set<string>()
  const out: Array<{ title: string; value: string }> = []
  for (const t of props.templates) {
    if (!t.id || seen.has(t.id)) continue
    seen.add(t.id)
    out.push({ title: t.name || t.id, value: t.id })
  }
  const builtins = [
    { value: 'xboard', title: isZh.value ? '标准分流 (xboard)' : 'Standard (xboard)' },
    { value: 'single', title: isZh.value ? '单组极简 (single)' : 'Simple (single)' },
    { value: 'none', title: isZh.value ? '无模板 (保持订阅原样)' : 'None (Raw Subscription)' },
  ]
  for (const b of builtins) {
    if (!seen.has(b.value)) {
      seen.add(b.value)
      out.push(b)
    }
  }
  if (draft.template_preset && !seen.has(draft.template_preset)) {
    out.push({ title: draft.template_preset, value: draft.template_preset })
  }
  return out
})

const ipv6Items = computed(() => [
  { value: 'prefer_ipv4', title: isZh.value ? '优先 IPv4' : 'Prefer IPv4' },
  { value: 'dual_stack', title: isZh.value ? '双栈（IPv4 + IPv6）' : 'Dual Stack (IPv4 + IPv6)' },
  { value: 'disable', title: isZh.value ? '禁用 IPv6' : 'Disable IPv6' },
])

function splitList(raw: string): string[] {
  return raw
    .split(/[\n,;]+/)
    .map((x) => x.trim())
    .filter(Boolean)
}

function saveSettings() {
  const port = Math.min(65535, Math.max(1024, Math.trunc(Number(draft.listen_port) || 7890)))
  const mtu = Math.min(9000, Math.max(1280, Math.trunc(Number(draft.tun_mtu) || 1500)))
  const guardSecs = Math.min(300, Math.max(5, Math.trunc(Number(draft.system_proxy_guard_interval_secs) || 30)))
  emit('apply', {
    listen_port: port,
    allow_lan: draft.allow_lan,
    system_proxy_guard: draft.system_proxy_guard,
    system_proxy_guard_interval_secs: guardSecs,
    system_proxy_bypass: splitList(draft.system_proxy_bypass_text),
    tun_stack: draft.tun_stack,
    tun_strict_route: draft.tun_strict_route,
    tun_mtu: mtu,
    template_preset: draft.template_preset,
    cn_bypass: draft.cn_bypass,
    adblock_enabled: draft.adblock_enabled,
    ipv6_policy: normalizeIpv6Policy(draft.ipv6_policy),
    unified_delay: draft.unified_delay,
    tcp_concurrent: draft.tcp_concurrent,
    dns_enhanced_mode: draft.dns_enhanced_mode,
    dns_fake_ip_filter: splitList(draft.dns_fake_ip_filter_text),
    log_level: draft.log_level,
    keep_core_running: draft.keep_core_running,
  })
}
</script>

<style scoped>
.vsp-shell {
  width: 100%;
  display: flex;
  flex-direction: column;
  gap: 18px;
}
.vsp-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
}
.vsp-group-label {
  font-size: 0.78rem;
  font-weight: 600;
  letter-spacing: -0.005em;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  margin: 0 0 6px 6px;
}
.vsp-group {
  border-radius: 14px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
  overflow: hidden;
}
.vsp-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 13px 16px;
  border-bottom: 1px solid var(--mh-hairline-subtle);
}
.vsp-row:last-child {
  border-bottom: none;
}
.vsp-row--stack {
  flex-direction: column;
  align-items: stretch;
  gap: 4px;
}
.vsp-copy {
  min-width: 0;
  flex: 1;
}
.vsp-title {
  font-size: 0.875rem;
  font-weight: 500;
  color: rgb(var(--v-theme-on-surface));
}
.vsp-desc {
  font-size: 0.765rem;
  line-height: 1.4;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  margin-top: 2px;
}
.vsp-control-sm {
  flex: 0 0 140px;
  width: 140px;
  max-width: 140px;
}
.vsp-control-md {
  flex: 0 0 220px;
  width: 220px;
  max-width: 220px;
}
@media (max-width: 640px) {
  .vsp-row {
    flex-direction: column;
    align-items: stretch;
  }
  .vsp-control-sm,
  .vsp-control-md {
    flex: 1 1 auto;
    width: 100%;
    max-width: 100%;
  }
}
</style>
