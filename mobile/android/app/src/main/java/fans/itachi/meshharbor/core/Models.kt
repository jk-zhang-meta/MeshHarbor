package fans.itachi.meshharbor.core

import org.json.JSONArray
import org.json.JSONObject

enum class RouteMode(val wire: String) {
    RULE("rule"),
    GLOBAL("global"),
    DIRECT("direct");

    companion object {
        fun fromWire(value: String?): RouteMode = when (value?.lowercase()) {
            "global" -> GLOBAL
            "direct" -> DIRECT
            else -> RULE
        }
    }
}

enum class Ipv6Policy(val wire: String) {
    BLOCK_ON_V4_ONLY("block_on_v4_only"),
    ALLOW_DIRECT("allow_direct"),
    PROXY("proxy");

    companion object {
        fun fromWire(value: String?): Ipv6Policy = when (value?.lowercase()) {
            "allow_direct" -> ALLOW_DIRECT
            "proxy" -> PROXY
            else -> BLOCK_ON_V4_ONLY
        }
    }
}

enum class PerAppVpnMode(val wire: String) {
    ALL("all"),
    BYPASS_SELECTED("bypass_selected"),
    ONLY_SELECTED("only_selected");

    companion object {
        fun fromWire(value: String?): PerAppVpnMode = when (value?.lowercase()) {
            "bypass_selected" -> BYPASS_SELECTED
            "only_selected" -> ONLY_SELECTED
            else -> ALL
        }
    }
}

enum class AppLanguage(val wire: String) {
    ZH("zh"),
    EN("en");

    companion object {
        fun fromWire(value: String?): AppLanguage = when (value?.lowercase()) {
            "en" -> EN
            else -> ZH
        }
    }
}

enum class ThemeMode(val wire: String) {
    SYSTEM("system"),
    LIGHT("light"),
    DARK("dark");

    companion object {
        fun fromWire(value: String?): ThemeMode = when (value?.lowercase()) {
            "light" -> LIGHT
            "dark" -> DARK
            else -> SYSTEM
        }
    }
}

enum class TemplatePreset(val wire: String) {
    FULL("full"),
    ESSENTIAL("essential"),
    MINIMAL("minimal");

    companion object {
        fun fromWire(value: String?): TemplatePreset = when (value?.lowercase()) {
            "essential" -> ESSENTIAL
            "minimal" -> MINIMAL
            else -> FULL
        }
    }
}

enum class GatewayMode(val wire: String) {
    OFF("off"),
    PROXY("proxy"),
    TUN("tun"),
    ROUTER_MIX("router_mix");

    companion object {
        fun fromWire(value: String?): GatewayMode = when (value?.lowercase()) {
            "proxy" -> PROXY
            "tun" -> TUN
            "router_mix" -> ROUTER_MIX
            else -> OFF
        }
    }
}

enum class GatewayApplyState(val wire: String) {
    PENDING("pending"),
    APPLIED("applied"),
    FAILED("failed");

    companion object {
        fun fromWire(value: String?): GatewayApplyState = when (value?.lowercase()) {
            "applied" -> APPLIED
            "failed" -> FAILED
            else -> PENDING
        }
    }
}

val FEATURED_NATIVE_TEMPLATE_GROUPS: List<String> = listOf(
    "🚀 节点选择",
    "Anthropic · Claude",
    "OpenAI · ChatGPT",
    "Google · Gemini",
    "🐱 GitHub",
    "📺 YouTube",
    "🎮 Steam",
    "🧭 国内优先",
    "🛡 广告拦截",
    "🐟 漏网之鱼",
)

fun formatVpnProtocolLabel(raw: String): String = when (raw.trim().lowercase()) {
    "vless-reality", "vless_reality" -> "REALITY"
    "hysteria2" -> "Hy2"
    "ss2022" -> "SS2022"
    "mhvf1" -> "MHVF"
    "wireguard" -> "WG"
    else -> raw.trim().uppercase()
}

fun formatVpnProtocolFullLabel(raw: String): String = when (raw.trim().lowercase()) {
    "vless-reality", "vless_reality" -> "VLESS-REALITY"
    "hysteria2" -> "Hysteria2"
    "ss2022" -> "SS2022"
    "mhvf1" -> "MHVF"
    "wireguard" -> "WireGuard"
    else -> raw.trim().uppercase()
}

private data class ParsedCandidateTag(
    val mode: String,
    val entryId: String?,
    val exitId: String,
    val protocol: String,
)

private fun parseRawCandidateTag(raw: String?): ParsedCandidateTag? {
    val trimmed = raw?.trim().orEmpty()
    if (trimmed.isEmpty()) return null
    val parts = trimmed.split(':')
    return when {
        parts.size == 4 && parts[0] == "direct" && parts[1].isNotEmpty() && parts[2].isNotEmpty() ->
            ParsedCandidateTag(mode = "direct", entryId = null, exitId = parts[1], protocol = parts[2])
        parts.size == 5 && parts[0] == "transit" && parts[1].isNotEmpty() && parts[2].isNotEmpty() && parts[3].isNotEmpty() ->
            ParsedCandidateTag(mode = "transit", entryId = parts[1], exitId = parts[2], protocol = parts[3])
        else -> null
    }
}

fun isRawSmartCandidateTag(raw: String?): Boolean = parseRawCandidateTag(raw) != null

/**
 * Follow nested policy group selections from [startGroup] (e.g. `🚀 节点选择` -> `Tokyo Japan` -> `📍 hyonix-tokyo-e2e`).
 */
fun resolveGroupSelectionLeaf(
    groups: List<ProxyGroup>,
    startGroup: String = "🚀 节点选择",
): String? {
    if (groups.isEmpty()) return null
    var current = startGroup
    var foundAny = false
    repeat(8) {
        val g = groups.firstOrNull { it.name == current } ?: return@repeat
        val next = g.activeNode?.takeIf { it.isNotBlank() }
            ?: g.nodes.firstOrNull()?.name?.takeIf { it.isNotBlank() }
            ?: return@repeat
        foundAny = true
        if (next == current) return@repeat
        current = next
    }
    return if (foundAny) current else null
}

/**
 * Resolve the currently active [SelectedPathSummary] consistent with the user's selected
 * exit node (so switching exits immediately updates the Active Smart Path pill instead of
 * staying stuck on `selectedPaths.firstOrNull()`).
 */
fun resolveActiveSmartPath(
    statusPath: SelectedPathSummary?,
    cachedActivePath: SelectedPathSummary?,
    selectedPaths: List<SelectedPathSummary>,
    topology: VpnSmartTopology?,
    nativeGroups: List<ProxyGroup>,
    statusActiveRaw: String? = null,
): SelectedPathSummary? {
    val leaf = resolveGroupSelectionLeaf(nativeGroups, "🚀 节点选择")
        ?: topology?.profile?.groupSelections?.get("🚀 节点选择")
    if (topology != null && !leaf.isNullOrBlank()) {
        val cleanLeaf = leaf.removePrefix("📍 ").trim()
        val matchedExit = topology.exits.firstOrNull {
            it.displayName == leaf || it.name.equals(cleanLeaf, ignoreCase = true) || it.nodeId.equals(cleanLeaf, ignoreCase = true)
        }
        if (matchedExit != null) {
            selectedPaths.firstOrNull { it.exitId == matchedExit.nodeId }?.let { return it }
            if (statusPath?.exitId == matchedExit.nodeId) return statusPath
            if (cachedActivePath?.exitId == matchedExit.nodeId) return cachedActivePath
        }
    }
    val parsedTag = parseRawCandidateTag(statusActiveRaw)
    if (parsedTag != null) {
        selectedPaths.firstOrNull { it.exitId == parsedTag.exitId }?.let { return it }
    }
    return statusPath ?: cachedActivePath ?: selectedPaths.firstOrNull()
}

/**
 * Resolve a user-friendly active exit / outbound display string for the Overview card.
 * Guarantees raw internal candidate tags like `direct:6b1fec19ba0c57afd2041e09:vless-reality:18445`
 * are NEVER rendered in the UI.
 */
fun formatFriendlyOutboundDisplay(
    rawOutbound: String?,
    statusActiveExit: String?,
    fallbackGroup: String,
    topology: VpnSmartTopology?,
    nativeGroups: List<ProxyGroup>,
    selectedPaths: List<SelectedPathSummary>,
    activePath: SelectedPathSummary?,
): String {
    val hasNativeTopology = topology != null && topology.exits.isNotEmpty()

    fun formatExit(exit: VpnTopologyExitNode, path: SelectedPathSummary?, parsedProto: String? = null): String {
        val regionCode = exit.region.trim().uppercase()
        val base = if (regionCode.isNotEmpty()) "${exit.name} ($regionCode)" else exit.name
        val proto = path?.protocol?.takeIf { it.isNotBlank() } ?: parsedProto
        return if (!proto.isNullOrBlank()) {
            "$base · ${formatVpnProtocolFullLabel(proto)}"
        } else {
            base
        }
    }

    fun matchExit(candidate: String?): VpnTopologyExitNode? {
        if (candidate.isNullOrBlank() || topology == null) return null
        val parsed = parseRawCandidateTag(candidate)
        if (parsed != null) {
            return topology.exits.firstOrNull { it.nodeId.equals(parsed.exitId, ignoreCase = true) }
        }
        val cleaned = candidate.removePrefix("📍 ").trim()
        return topology.exits.firstOrNull {
            it.displayName == candidate ||
                it.name.equals(cleaned, ignoreCase = true) ||
                it.nodeId.equals(cleaned, ignoreCase = true) ||
                it.agentId?.equals(cleaned, ignoreCase = true) == true
        }
    }

    // 1. In zero-subscription native mode, follow the active `🚀 节点选择` selection first.
    if (hasNativeTopology && topology != null) {
        val leaf = resolveGroupSelectionLeaf(nativeGroups, "🚀 节点选择")
            ?: topology.profile.groupSelections["🚀 节点选择"]
        val exitFromLeaf = matchExit(leaf)
        if (exitFromLeaf != null) {
            val path = selectedPaths.firstOrNull { it.exitId == exitFromLeaf.nodeId }
                ?: activePath?.takeIf { it.exitId == exitFromLeaf.nodeId }
            return formatExit(exitFromLeaf, path)
        }
        if (activePath != null) {
            topology.exits.firstOrNull { it.nodeId == activePath.exitId }?.let { exit ->
                return formatExit(exit, activePath)
            }
        }
    }

    // 2. Scrub raw candidate tags from either `rawOutbound` or `statusActiveExit`.
    for (candidate in listOf(rawOutbound, statusActiveExit)) {
        if (candidate.isNullOrBlank()) continue
        val parsed = parseRawCandidateTag(candidate)
        if (parsed != null) {
            val exit = topology?.exits?.firstOrNull { it.nodeId.equals(parsed.exitId, ignoreCase = true) }
            return if (exit != null) {
                val path = selectedPaths.firstOrNull { it.exitId == exit.nodeId }
                formatExit(exit, path, parsed.protocol)
            } else {
                "${parsed.exitId.take(8)} · ${formatVpnProtocolFullLabel(parsed.protocol)}"
            }
        }
        val matched = matchExit(candidate)
        if (matched != null) {
            val path = selectedPaths.firstOrNull { it.exitId == matched.nodeId }
                ?: activePath?.takeIf { it.exitId == matched.nodeId }
            return formatExit(matched, path)
        }
        return candidate
    }

    return fallbackGroup
}

data class SelectedPathSummary(
    val exitId: String,
    val entryId: String? = null,
    val entryName: String? = null,
    val hopNames: List<String> = emptyList(),
    val chainName: String? = null,
    val protocol: String = "mhvf1",
    val rttMs: Int? = null,
    val mode: String = "direct",
) {
    val effectiveHopNames: List<String>
        get() {
            val cleaned = hopNames.map { it.trim() }.filter { it.isNotEmpty() }
            if (cleaned.isNotEmpty()) return cleaned
            val single = entryName?.trim().orEmpty()
            return if (single.isNotEmpty()) listOf(single) else emptyList()
        }

    fun formatHopLabel(isZh: Boolean): String {
        val hops = effectiveHopNames
        return when {
            hops.size > 1 -> {
                val chain = hops.joinToString(" → ")
                if (isZh) "经 $chain" else "via $chain"
            }
            hops.size == 1 -> if (isZh) "经 ${hops.first()}" else "via ${hops.first()}"
            !entryId.isNullOrBlank() -> if (isZh) "经 $entryId" else "via $entryId"
            mode.equals("relay", ignoreCase = true) ||
                mode.equals("pin_chain", ignoreCase = true) ||
                mode.equals("chain", ignoreCase = true) ->
                if (isZh) "中转" else "Relay"
            else -> if (isZh) "直连" else "Direct"
        }
    }

    fun formatPillLabel(exitName: String, isZh: Boolean): String {
        val cleanExit = exitName.removePrefix("📍 ").ifBlank { exitId }
        val hop = formatHopLabel(isZh)
        val proto = formatVpnProtocolLabel(protocol)
        val rtt = rttMs?.let { " · $it ms" } ?: ""
        return "📍 $cleanExit · $hop · $proto$rtt"
    }

    fun formatCompactHint(isZh: Boolean): String {
        val hop = formatHopLabel(isZh)
        val proto = formatVpnProtocolLabel(protocol)
        return "$hop · $proto"
    }

    companion object {
        fun fromJson(obj: JSONObject?): SelectedPathSummary? {
            if (obj == null) return null
            val exitId = obj.optNullableString("exit_id") ?: return null
            return SelectedPathSummary(
                exitId = exitId,
                entryId = obj.optNullableString("entry_id"),
                entryName = obj.optNullableString("entry_name"),
                hopNames = obj.optStringList("hop_names"),
                chainName = obj.optNullableString("chain_name"),
                protocol = obj.optString("protocol", "mhvf1"),
                rttMs = if (obj.has("rtt_ms") && !obj.isNull("rtt_ms")) obj.optInt("rtt_ms") else null,
                mode = obj.optString("mode", "direct"),
            )
        }
    }
}

data class VpnTopologyExitNode(
    val nodeId: String,
    val agentId: String? = null,
    val name: String,
    val overlayIp: String,
    val region: String = "",
    val regionLabel: String? = null,
    val online: Boolean = true,
    val supportsUdp: Boolean = true,
    val supportsIpv6: Boolean = false,
) {
    val displayName: String get() = "📍 $name"

    companion object {
        fun fromJson(obj: JSONObject): VpnTopologyExitNode = VpnTopologyExitNode(
            nodeId = obj.optString("node_id", ""),
            agentId = obj.optNullableString("agent_id"),
            name = obj.optString("name", "Exit"),
            overlayIp = obj.optString("overlay_ip", ""),
            region = obj.optString("region", ""),
            regionLabel = obj.optNullableString("region_label"),
            online = obj.optBoolean("online", true),
            supportsUdp = obj.optBoolean("supports_udp", true),
            supportsIpv6 = obj.optBoolean("supports_ipv6", false),
        )
    }
}

data class VpnRegionBucket(
    val region: String,
    val label: String,
    val exitNodeIds: List<String>,
    val onlineCount: Int,
) {
    companion object {
        fun fromJson(obj: JSONObject): VpnRegionBucket = VpnRegionBucket(
            region = obj.optString("region", "OTHER"),
            label = obj.optString("label", obj.optString("region", "OTHER")),
            exitNodeIds = obj.optStringList("exit_node_ids"),
            onlineCount = obj.optInt("online_count", 0),
        )
    }
}

data class VpnUserProfile(
    val routeMode: RouteMode = RouteMode.RULE,
    val templatePreset: TemplatePreset = TemplatePreset.FULL,
    val groupSelections: Map<String, String> = emptyMap(),
    val customRules: List<String> = emptyList(),
    val adblockEnabled: Boolean = false,
    val cnBypass: Boolean = true,
    val ipv6Policy: String = "prefer_ipv4",
    val revision: Long = 0L,
) {
    companion object {
        fun fromJson(obj: JSONObject?): VpnUserProfile {
            if (obj == null) return VpnUserProfile()
            val selObj = obj.optJSONObject("group_selections")
            val selections = linkedMapOf<String, String>()
            if (selObj != null) {
                val keys = selObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val v = selObj.optString(k, "")
                    if (v.isNotEmpty()) selections[k] = v
                }
            }
            return VpnUserProfile(
                routeMode = RouteMode.fromWire(obj.optString("route_mode", "rule")),
                templatePreset = TemplatePreset.fromWire(obj.optString("template_preset", "full")),
                groupSelections = selections,
                customRules = obj.optStringList("custom_rules"),
                adblockEnabled = obj.optBoolean("adblock_enabled", false),
                cnBypass = obj.optBoolean("cn_bypass", true),
                ipv6Policy = obj.optString("ipv6_policy", "prefer_ipv4"),
                revision = obj.optLong("revision", 0L),
            )
        }
    }
}

data class ManageableGatewaySummary(
    val agentId: String,
    val name: String,
    val online: Boolean,
    val enabled: Boolean,
    val gatewayMode: GatewayMode,
    val desiredRev: Long,
    val appliedRev: Long,
    val applyState: GatewayApplyState,
    val firewallBackend: String? = null,
    val gatewayModes: List<String> = emptyList(),
) {
    companion object {
        fun fromJson(obj: JSONObject): ManageableGatewaySummary = ManageableGatewaySummary(
            agentId = obj.optString("agent_id", ""),
            name = obj.optString("name", "Router"),
            online = obj.optBoolean("online", false),
            enabled = obj.optBoolean("enabled", false),
            gatewayMode = GatewayMode.fromWire(obj.optString("gateway_mode", "off")),
            desiredRev = obj.optLong("desired_rev", 0L),
            appliedRev = obj.optLong("applied_rev", 0L),
            applyState = GatewayApplyState.fromWire(obj.optString("apply_state", "pending")),
            firewallBackend = obj.optNullableString("firewall_backend"),
            gatewayModes = obj.optStringList("gateway_modes"),
        )
    }
}

data class VpnSmartTopology(
    val tenantId: String,
    val userId: String,
    val isAdmin: Boolean,
    val allowDirectExit: Boolean,
    val exits: List<VpnTopologyExitNode>,
    val regions: List<VpnRegionBucket>,
    val credentialRev: Long,
    val expiresAtMs: Long,
    val profile: VpnUserProfile,
    val manageableGateways: List<ManageableGatewaySummary>,
) {
    companion object {
        fun fromJson(obj: JSONObject, fallbackProfile: JSONObject? = null): VpnSmartTopology {
            val exitsArr = obj.optJSONArray("exits") ?: JSONArray()
            val exits = buildList {
                for (i in 0 until exitsArr.length()) {
                    exitsArr.optJSONObject(i)?.let { add(VpnTopologyExitNode.fromJson(it)) }
                }
            }
            val regionsArr = obj.optJSONArray("regions") ?: JSONArray()
            val regions = buildList {
                for (i in 0 until regionsArr.length()) {
                    regionsArr.optJSONObject(i)?.let { add(VpnRegionBucket.fromJson(it)) }
                }
            }
            val gwArr = obj.optJSONArray("manageable_gateways") ?: JSONArray()
            val gateways = buildList {
                for (i in 0 until gwArr.length()) {
                    gwArr.optJSONObject(i)?.let { add(ManageableGatewaySummary.fromJson(it)) }
                }
            }
            return VpnSmartTopology(
                tenantId = obj.optString("tenant_id", ""),
                userId = obj.optString("user_id", ""),
                isAdmin = obj.optBoolean("is_admin", false),
                allowDirectExit = obj.optBoolean("allow_direct_exit", false),
                exits = exits,
                regions = regions,
                credentialRev = obj.optLong("credential_rev", 0L),
                expiresAtMs = obj.optLong("expires_at_ms", 0L),
                profile = VpnUserProfile.fromJson(obj.optJSONObject("profile") ?: fallbackProfile),
                manageableGateways = gateways,
            )
        }
    }
}

data class GatewayActivePath(
    val group: String,
    val target: String,
    val exitNodeId: String? = null,
    val entryNodeId: String? = null,
    val transport: String = "",
    val rttMs: Int? = null,
    val healthy: Boolean = true,
) {
    companion object {
        fun fromJson(obj: JSONObject): GatewayActivePath = GatewayActivePath(
            group = obj.optString("group", ""),
            target = obj.optString("target", ""),
            exitNodeId = obj.optNullableString("exit_node_id"),
            entryNodeId = obj.optNullableString("entry_node_id"),
            transport = obj.optString("transport", ""),
            rttMs = if (obj.has("rtt_ms") && !obj.isNull("rtt_ms")) obj.optInt("rtt_ms") else null,
            healthy = obj.optBoolean("healthy", true),
        )
    }
}

data class VpnGatewayStatus(
    val tenantId: String,
    val agentId: String,
    val agentName: String,
    val online: Boolean,
    val desiredRev: Long,
    val enabled: Boolean,
    val gatewayMode: GatewayMode,
    val routeMode: RouteMode,
    val templatePreset: TemplatePreset,
    val groupSelections: Map<String, String>,
    val customRules: List<String>,
    val lanFailPolicy: String,
    val cnBypass: Boolean,
    val ipv6Redir: Boolean,
    val adblockEnabled: Boolean,
    val dnsPort: Int,
    val allowLanProxy: Boolean,
    val entitlementUserId: String,
    val appliedRev: Long,
    val applyState: GatewayApplyState,
    val applyError: String? = null,
    val appliedAt: String? = null,
    val activePaths: List<GatewayActivePath> = emptyList(),
    val supportedGatewayModes: List<String> = emptyList(),
) {
    fun toUpdateParamsJson(): JSONObject = JSONObject().apply {
        put("agent_id", agentId)
        put("expected_desired_rev", desiredRev)
        put("enabled", enabled)
        put("gateway_mode", gatewayMode.wire)
        put("route_mode", routeMode.wire)
        put("template_preset", templatePreset.wire)
        put("group_selections", JSONObject().apply {
            groupSelections.forEach { (k, v) -> put(k, v) }
        })
        put("custom_rules", JSONArray(customRules))
        put("lan_fail_policy", lanFailPolicy)
        put("cn_bypass", cnBypass)
        put("ipv6_redir", ipv6Redir)
        put("adblock_enabled", adblockEnabled)
        put("dns_port", dnsPort.coerceIn(1, 65535))
        put("allow_lan_proxy", allowLanProxy)
        if (entitlementUserId.isNotBlank()) {
            put("entitlement_user_id", entitlementUserId)
        }
    }

    companion object {
        fun fromJson(obj: JSONObject): VpnGatewayStatus {
            val selObj = obj.optJSONObject("group_selections")
            val selections = linkedMapOf<String, String>()
            if (selObj != null) {
                val keys = selObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val v = selObj.optString(k, "")
                    if (v.isNotEmpty()) selections[k] = v
                }
            }
            val pathsArr = obj.optJSONArray("active_paths") ?: JSONArray()
            val paths = buildList {
                for (i in 0 until pathsArr.length()) {
                    pathsArr.optJSONObject(i)?.let { add(GatewayActivePath.fromJson(it)) }
                }
            }
            val liveCaps = obj.optJSONObject("live_caps")
            val modes = liveCaps?.optStringList("gateway_modes").orEmpty()
            return VpnGatewayStatus(
                tenantId = obj.optString("tenant_id", ""),
                agentId = obj.optString("agent_id", ""),
                agentName = obj.optString("agent_name", "Router"),
                online = obj.optBoolean("online", false),
                desiredRev = obj.optLong("desired_rev", 0L),
                enabled = obj.optBoolean("enabled", false),
                gatewayMode = GatewayMode.fromWire(obj.optString("gateway_mode", "off")),
                routeMode = RouteMode.fromWire(obj.optString("route_mode", "rule")),
                templatePreset = TemplatePreset.fromWire(obj.optString("template_preset", "full")),
                groupSelections = selections,
                customRules = obj.optStringList("custom_rules"),
                lanFailPolicy = obj.optString("lan_fail_policy", "availability_first"),
                cnBypass = obj.optBoolean("cn_bypass", true),
                ipv6Redir = obj.optBoolean("ipv6_redir", false),
                adblockEnabled = obj.optBoolean("adblock_enabled", false),
                dnsPort = obj.optInt("dns_port", 5353),
                allowLanProxy = obj.optBoolean("allow_lan_proxy", false),
                entitlementUserId = obj.optString("entitlement_user_id", ""),
                appliedRev = obj.optLong("applied_rev", 0L),
                applyState = GatewayApplyState.fromWire(obj.optString("apply_state", "pending")),
                applyError = obj.optNullableString("apply_error"),
                appliedAt = obj.optNullableString("applied_at"),
                activePaths = paths,
                supportedGatewayModes = modes,
            )
        }
    }
}

data class GatewayProbeItem(
    val targetId: String,
    val entryNodeId: String? = null,
    val transport: String? = null,
    val rttMs: Int? = null,
    val ok: Boolean = false,
    val error: String? = null,
) {
    companion object {
        fun fromJson(obj: JSONObject): GatewayProbeItem = GatewayProbeItem(
            targetId = obj.optString("target_id", ""),
            entryNodeId = obj.optNullableString("entry_node_id"),
            transport = obj.optNullableString("transport"),
            rttMs = if (obj.has("rtt_ms") && !obj.isNull("rtt_ms")) obj.optInt("rtt_ms") else null,
            ok = obj.optBoolean("ok", false),
            error = obj.optNullableString("error"),
        )
    }
}

data class GatewayProbeResult(
    val requestId: String,
    val results: List<GatewayProbeItem>,
    val error: String? = null,
) {
    companion object {
        fun fromJson(obj: JSONObject): GatewayProbeResult {
            val arr = obj.optJSONArray("results") ?: JSONArray()
            val items = buildList {
                for (i in 0 until arr.length()) {
                    arr.optJSONObject(i)?.let { add(GatewayProbeItem.fromJson(it)) }
                }
            }
            return GatewayProbeResult(
                requestId = obj.optString("request_id", ""),
                results = items,
                error = obj.optNullableString("error"),
            )
        }
    }
}

data class VpnConfig(
    val routeMode: RouteMode = RouteMode.RULE,
    val ipv6Policy: Ipv6Policy = Ipv6Policy.BLOCK_ON_V4_ONLY,
    val activeGroup: String = "Proxy",
    val activeOutbound: String? = null,
    val enableFakeIp: Boolean = true,
    val enableAdblock: Boolean = false,
    val domesticDns: List<String> = listOf("223.5.5.5:53", "119.29.29.29:53"),
    val remoteDns: List<String> = listOf("1.1.1.1:53", "8.8.8.8:53"),
    val compiledProfileJson: String? = null,
    val customRules: List<String> = emptyList(),
) {
    fun toJsonObject(): JSONObject = JSONObject().apply {
        put("route_mode", routeMode.wire)
        put("ipv6_policy", ipv6Policy.wire)
        put("active_group", activeGroup)
        if (activeOutbound != null) put("active_outbound", activeOutbound) else put("active_outbound", JSONObject.NULL)
        put("enable_fake_ip", enableFakeIp)
        put("enable_adblock", enableAdblock)
        put("domestic_dns", JSONArray(domesticDns))
        put("remote_dns", JSONArray(remoteDns))
        if (compiledProfileJson != null) put("compiled_profile_json", compiledProfileJson) else put("compiled_profile_json", JSONObject.NULL)
        put("custom_rules", JSONArray(customRules))
    }

    fun toJsonString(): String = toJsonObject().toString()

    companion object {
        fun fromJson(obj: JSONObject?): VpnConfig {
            if (obj == null) return VpnConfig()
            return VpnConfig(
                routeMode = RouteMode.fromWire(obj.optString("route_mode", "rule")),
                ipv6Policy = Ipv6Policy.fromWire(obj.optString("ipv6_policy", "block_on_v4_only")),
                activeGroup = obj.optString("active_group", "Proxy").ifBlank { "Proxy" },
                activeOutbound = obj.optNullableString("active_outbound"),
                enableFakeIp = obj.optBoolean("enable_fake_ip", true),
                enableAdblock = obj.optBoolean("enable_adblock", false),
                domesticDns = obj.optStringList("domestic_dns").ifEmpty { listOf("223.5.5.5:53", "119.29.29.29:53") },
                remoteDns = obj.optStringList("remote_dns").ifEmpty { listOf("1.1.1.1:53", "8.8.8.8:53") },
                compiledProfileJson = obj.optNullableString("compiled_profile_json"),
                customRules = obj.optStringList("custom_rules"),
            )
        }
    }
}

data class EngineStatus(
    val connected: Boolean = false,
    val phase: String = "disconnected",
    val selfOverlayIp: String? = null,
    val routeMode: RouteMode = RouteMode.RULE,
    val activeExitOrProxy: String? = null,
    val txBytes: Long = 0L,
    val rxBytes: Long = 0L,
    val txBps: Long = 0L,
    val rxBps: Long = 0L,
    val activeTcpFlows: Int = 0,
    val activeUdpFlows: Int = 0,
    val meshPeersOnline: Int = 0,
    val derpConnected: Boolean = false,
    val lastError: String? = null,
    val activePath: SelectedPathSummary? = null,
) {
    companion object {
        fun fromJson(obj: JSONObject?): EngineStatus {
            if (obj == null) return EngineStatus()
            return EngineStatus(
                connected = obj.optBoolean("connected", false),
                phase = obj.optString("phase", "disconnected"),
                selfOverlayIp = obj.optNullableString("self_overlay_ip")
                    ?: obj.optNullableString("overlay_ip"),
                routeMode = RouteMode.fromWire(obj.optString("route_mode", "rule")),
                activeExitOrProxy = obj.optNullableString("active_exit_or_proxy"),
                txBytes = obj.optLong("tx_bytes", 0L),
                rxBytes = obj.optLong("rx_bytes", 0L),
                txBps = obj.optLong("tx_bps", 0L),
                rxBps = obj.optLong("rx_bps", 0L),
                activeTcpFlows = obj.optInt("active_tcp_flows", 0),
                activeUdpFlows = obj.optInt("active_udp_flows", 0),
                meshPeersOnline = obj.optInt("mesh_peers_online", 0),
                derpConnected = obj.optBoolean("derp_connected", false),
                lastError = obj.optNullableString("last_error"),
                activePath = SelectedPathSummary.fromJson(obj.optJSONObject("active_path")),
            )
        }
    }
}

data class AccountProfile(
    val id: String,
    val label: String,
    val serverUrl: String,
    val email: String? = null,
    val userId: String? = null,
    val tenantId: String? = null,
    val agentId: String? = null,
    val deviceName: String = "",
    val isInviteOnly: Boolean = false,
    val inviteId: String? = null,
    val inviteAccessUntilMs: Long? = null,
) {
    companion object {
        fun fromJson(obj: JSONObject): AccountProfile = AccountProfile(
            id = obj.optString("id", obj.optString("account_id", "")),
            label = obj.optString("label", obj.optString("email", obj.optString("device_name", "MeshHarbor"))),
            serverUrl = obj.optString("server_url", ""),
            email = obj.optNullableString("email"),
            userId = obj.optNullableString("user_id"),
            tenantId = obj.optNullableString("tenant_id"),
            agentId = obj.optNullableString("agent_id"),
            deviceName = obj.optString("device_name", ""),
            isInviteOnly = obj.optBoolean("is_invite_only", false),
            inviteId = obj.optNullableString("invite_id"),
            inviteAccessUntilMs = if (obj.has("invite_access_until_ms") && !obj.isNull("invite_access_until_ms")) {
                obj.optLong("invite_access_until_ms")
            } else {
                null
            },
        )
    }
}

data class DeviceLoginStart(
    val loginId: String? = null,
    val deviceCode: String,
    val userCode: String,
    val verificationUri: String,
    val verificationUriComplete: String?,
    val codeVerifier: String,
    val intervalSec: Int = 3,
    val expiresInSec: Int = 600,
    val serverUrl: String,
    val deviceName: String,
)

data class InvitePreview(
    val code: String,
    val serverUrl: String,
    val inviterName: String?,
    val orgName: String?,
    val targetDeviceName: String?,
    val expiresAt: String?,
    val permissions: List<String>,
    val valid: Boolean,
    val message: String?,
)

data class InviteStatus(
    val active: Boolean,
    val inviteId: String?,
    val serverUrl: String?,
    val orgName: String?,
    val accessUntilMs: Long?,
    val features: List<String>,
)

data class FleetDevice(
    val agentId: String,
    val name: String,
    val os: String,
    val online: Boolean,
    val overlayIp: String?,
    val rttMs: Int?,
    val connectionType: String, // "direct" | "derp" | "offline"
    val isExitNode: Boolean,
    val isSelf: Boolean = false,
    val capabilities: List<String> = emptyList(),
    val presence: String = if (online) "online" else "offline", // "online" | "stale" | "offline"
    val isInvited: Boolean = false,
    val ephemeral: Boolean = false,
    val vpnRole: String? = null, // "entry" | "exit" | "both"
    val isRelay: Boolean = false,
    val gpuServer: Boolean = false,
    val ownerUserId: String? = null,
    val ownerEmail: String? = null,
    val ownerDisplayName: String? = null,
    val ownerUsername: String? = null,
    val tenantName: String? = null,
    val version: String? = null,
    val tags: List<String> = emptyList(),
) {
    val isOwned: Boolean get() = !isInvited && !ephemeral
    val isVpnNode: Boolean get() = isExitNode || !vpnRole.isNullOrBlank()
    val ownerLabel: String?
        get() = ownerDisplayName?.takeIf { it.isNotBlank() }
            ?: ownerEmail?.takeIf { it.isNotBlank() }
            ?: ownerUsername?.takeIf { it.isNotBlank() }
}

data class DeviceOwnerFacet(
    val userId: String,
    val email: String? = null,
    val displayName: String? = null,
    val username: String? = null,
    val count: Int = 0,
) {
    val label: String
        get() = displayName?.takeIf { it.isNotBlank() }
            ?: email?.takeIf { it.isNotBlank() }
            ?: username?.takeIf { it.isNotBlank() }
            ?: userId.take(8)

    companion object {
        fun fromJson(obj: JSONObject): DeviceOwnerFacet? {
            val uid = obj.optNullableString("user_id") ?: return null
            return DeviceOwnerFacet(
                userId = uid,
                email = obj.optNullableString("email"),
                displayName = obj.optNullableString("display_name"),
                username = obj.optNullableString("username"),
                count = obj.optInt("count", 0),
            )
        }
    }
}

data class DeviceListFacets(
    val total: Int = 0,
    val online: Int = 0,
    val stale: Int = 0,
    val offline: Int = 0,
    val owned: Int = 0,
    val invited: Int = 0,
    val ephemeral: Int = 0,
    val vpnNodes: Int = 0,
    val relayNodes: Int = 0,
    val gpuServers: Int = 0,
    val osCounts: Map<String, Int> = emptyMap(),
) {
    companion object {
        fun fromJson(obj: JSONObject?): DeviceListFacets? {
            if (obj == null) return null
            val osMap = linkedMapOf<String, Int>()
            val osArr = obj.optJSONArray("os_counts")
            if (osArr != null) {
                for (i in 0 until osArr.length()) {
                    val b = osArr.optJSONObject(i) ?: continue
                    val v = b.optNullableString("value")?.lowercase() ?: continue
                    osMap[v] = b.optInt("count", 0)
                }
            }
            return DeviceListFacets(
                total = obj.optInt("total", 0),
                online = obj.optInt("online", 0),
                stale = obj.optInt("stale", 0),
                offline = obj.optInt("offline", 0),
                owned = obj.optInt("owned", 0),
                invited = obj.optInt("invited", 0),
                ephemeral = obj.optInt("ephemeral", 0),
                vpnNodes = obj.optInt("vpn_nodes", 0),
                relayNodes = obj.optInt("relay_nodes", 0),
                gpuServers = obj.optInt("gpu_servers", 0),
                osCounts = osMap,
            )
        }

        fun computeLocally(devices: List<FleetDevice>): DeviceListFacets {
            val osMap = linkedMapOf<String, Int>()
            var online = 0
            var stale = 0
            var offline = 0
            var owned = 0
            var invited = 0
            var ephemeral = 0
            var vpnNodes = 0
            var relayNodes = 0
            var gpuServers = 0
            for (d in devices) {
                when (d.presence.lowercase()) {
                    "online" -> online++
                    "stale" -> stale++
                    else -> if (d.online) online++ else offline++
                }
                if (d.isInvited) invited++
                if (d.ephemeral) ephemeral++
                if (d.isOwned) owned++
                if (d.isVpnNode) vpnNodes++
                if (d.isRelay) relayNodes++
                if (d.gpuServer) gpuServers++
                val osKey = normalizeOsFilterKey(d.os)
                osMap[osKey] = (osMap[osKey] ?: 0) + 1
            }
            return DeviceListFacets(
                total = devices.size,
                online = online,
                stale = stale,
                offline = offline,
                owned = owned,
                invited = invited,
                ephemeral = ephemeral,
                vpnNodes = vpnNodes,
                relayNodes = relayNodes,
                gpuServers = gpuServers,
                osCounts = osMap,
            )
        }
    }
}

fun normalizeOsFilterKey(raw: String): String = when (raw.trim().lowercase()) {
    "darwin", "macos", "osx" -> "macos"
    "win", "win32", "windows" -> "windows"
    "android" -> "android"
    "ios", "iphone", "ipad" -> "ios"
    else -> "linux"
}

/**
 * Two-Tier Multi-Dimensional Device List filter state matching the server
 * `GET /api/tenant/{tid}/device` query contract (`presence`, `access`, `os`, `role`, `owner_user_id`)
 * with seamless local fallback filtering when talking to an older server.
 */
data class DeviceFilterState(
    val presence: String? = null, // "online" | "offline" | "stale"
    val access: String? = null, // "owned" | "invited" | "ephemeral"
    val os: String? = null, // "linux" | "windows" | "macos" | "android" | "ios"
    val role: String? = null, // "vpn" | "gpu" | "relay"
    val ownerUserId: String? = null,
) {
    val isEmpty: Boolean
        get() = presence == null && access == null && os == null && role == null && ownerUserId == null

    val activeAdvancedFilterCount: Int
        get() = listOfNotNull(os, role, ownerUserId).size

    fun toRpcParams(searchQuery: String = ""): JSONObject = JSONObject().apply {
        presence?.let { put("presence", it) }
        access?.let { put("access", it) }
        os?.let { put("os", it) }
        role?.let { put("role", it) }
        ownerUserId?.let { put("owner_user_id", it) }
        val q = searchQuery.trim()
        if (q.isNotEmpty()) put("q", q)
    }

    fun matches(device: FleetDevice, searchQuery: String = ""): Boolean {
        val q = searchQuery.trim().lowercase()
        if (q.isNotEmpty()) {
            val hit = device.name.lowercase().contains(q) ||
                (device.overlayIp ?: "").lowercase().contains(q) ||
                device.os.lowercase().contains(q) ||
                (device.ownerEmail ?: "").lowercase().contains(q) ||
                (device.ownerDisplayName ?: "").lowercase().contains(q) ||
                device.tags.any { it.lowercase().contains(q) }
            if (!hit) return false
        }
        when (presence) {
            "online" -> if (!device.online && device.presence != "online") return false
            "offline" -> if (device.online || device.presence == "online") return false
            "stale" -> if (device.presence != "stale") return false
        }
        when (access) {
            "owned" -> if (!device.isOwned) return false
            "invited" -> if (!device.isInvited) return false
            "ephemeral" -> if (!device.ephemeral) return false
        }
        if (os != null && normalizeOsFilterKey(device.os) != os.lowercase()) {
            return false
        }
        when (role) {
            "vpn" -> if (!device.isVpnNode) return false
            "vpn_exit" -> if (!device.isExitNode && device.vpnRole != "exit" && device.vpnRole != "both") return false
            "vpn_entry" -> if (device.vpnRole != "entry" && device.vpnRole != "both") return false
            "gpu" -> if (!device.gpuServer) return false
            "relay" -> if (!device.isRelay) return false
        }
        if (ownerUserId != null && device.ownerUserId != ownerUserId) {
            return false
        }
        return true
    }
}

data class ExposedService(
    val id: String,
    val name: String,
    val url: String,
    val targetDevice: String,
    val protocol: String,
    val port: Int,
    val online: Boolean,
)

data class ExitNodeCandidate(
    val nodeId: String,
    val name: String,
    val overlayIp: String,
    val online: Boolean,
    val rttMs: Int?,
)

data class GpuDeviceInfo(
    val deviceName: String,
    val agentId: String,
    val gpuName: String,
    val utilizationPct: Int,
    val memoryUsedMb: Long,
    val memoryTotalMb: Long,
    val temperatureC: Int?,
)

data class ProxyNode(
    val name: String,
    val protocol: String,
    val server: String?,
    val rttMs: Int?,
    val alive: Boolean = true,
    val isExitNode: Boolean = false,
)

data class ProxyGroup(
    val name: String,
    val type: String, // "select" | "url-test" | "fallback" | "exit-nodes"
    val activeNode: String?,
    val nodes: List<ProxyNode>,
)

data class SubscriptionItem(
    val id: String,
    val name: String,
    val url: String?,
    val nodeCount: Int,
    val updatedAtMs: Long,
    val rawContent: String? = null,
) {
    fun toJsonObject(): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        if (url != null) put("url", url) else put("url", JSONObject.NULL)
        put("node_count", nodeCount)
        put("updated_at_ms", updatedAtMs)
    }

    companion object {
        fun fromJson(obj: JSONObject): SubscriptionItem = SubscriptionItem(
            id = obj.optString("id", obj.optString("name", "")),
            name = obj.optString("name", "Subscription"),
            url = obj.optNullableString("url"),
            nodeCount = obj.optInt("node_count", 0),
            updatedAtMs = obj.optLong("updated_at_ms", System.currentTimeMillis()),
        )
    }
}

data class InstalledAppInfo(
    val packageName: String,
    val label: String,
    val isSystemApp: Boolean,
)

data class RemoteFileEntry(
    val name: String,
    val path: String,
    val isDir: Boolean,
    val sizeBytes: Long,
    val modifiedMs: Long?,
)

enum class TransferDirection { UPLOAD, DOWNLOAD }
enum class TransferState { IN_PROGRESS, COMPLETED, FAILED }

data class TransferRecord(
    val id: String,
    val direction: TransferDirection,
    val fileName: String,
    val peerAgentId: String,
    val peerName: String,
    val sizeBytes: Long,
    val localPath: String?,
    val remotePath: String?,
    val state: TransferState,
    val error: String? = null,
    val timestampMs: Long = System.currentTimeMillis(),
)

data class RemoteHostState(
    val active: Boolean = false,
    val allowInput: Boolean = false,
    val widthPx: Int = 0,
    val heightPx: Int = 0,
    val startedAtMs: Long = 0L,
    val connectedViewer: String? = null,
    val framesSent: Long = 0L,
    val lastError: String? = null,
)

data class RemoteViewerState(
    val active: Boolean = false,
    val targetAgentId: String? = null,
    val targetName: String? = null,
    val phase: String = "idle",
    val audioEnabled: Boolean = false,
    val videoWidth: Int = 0,
    val videoHeight: Int = 0,
    val fps: Int = 0,
    val lastError: String? = null,
)

data class AnnotateCommand(
    val kind: String, // "laser" | "stroke" | "circle" | "clear"
    val color: String = "#FF3B30",
    val points: List<Pair<Float, Float>> = emptyList(),
    val ttlMs: Int = 4000,
) {
    fun toJsonString(): String {
        val boundedPoints = points.take(64)
        val clampedTtl = ttlMs.coerceIn(500, 8000)
        val ptsArray = JSONArray()
        for ((x, y) in boundedPoints) {
            ptsArray.put(JSONArray().apply {
                put(x.coerceIn(0f, 1f).toDouble())
                put(y.coerceIn(0f, 1f).toDouble())
            })
        }
        return JSONObject().apply {
            put("kind", kind)
            put("color", color)
            put("points", ptsArray)
            put("ttl_ms", clampedTtl)
        }.toString()
    }
}

data class DiagnosticLogEntry(
    val timestampMs: Long,
    val level: String,
    val tag: String,
    val message: String,
)

data class AppPreferences(
    val language: AppLanguage = AppLanguage.ZH,
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val defaultServerUrl: String = "https://www.itachi.fans/meshharbor",
    val perAppMode: PerAppVpnMode = PerAppVpnMode.ALL,
    val perAppPackages: Set<String> = emptySet(),
    val vpnConfig: VpnConfig = VpnConfig(),
    val subscriptions: List<SubscriptionItem> = emptyList(),
)

sealed class RpcResult<out T> {
    data class Ok<T>(val value: T) : RpcResult<T>()
    data class Err(val message: String) : RpcResult<Nothing>()
}

// Lenient JSON helpers shared across RPC parsers
fun JSONObject.optNullableString(key: String): String? {
    if (!has(key) || isNull(key)) return null
    val value = optString(key, "")
    return value.ifEmpty { null }
}

fun JSONObject.optStringList(key: String): List<String> {
    val arr = optJSONArray(key) ?: return emptyList()
    val out = ArrayList<String>(arr.length())
    for (i in 0 until arr.length()) {
        val v = arr.optString(i, "")
        if (v.isNotEmpty()) out.add(v)
    }
    return out
}

fun formatBytes(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return String.format("%.1f KB", kb)
    val mb = kb / 1024.0
    if (mb < 1024.0) return String.format("%.1f MB", mb)
    val gb = mb / 1024.0
    return String.format("%.2f GB", gb)
}

fun formatRate(bytesPerSec: Long): String = "${formatBytes(bytesPerSec)}/s"
