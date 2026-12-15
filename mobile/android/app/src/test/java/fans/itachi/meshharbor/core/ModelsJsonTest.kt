package fans.itachi.meshharbor.core

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ModelsJsonTest {

    @Test
    fun vpnConfigSerializesExactRustSnakeCaseContract() {
        val cfg = VpnConfig(
            routeMode = RouteMode.GLOBAL,
            ipv6Policy = Ipv6Policy.BLOCK_ON_V4_ONLY,
            activeGroup = "Proxy",
            activeOutbound = "HK-01",
            enableFakeIp = true,
            enableAdblock = true,
            domesticDns = listOf("223.5.5.5:53"),
            remoteDns = listOf("1.1.1.1:53"),
            customRules = listOf("DOMAIN-SUFFIX,openai.com,Proxy"),
        )
        val json = JSONObject(cfg.toJsonString())
        assertEquals("global", json.getString("route_mode"))
        assertEquals("block_on_v4_only", json.getString("ipv6_policy"))
        assertEquals("Proxy", json.getString("active_group"))
        assertEquals("HK-01", json.getString("active_outbound"))
        assertTrue(json.getBoolean("enable_fake_ip"))
        assertTrue(json.getBoolean("enable_adblock"))
        assertEquals(1, json.getJSONArray("custom_rules").length())

        val decoded = VpnConfig.fromJson(json)
        assertEquals(cfg, decoded)
    }

    @Test
    fun annotateCommandClampsPointsAndTtl() {
        val manyPoints = (0 until 100).map { (it / 100f) to 1.5f }
        val cmd = AnnotateCommand(
            kind = "stroke",
            color = "#007AFF",
            points = manyPoints,
            ttlMs = 99999,
        )
        val obj = JSONObject(cmd.toJsonString())
        assertEquals("stroke", obj.getString("kind"))
        assertEquals("#007AFF", obj.getString("color"))
        assertEquals(8000, obj.getInt("ttl_ms"))
        val pts = obj.getJSONArray("points")
        assertEquals(64, pts.length())
        assertEquals(1.0, pts.getJSONArray(0).getDouble(1), 0.0001)
    }

    @Test
    fun engineStatusParsesSnapshotPayload() {
        val raw = JSONObject(
            """
            {
              "connected": true,
              "phase": "connected",
              "self_overlay_ip": "100.65.0.12",
              "route_mode": "rule",
              "active_exit_or_proxy": "Tokyo-Exit",
              "tx_bytes": 1048576,
              "rx_bytes": 2097152,
              "tx_bps": 65536,
              "rx_bps": 131072,
              "active_tcp_flows": 14,
              "active_udp_flows": 5,
              "mesh_peers_online": 4,
              "derp_connected": false
            }
            """.trimIndent(),
        )
        val st = EngineStatus.fromJson(raw)
        assertTrue(st.connected)
        assertEquals("100.65.0.12", st.selfOverlayIp)
        assertEquals(RouteMode.RULE, st.routeMode)
        assertEquals("Tokyo-Exit", st.activeExitOrProxy)
        assertEquals(14, st.activeTcpFlows)
        assertEquals(4, st.meshPeersOnline)
    }

    @Test
    fun smartPathHelpersScrubRawCandidateTagAndSyncSelectedExit() {
        val hkExit = VpnTopologyExitNode(
            nodeId = "69c4d19f2e18aa0000000001",
            agentId = "a-hk",
            name = "isvoro-hk",
            overlayIp = "100.65.0.2",
            region = "HK",
            regionLabel = "Hong Kong",
            online = true,
            supportsUdp = true,
            supportsIpv6 = false,
        )
        val jpExit = VpnTopologyExitNode(
            nodeId = "6b1fec19ba0c57afd2041e09",
            agentId = "a-jp",
            name = "hyonix-tokyo-e2e",
            overlayIp = "100.65.0.3",
            region = "JP",
            regionLabel = "Japan",
            online = true,
            supportsUdp = true,
            supportsIpv6 = false,
        )
        val topo = VpnSmartTopology(
            tenantId = "t1",
            userId = "u1",
            isAdmin = true,
            allowDirectExit = true,
            exits = listOf(hkExit, jpExit),
            regions = emptyList(),
            credentialRev = 1L,
            expiresAtMs = 0L,
            profile = VpnUserProfile(),
            manageableGateways = emptyList(),
        )
        val paths = listOf(
            SelectedPathSummary(exitId = hkExit.nodeId, protocol = "vless-reality", rttMs = 45, mode = "direct"),
            SelectedPathSummary(exitId = jpExit.nodeId, protocol = "vless-reality", rttMs = 78, mode = "direct"),
        )
        val groups = listOf(
            ProxyGroup(
                name = "🚀 节点选择",
                type = "select",
                activeNode = "📍 hyonix-tokyo-e2e",
                nodes = listOf(
                    ProxyNode(name = "📍 isvoro-hk", protocol = "vless-reality", server = null, rttMs = 45),
                    ProxyNode(name = "📍 hyonix-tokyo-e2e", protocol = "vless-reality", server = null, rttMs = 78),
                ),
            ),
        )

        assertTrue(isRawSmartCandidateTag("direct:6b1fec19ba0c57afd2041e09:vless-reality:18445"))
        assertFalse(isRawSmartCandidateTag("📍 hyonix-tokyo-e2e"))

        val resolved = resolveActiveSmartPath(
            statusPath = paths.first(),
            cachedActivePath = paths.first(),
            selectedPaths = paths,
            topology = topo,
            nativeGroups = groups,
            statusActiveRaw = "direct:6b1fec19ba0c57afd2041e09:vless-reality:18445",
        )
        assertNotNull(resolved)
        assertEquals(jpExit.nodeId, resolved?.exitId)

        val friendly = formatFriendlyOutboundDisplay(
            rawOutbound = "direct:6b1fec19ba0c57afd2041e09:vless-reality:18445",
            statusActiveExit = "direct:6b1fec19ba0c57afd2041e09:vless-reality:18445",
            fallbackGroup = "🚀 节点选择",
            topology = topo,
            nativeGroups = groups,
            selectedPaths = paths,
            activePath = resolved,
        )
        assertEquals("hyonix-tokyo-e2e (JP) · VLESS-REALITY", friendly)

        val directPath = SelectedPathSummary(
            exitId = hkExit.nodeId,
            protocol = "vless-reality",
            rttMs = 45,
            mode = "direct",
        )
        assertEquals("直连", directPath.formatHopLabel(isZh = true))
        assertEquals("Direct", directPath.formatHopLabel(isZh = false))
        assertEquals("直连 · REALITY", directPath.formatCompactHint(isZh = true))

        val relayPath = SelectedPathSummary(
            exitId = jpExit.nodeId,
            entryId = "entry-cn-gz",
            entryName = "po0-gz",
            protocol = "vless-reality",
            rttMs = 58,
            mode = "relay",
        )
        assertEquals("经 po0-gz", relayPath.formatHopLabel(isZh = true))
        assertEquals("via po0-gz", relayPath.formatHopLabel(isZh = false))
        assertEquals("经 po0-gz · REALITY", relayPath.formatCompactHint(isZh = true))
    }

    @Test
    fun deviceFiltersAndFacetsCoverTwoTierDimensionsAndSelfFlag() {
        val selfPhone = FleetDevice(
            agentId = "phone-1",
            name = "Galaxy S23 Ultra",
            os = "android",
            online = true,
            overlayIp = "100.65.0.6",
            rttMs = 1,
            connectionType = "direct",
            isExitNode = false,
            isSelf = true,
            presence = "online",
            ownerUserId = "u-admin",
            ownerEmail = "admin@example.com",
        )
        val gpuBox = FleetDevice(
            agentId = "gpu-1",
            name = "rtx4090-linux",
            os = "linux",
            online = true,
            overlayIp = "100.65.0.10",
            rttMs = 12,
            connectionType = "direct",
            isExitNode = true,
            isSelf = false,
            presence = "online",
            vpnRole = "exit",
            gpuServer = true,
            ownerUserId = "u-admin",
            ownerEmail = "admin@example.com",
        )
        val invitedMac = FleetDevice(
            agentId = "mac-1",
            name = "guest-macbook",
            os = "darwin",
            online = false,
            overlayIp = "100.65.0.11",
            rttMs = null,
            connectionType = "offline",
            isExitNode = false,
            isSelf = false,
            presence = "offline",
            isInvited = true,
            ephemeral = true,
            isRelay = true,
            ownerUserId = "u-guest",
            ownerEmail = "guest@example.com",
        )
        val all = listOf(selfPhone, gpuBox, invitedMac)

        val facets = DeviceListFacets.computeLocally(all)
        assertEquals(3, facets.total)
        assertEquals(2, facets.online)
        assertEquals(1, facets.offline)
        assertEquals(2, facets.owned)
        assertEquals(1, facets.invited)
        assertEquals(1, facets.ephemeral)
        assertEquals(1, facets.vpnNodes)
        assertEquals(1, facets.gpuServers)
        assertEquals(1, facets.relayNodes)
        assertEquals(1, facets.osCounts["linux"])
        assertEquals(1, facets.osCounts["macos"])
        assertEquals(1, facets.osCounts["android"])

        val filter = DeviceFilterState(
            presence = "online",
            access = "owned",
            os = "linux",
            role = "gpu",
            ownerUserId = "u-admin",
        )
        assertEquals(3, filter.activeAdvancedFilterCount)
        val rpcParams = filter.toRpcParams("4090")
        assertEquals("online", rpcParams.getString("presence"))
        assertEquals("owned", rpcParams.getString("access"))
        assertEquals("linux", rpcParams.getString("os"))
        assertEquals("gpu", rpcParams.getString("role"))
        assertEquals("u-admin", rpcParams.getString("owner_user_id"))
        assertEquals("4090", rpcParams.getString("q"))

        val matched = all.filter { filter.matches(it, "4090") }
        assertEquals(listOf(gpuBox), matched)
        assertTrue(selfPhone.isSelf)
        assertFalse(gpuBox.isSelf)
    }

    @Test
    fun selectedPathSummaryDecodesMultiHopChainAndOmitsUnmeasuredRtt() {
        val chainJson = JSONObject(
            """
            {
              "exit_id": "exit-tokyo",
              "entry_id": "entry-gz",
              "entry_name": "po0-gz",
              "hop_names": ["po0-gz", "po0-hk", "hyonix-hk", "hyonix-tokyo"],
              "chain_name": "CN-Primary",
              "protocol": "mhvf1",
              "rtt_ms": null,
              "mode": "pin_chain"
            }
            """.trimIndent(),
        )
        val parsed = SelectedPathSummary.fromJson(chainJson)
        assertNotNull(parsed)
        assertEquals(listOf("po0-gz", "po0-hk", "hyonix-hk", "hyonix-tokyo"), parsed?.hopNames)
        assertEquals("CN-Primary", parsed?.chainName)
        assertEquals(null, parsed?.rttMs)
        assertEquals(
            "via po0-gz → po0-hk → hyonix-hk → hyonix-tokyo",
            parsed?.formatHopLabel(isZh = false),
        )
        assertEquals(
            "经 po0-gz → po0-hk → hyonix-hk → hyonix-tokyo",
            parsed?.formatHopLabel(isZh = true),
        )
        assertEquals(
            "📍 hyonix-tokyo · via po0-gz → po0-hk → hyonix-hk → hyonix-tokyo · MHVF",
            parsed?.formatPillLabel("hyonix-tokyo", isZh = false),
        )

        // With measured RTT, pill appends ` · <n> ms`.
        val measured = parsed!!.copy(rttMs = 64)
        assertEquals(
            "📍 hyonix-tokyo · via po0-gz → po0-hk → hyonix-hk → hyonix-tokyo · MHVF · 64 ms",
            measured.formatPillLabel("hyonix-tokyo", isZh = false),
        )

        // When hop_names is absent/empty, falls back cleanly to entry_name.
        val legacyRelay = SelectedPathSummary.fromJson(
            JSONObject(
                """
                {
                  "exit_id": "exit-hk",
                  "entry_name": "po0-gz",
                  "protocol": "vless-reality",
                  "mode": "relay"
                }
                """.trimIndent(),
            ),
        )
        assertNotNull(legacyRelay)
        assertEquals("via po0-gz", legacyRelay?.formatHopLabel(isZh = false))
        assertEquals(null, legacyRelay?.rttMs)
        assertEquals("📍 isvoro-hk · via po0-gz · REALITY", legacyRelay?.formatPillLabel("isvoro-hk", isZh = false))
    }
}
