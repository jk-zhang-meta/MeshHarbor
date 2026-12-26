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

    @Test
    fun phase3RpcPayloadsMatchFrozen800ContractVerbatim() {
        // 1. VPN 1-Account-1-Sub & Independent Game Boost
        val upsert = MeshHarborRpcPayloads.buildSubscriptionsUpsertParams(
            id = "sub-1",
            name = "Backup Clash",
            url = "https://example.com/clash.yaml",
            enabled = true,
            updateIntervalHours = 12,
        )
        assertEquals("sub-1", upsert.getString("id"))
        assertEquals("Backup Clash", upsert.getString("name"))
        assertEquals("https://example.com/clash.yaml", upsert.getString("url"))
        assertTrue(upsert.getBoolean("enabled"))
        assertEquals(12, upsert.getInt("update_interval_hours"))

        val gameBoost = GameBoostConfig(
            enabled = true,
            activePresetId = "fps-jp",
            entryMode = "manual",
            primaryEntryId = "entry-gz",
            backupEntryId = "entry-sh",
            exitRegion = "JP",
            exitNodeId = "exit-tokyo",
            fecPolicy = "xor_parity",
            udpPassthrough = true,
            bypassFakeIp = true,
        )
        val gbJson = gameBoost.toSetParams()
        assertTrue(gbJson.getBoolean("enabled"))
        assertEquals("fps-jp", gbJson.getString("active_preset_id"))
        assertEquals("manual", gbJson.getString("entry_mode"))
        assertEquals("entry-gz", gbJson.getString("primary_entry_id"))
        assertEquals("entry-sh", gbJson.getString("backup_entry_id"))
        assertEquals("JP", gbJson.getString("exit_region"))
        assertEquals("exit-tokyo", gbJson.getString("exit_node_id"))
        assertEquals("xor_parity", gbJson.getString("fec_policy"))
        assertTrue(gbJson.getBoolean("udp_passthrough"))
        assertTrue(gbJson.getBoolean("bypass_fake_ip"))
        assertEquals(gameBoost, GameBoostConfig.fromJson(gbJson))

        // 2. Standalone Sharing & Temporary Invitations (including optional ssh_account parity)
        val shareParams = MeshHarborRpcPayloads.buildShareCreateParams(
            tenantId = "t-1",
            agentId = "agent-pc",
            targetEmail = "friend@example.com",
            permissions = SharePermissions(view = true, control = false, clipboard = true, files = true, ssh = true, vpn = false),
            expiresAtMs = 1_800_000_000_000L,
            sshAccount = "ubuntu",
        )
        assertEquals("t-1", shareParams.getString("tenant_id"))
        assertEquals("agent-pc", shareParams.getString("agent_id"))
        assertEquals("friend@example.com", shareParams.getString("target_email"))
        assertEquals(1_800_000_000_000L, shareParams.getLong("expires_at_ms"))
        assertEquals("ubuntu", shareParams.getString("ssh_account"))
        val permsObj = shareParams.getJSONObject("permissions")
        assertTrue(permsObj.getBoolean("view"))
        assertFalse(permsObj.getBoolean("control"))
        assertTrue(permsObj.getBoolean("clipboard"))
        assertTrue(permsObj.getBoolean("files"))
        assertTrue(permsObj.getBoolean("ssh"))
        assertFalse(permsObj.getBoolean("vpn"))

        val inviteParams = MeshHarborRpcPayloads.buildInviteCreateParams(
            tenantId = "t-1",
            agentId = "agent-pc",
            permissions = SharePermissions(view = true, files = true),
            expiresInSecs = 3600L,
        )
        assertEquals(3600L, inviteParams.getLong("expires_in_secs"))
        assertTrue(inviteParams.getJSONObject("permissions").getBoolean("view"))
        assertFalse(inviteParams.getJSONObject("permissions").has("ssh"))

        // 3. Quick Drop & Universal Clipboard
        val qdParams = MeshHarborRpcPayloads.buildQuickDropSendParams(
            targetDeviceId = "dev-pc",
            kind = "file",
            filePath = "/data/user/0/files/quickdrop_queue/staging/1/photo.jpg",
            filename = "photo.jpg",
            sha256 = "abcd1234",
            sizeBytes = 4096L,
        )
        assertEquals("dev-pc", qdParams.getString("target_device_id"))
        assertEquals("file", qdParams.getString("kind"))
        assertEquals("photo.jpg", qdParams.getString("filename"))
        assertEquals(4096L, qdParams.getLong("size_bytes"))

        val clipParams = MeshHarborRpcPayloads.buildClipboardPushParams(
            contentType = "text/plain",
            text = "hello mesh",
            sha256 = "deadbeef",
            concealed = false,
        )
        assertEquals("text/plain", clipParams.getString("content_type"))
        assertEquals("hello mesh", clipParams.getString("text"))
        assertFalse(clipParams.getBoolean("concealed"))

        // 4. Wake-on-LAN & Safe Power Control
        val wolParams = MeshHarborRpcPayloads.buildWolWakeParams(
            tenantId = "t-1",
            agentId = "pc-offline",
            mac = "AA:BB:CC:DD:EE:FF",
            broadcastIp = "192.168.1.255",
            port = 9,
        )
        assertEquals("pc-offline", wolParams.getString("agent_id"))
        assertEquals("AA:BB:CC:DD:EE:FF", wolParams.getString("mac"))
        assertEquals(9, wolParams.getInt("port"))

        val powerParams = MeshHarborRpcPayloads.buildDevicePowerParams(
            tenantId = "t-1",
            agentId = "pc-online",
            action = DevicePowerAction.SLEEP,
            confirm = true,
        )
        assertEquals("sleep", powerParams.getString("action"))
        assertTrue(powerParams.getBoolean("confirm"))

        // 5. Remote Viewer share_grant_id
        val viewerWithGrant = MeshHarborRpcPayloads.buildStartViewerParams(
            targetAgentId = "shared-pc",
            audioEnabled = false,
            shareGrantId = "grant-999",
        )
        assertEquals("shared-pc", viewerWithGrant.getString("target_agent_id"))
        assertEquals("grant-999", viewerWithGrant.getString("share_grant_id"))

        val viewerWithoutGrant = MeshHarborRpcPayloads.buildStartViewerParams(
            targetAgentId = "own-pc",
            audioEnabled = false,
            shareGrantId = null,
        )
        assertFalse(viewerWithoutGrant.has("share_grant_id"))
    }

    @Test
    fun deviceClassAndCustomTagFiltersAndFailClosedProtectFd() {
        val router = FleetDevice(
            agentId = "gw-1",
            name = "home-router",
            os = "linux",
            online = true,
            overlayIp = "100.65.0.1",
            rttMs = 3,
            connectionType = "direct",
            isExitNode = false,
            tags = listOf("home", "lan-gateway"),
            deviceClass = DeviceClass.ROUTER,
        )
        val desktop = FleetDevice(
            agentId = "pc-1",
            name = "workstation",
            os = "windows",
            online = false,
            overlayIp = "100.65.0.5",
            rttMs = null,
            connectionType = "offline",
            isExitNode = false,
            tags = listOf("office"),
            deviceClass = DeviceClass.DESKTOP,
            macAddress = "00:11:22:33:44:55",
        )
        val filter = DeviceFilterState(deviceClass = DeviceClass.ROUTER, tag = "home")
        val rpc = filter.toRpcParams()
        assertEquals("router", rpc.getString("device_class"))
        assertEquals("home", rpc.getString("tag"))
        assertTrue(filter.matches(router))
        assertFalse(filter.matches(desktop))

        // K-05: VpnService.protect() fail-closed loop-guard invariants
        assertFalse(evaluateProtectFd(vpnActive = true, protector = null, fd = 42))
        assertFalse(evaluateProtectFd(vpnActive = true, protector = { throw RuntimeException("binder dead") }, fd = 42))
        assertFalse(evaluateProtectFd(vpnActive = true, protector = { false }, fd = 42))
        assertTrue(evaluateProtectFd(vpnActive = true, protector = { fd -> fd == 42 }, fd = 42))
        assertFalse(evaluateProtectFd(vpnActive = false, protector = { false }, fd = 42))
        assertTrue(evaluateProtectFd(vpnActive = false, protector = null, fd = 42))
    }

    @Test
    fun p101OfficialSubscriptionUsesAutoAndDeserializesSubscriptionIdLabelAllowed() {
        // Exact live Rust fixture: active_subscription_id is "auto" while auto_profile.subscription_id
        // is a server metadata UUID ("65f100000000000000000077"). Official actions & active-state
        // comparison MUST ALWAYS use canonical "auto", NEVER the server metadata UUID (P1-01)!
        val raw = JSONObject(
            """
            {
              "active_subscription_id": "auto",
              "auto_profile": {
                "subscription_id": "65f100000000000000000077",
                "label": "MeshHarbor Pro",
                "allowed": false,
                "deny_reason": "quota_exceeded",
                "node_count": 12,
                "userinfo": {
                  "upload": 1024,
                  "download": 2048,
                  "total": 1048576,
                  "expire": 1800000000
                }
              },
              "custom_subscriptions": [
                {
                  "id": "custom-42",
                  "name": "External Clash",
                  "url": "https://example.com/sub.yaml",
                  "enabled": true
                }
              ]
            }
            """.trimIndent(),
        )
        val view = VpnSubscriptionsView.fromJson(raw)
        assertEquals("auto", view.activeSubscriptionId)
        assertTrue("Official profile MUST match active_subscription_id='auto' even when server UUID is present", view.isOfficialActive)
        assertNotNull(view.autoProfile)
        assertEquals("auto", view.autoProfile!!.id)
        assertEquals("auto", view.autoProfile!!.canonicalSelectionId)
        assertEquals("65f100000000000000000077", view.autoProfile!!.serverSubscriptionId)
        assertEquals("MeshHarbor Pro", view.autoProfile!!.name)
        assertFalse(view.autoProfile!!.allowed)
        assertTrue(view.autoProfile!!.suspended)
        assertEquals("quota_exceeded", view.autoProfile!!.denyReason)
        assertEquals(3072L, view.autoProfile!!.trafficUsedBytes)
        assertEquals(1048576L, view.autoProfile!!.trafficQuotaBytes)

        // Normalizing server UUID of official profile also resolves strictly to canonical "auto"
        assertEquals(
            "auto",
            normalizeSubscriptionProfileId(
                "65f100000000000000000077",
                officialServerSubscriptionId = view.autoProfile!!.serverSubscriptionId,
            ),
        )
        assertEquals("auto", AutoSubscriptionProfile().id)
        assertEquals("auto", VpnSubscriptionsView().activeSubscriptionId)
        assertEquals("auto", normalizeSubscriptionProfileId("official"))
        assertEquals("auto", normalizeSubscriptionProfileId(null))
        assertEquals("custom-42", normalizeSubscriptionProfileId("custom-42", view.autoProfile!!.serverSubscriptionId))

        // When a custom subscription is active, isOfficialActive is false
        val customActiveView = view.copy(activeSubscriptionId = "custom-42")
        assertFalse(customActiveView.isOfficialActive)
    }

    @Test
    fun p102GameBoostMapsFecToSupportedWireValuesAndSendsExplicitAutoRegion() {
        // Selecting All regions (null / blank / "auto") MUST serialize explicit "auto", NEVER JSON null!
        val allRegionsCfg = GameBoostConfig(
            enabled = true,
            exitRegion = null,
            fecPolicy = "adaptive",
        )
        val paramsAll = allRegionsCfg.toSetParams()
        assertFalse(paramsAll.isNull("exit_region"))
        assertEquals("auto", paramsAll.getString("exit_region"))
        assertEquals("adaptive", paramsAll.getString("fec_policy"))

        // Legacy/unsupported "low" and "high" MUST NEVER be transmitted on the wire
        val legacyLow = GameBoostConfig(exitRegion = "", fecPolicy = "low").toSetParams()
        assertEquals("auto", legacyLow.getString("exit_region"))
        assertEquals("xor_parity", legacyLow.getString("fec_policy"))

        val legacyHigh = GameBoostConfig(exitRegion = "auto", fecPolicy = "high").toSetParams()
        assertEquals("auto", legacyHigh.getString("exit_region"))
        assertEquals("dual_duplicate", legacyHigh.getString("fec_policy"))

        assertEquals("off", GameBoostConfig(fecPolicy = "off").toSetParams().getString("fec_policy"))
        assertEquals("adaptive", GameBoostConfig.fecUiSelection("auto"))
        assertEquals("xor_parity", GameBoostConfig.fecUiSelection("xor_4"))
        assertEquals("dual_duplicate", GameBoostConfig.fecUiSelection("dual_duplicate"))
    }

    @Test
    fun p103OnlySelectedEmptyOrUninstalledAllowlistRefusesInsteadOfRoutingAllApps() {
        val selfPkg = "fans.itachi.meshharbor"
        val installed = setOf("com.android.chrome", "org.telegram.messenger")

        // Empty selection -> REFUSED (NEVER falls back to DisallowList(self) / ALL!)
        val emptyPlan = evaluatePerAppVpnRouting(
            mode = PerAppVpnMode.ONLY_SELECTED,
            selfPackage = selfPkg,
            selectedPackages = emptySet(),
            isPackageInstalled = { it in installed },
        )
        assertTrue("Empty ONLY_SELECTED must fail closed", emptyPlan is PerAppVpnRoutingPlan.RefuseEmptyAllowList)

        // Only self selected -> REFUSED
        val selfOnlyPlan = evaluatePerAppVpnRouting(
            mode = PerAppVpnMode.ONLY_SELECTED,
            selfPackage = selfPkg,
            selectedPackages = setOf(selfPkg),
            isPackageInstalled = { it in installed },
        )
        assertTrue("Self-only ONLY_SELECTED must fail closed", selfOnlyPlan is PerAppVpnRoutingPlan.RefuseEmptyAllowList)

        // Only uninstalled packages selected -> REFUSED
        val uninstalledPlan = evaluatePerAppVpnRouting(
            mode = PerAppVpnMode.ONLY_SELECTED,
            selfPackage = selfPkg,
            selectedPackages = setOf("com.removed.app1", "com.removed.app2"),
            isPackageInstalled = { it in installed },
        )
        assertTrue("All-uninstalled ONLY_SELECTED must fail closed", uninstalledPlan is PerAppVpnRoutingPlan.RefuseEmptyAllowList)

        // Valid installed selection -> AllowList excluding self
        val validPlan = evaluatePerAppVpnRouting(
            mode = PerAppVpnMode.ONLY_SELECTED,
            selfPackage = selfPkg,
            selectedPackages = setOf(selfPkg, "com.android.chrome", "com.removed.app1"),
            isPackageInstalled = { it in installed },
        )
        assertEquals(PerAppVpnRoutingPlan.AllowList(setOf("com.android.chrome")), validPlan)

        // ALL and BYPASS_SELECTED always exclude self
        assertEquals(
            PerAppVpnRoutingPlan.DisallowList(setOf(selfPkg)),
            evaluatePerAppVpnRouting(PerAppVpnMode.ALL, selfPkg, setOf("com.android.chrome")) { it in installed },
        )
        assertEquals(
            PerAppVpnRoutingPlan.DisallowList(setOf(selfPkg, "com.android.chrome")),
            evaluatePerAppVpnRouting(PerAppVpnMode.BYPASS_SELECTED, selfPkg, setOf("com.android.chrome", "com.missing")) { it in installed },
        )
    }

    @Test
    fun p106DeferredChunkResumeUsesExactResumeChunksContractAndAvoidsCompetingCalls() {
        // Exact wire params for Rust dispatcher `quickdrop.resume_chunks`: ONLY {"transfer_id": ...}
        val resumeParams = MeshHarborRpcPayloads.buildQuickDropResumeChunksParams("tx-big-99")
        assertEquals(1, resumeParams.length())
        assertEquals("tx-big-99", resumeParams.getString("transfer_id"))

        // `quickdrop.send` MUST NOT carry a bogus `resume` field
        val sendParams = MeshHarborRpcPayloads.buildQuickDropSendParams(
            targetDeviceId = "dev-pc",
            kind = "file",
            filePath = "/tmp/big.bin",
            filename = "big.bin",
            transferId = "tx-big-99",
        )
        assertFalse(sendParams.has("resume"))
        assertEquals("tx-big-99", sendParams.getString("transfer_id"))

        val largeBytes = QuickDropQueueStore.QUICK_DROP_INLINE_MAX_BYTES + 1024L
        // MUST NOT emit competing `quickdrop.resume_chunks` when `quickdrop.status` already reports sending or completed!
        assertFalse(
            MeshHarborRpcPayloads.shouldInvokeDeferredChunkResume(
                wasAwaitingAccept = true,
                alreadyResumed = false,
                kind = "file",
                sizeBytes = largeBytes,
                remoteBytesSent = 0L,
                wireStatus = "sending",
            ),
        )
        assertFalse(
            MeshHarborRpcPayloads.shouldInvokeDeferredChunkResume(
                wasAwaitingAccept = true,
                alreadyResumed = false,
                kind = "file",
                sizeBytes = largeBytes,
                remoteBytesSent = largeBytes,
                wireStatus = "completed",
            ),
        )
        // Only triggers once on raw "accepted" for >4 MiB file with bytes remaining
        assertTrue(
            MeshHarborRpcPayloads.shouldInvokeDeferredChunkResume(
                wasAwaitingAccept = true,
                alreadyResumed = false,
                kind = "file",
                sizeBytes = largeBytes,
                remoteBytesSent = 0L,
                wireStatus = "accepted",
            ),
        )
        assertFalse(
            MeshHarborRpcPayloads.shouldInvokeDeferredChunkResume(
                wasAwaitingAccept = true,
                alreadyResumed = true,
                kind = "file",
                sizeBytes = largeBytes,
                remoteBytesSent = 0L,
                wireStatus = "accepted",
            ),
        )
        assertFalse(
            MeshHarborRpcPayloads.shouldInvokeDeferredChunkResume(
                wasAwaitingAccept = true,
                alreadyResumed = false,
                kind = "text",
                sizeBytes = largeBytes,
                remoteBytesSent = 0L,
                wireStatus = "accepted",
            ),
        )
        // P1-09: Recovered persisted SENDING >4 MiB job with authoritative remote "accepted" or
        // "ready_for_chunks" MUST preserve deferred-resume eligibility across interruption!
        assertTrue(
            MeshHarborRpcPayloads.shouldInvokeDeferredChunkResume(
                wasAwaitingAccept = false,
                alreadyResumed = false,
                kind = "file",
                sizeBytes = largeBytes,
                remoteBytesSent = 0L,
                wireStatus = "accepted",
                localStatus = QuickDropJobStatus.SENDING,
            ),
        )
        assertTrue(
            MeshHarborRpcPayloads.shouldInvokeDeferredChunkResume(
                wasAwaitingAccept = false,
                alreadyResumed = false,
                kind = "file",
                sizeBytes = largeBytes,
                remoteBytesSent = 0L,
                wireStatus = "ready_for_chunks",
                localStatus = QuickDropJobStatus.SENDING,
            ),
        )
        // Never resume terminal local jobs or already-streaming remote transfers
        assertFalse(
            MeshHarborRpcPayloads.shouldInvokeDeferredChunkResume(
                wasAwaitingAccept = false,
                alreadyResumed = false,
                kind = "file",
                sizeBytes = largeBytes,
                remoteBytesSent = 0L,
                wireStatus = "accepted",
                localStatus = QuickDropJobStatus.COMPLETED,
            ),
        )
        assertFalse(
            MeshHarborRpcPayloads.shouldInvokeDeferredChunkResume(
                wasAwaitingAccept = false,
                alreadyResumed = false,
                kind = "file",
                sizeBytes = largeBytes,
                remoteBytesSent = 0L,
                wireStatus = "sending",
                localStatus = QuickDropJobStatus.SENDING,
            ),
        )
        assertEquals(QuickDropJobStatus.SENDING, QuickDropJobStatus.fromWire("ready_for_chunks"))
    }

    @Test
    fun p107IncomingQuickDropRequiresVerifiedPathOrPayloadAndRpcParityFields() {
        // Bare offer claiming completed without saved_path MUST NOT verify as completed!
        val bareOffer = QuickDropTransferStatus.fromJson(
            JSONObject(
                """
                {
                  "action": "offer",
                  "transfer_id": "tx-offer-1",
                  "kind": "file",
                  "file_name": "secret.zip",
                  "status": "completed",
                  "bytes_total": 1024
                }
                """.trimIndent(),
            ),
        )
        assertFalse(bareOffer.isVerifiedIncomingCompletion { true })

        // Bare text offer claiming completed MUST ALSO be rejected!
        val bareTextOffer = QuickDropTransferStatus.fromJson(
            JSONObject(
                """
                {
                  "action": "offer",
                  "transfer_id": "tx-offer-text",
                  "kind": "text",
                  "text": "unaccepted preview",
                  "status": "completed"
                }
                """.trimIndent(),
            ),
        )
        assertFalse(bareTextOffer.isVerifiedIncomingCompletion { true })

        // Live Rust materialized incoming text completion (uses `"text"`, omits `"kind"` and synthetic flags!)
        val liveRustTextCompleted = QuickDropTransferStatus.fromJson(
            JSONObject(
                """
                {
                  "ok": true,
                  "transfer_id": "tx-rx-text-1",
                  "status": "completed",
                  "bytes_sent": 11,
                  "bytes_total": 11,
                  "text": "hello world"
                }
                """.trimIndent(),
            ),
        )
        assertEquals("hello world", liveRustTextCompleted.text)
        assertEquals("hello world", liveRustTextCompleted.receivedText)
        assertTrue("Live Rust incoming text completion with non-null 'text' MUST verify as completed", liveRustTextCompleted.isVerifiedIncomingCompletion())

        // Empty non-null materialized text is still recognized; missing text/saved_path (outgoing/unmaterialized) is NOT
        val emptyMaterializedText = QuickDropTransferStatus.fromJson(
            JSONObject("""{"ok":true,"transfer_id":"tx-rx-empty","status":"completed","text":""}"""),
        )
        assertEquals("", emptyMaterializedText.text)
        assertTrue(emptyMaterializedText.isVerifiedIncomingCompletion())

        val bareCompletedWithoutPayload = QuickDropTransferStatus.fromJson(
            JSONObject("""{"ok":true,"transfer_id":"tx-out-1","status":"completed","bytes_sent":128,"bytes_total":128}"""),
        )
        assertFalse(bareCompletedWithoutPayload.isVerifiedIncomingCompletion())

        // Missing file on disk MUST NOT verify as completed!
        val missingFileStatus = QuickDropTransferStatus.fromJson(
            JSONObject(
                """
                {
                  "direction": "incoming",
                  "transfer_id": "tx-rx-2",
                  "kind": "file",
                  "file_name": "report.pdf",
                  "status": "completed",
                  "saved_path": "/nonexistent/report.pdf"
                }
                """.trimIndent(),
            ),
        )
        assertFalse(missingFileStatus.isVerifiedIncomingCompletion { false })
        assertTrue(missingFileStatus.isVerifiedIncomingCompletion { path -> path == "/nonexistent/report.pdf" })

        // Parity: QuickDropPendingRequest parses `is_own_device` and `file_name` falling back to `filename`
        val req1 = QuickDropPendingRequest.fromJson(
            JSONObject(
                """
                {
                  "transfer_id": "tx-pend-1",
                  "sender_device_id": "dev-mac",
                  "sender_device_name": "MacBook Pro",
                  "is_own_device": true,
                  "kind": "file",
                  "file_name": "slides.key",
                  "bytes_total": 2048
                }
                """.trimIndent(),
            ),
        )
        assertTrue(req1.isOwnDevice)
        assertEquals("slides.key", req1.filename)

        val req2 = QuickDropPendingRequest.fromJson(
            JSONObject("""{"transfer_id":"tx-pend-2","filename":"legacy.txt","is_own_device":false}"""),
        )
        assertFalse(req2.isOwnDevice)
        assertEquals("legacy.txt", req2.filename)

        // Parity: QuickDrop send payload includes client-generated transfer_id & stop_viewer includes session_id
        val sendWithTid = MeshHarborRpcPayloads.buildQuickDropSendParams(
            targetDeviceId = "dev-pc",
            kind = "file",
            filePath = "/tmp/big.bin",
            filename = "big.bin",
            transferId = "client-uuid-123",
        )
        assertEquals("client-uuid-123", sendWithTid.getString("transfer_id"))
        assertEquals("sess-42", MeshHarborRpcPayloads.buildStopViewerParams("sess-42").getString("session_id"))
    }

    @Test
    fun p116StopViewerResponsePreservesLocalViewerStateOnSessionMismatch() {
        val mismatch = StopViewerResponse.fromJson(
            JSONObject(
                """
                {
                  "ok": true,
                  "stopped": false,
                  "reason": "session_mismatch",
                  "active_session_id": "sess-B"
                }
                """.trimIndent(),
            ),
        )
        assertTrue(mismatch.isSessionMismatch)
        assertFalse(mismatch.stopped)
        assertEquals("sess-B", mismatch.activeSessionId)
        assertFalse(
            "session_mismatch MUST NEVER reset local viewer state even if owner tokens match",
            mismatch.shouldResetLocalViewerState(
                requestedOwnerToken = 2L,
                currentOwnerToken = 2L,
                latestOwnerToken = 2L,
            ),
        )

        val stoppedOk = StopViewerResponse.fromJson(
            JSONObject("""{"ok":true,"stopped":true,"session_id":"sess-A"}"""),
        )
        assertFalse(stoppedOk.isSessionMismatch)
        assertTrue(stoppedOk.shouldResetLocalViewerState(requestedOwnerToken = 1L, currentOwnerToken = 1L, latestOwnerToken = 1L))
        assertFalse(stoppedOk.shouldResetLocalViewerState(requestedOwnerToken = 1L, currentOwnerToken = 2L, latestOwnerToken = 2L))

        val notRunning = StopViewerResponse.fromJson(
            JSONObject("""{"ok":true,"stopped":false,"reason":"not_running"}"""),
        )
        assertFalse(notRunning.isSessionMismatch)
        assertTrue(notRunning.shouldResetLocalViewerState(requestedOwnerToken = 2L, currentOwnerToken = 2L, latestOwnerToken = 2L))
    }

    @Test
    fun wolPortValidationStrictlyAllowsOnly7Or9() {
        assertEquals(7, MeshHarborRpcPayloads.buildWolWakeParams("t1", "pc1", port = 7).getInt("port"))
        assertEquals(9, MeshHarborRpcPayloads.buildWolWakeParams("t1", "pc1", port = 9).getInt("port"))
        assertFalse(MeshHarborRpcPayloads.buildWolWakeParams("t1", "pc1", port = null).has("port"))

        for (badPort in listOf(0, 1, 8, 22, 80, 443, 65535)) {
            var threw = false
            try {
                MeshHarborRpcPayloads.buildWolWakeParams("t1", "pc1", port = badPort)
            } catch (_: IllegalArgumentException) {
                threw = true
            }
            assertTrue("Expected WoL port $badPort to be rejected", threw)
        }
    }

    @Test
    fun p1R502CentralizedStreamingAndDeferredAcceptanceWireStatusHelpers() {
        // Active streaming aliases (trimmed/lowercased)
        for (raw in listOf("sending", " SENDING ", "in_progress", "In_Progress", "uploading", " UPLOADING", "transferring", "Transferring ")) {
            assertTrue("Expected '$raw' to be active streaming", QuickDropJobStatus.isActiveStreamingWireStatus(raw))
            assertFalse("Active streaming '$raw' MUST NOT be deferred acceptance", QuickDropJobStatus.isDeferredAcceptanceWireStatus(raw))
            assertEquals(QuickDropJobStatus.SENDING, QuickDropJobStatus.fromWire(raw))
        }
        for (nonStreaming in listOf(null, "", "queued", "awaiting_accept", "accepted", "ready_for_chunks", "completed", "failed", "cancelled")) {
            assertFalse("Expected '$nonStreaming' NOT to be active streaming", QuickDropJobStatus.isActiveStreamingWireStatus(nonStreaming))
        }

        // Deferred acceptance aliases (trimmed/lowercased)
        for (raw in listOf("accepted", " ACCEPTED ", "ready_for_chunks", " Ready_For_Chunks")) {
            assertTrue("Expected '$raw' to be deferred acceptance", QuickDropJobStatus.isDeferredAcceptanceWireStatus(raw))
            assertFalse(QuickDropJobStatus.isActiveStreamingWireStatus(raw))
            assertEquals(QuickDropJobStatus.SENDING, QuickDropJobStatus.fromWire(raw))
        }

        // Acceptance-event helper removes transferId on ALL active streaming aliases & terminal statuses
        val acceptedSet = mutableSetOf<String>()
        for (streamingAlias in listOf("sending", "in_progress", "uploading", "transferring", "completed", "ok", "failed", "rejected", "cancelled", "canceled")) {
            QuickDropJobStatus.updateAcceptedTransferIds(acceptedSet, "tx-1", "accepted")
            assertTrue("accepted should add transferId", "tx-1" in acceptedSet)
            QuickDropJobStatus.updateAcceptedTransferIds(acceptedSet, "tx-1", streamingAlias)
            assertFalse("'$streamingAlias' MUST remove transferId from acceptedSet", "tx-1" in acceptedSet)
        }
        QuickDropJobStatus.updateAcceptedTransferIds(acceptedSet, "tx-2", "ready_for_chunks")
        assertTrue("ready_for_chunks should add transferId", "tx-2" in acceptedSet)

        // shouldInvokeDeferredChunkResume MUST reject zero-byte streaming aliases in all local states
        val largeBytes = QuickDropQueueStore.QUICK_DROP_INLINE_MAX_BYTES + 1024L
        for (streamingAlias in listOf("sending", "in_progress", "uploading", "transferring", " UPLOADING ")) {
            assertFalse(
                "Zero-byte '$streamingAlias' MUST NOT invoke deferred resume_chunks",
                MeshHarborRpcPayloads.shouldInvokeDeferredChunkResume(
                    wasAwaitingAccept = true,
                    alreadyResumed = false,
                    kind = "file",
                    sizeBytes = largeBytes,
                    remoteBytesSent = 0L,
                    wireStatus = streamingAlias,
                    localStatus = QuickDropJobStatus.SENDING,
                ),
            )
        }
    }
}
