import Foundation

// MARK: - Core Rust Mirror Types (`crates/mobile-core/src/types.rs`)

public enum MobileOs: String, Codable, Sendable {
    case android
    case ios
}

public enum MemoryProfile: String, Codable, Sendable {
    case android
    case iosExtension = "ios_extension"
}

public enum RouteMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case rule
    case global
    case direct

    public var id: String { rawValue }
}

public enum Ipv6Policy: String, Codable, CaseIterable, Identifiable, Sendable {
    case blockOnV4Only = "block_on_v4_only"
    case allowDirect = "allow_direct"
    case proxy

    public var id: String { rawValue }
}

public enum TemplatePreset: String, Codable, CaseIterable, Identifiable, Sendable {
    case full
    case essential
    case minimal

    public var id: String { rawValue }

    public static func fromWire(_ raw: String?) -> TemplatePreset {
        switch raw?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "essential": return .essential
        case "minimal": return .minimal
        default: return .full
        }
    }
}

public enum VpnGatewayMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case off
    case proxy
    case tun
    case routerMix = "router_mix"

    public var id: String { rawValue }

    public static func fromWire(_ raw: String?) -> VpnGatewayMode {
        switch raw?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "proxy": return .proxy
        case "tun": return .tun
        case "router_mix": return .routerMix
        default: return .off
        }
    }
}

public enum VpnGatewayApplyState: String, Codable, Equatable, Sendable {
    case pending
    case applied
    case failed
}

public enum SmartVpnCatalog {
    public static let featuredGroupNames: [String] = [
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
    ]
}

public struct SelectedPathSummary: Codable, Equatable, Hashable, Sendable {
    public var exitID: String
    public var entryID: String?
    public var entryName: String?
    public var hopNames: [String]?
    public var chainName: String?
    public var protocolName: String
    public var rttMs: UInt32?
    public var mode: String

    enum CodingKeys: String, CodingKey {
        case exitID = "exit_id"
        case entryID = "entry_id"
        case entryName = "entry_name"
        case hopNames = "hop_names"
        case chainName = "chain_name"
        case protocolName = "protocol"
        case rttMs = "rtt_ms"
        case mode
    }

    public init(
        exitID: String,
        entryID: String? = nil,
        entryName: String? = nil,
        hopNames: [String]? = nil,
        chainName: String? = nil,
        protocolName: String = "mhvf1",
        rttMs: UInt32? = nil,
        mode: String = "direct"
    ) {
        self.exitID = exitID
        self.entryID = entryID
        self.entryName = entryName
        self.hopNames = hopNames
        self.chainName = chainName
        self.protocolName = protocolName
        self.rttMs = rttMs
        self.mode = mode
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.exitID = try c.decodeIfPresent(String.self, forKey: .exitID) ?? ""
        self.entryID = try c.decodeIfPresent(String.self, forKey: .entryID)
        self.entryName = try c.decodeIfPresent(String.self, forKey: .entryName)
        self.hopNames = try c.decodeIfPresent([String].self, forKey: .hopNames)
        self.chainName = try c.decodeIfPresent(String.self, forKey: .chainName)
        self.protocolName = try c.decodeIfPresent(String.self, forKey: .protocolName) ?? "mhvf1"
        self.rttMs = try c.decodeIfPresent(UInt32.self, forKey: .rttMs)
        self.mode = try c.decodeIfPresent(String.self, forKey: .mode) ?? "direct"
    }

    public var normalizedHopNames: [String] {
        let cleaned = (hopNames ?? [])
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        if !cleaned.isEmpty {
            return cleaned
        }
        if let entry = entryName?.trimmingCharacters(in: .whitespacesAndNewlines), !entry.isEmpty {
            return [entry]
        }
        return []
    }

    public func formatHopLabel(isChinese: Bool) -> String {
        let hops = normalizedHopNames
        if hops.count > 1 {
            let chain = hops.joined(separator: " → ")
            return isChinese ? "经 \(chain)" : "via \(chain)"
        }
        if let single = hops.first {
            return isChinese ? "经 \(single)" : "via \(single)"
        }
        if let entryID, !entryID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return isChinese ? "经 \(entryID)" : "via \(entryID)"
        }
        let loweredMode = mode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if loweredMode == "relay" || loweredMode == "pin_chain" || loweredMode == "chain" {
            return isChinese ? "中转" : "Relay"
        }
        return isChinese ? "直连" : "Direct"
    }

    public static func formatProtocol(_ raw: String) -> String {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "vless-reality", "vless_reality": return "REALITY"
        case "hysteria2": return "Hy2"
        case "ss2022": return "SS2022"
        case "mhvf1": return "MHVF"
        case "wireguard": return "WG"
        default: return raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        }
    }

    public func formatPillLabel(exitName: String, isChinese: Bool) -> String {
        let stripped = exitName.hasPrefix("📍 ") ? String(exitName.dropFirst(2)) : exitName
        let cleanExit: String
        if stripped.isEmpty || SmartPathDisplayHelper.isRawCandidateTag(stripped) {
            cleanExit = exitID
        } else {
            cleanExit = stripped
        }
        let hop = formatHopLabel(isChinese: isChinese)
        let proto = Self.formatProtocol(protocolName)
        let rtt = rttMs.map { " · \($0) ms" } ?? ""
        return "📍 \(cleanExit) · \(hop) · \(proto)\(rtt)"
    }

    public func formatCompactHint(isChinese: Bool) -> String {
        let hop = formatHopLabel(isChinese: isChinese)
        return "\(hop) · \(Self.formatProtocol(protocolName))"
    }
}

public enum SmartPathDisplayHelper {
    public static let mainGroupName = "🚀 节点选择"
    /// Canonical Rust `MESHHARBOR_EXIT_GROUP` identifier (`crates/vpn-core/src/subscription.rs`).
    public static let meshHarborExitGroupName = "MeshHarbor Exit"

    public static func formatProtocolFull(_ raw: String) -> String {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "vless-reality", "vless_reality", "reality": return "VLESS-REALITY"
        case "hysteria2", "hy2": return "Hysteria2"
        case "ss2022": return "SS2022"
        case "mhvf1", "mhvf": return "MHVF"
        case "wireguard", "wg": return "WireGuard"
        default: return raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        }
    }

    /// True if `raw` is an internal vpn-core candidate outbound tag such as
    /// `direct:<exit_id>:<proto>:<port>` or `transit:<entry_id>:<exit_id>:<proto>:<port>`.
    public static func isRawCandidateTag(_ raw: String?) -> Bool {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return false
        }
        let parts = trimmed.split(separator: ":", omittingEmptySubsequences: false)
        return (parts.count == 4 && parts[0] == "direct")
            || (parts.count == 5 && (parts[0] == "transit" || parts[0] == "entry"))
    }

    private struct ParsedCandidateTag {
        let mode: String
        let entryID: String?
        let exitID: String
        let protocolName: String
    }

    private static func parseRawCandidateTag(_ raw: String) -> ParsedCandidateTag? {
        let parts = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .split(separator: ":", omittingEmptySubsequences: false)
            .map(String.init)
        if parts.count == 4, parts[0] == "direct", !parts[1].isEmpty {
            return ParsedCandidateTag(mode: "direct", entryID: nil, exitID: parts[1], protocolName: parts[2])
        }
        if parts.count == 5, (parts[0] == "transit" || parts[0] == "entry"), !parts[2].isEmpty {
            return ParsedCandidateTag(
                mode: "transit",
                entryID: parts[1].isEmpty ? nil : parts[1],
                exitID: parts[2],
                protocolName: parts[3]
            )
        }
        return nil
    }

    public static func resolveGroupSelectionLeaf(
        groups: [ProxyGroupItem],
        groupName: String = mainGroupName,
        maxDepth: Int = 6
    ) -> String? {
        let byName = Dictionary(uniqueKeysWithValues: groups.map { ($0.name, $0) })
        var current = byName[groupName]?.selected?.trimmingCharacters(in: .whitespacesAndNewlines)
        var visited = Set<String>([groupName])
        for _ in 0..<maxDepth {
            guard let target = current, !target.isEmpty else { return nil }
            guard let nested = byName[target], visited.insert(target).inserted else {
                return target
            }
            current = nested.selected?.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return current
    }

    private static func findExitNode(
        topology: VpnSmartTopology?,
        target: String
    ) -> VpnTopologyExitNode? {
        guard let topo = topology else { return nil }
        let trimmed = target.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let stripped = trimmed.hasPrefix("📍 ") ? String(trimmed.dropFirst(2)) : trimmed
        return topo.exits.first { exit in
            exit.nodeID == trimmed
                || exit.agentID == trimmed
                || exit.displayName == trimmed
                || exit.name == stripped
        }
    }

    private static func formatExitWithRegion(_ exit: VpnTopologyExitNode) -> String {
        let region = exit.region.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        if !region.isEmpty && region != "OTHER" {
            return "\(exit.name) (\(region))"
        }
        return exit.name
    }

    /// Resolves the active `SelectedPathSummary` for the currently selected `"🚀 节点选择"` target,
    /// avoiding stale fallbacks when switching between exit nodes or regional groups.
    public static func resolveActiveSmartPath(
        topology: VpnSmartTopology?,
        nativeGroups: [ProxyGroupItem],
        selectedPaths: [SelectedPathSummary],
        reportedActivePath: SelectedPathSummary?
    ) -> SelectedPathSummary? {
        if let leaf = resolveGroupSelectionLeaf(groups: nativeGroups, groupName: mainGroupName) {
            let upper = leaf.uppercased()
            if upper == "DIRECT" || upper == "REJECT" {
                return nil
            }
            if let exit = findExitNode(topology: topology, target: leaf) {
                if let reported = reportedActivePath, reported.exitID == exit.nodeID {
                    return reported
                }
                if let matched = selectedPaths.first(where: { $0.exitID == exit.nodeID }) {
                    return matched
                }
                return SelectedPathSummary(
                    exitID: exit.nodeID,
                    entryID: nil,
                    entryName: nil,
                    protocolName: "vless-reality",
                    rttMs: nil,
                    mode: "direct"
                )
            }
            if let parsed = parseRawCandidateTag(leaf) {
                if let matched = selectedPaths.first(where: { $0.exitID == parsed.exitID }) {
                    return matched
                }
                return SelectedPathSummary(
                    exitID: parsed.exitID,
                    entryID: parsed.entryID,
                    entryName: nil,
                    protocolName: parsed.protocolName,
                    rttMs: nil,
                    mode: parsed.mode
                )
            }
        }
        return reportedActivePath ?? selectedPaths.first
    }

    /// Scrubs any raw vpn-core candidate tag (`direct:<id>:<proto>:<port>`) into a human-friendly
    /// exit display name (e.g. `hyonix-tokyo-e2e (JP) · VLESS-REALITY`).
    public static func formatFriendlyOutboundDisplay(
        raw: String?,
        topology: VpnSmartTopology?,
        nativeGroups: [ProxyGroupItem],
        selectedPaths: [SelectedPathSummary],
        activePath: SelectedPathSummary?,
        isChinese: Bool
    ) -> String? {
        let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !trimmed.isEmpty, let parsed = parseRawCandidateTag(trimmed) {
            let exit = findExitNode(topology: topology, target: parsed.exitID)
            let exitLabel = exit.map(formatExitWithRegion) ?? parsed.exitID
            let proto = formatProtocolFull(parsed.protocolName)
            let matchedPath = (activePath?.exitID == parsed.exitID ? activePath : nil)
                ?? selectedPaths.first(where: { $0.exitID == parsed.exitID })
            if let matchedPath, !matchedPath.normalizedHopNames.isEmpty {
                let via = matchedPath.formatHopLabel(isChinese: isChinese)
                return "\(exitLabel) · \(via) · \(proto)"
            }
            return "\(exitLabel) · \(proto)"
        }
        if !trimmed.isEmpty {
            let upper = trimmed.uppercased()
            if upper == "DIRECT" {
                return isChinese ? "直连" : "Direct"
            }
            if upper == "REJECT" {
                return isChinese ? "已拦截" : "Blocked"
            }
            if let exit = findExitNode(topology: topology, target: trimmed) {
                let exitLabel = formatExitWithRegion(exit)
                let path = (activePath?.exitID == exit.nodeID ? activePath : nil)
                    ?? selectedPaths.first(where: { $0.exitID == exit.nodeID })
                if let path {
                    let proto = formatProtocolFull(path.protocolName)
                    if !path.normalizedHopNames.isEmpty {
                        let via = path.formatHopLabel(isChinese: isChinese)
                        return "\(exitLabel) · \(via) · \(proto)"
                    }
                    return "\(exitLabel) · \(proto)"
                }
                return exitLabel
            }
            return trimmed
        }
        if let path = resolveActiveSmartPath(
            topology: topology,
            nativeGroups: nativeGroups,
            selectedPaths: selectedPaths,
            reportedActivePath: activePath
        ) {
            let exit = findExitNode(topology: topology, target: path.exitID)
            let exitLabel = exit.map(formatExitWithRegion) ?? path.exitID
            let proto = formatProtocolFull(path.protocolName)
            if !path.normalizedHopNames.isEmpty {
                let via = path.formatHopLabel(isChinese: isChinese)
                return "\(exitLabel) · \(via) · \(proto)"
            }
            return "\(exitLabel) · \(proto)"
        }
        return nil
    }
}

public struct VpnTopologyExitNode: Codable, Identifiable, Equatable, Hashable, Sendable {
    public var nodeID: String
    public var agentID: String?
    public var name: String
    public var overlayIP: String
    public var region: String
    public var regionLabel: String?
    public var online: Bool
    public var supportsUDP: Bool
    public var supportsIPv6: Bool

    public var id: String { nodeID }
    public var displayName: String { "📍 \(name)" }

    enum CodingKeys: String, CodingKey {
        case nodeID = "node_id"
        case agentID = "agent_id"
        case name
        case overlayIP = "overlay_ip"
        case region
        case regionLabel = "region_label"
        case online
        case supportsUDP = "supports_udp"
        case supportsIPv6 = "supports_ipv6"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.nodeID = try c.decodeIfPresent(String.self, forKey: .nodeID) ?? ""
        self.agentID = try c.decodeIfPresent(String.self, forKey: .agentID)
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? "Exit"
        self.overlayIP = try c.decodeIfPresent(String.self, forKey: .overlayIP) ?? ""
        self.region = try c.decodeIfPresent(String.self, forKey: .region) ?? ""
        self.regionLabel = try c.decodeIfPresent(String.self, forKey: .regionLabel)
        self.online = try c.decodeIfPresent(Bool.self, forKey: .online) ?? true
        self.supportsUDP = try c.decodeIfPresent(Bool.self, forKey: .supportsUDP) ?? true
        self.supportsIPv6 = try c.decodeIfPresent(Bool.self, forKey: .supportsIPv6) ?? false
    }
}

public struct VpnRegionGroup: Codable, Identifiable, Equatable, Hashable, Sendable {
    public var region: String
    public var label: String
    public var exitNodeIDs: [String]
    public var onlineCount: Int

    public var id: String { region }

    enum CodingKeys: String, CodingKey {
        case region
        case label
        case exitNodeIDs = "exit_node_ids"
        case onlineCount = "online_count"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.region = try c.decodeIfPresent(String.self, forKey: .region) ?? "OTHER"
        self.label = try c.decodeIfPresent(String.self, forKey: .label) ?? self.region
        self.exitNodeIDs = try c.decodeIfPresent([String].self, forKey: .exitNodeIDs) ?? []
        self.onlineCount = try c.decodeIfPresent(Int.self, forKey: .onlineCount) ?? 0
    }
}

public struct VpnUserProfileWire: Codable, Equatable, Sendable {
    public var routeMode: RouteMode
    public var templatePreset: TemplatePreset
    public var groupSelections: [String: String]
    public var customRules: [String]
    public var adblockEnabled: Bool
    public var cnBypass: Bool
    public var ipv6Policy: String
    public var revision: UInt64

    enum CodingKeys: String, CodingKey {
        case routeMode = "route_mode"
        case templatePreset = "template_preset"
        case groupSelections = "group_selections"
        case customRules = "custom_rules"
        case adblockEnabled = "adblock_enabled"
        case cnBypass = "cn_bypass"
        case ipv6Policy = "ipv6_policy"
        case revision
    }

    public init(
        routeMode: RouteMode = .rule,
        templatePreset: TemplatePreset = .full,
        groupSelections: [String: String] = [:],
        customRules: [String] = [],
        adblockEnabled: Bool = false,
        cnBypass: Bool = true,
        ipv6Policy: String = "prefer_ipv4",
        revision: UInt64 = 0
    ) {
        self.routeMode = routeMode
        self.templatePreset = templatePreset
        self.groupSelections = groupSelections
        self.customRules = customRules
        self.adblockEnabled = adblockEnabled
        self.cnBypass = cnBypass
        self.ipv6Policy = ipv6Policy
        self.revision = revision
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.routeMode = try c.decodeIfPresent(RouteMode.self, forKey: .routeMode) ?? .rule
        let presetStr = try c.decodeIfPresent(String.self, forKey: .templatePreset)
        self.templatePreset = TemplatePreset.fromWire(presetStr)
        self.groupSelections = try c.decodeIfPresent([String: String].self, forKey: .groupSelections) ?? [:]
        self.customRules = try c.decodeIfPresent([String].self, forKey: .customRules) ?? []
        self.adblockEnabled = try c.decodeIfPresent(Bool.self, forKey: .adblockEnabled) ?? false
        self.cnBypass = try c.decodeIfPresent(Bool.self, forKey: .cnBypass) ?? true
        self.ipv6Policy = try c.decodeIfPresent(String.self, forKey: .ipv6Policy) ?? "prefer_ipv4"
        self.revision = try c.decodeIfPresent(UInt64.self, forKey: .revision) ?? 0
    }
}

public struct VpnManageableGatewaySummary: Codable, Identifiable, Equatable, Hashable, Sendable {
    public var agentID: String
    public var name: String
    public var online: Bool
    public var enabled: Bool
    public var gatewayMode: VpnGatewayMode
    public var desiredRev: UInt64
    public var appliedRev: UInt64
    public var applyState: VpnGatewayApplyState
    public var firewallBackend: String?
    public var gatewayModes: [String]

    public var id: String { agentID }

    enum CodingKeys: String, CodingKey {
        case agentID = "agent_id"
        case name
        case online
        case enabled
        case gatewayMode = "gateway_mode"
        case desiredRev = "desired_rev"
        case appliedRev = "applied_rev"
        case applyState = "apply_state"
        case firewallBackend = "firewall_backend"
        case gatewayModes = "gateway_modes"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.agentID = try c.decodeIfPresent(String.self, forKey: .agentID) ?? ""
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? "Router"
        self.online = try c.decodeIfPresent(Bool.self, forKey: .online) ?? false
        self.enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        let modeStr = try c.decodeIfPresent(String.self, forKey: .gatewayMode)
        self.gatewayMode = VpnGatewayMode.fromWire(modeStr)
        self.desiredRev = try c.decodeIfPresent(UInt64.self, forKey: .desiredRev) ?? 0
        self.appliedRev = try c.decodeIfPresent(UInt64.self, forKey: .appliedRev) ?? 0
        self.applyState = try c.decodeIfPresent(VpnGatewayApplyState.self, forKey: .applyState) ?? .pending
        self.firewallBackend = try c.decodeIfPresent(String.self, forKey: .firewallBackend)
        self.gatewayModes = try c.decodeIfPresent([String].self, forKey: .gatewayModes) ?? []
    }
}

public struct VpnSmartTopology: Codable, Equatable, Sendable {
    public var tenantID: String
    public var userID: String
    public var isAdmin: Bool
    public var allowDirectExit: Bool
    public var exits: [VpnTopologyExitNode]
    public var regions: [VpnRegionGroup]
    public var credentialRev: UInt64
    public var expiresAtMs: UInt64
    public var profile: VpnUserProfileWire
    public var manageableGateways: [VpnManageableGatewaySummary]

    enum CodingKeys: String, CodingKey {
        case tenantID = "tenant_id"
        case userID = "user_id"
        case isAdmin = "is_admin"
        case allowDirectExit = "allow_direct_exit"
        case exits
        case regions
        case credentialRev = "credential_rev"
        case expiresAtMs = "expires_at_ms"
        case profile
        case manageableGateways = "manageable_gateways"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.tenantID = try c.decodeIfPresent(String.self, forKey: .tenantID) ?? ""
        self.userID = try c.decodeIfPresent(String.self, forKey: .userID) ?? ""
        self.isAdmin = try c.decodeIfPresent(Bool.self, forKey: .isAdmin) ?? false
        self.allowDirectExit = try c.decodeIfPresent(Bool.self, forKey: .allowDirectExit) ?? false
        self.exits = try c.decodeIfPresent([VpnTopologyExitNode].self, forKey: .exits) ?? []
        self.regions = try c.decodeIfPresent([VpnRegionGroup].self, forKey: .regions) ?? []
        self.credentialRev = try c.decodeIfPresent(UInt64.self, forKey: .credentialRev) ?? 0
        self.expiresAtMs = try c.decodeIfPresent(UInt64.self, forKey: .expiresAtMs) ?? 0
        self.profile = try c.decodeIfPresent(VpnUserProfileWire.self, forKey: .profile) ?? VpnUserProfileWire()
        self.manageableGateways = try c.decodeIfPresent([VpnManageableGatewaySummary].self, forKey: .manageableGateways) ?? []
    }
}

public struct VpnGatewayCaps: Codable, Equatable, Sendable {
    public var gatewayModes: [String]
    public var firewallBackend: String?

    enum CodingKeys: String, CodingKey {
        case gatewayModes = "gateway_modes"
        case firewallBackend = "firewall_backend"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.gatewayModes = try c.decodeIfPresent([String].self, forKey: .gatewayModes) ?? []
        self.firewallBackend = try c.decodeIfPresent(String.self, forKey: .firewallBackend)
    }
}

public struct VpnGatewayActivePath: Codable, Equatable, Hashable, Sendable {
    public var group: String
    public var target: String
    public var exitNodeID: String?
    public var entryNodeID: String?
    public var transport: String
    public var rttMs: UInt32?
    public var healthy: Bool

    enum CodingKeys: String, CodingKey {
        case group
        case target
        case exitNodeID = "exit_node_id"
        case entryNodeID = "entry_node_id"
        case transport
        case rttMs = "rtt_ms"
        case healthy
    }
}

public struct VpnGatewayStatus: Codable, Identifiable, Equatable, Sendable {
    public var tenantID: String
    public var agentID: String
    public var agentName: String
    public var online: Bool
    public var desiredRev: UInt64
    public var enabled: Bool
    public var gatewayMode: VpnGatewayMode
    public var routeMode: RouteMode
    public var templatePreset: TemplatePreset
    public var groupSelections: [String: String]
    public var customRules: [String]
    public var lanFailPolicy: String
    public var cnBypass: Bool
    public var ipv6Redir: Bool
    public var adblockEnabled: Bool
    public var dnsPort: UInt16
    public var allowLanProxy: Bool
    public var entitlementUserID: String
    public var appliedRev: UInt64
    public var applyState: VpnGatewayApplyState
    public var applyError: String?
    public var appliedAt: String?
    public var activePaths: [VpnGatewayActivePath]
    public var liveCaps: VpnGatewayCaps?

    public var id: String { agentID }

    enum CodingKeys: String, CodingKey {
        case tenantID = "tenant_id"
        case agentID = "agent_id"
        case agentName = "agent_name"
        case online
        case desiredRev = "desired_rev"
        case enabled
        case gatewayMode = "gateway_mode"
        case routeMode = "route_mode"
        case templatePreset = "template_preset"
        case groupSelections = "group_selections"
        case customRules = "custom_rules"
        case lanFailPolicy = "lan_fail_policy"
        case cnBypass = "cn_bypass"
        case ipv6Redir = "ipv6_redir"
        case adblockEnabled = "adblock_enabled"
        case dnsPort = "dns_port"
        case allowLanProxy = "allow_lan_proxy"
        case entitlementUserID = "entitlement_user_id"
        case appliedRev = "applied_rev"
        case applyState = "apply_state"
        case applyError = "apply_error"
        case appliedAt = "applied_at"
        case activePaths = "active_paths"
        case liveCaps = "live_caps"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.tenantID = try c.decodeIfPresent(String.self, forKey: .tenantID) ?? ""
        self.agentID = try c.decodeIfPresent(String.self, forKey: .agentID) ?? ""
        self.agentName = try c.decodeIfPresent(String.self, forKey: .agentName) ?? "Router"
        self.online = try c.decodeIfPresent(Bool.self, forKey: .online) ?? false
        self.desiredRev = try c.decodeIfPresent(UInt64.self, forKey: .desiredRev) ?? 0
        self.enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        self.gatewayMode = VpnGatewayMode.fromWire(try c.decodeIfPresent(String.self, forKey: .gatewayMode))
        self.routeMode = try c.decodeIfPresent(RouteMode.self, forKey: .routeMode) ?? .rule
        self.templatePreset = TemplatePreset.fromWire(try c.decodeIfPresent(String.self, forKey: .templatePreset))
        self.groupSelections = try c.decodeIfPresent([String: String].self, forKey: .groupSelections) ?? [:]
        self.customRules = try c.decodeIfPresent([String].self, forKey: .customRules) ?? []
        self.lanFailPolicy = try c.decodeIfPresent(String.self, forKey: .lanFailPolicy) ?? "availability_first"
        self.cnBypass = try c.decodeIfPresent(Bool.self, forKey: .cnBypass) ?? true
        self.ipv6Redir = try c.decodeIfPresent(Bool.self, forKey: .ipv6Redir) ?? false
        self.adblockEnabled = try c.decodeIfPresent(Bool.self, forKey: .adblockEnabled) ?? false
        self.dnsPort = try c.decodeIfPresent(UInt16.self, forKey: .dnsPort) ?? 5353
        self.allowLanProxy = try c.decodeIfPresent(Bool.self, forKey: .allowLanProxy) ?? false
        self.entitlementUserID = try c.decodeIfPresent(String.self, forKey: .entitlementUserID) ?? ""
        self.appliedRev = try c.decodeIfPresent(UInt64.self, forKey: .appliedRev) ?? 0
        self.applyState = try c.decodeIfPresent(VpnGatewayApplyState.self, forKey: .applyState) ?? .pending
        self.applyError = try c.decodeIfPresent(String.self, forKey: .applyError)
        self.appliedAt = try c.decodeIfPresent(String.self, forKey: .appliedAt)
        self.activePaths = try c.decodeIfPresent([VpnGatewayActivePath].self, forKey: .activePaths) ?? []
        self.liveCaps = try c.decodeIfPresent(VpnGatewayCaps.self, forKey: .liveCaps)
    }

    public func toUpdateParams() -> [String: Any] {
        var params: [String: Any] = [
            "agent_id": agentID,
            "expected_desired_rev": desiredRev,
            "enabled": enabled,
            "gateway_mode": gatewayMode.rawValue,
            "route_mode": routeMode.rawValue,
            "template_preset": templatePreset.rawValue,
            "group_selections": groupSelections,
            "custom_rules": customRules,
            "lan_fail_policy": lanFailPolicy,
            "cn_bypass": cnBypass,
            "ipv6_redir": ipv6Redir,
            "adblock_enabled": adblockEnabled,
            "dns_port": max(Int(dnsPort), 1),
            "allow_lan_proxy": allowLanProxy,
        ]
        if !entitlementUserID.isEmpty {
            params["entitlement_user_id"] = entitlementUserID
        }
        return params
    }
}

public struct VpnGatewayProbeItem: Codable, Identifiable, Equatable, Sendable {
    public var targetID: String
    public var entryNodeID: String?
    public var transport: String?
    public var rttMs: UInt32?
    public var ok: Bool
    public var error: String?

    public var id: String { "\(targetID)-\(entryNodeID ?? "direct")-\(transport ?? "")" }

    enum CodingKeys: String, CodingKey {
        case targetID = "target_id"
        case entryNodeID = "entry_node_id"
        case transport
        case rttMs = "rtt_ms"
        case ok
        case error
    }
}

public struct VpnGatewayProbeResult: Codable, Equatable, Sendable {
    public var requestID: String
    public var results: [VpnGatewayProbeItem]
    public var error: String?

    enum CodingKeys: String, CodingKey {
        case requestID = "request_id"
        case results
        case error
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.requestID = try c.decodeIfPresent(String.self, forKey: .requestID) ?? ""
        self.results = try c.decodeIfPresent([VpnGatewayProbeItem].self, forKey: .results) ?? []
        self.error = try c.decodeIfPresent(String.self, forKey: .error)
    }
}

public struct DeviceLoginChallenge: Codable, Sendable {
    public var loginID: String?
    public var deviceCode: String
    public var userCode: String
    public var verificationURI: String
    public var verificationURIComplete: String
    public var expiresIn: Int64
    public var interval: UInt64

    enum CodingKeys: String, CodingKey {
        case loginID = "login_id"
        case deviceCode = "device_code"
        case userCode = "user_code"
        case verificationURI = "verification_uri"
        case verificationURIComplete = "verification_uri_complete"
        case expiresIn = "expires_in"
        case interval
    }
}

public struct InvitePreviewInfo: Codable, Sendable {
    public var tenantID: String?
    public var org: String?
    public var inviter: String?
    public var accessUntilMs: Int64?
    public var gpuServer: Bool?

    enum CodingKeys: String, CodingKey {
        case tenantID = "tenant_id"
        case org
        case inviter
        case accessUntilMs = "access_until_ms"
        case gpuServer = "gpu_server"
    }
}

/// Dual-identity credentials persisted strictly in Shared Keychain (Codex P0-1).
/// NEVER written to App Group files or UserDefaults.
public struct AccountProfile: Codable, Identifiable, Equatable, Sendable {
    public var id: String
    public var label: String
    public var serverURL: String
    public var email: String?
    public var userID: String?
    public var tenantID: String?
    public var userAccessToken: String?
    public var userRefreshToken: String?
    public var agentID: String?
    public var agentToken: String?
    public var machineID: String
    public var deviceName: String
    public var isInviteOnly: Bool
    public var inviteID: String?
    public var inviteAccessUntilMs: Int64?
    public var wgPrivateKeyB64: String?

    enum CodingKeys: String, CodingKey {
        case id
        case label
        case serverURL = "server_url"
        case email
        case userID = "user_id"
        case tenantID = "tenant_id"
        case userAccessToken = "user_access_token"
        case userRefreshToken = "user_refresh_token"
        case agentID = "agent_id"
        case agentToken = "agent_token"
        case machineID = "machine_id"
        case deviceName = "device_name"
        case isInviteOnly = "is_invite_only"
        case inviteID = "invite_id"
        case inviteAccessUntilMs = "invite_access_until_ms"
        case wgPrivateKeyB64 = "wg_private_key_b64"
    }

    public init(
        id: String = UUID().uuidString,
        label: String = "MeshHarbor",
        serverURL: String = AppGroupConstants.defaultServerURL,
        email: String? = nil,
        userID: String? = nil,
        tenantID: String? = nil,
        userAccessToken: String? = nil,
        userRefreshToken: String? = nil,
        agentID: String? = nil,
        agentToken: String? = nil,
        machineID: String = UUID().uuidString,
        deviceName: String = "iPhone",
        isInviteOnly: Bool = false,
        inviteID: String? = nil,
        inviteAccessUntilMs: Int64? = nil,
        wgPrivateKeyB64: String? = nil
    ) {
        self.id = id
        self.label = label
        self.serverURL = serverURL
        self.email = email
        self.userID = userID
        self.tenantID = tenantID
        self.userAccessToken = userAccessToken
        self.userRefreshToken = userRefreshToken
        self.agentID = agentID
        self.agentToken = agentToken
        self.machineID = machineID
        self.deviceName = deviceName
        self.isInviteOnly = isInviteOnly
        self.inviteID = inviteID
        self.inviteAccessUntilMs = inviteAccessUntilMs
        self.wgPrivateKeyB64 = wgPrivateKeyB64
    }

    public var isSignedIn: Bool {
        (userAccessToken != nil && !(userAccessToken?.isEmpty ?? true))
            || (agentToken != nil && !(agentToken?.isEmpty ?? true))
    }

    public var hasAgentIdentity: Bool {
        agentToken != nil && !(agentToken?.isEmpty ?? true)
    }

    public var hasUserIdentity: Bool {
        userAccessToken != nil && !(userAccessToken?.isEmpty ?? true)
    }
}

public struct EngineStatusSnapshot: Codable, Equatable, Sendable {
    public var connected: Bool
    public var phase: String
    public var selfOverlayIP: String?
    public var routeMode: String
    public var activeExitOrProxy: String?
    public var txBytes: UInt64
    public var rxBytes: UInt64
    public var txBps: UInt64
    public var rxBps: UInt64
    public var activeTcpFlows: Int
    public var activeUdpFlows: Int
    public var meshPeersOnline: Int
    public var derpConnected: Bool
    public var lastError: String?
    public var activePath: SelectedPathSummary?

    enum CodingKeys: String, CodingKey {
        case connected
        case phase
        case selfOverlayIP = "self_overlay_ip"
        case routeMode = "route_mode"
        case activeExitOrProxy = "active_exit_or_proxy"
        case txBytes = "tx_bytes"
        case rxBytes = "rx_bytes"
        case txBps = "tx_bps"
        case rxBps = "rx_bps"
        case activeTcpFlows = "active_tcp_flows"
        case activeUdpFlows = "active_udp_flows"
        case meshPeersOnline = "mesh_peers_online"
        case derpConnected = "derp_connected"
        case lastError = "last_error"
        case activePath = "active_path"
    }

    public init(
        connected: Bool = false,
        phase: String = "disconnected",
        selfOverlayIP: String? = nil,
        routeMode: String = RouteMode.rule.rawValue,
        activeExitOrProxy: String? = nil,
        txBytes: UInt64 = 0,
        rxBytes: UInt64 = 0,
        txBps: UInt64 = 0,
        rxBps: UInt64 = 0,
        activeTcpFlows: Int = 0,
        activeUdpFlows: Int = 0,
        meshPeersOnline: Int = 0,
        derpConnected: Bool = false,
        lastError: String? = nil,
        activePath: SelectedPathSummary? = nil
    ) {
        self.connected = connected
        self.phase = phase
        self.selfOverlayIP = selfOverlayIP
        self.routeMode = routeMode
        self.activeExitOrProxy = activeExitOrProxy
        self.txBytes = txBytes
        self.rxBytes = rxBytes
        self.txBps = txBps
        self.rxBps = rxBps
        self.activeTcpFlows = activeTcpFlows
        self.activeUdpFlows = activeUdpFlows
        self.meshPeersOnline = meshPeersOnline
        self.derpConnected = derpConnected
        self.lastError = lastError
        self.activePath = activePath
    }
}

public struct VpnStartConfig: Codable, Equatable, Sendable {
    public var routeMode: RouteMode
    public var ipv6Policy: Ipv6Policy
    public var activeGroup: String
    public var activeOutbound: String?
    public var enableFakeIP: Bool
    public var enableAdblock: Bool
    public var domesticDNS: [String]
    public var remoteDNS: [String]
    public var compiledProfileJSON: String?
    public var customRules: [String]

    enum CodingKeys: String, CodingKey {
        case routeMode = "route_mode"
        case ipv6Policy = "ipv6_policy"
        case activeGroup = "active_group"
        case activeOutbound = "active_outbound"
        case enableFakeIP = "enable_fake_ip"
        case enableAdblock = "enable_adblock"
        case domesticDNS = "domestic_dns"
        case remoteDNS = "remote_dns"
        case compiledProfileJSON = "compiled_profile_json"
        case customRules = "custom_rules"
    }

    public init(
        routeMode: RouteMode = .rule,
        ipv6Policy: Ipv6Policy = .blockOnV4Only,
        activeGroup: String = "Proxy",
        activeOutbound: String? = nil,
        enableFakeIP: Bool = true,
        enableAdblock: Bool = false,
        domesticDNS: [String] = ["223.5.5.5:53", "119.29.29.29:53"],
        remoteDNS: [String] = ["1.1.1.1:53", "8.8.8.8:53"],
        compiledProfileJSON: String? = nil,
        customRules: [String] = []
    ) {
        self.routeMode = routeMode
        self.ipv6Policy = ipv6Policy
        self.activeGroup = activeGroup
        self.activeOutbound = activeOutbound
        self.enableFakeIP = enableFakeIP
        self.enableAdblock = enableAdblock
        self.domesticDNS = domesticDNS
        self.remoteDNS = remoteDNS
        self.compiledProfileJSON = compiledProfileJSON
        self.customRules = customRules
    }
}

public struct ExitNodeCandidate: Codable, Identifiable, Equatable, Hashable, Sendable {
    public var nodeID: String
    public var name: String
    public var overlayIP: String
    public var online: Bool
    public var rttMs: UInt32?

    public var id: String { nodeID }

    enum CodingKeys: String, CodingKey {
        case nodeID = "node_id"
        case name
        case overlayIP = "overlay_ip"
        case online
        case rttMs = "rtt_ms"
    }
}

public struct RcHostConfig: Codable, Sendable {
    public var os: MobileOs
    public var widthPx: UInt32
    public var heightPx: UInt32
    /// MUST strictly remain `false` on iOS.
    public var allowInput: Bool

    enum CodingKeys: String, CodingKey {
        case os
        case widthPx = "width_px"
        case heightPx = "height_px"
        case allowInput = "allow_input"
    }

    public init(widthPx: UInt32, heightPx: UInt32) {
        self.os = .ios
        self.widthPx = widthPx
        self.heightPx = heightPx
        self.allowInput = false
    }
}

public struct RcViewerConfig: Codable, Sendable {
    public var serverURL: String
    public var userAccessToken: String
    public var tenantID: String
    public var targetAgentID: String
    public var audioEnabled: Bool

    enum CodingKeys: String, CodingKey {
        case serverURL = "server_url"
        case userAccessToken = "user_access_token"
        case tenantID = "tenant_id"
        case targetAgentID = "target_agent_id"
        case audioEnabled = "audio_enabled"
    }
}

public struct AnnotateCommand: Codable, Sendable {
    public var kind: String
    public var color: String
    public var points: [[Float]]
    public var ttlMs: UInt32

    enum CodingKeys: String, CodingKey {
        case kind
        case color
        case points
        case ttlMs = "ttl_ms"
    }

    public init(kind: String, color: String = "#FF3B30", points: [[Float]] = [], ttlMs: UInt32 = 4000) {
        self.kind = kind
        self.color = color
        self.points = Array(points.prefix(64))
        self.ttlMs = min(max(ttlMs, 500), 8000)
    }
}

// MARK: - App Group Versioned Snapshot (Non-Secret)

/// Versioned, atomic compiled VPN configuration written by Main App into App Group
/// and consumed read-only by `MeshHarborTunnel` so zero YAML/URI parsing runs in extension.
public struct VpnCompiledSnapshot: Codable, Equatable, Sendable {
    public static let currentSchemaVersion = 1

    public var schemaVersion: Int
    public var revision: UInt64
    public var updatedAtMs: Int64
    public var activeAccountID: String?
    public var magicDomain: String
    public var overlayCIDR: String
    public var vpnConfig: VpnStartConfig
    public var subscriptions: [SubscriptionSummary]
    public var proxyGroups: [ProxyGroupItem]

    public init(
        schemaVersion: Int = VpnCompiledSnapshot.currentSchemaVersion,
        revision: UInt64 = 1,
        updatedAtMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000),
        activeAccountID: String? = nil,
        magicDomain: String = "meshharbor.internal",
        overlayCIDR: String = "100.64.0.0/10",
        vpnConfig: VpnStartConfig = VpnStartConfig(),
        subscriptions: [SubscriptionSummary] = [],
        proxyGroups: [ProxyGroupItem] = []
    ) {
        self.schemaVersion = schemaVersion
        self.revision = revision
        self.updatedAtMs = updatedAtMs
        self.activeAccountID = activeAccountID
        self.magicDomain = magicDomain
        self.overlayCIDR = overlayCIDR
        self.vpnConfig = vpnConfig
        self.subscriptions = subscriptions
        self.proxyGroups = proxyGroups
    }
}

public struct SubscriptionSummary: Codable, Identifiable, Equatable, Sendable {
    public var id: String
    public var name: String
    public var sourceURL: String?
    public var format: String // "clash_yaml" | "shadowrocket_uri" | "raw"
    public var nodeCount: Int
    public var ruleCount: Int
    public var updatedAtMs: Int64

    public init(
        id: String = UUID().uuidString,
        name: String,
        sourceURL: String? = nil,
        format: String = "clash_yaml",
        nodeCount: Int = 0,
        ruleCount: Int = 0,
        updatedAtMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)
    ) {
        self.id = id
        self.name = name
        self.sourceURL = sourceURL
        self.format = format
        self.nodeCount = nodeCount
        self.ruleCount = ruleCount
        self.updatedAtMs = updatedAtMs
    }
}

public struct ProxyNodeItem: Codable, Identifiable, Equatable, Hashable, Sendable {
    public var name: String
    public var protocolType: String
    public var server: String?
    public var port: UInt16?
    public var latencyMs: Int?
    public var isMeshExitNode: Bool

    public var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name
        case protocolType = "protocol"
        case type
        case server
        case port
        case latencyMs = "latency_ms"
        case rttMs = "rtt_ms"
        case isMeshExitNode = "is_mesh_exit_node"
        case isExitNode = "is_exit_node"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? "Node"
        self.protocolType = try c.decodeIfPresent(String.self, forKey: .protocolType)
            ?? c.decodeIfPresent(String.self, forKey: .type)
            ?? "proxy"
        self.server = try c.decodeIfPresent(String.self, forKey: .server)
        self.port = try c.decodeIfPresent(UInt16.self, forKey: .port)
        self.latencyMs = try c.decodeIfPresent(Int.self, forKey: .latencyMs)
            ?? c.decodeIfPresent(Int.self, forKey: .rttMs)
        self.isMeshExitNode = try c.decodeIfPresent(Bool.self, forKey: .isMeshExitNode)
            ?? c.decodeIfPresent(Bool.self, forKey: .isExitNode)
            ?? false
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(name, forKey: .name)
        try c.encode(protocolType, forKey: .protocolType)
        try c.encodeIfPresent(server, forKey: .server)
        try c.encodeIfPresent(port, forKey: .port)
        try c.encodeIfPresent(latencyMs, forKey: .latencyMs)
        try c.encode(isMeshExitNode, forKey: .isMeshExitNode)
    }

    public init(
        name: String,
        protocolType: String = "proxy",
        server: String? = nil,
        port: UInt16? = nil,
        latencyMs: Int? = nil,
        isMeshExitNode: Bool = false
    ) {
        self.name = name
        self.protocolType = protocolType
        self.server = server
        self.port = port
        self.latencyMs = latencyMs
        self.isMeshExitNode = isMeshExitNode
    }
}

public struct ProxyGroupItem: Codable, Identifiable, Equatable, Hashable, Sendable {
    public var name: String
    public var type: String // "select" | "url-test" | "fallback" | "mesh-exit"
    public var selected: String?
    public var members: [ProxyNodeItem]

    public var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name
        case type
        case selected
        case active
        case now
        case members
        case nodes
        case proxies
    }

    public init(name: String, type: String = "select", selected: String? = nil, members: [ProxyNodeItem] = []) {
        self.name = name
        self.type = type
        self.selected = selected
        self.members = members
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? "Proxy"
        self.type = try c.decodeIfPresent(String.self, forKey: .type) ?? "select"
        self.selected = try c.decodeIfPresent(String.self, forKey: .selected)
            ?? c.decodeIfPresent(String.self, forKey: .active)
            ?? c.decodeIfPresent(String.self, forKey: .now)
        if let m = try c.decodeIfPresent([ProxyNodeItem].self, forKey: .members) {
            self.members = m
        } else if let n = try c.decodeIfPresent([ProxyNodeItem].self, forKey: .nodes) {
            self.members = n
        } else if let p = try c.decodeIfPresent([ProxyNodeItem].self, forKey: .proxies) {
            self.members = p
        } else if let names = try c.decodeIfPresent([String].self, forKey: .proxies)
                    ?? c.decodeIfPresent([String].self, forKey: .nodes) {
            self.members = names.map { ProxyNodeItem(name: $0) }
        } else {
            self.members = []
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(name, forKey: .name)
        try c.encode(type, forKey: .type)
        try c.encodeIfPresent(selected, forKey: .selected)
        try c.encode(members, forKey: .members)
    }
}

// MARK: - On-Demand VPN Rules

public struct OnDemandConfig: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var connectOnCellular: Bool
    public var connectOnUntrustedWiFi: Bool
    public var excludedSSIDs: [String]

    public init(
        enabled: Bool = false,
        connectOnCellular: Bool = true,
        connectOnUntrustedWiFi: Bool = true,
        excludedSSIDs: [String] = []
    ) {
        self.enabled = enabled
        self.connectOnCellular = connectOnCellular
        self.connectOnUntrustedWiFi = connectOnUntrustedWiFi
        self.excludedSSIDs = excludedSSIDs
    }
}

// MARK: - Fleet, Services, GPU Telemetry

public struct FleetDevice: Codable, Identifiable, Equatable, Hashable, Sendable {
    public var id: String
    public var name: String
    public var hostname: String?
    public var os: String
    public var online: Bool
    public var presence: String?
    public var overlayIP: String?
    public var rttMs: UInt32?
    public var isExitNode: Bool
    public var isSelf: Bool
    public var isInvited: Bool
    public var ephemeral: Bool
    public var vpnRole: String?
    public var isRelay: Bool
    public var gpuServer: Bool
    public var ownerUserID: String?
    public var ownerEmail: String?
    public var ownerDisplayName: String?
    public var ownerUsername: String?
    public var tenantName: String?
    public var tags: [String]
    public var supportsRemoteView: Bool
    public var supportsSSH: Bool
    public var supportsSFTP: Bool
    public var version: String?
    public var lastSeenMs: Int64?

    enum CodingKeys: String, CodingKey {
        case id
        case agentID = "agent_id"
        case name
        case hostname
        case os
        case online
        case isOnline = "is_online"
        case presence
        case overlayIP = "overlay_ip"
        case rttMs = "rtt_ms"
        case isExitNode = "is_exit_node"
        case isSelf = "is_self"
        case isInvited = "is_invited"
        case invited
        case invite
        case ephemeral
        case vpnRole = "vpn_role"
        case isRelay = "is_relay"
        case gpuServer = "gpu_server"
        case ownerUserID = "owner_user_id"
        case ownerEmail = "owner_email"
        case ownerDisplayName = "owner_display_name"
        case ownerUsername = "owner_username"
        case tenantName = "tenant_name"
        case tags
        case supportsRemoteView = "supports_remote_view"
        case supportsSSH = "supports_ssh"
        case supportsSFTP = "supports_sftp"
        case version
        case lastSeenMs = "last_seen_ms"
    }

    public init(
        id: String,
        name: String,
        hostname: String? = nil,
        os: String = "linux",
        online: Bool = false,
        presence: String? = nil,
        overlayIP: String? = nil,
        rttMs: UInt32? = nil,
        isExitNode: Bool = false,
        isSelf: Bool = false,
        isInvited: Bool = false,
        ephemeral: Bool = false,
        vpnRole: String? = nil,
        isRelay: Bool = false,
        gpuServer: Bool = false,
        ownerUserID: String? = nil,
        ownerEmail: String? = nil,
        ownerDisplayName: String? = nil,
        ownerUsername: String? = nil,
        tenantName: String? = nil,
        tags: [String] = [],
        supportsRemoteView: Bool = true,
        supportsSSH: Bool = true,
        supportsSFTP: Bool = true,
        version: String? = nil,
        lastSeenMs: Int64? = nil
    ) {
        self.id = id
        self.name = name
        self.hostname = hostname
        self.os = os
        self.online = online
        self.presence = presence
        self.overlayIP = overlayIP
        self.rttMs = rttMs
        self.isExitNode = isExitNode
        self.isSelf = isSelf
        self.isInvited = isInvited
        self.ephemeral = ephemeral
        self.vpnRole = vpnRole
        self.isRelay = isRelay
        self.gpuServer = gpuServer
        self.ownerUserID = ownerUserID
        self.ownerEmail = ownerEmail
        self.ownerDisplayName = ownerDisplayName
        self.ownerUsername = ownerUsername
        self.tenantName = tenantName
        self.tags = tags
        self.supportsRemoteView = supportsRemoteView
        self.supportsSSH = supportsSSH
        self.supportsSFTP = supportsSFTP
        self.version = version
        self.lastSeenMs = lastSeenMs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decodeIfPresent(String.self, forKey: .id)
            ?? c.decodeIfPresent(String.self, forKey: .agentID)
            ?? UUID().uuidString
        self.name = try c.decodeIfPresent(String.self, forKey: .name)
            ?? c.decodeIfPresent(String.self, forKey: .hostname)
            ?? "Device"
        self.hostname = try c.decodeIfPresent(String.self, forKey: .hostname)
        self.os = try c.decodeIfPresent(String.self, forKey: .os) ?? "unknown"
        let rawPresence = try c.decodeIfPresent(String.self, forKey: .presence)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        self.presence = (rawPresence?.isEmpty == false) ? rawPresence : nil
        let explicitOnline = try c.decodeIfPresent(Bool.self, forKey: .online)
            ?? c.decodeIfPresent(Bool.self, forKey: .isOnline)
        self.online = explicitOnline ?? (self.presence == "online")
        self.overlayIP = try c.decodeIfPresent(String.self, forKey: .overlayIP)
        self.rttMs = try c.decodeIfPresent(UInt32.self, forKey: .rttMs)
        let decodedVpnRole = try c.decodeIfPresent(String.self, forKey: .vpnRole)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        self.vpnRole = (decodedVpnRole?.isEmpty == false) ? decodedVpnRole : nil
        let explicitExit = try c.decodeIfPresent(Bool.self, forKey: .isExitNode) ?? false
        self.isExitNode = explicitExit || self.vpnRole == "exit" || self.vpnRole == "both"
        self.isSelf = try c.decodeIfPresent(Bool.self, forKey: .isSelf) ?? false
        let hasInviteObj = c.contains(.invite) && !((try? c.decodeNil(forKey: .invite)) ?? true)
        self.isInvited = try c.decodeIfPresent(Bool.self, forKey: .isInvited)
            ?? c.decodeIfPresent(Bool.self, forKey: .invited)
            ?? hasInviteObj
        self.ephemeral = try c.decodeIfPresent(Bool.self, forKey: .ephemeral) ?? false
        self.isRelay = try c.decodeIfPresent(Bool.self, forKey: .isRelay) ?? false
        self.gpuServer = try c.decodeIfPresent(Bool.self, forKey: .gpuServer) ?? false
        self.ownerUserID = try c.decodeIfPresent(String.self, forKey: .ownerUserID)
        self.ownerEmail = try c.decodeIfPresent(String.self, forKey: .ownerEmail)
        self.ownerDisplayName = try c.decodeIfPresent(String.self, forKey: .ownerDisplayName)
        self.ownerUsername = try c.decodeIfPresent(String.self, forKey: .ownerUsername)
        self.tenantName = try c.decodeIfPresent(String.self, forKey: .tenantName)
        self.tags = try c.decodeIfPresent([String].self, forKey: .tags) ?? []
        self.supportsRemoteView = try c.decodeIfPresent(Bool.self, forKey: .supportsRemoteView) ?? true
        self.supportsSSH = try c.decodeIfPresent(Bool.self, forKey: .supportsSSH) ?? true
        self.supportsSFTP = try c.decodeIfPresent(Bool.self, forKey: .supportsSFTP) ?? true
        self.version = try c.decodeIfPresent(String.self, forKey: .version)
        self.lastSeenMs = try c.decodeIfPresent(Int64.self, forKey: .lastSeenMs)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encode(name, forKey: .name)
        try c.encodeIfPresent(hostname, forKey: .hostname)
        try c.encode(os, forKey: .os)
        try c.encode(online, forKey: .online)
        try c.encodeIfPresent(presence, forKey: .presence)
        try c.encodeIfPresent(overlayIP, forKey: .overlayIP)
        try c.encodeIfPresent(rttMs, forKey: .rttMs)
        try c.encode(isExitNode, forKey: .isExitNode)
        try c.encode(isSelf, forKey: .isSelf)
        try c.encode(isInvited, forKey: .isInvited)
        try c.encode(ephemeral, forKey: .ephemeral)
        try c.encodeIfPresent(vpnRole, forKey: .vpnRole)
        try c.encode(isRelay, forKey: .isRelay)
        try c.encode(gpuServer, forKey: .gpuServer)
        try c.encodeIfPresent(ownerUserID, forKey: .ownerUserID)
        try c.encodeIfPresent(ownerEmail, forKey: .ownerEmail)
        try c.encodeIfPresent(ownerDisplayName, forKey: .ownerDisplayName)
        try c.encodeIfPresent(ownerUsername, forKey: .ownerUsername)
        try c.encodeIfPresent(tenantName, forKey: .tenantName)
        try c.encode(tags, forKey: .tags)
        try c.encode(supportsRemoteView, forKey: .supportsRemoteView)
        try c.encode(supportsSSH, forKey: .supportsSSH)
        try c.encode(supportsSFTP, forKey: .supportsSFTP)
        try c.encodeIfPresent(version, forKey: .version)
        try c.encodeIfPresent(lastSeenMs, forKey: .lastSeenMs)
    }

    public var isOwned: Bool { !isInvited && !ephemeral }

    public var isVpnNode: Bool {
        isExitNode || !(vpnRole?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
    }

    public var effectivePresence: String {
        if let presence, !presence.isEmpty { return presence }
        return online ? "online" : "offline"
    }

    public var ownerLabel: String? {
        for candidate in [ownerDisplayName, ownerEmail, ownerUsername] {
            if let s = candidate?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty {
                return s
            }
        }
        return nil
    }

    public var sfSymbolName: String {
        switch os.lowercased() {
        case let s where s.contains("mac") || s.contains("darwin"): return "desktopcomputer"
        case let s where s.contains("win"): return "pc"
        case let s where s.contains("ios") || s.contains("iphone"): return "iphone"
        case let s where s.contains("android"): return "smartphone"
        default: return "server.rack"
        }
    }
}

// MARK: - Two-Tier Multi-Dimensional Device Filters & Facets

public struct DeviceOwnerFacet: Codable, Identifiable, Equatable, Hashable, Sendable {
    public var userID: String
    public var email: String?
    public var displayName: String?
    public var username: String?
    public var count: Int

    public var id: String { userID }

    public var label: String {
        for candidate in [displayName, email, username] {
            if let s = candidate?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty {
                return s
            }
        }
        return userID
    }

    enum CodingKeys: String, CodingKey {
        case userID = "user_id"
        case email
        case displayName = "display_name"
        case username
        case count
    }

    public init(
        userID: String,
        email: String? = nil,
        displayName: String? = nil,
        username: String? = nil,
        count: Int = 0
    ) {
        self.userID = userID
        self.email = email
        self.displayName = displayName
        self.username = username
        self.count = count
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.userID = try c.decodeIfPresent(String.self, forKey: .userID) ?? ""
        self.email = try c.decodeIfPresent(String.self, forKey: .email)
        self.displayName = try c.decodeIfPresent(String.self, forKey: .displayName)
        self.username = try c.decodeIfPresent(String.self, forKey: .username)
        self.count = try c.decodeIfPresent(Int.self, forKey: .count) ?? 0
    }
}

public struct DeviceOsCountFacet: Codable, Equatable, Hashable, Sendable {
    public var value: String
    public var count: Int

    public init(value: String, count: Int) {
        self.value = value
        self.count = count
    }
}

public struct DeviceListFacets: Codable, Equatable, Sendable {
    public var total: Int
    public var online: Int
    public var stale: Int
    public var offline: Int
    public var owned: Int
    public var invited: Int
    public var ephemeral: Int
    public var vpnNodes: Int
    public var vpnExits: Int
    public var vpnEntries: Int
    public var relayNodes: Int
    public var gpuServers: Int
    public var osCounts: [DeviceOsCountFacet]

    enum CodingKeys: String, CodingKey {
        case total
        case online
        case stale
        case offline
        case owned
        case invited
        case ephemeral
        case vpnNodes = "vpn_nodes"
        case vpnExits = "vpn_exits"
        case vpnEntries = "vpn_entries"
        case relayNodes = "relay_nodes"
        case gpuServers = "gpu_servers"
        case osCounts = "os_counts"
    }

    public init(
        total: Int = 0,
        online: Int = 0,
        stale: Int = 0,
        offline: Int = 0,
        owned: Int = 0,
        invited: Int = 0,
        ephemeral: Int = 0,
        vpnNodes: Int = 0,
        vpnExits: Int = 0,
        vpnEntries: Int = 0,
        relayNodes: Int = 0,
        gpuServers: Int = 0,
        osCounts: [DeviceOsCountFacet] = []
    ) {
        self.total = total
        self.online = online
        self.stale = stale
        self.offline = offline
        self.owned = owned
        self.invited = invited
        self.ephemeral = ephemeral
        self.vpnNodes = vpnNodes
        self.vpnExits = vpnExits
        self.vpnEntries = vpnEntries
        self.relayNodes = relayNodes
        self.gpuServers = gpuServers
        self.osCounts = osCounts
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.total = try c.decodeIfPresent(Int.self, forKey: .total) ?? 0
        self.online = try c.decodeIfPresent(Int.self, forKey: .online) ?? 0
        self.stale = try c.decodeIfPresent(Int.self, forKey: .stale) ?? 0
        self.offline = try c.decodeIfPresent(Int.self, forKey: .offline) ?? 0
        self.owned = try c.decodeIfPresent(Int.self, forKey: .owned) ?? 0
        self.invited = try c.decodeIfPresent(Int.self, forKey: .invited) ?? 0
        self.ephemeral = try c.decodeIfPresent(Int.self, forKey: .ephemeral) ?? 0
        self.vpnNodes = try c.decodeIfPresent(Int.self, forKey: .vpnNodes) ?? 0
        self.vpnExits = try c.decodeIfPresent(Int.self, forKey: .vpnExits) ?? 0
        self.vpnEntries = try c.decodeIfPresent(Int.self, forKey: .vpnEntries) ?? 0
        self.relayNodes = try c.decodeIfPresent(Int.self, forKey: .relayNodes) ?? 0
        self.gpuServers = try c.decodeIfPresent(Int.self, forKey: .gpuServers) ?? 0
        self.osCounts = try c.decodeIfPresent([DeviceOsCountFacet].self, forKey: .osCounts) ?? []
    }

    public func osCount(_ osKey: String) -> Int {
        let target = DeviceFilterState.normalizeOsKey(osKey)
        return osCounts
            .filter { DeviceFilterState.normalizeOsKey($0.value) == target }
            .reduce(0) { $0 + $1.count }
    }

    public static func computeLocally(from devices: [FleetDevice]) -> DeviceListFacets {
        var osMap: [String: Int] = [:]
        var onlineCount = 0
        var staleCount = 0
        var offlineCount = 0
        var ownedCount = 0
        var invitedCount = 0
        var ephemeralCount = 0
        var vpnNodeCount = 0
        var vpnExitCount = 0
        var vpnEntryCount = 0
        var relayCount = 0
        var gpuCount = 0

        for d in devices {
            switch d.effectivePresence {
            case "online": onlineCount += 1
            case "stale": staleCount += 1
            default: offlineCount += 1
            }
            if d.isInvited { invitedCount += 1 }
            if d.isOwned { ownedCount += 1 }
            if d.ephemeral { ephemeralCount += 1 }
            if d.isVpnNode { vpnNodeCount += 1 }
            if d.isExitNode || d.vpnRole == "exit" || d.vpnRole == "both" { vpnExitCount += 1 }
            if d.vpnRole == "entry" || d.vpnRole == "both" { vpnEntryCount += 1 }
            if d.isRelay { relayCount += 1 }
            if d.gpuServer { gpuCount += 1 }
            let key = DeviceFilterState.normalizeOsKey(d.os)
            if !key.isEmpty && key != "unknown" {
                osMap[key, default: 0] += 1
            }
        }

        let sortedOs = osMap
            .map { DeviceOsCountFacet(value: $0.key, count: $0.value) }
            .sorted { $0.count == $1.count ? $0.value < $1.value : $0.count > $1.count }

        return DeviceListFacets(
            total: devices.count,
            online: onlineCount,
            stale: staleCount,
            offline: offlineCount,
            owned: ownedCount,
            invited: invitedCount,
            ephemeral: ephemeralCount,
            vpnNodes: vpnNodeCount,
            vpnExits: vpnExitCount,
            vpnEntries: vpnEntryCount,
            relayNodes: relayCount,
            gpuServers: gpuCount,
            osCounts: sortedOs
        )
    }

    public static func computeOwnersLocally(from devices: [FleetDevice]) -> [DeviceOwnerFacet] {
        var map: [String: DeviceOwnerFacet] = [:]
        for d in devices {
            guard let uid = d.ownerUserID, !uid.isEmpty else { continue }
            if var existing = map[uid] {
                existing.count += 1
                map[uid] = existing
            } else {
                map[uid] = DeviceOwnerFacet(
                    userID: uid,
                    email: d.ownerEmail,
                    displayName: d.ownerDisplayName,
                    username: d.ownerUsername,
                    count: 1
                )
            }
        }
        return map.values.sorted {
            if $0.count != $1.count { return $0.count > $1.count }
            return $0.label.localizedCaseInsensitiveCompare($1.label) == .orderedAscending
        }
    }
}

public struct DeviceFilterState: Equatable, Hashable, Sendable {
    public var presence: String?
    public var access: String?
    public var os: String?
    public var role: String?
    public var ownerUserID: String?

    public init(
        presence: String? = nil,
        access: String? = nil,
        os: String? = nil,
        role: String? = nil,
        ownerUserID: String? = nil
    ) {
        self.presence = presence
        self.access = access
        self.os = os
        self.role = role
        self.ownerUserID = ownerUserID
    }

    public var isEmpty: Bool {
        presence == nil && access == nil && os == nil && role == nil && ownerUserID == nil
    }

    public var activeAdvancedFilterCount: Int {
        var count = 0
        if os != nil { count += 1 }
        if role != nil { count += 1 }
        if ownerUserID != nil { count += 1 }
        return count
    }

    public static func normalizeOsKey(_ raw: String) -> String {
        let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower.contains("mac") || lower.contains("darwin") { return "macos" }
        if lower.contains("win") { return "windows" }
        if lower.contains("android") { return "android" }
        if lower.contains("ios") || lower.contains("iphone") || lower.contains("ipad") { return "ios" }
        if lower.contains("linux") || lower.contains("ubuntu") || lower.contains("debian") || lower.contains("alpine") {
            return "linux"
        }
        return lower
    }

    public func toRpcParams(searchQuery: String = "") -> [String: Any] {
        var params: [String: Any] = ["per_page": 100]
        if let presence, !presence.isEmpty { params["presence"] = presence }
        if let access, !access.isEmpty { params["access"] = access }
        if let os, !os.isEmpty { params["os"] = os }
        if let role, !role.isEmpty { params["role"] = role }
        if let ownerUserID, !ownerUserID.isEmpty { params["owner_user_id"] = ownerUserID }
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        if !q.isEmpty { params["q"] = q }
        return params
    }

    public func matches(_ device: FleetDevice, searchQuery: String = "") -> Bool {
        if let presence {
            switch presence {
            case "online":
                if !device.online { return false }
            case "offline":
                if device.online || device.effectivePresence == "stale" { return false }
            case "stale":
                if device.effectivePresence != "stale" { return false }
            case "unhealthy":
                if device.online { return false }
            default:
                break
            }
        }
        if let access {
            switch access {
            case "owned":
                if !device.isOwned { return false }
            case "invited":
                if !device.isInvited { return false }
            case "ephemeral":
                if !device.ephemeral { return false }
            default:
                break
            }
        }
        if let os {
            if Self.normalizeOsKey(device.os) != Self.normalizeOsKey(os) { return false }
        }
        if let role {
            switch role {
            case "vpn":
                if !device.isVpnNode { return false }
            case "vpn_exit":
                if !device.isExitNode { return false }
            case "vpn_entry":
                if device.vpnRole != "entry" && device.vpnRole != "both" { return false }
            case "gpu":
                if !device.gpuServer { return false }
            case "relay":
                if !device.isRelay { return false }
            default:
                break
            }
        }
        if let ownerUserID {
            if device.ownerUserID != ownerUserID { return false }
        }
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !q.isEmpty {
            let hit = device.name.lowercased().contains(q)
                || (device.hostname?.lowercased().contains(q) ?? false)
                || (device.overlayIP?.lowercased().contains(q) ?? false)
                || device.os.lowercased().contains(q)
                || (device.ownerEmail?.lowercased().contains(q) ?? false)
                || (device.ownerDisplayName?.lowercased().contains(q) ?? false)
                || device.tags.contains { $0.lowercased().contains(q) }
            if !hit { return false }
        }
        return true
    }
}

public struct ExposedService: Codable, Identifiable, Equatable, Hashable, Sendable {
    public var id: String
    public var name: String
    public var url: String
    public var hostDeviceName: String?
    public var protocolKind: String
    public var port: UInt16?
    public var online: Bool

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case url
        case hostDeviceName = "host_device_name"
        case protocolKind = "protocol"
        case port
        case online
    }

    public init(
        id: String = UUID().uuidString,
        name: String,
        url: String,
        hostDeviceName: String? = nil,
        protocolKind: String = "http",
        port: UInt16? = nil,
        online: Bool = true
    ) {
        self.id = id
        self.name = name
        self.url = url
        self.hostDeviceName = hostDeviceName
        self.protocolKind = protocolKind
        self.port = port
        self.online = online
    }
}

public struct GpuNodeMetric: Codable, Identifiable, Equatable, Hashable, Sendable {
    public var id: String
    public var deviceName: String
    public var gpuModel: String
    public var utilizationPercent: Double
    public var memoryUsedMB: Double
    public var memoryTotalMB: Double
    public var temperatureC: Double?
    public var powerWatts: Double?

    enum CodingKeys: String, CodingKey {
        case id
        case agentID = "agent_id"
        case deviceName = "device_name"
        case agentName = "agent_name"
        case gpuModel = "gpu_model"
        case gpuName = "gpu_name"
        case model
        case utilizationPercent = "utilization_percent"
        case utilizationPct = "utilization_pct"
        case utilPct = "util_pct"
        case memoryUsedMB = "memory_used_mb"
        case vramUsedMB = "vram_used_mb"
        case memoryTotalMB = "memory_total_mb"
        case vramTotalMB = "vram_total_mb"
        case temperatureC = "temperature_c"
        case powerWatts = "power_watts"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.deviceName = try c.decodeIfPresent(String.self, forKey: .deviceName)
            ?? c.decodeIfPresent(String.self, forKey: .agentName)
            ?? "GPU Node"
        self.gpuModel = try c.decodeIfPresent(String.self, forKey: .gpuModel)
            ?? c.decodeIfPresent(String.self, forKey: .gpuName)
            ?? c.decodeIfPresent(String.self, forKey: .model)
            ?? "GPU"
        self.id = try c.decodeIfPresent(String.self, forKey: .id)
            ?? c.decodeIfPresent(String.self, forKey: .agentID)
            ?? "\(self.deviceName)-\(self.gpuModel)"
        self.utilizationPercent = try c.decodeIfPresent(Double.self, forKey: .utilizationPercent)
            ?? c.decodeIfPresent(Double.self, forKey: .utilizationPct)
            ?? c.decodeIfPresent(Double.self, forKey: .utilPct)
            ?? 0
        self.memoryUsedMB = try c.decodeIfPresent(Double.self, forKey: .memoryUsedMB)
            ?? c.decodeIfPresent(Double.self, forKey: .vramUsedMB)
            ?? 0
        self.memoryTotalMB = try c.decodeIfPresent(Double.self, forKey: .memoryTotalMB)
            ?? c.decodeIfPresent(Double.self, forKey: .vramTotalMB)
            ?? 0
        self.temperatureC = try c.decodeIfPresent(Double.self, forKey: .temperatureC)
        self.powerWatts = try c.decodeIfPresent(Double.self, forKey: .powerWatts)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encode(deviceName, forKey: .deviceName)
        try c.encode(gpuModel, forKey: .gpuModel)
        try c.encode(utilizationPercent, forKey: .utilizationPercent)
        try c.encode(memoryUsedMB, forKey: .memoryUsedMB)
        try c.encode(memoryTotalMB, forKey: .memoryTotalMB)
        try c.encodeIfPresent(temperatureC, forKey: .temperatureC)
        try c.encodeIfPresent(powerWatts, forKey: .powerWatts)
    }

    public var memoryRatio: Double {
        guard memoryTotalMB > 0 else { return 0 }
        return min(max(memoryUsedMB / memoryTotalMB, 0), 1)
    }
}

// MARK: - Broadcast & Share Queue Shared State

public struct BroadcastSharedStatus: Codable, Equatable, Sendable {
    public var isBroadcasting: Bool
    public var startedAtMs: Int64?
    public var widthPx: UInt32
    public var heightPx: UInt32
    public var framesEncoded: UInt64
    public var viewerConnected: Bool
    public var lastError: String?

    public init(
        isBroadcasting: Bool = false,
        startedAtMs: Int64? = nil,
        widthPx: UInt32 = 0,
        heightPx: UInt32 = 0,
        framesEncoded: UInt64 = 0,
        viewerConnected: Bool = false,
        lastError: String? = nil
    ) {
        self.isBroadcasting = isBroadcasting
        self.startedAtMs = startedAtMs
        self.widthPx = widthPx
        self.heightPx = heightPx
        self.framesEncoded = framesEncoded
        self.viewerConnected = viewerConnected
        self.lastError = lastError
    }
}

public struct PendingShareItem: Codable, Identifiable, Equatable, Sendable {
    public var id: String
    public var targetDeviceID: String
    public var targetDeviceName: String
    public var fileName: String
    public var stagedRelativePath: String
    public var sizeBytes: Int64
    public var createdAtMs: Int64

    public init(
        id: String = UUID().uuidString,
        targetDeviceID: String,
        targetDeviceName: String,
        fileName: String,
        stagedRelativePath: String,
        sizeBytes: Int64,
        createdAtMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)
    ) {
        self.id = id
        self.targetDeviceID = targetDeviceID
        self.targetDeviceName = targetDeviceName
        self.fileName = fileName
        self.stagedRelativePath = stagedRelativePath
        self.sizeBytes = sizeBytes
        self.createdAtMs = createdAtMs
    }
}

// MARK: - SFTP Remote File Browser & Download Models (`crates/mobile-core/src/sftp.rs`)

public struct SftpDirEntry: Codable, Identifiable, Equatable, Hashable, Sendable {
    public var name: String
    public var path: String
    public var kind: String // "dir" | "file" | "symlink"
    public var size: UInt64
    public var mode: UInt32?
    public var mtime: UInt32?

    enum CodingKeys: String, CodingKey {
        case name
        case path
        case kind
        case size
        case mode
        case mtime
    }

    public var id: String { path.isEmpty ? name : path }
    public var isDirectory: Bool { kind == "dir" }
    public var isSymlink: Bool { kind == "symlink" }

    public var sfSymbolName: String {
        if isDirectory { return "folder.fill" }
        if isSymlink { return "link" }
        let ext = (name as NSString).pathExtension.lowercased()
        switch ext {
        case "png", "jpg", "jpeg", "heic", "webp", "gif", "svg":
            return "photo"
        case "mp4", "mov", "mkv", "avi", "webm":
            return "film"
        case "mp3", "wav", "m4a", "flac", "ogg":
            return "waveform"
        case "pdf":
            return "doc.richtext"
        case "zip", "tar", "gz", "tgz", "xz", "7z", "rar":
            return "doc.zipper"
        case "txt", "md", "json", "yaml", "yml", "toml", "xml", "csv", "log":
            return "doc.text"
        case "swift", "rs", "kt", "py", "js", "ts", "go", "c", "cpp", "h", "sh":
            return "chevron.left.forwardslash.chevron.right"
        default:
            return "doc"
        }
    }

    public init(
        name: String,
        path: String,
        kind: String = "file",
        size: UInt64 = 0,
        mode: UInt32? = nil,
        mtime: UInt32? = nil
    ) {
        self.name = name
        self.path = path
        self.kind = kind
        self.size = size
        self.mode = mode
        self.mtime = mtime
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        self.path = try c.decodeIfPresent(String.self, forKey: .path) ?? self.name
        self.kind = try c.decodeIfPresent(String.self, forKey: .kind) ?? "file"
        self.size = try c.decodeIfPresent(UInt64.self, forKey: .size) ?? 0
        self.mode = try c.decodeIfPresent(UInt32.self, forKey: .mode)
        self.mtime = try c.decodeIfPresent(UInt32.self, forKey: .mtime)
    }
}

public struct SftpDirectoryListing: Codable, Equatable, Sendable {
    public var path: String
    public var entries: [SftpDirEntry]
    public var subsystem: String

    enum CodingKeys: String, CodingKey {
        case path
        case entries
        case subsystem
    }

    public init(path: String = ".", entries: [SftpDirEntry] = [], subsystem: String = "sftp") {
        self.path = path
        self.entries = entries
        self.subsystem = subsystem
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.path = try c.decodeIfPresent(String.self, forKey: .path) ?? "."
        self.entries = try c.decodeIfPresent([SftpDirEntry].self, forKey: .entries) ?? []
        self.subsystem = try c.decodeIfPresent(String.self, forKey: .subsystem) ?? "sftp"
    }
}

public struct SftpDownloadResult: Codable, Equatable, Sendable {
    public var remotePath: String
    public var localPath: String
    public var bytesRead: UInt64
    public var sha256: String
    public var subsystem: String

    enum CodingKeys: String, CodingKey {
        case remotePath = "remote_path"
        case localPath = "local_path"
        case bytesRead = "bytes_read"
        case sha256
        case subsystem
    }

    public init(
        remotePath: String,
        localPath: String,
        bytesRead: UInt64,
        sha256: String = "",
        subsystem: String = "sftp"
    ) {
        self.remotePath = remotePath
        self.localPath = localPath
        self.bytesRead = bytesRead
        self.sha256 = sha256
        self.subsystem = subsystem
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.remotePath = try c.decodeIfPresent(String.self, forKey: .remotePath) ?? ""
        self.localPath = try c.decodeIfPresent(String.self, forKey: .localPath) ?? ""
        self.bytesRead = try c.decodeIfPresent(UInt64.self, forKey: .bytesRead) ?? 0
        self.sha256 = try c.decodeIfPresent(String.self, forKey: .sha256) ?? ""
        self.subsystem = try c.decodeIfPresent(String.self, forKey: .subsystem) ?? "sftp"
    }
}

// MARK: - Tunnel IPC Protocol

public struct TunnelIPCRequest: Codable, Sendable {
    public enum Action: String, Codable, Sendable {
        case getStatus
        case reloadSnapshot
        case setRouteMode
        case selectOutbound
        case urlTest
        case rebindNetwork
        case getDiagnostics
    }

    public var action: Action
    public var routeMode: RouteMode?
    public var groupName: String?
    public var outboundName: String?
    public var accountID: String?
    public var clientSessionID: String?
    public var profileRevision: UInt64?
    public var requestSeq: UInt64?
    public var activateGroup: Bool?

    public init(
        action: Action,
        routeMode: RouteMode? = nil,
        groupName: String? = nil,
        outboundName: String? = nil,
        accountID: String? = nil,
        clientSessionID: String? = nil,
        profileRevision: UInt64? = nil,
        requestSeq: UInt64? = nil,
        activateGroup: Bool? = nil
    ) {
        self.action = action
        self.routeMode = routeMode
        self.groupName = groupName
        self.outboundName = outboundName
        self.accountID = accountID
        self.clientSessionID = clientSessionID
        self.profileRevision = profileRevision
        self.requestSeq = requestSeq
        self.activateGroup = activateGroup
    }
}

public struct TunnelDiagnostics: Codable, Equatable, Sendable {
    public var rssBytes: UInt64
    public var uptimeSeconds: Int64
    public var physicalInterface: String
    public var snapshotRevision: UInt64
    public var status: EngineStatusSnapshot
    public var recentLogs: [String]

    public init(
        rssBytes: UInt64 = 0,
        uptimeSeconds: Int64 = 0,
        physicalInterface: String = "unknown",
        snapshotRevision: UInt64 = 0,
        status: EngineStatusSnapshot = EngineStatusSnapshot(),
        recentLogs: [String] = []
    ) {
        self.rssBytes = rssBytes
        self.uptimeSeconds = uptimeSeconds
        self.physicalInterface = physicalInterface
        self.snapshotRevision = snapshotRevision
        self.status = status
        self.recentLogs = recentLogs
    }
}

public struct TunnelIPCResponse: Codable, Sendable {
    public var ok: Bool
    public var error: String?
    public var status: EngineStatusSnapshot?
    public var latenciesMs: [String: Int]?
    public var diagnostics: TunnelDiagnostics?

    public init(
        ok: Bool,
        error: String? = nil,
        status: EngineStatusSnapshot? = nil,
        latenciesMs: [String: Int]? = nil,
        diagnostics: TunnelDiagnostics? = nil
    ) {
        self.ok = ok
        self.error = error
        self.status = status
        self.latenciesMs = latenciesMs
        self.diagnostics = diagnostics
    }
}

// MARK: - Byte & Speed Formatting Helpers

public enum ByteFormat {
    public static func bytes(_ count: UInt64) -> String {
        let formatter = ByteCountFormatter()
        formatter.allowedUnits = [.useBytes, .useKB, .useMB, .useGB, .useTB]
        formatter.countStyle = .binary
        return formatter.string(fromByteCount: Int64(min(count, UInt64(Int64.max))))
    }

    public static func speed(_ bps: UInt64) -> String {
        "\(bytes(bps))/s"
    }
}
