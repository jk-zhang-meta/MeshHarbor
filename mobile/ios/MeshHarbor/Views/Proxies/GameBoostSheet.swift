import SwiftUI

/// Independent Game Boost configuration sheet decoupled from normal VPN routing.
/// Configures Game Preset, Game Entry (Primary + Backup failover), Game Exit (Region / Node),
/// FEC policy, UDP passthrough, Fake-IP bypass, and displays live Game Boost telemetry.
struct GameBoostSheet: View {
    @Environment(AppState.self) private var appState
    @Environment(\.dismiss) private var dismiss

    private let l10n = L10n.shared

    @State private var draft = VpnGameBoostConfig()
    @State private var errorMessage: String?

    private struct RegionOption: Identifiable {
        let id: String
        let zh: String
        let en: String
    }

    private let regionOptions: [RegionOption] = [
        RegionOption(id: "auto", zh: "自动优选地区", en: "Auto Region"),
        RegionOption(id: "hk", zh: "香港 (HK)", en: "Hong Kong (HK)"),
        RegionOption(id: "jp", zh: "日本 (JP)", en: "Japan (JP)"),
        RegionOption(id: "sg", zh: "新加坡 (SG)", en: "Singapore (SG)"),
        RegionOption(id: "us_west", zh: "美西 (US West)", en: "US West"),
        RegionOption(id: "eu", zh: "欧洲 (EU)", en: "Europe (EU)")
    ]

    private var candidateEntries: [FleetDevice] {
        appState.devices.filter {
            !$0.isSelf && ($0.vpnRole == "entry" || $0.vpnRole == "both" || $0.isRelay || $0.isExitNode)
        }
    }

    private var candidateExits: [VpnTopologyExitNode] {
        let exits = appState.smartTopology?.exits ?? []
        if draft.exitRegion == "auto" {
            return exits
        }
        let matching = exits.filter {
            $0.region.lowercased().contains(draft.exitRegion.lowercased())
                || ($0.regionLabel?.lowercased().contains(draft.exitRegion.lowercased()) ?? false)
        }
        return matching.isEmpty ? exits : matching
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Toggle(
                        l10n.t("启用独立游戏加速", "Enable Independent Game Boost"),
                        isOn: $draft.enabled
                    )

                    Picker(l10n.t("游戏预设", "Game Preset"), selection: $draft.activePresetID) {
                        ForEach(VpnGameBoostPreset.catalog) { preset in
                            Text(preset.name).tag(preset.id)
                        }
                    }
                } header: {
                    Text(l10n.t("独立游戏通道", "Independent Game Tunnel"))
                } footer: {
                    Text(
                        l10n.t(
                            "游戏加速通道与日常代理完全解耦，可单独指定主备入口节点、游戏出口地区及 FEC 抗丢包策略。",
                            "Decoupled from normal VPN routing so gaming uses its own primary/backup entry, exit region/node, and FEC policy."
                        )
                    )
                }

                Section {
                    Picker(l10n.t("入口模式", "Entry Mode"), selection: $draft.entryMode) {
                        Text(l10n.t("自动优选", "Auto")).tag("auto")
                        Text(l10n.t("手动主备入口", "Manual (Primary + Backup)")).tag("manual")
                    }

                    if draft.entryMode == "manual" {
                        Picker(
                            l10n.t("主入口 (Primary)", "Primary Entry"),
                            selection: Binding(
                                get: { draft.primaryEntryID ?? "" },
                                set: { draft.primaryEntryID = $0.isEmpty ? nil : $0 }
                            )
                        ) {
                            Text(l10n.t("自动选择", "Auto")).tag("")
                            ForEach(candidateEntries) { node in
                                Text("\(node.name)\(node.online ? "" : " (\(l10n.t("离线", "Offline")))")")
                                    .tag(node.id)
                            }
                            if let customPrimary = draft.primaryEntryID,
                               !customPrimary.isEmpty,
                               !candidateEntries.contains(where: { $0.id == customPrimary }) {
                                Text(customPrimary).tag(customPrimary)
                            }
                        }

                        Picker(
                            l10n.t("备用入口 (Backup)", "Backup Entry"),
                            selection: Binding(
                                get: { draft.backupEntryID ?? "" },
                                set: { draft.backupEntryID = $0.isEmpty ? nil : $0 }
                            )
                        ) {
                            Text(l10n.t("无备用", "None")).tag("")
                            ForEach(candidateEntries.filter { $0.id != draft.primaryEntryID }) { node in
                                Text("\(node.name)\(node.online ? "" : " (\(l10n.t("离线", "Offline")))")")
                                    .tag(node.id)
                            }
                            if let customBackup = draft.backupEntryID,
                               !customBackup.isEmpty,
                               !candidateEntries.contains(where: { $0.id == customBackup }) {
                                Text(customBackup).tag(customBackup)
                            }
                        }
                    }
                } header: {
                    Text(l10n.t("游戏入口 (主备)", "Game Entry (Primary + Backup)"))
                }

                Section {
                    Picker(l10n.t("游戏出口地区", "Exit Region"), selection: $draft.exitRegion) {
                        ForEach(regionOptions) { opt in
                            Text(l10n.t(opt.zh, opt.en)).tag(opt.id)
                        }
                    }

                    Picker(
                        l10n.t("指定游戏出口节点", "Exit Node"),
                        selection: Binding(
                            get: { draft.exitNodeID ?? "" },
                            set: { draft.exitNodeID = $0.isEmpty ? nil : $0 }
                        )
                    ) {
                        Text(l10n.t("按地区自动优选", "Auto Best in Region")).tag("")
                        ForEach(candidateExits) { exitNode in
                            Text(exitNode.displayName).tag(exitNode.nodeID)
                        }
                        if let customExit = draft.exitNodeID,
                           !customExit.isEmpty,
                           !candidateExits.contains(where: { $0.nodeID == customExit }) {
                            Text(customExit).tag(customExit)
                        }
                    }
                } header: {
                    Text(l10n.t("游戏出口 (地区 / 节点)", "Game Exit (Region / Node)"))
                }

                Section(l10n.t("低延迟与抗丢包", "Transport Optimization")) {
                    Picker(l10n.t("FEC 抗丢包策略", "FEC Policy"), selection: $draft.fecPolicy) {
                        Text(l10n.t("关闭", "Off")).tag("off")
                        Text(l10n.t("XOR 纠删冗余", "XOR Parity")).tag("xor_parity")
                        Text(l10n.t("双发冗余 (极低抖动)", "Dual Duplicate")).tag("dual_duplicate")
                    }

                    Toggle(
                        l10n.t("UDP 满锥直通 (Full-Cone)", "UDP Passthrough"),
                        isOn: $draft.udpPassthrough
                    )

                    Toggle(
                        l10n.t("绕过 Fake-IP (真实 IP 联机)", "Bypass Fake-IP"),
                        isOn: $draft.bypassFakeIP
                    )
                }

                if let tel = appState.gameBoostConfig.telemetry {
                    Section(l10n.t("实时游戏遥测", "Live Game Telemetry")) {
                        if let rtt = tel.rttMs {
                            LabeledContent(l10n.t("加速延迟 (RTT)", "Boosted RTT"), value: "\(rtt) ms")
                        }
                        if let direct = tel.directRttMs {
                            LabeledContent(l10n.t("直连参考延迟", "Direct RTT"), value: "\(direct) ms")
                        }
                        if let jitter = tel.jitterMs {
                            LabeledContent(l10n.t("抖动 (Jitter)", "Jitter"), value: "\(jitter) ms")
                        }
                        if let loss = tel.effectiveLossPct ?? tel.lossPct {
                            LabeledContent(l10n.t("有效丢包率", "Effective Loss"), value: String(format: "%.2f%%", loss))
                        }
                        if let recovered = tel.fecRecoveredPackets, recovered > 0 {
                            LabeledContent(l10n.t("FEC 恢复包数", "FEC Recovered"), value: "\(recovered)")
                        }
                        if let nat = tel.natType, !nat.isEmpty {
                            LabeledContent("NAT", value: nat)
                        }
                    }
                }
                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .font(.callout)
                    }
                }
            }
            .navigationTitle(l10n.t("独立游戏加速", "Game Boost"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(l10n.t("取消", "Cancel")) { dismiss() }
                        .disabled(appState.isSavingGameBoost)
                }
                ToolbarItem(placement: .confirmationAction) {
                    if appState.isSavingGameBoost {
                        ProgressView()
                    } else {
                        Button(l10n.t("保存", "Save")) {
                            Task {
                                errorMessage = nil
                                var payload = draft
                                payload.entryMode = VpnGameBoostConfig.normalizedEntryMode(payload.entryMode)
                                if payload.entryMode == "auto" {
                                    payload.primaryEntryID = nil
                                    payload.backupEntryID = nil
                                }
                                if let err = await appState.saveGameBoost(payload) {
                                    errorMessage = err
                                } else {
                                    dismiss()
                                }
                            }
                        }
                        .fontWeight(.semibold)
                    }
                }
            }
            .onAppear {
                errorMessage = nil
                var loaded = appState.gameBoostConfig
                loaded.entryMode = VpnGameBoostConfig.normalizedEntryMode(loaded.entryMode)
                draft = loaded
            }
        }
    }
}
