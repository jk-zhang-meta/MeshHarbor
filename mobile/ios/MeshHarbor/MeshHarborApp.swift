import SwiftUI

enum MainTab: Hashable {
    case overview
    case proxies
    case devices
    case terminal
    case settings
}

@main
struct MeshHarborApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var appState = AppState()

    var body: some Scene {
        WindowGroup {
            RootTabView()
                .environment(appState)
                .task {
                    await appState.onAppLaunch()
                }
                .onChange(of: scenePhase) { _, newPhase in
                    let active = (newPhase == .active)
                    appState.setSceneActive(active)
                    if active {
                        Task { await appState.onSceneBecomeActive() }
                    }
                }
        }
    }
}

struct RootTabView: View {
    @Environment(AppState.self) private var appState
    private let l10n = L10n.shared

    @State private var selectedTab: MainTab = .overview

    var body: some View {
        ZStack(alignment: .top) {
            TabView(selection: $selectedTab) {
                DashboardView()
                    .tabItem {
                        Label(l10n.t("概览", "Overview"), systemImage: "gauge.with.dots.needle.bottom.50percent")
                    }
                    .tag(MainTab.overview)

                ProxiesView()
                    .tabItem {
                        Label(l10n.t("代理", "Proxies"), systemImage: "network.badge.shield.half.filled")
                    }
                    .tag(MainTab.proxies)

                DevicesView()
                    .tabItem {
                        Label(l10n.t("设备", "Devices"), systemImage: "desktopcomputer")
                    }
                    .badge(appState.pendingShares.count)
                    .tag(MainTab.devices)

                SshTerminalTabView()
                    .tabItem {
                        Label(l10n.t("终端", "Terminal"), systemImage: "terminal")
                    }
                    .tag(MainTab.terminal)

                SettingsView()
                    .tabItem {
                        Label(l10n.t("设置", "Settings"), systemImage: "gearshape")
                    }
                    .tag(MainTab.settings)
            }
            .onAppear {
                appState.setOverviewTabVisible(selectedTab == .overview)
            }
            .onChange(of: selectedTab) { _, newTab in
                appState.setOverviewTabVisible(newTab == .overview)
            }

            if let notice = appState.bannerNotice {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                    Text(notice)
                        .font(.subheadline.weight(.medium))
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
                .background(.ultraThinMaterial, in: Capsule())
                .shadow(color: .black.opacity(0.12), radius: 8, y: 4)
                .padding(.top, 8)
                .transition(.move(edge: .top).combined(with: .opacity))
                .task(id: notice) {
                    try? await Task.sleep(for: .seconds(2.5))
                    if appState.bannerNotice == notice {
                        withAnimation { appState.bannerNotice = nil }
                    }
                }
            }
        }
    }
}
