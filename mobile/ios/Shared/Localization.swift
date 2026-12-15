import Foundation
import Observation

public enum AppLanguage: String, CaseIterable, Identifiable, Codable, Sendable {
    case system
    case zhHans = "zh-Hans"
    case en

    public var id: String { rawValue }
}

/// Live bilingual localization controller (中文 / English) shared across Main App & Share Extension.
@MainActor
@Observable
public final class L10n {
    public static let shared = L10n()

    private static let storageKey = "meshharbor.preferred_language"

    public var language: AppLanguage {
        didSet {
            UserDefaults.standard.set(language.rawValue, forKey: Self.storageKey)
        }
    }

    private init() {
        if let raw = UserDefaults.standard.string(forKey: Self.storageKey),
           let saved = AppLanguage(rawValue: raw) {
            self.language = saved
        } else {
            self.language = .system
        }
    }

    public var isChinese: Bool {
        switch language {
        case .zhHans:
            return true
        case .en:
            return false
        case .system:
            let preferred = Locale.preferredLanguages.first?.lowercased() ?? "en"
            return preferred.hasPrefix("zh")
        }
    }

    public func t(_ zh: String, _ en: String) -> String {
        isChinese ? zh : en
    }

    public func routeModeTitle(_ mode: RouteMode) -> String {
        switch mode {
        case .rule: return t("智能分流", "Rule")
        case .global: return t("全局代理", "Global")
        case .direct: return t("仅内网直连", "Direct")
        }
    }

    public func routeModeDescription(_ mode: RouteMode) -> String {
        switch mode {
        case .rule:
            return t("MeshHarbor 私网、局域网与国内直连，其余走代理或出口节点。", "MeshHarbor private, LAN & domestic direct; matched traffic via proxy/exit.")
        case .global:
            return t("除局域网与 MeshHarbor 内网外，全部流量走当前代理或出口节点。", "Route all non-LAN internet traffic through the active proxy or exit node.")
        case .direct:
            return t("仅接管 MeshHarbor 私有网段与 Split-DNS，公网流量保持原生直连。", "MeshHarbor overlay & Split-DNS only; all internet traffic stays direct.")
        }
    }

    public func ipv6PolicyTitle(_ policy: Ipv6Policy) -> String {
        switch policy {
        case .blockOnV4Only: return t("IPv4 出口防泄漏拦截", "Block Leaks (v4-only)")
        case .allowDirect: return t("允许 IPv6 直连", "Allow Direct")
        case .proxy: return t("代理 IPv6 流量", "Proxy IPv6")
        }
    }
}
