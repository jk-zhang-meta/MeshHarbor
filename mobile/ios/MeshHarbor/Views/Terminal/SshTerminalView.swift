import Observation
import SwiftUI
import UIKit

/// Persistent controller for a built-in MeshHarbor SSH terminal session.
@MainActor
@Observable
final class SshSessionController {
    var sessionID: String?
    var isConnected = false
    var isConnecting = false
    var errorMessage: String?
    var transcript: String = ""
    var ctrlArmed = false

    private let maxTranscriptChars = 80_000
    private var lastCols: UInt16 = 80
    private var lastRows: UInt16 = 24

    func connect(device: FleetDevice, username: String, appState: AppState) async {
        guard let bridge = appState.coreBridge else {
            errorMessage = MobileCoreError.handleClosed.localizedDescription
            return
        }

        isConnecting = true
        errorMessage = nil

        bridge.setSshDataHandler { [weak self] incomingSessionID, data in
            let chunk = String(decoding: data, as: UTF8.self)
            Task { @MainActor in
                guard let self else { return }
                if self.sessionID == nil || self.sessionID == incomingSessionID {
                    self.appendTerminalOutput(chunk)
                }
            }
        }

        do {
            var params: [String: Any] = [
                "agent_id": device.id,
                "cols": Int(lastCols),
                "rows": Int(lastRows),
                "term": "xterm-256color"
            ]
            let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedUser.isEmpty {
                params["account"] = trimmedUser
            }

            let resp = try await bridge.invokeJSONObject(method: "ssh.connect", params: params)
            let openedID = (resp["session_id"] as? String) ?? UUID().uuidString
            self.sessionID = openedID
            self.isConnected = true
            self.isConnecting = false
            appendTerminalOutput("Connected to \(device.name) (\(device.overlayIP ?? device.id))\n")
        } catch {
            self.errorMessage = error.localizedDescription
            self.isConnecting = false
            self.isConnected = false
        }
    }

    func sendText(_ text: String, appState: AppState) {
        guard let sid = sessionID, let bridge = appState.coreBridge, !text.isEmpty else { return }

        var payload = Data()
        if ctrlArmed, let scalar = text.lowercased().unicodeScalars.first,
           scalar.value >= 97 && scalar.value <= 122 {
            // Ctrl+A..Z -> ASCII 0x01..0x1A
            let ctrlByte = UInt8(scalar.value - 96)
            payload.append(ctrlByte)
            ctrlArmed = false
        } else {
            payload.append(contentsOf: text.utf8)
        }
        _ = bridge.sshWrite(sessionID: sid, data: payload)
    }

    func sendBytes(_ bytes: [UInt8], appState: AppState) {
        guard let sid = sessionID, let bridge = appState.coreBridge else { return }
        _ = bridge.sshWrite(sessionID: sid, data: Data(bytes))
    }

    func resize(cols: UInt16, rows: UInt16, appState: AppState) {
        let clampedCols = max(cols, 20)
        let clampedRows = max(rows, 10)
        guard clampedCols != lastCols || clampedRows != lastRows else { return }
        lastCols = clampedCols
        lastRows = clampedRows
        if let sid = sessionID, let bridge = appState.coreBridge {
            _ = bridge.sshResize(sessionID: sid, cols: clampedCols, rows: clampedRows)
        }
    }

    func disconnect(appState: AppState) {
        if let sid = sessionID, let bridge = appState.coreBridge {
            _ = bridge.sshClose(sessionID: sid)
            bridge.setSshDataHandler(nil)
        }
        sessionID = nil
        isConnected = false
        isConnecting = false
    }

    func clearScreen() {
        transcript = ""
    }

    private func appendTerminalOutput(_ raw: String) {
        let cleaned = Self.stripAnsiControlSequences(raw)
        transcript.append(cleaned)
        if transcript.count > maxTranscriptChars {
            transcript.removeFirst(transcript.count - maxTranscriptChars)
        }
    }

    /// Strips CSI/OSC ANSI escape sequences so raw terminal streams remain readable
    /// inside native SwiftUI monospace Dynamic Type output.
    private static func stripAnsiControlSequences(_ input: String) -> String {
        var output = ""
        output.reserveCapacity(input.count)
        let chars = Array(input)
        var i = 0
        while i < chars.count {
            let c = chars[i]
            if c == "\u{001B}" {
                if i + 1 < chars.count {
                    let next = chars[i + 1]
                    if next == "[" {
                        // CSI sequence: ESC [ ... final byte 0x40..0x7E
                        i += 2
                        while i < chars.count {
                            let val = chars[i].unicodeScalars.first?.value ?? 0
                            i += 1
                            if val >= 0x40 && val <= 0x7E { break }
                        }
                        continue
                    } else if next == "]" {
                        // OSC sequence: terminated by BEL or ESC \
                        i += 2
                        while i < chars.count {
                            if chars[i] == "\u{0007}" {
                                i += 1
                                break
                            }
                            if chars[i] == "\u{001B}", i + 1 < chars.count, chars[i + 1] == "\\" {
                                i += 2
                                break
                            }
                            i += 1
                        }
                        continue
                    }
                }
                i += 1
            } else if c == "\r" {
                i += 1
            } else {
                output.append(c)
                i += 1
            }
        }
        return output
    }
}

/// Terminal Tab root launcher (`SshTerminalTabView`):
/// Lists online SSH-capable MeshHarbor peers for one-tap passwordless SSH.
struct SshTerminalTabView: View {
    @Environment(AppState.self) private var appState
    private let l10n = L10n.shared

    var body: some View {
        NavigationStack {
            List {
                Section {
                    let sshPeers = appState.devices.filter { !$0.isSelf && $0.supportsSSH }
                    if sshPeers.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            Text(l10n.t("暂无可 SSH 连接的设备", "No SSH-Capable Peers"))
                                .font(.headline)
                            Text(
                                l10n.t(
                                    "登录账号并确保设备在线后，即可免密直连 MeshHarbor 内置 SSH（无需开放 22 端口）。",
                                    "Sign in and keep target peers online for passwordless MeshHarbor SSH over WireGuard."
                                )
                            )
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 4)
                    } else {
                        ForEach(sshPeers) { device in
                            NavigationLink(value: device) {
                                HStack(spacing: 12) {
                                    Image(systemName: "terminal")
                                        .font(.title3)
                                        .foregroundStyle(device.online ? Color.accentColor : Color.secondary)
                                        .frame(width: 26)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(device.name)
                                            .font(.body)
                                        HStack(spacing: 6) {
                                            Circle()
                                                .fill(device.online ? Color.green : Color.secondary)
                                                .frame(width: 7, height: 7)
                                            Text(device.overlayIP ?? (device.online ? l10n.t("在线", "Online") : l10n.t("离线", "Offline")))
                                                .font(.caption.monospacedDigit())
                                                .foregroundStyle(.secondary)
                                        }
                                    }
                                }
                            }
                            .disabled(!device.online)
                        }
                    }
                } header: {
                    Text(l10n.t("免密 SSH 主机", "Passwordless SSH Peers"))
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle(l10n.t("SSH 终端", "Terminal"))
            .navigationDestination(for: FleetDevice.self) { device in
                SshTerminalView(device: device)
            }
            .refreshable {
                await appState.refreshFleetAndServices()
            }
        }
    }
}

/// Interactive MeshHarbor SSH Terminal view with Dynamic Type monospace output
/// and full keyboard accessory bar (`Esc`, `Tab`, `Ctrl`, arrows, `|`, `/`, `~`, `Paste`).
struct SshTerminalView: View {
    let device: FleetDevice

    @Environment(AppState.self) private var appState
    private let l10n = L10n.shared

    @State private var controller = SshSessionController()
    @State private var inputLine = ""
    @State private var sshUsername = ""
    @FocusState private var isInputFocused: Bool

    var body: some View {
        VStack(spacing: 0) {
            if let err = controller.errorMessage {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text(err)
                        .font(.caption)
                    Spacer()
                    Button(l10n.t("重连", "Reconnect")) {
                        Task { await controller.connect(device: device, username: sshUsername, appState: appState) }
                    }
                    .font(.caption.weight(.semibold))
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(Color(.secondarySystemBackground))
            }

            GeometryReader { geo in
                ScrollViewReader { proxy in
                    ScrollView {
                        VStack(alignment: .leading, spacing: 0) {
                            Text(controller.transcript.isEmpty ? " " : controller.transcript)
                                .font(.footnote.monospaced())
                                .foregroundStyle(Color(red: 0.90, green: 0.94, blue: 0.92))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(12)
                            Color.clear
                                .frame(height: 1)
                                .id("terminal-bottom")
                        }
                    }
                    .background(Color(red: 0.08, green: 0.09, blue: 0.11))
                    .onChange(of: controller.transcript) { _, _ in
                        proxy.scrollTo("terminal-bottom", anchor: .bottom)
                    }
                }
                .onChange(of: geo.size) { _, newSize in
                    let cols = UInt16(max(24, Int(newSize.width / 8.0)))
                    let rows = UInt16(max(12, Int(newSize.height / 17.0)))
                    controller.resize(cols: cols, rows: rows, appState: appState)
                }
            }

            accessoryKeyToolbar
            commandInputBar
        }
        .navigationTitle(device.name)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button {
                    controller.clearScreen()
                } label: {
                    Image(systemName: "eraser")
                }

                Button {
                    Task {
                        controller.disconnect(appState: appState)
                        await controller.connect(device: device, username: sshUsername, appState: appState)
                    }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
            }
        }
        .task {
            await controller.connect(device: device, username: sshUsername, appState: appState)
        }
        .onDisappear {
            controller.disconnect(appState: appState)
        }
    }

    // MARK: - Keyboard Accessory Bar

    private var accessoryKeyToolbar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                keyCap("Esc") { controller.sendBytes([0x1B], appState: appState) }
                keyCap("Tab") { controller.sendBytes([0x09], appState: appState) }

                Button {
                    controller.ctrlArmed.toggle()
                } label: {
                    Text("Ctrl")
                        .font(.caption.monospaced().weight(.semibold))
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(
                            controller.ctrlArmed ? Color.accentColor : Color(.tertiarySystemFill),
                            in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                        )
                        .foregroundStyle(controller.ctrlArmed ? .white : .primary)
                }
                .buttonStyle(.plain)

                keyCap("^C") { controller.sendBytes([0x03], appState: appState) }
                keyCap("↑") { controller.sendBytes([0x1B, 0x5B, 0x41], appState: appState) }
                keyCap("↓") { controller.sendBytes([0x1B, 0x5B, 0x42], appState: appState) }
                keyCap("←") { controller.sendBytes([0x1B, 0x5B, 0x44], appState: appState) }
                keyCap("→") { controller.sendBytes([0x1B, 0x5B, 0x43], appState: appState) }
                keyCap("|") { controller.sendText("|", appState: appState) }
                keyCap("/") { controller.sendText("/", appState: appState) }
                keyCap("~") { controller.sendText("~", appState: appState) }
                keyCap("-") { controller.sendText("-", appState: appState) }

                Button {
                    if let pasted = UIPasteboard.general.string, !pasted.isEmpty {
                        controller.sendText(pasted, appState: appState)
                    }
                } label: {
                    Label(l10n.t("粘贴", "Paste"), systemImage: "doc.on.clipboard")
                        .font(.caption.weight(.medium))
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(Color(.tertiarySystemFill), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
        }
        .background(Color(.secondarySystemBackground))
    }

    private func keyCap(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.caption.monospaced().weight(.medium))
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(Color(.tertiarySystemFill), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                .foregroundStyle(.primary)
        }
        .buttonStyle(.plain)
    }

    // MARK: - Command Input Bar

    private var commandInputBar: some View {
        HStack(spacing: 8) {
            TextField(
                controller.ctrlArmed
                    ? l10n.t("Ctrl 已激活 — 输入字母 (例如 c / d / z)", "Ctrl armed — enter key (e.g. c / d / z)")
                    : l10n.t("输入命令并回车发送…", "Type command and hit Return…"),
                text: $inputLine
            )
            .font(.callout.monospaced())
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .focused($isInputFocused)
            .submitLabel(.send)
            .onSubmit {
                submitCommandLine()
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(Color(.tertiarySystemBackground), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

            Button {
                submitCommandLine()
            } label: {
                Image(systemName: "return")
                    .font(.headline)
                    .padding(8)
            }
            .buttonStyle(.borderedProminent)
            .disabled(!controller.isConnected)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(Color(.systemBackground))
    }

    private func submitCommandLine() {
        if controller.ctrlArmed && !inputLine.isEmpty {
            controller.sendText(inputLine, appState: appState)
            inputLine = ""
            return
        }
        controller.sendText(inputLine + "\n", appState: appState)
        inputLine = ""
    }
}
