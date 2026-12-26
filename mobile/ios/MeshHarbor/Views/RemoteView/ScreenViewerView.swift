import Observation
import SwiftUI
import UIKit

private final class FirstFrameGate: @unchecked Sendable {
    private let lock = NSLock()
    private var triggered = false

    func tryTrigger() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if triggered { return false }
        triggered = true
        return true
    }
}

private final class ViewerSessionRegistry: @unchecked Sendable {
    private let lock = NSLock()
    private var nextGen: UInt64 = 0
    private var activeGen: UInt64 = 0

    func claimNextGen() -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        nextGen &+= 1
        activeGen = nextGen
        return activeGen
    }

    func isActive(_ gen: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return gen != 0 && activeGen == gen
    }

    func releaseIfActive(_ gen: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard gen != 0, activeGen == gen else { return false }
        activeGen = 0
        return true
    }
}

/// Persistent session controller owning `H264HardwareDecoder` across SwiftUI view redraws.
/// Serializes ALL `rc.start_viewer`, `rc.stop_viewer`, and video-callback transitions onto
/// `MobileCoreBridge.viewerControlQueue` using a monotonic `viewerSessionGen: UInt64` so start
/// and stop can NEVER overlap and any superseded start immediately stops its orphaned native session (P1-18).
@MainActor
@Observable
final class ScreenViewerController {
    private static let sessionRegistry = ViewerSessionRegistry()

    let decoder = H264HardwareDecoder()

    var connectionPhase = "connecting"
    var errorMessage: String?
    var videoSize = CGSize(width: 1920, height: 1080)
    var hasFirstFrame = false
    var audioEnabled = false
    @ObservationIgnored private var isStopped = false
    @ObservationIgnored private var viewerSessionGen: UInt64 = 0
    @ObservationIgnored private var hasStoppedCurrentSession = false

    private struct StartViewerEnvelope: Decodable {
        let ok: Bool?
        let started: Bool?
        let error: String?
    }

    private enum SerialStartOutcome: Sendable {
        case started
        case supersededOrStopped
    }

    func start(device: FleetDevice, appState: AppState) async {
        let l10n = L10n.shared
        guard let bridge = appState.coreBridge,
              let account = appState.activeAccount,
              let userToken = account.userAccessToken,
              !userToken.isEmpty else {
            errorMessage = l10n.t("请先使用用户账号登录 MeshHarbor", "Please sign in with a MeshHarbor user account first.")
            return
        }

        // Claim a monotonic global viewer generation token immediately so any prior
        // Viewer A teardown or late start sees ownership changed atomically.
        let gen = Self.sessionRegistry.claimNextGen()
        viewerSessionGen = gen
        hasStoppedCurrentSession = false
        isStopped = false
        errorMessage = nil
        connectionPhase = "connecting"
        hasFirstFrame = false
        decoder.reset()

        decoder.onVideoSizeChanged = { [weak self] newSize in
            Task { @MainActor [weak self] in
                guard let self, self.viewerSessionGen == gen, !self.isStopped else { return }
                if self.videoSize != newSize {
                    self.videoSize = newSize
                }
            }
        }
        let firstFrameGate = FirstFrameGate()
        decoder.onFrameDecoded = { [weak self] in
            guard firstFrameGate.tryTrigger() else { return }
            Task { @MainActor [weak self] in
                guard let self, self.viewerSessionGen == gen, !self.isStopped else { return }
                self.hasFirstFrame = true
                if self.connectionPhase != "streaming" {
                    self.connectionPhase = "streaming"
                }
            }
        }
        decoder.onKeyframeNeeded = { [weak bridge] in
            _ = bridge?.requestViewerKeyframe()
        }

        let viewerConfig = RcViewerConfig(
            serverURL: account.serverURL,
            userAccessToken: userToken,
            tenantID: account.tenantID ?? "",
            targetAgentID: device.id,
            audioEnabled: false,
            shareGrantID: device.shareGrantID
        )

        let configJSON: String
        do {
            let encoded = try JSONEncoder().encode(viewerConfig)
            configJSON = String(data: encoded, encoding: .utf8) ?? "{}"
        } catch {
            errorMessage = error.localizedDescription
            return
        }

        let hwDecoder = decoder
        let registry = Self.sessionRegistry

        do {
            // Execute video callback installation, `rc.start_viewer`, AND orphaned-session cleanup
            // strictly on `MobileCoreBridge.viewerControlQueue` (serial FIFO) so start and stop
            // can NEVER overlap across sessions!
            let outcome: SerialStartOutcome = try await bridge.runOnViewerControlQueue { serialBridge in
                guard registry.isActive(gen) else {
                    return .supersededOrStopped
                }
                serialBridge.setViewerVideoHandler { annexB, ptsUs, isKeyframe in
                    hwDecoder.enqueueAnnexBFrame(annexB, ptsUs: ptsUs, isKeyframeHint: isKeyframe)
                }
                let raw: String
                do {
                    raw = try serialBridge.invokeSync(method: "rc.start_viewer", paramsJSON: configJSON)
                } catch {
                    serialBridge.setViewerVideoHandler(nil)
                    throw error
                }
                let parsed: StartViewerEnvelope
                do {
                    parsed = try MobileCoreBridge.decodeEnvelopeOrDirect(
                        raw,
                        method: "rc.start_viewer",
                        as: StartViewerEnvelope.self
                    )
                } catch {
                    serialBridge.setViewerVideoHandler(nil)
                    _ = try? serialBridge.invokeSync(method: "rc.stop_viewer", paramsJSON: "{}")
                    throw error
                }
                if parsed.ok == false {
                    serialBridge.setViewerVideoHandler(nil)
                    _ = try? serialBridge.invokeSync(method: "rc.stop_viewer", paramsJSON: "{}")
                    throw MobileCoreError.rpcFailed(
                        method: "rc.start_viewer",
                        message: parsed.error ?? "Failed to start remote screen viewer"
                    )
                }

                // If `viewerSessionGen` already changed (stopped or superseded by Viewer B) while
                // `rc.start_viewer` was running, IMMEDIATELY issue `rc.stop_viewer` for this
                // orphaned native session BEFORE returning so Viewer B's queued start runs cleanly!
                if !registry.isActive(gen) {
                    serialBridge.setViewerVideoHandler(nil)
                    _ = try? serialBridge.invokeSync(method: "rc.stop_viewer", paramsJSON: "{}")
                    return .supersededOrStopped
                }
                return .started
            }

            if outcome == .started,
               (Task.isCancelled || isStopped || viewerSessionGen != gen || !Self.sessionRegistry.isActive(gen)) {
                stop(appState: appState)
            }
        } catch {
            if !Task.isCancelled && !isStopped && viewerSessionGen == gen && Self.sessionRegistry.isActive(gen) {
                errorMessage = error.localizedDescription
            }
        }
    }

    func stop(appState: AppState) {
        guard !hasStoppedCurrentSession else { return }
        hasStoppedCurrentSession = true
        isStopped = true

        decoder.onVideoSizeChanged = nil
        decoder.onFrameDecoded = nil
        decoder.onKeyframeNeeded = nil
        decoder.reset()

        let gen = viewerSessionGen
        guard Self.sessionRegistry.releaseIfActive(gen) else {
            // Another viewer session (Viewer B) has already taken ownership — its serial queue
            // entry will clean up or own the native viewer without interference.
            return
        }

        if let bridge = appState.coreBridge {
            bridge.enqueueOnViewerControlQueue { serialBridge in
                serialBridge.setViewerVideoHandler(nil)
                _ = try? serialBridge.invokeSync(method: "rc.stop_viewer", paramsJSON: "{}")
            }
        }
    }
}

/// Meeting-Style Pure View-Only PC Screen Viewer (`ScreenViewerView`):
/// - Hardware H.264 decoding via `H264HardwareDecoder` + `AVSampleBufferDisplayLayer`
/// - Strictly VIEW-ONLY (zero remote mouse/keyboard injection)
/// - Silky `MagnifyGesture` (`1.0x..=5.0x`) + `DragGesture` pan + double-tap reset (`1.0x <-> 2.5x`)
/// - Meeting Annotation Overlay (Laser / Circle / Pen / Clear) dispatching `rc:annotate`
struct ScreenViewerView: View {
    let device: FleetDevice

    @Environment(AppState.self) private var appState
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    private let l10n = L10n.shared

    @State private var controller = ScreenViewerController()
    @State private var showControls = true

    // Zoom & pan state
    @State private var scale: CGFloat = 1.0
    @State private var baseScale: CGFloat = 1.0
    @State private var offset: CGSize = .zero
    @State private var baseOffset: CGSize = .zero

    // Annotation state
    @State private var activeTool: AnnotationTool = .pan
    @State private var selectedColor = AnnotationColorOption.palette[0]
    @State private var liveAnnotations: [LocalAnnotationPreview] = []
    @State private var currentDragNormalizedPoints: [CGPoint] = []
    @State private var annotationDragCancelled = false
    @State private var lastLaserSendTime: Date = .distantPast

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()

            GeometryReader { geo in
                // Outer untransformed ZStack ensures DragGesture locations are strictly
                // in outer viewport space matching `normalizedVideoPoint(...)`.
                ZStack {
                    ZStack {
                        SampleBufferDisplayView(decoder: controller.decoder)
                        AnnotationCanvasOverlay(
                            videoSize: controller.videoSize,
                            annotations: liveAnnotations,
                            activePoints: currentDragNormalizedPoints,
                            activeTool: activeTool,
                            activeColor: selectedColor.color
                        )
                    }
                    .frame(width: geo.size.width, height: geo.size.height)
                    .scaleEffect(scale)
                    .offset(offset)
                }
                .frame(width: geo.size.width, height: geo.size.height)
                .contentShape(Rectangle())
                .gesture(magnifyGesture(in: geo.size))
                .simultaneousGesture(dragOrAnnotateGesture(in: geo.size))
                .onTapGesture(count: 2) {
                    handleDoubleTapZoom()
                }
                .onTapGesture(count: 1) {
                    if activeTool == .pan {
                        withAnimation(.easeInOut(duration: 0.2)) {
                            showControls.toggle()
                        }
                    }
                }
            }
            .ignoresSafeArea()

            if !controller.hasFirstFrame {
                statusOverlay
            }

            if showControls {
                VStack {
                    topBar
                    Spacer()
                    bottomAnnotationBar
                }
                .padding()
                .transition(.opacity)
            }
        }
        .statusBarHidden(!showControls)
        .task {
            await controller.start(device: device, appState: appState)
        }
        .task(id: liveAnnotations.last?.id) {
            // Sleep only until the next annotation TTL expires so `liveAnnotations` empties
            // promptly and `AnnotationCanvasOverlay` tears down its 30 fps TimelineView.
            while !liveAnnotations.isEmpty && !Task.isCancelled {
                let now = Date()
                let nextRemaining = liveAnnotations
                    .map { $0.createdAt.addingTimeInterval($0.ttlSeconds).timeIntervalSince(now) }
                    .min() ?? 0
                if nextRemaining > 0 {
                    try? await Task.sleep(for: .seconds(nextRemaining + 0.05))
                }
                pruneExpiredAnnotations()
            }
        }
        .onChange(of: scenePhase) { _, newPhase in
            if newPhase != .active {
                cancelInProgressAnnotationDrag()
            } else {
                annotationDragCancelled = false
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.willResignActiveNotification)) { _ in
            cancelInProgressAnnotationDrag()
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.didBecomeActiveNotification)) { _ in
            annotationDragCancelled = false
        }
        .onDisappear {
            controller.stop(appState: appState)
        }
    }

    // MARK: - HUD Chrome

    private var statusOverlay: some View {
        VStack(spacing: 12) {
            if let errorMessage = controller.errorMessage {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.largeTitle)
                    .foregroundStyle(.orange)
                Text(errorMessage)
                    .font(.callout)
                    .foregroundStyle(.white)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal)
                Button(l10n.t("重试连接", "Retry")) {
                    Task { await controller.start(device: device, appState: appState) }
                }
                .buttonStyle(.borderedProminent)
            } else {
                ProgressView()
                    .tint(.white)
                    .controlSize(.large)
                Text(l10n.t("正在连接 \(device.name)（只读观看模式）…", "Connecting to \(device.name) (View-Only)…"))
                    .font(.callout)
                    .foregroundStyle(.white.opacity(0.9))
            }
        }
        .padding(20)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    private var topBar: some View {
        HStack(spacing: 10) {
            Button {
                dismiss()
            } label: {
                Image(systemName: "xmark")
                    .font(.headline)
                    .foregroundStyle(.white)
                    .frame(width: 36, height: 36)
                    .background(.ultraThinMaterial, in: Circle())
            }

            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 6) {
                    Text(device.name)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                    Text(l10n.t("只读", "VIEW"))
                        .font(.caption2.weight(.bold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.blue.opacity(0.85), in: Capsule())
                        .foregroundStyle(.white)
                    if device.shareGrantID != nil {
                        Text(l10n.t("共享", "SHARED"))
                            .font(.caption2.weight(.bold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.teal.opacity(0.85), in: Capsule())
                            .foregroundStyle(.white)
                    }
                }
                Text("\(Int(controller.videoSize.width))×\(Int(controller.videoSize.height)) · \(String(format: "%.1fx", scale))")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.white.opacity(0.8))
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(.ultraThinMaterial, in: Capsule())

            Spacer()

            if scale > 1.05 {
                Button {
                    withAnimation(.spring(duration: 0.25)) {
                        scale = 1.0
                        baseScale = 1.0
                        offset = .zero
                        baseOffset = .zero
                    }
                } label: {
                    Image(systemName: "arrow.down.right.and.arrow.up.left")
                        .font(.headline)
                        .foregroundStyle(.white)
                        .frame(width: 36, height: 36)
                        .background(.ultraThinMaterial, in: Circle())
                }
            }
        }
    }

    private var bottomAnnotationBar: some View {
        VStack(spacing: 10) {
            if activeTool != .pan {
                HStack(spacing: 12) {
                    ForEach(AnnotationColorOption.palette) { option in
                        Button {
                            selectedColor = option
                        } label: {
                            Circle()
                                .fill(option.color)
                                .frame(width: 24, height: 24)
                                .overlay {
                                    if selectedColor == option {
                                        Circle()
                                            .strokeBorder(.white, lineWidth: 2.5)
                                    }
                                }
                        }
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(.ultraThinMaterial, in: Capsule())
            }

            HStack(spacing: 8) {
                ForEach(AnnotationTool.allCases) { tool in
                    Button {
                        withAnimation(.easeInOut(duration: 0.15)) {
                            activeTool = tool
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: tool.symbolName)
                            if activeTool == tool {
                                Text(toolTitle(tool))
                                    .font(.caption.weight(.semibold))
                            }
                        }
                        .foregroundStyle(activeTool == tool ? .black : .white)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .background(
                            activeTool == tool ? Color.white : Color.clear,
                            in: Capsule()
                        )
                    }
                }

                Divider()
                    .frame(height: 20)
                    .overlay(Color.white.opacity(0.3))

                Button {
                    clearAnnotations()
                } label: {
                    Image(systemName: "trash")
                        .foregroundStyle(.white)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(.ultraThinMaterial, in: Capsule())
        }
    }

    private func toolTitle(_ tool: AnnotationTool) -> String {
        switch tool {
        case .pan: return l10n.t("缩放", "Pan")
        case .laser: return l10n.t("激光笔", "Laser")
        case .circle: return l10n.t("画圈", "Circle")
        case .stroke: return l10n.t("画笔", "Pen")
        }
    }

    // MARK: - Gestures (Zoom, Pan, and Inverse-Transformed Annotations)

    private func magnifyGesture(in containerSize: CGSize) -> some Gesture {
        MagnifyGesture()
            .onChanged { value in
                let nextScale = min(max(baseScale * value.magnification, 1.0), 5.0)
                scale = nextScale
                offset = clampedOffset(offset, scale: nextScale, containerSize: containerSize)
            }
            .onEnded { _ in
                baseScale = scale
                if scale <= 1.02 {
                    withAnimation(.spring(duration: 0.25)) {
                        scale = 1.0
                        baseScale = 1.0
                        offset = .zero
                        baseOffset = .zero
                    }
                } else {
                    baseOffset = offset
                }
            }
    }

    private func dragOrAnnotateGesture(in containerSize: CGSize) -> some Gesture {
        DragGesture(minimumDistance: activeTool == .pan ? 4 : 0)
            .onChanged { value in
                if activeTool == .pan {
                    guard scale > 1.01 else { return }
                    let proposed = CGSize(
                        width: baseOffset.width + value.translation.width,
                        height: baseOffset.height + value.translation.height
                    )
                    offset = clampedOffset(proposed, scale: scale, containerSize: containerSize)
                } else {
                    guard !annotationDragCancelled else { return }
                    let norm = AnnotationCanvasOverlay.normalizedVideoPoint(
                        from: value.location,
                        containerSize: containerSize,
                        videoSize: controller.videoSize,
                        scale: scale,
                        offset: offset
                    )
                    handleAnnotationDragChanged(norm)
                }
            }
            .onEnded { _ in
                if activeTool == .pan {
                    baseOffset = offset
                } else if annotationDragCancelled {
                    annotationDragCancelled = false
                    currentDragNormalizedPoints.removeAll()
                } else {
                    handleAnnotationDragEnded()
                }
            }
    }

    private func cancelInProgressAnnotationDrag() {
        if !currentDragNormalizedPoints.isEmpty {
            annotationDragCancelled = true
            currentDragNormalizedPoints.removeAll()
        }
    }

    private func handleDoubleTapZoom() {
        guard activeTool == .pan else { return }
        withAnimation(.spring(duration: 0.25)) {
            if scale > 1.2 {
                scale = 1.0
                baseScale = 1.0
                offset = .zero
                baseOffset = .zero
            } else {
                scale = 2.5
                baseScale = 2.5
            }
        }
    }

    private func clampedOffset(_ proposed: CGSize, scale: CGFloat, containerSize: CGSize) -> CGSize {
        let fitted = AnnotationCanvasOverlay.aspectFitRect(
            videoSize: controller.videoSize,
            in: containerSize
        )
        let scaledWidth = fitted.width * scale
        let scaledHeight = fitted.height * scale
        let maxX = max(0, (scaledWidth - containerSize.width) / 2)
        let maxY = max(0, (scaledHeight - containerSize.height) / 2)
        return CGSize(
            width: min(max(proposed.width, -maxX), maxX),
            height: min(max(proposed.height, -maxY), maxY)
        )
    }

    // MARK: - Meeting Annotation Dispatch

    private func handleAnnotationDragChanged(_ normalizedPoint: CGPoint) {
        switch activeTool {
        case .pan:
            break
        case .laser:
            currentDragNormalizedPoints = [normalizedPoint]
            let now = Date()
            if now.timeIntervalSince(lastLaserSendTime) >= 0.05 {
                lastLaserSendTime = now
                sendAnnotation(kind: "laser", points: [normalizedPoint], ttlMs: 1200)
            }
        case .circle:
            if currentDragNormalizedPoints.isEmpty {
                currentDragNormalizedPoints = [normalizedPoint, normalizedPoint]
            } else {
                currentDragNormalizedPoints[1] = normalizedPoint
            }
        case .stroke:
            if let last = currentDragNormalizedPoints.last {
                let dist = hypot(last.x - normalizedPoint.x, last.y - normalizedPoint.y)
                if dist >= 0.004 {
                    currentDragNormalizedPoints.append(normalizedPoint)
                }
            } else {
                currentDragNormalizedPoints.append(normalizedPoint)
            }
        }
    }

    private func handleAnnotationDragEnded() {
        let points = currentDragNormalizedPoints
        currentDragNormalizedPoints = []
        guard !points.isEmpty, activeTool != .pan else { return }

        let ttlMs: UInt32 = (activeTool == .laser) ? 1500 : 4000
        let preview = LocalAnnotationPreview(
            kind: activeTool.rawValue,
            color: selectedColor.color,
            points: points,
            createdAt: Date(),
            ttlSeconds: Double(ttlMs) / 1000.0
        )
        liveAnnotations.append(preview)
        pruneExpiredAnnotations()

        sendAnnotation(kind: activeTool.rawValue, points: points, ttlMs: ttlMs)
    }

    private func sendAnnotation(kind: String, points: [CGPoint], ttlMs: UInt32) {
        guard let bridge = appState.coreBridge else { return }
        let wirePoints = AnnotationCanvasOverlay.downsample(points, maxCount: 64)
        let cmd = AnnotateCommand(
            kind: kind,
            color: selectedColor.hex,
            points: wirePoints,
            ttlMs: ttlMs
        )
        _ = try? bridge.sendViewerAnnotation(cmd)
    }

    private func clearAnnotations() {
        liveAnnotations.removeAll()
        currentDragNormalizedPoints.removeAll()
        if let bridge = appState.coreBridge {
            let cmd = AnnotateCommand(kind: "clear", color: selectedColor.hex, points: [], ttlMs: 500)
            _ = try? bridge.sendViewerAnnotation(cmd)
        }
    }

    private func pruneExpiredAnnotations() {
        let now = Date()
        liveAnnotations.removeAll { now.timeIntervalSince($0.createdAt) >= $0.ttlSeconds }
    }
}
