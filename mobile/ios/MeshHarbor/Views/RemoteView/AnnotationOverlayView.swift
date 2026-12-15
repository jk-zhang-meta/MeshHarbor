import SwiftUI

enum AnnotationTool: String, CaseIterable, Identifiable {
    case pan
    case laser
    case circle
    case stroke

    var id: String { rawValue }

    var symbolName: String {
        switch self {
        case .pan: return "hand.point.up.left"
        case .laser: return "scope"
        case .circle: return "circle"
        case .stroke: return "pencil.tip"
        }
    }
}

struct AnnotationColorOption: Identifiable, Equatable {
    let hex: String
    let color: Color
    var id: String { hex }

    static let palette: [AnnotationColorOption] = [
        AnnotationColorOption(hex: "#FF3B30", color: Color(red: 1.0, green: 0.231, blue: 0.188)),
        AnnotationColorOption(hex: "#FF9500", color: Color(red: 1.0, green: 0.584, blue: 0.0)),
        AnnotationColorOption(hex: "#FFCC00", color: Color(red: 1.0, green: 0.8, blue: 0.0)),
        AnnotationColorOption(hex: "#34C759", color: Color(red: 0.204, green: 0.78, blue: 0.349)),
        AnnotationColorOption(hex: "#007AFF", color: Color(red: 0.0, green: 0.478, blue: 1.0))
    ]
}

/// Local glowing auto-fade preview stroke aligned in normalized `0.0...1.0` video coordinates.
struct LocalAnnotationPreview: Identifiable {
    let id = UUID()
    let kind: String // "laser" | "circle" | "stroke"
    let color: Color
    let points: [CGPoint] // normalized 0.0...1.0
    let createdAt: Date
    let ttlSeconds: TimeInterval
}

/// Renders glowing auto-fading meeting annotations inside the video coordinate space.
struct AnnotationCanvasOverlay: View {
    let videoSize: CGSize
    let annotations: [LocalAnnotationPreview]
    let activePoints: [CGPoint]
    let activeTool: AnnotationTool
    let activeColor: Color

    private var hasActiveAnimations: Bool {
        !annotations.isEmpty || (!activePoints.isEmpty && activeTool != .pan)
    }

    var body: some View {
        // Only run the 30 fps TimelineView while annotations or an active laser/stroke exist
        // (0 GPU/CPU frames/sec during ordinary screen viewing).
        if hasActiveAnimations {
            TimelineView(.animation(minimumInterval: 1.0 / 30.0)) { timeline in
                Canvas { context, size in
                    let fitted = Self.aspectFitRect(videoSize: videoSize, in: size)
                    let now = timeline.date

                    for item in annotations {
                        let elapsed = now.timeIntervalSince(item.createdAt)
                        guard elapsed < item.ttlSeconds else { continue }
                        let fadeProgress = max(0, min(1, 1.0 - (elapsed / item.ttlSeconds)))
                        // Keep solid for first 60% of TTL, then smoothly fade out.
                        let opacity = fadeProgress > 0.4 ? 1.0 : (fadeProgress / 0.4)
                        draw(
                            kind: item.kind,
                            points: item.points,
                            color: item.color,
                            opacity: opacity,
                            in: fitted,
                            context: &context
                        )
                    }

                    if !activePoints.isEmpty, activeTool != .pan {
                        draw(
                            kind: activeTool.rawValue,
                            points: activePoints,
                            color: activeColor,
                            opacity: 1.0,
                            in: fitted,
                            context: &context
                        )
                    }
                }
                .allowsHitTesting(false)
            }
        } else {
            Color.clear.allowsHitTesting(false)
        }
    }

    private func draw(
        kind: String,
        points: [CGPoint],
        color: Color,
        opacity: Double,
        in rect: CGRect,
        context: inout GraphicsContext
    ) {
        guard !points.isEmpty else { return }
        let mapped = points.map { pt in
            CGPoint(x: rect.minX + pt.x * rect.width, y: rect.minY + pt.y * rect.height)
        }

        var glowCtx = context
        glowCtx.opacity = opacity * 0.45
        var coreCtx = context
        coreCtx.opacity = opacity

        switch kind {
        case "laser":
            if let tip = mapped.last {
                let outer = CGRect(x: tip.x - 16, y: tip.y - 16, width: 32, height: 32)
                let inner = CGRect(x: tip.x - 6, y: tip.y - 6, width: 12, height: 12)
                glowCtx.fill(Path(ellipseIn: outer), with: .color(color))
                coreCtx.fill(Path(ellipseIn: inner), with: .color(.white))
                coreCtx.stroke(Path(ellipseIn: inner), with: .color(color), lineWidth: 3)
            }

        case "circle":
            guard let start = mapped.first, let end = mapped.last else { return }
            let box = CGRect(
                x: min(start.x, end.x),
                y: min(start.y, end.y),
                width: max(abs(end.x - start.x), 8),
                height: max(abs(end.y - start.y), 8)
            )
            let oval = Path(ellipseIn: box)
            glowCtx.stroke(oval, with: .color(color), lineWidth: 10)
            coreCtx.stroke(oval, with: .color(color), lineWidth: 3.5)

        default: // "stroke"
            guard mapped.count >= 2 else {
                let pt = mapped[0]
                let dot = Path(ellipseIn: CGRect(x: pt.x - 3, y: pt.y - 3, width: 6, height: 6))
                coreCtx.fill(dot, with: .color(color))
                return
            }
            var path = Path()
            path.move(to: mapped[0])
            for pt in mapped.dropFirst() {
                path.addLine(to: pt)
            }
            let styleGlow = StrokeStyle(lineWidth: 10, lineCap: .round, lineJoin: .round)
            let styleCore = StrokeStyle(lineWidth: 3.5, lineCap: .round, lineJoin: .round)
            glowCtx.stroke(path, with: .color(color), style: styleGlow)
            coreCtx.stroke(path, with: .color(color), style: styleCore)
        }
    }

    static func aspectFitRect(videoSize: CGSize, in containerSize: CGSize) -> CGRect {
        let vw = max(videoSize.width, 1)
        let vh = max(videoSize.height, 1)
        let cw = max(containerSize.width, 1)
        let ch = max(containerSize.height, 1)
        let fit = min(cw / vw, ch / vh)
        let w = vw * fit
        let h = vh * fit
        return CGRect(x: (cw - w) / 2, y: (ch - h) / 2, width: w, height: h)
    }

    /// Inverse-transforms a touch location in outer viewport space (with active zoom `scale`
    /// and pan `offset`) into normalized `[0.0...1.0]` video coordinates.
    static func normalizedVideoPoint(
        from touch: CGPoint,
        containerSize: CGSize,
        videoSize: CGSize,
        scale: CGFloat,
        offset: CGSize
    ) -> CGPoint {
        let cx = containerSize.width / 2
        let cy = containerSize.height / 2
        let safeScale = max(scale, 0.01)
        let unzoomedX = (touch.x - offset.width - cx) / safeScale + cx
        let unzoomedY = (touch.y - offset.height - cy) / safeScale + cy

        let fitted = aspectFitRect(videoSize: videoSize, in: containerSize)
        let nx = min(max((unzoomedX - fitted.minX) / max(fitted.width, 1), 0), 1)
        let ny = min(max((unzoomedY - fitted.minY) / max(fitted.height, 1), 0), 1)
        return CGPoint(x: nx, y: ny)
    }

    /// Downsamples a stroke to <= 64 points per `AnnotateCommand` wire contract.
    static func downsample(_ points: [CGPoint], maxCount: Int = 64) -> [[Float]] {
        guard !points.isEmpty else { return [] }
        if points.count <= maxCount {
            return points.map { [Float($0.x), Float($0.y)] }
        }
        var result: [[Float]] = []
        result.reserveCapacity(maxCount)
        let step = Double(points.count - 1) / Double(maxCount - 1)
        for i in 0..<maxCount {
            let idx = min(points.count - 1, Int((Double(i) * step).rounded()))
            let pt = points[idx]
            result.append([Float(pt.x), Float(pt.y)])
        }
        return result
    }
}
