import AVFoundation
import SwiftUI
import UIKit

/// Hardware-backed `AVSampleBufferDisplayLayer` host view for zero-copy H.264 rendering.
final class SampleBufferHostUIView: UIView {
    override class var layerClass: AnyClass {
        AVSampleBufferDisplayLayer.self
    }

    var displayLayer: AVSampleBufferDisplayLayer {
        // Safe cast because `layerClass` is strictly `AVSampleBufferDisplayLayer`.
        layer as! AVSampleBufferDisplayLayer
    }

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .black
        displayLayer.videoGravity = .resizeAspect
        displayLayer.backgroundColor = UIColor.black.cgColor
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }
}

struct SampleBufferDisplayView: UIViewRepresentable {
    let decoder: H264HardwareDecoder

    final class Coordinator {
        var decoder: H264HardwareDecoder

        init(decoder: H264HardwareDecoder) {
            self.decoder = decoder
        }
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(decoder: decoder)
    }

    func makeUIView(context: Context) -> SampleBufferHostUIView {
        let view = SampleBufferHostUIView()
        context.coordinator.decoder = decoder
        decoder.attach(layer: view.displayLayer)
        return view
    }

    func updateUIView(_ uiView: SampleBufferHostUIView, context: Context) {
        context.coordinator.decoder = decoder
        decoder.attach(layer: uiView.displayLayer)
    }

    static func dismantleUIView(_ uiView: SampleBufferHostUIView, coordinator: Coordinator) {
        coordinator.decoder.detach(layer: uiView.displayLayer)
    }
}
