import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// Share Extension entry point (`fans.itachi.meshharbor.share`).
/// Extracts photos, PDFs, URLs, videos, and files from the iOS Share Sheet into
/// bounded local temporary files and presents the native SwiftUI `ShareTransferView`.
final class ShareViewController: UIViewController {
    private var stagingURLs: [URL] = []
    private var isDismissed = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemGroupedBackground

        let rootView = ShareTransferView(
            extensionContext: extensionContext,
            onDismiss: { [weak self] error in
                Task { @MainActor [weak self] in
                    self?.dismissExtension(error: error)
                }
            },
            registerTempURL: { [weak self] url in
                Task { @MainActor [weak self] in
                    guard let self else {
                        try? FileManager.default.removeItem(at: url)
                        return
                    }
                    self.registerStagingURL(url)
                }
            },
            isExtensionDismissed: { [weak self] in
                self?.isDismissed ?? true
            }
        )

        let hosting = UIHostingController(rootView: rootView)
        addChild(hosting)
        hosting.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(hosting.view)
        NSLayoutConstraint.activate([
            hosting.view.topAnchor.constraint(equalTo: view.topAnchor),
            hosting.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            hosting.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            hosting.view.trailingAnchor.constraint(equalTo: view.trailingAnchor)
        ])
        hosting.didMove(toParent: self)
    }

    @MainActor
    private func registerStagingURL(_ url: URL) {
        if isDismissed {
            try? FileManager.default.removeItem(at: url)
            return
        }
        stagingURLs.append(url)
    }

    @MainActor
    private func dismissExtension(error: Error?) {
        guard !isDismissed else { return }
        isDismissed = true
        cleanupTempFiles()
        if let error {
            extensionContext?.cancelRequest(withError: error)
        } else {
            extensionContext?.completeRequest(returningItems: nil)
        }
    }

    @MainActor
    private func cleanupTempFiles() {
        let toRemove = stagingURLs
        stagingURLs.removeAll()
        for url in toRemove {
            try? FileManager.default.removeItem(at: url)
        }
    }
}
