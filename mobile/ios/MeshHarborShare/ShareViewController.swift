import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// Share Extension entry point (`fans.itachi.meshharbor.share`).
/// Extracts photos, PDFs, URLs, videos, and files from the iOS Share Sheet into
/// bounded local temporary files and presents the native SwiftUI `ShareTransferView`.
final class ShareViewController: UIViewController {
    private var stagingURLs: [URL] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemGroupedBackground

        let rootView = ShareTransferView(
            extensionContext: extensionContext,
            onDismiss: { [weak self] error in
                self?.cleanupTempFiles()
                if let error {
                    self?.extensionContext?.cancelRequest(withError: error)
                } else {
                    self?.extensionContext?.completeRequest(returningItems: nil)
                }
            },
            registerTempURL: { [weak self] url in
                self?.stagingURLs.append(url)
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

    private func cleanupTempFiles() {
        for url in stagingURLs {
            try? FileManager.default.removeItem(at: url)
        }
        stagingURLs.removeAll()
    }
}
