import AppKit
import SwiftUI

/// Debug aid: `YIKES_SNAPSHOT=/path/out.png Yikes` renders the menu into a PNG and exits.
/// YIKES_SNAPSHOT_DETAIL=window renders the main window; a protection id renders its page.
enum Snapshot {
    @MainActor
    static func runIfRequested(model: AppModel) {
        guard let out = ProcessInfo.processInfo.environment["YIKES_SNAPSHOT"] else { return }
        let detailID = ProcessInfo.processInfo.environment["YIKES_SNAPSHOT_DETAIL"]
        let root: AnyView
        if detailID == "window" {
            root = AnyView(MainWindow(model: model).frame(width: 1000, height: 700))
        } else if let id = detailID, let p = model.protection(id) {
            root = AnyView(ProtectionDetail(model: model, protection: p).frame(width: 760, height: 1100))
        } else {
            root = AnyView(MenuView(model: model))
        }
        let host = NSHostingView(rootView: root.background(Color(nsColor: .windowBackgroundColor)))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: detailID == nil ? 380 : 760, height: 1100),
                              styleMask: detailID == "window" ? [.titled, .fullSizeContentView] : [.borderless], backing: .buffered, defer: false)
        window.contentView = host
        window.orderFront(nil)
        DispatchQueue.main.asyncAfter(deadline: .now() + 6) {
            host.layoutSubtreeIfNeeded()
            let size = detailID == "window" ? NSSize(width: 1000, height: 700) : host.fittingSize
            window.setContentSize(size)
            host.frame = NSRect(origin: .zero, size: size)
            host.layoutSubtreeIfNeeded()
            guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { exit(1) }
            host.cacheDisplay(in: host.bounds, to: rep)
            try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: out))
            exit(0)
        }
    }
}
