import AppKit
import SwiftUI
import YikesCore

/// Debug aid: `YIKES_SNAPSHOT=/path/out.png Yikes` renders the menu into a PNG and exits.
/// YIKES_SNAPSHOT_DETAIL=window renders the main window; a protection id renders its page;
/// prompt renders a sample question.
enum Snapshot {
    @MainActor
    static func runIfRequested(model: AppModel) {
        guard let out = ProcessInfo.processInfo.environment["YIKES_SNAPSHOT"] else { return }
        let detailID = ProcessInfo.processInfo.environment["YIKES_SNAPSHOT_DETAIL"]
        let root: AnyView
        if detailID == "alert" {
            // Refused without asking (e.g. the Yikes app wasn't running when it happened).
            var alert = samplePrompt()
            alert.prompt = nil
            alert.count = 3
            root = AnyView(PromptView(model: model, alert: alert, prompt: nil)
                .padding(.promptShadow).background(Color(red: 0.925, green: 0.925, blue: 0.933)))
        } else if detailID == "prompt" {
            root = AnyView(PromptView(model: model, alert: samplePrompt(), prompt: PromptInfo(reply: { _ in }))
                .padding(.promptShadow).background(Color(red: 0.925, green: 0.925, blue: 0.933)))
        } else if detailID == "window" {
            root = AnyView(MainWindow(model: model).frame(width: 1000, height: 700))
        } else if let id = detailID, let p = model.protection(id) {
            root = AnyView(ProtectionDetail(model: model, protection: p).frame(width: 760, height: 1100))
        } else {
            root = AnyView(MenuView(model: model))
        }
        let host = NSHostingView(rootView: root.background(Color(nsColor: .windowBackgroundColor)))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: detailID == nil ? 380 : (detailID == "prompt" || detailID == "alert" ? 652 : 760), height: 1100),
                              styleMask: detailID == "window" ? [.titled, .fullSizeContentView] : [.borderless], backing: .buffered, defer: false)
        window.contentView = host
        window.orderFront(nil)
        DispatchQueue.main.asyncAfter(deadline: .now() + (detailID == "prompt" || detailID == "alert" ? 1 : 6)) {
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

    /// The design's example: an unsigned tool started from an app wants an SSH key.
    @MainActor
    static func samplePrompt() -> BlockAlert {
        let home = NSHomeDirectory()
        var e = SecurityEvent(date: Date(), kind: .fileBlocked, protectionID: "sshKeys", path: home + "/.ssh/id_ed25519",
                              processPath: "/usr/bin/env", processName: "node", pid: 4242,
                              detail: "node isn't on the list of programs that may read these files")
        e.risk = "Log in to your servers and push to your repositories"
        e.responsiblePath = "/Applications/Conductor.app/Contents/MacOS/Conductor"
        return BlockAlert(event: e, protection: Policy.builtIn.protection("sshKeys"),
                          signing: SigningInfo(signingID: "a.out", teamID: nil, isPlatform: false),
                          reason: e.detail ?? "", canAllowApp: true, prompt: PromptInfo(reply: { _ in }))
    }
}
