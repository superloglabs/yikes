import AppKit
import SwiftUI
import YikesCore

/// One alert, possibly covering several identical blocks in a row.
struct BlockAlert: Identifiable {
    let id = UUID()
    var event: SecurityEvent
    var count = 1
    let protection: Protection?
    let signing: SigningInfo?
    let reason: String
    let canAllowApp: Bool
    /// Set when the extension is waiting for an answer.
    var prompt: PromptInfo?
}

/// A question from the extension. The program is paused until the reply.
struct PromptInfo {
    let reply: (Bool) -> Void
}

/// A borderless panel that can take keyboard focus without activating Yikes, so the prompt's
/// shortcuts (esc, return) work while you stay in your app.
final class KeyPanel: NSPanel {
    override var canBecomeKey: Bool { true }

    /// SwiftUI resizes the panel to fit each new alert after it has been placed. Keep the center
    /// where it was so the card grows around it instead of from a corner.
    override func setFrame(_ frameRect: NSRect, display flag: Bool) {
        var r = frameRect
        if r.size != frame.size {
            r.origin = NSPoint(x: frame.midX - r.width / 2, y: frame.midY - r.height / 2)
        }
        super.setFrame(r, display: flag)
    }
}

/// Shows Yikes' own floating alert or question when something is blocked.
@MainActor
final class AlertPanel {
    private var panel: NSPanel?
    private weak var model: AppModel?

    init(model: AppModel) { self.model = model }

    func show() {
        guard let model else { return }
        if panel == nil {
            let p = KeyPanel(contentRect: NSRect(x: 0, y: 0, width: 652, height: 400),
                             styleMask: [.borderless, .nonactivatingPanel],
                             backing: .buffered, defer: false)
            // The card draws its own rounded corners and shadow.
            p.isOpaque = false
            p.backgroundColor = .clear
            p.hasShadow = false
            p.isMovableByWindowBackground = true
            p.level = .floating
            p.hidesOnDeactivate = false
            p.isReleasedWhenClosed = false
            p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
            p.contentView = NSHostingView(rootView: AlertView(model: model))
            panel = p
        }
        guard let panel else { return }
        panel.setContentSize(panel.contentView?.fittingSize ?? NSSize(width: 460, height: 300))
        if let screen = NSScreen.main {
            // Center the card, not the panel: the shadow room is deeper below the card than above.
            let f = screen.visibleFrame
            let pad = EdgeInsets.promptShadow
            panel.setFrameOrigin(NSPoint(x: f.midX - panel.frame.width / 2 - (pad.leading - pad.trailing) / 2,
                                         y: f.midY - panel.frame.height / 2 - (pad.bottom - pad.top) / 2))
        }
        panel.orderFrontRegardless()
        if model.alerts.first?.prompt != nil { panel.makeKey() }
    }

    func hide() { panel?.orderOut(nil) }
}

struct AlertView: View {
    @ObservedObject var model: AppModel

    var body: some View {
        Group {
            if let alert = model.alerts.first {
                PromptView(model: model, alert: alert, prompt: alert.prompt)
            }
        }
        .padding(.promptShadow)
    }
}
